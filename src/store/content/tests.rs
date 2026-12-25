// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

use super::super::testing::{prepare_store, test_key};
use super::super::{
    NamespacePin, ObjectReadCounterGuard, ObjectWriteCounterGuard, canonical_chunk_digest,
    object_path,
};
use super::*;
use crate::crypto::StoreKey;
use crate::fault::{DurabilityEvent, FaultInjectionGuard};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_ID: AtomicU64 = AtomicU64::new(0);

struct Store {
    directory: PathBuf,
    key: StoreKey,
    pin: NamespacePin,
}

impl Store {
    fn new(label: &str) -> Self {
        let directory = std::env::temp_dir().join(format!(
            "zerotrust-drive-content-{label}-{}-{}",
            std::process::id(),
            TEST_ID.fetch_add(1, Ordering::Relaxed)
        ));
        let key = test_key();
        prepare_store(&directory, &key);
        let pin = NamespacePin::capture(&directory).unwrap();
        Self {
            directory,
            key,
            pin,
        }
    }

    fn objects(&self) -> Objects<'_> {
        Objects {
            base_path: &self.directory,
            key: &self.key,
            pin: &self.pin,
        }
    }

    fn write_chunks(
        &self,
        (base, base_size): (&FileContent, u64),
        size: u64,
        discard_from: Option<u64>,
        updates: Vec<DirtyChunkUpdate<'_>>,
    ) -> FileContent {
        let content = write_chunks(
            self.objects(),
            base,
            base_size,
            size,
            discard_from,
            updates,
            ObjectDurability::Deferred,
        )
        .unwrap();
        self.barrier();
        self.validate(&content, size);
        content
    }

    fn write(
        &self,
        (base, size): (&FileContent, u64),
        offset: u64,
        bytes: &[u8],
    ) -> (FileContent, u64) {
        let (content, size) = super::super::testing::write_file_range(
            &self.directory,
            &self.key,
            base,
            size,
            offset,
            bytes,
        )
        .unwrap();
        self.validate(&content, size);
        (content, size)
    }

    fn create(&self, offset: u64, bytes: &[u8]) -> (FileContent, u64) {
        self.write((&FileContent::Zeros, 0), offset, bytes)
    }

    fn truncate(&self, (base, size): (&FileContent, u64), new_size: u64) -> FileContent {
        let content =
            super::super::testing::truncate_file(&self.directory, &self.key, base, size, new_size)
                .unwrap();
        self.validate(&content, new_size);
        content
    }

    fn read(&self, (content, size): (&FileContent, u64), offset: u64, len: usize) -> Vec<u8> {
        self.try_read((content, size), offset, len, None).unwrap()
    }

    fn try_read(
        &self,
        (content, size): (&FileContent, u64),
        offset: u64,
        len: usize,
        cache: Option<&ReadCache>,
    ) -> std::io::Result<Vec<u8>> {
        read_range(self.objects(), content, size, offset, len, cache)
    }

    fn validate(&self, content: &FileContent, size: u64) {
        validate(
            self.objects(),
            content,
            size,
            &mut ValidatedObjectCache::default(),
        )
        .unwrap();
    }

    fn barrier(&self) {
        self.pin
            .sync_pending_objects(&self.directory, "content test barrier")
            .unwrap();
    }

    fn object_files(&self) -> usize {
        fs::read_dir(
            super::super::namespace_directory(&self.directory)
                .join(super::super::OBJECTS_DIRECTORY),
        )
        .unwrap()
        .count()
    }

    fn write_node(&self, level: u8, slots: Vec<Slot>) -> ObjectRef {
        let node = TreeNode {
            version: FORMAT_VERSION,
            level,
            slots,
        };
        self.objects()
            .write(
                ObjectKind::Tree,
                &super::super::wire::to_bytes(&node),
                ObjectDurability::Immediate,
            )
            .unwrap()
    }

    fn corrupt(&self, reference: &ObjectRef) -> Vec<u8> {
        let path = object_path(&self.directory, reference);
        let original = fs::read(&path).unwrap();
        let mut damaged = original.clone();
        damaged[0] ^= 0xff;
        fs::write(&path, damaged).unwrap();
        original
    }

    fn restore(&self, reference: &ObjectRef, original: &[u8]) {
        fs::write(object_path(&self.directory, reference), original).unwrap();
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}

fn levels(content: &FileContent) -> Option<u8> {
    content.object().map(|(levels, _)| levels)
}

fn update(chunk_index: u64, bytes: &[u8]) -> DirtyChunkUpdate<'_> {
    DirtyChunkUpdate {
        chunk_index,
        bytes,
        base_canonical_digest: None,
    }
}

fn count(events: &[DurabilityEvent], wanted: DurabilityEvent) -> usize {
    events.iter().filter(|&&event| event == wanted).count()
}

#[test]
fn random_io_and_truncate_do_not_depend_on_the_file_size() {
    let store = Store::new("random-io");

    let (head, head_size) = store.create(0, b"head");
    let far = 256 * CHUNK + 4;
    let head = store.truncate((&head, head_size), far);
    assert_eq!(
        store.read((&head, far), 256 * CHUNK, 4),
        b"\0\0\0\0",
        "growing a sparse file must not repeat its first chunk at the next tree span"
    );
    assert_eq!(store.read((&head, far), 0, 4), b"head");

    let chunk_200 = 200 * CHUNK;
    let (sparse, size) = store.create(chunk_200, b"survives");
    let grown = 301 * CHUNK + 1;
    let sparse = store.truncate((&sparse, size), grown);
    let shrunk = 260 * CHUNK + 1;
    let sparse = store.truncate((&sparse, grown), shrunk);
    assert_eq!(
        store.read((&sparse, shrunk), chunk_200, 8),
        b"survives",
        "shrinking beyond the span of a short tree must not remove live chunks"
    );

    let zeros = store.create(256 * CHUNK, b"\0\0\0\0");
    assert_eq!(zeros, (FileContent::Zeros, 256 * CHUNK + 4));
    let (data, size) = store.create(256 * CHUNK, b"data");
    let cleared = store.write((&data, size), 256 * CHUNK, b"\0\0\0\0");
    assert_eq!(cleared, (FileContent::Zeros, size));

    let offset = 3 * CHUNK + 17;
    let (content, size) = store.create(offset, b"tail");
    assert_eq!(size, offset + 4);
    assert_eq!(store.read((&content, size), offset - 3, 7), b"\0\0\0tail");
    let (content, size) = store.write((&content, size), CHUNK - 2, b"abcdef");
    let files = store.object_files();
    let same = store.write((&content, size), CHUNK - 2, b"abcdef");
    assert_eq!(same, (content.clone(), size));
    assert_eq!(
        store.object_files(),
        files,
        "an identical write must not create objects"
    );
    assert_eq!(
        store.read((&content, size), CHUNK - 4, 10),
        b"\0\0abcdef\0\0"
    );

    let content = store.truncate((&content, size), CHUNK + 1);
    let content = store.truncate((&content, CHUNK + 1), offset + 4);
    assert_eq!(store.read((&content, offset + 4), offset, 4), b"\0\0\0\0");
    assert_eq!(
        store.read((&content, offset + 4), CHUNK - 2, 6),
        b"abc\0\0\0",
        "bytes cut off by a truncate must not come back"
    );
}

#[test]
fn small_contents_move_between_inline_and_object_storage() {
    let store = Store::new("inline");
    let files = store.object_files();
    let full = vec![b'x'; INLINE_LIMIT];

    let (inline, size) = store.create(0, &full);
    assert_eq!(inline, FileContent::Inline(full.clone().into()));
    assert_eq!(store.object_files(), files, "inline bytes need no object");
    assert_eq!(store.read((&inline, size), 250, 100), full[250..]);

    let (stored, size) = store.write((&inline, size), INLINE_LIMIT as u64, b"y");
    assert_eq!(levels(&stored), Some(0));
    assert_eq!(
        store.object_files(),
        files + 1,
        "one object holds one chunk"
    );
    assert_eq!(store.read((&stored, size), 255, 10), b"xy");

    let back = store.truncate((&stored, size), INLINE_LIMIT as u64);
    assert_eq!(back, inline);
    let shorter = store.truncate((&inline, INLINE_LIMIT as u64), 3);
    assert_eq!(shorter, FileContent::Inline(b"xxx"[..].into()));
    let grown = store.truncate((&shorter, 3), 10);
    assert_eq!(store.read((&grown, 10), 0, 10), b"xxx\0\0\0\0\0\0\0");
    assert_eq!(store.truncate((&grown, 10), 0), FileContent::Zeros);

    let (far, size) = store.write((&shorter, 3), 2 * CHUNK, b"far");
    assert_eq!(levels(&far), Some(1));
    assert_eq!(store.read((&far, size), 0, 4), b"xxx\0");
    assert_eq!(store.read((&far, size), 2 * CHUNK, 3), b"far");
}

#[test]
fn a_record_that_contradicts_its_file_size_is_refused() {
    let reference = ObjectRef {
        id: [1; 16],
        digest: [2; 32],
    };
    let stored = |levels| FileContent::Stored { levels, reference };
    for (content, size) in [
        (FileContent::Inline(b""[..].into()), 4),
        (FileContent::Inline(b"ab\0"[..].into()), 4),
        (FileContent::Inline(b"abc"[..].into()), 2),
        (FileContent::Inline(vec![1; INLINE_LIMIT + 1].into()), 1000),
        (stored(0), 0),
        (stored(1), CHUNK),
        (stored(2), 256 * CHUNK),
    ] {
        assert!(content.check(size).is_err(), "{content:?} with size {size}");
    }
    for (content, size) in [
        (FileContent::Zeros, 0),
        (FileContent::Zeros, u64::MAX),
        (FileContent::Inline(b"abc"[..].into()), 3),
        (stored(0), 1),
        (stored(1), CHUNK + 1),
        (stored(2), 256 * CHUNK + 1),
        (stored(6), u64::MAX),
    ] {
        content.check(size).unwrap();
    }
}

#[test]
fn one_read_fills_a_request_across_a_chunk_boundary() {
    let store = Store::new("cross-chunk");
    let first = vec![0x5a; CHUNK_SIZE];
    let tail = vec![0xa5; 8 * 1024];
    let (content, size) = store.create(0, &first);
    let (content, size) = store.write((&content, size), CHUNK, &tail);

    let data = store.read((&content, size), 0, CHUNK_SIZE + tail.len());
    assert_eq!(data.len(), CHUNK_SIZE + tail.len());
    assert_eq!(&data[..CHUNK_SIZE], first.as_slice());
    assert_eq!(&data[CHUNK_SIZE..], tail.as_slice());

    let oversized = MAX_FUSE_READ_SIZE + 1;
    let grown = store.truncate((&content, size), oversized as u64);
    let error = store
        .try_read((&grown, oversized as u64), 0, oversized, None)
        .unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::EFBIG));
}

#[test]
fn validation_reads_each_object_once_until_its_cache_is_full() {
    let store = Store::new("validation-cache");
    let (mut content, mut size) = store.create(0, &[b'1'; 300]);
    for chunk in 1..3u8 {
        (content, size) = store.write((&content, size), u64::from(chunk) * CHUNK, &[chunk; 300]);
    }
    let reads = ObjectReadCounterGuard::start();
    let validate_three_times = |cache: &mut ValidatedObjectCache| {
        reads.reset();
        for _ in 0..3 {
            validate(store.objects(), &content, size, cache).unwrap();
        }
        (reads.snapshot().data, reads.snapshot().tree)
    };

    assert_eq!(
        validate_three_times(&mut ValidatedObjectCache::default()),
        (3, 1)
    );
    let mut none = ValidatedObjectCache::with_max_entries(0);
    assert_eq!(validate_three_times(&mut none), (9, 3));
    assert_eq!(none.len(), 0);
    let mut two = ValidatedObjectCache::with_max_entries(2);
    assert_eq!(validate_three_times(&mut two), (5, 3));
    assert_eq!(two.len(), 2);
}

#[test]
fn already_checked_objects_are_still_refused_in_the_wrong_place() {
    let store = Store::new("validation-misuse");
    let (content, size) = store.create(0, &[b'X'; 1000]);
    let (content, size) = store.write((&content, size), CHUNK, &[b'Y'; 800]);
    let mut cache = ValidatedObjectCache::default();
    let mut check = |content: &FileContent, size: u64| {
        validate(store.objects(), content, size, &mut cache).map_err(|error| error.to_string())
    };
    check(&content, size).unwrap();
    check(&content, size + 1).unwrap();

    let beyond = Err("file content reaches beyond the end of file".to_string());
    assert_eq!(check(&content, size - 1), beyond);

    let (_, top) = content.object().unwrap();
    let node = read_tree(store.objects(), &top, 1, None).unwrap();
    let [first, second] = node.slots[..] else {
        panic!("expected two chunks");
    };
    let single = |child: ObjectRef| FileContent::Stored {
        levels: 0,
        reference: child,
    };
    check(&single(first.child), 1000).unwrap();
    assert_eq!(check(&single(first.child), 999), beyond);

    let tall = store.write_node(1, vec![first]);
    let tall = FileContent::Stored {
        levels: 1,
        reference: tall,
    };
    assert_eq!(
        check(&tall, 2 * CHUNK),
        Err("file content has unneeded tree levels".to_string())
    );

    let wrong_level = FileContent::Stored {
        levels: 2,
        reference: top,
    };
    assert_eq!(
        check(&wrong_level, 300 * CHUNK),
        Err("tree node has the wrong version or level".to_string())
    );

    let swapped = store.write_node(1, vec![second, first]);
    let swapped = FileContent::Stored {
        levels: 1,
        reference: swapped,
    };
    assert!(check(&swapped, size).is_err());

    let zeros = store
        .objects()
        .write(ObjectKind::Data, &[0; 300], ObjectDurability::Immediate)
        .unwrap();
    assert_eq!(
        check(&single(zeros), 300),
        Err("a data chunk is empty or holds only zeros".to_string())
    );
}

#[test]
fn a_batch_writes_every_chunk_and_node_once_before_one_barrier() {
    let store = Store::new("batch");
    let size = 15 * CHUNK + 300;
    let first: Vec<Vec<u8>> = (0..16u8).map(|index| vec![index + 1; 300]).collect();
    let second: Vec<Vec<u8>> = (0..16u8).map(|index| vec![index + 100; 300]).collect();
    let write = |base: (&FileContent, u64), new: &[Vec<u8>], old: &[Vec<u8>]| {
        let content = write_chunks(
            store.objects(),
            base.0,
            base.1,
            size,
            None,
            new.iter()
                .enumerate()
                .map(|(index, bytes)| DirtyChunkUpdate {
                    chunk_index: index as u64,
                    bytes,
                    base_canonical_digest: Some(canonical_chunk_digest(
                        old.get(index).map_or(&[], Vec::as_slice),
                    )),
                }),
            ObjectDurability::Deferred,
        )
        .unwrap();
        store.barrier();
        store.barrier();
        content
    };
    let reads = ObjectReadCounterGuard::start();
    let writes = ObjectWriteCounterGuard::start();

    let mut base = (FileContent::Zeros, 0);
    let mut old: &[Vec<u8>] = &[];
    for new in [&first, &second] {
        let files = store.object_files();
        reads.reset();
        writes.reset();
        let recorder = FaultInjectionGuard::record();
        let content = write((&base.0, base.1), new, old);
        let events = recorder.events();
        drop(recorder);

        assert_eq!((writes.snapshot().data, writes.snapshot().tree), (16, 1));
        assert_eq!(writes.snapshot().total(), 17);
        assert_eq!(store.object_files() - files, 17);
        assert_eq!(count(&events, DurabilityEvent::FileSync), 17);
        assert_eq!(count(&events, DurabilityEvent::DirectorySync), 1);
        assert_eq!(reads.snapshot().data, 0, "old chunks need no read");
        assert_eq!(reads.snapshot().tree, usize::from(base.1 > 0));

        store.validate(&content, size);
        for (index, expected) in new.iter().enumerate() {
            assert_eq!(
                store.read((&content, size), index as u64 * CHUNK, 300),
                *expected
            );
        }
        base = (content, size);
        old = new;
    }

    reads.reset();
    writes.reset();
    let files = store.object_files();
    let recorder = FaultInjectionGuard::record();
    assert_eq!(write((&base.0, size), &second, &second), base.0);
    assert!(recorder.checkpoints().is_empty());
    assert_eq!(writes.snapshot().total(), 0);
    assert_eq!(reads.snapshot().total(), 0);
    assert_eq!(store.object_files(), files);
}

#[test]
fn a_batch_can_grow_shrink_and_clear_a_tree() {
    let store = Store::new("tree-shape");
    let writes = ObjectWriteCounterGuard::start();

    let size1 = 257 * CHUNK + 10;
    let first = store.write_chunks(
        (&FileContent::Zeros, 0),
        size1,
        None,
        vec![
            update(0, b"chunk-0000"),
            update(1, b"chunk-0001"),
            update(256, b"chunk-0256"),
            update(257, b"chunk-0257"),
        ],
    );
    assert_eq!(levels(&first), Some(2));
    assert_eq!((writes.snapshot().data, writes.snapshot().tree), (4, 3));

    let size2 = 300 * CHUNK + 4;
    let second = store.write_chunks((&first, size1), size2, Some(5), vec![update(300, b"far!")]);
    for (offset, expected) in [
        (0, &b"chunk\0\0\0\0\0"[..]),
        (CHUNK, &[0; 10]),
        (256 * CHUNK, &[0; 10]),
        (300 * CHUNK, b"far!"),
    ] {
        assert_eq!(
            store.read((&second, size2), offset, expected.len()),
            expected,
            "offset {offset}"
        );
    }

    let short = store.truncate((&second, size2), 200 * CHUNK);
    assert_eq!(
        levels(&short),
        Some(0),
        "only the first chunk is left, and it needs no new object"
    );
    let cleared = store.write_chunks(
        (&second, size2),
        size2,
        None,
        vec![update(0, &[0; 5]), update(300, &[0; 4])],
    );
    assert_eq!(cleared, FileContent::Zeros);

    // Chunk 300 has the same lowest digit as chunk 44.
    let size4 = 44 * CHUNK + 4;
    let fourth = store.write_chunks(
        (&FileContent::Zeros, 0),
        size4,
        None,
        vec![update(44, b"keep")],
    );
    let grown = 300 * CHUNK + 8;
    let fifth = store.write_chunks((&fourth, size4), grown, None, vec![update(300, &[0; 8])]);
    assert_eq!(fifth, fourth);
    assert_eq!(store.read((&fifth, grown), 44 * CHUNK, 4), b"keep");

    let empty = store.write_chunks((&fifth, grown), 0, Some(0), vec![]);
    assert_eq!(empty, FileContent::Zeros);
    writes.reset();
    assert_eq!(
        store.write_chunks((&empty, 0), 0, Some(0), vec![]),
        FileContent::Zeros
    );
    assert_eq!(writes.snapshot().total(), 0);
}

#[test]
fn partial_tree_updates_match_a_plain_byte_array() {
    // Offsets around chunk and tree borders, checked against a sparse model.
    let store = Store::new("model");
    let offsets = [
        0,
        CHUNK - 3,
        CHUNK,
        2 * CHUNK + 7,
        255 * CHUNK,
        256 * CHUNK - 2,
        256 * CHUNK,
        511 * CHUNK + 1,
        65_536 * CHUNK,
    ];
    let mut model = BTreeMap::<u64, u8>::new();
    let (mut content, mut size) = (FileContent::Zeros, 0u64);
    let mut random = 0x9e37_79b9_7f4a_7c15u64;
    for step in 0..60u64 {
        random = random
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let offset = offsets[(random >> 33) as usize % offsets.len()];
        match (random >> 20) % 4 {
            0 => {
                let new_size = offset + step % 5;
                content = store.truncate((&content, size), new_size);
                size = new_size;
                model.retain(|&position, _| position < new_size);
            }
            kind => {
                let byte = if kind == 1 { 0 } else { step as u8 + 1 };
                (content, size) = store.write((&content, size), offset, &[byte; 5]);
                model.extend((offset..offset + 5).map(|position| (position, byte)));
            }
        }
        for offset in offsets {
            let len = size.saturating_sub(offset).min(8);
            let expected: Vec<u8> = (offset..offset + len)
                .map(|position| model.get(&position).copied().unwrap_or(0))
                .collect();
            assert_eq!(
                store.read((&content, size), offset, 8),
                expected,
                "step {step}, offset {offset}, size {size}"
            );
        }
    }
}

#[test]
fn the_read_cache_absorbs_small_sequential_reads() {
    let store = Store::new("cache-sequential");
    let payload: Vec<u8> = (0..CHUNK_SIZE)
        .map(|index| (index.wrapping_mul(131) ^ (index >> 8)) as u8)
        .collect();
    let (content, size) = store.create(0, &payload);
    let (content, size) = store.write((&content, size), CHUNK, b"second chunk");
    let reads = ObjectReadCounterGuard::start();
    let read_all = |step: usize, limit: usize, cache: Option<&ReadCache>| {
        reads.reset();
        for start in (0..limit).step_by(step) {
            let part = store
                .try_read((&content, size), start as u64, step, cache)
                .unwrap();
            assert_eq!(part, payload[start..start + step]);
        }
        (reads.snapshot().data, reads.snapshot().tree)
    };

    let slice = 128 * 1024;
    assert_eq!(read_all(slice, 4 * slice, None), (4, 4));
    let cache = ReadCache::default();
    assert_eq!(read_all(slice, CHUNK_SIZE, Some(&cache)), (1, 1));
    assert_eq!(cache.counts(), (1, 1));
    assert_eq!(read_all(4 * 1024, CHUNK_SIZE, Some(&cache)), (0, 0));
}

#[test]
fn the_read_cache_drops_its_oldest_entries_at_its_limit() {
    let store = Store::new("cache-limit");
    let (mut content, mut size) = (FileContent::Zeros, 0);
    for chunk in 0..6u8 {
        (content, size) = store.write(
            (&content, size),
            u64::from(chunk) * CHUNK,
            &[b'A' + chunk; 64],
        );
    }
    let cache = ReadCache::default();
    let reads = ObjectReadCounterGuard::start();
    let data_reads = |chunk: u8| {
        reads.reset();
        assert_eq!(
            store
                .try_read((&content, size), u64::from(chunk) * CHUNK, 64, Some(&cache))
                .unwrap(),
            [b'A' + chunk; 64]
        );
        reads.snapshot().data
    };

    for chunk in 0..4 {
        assert_eq!(data_reads(chunk), 1);
    }
    assert_eq!(cache.counts(), (READ_CACHE_DATA_CHUNKS, 1));
    assert_eq!(data_reads(0), 0);
    assert_eq!(data_reads(4), 1, "chunk 1 is the oldest and makes room");
    assert_eq!(data_reads(0), 0);
    assert_eq!(data_reads(1), 1);
    assert_eq!(cache.counts(), (READ_CACHE_DATA_CHUNKS, 1));

    let tiny = ReadCache::with_capacities(1, 1);
    for marker in *b"ab" {
        let (content, size) = store.create(CHUNK, &[marker; 300]);
        assert_eq!(
            store
                .try_read((&content, size), CHUNK, 5, Some(&tiny))
                .unwrap(),
            [marker; 5]
        );
        assert_eq!(tiny.counts(), (1, 1));
    }
}

#[test]
fn damaged_objects_and_wrong_keys_never_enter_the_read_cache() {
    let store = Store::new("cache-damage");
    let (content, size) = store.create(CHUNK, &[b'p'; 300]);
    let (_, top) = content.object().unwrap();
    let data = read_tree(store.objects(), &top, 1, None).unwrap().slots[0].child;
    let refused = |cache: &ReadCache, key: &StoreKey| {
        let objects = Objects {
            key,
            ..store.objects()
        };
        let error = read_range(objects, &content, size, CHUNK, 24, Some(cache)).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData, "{error}");
    };

    let original = store.corrupt(&data);
    let cache = ReadCache::default();
    refused(&cache, &store.key);
    refused(&cache, &store.key);
    assert_eq!(cache.counts().0, 0);
    store.restore(&data, &original);

    let wrong_key = StoreKey {
        data_key: [0x99; 32],
        ..store.key.clone()
    };
    let cache = ReadCache::default();
    refused(&cache, &wrong_key);
    assert_eq!(cache.counts(), (0, 0));

    let original = store.corrupt(&top);
    refused(&cache, &store.key);
    assert_eq!(cache.counts(), (0, 0));
    store.restore(&top, &original);
    assert_eq!(
        store
            .try_read((&content, size), CHUNK, 24, Some(&cache))
            .unwrap(),
        [b'p'; 24]
    );
    assert_eq!(cache.counts(), (1, 1));
}

#[test]
#[ignore = "micro-benchmark of sequential reads (run with --release -- --ignored --nocapture)"]
fn bench_sequential_read_256mib() {
    let store = Store::new("bench-sequential");
    let payload = vec![0x5au8; CHUNK_SIZE];
    let size = 64 * CHUNK;
    let updates = (0..64).map(|chunk| update(chunk, &payload)).collect();
    let content = store.write_chunks((&FileContent::Zeros, 0), size, None, updates);

    let step = 128 * 1024;
    let measure = |cache: Option<&ReadCache>| {
        let started = std::time::Instant::now();
        for offset in (0..size).step_by(step) {
            store
                .try_read((&content, size), offset, step, cache)
                .unwrap();
        }
        started.elapsed().as_secs_f64() * 1000.0
    };
    let uncached = measure(None);
    let cached = measure(Some(&ReadCache::default()));
    eprintln!("256 MiB in 128 KiB steps: uncached {uncached:.1} ms, cached {cached:.1} ms");
}

#[test]
fn read_range_fills_only_uncovered_sparse_and_tail_bytes_with_zeros() {
    let store = Store::new("read-range-sparse");

    // Inline bytes followed by logical zeros.
    let (inline, inline_size) = store.create(0, b"hi");
    let inline = store.truncate((&inline, inline_size), 10);
    assert_eq!(store.read((&inline, 10), 0, 10), b"hi\0\0\0\0\0\0\0\0");
    assert_eq!(store.read((&inline, 10), 1, 5), b"i\0\0\0\0");
    assert_eq!(store.read((&inline, 10), 4, 4), b"\0\0\0\0");
    assert_eq!(store.read((&inline, 10), 10, 4), b"");

    // Multi-chunk layout: chunk 0 has short stored tail ("abc"), chunk 1 is a hole,
    // chunk 2 starts with "xyz" and has trailing zeros.
    let size = 2 * CHUNK + 16;
    let updates = vec![update(0, b"abc"), update(2, b"xyz")];
    let content = store.write_chunks((&FileContent::Zeros, 0), size, None, updates);
    assert_eq!(store.read((&content, size), 0, 6), b"abc\0\0\0");
    assert_eq!(store.read((&content, size), 10, 6), b"\0\0\0\0\0\0");
    let across = store.read((&content, size), 2, CHUNK as usize * 2 + 4);
    assert_eq!(across.len(), CHUNK as usize * 2 + 4);
    assert_eq!(across[0], b'c');
    assert!(across[1..CHUNK as usize * 2 - 2].iter().all(|&b| b == 0));
    assert_eq!(&across[CHUNK as usize * 2 - 2..], b"xyz\0\0\0");
}
