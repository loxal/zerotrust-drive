// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

use std::cell::Cell;
use std::fs;

use super::super::dir::Dir;
use super::super::testing::{pattern, test_key};
use super::*;
use crate::remote::TestDir;

/// Every write is one save with nothing but file contents.
struct Contents {
    dir: TestDir,
    saves: Saves,
    last: Cell<u64>,
}

impl Contents {
    fn new(label: &str) -> Self {
        let dir = TestDir::new(label);
        let saves = Saves::new(Dir::open(dir.path()).unwrap(), &test_key());
        saves.list().unwrap();
        Self {
            dir,
            saves,
            last: Cell::new(0),
        }
    }

    fn save<T>(&self, write: impl FnOnce(&mut SaveWriter<'_>) -> io::Result<T>) -> (SaveId, T) {
        self.last.set(self.last.get() + 1);
        let mut writer = self.saves.begin(self.last.get()).unwrap();
        let result = write(&mut writer).unwrap();
        (writer.finish(b"x").unwrap(), result)
    }

    /// Returns the new content, and how many data chunks and tree nodes were
    /// written for it.
    fn write_chunks(
        &self,
        (base, base_size): (&FileContent, u64),
        size: u64,
        discard_from: Option<u64>,
        chunks: &[(u64, &[u8])],
    ) -> (FileContent, (usize, usize)) {
        let updates = chunks
            .iter()
            .map(|&(chunk, bytes)| ChunkUpdate { chunk, bytes });
        let (save, content) =
            self.save(|writer| write_chunks(writer, base, base_size, size, discard_from, updates));
        let mut written = Vec::new();
        visit(&self.saves, &content, size, &mut |reference| {
            if reference.save == save {
                written.push(reference);
            }
            Ok(())
        })
        .unwrap();
        // Nothing else may be in the file.
        let used: u64 = written.iter().map(|object| u64::from(object.len)).sum();
        assert_eq!(self.saves.plain_len(&save).unwrap(), used + 1 + 4);
        let nodes = written
            .iter()
            .filter(|object| {
                let bytes = self.saves.read(object).unwrap();
                (1..=6).any(|level| TreeNode::parse(level, &bytes).is_ok())
            })
            .count();
        (content, (written.len() - nodes, nodes))
    }

    fn write(
        &self,
        (base, size): (&FileContent, u64),
        offset: u64,
        bytes: &[u8],
    ) -> (FileContent, u64) {
        let end = offset + bytes.len() as u64;
        let new_size = size.max(end);
        let mut chunks = Vec::new();
        for chunk in offset / CHUNK..end.div_ceil(CHUNK) {
            let start = chunk * CHUNK;
            let mut data = self.read((base, new_size), start, CHUNK_SIZE);
            let from = offset.max(start);
            let to = end.min(start + CHUNK);
            data[(from - start) as usize..(to - start) as usize]
                .copy_from_slice(&bytes[(from - offset) as usize..(to - offset) as usize]);
            chunks.push((chunk, data));
        }
        let chunks: Vec<_> = chunks
            .iter()
            .map(|(chunk, data)| (*chunk, data.as_slice()))
            .collect();
        let (content, _) = self.write_chunks((base, size), new_size, None, &chunks);
        (content, new_size)
    }

    fn create(&self, offset: u64, bytes: &[u8]) -> (FileContent, u64) {
        self.write((&FileContent::Zeros, 0), offset, bytes)
    }

    fn truncate(&self, (base, size): (&FileContent, u64), new_size: u64) -> FileContent {
        self.write_chunks((base, size), new_size, None, &[]).0
    }

    fn read(&self, (content, size): (&FileContent, u64), offset: u64, len: usize) -> Vec<u8> {
        read_range(&self.saves, content, size, offset, len).unwrap()
    }

    fn node(&self, level: u8, slots: Vec<Slot>) -> FileContent {
        let node = TreeNode {
            version: FORMAT_VERSION,
            level,
            slots,
        };
        let (_, reference) =
            self.save(|writer| writer.append(&super::super::wire::to_bytes(&node)));
        FileContent::Stored {
            levels: level,
            reference,
        }
    }

    fn check(&self, content: &FileContent, size: u64) -> Result<(), String> {
        visit(&self.saves, content, size, &mut |_| Ok(())).map_err(|error| error.to_string())
    }
}

fn levels(content: &FileContent) -> Option<u8> {
    content.object().map(|(levels, _)| levels)
}

fn some_reference(len: u32) -> ObjectRef {
    ObjectRef {
        save: SaveId::new(1),
        offset: 0,
        len,
    }
}

#[test]
fn random_io_and_truncate_do_not_depend_on_the_file_size() {
    let store = Contents::new("content-random-io");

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
    let same = store.write((&content, size), CHUNK - 2, b"abcdef");
    assert_eq!(same, (content.clone(), size));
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
    let store = Contents::new("content-inline");
    let full = vec![b'x'; INLINE_LIMIT];
    let limit = INLINE_LIMIT as u64;

    let (inline, size) = store.create(0, &full);
    assert_eq!(inline, FileContent::Inline(full.clone().into()));
    assert_eq!(store.read((&inline, size), 250, 100), full[250..]);

    let (stored, size) = store.write((&inline, size), limit, b"y");
    assert_eq!(levels(&stored), Some(0));
    assert_eq!(store.read((&stored, size), 255, 10), b"xy");

    let back = store.truncate((&stored, size), limit);
    assert_eq!(back, inline);
    let shorter = store.truncate((&inline, limit), 3);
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
    let stored = |levels| FileContent::Stored {
        levels,
        reference: some_reference(1),
    };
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
    let store = Contents::new("content-cross-chunk");
    let first = pattern(CHUNK_SIZE, 1);
    let tail = pattern(8 * 1024, 2);
    let (content, size) = store.create(0, &first);
    let (content, size) = store.write((&content, size), CHUNK, &tail);

    let data = store.read((&content, size), 0, CHUNK_SIZE + tail.len());
    assert_eq!(data, [first, tail].concat());

    let oversized = MAX_READ + 1;
    let grown = store.truncate((&content, size), oversized as u64);
    let error = read_range(&store.saves, &grown, oversized as u64, 0, oversized).unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::EFBIG));
}

#[test]
fn objects_in_the_wrong_place_are_refused() {
    let store = Contents::new("content-misuse");
    let (content, size) = store.create(0, &[b'X'; 1000]);
    let (content, size) = store.write((&content, size), CHUNK, &[b'Y'; 800]);
    store.check(&content, size).unwrap();
    store.check(&content, size + 1).unwrap();

    let beyond = Err("file content reaches beyond the end of file".to_string());
    assert_eq!(store.check(&content, size - 1), beyond);

    let (_, top) = content.object().unwrap();
    let node = store.saves.read_tree(&top, 1).unwrap();
    let [first, second] = node.slots[..] else {
        panic!("expected two chunks");
    };
    let single = |child: ObjectRef| FileContent::Stored {
        levels: 0,
        reference: child,
    };
    store.check(&single(first.child), 1000).unwrap();
    assert_eq!(store.check(&single(first.child), 999), beyond);
    let too_long = ObjectRef {
        len: CHUNK_SIZE as u32 + 1,
        ..first.child
    };
    assert_eq!(
        store.check(&single(too_long), 2 * CHUNK),
        Err("a data chunk is too long".to_string())
    );

    let tall = store.node(1, vec![first]);
    assert_eq!(
        store.check(&tall, 2 * CHUNK),
        Err("file content has unneeded tree levels".to_string())
    );
    let wrong_level = FileContent::Stored {
        levels: 2,
        reference: top,
    };
    let wrong = Err("tree node has the wrong version or level".to_string());
    assert_eq!(store.check(&wrong_level, 300 * CHUNK), wrong);
    // The node is in the cache now, and still has the wrong level.
    assert_eq!(store.check(&wrong_level, 300 * CHUNK), wrong);
    let swapped = store.node(1, vec![second, first]);
    assert!(store.check(&swapped, size).is_err());
}

#[test]
fn visit_rejects_chunk_end_arithmetic_overflow() {
    let store = Contents::new("content-visit-overflow");
    let build_level6 = |chunk: u64, leaf_len: u32| -> FileContent {
        let mut child = some_reference(leaf_len);
        for level in 1..=6 {
            let slot = digit(chunk, level);
            let node = store.node(level, vec![Slot { slot, child }]);
            child = node.object().unwrap().1;
        }
        FileContent::Stored {
            levels: 6,
            reference: child,
        }
    };

    let max_chunk = (u64::MAX - 1) / CHUNK;
    let exact_fit = build_level6(max_chunk, CHUNK_SIZE as u32 - 1);
    let mut seen_levels = Vec::new();
    visit_levels(&store.saves, &exact_fit, u64::MAX, &mut |_, level| {
        seen_levels.push(level);
        Ok(())
    })
    .unwrap();
    assert_eq!(seen_levels, [6, 5, 4, 3, 2, 1, 0]);

    // chunk * CHUNK + CHUNK_SIZE == 2^64 overflows u64 addition.
    let add_overflow = build_level6(max_chunk, CHUNK_SIZE as u32);
    let error = visit(&store.saves, &add_overflow, u64::MAX, &mut |_| Ok(())).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(
        error.to_string().contains("reaches beyond the end of file"),
        "{error}"
    );

    // Top slot 64 gives chunk = 64 * 2^40, so chunk * CHUNK == 2^68 overflows u64 multiplication.
    let mul_overflow = build_level6(64 * span(5), 1);
    let error = visit(&store.saves, &mul_overflow, u64::MAX, &mut |_| Ok(())).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(
        error.to_string().contains("reaches beyond the end of file"),
        "{error}"
    );
}

#[test]
fn a_batch_writes_every_chunk_and_node_once() {
    let store = Contents::new("content-batch");
    let size = 15 * CHUNK + 300;
    let chunks =
        |seed: u8| -> Vec<Vec<u8>> { (0..16u8).map(|index| vec![index + seed; 300]).collect() };
    let (first, second) = (chunks(1), chunks(100));
    let write = |base: (&FileContent, u64), new: &[Vec<u8>]| {
        let new: Vec<_> = (0..).zip(new.iter().map(Vec::as_slice)).collect();
        store.write_chunks(base, size, None, &new)
    };

    let mut base = (FileContent::Zeros, 0);
    for new in [&first, &second] {
        let (content, written) = write((&base.0, base.1), new);
        assert_eq!(written, (16, 1));
        for (index, expected) in (0..).zip(new) {
            assert_eq!(store.read((&content, size), index * CHUNK, 300), *expected);
        }
        base = (content, size);
    }
    let mut one_changed = second.clone();
    one_changed[5][299] ^= 1;
    let (_, written) = write((&base.0, size), &one_changed);
    assert_eq!(written, (1, 1));

    assert_eq!(write((&base.0, size), &second), (base.0, (0, 0)));
}

#[test]
fn a_batch_can_grow_shrink_and_clear_a_tree() {
    let store = Contents::new("content-tree-shape");

    let size1 = 257 * CHUNK + 10;
    let (first, written) = store.write_chunks(
        (&FileContent::Zeros, 0),
        size1,
        None,
        &[
            (0, b"chunk-0000"),
            (1, b"chunk-0001"),
            (256, b"chunk-0256"),
            (257, b"chunk-0257"),
        ],
    );
    assert_eq!(levels(&first), Some(2));
    assert_eq!(written, (4, 3));

    let size2 = 300 * CHUNK + 4;
    let (second, _) = store.write_chunks((&first, size1), size2, Some(5), &[(300, b"far!")]);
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

    let (short, written) = store.write_chunks((&second, size2), 200 * CHUNK, None, &[]);
    assert_eq!(levels(&short), Some(0), "only the first chunk is left");
    assert_eq!(written, (0, 0), "and it needs no new object");
    let (cleared, _) = store.write_chunks(
        (&second, size2),
        size2,
        None,
        &[(0, &[0; 5]), (300, &[0; 4])],
    );
    assert_eq!(cleared, FileContent::Zeros);

    // Chunk 300 has the same lowest digit as chunk 44.
    let size4 = 44 * CHUNK + 4;
    let (fourth, _) = store.write_chunks((&FileContent::Zeros, 0), size4, None, &[(44, b"keep")]);
    let grown = 300 * CHUNK + 8;
    let (fifth, _) = store.write_chunks((&fourth, size4), grown, None, &[(300, &[0; 8])]);
    assert_eq!(fifth, fourth);
    assert_eq!(store.read((&fifth, grown), 44 * CHUNK, 4), b"keep");

    let (empty, _) = store.write_chunks((&fifth, grown), 0, Some(0), &[]);
    assert_eq!(empty, FileContent::Zeros);
    let again = store.write_chunks((&empty, 0), 0, Some(0), &[]);
    assert_eq!(again, (FileContent::Zeros, (0, 0)));
}

#[test]
fn partial_tree_updates_match_a_plain_byte_array() {
    // Offsets around chunk and tree borders, checked against a sparse model.
    let store = Contents::new("content-model");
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

/// Damaged data must not come back as data, must not stay in a cache, and can
/// be replaced by writing the whole chunk again.
#[test]
fn damaged_data_is_refused_until_it_is_written_again() {
    let store = Contents::new("content-damage");
    let old = pattern(3 * 65_536, 1);
    let (content, size) = store.create(0, &old);
    let path = store.dir.path().join(
        match content {
            FileContent::Stored { reference, .. } => reference.save,
            _ => panic!("the data is in an object"),
        }
        .file_name(),
    );
    let good = fs::read(&path).unwrap();
    let mut bad = good.clone();
    bad[70_000] ^= 1;
    fs::write(&path, &bad).unwrap();
    let read = |offset, len| read_range(&store.saves, &content, size, offset, len);

    for _ in 0..2 {
        for (offset, len) in [(0, 200_000), (70_000, 1), (65_535, 2)] {
            let error = read(offset, len).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{error}");
        }
        assert_eq!(read(0, 65_536).unwrap(), old[..65_536]);
        assert_eq!(read(140_000, 9).unwrap(), old[140_000..140_009]);
    }

    let (written, count) = store.write_chunks((&content, size), size, None, &[(0, &old)]);
    assert_eq!(count, (1, 0));
    assert_eq!(store.read((&written, size), 0, old.len()), old);

    fs::write(&path, &good).unwrap();
    assert_eq!(read(65_535, 2).unwrap(), old[65_535..65_537]);
}

#[test]
#[ignore = "micro-benchmark of reads (run with --release -- --ignored --nocapture)"]
fn bench_sequential_read_256mib() {
    let store = Contents::new("content-bench");
    let payload = pattern(CHUNK_SIZE, 1);
    let size = 64 * CHUNK;
    let mut content = (FileContent::Zeros, 0);
    for part in 0..4 {
        let chunks: Vec<_> = (part * 16..(part + 1) * 16)
            .map(|chunk| (chunk, payload.as_slice()))
            .collect();
        let end = (part + 1) * 16 * CHUNK;
        content = (
            store
                .write_chunks((&content.0, content.1), end, None, &chunks)
                .0,
            end,
        );
    }
    let measure = |step: usize, offsets: &mut dyn Iterator<Item = u64>| {
        let started = std::time::Instant::now();
        let mut count = 0;
        for offset in offsets {
            read_range(&store.saves, &content.0, size, offset, step).unwrap();
            count += 1;
        }
        (started.elapsed(), count)
    };
    for step in [4 * 1024, 128 * 1024, 1024 * 1024] {
        let (time, _) = measure(step, &mut (0..size).step_by(step));
        println!(
            "bench_sequential_read_256mib: {:7.1} ms in steps of {:4} KiB",
            time.as_secs_f64() * 1000.0,
            step / 1024
        );
    }
    let mut random = 1u64;
    let (time, count) = measure(
        4096,
        &mut std::iter::repeat_with(|| {
            random = random
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            (random >> 20) % (size / 4096) * 4096
        })
        .take(4000),
    );
    println!(
        "random reads of 4 KiB: {:7.4} ms each",
        time.as_secs_f64() * 1000.0 / f64::from(count)
    );
}
