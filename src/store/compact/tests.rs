// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

use super::super::testing::{TestStore, names, pattern};
use super::*;
use crate::fault::{FaultInjectionGuard, is_injected_crash};

const KIB: usize = 1024;
const CHUNK: usize = super::super::CHUNK_SIZE;

/// Compacts the store and compares it with what a mount sees.
fn run(store: &mut TestStore, copy_per_save: u64) -> Plan {
    let mut plan = Plan::new(&store.store, store.state()).unwrap();
    plan.copy_per_save = copy_per_save;
    let files = store.files();
    let state = store.state.take().unwrap();
    let state = compact(&store.store, state, &plan, &store.note).unwrap();
    let head = state.saved.save;
    let usage = state.usage.saves();
    store.mount().unwrap();
    assert_eq!(store.head(), head);
    assert_eq!(store.state().usage.saves(), usage);
    assert_eq!(store.files(), files);
    plan
}

fn quarantine(store: &TestStore) -> Vec<String> {
    let dir = store.root().join(QUARANTINE_DIR);
    if dir.exists() {
        names(&dir)
    } else {
        Vec::new()
    }
}

#[test]
fn unused_files_are_set_aside_without_a_new_save() {
    let mut store = TestStore::new("compact-unused");
    let file = store.add_file("a", &pattern(300 * KIB, 1));
    let old = store.head();
    store.add_file("b", &pattern(300 * KIB, 2));
    store.replace(file, &pattern(300 * KIB, 3));
    let before = store.save_files();

    let plan = run(&mut store, COPY_PER_SAVE);
    assert_eq!((plan.files, plan.copied), (1, 0));
    assert!(plan.bytes > 300 * KIB as u64);
    assert_eq!(quarantine(&store), [old.file_name()]);
    assert_eq!(store.save_files(), before[1..]);

    let again = run(&mut store, COPY_PER_SAVE);
    assert_eq!((again.files, again.bytes, again.copied), (0, 0, 0));
    assert_eq!(quarantine(&store).len(), 1);
}

#[test]
fn a_store_with_nothing_to_gain_stays_as_it_is() {
    let mut store = TestStore::new("compact-nothing");
    store.add_file("a", &pattern(300 * KIB, 1));
    store.add_file("b", &pattern(300 * KIB, 2));
    let before = store.save_files();
    let plan = run(&mut store, COPY_PER_SAVE);
    assert_eq!(plan.files, 0);
    assert_eq!(store.save_files(), before);
    assert_eq!(quarantine(&store), [""; 0]);
}

/// The first save holds four chunks. All but one of them are replaced later,
/// and so is everything in the second save.
fn mostly_unused(label: &str) -> TestStore {
    let mut store = TestStore::new(label);
    let big = store.add_file("big", &pattern(4 * CHUNK, 1));
    for seed in 2..4 {
        let bytes = pattern(3 * CHUNK, seed);
        let chunks: Vec<_> = (1..).zip(bytes.chunks(CHUNK)).collect();
        store.save_chunks(big, &chunks).unwrap();
    }
    for n in 0..5 {
        store.add_file(&format!("small-{n}"), &pattern(40 * KIB, 100 + n));
    }
    store
}

#[test]
fn needed_parts_of_mostly_unused_files_are_copied() {
    let mut store = mostly_unused("compact-copy");
    let before = store.save_files().len();
    let last = store.head();
    let plan = run(&mut store, COPY_PER_SAVE);
    // Chunk 0 is all that is left of a save with four of them.
    assert!((CHUNK as u64..CHUNK as u64 + 100_000).contains(&plan.copied));
    assert_eq!(store.head().number, last.number + 1, "one save is enough");
    assert_eq!(store.save_files().len(), before + 1 - plan.files);
    assert_eq!(quarantine(&store).len(), plan.files);
    assert_eq!(run(&mut store, COPY_PER_SAVE).copied, 0);
}

#[test]
fn a_large_copy_is_split_into_several_saves() {
    let mut store = TestStore::new("compact-split");
    // Each file starts with two chunks in one save. Then the large one is
    // replaced.
    for n in 0..4 {
        let file = store.add_file(&format!("file-{n}"), &pattern(CHUNK + 100 * KIB, n));
        store
            .save_chunks(file, &[(0, &pattern(CHUNK, 50 + n))])
            .unwrap();
    }
    let last = store.head();
    let plan = run(&mut store, 150 * KIB as u64);
    assert!(plan.copied >= 400 * KIB as u64, "{plan:?}");
    // 200 KiB, 200 KiB, and one that finds nothing more to copy.
    assert_eq!(store.head().number, last.number + 3);
    assert_eq!(quarantine(&store).len(), plan.files);
}

/// Enough files for several index pages, and enough saves for history pages.
#[test]
fn index_and_history_pages_are_copied() {
    let mut store = TestStore::new("compact-pages");
    for n in 0..400 {
        let entry = super::super::testing::file_entry(&format!("file-{n}"), &Default::default(), 0);
        store.index.create(entry);
    }
    let big = store.add_file("big", &pattern(200 * KIB, 1));
    for n in 0..300 {
        store.index.get_mut(big).unwrap().mtime_ns = n;
        // Save 257 stores the first full history page. With this data beside
        // it, most of that file gets unused.
        if store.save().number == 256 {
            store.replace(big, &pattern(200 * KIB, 2));
        }
    }
    store.replace(big, b"small");
    let first = store.save_files().remove(0);
    let last = store.head();
    let plan = run(&mut store, COPY_PER_SAVE);
    assert!(plan.files >= 299, "{plan:?}");
    assert!(plan.copied > 0);
    assert_eq!(store.head().number, last.number + 1);
    assert!(quarantine(&store).contains(&first));
    assert_eq!(store.save_files().len(), 2, "{:?}", store.save_files());

    // The history is complete although nearly all files are gone.
    let saved = store.state().saved.clone();
    let mut history = saved.history(store.store.saves());
    for name in quarantine(&store) {
        assert!(history.includes(&SaveId::parse(&name).unwrap()).unwrap());
    }
}

#[test]
fn an_interruption_anywhere_loses_nothing() {
    let steps = {
        let mut store = mostly_unused("compact-steps");
        let recorder = FaultInjectionGuard::record();
        run(&mut store, COPY_PER_SAVE);
        recorder.checkpoints().len()
    };
    assert!(steps > 10, "{steps}");
    for step in 1..=steps {
        let mut store = mostly_unused("compact-interrupted");
        let files = store.files();
        let plan = Plan::new(&store.store, store.state()).unwrap();
        let state = store.state.take().unwrap();
        let fault = FaultInjectionGuard::fail_at(step);
        let result = compact(&store.store, state, &plan, &store.note);
        drop(fault);
        if let Err(failure) = result {
            assert!(is_injected_crash(&failure.error), "{failure:?}");
        }
        store.mount().unwrap();
        assert_eq!(store.files(), files, "step {step}");
        // The next compaction finishes the work.
        run(&mut store, COPY_PER_SAVE);
        assert_eq!(run(&mut store, COPY_PER_SAVE).files, 0, "step {step}");
    }
}

#[test]
fn damaged_mostly_live_and_head_saves_are_planned_and_quarantined() {
    use std::collections::BTreeMap;

    use super::super::content::{ChunkUpdate, FileContent, write_chunks};
    use super::super::testing::file_entry;

    let mut store = TestStore::new("compact-damaged-plan");
    let dead = store
        .index
        .create(file_entry("dead", &FileContent::Zeros, 1024 * KIB as u64));
    let live = store.index.create(file_entry(
        "live",
        &FileContent::Zeros,
        3 * 1024 * KIB as u64,
    ));
    let dead_bytes = pattern(1024 * KIB, 1);
    let live_bytes = pattern(3 * 1024 * KIB, 2);
    let mut saved = None;
    let mut writer = store.store.begin(None).unwrap();
    let mut contents = BTreeMap::new();
    for (inode, bytes) in [(dead, dead_bytes.as_slice()), (live, live_bytes.as_slice())] {
        let content = write_chunks(
            &mut writer,
            &FileContent::Zeros,
            0,
            bytes.len() as u64,
            None,
            [ChunkUpdate { chunk: 0, bytes }],
        )
        .unwrap();
        contents.insert(inode, content);
    }
    store
        .store
        .commit(writer, &mut saved, &store.index, &contents)
        .unwrap();
    store.index.committed(contents);
    let save1 = saved.unwrap().save;
    store.note.write(&save1);
    store.mount().unwrap();

    // Remove `dead` so `save1` is ~75% live (above the 50% threshold for `Plan::new`).
    store.index.remove(dead);
    let save2 = store.save();
    assert_eq!(Plan::new(&store.store, store.state()).unwrap().files, 0);

    // Explicitly marking `save1` (75% live) and `save2` (head save) as damaged
    // forces both to be relocated and quarantined.
    let damaged = HashSet::from([save1, save2]);
    let plan = Plan::with_damaged(&store.store, store.state(), &damaged).unwrap();
    assert_eq!(plan.files, 2);
    assert!(plan.copied >= 3 * 1024 * KIB as u64);

    let files = store.files();
    let state = store.state.take().unwrap();
    let compacted = compact(&store.store, state, &plan, &store.note).unwrap();
    assert!(compacted.usage.get(&save1).is_none());
    assert!(compacted.usage.get(&save2).is_none());
    store.mount().unwrap();
    assert_eq!(store.files(), files);
    let quarantined = quarantine(&store);
    assert!(quarantined.contains(&save1.file_name()));
    assert!(quarantined.contains(&save2.file_name()));
}
