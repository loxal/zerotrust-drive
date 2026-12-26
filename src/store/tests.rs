// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! What a mount accepts, and what a crash leaves behind.

use std::fs;

use super::testing::{TestStore, names, open_note, pattern, test_key};
use super::*;
use crate::fault::{FaultInjectionGuard, is_injected_crash};

fn refusal(store: &mut TestStore) -> String {
    let before = (names(&store.root()), store.save_files());
    let error = store.mount().unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{error}");
    let after = (names(&store.root()), store.save_files());
    assert_eq!(after, before, "a refused mount must not change the store");
    error.to_string()
}

fn copy_save(from: &TestStore, save: &SaveId, to: &TestStore) {
    fs::copy(from.save_path(save), to.save_path(save)).unwrap();
}

/// The same store twice, with the same saves so far.
fn twins(label: &str) -> (TestStore, TestStore) {
    let mut first = TestStore::new(label);
    first.add_file("a", b"a");
    first.add_file("b", &pattern(70_000, 1));
    let mut second = TestStore::new(label);
    for name in first.save_files() {
        copy_save(&first, &SaveId::parse(&name).unwrap(), &second);
    }
    second.mount().unwrap();
    (first, second)
}

#[test]
fn a_mount_finds_what_was_saved() {
    let mut store = TestStore::new("mount");
    store.mount().unwrap();
    assert!(store.state.is_none());
    let mut inodes = Vec::new();
    for n in 0..30usize {
        inodes.push(store.add_file(&format!("file-{n}"), &pattern(n * n * 300, n as u64)));
    }
    store.index.remove(inodes[3]);
    store.index.rename(inodes[4], 1, "other");
    store.save();
    store.replace(inodes[5], b"short");
    let files = store.files();
    assert_eq!(files.len(), 29);
    assert_eq!(files["file-29"], pattern(29 * 29 * 300, 29));
    let head = store.head();

    store.mount().unwrap();
    assert_eq!(store.head(), head);
    assert_eq!(store.files(), files);
    assert_eq!(store.store.load().unwrap().unwrap().saved.save, head);
    store.replace(inodes[5], b"after the mount");
    store.mount().unwrap();
    assert_eq!(store.read(inodes[5]).unwrap(), b"after the mount");
}

#[test]
fn a_save_writes_exactly_one_file() {
    let mut store = TestStore::new("one-file");
    store.add_file("a", b"a");
    let recorder = FaultInjectionGuard::record();
    let before = store.save_files().len();
    store.add_file("b", &pattern(10_000_000, 1));
    assert_eq!(store.save_files().len(), before + 1);
    use crate::fault::DurabilityEvent::*;
    let events = recorder.events();
    assert_eq!(
        events.iter().filter(|&&event| event != Write).count(),
        3,
        "{events:?}"
    );
    assert_eq!(
        events[events.len() - 3..],
        [FileSync, Rename, DirectorySync]
    );
}

#[test]
fn a_missing_file_is_refused_only_if_the_drive_needs_it() {
    let mut store = TestStore::new("missing");
    let a = store.add_file("a", &pattern(1000, 1));
    let unneeded = store.head();
    store.replace(a, &pattern(1000, 2));
    let needed = store.head();
    store.add_file("b", b"b");

    fs::remove_file(store.save_path(&unneeded)).unwrap();
    store.mount().unwrap();
    fs::remove_file(store.save_path(&needed)).unwrap();
    let error = refusal(&mut store);
    assert!(error.contains(&needed.to_string()), "{error}");
}

#[test]
fn a_missing_newest_save_is_noticed() {
    let mut store = TestStore::new("rolled-back");
    store.add_file("a", b"a");
    let older = store.head();
    store.add_file("b", b"b");
    let newest = store.head();
    fs::remove_file(store.save_path(&newest)).unwrap();
    let error = refusal(&mut store);
    assert!(error.contains(&newest.to_string()), "{error}");
    assert!(error.contains("--accept-older-state"), "{error}");

    store.mount_with(true).unwrap();
    assert_eq!(store.head(), older);
    store.mount().unwrap();

    // Without any save, there is no older state to accept.
    fs::remove_file(store.save_path(&older)).unwrap();
    assert!(refusal(&mut store).contains("no saves any more"));
    assert!(store.mount_with(true).is_err());
}

#[test]
fn accepting_an_older_state_does_not_waive_other_checks() {
    let mut store = TestStore::new("accept-damage");
    store.add_file("a", &pattern(1000, 1));
    let needed = store.head();
    store.add_file("b", b"b");
    fs::remove_file(store.save_path(&needed)).unwrap();
    assert!(store.mount_with(true).is_err());
}

/// The note may be gone too, for example on another computer. Files that were
/// set aside still show that the store was in use.
#[test]
fn a_store_that_lost_all_saves_does_not_look_new() {
    let mut store = TestStore::new("lost-all");
    let a = store.add_file("a", b"a");
    store.replace(a, b"b");
    let plan = Plan::new(&store.store, store.state()).unwrap();
    assert_eq!(plan.files, 1);
    let state = store.state.take().unwrap();
    let head = compact(&store.store, state, &plan, &store.note)
        .unwrap()
        .saved
        .save;
    fs::remove_file(store.save_path(&head)).unwrap();
    let elsewhere = TestStore::new("lost-all-elsewhere");
    let error = Store::open_checked(&store.base(), &test_key(), &elsewhere.note, false)
        .unwrap_err()
        .to_string();
    assert!(error.contains("earlier ones were set aside"), "{error}");
}

#[test]
fn saves_of_two_writers_are_refused() {
    // Both computers made save 3.
    let (mut first, mut second) = twins("two-writers");
    first.add_file("c", b"first");
    second.add_file("d", b"second");
    copy_save(&second, &second.head(), &first);
    assert!(refusal(&mut first).contains("Two computers"), "same number");

    // One computer is a save ahead of the other one's fork.
    let (mut first, mut second) = twins("two-writers-ahead");
    second.add_file("d", b"second");
    let fork = second.head();
    first.add_file("c", b"first");
    first.add_file("e", b"first");
    fs::remove_file(
        first.save_path(&SaveId {
            number: fork.number,
            id: first
                .save_files()
                .iter()
                .filter_map(|name| SaveId::parse(name))
                .find(|save| save.number == fork.number)
                .unwrap()
                .id,
        }),
    )
    .unwrap();
    copy_save(&second, &fork, &first);
    assert!(refusal(&mut first).contains("Two computers"), "older fork");
}

#[test]
fn a_damaged_newest_save_is_never_skipped() {
    let mut store = TestStore::new("damaged-newest");
    store.add_file("a", b"a");
    store.add_file("b", b"b");
    let path = store.save_path(&store.head());
    let good = fs::read(&path).unwrap();
    for len in [0, 1, good.len() - 1] {
        fs::write(&path, &good[..len]).unwrap();
        refusal(&mut store);
    }
    for position in [0, good.len() / 2, good.len() - 1] {
        let mut bad = good.clone();
        bad[position] ^= 1;
        fs::write(&path, &bad).unwrap();
        refusal(&mut store);
    }
    fs::write(&path, &good).unwrap();
    store.mount().unwrap();
}

#[test]
fn a_needed_file_that_got_shorter_is_refused() {
    let mut store = TestStore::new("short");
    store.add_file("a", &pattern(200_000, 1));
    let needed = store.head();
    store.add_file("b", b"b");
    let file = fs::OpenOptions::new()
        .write(true)
        .open(store.save_path(&needed))
        .unwrap();
    file.set_len(150_000).unwrap();
    let error = refusal(&mut store);
    assert!(error.contains(&needed.to_string()), "{error}");
}

#[test]
fn a_save_of_another_store_is_refused() {
    let mut store = TestStore::new("other-store");
    store.add_file("a", b"a");
    let other_id = StoreKey {
        store_id: [9; 16],
        ..test_key()
    };
    let error = Store::open(&store.base(), &other_id)
        .unwrap()
        .load()
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}

/// Unfinished files of a crash go away only after every check has passed.
#[test]
fn a_mount_cleans_up_only_if_it_succeeds() {
    let mut store = TestStore::new("clean-up");
    store.add_file("a", b"a");
    let older = store.head();
    store.add_file("b", b"b");
    let unfinished = store.root().join(SAVES_DIR).join(format!(
        "{}.partial",
        SaveId {
            number: 3,
            id: [3; 16]
        }
        .file_name()
    ));
    fs::write(&unfinished, b"unfinished").unwrap();
    let newest = store.save_path(&store.head());
    let good = fs::read(&newest).unwrap();
    fs::remove_file(&newest).unwrap();
    refusal(&mut store);
    assert!(unfinished.exists());

    fs::write(&newest, &good).unwrap();
    store.mount().unwrap();
    assert!(!unfinished.exists());
    assert_ne!(store.head(), older);
}

#[test]
fn a_crash_during_a_save_keeps_the_old_or_the_new_state() {
    let prepare = || {
        let mut store = TestStore::new("crash");
        store.add_file("a", &pattern(100_000, 1));
        let inode = store
            .index
            .create(testing::file_entry("b", &FileContent::Zeros, 3_000_000));
        (store, inode)
    };
    let new_bytes = pattern(3_000_000, 2);
    let steps = {
        let (mut store, inode) = prepare();
        let recorder = FaultInjectionGuard::record();
        store.save_chunks(inode, &[(0, &new_bytes)]).unwrap();
        recorder.checkpoints().len()
    };
    assert!(steps >= 4, "{steps}");
    let mut seen = [false; 2];
    for step in 1..=steps {
        let (mut store, inode) = prepare();
        let old = store.head();
        let fault = FaultInjectionGuard::fail_at(step);
        let failure = store.save_chunks(inode, &[(0, &new_bytes)]).unwrap_err();
        assert!(is_injected_crash(&failure.error), "{failure:?}");
        drop(fault);
        store.mount().unwrap();
        let is_new = store.head() != old;
        assert!(failure.reopen || !is_new, "step {step}");
        seen[usize::from(is_new)] = true;
        let mut expected = BTreeMap::from([("a".to_owned(), pattern(100_000, 1))]);
        if is_new {
            expected.insert("b".to_owned(), new_bytes.clone());
        }
        assert_eq!(store.files(), expected, "step {step}");
        store.add_file("after", b"after");
        store.mount().unwrap();
    }
    assert_eq!(seen, [true, true]);
}

/// A note belongs to one directory, so a copy of a store is not confused with
/// the original.
#[test]
fn a_copy_of_a_store_has_its_own_note() {
    let (mut first, _second) = twins("copies");
    let older = first.head();
    first.add_file("c", b"c");
    let copy = TestStore::new("copies-elsewhere");
    for name in first.save_files() {
        let save = SaveId::parse(&name).unwrap();
        if save != first.head() {
            copy_save(&first, &save, &copy);
        }
    }
    let note = open_note(&copy.base());
    let (_, state) = Store::open_checked(&copy.base(), &test_key(), &note, false).unwrap();
    assert_eq!(state.unwrap().saved.save, older);
}
