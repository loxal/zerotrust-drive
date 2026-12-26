// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

use super::super::Store;
use super::super::testing::{TestStore, open_note, test_key};
use super::*;
use crate::remote::TestDir;

fn save(number: u64) -> SaveId {
    SaveId {
        number,
        id: [number as u8; 16],
    }
}

fn note_file(state: &Path) -> PathBuf {
    let [name] = &super::super::testing::names(&state.join("stores"))[..] else {
        panic!("there must be one note");
    };
    state.join("stores").join(name).join("newest-save")
}

#[test]
fn a_note_survives_and_belongs_to_one_copy_of_a_store() {
    let dir = TestDir::new("note");
    let bases = [dir.path().join("store"), dir.path().join("copy")];
    for base in &bases {
        fs::create_dir(base).unwrap();
    }
    let store_id = test_key().store_id;
    let note = Note::open(dir.path(), &store_id, &bases[0]);
    assert_eq!(note.newest, None);
    note.write(&save(1));
    note.write(&save(2));
    note.sync();
    assert_eq!(open_note(dir.path()).newest, Some(save(2)));
    assert_eq!(Note::open(dir.path(), &store_id, &bases[1]).newest, None);
    assert_eq!(Note::open(dir.path(), &[1; 16], &bases[0]).newest, None);
}

#[test]
fn a_damaged_note_is_ignored_and_replaced() {
    let dir = TestDir::new("note-damage");
    fs::create_dir(dir.path().join("store")).unwrap();
    open_note(dir.path()).write(&save(7));
    let path = note_file(dir.path());
    let good = fs::read(&path).unwrap();
    for at in 0..good.len() {
        let mut bad = good.clone();
        bad[at] ^= 0x10;
        fs::write(&path, bad).unwrap();
        assert_eq!(open_note(dir.path()).newest, None, "byte {at}");
    }
    for bad in [&good[..LEN - 1], &[good.clone(), vec![0]].concat()] {
        fs::write(&path, bad).unwrap();
        assert_eq!(open_note(dir.path()).newest, None);
    }
    fs::write(&path, &good).unwrap();
    assert_eq!(open_note(dir.path()).newest, Some(save(7)));
}

#[test]
fn a_store_works_without_a_note() {
    let dir = TestDir::new("note-unusable");
    fs::create_dir(dir.path().join("store")).unwrap();
    fs::write(dir.path().join("stores"), b"not a directory").unwrap();
    let note = open_note(dir.path());
    note.write(&save(1));
    note.sync();
    assert_eq!(note.newest, None);
}

/// The whole reason for the note.
#[test]
fn missing_newest_saves_are_noticed() {
    let mut store = TestStore::new("note-rollback");
    store.add_file("a", b"first");
    let second = store.replace(2, b"second");
    let third = store.replace(2, b"third");
    let head = store.save();

    // The third save holds the data, so its loss is noticed without the note.
    let away = |save: &SaveId| store.root().join(save.file_name());
    let hidden: Vec<_> = [third, head]
        .iter()
        .map(|save| (store.save_path(save), away(save)))
        .collect();
    fs::rename(&hidden[1].0, &hidden[1].1).unwrap();
    for _ in 0..2 {
        let error = store.mount().unwrap_err().to_string();
        assert!(error.contains(&head.to_string()), "{error}");
        assert!(error.contains("--accept-older-state"), "{error}");
    }
    fs::rename(&hidden[0].0, &hidden[0].1).unwrap();
    store.mount().unwrap_err();

    // With everything back, nothing has to be accepted.
    for (path, away) in &hidden {
        fs::rename(away, path).unwrap();
    }
    store.mount().unwrap();
    assert_eq!(store.read(2).unwrap(), b"third");

    for (path, away) in &hidden {
        fs::rename(path, away).unwrap();
    }
    store.mount_with(true).unwrap();
    assert_eq!(store.head(), second);
    assert_eq!(store.read(2).unwrap(), b"second");
    // The older state is now what this computer knows.
    store.mount().unwrap();
    let other_third = store.replace(2, b"another third");
    assert_eq!(other_third.number, third.number);
    store.mount().unwrap();

    // The lost saves do not fit any more.
    fs::rename(&hidden[0].1, &hidden[0].0).unwrap();
    let error = store.mount_with(true).unwrap_err().to_string();
    assert!(error.contains("Two computers"), "{error}");
}

/// A sync program may deliver the key file first. The computer must not take
/// the store for a new one then.
#[test]
fn only_the_computer_that_created_a_store_may_make_its_first_save() {
    let mut store = TestStore::new("note-first-save");
    store.mount().unwrap();
    assert!(store.state.is_none());

    let elsewhere = TestDir::new("note-first-save-elsewhere");
    fs::create_dir(elsewhere.path().join("store")).unwrap();
    let base = store.base();
    let open = |accept| {
        let note = open_note(elsewhere.path());
        Store::open_checked(&base, &test_key(), &note, accept)
    };
    for accept in [false, true] {
        let error = open(accept).unwrap_err().to_string();
        assert!(error.contains("a key file but no saves"), "{error}");
    }
    let save = store.save();
    let (_, state) = open(false).unwrap();
    assert_eq!(state.unwrap().saved.save, save);
}

#[test]
fn a_store_without_any_save_left_is_refused_always() {
    let mut store = TestStore::new("note-empty");
    let save = store.save();
    fs::remove_file(store.save_path(&save)).unwrap();
    for accept in [false, true] {
        let error = store.mount_with(accept).unwrap_err().to_string();
        assert!(error.contains("no saves any more"), "{error}");
    }
}
