// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

use std::fs;

use super::super::CHUNK_SIZE;
use super::super::index::{InodeEntry, InodeKind};
use super::super::testing::{TestStore, file_entry, pattern, test_key, write_key_file};
use super::*;
use crate::crypto::StoreKey;
use crate::sealed::SEALED_PAGE_LEN;

fn check_of(store: &TestStore) -> DataCheck {
    let state_dir = store.base().parent().unwrap().to_path_buf();
    DataCheck::open(&state_dir, &test_key().store_id, &store.base()).unwrap()
}

/// Runs a complete check and returns what it found.
fn check(store: &TestStore) -> (DataCheck, Affected) {
    let mut check = check_of(store);
    let used = store.state().usage.saves();
    let saves = store.store.saves();
    assert!(check.run(saves, &used, || 1000, &mut |_| true).unwrap());
    let affected = affected(saves, store.state(), check.damaged()).unwrap();
    (check, affected)
}

fn damage(store: &TestStore, save: &SaveId, page: usize) {
    let path = store.save_path(save);
    let mut bytes = fs::read(&path).unwrap();
    bytes[page * SEALED_PAGE_LEN + 3] ^= 1;
    fs::write(path, bytes).unwrap();
}

fn files(affected: &Affected) -> Vec<&str> {
    affected.files.iter().map(String::as_str).collect()
}

#[test]
fn damage_is_reported_with_the_files_that_need_it() {
    let mut store = TestStore::new("check-affected");
    let folder = store.index.create(InodeEntry {
        kind: InodeKind::Directory,
        ..file_entry("folder", &Default::default(), 0)
    });
    store.save();
    let large = store.add_file("large", &pattern(CHUNK_SIZE + 5, 1));
    store.index.rename(large, folder, "large");
    let first = store.head();
    store.add_file("other", &pattern(2 * PAGE_LEN, 2));
    let second = store.head();
    // Changes the last chunk only, so the first one stays in its old file.
    store.save_chunks(large, &[(1, b"12345")]).unwrap();

    let (record, affected) = check(&store);
    assert_eq!(
        (record.damaged(), &affected),
        (&[][..], &Affected::default())
    );
    assert_eq!(record.health().checked_at, Some(1000));

    damage(&store, &first, 7);
    let (record, affected) = check(&store);
    assert_eq!(files(&affected), ["folder/large"]);
    assert!(!affected.index);
    assert_eq!(record.damaged().len(), 1);
    assert_eq!(record.damaged()[0].pages, [7]);

    damage(&store, &second, 0);
    let (record, affected) = check(&store);
    assert_eq!(files(&affected), ["folder/large", "other"]);
    assert_eq!(record.damaged().len(), 2);

    // The record of the current state is on the last page.
    let head = store.head();
    damage(&store, &head, 0);
    let (_, affected) = check(&store);
    assert!(affected.index);
}

#[test]
fn missing_and_shortened_files_are_damage_too() {
    let mut store = TestStore::new("check-missing");
    store.add_file("a", &pattern(3 * PAGE_LEN, 1));
    let a = store.head();
    store.add_file("b", &pattern(3 * PAGE_LEN, 2));
    let b = store.head();
    store.save();
    fs::remove_file(store.save_path(&a)).unwrap();
    let bytes = fs::read(store.save_path(&b)).unwrap();
    fs::write(store.save_path(&b), &bytes[..SEALED_PAGE_LEN]).unwrap();
    let (record, affected) = check(&store);
    assert_eq!(files(&affected), ["a", "b"]);
    assert!(affected.index);
    assert!(record.damaged()[0].problem.contains("missing"));
    assert_eq!(record.damaged()[1].pages, [0]);
    assert!(store.mount().is_err());
}

#[test]
fn damaged_file_tree_node_marks_drive_unmountable() {
    let mut store = TestStore::new("check-tree-node");
    let big = store.add_file("big", &pattern(CHUNK_SIZE + 100, 1));
    let big_save = store.head();
    // Move the live index page and head record to a newer save so `big_save`
    // only holds `big`'s chunks and its level-1 TreeNode.
    store.add_file("other", b"small");
    let (levels, tree_ref) = store.index.get(big).unwrap().content.object().unwrap();
    assert_eq!(levels, 1);
    assert_eq!(tree_ref.save, big_save);
    let tree_page = (tree_ref.offset as usize) / PAGE_LEN;

    damage(&store, &tree_ref.save, tree_page);

    // Warm cache: `read_tree` still returns the cached node, so `visit_levels`
    // must classify the damaged level-1 node as unmountable.
    let (_, warm_affected) = check(&store);
    assert!(warm_affected.index);
    assert_eq!(files(&warm_affected), ["big"]);

    // Cold cache: `read_tree` fails decrypting the TreeNode directly.
    store.store.saves().drop_caches();
    let (_, cold_affected) = check(&store);
    assert!(cold_affected.index);
    assert_eq!(files(&cold_affected), ["big"]);

    assert!(store.mount().is_err());
}

/// A saved name of a file outside the store would betray it.
#[test]
fn the_record_does_not_name_files() {
    let mut store = TestStore::new("check-private");
    store.add_file("secret-name", &pattern(PAGE_LEN, 1));
    let save = store.head();
    damage(&store, &save, 0);
    let (record, affected) = check(&store);
    assert_eq!(files(&affected), ["secret-name"]);
    let bytes = fs::read_to_string(&record.path).unwrap();
    assert!(bytes.contains(&save.file_name()) && !bytes.contains("secret"));
}

#[test]
fn an_interrupted_check_goes_on_where_it_stopped() {
    let mut store = TestStore::new("check-resume");
    for n in 0..5 {
        store.add_file(&n.to_string(), &pattern(PAGE_LEN, n));
    }
    let used = store.state().usage.saves();
    let saves = store.store.saves();
    let mut seen = 0;
    let mut stop_after = |calls: usize| {
        let mut check = check_of(&store);
        assert!(check.is_due(0));
        let mut calls = calls;
        check
            .run(saves, &used, || 77, &mut |bytes| {
                if bytes != FILE_COST {
                    seen += 1;
                }
                calls = calls.saturating_sub(1);
                calls > 0
            })
            .unwrap()
    };
    // Two calls belong to each file: its only batch, and the file itself.
    assert!(!stop_after(4));
    assert!(!stop_after(2));
    assert!(stop_after(100));
    assert_eq!(seen, 5, "no file is read twice");

    // Stopping inside a file means that it is read again.
    let mut check = check_of(&store);
    assert!(!check.is_due(77 + REPEAT_AFTER - 1) && check.is_due(77 + REPEAT_AFTER));
    assert!(!check.run(saves, &used, || 0, &mut |_| false).unwrap());
    assert_eq!(check.record.next, Some(used[0].number));
    assert_eq!(check_of(&store).record, check.record);
    check.start_over();
    assert!(!check.is_due(77));
}

#[test]
fn repaired_and_unused_files_are_forgotten() {
    let mut store = TestStore::new("check-forget");
    let a = store.add_file("a", &pattern(PAGE_LEN, 1));
    let first = store.head();
    store.add_file("b", &pattern(PAGE_LEN, 2));
    let second = store.head();
    let good = fs::read(store.save_path(&second)).unwrap();
    damage(&store, &first, 0);
    damage(&store, &second, 0);
    let (record, _) = check(&store);
    assert_eq!(record.damaged().len(), 2);

    fs::write(store.save_path(&second), good).unwrap();
    store.replace(a, b"new");
    assert!(store.state().usage.get(&first).is_none());
    let (record, affected) = check(&store);
    assert_eq!(
        (record.damaged(), affected),
        (&[] as &[DamagedSave], Affected::default())
    );
}

#[test]
fn doctor_and_status_learn_what_the_last_check_found() {
    let mut store = TestStore::new("check-known");
    let state_dir = store.base().parent().unwrap().to_path_buf();
    write_key_file(&store.base(), &test_key());
    store.add_file("a", &pattern(PAGE_LEN, 1));
    assert_eq!(known(&state_dir), []);
    let mut interrupted = check_of(&store);
    let used = store.state().usage.saves();
    let pause = &mut |_| false;
    assert!(
        !interrupted
            .run(store.store.saves(), &used, || 0, pause)
            .unwrap()
    );
    let summary = known(&state_dir)[0].summary();
    assert_eq!(summary, "no known damage, not checked completely yet");

    damage(&store, &store.head(), 0);
    let (check, _) = check(&store);
    let found = known(&state_dir);
    assert_eq!(found, [check.health()]);
    let summary = found[0].summary();
    let expected = "1 damaged encrypted file(s), last checked completely on 1970-01-01";
    assert!(summary.starts_with(expected), "{summary}");
    let problem = found[0].problem().unwrap();
    let base = store.base().canonicalize().unwrap();
    let command = format!("zdrive verify --encrypted-dir {}", base.display());
    assert!(problem.ends_with(&command), "{problem}");

    // Another store took its place, or none.
    let remove = || fs::remove_file(store.base().join("_kdf.json")).unwrap();
    remove();
    let other = StoreKey {
        store_id: [9; 16],
        ..test_key()
    };
    write_key_file(&store.base(), &other);
    assert_eq!(known(&state_dir), []);
    remove();
    assert_eq!(known(&state_dir), []);
}
