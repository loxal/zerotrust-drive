// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

use std::fs;
use std::os::unix::fs::FileExt as _;

use super::super::testing::TestStore;
use super::*;
use crate::fault::{DurabilityCheckpoint, FaultInjectionGuard, is_injected_crash};

/// A store and a newer copy of it.
struct Pair {
    old: TestStore,
    new: TestStore,
}

impl Pair {
    fn new(label: &str) -> Self {
        let mut old = TestStore::new(label);
        old.add_file("a", b"old a");
        old.add_file("b", &[1; 5000]);
        let mut new = TestStore::new(label);
        for name in old.save_files() {
            let file = super::super::SAVES_DIR.to_owned() + "/" + &name;
            fs::copy(old.root().join(&file), new.root().join(&file)).unwrap();
        }
        new.mount().unwrap();
        new.replace(2, b"new a");
        new.add_file("c", &[2; 70_000]);
        new.save();
        Self { old, new }
    }

    fn added(&self) -> Vec<SaveId> {
        let saves = self.new.save_files();
        let old = self.old.save_files();
        saves
            .iter()
            .filter(|name| !old.contains(name))
            .map(|name| SaveId::parse(name).unwrap())
            .collect()
    }

    fn download(&self, saves: &[SaveId]) -> io::Result<State> {
        let incoming = Incoming::start(&self.old.store)?;
        for save in saves {
            if !incoming.saves()?.contains(save)? {
                assert!(self.receive(&incoming, save)?);
            }
        }
        incoming.publish(&self.new.head())
    }

    fn receive(&self, incoming: &Incoming, save: &SaveId) -> io::Result<bool> {
        let file = fs::File::open(self.new.save_path(save))?;
        let len = file.metadata()?.len();
        incoming.add(save, len, &mut |start, bytes| {
            file.read_exact_at(bytes, start)
        })
    }

    /// The files of the unfinished download.
    fn received(&self) -> Vec<String> {
        super::super::testing::names(&self.old.root().join(PARTIAL_DIR))
    }

    fn assert_clean(&self) {
        let names = super::super::testing::names(&self.old.root());
        assert_eq!(names, [super::super::SAVES_DIR]);
    }
}

#[test]
fn a_download_moves_the_store_forward() {
    let mut pair = Pair::new("install");
    let state = pair.download(&pair.added()).unwrap();
    assert_eq!(state.saved.save, pair.new.head());
    pair.assert_clean();
    pair.old.mount().unwrap();
    assert_eq!(pair.old.files(), pair.new.files());
    assert_eq!(pair.old.save_files(), pair.new.save_files());
    // Both go on from there.
    pair.old.replace(2, b"even newer");
    pair.old.mount().unwrap();
}

#[test]
fn a_download_interrupted_anywhere_is_all_or_nothing() {
    let steps = {
        let pair = Pair::new("install-steps");
        let recorder = FaultInjectionGuard::record();
        pair.download(&pair.added()).unwrap();
        recorder.checkpoints().len()
    };
    assert!(steps >= 5, "{steps}");
    let mut finished = Vec::new();
    for step in 1..=steps {
        let mut pair = Pair::new("install-crash");
        let before = pair.old.files();
        {
            let _fault = FaultInjectionGuard::fail_at(step);
            let error = pair.download(&pair.added()).unwrap_err();
            assert!(is_injected_crash(&error), "{error}");
        }
        // Commands that only read must not take a mixture for the store.
        let read = pair.old.store.load();
        // The mount after that can be interrupted as well.
        for again in 1..=steps {
            let _fault = FaultInjectionGuard::fail_at(again);
            if pair.old.mount().is_ok() {
                break;
            }
        }
        pair.old.mount().unwrap();
        pair.assert_clean();
        let done = pair.old.files() == pair.new.files();
        assert!(done || pair.old.files() == before, "step {step}");
        if let Ok(state) = read {
            assert!(!done || state.unwrap().saved.save == pair.new.head());
        }
        finished.push(done);
    }
    assert!(finished.contains(&true));
}

#[test]
fn a_download_that_does_not_fit_changes_nothing() {
    let mut pair = Pair::new("install-refused");
    let before = pair.old.save_files();
    let added = pair.added();
    let (head, others) = added.split_last().unwrap();

    // The newest save is not there.
    let error = pair.download(others).unwrap_err().to_string();
    assert!(error.contains("does not end with"), "{error}");
    // Data that the newest save needs is not there.
    pair.old.mount().unwrap();
    let error = pair.download(&[*head]).unwrap_err().to_string();
    assert!(error.contains("missing"), "{error}");
    // This computer has saved something else in the meantime.
    pair.old.mount().unwrap();
    assert_eq!(pair.old.save_files(), before);
    pair.old.replace(2, b"local change");
    let after = pair.old.save_files();
    pair.download(&added).unwrap_err();
    pair.old.mount().unwrap();
    pair.assert_clean();
    assert_eq!(pair.old.read(2).unwrap(), b"local change");
    assert_eq!(pair.old.save_files(), after);
}

#[test]
fn a_repeated_download_keeps_what_is_intact() {
    let mut pair = Pair::new("install-resume");
    let added = pair.added();
    let [first, second, ..] = added[..] else {
        panic!("{added:?}")
    };
    {
        let _fault = FaultInjectionGuard::fail_at_matching(
            DurabilityCheckpoint::new(DurabilityEvent::FileSync, "received save"),
            2,
        );
        pair.download(&added).unwrap_err();
    }
    let partial = second.file_name() + PARTIAL_SUFFIX;
    assert_eq!(pair.received(), [first.file_name(), partial]);

    let incoming = Incoming::start(&pair.old.store).unwrap();
    assert_eq!(pair.received(), [first.file_name()]);
    assert!(incoming.saves().unwrap().contains(&first).unwrap());

    // A file that was damaged in the meantime is downloaded again.
    let path = pair.old.root().join(PARTIAL_DIR).join(first.file_name());
    let mut bytes = fs::read(&path).unwrap();
    bytes[0] ^= 1;
    fs::write(&path, &bytes).unwrap();
    let incoming = Incoming::start(&pair.old.store).unwrap();
    assert!(!incoming.saves().unwrap().contains(&first).unwrap());
    assert!(pair.received().is_empty());

    // So is one that is already in the store.
    let known = pair.old.head();
    fs::copy(
        pair.old.save_path(&known),
        pair.old.root().join(PARTIAL_DIR).join(known.file_name()),
    )
    .unwrap();
    pair.download(&added).unwrap();
    pair.old.mount().unwrap();
    pair.assert_clean();
    assert_eq!(pair.old.files(), pair.new.files());
}

#[test]
fn damaged_saves_are_not_received() {
    let pair = Pair::new("install-damaged");
    let save = pair.new.head();
    let intact = fs::read(pair.new.save_path(&save)).unwrap();
    let incoming = Incoming::start(&pair.old.store).unwrap();
    let add = |bytes: &[u8]| {
        incoming.add(&save, bytes.len() as u64, &mut |start, page| {
            page.copy_from_slice(&bytes[start as usize..][..page.len()]);
            Ok(())
        })
    };
    let mut flipped = intact.clone();
    *flipped.last_mut().unwrap() ^= 1;
    for bytes in [&flipped, &intact[1..], &intact[..intact.len() - 1], &[]] {
        assert!(!add(bytes).unwrap());
        assert!(pair.received().is_empty());
    }
    assert!(add(&intact).unwrap());
    assert_eq!(pair.received(), [save.file_name()]);
}

#[test]
fn saves_that_are_no_longer_needed_do_not_stay() {
    let pair = Pair::new("install-unneeded");
    let added = pair.added();
    let incoming = Incoming::start(&pair.old.store).unwrap();
    for save in &added {
        assert!(pair.receive(&incoming, save).unwrap());
    }
    let state = pair.old.store.load().unwrap().unwrap();
    incoming.keep_only(&state.usage).unwrap();
    assert!(pair.received().is_empty());
}

#[test]
fn unknown_files_in_a_download_stop_the_mount_and_stay() {
    let mut pair = Pair::new("install-foreign");
    let partial = pair.old.root().join(PARTIAL_DIR);
    fs::create_dir(&partial).unwrap();
    fs::write(partial.join("notes.txt"), b"mine").unwrap();
    pair.old.mount().unwrap_err();
    assert_eq!(fs::read(partial.join("notes.txt")).unwrap(), b"mine");
    fs::remove_file(partial.join("notes.txt")).unwrap();
    fs::write(partial.join(".DS_Store"), b"").unwrap();
    pair.old.mount().unwrap();
    pair.assert_clean();
}
