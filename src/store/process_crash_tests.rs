// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! Kills a real process with `SIGKILL` after every write, sync, rename and
//! removal of each operation that changes a store. Another process then opens
//! the store and finds the complete old or the complete new state.
//!
//! This shows what a process death does. It does not simulate power loss or a
//! disk that reorders writes. `ZDRIVE_CRASH_TEST_ROOT` selects a directory on the
//! file system to test, otherwise the temporary directory is used.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use super::compact::{Plan, compact};
use super::install::Incoming;
use super::saves::SaveId;
use super::testing::{
    TEST_PASSPHRASE, TestStore, copy_tree, files, names, open_note, pattern, test_key,
    write_key_file,
};
use super::{CHUNK_SIZE, Note, SAVES_DIR, STORE_DIR, State, Store};
use crate::fault::{DurabilityCheckpoint, DurabilityEvent, FaultInjectionGuard};
use crate::fs::ZeroTrustFs;
use crate::remote::TestDir;

const ROOT: &str = "ZDRIVE_CRASH_TEST_ROOT";
const CHILD: &str = "ZDRIVE_CRASH_TEST_CHILD";

#[derive(Clone, Copy, Debug)]
enum Operation {
    /// Sets up a new store.
    Create,
    /// Mounts, writes and syncs a file.
    Save,
    /// Adds what a pull downloaded.
    Download,
    /// Mounts after a crash and finishes what was left.
    Recover,
    Compact,
}

const OPERATIONS: [Operation; 5] = [
    Operation::Create,
    Operation::Save,
    Operation::Download,
    Operation::Recover,
    Operation::Compact,
];

type Files = BTreeMap<String, Vec<u8>>;

fn open(dir: &Path) -> (Store, Option<State>, Note) {
    let note = open_note(dir);
    let (store, state) = Store::open_checked(&dir.join("store"), &test_key(), &note, false)
        .unwrap_or_else(|error| panic!("{}: {error}", dir.display()));
    (store, state, note)
}

fn read(dir: &Path) -> Files {
    let (store, state, _) = open(dir);
    files(&store, &state.unwrap().index)
}

fn mount(dir: &Path) -> ZeroTrustFs {
    let mut fs = ZeroTrustFs::open(TEST_PASSPHRASE, dir.join("store"), dir, false);
    fs.stop_debounce_thread_for_test();
    fs
}

impl Operation {
    /// Leaves in `dir` what the operation starts with.
    fn prepare(self, templates: &Path, dir: &Path) {
        fs::create_dir(dir).unwrap();
        if matches!(self, Self::Create) {
            return;
        }
        copy_tree(&templates.join("store"), &dir.join("store"));
        copy_tree(&templates.join("newer"), &dir.join("newer"));
        // This computer knows the state that must not get lost.
        open(dir);
        if matches!(self, Self::Recover) {
            let renamed = DurabilityCheckpoint::new(DurabilityEvent::Rename, "download");
            let _fault = FaultInjectionGuard::fail_at_matching(renamed, 1);
            let (store, _, _) = open(dir);
            download(&store, &dir.join("newer")).unwrap_err();
            let unfinished = format!("{}.partial", SaveId::new(99).file_name());
            fs::write(
                dir.join("store")
                    .join(STORE_DIR)
                    .join(SAVES_DIR)
                    .join(unfinished),
                b"part",
            )
            .unwrap();
        }
    }

    /// Runs the operation once, or again after a crash.
    fn run(self, dir: &Path) {
        match self {
            Self::Create => drop(mount(dir)),
            Self::Save => {
                let fs = mount(dir);
                fs.open_inode(2).unwrap();
                fs.write_inode_content(2, 10, b"first chunk").unwrap();
                fs.write_inode_content(2, CHUNK_SIZE as u64, b"second chunk")
                    .unwrap();
                fs.fsync_inode(2).unwrap();
                fs.release_inode(2).unwrap();
            }
            Self::Download => {
                let (store, state, _) = open(dir);
                let newest = names(&dir.join("newer")).pop();
                if Some(state.unwrap().saved.save.file_name()) != newest {
                    download(&store, &dir.join("newer")).unwrap();
                }
            }
            Self::Recover => drop(open(dir)),
            Self::Compact => {
                let (store, state, note) = open(dir);
                let state = state.unwrap();
                let plan = Plan::new(&store, &state).unwrap();
                compact(&store, state, &plan, &note).unwrap();
            }
        }
    }

    /// Runs the operation in a new process that dies at checkpoint `step`.
    fn kill(self, dir: &Path, step: usize) -> String {
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "store::process_crash_tests::crash_child"])
            .args(["--nocapture", "--test-threads=1"])
            .env(CHILD, format!("{self:?} {step} {}", dir.display()))
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        assert_eq!(
            output.status.signal(),
            Some(libc::SIGKILL),
            "{self:?} at step {step}: {stderr}"
        );
        stderr
    }
}

fn download(store: &Store, newer: &Path) -> std::io::Result<State> {
    let incoming = Incoming::start(store)?;
    let saves: Vec<_> = names(newer)
        .iter()
        .map(|name| SaveId::parse(name).unwrap())
        .collect();
    for save in &saves {
        if !incoming.saves()?.contains(save)? {
            let bytes = fs::read(newer.join(save.file_name()))?;
            let mut read = |start: u64, page: &mut [u8]| {
                page.copy_from_slice(&bytes[start as usize..][..page.len()]);
                Ok(())
            };
            assert!(incoming.add(save, bytes.len() as u64, &mut read)?);
        }
    }
    incoming.publish(saves.last().unwrap())
}

/// `store` has something to compact, and `newer` holds later saves of it.
fn write_templates(templates: &Path) {
    let mut store = TestStore::new("process-crash");
    write_key_file(&store.base(), &test_key());
    store.add_file("file", &pattern(CHUNK_SIZE + 5_000, 1));
    let other = store.add_file("other", &pattern(200_000, 2));
    store
        .save_chunks(2, &[(0, &pattern(CHUNK_SIZE, 3))])
        .unwrap();
    store.replace(other, b"small");
    fs::create_dir(templates).unwrap();
    copy_tree(&store.base(), &templates.join("store"));

    let old = store.save_files();
    store.replace(other, &pattern(150_000, 4));
    store.add_file("new", &pattern(70_000, 5));
    fs::create_dir(templates.join("newer")).unwrap();
    for name in store.save_files() {
        if !old.contains(&name) {
            let save = SaveId::parse(&name).unwrap();
            fs::copy(store.save_path(&save), templates.join("newer").join(name)).unwrap();
        }
    }
}

/// The half that dies. Without [`CHILD`] it is an empty test.
#[test]
fn crash_child() {
    let Ok(spec) = std::env::var(CHILD) else {
        return;
    };
    let mut fields = spec.splitn(3, ' ');
    let mut field = || fields.next().unwrap();
    let name = field();
    let step = field().parse().unwrap();
    let dir = PathBuf::from(field());
    let operation = OPERATIONS
        .into_iter()
        .find(|operation| format!("{operation:?}") == name)
        .unwrap();
    let _armed = FaultInjectionGuard::kill_at(step);
    operation.run(&dir);
    eprintln!("{operation:?} ended before step {step}");
    std::process::exit(3);
}

#[test]
fn a_killed_process_leaves_the_old_or_the_new_state() {
    let temporary = TestDir::new("process-crash");
    let root = std::env::var_os(ROOT).map_or_else(
        || temporary.path().join("runs"),
        |root| Path::new(&root).join(format!("zdrive-crash-test-{}", std::process::id())),
    );
    fs::create_dir(&root).unwrap();
    let templates = root.join("templates");
    write_templates(&templates);
    for operation in OPERATIONS {
        test_operation(operation, &root, &templates);
    }
    fs::remove_dir_all(root).unwrap();
}

fn test_operation(operation: Operation, root: &Path, templates: &Path) {
    let creates = matches!(operation, Operation::Create);
    let look = |dir: &Path| if creates { Files::new() } else { read(dir) };
    let key_file = |dir: &Path| fs::read(dir.join("store/_kdf.json")).ok();

    let dir = root.join(format!("{operation:?}"));
    operation.prepare(templates, &dir);
    let old = look(&dir);
    fs::remove_dir_all(&dir).unwrap();
    operation.prepare(templates, &dir);
    let recorder = FaultInjectionGuard::record();
    operation.run(&dir);
    let steps = recorder.checkpoints();
    drop(recorder);
    let new = look(&dir);
    assert!(steps.len() >= 3, "{operation:?}: {steps:?}");

    let mut found = [false; 2];
    for (step, expected) in (1..).zip(&steps) {
        let dir = root.join(format!("{operation:?}-{step}"));
        operation.prepare(templates, &dir);
        let killed = operation.kill(&dir, step);
        let place = format!("\t{step}\t{:?}\t{}\n", expected.event, expected.context);
        assert!(killed.contains(&place), "{operation:?}{place}{killed}");

        let key = key_file(&dir);
        let files = look(&dir);
        assert!(files == old || files == new, "{operation:?}{place}");
        found[usize::from(files == new)] = true;
        operation.run(&dir);
        assert!(look(&dir) == new, "{operation:?}{place}");
        assert!(
            key.is_none() || key == key_file(&dir),
            "{operation:?}{place}"
        );
        let left = names(&dir.join("store").join(STORE_DIR));
        let known = ["quarantine", SAVES_DIR];
        assert!(
            left.iter().all(|name| known.contains(&name.as_str())),
            "{left:?}"
        );
        let saves = names(&dir.join("store").join(STORE_DIR).join(SAVES_DIR));
        assert!(
            saves.iter().all(|name| SaveId::parse(name).is_some()),
            "{saves:?}"
        );
        fs::remove_dir_all(dir).unwrap();
    }
    assert!(
        old == new || found == [true, true],
        "{operation:?}: {found:?}"
    );
    println!("{operation:?}: killed at {} steps", steps.len());
}
