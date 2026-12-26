// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

use super::*;
use crate::crypto::{KeyFile, StoreKey, save_key_file};
use crate::fault::{DurabilityCheckpoint, DurabilityEvent, FaultInjectionGuard};
use crate::remote::TestDir;
use crate::remote::cli::unlock_remote;
use crate::remote::fake::{FakeDrive, Fault, Op, REFRESH_TOKEN, ROOT_ID};
use crate::remote::gdrive::{FOLDER_MIME, GoogleDrive};
use crate::remote::oauth::{Endpoints, RefreshTokenSource, test_client};
use crate::store;
use crate::store::content::{ChunkUpdate, FileContent, write_chunks};
use crate::store::index::FileIndex;
use crate::store::testing::{cheap_kdf, empty_index, file_entry, files, load_to_save, names};

pub(crate) const PASSPHRASE: &str = "sync-test-passphrase";
pub(crate) const CANARY: &[u8] = b"PLAINTEXT-CANARY-7f3a";

pub(crate) fn quiet(_: &str) {}

/// Distinct, incompressible-looking content with a plaintext canary.
pub(crate) fn content(seed: u8, len: usize) -> Vec<u8> {
    let mut bytes = CANARY.to_vec();
    let mut state = u32::from(seed).wrapping_mul(2_654_435_761).wrapping_add(1);
    while bytes.len() < len {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        bytes.push(state as u8);
    }
    bytes.truncate(len.max(CANARY.len()));
    bytes
}

pub(crate) struct Env {
    pub(crate) fake: FakeDrive,
    pub(crate) drive: GoogleDrive,
    pub(crate) folder: String,
}

impl Env {
    pub(crate) fn new() -> Self {
        let fake = FakeDrive::start();
        let drive = fake.client();
        Self::with(fake, drive)
    }

    /// Packs above 256 KiB travel through resumable sessions.
    pub(crate) fn resumable() -> Self {
        let fake = FakeDrive::start();
        let drive = fake.client().with_upload_sizes(256 << 10, 256 << 10);
        Self::with(fake, drive)
    }

    fn with(fake: FakeDrive, drive: GoogleDrive) -> Self {
        let folder = fake.insert(ROOT_ID, "zdrive-test", Some(FOLDER_MIME), b"");
        Self {
            fake,
            drive,
            folder,
        }
    }

    pub(crate) fn remote(&self) -> Remote<'_> {
        Remote {
            provider: &self.drive,
            folder_id: &self.folder,
            log: &quiet,
        }
    }

    pub(crate) fn named(&self, suffix: &str) -> Vec<crate::remote::fake::FakeFile> {
        self.fake
            .files()
            .into_iter()
            .filter(|file| file.name.ends_with(suffix))
            .collect()
    }

    fn drain_faults(&self) {
        while self.fake.pending_faults() > 0 {
            self.drive.list(&self.folder, false).unwrap();
        }
    }

    pub(crate) fn push(&self, store: &Store) -> Result<PushReport, RemoteError> {
        push(
            &self.remote(),
            &store.local(),
            &mut store.state(&self.folder),
        )
    }

    fn pull(&self, store: &mut Store) -> Result<PullReport, RemoteError> {
        let report = pull(
            &self.remote(),
            &store.local(),
            &mut store.state(&self.folder),
        );
        store.reload();
        report
    }

    fn status(&self, store: &Store) -> StatusReport {
        status(
            &self.remote(),
            &store.local(),
            &mut store.state(&self.folder),
        )
        .unwrap()
    }

    fn verify(&self, store: &Store, full: bool) -> VerifyReport {
        verify(
            &self.remote(),
            &store.local(),
            &store.state(&self.folder),
            full,
        )
        .unwrap()
    }

    /// Fills `dir/store` from the remote, as a first pull does.
    fn first_pull(
        &self,
        dir: &TestDir,
        passphrase: &str,
    ) -> Result<(PullReport, StoreKey), RemoteError> {
        let base = dir.path().join("store");
        std::fs::create_dir_all(&base).unwrap();
        let found = remote_key(&self.remote()).unwrap();
        let key = unlock_remote(&found.bytes, passphrase)?;
        let mut state = RemoteState::open(&dir.path().join("state"), &self.folder).unwrap();
        let report = bootstrap(&self.remote(), &base, "replica", &key, &found, &mut state)?;
        assert_eq!(report.outcome, PullOutcome::Bootstrapped);
        Ok((report, key))
    }

    fn bootstrap_into(
        &self,
        dir: TestDir,
        passphrase: &str,
    ) -> Result<Store, (TestDir, RemoteError)> {
        match self.first_pull(&dir, passphrase) {
            Ok((_, key)) => Ok(Store::open(dir, &key)),
            Err(error) => Err((dir, error)),
        }
    }

    pub(crate) fn clone_store(&self, label: &str) -> Store {
        self.bootstrap_into(TestDir::new(label), PASSPHRASE)
            .map_err(|(_, error)| error)
            .unwrap()
    }
}

pub(crate) struct Store {
    pub(crate) dir: TestDir,
    pub(crate) base: PathBuf,
    pub(crate) key: StoreKey,
    pub(crate) kdf_bytes: Vec<u8>,
    pub(crate) store: store::Store,
    pub(crate) head: SaveId,
    saved: Saved,
    index: FileIndex,
    contents: BTreeMap<String, Vec<u8>>,
}

/// Saves `files`, each with these bytes as its whole content.
fn save_files(
    store: &store::Store,
    saved: &mut Option<Saved>,
    index: &mut FileIndex,
    files: &[(&str, Vec<u8>)],
) {
    let mut writer = store.begin(saved.as_ref()).unwrap();
    let mut contents = BTreeMap::new();
    for (name, bytes) in files {
        let len = bytes.len() as u64;
        let inode = index
            .child(1, name)
            .unwrap_or_else(|| index.create(file_entry(name, &FileContent::Zeros, 0)));
        index.get_mut(inode).unwrap().size = len;
        let updates = (0..)
            .zip(bytes.chunks(store::CHUNK_SIZE))
            .map(|(chunk, bytes)| ChunkUpdate { chunk, bytes });
        let content =
            write_chunks(&mut writer, &FileContent::Zeros, 0, len, None, updates).unwrap();
        contents.insert(inode, content);
    }
    store.commit(writer, saved, index, &contents).unwrap();
    index.committed(contents);
}

impl Store {
    pub(crate) fn create(label: &str, files: &[(&str, Vec<u8>)]) -> Self {
        Self::create_in(TestDir::new(label), files)
    }

    /// Creates the store in `dir/store`; `dir` must exist.
    pub(crate) fn create_in(dir: TestDir, files: &[(&str, Vec<u8>)]) -> Self {
        let base = dir.path().join("store");
        std::fs::create_dir_all(&base).unwrap();
        let key = StoreKey::random();
        let key_file = KeyFile::lock(PASSPHRASE, &key, cheap_kdf()).unwrap();
        save_key_file(&base, &key_file).unwrap();
        store::Store::create_directories(&base).unwrap();
        let store = store::Store::open(&base, &key).unwrap();
        save_files(&store, &mut None, &mut empty_index(), files);
        Self::open(dir, &key)
    }

    pub(crate) fn origin(label: &str) -> Self {
        Self::create(
            label,
            &[("a.txt", content(1, 400)), ("big.bin", content(2, 300_000))],
        )
    }

    /// Opens a replica the way the CLI does after a bootstrap.
    pub(crate) fn open(dir: TestDir, key: &StoreKey) -> Self {
        let base = dir.path().join("store");
        let store = store::Store::open(&base, key).unwrap();
        store.finish_download().unwrap();
        let State { saved, index, .. } = load_to_save(&store);
        Self {
            kdf_bytes: std::fs::read(base.join("_kdf.json")).unwrap(),
            dir,
            base,
            key: key.clone(),
            head: saved.save,
            contents: files(&store, &index),
            store,
            saved,
            index,
        }
    }

    /// Re-reads the head and files after a pull.
    pub(crate) fn reload(&mut self) {
        self.store = store::Store::open(&self.base, &self.key).unwrap();
        self.store.finish_download().unwrap();
        let State { saved, index, .. } = load_to_save(&self.store);
        self.contents = files(&self.store, &index);
        self.head = saved.save;
        self.saved = saved;
        self.index = index;
    }

    pub(crate) fn write(&mut self, name: &str, plaintext: Vec<u8>) {
        let mut saved = Some(self.saved.clone());
        let files = [(name, plaintext)];
        save_files(&self.store, &mut saved, &mut self.index, &files);
        self.saved = saved.unwrap();
        self.head = self.saved.save;
        let [(_, plaintext)] = files;
        self.contents.insert(name.to_string(), plaintext);
    }

    /// Runs `zdrive --compact`.
    pub(crate) fn compact(&mut self) {
        let state = load_to_save(&self.store);
        let plan = store::Plan::new(&self.store, &state).unwrap();
        let note = store::Note::open(
            &self.dir.path().join("note"),
            &self.key.store_id,
            &self.base,
        );
        store::compact(&self.store, state, &plan, &note).unwrap();
        self.reload();
    }

    pub(crate) fn contents(&self) -> BTreeMap<String, Vec<u8>> {
        self.contents.clone()
    }

    pub(crate) fn save_path(&self, save: &SaveId) -> PathBuf {
        self.store.saves().dir().path().join(save.file_name())
    }

    /// What a remote names as its newest save if this store published it.
    pub(crate) fn root_record(&self) -> (String, Vec<u8>) {
        let bytes = encode_root(&KeySource::new(&self.key), &self.head);
        let name = root_record_name(self.head.number, &md5_bytes(&bytes));
        (name, bytes.to_vec())
    }

    pub(crate) fn local(&self) -> LocalStore<'_> {
        LocalStore {
            key: &self.key,
            kdf_bytes: &self.kdf_bytes,
            store: &self.store,
            display: "test-store",
        }
    }

    pub(crate) fn state(&self, folder: &str) -> RemoteState {
        RemoteState::open(&self.dir.path().join("state"), folder).unwrap()
    }
}

/// The newest save on the disk, which may be newer than the opened one.
pub(crate) fn newest(store: &Store) -> SaveId {
    *saves(store).last().unwrap()
}

/// The saves that the store has files of.
fn saves(store: &Store) -> Vec<SaveId> {
    store.store.saves().list().unwrap().saves
}

/// Times a first pull of many small files from the fake Drive, the local
/// install path without network latency. Release build, one run per call:
///
/// ```fish
/// set -x ZDRIVE_PULL_BENCH_FILES 2000
/// set -x ZDRIVE_BENCH_OUT ~/pull-bench.jsonl
/// cargo test --release --locked bench_first_pull -- --ignored --nocapture
/// ```
#[test]
#[ignore = "benchmark; run explicitly with --ignored in a release build"]
fn bench_first_pull_of_many_small_files() {
    let count: usize = std::env::var("ZDRIVE_PULL_BENCH_FILES")
        .map_or(2_000, |value| value.parse().expect("a file count"));
    let files: Vec<(String, Vec<u8>)> = (0..count)
        .map(|number| {
            // 4-64 KiB, unique per file, like the W2 workload.
            let len = 4096 + (number * 7_919) % (60 * 1024);
            let mut bytes = content((number % 251) as u8, len);
            bytes[CANARY.len()..CANARY.len() + 8].copy_from_slice(&(number as u64).to_le_bytes());
            (format!("f{number:05}.bin"), bytes)
        })
        .collect();
    let named: Vec<(&str, Vec<u8>)> = files
        .iter()
        .map(|(name, bytes)| (name.as_str(), bytes.clone()))
        .collect();
    let env = Env::new();
    let origin = Store::create("bench-pull-origin", &named);
    env.push(&origin).unwrap();
    let dir = TestDir::new("bench-pull");
    let base = dir.path().join("store");
    std::fs::create_dir_all(&base).unwrap();
    let found = remote_key(&env.remote()).unwrap();
    let mut state = RemoteState::open(&dir.path().join("state"), &env.folder).unwrap();
    let mut load = [0f64; 3];
    // SAFETY: getloadavg writes at most three values into the array.
    unsafe { libc::getloadavg(load.as_mut_ptr(), 3) };
    let started = std::time::Instant::now();
    let report = bootstrap(
        &env.remote(),
        &base,
        "replica",
        &origin.key,
        &found,
        &mut state,
    )
    .unwrap();
    let elapsed = started.elapsed();
    assert_eq!(report.outcome, PullOutcome::Bootstrapped);
    let line = serde_json::json!({
        "version": env!("CARGO_PKG_VERSION"),
        "files": count,
        "saves": report.saves,
        "bytes": report.bytes,
        "elapsed_ms": elapsed.as_secs_f64() * 1000.0,
        "loadavg_1m": load[0],
        "temp_dir": std::env::temp_dir(),
    })
    .to_string();
    eprintln!("{line}");
    if let Ok(out) = std::env::var("ZDRIVE_BENCH_OUT") {
        use std::io::Write as _;
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(out)
            .unwrap();
        writeln!(file, "{line}").unwrap();
    }
}

fn root_records(env: &Env, number: u64) -> usize {
    env.named(".zr")
        .iter()
        .filter(|file| parse_root_record_name(&file.name).is_some_and(|(n, _)| n == number))
        .count()
}

pub(crate) fn only_pack(env: &Env) -> crate::remote::fake::FakeFile {
    let packs = env.named(".zpk");
    assert_eq!(packs.len(), 1, "expected exactly one pack");
    packs.into_iter().next().unwrap()
}

#[test]
fn push_then_bootstrap_round_trips_every_file_as_ciphertext_only() {
    let env = Env::new();
    let origin = Store::origin("round-trip-origin");
    let report = env.push(&origin).unwrap();
    assert_eq!(report.number, origin.head.number);
    assert_eq!(report.previous, None);
    assert_eq!((report.packs, report.up_to_date), (1, false));
    assert_eq!(report.saves, 1, "{report:?}");

    let replica = env.clone_store("round-trip-replica");
    assert_eq!(replica.contents(), origin.contents());
    assert_eq!(replica.head, origin.head);
    assert!(!bootstrap_pending(&replica.base).unwrap());
    for file in env.fake.files() {
        assert!(
            !file
                .content
                .windows(CANARY.len())
                .any(|window| window == CANARY),
            "{} holds plaintext",
            file.name
        );
    }

    assert!(env.push(&origin).unwrap().up_to_date);
    let mut replica = replica;
    assert_eq!(
        env.pull(&mut replica).unwrap().outcome,
        PullOutcome::UpToDate
    );
    assert_eq!(env.status(&replica).relation, Relation::Equal);
    assert_eq!(root_records(&env, origin.head.number), 1);
}

#[test]
fn incremental_push_and_pull_fast_forward_several_saves_both_ways() {
    let env = Env::new();
    let mut origin = Store::origin("incremental-origin");
    env.push(&origin).unwrap();
    let mut replica = env.clone_store("incremental-replica");
    let first = origin.head.number;

    origin.write("b.txt", content(3, 5_000));
    origin.write("a.txt", content(4, 70_000));
    let pushed = env.push(&origin).unwrap();
    assert_eq!(
        (pushed.previous, pushed.saves, pushed.packs),
        (Some(first), 2, 1)
    );

    let pulled = env.pull(&mut replica).unwrap();
    assert_eq!(pulled.outcome, PullOutcome::Advanced);
    assert_eq!(pulled.saves, 2, "only the new saves are fetched");
    assert_eq!(pulled.number, origin.head.number);
    assert_eq!(replica.contents(), origin.contents());

    replica.write("c.txt", content(5, 1));
    env.push(&replica).unwrap();
    let back = env.pull(&mut origin).unwrap();
    assert_eq!((back.outcome, back.saves), (PullOutcome::Advanced, 1));
    assert_eq!(origin.contents(), replica.contents());
    assert_eq!(env.status(&origin).relation, Relation::Equal);
    assert!(env.verify(&origin, true).problems.is_empty());
}

#[test]
fn diverged_histories_are_refused_and_every_record_is_preserved() {
    let env = Env::new();
    let mut origin = Store::origin("diverge-origin");
    env.push(&origin).unwrap();
    let mut replica = env.clone_store("diverge-replica");
    origin.write("a.txt", content(6, 10));
    replica.write("a.txt", content(7, 10));
    env.push(&origin).unwrap();

    assert!(matches!(
        env.pull(&mut replica),
        Err(RemoteError::Diverged(_))
    ));
    assert!(matches!(env.push(&replica), Err(RemoteError::Diverged(_))));
    assert_eq!(env.status(&replica).relation, Relation::Diverged);
    replica.write("b.txt", content(8, 10));
    assert!(matches!(env.push(&replica), Err(RemoteError::Diverged(_))));
    assert_eq!(env.named(".zr").len(), 2);
    assert_eq!(replica.contents()["a.txt"], content(7, 10));
}

#[test]
fn push_requires_a_pull_when_the_remote_is_newer() {
    let env = Env::new();
    let mut origin = Store::origin("newer-origin");
    env.push(&origin).unwrap();
    let mut replica = env.clone_store("newer-replica");
    origin.write("a.txt", content(9, 10));
    env.push(&origin).unwrap();
    assert_eq!(env.status(&replica).relation, Relation::RemoteAhead);
    let refused = env.push(&replica);
    assert!(
        matches!(refused, Err(RemoteError::Conflict(_))),
        "{refused:?}"
    );
    env.pull(&mut replica).unwrap();
    replica.write("b.txt", content(10, 10));
    env.push(&replica).unwrap();

    origin.write("c.txt", content(11, 10));
    let mut ahead = env.clone_store("newer-ahead");
    ahead.write("d.txt", content(12, 10));
    assert_eq!(
        env.pull(&mut ahead).unwrap().outcome,
        PullOutcome::LocalAhead
    );
    assert_eq!(env.status(&ahead).relation, Relation::LocalAhead);
}

#[test]
fn bootstrap_with_the_wrong_passphrase_writes_nothing() {
    let env = Env::new();
    env.push(&Store::origin("wrong-key-origin")).unwrap();
    let (dir, error) = match env.bootstrap_into(TestDir::new("wrong-key"), "not the passphrase") {
        Ok(_) => panic!("a wrong passphrase bootstrapped"),
        Err(failure) => failure,
    };
    assert!(matches!(error, RemoteError::Auth(_)), "{error}");
    assert_eq!(
        std::fs::read_dir(dir.path().join("store")).unwrap().count(),
        0
    );
}

#[test]
fn a_different_store_cannot_push_into_the_folder() {
    let env = Env::new();
    env.push(&Store::origin("foreign-store-origin")).unwrap();
    let other = Store::create("foreign-store-other", &[("x", content(13, 10))]);
    assert!(matches!(env.push(&other), Err(RemoteError::Diverged(_))));
    assert_eq!(env.status(&other).relation, Relation::DifferentStore);
}

#[test]
fn pull_without_a_remote_store_says_so() {
    let env = Env::new();
    let mut origin = Store::origin("empty-remote");
    assert!(matches!(
        env.pull(&mut origin),
        Err(RemoteError::NoStore(_))
    ));
    assert_eq!(env.status(&origin).relation, Relation::NoRemoteStore);
}

#[test]
fn a_damaged_pack_is_reported_and_its_saves_are_uploaded_again() {
    const REPAIR: &str = "re-uploading the saves of damaged remote packs";
    let env = Env::new();
    let mut origin = Store::origin("damaged-origin");
    env.push(&origin).unwrap();
    let damage = |pack: &crate::remote::fake::FakeFile| {
        let mut damaged = pack.content.clone();
        damaged[100] ^= 0xff;
        env.fake.overwrite(&pack.id, &damaged);
    };
    damage(&only_pack(&env));

    let problems = env.verify(&origin, false).problems;
    for expected in ["is damaged", "no intact pack"] {
        assert!(
            problems.iter().any(|problem| problem.contains(expected)),
            "{problems:?}"
        );
    }

    let push_with_notes = |store: &Store| -> (PushReport, bool) {
        let notes: Mutex<Vec<String>> = Mutex::new(Vec::new());
        let log = |message: &str| lock(&notes).push(message.to_string());
        let remote = Remote {
            log: &log,
            ..env.remote()
        };
        let pushed = push(&remote, &store.local(), &mut store.state(&env.folder)).unwrap();
        let notes = notes.into_inner().unwrap();
        (pushed, notes.iter().any(|note| note == REPAIR))
    };

    origin.write("b.txt", content(14, 1_000));
    let (pushed, repaired) = push_with_notes(&origin);
    assert_eq!((pushed.saves, repaired), (2, true));
    assert_eq!(
        env.clone_store("damaged-replica").contents(),
        origin.contents()
    );
    let problems = env.verify(&origin, true).problems;
    assert_eq!(problems.len(), 1, "{problems:?}");

    let before: HashSet<String> = env.named(".zpk").into_iter().map(|file| file.id).collect();
    origin.write("c.txt", content(15, 1_000));
    let (pushed, repaired) = push_with_notes(&origin);
    assert_eq!((pushed.saves, repaired), (1, false), "it was repaired once");

    let packs = env.named(".zpk");
    damage(
        packs
            .iter()
            .find(|file| !before.contains(&file.id))
            .unwrap(),
    );
    origin.write("d.txt", content(16, 10));
    let (pushed, repaired) = push_with_notes(&origin);
    assert_eq!((pushed.saves, repaired), (2, true));
    let problems = env.verify(&origin, true).problems;
    assert_eq!(problems.len(), 2, "{problems:?}");

    let mut peer = env.clone_store("damaged-peer");
    peer.write("f.txt", content(18, 10));
    let (pushed, repaired) = push_with_notes(&peer);
    assert_eq!((pushed.saves, repaired), (1, false));
}

#[test]
fn a_bootstrap_without_an_intact_copy_fails_closed_and_resumes() {
    let env = Env::new();
    let origin = Store::origin("closed-origin");
    env.push(&origin).unwrap();
    let pack = only_pack(&env);
    let mut damaged = pack.content.clone();
    damaged[100] ^= 0xff;
    env.fake.overwrite(&pack.id, &damaged);

    let (dir, error) = match env.bootstrap_into(TestDir::new("closed-replica"), PASSPHRASE) {
        Ok(_) => panic!("bootstrapped without the saves"),
        Err(failure) => failure,
    };
    assert!(matches!(error, RemoteError::NotFound(_)), "{error}");
    let base = dir.path().join("store");
    assert!(bootstrap_pending(&base).unwrap());
    assert!(!store::has_saves(&base).unwrap());

    env.fake.overwrite(&pack.id, &pack.content);
    let replica = env
        .bootstrap_into(dir, PASSPHRASE)
        .map_err(|(_, error)| error)
        .unwrap();
    assert_eq!(replica.contents(), origin.contents());
    assert!(!bootstrap_pending(&replica.base).unwrap());
}

/// Every downloaded save is on the disk before the first of them gets into the
/// store, and that takes the same number of directory syncs for any number of
/// saves.
fn assert_downloaded_before_added(checkpoints: &[DurabilityCheckpoint], saves: usize) {
    let positions = |event, context: &str| -> Vec<usize> {
        let wanted = DurabilityCheckpoint::new(event, context);
        (0..checkpoints.len())
            .filter(|&at| checkpoints[at] == wanted)
            .collect()
    };
    let received = positions(DurabilityEvent::Rename, "received save");
    let synced = positions(DurabilityEvent::FileSync, "received save");
    let complete = positions(DurabilityEvent::Rename, "download");
    let added = positions(DurabilityEvent::Rename, "downloaded save");
    assert_eq!(
        [received.len(), synced.len(), complete.len(), added.len()],
        [saves, saves, 1, saves],
        "{checkpoints:?}"
    );
    assert!(synced.iter().zip(&received).all(|(sync, name)| sync < name));
    let directory_syncs = |range: std::ops::Range<usize>| {
        checkpoints[range]
            .iter()
            .filter(|checkpoint| checkpoint.event == DurabilityEvent::DirectorySync)
            .count()
    };
    let [first, last] = [received[0], received[saves - 1]];
    assert_eq!(directory_syncs(first..last), 0, "{checkpoints:?}");
    assert_eq!(directory_syncs(last..complete[0]), 1, "{checkpoints:?}");
    assert!(
        directory_syncs(complete[0]..added[0]) > 0,
        "{checkpoints:?}"
    );
}

#[test]
fn a_pull_adds_its_saves_only_once_all_of_them_are_on_the_disk() {
    let env = Env::new();
    let mut origin = Store::origin("barrier-origin");
    env.push(&origin).unwrap();
    let recorder = FaultInjectionGuard::record();
    let mut replica = env.clone_store("barrier-replica");
    assert_downloaded_before_added(&recorder.checkpoints(), 1);

    for seed in 3..8 {
        origin.write(&format!("{seed}.txt"), content(seed, 5_000));
    }
    env.push(&origin).unwrap();
    let recorder = FaultInjectionGuard::record();
    env.pull(&mut replica).unwrap();
    assert_downloaded_before_added(&recorder.checkpoints(), 5);
    drop(recorder);
    assert_eq!(replica.contents(), origin.contents());
}

#[test]
fn a_pull_goes_on_after_an_interruption_at_any_step() {
    let env = Env::new();
    let mut origin = Store::origin("resume-origin");
    env.push(&origin).unwrap();
    let old = origin.contents();
    let label = |step: usize| format!("resume-{step}");
    let mut replicas = vec![env.clone_store(&label(0))];
    origin.write("b.txt", content(3, 5_000));
    origin.write("c.txt", content(4, 90_000));

    // The replicas of the old state are made before the remote moves on.
    let mut steps = {
        let ahead = Env::new();
        ahead.push(&origin).unwrap();
        let recorder = FaultInjectionGuard::record();
        ahead.clone_store("resume-count");
        recorder.checkpoints().len()
    };
    replicas.extend((1..=steps).map(|step| env.clone_store(&label(step))));
    env.push(&origin).unwrap();
    let recorder = FaultInjectionGuard::record();
    let mut state = replicas[0].state(&env.folder);
    pull(&env.remote(), &replicas[0].local(), &mut state).unwrap();
    steps = steps.min(recorder.checkpoints().len());
    drop(recorder);
    drop(state);

    let mut finished = 0;
    for (step, replica) in (1..=steps).zip(&mut replicas[1..]) {
        let failing = FaultInjectionGuard::fail_at(step);
        let error = pull(
            &env.remote(),
            &replica.local(),
            &mut replica.state(&env.folder),
        )
        .expect_err(&format!("step {step} of {steps}"));
        drop(failing);
        assert!(error.to_string().contains("injected crash"), "{error}");
        replica.reload();
        let interrupted = replica.contents();
        assert!(
            interrupted == old || interrupted == origin.contents(),
            "step {step} left a mixture"
        );
        let report = env.pull(replica).unwrap();
        if interrupted == old {
            assert_eq!(report.outcome, PullOutcome::Advanced, "step {step}");
        } else {
            finished += 1;
            assert_eq!(report.outcome, PullOutcome::UpToDate, "step {step}");
        }
        assert_eq!(replica.contents(), origin.contents());
        assert!(env.verify(replica, true).problems.is_empty());
        assert_eq!(names(&replica.base.join(store::STORE_DIR)), ["saves"]);
    }
    assert!(finished > 0 && finished < steps, "{finished} of {steps}");
}

#[test]
fn a_first_pull_goes_on_after_an_interruption_at_any_step() {
    let env = Env::new();
    let mut origin = Store::origin("resume-first-origin");
    origin.write("b.txt", content(3, 5_000));
    env.push(&origin).unwrap();
    let recorder = FaultInjectionGuard::record();
    env.first_pull(&TestDir::new("resume-first"), PASSPHRASE)
        .unwrap();
    let steps = recorder.checkpoints().len();
    drop(recorder);
    assert!(steps > 10, "{steps}");

    for step in 1..=steps {
        let dir = TestDir::new(&format!("resume-first-{step}"));
        let failing = FaultInjectionGuard::fail_at(step);
        let error = env.first_pull(&dir, PASSPHRASE).unwrap_err();
        drop(failing);
        assert!(error.to_string().contains("injected crash"), "{error}");
        assert!(bootstrap_pending(&dir.path().join("store")).unwrap());
        let replica = env
            .bootstrap_into(dir, PASSPHRASE)
            .map_err(|(_, error)| error)
            .unwrap();
        assert_eq!(replica.contents(), origin.contents(), "step {step}");
        assert!(!bootstrap_pending(&replica.base).unwrap());
    }
}

/// Only what an interruption left intact is not downloaded again.
#[test]
fn a_pull_uses_the_intact_saves_of_an_interrupted_one() {
    let env = Env::new();
    let mut origin = Store::origin("torn-origin");
    env.push(&origin).unwrap();
    let mut replica = env.clone_store("torn-replica");
    let mut saves = Vec::new();
    for seed in 3..7 {
        origin.write(&format!("{seed}.txt"), content(seed, 90_000));
        saves.push(origin.head);
    }
    env.push(&origin).unwrap();
    let last = DurabilityCheckpoint::new(DurabilityEvent::Rename, "received save");
    let failing = FaultInjectionGuard::fail_at_matching(last, saves.len());
    let error = env.pull(&mut replica).unwrap_err();
    drop(failing);
    assert!(error.to_string().contains("injected crash"), "{error}");

    let partial = replica.base.join(store::STORE_DIR).join("incoming.partial");
    assert_eq!(names(&partial).len(), saves.len());
    // Power loss can leave a file cut short, or full of zeros.
    let path = |at: usize| partial.join(saves[at].file_name());
    let len = std::fs::metadata(path(0)).unwrap().len();
    let cut = OpenOptions::new().write(true).open(path(0)).unwrap();
    cut.set_len(len / 2).unwrap();
    std::fs::write(path(1), vec![0; len as usize]).unwrap();

    let report = env.pull(&mut replica).unwrap();
    assert_eq!((report.outcome, report.saves), (PullOutcome::Advanced, 2));
    assert_eq!(replica.contents(), origin.contents());
    assert!(env.verify(&replica, true).problems.is_empty());
}

#[test]
fn a_consistently_named_but_corrupted_pack_is_not_used() {
    let env = Env::new();
    let origin = Store::origin("forged-origin");
    env.push(&origin).unwrap();
    let pack = only_pack(&env);
    let mut forged = pack.content.clone();
    *forged.last_mut().unwrap() ^= 0xff;
    let name = pack_name(&md5_bytes(&forged), forged.len() as u64);
    env.fake.insert(&pack.parents[0], &name, None, &forged);

    let report = env.verify(&origin, true);
    assert_eq!(report.problems.len(), 1, "{report:?}");
    assert!(report.problems[0].contains("damaged copy"), "{report:?}");
    let replica = env.clone_store("forged-alternate");
    assert_eq!(replica.contents(), origin.contents());

    env.fake.remove(&pack.id);
    match env.bootstrap_into(TestDir::new("forged-only"), PASSPHRASE) {
        Ok(_) => panic!("installed a corrupted save"),
        Err((_, error)) => assert!(matches!(error, RemoteError::Integrity(_)), "{error}"),
    }
}

#[test]
fn foreign_and_misnamed_files_are_ignored() {
    let env = Env::new();
    let mut origin = Store::origin("foreign-origin");
    env.push(&origin).unwrap();
    let packs = only_pack(&env).parents[0].clone();
    let roots = env.named(".zr")[0].parents[0].clone();
    env.fake.insert(&packs, "notes.txt", None, b"hello");
    env.fake.insert(&packs, "deadbeef.zpk", None, b"junk");
    env.fake.insert(&roots, "readme.md", None, b"hello");
    env.fake.insert(&env.folder, "photo.jpg", None, b"jpeg");
    env.fake
        .insert(&env.folder, "packs", Some(FOLDER_MIME), b"");

    let replica = env.clone_store("foreign-replica");
    assert_eq!(replica.contents(), origin.contents());
    origin.write("b.txt", content(15, 10));
    env.push(&origin).unwrap();
    assert!(env.verify(&origin, false).problems.is_empty());
}

#[test]
fn listing_lag_neither_breaks_nor_duplicates_publication() {
    let env = Env::new();
    for _ in 0..40 {
        env.fake.fault(Op::List, Fault::ListLag);
    }
    let mut origin = Store::origin("lag-origin");
    env.push(&origin).unwrap();
    assert!(env.push(&origin).unwrap().up_to_date);
    origin.write("b.txt", content(16, 10));
    env.push(&origin).unwrap();
    env.drain_faults();
    assert_eq!(root_records(&env, origin.head.number - 1), 1);
    assert_eq!(root_records(&env, origin.head.number), 1);
    assert_eq!(env.named("zdrive-remote.json").len(), 1);
    let replica = env.clone_store("lag-replica");
    assert_eq!(replica.contents(), origin.contents());
}

#[test]
fn an_ambiguous_root_create_converges_on_its_saved_id() {
    let env = Env::resumable();
    let mut origin = Store::origin("ambiguous-origin");
    env.push(&origin).unwrap();
    // A pack above the multipart limit, so the faults below hit the root record.
    origin.write("b.bin", content(17, 300_000));
    env.fake.fault(Op::Multipart, Fault::CommitThenDrop);
    env.fake
        .fault(Op::Multipart, Fault::Status(400, "badRequest"));
    let failed = env.push(&origin);
    assert!(
        matches!(failed, Err(RemoteError::Protocol(_))),
        "{failed:?}"
    );
    let pending = origin
        .state(&env.folder)
        .record
        .pending_root
        .clone()
        .unwrap();
    assert_eq!(root_records(&env, origin.head.number), 1);

    for _ in 0..10 {
        env.fake.fault(Op::List, Fault::ListLag);
    }
    assert!(env.push(&origin).unwrap().up_to_date);
    env.drain_faults();
    assert_eq!(root_records(&env, origin.head.number), 1);
    let state = origin.state(&env.folder).record;
    assert!(state.pending_root.is_none());
    assert_eq!(state.synced.unwrap().record, pending.file_id);
    assert_eq!(
        env.clone_store("ambiguous-replica").contents(),
        origin.contents()
    );
}

#[test]
fn a_quota_failure_is_typed_and_the_sealed_pack_is_resumed() {
    let env = Env::new();
    let origin = Store::origin("quota-origin");
    env.fake.set_quota(Some(16 << 10));
    assert!(matches!(env.push(&origin), Err(RemoteError::Quota(_))));
    assert_eq!(origin.state(&env.folder).outgoing_packs().unwrap().len(), 1);
    assert_eq!(env.named(".zr").len(), 0);

    env.fake.set_quota(None);
    let report = env.push(&origin).unwrap();
    assert_eq!(report.packs, 1);
    assert_eq!(report.saves, 1, "{report:?}");
    assert_eq!(env.named(".zpk").len(), 1);
    assert!(
        origin
            .state(&env.folder)
            .outgoing_packs()
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        env.clone_store("quota-replica").contents(),
        origin.contents()
    );
}

#[test]
fn an_interrupted_resumable_upload_resumes_its_session() {
    let env = Env::resumable();
    let origin = Store::create("session-origin", &[("big.bin", content(18, 1 << 20))]);
    env.fake.fault(Op::Chunk, Fault::Status(400, "badRequest"));
    assert!(matches!(env.push(&origin), Err(RemoteError::Protocol(_))));
    let queued = origin.state(&env.folder).outgoing_packs().unwrap();
    assert_eq!(queued.len(), 1);
    assert!(queued[0].checkpoint.as_ref().unwrap().session_uri.is_some());
    assert_eq!(env.fake.count(Op::StartSession), 1);

    env.push(&origin).unwrap();
    assert_eq!(env.fake.count(Op::StartSession), 1);
    assert!(env.fake.count(Op::QuerySession) >= 1);
    assert_eq!(
        env.clone_store("session-replica").contents(),
        origin.contents()
    );
}

/// What an interrupted push had created, and someone then moved to the bin or
/// deleted for good, is created again under a new id.
#[test]
fn a_file_thrown_away_after_an_interrupted_push_is_created_again() {
    let interruptions: [(&str, &str, Op, Op); 4] = [
        ("folder", "s", Op::CreateFolder, Op::CreateFolder),
        ("small", ".zpk", Op::Multipart, Op::Multipart),
        ("root", ".zr", Op::Multipart, Op::Multipart),
        ("large", ".zpk", Op::Chunk, Op::QuerySession),
    ];
    for (label, suffix, created, retried) in interruptions {
        for deleted in [false, true] {
            let case = format!("thrown-away-{label}-{deleted}");
            let env = match label {
                "folder" | "small" => Env::new(),
                _ => Env::resumable(),
            };
            let mut origin = Store::origin(&case);
            if label != "folder" {
                env.push(&origin).unwrap();
                let size = if label == "small" { 1000 } else { 300_000 };
                origin.write("b.bin", content(17, size));
            }
            let earlier: Vec<String> = env.named(suffix).into_iter().map(|f| f.id).collect();
            if label == "large" {
                // The first of two chunks and the questions before each pass.
                env.fake.fault(created, Fault::PartialChunk(usize::MAX));
                for _ in 0..2 {
                    env.fake
                        .fault(retried, Fault::Delay(std::time::Duration::ZERO));
                }
            }
            env.fake.fault(created, Fault::CommitThenDrop);
            env.fake.fault(retried, Fault::Status(400, "badRequest"));
            let failed = env.push(&origin);
            assert!(
                matches!(failed, Err(RemoteError::Protocol(_))),
                "{case}: {failed:?}"
            );
            let created: Vec<String> = env
                .named(suffix)
                .into_iter()
                .map(|file| file.id)
                .filter(|id| !earlier.contains(id))
                .collect();
            assert!(!created.is_empty(), "{case}");
            for id in &created {
                match deleted {
                    true => env.fake.remove(id),
                    false => env.fake.trash_foreign(id, true),
                }
            }

            env.push(&origin)
                .unwrap_or_else(|error| panic!("{case}: {error}"));
            assert_eq!(env.fake.pending_faults(), 0, "{case}");
            let report = env.verify(&origin, true);
            assert!(report.problems.is_empty(), "{case}: {:?}", report.problems);
            assert_eq!(env.clone_store(&case).contents(), origin.contents());
            assert!(env.push(&origin).unwrap().up_to_date, "{case}");
        }
    }
}

struct RevokedGrant;

impl crate::remote::gdrive::TokenSource for RevokedGrant {
    fn fetch(&self, _agent: &ureq::Agent) -> Result<(String, std::time::Duration), RemoteError> {
        Err(RemoteError::Auth(
            "Google refused the refresh token (invalid_grant)".to_string(),
        ))
    }
}

#[test]
fn a_revoked_grant_fails_as_auth_and_changes_nothing() {
    let env = Env::new();
    let mut origin = Store::origin("auth-origin");
    env.push(&origin).unwrap();
    let before = origin.state(&env.folder).record;
    origin.write("b.txt", content(20, 10));
    // Access tokens alone are refreshed transparently.
    env.fake.revoke_tokens();
    let revoked = GoogleDrive::with_endpoint(
        env.fake.base_url(),
        Box::new(RevokedGrant),
        FakeDrive::fast_policy(),
    );
    let remote = Remote {
        provider: &revoked,
        folder_id: &env.folder,
        log: &quiet,
    };
    let refused = push(&remote, &origin.local(), &mut origin.state(&env.folder));
    assert!(matches!(refused, Err(RemoteError::Auth(_))), "{refused:?}");
    assert_eq!(origin.state(&env.folder).record, before);
    assert_eq!(env.push(&origin).unwrap().number, origin.head.number);
}

#[test]
fn verify_walks_the_complete_remote_closure() {
    let env = Env::new();
    let mut origin = Store::origin("verify-origin");
    env.push(&origin).unwrap();
    origin.write("b.txt", content(19, 10));
    env.push(&origin).unwrap();
    let report = env.verify(&origin, true);
    assert!(report.problems.is_empty(), "{report:?}");
    assert_eq!(report.number, Some(origin.head.number));
    assert_eq!((report.saves, report.packs), (2, 2));
}

/// `take_reads` returns the lengths of the reads of the only pack since its
/// last call, and `corrupt` damages what the provider sends from now on.
pub(crate) fn check_fresh_verification(
    remote: &Remote<'_>,
    origin: &Store,
    bytes: &[u8],
    take_reads: impl Fn() -> Vec<usize>,
    corrupt: impl Fn(),
) {
    let state = origin.state(remote.folder_id);
    assert!(bytes.len() > HEADER_PROBE as usize);
    take_reads();
    let quick = verify(remote, &origin.local(), &state, false).unwrap();
    assert!(quick.problems.is_empty(), "{quick:?}");
    let reads = take_reads();
    assert!(
        !reads.contains(&bytes.len()),
        "{reads:?} of {}",
        bytes.len()
    );
    for _ in 0..2 {
        let report = verify(remote, &origin.local(), &state, true).unwrap();
        assert!(report.problems.is_empty(), "{report:?}");
        let reads = take_reads();
        assert_eq!(reads[0], HEADER_PROBE as usize);
        assert!(reads.contains(&bytes.len()), "{reads:?}");
    }
    corrupt();
    let report = verify(remote, &origin.local(), &state, true).unwrap();
    assert!(!report.problems.is_empty());
    assert!(take_reads().contains(&bytes.len()));
}

#[test]
fn google_full_verify_fetches_fresh_bytes() {
    let env = Env::new();
    let origin = Store::origin("verify-google");
    env.push(&origin).unwrap();
    let pack = only_pack(&env);
    check_fresh_verification(
        &env.remote(),
        &origin,
        &pack.content,
        || {
            env.fake
                .take_pack_reads()
                .into_iter()
                .map(|(id, len)| {
                    assert_eq!(id, pack.id);
                    len
                })
                .collect()
        },
        || env.fake.corrupt_pack_download(&pack.id),
    );
}

#[test]
fn a_first_pull_from_yandex_reads_only_the_ranges_it_needs() {
    use crate::remote::provider::RemoteProvider;
    use crate::remote::yandex_fake::FakeYandexDisk;

    let fake = FakeYandexDisk::start();
    let client = fake.client();
    let folder = "disk:/ranges";
    client.resolve_folder_path(folder).unwrap();
    let remote = Remote {
        provider: &client,
        folder_id: folder,
        log: &quiet,
    };
    let origin = Store::origin("yandex-ranges");
    push(&remote, &origin.local(), &mut origin.state(folder)).unwrap();
    let pack = client
        .list(&format!("{folder}/packs"))
        .unwrap()
        .pop()
        .unwrap();
    let dir = TestDir::new("yandex-ranges-replica");
    let base = dir.path().join("store");
    std::fs::create_dir(&base).unwrap();
    let found = remote_key(&remote).unwrap();
    let mut state = RemoteState::open(&dir.path().join("state"), folder).unwrap();
    let needed = INCOMING_FREE_RESERVE
        + std::fs::metadata(origin.save_path(&origin.head))
            .unwrap()
            .len();
    {
        let _low = FreeBytesGuard::new(needed - 1);
        let result = bootstrap(&remote, &base, "replica", &origin.key, &found, &mut state);
        assert!(matches!(result, Err(RemoteError::Local(_))), "{result:?}");
        assert!(!store::has_saves(&base).unwrap());
    }
    fake.take_downloads(&pack.id);
    let _exact = FreeBytesGuard::new(needed);
    bootstrap(&remote, &base, "replica", &origin.key, &found, &mut state).unwrap();
    let reads = fake.take_downloads(&pack.id);
    assert!(reads.iter().all(|(range, _)| range.is_some()), "{reads:?}");
    let read: usize = reads.iter().map(|(_, len)| len).sum();
    assert!(read < 2 * pack.size.unwrap() as usize, "{reads:?}");
    assert_eq!(Store::open(dir, &origin.key).contents(), origin.contents());
}

/// Requests `action` sends, by endpoint, without token refreshes.
fn requests<T>(env: &Env, action: impl FnOnce() -> T) -> (T, HashMap<Op, usize>) {
    const OPS: [Op; 11] = [
        Op::About,
        Op::List,
        Op::Get,
        Op::Media,
        Op::GenerateIds,
        Op::CreateFolder,
        Op::Multipart,
        Op::StartSession,
        Op::Chunk,
        Op::QuerySession,
        Op::Patch,
    ];
    let before = OPS.map(|op| env.fake.count(op));
    let result = action();
    let sent = OPS
        .into_iter()
        .zip(before)
        .map(|(op, count)| (op, env.fake.count(op) - count))
        .filter(|(_, count)| *count > 0)
        .collect();
    (result, sent)
}

#[test]
fn steady_state_sync_reads_neither_the_layout_nor_known_records_again() {
    let env = Env::new();
    let mut origin = Store::origin("steady-origin");
    let (_, sent) = requests(&env, || env.push(&origin).unwrap());
    assert_eq!(sent[&Op::CreateFolder], 3);
    // For the folders and marker, the key record, and the packs and root.
    assert_eq!(sent[&Op::GenerateIds], 3);

    origin.write("b.txt", content(20, 10));
    let (report, sent) = requests(&env, || env.push(&origin).unwrap());
    assert!(!report.up_to_date);
    // Folder, roots and packs at once; roots + folder before and after publication (epoch fence).
    assert_eq!(
        sent,
        HashMap::from([(Op::List, 7), (Op::GenerateIds, 1), (Op::Multipart, 2)])
    );
    let (report, sent) = requests(&env, || env.push(&origin).unwrap());
    assert!(report.up_to_date);
    assert_eq!(sent, HashMap::from([(Op::List, 3)]));
    let (report, sent) = requests(&env, || env.status(&origin));
    assert_eq!(report.relation, Relation::Equal);
    assert_eq!(sent, HashMap::from([(Op::List, 3)]));
    let mut origin = origin;
    let (report, sent) = requests(&env, || env.pull(&mut origin).unwrap());
    assert_eq!(report.outcome, PullOutcome::UpToDate);
    assert_eq!(sent, HashMap::from([(Op::List, 2)]));

    // A replica authenticates a record it has not seen yet, once.
    let mut replica = env.clone_store("steady-replica");
    origin.write("c.txt", content(21, 10));
    env.push(&origin).unwrap();
    let (report, sent) = requests(&env, || env.pull(&mut replica).unwrap());
    assert_eq!(report.outcome, PullOutcome::Advanced);
    assert_eq!(sent[&Op::List], 3);
    assert!(!sent.contains_key(&Op::Get), "{sent:?}");
    assert_eq!(replica.contents(), origin.contents());
    let (_, sent) = requests(&env, || env.pull(&mut replica).unwrap());
    assert_eq!(sent, HashMap::from([(Op::List, 2)]));
}

#[test]
fn verify_authenticates_every_record_again() {
    let env = Env::new();
    let origin = Store::origin("verify-fresh-origin");
    env.push(&origin).unwrap();
    let (report, sent) = requests(&env, || env.verify(&origin, false));
    assert!(report.problems.is_empty(), "{:?}", report.problems);
    // The marker, the key record, the root record and the pack header.
    assert_eq!(sent[&Op::Media], 4, "{sent:?}");
}

#[test]
fn a_new_marker_replaces_the_cached_layout() {
    let env = Env::new();
    let mut origin = Store::origin("relayout-origin");
    env.push(&origin).unwrap();
    let ours = env.named("zdrive-remote.json").remove(0);

    // A concurrent initializer's marker with a smaller id wins over ours.
    let theirs = env
        .fake
        .insert(&env.folder, "zdrive-remote.json", None, &ours.content);
    assert!(theirs < ours.id);
    origin.write("b.txt", content(22, 10));
    let (_, sent) = requests(&env, || env.push(&origin).unwrap());
    assert_eq!(sent[&Op::Media], 1, "the new marker is read once: {sent:?}");
    let layout = origin.state(&env.folder).record.layout.unwrap();
    assert_eq!(layout.marker, theirs);

    // An unreadable winning marker is refused rather than masked.
    env.fake.overwrite(&theirs, b"not a marker");
    assert!(matches!(env.push(&origin), Err(RemoteError::Protocol(_))));
    env.fake.overwrite(&theirs, &ours.content);
    assert!(env.push(&origin).unwrap().up_to_date);

    // The winning marker of another store is refused as well.
    let mut other = ours.content.clone();
    let at = String::from_utf8(other.clone())
        .unwrap()
        .find(&hex(&origin.key.store_id))
        .unwrap();
    other[at] = if other[at] == b'0' { b'1' } else { b'0' };
    env.fake.overwrite(&theirs, &other);
    let relation = env.status(&origin).relation;
    assert_eq!(relation, Relation::DifferentStore);
    assert!(matches!(env.push(&origin), Err(RemoteError::Diverged(_))));
    assert!(matches!(
        env.pull(&mut origin),
        Err(RemoteError::Diverged(_))
    ));
}

#[test]
fn a_known_record_never_hides_a_rival_save() {
    let env = Env::new();
    let mut origin = Store::origin("rival-origin");
    env.push(&origin).unwrap();
    let mut replica = env.clone_store("rival-replica");
    origin.write("a.txt", content(23, 10));
    replica.write("a.txt", content(24, 10));
    env.push(&origin).unwrap();
    assert_eq!(env.status(&origin).relation, Relation::Equal);

    // The replica's save of the same number, published beside it.
    let (rival_name, rival) = replica.root_record();
    let roots = env.named(".zr")[0].parents[0].clone();
    env.fake.insert(&roots, &rival_name, None, &rival);
    assert_eq!(replica.head.number, origin.head.number);
    assert_eq!(env.status(&origin).relation, Relation::Forked);
    assert!(matches!(env.push(&origin), Err(RemoteError::Diverged(_))));
    assert!(matches!(
        env.pull(&mut origin),
        Err(RemoteError::Diverged(_))
    ));
}

#[test]
fn a_concurrent_lower_numbered_record_makes_the_later_push_diverge() {
    let env = Env::resumable();
    let origin = Store::origin("concurrent-lower-origin");
    env.push(&origin).unwrap();
    let mut a = env.clone_store("concurrent-lower-a");
    let mut b = env.clone_store("concurrent-lower-b");

    a.write("a.txt", content(30, 10));
    // A file above the resumable threshold keeps the pack off Op::Multipart so
    // the scripted 400 below lands on B's root creation, leaving B's pack in
    // place while its root is still unpublished.
    b.write("b1.bin", content(31, 300_000));
    b.write("b2.txt", content(32, 10));
    env.fake
        .fault(Op::Multipart, Fault::Status(400, "badRequest"));
    assert!(matches!(env.push(&b), Err(RemoteError::Protocol(_))));

    env.push(&a).unwrap();

    // Hide A's newly created root record from B's snapshot (folder, roots,
    // packs) and pre-publish listings (roots + folder for epoch fence). B's
    // pack is already on the remote, so B uploads nothing before publishing its
    // higher-numbered root; B's confirmation listing then sees both A's
    // lower-numbered record and B's.
    for _ in 0..5 {
        env.fake.fault(Op::List, Fault::ListLag);
    }
    let result = env.push(&b);
    assert_eq!(env.fake.pending_faults(), 0);
    assert!(
        matches!(result, Err(RemoteError::Diverged(_))),
        "expected Diverged, got {result:?}"
    );
    assert_eq!(env.named(".zr").len(), 3);
    assert_eq!(root_records(&env, a.head.number), 1);
    assert_eq!(root_records(&env, b.head.number), 1);

    // B's own record is the newest one, but every later command still reports
    // the fork, also after another save.
    let refused = |b: &mut Store| {
        for result in [
            env.push(b).map(|_| ()),
            env.pull(b).map(|_| ()),
            env.push(b).map(|_| ()),
        ] {
            assert!(
                matches!(result, Err(RemoteError::Diverged(_))),
                "{result:?}"
            );
        }
        assert_eq!(env.status(b).relation, Relation::Forked);
        let mut state = b.state(&env.folder);
        let seen = watch(&env.remote(), &b.local(), &mut state).unwrap();
        assert_eq!(seen.relation, Relation::Forked);
        assert_eq!(synced_head(&b.local(), &state).unwrap(), None);
    };
    refused(&mut b);
    let published = b.head.number;
    b.write("b3.txt", content(34, 10));
    refused(&mut b);
    assert_eq!(root_records(&env, b.head.number), 0);

    // Whoever removes A's record decides for B's history.
    let rival = root_record_name(a.head.number, &[0; 16]);
    let rival = rival.split('-').next().unwrap();
    let rivals: Vec<_> = env.named(".zr");
    let rival = rivals.iter().find(|file| file.name.starts_with(rival));
    env.fake.remove(&rival.unwrap().id);
    let pushed = env.push(&b).unwrap();
    assert_eq!(pushed.previous, Some(published));
    assert_eq!(env.status(&b).relation, Relation::Equal);
    assert!(env.verify(&b, true).problems.is_empty());
}

#[test]
fn an_intermediate_record_of_the_same_history_does_not_diverge() {
    let env = Env::resumable();
    let origin = Store::origin("same-lineage-mid-origin");
    env.push(&origin).unwrap();
    let mut b = env.clone_store("same-lineage-mid-b");

    b.write("b1.bin", content(33, 300_000));
    let mid = b.head;
    let (mid_name, mid_bytes) = b.root_record();

    b.write("b2.txt", content(34, 10));
    env.fake
        .fault(Op::Multipart, Fault::Status(400, "badRequest"));
    assert!(matches!(env.push(&b), Err(RemoteError::Protocol(_))));

    // Publish B's own intermediate save directly into roots/, then hide
    // it until B's confirmation listing so confirm_root must inspect it.
    let roots = env.named(".zr")[0].parents[0].clone();
    let mid_id = env.fake.insert(&roots, &mid_name, None, &mid_bytes);

    for _ in 0..5 {
        env.fake.fault(Op::List, Fault::ListLag);
    }
    let report = env.push(&b).unwrap();
    assert_eq!(env.fake.pending_faults(), 0);
    assert_eq!(report.number, b.head.number);
    assert!(!report.up_to_date);
    assert_eq!(env.named(".zr").len(), 3);

    // Direct helper checks: a matching KnownRecord skips the download, a
    // damaged record is ignored, and an unauthenticatable record is ignored
    // with a warning rather than blocking replication.
    let listing = RemoteProvider::list(&env.drive, &roots).unwrap();
    let origin_record = listing
        .iter()
        .find(|file| {
            parse_root_record_name(&file.name)
                .is_some_and(|(number, _)| number == origin.head.number)
        })
        .unwrap();
    let check = |remote: &Remote<'_>, listing: &[RemoteFile], known: &[KnownRecord]| {
        let mut history = b.saved.history(b.store.saves());
        let before = origin.head.number;
        check_intermediate_roots(
            remote,
            listing,
            &b.key,
            before,
            &b.head,
            &mut history,
            known,
        )
    };
    let known = [
        KnownRecord {
            id: origin_record.id.clone(),
            authenticated: origin_record.md5().map(|md5| Authenticated {
                save: origin.head,
                md5,
            }),
        },
        KnownRecord {
            id: mid_id,
            authenticated: Some(Authenticated {
                save: mid,
                md5: md5_bytes(&mid_bytes),
            }),
        },
    ];
    let (checked, sent) = requests(&env, || check(&env.remote(), &listing, &known));
    checked.unwrap();
    assert!(!sent.contains_key(&Op::Media), "{sent:?}");

    // A damaged record (whose md5 contradicts its name) is ignored.
    let damaged_id = env.fake.insert(
        &roots,
        &root_record_name(mid.number, &[0xaa; 16]),
        None,
        b"truncated-or-mismatched",
    );
    let listing_with_damaged = RemoteProvider::list(&env.drive, &roots).unwrap();
    check(&env.remote(), &listing_with_damaged, &known).unwrap();
    env.fake.remove(&damaged_id);

    // A consistently named record that fails authentication is warned and
    // ignored (safe against forgery since it cannot name a save).
    let bogus = &[b'x'; ROOT_RECORD_LEN as usize];
    let bogus_name = root_record_name(mid.number, &md5_bytes(bogus));
    env.fake.insert(&roots, &bogus_name, None, bogus);
    let listing_with_bogus = RemoteProvider::list(&env.drive, &roots).unwrap();
    let notes: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let log = |message: &str| lock(&notes).push(message.to_string());
    let remote = Remote {
        provider: &env.drive,
        folder_id: &env.folder,
        log: &log,
    };
    check(&remote, &listing_with_bogus, &known).unwrap();
    let notes = notes.into_inner().unwrap();
    assert!(
        notes
            .iter()
            .any(|note| note.contains(&bogus_name) && note.contains("unauthenticatable")),
        "expected warning naming {bogus_name}, got {notes:?}"
    );
}

#[test]
fn a_concurrent_rival_at_before_makes_the_later_push_diverge() {
    let env = Env::resumable();
    let origin = Store::origin("rival-before-origin");
    env.push(&origin).unwrap();
    let mut a = env.clone_store("rival-before-a");
    let mut b = env.clone_store("rival-before-b");

    // B publishes save 2 (`before` for B's next push), while A stays on save 1
    // and makes a rival save 2.
    b.write("b1.txt", content(40, 10));
    env.push(&b).unwrap();
    let before_number = b.head.number;
    a.write("a1.txt", content(41, 10));
    assert_eq!(a.head.number, before_number);

    // Prepare B's save 3 with its pack already on the remote.
    b.write("b2.bin", content(42, 300_000));
    env.fake
        .fault(Op::Multipart, Fault::Status(400, "badRequest"));
    assert!(matches!(env.push(&b), Err(RemoteError::Protocol(_))));

    // Inject A's rival root record at `before_number`.
    let roots = env.named(".zr")[0].parents[0].clone();
    let (rival_name, rival) = a.root_record();
    let rival_id = env.fake.insert(&roots, &rival_name, None, &rival);

    // Case 1: rival at `before_number` is visible in the pre-publish listing
    // (hidden only from the initial snapshot's 3 lists). `refuse_forks` on
    // `current` must refuse before publishing B's save 3.
    for _ in 0..3 {
        env.fake.fault(Op::List, Fault::ListLag);
    }
    let pre_result = env.push(&b);
    assert_eq!(env.fake.pending_faults(), 0);
    assert!(
        matches!(pre_result, Err(RemoteError::Diverged(_))),
        "expected Diverged on pre-publish fork at before_number, got {pre_result:?}"
    );
    assert_eq!(root_records(&env, b.head.number), 0);

    // Case 2: rival at `before_number` is hidden until confirmation (snapshot
    // 3 lists + pre-publish 2 lists for roots and epoch folder). `confirm_root`
    // must still catch it.
    env.fake.remove(&rival_id);
    env.fake.insert(&roots, &rival_name, None, &rival);
    for _ in 0..5 {
        env.fake.fault(Op::List, Fault::ListLag);
    }
    let confirm_result = env.push(&b);
    assert_eq!(env.fake.pending_faults(), 0);
    assert!(
        matches!(confirm_result, Err(RemoteError::Diverged(_))),
        "expected Diverged on confirm fork at before_number, got {confirm_result:?}"
    );
    assert_eq!(root_records(&env, before_number), 2);
    assert_eq!(root_records(&env, b.head.number), 1);
}

const NOFILE_CHILD: &str = "ZDRIVE_NOFILE_CHILD";

/// Child half of [`bootstrap_succeeds_with_more_packs_than_rlimit_nofile`].
/// Without [`NOFILE_CHILD`] it is an empty test.
#[test]
fn bootstrap_under_low_nofile_child() {
    let Ok(spec) = std::env::var(NOFILE_CHILD) else {
        return;
    };
    let fields: Vec<&str> = spec.split('\n').collect();
    let [base_url, folder, store, state, soft_limit] = fields[..] else {
        panic!("malformed nofile child spec {spec:?}");
    };
    let soft_limit: libc::rlim_t = soft_limit.parse().expect("soft limit");
    // SAFETY: `limit` is initialized by `getrlimit` before lowering `rlim_cur`.
    unsafe {
        let mut limit = std::mem::zeroed::<libc::rlimit>();
        assert_eq!(
            libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit),
            0,
            "getrlimit: {}",
            std::io::Error::last_os_error()
        );
        limit.rlim_cur = limit.rlim_cur.min(soft_limit);
        assert_eq!(
            libc::setrlimit(libc::RLIMIT_NOFILE, &limit),
            0,
            "setrlimit: {}",
            std::io::Error::last_os_error()
        );
    }
    let endpoints = Endpoints {
        auth: format!("{base_url}/auth"),
        token: format!("{base_url}/token"),
        device: format!("{base_url}/device/code"),
    };
    let tokens = RefreshTokenSource::new(test_client(), REFRESH_TOKEN.to_string(), &endpoints);
    let drive = GoogleDrive::with_endpoint(base_url, Box::new(tokens), FakeDrive::fast_policy());
    let remote = Remote {
        provider: &drive,
        folder_id: folder,
        log: &quiet,
    };
    let base = Path::new(store);
    std::fs::create_dir_all(base).expect("create replica store dir");
    let found = remote_key(&remote).expect("fetch remote kdf");
    let key = unlock_remote(&found.bytes, PASSPHRASE).expect("unlock the store key");
    let mut state = RemoteState::open(Path::new(state), folder).expect("open state");
    let report = bootstrap(&remote, base, "replica", &key, &found, &mut state)
        .expect("bootstrap under low RLIMIT_NOFILE");
    assert_eq!(report.outcome, PullOutcome::Bootstrapped);
}

#[test]
fn bootstrap_succeeds_with_more_packs_than_rlimit_nofile() {
    const PACKS: usize = 80;
    const SOFT_LIMIT: u64 = 72;

    let env = Env::new();
    let mut origin = Store::create("nofile-origin", &[("f000.txt", content(0, 32))]);
    env.push(&origin).unwrap();
    for i in 1..PACKS {
        origin.write(&format!("f{i:03}.txt"), content(i as u8, 32));
        env.push(&origin).unwrap();
    }
    assert!(env.named(".zpk").len() >= PACKS);

    let replica_dir = TestDir::new("nofile-replica");
    let store_path = replica_dir.path().join("store");
    let state_path = replica_dir.path().join("state");
    let module = module_path!()
        .split_once("::")
        .map_or(module_path!(), |(_, path)| path);
    let spec = [
        env.fake.base_url(),
        &env.folder,
        store_path.to_str().expect("utf-8 store path"),
        state_path.to_str().expect("utf-8 state path"),
        &SOFT_LIMIT.to_string(),
    ]
    .join("\n");
    let output = std::process::Command::new(std::env::current_exe().expect("test binary"))
        .args([
            "--exact",
            &format!("{module}::bootstrap_under_low_nofile_child"),
            "--nocapture",
            "--test-threads=1",
        ])
        .env(NOFILE_CHILD, spec)
        .stdin(std::process::Stdio::null())
        .output()
        .expect("spawn nofile child");
    assert!(
        output.status.success(),
        "child failed ({}):\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let replica = Store::open(replica_dir, &origin.key);
    assert_eq!(replica.contents(), origin.contents());
}

#[test]
fn unauthenticatable_top_root_record_is_skipped_and_reported() {
    let env = Env::new();
    let mut origin = Store::origin("r8-origin");
    env.push(&origin).unwrap();
    let mut replica = env.clone_store("r8-replica");

    // Drop a self-consistent junk record at u64::MAX above the valid head.
    let roots_folder = env.named(".zr")[0].parents[0].clone();
    let junk = &[b'x'; ROOT_RECORD_LEN as usize];
    let junk_name = root_record_name(u64::MAX, &md5_bytes(junk));
    env.fake.insert(&roots_folder, &junk_name, None, junk);

    let capture = |action: &mut dyn FnMut(&Remote<'_>)| -> Vec<String> {
        let notes: Mutex<Vec<String>> = Mutex::new(Vec::new());
        let log = |message: &str| lock(&notes).push(message.to_string());
        let remote = Remote {
            provider: &env.drive,
            folder_id: &env.folder,
            log: &log,
        };
        action(&remote);
        notes.into_inner().unwrap()
    };

    // Status continues to identify the valid head and counts the damaged root.
    let notes = capture(&mut |remote| {
        let report = status(remote, &origin.local(), &mut origin.state(&env.folder)).unwrap();
        assert_eq!(report.relation, Relation::Equal);
        assert_eq!(report.remote, Some(origin.head.number));
        assert_eq!(report.damaged_roots, 1);
    });
    assert!(
        notes
            .iter()
            .any(|note| note.contains(&junk_name) && note.contains("unauthenticatable")),
        "{notes:?}"
    );

    // Verify still audits the valid head's closure and lists the junk record.
    let report = env.verify(&origin, false);
    assert_eq!(report.number, Some(origin.head.number));
    assert_eq!(report.saves, 1);
    assert!(
        report.problems.iter().any(
            |problem| problem.contains(&junk_name) && problem.contains("does not authenticate")
        ),
        "{report:?}"
    );
    assert_eq!(report.problems.len(), 1, "{report:?}");

    // Watch (used by mounted replicators) also sees the valid head.
    let watched = watch(
        &env.remote(),
        &origin.local(),
        &mut origin.state(&env.folder),
    )
    .unwrap();
    assert_eq!(watched.relation, Relation::Equal);
    assert_eq!(watched.remote, Some(origin.head.number));

    // Push succeeds with a warning despite the u64::MAX junk record.
    origin.write("b.txt", content(51, 20));
    let notes = capture(&mut |remote| {
        let pushed = push(remote, &origin.local(), &mut origin.state(&env.folder)).unwrap();
        assert!(!pushed.up_to_date);
        assert_eq!(pushed.number, origin.head.number);
    });
    assert!(
        notes
            .iter()
            .any(|note| note.contains(&junk_name) && note.contains("unauthenticatable")),
        "{notes:?}"
    );

    // Pull on the second replica succeeds with a warning and advances to save 2.
    let notes = capture(&mut |remote| {
        let pulled = pull(remote, &replica.local(), &mut replica.state(&env.folder)).unwrap();
        assert_eq!(pulled.outcome, PullOutcome::Advanced);
        assert_eq!(pulled.number, origin.head.number);
    });
    replica.reload();
    assert_eq!(replica.contents(), origin.contents());
    assert!(
        notes
            .iter()
            .any(|note| note.contains(&junk_name) && note.contains("unauthenticatable")),
        "{notes:?}"
    );

    // Bootstrap with the right passphrase also skips the junk top record.
    let fresh_dir = TestDir::new("r8-bootstrap-ok");
    let fresh_base = fresh_dir.path().join("store");
    std::fs::create_dir_all(&fresh_base).unwrap();
    let found = remote_key(&env.remote()).unwrap();
    let key = unlock_remote(&found.bytes, PASSPHRASE).unwrap();
    let mut fresh_state = RemoteState::open(&fresh_dir.path().join("state"), &env.folder).unwrap();
    let notes = capture(&mut |remote| {
        let report =
            bootstrap(remote, &fresh_base, "fresh", &key, &found, &mut fresh_state).unwrap();
        assert_eq!(report.outcome, PullOutcome::Bootstrapped);
        assert_eq!(report.number, origin.head.number);
    });
    drop(fresh_state);
    assert_eq!(Store::open(fresh_dir, &key).contents(), origin.contents());
    assert!(
        notes
            .iter()
            .any(|note| note.contains(&junk_name) && note.contains("unauthenticatable")),
        "{notes:?}"
    );

    // Fork detection for valid rival records below the junk record still holds.
    origin.write("c.txt", content(52, 10));
    replica.write("c.txt", content(53, 10));
    env.push(&origin).unwrap();
    let (rival_name, rival) = replica.root_record();
    env.fake.insert(&roots_folder, &rival_name, None, &rival);
    assert_eq!(origin.head.number, replica.head.number);
    let forked_status = env.status(&origin);
    assert_eq!(forked_status.relation, Relation::Forked);
    assert_eq!(forked_status.remote, Some(origin.head.number));
    assert_eq!(forked_status.damaged_roots, 1);
    assert!(matches!(env.push(&origin), Err(RemoteError::Diverged(_))));
    assert!(matches!(
        env.pull(&mut origin),
        Err(RemoteError::Diverged(_))
    ));
    let forked_verify = env.verify(&origin, false);
    assert!(
        forked_verify
            .problems
            .iter()
            .any(|problem| problem.contains("different saves")),
        "{forked_verify:?}"
    );
    assert!(
        forked_verify
            .problems
            .iter()
            .any(|problem| problem.contains(&junk_name)),
        "{forked_verify:?}"
    );

    // An md5-mismatched root record is also counted by status and listed by verify.
    let bad_md5_name = root_record_name(origin.head.number + 1, &[0xbb; 16]);
    env.fake
        .insert(&roots_folder, &bad_md5_name, None, b"wrong-md5-bytes");
    assert_eq!(env.status(&origin).damaged_roots, 2);
    let verified = env.verify(&origin, false);
    assert!(
        verified
            .problems
            .iter()
            .any(|problem| problem.contains(&bad_md5_name) && problem.contains("damaged")),
        "{verified:?}"
    );
}

#[test]
fn bootstrap_with_wrong_passphrase_still_fails_with_auth_when_no_root_authenticates() {
    let env = Env::new();
    let mut origin = Store::origin("r8-wrong-pass-origin");
    env.push(&origin).unwrap();
    origin.write("b.txt", content(60, 10));
    env.push(&origin).unwrap();

    // Add a junk top record too: with a wrong passphrase, zero records
    // authenticate, so bootstrap must still classify it as RemoteError::Auth.
    let roots_folder = env.named(".zr")[0].parents[0].clone();
    let junk = &[b'x'; ROOT_RECORD_LEN as usize];
    let junk_name = root_record_name(u64::MAX, &md5_bytes(junk));
    env.fake.insert(&roots_folder, &junk_name, None, junk);

    let dir = TestDir::new("r8-wrong-pass-replica");
    let base = dir.path().join("store");
    std::fs::create_dir_all(&base).unwrap();
    let found = remote_key(&env.remote()).unwrap();
    let wrong_key = StoreKey::random();
    let mut state = RemoteState::open(&dir.path().join("state"), &env.folder).unwrap();
    let notes: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let log = |message: &str| lock(&notes).push(message.to_string());
    let remote = Remote {
        provider: &env.drive,
        folder_id: &env.folder,
        log: &log,
    };
    let error = bootstrap(&remote, &base, "replica", &wrong_key, &found, &mut state).unwrap_err();
    assert!(
        matches!(&error, RemoteError::Auth(message) if message.contains("check the passphrase")),
        "expected Auth with passphrase hint, got {error}"
    );
    assert_eq!(std::fs::read_dir(&base).unwrap().count(), 0);
    let notes = notes.into_inner().unwrap();
    assert!(
        notes
            .iter()
            .all(|note| !note.contains("ignoring unauthenticatable")),
        "wrong-passphrase bootstrap should not warn as if skipping records: {notes:?}"
    );

    // When the remote holds ONLY an unauthenticatable root record (no valid
    // save at all), bootstrap still returns Auth while an unlocked
    // replica sees RemoteEmpty with damaged_roots == 1 and can push to heal it.
    for file in env.named(".zr") {
        if file.name != junk_name {
            env.fake.remove(&file.id);
        }
    }
    let only_junk_dir = TestDir::new("r8-only-junk-bootstrap");
    let (only_junk_dir, only_junk_err) = env
        .bootstrap_into(only_junk_dir, PASSPHRASE)
        .map(|_| panic!("remote with only unauthenticatable root must not bootstrap"))
        .unwrap_err();
    assert!(
        matches!(only_junk_err, RemoteError::Auth(_)),
        "{only_junk_err}"
    );
    assert_eq!(
        std::fs::read_dir(only_junk_dir.path().join("store"))
            .unwrap()
            .count(),
        0
    );

    // Clear origin's cached synced head so status/verify/push rely on roots/.
    {
        let mut state = origin.state(&env.folder);
        state.record.synced = None;
        state.save().unwrap();
    }
    let empty_status = env.status(&origin);
    assert_eq!(empty_status.relation, Relation::RemoteEmpty);
    assert_eq!(empty_status.remote, None);
    assert_eq!(empty_status.damaged_roots, 1);
    let empty_verify = env.verify(&origin, false);
    assert_eq!(empty_verify.number, None);
    assert!(
        empty_verify.problems.iter().any(
            |problem| problem.contains(&junk_name) && problem.contains("does not authenticate")
        ),
        "{empty_verify:?}"
    );
    let healed = env.push(&origin).unwrap();
    assert_eq!(healed.number, origin.head.number);
    assert_eq!(env.status(&origin).relation, Relation::Equal);
    assert_eq!(env.status(&origin).damaged_roots, 1);
}

#[test]
fn a_download_refuses_early_when_the_disk_has_too_little_space() {
    fn assert_refused(result: Result<PullReport, RemoteError>, needed: u64, free: u64) {
        let Err(RemoteError::Local(message)) = result else {
            panic!("expected RemoteError::Local, got {result:?}");
        };
        let required = needed + INCOMING_FREE_RESERVE;
        for bytes in [required, needed, free] {
            assert!(message.contains(&format!("{bytes} bytes")), "{message}");
        }
    }
    let env = Env::new();
    let mut origin = Store::origin("space-origin");
    let size = |origin: &Store| {
        std::fs::metadata(origin.save_path(&origin.head))
            .unwrap()
            .len()
    };
    let mut sizes = vec![size(&origin)];
    env.push(&origin).unwrap();
    let mut older = env.clone_store("space-older");
    let old_contents = older.contents();
    for (name, len) in [("b.bin", 8_192), ("c.bin", 12_288)] {
        origin.write(name, content(81, len));
        sizes.push(size(&origin));
    }
    env.push(&origin).unwrap();
    // The newest save tells which other ones are needed.
    let newest = *sizes.last().unwrap();
    let partial_len = |base: &Path| -> u64 {
        let partial = base.join(store::STORE_DIR).join("incoming.partial");
        std::fs::read_dir(partial)
            .map(|files| {
                files
                    .map(|file| file.unwrap().metadata().unwrap().len())
                    .sum()
            })
            .unwrap_or(0)
    };

    let dir = TestDir::new("space-first");
    let base = dir.path().join("store");
    std::fs::create_dir_all(&base).unwrap();
    let found = remote_key(&env.remote()).unwrap();
    let mut state = RemoteState::open(&dir.path().join("state"), &env.folder).unwrap();
    let mut first = || {
        bootstrap(
            &env.remote(),
            &base,
            "replica",
            &origin.key,
            &found,
            &mut state,
        )
    };
    let low = FreeBytesGuard::new(1024);
    assert_refused(first(), newest, 1024);
    assert_eq!(partial_len(&base), 0);
    drop(low);

    // What an interrupted download left does not need the space again.
    let failing = FaultInjectionGuard::fail_at_matching(
        DurabilityCheckpoint::new(DurabilityEvent::Write, "received save"),
        2,
    );
    first().unwrap_err();
    drop(failing);
    let partial = names(&base.join(store::STORE_DIR).join("incoming.partial"));
    assert!(partial.contains(&origin.head.file_name()), "{partial:?}");
    let missing = |(save, _): &(&SaveId, &u64)| !partial.contains(&save.file_name());
    let order = saves(&origin);
    let needed: u64 = order
        .iter()
        .zip(&sizes)
        .filter(missing)
        .map(|(_, size)| size)
        .sum();
    assert!(needed > 0, "{partial:?}");
    let required = needed + INCOMING_FREE_RESERVE;
    let low = FreeBytesGuard::new(required - 1);
    assert_refused(first(), needed, required - 1);
    drop(low);
    let exact = FreeBytesGuard::new(required);
    assert_eq!(first().unwrap().outcome, PullOutcome::Bootstrapped);
    drop(exact);
    drop(state);
    assert_eq!(Store::open(dir, &origin.key).contents(), origin.contents());

    let low = FreeBytesGuard::new(512);
    assert_refused(env.pull(&mut older), newest, 512);
    assert_eq!(partial_len(&older.base), 0);
    older.reload();
    assert_eq!(older.contents(), old_contents);
    drop(low);
    assert_eq!(env.pull(&mut older).unwrap().outcome, PullOutcome::Advanced);
    assert_eq!(older.contents(), origin.contents());
}

#[test]
fn a_compacted_store_syncs_like_any_other() {
    let env = Env::new();
    let mut origin = Store::origin("compacted-origin");
    env.push(&origin).unwrap();
    let mut replica = env.clone_store("compacted-replica");
    for seed in 1..6 {
        origin.write("big.bin", content(seed, 300_000));
        env.push(&origin).unwrap();
    }
    let contents = origin.contents();
    let before = saves(&origin);
    origin.compact();
    assert_eq!(origin.contents(), contents);
    let after = saves(&origin);
    assert!(after.len() < before.len(), "{before:?} => {after:?}");
    assert_eq!(env.status(&origin).relation, Relation::LocalAhead);

    // The replica still has only the first save.
    assert_eq!(env.status(&replica).relation, Relation::RemoteAhead);
    env.push(&origin).unwrap();
    let report = env.pull(&mut replica).unwrap();
    assert_eq!(report.outcome, PullOutcome::Advanced);
    assert_eq!(replica.contents(), contents);
    let fresh = env.clone_store("compacted-fresh");
    assert_eq!(fresh.contents(), contents);
    assert_eq!(saves(&fresh), after, "only needed saves are downloaded");
    for store in [&origin, &replica, &fresh] {
        let problems = env.verify(store, true).problems;
        assert!(problems.is_empty(), "{problems:?}");
    }

    replica.write("c.txt", content(9, 10));
    env.push(&replica).unwrap();
    env.pull(&mut origin).unwrap();
    assert_eq!(origin.contents(), replica.contents());
}

/// The newest save on the remote can be one that a computer has set aside.
#[test]
fn a_compaction_does_not_hide_that_the_remote_is_behind() {
    let env = Env::new();
    let mut origin = Store::origin("behind-origin");
    env.push(&origin).unwrap();
    let published = origin.head;
    for seed in 1..4 {
        origin.write("big.bin", content(seed, 300_000));
        origin.write("a.txt", content(seed, 400));
    }
    origin.compact();
    assert!(!saves(&origin).contains(&published));
    assert_eq!(env.status(&origin).relation, Relation::LocalAhead);
    assert_eq!(
        env.pull(&mut origin).unwrap().outcome,
        PullOutcome::LocalAhead
    );
    let pushed = env.push(&origin).unwrap();
    assert_eq!(pushed.previous, Some(published.number));
    assert_eq!(pushed.saves, saves(&origin).len());
    let problems = env.verify(&origin, true).problems;
    assert!(problems.is_empty(), "{problems:?}");
}

/// Cut or altered copies are only found while downloading, and then only the
/// saves in them come from another pack.
#[test]
fn a_damaged_copy_is_replaced_by_the_one_in_another_pack() {
    let env = Env::new();
    let mut origin = Store::origin("copies-origin");
    for seed in 1..5 {
        origin.write(&format!("{seed}.bin"), content(seed, 100_000));
    }
    env.push(&origin).unwrap();
    let pack = only_pack(&env);
    let PackHeader { entries, .. } =
        parse_pack_header(&pack.content, pack.content.len() as u64).unwrap();
    // Another pack holds the same saves in the opposite order. In each of the
    // two packs another save is damaged.
    let saves: Vec<(SaveId, Vec<u8>)> = entries
        .iter()
        .rev()
        .map(|entry| {
            let at = entry.offset as usize;
            let bytes = pack.content[at..at + entry.len as usize].to_vec();
            (entry.save, bytes)
        })
        .collect();
    let list: Vec<_> = saves
        .iter()
        .map(|(save, bytes)| (*save, bytes.len() as u64))
        .collect();
    let mut other = encode_pack_header(0, &list).unwrap();
    for (at, (_, bytes)) in saves.iter().enumerate() {
        let start = other.len();
        other.extend_from_slice(bytes);
        if at == 0 {
            other[start + 70_000] ^= 1;
        }
    }
    let mut first = pack.content.clone();
    first[entries[1].offset as usize + 50] ^= 1;
    env.fake.remove(&pack.id);
    for bytes in [&first, &other] {
        let name = pack_name(&md5_bytes(bytes), bytes.len() as u64);
        env.fake.insert(&pack.parents[0], &name, None, bytes);
    }

    let problems = env.verify(&origin, true).problems;
    assert_eq!(problems.len(), 2, "{problems:?}");
    let replica = env.clone_store("copies-replica");
    assert_eq!(replica.contents(), origin.contents());
}
