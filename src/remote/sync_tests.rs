// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

use super::*;
use crate::crypto::{KeyFile, StoreKey, save_key_file};
use crate::fault::{DurabilityCheckpoint, DurabilityEvent, FaultInjectionGuard};
use crate::remote::TestDir;
use crate::remote::cli::unlock_remote;
use crate::remote::fake::{FakeDrive, Fault, Op, REFRESH_TOKEN, ROOT_ID};
use crate::remote::gdrive::{FOLDER_MIME, GoogleDrive};
use crate::remote::oauth::{Endpoints, RefreshTokenSource, test_client};
use crate::store::testing::{
    cheap_kdf, commit_index, empty_index, file_entry, load, read_file_range, recover, with_objects,
    write_file_range,
};
use crate::store::{FileContent, FileIndex, InodeKind};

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

    /// Fills a new empty directory from the remote, as a first pull does.
    fn bootstrap_into(
        &self,
        dir: TestDir,
        passphrase: &str,
    ) -> Result<Store, (TestDir, RemoteError)> {
        let base = dir.path().join("store");
        std::fs::create_dir_all(&base).unwrap();
        let found = remote_key(&self.remote()).unwrap();
        let key = match unlock_remote(&found.bytes, passphrase) {
            Ok(key) => key,
            Err(error) => return Err((dir, error)),
        };
        let mut state = RemoteState::open(&dir.path().join("state"), &self.folder).unwrap();
        match bootstrap(&self.remote(), &base, "replica", &key, &found, &mut state) {
            Ok(report) => {
                assert_eq!(report.outcome, PullOutcome::Bootstrapped);
                drop(state);
                Ok(Store::open(dir, &key))
            }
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
    pub(crate) pin: NamespacePin,
    pub(crate) head: CommitState,
    index: FileIndex,
    contents: BTreeMap<String, Vec<u8>>,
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
        let mut index = empty_index();
        for (name, plaintext) in files {
            put_file(&base, &key, &mut index, name, plaintext);
        }
        let head = commit_index(&base, &key, &index, None).unwrap();
        index.committed(BTreeMap::new());
        Self {
            kdf_bytes: std::fs::read(base.join("_kdf.json")).unwrap(),
            pin: NamespacePin::capture(&base).unwrap(),
            dir,
            base,
            key,
            head,
            index,
            contents: files
                .iter()
                .map(|(name, plaintext)| (name.to_string(), plaintext.clone()))
                .collect(),
        }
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
        recover(&base, key).unwrap();
        let (head, _) = with_objects(&base, key, replica::local_head).unwrap();
        let mut store = Self {
            kdf_bytes: std::fs::read(base.join("_kdf.json")).unwrap(),
            pin: NamespacePin::capture(&base).unwrap(),
            dir,
            base,
            key: key.clone(),
            head,
            index: empty_index(),
            contents: BTreeMap::new(),
        };
        store.reload();
        store
    }

    /// Re-reads the head and files after a pull.
    pub(crate) fn reload(&mut self) {
        let (index, head) = load(&self.base, &self.key).unwrap();
        self.contents = index
            .iter()
            .filter(|(_, entry)| entry.kind == InodeKind::File)
            .map(|(_, entry)| {
                let len = usize::try_from(entry.size).unwrap();
                let plaintext =
                    read_file_range(&self.base, &self.key, &entry.content, entry.size, 0, len)
                        .unwrap();
                (entry.name.clone(), plaintext)
            })
            .collect();
        self.head = head;
        self.index = index;
    }

    pub(crate) fn write(&mut self, name: &str, plaintext: Vec<u8>) {
        put_file(&self.base, &self.key, &mut self.index, name, &plaintext);
        self.head = commit_index(&self.base, &self.key, &self.index, Some(&self.head)).unwrap();
        self.index.committed(BTreeMap::new());
        self.contents.insert(name.to_string(), plaintext);
    }

    pub(crate) fn contents(&self) -> BTreeMap<String, Vec<u8>> {
        self.contents.clone()
    }

    pub(crate) fn local(&self) -> LocalStore<'_> {
        LocalStore {
            base: &self.base,
            key: &self.key,
            kdf_bytes: &self.kdf_bytes,
            pin: &self.pin,
            display: "test-store",
        }
    }

    pub(crate) fn state(&self, folder: &str) -> RemoteState {
        RemoteState::open(&self.dir.path().join("state"), folder).unwrap()
    }
}

/// Stores `plaintext` as the whole content of `name`.
pub(crate) fn put_file(
    base: &Path,
    key: &StoreKey,
    index: &mut FileIndex,
    name: &str,
    plaintext: &[u8],
) {
    let (content, size) =
        write_file_range(base, key, &FileContent::Zeros, 0, 0, plaintext).unwrap();
    match index.child(1, name) {
        Some(inode) => {
            let entry = index.get_mut(inode).unwrap();
            entry.content = content;
            entry.size = size;
        }
        None => {
            index.create(file_entry(name, &content, size));
        }
    }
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
        "objects": report.objects,
        "packs": report.packs,
        "bytes": report.bytes,
        "elapsed_ms": elapsed.as_secs_f64() * 1000.0,
        "per_object_us": elapsed.as_secs_f64() * 1e6 / report.objects.max(1) as f64,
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
    assert_eq!(report.number, origin.head.number());
    assert_eq!(report.previous, None);
    assert_eq!((report.packs, report.up_to_date), (1, false));
    assert!(report.objects >= 4, "{report:?}");

    let replica = env.clone_store("round-trip-replica");
    assert_eq!(replica.contents(), origin.contents());
    assert_eq!(replica.head.generation, origin.head.generation);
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
    assert_eq!(root_records(&env, origin.head.number()), 1);
}

#[test]
fn incremental_push_and_pull_fast_forward_several_generations_both_ways() {
    let env = Env::new();
    let mut origin = Store::origin("incremental-origin");
    env.push(&origin).unwrap();
    let mut replica = env.clone_store("incremental-replica");
    let first = origin.head.number();

    origin.write("b.txt", content(3, 5_000));
    origin.write("a.txt", content(4, 70_000));
    let pushed = env.push(&origin).unwrap();
    assert_eq!(
        (pushed.previous, pushed.generations, pushed.packs),
        (Some(first), 2, 1)
    );

    let pulled = env.pull(&mut replica).unwrap();
    assert_eq!(pulled.outcome, PullOutcome::Advanced);
    assert_eq!(
        (pulled.generations, pulled.packs),
        (2, 1),
        "only the new pack is fetched"
    );
    assert_eq!(pulled.number, origin.head.number());
    assert_eq!(replica.contents(), origin.contents());

    replica.write("c.txt", content(5, 1));
    env.push(&replica).unwrap();
    let back = env.pull(&mut origin).unwrap();
    assert_eq!((back.outcome, back.generations), (PullOutcome::Advanced, 1));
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
fn pull_without_a_remote_store_is_not_found() {
    let env = Env::new();
    let mut origin = Store::origin("empty-remote");
    assert!(matches!(
        env.pull(&mut origin),
        Err(RemoteError::NotFound(_))
    ));
    assert_eq!(env.status(&origin).relation, Relation::NoRemoteStore);
}

#[test]
fn a_damaged_pack_is_reported_and_its_objects_are_uploaded_again() {
    let env = Env::new();
    let mut origin = Store::origin("damaged-origin");
    let first = env.push(&origin).unwrap();
    let pack = only_pack(&env);
    let mut damaged = pack.content.clone();
    damaged[100] ^= 0xff;
    env.fake.overwrite(&pack.id, &damaged);

    let report = env.verify(&origin, false);
    assert!(
        report
            .problems
            .iter()
            .any(|problem| problem.contains("damaged")),
        "{report:?}"
    );
    assert!(
        report
            .problems
            .iter()
            .any(|problem| problem.contains("no intact pack")),
        "{report:?}"
    );

    let push_with_notes = |store: &Store| -> (PushReport, PushWalkProbe, Vec<String>) {
        let notes: Mutex<Vec<String>> = Mutex::new(Vec::new());
        let log = |message: &str| lock(&notes).push(message.to_string());
        let remote = Remote {
            provider: &env.drive,
            folder_id: &env.folder,
            log: &log,
        };
        let probe = PushWalkProbeGuard::new();
        let pushed = push(&remote, &store.local(), &mut store.state(&env.folder)).unwrap();
        let snap = probe.snapshot();
        (pushed, snap, notes.into_inner().unwrap())
    };

    // Push 2: the damaged pack forces an Origin walk and re-uploads its objects.
    origin.write("b.txt", content(14, 10));
    let (repaired, walk2, notes2) = push_with_notes(&origin);
    assert!(
        repaired.objects > first.objects,
        "{repaired:?} vs {first:?}"
    );
    assert!(walk2.took_origin_repair, "{walk2:?}");
    assert_eq!(walk2.walked_generations, vec![1, 2]);
    assert!(
        notes2
            .iter()
            .any(|note| note.contains("re-uploading the objects of damaged remote packs")),
        "{notes2:?}"
    );
    let cache2 = origin.state(&env.folder).load_pack_cache().unwrap();
    let comp2 = cache2.compensated_damaged.as_ref().unwrap();
    assert_eq!(comp2.generation_number, origin.head.number());
    assert!(comp2.packs.contains(&pack.name));

    let replica = env.clone_store("damaged-replica");
    assert_eq!(replica.contents(), origin.contents());
    let report = env.verify(&origin, true);
    assert_eq!(report.problems.len(), 1, "{report:?}");

    // Push 3: the already-compensated damaged pack takes the Ancestor fast path
    // without walking any generation below the synced head or printing the note.
    let packs_before_push3: HashSet<String> =
        env.named(".zpk").into_iter().map(|file| file.id).collect();
    origin.write("c.txt", content(15, 10));
    let (push3, walk3, notes3) = push_with_notes(&origin);
    assert!(!push3.up_to_date);
    assert!(!walk3.took_origin_repair, "{walk3:?}");
    assert_eq!(walk3.walked_generations, vec![3]);
    assert!(
        notes3
            .iter()
            .all(|note| !note.contains("re-uploading the objects of damaged remote packs")),
        "fast-path push should not print re-upload note: {notes3:?}"
    );
    let report = env.verify(&origin, true);
    assert_eq!(report.problems.len(), 1, "{report:?}");

    // Corrupting a second pack triggers Origin compensation again.
    let pack3 = env
        .named(".zpk")
        .into_iter()
        .find(|file| !packs_before_push3.contains(&file.id))
        .expect("push 3 pack");
    let mut damaged3 = pack3.content.clone();
    damaged3[64] ^= 0xff;
    env.fake.overwrite(&pack3.id, &damaged3);

    origin.write("d.txt", content(16, 10));
    let (push4, walk4, notes4) = push_with_notes(&origin);
    assert!(push4.objects > push3.objects, "{push4:?} vs {push3:?}");
    assert!(walk4.took_origin_repair, "{walk4:?}");
    assert_eq!(walk4.walked_generations, vec![1, 2, 3, 4]);
    assert!(
        notes4
            .iter()
            .any(|note| note.contains("re-uploading the objects of damaged remote packs")),
        "{notes4:?}"
    );
    let cache4 = origin.state(&env.folder).load_pack_cache().unwrap();
    let comp4 = cache4.compensated_damaged.as_ref().unwrap();
    assert_eq!(comp4.generation_number, origin.head.number());
    assert!(comp4.packs.contains(&pack.name));
    assert!(comp4.packs.contains(&pack3.name));

    // Push 5: both damaged packs are now compensated -> back to Ancestor fast path.
    origin.write("e.txt", content(17, 10));
    let (_, walk5, notes5) = push_with_notes(&origin);
    assert!(!walk5.took_origin_repair, "{walk5:?}");
    assert_eq!(walk5.walked_generations, vec![5]);
    assert!(
        notes5
            .iter()
            .all(|note| !note.contains("re-uploading the objects of damaged remote packs")),
        "{notes5:?}"
    );
    let report = env.verify(&origin, true);
    assert_eq!(report.problems.len(), 2, "{report:?}");

    // A second replica without a compensated cache walks Origin once to verify
    // everything is already intact, prints no re-upload note (0 objects re-uploaded),
    // and then takes the Ancestor fast path on its next push.
    let mut peer = env.clone_store("damaged-peer");
    peer.write("f.txt", content(18, 10));
    let (_, walk6, notes6) = push_with_notes(&peer);
    assert!(walk6.took_origin_repair, "{walk6:?}");
    assert_eq!(walk6.walked_generations, vec![1, 2, 3, 4, 5, 6]);
    assert!(
        notes6
            .iter()
            .all(|note| !note.contains("re-uploading the objects of damaged remote packs")),
        "Origin verification with 0 re-uploaded objects must not print note: {notes6:?}"
    );

    peer.write("g.txt", content(19, 10));
    let (_, walk7, notes7) = push_with_notes(&peer);
    assert!(!walk7.took_origin_repair, "{walk7:?}");
    assert_eq!(walk7.walked_generations, vec![7]);
    assert!(
        notes7
            .iter()
            .all(|note| !note.contains("re-uploading the objects of damaged remote packs")),
        "{notes7:?}"
    );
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
        Ok(_) => panic!("bootstrapped without the objects"),
        Err(failure) => failure,
    };
    assert!(matches!(error, RemoteError::NotFound(_)), "{error}");
    let base = dir.path().join("store");
    assert!(bootstrap_pending(&base).unwrap());
    assert!(replica::read_root_bytes(&base).unwrap().is_none());

    env.fake.overwrite(&pack.id, &pack.content);
    let replica = env
        .bootstrap_into(dir, PASSPHRASE)
        .map_err(|(_, error)| error)
        .unwrap();
    assert_eq!(replica.contents(), origin.contents());
    assert!(!bootstrap_pending(&replica.base).unwrap());
}

/// The local object files of the store at `base`.
pub(crate) fn object_files(base: &Path) -> std::collections::BTreeSet<PathBuf> {
    let objects = store::namespace_directory(base).join(store::OBJECTS_DIRECTORY);
    std::fs::read_dir(objects)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect()
}

/// Leaves the object file at `path` as power loss before its barrier can:
/// cut short, or at full length but zeroed. Its torn bytes.
pub(crate) fn tear(path: &Path, cut: bool) -> Vec<u8> {
    use std::os::unix::fs::FileExt as _;
    let len = std::fs::metadata(path).unwrap().len();
    let file = OpenOptions::new().write(true).open(path).unwrap();
    if cut {
        file.set_len(len / 2).unwrap();
    } else {
        file.write_all_at(&vec![0; len as usize], 0).unwrap();
    }
    std::fs::read(path).unwrap()
}

/// The bytes kept under `state/damaged`, sorted.
pub(crate) fn damaged_evidence(state: &Path) -> Vec<Vec<u8>> {
    let dir = state.join("damaged");
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut kept: Vec<Vec<u8>> = entries
        .map(|entry| {
            use std::os::unix::fs::PermissionsExt as _;
            let path = entry.unwrap().path();
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "{}", path.display());
            std::fs::read(path).unwrap()
        })
        .collect();
    kept.sort();
    kept
}

/// Every replicated object is installed before the one barrier, and the
/// barrier precedes the publication `published` names.
fn assert_one_barrier_before(checkpoints: &[DurabilityCheckpoint], published: &str) {
    let position = |context: &str| -> Vec<(usize, DurabilityEvent)> {
        checkpoints
            .iter()
            .enumerate()
            .filter(|(_, checkpoint)| checkpoint.context == context)
            .map(|(index, checkpoint)| (index, checkpoint.event))
            .collect()
    };
    let installs = position(replica::INSTALL_CONTEXT);
    assert!(!installs.is_empty(), "{checkpoints:?}");
    assert!(
        installs
            .iter()
            .all(|(_, event)| *event != DurabilityEvent::DirectorySync),
        "an install syncs its directory: {checkpoints:?}"
    );
    let barriers = position(replica::SYNC_INSTALLED_CONTEXT);
    assert_eq!(
        barriers,
        vec![(barriers[0].0, DurabilityEvent::DirectorySync)],
        "{checkpoints:?}"
    );
    let barrier = barriers[0].0;
    assert!(installs.iter().all(|(index, _)| *index < barrier));
    let publication = *position(published)
        .first()
        .unwrap_or_else(|| panic!("no {published:?} in {checkpoints:?}"));
    assert!(barrier < publication.0, "{checkpoints:?}");
}

#[test]
fn a_pull_makes_its_objects_durable_with_one_barrier_before_publishing() {
    let env = Env::new();
    let mut origin = Store::origin("barrier-origin");
    env.push(&origin).unwrap();

    let recorder = FaultInjectionGuard::record();
    let mut replica = env.clone_store("barrier-replica");
    assert_one_barrier_before(&recorder.checkpoints(), "publish replicated root");

    origin.write("b.txt", content(3, 5_000));
    origin.write("c.txt", content(4, 90_000));
    env.push(&origin).unwrap();
    let recorder = FaultInjectionGuard::record();
    assert_eq!(
        env.pull(&mut replica).unwrap().outcome,
        PullOutcome::Advanced
    );
    assert_one_barrier_before(&recorder.checkpoints(), "publish authenticated manifest");
    drop(recorder);
    assert_eq!(replica.contents(), origin.contents());
}

#[test]
fn torn_objects_of_an_interrupted_pull_are_kept_as_evidence_and_replaced() {
    let env = Env::new();
    let mut origin = Store::origin("torn-pull-origin");
    env.push(&origin).unwrap();
    let mut replica = env.clone_store("torn-pull-replica");
    let old = replica.contents();
    let before = object_files(&replica.base);
    origin.write("b.txt", content(3, 5_000));
    origin.write("c.txt", content(4, 90_000));
    env.push(&origin).unwrap();

    let failing = FaultInjectionGuard::fail_at_matching(
        DurabilityCheckpoint::new(DurabilityEvent::FileSync, replica::INSTALL_CONTEXT),
        3,
    );
    let error = env.pull(&mut replica).unwrap_err();
    drop(failing);
    assert!(error.to_string().contains("injected crash"), "{error}");
    assert_eq!(replica.contents(), old, "nothing was published");
    let installed: Vec<_> = object_files(&replica.base)
        .difference(&before)
        .cloned()
        .collect();
    assert_eq!(installed.len(), 3, "{installed:?}");
    let mut torn = vec![tear(&installed[0], true), tear(&installed[1], false)];
    torn.sort();

    assert_eq!(
        env.pull(&mut replica).unwrap().outcome,
        PullOutcome::Advanced
    );
    assert_eq!(replica.contents(), origin.contents());
    assert_eq!(
        damaged_evidence(&replica.dir.path().join("state")),
        torn,
        "exactly the torn objects are kept; the intact one is reused"
    );
    assert!(env.verify(&replica, true).problems.is_empty());
}

#[test]
fn torn_objects_of_an_interrupted_bootstrap_are_replaced_when_it_resumes() {
    let env = Env::new();
    let origin = Store::origin("torn-bootstrap-origin");
    env.push(&origin).unwrap();

    let failing = FaultInjectionGuard::fail_at_matching(
        DurabilityCheckpoint::new(DurabilityEvent::FileSync, replica::INSTALL_CONTEXT),
        2,
    );
    let (dir, error) = match env.bootstrap_into(TestDir::new("torn-bootstrap"), PASSPHRASE) {
        Ok(_) => panic!("the bootstrap ignored its injected failure"),
        Err(failure) => failure,
    };
    drop(failing);
    assert!(error.to_string().contains("injected crash"), "{error}");
    let base = dir.path().join("store");
    assert!(bootstrap_pending(&base).unwrap());
    assert!(replica::read_root_bytes(&base).unwrap().is_none());
    let installed: Vec<_> = object_files(&base).into_iter().collect();
    assert_eq!(installed.len(), 2, "{installed:?}");
    let torn = tear(&installed[1], true);

    let state = dir.path().join("state");
    let replica = env
        .bootstrap_into(dir, PASSPHRASE)
        .map_err(|(_, error)| error)
        .unwrap();
    assert_eq!(replica.contents(), origin.contents());
    assert!(!bootstrap_pending(&replica.base).unwrap());
    assert_eq!(damaged_evidence(&state), vec![torn]);
}

#[test]
fn object_digests_reject_a_consistently_named_but_corrupted_pack() {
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
        Ok(_) => panic!("installed a corrupted object"),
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
    assert_eq!(root_records(&env, origin.head.number() - 1), 1);
    assert_eq!(root_records(&env, origin.head.number()), 1);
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
    assert_eq!(root_records(&env, origin.head.number()), 1);

    for _ in 0..10 {
        env.fake.fault(Op::List, Fault::ListLag);
    }
    assert!(env.push(&origin).unwrap().up_to_date);
    env.drain_faults();
    assert_eq!(root_records(&env, origin.head.number()), 1);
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
    assert!(report.objects >= 4, "{report:?}");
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
    assert_eq!(env.push(&origin).unwrap().number, origin.head.number());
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
    assert_eq!(report.number, Some(origin.head.number()));
    assert_eq!((report.generations, report.packs), (2, 2));
    assert!(report.objects >= 6, "{report:?}");
}

pub(crate) fn check_fresh_verification(
    remote: &Remote<'_>,
    origin: &Store,
    id: &str,
    bytes: &[u8],
    take_reads: impl Fn() -> Vec<usize>,
    corrupt: impl Fn(),
) {
    let state = origin.state(remote.folder_id);
    let incoming = state.incoming_dir();
    let path = incoming_pack_path(&incoming, id);
    assert!(bytes.len() > HEADER_PROBE as usize);
    let interrupted = incoming.join(format!("{VERIFY_PREFIX}{}", hex(&[42; 16])));
    std::fs::write(&interrupted, bytes).unwrap();
    let report = verify(remote, &origin.local(), &state, false).unwrap();
    assert!(report.problems.is_empty(), "{report:?}");
    assert!(interrupted.exists());
    take_reads();
    for saved in [None, Some(bytes), Some(&bytes[..123])] {
        if let Some(prefix) = saved {
            std::fs::write(&path, prefix).unwrap();
        }
        let report = verify(remote, &origin.local(), &state, true).unwrap();
        assert!(report.problems.is_empty(), "{report:?}");
        assert_eq!(take_reads(), [HEADER_PROBE as usize, bytes.len()]);
        assert_eq!(
            std::fs::read_dir(&incoming).unwrap().count(),
            usize::from(saved.is_some())
        );
        if let Some(prefix) = saved {
            assert_eq!(std::fs::read(&path).unwrap(), prefix);
        }
    }
    std::fs::write(&path, bytes).unwrap();
    corrupt();
    let report = verify(remote, &origin.local(), &state, true).unwrap();
    assert!(
        report.problems.iter().any(|issue| issue.contains("md5")),
        "{report:?}"
    );
    assert_eq!(take_reads(), [HEADER_PROBE as usize, bytes.len()]);
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    assert_eq!(std::fs::read_dir(incoming).unwrap().count(), 1);
}

#[test]
fn google_full_verify_fetches_fresh_bytes_and_preserves_pull_progress() {
    let env = Env::new();
    let origin = Store::origin("verify-google");
    env.push(&origin).unwrap();
    let pack = only_pack(&env);
    check_fresh_verification(
        &env.remote(),
        &origin,
        &pack.id,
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
fn yandex_bootstrap_uses_only_the_admitted_suffix() {
    use crate::remote::provider::RemoteProvider;
    use crate::remote::yandex_fake::FakeYandexDisk;

    let fake = FakeYandexDisk::start();
    let client = fake.client();
    let folder = "disk:/resume";
    client.resolve_folder_path(folder).unwrap();
    let remote = Remote {
        provider: &client,
        folder_id: folder,
        log: &quiet,
    };
    let origin = Store::origin("yandex-resume");
    push(&remote, &origin.local(), &mut origin.state(folder)).unwrap();
    let pack = client
        .list(&format!("{folder}/packs"))
        .unwrap()
        .pop()
        .unwrap();
    let bytes = client.download_bytes(&pack, pack.size.unwrap()).unwrap();
    let dir = TestDir::new("yandex-admission");
    let base = dir.path().join("store");
    std::fs::create_dir(&base).unwrap();
    let found = remote_key(&remote).unwrap();
    let mut state = RemoteState::open(&dir.path().join("state"), folder).unwrap();
    let path = incoming_pack_path(&state.incoming_dir(), &pack.id);
    let prefix = bytes.len() / 2;
    std::fs::write(&path, &bytes[..prefix]).unwrap();
    let needed = INCOMING_FREE_RESERVE + (bytes.len() - prefix) as u64;
    {
        let _low = FreeBytesGuard::new(needed - 1);
        let result = bootstrap(&remote, &base, "replica", &origin.key, &found, &mut state);
        assert!(matches!(result, Err(RemoteError::Local(_))), "{result:?}");
        assert!(!base.join(store::ROOT_FILE).exists());
        assert_eq!(std::fs::read(&path).unwrap(), &bytes[..prefix]);
    }
    fake.take_downloads(&pack.id);
    let _exact = FreeBytesGuard::new(needed);
    bootstrap(&remote, &base, "replica", &origin.key, &found, &mut state).unwrap();
    assert_eq!(
        fake.take_downloads(&pack.id),
        [(Some(format!("bytes={prefix}-")), bytes.len() - prefix)]
    );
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
fn a_known_record_never_hides_a_rival_generation() {
    let env = Env::new();
    let mut origin = Store::origin("rival-origin");
    env.push(&origin).unwrap();
    let mut replica = env.clone_store("rival-replica");
    origin.write("a.txt", content(23, 10));
    replica.write("a.txt", content(24, 10));
    env.push(&origin).unwrap();
    assert_eq!(env.status(&origin).relation, Relation::Equal);

    // The replica's generation of the same number, published beside it.
    let rival = replica::read_root_bytes(&replica.base).unwrap().unwrap();
    let roots = env.named(".zr")[0].parents[0].clone();
    env.fake.insert(
        &roots,
        &root_record_name(replica.head.number(), &md5_bytes(&rival)),
        None,
        &rival,
    );
    assert_eq!(replica.head.number(), origin.head.number());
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
    assert_eq!(root_records(&env, a.head.number()), 1);
    assert_eq!(root_records(&env, b.head.number()), 1);
}

#[test]
fn an_intermediate_record_on_the_same_lineage_does_not_diverge() {
    let env = Env::resumable();
    let origin = Store::origin("same-lineage-mid-origin");
    env.push(&origin).unwrap();
    let mut b = env.clone_store("same-lineage-mid-b");

    b.write("b1.bin", content(33, 300_000));
    let mid_number = b.head.number();
    let mid_generation = b.head.generation;
    let mid_bytes = replica::read_root_bytes(&b.base).unwrap().unwrap();
    let mid_md5 = md5_bytes(&mid_bytes);

    b.write("b2.txt", content(34, 10));
    env.fake
        .fault(Op::Multipart, Fault::Status(400, "badRequest"));
    assert!(matches!(env.push(&b), Err(RemoteError::Protocol(_))));

    // Publish B's own intermediate generation directly into roots/, then hide
    // it until B's confirmation listing so confirm_root must inspect it.
    let roots = env.named(".zr")[0].parents[0].clone();
    let mid_id = env.fake.insert(
        &roots,
        &root_record_name(mid_number, &mid_md5),
        None,
        &mid_bytes,
    );

    for _ in 0..5 {
        env.fake.fault(Op::List, Fault::ListLag);
    }
    let report = env.push(&b).unwrap();
    assert_eq!(env.fake.pending_faults(), 0);
    assert_eq!(report.number, b.head.number());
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
                .is_some_and(|(number, _)| number == origin.head.number())
        })
        .unwrap();
    let chain = HashMap::from([
        (origin.head.number(), origin.head.generation),
        (mid_number, mid_generation),
        (b.head.number(), b.head.generation),
    ]);
    let known = [
        KnownRecord {
            id: origin_record.id.clone(),
            authenticated: origin_record.md5().map(|md5| Authenticated {
                number: origin.head.number(),
                generation: origin.head.generation,
                md5,
            }),
        },
        KnownRecord {
            id: mid_id,
            authenticated: Some(Authenticated {
                number: mid_number,
                generation: mid_generation,
                md5: mid_md5,
            }),
        },
    ];
    let (checked, sent) = requests(&env, || {
        check_intermediate_roots(
            &env.remote(),
            &listing,
            &b.key,
            origin.head.number(),
            b.head.number(),
            &chain,
            &known,
        )
    });
    checked.unwrap();
    assert!(!sent.contains_key(&Op::Media), "{sent:?}");

    // A damaged record (whose md5 contradicts its name) is ignored.
    let damaged_id = env.fake.insert(
        &roots,
        &root_record_name(mid_number, &[0xaa; 16]),
        None,
        b"truncated-or-mismatched",
    );
    let listing_with_damaged = RemoteProvider::list(&env.drive, &roots).unwrap();
    check_intermediate_roots(
        &env.remote(),
        &listing_with_damaged,
        &b.key,
        origin.head.number(),
        b.head.number(),
        &chain,
        &known,
    )
    .unwrap();
    env.fake.remove(&damaged_id);

    // A consistently named record that fails authentication is warned and
    // ignored (safe against forgery since it cannot name a generation).
    let bogus = b"not-an-authenticated-root-record";
    let bogus_name = root_record_name(mid_number, &md5_bytes(bogus));
    env.fake.insert(&roots, &bogus_name, None, bogus);
    let listing_with_bogus = RemoteProvider::list(&env.drive, &roots).unwrap();
    let notes: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let log = |message: &str| lock(&notes).push(message.to_string());
    let remote = Remote {
        provider: &env.drive,
        folder_id: &env.folder,
        log: &log,
    };
    check_intermediate_roots(
        &remote,
        &listing_with_bogus,
        &b.key,
        origin.head.number(),
        b.head.number(),
        &chain,
        &known,
    )
    .unwrap();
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

    // B advances and publishes generation 2 (`before` for B's next push),
    // while A stays on generation 1 and commits a rival generation 2.
    b.write("b1.txt", content(40, 10));
    env.push(&b).unwrap();
    let before_number = b.head.number();
    a.write("a1.txt", content(41, 10));
    assert_eq!(a.head.number(), before_number);

    // Prepare B's generation 3 with its pack already on the remote.
    b.write("b2.bin", content(42, 300_000));
    env.fake
        .fault(Op::Multipart, Fault::Status(400, "badRequest"));
    assert!(matches!(env.push(&b), Err(RemoteError::Protocol(_))));

    // Inject A's rival root record at `before_number`.
    let roots = env.named(".zr")[0].parents[0].clone();
    let rival_bytes = replica::read_root_bytes(&a.base).unwrap().unwrap();
    let rival_md5 = md5_bytes(&rival_bytes);
    let rival_id = env.fake.insert(
        &roots,
        &root_record_name(before_number, &rival_md5),
        None,
        &rival_bytes,
    );

    // Case 1: rival at `before_number` is visible in the pre-publish listing
    // (hidden only from the initial snapshot's 3 lists). `refuse_forks` on
    // `current` must refuse before publishing B's generation 3.
    for _ in 0..3 {
        env.fake.fault(Op::List, Fault::ListLag);
    }
    let pre_result = env.push(&b);
    assert_eq!(env.fake.pending_faults(), 0);
    assert!(
        matches!(pre_result, Err(RemoteError::Diverged(_))),
        "expected Diverged on pre-publish fork at before_number, got {pre_result:?}"
    );
    assert_eq!(root_records(&env, b.head.number()), 0);

    // Case 2: rival at `before_number` is hidden until confirmation (snapshot
    // 3 lists + pre-publish 2 lists for roots and epoch folder). `confirm_root`
    // must still catch it.
    env.fake.remove(&rival_id);
    env.fake.insert(
        &roots,
        &root_record_name(before_number, &rival_md5),
        None,
        &rival_bytes,
    );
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
    assert_eq!(root_records(&env, b.head.number()), 1);
}

#[test]
fn pull_and_bootstrap_keep_a_bounded_number_of_pack_handles() {
    let env = Env::new();
    let mut origin = Store::origin("bounded-handles-origin");
    env.push(&origin).unwrap();
    let mut older = env.clone_store("bounded-handles-older");

    for gen_idx in 0u8..7 {
        origin.write(
            &format!("gen-{gen_idx}.txt"),
            content(30 + gen_idx, 128 + usize::from(gen_idx) * 32),
        );
        env.push(&origin).unwrap();
    }
    assert!(env.named(".zpk").len() >= 8);

    let bootstrap_guard = PackHandleLimitGuard::new(2);
    let fresh = env.clone_store("bounded-handles-fresh");
    assert_eq!(fresh.contents(), origin.contents());
    assert!(
        bootstrap_guard.peak() <= 2 && bootstrap_guard.peak() > 0,
        "peak handles during bootstrap: {}",
        bootstrap_guard.peak()
    );
    assert!(
        bootstrap_guard.opens() > 2,
        "expected pack handle eviction during bootstrap, got {} opens",
        bootstrap_guard.opens()
    );
    drop(bootstrap_guard);

    let pull_guard = PackHandleLimitGuard::new(2);
    let report = env.pull(&mut older).unwrap();
    assert_eq!(report.outcome, PullOutcome::Advanced);
    assert!(report.packs >= 7, "{report:?}");
    assert_eq!(older.contents(), origin.contents());
    assert!(
        pull_guard.peak() <= 2 && pull_guard.peak() > 0,
        "peak handles during pull: {}",
        pull_guard.peak()
    );
    assert!(
        pull_guard.opens() > 2,
        "expected pack handle eviction during pull, got {} opens",
        pull_guard.opens()
    );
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
    let junk = b"stray-unauthenticatable-root-record";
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
        assert_eq!(report.remote, Some(origin.head.number()));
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
    assert_eq!(report.number, Some(origin.head.number()));
    assert_eq!(report.generations, 1);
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
    assert_eq!(watched.remote, Some(origin.head.number()));

    // Push succeeds with a warning despite the u64::MAX junk record.
    origin.write("b.txt", content(51, 20));
    let notes = capture(&mut |remote| {
        let pushed = push(remote, &origin.local(), &mut origin.state(&env.folder)).unwrap();
        assert!(!pushed.up_to_date);
        assert_eq!(pushed.number, origin.head.number());
    });
    assert!(
        notes
            .iter()
            .any(|note| note.contains(&junk_name) && note.contains("unauthenticatable")),
        "{notes:?}"
    );

    // Pull on the second replica succeeds with a warning and advances to gen 2.
    let notes = capture(&mut |remote| {
        let pulled = pull(remote, &replica.local(), &mut replica.state(&env.folder)).unwrap();
        assert_eq!(pulled.outcome, PullOutcome::Advanced);
        assert_eq!(pulled.number, origin.head.number());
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
        assert_eq!(report.number, origin.head.number());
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
    let rival_bytes = replica::read_root_bytes(&replica.base).unwrap().unwrap();
    env.fake.insert(
        &roots_folder,
        &root_record_name(replica.head.number(), &md5_bytes(&rival_bytes)),
        None,
        &rival_bytes,
    );
    assert_eq!(origin.head.number(), replica.head.number());
    let forked_status = env.status(&origin);
    assert_eq!(forked_status.relation, Relation::Forked);
    assert_eq!(forked_status.remote, Some(origin.head.number()));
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
            .any(|problem| problem.contains("different generations")),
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
    let bad_md5_name = root_record_name(origin.head.number() + 1, &[0xbb; 16]);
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
    let junk = b"junk-top-root-record";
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
    // generations at all), bootstrap still returns Auth while an unlocked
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
    assert_eq!(healed.number, origin.head.number());
    assert_eq!(env.status(&origin).relation, Relation::Equal);
    assert_eq!(env.status(&origin).damaged_roots, 1);
}

#[test]
fn consumed_incoming_packs_are_evicted_during_bootstrap_and_pull() {
    let env = Env::new();
    let mut origin = Store::origin("r3-evict-origin");
    env.push(&origin).unwrap();
    let mut older = env.clone_store("r3-evict-older");
    let first_pack_bytes: u64 = env
        .named(".zpk")
        .iter()
        .map(|file| file.content.len() as u64)
        .sum();

    for gen_idx in 0u8..7 {
        origin.write(
            &format!("gen-{gen_idx}.bin"),
            content(70 + gen_idx, 4096 + usize::from(gen_idx) * 1024),
        );
        env.push(&origin).unwrap();
    }
    let packs = env.named(".zpk");
    assert!(packs.len() >= 8, "expected >= 8 packs, got {}", packs.len());
    let total_pack_bytes: u64 = packs.iter().map(|file| file.content.len() as u64).sum();
    let pulled_pack_bytes = total_pack_bytes - first_pack_bytes;

    // Bootstrap: each consumed pack is deleted from incoming/ during the walk.
    let probe = IncomingProbeGuard::new();
    let fresh = env.clone_store("r3-evict-fresh");
    let snap = probe.snapshot();
    drop(probe);
    assert_eq!(fresh.contents(), origin.contents());
    assert_eq!(snap.evictions, packs.len(), "{snap:?}");
    assert_eq!(snap.files_before_clear, 0, "{snap:?}");
    assert_eq!(snap.bytes_before_clear, 0, "{snap:?}");
    assert_eq!(snap.incoming_after_eviction.len(), packs.len(), "{snap:?}");
    assert!(
        snap.incoming_after_eviction[0] < total_pack_bytes,
        "first eviction should shrink incoming/ below total {total_pack_bytes}: {snap:?}"
    );
    assert!(
        snap.incoming_after_eviction
            .windows(2)
            .all(|pair| pair[1] < pair[0]),
        "incoming/ should shrink strictly after each pack eviction: {snap:?}"
    );
    assert_eq!(snap.incoming_after_eviction.last(), Some(&0), "{snap:?}");
    assert!(
        snap.peak_combined_bytes < total_pack_bytes + snap.installed_bytes,
        "peak combined incoming + installed ({}) should stay well below 2x ({}): {snap:?}",
        snap.peak_combined_bytes,
        total_pack_bytes + snap.installed_bytes
    );

    // Pull: older replica catches up and evicts each consumed pack during the walk.
    let probe = IncomingProbeGuard::new();
    let report = env.pull(&mut older).unwrap();
    let snap = probe.snapshot();
    drop(probe);
    assert_eq!(report.outcome, PullOutcome::Advanced);
    assert!(report.packs >= 7, "{report:?}");
    assert_eq!(older.contents(), origin.contents());
    assert_eq!(snap.evictions, report.packs, "{snap:?}");
    assert_eq!(snap.files_before_clear, 0, "{snap:?}");
    assert_eq!(snap.bytes_before_clear, 0, "{snap:?}");
    assert!(
        snap.incoming_after_eviction[0] < pulled_pack_bytes,
        "first pull eviction should shrink incoming/ below pulled total {pulled_pack_bytes}: {snap:?}"
    );
    assert!(
        snap.incoming_after_eviction
            .windows(2)
            .all(|pair| pair[1] < pair[0]),
        "incoming/ should shrink strictly during pull: {snap:?}"
    );
    assert_eq!(snap.incoming_after_eviction.last(), Some(&0), "{snap:?}");
    assert!(
        snap.peak_combined_bytes < pulled_pack_bytes + snap.installed_bytes,
        "pull peak combined ({}) should stay below 2x ({}): {snap:?}",
        snap.peak_combined_bytes,
        pulled_pack_bytes + snap.installed_bytes
    );
}

#[test]
fn pull_and_bootstrap_refuse_early_on_low_free_space_and_account_for_resumed_bytes() {
    let env = Env::new();
    let mut origin = Store::origin("r3-space-origin");
    env.push(&origin).unwrap();
    let mut older = env.clone_store("r3-space-older");
    let old_contents = older.contents();
    let first_pack_bytes: u64 = env
        .named(".zpk")
        .iter()
        .map(|file| file.content.len() as u64)
        .sum();

    origin.write("b.bin", content(81, 8_192));
    env.push(&origin).unwrap();
    origin.write("c.bin", content(82, 12_288));
    env.push(&origin).unwrap();

    let packs = env.named(".zpk");
    assert!(packs.len() >= 3, "expected >= 3 packs, got {}", packs.len());
    let total_pack_bytes: u64 = packs.iter().map(|file| file.content.len() as u64).sum();
    let pull_pack_bytes = total_pack_bytes - first_pack_bytes;

    // 1. Bootstrap refuses early with Local naming required vs available bytes.
    let dir = TestDir::new("r3-low-space-bootstrap");
    let base = dir.path().join("store");
    std::fs::create_dir_all(&base).unwrap();
    let found = remote_key(&env.remote()).unwrap();
    let key = unlock_remote(&found.bytes, PASSPHRASE).unwrap();
    let mut state = RemoteState::open(&dir.path().join("state"), &env.folder).unwrap();

    let low = FreeBytesGuard::new(1024);
    let err = bootstrap(&env.remote(), &base, "replica", &key, &found, &mut state).unwrap_err();
    let expected_required = total_pack_bytes + INCOMING_FREE_RESERVE;
    match &err {
        RemoteError::Local(message) => {
            assert!(
                message.contains(&expected_required.to_string()) && message.contains("1024"),
                "expected required ({expected_required}) and available (1024) in: {message}"
            );
        }
        other => panic!("expected RemoteError::Local, got {other:?}"),
    }
    assert_eq!(
        std::fs::read_dir(state.incoming_dir()).unwrap().count(),
        0,
        "no pack file may be created in incoming/ on early refusal"
    );
    assert!(
        object_files(&base).is_empty(),
        "no object may be installed on early refusal"
    );

    // Retry with pack headers now cached: zero pack bodies are fetched.
    let media_before = env.fake.count(Op::Media);
    let err = bootstrap(&env.remote(), &base, "replica", &key, &found, &mut state).unwrap_err();
    assert!(matches!(err, RemoteError::Local(_)), "{err:?}");
    let media_delta = env.fake.count(Op::Media) - media_before;
    assert!(
        media_delta <= 1,
        "expected at most 1 media read for the root record and 0 pack downloads, got {media_delta}"
    );
    assert_eq!(std::fs::read_dir(state.incoming_dir()).unwrap().count(), 0);
    drop(low);

    // 2. Partial pack already in incoming/ reduces required bytes on resume.
    let partial_pack = &packs[0];
    let partial_len: u64 = 256.min(partial_pack.content.len() as u64 / 2);
    assert!(partial_len > 0);
    std::fs::write(
        state
            .incoming_dir()
            .join(format!("{}.zpk", partial_pack.id)),
        &partial_pack.content[..partial_len as usize],
    )
    .unwrap();
    let remaining_bytes = total_pack_bytes - partial_len;
    let resume_required = remaining_bytes + INCOMING_FREE_RESERVE;

    let just_short = FreeBytesGuard::new(resume_required - 1);
    let err = bootstrap(&env.remote(), &base, "replica", &key, &found, &mut state).unwrap_err();
    match &err {
        RemoteError::Local(message) => {
            assert!(
                message.contains(&resume_required.to_string())
                    && message.contains(&remaining_bytes.to_string())
                    && message.contains(&(resume_required - 1).to_string()),
                "unexpected resume refusal message: {message}"
            );
        }
        other => panic!("expected RemoteError::Local, got {other:?}"),
    }
    drop(just_short);

    // Exactly enough for the remaining bytes plus reserve (less than full total + reserve) succeeds.
    let exact_fit = FreeBytesGuard::new(resume_required);
    let report = bootstrap(&env.remote(), &base, "replica", &key, &found, &mut state).unwrap();
    drop(exact_fit);
    drop(state);
    assert_eq!(report.outcome, PullOutcome::Bootstrapped);
    assert_eq!(Store::open(dir, &key).contents(), origin.contents());

    // 3. Pull refuses early before any pack download and succeeds once space is freed.
    let low_pull = FreeBytesGuard::new(512);
    let err = env.pull(&mut older).unwrap_err();
    let pull_required = pull_pack_bytes + INCOMING_FREE_RESERVE;
    match &err {
        RemoteError::Local(message) => {
            assert!(
                message.contains(&pull_required.to_string()) && message.contains("512"),
                "expected required ({pull_required}) and available (512) in: {message}"
            );
        }
        other => panic!("expected RemoteError::Local, got {other:?}"),
    }
    assert_eq!(
        std::fs::read_dir(older.state(&env.folder).incoming_dir())
            .unwrap()
            .count(),
        0,
        "pull refusal must leave incoming/ empty"
    );
    assert_eq!(older.contents(), old_contents);

    let media_before = env.fake.count(Op::Media);
    let err = env.pull(&mut older).unwrap_err();
    assert!(matches!(err, RemoteError::Local(_)), "{err:?}");
    let media_delta = env.fake.count(Op::Media) - media_before;
    assert!(
        media_delta <= 1,
        "cached-header pull refusal must download 0 packs, got {media_delta} media calls"
    );
    drop(low_pull);

    let report = env.pull(&mut older).unwrap();
    assert_eq!(report.outcome, PullOutcome::Advanced);
    assert_eq!(older.contents(), origin.contents());
}

/// The checkpoint that arrives has no window, while this computer still keeps
/// the generations of its own last compaction.
#[test]
fn a_compaction_elsewhere_does_not_stop_garbage_collection_here() {
    let compact = |store: &Store, keep_generations| {
        let options = crate::store::CompactOptions {
            keep_generations,
            evidence_only: false,
            allow_behind_remote: false,
        };
        crate::store::compact(&store.base, PASSPHRASE, options)
    };
    let collect = |store: &Store| {
        let plan = crate::store::gc_preview(&store.base, PASSPHRASE).unwrap();
        if plan.candidate_objects > 0 {
            crate::store::gc_quarantine(&store.base, PASSPHRASE, &plan.plan_id).unwrap();
        }
        plan.candidate_objects
    };
    let env = Env::new();
    let mut here = Store::create("compact-here", &[("shared.txt", content(1, 2048))]);
    here.write("shared.txt", content(2, 2048));
    here.write("shared.txt", content(3, 2048));
    assert_eq!(
        compact(&here, 2).unwrap().retained_prior_window,
        Some((2, 3))
    );
    here.reload();
    env.push(&here).unwrap();

    let mut elsewhere = env
        .bootstrap_into(TestDir::new("compact-elsewhere"), PASSPHRASE)
        .unwrap_or_else(|(_, error)| panic!("{error}"));
    elsewhere.write("shared.txt", content(5, 2048));
    env.push(&elsewhere).unwrap();
    compact(&elsewhere, 0).unwrap();
    elsewhere.reload();
    assert_eq!(env.push(&elsewhere).unwrap().number, 6);

    env.pull(&mut here).unwrap();
    assert_eq!(here.head.number(), 6);
    assert!(collect(&here) > 0);
    assert_eq!(collect(&here), 0);

    here.write("shared.txt", content(7, 2048));
    env.push(&here).unwrap();
    assert_eq!(
        compact(&here, 1).unwrap().retained_prior_window,
        Some((7, 7))
    );
    assert!(collect(&here) > 0);

    // A new computer has nothing from before the checkpoint.
    here.reload();
    env.push(&here).unwrap();
    let fresh = env
        .bootstrap_into(TestDir::new("compact-fresh"), PASSPHRASE)
        .unwrap_or_else(|(_, error)| panic!("{error}"));
    let error = compact(&fresh, 3).unwrap_err();
    assert!(error.contains("a smaller --keep-generations"), "{error}");
}

/// A second remote is behind, and the computer that compacts does not know it.
#[test]
fn garbage_collection_keeps_what_a_remote_behind_needs_after_a_compaction_elsewhere() {
    let compact = |store: &Store, keep_generations, evidence_only| {
        let options = crate::store::CompactOptions {
            keep_generations,
            evidence_only,
            allow_behind_remote: false,
        };
        crate::store::compact(&store.base, PASSPHRASE, options).unwrap()
    };
    let env = Env::new();
    let second = env.fake.insert(ROOT_ID, "second", Some(FOLDER_MIME), b"");
    let push_to_second = |store: &Store| {
        let remote = Remote {
            folder_id: &second,
            ..env.remote()
        };
        let report = push(&remote, &store.local(), &mut store.state(&second));
        report.unwrap().number
    };
    let mut here = Store::create("behind-here", &[("shared.txt", content(1, 2048))]);
    here.write("shared.txt", content(2, 2048));
    here.write("shared.txt", content(3, 2048));
    assert_eq!(push_to_second(&here), 3);
    here.write("shared.txt", content(4, 2048));
    let window = compact(&here, 2, false).retained_prior_window;
    assert_eq!(window, Some((3, 4)));
    here.reload();
    here.write("shared.txt", content(6, 2048));
    here.write("shared.txt", content(7, 2048));
    assert_eq!(env.push(&here).unwrap().number, 7);

    let mut elsewhere = env
        .bootstrap_into(TestDir::new("behind-elsewhere"), PASSPHRASE)
        .unwrap_or_else(|(_, error)| panic!("{error}"));
    compact(&elsewhere, 0, false);
    elsewhere.reload();
    assert_eq!(env.push(&elsewhere).unwrap().number, 8);

    env.pull(&mut here).unwrap();
    compact(&here, 0, true);
    let plan = crate::store::gc_preview(&here.base, PASSPHRASE).unwrap();
    assert!(plan.candidate_objects > 0);
    crate::store::gc_quarantine(&here.base, PASSPHRASE, &plan.plan_id).unwrap();
    here.reload();
    here.write("shared.txt", content(9, 2048));
    assert_eq!(push_to_second(&here), 9);

    // With every remote up to date, the next compaction gives all of it up.
    env.push(&here).unwrap();
    compact(&here, 0, false);
    let next = crate::store::gc_preview(&here.base, PASSPHRASE).unwrap();
    assert!(next.candidate_objects > plan.candidate_objects);
}

#[test]
fn compacted_lineage_push_pull_bootstrap_verify_and_behind_preflight() {
    let env = Env::new();
    let mut replica_a = Store::create("compact-remote-a", &[("shared.txt", content(1, 2048))]);

    // Push G_1..G_2 and bootstrap Replica B at G_2 so Replica B will be behind later.
    replica_a.write("shared.txt", content(2, 2048));
    assert_eq!(env.push(&replica_a).unwrap().number, 2);

    let mut replica_b = env
        .bootstrap_into(TestDir::new("compact-remote-b"), PASSPHRASE)
        .unwrap_or_else(|(_, error)| panic!("bootstrap replica_b failed: {error}"));
    assert_eq!(replica_b.head.number(), 2);

    // Advance Replica A through G_3..G_5 and push G_5 to remote.
    for seed in 3..=5u8 {
        replica_a.write("shared.txt", content(seed, 2048));
    }
    let pushed5 = env.push(&replica_a).unwrap();
    assert_eq!(pushed5.number, 5);
    let gen5_ref = replica_a.head.generation;

    // Compact Replica A (G_6, keep_generations: 0) and quarantine G_1..G_5 locally!
    let report = crate::store::compact(
        &replica_a.base,
        PASSPHRASE,
        crate::store::CompactOptions {
            keep_generations: 0,
            evidence_only: false,
            allow_behind_remote: true,
        },
    )
    .unwrap();
    assert!(report.checkpoint_created);
    assert_eq!(report.head_generation, 6);
    replica_a.reload();

    let preview = crate::store::gc_preview(&replica_a.base, PASSPHRASE).unwrap();
    assert!(preview.candidate_objects >= 5);
    let plan_id = preview.plan_id;
    crate::store::gc_quarantine(&replica_a.base, PASSPHRASE, &plan_id).unwrap();
    assert!(
        !crate::store::replica::object_exists(&replica_a.base, &replica_a.pin, &gen5_ref).unwrap(),
        "G_5 should be quarantined locally on Replica A before pushing G_6"
    );

    // Status and push on Replica A MUST succeed via ckpt.prior_head == G_5 without re-uploading chunks!
    let st = env.status(&replica_a);
    assert_eq!(st.relation, Relation::LocalAhead);
    let pushed6 = env.push(&replica_a).unwrap();
    assert_eq!(pushed6.number, 6);
    assert_eq!(
        pushed6.objects, 1,
        "pushing checkpoint G_6 should upload ONLY the new generation object (reusing index & chunks)"
    );

    // Behind Replica B (at G_2) pulls G_6 across the checkpoint using append-only remote packs!
    let pulled_b = env.pull(&mut replica_b).unwrap();
    assert_eq!(pulled_b.outcome, PullOutcome::Advanced);
    assert_eq!(replica_b.head.number(), 6);
    assert_eq!(replica_b.contents(), replica_a.contents());

    // Advance Replica A to G_7 and push.
    replica_a.write("after.txt", content(7, 1024));
    assert_eq!(env.push(&replica_a).unwrap().number, 7);

    // Fresh Replica C bootstraps at G_7: must download ONLY G_6..G_7, NOT G_1..G_5!
    let replica_c = env
        .bootstrap_into(TestDir::new("compact-remote-c"), PASSPHRASE)
        .unwrap_or_else(|(_, error)| panic!("bootstrap replica_c failed: {error}"));
    assert_eq!(replica_c.head.number(), 7);
    assert_eq!(replica_c.contents(), replica_a.contents());
    assert!(
        !crate::store::replica::object_exists(&replica_c.base, &replica_c.pin, &gen5_ref).unwrap(),
        "fresh bootstrap at G_7 must not download pre-checkpoint G_5"
    );
    let gc_c = crate::store::gc_preview(&replica_c.base, PASSPHRASE).unwrap();
    assert_eq!(gc_c.candidate_objects, 0);

    // `remote verify` (shallow and full) passes cleanly on compacted lineage!
    let v_shallow = env.verify(&replica_c, false);
    assert!(v_shallow.problems.is_empty(), "{:?}", v_shallow.problems);
    assert_eq!(v_shallow.generations, 2); // G_6 and G_7 only
    let v_full = env.verify(&replica_c, true);
    assert!(v_full.problems.is_empty(), "{:?}", v_full.problems);

    // Behind-remote preflight check: verify `synced_heads_for_store_in` detects behind state
    // when local head is ahead of synced remote head.
    let state_root = replica_a.dir.path().join("state_preflight");
    let remotes_root = state_root.join("remotes");
    let main_remote_dir = remotes_root.join("origin").join("v3-0123456789abcdef");
    let mut tracked = RemoteState::open(&main_remote_dir, &env.folder).unwrap();
    let canonical_a = std::fs::canonicalize(&replica_a.base).unwrap();
    tracked.record.synced = Some(SyncedHead {
        number: 6,
        generation: "00".repeat(48),
        record: "rec_6".to_string(),
        record_md5: None,
        encrypted_dir: canonical_a.to_string_lossy().into_owned(),
        unix_seconds: 1,
    });
    tracked.save().unwrap();
    drop(tracked);

    let matched =
        crate::remote::state::synced_heads_for_store_in(&remotes_root, &canonical_a).unwrap();
    assert_eq!(matched.len(), 1);
    assert_eq!(matched[0].remote, "origin");
    assert_eq!(matched[0].synced.number, 6);

    // Local head at 9 with remote synced at 6 needs keep_generations >= 4.
    let err = crate::store::ledger::check_behind_remotes(9, 0, &matched).unwrap_err();
    assert!(
        err.contains("remote 'origin'") && err.contains("--keep-generations 4"),
        "unexpected behind-remote error: {err}"
    );
    crate::store::ledger::check_behind_remotes(9, 4, &matched).unwrap();
    crate::store::ledger::check_behind_remotes(6, 0, &matched).unwrap();

    // A pull records the head as synced while the push of it is unconfirmed.
    let tracked = RemoteState::open(&main_remote_dir, &env.folder).unwrap();
    tracked
        .save_push_fence(&PendingPushFence::new(
            crate::remote::format::root_record_name(6, &[1; 16]),
            "rec_6".to_string(),
            0,
        ))
        .unwrap();
    let heads = || crate::remote::state::synced_heads_for_store_in(&remotes_root, &canonical_a);
    for keep_generations in [0, 9] {
        let err =
            crate::store::ledger::check_behind_remotes(6, keep_generations, &heads().unwrap())
                .unwrap_err();
        assert!(err.contains("zdrive remote push origin"), "{err}");
    }
    std::fs::write(main_remote_dir.join("push-fence.json"), b"{").unwrap();
    assert!(heads().unwrap_err().contains("push-fence.json"));
    tracked.clear_push_fence().unwrap();
    crate::store::ledger::check_behind_remotes(6, 0, &heads().unwrap()).unwrap();
}

#[test]
fn orphan_and_present_packs_are_skipped_on_subsequent_advancing_pulls() {
    let env = Env::resumable();
    let mut origin = Store::origin("r4-orphan-origin");
    env.push(&origin).unwrap();
    let pack1 = only_pack(&env);
    let mut replica_a = env.clone_store("r4-orphan-a");
    let mut replica_b = env.clone_store("r4-orphan-b");

    // Bootstrap populates present_packs with pack1.
    let cache_after_boot = replica_b.state(&env.folder).load_pack_cache().unwrap();
    assert!(cache_after_boot.present_packs.contains(&pack1.name));
    assert!(cache_after_boot.orphan_packs.is_empty());

    // Replica A uploads a >256 KiB pack via resumable upload, then fails before
    // publishing its root record (Op::Multipart), leaving an orphan pack behind.
    replica_a.write("abandoned.bin", content(90, 300_000));
    env.fake
        .fault(Op::Multipart, Fault::Status(400, "badRequest"));
    assert!(matches!(
        env.push(&replica_a),
        Err(RemoteError::Protocol(_))
    ));
    let orphan_pack = env
        .named(".zpk")
        .into_iter()
        .find(|file| file.id != pack1.id)
        .expect("orphan pack uploaded");
    let orphan_bytes = orphan_pack.content.len() as u64;

    // Origin publishes generation 2 (valid pack2).
    origin.write("b.txt", content(91, 2_000));
    env.push(&origin).unwrap();
    let pack2 = env
        .named(".zpk")
        .into_iter()
        .find(|file| file.id != pack1.id && file.id != orphan_pack.id)
        .expect("pack2 uploaded");
    let pack2_bytes = pack2.content.len() as u64;

    // First advancing pull on Replica B fetches both pack2 and the unseen orphan pack,
    // then classifies pack2 as present and orphan_pack as orphan.
    let pull1 = env.pull(&mut replica_b).unwrap();
    assert_eq!(pull1.outcome, PullOutcome::Advanced);
    assert_eq!(pull1.packs, 2, "{pull1:?}");
    assert_eq!(pull1.bytes, pack2_bytes + orphan_bytes, "{pull1:?}");
    assert_eq!(replica_b.contents(), origin.contents());
    let cache1 = replica_b.state(&env.folder).load_pack_cache().unwrap();
    assert!(cache1.present_packs.contains(&pack1.name));
    assert!(cache1.present_packs.contains(&pack2.name));
    assert!(cache1.orphan_packs.contains(&orphan_pack.name));

    // Origin publishes generation 3 (valid pack3).
    origin.write("c.txt", content(92, 3_000));
    let push3 = env.push(&origin).unwrap();
    let pack3 = env
        .named(".zpk")
        .into_iter()
        .find(|file| file.id != pack1.id && file.id != orphan_pack.id && file.id != pack2.id)
        .expect("pack3 uploaded");
    let pack3_bytes = pack3.content.len() as u64;

    // Second advancing pull on Replica B skips both present packs (no object_exists
    // stats on pack1/pack2) and the orphan pack (not re-downloaded).
    let plan_checks = PlanObjectChecksGuard::new();
    let pull2 = env.pull(&mut replica_b).unwrap();
    let checked_objects = plan_checks.count();
    drop(plan_checks);
    assert_eq!(pull2.outcome, PullOutcome::Advanced);
    assert_eq!(
        pull2.packs, 1,
        "orphan pack must not be re-downloaded: {pull2:?}"
    );
    assert_eq!(
        pull2.bytes, pack3_bytes,
        "pulled bytes must exclude the orphan pack: {pull2:?}"
    );
    assert_eq!(
        checked_objects, push3.objects,
        "plan_wanted should stat only the new pack's objects, not present/orphan packs"
    );
    assert_eq!(replica_b.contents(), origin.contents());

    // Removing the orphan pack from the remote prunes it from the side cache on
    // the next advancing pull.
    env.fake.remove(&orphan_pack.id);
    origin.write("d.txt", content(93, 1_000));
    env.push(&origin).unwrap();
    let pull3 = env.pull(&mut replica_b).unwrap();
    assert_eq!(pull3.outcome, PullOutcome::Advanced);
    assert_eq!(pull3.packs, 1);
    assert_eq!(replica_b.contents(), origin.contents());
    let cache3 = replica_b.state(&env.folder).load_pack_cache().unwrap();
    assert!(
        !cache3.orphan_packs.contains(&orphan_pack.name),
        "disappeared orphan pack should be pruned: {cache3:?}"
    );
}

#[test]
fn skipped_orphan_pack_is_lazily_downloaded_if_a_later_root_references_it() {
    let env = Env::resumable();
    let mut origin = Store::origin("r4-lazy-origin");
    env.push(&origin).unwrap();
    let mut replica = env.clone_store("r4-lazy-replica");

    // Advance origin to gen 2 and publish it.
    origin.write("b.txt", content(94, 2_000));
    env.push(&origin).unwrap();
    let known_ids: HashSet<String> = env.named(".zpk").into_iter().map(|f| f.id).collect();

    // Origin writes gen 3 (>256 KiB pack), uploads its pack, and fails on root publish.
    origin.write("late.bin", content(95, 300_000));
    env.fake
        .fault(Op::Multipart, Fault::Status(400, "badRequest"));
    assert!(matches!(env.push(&origin), Err(RemoteError::Protocol(_))));
    let late_pack = env
        .named(".zpk")
        .into_iter()
        .find(|file| !known_ids.contains(&file.id))
        .expect("late pack uploaded");
    let late_bytes = late_pack.content.len() as u64;

    // Replica pulls gen 2 while late_pack has no root yet -> late_pack is cached as orphan.
    let pull_gen2 = env.pull(&mut replica).unwrap();
    assert_eq!(pull_gen2.outcome, PullOutcome::Advanced);
    assert_eq!(pull_gen2.number, 2);
    let cache = replica.state(&env.folder).load_pack_cache().unwrap();
    assert!(
        cache.orphan_packs.contains(&late_pack.name),
        "expected {} in orphan_packs: {cache:?}",
        late_pack.name
    );

    // Origin retries push and publishes root 3 referencing late_pack.
    let retry = env.push(&origin).unwrap();
    assert_eq!(retry.number, 3);
    assert_eq!(retry.packs, 0, "late_pack is already remote");

    // Replica pulls gen 3: late_pack was skipped in prefetch, so ensure() lazily
    // downloads it once, installs its objects, and drops it from orphan_packs.
    let pull_gen3 = env.pull(&mut replica).unwrap();
    assert_eq!(pull_gen3.outcome, PullOutcome::Advanced);
    assert_eq!(pull_gen3.number, 3);
    assert_eq!(
        pull_gen3.packs, 1,
        "lazy fallback must download late_pack exactly once: {pull_gen3:?}"
    );
    assert_eq!(pull_gen3.bytes, late_bytes, "{pull_gen3:?}");
    assert_eq!(replica.contents(), origin.contents());
    let cache_after_lazy = replica.state(&env.folder).load_pack_cache().unwrap();
    assert!(
        !cache_after_lazy.orphan_packs.contains(&late_pack.name),
        "used pack must leave orphan_packs: {cache_after_lazy:?}"
    );

    // On the next advancing pull, late_pack is verified fully present and promoted
    // into present_packs without being downloaded again.
    origin.write("c.txt", content(96, 1_500));
    env.push(&origin).unwrap();
    let pull_gen4 = env.pull(&mut replica).unwrap();
    assert_eq!(pull_gen4.outcome, PullOutcome::Advanced);
    assert_eq!(pull_gen4.packs, 1, "{pull_gen4:?}");
    assert_eq!(replica.contents(), origin.contents());
    let cache_after_gen4 = replica.state(&env.folder).load_pack_cache().unwrap();
    assert!(cache_after_gen4.present_packs.contains(&late_pack.name));
    assert!(!cache_after_gen4.orphan_packs.contains(&late_pack.name));
}

#[test]
fn pack_cache_invalidates_on_bootstrap_and_layout_change() {
    let env = Env::new();
    let mut origin = Store::origin("r4-invalidate-origin");
    env.push(&origin).unwrap();
    let pack1 = only_pack(&env);

    // Seed a stale side cache in a state dir before bootstrapping a fresh store.
    let dir = TestDir::new("r4-invalidate-boot");
    let state_path = dir.path().join("state");
    let stale_pack = pack_name(&[0xee; 16], 123);
    {
        let state = RemoteState::open(&state_path, &env.folder).unwrap();
        let mut stale = PackCache::default();
        stale.present_packs.insert(stale_pack.clone());
        stale.orphan_packs.insert(pack_name(&[0xdd; 16], 456));
        stale.compensated_damaged = Some(CompensatedDamaged {
            generation_number: 99,
            generation: "ab".repeat(48),
            packs: std::collections::BTreeSet::from([pack_name(&[0xcc; 16], 789)]),
        });
        state.save_pack_cache(&stale).unwrap();
    }
    let replica = env
        .bootstrap_into(dir, PASSPHRASE)
        .map_err(|(_, error)| error)
        .unwrap();
    assert_eq!(replica.contents(), origin.contents());
    let after_boot = replica.state(&env.folder).load_pack_cache().unwrap();
    assert!(after_boot.present_packs.contains(&pack1.name));
    assert!(!after_boot.present_packs.contains(&stale_pack));
    assert!(after_boot.orphan_packs.is_empty());
    assert!(after_boot.compensated_damaged.is_none());

    // Changing the winning remote marker replaces the cached layout and clears
    // any stale pack cache entries.
    {
        let state = origin.state(&env.folder);
        let mut stale = PackCache::default();
        stale.orphan_packs.insert(stale_pack.clone());
        state.save_pack_cache(&stale).unwrap();
    }
    let ours = env.named("zdrive-remote.json").remove(0);
    let theirs = env
        .fake
        .insert(&env.folder, "zdrive-remote.json", None, &ours.content);
    assert!(theirs < ours.id);
    origin.write("b.txt", content(97, 20));
    env.push(&origin).unwrap();
    let after_layout = origin.state(&env.folder).load_pack_cache().unwrap();
    assert!(
        !after_layout.orphan_packs.contains(&stale_pack),
        "layout change must clear stale pack cache: {after_layout:?}"
    );
}
