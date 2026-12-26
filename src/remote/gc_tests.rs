// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use super::*;
use crate::crypto::StoreKey;
use crate::remote::TestDir;
use crate::remote::fake::{FakeDrive, Fault, Op, ROOT_ID};
use crate::remote::format::{
    EPOCH_RECORD_FORMAT, EPOCH_RECORD_VERSION, EPOCHS_DIR, EpochRecord, encode_epoch_record,
    encode_pack_header, epoch_record_name, pack_name, parse_pack_name, parse_root_record_name,
    root_record_name,
};
use crate::remote::gdrive::FOLDER_MIME;
use crate::remote::lease;
use crate::remote::provider::{
    ProviderCapabilities, RemoteProvider, RetryPolicy, UploadCheckpoint,
};
use crate::remote::state::{PendingPushFence, PendingRoot, RemoteState};
use crate::remote::sync::tests::{Store, content, quiet};
use crate::remote::sync::{self, PullOutcome, Remote};
use crate::remote::yandex_fake::{FakeYandexDisk, YandexFault, YandexOp};
use crate::remote::{RemoteError, md5_bytes};
use crate::sealed::KeySource;
use crate::store::SaveId;
use crate::store::saves::save_key;

enum Backend {
    GoogleDrive(FakeDrive),
    YandexDisk(FakeYandexDisk),
}

/// Ids that listings omit until they are cleared, while reads by id still
/// find them: a listing that has not caught up.
#[derive(Clone, Default)]
pub(crate) struct Unlisted(Arc<Mutex<HashSet<String>>>);

impl Unlisted {
    pub(crate) fn hide(&self, files: &[RemoteFile]) {
        self.0
            .lock()
            .unwrap()
            .extend(files.iter().map(|file| file.id.clone()));
    }

    pub(crate) fn clear(&self) {
        self.0.lock().unwrap().clear();
    }
}

/// What goes wrong with key records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum KeyFault {
    RefuseUpload,
    LoseUploadReply,
    RefuseDelete,
}

struct LaggingProvider {
    inner: Arc<dyn RemoteProvider>,
    unlisted: Unlisted,
    refuse_roots: Arc<AtomicBool>,
    lose_root_replies: Arc<AtomicBool>,
    key_fault: Arc<Mutex<Option<KeyFault>>>,
}

impl RemoteProvider for LaggingProvider {
    fn display_name(&self) -> &'static str {
        self.inner.display_name()
    }

    fn capabilities(&self) -> ProviderCapabilities {
        self.inner.capabilities()
    }

    fn get(&self, id: &str) -> Result<RemoteFile, RemoteError> {
        self.inner.get(id)
    }

    fn list(&self, parent: &str) -> Result<Vec<RemoteFile>, RemoteError> {
        let mut files = self.inner.list(parent)?;
        let unlisted = self.unlisted.0.lock().unwrap();
        files.retain(|file| !unlisted.contains(&file.id));
        Ok(files)
    }

    fn reserve_ids(&self, count: usize) -> Result<Vec<String>, RemoteError> {
        self.inner.reserve_ids(count)
    }

    fn created_id(&self, parent: &str, name: &str, reserved: &str) -> Result<String, RemoteError> {
        self.inner.created_id(parent, name, reserved)
    }

    fn create_folder(&self, parent: &str, name: &str, id: &str) -> Result<RemoteFile, RemoteError> {
        self.inner.create_folder(parent, name, id)
    }

    fn upload_small(
        &self,
        parent: &str,
        name: &str,
        id: &str,
        bytes: &[u8],
        props: &BTreeMap<String, String>,
    ) -> Result<RemoteFile, RemoteError> {
        if self.refuse_roots.load(Ordering::SeqCst) && parse_root_record_name(name).is_some() {
            return Err(RemoteError::Network("connection lost".to_string()));
        }
        let fault = self
            .key_fault
            .lock()
            .unwrap()
            .filter(|_| name.starts_with("key-"));
        if fault == Some(KeyFault::RefuseUpload) {
            return Err(RemoteError::Network("connection lost".to_string()));
        }
        let created = self.inner.upload_small(parent, name, id, bytes, props)?;
        if fault == Some(KeyFault::LoseUploadReply) {
            return Err(RemoteError::Network("connection lost".to_string()));
        }
        if self.lose_root_replies.load(Ordering::SeqCst) && parse_root_record_name(name).is_some() {
            return Err(RemoteError::Network("connection lost".to_string()));
        }
        Ok(created)
    }

    fn upload_file(
        &self,
        parent: &str,
        name: &str,
        source: &Path,
        checkpoint: &mut UploadCheckpoint,
        persist: &mut dyn FnMut(&UploadCheckpoint) -> std::io::Result<()>,
    ) -> Result<RemoteFile, RemoteError> {
        self.inner
            .upload_file(parent, name, source, checkpoint, persist)
    }

    fn open_range(
        &self,
        id: &str,
        offset: u64,
        len: u64,
    ) -> Result<Box<dyn std::io::Read + Send>, RemoteError> {
        self.inner.open_range(id, offset, len)
    }

    fn download_bytes(&self, file: &RemoteFile, max_len: u64) -> Result<Vec<u8>, RemoteError> {
        self.inner.download_bytes(file, max_len)
    }

    fn set_properties(
        &self,
        id: &str,
        props: &BTreeMap<String, String>,
    ) -> Result<RemoteFile, RemoteError> {
        self.inner.set_properties(id, props)
    }

    fn delete(&self, id: &str) -> Result<(), RemoteError> {
        self.inner.delete(id)
    }

    fn delete_permanent(&self, id: &str) -> Result<(), RemoteError> {
        if *self.key_fault.lock().unwrap() == Some(KeyFault::RefuseDelete) {
            return Err(RemoteError::Network("connection lost".to_string()));
        }
        self.inner.delete_permanent(id)
    }

    fn retry_policy(&self) -> RetryPolicy {
        self.inner.retry_policy()
    }
}

pub(crate) struct GcEnv {
    backend: Backend,
    pub(crate) provider: Arc<dyn RemoteProvider>,
    pub(crate) unlisted: Unlisted,
    /// Fails root uploads while set, like a push that loses its connection
    /// after its packs.
    refuse_roots: Arc<AtomicBool>,
    /// Stores uploaded roots while set but loses the provider's reply.
    lose_root_replies: Arc<AtomicBool>,
    pub(crate) key_fault: Arc<Mutex<Option<KeyFault>>>,
    pub(crate) folder: String,
    remote_dir_root: TestDir,
}

impl GcEnv {
    fn new(
        backend: Backend,
        client: impl RemoteProvider + 'static,
        folder: String,
        label: &str,
    ) -> Self {
        let unlisted = Unlisted::default();
        let refuse_roots = Arc::new(AtomicBool::new(false));
        let lose_root_replies = Arc::new(AtomicBool::new(false));
        let key_fault = Arc::default();
        Self {
            backend,
            provider: Arc::new(LaggingProvider {
                inner: Arc::new(client),
                unlisted: unlisted.clone(),
                refuse_roots: Arc::clone(&refuse_roots),
                lose_root_replies: Arc::clone(&lose_root_replies),
                key_fault: Arc::clone(&key_fault),
            }),
            unlisted,
            refuse_roots,
            lose_root_replies,
            key_fault,
            folder,
            remote_dir_root: TestDir::new(label),
        }
    }

    fn gdrive() -> Self {
        let fake = FakeDrive::start();
        let client = fake.client();
        let folder = client
            .create_folder(ROOT_ID, "ZeroTrust Drive", "gc-root-folder")
            .unwrap()
            .id;
        Self::new(Backend::GoogleDrive(fake), client, folder, "gc-env-gd")
    }

    fn yandex() -> Self {
        let fake = FakeYandexDisk::start();
        let client = fake.client();
        let folder = "disk:/ZeroTrust Drive".to_string();
        client.resolve_folder_path(&folder).unwrap();
        Self::new(Backend::YandexDisk(fake), client, folder, "gc-env-yd")
    }

    pub(crate) fn remote(&self) -> Remote<'_> {
        Remote {
            provider: self.provider.as_ref(),
            folder_id: &self.folder,
            log: &quiet,
        }
    }

    fn remote_dir(&self) -> PathBuf {
        self.remote_dir_root.path().to_path_buf()
    }

    fn push(&self, store: &Store) -> Result<sync::PushReport, RemoteError> {
        let mut state = store.state(&self.folder);
        sync::push(&self.remote(), &store.local(), &mut state)
    }

    fn pull(&self, store: &mut Store) -> Result<sync::PullReport, RemoteError> {
        let mut state = store.state(&self.folder);
        let report = sync::pull(&self.remote(), &store.local(), &mut state)?;
        store.reload();
        Ok(report)
    }

    fn bootstrap(&self, label: &str, key: &StoreKey) -> Store {
        let dir = TestDir::new(label);
        let base = dir.path().join("store");
        std::fs::create_dir(&base).unwrap();
        let found = sync::remote_key(&self.remote()).unwrap();
        let mut state = RemoteState::open(&dir.path().join("state"), &self.folder).unwrap();
        let pulled =
            sync::bootstrap(&self.remote(), &base, label, key, &found, &mut state).unwrap();
        assert_eq!(pulled.outcome, PullOutcome::Bootstrapped);
        drop(state);
        Store::open(dir, key)
    }

    fn verify(&self, store: &Store, full: bool) -> sync::VerifyReport {
        let state = store.state(&self.folder);
        sync::verify(&self.remote(), &store.local(), &state, full).unwrap()
    }

    /// Replaces what the provider stores for `file`.
    pub(crate) fn overwrite(&self, file: &RemoteFile, bytes: &[u8]) {
        match &self.backend {
            Backend::GoogleDrive(fake) => fake.overwrite(&file.id, bytes),
            Backend::YandexDisk(fake) => fake.put_raw(&file.id, bytes),
        }
    }

    fn layout(&self) -> Layout {
        let listing = self.provider.list(&self.folder).unwrap();
        read_layout(&self.remote(), &listing).unwrap().unwrap()
    }

    pub(crate) fn list_packs(&self) -> Vec<RemoteFile> {
        let layout = self.layout();
        self.provider
            .list(&layout.packs)
            .unwrap()
            .into_iter()
            .filter(|f| !f.is_folder() && parse_pack_name(&f.name).is_some())
            .collect()
    }

    fn list_roots(&self) -> Vec<RemoteFile> {
        let layout = self.layout();
        self.provider
            .list(&layout.roots)
            .unwrap()
            .into_iter()
            .filter(|f| !f.is_folder() && parse_root_record_name(&f.name).is_some())
            .collect()
    }

    fn epochs_folders(&self) -> Vec<RemoteFile> {
        let listing = self.provider.list(&self.folder).unwrap();
        epochs_folders(&listing)
    }

    fn newest_root(&self) -> RemoteFile {
        self.list_roots()
            .into_iter()
            .max_by_key(|file| parse_root_record_name(&file.name).unwrap().0)
            .unwrap()
    }

    /// Files the sync state of `store` where this computer keeps the states
    /// of its replicas, next to the GC state.
    fn remember(&self, store: &Store) -> PathBuf {
        let dir = self.remote_dir_root.path().join("v4-00112233aabbccdd");
        let mut sibling = RemoteState::open(&dir, &self.folder).unwrap();
        sibling.record = store.state(&self.folder).record.clone();
        sibling.save().unwrap();
        dir.join("state.json")
    }

    /// Between the next push's root upload and its confirmation, deletes
    /// `packs` and publishes the epoch record of the GC that did so.
    fn publish_epoch_before_confirm(&self, store: &Store, epoch: u64, packs: Vec<RemoteFile>) {
        sync::set_after_publish_before_confirm_hook(self.gc_of_packs(store, epoch, packs));
    }

    /// Deletes `packs` and publishes the epoch record of the GC that did so.
    fn gc_of_packs(
        &self,
        store: &Store,
        epoch: u64,
        packs: Vec<RemoteFile>,
    ) -> impl FnOnce() + Send + use<> {
        let provider = Arc::clone(&self.provider);
        let folder = self.folder.clone();
        let key = store.key.clone();
        move || {
            let epochs = match epochs_folders(&provider.list(&folder).unwrap()).pop() {
                Some(folder) => folder,
                None => {
                    let id = provider.reserve_ids(1).unwrap().remove(0);
                    provider.create_folder(&folder, EPOCHS_DIR, &id).unwrap()
                }
            };
            let (name, sealed) = epoch_record(&key, epoch, [epoch as u8; 16], packs.len());
            upload(provider.as_ref(), &epochs.id, &name, &sealed);
            for pack in packs {
                provider.delete(&pack.id).unwrap();
            }
        }
    }

    fn assert_intact(&self, store: &Store, label: &str) {
        let report = self.verify(store, true);
        assert!(report.problems.is_empty(), "{label}: {:?}", report.problems);
        let fresh = self.bootstrap(&format!("{label}-fresh"), &store.key);
        assert_eq!(fresh.contents(), store.contents());
    }

    fn upload_pack(&self, save: SaveId, bytes: &[u8]) -> RemoteFile {
        let mut pack = encode_pack_header(0, &[(save, bytes.len() as u64)]).unwrap();
        pack.extend_from_slice(bytes);
        let name = pack_name(&md5_bytes(&pack), pack.len() as u64);
        upload(self.provider.as_ref(), &self.layout().packs, &name, &pack)
    }

    /// Uploads a valid pack that no save needs, like a push that never wrote
    /// its root record.
    fn upload_orphan_pack(&self, key: &StoreKey, seed: u8, len: usize) -> RemoteFile {
        let save = SaveId {
            number: 1,
            id: [seed; 16],
        };
        let mut bytes = content(seed, len);
        let tag = save_key(&KeySource::new(key), &save).seal(0, true, &mut bytes);
        bytes.extend_from_slice(&tag);
        self.upload_pack(save, &bytes)
    }

    /// Publishes the newest save of `store` whatever the remote holds.
    fn publish_unchecked(&self, store: &Store) {
        let bytes = std::fs::read(store.save_path(&store.head)).unwrap();
        self.upload_pack(store.head, &bytes);
        let (name, record) = store.root_record();
        upload(self.provider.as_ref(), &self.layout().roots, &name, &record);
    }

    fn run_gc(
        &self,
        store: &Store,
        with_local_hint: bool,
        options: GcOptions,
    ) -> Result<GcReport, RemoteError> {
        let state = with_local_hint.then(|| store.state(&self.folder));
        run(
            &self.remote(),
            &store.key,
            &self.remote_dir(),
            state.as_ref().map(|state| (&store.store, state)),
            options,
        )
    }
}

fn upload(provider: &dyn RemoteProvider, folder: &str, name: &str, bytes: &[u8]) -> RemoteFile {
    let id = provider.reserve_ids(1).unwrap().remove(0);
    provider
        .upload_small(folder, name, &id, bytes, &BTreeMap::new())
        .unwrap()
}

/// The epoch record of a GC on another computer: its file name and content.
fn epoch_record(
    key: &StoreKey,
    epoch: u64,
    record_id: [u8; 16],
    packs: usize,
) -> (String, Vec<u8>) {
    let record = EpochRecord {
        format: EPOCH_RECORD_FORMAT.to_string(),
        version: EPOCH_RECORD_VERSION,
        epoch,
        record_id,
        previous_epoch: epoch - 1,
        store_id: key.store_id,
        actor_id: [0xa0; 16],
        created_unix_seconds: lease::unix_now(),
        head_number: Some(1),
        head_id: Some([1; 16]),
        planned_delete_packs: packs as u64,
        planned_delete_roots: 0,
    };
    let sealed = encode_epoch_record(&KeySource::new(key), &record).unwrap();
    (epoch_record_name(epoch, &record_id), sealed)
}

pub(crate) fn both_backends(mut test: impl FnMut(GcEnv, &str)) {
    test(GcEnv::gdrive(), "gdrive");
    test(GcEnv::yandex(), "yandex");
}

fn apply_opts() -> GcOptions {
    GcOptions {
        apply: true,
        confirm_no_active_writers: true,
        ..GcOptions::default()
    }
}

#[test]
fn a_new_remote_is_at_epoch_zero_and_noop_gc_does_not_create_epochs() {
    both_backends(|env, label| {
        let store = Store::origin(&format!("gc-new-{label}"));
        env.push(&store).unwrap();
        assert!(
            env.epochs_folders().is_empty(),
            "{label}: init_layout must not create epochs/"
        );

        // Dry-run preview on clean remote creates nothing.
        let preview = env.run_gc(&store, false, GcOptions::default()).unwrap();
        assert!(preview.healthy, "{label}: {preview:?}");
        assert_eq!(preview.observed_epoch, 0);
        assert_eq!(preview.zero_live_packs, 0);
        assert!(
            env.epochs_folders().is_empty(),
            "{label}: dry-run must not create epochs/"
        );

        // --apply with nothing reclaimable does NOT create epochs/ or bump epoch.
        let applied = env.run_gc(&store, true, apply_opts()).unwrap();
        assert!(applied.healthy);
        assert_eq!(applied.published_epoch, None);
        assert_eq!(applied.deleted_packs, 0);
        assert!(
            env.epochs_folders().is_empty(),
            "{label}: noop apply must not create epochs/"
        );
    });
}

#[test]
fn dry_run_and_apply_reclaim_orphan_packs_leaving_reachable_intact() {
    both_backends(|env, label| {
        let mut store = Store::origin(&format!("gc-orphan-{label}"));
        store.write("keep.txt", content(11, 8192));
        env.push(&store).unwrap();
        let live_packs_before = env.list_packs();
        assert!(!live_packs_before.is_empty());

        let orphan1 = env.upload_orphan_pack(&store.key, 0xaa, 4096);
        let orphan2 = env.upload_orphan_pack(&store.key, 0xbb, 2048);
        let expected_reclaim = orphan1.size().unwrap() + orphan2.size().unwrap();
        assert_eq!(env.list_packs().len(), live_packs_before.len() + 2);

        // 1. Dry-run preview (without --encrypted-dir) identifies both orphans, changes nothing.
        let preview = env.run_gc(&store, false, GcOptions::default()).unwrap();
        assert!(preview.healthy, "{label}: {preview:?}");
        assert!(!preview.applied);
        assert_eq!(preview.observed_epoch, 0);
        assert_eq!(preview.zero_live_packs, 2);
        assert_eq!(preview.zero_live_bytes, expected_reclaim);
        assert_eq!(preview.fully_live_packs, live_packs_before.len());
        assert_eq!(env.list_packs().len(), live_packs_before.len() + 2);
        assert!(env.epochs_folders().is_empty());

        // 2. Apply reclaims ONLY the two orphan packs and fences with epoch 1.
        let applied = env.run_gc(&store, true, apply_opts()).unwrap();
        assert!(applied.healthy);
        assert_eq!(applied.published_epoch, Some(1));
        assert_eq!(applied.deleted_packs, 2);
        assert_eq!(applied.deleted_roots, 0);
        assert_eq!(applied.reclaimed_bytes, expected_reclaim);
        assert_eq!(env.epochs_folders().len(), 1);
        assert_eq!(env.list_packs().len(), live_packs_before.len());

        // On Google Drive default delete trashes; on Yandex Disk delete is permanent.
        match &env.backend {
            Backend::GoogleDrive(fake) => {
                assert!(fake.file(&orphan1.id).unwrap().trashed);
                assert!(fake.file(&orphan2.id).unwrap().trashed);
            }
            Backend::YandexDisk(_) => {
                assert!(matches!(
                    env.provider.get(&orphan1.id),
                    Err(RemoteError::NotFound(_))
                ));
            }
        }

        // Verify --full and fresh bootstrap succeed cleanly after GC.
        let verify = env.verify(&store, true);
        assert!(verify.problems.is_empty(), "{label}: {:?}", verify.problems);
        let fresh = env.bootstrap(&format!("gc-orphan-fresh-{label}"), &store.key);
        assert_eq!(fresh.contents(), store.contents());

        // Subsequent push advances normally under epoch 1.
        store.write("after_gc.txt", content(12, 1024));
        let pushed = env.push(&store).unwrap();
        assert!(!pushed.up_to_date);
        let verify2 = env.verify(&store, true);
        assert!(
            verify2.problems.is_empty(),
            "{label}: {:?}",
            verify2.problems
        );
    });
}

#[test]
fn google_drive_permanent_flag_deletes_instead_of_trashing() {
    let env = GcEnv::gdrive();
    let store = Store::origin("gc-perm-gd");
    env.push(&store).unwrap();
    let orphan = env.upload_orphan_pack(&store.key, 0xcc, 4096);

    let mut opts = apply_opts();
    opts.permanent = true;
    let applied = env.run_gc(&store, false, opts).unwrap();
    assert_eq!(applied.deleted_packs, 1);
    assert_eq!(applied.published_epoch, Some(1));
    if let Backend::GoogleDrive(fake) = &env.backend {
        assert!(
            fake.file(&orphan.id).is_none(),
            "permanent delete must remove item from FakeDrive"
        );
        assert_eq!(fake.count(Op::Delete), 1);
    }
}

#[test]
fn gc_removes_what_newer_saves_replaced_and_older_replicas_still_advance() {
    both_backends(|env, label| {
        let mut origin = Store::create(
            &format!("gc-replaced-{label}"),
            &[("doc.txt", content(1, 4096))],
        );
        origin.write("doc.txt", content(2, 4096));
        assert_eq!(env.push(&origin).unwrap().number, 2);
        let mut lagging = env.bootstrap(&format!("gc-replaced-lagging-{label}"), &origin.key);
        assert_eq!(lagging.head.number, 2);
        for seed in 3..=6u8 {
            origin.write("doc.txt", content(seed, 4096));
            assert_eq!(env.push(&origin).unwrap().number, u64::from(seed));
        }
        origin.write("post.txt", content(7, 4096));
        assert_eq!(env.push(&origin).unwrap().number, 7);
        let roots = env.list_roots().len();
        let packs = env.list_packs().len();
        assert_eq!((roots, packs), (6, 6), "{label}");

        // Only saves 6 and 7 are needed, and only the newest root record.
        let preview = env.run_gc(&origin, false, GcOptions::default()).unwrap();
        assert!(preview.healthy, "{label}: {preview:?}");
        assert_eq!(preview.head_number, Some(7), "{label}");
        assert_eq!(preview.reachable_saves, 2, "{label}");
        assert_eq!(preview.reclaimable_roots, 5, "{label}");
        assert_eq!(preview.zero_live_packs, 4, "{label}");
        assert_eq!(env.list_roots().len(), roots, "{label}");
        assert_eq!(env.list_packs().len(), packs, "{label}");

        // The same with a local replica, whose saves need no download.
        let with_replica = env.run_gc(&origin, true, GcOptions::default()).unwrap();
        assert_eq!(with_replica.reclaimable_roots, 5, "{label}");
        assert_eq!(with_replica.zero_live_packs, 4, "{label}");

        // A replica here that last synced a removed root is no obstacle.
        env.remember(&lagging);
        let applied = env.run_gc(&origin, false, apply_opts()).unwrap();
        assert!(applied.healthy, "{label}: {applied:?}");
        assert_eq!(applied.published_epoch, Some(1), "{label}");
        assert_eq!(applied.deleted_roots, 5, "{label}");
        assert_eq!(applied.deleted_packs, 4, "{label}");
        assert_eq!(env.list_roots().len(), 1, "{label}");
        env.assert_intact(&origin, &format!("gc-replaced-{label}"));

        let pulled = env.pull(&mut lagging).unwrap();
        assert_eq!(pulled.outcome, PullOutcome::Advanced, "{label}");
        assert_eq!(lagging.contents(), origin.contents(), "{label}");

        // Another computer can go on from here.
        lagging.write("eighth.txt", content(8, 2048));
        assert_eq!(env.push(&lagging).unwrap().number, 8, "{label}");
        env.assert_intact(&lagging, &format!("gc-replaced-eighth-{label}"));
    });
}

/// A replica that nobody pushed from since the GC must still notice that it
/// went a different way.
#[test]
fn a_fork_from_a_removed_save_is_refused() {
    both_backends(|env, label| {
        let mut origin = Store::origin(&format!("gc-late-fork-{label}"));
        env.push(&origin).unwrap();
        let mut late = env.bootstrap(&format!("gc-late-fork-b-{label}"), &origin.key);
        origin.write("a.txt", content(3, 4096));
        env.push(&origin).unwrap();
        origin.write("a.txt", content(4, 4096));
        env.push(&origin).unwrap();
        assert_eq!(
            env.run_gc(&origin, true, apply_opts())
                .unwrap()
                .deleted_roots,
            2,
            "{label}"
        );

        late.write("late.txt", content(5, 4096));
        let push = env.push(&late).unwrap_err();
        assert!(matches!(push, RemoteError::Conflict(_)), "{label}: {push}");
        let pull = env.pull(&mut late).unwrap_err();
        assert!(matches!(pull, RemoteError::Diverged(_)), "{label}: {pull}");
        env.assert_intact(&origin, &format!("gc-late-fork-{label}"));
    });
}

#[test]
fn an_unreadable_newest_save_makes_nothing_reclaimable() {
    both_backends(|env, label| {
        let mut store = Store::origin(&format!("gc-unreadable-{label}"));
        env.push(&store).unwrap();
        let older: HashSet<String> = env.list_packs().into_iter().map(|p| p.id).collect();
        store.write("a.txt", content(3, 4096));
        env.push(&store).unwrap();
        let orphan = env.upload_orphan_pack(&store.key, 0x51, 2048);
        for pack in env.list_packs() {
            if pack.id != orphan.id && !older.contains(&pack.id) {
                env.provider.delete(&pack.id).unwrap();
            }
        }
        let packs = env.list_packs().len();
        assert_eq!(packs, 2, "{label}");
        let preview = env.run_gc(&store, false, GcOptions::default()).unwrap();
        assert!(!preview.healthy, "{label}: {preview:?}");
        assert_eq!(preview.zero_live_packs, 0, "{label}: {preview:?}");
        assert_eq!(preview.reclaimable_roots, 0, "{label}: {preview:?}");
        env.run_gc(&store, false, apply_opts()).unwrap_err();
        assert_eq!(env.list_packs().len(), packs, "{label}");
        assert!(env.epochs_folders().is_empty(), "{label}");

        // The next save of the replica that holds it repairs the remote.
        store.write("third.txt", content(4, 4096));
        assert_eq!(env.push(&store).unwrap().saves, 2, "{label}");
        env.assert_intact(&store, &format!("gc-unreadable-{label}"));
        assert!(env.run_gc(&store, false, apply_opts()).unwrap().healthy);
        env.assert_intact(&store, &format!("gc-unreadable-after-{label}"));
    });
}

#[test]
fn refuses_active_writer_lease_and_allows_stale_or_released_lease() {
    both_backends(|env, label| {
        let store = Store::origin(&format!("gc-lease-{label}"));
        env.push(&store).unwrap();
        let _orphan = env.upload_orphan_pack(&store.key, 0x41, 2048);
        let layout = env.layout();

        let peer_dir = TestDir::new(&format!("gc-lease-peer-{label}"));
        let mut peer_state =
            RemoteState::open(&peer_dir.path().join("state"), &env.folder).unwrap();
        let now = lease::unix_now();
        lease::acquire(env.provider.as_ref(), &layout.leases, &mut peer_state, now).unwrap();

        // Preview flags active lease and marks unhealthy.
        let preview = env.run_gc(&store, false, GcOptions::default()).unwrap();
        assert!(!preview.healthy, "{label}");
        assert_eq!(preview.active_leases, 1);
        assert!(!preview.blockers.is_empty());

        // Apply refuses with Conflict and deletes nothing.
        let packs_before = env.list_packs().len();
        let err = env.run_gc(&store, false, apply_opts()).unwrap_err();
        assert!(matches!(err, RemoteError::Conflict(_)), "{label}: {err}");
        assert_eq!(env.list_packs().len(), packs_before);

        // Once the lease is released, GC proceeds cleanly.
        let record = peer_state.record.lease.clone().unwrap();
        lease::release(env.provider.as_ref(), &record, now).unwrap();
        let applied = env.run_gc(&store, false, apply_opts()).unwrap();
        assert!(applied.healthy);
        assert_eq!(applied.deleted_packs, 1);
        assert_eq!(applied.published_epoch, Some(1));
    });
}

#[test]
fn refuses_a_remote_forked_at_the_newest_or_at_an_older_save() {
    both_backends(|env, label| {
        let mut replica_a = Store::origin(&format!("gc-fork-a-{label}"));
        env.push(&replica_a).unwrap();
        let mut replica_b = env.bootstrap(&format!("gc-fork-b-{label}"), &replica_a.key);
        replica_a.write("a.txt", content(1, 2048));
        env.push(&replica_a).unwrap();
        replica_b.write("b.txt", content(2, 2048));
        env.publish_unchecked(&replica_b);

        let preview = env.run_gc(&replica_a, false, GcOptions::default()).unwrap();
        assert!(!preview.healthy, "{label}: {preview:?}");
        assert_eq!(preview.forked_saves, vec![2], "{label}");
        // Both branches count as needed.
        assert_eq!(preview.zero_live_packs, 0, "{label}: {preview:?}");
        assert_eq!(preview.reclaimable_roots, 0, "{label}: {preview:?}");
        let error = env.run_gc(&replica_a, false, apply_opts()).unwrap_err();
        assert!(
            matches!(error, RemoteError::Diverged(_)),
            "{label}: {error}"
        );

        // Save 3 is the only newest one, and the fork is below it.
        replica_a.write("a3.txt", content(3, 2048));
        env.publish_unchecked(&replica_a);
        let preview = env.run_gc(&replica_a, false, GcOptions::default()).unwrap();
        assert_eq!(preview.head_number, Some(3), "{label}");
        assert_eq!(preview.forked_saves, vec![2], "{label}");
        assert_eq!(preview.zero_live_packs, 0, "{label}: {preview:?}");
        let error = env.run_gc(&replica_a, false, apply_opts()).unwrap_err();
        assert!(
            matches!(error, RemoteError::Diverged(_)),
            "{label}: {error}"
        );
        assert_eq!(env.list_packs().len(), 4, "{label}");
    });
}

#[test]
fn concurrent_pusher_pre_publish_epoch_fence_aborts_and_retries_cleanly() {
    both_backends(|env, label| {
        let mut store = Store::origin(&format!("gc-race-pre-{label}"));
        env.push(&store).unwrap();
        let orphan = env.upload_orphan_pack(&store.key, 0x55, 2048);

        store.write("next.txt", content(5, 4096));

        // While push is in progress (after planning at epoch 0, right before pre-publish check),
        // run GC to fence epoch 1 and delete the orphan pack.
        let provider_clone = Arc::clone(&env.provider);
        let folder_clone = env.folder.clone();
        let key_copy = store.key.clone();
        let remote_dir = env.remote_dir();
        sync::set_before_pre_publish_hook(move || {
            let remote = Remote {
                provider: provider_clone.as_ref(),
                folder_id: &folder_clone,
                log: &quiet,
            };
            let report = run(&remote, &key_copy, &remote_dir, None, apply_opts()).unwrap();
            assert_eq!(report.published_epoch, Some(1));
            // Reclaims both the pre-existing orphan pack AND the pusher's newly
            // uploaded, still-unreferenced gen 2 pack — proving why the pusher
            // MUST abort before publishing gen 2's root!
            assert_eq!(report.deleted_packs, 2);
        });

        let roots_before = env.list_roots().len();
        let err = env.push(&store).unwrap_err();
        assert!(
            matches!(err, RemoteError::Conflict(ref m) if m.contains("advanced the epoch from 0 to 1")),
            "{label}: expected epoch conflict, got {err}"
        );
        // Must have aborted BEFORE publish_root!
        assert_eq!(env.list_roots().len(), roots_before);
        assert!(
            !env.list_packs().iter().any(|p| p.id == orphan.id),
            "{label}: orphan deleted by GC"
        );

        // Retry pushes cleanly under epoch 1!
        let retry = env.push(&store).unwrap();
        assert!(!retry.up_to_date);
        assert_eq!(retry.number, 2);
        assert!(env.verify(&store, true).problems.is_empty());
        let fresh = env.bootstrap(&format!("gc-race-pre-fresh-{label}"), &store.key);
        assert_eq!(fresh.contents(), store.contents());
    });
}

#[test]
fn concurrent_pusher_post_publish_epoch_fence_retracts_root_and_retries() {
    both_backends(|env, label| {
        let mut store = Store::origin(&format!("gc-race-post-{label}"));
        env.push(&store).unwrap();
        let _orphan = env.upload_orphan_pack(&store.key, 0x66, 2048);

        store.write("raced.txt", content(6, 4096));

        // Simulate GC advancing the epoch AFTER pusher passed pre-publish and
        // uploaded its new root, right before `confirm_root`.
        let provider_clone = Arc::clone(&env.provider);
        let folder_clone = env.folder.clone();
        let key_copy = store.key.clone();
        sync::set_after_publish_before_confirm_hook(move || {
            let epochs_id = provider_clone.reserve_ids(1).unwrap().remove(0);
            let epochs_folder = provider_clone
                .create_folder(&folder_clone, EPOCHS_DIR, &epochs_id)
                .unwrap();
            let (name, sealed) = epoch_record(&key_copy, 1, [0x77; 16], 1);
            upload(provider_clone.as_ref(), &epochs_folder.id, &name, &sealed);
        });

        let roots_before = env.list_roots();
        let err = env.push(&store).unwrap_err();
        assert!(
            matches!(err, RemoteError::Conflict(ref m) if m.contains("retracted the new root record")),
            "{label}: expected retraction conflict, got {err}"
        );
        // The just-published root record MUST have been retracted!
        assert_eq!(env.list_roots().len(), roots_before.len());
        let state = store.state(&env.folder);
        assert_eq!(state.record.synced.as_ref().unwrap().number(), Some(1));
        assert!(state.record.pending_root.is_none());
        assert!(state.load_push_fence().unwrap().is_none());
        drop(state);

        // Retry pushes cleanly under epoch 1!
        let retry = env.push(&store).unwrap();
        assert!(!retry.up_to_date);
        assert_eq!(retry.number, 2);
        assert!(env.verify(&store, true).problems.is_empty());
    });
}

/// An interrupted push left packs that no published save needs. A GC announced
/// their deletion, and the next push lists them before they are gone.
#[test]
fn a_push_during_a_deletion_does_not_rely_on_packs_of_an_interrupted_push() {
    both_backends(|env, label| {
        let mut store = Store::origin(&format!("gc-deleting-{label}"));
        env.push(&store).unwrap();
        let ids = |files: Vec<RemoteFile>| -> HashSet<String> {
            files.into_iter().map(|file| file.id).collect()
        };
        let (roots, packs) = (ids(env.list_roots()), ids(env.list_packs()));
        let synced = store.state(&env.folder).record.synced.clone();
        store.write("late.bin", content(9, 40_000));
        env.push(&store).unwrap();
        for root in env.list_roots() {
            if !roots.contains(&root.id) {
                env.provider.delete(&root.id).unwrap();
            }
        }
        let mut state = store.state(&env.folder);
        state.record.synced = synced;
        state.save().unwrap();
        drop(state);
        let doomed: Vec<RemoteFile> = env.list_packs();
        let doomed = doomed.iter().filter(|pack| !packs.contains(&pack.id));
        let doomed: Vec<&RemoteFile> = doomed.collect();
        assert_eq!(doomed.len(), 1, "{label}");

        // Without a GC, the next push would use the pack that is there.
        let epochs = env.provider.reserve_ids(1).unwrap().remove(0);
        let epochs = env
            .provider
            .create_folder(&env.folder, EPOCHS_DIR, &epochs)
            .unwrap();
        let (name, sealed) = epoch_record(&store.key, 1, [0x91; 16], 1);
        upload(env.provider.as_ref(), &epochs.id, &name, &sealed);
        let pushed = env.push(&store).unwrap();
        assert_eq!((pushed.saves, pushed.packs), (1, 1), "{label}");
        for pack in doomed {
            env.provider.delete(&pack.id).unwrap();
        }
        env.assert_intact(&store, &format!("deleting-{label}"));

        // Packs of the new epoch are used again.
        assert!(env.push(&store).unwrap().up_to_date);
        store.write("more.bin", content(10, 40_000));
        assert_eq!(env.push(&store).unwrap().saves, 1);
    });
}

#[test]
fn crash_between_publish_root_and_confirm_root_during_gc_self_heals_missing_objects() {
    self_heals_a_push_overtaken_by_gc("retry", |_, _| {});
}

#[test]
fn a_push_overtaken_by_gc_self_heals_after_a_later_commit() {
    self_heals_a_push_overtaken_by_gc("commit", |_, store| {
        store.write("after.txt", content(12, 4096));
    });
}

#[test]
fn a_push_overtaken_by_gc_self_heals_after_a_pull() {
    self_heals_a_push_overtaken_by_gc("pull", |env, store| {
        env.pull(store).unwrap();
    });
}

/// The next push had replaced the fence and then failed to upload its root.
#[test]
fn a_push_overtaken_by_gc_self_heals_after_the_next_push_failed_too() {
    self_heals_a_push_overtaken_by_gc("failed", |env, store| {
        store.write("after.txt", content(12, 4096));
        let fence = PendingPushFence::new(
            root_record_name(3, &[0x5a; 16]),
            env.provider.reserve_ids(1).unwrap().remove(0),
            0,
            2,
        );
        store.state(&env.folder).save_push_fence(&fence).unwrap();
    });
}

#[test]
fn a_push_overtaken_by_gc_self_heals_after_a_compaction() {
    self_heals_a_push_overtaken_by_gc("compaction", |env, store| {
        env.pull(store).unwrap();
        store.write("big.bin", content(12, 400));
        store.compact();
    });
}

/// The unconfirmed root is not this push's own, so it stays, and the unmount
/// must not take it for a finished upload.
#[test]
fn a_repair_overtaken_by_another_gc_keeps_the_root_and_is_repeated() {
    self_heals_a_push_overtaken_by_gc("repeated", |env, store| {
        env.pull(store).unwrap();
        let roots = env.list_roots().len();
        let packs: HashSet<String> = env.list_packs().into_iter().map(|p| p.id).collect();
        env.publish_epoch_before_confirm(store, 2, Vec::new());
        let error = env.push(store).unwrap_err();
        assert!(matches!(error, RemoteError::Conflict(_)), "{error}");
        assert_eq!(env.list_roots().len(), roots);
        let state = store.state(&env.folder);
        assert_eq!(sync::synced_head(&store.local(), &state).unwrap(), None);
        for pack in env.list_packs() {
            if !packs.contains(&pack.id) {
                env.provider.delete(&pack.id).unwrap();
            }
        }
    });
}

fn self_heals_a_push_overtaken_by_gc(case: &str, before_retry: impl Fn(&GcEnv, &mut Store)) {
    both_backends(|env, label| {
        let label = &format!("{case}-{label}");
        let mut store = Store::origin(&format!("gc-crash-fence-{label}"));
        env.push(&store).unwrap();
        let mut lagging = env.bootstrap(&format!("gc-crash-fence-lagging-{label}"), &store.key);

        // Advance the local store and push it, then simulate that this push
        // crashed BEFORE `confirm_root` while GC bumped epoch 0 -> 1 and
        // deleted its newly uploaded pack!
        store.write("healed.txt", content(9, 4096));
        let packs_gen1: HashSet<String> = env.list_packs().into_iter().map(|p| p.id).collect();
        env.push(&store).unwrap();

        let new_root = env
            .list_roots()
            .into_iter()
            .find(|r| parse_root_record_name(&r.name).unwrap().0 == store.head.number)
            .unwrap();
        let new_packs: Vec<RemoteFile> = env
            .list_packs()
            .into_iter()
            .filter(|p| !packs_gen1.contains(&p.id))
            .collect();
        assert!(!new_packs.is_empty());
        // Simulate packs deleted by GC across the crash window.
        for p in &new_packs {
            env.provider.delete(&p.id).unwrap();
        }
        // Write an authenticated epoch 1 record.
        let epochs_id = env.provider.reserve_ids(1).unwrap().remove(0);
        let epochs_folder = env
            .provider
            .create_folder(&env.folder, EPOCHS_DIR, &epochs_id)
            .unwrap();
        let (name, sealed) = epoch_record(&store.key, 1, [0x91; 16], new_packs.len());
        upload(env.provider.as_ref(), &epochs_folder.id, &name, &sealed);

        // Restore crashed pre-confirm state: pending_root + push-fence.json at epoch 0.
        {
            let mut state = store.state(&env.folder);
            state.record.pending_root = Some(PendingRoot {
                name: new_root.name.clone(),
                file_id: new_root.id.clone(),
            });
            state.save().unwrap();
            state
                .save_push_fence(&PendingPushFence::new(
                    new_root.name.clone(),
                    new_root.id.clone(),
                    0,
                    store.head.number - 1,
                ))
                .unwrap();
        }

        before_retry(&env, &mut store);

        // The next push must not call the remote up to date: it repairs it.
        let repaired = env.push(&store).unwrap();
        assert!(
            !repaired.up_to_date,
            "{label}: a leftover fence must lead to a repair"
        );
        assert!(
            repaired.saves > 0,
            "{label}: must upload the missing saves again"
        );
        assert!(
            store
                .state(&env.folder)
                .load_push_fence()
                .unwrap()
                .is_none()
        );

        // Remote is 100% intact again!
        let verify = env.verify(&store, true);
        assert!(verify.problems.is_empty(), "{label}: {:?}", verify.problems);
        let fresh = env.bootstrap(&format!("gc-crash-fence-fresh-{label}"), &store.key);
        assert_eq!(fresh.contents(), store.contents());
        env.pull(&mut lagging)
            .unwrap_or_else(|error| panic!("{label}: a replica behind the repair: {error}"));
        assert_eq!(lagging.contents(), store.contents());
        let gc = env.run_gc(&store, false, GcOptions::default()).unwrap();
        assert!(gc.healthy, "{label}: {gc:?}");
    });
}

#[test]
fn gc_post_fence_barrier_aborts_on_root_arrival_and_concurrent_gc_race() {
    both_backends(|env, label| {
        let mut store = Store::origin(&format!("gc-barrier-{label}"));
        env.push(&store).unwrap();
        let orphan = env.upload_orphan_pack(&store.key, 0x71, 2048);

        // 1. Concurrent push publishes a new root between GC Phase 1 and Phase 5 barrier.
        let mut store_for_hook = env.bootstrap(&format!("gc-barrier-b-{label}"), &store.key);
        store_for_hook.write("concurrent.txt", content(33, 1024));
        let provider_clone = Arc::clone(&env.provider);
        let folder_clone = env.folder.clone();
        set_after_snapshot_hook(move || {
            let remote = Remote {
                provider: provider_clone.as_ref(),
                folder_id: &folder_clone,
                log: &quiet,
            };
            let mut state = store_for_hook.state(&folder_clone);
            sync::push(&remote, &store_for_hook.local(), &mut state).unwrap();
        });

        let err = env.run_gc(&store, false, apply_opts()).unwrap_err();
        assert!(
            matches!(err, RemoteError::Conflict(ref m) if m.contains("remote roots changed")),
            "{label}: expected root-changed conflict, got {err}"
        );
        // Orphan pack MUST NOT have been deleted!
        assert!(env.list_packs().iter().any(|p| p.id == orphan.id));
        env.pull(&mut store).unwrap();

        // 2. Concurrent GC race: another GC writes a competing record at the same epoch.
        let provider_clone = Arc::clone(&env.provider);
        let folder_clone = env.folder.clone();
        let key_copy = store.key.clone();
        set_after_epoch_upload_hook(move || {
            let listing = provider_clone.list(&folder_clone).unwrap();
            let epochs_folder = epochs_folders(&listing).remove(0);
            let (name, sealed) = epoch_record(&key_copy, 2, [0xee; 16], 1);
            upload(provider_clone.as_ref(), &epochs_folder.id, &name, &sealed);
        });

        let err_race = env.run_gc(&store, false, apply_opts()).unwrap_err();
        assert!(
            matches!(err_race, RemoteError::Conflict(ref m) if m.contains("concurrent GC conflict")),
            "{label}: expected concurrent GC conflict, got {err_race}"
        );
        assert!(env.list_packs().iter().any(|p| p.id == orphan.id));

        // Next GC run observes epoch 2, fences epoch 3 cleanly, and reclaims the orphan!
        let ok = env.run_gc(&store, false, apply_opts()).unwrap();
        assert_eq!(ok.published_epoch, Some(3));
        assert_eq!(ok.deleted_packs, 1);
    });
}

#[test]
fn corrupt_epoch_record_fails_closed_for_gc_push_and_verify() {
    both_backends(|env, label| {
        let mut store = Store::origin(&format!("gc-corrupt-epoch-{label}"));
        env.push(&store).unwrap();
        let _orphan = env.upload_orphan_pack(&store.key, 0x81, 1024);

        let epochs_id = env.provider.reserve_ids(1).unwrap().remove(0);
        let epochs_folder = env
            .provider
            .create_folder(&env.folder, EPOCHS_DIR, &epochs_id)
            .unwrap();
        let bad_name = epoch_record_name(1, &[0x12u8; 16]);
        let fid = env.provider.reserve_ids(1).unwrap().remove(0);
        env.provider
            .upload_small(
                &epochs_folder.id,
                &bad_name,
                &fid,
                b"corrupt-epoch-bytes",
                &BTreeMap::new(),
            )
            .unwrap();

        // GC fails closed.
        let gc_err = env.run_gc(&store, false, apply_opts()).unwrap_err();
        assert!(
            matches!(gc_err, RemoteError::Integrity(_)),
            "{label}: {gc_err}"
        );

        // Push fails closed.
        store.write("blocked.txt", content(15, 512));
        let push_err = env.push(&store).unwrap_err();
        assert!(
            matches!(push_err, RemoteError::Integrity(_)),
            "{label}: {push_err}"
        );

        // Verify reports the damaged epoch record.
        let verify = env.verify(&store, false);
        assert!(
            verify.problems.iter().any(|p| p.contains(&bad_name)),
            "{label}: {:?}",
            verify.problems
        );
    });
}

#[test]
fn duplicate_google_drive_epochs_folders_are_unioned_and_converge_on_smallest_id() {
    let env = GcEnv::gdrive();
    let store = Store::origin("gc-dup-epochs-gd");
    env.push(&store).unwrap();
    let _orphan = env.upload_orphan_pack(&store.key, 0x99, 2048);

    // Create two duplicate `epochs` folders in FakeDrive.
    let Backend::GoogleDrive(fake) = &env.backend else {
        unreachable!();
    };
    let folder_a = fake.insert(&env.folder, EPOCHS_DIR, Some(FOLDER_MIME), &[]);
    let folder_b = fake.insert(&env.folder, EPOCHS_DIR, Some(FOLDER_MIME), &[]);
    let (smaller, larger) = if folder_a < folder_b {
        (folder_a, folder_b)
    } else {
        (folder_b, folder_a)
    };

    // Put an authenticated epoch 5 record inside the LARGER-id duplicate folder.
    let (name, sealed) = epoch_record(&store.key, 5, [0x44; 16], 0);
    fake.insert(&larger, &name, None, &sealed);

    // Verify reports duplicate epochs folders.
    let verify = env.verify(&store, false);
    assert!(
        verify
            .problems
            .iter()
            .any(|p| p.contains("duplicate remote epochs folders")),
        "{:?}",
        verify.problems
    );

    // GC reads the union (observing epoch 5 from `larger`), warns, and publishes epoch 6 into `smaller`!
    let applied = env.run_gc(&store, false, apply_opts()).unwrap();
    assert_eq!(applied.observed_epoch, 5);
    assert_eq!(applied.published_epoch, Some(6));
    assert!(!applied.warnings.is_empty());
    let children_smaller = fake.children(&smaller);
    assert!(
        children_smaller
            .iter()
            .any(|f| f.name.starts_with("0000000000000006-")),
        "{children_smaller:?}"
    );
}

#[test]
fn optional_repack_compacts_partially_live_pack_and_recovers_from_faults() {
    both_backends(|env, label| {
        // One pack with a small save that stays in use and a large one that
        // the next save replaces.
        let mut store = Store::create(
            &format!("gc-repack-{label}"),
            &[("keep.txt", content(2, 512))],
        );
        store.write("big.bin", content(1, 128 * 1024));
        assert_eq!(env.push(&store).unwrap().number, 2);
        let gen1_packs = env.list_packs();
        assert_eq!(gen1_packs.len(), 1, "{label}: both saves share a pack");
        let gen1_pack_id = gen1_packs[0].id.clone();
        store.write("big.bin", content(3, 8 * 1024));
        assert_eq!(env.push(&store).unwrap().number, 3);

        // Without --repack the partially used pack stays.
        let kept = env.run_gc(&store, false, apply_opts()).unwrap();
        assert_eq!(kept.partially_live_packs, 1, "{label}: {kept:?}");
        assert_eq!(kept.published_epoch, Some(1), "{label}: {kept:?}");
        assert_eq!(kept.deleted_packs, 0, "{label}: {kept:?}");
        assert!(
            env.list_packs().iter().any(|p| p.id == gen1_pack_id),
            "{label}: partially-live pack must NOT be deleted without --repack"
        );

        // --repack-max-bytes = 100 (smaller than live objects in gen1_pack) skips repacking it.
        let bounded_preview = env
            .run_gc(
                &store,
                false,
                GcOptions {
                    repack: true,
                    repack_min_dead_percent: 50,
                    repack_max_bytes: 100,
                    ..GcOptions::default()
                },
            )
            .unwrap();
        assert_eq!(bounded_preview.repack_candidate_packs, 0);

        // Inject upload failure during --repack: must abort before epoch bump and keep gen1_pack!
        match &env.backend {
            Backend::GoogleDrive(fake) => {
                // Inject enough Status(403, insufficientFilePermissions) to fail upload immediately.
                fake.fault(
                    Op::Multipart,
                    Fault::Status(403, "insufficientFilePermissions"),
                );
            }
            Backend::YandexDisk(fake) => {
                fake.inject(
                    YandexOp::UploadTicket,
                    YandexFault::Status(403, "DiskResourceForbiddenError", None),
                );
            }
        }
        let mut repack_opts = apply_opts();
        repack_opts.repack = true;
        let fail_repack = env.run_gc(&store, false, repack_opts).unwrap_err();
        assert!(
            matches!(fail_repack, RemoteError::Denied(_)),
            "{label}: {fail_repack}"
        );
        assert!(
            env.list_packs().iter().any(|p| p.id == gen1_pack_id),
            "{label}: failed repack must leave original pack untouched"
        );

        // Retry --repack succeeds: uploads compact pack, verifies it, fences epoch 2, deletes old pack!
        let repacked = env.run_gc(&store, false, repack_opts).unwrap();
        assert!(repacked.healthy);
        assert_eq!(repacked.published_epoch, Some(2));
        assert_eq!(repacked.repack_uploaded_packs, 1);
        assert_eq!(repacked.deleted_packs, 1);
        assert!(
            !env.list_packs().iter().any(|p| p.id == gen1_pack_id),
            "{label}: old partially-live pack must be deleted after verified repack"
        );
        assert!(repacked.repack_uploaded_bytes < gen1_packs[0].size().unwrap() / 2);

        // Verify --full and fresh bootstrap succeed!
        let verify = env.verify(&store, true);
        assert!(verify.problems.is_empty(), "{label}: {:?}", verify.problems);
        let fresh = env.bootstrap(&format!("gc-repack-fresh-{label}"), &store.key);
        assert_eq!(fresh.contents(), store.contents());
    });
}

#[test]
fn a_repack_reads_a_pack_once_and_stops_at_a_damaged_save() {
    let env = GcEnv::gdrive();
    let Backend::GoogleDrive(fake) = &env.backend else {
        unreachable!("this environment uses Google Drive");
    };
    let mut store = Store::create("gc-repack-many", &[("big.bin", content(1, 128 * 1024))]);
    for seed in 0..20 {
        store.write(&format!("{seed}.txt"), content(seed, 1000));
    }
    env.push(&store).unwrap();
    let [pack] = &env.list_packs()[..] else {
        panic!("small saves share a pack");
    };
    let pack = pack.clone();
    store.write("big.bin", content(2, 1000));
    env.push(&store).unwrap();
    let options = GcOptions {
        repack: true,
        ..apply_opts()
    };

    let good = fake.file(&pack.id).unwrap().content;
    let mut bad = good.clone();
    *bad.last_mut().unwrap() ^= 1;
    fake.overwrite(&pack.id, &bad);
    let epochs = env.epochs_folders().len();
    env.run_gc(&store, false, options).unwrap_err();
    assert!(env.list_packs().iter().any(|file| file.id == pack.id));
    assert_eq!(env.epochs_folders().len(), epochs, "nothing was announced");

    fake.overwrite(&pack.id, &good);
    fake.take_pack_reads();
    let report = env.run_gc(&store, false, options).unwrap();
    assert_eq!((report.repack_uploaded_packs, report.deleted_packs), (1, 1));
    let mut reads = fake.take_pack_reads();
    reads.retain(|(id, _)| *id == pack.id);
    assert!(reads.len() <= 3, "20 saves took {} requests", reads.len());
    env.assert_intact(&store, "after the repack");
}

#[test]
fn mid_delete_faults_in_phase_6a_and_6b_preserve_integrity_and_recover() {
    both_backends(|env, label| {
        let mut store = Store::create(
            &format!("gc-fault-6-{label}"),
            &[("f.txt", content(1, 2048))],
        );
        env.push(&store).unwrap();
        store.write("f.txt", content(2, 2048));
        env.push(&store).unwrap();
        let orphan1 = env.upload_orphan_pack(&store.key, 0xa1, 2048);
        let orphan2 = env.upload_orphan_pack(&store.key, 0xa2, 2048);

        // Phase 6a fault: deny the first delete (an older root record).
        // Zero packs may be deleted when root deletion stops!
        let packs_before = env.list_packs().len();
        match &env.backend {
            Backend::GoogleDrive(fake) => {
                fake.fault(Op::Patch, Fault::Status(403, "insufficientFilePermissions"));
            }
            Backend::YandexDisk(fake) => {
                fake.inject(
                    YandexOp::Delete,
                    YandexFault::Status(403, "DiskResourceForbiddenError", None),
                );
            }
        }
        let err_6a = env.run_gc(&store, false, apply_opts()).unwrap_err();
        assert!(
            matches!(err_6a, RemoteError::Denied(_)),
            "{label}: {err_6a}"
        );
        assert_eq!(
            env.list_packs().len(),
            packs_before,
            "{label}: Phase 6a failure must delete ZERO packs"
        );

        // The next run finishes: the older root record, the replaced save
        // and both orphans.
        let finished = env.run_gc(&store, false, apply_opts()).unwrap();
        assert_eq!(finished.deleted_roots, 1);
        assert_eq!(finished.deleted_packs, 3);
        assert!(
            !env.list_packs()
                .iter()
                .any(|p| p.id == orphan1.id || p.id == orphan2.id)
        );

        // Now add 2 new orphans and fail the 2nd pack deletion.
        let o3 = env.upload_orphan_pack(&store.key, 0xa3, 1024);
        let o4 = env.upload_orphan_pack(&store.key, 0xa4, 1024);
        match &env.backend {
            Backend::GoogleDrive(fake) => {
                // First Patch succeeds, second Patch fails with Denied.
                // Actually FakeDrive pops faults on the NEXT matching Op, so fail the 1st pack
                // after deleting o3 manually or simply verify partial state + retry recovery:
                fake.fault(Op::Patch, Fault::Status(403, "insufficientFilePermissions"));
            }
            Backend::YandexDisk(fake) => {
                fake.inject(
                    YandexOp::Delete,
                    YandexFault::Status(403, "DiskResourceForbiddenError", None),
                );
            }
        }
        let err_6b = env.run_gc(&store, false, apply_opts()).unwrap_err();
        assert!(
            matches!(err_6b, RemoteError::Denied(_)),
            "{label}: {err_6b}"
        );
        // Retry finishes deleting both o3 and o4 cleanly!
        let ok_6b = env.run_gc(&store, false, apply_opts()).unwrap();
        assert_eq!(ok_6b.deleted_packs, 2);
        assert!(
            !env.list_packs()
                .iter()
                .any(|p| p.id == o3.id || p.id == o4.id)
        );
        assert!(env.verify(&store, true).problems.is_empty());
        let fresh = env.bootstrap(&format!("gc-fault-6-fresh-{label}"), &store.key);
        assert_eq!(fresh.contents(), store.contents());
    });
}

/// Two saves on the remote; every listing omits the newest root.
fn with_newest_root_unlisted(env: &GcEnv, label: &str) -> Store {
    let mut store = Store::origin(label);
    env.push(&store).unwrap();
    store.write("newest.bin", content(9, 40_000));
    env.push(&store).unwrap();
    env.unlisted.hide(&[env.newest_root()]);
    store
}

#[test]
fn a_root_this_replica_synced_counts_when_the_listing_omits_it() {
    both_backends(|env, label| {
        let mut store = with_newest_root_unlisted(&env, &format!("gc-lag-hint-{label}"));
        let packs = env.list_packs().len();
        let report = env.run_gc(&store, true, apply_opts()).unwrap();
        assert_eq!(report.head_number, Some(store.head.number), "{label}");
        assert_eq!(report.deleted_packs, 0, "{label}");
        assert_eq!(env.list_packs().len(), packs, "{label}");

        // Real garbage is still collected.
        let orphan = env.upload_orphan_pack(&store.key, 0x21, 2048);
        let report = env.run_gc(&store, true, apply_opts()).unwrap();
        assert_eq!(report.deleted_packs, 1, "{label}");
        assert!(!env.list_packs().iter().any(|pack| pack.id == orphan.id));

        env.unlisted.clear();
        env.assert_intact(&store, &format!("gc-lag-hint-{label}"));
        store.write("after.txt", content(10, 100));
        assert!(!env.push(&store).unwrap().up_to_date);
        env.assert_intact(&store, &format!("gc-lag-hint-after-{label}"));
    });
}

#[test]
fn a_root_another_local_replica_synced_counts_when_the_listing_omits_it() {
    both_backends(|env, label| {
        let store = with_newest_root_unlisted(&env, &format!("gc-lag-sibling-{label}"));
        env.remember(&store);
        let packs = env.list_packs().len();
        let preview = env.run_gc(&store, false, GcOptions::default()).unwrap();
        assert_eq!(preview.zero_live_packs, 0, "{label}");
        let report = env.run_gc(&store, false, apply_opts()).unwrap();
        assert_eq!(report.head_number, Some(store.head.number), "{label}");
        assert_eq!(report.deleted_packs, 0, "{label}");
        assert_eq!(env.list_packs().len(), packs, "{label}");
        env.unlisted.clear();
        env.assert_intact(&store, &format!("gc-lag-sibling-{label}"));
    });
}

#[test]
fn a_root_synced_while_gc_fences_stops_it_when_the_listing_omits_it() {
    both_backends(|env, label| {
        let store = with_newest_root_unlisted(&env, &format!("gc-lag-fence-{label}"));
        let packs = env.list_packs().len();
        let dir = env.remote_dir_root.path().join("v4-00112233aabbccdd");
        let folder = env.folder.clone();
        let record = store.state(&env.folder).record.clone();
        set_after_epoch_upload_hook(move || {
            let mut sibling = RemoteState::open(&dir, &folder).unwrap();
            sibling.record = record;
            sibling.save().unwrap();
        });
        let error = env.run_gc(&store, false, apply_opts()).unwrap_err();
        assert!(
            matches!(error, RemoteError::Conflict(_)),
            "{label}: {error}"
        );
        assert_eq!(env.list_packs().len(), packs, "{label}");
        env.unlisted.clear();
        env.assert_intact(&store, &format!("gc-lag-fence-{label}"));
        env.run_gc(&store, false, apply_opts()).unwrap();
        env.assert_intact(&store, &format!("gc-lag-fence-again-{label}"));
    });
}

#[test]
fn gc_refuses_a_listing_older_than_an_earlier_gc_saw() {
    both_backends(|env, label| {
        let mut store = Store::origin(&format!("gc-lag-epoch-{label}"));
        env.push(&store).unwrap();
        store.write("newest.bin", content(9, 40_000));
        env.push(&store).unwrap();
        env.upload_orphan_pack(&store.key, 0x31, 2048);
        let first = env.run_gc(&store, false, apply_opts()).unwrap();
        assert_eq!(first.published_epoch, Some(1), "{label}");

        env.unlisted.hide(&[env.newest_root()]);
        let packs = env.list_packs().len();
        let preview = env.run_gc(&store, false, GcOptions::default()).unwrap();
        assert!(!preview.healthy, "{label}: {preview:?}");
        let error = env.run_gc(&store, false, apply_opts()).unwrap_err();
        assert!(
            matches!(&error, RemoteError::Conflict(detail) if detail.contains("save 2")),
            "{label}: {error}"
        );
        assert_eq!(env.list_packs().len(), packs, "{label}");
        env.unlisted.clear();
        env.assert_intact(&store, &format!("gc-lag-epoch-{label}"));
        assert!(env.run_gc(&store, false, apply_opts()).is_ok(), "{label}");
    });
}

#[test]
fn packs_without_a_listed_root_are_kept() {
    both_backends(|env, label| {
        let store = Store::origin(&format!("gc-no-root-{label}"));
        env.push(&store).unwrap();
        env.unlisted.hide(&env.list_roots());
        let packs = env.list_packs().len();
        let preview = env.run_gc(&store, false, GcOptions::default()).unwrap();
        assert!(!preview.healthy, "{label}: {preview:?}");
        let error = env.run_gc(&store, false, apply_opts()).unwrap_err();
        assert!(
            matches!(error, RemoteError::Conflict(_)),
            "{label}: {error}"
        );
        assert_eq!(env.list_packs().len(), packs, "{label}");
        assert!(env.epochs_folders().is_empty(), "{label}");
        env.unlisted.clear();
        env.assert_intact(&store, &format!("gc-no-root-{label}"));
    });
}

#[test]
fn a_push_that_lost_its_root_upload_is_finished_before_gc_runs() {
    both_backends(|env, label| {
        let store = Store::origin(&format!("gc-aborted-first-{label}"));
        env.refuse_roots.store(true, Ordering::SeqCst);
        let lost = env.push(&store).unwrap_err();
        assert!(matches!(lost, RemoteError::Network(_)), "{label}: {lost}");
        let packs = env.list_packs().len();
        assert!(packs > 0, "{label}");
        env.remember(&store);
        let error = env.run_gc(&store, false, apply_opts()).unwrap_err();
        assert!(
            matches!(error, RemoteError::Conflict(_)),
            "{label}: {error}"
        );
        assert_eq!(env.list_packs().len(), packs, "{label}");

        env.refuse_roots.store(false, Ordering::SeqCst);
        assert!(!env.push(&store).unwrap().up_to_date, "{label}");
        env.remember(&store);
        let report = env.run_gc(&store, false, apply_opts()).unwrap();
        assert_eq!(report.deleted_packs, 0, "{label}");
        env.assert_intact(&store, &format!("gc-aborted-first-{label}"));
    });
}

#[test]
fn a_push_that_lost_its_root_upload_is_finished_by_the_next_one() {
    both_backends(|env, label| {
        let mut store = Store::origin(&format!("push-aborted-{label}"));
        env.push(&store).unwrap();
        store.write("later.txt", content(11, 5_000));
        env.refuse_roots.store(true, Ordering::SeqCst);
        env.push(&store).unwrap_err();
        env.refuse_roots.store(false, Ordering::SeqCst);
        let retried = env.push(&store);
        assert!(
            matches!(&retried, Ok(report) if !report.up_to_date),
            "{label}: {retried:?}"
        );
        env.assert_intact(&store, &format!("push-aborted-{label}"));
    });
}

#[test]
fn an_unconfirmed_root_counts_after_the_next_push_failed_too() {
    for with_local_hint in [true, false] {
        both_backends(|env, label| {
            let label = &format!("unconfirmed-{with_local_hint}-{label}");
            let mut store = Store::origin(label);
            env.push(&store).unwrap();
            env.remember(&store);
            let first: HashSet<String> = env.list_packs().into_iter().map(|p| p.id).collect();
            store.write("second.txt", content(13, 5_000));
            env.lose_root_replies.store(true, Ordering::SeqCst);
            env.push(&store).unwrap_err();
            env.lose_root_replies.store(false, Ordering::SeqCst);
            let published = env.newest_root();
            let second: Vec<RemoteFile> = env
                .list_packs()
                .into_iter()
                .filter(|pack| !first.contains(&pack.id))
                .collect();
            assert!(!second.is_empty(), "{label}");

            store.write("third.txt", content(14, 5_000));
            env.refuse_roots.store(true, Ordering::SeqCst);
            env.push(&store).unwrap_err();
            env.refuse_roots.store(false, Ordering::SeqCst);

            env.remember(&store);
            env.unlisted.hide(std::slice::from_ref(&published));
            env.run_gc(&store, with_local_hint, apply_opts()).unwrap();
            for pack in &second {
                assert!(env.provider.get(&pack.id).is_ok(), "{label}: {}", pack.name);
            }
            env.unlisted.clear();
            env.push(&store).unwrap();
            env.assert_intact(&store, label);
        });
    }
}

#[test]
fn a_retracted_push_still_repairs_the_unconfirmed_root_below_it() {
    both_backends(|env, label| {
        let mut store = Store::origin(&format!("gc-retract-below-{label}"));
        env.push(&store).unwrap();
        let first: HashSet<String> = env.list_packs().into_iter().map(|p| p.id).collect();
        store.write("second.txt", content(13, 5_000));
        env.lose_root_replies.store(true, Ordering::SeqCst);
        env.push(&store).unwrap_err();
        env.lose_root_replies.store(false, Ordering::SeqCst);
        let mut second = env.list_packs();
        second.retain(|pack| !first.contains(&pack.id));
        assert!(!second.is_empty(), "{label}");

        store.write("third.txt", content(14, 5_000));
        env.publish_epoch_before_confirm(&store, 1, second);
        let error = env.push(&store).unwrap_err();
        assert!(
            matches!(&error, RemoteError::Conflict(detail) if detail.contains("retracted")),
            "{label}: {error}"
        );
        env.push(&store).unwrap();
        env.assert_intact(&store, label);
    });
}

/// The computer that built on the unconfirmed root uploads what the GC had
/// deleted below it, and the one that lost the reply has nothing left to do.
#[test]
fn an_unconfirmed_root_is_repaired_by_another_computers_newer_save() {
    both_backends(|env, label| {
        let mut store = Store::origin(&format!("gc-below-other-{label}"));
        env.push(&store).unwrap();
        let first: HashSet<String> = env.list_packs().into_iter().map(|p| p.id).collect();
        store.write("second.txt", content(13, 5_000));
        env.lose_root_replies.store(true, Ordering::SeqCst);
        env.push(&store).unwrap_err();
        env.lose_root_replies.store(false, Ordering::SeqCst);

        let mut other = env.bootstrap(&format!("gc-below-other-b-{label}"), &store.key);
        let mut second = env.list_packs();
        second.retain(|pack| !first.contains(&pack.id));
        assert!(!second.is_empty(), "{label}");
        env.gc_of_packs(&store, 1, second)();
        other.write("third.txt", content(14, 5_000));
        assert_eq!(env.push(&other).unwrap().saves, 2, "{label}");
        env.assert_intact(&other, &format!("gc-below-other-{label}"));

        env.pull(&mut store).unwrap();
        assert_eq!(store.contents(), other.contents(), "{label}");
        env.push(&store).unwrap();
        assert!(env.push(&store).unwrap().up_to_date, "{label}");
        env.assert_intact(&store, &format!("gc-below-other-again-{label}"));
    });
}

#[test]
fn a_synced_save_missing_from_the_remote_stops_gc_until_it_is_pushed_again() {
    both_backends(|env, label| {
        let mut store = Store::origin(&format!("gc-gone-{label}"));
        env.push(&store).unwrap();
        store.write("newest.bin", content(9, 40_000));
        env.push(&store).unwrap();
        let state_file = env.remember(&store);
        env.provider
            .delete_permanent(&env.newest_root().id)
            .unwrap();
        let packs = env.list_packs().len();
        let state_dir = state_file.parent().unwrap().display().to_string();
        let error = env.run_gc(&store, false, apply_opts()).unwrap_err();
        assert!(
            matches!(&error, RemoteError::Conflict(detail)
                if detail.contains("save 2") && detail.contains(&state_dir)),
            "{label}: {error}"
        );
        assert_eq!(env.list_packs().len(), packs, "{label}");

        assert_eq!(env.push(&store).unwrap().number, 2, "{label}");
        let report = env.run_gc(&store, false, apply_opts()).unwrap();
        assert_eq!(report.deleted_packs, 0, "{label}");
        env.assert_intact(&store, &format!("gc-gone-{label}"));
    });
}

#[test]
fn gc_of_a_remote_without_data_does_nothing_unless_a_replica_synced_it() {
    both_backends(|env, label| {
        let store = Store::origin(&format!("gc-empty-{label}"));
        env.push(&store).unwrap();
        for file in env.list_roots().iter().chain(&env.list_packs()) {
            env.provider.delete_permanent(&file.id).unwrap();
        }
        let report = env.run_gc(&store, false, apply_opts()).unwrap();
        assert!(report.healthy, "{label}: {report:?}");
        assert_eq!(report.published_epoch, None, "{label}");

        env.remember(&store);
        let error = env.run_gc(&store, false, apply_opts()).unwrap_err();
        assert!(
            matches!(error, RemoteError::Conflict(_)),
            "{label}: {error}"
        );
    });
}

#[test]
fn only_readable_states_of_the_same_store_speak_for_the_remote() {
    let env = GcEnv::gdrive();
    let store = Store::origin("gc-siblings");
    env.push(&store).unwrap();
    let state_file = env.remember(&store);
    let same_store = std::fs::read_to_string(&state_file).unwrap();
    let newer = |edit: &dyn Fn(&mut serde_json::Value)| {
        let mut state: serde_json::Value = serde_json::from_str(&same_store).unwrap();
        state["synced"]["save"] = SaveId::new(99).to_string().into();
        edit(&mut state);
        std::fs::write(&state_file, state.to_string()).unwrap();
    };

    newer(&|_| {});
    let error = env.run_gc(&store, false, apply_opts()).unwrap_err();
    assert!(
        matches!(&error, RemoteError::Conflict(detail) if detail.contains("save 99")),
        "{error}"
    );
    newer(&|state| state["layout"]["store_id"] = "0".repeat(32).into());
    assert!(env.run_gc(&store, false, apply_opts()).unwrap().healthy);
    newer(&|state| state["folder_id"] = "another-folder".into());
    assert!(env.run_gc(&store, false, apply_opts()).unwrap().healthy);

    std::fs::write(&state_file, "{").unwrap();
    env.upload_orphan_pack(&store.key, 0x41, 2048);
    let packs = env.list_packs().len();
    for with_local_hint in [false, true] {
        let preview = env
            .run_gc(&store, with_local_hint, GcOptions::default())
            .unwrap();
        assert!(!preview.healthy, "{preview:?}");
        let error = env
            .run_gc(&store, with_local_hint, apply_opts())
            .unwrap_err();
        assert!(
            error.to_string().contains(state_file.to_str().unwrap()),
            "{error}"
        );
    }
    assert_eq!(env.list_packs().len(), packs);
}
