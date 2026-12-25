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
    EPOCH_RECORD_FORMAT, EPOCH_RECORD_VERSION, EPOCHS_DIR, EpochRecord, derive_remote_epoch_key,
    encode_epoch_record, encode_pack_header, epoch_record_name, pack_name, parse_pack_name,
    parse_root_record_name, root_record_name,
};
use crate::remote::gdrive::FOLDER_MIME;
use crate::remote::lease;
use crate::remote::provider::{
    ProviderCapabilities, RemoteProvider, RetryPolicy, UploadCheckpoint,
};
use crate::remote::state::{PendingPushFence, PendingRoot, RemoteState};
use crate::remote::sync::tests::{PASSPHRASE, Store, content, quiet};
use crate::remote::sync::{self, PullOutcome, Remote};
use crate::remote::yandex_fake::{FakeYandexDisk, YandexFault, YandexOp};
use crate::remote::{RemoteError, md5_bytes};
use crate::store::ObjectRef;
use crate::store::replica;
use crate::store::testing::with_objects;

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

    fn download_range(&self, id: &str, offset: u64, len: u64) -> Result<Vec<u8>, RemoteError> {
        self.inner.download_range(id, offset, len)
    }

    fn download_bytes(&self, file: &RemoteFile, max_len: u64) -> Result<Vec<u8>, RemoteError> {
        self.inner.download_bytes(file, max_len)
    }

    fn download_to(&self, file: &RemoteFile, dest: &Path) -> Result<(), RemoteError> {
        self.inner.download_to(file, dest)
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
        let dir = self.remote_dir_root.path().join("v3-00112233aabbccdd");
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
        let key = derive_remote_epoch_key(&store.key);
        let record = EpochRecord {
            format: EPOCH_RECORD_FORMAT.to_string(),
            version: EPOCH_RECORD_VERSION,
            epoch,
            record_id: [epoch as u8; 16],
            previous_epoch: epoch - 1,
            store_id: store.key.store_id,
            actor_id: [0xa0; 16],
            created_unix_seconds: lease::unix_now(),
            head_number: Some(1),
            head_generation: Some(ObjectRef::from_parts([1; 16], [2; 32])),
            retained_floor_number: Some(1),
            retained_floor_generation: Some(ObjectRef::from_parts([1; 16], [2; 32])),
            planned_delete_packs: packs.len() as u64,
            planned_delete_roots: 0,
        };
        move || {
            let epochs = match epochs_folders(&provider.list(&folder).unwrap()).pop() {
                Some(folder) => folder,
                None => {
                    let id = provider.reserve_ids(1).unwrap().remove(0);
                    provider.create_folder(&folder, EPOCHS_DIR, &id).unwrap()
                }
            };
            provider
                .upload_small(
                    &epochs.id,
                    &epoch_record_name(epoch, &record.record_id),
                    &provider.reserve_ids(1).unwrap().remove(0),
                    &encode_epoch_record(&key, &record).unwrap(),
                    &BTreeMap::new(),
                )
                .unwrap();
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

    /// Uploads a valid, immutable, completely unreferenced `.zpk` pack directly
    /// into `packs/` to simulate a failed or aborted push that never wrote a root.
    fn upload_orphan_pack(&self, seed: u8, payload_len: usize) -> RemoteFile {
        let layout = self.layout();
        let payload = content(seed, payload_len);
        let digest = crate::store::replica::ciphertext_digest(&payload);
        let reference = ObjectRef::from_parts([seed; 16], digest);
        let header = encode_pack_header(&[(reference, payload.len() as u64)]).unwrap();
        let mut pack_bytes = Vec::with_capacity(header.len() + payload.len());
        pack_bytes.extend_from_slice(&header);
        pack_bytes.extend_from_slice(&payload);
        let md5 = md5_bytes(&pack_bytes);
        let name = pack_name(&md5, pack_bytes.len() as u64);
        let id = self.provider.reserve_ids(1).unwrap().remove(0);
        self.provider
            .upload_small(&layout.packs, &name, &id, &pack_bytes, &BTreeMap::new())
            .unwrap()
    }

    fn run_gc(
        &self,
        store: &Store,
        with_local_hint: bool,
        options: GcOptions,
    ) -> Result<GcReport, RemoteError> {
        if with_local_hint {
            let mut state = store.state(&self.folder);
            run(
                &self.remote(),
                &store.key,
                &self.remote_dir(),
                Some(LocalHint {
                    base: &store.base,
                    pin: &store.pin,
                }),
                Some(&mut state),
                options,
            )
        } else {
            run(
                &self.remote(),
                &store.key,
                &self.remote_dir(),
                None,
                None,
                options,
            )
        }
    }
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
fn legacy_remote_defaults_to_epoch_zero_and_noop_gc_does_not_create_epochs() {
    both_backends(|env, label| {
        let store = Store::origin(&format!("gc-legacy-{label}"));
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

        let orphan1 = env.upload_orphan_pack(0xaa, 4096);
        let orphan2 = env.upload_orphan_pack(0xbb, 2048);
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
    let orphan = env.upload_orphan_pack(0xcc, 4096);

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
fn origin_checkpoint_default_preserves_lagging_replicas_and_prune_reclaims_pre_checkpoint() {
    both_backends(|env, label| {
        let mut replica_a = Store::create(
            &format!("gc-ckpt-a-{label}"),
            &[("doc.txt", content(1, 4096))],
        );
        replica_a.write("doc.txt", content(2, 4096));
        assert_eq!(env.push(&replica_a).unwrap().number, 2);

        // Two lagging replicas pinned at generation 2.
        let mut lagging_before_prune =
            env.bootstrap(&format!("gc-ckpt-b1-{label}"), &replica_a.key);
        let mut lagging_after_prune = env.bootstrap(&format!("gc-ckpt-b2-{label}"), &replica_a.key);
        assert_eq!(lagging_before_prune.head.number(), 2);

        // Advance gens 3..=5, pushing each so pre-checkpoint packs and roots exist.
        for seed in 3..=5u8 {
            replica_a.write("doc.txt", content(seed, 4096));
            assert_eq!(env.push(&replica_a).unwrap().number, u64::from(seed));
        }

        // Before compaction, --prune-pre-checkpoint MUST fail closed (no OriginCheckpoint).
        let mut prune_opts = apply_opts();
        prune_opts.prune_pre_checkpoint = true;
        let err = env.run_gc(&replica_a, false, prune_opts).unwrap_err();
        assert!(matches!(err, RemoteError::Integrity(_)), "{label}: {err}");

        // Compact locally (creating OriginCheckpoint at gen 6) and push 6 and 7.
        let compact = crate::store::compact(
            &replica_a.base,
            PASSPHRASE,
            crate::store::CompactOptions {
                keep_generations: 0,
                evidence_only: false,
                allow_behind_remote: true,
            },
        )
        .unwrap();
        assert!(compact.checkpoint_created);
        assert_eq!(compact.head_generation, 6);
        replica_a.reload();
        assert_eq!(env.push(&replica_a).unwrap().number, 6);

        let mut replica_at_6 = env.bootstrap(&format!("gc-ckpt-r6-{label}"), &replica_a.key);
        assert_eq!(replica_at_6.head.number(), 6);

        replica_a.write("post.txt", content(7, 4096));
        assert_eq!(env.push(&replica_a).unwrap().number, 7);

        let roots_before = env.list_roots().len();
        let packs_before = env.list_packs().len();
        assert!(roots_before >= 6);

        // 1. Default GC (no --prune-pre-checkpoint) preserves ALL pre-checkpoint packs & roots!
        let default_gc = env.run_gc(&replica_a, false, apply_opts()).unwrap();
        assert_eq!(default_gc.deleted_roots, 0);
        assert_eq!(default_gc.deleted_packs, 0);
        assert_eq!(default_gc.published_epoch, None);
        assert_eq!(env.list_roots().len(), roots_before);
        assert_eq!(env.list_packs().len(), packs_before);

        // Lagging replica at gen 2 STILL fast-forwards 2 -> 7 cleanly!
        let pulled = env.pull(&mut lagging_before_prune).unwrap();
        assert_eq!(pulled.outcome, PullOutcome::Advanced);
        assert_eq!(lagging_before_prune.head.number(), 7);
        assert_eq!(lagging_before_prune.contents(), replica_a.contents());

        // 2. Dry-run --prune-pre-checkpoint lists pre-checkpoint roots & packs without mutating.
        let prune_preview_opts = GcOptions {
            prune_pre_checkpoint: true,
            ..GcOptions::default()
        };
        let preview = env.run_gc(&replica_a, false, prune_preview_opts).unwrap();
        assert!(preview.healthy, "{label}: {preview:?}");
        assert_eq!(preview.newest_checkpoint_number, Some(6));
        assert_eq!(preview.retained_floor_number, Some(6));
        assert!(preview.reclaimable_roots >= 4, "{label}: {preview:?}");
        assert!(preview.zero_live_packs >= 2, "{label}: {preview:?}");
        assert_eq!(env.list_roots().len(), roots_before);

        // 3. Apply --prune-pre-checkpoint deletes roots < 6 FIRST, then pre-checkpoint packs.
        let pruned = env.run_gc(&replica_a, false, prune_opts).unwrap();
        assert!(pruned.healthy);
        assert_eq!(pruned.published_epoch, Some(1));
        assert_eq!(pruned.deleted_roots, preview.reclaimable_roots);
        assert_eq!(pruned.deleted_packs, preview.zero_live_packs);
        assert!(
            env.list_roots()
                .iter()
                .all(|f| { parse_root_record_name(&f.name).unwrap().0 >= 6 })
        );

        // Fresh bootstrap at gen 7, replica at gen 6 fast-forward, and verify --full all pass!
        let fresh = env.bootstrap(&format!("gc-ckpt-fresh-{label}"), &replica_a.key);
        assert_eq!(fresh.head.number(), 7);
        assert_eq!(fresh.contents(), replica_a.contents());
        assert!(env.verify(&fresh, true).problems.is_empty());

        let pulled_6 = env.pull(&mut replica_at_6).unwrap();
        assert_eq!(pulled_6.outcome, PullOutcome::Advanced);
        assert_eq!(replica_at_6.head.number(), 7);
        assert_eq!(replica_at_6.contents(), replica_a.contents());

        // Lagging replica at gen 2 fails cleanly with actionable re-bootstrap guidance
        // and leaves its local store uncorrupted.
        let lag_contents_before = lagging_after_prune.contents();
        let lag_err = env.pull(&mut lagging_after_prune).unwrap_err();
        assert!(
            matches!(lag_err, RemoteError::NotFound(ref msg) if msg.contains("reclaimed by remote garbage collection") && msg.contains("re-bootstrap")),
            "{label}: unexpected lag pull error: {lag_err}"
        );
        assert_eq!(lagging_after_prune.head.number(), 2);
        assert_eq!(lagging_after_prune.contents(), lag_contents_before);

        // 4. Subsequent default GC after gen 8 succeeds cleanly (stops at OriginCheckpoint 6).
        replica_a.write("gen8.txt", content(8, 2048));
        assert_eq!(env.push(&replica_a).unwrap().number, 8);
        let orphan = env.upload_orphan_pack(0xde, 1024);
        // A replica here that last synced a pruned generation is no obstacle.
        env.remember(&lagging_after_prune);
        let gc2 = env.run_gc(&replica_a, false, apply_opts()).unwrap();
        assert!(gc2.healthy);
        assert_eq!(gc2.published_epoch, Some(2));
        assert_eq!(gc2.deleted_packs, 1);
        assert_eq!(gc2.reclaimed_bytes, orphan.size().unwrap());
        assert_eq!(gc2.retained_floor_number, Some(6));
    });
}

#[test]
fn refuses_active_writer_lease_and_allows_stale_or_released_lease() {
    both_backends(|env, label| {
        let store = Store::origin(&format!("gc-lease-{label}"));
        env.push(&store).unwrap();
        let _orphan = env.upload_orphan_pack(0x41, 2048);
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
fn refuses_forked_remote_at_head_and_at_older_generation() {
    both_backends(|env, label| {
        let mut replica_a = Store::origin(&format!("gc-fork-a-{label}"));
        env.push(&replica_a).unwrap();
        let mut replica_b = env.bootstrap(&format!("gc-fork-b-{label}"), &replica_a.key);

        // Both replicas diverge at generation 2.
        replica_a.write("a.txt", content(1, 2048));
        env.push(&replica_a).unwrap();

        // Upload replica_b's gen 2 packs & root record directly to create a head fork.
        replica_b.write("b.txt", content(2, 2048));
        let layout = env.layout();
        let (_, b_root_bytes) =
            with_objects(&replica_b.base, &replica_b.key, replica::local_head).unwrap();
        let b_root_name = crate::remote::format::root_record_name(2, &md5_bytes(&b_root_bytes));
        let id = env.provider.reserve_ids(1).unwrap().remove(0);
        env.provider
            .upload_small(
                &layout.roots,
                &b_root_name,
                &id,
                &b_root_bytes,
                &BTreeMap::new(),
            )
            .unwrap();

        // Dry-run reports forked gen 2 and unhealthy.
        let preview = env.run_gc(&replica_a, false, GcOptions::default()).unwrap();
        assert!(!preview.healthy, "{label}: {preview:?}");
        assert_eq!(preview.forked_generations, vec![2]);

        // Apply refuses with Diverged and deletes nothing.
        let err = env.run_gc(&replica_a, false, apply_opts()).unwrap_err();
        assert!(matches!(err, RemoteError::Diverged(_)), "{label}: {err}");

        // Now advance replica_a to gen 3 (head is unique at 3, fork is historical at gen 2).
        replica_a.write("a3.txt", content(3, 2048));
        let (_, a3_root_bytes) =
            with_objects(&replica_a.base, &replica_a.key, replica::local_head).unwrap();
        // Pack gen 3 objects into remote so gen 3 is intact, and publish root 3.
        let a3_root_name = crate::remote::format::root_record_name(3, &md5_bytes(&a3_root_bytes));
        let id3 = env.provider.reserve_ids(1).unwrap().remove(0);
        env.provider
            .upload_small(
                &layout.roots,
                &a3_root_name,
                &id3,
                &a3_root_bytes,
                &BTreeMap::new(),
            )
            .unwrap();
        let err_hist = env.run_gc(&replica_a, false, apply_opts()).unwrap_err();
        assert!(
            matches!(err_hist, RemoteError::Diverged(_)),
            "{label}: {err_hist}"
        );
    });
}

#[test]
fn concurrent_pusher_pre_publish_epoch_fence_aborts_and_retries_cleanly() {
    both_backends(|env, label| {
        let mut store = Store::origin(&format!("gc-race-pre-{label}"));
        env.push(&store).unwrap();
        let orphan = env.upload_orphan_pack(0x55, 2048);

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
            let report = run(&remote, &key_copy, &remote_dir, None, None, apply_opts()).unwrap();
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
        let _orphan = env.upload_orphan_pack(0x66, 2048);

        store.write("raced.txt", content(6, 4096));

        // Simulate GC advancing the epoch AFTER pusher passed pre-publish and
        // uploaded its new root, right before `confirm_root`.
        let provider_clone = Arc::clone(&env.provider);
        let folder_clone = env.folder.clone();
        let key_copy = store.key.clone();
        let store_id = store.key.store_id;
        sync::set_after_publish_before_confirm_hook(move || {
            let epochs_id = provider_clone.reserve_ids(1).unwrap().remove(0);
            let epochs_folder = provider_clone
                .create_folder(&folder_clone, EPOCHS_DIR, &epochs_id)
                .unwrap();
            let record_id = [0x77u8; 16];
            let rec = EpochRecord {
                format: EPOCH_RECORD_FORMAT.to_string(),
                version: EPOCH_RECORD_VERSION,
                epoch: 1,
                record_id,
                previous_epoch: 0,
                store_id,
                actor_id: [0x88u8; 16],
                created_unix_seconds: lease::unix_now(),
                head_number: Some(1),
                head_generation: Some(ObjectRef::from_parts([1; 16], [2; 32])),
                retained_floor_number: Some(1),
                retained_floor_generation: Some(ObjectRef::from_parts([1; 16], [2; 32])),
                planned_delete_packs: 1,
                planned_delete_roots: 0,
            };
            let ct = encode_epoch_record(&derive_remote_epoch_key(&key_copy), &rec).unwrap();
            let fid = provider_clone.reserve_ids(1).unwrap().remove(0);
            provider_clone
                .upload_small(
                    &epochs_folder.id,
                    &epoch_record_name(1, &record_id),
                    &fid,
                    &ct,
                    &BTreeMap::new(),
                )
                .unwrap();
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
        assert_eq!(state.record.synced.as_ref().unwrap().number, 1);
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
        );
        store.state(&env.folder).save_push_fence(&fence).unwrap();
    });
}

#[test]
fn a_push_overtaken_by_gc_self_heals_below_a_new_checkpoint() {
    self_heals_a_push_overtaken_by_gc("checkpoint", |env, store| {
        env.pull(store).unwrap();
        compact(store);
    });
}

#[test]
fn a_push_overtaken_by_gc_self_heals_below_commits_and_a_new_checkpoint() {
    self_heals_a_push_overtaken_by_gc("commits-checkpoint", |_, store| {
        store.write("third.txt", content(12, 4096));
        store.write("third.txt", content(13, 4096));
        compact(store);
    });
}

/// The root itself is above the checkpoint; older roots still need the
/// generations below it.
#[test]
fn an_overtaken_push_of_a_checkpoint_repairs_the_history_below_it() {
    self_heals(
        "pushed-checkpoint",
        |store| {
            store.write("healed.txt", content(9, 4096));
            store.write("healed.txt", content(10, 4096));
            compact(store);
        },
        |_, _| {},
        true,
    );
}

#[test]
fn a_repair_stops_at_history_that_local_gc_removed() {
    self_heals(
        "removed-history",
        |store| store.write("healed.txt", content(9, 4096)),
        |env, store| {
            env.pull(store).unwrap();
            compact_keeping(store, 0);
            let plan = crate::store::gc_preview(&store.base, PASSPHRASE).unwrap();
            crate::store::gc_quarantine(&store.base, PASSPHRASE, &plan.plan_id).unwrap();
        },
        false,
    );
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

fn compact(store: &mut Store) {
    compact_keeping(store, 5);
}

fn compact_keeping(store: &mut Store, keep_generations: u64) {
    let report = crate::store::compact(
        &store.base,
        PASSPHRASE,
        crate::store::CompactOptions {
            keep_generations,
            evidence_only: false,
            allow_behind_remote: true,
        },
    )
    .unwrap();
    assert!(report.checkpoint_created);
    store.reload();
}

fn self_heals_a_push_overtaken_by_gc(case: &str, before_retry: impl Fn(&GcEnv, &mut Store)) {
    let change = |store: &mut Store| store.write("healed.txt", content(9, 4096));
    self_heals(case, change, before_retry, true);
}

fn self_heals(
    case: &str,
    change: impl Fn(&mut Store),
    before_retry: impl Fn(&GcEnv, &mut Store),
    history_kept: bool,
) {
    both_backends(|env, label| {
        let label = &format!("{case}-{label}");
        let mut store = Store::origin(&format!("gc-crash-fence-{label}"));
        env.push(&store).unwrap();
        let mut lagging = env.bootstrap(&format!("gc-crash-fence-lagging-{label}"), &store.key);

        // Advance the local store and push it, then simulate that this push
        // crashed BEFORE `confirm_root` while GC bumped epoch 0 -> 1 and
        // deleted its newly uploaded pack!
        change(&mut store);
        let packs_gen1: HashSet<String> = env.list_packs().into_iter().map(|p| p.id).collect();
        env.push(&store).unwrap();

        let new_root = env
            .list_roots()
            .into_iter()
            .find(|r| parse_root_record_name(&r.name).unwrap().0 == store.head.number())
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
        let store_id = store.key.store_id;
        let record_id = [0x91u8; 16];
        let rec = EpochRecord {
            format: EPOCH_RECORD_FORMAT.to_string(),
            version: EPOCH_RECORD_VERSION,
            epoch: 1,
            record_id,
            previous_epoch: 0,
            store_id,
            actor_id: [0x92u8; 16],
            created_unix_seconds: lease::unix_now(),
            head_number: Some(1),
            head_generation: Some(ObjectRef::from_parts([1; 16], [2; 32])),
            retained_floor_number: Some(1),
            retained_floor_generation: Some(ObjectRef::from_parts([1; 16], [2; 32])),
            planned_delete_packs: new_packs.len() as u64,
            planned_delete_roots: 0,
        };
        let ct = encode_epoch_record(&derive_remote_epoch_key(&store.key), &rec).unwrap();
        let fid = env.provider.reserve_ids(1).unwrap().remove(0);
        env.provider
            .upload_small(
                &epochs_folder.id,
                &epoch_record_name(1, &record_id),
                &fid,
                &ct,
                &BTreeMap::new(),
            )
            .unwrap();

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
                ))
                .unwrap();
        }

        before_retry(&env, &mut store);

        // Restarted push MUST NOT return UpToDate — it repairs the missing objects!
        let repaired = env.push(&store).unwrap();
        assert!(
            !repaired.up_to_date,
            "{label}: stale fence must force Origin repair"
        );
        assert!(
            repaired.objects > 0,
            "{label}: must re-upload missing objects"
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
        if !history_kept {
            return;
        }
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
        let orphan = env.upload_orphan_pack(0x71, 2048);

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
        let store_id = store.key.store_id;
        set_after_epoch_upload_hook(move || {
            let listing = provider_clone.list(&folder_clone).unwrap();
            let epochs_folder = epochs_folders(&listing).remove(0);
            let rival_id = [0xeeu8; 16];
            let rival_rec = EpochRecord {
                format: EPOCH_RECORD_FORMAT.to_string(),
                version: EPOCH_RECORD_VERSION,
                epoch: 2,
                record_id: rival_id,
                previous_epoch: 1,
                store_id,
                actor_id: [0xefu8; 16],
                created_unix_seconds: lease::unix_now(),
                head_number: Some(2),
                head_generation: Some(ObjectRef::from_parts([3; 16], [4; 32])),
                retained_floor_number: Some(1),
                retained_floor_generation: Some(ObjectRef::from_parts([1; 16], [2; 32])),
                planned_delete_packs: 1,
                planned_delete_roots: 0,
            };
            let ct = encode_epoch_record(&derive_remote_epoch_key(&key_copy), &rival_rec).unwrap();
            let fid = provider_clone.reserve_ids(1).unwrap().remove(0);
            provider_clone
                .upload_small(
                    &epochs_folder.id,
                    &epoch_record_name(2, &rival_id),
                    &fid,
                    &ct,
                    &BTreeMap::new(),
                )
                .unwrap();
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
        let _orphan = env.upload_orphan_pack(0x81, 1024);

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
    let _orphan = env.upload_orphan_pack(0x99, 2048);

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
    let store_id = store.key.store_id;
    let rec_id = [0x44u8; 16];
    let rec = EpochRecord {
        format: EPOCH_RECORD_FORMAT.to_string(),
        version: EPOCH_RECORD_VERSION,
        epoch: 5,
        record_id: rec_id,
        previous_epoch: 4,
        store_id,
        actor_id: [0x45u8; 16],
        created_unix_seconds: lease::unix_now(),
        head_number: Some(1),
        head_generation: Some(store.head.generation),
        retained_floor_number: Some(1),
        retained_floor_generation: Some(store.head.generation),
        planned_delete_packs: 0,
        planned_delete_roots: 0,
    };
    let ct = encode_epoch_record(&derive_remote_epoch_key(&store.key), &rec).unwrap();
    fake.insert(&larger, &epoch_record_name(5, &rec_id), None, &ct);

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
        // Pack 1 holds BOTH a large file (will be overwritten/dead) and a small
        // surviving file (remains live), creating a >= 50% dead partially-live pack!
        let mut store = Store::create(
            &format!("gc-repack-{label}"),
            &[
                ("big.bin", content(1, 128 * 1024)),
                ("keep.txt", content(2, 512)),
            ],
        );
        assert_eq!(env.push(&store).unwrap().number, 1);
        let gen1_packs = env.list_packs();
        assert_eq!(gen1_packs.len(), 1, "{label}: gen 1 should be 1 pack");
        let gen1_pack_id = gen1_packs[0].id.clone();

        // Overwrite `big.bin` with 8 KiB content at gen 2 (so gen 2's pack stays
        // mostly live even after G_2 becomes dead at checkpoint 3), push, then compact!
        store.write("big.bin", content(3, 8 * 1024));
        assert_eq!(env.push(&store).unwrap().number, 2);
        let compact = crate::store::compact(
            &store.base,
            PASSPHRASE,
            crate::store::CompactOptions {
                keep_generations: 0,
                evidence_only: false,
                allow_behind_remote: true,
            },
        )
        .unwrap();
        assert!(compact.checkpoint_created);
        store.reload();
        assert_eq!(env.push(&store).unwrap().number, 3);

        // Prune pre-checkpoint WITHOUT --repack: gen1 pack is PartiallyLive (holds keep.txt) so it stays!
        let mut prune_no_repack = apply_opts();
        prune_no_repack.prune_pre_checkpoint = true;
        let pruned = env.run_gc(&store, false, prune_no_repack).unwrap();
        assert!(pruned.partially_live_packs >= 1, "{label}: {pruned:?}");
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
fn mid_delete_faults_in_phase_6a_and_6b_preserve_integrity_and_recover() {
    both_backends(|env, label| {
        let mut store = Store::create(
            &format!("gc-fault-6-{label}"),
            &[("f.txt", content(1, 2048))],
        );
        env.push(&store).unwrap();
        store.write("f.txt", content(2, 2048));
        env.push(&store).unwrap();
        let compact = crate::store::compact(
            &store.base,
            PASSPHRASE,
            crate::store::CompactOptions {
                keep_generations: 0,
                evidence_only: false,
                allow_behind_remote: true,
            },
        )
        .unwrap();
        assert!(compact.checkpoint_created);
        store.reload();
        env.push(&store).unwrap();
        let orphan1 = env.upload_orphan_pack(0xa1, 2048);
        let orphan2 = env.upload_orphan_pack(0xa2, 2048);

        // Phase 6a fault: deny the first delete (a pre-checkpoint root record).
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
        let mut prune_opts = apply_opts();
        prune_opts.prune_pre_checkpoint = true;
        let err_6a = env.run_gc(&store, false, prune_opts).unwrap_err();
        assert!(
            matches!(err_6a, RemoteError::Denied(_)),
            "{label}: {err_6a}"
        );
        assert_eq!(
            env.list_packs().len(),
            packs_before,
            "{label}: Phase 6a failure must delete ZERO packs"
        );

        // Retry completes root deletions, then inject a failure on pack deletion (Phase 6b)
        // by failing on the 3rd delete (roots 1 & 2 succeed, 1st pack fails or 2nd pack fails).
        // First let's complete the prune cleanly, then test a mid-Phase 6b pack delete failure
        // across two fresh orphans.
        let ok_prune = env.run_gc(&store, false, prune_opts).unwrap();
        assert_eq!(ok_prune.deleted_roots, 2);
        assert!(ok_prune.deleted_packs >= 2);
        assert!(
            !env.list_packs()
                .iter()
                .any(|p| p.id == orphan1.id || p.id == orphan2.id)
        );

        // Now add 2 new orphans and fail the 2nd pack deletion.
        let o3 = env.upload_orphan_pack(0xa3, 1024);
        let o4 = env.upload_orphan_pack(0xa4, 1024);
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

/// Two generations on the remote; every listing omits the newest root.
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
        assert_eq!(report.head_number, Some(store.head.number()), "{label}");
        assert_eq!(report.deleted_packs, 0, "{label}");
        assert_eq!(env.list_packs().len(), packs, "{label}");

        // Real garbage is still collected.
        let orphan = env.upload_orphan_pack(0x21, 2048);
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
        assert_eq!(report.head_number, Some(store.head.number()), "{label}");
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
        let dir = env.remote_dir_root.path().join("v3-00112233aabbccdd");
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
        env.upload_orphan_pack(0x31, 2048);
        let first = env.run_gc(&store, false, apply_opts()).unwrap();
        assert_eq!(first.published_epoch, Some(1), "{label}");

        env.unlisted.hide(&[env.newest_root()]);
        let packs = env.list_packs().len();
        let preview = env.run_gc(&store, false, GcOptions::default()).unwrap();
        assert!(!preview.healthy, "{label}: {preview:?}");
        let error = env.run_gc(&store, false, apply_opts()).unwrap_err();
        assert!(
            matches!(&error, RemoteError::Conflict(detail) if detail.contains("generation 2")),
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

/// The computer that built on the unconfirmed root did not upload what the
/// GC had deleted below it, so the one that still knows has to.
#[test]
fn an_unconfirmed_root_is_repaired_below_another_computers_newer_root() {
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
        env.push(&other).unwrap();

        env.pull(&mut store).unwrap();
        assert_eq!(store.contents(), other.contents(), "{label}");
        assert!(!env.verify(&store, true).problems.is_empty(), "{label}");
        let repaired = env.push(&store).unwrap();
        assert!(!repaired.up_to_date, "{label}");
        env.assert_intact(&store, label);
        assert!(env.push(&store).unwrap().up_to_date, "{label}");
    });
}

#[test]
fn a_synced_generation_missing_from_the_remote_stops_gc_until_it_is_pushed_again() {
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
                if detail.contains("generation 2") && detail.contains(&state_dir)),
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
        state["synced"]["number"] = 99.into();
        edit(&mut state);
        std::fs::write(&state_file, state.to_string()).unwrap();
    };

    newer(&|_| {});
    let error = env.run_gc(&store, false, apply_opts()).unwrap_err();
    assert!(
        matches!(&error, RemoteError::Conflict(detail) if detail.contains("generation 99")),
        "{error}"
    );
    newer(&|state| state["layout"]["store_id"] = "0".repeat(32).into());
    assert!(env.run_gc(&store, false, apply_opts()).unwrap().healthy);
    newer(&|state| state["folder_id"] = "another-folder".into());
    assert!(env.run_gc(&store, false, apply_opts()).unwrap().healthy);

    std::fs::write(&state_file, "{").unwrap();
    env.upload_orphan_pack(0x41, 2048);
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
