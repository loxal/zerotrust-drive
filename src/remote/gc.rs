// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! Fail-closed, epoch-fenced remote garbage collection (`zdrive remote gc`).
//!
//! Default runs perform a read-only dry-run audit and preview without writing
//! to the remote. `--apply --confirm-no-active-writers` publishes a new
//! authenticated epoch record under `<folder>/epochs/<epoch>-<id>.ze`,
//! re-verifies that no competing GC, new root record, or active writer lease
//! appeared, and then deletes pre-checkpoint roots (when requested) followed by
//! unreachable or repacked packs.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use md5::Digest;
use serde::{Deserialize, Serialize};

use crate::store::replica::{self, GenerationInfo, MAX_OBJECT_CIPHERTEXT, MAX_ROOT_RECORD};
use crate::store::{NamespacePin, ObjectRef};

use super::format::{
    EPOCH_RECORD_FORMAT, EPOCH_RECORD_VERSION, EPOCHS_DIR, EpochRecord, MAX_EPOCH_RECORD,
    MAX_PACK_OBJECTS, PackEntry, TARGET_PACK_BYTES, decode_epoch_record, derive_remote_epoch_key,
    encode_epoch_record, encode_pack_header, epoch_record_name, pack_header_len, pack_name,
    parse_epoch_record_name, parse_pack_header, parse_pack_name, parse_pack_prefix,
    parse_root_record_name, valid_file_id,
};
use super::lease::{self, Peer};
use super::provider::{RemoteFile, RemoteProvider, UploadCheckpoint};
use super::state::{LOCK_FILE, RemoteState, StateRecord, lock_existing, remove_tree};
use super::sync::{
    DOWNLOAD_PARALLELISM, HEADER_PROBE, INCOMING_FREE_RESERVE, KnownRecord, Layout, Remote,
    RemoteIndex, add_unlisted_roots, first_fatal, generate_ids, incoming_free_bytes,
    incoming_pack_path, known_records, parallel_map, read_layout, remote_index_with_cache,
};
use super::{
    RemoteError, ensure_private_dir, hex, md5_bytes, md5_file, read_private_file, unhex,
    write_private_file,
};

const GC_STATE_FORMAT: &str = "zerotrust-drive-remote-gc-state";
const GC_STATE_VERSION: u32 = 1;
const GC_STATE_FILE: &str = "state.json";
const GC_DIR: &str = "gc";
const HEADERS_DIR: &str = "headers";
const INCOMING_DIR: &str = "incoming";
const OUTGOING_DIR: &str = "outgoing";
const MAX_GC_STATE_FILE: u64 = 64 * 1024;
const MAX_CHECKPOINT_FILE: u64 = 16 * 1024;
const MAX_HEADER_FILE: u64 = 15 << 20;
const MAX_GC_METADATA_CACHE: usize = 65_536;

/// Default minimum dead-byte percentage for `--repack` candidates.
pub(crate) const DEFAULT_REPACK_MIN_DEAD_PERCENT: u8 = 50;
/// Default cap on live bytes rewritten per `--repack` run (512 MiB).
pub(crate) const DEFAULT_REPACK_MAX_BYTES: u64 = 512 << 20;

/// Session-scoped cache of verified epoch records keyed by `(file_id, md5)`.
pub(crate) type EpochSessionCache = HashMap<(String, [u8; 16]), EpochRecord>;

/// An unreadable, corrupted, or unauthenticatable `.ze` epoch record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DamagedEpoch {
    pub(crate) name: String,
    pub(crate) reason: String,
}

/// Authenticated view of a remote's `epochs/` directory (or directories on
/// Google Drive if duplicate folders were created concurrently).
#[derive(Debug, Default)]
pub(crate) struct RemoteEpochs {
    /// Non-trashed `epochs` folders in `remote.folder_id`, sorted by `id`.
    pub(crate) folders: Vec<RemoteFile>,
    /// Highest authenticated epoch (`0` when no `epochs/` or no records exist).
    pub(crate) current: u64,
    /// Authenticated records whose `epoch == current` (`len > 1` => concurrent GC conflict).
    pub(crate) at_current: Vec<(RemoteFile, EpochRecord)>,
    /// Highest `retained_floor_number` across all authenticated epoch records.
    pub(crate) max_retained_floor: Option<(u64, ObjectRef)>,
    /// Highest `head_number` across all authenticated epoch records.
    pub(crate) max_head: Option<u64>,
    pub(crate) damaged: Vec<DamagedEpoch>,
}

/// Non-trashed direct child folders named `epochs`, sorted deterministically by id.
pub(crate) fn epochs_folders(folder_listing: &[RemoteFile]) -> Vec<RemoteFile> {
    let mut folders: Vec<RemoteFile> = folder_listing
        .iter()
        .filter(|file| !file.trashed && file.is_folder() && file.name == EPOCHS_DIR)
        .cloned()
        .collect();
    folders.sort_by(|left, right| left.id.cmp(&right.id));
    folders
}

/// Lists all `epochs` folders present in `folder_listing` (in parallel) and
/// authenticates every `.ze` record found across them. Performs zero network
/// calls on legacy remotes that have no `epochs/` folder.
pub(crate) fn read_remote_epochs(
    remote: &Remote<'_>,
    folder_listing: &[RemoteFile],
    kdf_md5: &[u8; 16],
    store_key: &[u8; 32],
    cache: &mut EpochSessionCache,
) -> Result<RemoteEpochs, RemoteError> {
    let folders = epochs_folders(folder_listing);
    if folders.is_empty() {
        return Ok(RemoteEpochs::default());
    }
    let listings = parallel_list_folders(remote.provider, &folders)?;
    parse_remote_epochs(remote, folders, listings, kdf_md5, store_key, cache)
}

pub(crate) fn parallel_list_folders(
    provider: &dyn RemoteProvider,
    folders: &[RemoteFile],
) -> Result<Vec<Vec<RemoteFile>>, RemoteError> {
    if folders.is_empty() {
        return Ok(Vec::new());
    }
    if folders.len() == 1 {
        return Ok(vec![provider.list(&folders[0].id)?]);
    }
    let results: Vec<Result<Vec<RemoteFile>, RemoteError>> = std::thread::scope(|scope| {
        let handles: Vec<_> = folders
            .iter()
            .map(|folder| {
                let id = folder.id.as_str();
                scope.spawn(move || provider.list(id))
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| {
                handle
                    .join()
                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
            })
            .collect()
    });
    results.into_iter().collect()
}

/// Parses and authenticates the union of `.ze` files across one or more
/// `epochs` folder listings.
pub(crate) fn parse_remote_epochs(
    remote: &Remote<'_>,
    folders: Vec<RemoteFile>,
    folder_files: Vec<Vec<RemoteFile>>,
    kdf_md5: &[u8; 16],
    store_key: &[u8; 32],
    cache: &mut EpochSessionCache,
) -> Result<RemoteEpochs, RemoteError> {
    let mut by_id: BTreeMap<String, RemoteFile> = BTreeMap::new();
    for files in folder_files {
        for file in files {
            if !file.trashed {
                by_id.entry(file.id.clone()).or_insert(file);
            }
        }
    }
    let mut candidates: Vec<(RemoteFile, u64, [u8; 16])> = Vec::new();
    for file in by_id.into_values() {
        if file.is_folder() {
            continue;
        }
        let Some((epoch, record_id)) = parse_epoch_record_name(&file.name) else {
            continue;
        };
        candidates.push((file, epoch, record_id));
    }
    candidates.sort_by(|left, right| (&left.0.name, &left.0.id).cmp(&(&right.0.name, &right.0.id)));

    let epoch_key = derive_remote_epoch_key(store_key);
    let mut out = RemoteEpochs {
        folders,
        ..RemoteEpochs::default()
    };
    let mut authenticated: Vec<(RemoteFile, EpochRecord)> = Vec::new();

    for (file, filename_epoch, filename_id) in candidates {
        let size = file.size().unwrap_or(0);
        if size == 0 || size > MAX_EPOCH_RECORD {
            out.damaged.push(DamagedEpoch {
                name: file.name,
                reason: format!("size {size} is outside 1..={MAX_EPOCH_RECORD}"),
            });
            continue;
        }
        if let Some(md5) = file.md5()
            && let Some(cached) = cache.get(&(file.id.clone(), md5))
            && cached
                .validate(filename_epoch, &filename_id, kdf_md5)
                .is_ok()
        {
            authenticated.push((file, cached.clone()));
            continue;
        }
        let bytes = match remote.provider.download_bytes(&file, MAX_EPOCH_RECORD) {
            Ok(bytes) => bytes,
            Err(RemoteError::Integrity(reason)) => {
                out.damaged.push(DamagedEpoch {
                    name: file.name,
                    reason,
                });
                continue;
            }
            Err(error) => return Err(error),
        };
        match decode_epoch_record(&epoch_key, filename_epoch, &filename_id, kdf_md5, &bytes) {
            Ok(record) => {
                if let Some(md5) = file.md5() {
                    cache.insert((file.id.clone(), md5), record.clone());
                }
                authenticated.push((file, record));
            }
            Err(reason) => {
                out.damaged.push(DamagedEpoch {
                    name: file.name,
                    reason,
                });
            }
        }
    }

    for (file, record) in authenticated {
        out.max_head = out.max_head.max(record.head_number);
        if let (Some(floor_num), Some(floor_gen)) = (
            record.retained_floor_number,
            record.retained_floor_generation,
        ) {
            let replace = match out.max_retained_floor {
                None => true,
                Some((current_floor, _)) => floor_num > current_floor,
            };
            if replace {
                out.max_retained_floor = Some((floor_num, floor_gen));
            }
        }
        if record.epoch > out.current {
            out.current = record.epoch;
            out.at_current.clear();
            out.at_current.push((file, record));
        } else if record.epoch == out.current && out.current > 0 {
            out.at_current.push((file, record));
        }
    }
    out.at_current.sort_by(|left, right| {
        (left.1.record_id, &left.0.id).cmp(&(right.1.record_id, &right.0.id))
    });
    Ok(out)
}

/// Optional read-only local store hint (`--encrypted-dir`) to satisfy metadata
/// and repack object reads without downloading them from the remote.
#[derive(Clone, Copy)]
pub(crate) struct LocalHint<'a> {
    pub(crate) base: &'a Path,
    pub(crate) pin: &'a NamespacePin,
}

/// Configuration of one `zdrive remote gc` invocation.
#[derive(Clone, Copy, Debug)]
pub(crate) struct GcOptions {
    pub(crate) apply: bool,
    pub(crate) confirm_no_active_writers: bool,
    pub(crate) prune_pre_checkpoint: bool,
    pub(crate) repack: bool,
    pub(crate) repack_min_dead_percent: u8,
    pub(crate) repack_max_bytes: u64,
    pub(crate) permanent: bool,
    pub(crate) include_damaged_packs: bool,
}

impl Default for GcOptions {
    fn default() -> Self {
        Self {
            apply: false,
            confirm_no_active_writers: false,
            prune_pre_checkpoint: false,
            repack: false,
            repack_min_dead_percent: DEFAULT_REPACK_MIN_DEAD_PERCENT,
            repack_max_bytes: DEFAULT_REPACK_MAX_BYTES,
            permanent: false,
            include_damaged_packs: false,
        }
    }
}

impl GcOptions {
    pub(crate) fn validate(&self) -> Result<(), String> {
        if self.apply && !self.confirm_no_active_writers {
            return Err(
                "refusing `--apply` without `--confirm-no-active-writers`: confirm no unleased writers or mounts are actively pushing before reclaiming remote objects"
                    .to_string(),
            );
        }
        if self.permanent && !self.apply {
            return Err("`--permanent` requires `--apply`".to_string());
        }
        if self.repack_min_dead_percent == 0 || self.repack_min_dead_percent > 100 {
            return Err(format!(
                "`--repack-min-dead-percent` must be in 1..=100 (got {})",
                self.repack_min_dead_percent
            ));
        }
        Ok(())
    }
}

/// Structured outcome of a dry-run preview or applied remote GC run.
#[derive(Clone, Debug, Default)]
pub(crate) struct GcReport {
    pub(crate) applied: bool,
    pub(crate) healthy: bool,
    pub(crate) observed_epoch: u64,
    pub(crate) published_epoch: Option<u64>,
    pub(crate) active_leases: usize,
    pub(crate) forked_generations: Vec<u64>,
    pub(crate) damaged_roots: Vec<String>,
    pub(crate) damaged_epochs: Vec<String>,
    pub(crate) damaged_packs: usize,
    pub(crate) damaged_pack_bytes: u64,
    pub(crate) head_number: Option<u64>,
    pub(crate) newest_checkpoint_number: Option<u64>,
    pub(crate) retained_floor_number: Option<u64>,
    pub(crate) retained_generations: usize,
    pub(crate) reachable_objects: usize,
    pub(crate) total_packs: usize,
    pub(crate) total_pack_bytes: u64,
    pub(crate) fully_live_packs: usize,
    pub(crate) fully_live_bytes: u64,
    pub(crate) partially_live_packs: usize,
    pub(crate) partially_live_bytes: u64,
    pub(crate) partially_live_dead_bytes: u64,
    pub(crate) zero_live_packs: usize,
    pub(crate) zero_live_bytes: u64,
    pub(crate) duplicate_packs: usize,
    pub(crate) duplicate_bytes: u64,
    pub(crate) repack_candidate_packs: usize,
    pub(crate) repack_live_bytes: u64,
    pub(crate) repack_reclaimed_bytes: u64,
    pub(crate) repack_uploaded_packs: usize,
    pub(crate) repack_uploaded_bytes: u64,
    pub(crate) reclaimable_roots: usize,
    pub(crate) deleted_roots: usize,
    pub(crate) deleted_packs: usize,
    pub(crate) reclaimed_bytes: u64,
    pub(crate) permanent: bool,
    pub(crate) soft_delete_provider: bool,
    pub(crate) blockers: Vec<String>,
    pub(crate) warnings: Vec<String>,
}

impl GcReport {
    pub(crate) fn planned_delete_packs(&self, include_damaged: bool) -> usize {
        self.zero_live_packs
            + self.duplicate_packs
            + self.repack_candidate_packs
            + if include_damaged {
                self.damaged_packs
            } else {
                0
            }
    }

    pub(crate) fn planned_reclaim_bytes(&self, include_damaged: bool) -> u64 {
        self.zero_live_bytes
            + self.duplicate_bytes
            + self.repack_reclaimed_bytes
            + if include_damaged {
                self.damaged_pack_bytes
            } else {
                0
            }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingEpoch {
    epoch: u64,
    record_id: String,
    file_id: String,
    folder_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GcStateRecord {
    format: String,
    version: u32,
    folder_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_epochs_folder_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_epoch: Option<PendingEpoch>,
}

impl GcStateRecord {
    fn new(folder_id: &str) -> Self {
        Self {
            format: GC_STATE_FORMAT.to_string(),
            version: GC_STATE_VERSION,
            folder_id: folder_id.to_string(),
            pending_epochs_folder_id: None,
            pending_epoch: None,
        }
    }

    fn validate(&self) -> Result<(), String> {
        if self.format != GC_STATE_FORMAT {
            return Err(format!("format is not {GC_STATE_FORMAT}"));
        }
        if self.version != GC_STATE_VERSION {
            return Err(format!("version {} is not supported", self.version));
        }
        if !valid_file_id(&self.folder_id) {
            return Err("names an invalid folder_id".to_string());
        }
        if let Some(id) = &self.pending_epochs_folder_id
            && !valid_file_id(id)
        {
            return Err("names an invalid pending_epochs_folder_id".to_string());
        }
        if let Some(pending) = &self.pending_epoch
            && (pending.epoch == 0
                || unhex::<16>(&pending.record_id).is_none()
                || !valid_file_id(&pending.file_id)
                || !valid_file_id(&pending.folder_id))
        {
            return Err("names an invalid pending_epoch".to_string());
        }
        Ok(())
    }
}

struct GcState {
    dir: PathBuf,
    _lock: File,
    record: GcStateRecord,
}

impl GcState {
    fn open(dir: &Path, folder_id: &str) -> Result<Self, RemoteError> {
        if !valid_file_id(folder_id) {
            return Err(RemoteError::Local(
                "remote folder id is not a valid provider id".to_string(),
            ));
        }
        ensure_private_dir(dir)?;
        let lock = lock_existing(&dir.join(LOCK_FILE))?;
        let state_path = dir.join(GC_STATE_FILE);
        let loaded = match read_private_file(&state_path, MAX_GC_STATE_FILE)? {
            None => None,
            Some(bytes) => {
                let record: GcStateRecord = serde_json::from_slice(&bytes).map_err(|error| {
                    RemoteError::Local(format!("{}: {error}", state_path.display()))
                })?;
                record.validate().map_err(|error| {
                    RemoteError::Local(format!("{}: {error}", state_path.display()))
                })?;
                Some(record)
            }
        };
        let record = match loaded {
            Some(record) if record.folder_id == folder_id => record,
            _ => {
                for sub in [HEADERS_DIR, INCOMING_DIR, OUTGOING_DIR] {
                    remove_tree(&dir.join(sub))?;
                }
                GcStateRecord::new(folder_id)
            }
        };
        for sub in [HEADERS_DIR, INCOMING_DIR, OUTGOING_DIR] {
            ensure_private_dir(&dir.join(sub))?;
        }
        let state = Self {
            dir: dir.to_path_buf(),
            _lock: lock,
            record,
        };
        state.save()?;
        Ok(state)
    }

    fn save(&self) -> Result<(), RemoteError> {
        self.record.validate().map_err(RemoteError::Local)?;
        let bytes = serde_json::to_vec_pretty(&self.record)
            .map_err(|error| RemoteError::Local(error.to_string()))?;
        write_private_file(&self.dir.join(GC_STATE_FILE), &bytes)
    }

    fn header_path(&self, name: &str) -> Option<PathBuf> {
        parse_pack_name(name)?;
        let stem = name.strip_suffix(".zpk")?;
        Some(self.dir.join(HEADERS_DIR).join(format!("{stem}.hdr")))
    }

    fn cached_header(&self, name: &str) -> Result<Option<Vec<u8>>, RemoteError> {
        let Some(path) = self.header_path(name) else {
            return Ok(None);
        };
        read_private_file(&path, MAX_HEADER_FILE)
    }

    fn store_header(&self, name: &str, header: &[u8]) -> Result<(), RemoteError> {
        let path = self
            .header_path(name)
            .ok_or_else(|| RemoteError::Local(format!("{name:?} is not a pack name")))?;
        write_private_file(&path, header)
    }

    fn remove_header(&self, name: &str) -> Result<(), RemoteError> {
        if let Some(path) = self.header_path(name) {
            match std::fs::remove_file(path) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }

    fn incoming_dir(&self) -> PathBuf {
        self.dir.join(INCOMING_DIR)
    }

    fn outgoing_dir(&self) -> PathBuf {
        self.dir.join(OUTGOING_DIR)
    }

    fn load_checkpoint(&self, pack: &str) -> Result<Option<UploadCheckpoint>, RemoteError> {
        let path = self.outgoing_dir().join(format!("{pack}.json"));
        let Some(bytes) = read_private_file(&path, MAX_CHECKPOINT_FILE)? else {
            return Ok(None);
        };
        let checkpoint: UploadCheckpoint = serde_json::from_slice(&bytes)
            .map_err(|error| RemoteError::Local(format!("{}: {error}", path.display())))?;
        if !valid_file_id(&checkpoint.file_id) {
            return Err(RemoteError::Local(format!(
                "{} names an invalid provider id",
                path.display()
            )));
        }
        Ok(Some(checkpoint))
    }

    fn save_checkpoint(&self, pack: &str, checkpoint: &UploadCheckpoint) -> std::io::Result<()> {
        let bytes = serde_json::to_vec(checkpoint).map_err(std::io::Error::other)?;
        write_private_file(&self.outgoing_dir().join(format!("{pack}.json")), &bytes)
            .map_err(|error| std::io::Error::other(error.to_string()))
    }

    fn finish_outgoing(&self, pack: &str) -> Result<(), RemoteError> {
        let dir = self.outgoing_dir();
        for name in [pack.to_string(), format!("{pack}.json")] {
            match std::fs::remove_file(dir.join(name)) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        File::open(&dir)?.sync_all()?;
        Ok(())
    }

    fn clear_incoming(&self) -> Result<(), RemoteError> {
        let dir = self.incoming_dir();
        remove_tree(&dir)?;
        ensure_private_dir(&dir)
    }
}

#[derive(Clone, Copy, Hash, PartialEq, Eq)]
enum MetaCacheKey {
    Generation(ObjectRef),
    FileRoot(ObjectRef, u64),
    Tree(ObjectRef, u8),
}

struct HybridObjectReader<'a> {
    remote: &'a Remote<'a>,
    index: &'a RemoteIndex,
    key: &'a [u8; 32],
    local: Option<LocalHint<'a>>,
    generations: HashMap<ObjectRef, (GenerationInfo, ObjectRef)>,
    file_roots: HashMap<(ObjectRef, u64), Option<(ObjectRef, u8)>>,
    trees: HashMap<(ObjectRef, u8), Vec<ObjectRef>>,
    lru: VecDeque<MetaCacheKey>,
    complete_files: HashSet<(ObjectRef, u64)>,
    visited_trees: HashSet<ObjectRef>,
    reachable: HashSet<ObjectRef>,
    missing_remote: HashSet<ObjectRef>,
    damaged_remote: Vec<String>,
}

impl<'a> HybridObjectReader<'a> {
    fn new(
        remote: &'a Remote<'a>,
        index: &'a RemoteIndex,
        key: &'a [u8; 32],
        local: Option<LocalHint<'a>>,
    ) -> Self {
        Self {
            remote,
            index,
            key,
            local,
            generations: HashMap::new(),
            file_roots: HashMap::new(),
            trees: HashMap::new(),
            lru: VecDeque::new(),
            complete_files: HashSet::new(),
            visited_trees: HashSet::new(),
            reachable: HashSet::new(),
            missing_remote: HashSet::new(),
            damaged_remote: Vec::new(),
        }
    }

    fn cache_evict_if_full(&mut self) {
        while self.lru.len() >= MAX_GC_METADATA_CACHE {
            let Some(oldest) = self.lru.pop_front() else {
                break;
            };
            match oldest {
                MetaCacheKey::Generation(r) => {
                    self.generations.remove(&r);
                }
                MetaCacheKey::FileRoot(r, s) => {
                    self.file_roots.remove(&(r, s));
                }
                MetaCacheKey::Tree(r, h) => {
                    self.trees.remove(&(r, h));
                }
            }
        }
    }

    fn mark_reachable(&mut self, reference: ObjectRef) {
        self.reachable.insert(reference);
        if !self.index.contains(&reference) {
            self.missing_remote.insert(reference);
        }
    }

    /// Reads object ciphertext without touching disk: tries local `--encrypted-dir`
    /// first if provided, then falls back to `download_range` from intact remote
    /// packs. Always verifies ciphertext digest against `reference.digest()`.
    fn read_ciphertext(
        &mut self,
        reference: &ObjectRef,
        max_len: u64,
        record_missing_as_reachable: bool,
    ) -> Result<Vec<u8>, RemoteError> {
        if record_missing_as_reachable {
            self.mark_reachable(*reference);
        }
        if let Some(local) = self.local
            && let Ok(bytes) = replica::read_ciphertext(local.base, local.pin, reference, max_len)
        {
            return Ok(bytes);
        }
        let Some(locations) = self.index.locations.get(reference) else {
            return Err(RemoteError::NotFound(format!(
                "object {} is in no intact remote pack",
                hex(reference.id())
            )));
        };
        let mut last_integrity = None;
        for &(pack_idx, entry_idx) in locations {
            let pack = &self.index.packs[pack_idx];
            let entry = &pack.entries[entry_idx];
            if entry.len > max_len {
                last_integrity = Some(format!(
                    "pack {} entry for object {} exceeds size bound ({} > {max_len})",
                    pack.file.name,
                    hex(reference.id()),
                    entry.len
                ));
                continue;
            }
            let bytes =
                self.remote
                    .provider
                    .download_range(&pack.file.id, entry.offset, entry.len)?;
            if replica::ciphertext_digest(&bytes) == *reference.digest() {
                return Ok(bytes);
            }
            last_integrity = Some(format!(
                "pack {} holds a damaged copy of object {}",
                pack.file.name,
                hex(reference.id())
            ));
        }
        let reason = last_integrity
            .unwrap_or_else(|| format!("no intact remote copy of object {}", hex(reference.id())));
        self.damaged_remote.push(reason.clone());
        Err(RemoteError::Integrity(reason))
    }

    fn read_generation(
        &mut self,
        reference: ObjectRef,
        mark_reachable: bool,
    ) -> Result<(GenerationInfo, ObjectRef), RemoteError> {
        if mark_reachable {
            self.mark_reachable(reference);
        }
        if let Some(cached) = self.generations.get(&reference) {
            return Ok(cached.clone());
        }
        let ciphertext = self.read_ciphertext(&reference, MAX_OBJECT_CIPHERTEXT, mark_reachable)?;
        let decoded = replica::decode_generation_object(self.key, &reference, &ciphertext)
            .map_err(|error| RemoteError::Integrity(error.to_string()))?;
        self.cache_evict_if_full();
        self.generations.insert(reference, decoded.clone());
        self.lru.push_back(MetaCacheKey::Generation(reference));
        Ok(decoded)
    }

    fn walk_generation_closure(&mut self, index_ref: ObjectRef) -> Result<(), RemoteError> {
        self.mark_reachable(index_ref);
        let index_bytes = match self.read_ciphertext(&index_ref, MAX_OBJECT_CIPHERTEXT, true) {
            Ok(bytes) => bytes,
            Err(RemoteError::NotFound(_)) => return Ok(()),
            Err(RemoteError::Integrity(reason)) => {
                self.damaged_remote.push(reason);
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        let files = match replica::decode_index_files(self.key, &index_ref, &index_bytes) {
            Ok(files) => files,
            Err(error) => {
                self.damaged_remote.push(error.to_string());
                return Ok(());
            }
        };
        // Drop index_bytes immediately; retain only (file_root, size) pairs.
        drop(index_bytes);

        for (file_root_ref, size) in files {
            let marker = (file_root_ref, size);
            if !self.complete_files.insert(marker) {
                continue;
            }
            self.mark_reachable(file_root_ref);
            let top = if let Some(cached) = self.file_roots.get(&marker) {
                *cached
            } else {
                let bytes = match self.read_ciphertext(&file_root_ref, MAX_OBJECT_CIPHERTEXT, true)
                {
                    Ok(bytes) => bytes,
                    Err(RemoteError::NotFound(_)) => continue,
                    Err(RemoteError::Integrity(reason)) => {
                        self.damaged_remote.push(reason);
                        continue;
                    }
                    Err(error) => return Err(error),
                };
                match replica::decode_file_root_object(self.key, &file_root_ref, size, &bytes) {
                    Ok(top) => {
                        self.cache_evict_if_full();
                        self.file_roots.insert(marker, top);
                        self.lru
                            .push_back(MetaCacheKey::FileRoot(file_root_ref, size));
                        top
                    }
                    Err(error) => {
                        self.damaged_remote.push(error.to_string());
                        continue;
                    }
                }
            };
            if let Some((tree_ref, height)) = top {
                self.walk_tree(tree_ref, height)?;
            }
        }
        Ok(())
    }

    fn walk_tree(&mut self, reference: ObjectRef, height: u8) -> Result<(), RemoteError> {
        if !self.visited_trees.insert(reference) {
            return Ok(());
        }
        self.mark_reachable(reference);
        let children = if let Some(cached) = self.trees.get(&(reference, height)) {
            cached.clone()
        } else {
            let bytes = match self.read_ciphertext(&reference, MAX_OBJECT_CIPHERTEXT, true) {
                Ok(bytes) => bytes,
                Err(RemoteError::NotFound(_)) => return Ok(()),
                Err(RemoteError::Integrity(reason)) => {
                    self.damaged_remote.push(reason);
                    return Ok(());
                }
                Err(error) => return Err(error),
            };
            match replica::decode_tree_children(self.key, &reference, height, &bytes) {
                Ok(children) => {
                    self.cache_evict_if_full();
                    self.trees.insert((reference, height), children.clone());
                    self.lru.push_back(MetaCacheKey::Tree(reference, height));
                    children
                }
                Err(error) => {
                    self.damaged_remote.push(error.to_string());
                    return Ok(());
                }
            }
        };
        for child in children {
            if height == 0 {
                // Never download Data chunks; only record reachability and check index presence.
                self.mark_reachable(child);
            } else {
                self.walk_tree(child, height - 1)?;
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
struct AuthenticatedRoot {
    number: u64,
    generation: ObjectRef,
    file: RemoteFile,
}

struct RootAudit {
    /// Grouped by generation number -> generation `ObjectRef` -> all `.zr` files
    /// (sorted by `file.id`, smallest first).
    by_number: BTreeMap<u64, Vec<(ObjectRef, Vec<RemoteFile>)>>,
    damaged: Vec<String>,
    forked_numbers: Vec<u64>,
    all: Vec<AuthenticatedRoot>,
}

fn audit_all_roots(
    remote: &Remote<'_>,
    root_files: &[RemoteFile],
    store_key: &[u8; 32],
) -> Result<RootAudit, RemoteError> {
    let list_md5 = remote.provider.capabilities().list_md5;
    let mut candidates: Vec<(RemoteFile, u64, [u8; 16])> = Vec::new();
    let mut damaged = Vec::new();
    for file in root_files {
        if file.is_folder() {
            continue;
        }
        let Some((number, expected_md5)) = parse_root_record_name(&file.name) else {
            continue;
        };
        let size = file.size().unwrap_or(0);
        let md5_ok = file.md5() == Some(expected_md5) || (!list_md5 && file.md5().is_none());
        if !md5_ok || size == 0 || size > MAX_ROOT_RECORD {
            damaged.push(format!(
                "root record {} has inconsistent metadata (size={size})",
                file.name
            ));
            continue;
        }
        candidates.push((file.clone(), number, expected_md5));
    }
    candidates.sort_by(|left, right| {
        (left.1, &left.0.name, &left.0.id).cmp(&(right.1, &right.0.name, &right.0.id))
    });

    let results = parallel_map(&candidates, DOWNLOAD_PARALLELISM, &|(
        file,
        _,
        expected_md5,
    )| {
        let bytes = remote.provider.download_bytes(file, MAX_ROOT_RECORD)?;
        if md5_bytes(&bytes) != *expected_md5 {
            return Err(RemoteError::Integrity(format!(
                "root record {} bytes do not match its filename md5",
                file.name
            )));
        }
        let generation = replica::decode_root(store_key, &bytes).map_err(|error| {
            RemoteError::Integrity(format!(
                "root record {} does not authenticate: {error}",
                file.name
            ))
        })?;
        Ok(generation)
    });
    first_fatal(&results)?;

    let mut grouped: BTreeMap<u64, Vec<(ObjectRef, Vec<RemoteFile>)>> = BTreeMap::new();
    let mut all = Vec::new();
    for ((file, number, _), result) in candidates.into_iter().zip(results) {
        let generation = match result {
            Some(Ok(generation)) => generation,
            Some(Err(error)) => {
                damaged.push(error.to_string());
                continue;
            }
            None => continue,
        };
        all.push(AuthenticatedRoot {
            number,
            generation,
            file: file.clone(),
        });
        let entries = grouped.entry(number).or_default();
        if let Some((_, files)) = entries
            .iter_mut()
            .find(|(gen_ref, _)| *gen_ref == generation)
        {
            files.push(file);
        } else {
            entries.push((generation, vec![file]));
        }
    }

    let mut forked_numbers = Vec::new();
    for (&number, entries) in &mut grouped {
        for (_, files) in entries.iter_mut() {
            files.sort_by(|left, right| left.id.cmp(&right.id));
        }
        if entries.len() > 1 {
            forked_numbers.push(number);
        }
    }

    Ok(RootAudit {
        by_number: grouped,
        damaged,
        forked_numbers,
        all,
    })
}

/// Deterministic identity set of non-folder files in `roots/`, used for the
/// Phase 5 post-fence barrier (F2).
fn root_listing_fingerprint(files: &[RemoteFile]) -> BTreeSet<(String, String, Option<[u8; 16]>)> {
    files
        .iter()
        .filter(|file| !file.is_folder() && !file.trashed)
        .map(|file| (file.id.clone(), file.name.clone(), file.md5()))
        .collect()
}

/// What the sync states on this computer say about the remote's roots. Roots
/// are uploaded after their packs, so a listing that omits one of them shows
/// packs in use as garbage.
#[derive(Default)]
struct LocalRoots {
    known: Vec<KnownRecord>,
    /// Newest generation synced here, with the state directory that says so.
    synced: Option<(u64, PathBuf)>,
    unreadable: Vec<String>,
}

impl LocalRoots {
    /// Reads `replica` and the states of all local replicas in `remote_dir`.
    fn read(
        remote: &Remote<'_>,
        layout: &Layout,
        remote_dir: &Path,
        replica: Option<&RemoteState>,
    ) -> Result<Self, RemoteError> {
        let mut out = Self::default();
        if let Some(state) = replica {
            out.add(remote, layout, &state.record, state.dir())?;
        }
        for entry in std::fs::read_dir(remote_dir)? {
            let entry = entry?;
            let replica_dir = entry.file_name().to_str().and_then(unhex::<8>).is_some();
            if !replica_dir || !entry.file_type()?.is_dir() {
                continue;
            }
            let dir = entry.path();
            match StateRecord::read(&dir, remote.folder_id) {
                Ok(Some(record)) => out.add(remote, layout, &record, &dir)?,
                Ok(None) => {}
                Err(error) => out.unreadable.push(format!(
                    "cannot read the sync state of a local replica in {}: {error}",
                    dir.display()
                )),
            }
        }
        Ok(out)
    }

    fn add(
        &mut self,
        remote: &Remote<'_>,
        layout: &Layout,
        record: &StateRecord,
        dir: &Path,
    ) -> Result<(), RemoteError> {
        let other_store = record
            .layout
            .as_ref()
            .is_some_and(|known| known.kdf_md5 != hex(&layout.kdf_md5));
        if other_store {
            return Ok(());
        }
        for found in known_records(remote, layout, record)? {
            if self.known.iter().all(|known| known.id != found.id) {
                self.known.push(found);
            }
        }
        if let Some(synced) = &record.synced
            && self
                .synced
                .as_ref()
                .is_none_or(|(number, _)| synced.number > *number)
        {
            self.synced = Some((synced.number, dir.to_path_buf()));
        }
        Ok(())
    }

    /// Why `roots`, completed with every known record, is still older than a
    /// generation this computer or an earlier GC has seen.
    fn behind(&self, roots: &[RemoteFile], epochs: &RemoteEpochs) -> Option<String> {
        let newest = newest_root_number(roots).unwrap_or(0);
        let listed = match newest {
            0 => "the remote lists no root record".to_string(),
            newest => format!("the remote lists no root newer than generation {newest}"),
        };
        if let Some((number, dir)) = &self.synced
            && *number > newest
        {
            return Some(format!(
                "{listed}, but a replica on this computer synced generation {number}: the \
                 listing may be behind. Push from the computer that holds the newest \
                 generation, then retry. If that replica was given up, remove its sync state {}",
                dir.display()
            ));
        }
        epochs
            .max_head
            .filter(|number| *number > newest)
            .map(|number| {
                format!(
                    "{listed}, but an earlier GC saw generation {number}: the listing may be \
                 behind. Push from the computer that holds the newest generation, then retry"
                )
            })
    }
}

fn newest_root_number(files: &[RemoteFile]) -> Option<u64> {
    files
        .iter()
        .filter(|file| !file.is_folder())
        .filter_map(|file| parse_root_record_name(&file.name))
        .map(|(number, _)| number)
        .max()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PackClass {
    FullyLive,
    PartiallyLive,
    ReclaimableZeroLive,
    ReclaimableDuplicate,
}

struct ClassifiedPack {
    pack_idx: usize,
    class: PackClass,
    size: u64,
    live_bytes: u64,
    dead_bytes: u64,
}

#[derive(Default)]
struct RepackPlan {
    /// Indices into `RemoteIndex::packs` selected for repacking.
    candidate_pack_indices: Vec<usize>,
    /// Live objects from candidates not already covered by kept intact packs.
    objects_to_copy: Vec<(ObjectRef, u64)>,
    live_bytes_to_copy: u64,
    reclaimed_bytes: u64,
}

#[cfg(test)]
type TestHook = Box<dyn FnOnce() + Send>;

#[cfg(test)]
std::thread_local! {
    static TEST_AFTER_GC_SNAPSHOT_BEFORE_FENCE: std::cell::RefCell<Option<TestHook>> = const { std::cell::RefCell::new(None) };
    static TEST_AFTER_EPOCH_UPLOAD_BEFORE_BARRIER: std::cell::RefCell<Option<TestHook>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(crate) fn set_after_snapshot_hook(hook: impl FnOnce() + Send + 'static) {
    TEST_AFTER_GC_SNAPSHOT_BEFORE_FENCE.with(|cell| {
        *cell.borrow_mut() = Some(Box::new(hook));
    });
}

#[cfg(test)]
pub(crate) fn set_after_epoch_upload_hook(hook: impl FnOnce() + Send + 'static) {
    TEST_AFTER_EPOCH_UPLOAD_BEFORE_BARRIER.with(|cell| {
        *cell.borrow_mut() = Some(Box::new(hook));
    });
}

#[cfg(test)]
fn fire_after_snapshot_hook() {
    let hook = TEST_AFTER_GC_SNAPSHOT_BEFORE_FENCE.with(|cell| cell.borrow_mut().take());
    if let Some(hook) = hook {
        hook();
    }
}

#[cfg(test)]
fn fire_after_epoch_upload_hook() {
    let hook = TEST_AFTER_EPOCH_UPLOAD_BEFORE_BARRIER.with(|cell| cell.borrow_mut().take());
    if let Some(hook) = hook {
        hook();
    }
}

/// Runs a read-only dry-run preview or an epoch-fenced remote GC apply.
///
/// `remote_dir` holds this computer's private state for the remote: GC's own
/// in `gc/` and one directory per local replica.
///
/// `replica_state` is optional (provided when `--encrypted-dir` is passed) so
/// deleted pack names can be pruned from the local replica's `pack-cache.json`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run(
    remote: &Remote<'_>,
    store_key: &[u8; 32],
    expected_kdf_md5: &[u8; 16],
    remote_dir: &Path,
    local: Option<LocalHint<'_>>,
    replica_state: Option<&mut RemoteState>,
    options: GcOptions,
) -> Result<GcReport, RemoteError> {
    options.validate().map_err(RemoteError::Local)?;
    let mut gc_state = GcState::open(&remote_dir.join(GC_DIR), remote.folder_id)?;

    // Phase 1: Fresh Snapshot & Audit (read-only).
    let folder_listing = remote.provider.list(remote.folder_id)?;
    let layout = read_layout(remote, &folder_listing)?.ok_or_else(|| {
        RemoteError::NotFound("the remote folder holds no zdrive store; push one first".to_string())
    })?;
    if layout.kdf_md5 != *expected_kdf_md5 {
        return Err(RemoteError::Diverged(
            "the remote folder holds a store with different key material".to_string(),
        ));
    }
    let epoch_folders = epochs_folders(&folder_listing);
    let (roots_listing, packs_listing, leases_listing, epoch_listings) =
        std::thread::scope(|scope| {
            let roots_h = scope.spawn(|| remote.provider.list(&layout.roots));
            let packs_h = scope.spawn(|| remote.provider.list(&layout.packs));
            let leases_h = scope.spawn(|| remote.provider.list(&layout.leases));
            let epochs_h = scope.spawn(|| parallel_list_folders(remote.provider, &epoch_folders));
            fn join_handle<T>(h: std::thread::ScopedJoinHandle<'_, T>) -> T {
                h.join()
                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
            }
            (
                join_handle(roots_h),
                join_handle(packs_h),
                join_handle(leases_h),
                join_handle(epochs_h),
            )
        });
    let mut roots_listing = roots_listing?;
    let packs_listing = packs_listing?;
    let leases_listing = leases_listing?;
    let epoch_listings = epoch_listings?;
    let local_roots = LocalRoots::read(remote, &layout, remote_dir, replica_state.as_deref())?;
    add_unlisted_roots(remote, &layout, &mut roots_listing, &local_roots.known)?;
    let snapshot_root_ids = root_listing_fingerprint(&roots_listing);

    let mut epoch_cache = EpochSessionCache::new();
    let epochs = parse_remote_epochs(
        remote,
        epoch_folders,
        epoch_listings,
        &layout.kdf_md5,
        store_key,
        &mut epoch_cache,
    )?;

    let mut report = GcReport {
        applied: options.apply,
        observed_epoch: epochs.current,
        permanent: options.permanent,
        soft_delete_provider: remote.provider.capabilities().soft_delete,
        ..GcReport::default()
    };

    if epochs.folders.len() > 1 {
        let warning = format!(
            "{} duplicate remote `{EPOCHS_DIR}` folders exist; reading union and writing to canonical folder {}",
            epochs.folders.len(),
            epochs.folders[0].id
        );
        remote.note(&format!("warning: {warning}"));
        report.warnings.push(warning);
    }
    for damaged in &epochs.damaged {
        let msg = format!("damaged epoch record {}: {}", damaged.name, damaged.reason);
        report.damaged_epochs.push(msg.clone());
        report.blockers.push(msg);
    }

    let now = lease::unix_now();
    let active_peers = lease::fresh_peers_in_listing(remote.provider, &leases_listing, None, now)?;
    report.active_leases = active_peers.len();
    for peer in &active_peers {
        report.blockers.push(format_active_lease(peer));
    }

    report
        .blockers
        .extend(local_roots.unreadable.iter().cloned());
    let mut behind = local_roots.behind(&roots_listing, &epochs);
    let root_audit = audit_all_roots(remote, &roots_listing, store_key)?;
    for damaged in &root_audit.damaged {
        report.damaged_roots.push(damaged.clone());
        report.blockers.push(damaged.clone());
    }
    report.forked_generations = root_audit.forked_numbers.clone();
    let mut forked = !root_audit.forked_numbers.is_empty();
    for &number in &root_audit.forked_numbers {
        report.blockers.push(format!(
            "remote holds forked rival root records at generation {number}"
        ));
    }

    let index = remote_index_with_cache(
        remote,
        packs_listing,
        |name| gc_state.cached_header(name),
        |name, header| gc_state.store_header(name, header),
        false,
    )?;
    report.total_packs = index.packs.len();
    report.total_pack_bytes = index.bytes;
    report.damaged_packs = index.damaged_files.len();
    report.damaged_pack_bytes = index
        .damaged_files
        .iter()
        .map(|file| file.size().unwrap_or(0))
        .sum();
    let packs = report.total_packs + report.damaged_packs;
    if behind.is_none() && packs > 0 && newest_root_number(&roots_listing).is_none() {
        behind = Some(format!(
            "the remote holds {packs} pack(s) but lists no root record: the listing may be \
             behind, or a first push was interrupted. Finish it with `zdrive remote push`, \
             then retry"
        ));
    }
    report.blockers.extend(behind.clone());

    // Phase 2: Reachability & Classification (read-only).
    let mut reader = HybridObjectReader::new(remote, &index, store_key, local);
    let mut reclaimable_roots: Vec<RemoteFile> = Vec::new();
    let mut head_meta: Option<(u64, ObjectRef)> = None;
    let mut retained_floor: Option<(u64, ObjectRef)> = None;
    let mut retained_generations: Vec<(GenerationInfo, ObjectRef)> = Vec::new();

    if root_audit.by_number.is_empty() {
        if options.prune_pre_checkpoint {
            report.blockers.push(
                "remote holds no generations or OriginCheckpoint to prune before".to_string(),
            );
        }
    } else if forked {
        // Dry-run safety on forked remotes: walk the union of EVERY authenticated
        // root so preview never labels a rival-referenced pack as reclaimable.
        walk_union_of_roots(&mut reader, &root_audit.all, &index)?;
    } else {
        let (&head_number, head_entries) = root_audit
            .by_number
            .iter()
            .next_back()
            .expect("non-empty root audit");
        let head_ref = head_entries[0].0;
        head_meta = Some((head_number, head_ref));
        report.head_number = Some(head_number);

        let mut canonical_chain: HashMap<u64, ObjectRef> = HashMap::new();
        let mut cur_ref = head_ref;
        let mut expected: Option<(u64, [u8; 16], ObjectRef)> = None;
        let mut walked_prior_from: Option<(u64, [u8; 16], ObjectRef, ObjectRef)> = None;

        loop {
            let (info, index_ref) = match reader.read_generation(cur_ref, true) {
                Ok(pair) => pair,
                Err(RemoteError::NotFound(reason)) => {
                    report
                        .blockers
                        .push(format!("missing reachable generation object: {reason}"));
                    break;
                }
                Err(RemoteError::Integrity(reason)) => {
                    report
                        .blockers
                        .push(format!("damaged generation object: {reason}"));
                    break;
                }
                Err(error) => return Err(error),
            };
            if let Some((exp_num, exp_lineage, exp_origin)) = expected {
                if info.number != exp_num
                    || info.lineage_id != exp_lineage
                    || info.origin != exp_origin
                {
                    report.blockers.push(format!(
                        "remote generation {} has inconsistent lineage metadata",
                        info.number
                    ));
                    break;
                }
            } else if info.number != head_number {
                report.blockers.push(format!(
                    "head root record {} points to generation {}",
                    head_number, info.number
                ));
                break;
            }
            canonical_chain.insert(info.number, info.reference);
            retained_generations.push((info.clone(), index_ref));

            match info.previous {
                Some(previous) => {
                    expected = Some((info.number - 1, info.lineage_id, info.origin));
                    cur_ref = previous;
                }
                None => {
                    if let Some(ckpt) = &info.checkpoint {
                        if report.newest_checkpoint_number.is_none() {
                            report.newest_checkpoint_number = Some(info.number);
                        }
                        if options.prune_pre_checkpoint {
                            retained_floor = Some((info.number, info.reference));
                            walked_prior_from = Some((
                                ckpt.prior_head_number,
                                info.lineage_id,
                                ckpt.prior_origin,
                                ckpt.prior_head,
                            ));
                            break;
                        }
                        // Default mode: if an earlier authenticated GC already
                        // pruned history below this checkpoint (recorded in
                        // `epochs.max_retained_floor`) and no pre-checkpoint
                        // root records remain, stop cleanly at the checkpoint
                        // even if `ckpt.prior_head` still lives inside a
                        // partially-live pack shared with the checkpoint's index.
                        let has_pre_roots = root_audit
                            .by_number
                            .keys()
                            .any(|&number| number < info.number);
                        let already_pruned_below = epochs
                            .max_retained_floor
                            .is_some_and(|(floor, _)| floor >= info.number)
                            && !has_pre_roots;
                        if already_pruned_below {
                            retained_floor = Some((info.number, info.reference));
                            break;
                        }
                        // Otherwise preserve pre-checkpoint history whenever it still exists.
                        if index.contains(&ckpt.prior_head) {
                            expected =
                                Some((ckpt.prior_head_number, info.lineage_id, ckpt.prior_origin));
                            cur_ref = ckpt.prior_head;
                        } else if has_pre_roots {
                            report.blockers.push(format!(
                                "inconsistent remote: pre-checkpoint root records exist below OriginCheckpoint {} while prior head generation {} is absent from packs/",
                                info.number, ckpt.prior_head_number
                            ));
                            break;
                        } else {
                            retained_floor = Some((info.number, info.reference));
                            break;
                        }
                    } else {
                        if info.number != 1 || info.origin != info.reference {
                            report.blockers.push(format!(
                                "remote generation {} terminates without origin or OriginCheckpoint",
                                info.number
                            ));
                        } else {
                            retained_floor = Some((info.number, info.reference));
                            if options.prune_pre_checkpoint {
                                report.blockers.push(
                                    "remote lineage reaches generation 1 with no OriginCheckpoint; run `zdrive --compact-v2` on a replica and push the compacted generation first"
                                        .to_string(),
                                );
                            }
                        }
                        break;
                    }
                }
            }
        }

        // If `--prune-pre-checkpoint` stopped at OriginCheckpoint `C`, verify
        // historical ancestry below `C` so rival branches below `C` are refused.
        if let Some((prior_num, lineage_id, prior_origin, prior_head)) = walked_prior_from {
            let ckpt_number = retained_floor.map(|(n, _)| n).unwrap_or(0);
            let pre_roots: Vec<&AuthenticatedRoot> = root_audit
                .all
                .iter()
                .filter(|root| root.number < ckpt_number)
                .collect();
            if index.contains(&prior_head) {
                let mut cur = prior_head;
                let mut exp = (prior_num, lineage_id, prior_origin);
                loop {
                    let (info, _) = match reader.read_generation(cur, false) {
                        Ok(pair) => pair,
                        Err(RemoteError::NotFound(_)) => break,
                        Err(RemoteError::Integrity(reason)) => {
                            report.blockers.push(format!(
                                "damaged pre-checkpoint generation while checking ancestry: {reason}"
                            ));
                            break;
                        }
                        Err(error) => return Err(error),
                    };
                    if info.number != exp.0 || info.lineage_id != exp.1 || info.origin != exp.2 {
                        report.blockers.push(format!(
                            "pre-checkpoint generation {} has inconsistent lineage metadata",
                            info.number
                        ));
                        break;
                    }
                    canonical_chain.insert(info.number, info.reference);
                    match info.previous {
                        Some(prev) => {
                            exp = (info.number - 1, info.lineage_id, info.origin);
                            cur = prev;
                        }
                        None => {
                            if let Some(older_ckpt) = &info.checkpoint
                                && index.contains(&older_ckpt.prior_head)
                            {
                                exp = (
                                    older_ckpt.prior_head_number,
                                    info.lineage_id,
                                    older_ckpt.prior_origin,
                                );
                                cur = older_ckpt.prior_head;
                            } else {
                                break;
                            }
                        }
                    }
                }
            } else if !pre_roots.is_empty() {
                report.blockers.push(format!(
                    "inconsistent remote: {} pre-checkpoint root record(s) exist below generation {ckpt_number} while prior head generation {prior_num} is absent from packs/",
                    pre_roots.len()
                ));
            }
            for root in pre_roots {
                if canonical_chain.get(&root.number) == Some(&root.generation) {
                    reclaimable_roots.push(root.file.clone());
                }
            }
        }

        // Verify EVERY authenticated root record lies on `canonical_chain`.
        let mut off_chain_roots = Vec::new();
        for root in &root_audit.all {
            if canonical_chain.get(&root.number) != Some(&root.generation) {
                off_chain_roots.push(root.clone());
            }
        }
        if !off_chain_roots.is_empty() {
            forked = true;
            for root in &off_chain_roots {
                if !report.forked_generations.contains(&root.number) {
                    report.forked_generations.push(root.number);
                }
                report.blockers.push(format!(
                    "remote root record {} (generation {}) lies off the canonical ancestor chain (forked branch)",
                    root.file.name, root.number
                ));
            }
            report.forked_generations.sort_unstable();
            // Protect rival branch packs in dry-run preview.
            walk_union_of_roots(&mut reader, &off_chain_roots, &index)?;
        }

        // Walk file closures of all retained generations.
        for (_, index_ref) in &retained_generations {
            reader.walk_generation_closure(*index_ref)?;
        }
    }

    report.retained_floor_number = retained_floor.map(|(n, _)| n);
    report.retained_generations = retained_generations.len();
    report.reachable_objects = reader.reachable.len();

    if !reader.missing_remote.is_empty() {
        report.blockers.push(format!(
            "{} reachable object(s) are missing from intact remote packs",
            reader.missing_remote.len()
        ));
    }
    for damaged in &reader.damaged_remote {
        report.blockers.push(damaged.clone());
    }

    // Classify every intact pack.
    let mut classified = Vec::with_capacity(index.packs.len());
    let mut seen_live_pack_keys: HashSet<(String, Option<[u8; 16]>, u64)> = HashSet::new();
    for (pack_idx, pack) in index.packs.iter().enumerate() {
        let size = pack.file.size().unwrap_or(0);
        let mut live_objects = 0usize;
        let mut live_bytes = 0u64;
        for entry in &pack.entries {
            if reader.reachable.contains(&entry.reference) {
                live_objects += 1;
                live_bytes = live_bytes.saturating_add(entry.len);
            }
        }
        let dead_bytes = size.saturating_sub(live_bytes);
        let class = if live_objects == 0 {
            PackClass::ReclaimableZeroLive
        } else if !seen_live_pack_keys.insert((pack.file.name.clone(), pack.file.md5(), size)) {
            PackClass::ReclaimableDuplicate
        } else if live_objects < pack.entries.len() {
            PackClass::PartiallyLive
        } else {
            PackClass::FullyLive
        };
        match class {
            PackClass::FullyLive => {
                report.fully_live_packs += 1;
                report.fully_live_bytes = report.fully_live_bytes.saturating_add(size);
            }
            PackClass::PartiallyLive => {
                report.partially_live_packs += 1;
                report.partially_live_bytes = report.partially_live_bytes.saturating_add(size);
                report.partially_live_dead_bytes =
                    report.partially_live_dead_bytes.saturating_add(dead_bytes);
            }
            PackClass::ReclaimableZeroLive => {
                report.zero_live_packs += 1;
                report.zero_live_bytes = report.zero_live_bytes.saturating_add(size);
            }
            PackClass::ReclaimableDuplicate => {
                report.duplicate_packs += 1;
                report.duplicate_bytes = report.duplicate_bytes.saturating_add(size);
            }
        }
        classified.push(ClassifiedPack {
            pack_idx,
            class,
            size,
            live_bytes,
            dead_bytes,
        });
    }

    // Optional bounded --repack candidate selection.
    let repack_plan = if options.repack {
        plan_repack(&index, &classified, &reader.reachable, options)
    } else {
        RepackPlan::default()
    };
    report.repack_candidate_packs = repack_plan.candidate_pack_indices.len();
    report.repack_live_bytes = repack_plan.live_bytes_to_copy;
    report.repack_reclaimed_bytes = repack_plan.reclaimed_bytes;

    reclaimable_roots.sort_by(|left, right| (&left.name, &left.id).cmp(&(&right.name, &right.id)));
    report.reclaimable_roots = reclaimable_roots.len();
    report.healthy = report.blockers.is_empty();

    // Dry-run stops here with zero remote writes!
    if !options.apply {
        return Ok(report);
    }

    // Phase 3: Apply Gate (fail closed on ANY blocker).
    if !report.blockers.is_empty() {
        let joined = report.blockers.join("; ");
        if forked {
            return Err(RemoteError::Diverged(format!(
                "refusing remote GC on forked remote: {joined}"
            )));
        }
        if !active_peers.is_empty() {
            return Err(RemoteError::Conflict(format!(
                "refusing remote GC while active writer lease(s) exist: {joined}"
            )));
        }
        if !reader.missing_remote.is_empty() {
            return Err(RemoteError::NotFound(format!(
                "refusing remote GC on incomplete remote: {joined}"
            )));
        }
        let refusal = format!("refusing remote GC: {joined}");
        return Err(match behind {
            Some(_) => RemoteError::Conflict(refusal),
            None => RemoteError::Integrity(refusal),
        });
    }

    let repack_set: HashSet<usize> = repack_plan.candidate_pack_indices.iter().copied().collect();
    let mut delete_packs: Vec<RemoteFile> = Vec::new();
    let mut kept_pack_indices: Vec<usize> = Vec::new();
    for item in &classified {
        let doomed = matches!(
            item.class,
            PackClass::ReclaimableZeroLive | PackClass::ReclaimableDuplicate
        ) || repack_set.contains(&item.pack_idx);
        if doomed {
            delete_packs.push(index.packs[item.pack_idx].file.clone());
        } else {
            kept_pack_indices.push(item.pack_idx);
        }
    }
    if options.include_damaged_packs {
        delete_packs.extend(index.damaged_files.iter().cloned());
    }
    delete_packs.sort_by(|left, right| (&left.name, &left.id).cmp(&(&right.name, &right.id)));

    if delete_packs.is_empty() && reclaimable_roots.is_empty() {
        return Ok(report);
    }

    // Phase 4: Optional Bounded Repack (write-and-verify BEFORE epoch fence & delete).
    let mut newly_verified_packs: Vec<(RemoteFile, Vec<PackEntry>)> = Vec::new();
    if options.repack && !repack_plan.objects_to_copy.is_empty() {
        let (uploaded, bytes) =
            execute_repack(remote, &layout, &index, &repack_plan, local, &mut gc_state)?;
        report.repack_uploaded_packs = uploaded.len();
        report.repack_uploaded_bytes = bytes;
        newly_verified_packs = uploaded;
    }

    // Fail-closed 100% coverage proof across (kept_intact_packs U newly_verified_packs).
    let mut covered: HashSet<ObjectRef> = HashSet::with_capacity(reader.reachable.len());
    let mut kept_pack_ids: HashSet<String> = HashSet::new();
    for &idx in &kept_pack_indices {
        kept_pack_ids.insert(index.packs[idx].file.id.clone());
        for entry in &index.packs[idx].entries {
            covered.insert(entry.reference);
        }
    }
    for (file, entries) in &newly_verified_packs {
        kept_pack_ids.insert(file.id.clone());
        for entry in entries {
            covered.insert(entry.reference);
        }
    }
    let uncovered = reader
        .reachable
        .iter()
        .filter(|reference| !covered.contains(reference))
        .count();
    if uncovered > 0 {
        return Err(RemoteError::Integrity(format!(
            "internal safety refusal: {uncovered} reachable object(s) would not be covered after deletion; aborting before epoch fence"
        )));
    }

    #[cfg(test)]
    fire_after_snapshot_hook();

    // Phase 5: Epoch Fence & Post-Fence Barrier.
    let canonical_epochs_folder = ensure_epochs_folder(remote, &epochs.folders, &mut gc_state)?;

    // Re-check active writer leases before publishing the epoch fence.
    let pre_fence_peers =
        lease::fresh_peers(remote.provider, &layout.leases, None, lease::unix_now())?;
    if !pre_fence_peers.is_empty() {
        return Err(RemoteError::Conflict(format!(
            "aborting remote GC before epoch fence: {}",
            format_active_lease(&pre_fence_peers[0])
        )));
    }

    let next_epoch = epochs.current.checked_add(1).ok_or_else(|| {
        RemoteError::Integrity("remote GC epoch counter overflowed u64".to_string())
    })?;
    let (record_id, epoch_file_id) = match &gc_state.record.pending_epoch {
        Some(pending)
            if pending.epoch == next_epoch && pending.folder_id == canonical_epochs_folder.id =>
        {
            let parsed_id = unhex::<16>(&pending.record_id).ok_or_else(|| {
                RemoteError::Local("corrupt pending_epoch record_id in gc state".to_string())
            })?;
            (parsed_id, pending.file_id.clone())
        }
        _ => {
            let mut rid = [0u8; 16];
            crate::crypto::fill_random(&mut rid);
            let fid = generate_ids(remote.provider, 1)?
                .into_iter()
                .next()
                .ok_or_else(|| {
                    RemoteError::Protocol(format!(
                        "{} generated no file id for epoch record",
                        remote.provider.display_name()
                    ))
                })?;
            gc_state.record.pending_epoch = Some(PendingEpoch {
                epoch: next_epoch,
                record_id: hex(&rid),
                file_id: fid.clone(),
                folder_id: canonical_epochs_folder.id.clone(),
            });
            gc_state.save()?;
            (rid, fid)
        }
    };
    let mut actor_id = [0u8; 16];
    crate::crypto::fill_random(&mut actor_id);
    let epoch_record = EpochRecord {
        format: EPOCH_RECORD_FORMAT.to_string(),
        version: EPOCH_RECORD_VERSION,
        epoch: next_epoch,
        record_id,
        previous_epoch: epochs.current,
        kdf_md5: layout.kdf_md5,
        actor_id,
        created_unix_seconds: lease::unix_now(),
        head_number: head_meta.map(|(n, _)| n),
        head_generation: head_meta.map(|(_, g)| g),
        retained_floor_number: retained_floor.map(|(n, _)| n),
        retained_floor_generation: retained_floor.map(|(_, g)| g),
        planned_delete_packs: delete_packs.len() as u64,
        planned_delete_roots: reclaimable_roots.len() as u64,
    };
    let epoch_key = derive_remote_epoch_key(store_key);
    let epoch_ciphertext =
        encode_epoch_record(&epoch_key, &epoch_record).map_err(RemoteError::Local)?;
    let epoch_name = epoch_record_name(next_epoch, &record_id);
    let uploaded_epoch = remote.provider.upload_small(
        &canonical_epochs_folder.id,
        &epoch_name,
        &epoch_file_id,
        &epoch_ciphertext,
        &BTreeMap::new(),
    )?;

    #[cfg(test)]
    fire_after_epoch_upload_hook();

    // Post-fence barrier: parallel re-list of folder_id, all known epochs
    // folders, layout.roots, and layout.leases.
    let mut known_epoch_folders = epochs.folders.clone();
    if !known_epoch_folders
        .iter()
        .any(|folder| folder.id == canonical_epochs_folder.id)
    {
        known_epoch_folders.push(canonical_epochs_folder.clone());
        known_epoch_folders.sort_by(|left, right| left.id.cmp(&right.id));
    }
    let (post_folder, post_roots, post_leases, post_known_epochs) = std::thread::scope(|scope| {
        let folder_h = scope.spawn(|| remote.provider.list(remote.folder_id));
        let roots_h = scope.spawn(|| remote.provider.list(&layout.roots));
        let leases_h = scope.spawn(|| remote.provider.list(&layout.leases));
        let epochs_h = scope.spawn(|| parallel_list_folders(remote.provider, &known_epoch_folders));
        fn join_handle<T>(h: std::thread::ScopedJoinHandle<'_, T>) -> T {
            h.join()
                .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
        }
        (
            join_handle(folder_h),
            join_handle(roots_h),
            join_handle(leases_h),
            join_handle(epochs_h),
        )
    });
    let post_folder = post_folder?;
    let mut post_roots = post_roots?;
    let post_leases = post_leases?;
    let mut all_epoch_listings = post_known_epochs?;
    let mut post_epoch_folders = known_epoch_folders;

    // Also list any newly appeared duplicate `epochs` folders.
    let discovered_epoch_folders = epochs_folders(&post_folder);
    let extra_folders: Vec<RemoteFile> = discovered_epoch_folders
        .into_iter()
        .filter(|folder| !post_epoch_folders.iter().any(|known| known.id == folder.id))
        .collect();
    if !extra_folders.is_empty() {
        let extra_listings = parallel_list_folders(remote.provider, &extra_folders)?;
        post_epoch_folders.extend(extra_folders);
        all_epoch_listings.extend(extra_listings);
    }

    // Handle listing lag for our own newly uploaded epoch file via `provider.get`.
    let listed_ours = all_epoch_listings
        .iter()
        .flatten()
        .any(|file| file.id == uploaded_epoch.id);
    if !listed_ours {
        let fetched = remote.provider.get(&uploaded_epoch.id)?;
        if fetched.trashed {
            clear_pending_epoch(&mut gc_state)?;
            return Err(RemoteError::Conflict(format!(
                "newly uploaded epoch record {epoch_name} is missing or trashed; aborting before deletion"
            )));
        }
        all_epoch_listings.push(vec![fetched]);
    }

    let post_epochs = parse_remote_epochs(
        remote,
        post_epoch_folders,
        all_epoch_listings,
        &layout.kdf_md5,
        store_key,
        &mut epoch_cache,
    )?;

    // F1: Epoch integrity & sole ownership of `next_epoch`.
    if !post_epochs.damaged.is_empty() {
        clear_pending_epoch(&mut gc_state)?;
        return Err(RemoteError::Integrity(format!(
            "damaged epoch record appeared during GC fence: {}",
            post_epochs.damaged[0].name
        )));
    }
    let sole_owner = post_epochs.current == next_epoch
        && post_epochs.at_current.len() == 1
        && post_epochs.at_current[0].1.record_id == record_id;
    if !sole_owner {
        clear_pending_epoch(&mut gc_state)?;
        return Err(RemoteError::Conflict(format!(
            "concurrent GC conflict at epoch {} (observed current epoch {} with {} record(s)); aborting before deleting anything",
            next_epoch,
            post_epochs.current,
            post_epochs.at_current.len()
        )));
    }

    // F2: Exact root set unchanged since Phase 1 snapshot, and still no older
    // than anything seen elsewhere. A listing may omit the same root twice.
    let local_roots = LocalRoots::read(remote, &layout, remote_dir, replica_state.as_deref())?;
    add_unlisted_roots(remote, &layout, &mut post_roots, &local_roots.known)?;
    if root_listing_fingerprint(&post_roots) != snapshot_root_ids {
        clear_pending_epoch(&mut gc_state)?;
        return Err(RemoteError::Conflict(
            "remote roots changed while fencing GC epoch; aborting before deleting anything"
                .to_string(),
        ));
    }

    if let Some(reason) = local_roots
        .unreadable
        .first()
        .cloned()
        .or_else(|| local_roots.behind(&post_roots, &post_epochs))
    {
        clear_pending_epoch(&mut gc_state)?;
        return Err(RemoteError::Conflict(format!(
            "aborting before deleting anything: {reason}"
        )));
    }

    // F3: No active writer leases appeared.
    let post_peers =
        lease::fresh_peers_in_listing(remote.provider, &post_leases, None, lease::unix_now())?;
    if !post_peers.is_empty() {
        clear_pending_epoch(&mut gc_state)?;
        return Err(RemoteError::Conflict(format!(
            "active writer lease appeared during GC fence ({}); aborting before deleting anything",
            format_active_lease(&post_peers[0])
        )));
    }

    // F4: Strict disjointness between delete_packs and kept U newly_verified.
    for pack in &delete_packs {
        if kept_pack_ids.contains(&pack.id) {
            clear_pending_epoch(&mut gc_state)?;
            return Err(RemoteError::Integrity(format!(
                "internal safety refusal: pack {} is both kept and scheduled for deletion",
                pack.name
            )));
        }
    }

    report.published_epoch = Some(next_epoch);

    // Phase 6: Ordered Deletion — Roots FIRST, Packs SECOND.
    for root in &reclaimable_roots {
        delete_item(remote.provider, &root.id, options.permanent)?;
        report.deleted_roots += 1;
    }

    let mut deleted_pack_names: HashSet<String> = HashSet::new();
    for pack in &delete_packs {
        delete_item(remote.provider, &pack.id, options.permanent)?;
        gc_state.remove_header(&pack.name)?;
        report.deleted_packs += 1;
        report.reclaimed_bytes = report
            .reclaimed_bytes
            .saturating_add(pack.size().unwrap_or(0));
        deleted_pack_names.insert(pack.name.clone());
    }

    clear_pending_epoch(&mut gc_state)?;

    // Prune deleted pack names from the local replica's pack-cache.json when provided.
    if let Some(state) = replica_state
        && !deleted_pack_names.is_empty()
    {
        let mut cache = state.load_pack_cache()?;
        let mut changed = false;
        for name in &deleted_pack_names {
            changed |= cache.present_packs.remove(name);
            changed |= cache.orphan_packs.remove(name);
            if let Some(comp) = &mut cache.compensated_damaged {
                changed |= comp.packs.remove(name);
            }
        }
        if cache
            .compensated_damaged
            .as_ref()
            .is_some_and(|comp| comp.packs.is_empty())
        {
            cache.compensated_damaged = None;
            changed = true;
        }
        if changed {
            state.save_pack_cache(&cache)?;
        }
    }

    Ok(report)
}

fn format_active_lease(peer: &Peer) -> String {
    let short = peer.replica.get(..8).unwrap_or(&peer.replica);
    format!(
        "active writer lease {short} renewed {} s ago (fresh window {} s)",
        peer.age,
        lease::FRESH.as_secs()
    )
}

fn clear_pending_epoch(gc_state: &mut GcState) -> Result<(), RemoteError> {
    if gc_state.record.pending_epoch.take().is_some() {
        gc_state.save()?;
    }
    Ok(())
}

fn delete_item(
    provider: &dyn RemoteProvider,
    id: &str,
    permanent: bool,
) -> Result<(), RemoteError> {
    let res = if permanent {
        provider.delete_permanent(id)
    } else {
        provider.delete(id)
    };
    match res {
        Ok(()) | Err(RemoteError::NotFound(_)) => Ok(()),
        Err(error) => Err(error),
    }
}

fn ensure_epochs_folder(
    remote: &Remote<'_>,
    existing: &[RemoteFile],
    gc_state: &mut GcState,
) -> Result<RemoteFile, RemoteError> {
    if let Some(canonical) = existing.first() {
        if gc_state.record.pending_epochs_folder_id.take().is_some() {
            gc_state.save()?;
        }
        return Ok(canonical.clone());
    }
    let folder_id = match &gc_state.record.pending_epochs_folder_id {
        Some(id) => id.clone(),
        None => {
            let id = generate_ids(remote.provider, 1)?
                .into_iter()
                .next()
                .ok_or_else(|| {
                    RemoteError::Protocol(format!(
                        "{} generated no file id for {EPOCHS_DIR} folder",
                        remote.provider.display_name()
                    ))
                })?;
            gc_state.record.pending_epochs_folder_id = Some(id.clone());
            gc_state.save()?;
            id
        }
    };
    let created = remote
        .provider
        .create_folder(remote.folder_id, EPOCHS_DIR, &folder_id)?;
    if gc_state.record.pending_epochs_folder_id.take().is_some() {
        gc_state.save()?;
    }
    // Re-list remote.folder_id and pick the canonical smallest-id `epochs` folder
    // (handles concurrent creation of duplicate `epochs` folders on Google Drive).
    let listing = remote.provider.list(remote.folder_id)?;
    let folders = epochs_folders(&listing);
    if folders.len() > 1 {
        remote.note(&format!(
            "warning: {} duplicate remote `{EPOCHS_DIR}` folders exist; using canonical folder {}",
            folders.len(),
            folders[0].id
        ));
    }
    Ok(folders.into_iter().next().unwrap_or(created))
}

/// Walks the union of all authenticated roots (used when a fork is detected so
/// dry-run preview never misclassifies any rival-referenced pack as reclaimable).
fn walk_union_of_roots(
    reader: &mut HybridObjectReader<'_>,
    roots: &[AuthenticatedRoot],
    index: &RemoteIndex,
) -> Result<(), RemoteError> {
    let mut visited_gens: HashSet<ObjectRef> = HashSet::new();
    let mut queue: VecDeque<ObjectRef> = roots.iter().map(|r| r.generation).collect();
    while let Some(gen_ref) = queue.pop_front() {
        if !visited_gens.insert(gen_ref) {
            continue;
        }
        let (info, index_ref) = match reader.read_generation(gen_ref, true) {
            Ok(pair) => pair,
            Err(RemoteError::NotFound(_)) => continue,
            Err(RemoteError::Integrity(_)) => continue,
            Err(error) => return Err(error),
        };
        reader.walk_generation_closure(index_ref)?;
        if let Some(prev) = info.previous {
            queue.push_back(prev);
        } else if let Some(ckpt) = &info.checkpoint
            && index.contains(&ckpt.prior_head)
        {
            queue.push_back(ckpt.prior_head);
        }
    }
    Ok(())
}

fn plan_repack(
    index: &RemoteIndex,
    classified: &[ClassifiedPack],
    reachable: &HashSet<ObjectRef>,
    options: GcOptions,
) -> RepackPlan {
    let mut eligible: Vec<&ClassifiedPack> = classified
        .iter()
        .filter(|item| item.class == PackClass::PartiallyLive && item.size > 0)
        .filter(|item| {
            u128::from(item.dead_bytes) * 100
                >= u128::from(item.size) * u128::from(options.repack_min_dead_percent)
        })
        .collect();
    eligible.sort_by(|left, right| {
        let lf = &index.packs[left.pack_idx].file;
        let rf = &index.packs[right.pack_idx].file;
        (Reverse(left.dead_bytes), &lf.name, &lf.id).cmp(&(
            Reverse(right.dead_bytes),
            &rf.name,
            &rf.id,
        ))
    });

    let mut selected = Vec::new();
    let mut live_budget = 0u64;
    let mut reclaimed_bytes = 0u64;
    for item in eligible {
        if options.repack_max_bytes > 0
            && live_budget.saturating_add(item.live_bytes) > options.repack_max_bytes
        {
            continue;
        }
        selected.push(item.pack_idx);
        live_budget = live_budget.saturating_add(item.live_bytes);
        reclaimed_bytes = reclaimed_bytes.saturating_add(item.dead_bytes);
    }
    if selected.is_empty() {
        return RepackPlan::default();
    }

    let selected_set: HashSet<usize> = selected.iter().copied().collect();
    let mut kept_objects: HashSet<ObjectRef> = HashSet::new();
    for item in classified {
        if matches!(item.class, PackClass::FullyLive | PackClass::PartiallyLive)
            && !selected_set.contains(&item.pack_idx)
        {
            for entry in &index.packs[item.pack_idx].entries {
                kept_objects.insert(entry.reference);
            }
        }
    }

    let mut seen_copy: HashSet<ObjectRef> = HashSet::new();
    let mut objects_to_copy: Vec<(ObjectRef, u64)> = Vec::new();
    let mut live_bytes_to_copy = 0u64;
    for &pack_idx in &selected {
        for entry in &index.packs[pack_idx].entries {
            if reachable.contains(&entry.reference)
                && !kept_objects.contains(&entry.reference)
                && seen_copy.insert(entry.reference)
            {
                objects_to_copy.push((entry.reference, entry.len));
                live_bytes_to_copy = live_bytes_to_copy.saturating_add(entry.len);
            }
        }
    }
    objects_to_copy.sort_unstable_by(|left, right| {
        (left.0.id(), left.0.digest()).cmp(&(right.0.id(), right.0.digest()))
    });

    RepackPlan {
        candidate_pack_indices: selected,
        objects_to_copy,
        live_bytes_to_copy,
        reclaimed_bytes,
    }
}

fn check_gc_free_space(dir: &Path, needed_bytes: u64, label: &str) -> Result<(), RemoteError> {
    if needed_bytes == 0 {
        return Ok(());
    }
    let Ok(free) = incoming_free_bytes(dir) else {
        return Ok(());
    };
    let required = needed_bytes.saturating_add(INCOMING_FREE_RESERVE);
    if free < required {
        return Err(RemoteError::Local(format!(
            "not enough free space in {} for {label}: need {required} bytes ({needed_bytes} bytes plus {INCOMING_FREE_RESERVE} bytes reserve), only {free} bytes available",
            dir.display()
        )));
    }
    Ok(())
}

type VerifiedPack = (RemoteFile, Vec<PackEntry>);

/// Phase 4: Stages live objects from repack candidates into new immutable packs,
/// uploads them, and verifies every uploaded pack remotely before Phase 5.
fn execute_repack(
    remote: &Remote<'_>,
    layout: &Layout,
    index: &RemoteIndex,
    plan: &RepackPlan,
    local: Option<LocalHint<'_>>,
    gc_state: &mut GcState,
) -> Result<(Vec<VerifiedPack>, u64), RemoteError> {
    let incoming_dir = gc_state.incoming_dir();
    let outgoing_dir = gc_state.outgoing_dir();
    let max_candidate_size = plan
        .candidate_pack_indices
        .iter()
        .map(|&idx| index.packs[idx].file.size().unwrap_or(0))
        .max()
        .unwrap_or(0);
    check_gc_free_space(&incoming_dir, max_candidate_size, "repack pack download")?;
    let max_pack_out = plan.live_bytes_to_copy.min(TARGET_PACK_BYTES);
    check_gc_free_space(&outgoing_dir, max_pack_out, "repack sealed pack staging")?;

    // Partition objects_to_copy into batches respecting TARGET_PACK_BYTES / MAX_PACK_OBJECTS.
    let mut batches: Vec<Vec<(ObjectRef, u64)>> = Vec::new();
    let mut current: Vec<(ObjectRef, u64)> = Vec::new();
    let mut current_bytes = 0u64;
    for &(reference, len) in &plan.objects_to_copy {
        if !current.is_empty()
            && (current_bytes + len > TARGET_PACK_BYTES
                || current.len() >= MAX_PACK_OBJECTS as usize)
        {
            batches.push(std::mem::take(&mut current));
            current_bytes = 0;
        }
        current.push((reference, len));
        current_bytes = current_bytes.saturating_add(len);
    }
    if !current.is_empty() {
        batches.push(current);
    }

    // Map each needed object to candidate pack indices that hold it.
    let candidate_set: HashSet<usize> = plan.candidate_pack_indices.iter().copied().collect();
    let mut verified_packs = Vec::with_capacity(batches.len());
    let mut total_uploaded_bytes = 0u64;

    for (batch_seq, batch) in batches.into_iter().enumerate() {
        // Resolve exact ciphertext bytes for this batch, downloading each needed
        // candidate pack one at a time and evicting it immediately after extraction.
        let mut extracted: HashMap<ObjectRef, Vec<u8>> = HashMap::with_capacity(batch.len());
        let mut by_pack: BTreeMap<usize, Vec<(ObjectRef, usize)>> = BTreeMap::new();
        for &(reference, expected_len) in &batch {
            if let Some(hint) = local
                && let Ok(bytes) =
                    replica::read_ciphertext(hint.base, hint.pin, &reference, MAX_OBJECT_CIPHERTEXT)
                && bytes.len() as u64 == expected_len
            {
                extracted.insert(reference, bytes);
                continue;
            }
            let locs = index.locations.get(&reference).ok_or_else(|| {
                RemoteError::NotFound(format!(
                    "repack object {} is in no intact remote pack",
                    hex(reference.id())
                ))
            })?;
            let chosen = locs
                .iter()
                .copied()
                .find(|(pack_idx, _)| candidate_set.contains(pack_idx))
                .or_else(|| locs.first().copied())
                .ok_or_else(|| {
                    RemoteError::NotFound(format!(
                        "repack object {} has no pack location",
                        hex(reference.id())
                    ))
                })?;
            by_pack
                .entry(chosen.0)
                .or_default()
                .push((reference, chosen.1));
        }

        for (pack_idx, wanted_entries) in by_pack {
            let remote_pack = &index.packs[pack_idx];
            let local_pack_path = incoming_pack_path(&incoming_dir, &remote_pack.file.id);
            let extract_res = (|| -> Result<(), RemoteError> {
                remote
                    .provider
                    .download_to(&remote_pack.file, &local_pack_path)?;
                let file = File::open(&local_pack_path)?;
                for (reference, slot) in wanted_entries {
                    let entry = &remote_pack.entries[slot];
                    let mut bytes = vec![0u8; entry.len as usize];
                    file.read_exact_at(&mut bytes, entry.offset)?;
                    if replica::ciphertext_digest(&bytes) != *reference.digest() {
                        return Err(RemoteError::Integrity(format!(
                            "candidate pack {} holds a damaged copy of object {}",
                            remote_pack.file.name,
                            hex(reference.id())
                        )));
                    }
                    extracted.insert(reference, bytes);
                }
                Ok(())
            })();
            // Always evict downloaded candidate pack immediately after extraction.
            let _ = std::fs::remove_file(&local_pack_path);
            extract_res?;
        }

        // Seal immutable pack into gc/outgoing/<md5>-<size>.zpk.
        let header = encode_pack_header(&batch).map_err(RemoteError::Local)?;
        let temp_path =
            outgoing_dir.join(format!(".repack.{}.{batch_seq}.tmp", std::process::id()));
        let (name, pack_path, pack_size, pack_md5) = (|| -> Result<_, RemoteError> {
            let file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&temp_path)?;
            let mut writer = BufWriter::with_capacity(1 << 20, file);
            let mut hasher = md5::Md5::new();
            writer.write_all(&header)?;
            hasher.update(&header);
            let mut size = header.len() as u64;
            for &(reference, expected_len) in &batch {
                let bytes = extracted.get(&reference).ok_or_else(|| {
                    RemoteError::Integrity(format!(
                        "missing extracted bytes for repack object {}",
                        hex(reference.id())
                    ))
                })?;
                if bytes.len() as u64 != expected_len {
                    return Err(RemoteError::Integrity(format!(
                        "repack object {} length mismatch ({} != {expected_len})",
                        hex(reference.id()),
                        bytes.len()
                    )));
                }
                writer.write_all(bytes)?;
                hasher.update(bytes);
                size += expected_len;
            }
            writer
                .into_inner()
                .map_err(|error| error.into_error())?
                .sync_all()?;
            let md5: [u8; 16] = hasher.finalize().into();
            let name = pack_name(&md5, size);
            let final_path = outgoing_dir.join(&name);
            if final_path.exists() && md5_file(&final_path)? == (md5, size) {
                let _ = std::fs::remove_file(&temp_path);
            } else {
                std::fs::rename(&temp_path, &final_path)?;
                File::open(&outgoing_dir)?.sync_all()?;
            }
            Ok((name, final_path, size, md5))
        })()
        .inspect_err(|_| {
            let _ = std::fs::remove_file(&temp_path);
        })?;
        drop(extracted);

        // Reuse existing persisted checkpoint if resuming a prior crashed repack.
        let mut checkpoint = match gc_state.load_checkpoint(&name)? {
            Some(cp) => cp,
            None => {
                let file_id = generate_ids(remote.provider, 1)?
                    .into_iter()
                    .next()
                    .ok_or_else(|| {
                        RemoteError::Protocol(format!(
                            "{} generated no file id for repacked pack",
                            remote.provider.display_name()
                        ))
                    })?;
                let cp = UploadCheckpoint {
                    file_id,
                    session_uri: None,
                };
                gc_state.save_checkpoint(&name, &cp)?;
                cp
            }
        };

        let uploaded = if let Some(existing) = index.packs.iter().find(|p| p.file.name == name) {
            existing.file.clone()
        } else {
            let mut persist = |cp: &UploadCheckpoint| gc_state.save_checkpoint(&name, cp);
            remote.provider.upload_file(
                &layout.packs,
                &name,
                &pack_path,
                &mut checkpoint,
                &mut persist,
            )?
        };

        // Verify uploaded pack remotely BEFORE retiring outgoing or entering Phase 5.
        let list_md5 = remote.provider.capabilities().list_md5;
        let meta_ok = uploaded.size() == Some(pack_size)
            && (uploaded.md5() == Some(pack_md5) || (!list_md5 && uploaded.md5().is_none()));
        if !meta_ok {
            return Err(RemoteError::Integrity(format!(
                "newly uploaded repack {name} metadata does not match its content"
            )));
        }
        let fetched = remote.provider.get(&uploaded.id)?;
        if fetched.trashed {
            return Err(RemoteError::Integrity(format!(
                "newly uploaded repack {name} is trashed immediately after upload"
            )));
        }
        let mut remote_header =
            remote
                .provider
                .download_range(&uploaded.id, 0, pack_size.min(HEADER_PROBE))?;
        let header_len = pack_header_len(parse_pack_prefix(&remote_header).map_err(|error| {
            RemoteError::Integrity(format!("repack {name} remote prefix: {error}"))
        })?);
        if header_len > pack_size {
            return Err(RemoteError::Integrity(format!(
                "repack {name} remote header exceeds pack size"
            )));
        }
        let probed = remote_header.len() as u64;
        if probed < header_len {
            remote_header.extend(remote.provider.download_range(
                &uploaded.id,
                probed,
                header_len - probed,
            )?);
        }
        remote_header.truncate(header_len as usize);
        let parsed_entries = parse_pack_header(&remote_header, pack_size).map_err(|error| {
            RemoteError::Integrity(format!("repack {name} remote header: {error}"))
        })?;
        let parsed_refs: HashSet<ObjectRef> =
            parsed_entries.iter().map(|entry| entry.reference).collect();
        for &(expected_ref, _) in &batch {
            if !parsed_refs.contains(&expected_ref) {
                return Err(RemoteError::Integrity(format!(
                    "repack {name} remote header omits object {}",
                    hex(expected_ref.id())
                )));
            }
        }

        gc_state.store_header(&name, &remote_header)?;
        gc_state.finish_outgoing(&name)?;
        total_uploaded_bytes = total_uploaded_bytes.saturating_add(pack_size);
        verified_packs.push((uploaded, parsed_entries));
    }

    gc_state.clear_incoming()?;
    Ok((verified_packs, total_uploaded_bytes))
}

#[cfg(test)]
#[path = "gc_tests.rs"]
mod tests;
