// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! Fail-closed, epoch-fenced remote garbage collection (`zdrive remote gc`).
//!
//! Default runs perform a read-only dry-run audit and preview without writing
//! to the remote. `--apply --confirm-no-active-writers` publishes a new
//! authenticated epoch record under `<folder>/epochs/<epoch>-<id>.ze`,
//! re-verifies that no competing GC, new root record, or active writer lease
//! appeared, and then deletes older root records followed by the packs that the
//! newest save does not need and those that were repacked.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::crypto::StoreKey;
use crate::sealed::KeySource;
use crate::store::dir::Dir;
use crate::store::saves::{Saves, copy_checked};
use crate::store::{SaveId, Saved, Store, Usage};

use super::format::{
    EPOCH_RECORD_FORMAT, EPOCH_RECORD_VERSION, EPOCHS_DIR, EpochRecord, MAX_EPOCH_RECORD,
    PackEntry, PackHeader, ROOT_RECORD_LEN, decode_epoch_record, encode_epoch_record,
    epoch_record_name, parse_epoch_record_name, parse_pack_name, parse_root_record_name,
    valid_file_id,
};
use super::lease::{self, Peer};
use super::provider::{RangeReader, RemoteFile, RemoteProvider, UploadCheckpoint};
use super::reader::{RemoteSaves, SKIPPED};
use super::state::{LOCK_FILE, RemoteState, StateRecord, lock_existing, remove_tree};
use super::sync::{
    DOWNLOAD_PARALLELISM, INCOMING_FREE_RESERVE, KnownRecord, Layout, Remote, RemoteIndex,
    RemotePack, add_unlisted_roots, audit_root, first_fatal, generate_ids, incoming_free_bytes,
    known_records, no_remote_store, pack_header_with_cache, parallel_map, read_layout,
    remote_index_with_cache, seal_pack, split_into_packs,
};
use super::{RemoteError, ensure_private_dir, hex, read_private_file, unhex, write_private_file};

const GC_STATE_FORMAT: &str = "zerotrust-drive-remote-gc-state";
const GC_STATE_VERSION: u32 = 1;
const GC_STATE_FILE: &str = "state.json";
const GC_DIR: &str = "gc";
const HEADERS_DIR: &str = "headers";
const OUTGOING_DIR: &str = "outgoing";
const MAX_GC_STATE_FILE: u64 = 64 * 1024;
const MAX_CHECKPOINT_FILE: u64 = 16 * 1024;
const MAX_HEADER_FILE: u64 = 9 << 20;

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
/// calls on remotes that have no `epochs/` folder yet.
pub(crate) fn read_remote_epochs(
    remote: &Remote<'_>,
    folder_listing: &[RemoteFile],
    store_key: &StoreKey,
    cache: &mut EpochSessionCache,
) -> Result<RemoteEpochs, RemoteError> {
    let folders = epochs_folders(folder_listing);
    if folders.is_empty() {
        return Ok(RemoteEpochs::default());
    }
    let listings = parallel_list_folders(remote.provider, &folders)?;
    parse_remote_epochs(remote, folders, listings, store_key, cache)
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
    store_key: &StoreKey,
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

    let keys = KeySource::new(store_key);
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
                .validate(filename_epoch, &filename_id, &store_key.store_id)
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
        match decode_epoch_record(
            &keys,
            filename_epoch,
            &filename_id,
            &store_key.store_id,
            &bytes,
        ) {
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

/// Configuration of one `zdrive remote gc` invocation.
#[derive(Clone, Copy, Debug)]
pub(crate) struct GcOptions {
    pub(crate) apply: bool,
    pub(crate) confirm_no_active_writers: bool,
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
    pub(crate) forked_saves: Vec<u64>,
    pub(crate) damaged_roots: Vec<String>,
    pub(crate) damaged_epochs: Vec<String>,
    pub(crate) damaged_packs: usize,
    pub(crate) damaged_pack_bytes: u64,
    pub(crate) head_number: Option<u64>,
    /// Saves that the newest one needs.
    pub(crate) reachable_saves: usize,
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
                for sub in [HEADERS_DIR, OUTGOING_DIR] {
                    remove_tree(&dir.join(sub))?;
                }
                GcStateRecord::new(folder_id)
            }
        };
        for sub in [HEADERS_DIR, OUTGOING_DIR] {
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
}

type Root = (SaveId, Vec<RemoteFile>);

struct RootAudit {
    /// Every authenticated save, newest first, with the root records that
    /// name it.
    saves: Vec<Root>,
    damaged: Vec<String>,
}

fn audit_all_roots(
    remote: &Remote<'_>,
    root_files: &[RemoteFile],
    keys: &KeySource,
) -> Result<RootAudit, RemoteError> {
    let list_md5 = remote.provider.capabilities().list_md5;
    let mut candidates: Vec<(&RemoteFile, u64, [u8; 16])> = Vec::new();
    let mut damaged = Vec::new();
    for file in root_files {
        if file.is_folder() {
            continue;
        }
        let Some((number, md5)) = parse_root_record_name(&file.name) else {
            continue;
        };
        let md5_ok = file.md5() == Some(md5) || (!list_md5 && file.md5().is_none());
        let size = file.size().unwrap_or(0);
        if !md5_ok || size != ROOT_RECORD_LEN {
            damaged.push(format!(
                "root record {} has inconsistent metadata (size={size})",
                file.name
            ));
            continue;
        }
        candidates.push((file, number, md5));
    }
    candidates.sort_by_key(|(file, ..)| (&file.name, &file.id));

    let results = parallel_map(&candidates, DOWNLOAD_PARALLELISM, &|(file, number, md5)| {
        audit_root(remote, keys, file, *number, *md5)
    });
    first_fatal(&results)?;
    let mut saves: BTreeMap<SaveId, Vec<RemoteFile>> = BTreeMap::new();
    for ((file, ..), result) in candidates.into_iter().zip(results) {
        match result {
            Some(Ok(save)) => saves.entry(save).or_default().push(file.clone()),
            Some(Err(error)) => damaged.push(error.to_string()),
            None => {}
        }
    }
    Ok(RootAudit {
        saves: saves.into_iter().rev().collect(),
        damaged,
    })
}

/// What the newest save of the remote needs, and what that makes superfluous.
#[derive(Default)]
struct Reachable {
    head: Option<SaveId>,
    needed: HashSet<SaveId>,
    /// Root records of saves in the history of the newest one.
    old_roots: Vec<RemoteFile>,
    forked: bool,
    /// A needed save is in no intact pack.
    incomplete: bool,
}

/// What the save `tip` needs, and which of `others` are in its history and
/// which are not.
#[allow(clippy::type_complexity)]
fn split_history<'r>(
    reader: &RemoteSaves<'_>,
    store_id: &[u8; 16],
    tip: &SaveId,
    others: &[&'r Root],
) -> io::Result<(Vec<SaveId>, Vec<&'r Root>, Vec<&'r Root>)> {
    let record = reader.record_bytes(tip)?;
    let (saved, files) = Saved::load(reader, store_id, *tip, &record)?;
    let needed = Usage::of(reader, &saved, &files)?.saves();
    let mut history = saved.history(reader);
    let mut inside = Vec::new();
    let mut outside = Vec::new();
    for root in others {
        if history.includes(&root.0)? {
            inside.push(*root);
        } else {
            outside.push(*root);
        }
    }
    Ok((needed, inside, outside))
}

/// Finds what the remote must keep. On a forked remote that is what any of
/// the rival saves needs, so that a preview never calls it reclaimable.
fn find_reachable(
    reader: &RemoteSaves<'_>,
    store_id: &[u8; 16],
    index: &RemoteIndex,
    roots: &[Root],
    report: &mut GcReport,
) -> Result<Reachable, RemoteError> {
    let mut out = Reachable {
        head: roots.first().map(|(save, _)| *save),
        ..Reachable::default()
    };
    let mut rest: Vec<&Root> = roots.iter().collect();
    while let Some((tip, others)) = rest.split_first() {
        let tip = tip.0;
        let (needed, inside, outside) =
            match split_history(reader, store_id, &tip, others).map_err(RemoteError::from) {
                Ok(split) => split,
                Err(
                    error @ (RemoteError::NotFound(_)
                    | RemoteError::Integrity(_)
                    | RemoteError::Local(_)),
                ) => {
                    out.incomplete |= matches!(error, RemoteError::NotFound(_));
                    report
                        .blockers
                        .push(format!("save {tip} cannot be read completely: {error}"));
                    // It may need any of them.
                    out.needed.extend(index.locations.keys());
                    break;
                }
                Err(error) => return Err(error),
            };
        out.needed.extend(needed);
        if out.head == Some(tip) {
            let files = inside.iter().flat_map(|(_, files)| files);
            out.old_roots = files.cloned().collect();
            for (save, files) in &outside {
                out.forked = true;
                report.forked_saves.push(save.number);
                for file in files {
                    report.blockers.push(format!(
                        "remote root record {} (save {}) is not in the history of the newest \
                         save {} (forked branch)",
                        file.name, save.number, tip.number
                    ));
                }
            }
        }
        rest = outside;
    }
    if out.forked {
        out.old_roots.clear();
        report.forked_saves.sort_unstable();
        report.forked_saves.dedup();
    }
    let missing = out
        .needed
        .iter()
        .filter(|save| !index.contains(save))
        .count();
    if missing > 0 {
        out.incomplete = true;
        report.blockers.push(format!(
            "{missing} needed save(s) are missing from intact remote packs"
        ));
    }
    out.old_roots
        .sort_by(|left, right| (&left.name, &left.id).cmp(&(&right.name, &right.id)));
    report.head_number = out.head.map(|head| head.number);
    report.reachable_saves = out.needed.len();
    Ok(out)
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
    /// Newest save synced here, with the state directory that says so.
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
            let replica_dir = entry
                .file_name()
                .to_str()
                .is_some_and(super::config::is_replica_dir_name);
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
            .is_some_and(|known| known.store_id != hex(&layout.store_id));
        if other_store {
            return Ok(());
        }
        for found in known_records(remote, layout, record)? {
            if self.known.iter().all(|known| known.id != found.id) {
                self.known.push(found);
            }
        }
        if let Some(synced) = record.synced.as_ref().and_then(|synced| synced.number())
            && self
                .synced
                .as_ref()
                .is_none_or(|(number, _)| synced > *number)
        {
            self.synced = Some((synced, dir.to_path_buf()));
        }
        Ok(())
    }

    /// Why `roots`, completed with every known record, is still older than a
    /// save this computer or an earlier GC has seen.
    fn behind(&self, roots: &[RemoteFile], epochs: &RemoteEpochs) -> Option<String> {
        let newest = newest_root_number(roots).unwrap_or(0);
        let listed = match newest {
            0 => "the remote lists no root record".to_string(),
            newest => format!("the remote lists no root record newer than save {newest}"),
        };
        if let Some((number, dir)) = &self.synced
            && *number > newest
        {
            return Some(format!(
                "{listed}, but a replica on this computer synced save {number}: the listing \
                 may be behind. Push from the computer that holds the newest save, then retry. \
                 If that replica was given up, remove its sync state {}",
                dir.display()
            ));
        }
        epochs
            .max_head
            .filter(|number| *number > newest)
            .map(|number| {
                format!(
                    "{listed}, but an earlier GC saw save {number}: the listing may be behind. \
                     Push from the computer that holds the newest save, then retry"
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
    /// Live saves from candidates not already covered by kept intact packs,
    /// pack by pack in the order in which each pack holds them.
    saves_to_copy: Vec<(SaveId, u64)>,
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
/// `local` is a replica (`--encrypted-dir`): its saves need no download, and
/// its sync state may know root records that the listing omits.
pub(crate) fn run(
    remote: &Remote<'_>,
    store_key: &StoreKey,
    remote_dir: &Path,
    local: Option<(&Store, &RemoteState)>,
    options: GcOptions,
) -> Result<GcReport, RemoteError> {
    options.validate().map_err(RemoteError::Local)?;
    let mut gc_state = GcState::open(&remote_dir.join(GC_DIR), remote.folder_id)?;

    // Phase 1: Fresh Snapshot & Audit (read-only).
    let folder_listing = remote.provider.list(remote.folder_id)?;
    let layout = read_layout(remote, &folder_listing)?.ok_or_else(no_remote_store)?;
    layout.ensure_store(store_key, "the remote folder holds another store")?;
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
    let replica_state = local.map(|(_, state)| state);
    let local_roots = LocalRoots::read(remote, &layout, remote_dir, replica_state)?;
    add_unlisted_roots(remote, &layout, &mut roots_listing, &local_roots.known)?;
    let snapshot_root_ids = root_listing_fingerprint(&roots_listing);

    let mut epoch_cache = EpochSessionCache::new();
    let epochs = parse_remote_epochs(
        remote,
        epoch_folders,
        epoch_listings,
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
    let root_audit = audit_all_roots(remote, &roots_listing, &KeySource::new(store_key))?;
    for damaged in &root_audit.damaged {
        report.damaged_roots.push(damaged.clone());
        report.blockers.push(damaged.clone());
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
    // Without a local replica every save comes from the remote.
    let no_saves;
    let saves = match local {
        Some((store, _)) => store.saves(),
        None => {
            no_saves = Saves::new(Dir::open(&gc_state.dir)?, store_key);
            &no_saves
        }
    };
    let reader = RemoteSaves::new(remote, &index, saves);
    let reachable = find_reachable(
        &reader,
        &layout.store_id,
        &index,
        &root_audit.saves,
        &mut report,
    )?;

    // Classify every intact pack.
    let mut classified = Vec::with_capacity(index.packs.len());
    let mut seen_live_pack_keys: HashSet<(String, Option<[u8; 16]>, u64)> = HashSet::new();
    for (pack_idx, pack) in index.packs.iter().enumerate() {
        let size = pack.file.size().unwrap_or(0);
        let mut live_saves = 0usize;
        let mut live_bytes = 0u64;
        for entry in &pack.entries {
            if reachable.needed.contains(&entry.save) {
                live_saves += 1;
                live_bytes = live_bytes.saturating_add(entry.len);
            }
        }
        let dead_bytes = size.saturating_sub(live_bytes);
        let class = if live_saves == 0 {
            PackClass::ReclaimableZeroLive
        } else if !seen_live_pack_keys.insert((pack.file.name.clone(), pack.file.md5(), size)) {
            PackClass::ReclaimableDuplicate
        } else if live_saves < pack.entries.len() {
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
        plan_repack(&index, &classified, &reachable.needed, options)
    } else {
        RepackPlan::default()
    };
    report.repack_candidate_packs = repack_plan.candidate_pack_indices.len();
    report.repack_live_bytes = repack_plan.live_bytes_to_copy;
    report.repack_reclaimed_bytes = repack_plan.reclaimed_bytes;

    report.reclaimable_roots = reachable.old_roots.len();
    report.healthy = report.blockers.is_empty();

    // Dry-run stops here with zero remote writes!
    if !options.apply {
        return Ok(report);
    }

    // Phase 3: Apply Gate (fail closed on ANY blocker).
    if !report.blockers.is_empty() {
        let joined = report.blockers.join("; ");
        if reachable.forked {
            return Err(RemoteError::Diverged(format!(
                "refusing remote GC on forked remote: {joined}"
            )));
        }
        if !active_peers.is_empty() {
            return Err(RemoteError::Conflict(format!(
                "refusing remote GC while active writer lease(s) exist: {joined}"
            )));
        }
        if reachable.incomplete {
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

    if delete_packs.is_empty() && reachable.old_roots.is_empty() {
        return Ok(report);
    }

    // Phase 4: Optional Bounded Repack (write-and-verify BEFORE epoch fence & delete).
    let mut newly_verified_packs: Vec<(RemoteFile, Vec<PackEntry>)> = Vec::new();
    if options.repack && !repack_plan.saves_to_copy.is_empty() {
        let (uploaded, bytes) = execute_repack(
            remote,
            &layout,
            &index,
            &repack_plan,
            epochs.current,
            saves,
            &gc_state,
        )?;
        report.repack_uploaded_packs = uploaded.len();
        report.repack_uploaded_bytes = bytes;
        newly_verified_packs = uploaded;
    }

    // Fail-closed 100% coverage proof across (kept_intact_packs U newly_verified_packs).
    let mut covered: HashSet<SaveId> = HashSet::with_capacity(reachable.needed.len());
    let mut kept_pack_ids: HashSet<String> = HashSet::new();
    for &idx in &kept_pack_indices {
        kept_pack_ids.insert(index.packs[idx].file.id.clone());
        for entry in &index.packs[idx].entries {
            covered.insert(entry.save);
        }
    }
    for (file, entries) in &newly_verified_packs {
        kept_pack_ids.insert(file.id.clone());
        for entry in entries {
            covered.insert(entry.save);
        }
    }
    let uncovered = reachable.needed.difference(&covered).count();
    if uncovered > 0 {
        return Err(RemoteError::Integrity(format!(
            "internal safety refusal: {uncovered} needed save(s) would not be covered after deletion; aborting before epoch fence"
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
        store_id: layout.store_id,
        actor_id,
        created_unix_seconds: lease::unix_now(),
        head_number: reachable.head.map(|head| head.number),
        head_id: reachable.head.map(|head| head.id),
        planned_delete_packs: delete_packs.len() as u64,
        planned_delete_roots: reachable.old_roots.len() as u64,
    };
    let epoch_ciphertext = encode_epoch_record(&KeySource::new(store_key), &epoch_record)
        .map_err(RemoteError::Local)?;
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
    let local_roots = LocalRoots::read(remote, &layout, remote_dir, replica_state)?;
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

    // Phase 6: Ordered Deletion - Roots FIRST, Packs SECOND.
    for root in &reachable.old_roots {
        delete_item(remote.provider, &root.id, options.permanent)?;
        report.deleted_roots += 1;
    }

    for pack in &delete_packs {
        delete_item(remote.provider, &pack.id, options.permanent)?;
        gc_state.remove_header(&pack.name)?;
        report.deleted_packs += 1;
        report.reclaimed_bytes = report
            .reclaimed_bytes
            .saturating_add(pack.size().unwrap_or(0));
    }

    clear_pending_epoch(&mut gc_state)?;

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

fn plan_repack(
    index: &RemoteIndex,
    classified: &[ClassifiedPack],
    needed: &HashSet<SaveId>,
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
    let mut kept_saves: HashSet<SaveId> = HashSet::new();
    for item in classified {
        if matches!(item.class, PackClass::FullyLive | PackClass::PartiallyLive)
            && !selected_set.contains(&item.pack_idx)
        {
            for entry in &index.packs[item.pack_idx].entries {
                kept_saves.insert(entry.save);
            }
        }
    }

    let mut seen_copy: HashSet<SaveId> = HashSet::new();
    let mut saves_to_copy = Vec::new();
    let mut live_bytes_to_copy = 0u64;
    for &pack_idx in &selected {
        for entry in &index.packs[pack_idx].entries {
            if needed.contains(&entry.save)
                && !kept_saves.contains(&entry.save)
                && seen_copy.insert(entry.save)
            {
                saves_to_copy.push((entry.save, entry.len));
                live_bytes_to_copy = live_bytes_to_copy.saturating_add(entry.len);
            }
        }
    }

    RepackPlan {
        candidate_pack_indices: selected,
        saves_to_copy,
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

/// Where a repack takes the saves from: the local replica, or else the
/// candidate packs. Saves are asked for pack by pack, so each pack is read as
/// one stream however many small saves it holds.
struct PackSource<'p> {
    provider: &'p dyn RemoteProvider,
    index: &'p RemoteIndex,
    local: &'p Saves,
    /// The pack and entry of every save to copy.
    chosen: HashMap<SaveId, (usize, usize)>,
    /// Per pack, where its last chosen entry ends.
    ends: HashMap<usize, u64>,
    open: Option<PackStream<'p>>,
}

struct PackStream<'p> {
    pack: usize,
    position: u64,
    reader: RangeReader<'p, dyn RemoteProvider + 'p>,
}

impl<'p> PackSource<'p> {
    fn new(
        provider: &'p dyn RemoteProvider,
        index: &'p RemoteIndex,
        local: &'p Saves,
        plan: &RepackPlan,
    ) -> Self {
        let wanted: HashSet<SaveId> = plan.saves_to_copy.iter().map(|(save, _)| *save).collect();
        let mut chosen = HashMap::with_capacity(wanted.len());
        let mut ends = HashMap::new();
        for &pack in &plan.candidate_pack_indices {
            for (slot, entry) in index.packs[pack].entries.iter().enumerate() {
                if wanted.contains(&entry.save) && !chosen.contains_key(&entry.save) {
                    chosen.insert(entry.save, (pack, slot));
                    ends.insert(pack, entry.offset + entry.len);
                }
            }
        }
        Self {
            provider,
            index,
            local,
            chosen,
            ends,
            open: None,
        }
    }

    fn copy(
        &mut self,
        save: &SaveId,
        len: u64,
        write: &mut dyn FnMut(&[u8]) -> io::Result<()>,
    ) -> Result<(), RemoteError> {
        let (index, local) = (self.index, self.local);
        if local.contains(save)? && local.file_len(save)? == len {
            return Ok(local.copy(save, write)?);
        }
        let &(pack, slot) = self.chosen.get(save).ok_or_else(|| {
            RemoteError::NotFound(format!("save {save} is in no pack that is repacked"))
        })?;
        let RemotePack { file, entries, .. } = &index.packs[pack];
        let entry = &entries[slot];
        let stream = self.stream_at(pack, entry.offset)?;
        let mut read = |_, batch: &mut [u8]| stream.reader.read_exact(batch);
        let intact = copy_checked(local.keys(), save, entry.len, &mut read, write)?;
        stream.position = entry.offset + entry.len;
        if intact {
            Ok(())
        } else {
            Err(RemoteError::Integrity(format!(
                "pack {} holds a damaged copy of save {save}",
                file.name
            )))
        }
    }

    /// The open stream of `pack`, moved forward to `offset` if that is cheaper
    /// than another request.
    fn stream_at(&mut self, pack: usize, offset: u64) -> Result<&mut PackStream<'p>, RemoteError> {
        let open = self.open.take().filter(|open| {
            open.pack == pack && open.position <= offset && offset - open.position <= SKIPPED
        });
        let stream = match open {
            Some(mut open) => {
                let gap = offset - open.position;
                let skipped = io::copy(&mut open.reader.by_ref().take(gap), &mut io::sink())?;
                if skipped != gap {
                    return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
                }
                open.position = offset;
                open
            }
            None => {
                let end = self.ends.get(&pack).copied().unwrap_or(offset);
                let id = &self.index.packs[pack].file.id;
                PackStream {
                    pack,
                    position: offset,
                    reader: RangeReader::new(self.provider, id, offset, end - offset),
                }
            }
        };
        Ok(self.open.insert(stream))
    }
}

/// Phase 4: Copies the live saves of repack candidates into new immutable
/// packs, uploads them, and verifies every uploaded pack remotely before
/// Phase 5.
fn execute_repack(
    remote: &Remote<'_>,
    layout: &Layout,
    index: &RemoteIndex,
    plan: &RepackPlan,
    epoch: u64,
    local: &Saves,
    gc_state: &GcState,
) -> Result<(Vec<VerifiedPack>, u64), RemoteError> {
    let outgoing_dir = gc_state.outgoing_dir();
    let batches = split_into_packs(&plan.saves_to_copy);
    let largest = batches
        .iter()
        .map(|batch| batch.iter().map(|(_, len)| len).sum())
        .max()
        .unwrap_or(0);
    check_gc_free_space(&outgoing_dir, largest, "repack sealed pack staging")?;

    let mut source = PackSource::new(remote.provider, index, local, plan);
    let list_md5 = remote.provider.capabilities().list_md5;
    let mut verified_packs = Vec::with_capacity(batches.len());
    let mut total_uploaded_bytes = 0u64;
    for (sequence, batch) in batches.iter().enumerate() {
        let copy = &mut |save: &SaveId, len, write: &mut dyn FnMut(&[u8]) -> io::Result<()>| {
            source.copy(save, len, write)
        };
        let pack = seal_pack(&outgoing_dir, epoch, batch, sequence, copy)?;
        let name = &pack.name;

        // Reuse the persisted checkpoint of a prior interrupted repack.
        let mut checkpoint = match gc_state.load_checkpoint(name)? {
            Some(checkpoint) => checkpoint,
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
                let checkpoint = UploadCheckpoint {
                    file_id,
                    session_uri: None,
                };
                gc_state.save_checkpoint(name, &checkpoint)?;
                checkpoint
            }
        };
        let existing = index.packs.iter().find(|pack| pack.file.name == *name);
        let uploaded = match existing {
            Some(existing) => existing.file.clone(),
            None => remote.provider.upload_file(
                &layout.packs,
                name,
                &pack.path,
                &mut checkpoint,
                &mut |checkpoint| gc_state.save_checkpoint(name, checkpoint),
            )?,
        };

        // Verify the uploaded pack BEFORE retiring outgoing or entering Phase 5.
        let meta_ok = uploaded.size() == Some(pack.size)
            && (uploaded.md5() == Some(pack.md5) || (!list_md5 && uploaded.md5().is_none()));
        if !meta_ok {
            return Err(RemoteError::Integrity(format!(
                "newly uploaded repack {name} metadata does not match its content"
            )));
        }
        if remote.provider.get(&uploaded.id)?.trashed {
            return Err(RemoteError::Integrity(format!(
                "newly uploaded repack {name} is trashed immediately after upload"
            )));
        }
        let PackHeader { entries, .. } = pack_header_with_cache(
            remote.provider,
            &|name: &str| gc_state.cached_header(name),
            &|name: &str, header: &[u8]| gc_state.store_header(name, header),
            &uploaded,
            pack.size,
            true,
        )?;
        let present: HashSet<SaveId> = entries.iter().map(|entry| entry.save).collect();
        if let Some((save, _)) = batch.iter().find(|(save, _)| !present.contains(save)) {
            return Err(RemoteError::Integrity(format!(
                "repack {name} remote header omits save {save}"
            )));
        }

        gc_state.finish_outgoing(name)?;
        total_uploaded_bytes = total_uploaded_bytes.saturating_add(pack.size);
        verified_packs.push((uploaded, entries));
    }
    Ok((verified_packs, total_uploaded_bytes))
}

#[cfg(test)]
#[path = "gc_tests.rs"]
pub(crate) mod tests;
