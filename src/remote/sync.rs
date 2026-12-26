// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! Push and pull of a store against a remote folder.
//!
//! The remote layout is described in `format`.
//!
//! No push replaces or deletes a pack or a root record. A root record is
//! created only after every pack with the saves it needs is verified complete,
//! so a reader sees the previous save or the new one, never a root without its
//! saves. A pull decrypts every save it receives before keeping it, and adds
//! all of them to the store at once.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, mpsc};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use md5::Digest;

use crate::crypto::StoreKey;
use crate::sealed::KeySource;
use crate::store::history::HistoryReader;
use crate::store::install::Incoming;
use crate::store::saves::copy_checked;
use crate::store::{SaveId, Saved, State, Store, Usage};

use super::format::{
    EPOCHS_DIR, LEASES_DIR, MARKER_NAME, MAX_PACK_SAVES, MAX_SMALL_FILE, Marker, PACK_PREFIX_LEN,
    PACKS_DIR, PackEntry, PackHeader, ROOT_RECORD_LEN, ROOTS_DIR, TARGET_PACK_BYTES, decode_root,
    encode_pack_header, encode_root, pack_header_len, pack_name, parse_pack_header,
    parse_pack_name, parse_pack_prefix, parse_root_record_name, root_record_name,
};
use super::gc::{self, EpochSessionCache, RemoteEpochs};
use super::keys::{self, KeyStatus};
use super::provider::{RangeReader, RemoteFile, RemoteProvider, UploadCheckpoint};
use super::reader::RemoteSaves;
use super::state::{
    KnownLayout, PendingLayout, PendingPushFence, PendingRoot, RemoteState, StateRecord, SyncedHead,
};
use super::{RemoteError, hex, md5_bytes, md5_file, unhex};
use crate::telemetry::{self, Field, Level};

/// Present while a bootstrap pull is filling an empty directory. Mounting
/// refuses such a directory; `zdrive remote pull` finishes it.
pub(crate) const PULL_PENDING_FILE: &str = "_zdrive-pull.pending";
/// Concurrent pack uploads. A 1 GiB push measured 42 s with 3, 35-36 s with
/// 6 and no further gain with 8; chunk PUTs are not write-paced.
const UPLOAD_PARALLELISM: usize = 6;
pub(crate) const DOWNLOAD_PARALLELISM: usize = 4;
/// Free space that a download leaves on the volume of the store, like the plain
/// mirror does.
pub(crate) const INCOMING_FREE_RESERVE: u64 = 1 << 30;
/// Sealed packs waiting for an upload worker; bounds outgoing disk use.
const PIPELINE_DEPTH: usize = 2;
/// First read of a pack header; covers about 2,000 entries.
pub(crate) const HEADER_PROBE: u64 = 64 << 10;
const MAX_ID_BATCH: usize = 1000;

/// The provider folder a store replicates into.
pub(crate) struct Remote<'a> {
    pub(crate) provider: &'a dyn RemoteProvider,
    pub(crate) folder_id: &'a str,
    /// Progress and warnings for the operator; never receives secrets.
    pub(crate) log: &'a (dyn Fn(&str) + Sync),
}

impl Remote<'_> {
    pub(crate) fn note(&self, message: &str) {
        (self.log)(message);
    }
}

/// An unlocked local store. The caller holds the drive lock.
pub(crate) struct LocalStore<'a> {
    pub(crate) key: &'a StoreKey,
    /// Exact `_kdf.json` bytes.
    pub(crate) kdf_bytes: &'a [u8],
    pub(crate) store: &'a Store,
    /// Canonical encrypted directory, recorded in the sync state.
    pub(crate) display: &'a str,
}

impl LocalStore<'_> {
    /// Reads the current state from the disk.
    pub(crate) fn state(&self) -> Result<State, RemoteError> {
        self.store.load()?.ok_or_else(no_save_yet)
    }

    fn newest(&self) -> Result<SaveId, RemoteError> {
        let saves = self.store.saves().list()?.saves;
        saves.last().copied().ok_or_else(no_save_yet)
    }
}

fn no_save_yet() -> RemoteError {
    RemoteError::Local("the drive holds no save yet; mount it once first".to_string())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Layout {
    pub(crate) marker: String,
    pub(crate) marker_md5: [u8; 16],
    pub(crate) store_id: [u8; 16],
    pub(crate) packs: String,
    pub(crate) roots: String,
    pub(crate) leases: String,
}

impl Layout {
    fn from_known(known: &KnownLayout) -> Option<Self> {
        Some(Self {
            marker: known.marker.clone(),
            marker_md5: unhex(&known.marker_md5)?,
            store_id: unhex(&known.store_id)?,
            packs: known.packs.clone(),
            roots: known.roots.clone(),
            leases: known.leases.clone(),
        })
    }

    fn known(&self) -> KnownLayout {
        KnownLayout {
            marker: self.marker.clone(),
            marker_md5: hex(&self.marker_md5),
            store_id: hex(&self.store_id),
            packs: self.packs.clone(),
            roots: self.roots.clone(),
            leases: self.leases.clone(),
        }
    }

    /// Whether `listing` of the remote folder still chooses this layout's
    /// marker, unchanged.
    fn listed_in(&self, listing: &[RemoteFile]) -> bool {
        chosen_marker(listing)
            .is_some_and(|marker| marker.id == self.marker && marker.md5() == Some(self.marker_md5))
    }

    /// Whether `listing` shows other bytes under this layout's marker id. A
    /// marker it omits or lists without an md5 does not count.
    fn overwritten_in(&self, listing: &[RemoteFile]) -> bool {
        listing.iter().any(|file| {
            file.id == self.marker && file.md5().is_some_and(|md5| md5 != self.marker_md5)
        })
    }

    /// Fails when the remote folder holds another store than `key` opens.
    pub(super) fn ensure_store(&self, key: &StoreKey, message: &str) -> Result<(), RemoteError> {
        if self.store_id == key.store_id {
            Ok(())
        } else {
            Err(RemoteError::Diverged(message.to_string()))
        }
    }
}

/// Concurrent initializations can leave several markers; every client
/// picks the smallest id.
fn chosen_marker(listing: &[RemoteFile]) -> Option<&RemoteFile> {
    listing
        .iter()
        .filter(|file| file.name == MARKER_NAME && !file.is_folder())
        .min_by(|left, right| left.id.cmp(&right.id))
}

/// Reads the layout the chosen marker in `listing` commits to.
pub(crate) fn read_layout(
    remote: &Remote<'_>,
    listing: &[RemoteFile],
) -> Result<Option<Layout>, RemoteError> {
    let Some(chosen) = chosen_marker(listing) else {
        return Ok(None);
    };
    let markers = listing
        .iter()
        .filter(|file| file.name == MARKER_NAME && !file.is_folder())
        .count();
    if markers > 1 {
        remote.note(&format!(
            "warning: {markers} remote markers exist; using the one with the smallest id"
        ));
    }
    let bytes = remote.provider.download_bytes(chosen, MAX_SMALL_FILE)?;
    let marker = Marker::decode(&bytes)?;
    let store_id = unhex(&marker.store_id)
        .ok_or_else(|| RemoteError::Protocol("marker names an invalid store id".to_string()))?;
    Ok(Some(Layout {
        marker: chosen.id.clone(),
        marker_md5: md5_bytes(&bytes),
        store_id,
        packs: marker.packs_folder_id,
        roots: marker.roots_folder_id,
        leases: marker.leases_folder_id,
    }))
}

/// Whether the remote folder holds a store this version reads. A store of
/// another format is an error.
pub(crate) fn store_exists(remote: &Remote<'_>) -> Result<bool, RemoteError> {
    let listing = remote.provider.list(remote.folder_id)?;
    Ok(read_layout(remote, &listing)?.is_some())
}

/// The remote layout with listings of the remote folder, `roots/`, and, when
/// asked for, `packs/`.
struct Snapshot {
    layout: Layout,
    folder_listing: Vec<RemoteFile>,
    roots: Vec<RemoteFile>,
    packs: Option<Vec<RemoteFile>>,
}

/// Lists folders on one thread each. Independent listings run concurrently,
/// so several cost about one round trip.
fn list_folders<const N: usize>(
    provider: &dyn RemoteProvider,
    folders: [&str; N],
) -> [Result<Vec<RemoteFile>, RemoteError>; N] {
    std::thread::scope(|scope| {
        folders
            .map(|folder| scope.spawn(move || provider.list(folder)))
            .map(join)
    })
}

/// Joins a scoped worker, re-raising its panic.
fn join<T>(handle: std::thread::ScopedJoinHandle<'_, T>) -> T {
    handle
        .join()
        .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}

/// Reads the remote layout. A cached layout is trusted only while the
/// listing of the remote folder still chooses its marker, unchanged; that
/// listing then runs concurrently with the layout's own listings. Any mismatch reads the marker again.
fn snapshot(
    remote: &Remote<'_>,
    state: &mut RemoteState,
    with_packs: bool,
) -> Result<Option<Snapshot>, RemoteError> {
    let cached = state.record.layout.as_ref().and_then(Layout::from_known);
    let listing = match cached {
        Some(layout) => {
            let (listing, roots, packs) = if with_packs {
                let [listing, roots, packs] = list_folders(
                    remote.provider,
                    [remote.folder_id, &layout.roots, &layout.packs],
                );
                (listing?, roots, Some(packs))
            } else {
                let [listing, roots] =
                    list_folders(remote.provider, [remote.folder_id, &layout.roots]);
                (listing?, roots, None)
            };
            if layout.listed_in(&listing) {
                return Ok(Some(Snapshot {
                    roots: roots?,
                    packs: packs.transpose()?,
                    folder_listing: listing,
                    layout,
                }));
            }
            listing
        }
        None => remote.provider.list(remote.folder_id)?,
    };
    let layout = read_layout(remote, &listing)?;
    remember_layout(state, layout.as_ref())?;
    layout
        .map(|layout| list_layout(remote, layout, listing, with_packs))
        .transpose()
}

fn list_layout(
    remote: &Remote<'_>,
    layout: Layout,
    folder_listing: Vec<RemoteFile>,
    with_packs: bool,
) -> Result<Snapshot, RemoteError> {
    let (roots, packs) = if with_packs {
        let [roots, packs] = list_folders(remote.provider, [&layout.roots, &layout.packs]);
        (roots?, Some(packs?))
    } else {
        (remote.provider.list(&layout.roots)?, None)
    };
    Ok(Snapshot {
        layout,
        folder_listing,
        roots,
        packs,
    })
}

/// The `packs/` listing of a snapshot, or a fresh one.
fn packs_listing(
    remote: &Remote<'_>,
    layout: &Layout,
    packs: Option<Vec<RemoteFile>>,
) -> Result<Vec<RemoteFile>, RemoteError> {
    match packs {
        Some(packs) => Ok(packs),
        None => remote.provider.list(&layout.packs),
    }
}

fn remember_layout(state: &mut RemoteState, layout: Option<&Layout>) -> Result<(), RemoteError> {
    let known = layout.map(Layout::known);
    if state.record.layout != known {
        state.record.layout = known;
        state.save()?;
    }
    Ok(())
}

/// The layout a push writes into, created on first use, with its listings and
/// a key record for the passphrase of this computer.
fn push_snapshot(
    remote: &Remote<'_>,
    local: &LocalStore<'_>,
    state: &mut RemoteState,
) -> Result<(Snapshot, KeyStatus), RemoteError> {
    let snapshot = match snapshot(remote, state, true)? {
        Some(snapshot) => {
            if state.record.pending_layout.take().is_some() {
                state.save()?;
            }
            snapshot
        }
        None => {
            confirm_remote_absent(remote, state)?;
            let (layout, folder_listing) = init_layout(remote, state, &local.key.store_id)?;
            list_layout(remote, layout, folder_listing, true)?
        }
    };
    snapshot
        .layout
        .ensure_store(local.key, "the remote folder holds another store")?;
    let key = keys::sync_key(remote, local, state, &snapshot.folder_listing, true)?;
    Ok((snapshot, key))
}

/// A missing marker after this replica confirmed a push is listing lag,
/// unless the synced root record itself is gone.
fn confirm_remote_absent(remote: &Remote<'_>, state: &RemoteState) -> Result<(), RemoteError> {
    let Some(synced) = &state.record.synced else {
        return Ok(());
    };
    if record_present(remote, &synced.record)? {
        return Err(RemoteError::Network(format!(
            "{} does not list the remote marker yet, although this replica synced it; retry shortly",
            remote.provider.display_name()
        )));
    }
    Ok(())
}

/// Whether a root record still exists intact, read by id rather than
/// through a listing that may lag.
fn record_present(remote: &Remote<'_>, id: &str) -> Result<bool, RemoteError> {
    match remote.provider.get(id) {
        Ok(file) => Ok(!file.trashed
            && parse_root_record_name(&file.name).is_some_and(|(_, md5)| {
                file.md5() == Some(md5)
                    || (!remote.provider.capabilities().list_md5 && file.md5().is_none())
            })),
        Err(RemoteError::NotFound(_)) => Ok(false),
        Err(error) => Err(error),
    }
}

/// Creates the folders concurrently, and finally the marker, all under ids
/// saved beforehand so a retried initialization converges on the same files.
fn init_layout(
    remote: &Remote<'_>,
    state: &mut RemoteState,
    store_id: &[u8; 16],
) -> Result<(Layout, Vec<RemoteFile>), RemoteError> {
    let pending = match state.record.pending_layout.clone() {
        Some(pending) => pending,
        None => {
            let ids = generate_ids(remote.provider, 4)?;
            let pending = PendingLayout {
                packs: ids[0].clone(),
                roots: ids[1].clone(),
                leases: ids[2].clone(),
                marker: ids[3].clone(),
            };
            state.record.pending_layout = Some(pending.clone());
            state.save()?;
            pending
        }
    };
    remote.note("initializing the remote layout");
    let (packs_folder, roots_folder, leases_folder) = std::thread::scope(|scope| {
        let packs_handle = scope.spawn(|| {
            remote
                .provider
                .create_folder(remote.folder_id, PACKS_DIR, &pending.packs)
        });
        let roots_handle = scope.spawn(|| {
            remote
                .provider
                .create_folder(remote.folder_id, ROOTS_DIR, &pending.roots)
        });
        let leases_handle = scope.spawn(|| {
            remote
                .provider
                .create_folder(remote.folder_id, LEASES_DIR, &pending.leases)
        });
        (join(packs_handle), join(roots_handle), join(leases_handle))
    });
    let packs_folder = packs_folder?;
    let roots_folder = roots_folder?;
    let leases_folder = leases_folder?;
    let marker = Marker::new(
        &packs_folder.id,
        &roots_folder.id,
        &leases_folder.id,
        store_id,
    )
    .encode();
    let marker_file = remote.provider.upload_small(
        remote.folder_id,
        MARKER_NAME,
        &pending.marker,
        &marker,
        &BTreeMap::new(),
    )?;
    state.record.pending_layout = None;
    state.save()?;
    let ours = Layout {
        marker: marker_file.id,
        marker_md5: md5_bytes(&marker),
        store_id: *store_id,
        packs: packs_folder.id,
        roots: roots_folder.id,
        leases: leases_folder.id,
    };
    // A concurrent initializer's marker with a smaller id wins. Ours counts
    // even while a lagging listing omits it.
    let listing = remote.provider.list(remote.folder_id)?;
    let layout = match chosen_marker(&listing) {
        Some(chosen) if chosen.id < ours.marker => read_layout(remote, &listing)?.unwrap_or(ours),
        // Where a file id is its path, that initializer wrote the same files.
        _ if ours.overwritten_in(&listing) => match read_layout(remote, &listing) {
            Ok(Some(layout)) if layout.store_id == ours.store_id => layout,
            Ok(_) => {
                return Err(RemoteError::Diverged(
                    "another computer created a store in this remote folder at the same time; \
                     no files were uploaded into it. Use another folder for this store, or join \
                     the other one by pulling it into an empty directory with its passphrase"
                        .to_string(),
                ));
            }
            Err(error) => return Err(error),
        },
        _ => ours,
    };
    remember_layout(state, Some(&layout))?;
    Ok((layout, listing))
}

pub(crate) fn generate_ids(
    provider: &dyn RemoteProvider,
    count: usize,
) -> Result<Vec<String>, RemoteError> {
    let mut ids = Vec::with_capacity(count);
    while ids.len() < count {
        let batch = provider.reserve_ids((count - ids.len()).min(MAX_ID_BATCH))?;
        if batch.is_empty() {
            return Err(RemoteError::Protocol(format!(
                "{} generated no file ids",
                provider.display_name()
            )));
        }
        ids.extend(batch);
    }
    ids.truncate(count);
    Ok(ids)
}

/// The newest authenticated root record.
#[derive(Debug)]
struct RemoteHead {
    save: SaveId,
    record: RemoteFile,
    /// Other saves published under the same number: a fork.
    rivals: usize,
}

/// A root record this replica created or confirmed. Drive may list a
/// recent create late, but answers a read by id at once. A record whose
/// save this replica authenticated before needs no download: its
/// listed md5 must still equal the md5 in its name.
#[derive(Clone, Debug)]
pub(crate) struct KnownRecord {
    pub(crate) id: String,
    authenticated: Option<Authenticated>,
}

/// What an earlier read of a root record established.
#[derive(Clone, Copy, Debug)]
struct Authenticated {
    save: SaveId,
    md5: [u8; 16],
}

impl KnownRecord {
    fn of(head: &RemoteHead) -> Self {
        Self {
            id: head.record.id.clone(),
            authenticated: head.record.md5().map(|md5| Authenticated {
                save: head.save,
                md5,
            }),
        }
    }
}

pub(crate) fn known_records(
    remote: &Remote<'_>,
    layout: &Layout,
    state: &StateRecord,
) -> Result<Vec<KnownRecord>, RemoteError> {
    let mut known = Vec::new();
    if let Some(synced) = &state.synced {
        let md5 = synced.record_md5.as_deref().and_then(unhex::<16>);
        known.push(KnownRecord {
            id: synced.record.clone(),
            authenticated: SaveId::parse(&synced.save)
                .zip(md5)
                .map(|(save, md5)| Authenticated { save, md5 }),
        });
    }
    if let Some(pending) = &state.pending_root {
        known.push(KnownRecord {
            id: remote
                .provider
                .created_id(&layout.roots, &pending.name, &pending.file_id)?,
            authenticated: None,
        });
    }
    Ok(known)
}

/// Adds the `known` root records that a lagging listing of `roots/` omits
/// but that still exist there.
pub(crate) fn add_unlisted_roots(
    remote: &Remote<'_>,
    layout: &Layout,
    files: &mut Vec<RemoteFile>,
    known: &[KnownRecord],
) -> Result<(), RemoteError> {
    for record in known {
        if files.iter().any(|file| file.id == record.id) {
            continue;
        }
        match remote.provider.get(&record.id) {
            Ok(file) if !file.trashed && file.parents.contains(&layout.roots) => {
                files.push(file);
            }
            Ok(_) | Err(RemoteError::NotFound(_)) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// Why a root record in `roots/` was excluded from head selection.
#[derive(Debug)]
enum RootDamage {
    /// Listed metadata contradicted the record name or size limit, or the
    /// downloaded bytes did not match Drive's md5.
    Metadata(Option<String>),
    /// Record bytes did not authenticate under the store key.
    Unauthenticatable(String),
}

/// A root record in `roots/` that was excluded from head selection.
#[derive(Debug)]
struct DamagedRoot {
    name: String,
    reason: RootDamage,
}

impl DamagedRoot {
    fn warning(&self) -> String {
        match &self.reason {
            RootDamage::Metadata(None) => {
                format!("warning: ignoring damaged root record {}", self.name)
            }
            RootDamage::Metadata(Some(detail)) => {
                format!(
                    "warning: ignoring damaged root record {}: {detail}",
                    self.name
                )
            }
            RootDamage::Unauthenticatable(detail) => format!(
                "warning: ignoring unauthenticatable root record {}: {detail}",
                self.name
            ),
        }
    }

    fn problem(&self) -> String {
        match &self.reason {
            RootDamage::Metadata(None) => format!("root record {} is damaged", self.name),
            RootDamage::Metadata(Some(detail)) => {
                format!("root record {} is damaged: {detail}", self.name)
            }
            RootDamage::Unauthenticatable(detail) => {
                format!("root record {} does not authenticate: {detail}", self.name)
            }
        }
    }
}

impl RootDamage {
    /// What the download of a root record that failed with `error` means.
    fn of_download(error: RemoteError) -> Result<Self, RemoteError> {
        match error {
            RemoteError::Integrity(detail) => Ok(Self::Metadata(Some(detail))),
            error => Err(error),
        }
    }
}

/// Downloads the root record `file`, whose name holds `number` and `md5`, and
/// checks that this drive's key wrote it.
fn read_root(
    remote: &Remote<'_>,
    keys: &KeySource,
    file: &RemoteFile,
    number: u64,
    md5: [u8; 16],
) -> Result<Result<SaveId, RootDamage>, RemoteError> {
    let bytes = match remote.provider.download_bytes(file, ROOT_RECORD_LEN) {
        Ok(bytes) => bytes,
        Err(error) => return RootDamage::of_download(error).map(Err),
    };
    if md5_bytes(&bytes) != md5 {
        return Ok(Err(RootDamage::Metadata(Some(
            "downloaded bytes do not match root record name md5".to_string(),
        ))));
    }
    Ok(match decode_root(keys, &bytes) {
        None => Err(RootDamage::Unauthenticatable(
            "it was not written with this drive's key".to_string(),
        )),
        Some(save) if save.number != number => Err(RootDamage::Unauthenticatable(format!(
            "it names save {save} instead of the number in its file name"
        ))),
        Some(save) => Ok(save),
    })
}

/// [`read_root`] for a caller that treats every damage as an error.
pub(super) fn audit_root(
    remote: &Remote<'_>,
    keys: &KeySource,
    file: &RemoteFile,
    number: u64,
    md5: [u8; 16],
) -> Result<SaveId, RemoteError> {
    read_root(remote, keys, file, number, md5)?.map_err(|reason| {
        let name = file.name.clone();
        RemoteError::Integrity(DamagedRoot { name, reason }.problem())
    })
}

/// Result of inspecting the remote `roots/` folder.
#[derive(Debug)]
struct RemoteRoots {
    /// The newest authenticated root record, if any.
    head: Option<RemoteHead>,
    /// Root records ignored because their metadata contradicted their name or
    /// because their bytes did not authenticate under the store key.
    damaged: Vec<DamagedRoot>,
}

/// Finds the highest-numbered root records in the `roots/` listing `files`
/// that authenticate under `key`. `known` record ids missing from a lagging
/// listing are read by id, so this replica never mistakes its own last record
/// for an absent or rival one. Records whose metadata contradicts their name
/// or whose bytes fail authentication are excluded and returned in `damaged`
/// so one stray or corrupt record cannot block replication. When no record
/// authenticates at all and `on_none_authenticated` is set (bootstrap, where
/// the passphrase has not been verified locally), that classifier turns the
/// failure into an error instead of treating the remote as empty.
fn remote_head(
    remote: &Remote<'_>,
    layout: &Layout,
    mut files: Vec<RemoteFile>,
    key: &StoreKey,
    known: &[KnownRecord],
    on_none_authenticated: Option<fn(String) -> RemoteError>,
) -> Result<RemoteRoots, RemoteError> {
    add_unlisted_roots(remote, layout, &mut files, known)?;
    files.sort_by(|left, right| (&left.name, &left.id).cmp(&(&right.name, &right.id)));
    let list_md5 = remote.provider.capabilities().list_md5;
    let keys = KeySource::new(key);
    let mut damaged = Vec::new();
    let mut groups: BTreeMap<u64, Vec<(RemoteFile, [u8; 16])>> = BTreeMap::new();
    for file in files {
        if file.is_folder() {
            continue;
        }
        let Some((number, md5)) = parse_root_record_name(&file.name) else {
            continue;
        };
        let md5_ok = file.md5() == Some(md5) || (!list_md5 && file.md5().is_none());
        if !md5_ok || file.size() != Some(ROOT_RECORD_LEN) {
            let record = DamagedRoot {
                name: file.name,
                reason: RootDamage::Metadata(None),
            };
            remote.note(&record.warning());
            damaged.push(record);
            continue;
        }
        groups.entry(number).or_default().push((file, md5));
    }

    let mut head: Option<RemoteHead> = None;
    let mut unauthenticated = Vec::new();
    for (number, group) in groups.into_iter().rev() {
        let mut saves = HashSet::new();
        for (file, md5) in group {
            let authenticated = known
                .iter()
                .find(|record| record.id == file.id)
                .and_then(|record| record.authenticated)
                .filter(|known| known.save.number == number && file.md5() == Some(known.md5));
            let checked = match authenticated {
                Some(known) => Ok(known.save),
                None => read_root(remote, &keys, &file, number, md5)?,
            };
            let save = match checked {
                Ok(save) => save,
                Err(reason @ RootDamage::Metadata(_)) => {
                    let record = DamagedRoot {
                        name: file.name,
                        reason,
                    };
                    remote.note(&record.warning());
                    damaged.push(record);
                    continue;
                }
                Err(reason) => {
                    unauthenticated.push(DamagedRoot {
                        name: file.name,
                        reason,
                    });
                    continue;
                }
            };
            saves.insert(save);
            if head.is_none() {
                head = Some(RemoteHead {
                    save,
                    record: file,
                    rivals: 0,
                });
            }
        }
        if let Some(found) = &mut head {
            found.rivals = saves.len() - 1;
            break;
        }
    }

    if head.is_none()
        && let Some(classify) = on_none_authenticated
        && let Some(first) = unauthenticated.first()
    {
        return Err(classify(first.problem()));
    }

    for record in unauthenticated {
        remote.note(&record.warning());
        damaged.push(record);
    }

    Ok(RemoteRoots { head, damaged })
}

fn refuse_forks(head: &RemoteHead) -> Result<(), RemoteError> {
    if head.rivals == 0 {
        return Ok(());
    }
    Err(RemoteError::Diverged(format!(
        "the remote holds {} different saves numbered {}; every record is preserved, \
         but push and pull refuse until one replica's history is chosen",
        head.rivals + 1,
        head.save.number
    )))
}

#[derive(Debug)]
pub(crate) struct RemotePack {
    pub(crate) file: RemoteFile,
    pub(crate) epoch: u64,
    pub(crate) entries: Vec<PackEntry>,
}

/// Every save held by an intact remote pack.
#[derive(Debug, Default)]
pub(crate) struct RemoteIndex {
    pub(crate) packs: Vec<RemotePack>,
    /// Pack and entry positions of each save; duplicates are alternates.
    pub(crate) locations: HashMap<SaveId, Vec<(usize, usize)>>,
    /// Packs whose metadata contradicts their name or whose header is bad.
    pub(crate) damaged: Vec<String>,
    /// Full remote file metadata for damaged packs (for GC `--include-damaged-packs`).
    pub(crate) damaged_files: Vec<RemoteFile>,
    pub(crate) names: HashSet<String>,
    pub(crate) bytes: u64,
}

impl RemoteIndex {
    pub(crate) fn contains(&self, save: &SaveId) -> bool {
        self.locations.contains_key(save)
    }

    /// Whether a pack with this save was made in `epoch` or later.
    fn contains_since(&self, epoch: u64, save: &SaveId) -> bool {
        self.locations.get(save).is_some_and(|places| {
            places
                .iter()
                .any(|(pack, _)| self.packs[*pack].epoch >= epoch)
        })
    }
}

/// Reads the header of every pack in the `packs/` listing `listing`, from
/// the content-keyed cache unless `fresh`. Damaged packs are skipped, so a
/// push uploads their saves again.
fn remote_index(
    remote: &Remote<'_>,
    listing: Vec<RemoteFile>,
    state: &RemoteState,
    fresh: bool,
) -> Result<RemoteIndex, RemoteError> {
    remote_index_with_cache(
        remote,
        listing,
        |name| state.cached_header(name),
        |name, header| state.store_header(name, header),
        fresh,
    )
}

pub(crate) fn remote_index_with_cache<Get, Put>(
    remote: &Remote<'_>,
    listing: Vec<RemoteFile>,
    get_header: Get,
    put_header: Put,
    fresh: bool,
) -> Result<RemoteIndex, RemoteError>
where
    Get: Fn(&str) -> Result<Option<Vec<u8>>, RemoteError> + Sync,
    Put: Fn(&str, &[u8]) -> Result<(), RemoteError> + Sync,
{
    let list_md5 = remote.provider.capabilities().list_md5;
    let mut index = RemoteIndex::default();
    let mut files = Vec::new();
    for file in listing {
        let Some((md5, size)) = parse_pack_name(&file.name) else {
            continue;
        };
        let md5_ok = file.md5() == Some(md5) || (!list_md5 && file.md5().is_none());
        if file.is_folder() || !md5_ok || file.size() != Some(size) {
            remote.note(&format!(
                "warning: pack {} does not match its name; ignoring it",
                file.name
            ));
            index.damaged.push(file.name.clone());
            index.damaged_files.push(file);
            continue;
        }
        files.push((file, size));
    }
    files.sort_by(|(left, _), (right, _)| (&left.name, &left.id).cmp(&(&right.name, &right.id)));
    let headers = parallel_map(&files, DOWNLOAD_PARALLELISM, &|(file, size)| {
        pack_header_with_cache(
            remote.provider,
            &get_header,
            &put_header,
            file,
            *size,
            fresh,
        )
    });
    first_fatal(&headers)?;
    for ((file, size), result) in files.into_iter().zip(headers) {
        let PackHeader { epoch, entries } = match result {
            Some(Ok(header)) => header,
            Some(Err(error)) => {
                remote.note(&format!("warning: {error}"));
                index.damaged.push(file.name.clone());
                index.damaged_files.push(file);
                continue;
            }
            None => continue,
        };
        let pack = index.packs.len();
        for (slot, entry) in entries.iter().enumerate() {
            index
                .locations
                .entry(entry.save)
                .or_default()
                .push((pack, slot));
        }
        index.names.insert(file.name.clone());
        index.bytes += size;
        index.packs.push(RemotePack {
            file,
            epoch,
            entries,
        });
    }
    Ok(index)
}

pub(super) fn pack_header_with_cache<Get, Put>(
    provider: &dyn RemoteProvider,
    get_header: &Get,
    put_header: &Put,
    file: &RemoteFile,
    size: u64,
    fresh: bool,
) -> Result<PackHeader, RemoteError>
where
    Get: Fn(&str) -> Result<Option<Vec<u8>>, RemoteError> + Sync,
    Put: Fn(&str, &[u8]) -> Result<(), RemoteError> + Sync,
{
    if !fresh
        && let Some(cached) = get_header(&file.name)?
        && let Ok(parsed) = parse_pack_header(&cached, size)
    {
        return Ok(parsed);
    }
    let damaged = |error: String| RemoteError::Integrity(format!("pack {}: {error}", file.name));
    let mut header = provider.download_range(&file.id, 0, size.min(HEADER_PROBE))?;
    let header_len = pack_header_len(parse_pack_prefix(&header).map_err(damaged)?);
    if header_len > size {
        return Err(damaged("header is longer than the pack".to_string()));
    }
    let probed = header.len() as u64;
    if probed < header_len {
        header.extend(provider.download_range(&file.id, probed, header_len - probed)?);
    }
    header.truncate(header_len as usize);
    let parsed = parse_pack_header(&header, size).map_err(damaged)?;
    put_header(&file.name, &header)?;
    Ok(parsed)
}

/// Runs `work` for each item on up to `threads` threads, this one included.
/// Integrity failures
/// are per item; any other failure stops items not yet started (`None`).
pub(crate) fn parallel_map<T: Sync, R: Send>(
    items: &[T],
    threads: usize,
    work: &(dyn Fn(&T) -> Result<R, RemoteError> + Sync),
) -> Vec<Option<Result<R, RemoteError>>> {
    let next = AtomicUsize::new(0);
    let stop = AtomicBool::new(false);
    let results: Vec<Mutex<Option<Result<R, RemoteError>>>> =
        items.iter().map(|_| Mutex::new(None)).collect();
    let run = || {
        while !stop.load(Ordering::SeqCst) {
            let position = next.fetch_add(1, Ordering::SeqCst);
            let Some(item) = items.get(position) else {
                break;
            };
            let result = work(item);
            if matches!(&result, Err(error) if !matches!(error, RemoteError::Integrity(_))) {
                stop.store(true, Ordering::SeqCst);
            }
            *lock(&results[position]) = Some(result);
        }
    };
    std::thread::scope(|scope| {
        for _ in 1..threads.min(items.len()) {
            scope.spawn(run);
        }
        run();
    });
    results
        .into_iter()
        .map(|cell| {
            cell.into_inner()
                .unwrap_or_else(|poison| poison.into_inner())
        })
        .collect()
}

/// The first failure other than a per-item integrity failure.
pub(crate) fn first_fatal<R>(
    results: &[Option<Result<R, RemoteError>>],
) -> Result<(), RemoteError> {
    for result in results.iter().flatten() {
        if let Err(error) = result
            && !matches!(error, RemoteError::Integrity(_))
        {
            return Err(clone_error(error));
        }
    }
    Ok(())
}

fn clone_error(error: &RemoteError) -> RemoteError {
    match error {
        RemoteError::Auth(message) => RemoteError::Auth(message.clone()),
        RemoteError::Quota(message) => RemoteError::Quota(message.clone()),
        RemoteError::NotFound(message) => RemoteError::NotFound(message.clone()),
        RemoteError::NoStore(message) => RemoteError::NoStore(message.clone()),
        RemoteError::Conflict(message) => RemoteError::Conflict(message.clone()),
        RemoteError::Integrity(message) => RemoteError::Integrity(message.clone()),
        RemoteError::Diverged(message) => RemoteError::Diverged(message.clone()),
        RemoteError::Network(message) => RemoteError::Network(message.clone()),
        RemoteError::Protocol(message) => RemoteError::Protocol(message.clone()),
        RemoteError::Denied(message) => RemoteError::Denied(message.clone()),
        RemoteError::Format(message) => RemoteError::Format(message.clone()),
        RemoteError::PostQuantum(message) => RemoteError::PostQuantum(message.clone()),
        RemoteError::Local(message) => RemoteError::Local(message.clone()),
    }
}

pub(super) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poison| poison.into_inner())
}

/// Records the head the remote holds. A push fence stays: only a push can
/// tell whether a remote GC overtook the root it names.
fn record_synced(
    state: &mut RemoteState,
    display: &str,
    save: &SaveId,
    record: &RemoteFile,
) -> Result<(), RemoteError> {
    set_synced(state, display, save, record);
    state.record.pending_root = None;
    state.save()
}

fn set_synced(state: &mut RemoteState, display: &str, save: &SaveId, record: &RemoteFile) {
    let unix_seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0);
    state.record.synced = Some(SyncedHead {
        save: save.file_name(),
        record: record.id.clone(),
        record_md5: record.md5().map(|md5| hex(&md5)),
        encrypted_dir: display.to_string(),
        unix_seconds,
    });
}

/// The number of the newest local save when the remote last held exactly it,
/// so there is nothing to upload; answers without the network. An open push fence
/// means a root is unconfirmed, and only a push can tell.
pub(crate) fn synced_head(
    local: &LocalStore<'_>,
    state: &RemoteState,
) -> Result<Option<u64>, RemoteError> {
    if state.load_push_fence()?.is_some() {
        return Ok(None);
    }
    let newest = local.newest()?;
    let synced = state.record.synced.as_ref();
    Ok(synced
        .filter(|synced| synced.save == newest.file_name())
        .map(|_| newest.number))
}

/// Outcome of one push.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct PushReport {
    /// The local save that is now published.
    pub(crate) number: u64,
    /// The published save before the push.
    pub(crate) previous: Option<u64>,
    /// How many save files the remote lacked.
    pub(crate) saves: usize,
    pub(crate) packs: usize,
    pub(crate) bytes: u64,
    pub(crate) up_to_date: bool,
    pub(crate) key: KeyStatus,
}

/// A sealed pack on its way to the remote.
struct Job {
    name: String,
    path: PathBuf,
    header: Vec<u8>,
    checkpoint: UploadCheckpoint,
    size: u64,
}

/// A pack left in `outgoing/` by an interrupted push.
struct Queued {
    name: String,
    path: PathBuf,
    header: Vec<u8>,
    entries: Vec<PackEntry>,
    checkpoint: Option<UploadCheckpoint>,
    size: u64,
}

/// Telemetry names of one transfer direction; they never carry a name, id or
/// path.
struct Transfer {
    op: &'static str,
    duration: &'static str,
    failed: &'static str,
    bytes: &'static str,
    saves: &'static str,
}

const PUSH: Transfer = Transfer {
    op: "push",
    duration: "remote.push",
    failed: "remote.push.failed",
    bytes: "remote.push.bytes",
    saves: "remote.push.saves",
};

const PULL: Transfer = Transfer {
    op: "pull",
    duration: "remote.pull",
    failed: "remote.pull.failed",
    bytes: "remote.pull.bytes",
    saves: "remote.pull.saves",
};

const BOOTSTRAP: Transfer = Transfer {
    op: "bootstrap",
    duration: "remote.bootstrap",
    failed: "remote.bootstrap.failed",
    bytes: "remote.bootstrap.bytes",
    saves: "remote.bootstrap.saves",
};

fn pulled(result: &Result<PullReport, RemoteError>) -> Result<(u64, u64), &RemoteError> {
    result.as_ref().map(|report| (report.bytes, report.saves))
}

/// Records one transfer: its duration, and what it moved or why it failed.
fn record_transfer(transfer: &Transfer, started: Instant, moved: Result<(u64, u64), &RemoteError>) {
    telemetry::duration(transfer.duration, started.elapsed());
    match moved {
        Ok((bytes, saves)) => {
            telemetry::counter(transfer.bytes, bytes);
            telemetry::counter(transfer.saves, saves);
        }
        Err(error) => {
            telemetry::counter(transfer.failed, 1);
            telemetry::event(
                Level::Standard,
                "remote.sync_failed",
                &[
                    ("op", Field::Tag(transfer.op)),
                    ("error", Field::Tag(error_kind(error))),
                ],
            );
        }
    }
}

fn error_kind(error: &RemoteError) -> &'static str {
    match error {
        RemoteError::Auth(_) => "auth",
        RemoteError::Quota(_) => "quota",
        RemoteError::NotFound(_) => "not_found",
        RemoteError::NoStore(_) => "no_store",
        RemoteError::Conflict(_) => "conflict",
        RemoteError::Integrity(_) => "integrity",
        RemoteError::Diverged(_) => "diverged",
        RemoteError::Network(_) => "network",
        RemoteError::Protocol(_) => "protocol",
        RemoteError::Denied(_) => "denied",
        RemoteError::Format(_) => "format",
        RemoteError::PostQuantum(_) => "post_quantum",
        RemoteError::Local(_) => "local",
    }
}

/// Publishes the newest local save: uploads every save file it needs and the
/// remote lacks, then creates its root record. The local save must be made from
/// the one that the remote holds.
pub(crate) fn push(
    remote: &Remote<'_>,
    local: &LocalStore<'_>,
    state: &mut RemoteState,
) -> Result<PushReport, RemoteError> {
    let started = Instant::now();
    let result = push_unrecorded(remote, local, state);
    let moved = result
        .as_ref()
        .map(|report| (report.bytes, report.saves as u64));
    record_transfer(&PUSH, started, moved);
    if let Ok(report) = &result {
        telemetry::counter("remote.push.packs", report.packs as u64);
    }
    result
}

/// Parallel refresh of `roots/`, `remote.folder_id`, and all known `epochs`
/// folders (plus any newly discovered `epochs` folders in `folder_id`).
fn list_roots_and_epochs(
    remote: &Remote<'_>,
    layout: &Layout,
    known_epoch_folders: &[RemoteFile],
    store_key: &StoreKey,
    epoch_cache: &mut EpochSessionCache,
) -> Result<(Vec<RemoteFile>, RemoteEpochs), RemoteError> {
    let (roots, folder_listing, known_listings) = std::thread::scope(|scope| {
        let roots_h = scope.spawn(|| remote.provider.list(&layout.roots));
        let folder_h = scope.spawn(|| remote.provider.list(remote.folder_id));
        let epochs_h = scope.spawn(|| {
            if known_epoch_folders.is_empty() {
                Ok(Vec::new())
            } else {
                gc::parallel_list_folders(remote.provider, known_epoch_folders)
            }
        });
        (join(roots_h), join(folder_h), join(epochs_h))
    });
    let roots = roots?;
    let folder_listing = folder_listing?;
    let mut all_listings = known_listings?;
    let mut all_folders = known_epoch_folders.to_vec();

    let discovered = gc::epochs_folders(&folder_listing);
    let extra: Vec<RemoteFile> = discovered
        .into_iter()
        .filter(|folder| !all_folders.iter().any(|known| known.id == folder.id))
        .collect();
    if !extra.is_empty() {
        let extra_listings = gc::parallel_list_folders(remote.provider, &extra)?;
        all_folders.extend(extra);
        all_folders.sort_by(|left, right| left.id.cmp(&right.id));
        all_listings.extend(extra_listings);
    }
    let epochs = if all_folders.is_empty() {
        RemoteEpochs::default()
    } else {
        gc::parse_remote_epochs(remote, all_folders, all_listings, store_key, epoch_cache)?
    };
    Ok((roots, epochs))
}

fn require_intact_epochs(epochs: &RemoteEpochs) -> Result<(), RemoteError> {
    if let Some(damaged) = epochs.damaged.first() {
        return Err(RemoteError::Integrity(format!(
            "remote GC epoch record {} is damaged: {}; refusing push",
            damaged.name, damaged.reason
        )));
    }
    Ok(())
}

fn push_unrecorded(
    remote: &Remote<'_>,
    local: &LocalStore<'_>,
    state: &mut RemoteState,
) -> Result<PushReport, RemoteError> {
    let head = local.state()?;
    let save = head.saved.save;
    let mut history = head.saved.history(local.store.saves());
    let (
        Snapshot {
            layout,
            folder_listing,
            roots,
            packs,
        },
        key,
    ) = push_snapshot(remote, local, state)?;
    let mut epoch_cache = EpochSessionCache::new();
    let epochs = gc::read_remote_epochs(remote, &folder_listing, local.key, &mut epoch_cache)?;
    require_intact_epochs(&epochs)?;
    let planned_epoch = epochs.current;

    let known = known_records(remote, &layout, &state.record)?;
    let before = remote_head(remote, &layout, roots.clone(), local.key, &known, None)?.head;
    let earlier_fence = state.load_push_fence()?;
    // A remote GC that ran before the earlier push confirmed its root may have
    // deleted packs which that push relied on.
    let overtaken = earlier_fence
        .as_ref()
        .filter(|fence| fence.planned_epoch < planned_epoch);
    // The record of the root that an earlier push published but did not
    // confirm. Only its saves are repaired.
    let mut unconfirmed: Option<RemoteFile> = None;
    if let Some(found) = &before {
        refuse_forks(found)?;
        refuse_unresolved_fork(remote, &roots, local, state, &head.saved, &known)?;
        if found.save == save {
            if overtaken.is_none() {
                for queued in state.outgoing_packs()? {
                    state.finish_outgoing(&queued.name)?;
                }
                record_synced(state, local.display, &save, &found.record)?;
                state.clear_push_fence()?;
                return Ok(PushReport {
                    number: save.number,
                    previous: Some(save.number),
                    up_to_date: true,
                    key,
                    ..PushReport::default()
                });
            }
            remote.note("repairing an unconfirmed root published across a remote GC epoch bump");
            unconfirmed = Some(found.record.clone());
        } else if found.save.number >= save.number {
            return Err(remote_not_behind(&found.save, &save));
        } else if !history.includes(&found.save)? {
            return Err(diverged(&found.save, &save));
        }
    }
    let before_number = before.as_ref().map_or(0, |found| found.save.number);

    let index = remote_index(remote, packs_listing(remote, &layout, packs)?, state, false)?;
    let queued = queued_packs(remote, state, planned_epoch)?;
    let pending: HashSet<SaveId> = queued
        .iter()
        .flat_map(|pack| pack.entries.iter().map(|entry| entry.save))
        .collect();
    // A remote GC may still be deleting packs made before its epoch. It keeps
    // what the save that was published then needs, but not what an interrupted
    // push uploaded since.
    let kept = overtaken.map_or(before_number, |fence| fence.previous.min(before_number));
    let mut needed = head.usage.saves();
    needed.retain(|save| {
        let since = if save.number <= kept {
            0
        } else {
            planned_epoch
        };
        !index.contains_since(since, save) && !pending.contains(save)
    });
    if !index.damaged.is_empty() && needed.iter().any(|save| save.number <= before_number) {
        remote.note("re-uploading the saves of damaged remote packs");
    }

    let plans = plan_packs(local, &needed)?;
    let root = encode_root(&KeySource::new(local.key), &save);
    let record_name = root_record_name(save.number, &md5_bytes(&root));
    let record_id_needed = unconfirmed.is_none()
        && state
            .record
            .pending_root
            .as_ref()
            .is_none_or(|pending| pending.name != record_name);
    let fresh_ids = plans.len()
        + queued
            .iter()
            .filter(|pack| pack.checkpoint.is_none())
            .count()
        + usize::from(record_id_needed);
    let mut ids = generate_ids(remote.provider, fresh_ids)?;
    let record_id = if record_id_needed { ids.pop() } else { None };
    let mut ids = ids.into_iter();
    let mut resumed = Vec::with_capacity(queued.len());
    for pack in queued {
        let checkpoint = match pack.checkpoint {
            Some(checkpoint) => checkpoint,
            None => {
                let checkpoint = UploadCheckpoint {
                    file_id: next_id(&mut ids)?,
                    session_uri: None,
                };
                state.save_checkpoint(&pack.name, &checkpoint)?;
                checkpoint
            }
        };
        resumed.push(Job {
            name: pack.name,
            path: pack.path,
            header: pack.header,
            checkpoint,
            size: pack.size,
        });
    }
    let saves = needed.len() + pending.len();
    if saves > 0 {
        remote.note(&format!(
            "uploading {saves} save(s) in {} pack(s)",
            plans.len() + resumed.len()
        ));
    }
    let (packs, bytes) = upload_packs(
        remote,
        &layout,
        state,
        &index,
        local,
        resumed,
        &plans,
        planned_epoch,
        ids,
    )?;

    let mut known = known_records(remote, &layout, &state.record)?;
    known.extend(before.as_ref().map(KnownRecord::of));
    #[cfg(test)]
    fire_before_pre_publish_hook();
    let (pre_roots, pre_epochs) = list_roots_and_epochs(
        remote,
        &layout,
        &epochs.folders,
        local.key,
        &mut epoch_cache,
    )?;
    require_intact_epochs(&pre_epochs)?;
    if pre_epochs.current != planned_epoch {
        return Err(RemoteError::Conflict(format!(
            "remote GC advanced the epoch from {planned_epoch} to {} during this push; retry push",
            pre_epochs.current
        )));
    }
    let current = remote_head(remote, &layout, pre_roots.clone(), local.key, &known, None)?.head;
    if let Some(found) = &current {
        refuse_forks(found)?;
    }
    let current = current.map(|found| found.save);
    if current != before.as_ref().map(|found| found.save) && current != Some(save) {
        return Err(RemoteError::Conflict(
            "another replica published a root during this push; pull, then push again".to_string(),
        ));
    }
    check_intermediate_roots(
        remote,
        &pre_roots,
        local.key,
        before_number,
        &save,
        &mut history,
        &known,
    )?;
    // Publishing replaces `pending_root`, which may be the only local record
    // of `before`. A remote GC must still find it if this push then fails.
    if let Some(found) = &before
        && state
            .record
            .synced
            .as_ref()
            .and_then(|synced| SaveId::parse(&synced.save))
            .is_none_or(|synced| synced.number < found.save.number)
    {
        set_synced(state, local.display, &found.save, &found.record);
        state.save()?;
    }
    let (record, on_epoch_change) = match unconfirmed {
        Some(existing) => (existing, OnEpochChange::KeepRoot),
        None => (
            publish_root(
                remote,
                &layout,
                state,
                record_name,
                &root,
                record_id,
                planned_epoch,
                earlier_fence
                    .as_ref()
                    .map_or(before_number, |fence| fence.previous.min(before_number)),
            )?,
            OnEpochChange::Retract {
                keep_fence: earlier_fence.is_some(),
            },
        ),
    };
    #[cfg(test)]
    fire_after_publish_before_confirm_hook();
    confirm_root(
        remote,
        &layout,
        state,
        local.key,
        before_number,
        &save,
        &mut history,
        &known,
        &record,
        planned_epoch,
        on_epoch_change,
        &pre_epochs.folders,
        &mut epoch_cache,
    )?;
    record_synced(state, local.display, &save, &record)?;
    state.clear_push_fence()?;
    Ok(PushReport {
        number: save.number,
        previous: before.map(|found| found.save.number),
        saves,
        packs,
        bytes,
        up_to_date: false,
        key,
    })
}

fn next_id(ids: &mut impl Iterator<Item = String>) -> Result<String, RemoteError> {
    ids.next().ok_or_else(|| {
        RemoteError::Protocol("remote provider generated too few file ids".to_string())
    })
}

fn remote_not_behind(remote: &SaveId, local: &SaveId) -> RemoteError {
    if remote.number == local.number {
        return diverged(remote, local);
    }
    RemoteError::Conflict(format!(
        "the remote holds save {}, newer than local save {}; run `zdrive remote pull` first",
        remote.number, local.number
    ))
}

fn diverged(remote: &SaveId, local: &SaveId) -> RemoteError {
    RemoteError::Diverged(format!(
        "remote save {} and local save {} are on different histories; \
         both are preserved and neither is overwritten",
        remote.number, local.number
    ))
}

/// Packs left in `outgoing/` whose content still matches their name. Those made
/// before `epoch` are dropped: a cleanup may be deleting what was uploaded.
fn queued_packs(
    remote: &Remote<'_>,
    state: &RemoteState,
    epoch: u64,
) -> Result<Vec<Queued>, RemoteError> {
    let mut queued = Vec::new();
    for pack in state.outgoing_packs()? {
        let Some((md5, size)) = parse_pack_name(&pack.name) else {
            continue;
        };
        let intact = md5_file(&pack.path)? == (md5, size);
        match intact.then(|| read_local_header(&pack.path, size)) {
            Some(Ok((_, parsed))) if parsed.epoch < epoch => state.finish_outgoing(&pack.name)?,
            Some(Ok((header, PackHeader { entries, .. }))) => queued.push(Queued {
                name: pack.name,
                path: pack.path,
                header,
                entries,
                checkpoint: pack.checkpoint,
                size,
            }),
            _ => {
                remote.note(&format!(
                    "warning: discarding damaged queued pack {}",
                    pack.name
                ));
                state.finish_outgoing(&pack.name)?;
            }
        }
    }
    Ok(queued)
}

fn read_local_header(path: &Path, size: u64) -> Result<(Vec<u8>, PackHeader), RemoteError> {
    let mut file = File::open(path)?;
    let mut header = vec![0u8; PACK_PREFIX_LEN as usize];
    file.read_exact(&mut header)?;
    let header_len = pack_header_len(parse_pack_prefix(&header).map_err(RemoteError::Local)?);
    if header_len > size {
        return Err(RemoteError::Local(
            "queued pack header is too long".to_string(),
        ));
    }
    header.resize(header_len as usize, 0);
    file.read_exact(&mut header[PACK_PREFIX_LEN as usize..])?;
    let parsed = parse_pack_header(&header, size).map_err(RemoteError::Local)?;
    Ok((header, parsed))
}

fn plan_packs(
    local: &LocalStore<'_>,
    needed: &[SaveId],
) -> Result<Vec<Vec<(SaveId, u64)>>, RemoteError> {
    let mut sized = Vec::with_capacity(needed.len());
    for save in needed {
        sized.push((*save, local.store.saves().file_len(save)?));
    }
    Ok(split_into_packs(&sized))
}

/// Groups save files into packs of about `TARGET_PACK_BYTES`, in the given
/// order. A larger save file gets a pack of its own.
pub(super) fn split_into_packs(saves: &[(SaveId, u64)]) -> Vec<Vec<(SaveId, u64)>> {
    let mut packs = Vec::new();
    let mut current = Vec::new();
    let mut bytes = 0u64;
    for (save, len) in saves {
        if !current.is_empty()
            && (bytes + len > TARGET_PACK_BYTES || current.len() >= MAX_PACK_SAVES as usize)
        {
            packs.push(std::mem::take(&mut current));
            bytes = 0;
        }
        current.push((*save, *len));
        bytes += len;
    }
    if !current.is_empty() {
        packs.push(current);
    }
    packs
}

/// Seals packs on this thread while workers upload earlier ones. On the
/// first failure no new pack is sealed or started; sealed packs stay queued
/// with their checkpoints for the next push.
#[allow(clippy::too_many_arguments)]
fn upload_packs(
    remote: &Remote<'_>,
    layout: &Layout,
    state: &RemoteState,
    index: &RemoteIndex,
    local: &LocalStore<'_>,
    resumed: Vec<Job>,
    plans: &[Vec<(SaveId, u64)>],
    epoch: u64,
    mut ids: impl Iterator<Item = String>,
) -> Result<(usize, u64), RemoteError> {
    let failed = AtomicBool::new(false);
    let first_error: Mutex<Option<RemoteError>> = Mutex::new(None);
    let totals = Mutex::new((0usize, 0u64));
    let fail = |error: RemoteError| {
        failed.store(true, Ordering::SeqCst);
        lock(&first_error).get_or_insert(error);
    };
    let (sender, receiver) = mpsc::sync_channel::<Job>(PIPELINE_DEPTH);
    let receiver = Mutex::new(receiver);
    std::thread::scope(|scope| {
        for _ in 0..UPLOAD_PARALLELISM {
            scope.spawn(|| {
                loop {
                    let next = lock(&receiver).recv();
                    let Ok(job) = next else {
                        break;
                    };
                    if failed.load(Ordering::SeqCst) {
                        continue;
                    }
                    match upload_pack(remote, layout, state, index, job) {
                        Ok(Some(size)) => {
                            let mut totals = lock(&totals);
                            totals.0 += 1;
                            totals.1 += size;
                        }
                        Ok(None) => {}
                        Err(error) => fail(error),
                    }
                }
            });
        }
        let sender = sender;
        for job in resumed {
            if failed.load(Ordering::SeqCst) || sender.send(job).is_err() {
                return;
            }
        }
        for (sequence, plan) in plans.iter().enumerate() {
            if failed.load(Ordering::SeqCst) {
                return;
            }
            let job = next_id(&mut ids)
                .and_then(|id| queue_pack(local, state, epoch, plan, sequence, id));
            match job {
                Ok(job) => {
                    if sender.send(job).is_err() {
                        return;
                    }
                }
                Err(error) => {
                    fail(error);
                    return;
                }
            }
        }
    });
    if let Some(error) = first_error
        .into_inner()
        .unwrap_or_else(|poison| poison.into_inner())
    {
        return Err(error);
    }
    Ok(totals
        .into_inner()
        .unwrap_or_else(|poison| poison.into_inner()))
}

/// Uploads one pack unless an intact remote copy exists, then retires it
/// from the queue. Returns the uploaded size.
fn upload_pack(
    remote: &Remote<'_>,
    layout: &Layout,
    state: &RemoteState,
    index: &RemoteIndex,
    job: Job,
) -> Result<Option<u64>, RemoteError> {
    let mut uploaded = None;
    if !index.names.contains(&job.name) {
        let mut checkpoint = job.checkpoint;
        let mut persist =
            |checkpoint: &UploadCheckpoint| state.save_checkpoint(&job.name, checkpoint);
        let file = remote.provider.upload_file(
            &layout.packs,
            &job.name,
            &job.path,
            &mut checkpoint,
            &mut persist,
        )?;
        let expected = parse_pack_name(&job.name);
        let list_md5 = remote.provider.capabilities().list_md5;
        let matches = expected.is_some_and(|(md5, size)| {
            file.size() == Some(size)
                && (file.md5() == Some(md5) || (!list_md5 && file.md5().is_none()))
        });
        if !matches {
            state.finish_outgoing(&job.name)?;
            return Err(RemoteError::Integrity(format!(
                "queued pack {} changed on local disk; it is discarded and resealed by the next push",
                job.name
            )));
        }
        uploaded = Some(job.size);
    }
    state.store_header(&job.name, &job.header)?;
    state.finish_outgoing(&job.name)?;
    Ok(uploaded)
}

/// Seals one pack of local saves and records its upload.
fn queue_pack(
    local: &LocalStore<'_>,
    state: &RemoteState,
    epoch: u64,
    plan: &[(SaveId, u64)],
    sequence: usize,
    file_id: String,
) -> Result<Job, RemoteError> {
    let copy: &mut CopySave<'_> =
        &mut |save, _, write| Ok(local.store.saves().copy(save, write)?);
    let pack = seal_pack(&state.outgoing_dir(), epoch, plan, sequence, copy)?;
    let checkpoint = UploadCheckpoint {
        file_id,
        session_uri: None,
    };
    state.save_checkpoint(&pack.name, &checkpoint)?;
    Ok(Job {
        name: pack.name,
        path: pack.path,
        header: pack.header,
        checkpoint,
        size: pack.size,
    })
}

/// A complete pack on the local disk.
pub(super) struct SealedPack {
    pub(super) name: String,
    pub(super) path: PathBuf,
    header: Vec<u8>,
    pub(super) size: u64,
    pub(super) md5: [u8; 16],
}

/// Passes on the bytes of a save file of the given length.
pub(super) type CopySave<'c> = dyn FnMut(&SaveId, u64, &mut dyn FnMut(&[u8]) -> std::io::Result<()>) -> Result<(), RemoteError>
    + 'c;

/// Writes one pack into `dir`, durably, named by its content.
pub(super) fn seal_pack(
    dir: &Path,
    epoch: u64,
    plan: &[(SaveId, u64)],
    sequence: usize,
    copy: &mut CopySave<'_>,
) -> Result<SealedPack, RemoteError> {
    let header = encode_pack_header(epoch, plan).map_err(RemoteError::Local)?;
    let temporary = dir.join(format!(".pack.{}.{sequence}.tmp", std::process::id()));
    let result = (|| -> Result<SealedPack, RemoteError> {
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)?;
        let mut writer = BufWriter::with_capacity(1 << 20, file);
        let mut hasher = md5::Md5::new();
        writer.write_all(&header)?;
        hasher.update(&header);
        let mut size = header.len() as u64;
        for (save, len) in plan {
            let mut copied = 0;
            copy(save, *len, &mut |bytes| {
                writer.write_all(bytes)?;
                hasher.update(bytes);
                copied += bytes.len() as u64;
                Ok(())
            })?;
            if copied != *len {
                return Err(RemoteError::Local(format!(
                    "save {save} changed size while packing"
                )));
            }
            size += len;
        }
        writer
            .into_inner()
            .map_err(|error| error.into_error())?
            .sync_all()?;
        let md5: [u8; 16] = hasher.finalize().into();
        let name = pack_name(&md5, size);
        let path = dir.join(&name);
        std::fs::rename(&temporary, &path)?;
        File::open(dir)?.sync_all()?;
        Ok(SealedPack {
            name,
            path,
            header,
            size,
            md5,
        })
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}

/// Creates the root record under an id saved beforehand, so an ambiguous
/// failure is retried as the same file rather than a duplicate. `fresh` is
/// a generated id to use when no matching record is pending. Leaves both
/// `pending_root` and `push-fence.json` persisted until the push is confirmed
/// and recorded.
#[allow(clippy::too_many_arguments)]
fn publish_root(
    remote: &Remote<'_>,
    layout: &Layout,
    state: &mut RemoteState,
    name: String,
    root: &[u8],
    fresh: Option<String>,
    planned_epoch: u64,
    previous: u64,
) -> Result<RemoteFile, RemoteError> {
    let file_id = match &state.record.pending_root {
        Some(pending) if pending.name == name => pending.file_id.clone(),
        _ => {
            let id = match fresh {
                Some(id) => id,
                None => next_id(&mut generate_ids(remote.provider, 1)?.into_iter())?,
            };
            state.record.pending_root = Some(PendingRoot {
                name: name.clone(),
                file_id: id.clone(),
            });
            state.save()?;
            id
        }
    };
    state.save_push_fence(&PendingPushFence::new(
        name.clone(),
        file_id.clone(),
        planned_epoch,
        previous,
    ))?;
    let record =
        remote
            .provider
            .upload_small(&layout.roots, &name, &file_id, root, &BTreeMap::new())?;
    if record.id != file_id {
        state.save_push_fence(&PendingPushFence::new(
            name,
            record.id.clone(),
            planned_epoch,
            previous,
        ))?;
    }
    Ok(record)
}

/// What `confirm_root` does with the root when a remote GC ran meanwhile.
#[derive(Clone, Copy)]
enum OnEpochChange {
    /// The root was there before this push, which only repairs its objects.
    KeepRoot,
    /// This push created the root. `keep_fence` when an earlier push left one:
    /// the root below may be incomplete too.
    Retract { keep_fence: bool },
}

fn concurrent_publication(number: u64) -> RemoteError {
    RemoteError::Diverged(format!(
        "another replica published save {number} concurrently; both histories are preserved, \
         but push and pull refuse until one is chosen"
    ))
}

/// Refuses a fork that an earlier push found below the root it had already
/// published. That root is the newest one, so nothing else shows the fork.
fn refuse_unresolved_fork(
    remote: &Remote<'_>,
    roots: &[RemoteFile],
    local: &LocalStore<'_>,
    state: &RemoteState,
    head: &Saved,
    known: &[KnownRecord],
) -> Result<(), RemoteError> {
    let Some(fence) = state.load_push_fence()? else {
        return Ok(());
    };
    check_intermediate_roots(
        remote,
        roots,
        local.key,
        fence.previous,
        &head.save,
        &mut head.history(local.store.saves()),
        known,
    )
}

/// Checks that every intact root record in `files` numbered from `before` up to
/// `head`, which this push publishes, names a save that `head` was made from.
/// Any other one means that another replica published concurrently.
fn check_intermediate_roots(
    remote: &Remote<'_>,
    files: &[RemoteFile],
    key: &StoreKey,
    before: u64,
    head: &SaveId,
    history: &mut HistoryReader<'_>,
    known: &[KnownRecord],
) -> Result<(), RemoteError> {
    let list_md5 = remote.provider.capabilities().list_md5;
    let keys = KeySource::new(key);
    let mut candidates: Vec<(u64, &RemoteFile, [u8; 16])> = Vec::new();
    for file in files {
        if file.is_folder() {
            continue;
        }
        let Some((number, md5)) = parse_root_record_name(&file.name) else {
            continue;
        };
        if number == 0 || number < before || number >= head.number {
            continue;
        }
        let md5_ok = file.md5() == Some(md5) || (!list_md5 && file.md5().is_none());
        if !md5_ok || file.size() != Some(ROOT_RECORD_LEN) {
            continue;
        }
        candidates.push((number, file, md5));
    }
    candidates.sort_by(|left, right| {
        (left.0, &left.1.name, &left.1.id).cmp(&(right.0, &right.1.name, &right.1.id))
    });
    for (number, file, md5) in candidates {
        let authenticated = known.iter().find_map(|record| {
            if record.id != file.id {
                return None;
            }
            record
                .authenticated
                .filter(|known| known.save.number == number && file.md5() == Some(known.md5))
        });
        let checked = match authenticated {
            Some(known) => Ok(known.save),
            None => read_root(remote, &keys, file, number, md5)?,
        };
        match checked {
            Ok(save) if history.includes(&save)? => {}
            Ok(_) => return Err(concurrent_publication(number)),
            Err(reason) => remote.note(
                &DamagedRoot {
                    name: file.name.clone(),
                    reason,
                }
                .warning(),
            ),
        }
    }
    Ok(())
}

/// Re-reads the remote head and epoch fence after publishing: a rival record
/// at the same or a higher number, or a lower one from `before` on that `head`
/// was not made from, is a fork; an absent one is listing lag, confirmed by id. If a
/// remote GC advanced the epoch concurrently across `publish_root`, retracts
/// the root record if this push created it and returns a retryable conflict.
#[allow(clippy::too_many_arguments)]
fn confirm_root(
    remote: &Remote<'_>,
    layout: &Layout,
    state: &mut RemoteState,
    key: &StoreKey,
    before: u64,
    head: &SaveId,
    history: &mut HistoryReader<'_>,
    known: &[KnownRecord],
    record: &RemoteFile,
    planned_epoch: u64,
    on_epoch_change: OnEpochChange,
    known_epoch_folders: &[RemoteFile],
    epoch_cache: &mut EpochSessionCache,
) -> Result<(), RemoteError> {
    let (listing, post_epochs) =
        list_roots_and_epochs(remote, layout, known_epoch_folders, key, epoch_cache)?;
    let ours = KnownRecord {
        id: record.id.clone(),
        authenticated: record.md5().map(|md5| Authenticated { save: *head, md5 }),
    };
    match remote_head(
        remote,
        layout,
        listing.clone(),
        key,
        std::slice::from_ref(&ours),
        None,
    )?
    .head
    {
        Some(found) if found.save == *head && found.rivals == 0 => {}
        Some(found) if found.save.number >= head.number => {
            return Err(concurrent_publication(found.save.number));
        }
        _ => {
            let fetched = remote.provider.get(&record.id)?;
            let md5_ok = fetched.md5() == record.md5()
                || (!remote.provider.capabilities().list_md5 && fetched.md5().is_none());
            if fetched.trashed || !md5_ok {
                return Err(RemoteError::Integrity(
                    "the new root record is missing after it was created".to_string(),
                ));
            }
            remote.note(&format!(
                "{} does not list the new root record yet; it is confirmed by id",
                remote.provider.display_name()
            ));
        }
    }
    check_intermediate_roots(remote, &listing, key, before, head, history, known)?;
    require_intact_epochs(&post_epochs)?;
    if post_epochs.current != planned_epoch {
        let keep_fence = match on_epoch_change {
            OnEpochChange::KeepRoot => {
                return Err(RemoteError::Conflict(format!(
                    "remote GC advanced the epoch from {planned_epoch} to {} while repairing save {}; retry push to repair",
                    post_epochs.current, head.number
                )));
            }
            OnEpochChange::Retract { keep_fence } => keep_fence,
        };
        match remote.provider.delete(&record.id) {
            Ok(()) | Err(RemoteError::NotFound(_)) => {
                state.record.pending_root = None;
                state.save()?;
                if !keep_fence {
                    state.clear_push_fence()?;
                }
                return Err(RemoteError::Conflict(format!(
                    "remote GC advanced the epoch from {planned_epoch} to {} while publishing save {}; retracted the new root record - retry push",
                    post_epochs.current, head.number
                )));
            }
            Err(error) => {
                return Err(RemoteError::Integrity(format!(
                    "remote GC advanced the epoch from {planned_epoch} to {} while publishing save {} and retracting root record {} failed ({error}); retry push to repair",
                    post_epochs.current, head.number, record.name
                )));
            }
        }
    }
    Ok(())
}

/// Outcome of one pull.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum PullOutcome {
    Advanced,
    #[default]
    UpToDate,
    /// The local head descends from the remote head; push publishes it.
    LocalAhead,
    /// The remote layout exists but holds no root record yet.
    RemoteEmpty,
    Bootstrapped,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct PullReport {
    pub(crate) outcome: PullOutcome,
    /// The newest local save after the pull.
    pub(crate) number: u64,
    pub(crate) previous: Option<u64>,
    pub(crate) saves: u64,
    pub(crate) bytes: u64,
    pub(crate) key: KeyStatus,
}

/// Brings the local store up to the newest save of the remote. The remote save
/// must be made from the local one.
pub(crate) fn pull(
    remote: &Remote<'_>,
    local: &LocalStore<'_>,
    state: &mut RemoteState,
) -> Result<PullReport, RemoteError> {
    let started = Instant::now();
    let result = pull_unrecorded(remote, local, state);
    record_transfer(&PULL, started, pulled(&result));
    result
}

fn pull_unrecorded(
    remote: &Remote<'_>,
    local: &LocalStore<'_>,
    state: &mut RemoteState,
) -> Result<PullReport, RemoteError> {
    // `packs/` is listed only once the head is known: a listing taken
    // before `roots/` could miss the packs of a root published between them.
    let Snapshot {
        layout,
        folder_listing,
        roots,
        ..
    } = snapshot(remote, state, false)?.ok_or_else(no_remote_store)?;
    layout.ensure_store(local.key, "the remote folder holds another store")?;
    let head = local.state()?.saved;
    let mut report = PullReport {
        number: head.save.number,
        previous: Some(head.save.number),
        key: keys::sync_key(remote, local, state, &folder_listing, false)?,
        ..PullReport::default()
    };
    let known = known_records(remote, &layout, &state.record)?;
    let found = remote_head(remote, &layout, roots.clone(), local.key, &known, None)?.head;
    let Some(found) = found else {
        report.outcome = PullOutcome::RemoteEmpty;
        return Ok(report);
    };
    refuse_forks(&found)?;
    refuse_unresolved_fork(remote, &roots, local, state, &head, &known)?;
    if found.save == head.save {
        record_synced(state, local.display, &found.save, &found.record)?;
        return Ok(report);
    }
    let saves = local.store.saves();
    if found.save.number <= head.save.number {
        if !head.history(saves).includes(&found.save)? {
            return Err(diverged(&found.save, &head.save));
        }
        report.outcome = PullOutcome::LocalAhead;
        return Ok(report);
    }
    let index = remote_index(remote, remote.provider.list(&layout.packs)?, state, false)?;
    let reader = RemoteSaves::new(remote, &index, saves);
    let record = reader.record(&found.save)?;
    if !record.history(&reader, found.save).includes(&head.save)? {
        return Err(diverged(&found.save, &head.save));
    }
    (report.saves, report.bytes) = download(remote, local.store, &index, &found.save)?;
    record_synced(state, local.display, &found.save, &found.record)?;
    report.outcome = PullOutcome::Advanced;
    report.number = found.save.number;
    Ok(report)
}

pub(super) fn no_remote_store() -> RemoteError {
    RemoteError::NoStore("the remote folder holds no zdrive store; push one first".to_string())
}

/// Adds the remote save `head` and all that it needs to the store. Returns the
/// number and size of the downloaded saves. After an interruption, the next
/// attempt goes on with what is there.
fn download(
    remote: &Remote<'_>,
    store: &Store,
    index: &RemoteIndex,
    head: &SaveId,
) -> Result<(u64, u64), RemoteError> {
    let incoming = Incoming::start(store)?;
    let local = incoming.saves()?;
    let reader = RemoteSaves::downloading(remote, index, &local, &incoming);
    let usage = usage_of(&reader, store, head)?;
    reader.fetch(&incoming, &mut usage.saves().into_iter())?;
    incoming.keep_only(&usage)?;
    let downloaded = reader.downloaded();
    incoming.publish(head)?;
    Ok(downloaded)
}

/// What the save `head`, which may be only in the remote, needs.
fn usage_of(reader: &RemoteSaves<'_>, store: &Store, head: &SaveId) -> std::io::Result<Usage> {
    let record = reader.record_bytes(head)?;
    let (saved, files) = Saved::load(reader, store.saves().store_id(), *head, &record)?;
    Usage::of(reader, &saved, &files)
}

#[cfg(test)]
type PushTestHook = Box<dyn FnOnce() + Send>;

#[cfg(test)]
std::thread_local! {
    static TEST_FREE_BYTES: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
    static TEST_BEFORE_PRE_PUBLISH_HOOK: std::cell::RefCell<Option<PushTestHook>> = const { std::cell::RefCell::new(None) };
    static TEST_AFTER_PUBLISH_BEFORE_CONFIRM_HOOK: std::cell::RefCell<Option<PushTestHook>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(crate) fn set_before_pre_publish_hook(hook: impl FnOnce() + Send + 'static) {
    TEST_BEFORE_PRE_PUBLISH_HOOK.with(|cell| *cell.borrow_mut() = Some(Box::new(hook)));
}

#[cfg(test)]
pub(crate) fn set_after_publish_before_confirm_hook(hook: impl FnOnce() + Send + 'static) {
    TEST_AFTER_PUBLISH_BEFORE_CONFIRM_HOOK.with(|cell| *cell.borrow_mut() = Some(Box::new(hook)));
}

#[cfg(test)]
fn fire_before_pre_publish_hook() {
    let hook = TEST_BEFORE_PRE_PUBLISH_HOOK.with(|cell| cell.borrow_mut().take());
    if let Some(hook) = hook {
        hook();
    }
}

#[cfg(test)]
fn fire_after_publish_before_confirm_hook() {
    let hook = TEST_AFTER_PUBLISH_BEFORE_CONFIRM_HOOK.with(|cell| cell.borrow_mut().take());
    if let Some(hook) = hook {
        hook();
    }
}

#[cfg(test)]
struct FreeBytesGuard {
    previous: Option<u64>,
}

#[cfg(test)]
impl FreeBytesGuard {
    fn new(bytes: u64) -> Self {
        let previous = TEST_FREE_BYTES.with(|cell| cell.replace(Some(bytes)));
        Self { previous }
    }
}

#[cfg(test)]
impl Drop for FreeBytesGuard {
    fn drop(&mut self) {
        TEST_FREE_BYTES.with(|cell| cell.set(self.previous));
    }
}

pub(crate) fn incoming_free_bytes(path: &Path) -> std::io::Result<u64> {
    #[cfg(test)]
    if let Some(bytes) = TEST_FREE_BYTES.with(std::cell::Cell::get) {
        return Ok(bytes);
    }
    crate::plain::free_space(path)
}

/// Whether `base` holds a bootstrap pull to finish.
pub(crate) fn bootstrap_pending(base: &Path) -> Result<bool, RemoteError> {
    Ok(entry_exists(&base.join(PULL_PENDING_FILE))?)
}

fn entry_exists(path: &Path) -> std::io::Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

/// The newest key record of the remote store, which gives a new replica its
/// `_kdf.json`, with the layout that names the store.
pub(crate) struct RemoteKey {
    layout: Layout,
    record: keys::KeyRecord,
    pub(crate) bytes: Vec<u8>,
}

pub(crate) fn remote_key(remote: &Remote<'_>) -> Result<RemoteKey, RemoteError> {
    let listing = remote.provider.list(remote.folder_id)?;
    let layout = read_layout(remote, &listing)?.ok_or_else(no_remote_store)?;
    let (record, bytes) = keys::newest(remote, &listing, &layout.store_id)?;
    Ok(RemoteKey {
        layout,
        record,
        bytes,
    })
}

/// Fills the empty directory `base` with a complete copy of the remote store.
/// A marker file keeps the half-filled directory from being mounted, and lets
/// the next attempt finish it.
pub(crate) fn bootstrap(
    remote: &Remote<'_>,
    base: &Path,
    display: &str,
    key: &StoreKey,
    remote_key: &RemoteKey,
    state: &mut RemoteState,
) -> Result<PullReport, RemoteError> {
    let started = Instant::now();
    let result = bootstrap_unrecorded(remote, base, display, key, remote_key, state);
    record_transfer(&BOOTSTRAP, started, pulled(&result));
    result
}

fn bootstrap_unrecorded(
    remote: &Remote<'_>,
    base: &Path,
    display: &str,
    key: &StoreKey,
    remote_key: &RemoteKey,
    state: &mut RemoteState,
) -> Result<PullReport, RemoteError> {
    let layout = &remote_key.layout;
    remember_layout(state, Some(layout))?;
    state.record.key = Some(remote_key.record.reference());
    state.record.pending_key = None;
    state.save()?;
    let pending = base.join(PULL_PENDING_FILE);
    let resuming = entry_exists(&pending)?;
    let open = || -> Result<Store, RemoteError> {
        crate::crypto::install_key_file(base, &remote_key.bytes).map_err(RemoteError::Local)?;
        Store::create_directories(base)?;
        let store = Store::open(base, key)?;
        store.finish_download()?;
        Ok(store)
    };
    if resuming && let Some(head) = open()?.saves().list()?.saves.last() {
        // The download was complete before the interruption.
        finish_pending(base, &pending)?;
        return Ok(PullReport {
            outcome: PullOutcome::Bootstrapped,
            number: head.number,
            ..PullReport::default()
        });
    }
    let found = remote_head(
        remote,
        layout,
        remote.provider.list(&layout.roots)?,
        key,
        &[],
        Some(|message| RemoteError::Auth(format!("{message}; check the passphrase"))),
    )?
    .head
    .ok_or_else(|| RemoteError::NoStore("the remote holds no save yet".to_string()))?;
    refuse_forks(&found)?;
    if !resuming {
        if std::fs::read_dir(base)?.next().is_some() {
            return Err(RemoteError::Conflict(format!(
                "{display} is not empty; a first pull needs an empty directory"
            )));
        }
        let mut marker = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&pending)?;
        marker.write_all(
            b"zerotrust-drive bootstrap pull in progress; run `zdrive remote pull` to finish\n",
        )?;
        marker.sync_all()?;
        File::open(base)?.sync_all()?;
    }
    let store = open()?;
    let index = remote_index(remote, remote.provider.list(&layout.packs)?, state, false)?;
    let (saves, bytes) = download(remote, &store, &index, &found.save)?;
    finish_pending(base, &pending)?;
    record_synced(state, display, &found.save, &found.record)?;
    Ok(PullReport {
        outcome: PullOutcome::Bootstrapped,
        number: found.save.number,
        previous: None,
        saves,
        bytes,
        key: KeyStatus::Agreed,
    })
}

fn finish_pending(base: &Path, pending: &Path) -> Result<(), RemoteError> {
    match std::fs::remove_file(pending) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    File::open(base)?.sync_all()?;
    Ok(())
}

/// How the local and remote heads relate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Relation {
    NoRemoteStore,
    DifferentStore,
    RemoteEmpty,
    Equal,
    LocalAhead,
    RemoteAhead,
    Diverged,
    Forked,
}

#[derive(Debug)]
pub(crate) struct StatusReport {
    pub(crate) local: u64,
    pub(crate) remote: Option<u64>,
    pub(crate) relation: Relation,
    pub(crate) packs: usize,
    pub(crate) pack_bytes: u64,
    pub(crate) damaged: usize,
    pub(crate) damaged_roots: usize,
    pub(crate) queued: usize,
    pub(crate) synced: Option<SyncedHead>,
    pub(crate) key: KeyStatus,
}

pub(crate) fn status(
    remote: &Remote<'_>,
    local: &LocalStore<'_>,
    state: &mut RemoteState,
) -> Result<StatusReport, RemoteError> {
    let head = local.state()?;
    let mut report = StatusReport {
        local: head.saved.save.number,
        remote: None,
        relation: Relation::NoRemoteStore,
        packs: 0,
        pack_bytes: 0,
        damaged: 0,
        damaged_roots: 0,
        queued: state.outgoing_packs()?.len(),
        synced: state.record.synced.clone(),
        key: KeyStatus::Agreed,
    };
    let Some(Snapshot {
        layout,
        folder_listing,
        roots,
        packs,
    }) = snapshot(remote, state, true)?
    else {
        return Ok(report);
    };
    if layout.store_id != local.key.store_id {
        report.relation = Relation::DifferentStore;
        return Ok(report);
    }
    report.key = keys::sync_key(remote, local, state, &folder_listing, false)?;
    let index = remote_index(remote, packs_listing(remote, &layout, packs)?, state, false)?;
    report.packs = index.packs.len();
    report.pack_bytes = index.bytes;
    report.damaged = index.damaged.len();
    let known = known_records(remote, &layout, &state.record)?;
    let newest = remote_head(remote, &layout, roots.clone(), local.key, &known, None)?;
    report.damaged_roots = newest.damaged.len();
    let Some(found) = newest.head else {
        report.relation = Relation::RemoteEmpty;
        return Ok(report);
    };
    report.remote = Some(found.save.number);
    report.relation = relate(remote, &roots, local, state, &head.saved, &found, &known)?;
    Ok(report)
}

fn relate(
    remote: &Remote<'_>,
    roots: &[RemoteFile],
    local: &LocalStore<'_>,
    state: &RemoteState,
    head: &Saved,
    found: &RemoteHead,
    known: &[KnownRecord],
) -> Result<Relation, RemoteError> {
    match refuse_unresolved_fork(remote, roots, local, state, head, known) {
        Err(RemoteError::Diverged(_)) => return Ok(Relation::Forked),
        other => other?,
    }
    Ok(if found.rivals > 0 {
        Relation::Forked
    } else if found.save == head.save {
        Relation::Equal
    } else if found.save.number > head.save.number {
        Relation::RemoteAhead
    } else if head.history(local.store.saves()).includes(&found.save)? {
        Relation::LocalAhead
    } else {
        Relation::Diverged
    })
}

/// What a periodic check during a mount learned.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Watch {
    pub(crate) relation: Relation,
    pub(crate) remote: Option<u64>,
    pub(crate) local: u64,
    pub(crate) key: KeyStatus,
}

/// A cheap check for another writer: it lists the folder and `roots/`,
/// never `packs/`, and reads only root records it has not seen.
pub(crate) fn watch(
    remote: &Remote<'_>,
    local: &LocalStore<'_>,
    state: &mut RemoteState,
) -> Result<Watch, RemoteError> {
    let head = local.state()?;
    let mut watch = Watch {
        relation: Relation::NoRemoteStore,
        remote: None,
        local: head.saved.save.number,
        key: KeyStatus::Agreed,
    };
    let Some(Snapshot {
        layout,
        folder_listing,
        roots,
        ..
    }) = snapshot(remote, state, false)?
    else {
        return Ok(watch);
    };
    if layout.store_id != local.key.store_id {
        watch.relation = Relation::DifferentStore;
        return Ok(watch);
    }
    watch.key = keys::sync_key(remote, local, state, &folder_listing, false)?;
    let known = known_records(remote, &layout, &state.record)?;
    let found = remote_head(remote, &layout, roots.clone(), local.key, &known, None)?.head;
    let Some(found) = found else {
        watch.relation = Relation::RemoteEmpty;
        return Ok(watch);
    };
    watch.remote = Some(found.save.number);
    watch.relation = relate(remote, &roots, local, state, &head.saved, &found, &known)?;
    Ok(watch)
}

#[derive(Debug, Default)]
pub(crate) struct VerifyReport {
    pub(crate) number: Option<u64>,
    /// How many saves the newest one needs, itself included.
    pub(crate) saves: usize,
    pub(crate) packs: usize,
    pub(crate) bytes: u64,
    /// Every finding; an empty list means the remote verified completely.
    pub(crate) problems: Vec<String>,
}

/// Audits the remote: layout, root records, fresh pack headers, and that every
/// save that the newest one needs is in an intact pack. `full` also downloads
/// and decrypts all packs, without keeping them.
pub(crate) fn verify(
    remote: &Remote<'_>,
    local: &LocalStore<'_>,
    state: &RemoteState,
    full: bool,
) -> Result<VerifyReport, RemoteError> {
    let listing = remote.provider.list(remote.folder_id)?;
    let layout = read_layout(remote, &listing)?.ok_or_else(no_remote_store)?;
    layout.ensure_store(local.key, "the remote folder holds another store")?;
    let mut report = VerifyReport {
        problems: keys::audit(remote, &listing, &layout.store_id, state)?,
        ..VerifyReport::default()
    };
    for (id, name) in [
        (&layout.packs, PACKS_DIR),
        (&layout.roots, ROOTS_DIR),
        (&layout.leases, LEASES_DIR),
    ] {
        // The listing holds only untrashed children of the remote folder.
        if listing
            .iter()
            .any(|file| &file.id == id && file.is_folder())
        {
            continue;
        }
        match remote.provider.get(id) {
            Ok(folder)
                if folder.is_folder()
                    && !folder.trashed
                    && folder
                        .parents
                        .iter()
                        .any(|parent| parent == remote.folder_id) => {}
            Ok(_) | Err(RemoteError::NotFound(_)) => report
                .problems
                .push(format!("the remote {name} folder is missing or moved")),
            Err(error) => return Err(error),
        }
    }
    let mut epoch_cache = EpochSessionCache::new();
    let epochs = gc::read_remote_epochs(remote, &listing, local.key, &mut epoch_cache)?;
    if epochs.folders.len() > 1 {
        report.problems.push(format!(
            "{} duplicate remote {EPOCHS_DIR} folders exist",
            epochs.folders.len()
        ));
    }
    for damaged in &epochs.damaged {
        report.problems.push(format!(
            "epoch record {} is damaged: {}",
            damaged.name, damaged.reason
        ));
    }
    // An audit authenticates every record again.
    let known: Vec<KnownRecord> = known_records(remote, &layout, &state.record)?
        .into_iter()
        .map(|record| KnownRecord {
            authenticated: None,
            ..record
        })
        .collect();
    let roots = remote_head(
        remote,
        &layout,
        remote.provider.list(&layout.roots)?,
        local.key,
        &known,
        None,
    )?;
    for damaged in &roots.damaged {
        report.problems.push(damaged.problem());
    }
    let found = roots.head;
    let index = remote_index(remote, remote.provider.list(&layout.packs)?, state, true)?;
    report.packs = index.packs.len();
    report.bytes = index.bytes;
    for name in &index.damaged {
        report.problems.push(format!("pack {name} is damaged"));
    }
    if let Some(found) = &found {
        let number = found.save.number;
        report.number = Some(number);
        if found.rivals > 0 {
            report.problems.push(format!(
                "{} different saves are published as number {number}",
                found.rivals + 1,
            ));
        }
        let reader = RemoteSaves::new(remote, &index, local.store.saves());
        match usage_of(&reader, local.store, &found.save).map_err(RemoteError::from) {
            Ok(usage) => {
                let saves = usage.saves();
                let missing = saves.iter().filter(|save| !index.contains(save)).count();
                report.saves = saves.len();
                if missing > 0 {
                    report.problems.push(format!(
                        "no intact pack holds {missing} of the {} saves that save {number} needs",
                        saves.len()
                    ));
                }
            }
            Err(
                error @ (RemoteError::Integrity(_)
                | RemoteError::NotFound(_)
                | RemoteError::Local(_)),
            ) => report
                .problems
                .push(format!("save {number} cannot be read completely: {error}")),
            Err(error) => return Err(error),
        }
    }
    if full {
        let keys = KeySource::new(local.key);
        let results = parallel_map(&index.packs, DOWNLOAD_PARALLELISM, &|pack| {
            verify_pack(remote.provider, &keys, pack)
        });
        first_fatal(&results)?;
        for result in results.into_iter().flatten() {
            match result {
                Ok(problems) => report.problems.extend(problems),
                Err(error) => report.problems.push(error.to_string()),
            }
        }
    }
    Ok(report)
}

/// Counts and hashes what is read.
struct Hashed<R> {
    stream: R,
    digest: md5::Md5,
    read: u64,
}

impl<R: Read> Read for Hashed<R> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let read = self.stream.read(buffer)?;
        self.digest.update(&buffer[..read]);
        self.read += read as u64;
        Ok(read)
    }
}

impl<R: Read> Hashed<R> {
    fn skip_to(&mut self, end: u64) -> std::io::Result<()> {
        let skipped = end.saturating_sub(self.read);
        std::io::copy(&mut self.by_ref().take(skipped), &mut std::io::sink()).map(drop)
    }
}

/// Reads and decrypts a whole pack. Returns what is wrong with it.
fn verify_pack(
    provider: &dyn RemoteProvider,
    keys: &KeySource,
    pack: &RemotePack,
) -> Result<Vec<String>, RemoteError> {
    let name = &pack.file.name;
    let mut problems = Vec::new();
    let Some((md5, size)) = parse_pack_name(name) else {
        return Ok(problems);
    };
    let mut stream = Hashed {
        stream: RangeReader::new(provider, &pack.file.id, 0, size),
        digest: md5::Md5::new(),
        read: 0,
    };
    for entry in &pack.entries {
        stream.skip_to(entry.offset)?;
        let mut read = |_, buffer: &mut [u8]| stream.read_exact(buffer);
        if !copy_checked(keys, &entry.save, entry.len, &mut read, &mut |_| Ok(()))? {
            problems.push(format!(
                "pack {name} holds a damaged copy of save {}",
                entry.save
            ));
        }
    }
    stream.skip_to(size)?;
    if problems.is_empty() && stream.digest.finalize()[..] != md5 {
        problems.push(format!(
            "the content of pack {name} does not match its name"
        ));
    }
    Ok(problems)
}

#[cfg(test)]
#[path = "sync_tests.rs"]
pub(crate) mod tests;
