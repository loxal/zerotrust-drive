// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! Push and pull of a store against a remote folder.
//!
//! Remote layout, format 1, inside the configured folder:
//!
//! ```text
//! zdrive-remote.json        marker naming the subfolders and _kdf.json
//! _kdf.json                 exact copy of the store's KDF metadata
//! packs/<md5>-<size>.zpk    immutable object packs, named by content
//! roots/<number>-<md5>.zr   exact `_root.age` records, one per push
//! leases/                   advisory writer leases of automatic sync
//! ```
//!
//! Nothing remote is replaced or deleted. A root record is created only after
//! every pack holding its closure is verified complete, so a reader sees the
//! previous head or the new one, never a root without its objects. A pull
//! installs each object only after checking it against the digest its
//! authenticated parent commits to, and advances the local root through the
//! crash-safe manifest protocol one generation at a time.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Read, Write};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, mpsc};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use md5::Digest;

use crate::crypto::StoreKey;
use crate::store::replica::{
    self, ChainBase, ChainOutcome, ClosureWalker, GenerationInfo, MAX_ROOT_RECORD,
};
use crate::store::{
    self, ChildFiles, CommitState, MAX_OBJECT_CIPHERTEXT, NamespacePin, ObjectRef, Objects,
};

use super::format::{
    EPOCHS_DIR, KDF_NAME, LEASES_DIR, MARKER_NAME, MAX_PACK_OBJECTS, MAX_SMALL_FILE, Marker,
    PACK_PREFIX_LEN, PACKS_DIR, PackEntry, ROOTS_DIR, TARGET_PACK_BYTES, encode_pack_header,
    pack_header_len, pack_name, parse_pack_header, parse_pack_name, parse_pack_prefix,
    parse_root_record_name, root_record_name, valid_gdrive_id,
};
use super::gc::{self, EpochSessionCache, RemoteEpochs};
use super::provider::{RemoteFile, RemoteProvider, UploadCheckpoint};
use super::state::{
    CompensatedDamaged, KnownLayout, PackCache, PendingLayout, PendingPushFence, PendingRoot,
    RemoteState, StateRecord, SyncedHead,
};
use super::{RemoteError, ensure_private_dir, hex, md5_bytes, md5_file, unhex, write_private_file};
use crate::telemetry::{self, Field, Level};

/// Present while a bootstrap pull is filling an empty directory. Mounting
/// refuses such a directory; `zdrive remote pull` finishes it.
pub(crate) const PULL_PENDING_FILE: &str = "_zdrive-pull.pending";
/// Concurrent pack uploads. A 1 GiB push measured 42 s with 3, 35-36 s with
/// 6 and no further gain with 8; chunk PUTs are not write-paced.
const UPLOAD_PARALLELISM: usize = 6;
pub(crate) const DOWNLOAD_PARALLELISM: usize = 4;
/// Open pack handles kept cached during pull and bootstrap; stays well below
/// default per-process file-descriptor limits such as macOS's 256 soft limit.
const PACK_HANDLES: usize = 32;
/// Free space kept on the `incoming/` volume when downloading packs, matching
/// plain sync's 1 GiB download reserve.
pub(crate) const INCOMING_FREE_RESERVE: u64 = 1 << 30;
/// Sealed packs waiting for an upload worker; bounds outgoing disk use.
const PIPELINE_DEPTH: usize = 2;
/// First read of a pack header; covers about 1,100 entries.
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

/// An unlocked local store, after crash recovery ran under the drive lock.
pub(crate) struct LocalStore<'a> {
    pub(crate) base: &'a Path,
    pub(crate) key: &'a StoreKey,
    /// Exact `_kdf.json` bytes.
    pub(crate) kdf_bytes: &'a [u8],
    pub(crate) pin: &'a NamespacePin,
    /// Canonical encrypted directory, recorded in the sync state.
    pub(crate) display: &'a str,
}

struct LocalHead {
    state: CommitState,
    root_bytes: Vec<u8>,
}

impl LocalStore<'_> {
    pub(crate) fn objects(&self) -> Objects<'_> {
        Objects {
            base_path: self.base,
            key: self.key,
            pin: self.pin,
        }
    }

    fn head(&self) -> Result<LocalHead, RemoteError> {
        let (state, root_bytes) = replica::local_head(self.objects())?;
        Ok(LocalHead { state, root_bytes })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Layout {
    pub(crate) marker: String,
    pub(crate) marker_md5: [u8; 16],
    pub(crate) kdf_file: String,
    pub(crate) kdf_md5: [u8; 16],
    pub(crate) packs: String,
    pub(crate) roots: String,
    pub(crate) leases: String,
}

impl Layout {
    fn from_known(known: &KnownLayout) -> Option<Self> {
        Some(Self {
            marker: known.marker.clone(),
            marker_md5: unhex(&known.marker_md5)?,
            kdf_file: known.kdf.clone(),
            kdf_md5: unhex(&known.kdf_md5)?,
            packs: known.packs.clone(),
            roots: known.roots.clone(),
            leases: known.leases.clone(),
        })
    }

    fn known(&self) -> KnownLayout {
        KnownLayout {
            marker: self.marker.clone(),
            marker_md5: hex(&self.marker_md5),
            kdf: self.kdf_file.clone(),
            kdf_md5: hex(&self.kdf_md5),
            packs: self.packs.clone(),
            roots: self.roots.clone(),
            leases: self.leases.clone(),
        }
    }

    /// Whether `listing` of the remote folder still chooses this layout's
    /// marker and holds its `_kdf.json`, both unchanged.
    fn listed_in(&self, listing: &[RemoteFile]) -> bool {
        chosen_marker(listing)
            .is_some_and(|marker| marker.id == self.marker && marker.md5() == Some(self.marker_md5))
            && listing.iter().any(|file| {
                file.id == self.kdf_file && !file.is_folder() && file.md5() == Some(self.kdf_md5)
            })
    }

    /// Whether `listing` shows other bytes under this layout's marker or
    /// `_kdf.json` id. Files it omits or lists without an md5 do not count.
    fn overwritten_in(&self, listing: &[RemoteFile]) -> bool {
        [
            (&self.marker, self.marker_md5),
            (&self.kdf_file, self.kdf_md5),
        ]
        .into_iter()
        .any(|(id, written)| {
            listing
                .iter()
                .any(|file| file.id == *id && file.md5().is_some_and(|md5| md5 != written))
        })
    }

    fn holds_kdf(&self, kdf_bytes: &[u8]) -> bool {
        self.kdf_md5 == md5_bytes(kdf_bytes)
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
    let marker = Marker::decode(&bytes).map_err(RemoteError::Protocol)?;
    let kdf_md5 = unhex::<16>(&marker.kdf_md5)
        .ok_or_else(|| RemoteError::Protocol("marker names an invalid kdf md5".to_string()))?;
    let kdf_file = match listing.iter().find(|file| file.id == marker.kdf_file_id) {
        Some(file) => file.clone(),
        None => remote.provider.get(&marker.kdf_file_id)?,
    };
    let kdf_md5_ok = match kdf_file.md5() {
        Some(md5) => md5 == kdf_md5,
        None if !remote.provider.capabilities().list_md5 => {
            let kdf_bytes = remote.provider.download_bytes(&kdf_file, MAX_SMALL_FILE)?;
            md5_bytes(&kdf_bytes) == kdf_md5
        }
        None => false,
    };
    if kdf_file.trashed || !kdf_md5_ok {
        return Err(RemoteError::Integrity(format!(
            "the remote {KDF_NAME} does not match its marker"
        )));
    }
    Ok(Some(Layout {
        marker: chosen.id.clone(),
        marker_md5: md5_bytes(&bytes),
        kdf_file: marker.kdf_file_id,
        kdf_md5,
        packs: marker.packs_folder_id,
        roots: marker.roots_folder_id,
        leases: marker.leases_folder_id,
    }))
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
/// listing of the remote folder still chooses its marker and holds its
/// `_kdf.json` unchanged; that listing then runs concurrently with the
/// layout's own listings. Any mismatch reads the marker again.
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
        state.clear_pack_cache()?;
        state.save()?;
    }
    Ok(())
}

/// The layout a push writes into, created on first use, with its listings.
fn push_snapshot(
    remote: &Remote<'_>,
    state: &mut RemoteState,
    kdf_bytes: &[u8],
) -> Result<Snapshot, RemoteError> {
    let snapshot = match snapshot(remote, state, true)? {
        Some(snapshot) => {
            if state.record.pending_layout.take().is_some() {
                state.save()?;
            }
            snapshot
        }
        None => {
            confirm_remote_absent(remote, state)?;
            let (layout, folder_listing) = init_layout(remote, state, kdf_bytes)?;
            list_layout(remote, layout, folder_listing, true)?
        }
    };
    if !snapshot.layout.holds_kdf(kdf_bytes) {
        return Err(RemoteError::Diverged(
            "the remote folder holds a store with different key material".to_string(),
        ));
    }
    Ok(snapshot)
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

/// Creates the folders and `_kdf.json` concurrently, and finally the
/// marker, all under ids saved beforehand so a retried initialization
/// converges on the same files.
fn init_layout(
    remote: &Remote<'_>,
    state: &mut RemoteState,
    kdf_bytes: &[u8],
) -> Result<(Layout, Vec<RemoteFile>), RemoteError> {
    let pending = match state.record.pending_layout.clone() {
        Some(pending) => pending,
        None => {
            let ids = generate_ids(remote.provider, 5)?;
            let pending = PendingLayout {
                packs: ids[0].clone(),
                roots: ids[1].clone(),
                leases: ids[2].clone(),
                kdf: ids[3].clone(),
                marker: ids[4].clone(),
            };
            state.record.pending_layout = Some(pending.clone());
            state.save()?;
            pending
        }
    };
    remote.note("initializing the remote layout");
    let none = BTreeMap::new();
    let (packs_folder, roots_folder, leases_folder, kdf_file) = std::thread::scope(|scope| {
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
        let kdf_handle = scope.spawn(|| {
            remote
                .provider
                .upload_small(remote.folder_id, KDF_NAME, &pending.kdf, kdf_bytes, &none)
        });
        (
            join(packs_handle),
            join(roots_handle),
            join(leases_handle),
            join(kdf_handle),
        )
    });
    let packs_folder = packs_folder?;
    let roots_folder = roots_folder?;
    let leases_folder = leases_folder?;
    let kdf_file = kdf_file?;
    let marker = Marker::new(
        &packs_folder.id,
        &roots_folder.id,
        &leases_folder.id,
        &kdf_file.id,
        &md5_bytes(kdf_bytes),
    )
    .encode();
    let marker_file = remote.provider.upload_small(
        remote.folder_id,
        MARKER_NAME,
        &pending.marker,
        &marker,
        &none,
    )?;
    state.record.pending_layout = None;
    state.save()?;
    let ours = Layout {
        marker: marker_file.id,
        marker_md5: md5_bytes(&marker),
        kdf_file: kdf_file.id,
        kdf_md5: md5_bytes(kdf_bytes),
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
            Ok(Some(layout)) if layout.kdf_md5 == ours.kdf_md5 => layout,
            Ok(_) | Err(RemoteError::Integrity(_)) => {
                return Err(RemoteError::Diverged(
                    "another computer created a store in this remote folder at the same time; \
                     nothing was uploaded into it. Use another folder for this store, or join \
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
    number: u64,
    generation: ObjectRef,
    record: RemoteFile,
    /// Exact record bytes, unless the generation was already known.
    bytes: Option<Vec<u8>>,
    /// Other generations published under the same number: a fork.
    rivals: usize,
}

/// A root record this replica created or confirmed. Drive may list a
/// recent create late, but answers a read by id at once. A record whose
/// generation this replica authenticated before needs no download: its
/// listed md5 must still equal the md5 in its name.
#[derive(Clone, Debug)]
pub(crate) struct KnownRecord {
    pub(crate) id: String,
    authenticated: Option<Authenticated>,
}

/// What an earlier read of a root record established.
#[derive(Clone, Copy, Debug)]
struct Authenticated {
    number: u64,
    generation: ObjectRef,
    md5: [u8; 16],
}

impl KnownRecord {
    fn of(head: &RemoteHead) -> Self {
        Self {
            id: head.record.id.clone(),
            authenticated: head.record.md5().map(|md5| Authenticated {
                number: head.number,
                generation: head.generation,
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
            authenticated: parse_generation(&synced.generation).zip(md5).map(
                |(generation, md5)| Authenticated {
                    number: synced.number,
                    generation,
                    md5,
                },
            ),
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

/// Inverse of [`object_hex`].
fn parse_generation(text: &str) -> Option<ObjectRef> {
    if text.len() != 96 || !text.is_ascii() {
        return None;
    }
    let (id, digest) = text.split_at(32);
    Some(ObjectRef::from_parts(unhex(id)?, unhex(digest)?))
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
    let mut damaged = Vec::new();
    let mut groups: BTreeMap<u64, Vec<(RemoteFile, [u8; 16])>> = BTreeMap::new();
    for file in files {
        if file.is_folder() {
            continue;
        }
        let Some((number, md5)) = parse_root_record_name(&file.name) else {
            continue;
        };
        let size = file.size().unwrap_or(0);
        let md5_ok = file.md5() == Some(md5) || (!list_md5 && file.md5().is_none());
        if !md5_ok || size == 0 || size > MAX_ROOT_RECORD {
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
        let mut generations = HashSet::new();
        for (file, expected_md5) in group {
            let authenticated = known
                .iter()
                .find(|record| record.id == file.id)
                .and_then(|record| record.authenticated)
                .filter(|known| known.number == number && file.md5() == Some(known.md5));
            let (generation, bytes) = match authenticated {
                Some(known) => (known.generation, None),
                None => {
                    let bytes = match remote.provider.download_bytes(&file, MAX_ROOT_RECORD) {
                        Ok(bytes) => bytes,
                        Err(RemoteError::Integrity(detail)) => {
                            let record = DamagedRoot {
                                name: file.name,
                                reason: RootDamage::Metadata(Some(detail)),
                            };
                            remote.note(&record.warning());
                            damaged.push(record);
                            continue;
                        }
                        Err(error) => return Err(error),
                    };
                    if md5_bytes(&bytes) != expected_md5 {
                        let record = DamagedRoot {
                            name: file.name,
                            reason: RootDamage::Metadata(Some(
                                "downloaded bytes do not match root record name md5".to_string(),
                            )),
                        };
                        remote.note(&record.warning());
                        damaged.push(record);
                        continue;
                    }
                    match store::decode_root(key, bytes.clone()) {
                        Ok(generation) => (generation, Some(bytes)),
                        Err(error) => {
                            unauthenticated.push(DamagedRoot {
                                name: file.name,
                                reason: RootDamage::Unauthenticatable(error.to_string()),
                            });
                            continue;
                        }
                    }
                }
            };
            generations.insert(generation);
            if head.is_none() {
                head = Some(RemoteHead {
                    number,
                    generation,
                    record: file,
                    bytes,
                    rivals: 0,
                });
            }
        }
        if let Some(found) = &mut head {
            found.rivals = generations.len() - 1;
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
        "the remote holds {} different generations numbered {}; every record is preserved, \
         but push and pull refuse until one replica's history is chosen",
        head.rivals + 1,
        head.number
    )))
}

#[derive(Debug)]
pub(crate) struct RemotePack {
    pub(crate) file: RemoteFile,
    pub(crate) entries: Vec<PackEntry>,
}

/// Every object held by an intact remote pack.
#[derive(Debug, Default)]
pub(crate) struct RemoteIndex {
    pub(crate) packs: Vec<RemotePack>,
    /// Pack and entry positions of each object; duplicates are alternates.
    pub(crate) locations: HashMap<ObjectRef, Vec<(usize, usize)>>,
    /// Packs whose metadata contradicts their name or whose header is bad.
    pub(crate) damaged: Vec<String>,
    /// Full remote file metadata for damaged packs (for GC `--include-damaged-packs`).
    pub(crate) damaged_files: Vec<RemoteFile>,
    pub(crate) names: HashSet<String>,
    pub(crate) bytes: u64,
}

impl RemoteIndex {
    pub(crate) fn contains(&self, reference: &ObjectRef) -> bool {
        self.locations.contains_key(reference)
    }
}

/// Reads the header of every pack in the `packs/` listing `listing`, from
/// the content-keyed cache unless `fresh`. Damaged packs are skipped, so a
/// push uploads their objects again.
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
        pack_entries_with_cache(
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
        let entries = match result {
            Some(Ok(entries)) => entries,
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
                .entry(entry.reference)
                .or_default()
                .push((pack, slot));
        }
        index.names.insert(file.name.clone());
        index.bytes += size;
        index.packs.push(RemotePack { file, entries });
    }
    Ok(index)
}

fn pack_entries_with_cache<Get, Put>(
    provider: &dyn RemoteProvider,
    get_header: &Get,
    put_header: &Put,
    file: &RemoteFile,
    size: u64,
    fresh: bool,
) -> Result<Vec<PackEntry>, RemoteError>
where
    Get: Fn(&str) -> Result<Option<Vec<u8>>, RemoteError> + Sync,
    Put: Fn(&str, &[u8]) -> Result<(), RemoteError> + Sync,
{
    if !fresh
        && let Some(cached) = get_header(&file.name)?
        && let Ok(entries) = parse_pack_header(&cached, size)
    {
        return Ok(entries);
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
    let entries = parse_pack_header(&header, size).map_err(damaged)?;
    put_header(&file.name, &header)?;
    Ok(entries)
}

/// Runs `work` for each item on up to `threads` threads. Integrity failures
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
    std::thread::scope(|scope| {
        for _ in 0..threads.min(items.len()) {
            scope.spawn(|| {
                while !stop.load(Ordering::SeqCst) {
                    let position = next.fetch_add(1, Ordering::SeqCst);
                    let Some(item) = items.get(position) else {
                        break;
                    };
                    let result = work(item);
                    if matches!(&result, Err(error) if !matches!(error, RemoteError::Integrity(_)))
                    {
                        stop.store(true, Ordering::SeqCst);
                    }
                    *lock(&results[position]) = Some(result);
                }
            });
        }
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
        RemoteError::Conflict(message) => RemoteError::Conflict(message.clone()),
        RemoteError::Integrity(message) => RemoteError::Integrity(message.clone()),
        RemoteError::Diverged(message) => RemoteError::Diverged(message.clone()),
        RemoteError::Network(message) => RemoteError::Network(message.clone()),
        RemoteError::Protocol(message) => RemoteError::Protocol(message.clone()),
        RemoteError::Denied(message) => RemoteError::Denied(message.clone()),
        RemoteError::Local(message) => RemoteError::Local(message.clone()),
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poison| poison.into_inner())
}

fn object_hex(reference: &ObjectRef) -> String {
    format!("{}{}", hex(reference.id()), hex(reference.digest()))
}

/// Records the head the remote holds. A push fence stays: only a push can
/// tell whether a remote GC overtook the root it names.
fn record_synced(
    state: &mut RemoteState,
    display: &str,
    number: u64,
    generation: &ObjectRef,
    record: &RemoteFile,
) -> Result<(), RemoteError> {
    set_synced(state, display, number, generation, record);
    state.record.pending_root = None;
    state.save()
}

fn set_synced(
    state: &mut RemoteState,
    display: &str,
    number: u64,
    generation: &ObjectRef,
    record: &RemoteFile,
) {
    let unix_seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0);
    state.record.synced = Some(SyncedHead {
        number,
        generation: object_hex(generation),
        record: record.id.clone(),
        record_md5: record.md5().map(|md5| hex(&md5)),
        encrypted_dir: display.to_string(),
        unix_seconds,
    });
}

/// The local head's number when the remote last held exactly it, so there
/// is nothing to upload; answers without the network. An open push fence
/// means a root is unconfirmed, and only a push can tell.
pub(crate) fn synced_head(
    local: &LocalStore<'_>,
    state: &RemoteState,
) -> Result<Option<u64>, RemoteError> {
    if state.load_push_fence()?.is_some() {
        return Ok(None);
    }
    let head = local.head()?.state;
    Ok(state
        .record
        .synced
        .as_ref()
        .filter(|synced| {
            synced.number == head.number() && synced.generation == object_hex(&head.generation)
        })
        .map(|synced| synced.number))
}

/// Outcome of one push.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct PushReport {
    /// Local generation now published.
    pub(crate) number: u64,
    /// Remote generation before the push.
    pub(crate) previous: Option<u64>,
    pub(crate) generations: usize,
    pub(crate) objects: usize,
    pub(crate) packs: usize,
    pub(crate) bytes: u64,
    pub(crate) up_to_date: bool,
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
    objects: &'static str,
    packs: &'static str,
}

const PUSH: Transfer = Transfer {
    op: "push",
    duration: "remote.push",
    failed: "remote.push.failed",
    bytes: "remote.push.bytes",
    objects: "remote.push.objects",
    packs: "remote.push.packs",
};

const PULL: Transfer = Transfer {
    op: "pull",
    duration: "remote.pull",
    failed: "remote.pull.failed",
    bytes: "remote.pull.bytes",
    objects: "remote.pull.objects",
    packs: "remote.pull.packs",
};

const BOOTSTRAP: Transfer = Transfer {
    op: "bootstrap",
    duration: "remote.bootstrap",
    failed: "remote.bootstrap.failed",
    bytes: "remote.bootstrap.bytes",
    objects: "remote.bootstrap.objects",
    packs: "remote.bootstrap.packs",
};

fn pulled(result: &Result<PullReport, RemoteError>) -> Result<(u64, usize, usize), &RemoteError> {
    result
        .as_ref()
        .map(|report| (report.bytes, report.objects, report.packs))
}

/// Records one transfer: its duration, and what it moved or why it failed.
fn record_transfer(
    transfer: &Transfer,
    started: Instant,
    moved: Result<(u64, usize, usize), &RemoteError>,
) {
    telemetry::duration(transfer.duration, started.elapsed());
    match moved {
        Ok((bytes, objects, packs)) => {
            telemetry::counter(transfer.bytes, bytes);
            telemetry::counter(transfer.objects, objects as u64);
            telemetry::counter(transfer.packs, packs as u64);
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
        RemoteError::Conflict(_) => "conflict",
        RemoteError::Integrity(_) => "integrity",
        RemoteError::Diverged(_) => "diverged",
        RemoteError::Network(_) => "network",
        RemoteError::Protocol(_) => "protocol",
        RemoteError::Denied(_) => "denied",
        RemoteError::Local(_) => "local",
    }
}

/// Publishes the local head: uploads every object of its closure the remote
/// lacks, then creates its root record. The remote head must be an ancestor
/// of the local head.
pub(crate) fn push(
    remote: &Remote<'_>,
    local: &LocalStore<'_>,
    state: &mut RemoteState,
) -> Result<PushReport, RemoteError> {
    let started = Instant::now();
    let result = push_unrecorded(remote, local, state);
    let moved = result
        .as_ref()
        .map(|report| (report.bytes, report.objects, report.packs));
    record_transfer(&PUSH, started, moved);
    result
}

/// Whether every currently damaged remote pack was already compensated by a
/// confirmed `ChainBase::Origin` push at or before `before_number`.
fn damaged_already_compensated(
    compensated: Option<&CompensatedDamaged>,
    damaged: &[String],
    before_number: u64,
    before_generation: &ObjectRef,
) -> bool {
    if damaged.is_empty() {
        return true;
    }
    let Some(compensated) = compensated else {
        return false;
    };
    if before_number < compensated.generation_number {
        return false;
    }
    if before_number == compensated.generation_number
        && compensated.generation != object_hex(before_generation)
    {
        return false;
    }
    damaged.iter().all(|name| compensated.packs.contains(name))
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
        gc::parse_remote_epochs(
            remote,
            all_folders,
            all_listings,
            &layout.kdf_md5,
            store_key,
            epoch_cache,
        )?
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
    let head = local.head()?;
    let Snapshot {
        layout,
        folder_listing,
        roots,
        packs,
    } = push_snapshot(remote, state, local.kdf_bytes)?;
    let mut epoch_cache = EpochSessionCache::new();
    let epochs = gc::read_remote_epochs(
        remote,
        &folder_listing,
        &layout.kdf_md5,
        local.key,
        &mut epoch_cache,
    )?;
    require_intact_epochs(&epochs)?;
    let planned_epoch = epochs.current;

    let oldest_root = roots
        .iter()
        .filter_map(|file| parse_root_record_name(&file.name))
        .map(|(number, _)| number)
        .min();
    let before = remote_head(
        remote,
        &layout,
        roots,
        local.key,
        &known_records(remote, &layout, &state.record)?,
        None,
    )?
    .head;
    let mut walker = ClosureWalker::new(local.objects());
    // A remote GC ran after an earlier push of this replica planned its
    // packs, and may have deleted some of them. The unconfirmed root can be
    // `before` or an ancestor of it.
    let earlier_fence = state.load_push_fence()?;
    let overtaken_fence = earlier_fence
        .as_ref()
        .filter(|fence| fence.planned_epoch < planned_epoch);
    let mut stale_fence_repair_record: Option<RemoteFile> = None;
    let base = match &before {
        None => ChainBase::Origin,
        Some(found) => {
            refuse_forks(found)?;
            if found.generation == head.state.generation {
                // Crash-recovery check: if a prior push crashed between
                // `publish_root` and `confirm_root` while GC advanced the
                // epoch, do NOT treat this head as up-to-date — force an
                // Origin closure check to re-upload any pack GC deleted. The
                // unconfirmed root can also be below this one: whoever pushed
                // on top of it took its objects for uploaded.
                if overtaken_fence.is_some() {
                    remote.note(
                        "repairing an unconfirmed root published across a remote GC epoch bump",
                    );
                    stale_fence_repair_record = Some(found.record.clone());
                    ChainBase::Origin
                } else {
                    for queued in state.outgoing_packs()? {
                        state.finish_outgoing(&queued.name)?;
                    }
                    record_synced(
                        state,
                        local.display,
                        found.number,
                        &found.generation,
                        &found.record,
                    )?;
                    state.clear_push_fence()?;
                    return Ok(PushReport {
                        number: found.number,
                        previous: Some(found.number),
                        up_to_date: true,
                        ..PushReport::default()
                    });
                }
            } else {
                if found.number >= head.state.number() {
                    return Err(remote_not_behind(found, &head.state));
                }
                let remote_exists_locally =
                    replica::object_exists(local.base, local.pin, &found.generation)?;
                if remote_exists_locally {
                    let info = walker.generation_info(found.generation)?;
                    if info.number != found.number {
                        return Err(RemoteError::Integrity(format!(
                            "root record {} holds generation {}",
                            found.record.name, info.number
                        )));
                    }
                }
                ChainBase::Ancestor {
                    number: found.number,
                    reference: found.generation,
                }
            }
        }
    };

    let index = remote_index(remote, packs_listing(remote, &layout, packs)?, state, false)?;
    let mut pack_cache = state.load_pack_cache()?;
    let queued = queued_packs(remote, state)?;
    let pending: HashSet<ObjectRef> = queued
        .iter()
        .flat_map(|pack| pack.entries.iter().map(|entry| entry.reference))
        .collect();
    struct Needed<'a> {
        index: &'a RemoteIndex,
        pending: &'a HashSet<ObjectRef>,
        seen: HashSet<ObjectRef>,
        list: Vec<ObjectRef>,
    }
    impl Needed<'_> {
        fn visit(&mut self) -> impl FnMut(ObjectRef, u64) -> std::io::Result<()> + '_ {
            |reference, _| {
                if !self.index.contains(&reference)
                    && !self.pending.contains(&reference)
                    && self.seen.insert(reference)
                {
                    self.list.push(reference);
                }
                Ok(())
            }
        }
    }
    let mut needed = Needed {
        index: &index,
        pending: &pending,
        seen: HashSet::new(),
        list: Vec::new(),
    };
    let generations = match walker.chain(head.state.generation, base, &mut needed.visit()) {
        Ok(ChainOutcome::Extends(generations)) => generations,
        Ok(ChainOutcome::Diverged) => {
            return Err(diverged(
                before.as_ref().map_or(0, |found| found.number),
                head.state.number(),
            ));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let remote_num = before.as_ref().map_or(0, |found| found.number);
            return Err(RemoteError::Local(format!(
                "local history between remote generation {remote_num} and local origin checkpoint was compacted; restore the GC quarantine or push from a replica holding that range"
            )));
        }
        Err(error) => return Err(error.into()),
    };
    let before_number = before.as_ref().map_or(0, |found| found.number);
    let mut took_origin_repair = false;
    let mut reuploaded = 0usize;
    let walk: Vec<GenerationInfo> = match base {
        ChainBase::Ancestor { number, reference }
            if overtaken_fence.is_none()
                && damaged_already_compensated(
                    pack_cache.compensated_damaged.as_ref(),
                    &index.damaged,
                    number,
                    &reference,
                ) =>
        {
            if replica::object_exists(local.base, local.pin, &reference)? {
                walker.mark_complete(reference)?;
            }
            generations.clone()
        }
        ChainBase::Ancestor { number, .. } => {
            if overtaken_fence.is_some() {
                remote.note(
                    "a remote GC overtook an earlier unconfirmed push; checking every object",
                );
            }
            took_origin_repair = true;
            let needed_before_origin_chain = needed.list.len();
            let all = match walker.chain(
                head.state.generation,
                ChainBase::Origin,
                &mut needed.visit(),
            )? {
                ChainOutcome::Extends(all) => all,
                ChainOutcome::Diverged => {
                    return Err(RemoteError::Local(
                        "the local lineage does not reach its origin".to_string(),
                    ));
                }
            };
            reuploaded += needed.list.len() - needed_before_origin_chain;
            // `all` stops at a checkpoint, which can be newer than `before`.
            if all.first().is_some_and(|first| first.number > number) {
                generations.clone()
            } else {
                all
            }
        }
        ChainBase::Origin => generations.clone(),
    };
    #[cfg(test)]
    record_push_walk(took_origin_repair, &walk);
    for info in &walk {
        let needed_before = needed.list.len();
        walker.generation(info, &mut needed.visit())?;
        if took_origin_repair && info.number <= before_number {
            reuploaded += needed.list.len() - needed_before;
        }
    }
    if (took_origin_repair || stale_fence_repair_record.is_some())
        && let Some(lowest) = walk.first()
    {
        let needed_before = needed.list.len();
        let oldest_root = oldest_root.map_or(before_number, |number| number.min(before_number));
        repair_older_history(
            remote,
            local,
            &mut walker,
            lowest,
            oldest_root,
            &index,
            &mut needed.visit(),
        )?;
        if took_origin_repair {
            reuploaded += needed.list.len() - needed_before;
        }
    }
    if reuploaded > 0 && !index.damaged.is_empty() {
        remote.note("re-uploading the objects of damaged remote packs");
    }
    drop(walker);
    let needed = needed.list;

    let plans = plan_packs(local, &needed)?;
    let record_name = root_record_name(head.state.number(), &md5_bytes(&head.root_bytes));
    let record_id_needed = stale_fence_repair_record.is_none()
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
    if !needed.is_empty() || !resumed.is_empty() {
        remote.note(&format!(
            "uploading {} object(s) in {} pack(s)",
            needed.len() + pending.len(),
            plans.len() + resumed.len()
        ));
    }
    let (packs, bytes) = upload_packs(remote, &layout, state, &index, local, resumed, &plans, ids)?;

    let mut chain: HashMap<u64, ObjectRef> = generations
        .iter()
        .filter(|info| info.number > before_number && info.number <= head.state.number())
        .map(|info| (info.number, info.reference))
        .collect();
    if let Some(found) = &before {
        chain.insert(found.number, found.generation);
    }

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
    let current_generation = current.as_ref().map(|found| found.generation);
    if current_generation != before.as_ref().map(|found| found.generation)
        && current_generation != Some(head.state.generation)
    {
        return Err(RemoteError::Conflict(
            "another replica published a root during this push; pull, then push again".to_string(),
        ));
    }
    check_intermediate_roots(
        remote,
        &pre_roots,
        local.key,
        before_number,
        head.state.number(),
        &chain,
        &known,
    )?;
    // Publishing replaces `pending_root`, which may be the only local record
    // of `before`. A remote GC must still find it if this push then fails.
    if let Some(found) = &before
        && state
            .record
            .synced
            .as_ref()
            .is_none_or(|synced| synced.number < found.number)
    {
        set_synced(
            state,
            local.display,
            found.number,
            &found.generation,
            &found.record,
        );
        state.save()?;
    }
    let (record, on_epoch_change) = match stale_fence_repair_record {
        Some(existing) => (existing, OnEpochChange::KeepRoot),
        None => (
            publish_root(remote, &layout, state, &head, record_id, planned_epoch)?,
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
        &head.state,
        &chain,
        &known,
        &record,
        planned_epoch,
        on_epoch_change,
        &pre_epochs.folders,
        &mut epoch_cache,
    )?;
    record_synced(
        state,
        local.display,
        head.state.number(),
        &head.state.generation,
        &record,
    )?;
    state.clear_push_fence()?;
    let walked_from_origin = matches!(base, ChainBase::Origin) || took_origin_repair;
    let updated_compensated = if walked_from_origin {
        if index.damaged.is_empty() {
            None
        } else {
            Some(CompensatedDamaged {
                generation_number: head.state.number(),
                generation: object_hex(&head.state.generation),
                packs: index.damaged.iter().cloned().collect(),
            })
        }
    } else if index.damaged.is_empty() {
        None
    } else {
        pack_cache.compensated_damaged.clone()
    };
    if pack_cache.compensated_damaged != updated_compensated {
        pack_cache.compensated_damaged = updated_compensated;
        state.save_pack_cache(&pack_cache)?;
    }
    Ok(PushReport {
        number: head.state.number(),
        previous: before.map(|found| found.number),
        generations: generations.len(),
        objects: needed.len() + pending.len(),
        packs,
        bytes,
        up_to_date: false,
    })
}

fn next_id(ids: &mut impl Iterator<Item = String>) -> Result<String, RemoteError> {
    ids.next().ok_or_else(|| {
        RemoteError::Protocol("remote provider generated too few file ids".to_string())
    })
}

fn remote_not_behind(found: &RemoteHead, local: &CommitState) -> RemoteError {
    if found.number == local.number() {
        return diverged(found.number, local.number());
    }
    RemoteError::Conflict(format!(
        "the remote holds generation {}, newer than local generation {}; run `zdrive remote pull` first",
        found.number,
        local.number()
    ))
}

fn diverged(remote: u64, local: u64) -> RemoteError {
    RemoteError::Diverged(format!(
        "remote generation {remote} and local generation {local} are on different histories; \
         both are preserved and neither is overwritten"
    ))
}

/// Packs left in `outgoing/` whose content still matches their name.
fn queued_packs(remote: &Remote<'_>, state: &RemoteState) -> Result<Vec<Queued>, RemoteError> {
    let mut queued = Vec::new();
    for pack in state.outgoing_packs()? {
        let Some((md5, size)) = parse_pack_name(&pack.name) else {
            continue;
        };
        let intact = md5_file(&pack.path)? == (md5, size);
        match intact.then(|| read_local_header(&pack.path, size)) {
            Some(Ok((header, entries))) => queued.push(Queued {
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

fn read_local_header(path: &Path, size: u64) -> Result<(Vec<u8>, Vec<PackEntry>), RemoteError> {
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
    let entries = parse_pack_header(&header, size).map_err(RemoteError::Local)?;
    Ok((header, entries))
}

/// Groups objects into packs of about `TARGET_PACK_BYTES`, in walk order.
fn plan_packs(
    local: &LocalStore<'_>,
    needed: &[ObjectRef],
) -> Result<Vec<Vec<(ObjectRef, u64)>>, RemoteError> {
    let mut plans = Vec::new();
    let mut current = Vec::new();
    let mut bytes = 0u64;
    for reference in needed {
        let len = replica::object_len(local.base, local.pin, reference)?;
        if len == 0 || len > MAX_OBJECT_CIPHERTEXT {
            return Err(RemoteError::Local(format!(
                "local object {} has an invalid length {len}",
                hex(reference.id())
            )));
        }
        if !current.is_empty()
            && (bytes + len > TARGET_PACK_BYTES || current.len() >= MAX_PACK_OBJECTS as usize)
        {
            plans.push(std::mem::take(&mut current));
            bytes = 0;
        }
        current.push((*reference, len));
        bytes += len;
    }
    if !current.is_empty() {
        plans.push(current);
    }
    Ok(plans)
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
    plans: &[Vec<(ObjectRef, u64)>],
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
            let job = next_id(&mut ids).and_then(|id| seal_pack(local, state, plan, sequence, id));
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

/// Writes one pack into `outgoing/`, durably, named by its content.
fn seal_pack(
    local: &LocalStore<'_>,
    state: &RemoteState,
    plan: &[(ObjectRef, u64)],
    sequence: usize,
    file_id: String,
) -> Result<Job, RemoteError> {
    let header = encode_pack_header(plan).map_err(RemoteError::Local)?;
    let dir = state.outgoing_dir();
    let temporary = dir.join(format!(".pack.{}.{sequence}.tmp", std::process::id()));
    let result = (|| -> Result<Job, RemoteError> {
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
        for (reference, len) in plan {
            let bytes =
                replica::read_ciphertext(local.base, local.pin, reference, MAX_OBJECT_CIPHERTEXT)?;
            if bytes.len() as u64 != *len {
                return Err(RemoteError::Local(format!(
                    "local object {} changed size while packing",
                    hex(reference.id())
                )));
            }
            writer.write_all(&bytes)?;
            hasher.update(&bytes);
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
        File::open(&dir)?.sync_all()?;
        let checkpoint = UploadCheckpoint {
            file_id,
            session_uri: None,
        };
        state.save_checkpoint(&name, &checkpoint)?;
        Ok(Job {
            name,
            path,
            header,
            checkpoint,
            size,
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
fn publish_root(
    remote: &Remote<'_>,
    layout: &Layout,
    state: &mut RemoteState,
    head: &LocalHead,
    fresh: Option<String>,
    planned_epoch: u64,
) -> Result<RemoteFile, RemoteError> {
    let name = root_record_name(head.state.number(), &md5_bytes(&head.root_bytes));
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
    ))?;
    let record = remote.provider.upload_small(
        &layout.roots,
        &name,
        &file_id,
        &head.root_bytes,
        &BTreeMap::new(),
    )?;
    if record.id != file_id {
        state.save_push_fence(&PendingPushFence::new(
            name,
            record.id.clone(),
            planned_epoch,
        ))?;
    }
    Ok(record)
}

/// Extends a repair to the history below `lowest`, through every checkpoint
/// that is newer than `oldest_root`: a remote GC keeps that history while an
/// older root exists, and replicas at such a root pull through it. Local GC
/// may have removed parts of it here, so the first incomplete generation ends
/// the walk.
fn repair_older_history(
    remote: &Remote<'_>,
    local: &LocalStore<'_>,
    walker: &mut ClosureWalker<'_>,
    lowest: &GenerationInfo,
    oldest_root: u64,
    index: &RemoteIndex,
    visit: &mut dyn FnMut(ObjectRef, u64) -> std::io::Result<()>,
) -> Result<(), RemoteError> {
    let parent = |info: &GenerationInfo| match (info.previous, &info.checkpoint) {
        (Some(previous), _) => Some((previous, info.number - 1, info.origin)),
        (None, Some(checkpoint)) if oldest_root < info.number => Some((
            checkpoint.prior_head,
            checkpoint.prior_head_number,
            checkpoint.prior_origin,
        )),
        _ => None,
    };
    let mut next = parent(lowest);
    while let Some((reference, number, origin)) = next {
        let mut missing = Vec::new();
        let mut collect = |reference: ObjectRef, _: u64| {
            if index.contains(&reference) {
                return Ok(());
            }
            if !replica::object_exists(local.base, local.pin, &reference)? {
                return Err(std::io::ErrorKind::NotFound.into());
            }
            missing.push(reference);
            Ok(())
        };
        let walked = collect(reference, 0)
            .and_then(|()| walker.generation_info(reference))
            .and_then(|info| {
                if (info.number, info.lineage_id, info.origin)
                    != (number, lowest.lineage_id, origin)
                {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "replicated generation lineage has an inconsistent parent",
                    ));
                }
                walker.generation(&info, &mut collect)?;
                Ok(info)
            });
        match walked {
            Ok(info) => {
                for reference in missing {
                    visit(reference, 0)?;
                }
                next = parent(&info);
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                remote.note(&format!(
                    "generation {number} is no longer complete on this computer; its remote \
                     objects and those of older generations were not checked"
                ));
                break;
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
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
        "another replica published generation {number} concurrently; both histories are preserved, \
         but push and pull refuse until one is chosen"
    ))
}

/// Checks every intact root record in `files` numbered in `[before, head_number)`
/// (or `(0, head_number)` when `before == 0`) against this push's lineage
/// `chain`. A record naming a different generation at that number means another
/// replica published concurrently on a diverging history.
fn check_intermediate_roots(
    remote: &Remote<'_>,
    files: &[RemoteFile],
    key: &StoreKey,
    before: u64,
    head_number: u64,
    chain: &HashMap<u64, ObjectRef>,
    known: &[KnownRecord],
) -> Result<(), RemoteError> {
    let list_md5 = remote.provider.capabilities().list_md5;
    let mut candidates: Vec<(u64, &RemoteFile, [u8; 16])> = Vec::new();
    for file in files {
        if file.is_folder() {
            continue;
        }
        let Some((number, md5)) = parse_root_record_name(&file.name) else {
            continue;
        };
        if number == 0 || number < before || number >= head_number {
            continue;
        }
        let size = file.size().unwrap_or(0);
        let md5_ok = file.md5() == Some(md5) || (!list_md5 && file.md5().is_none());
        if !md5_ok || size == 0 || size > MAX_ROOT_RECORD {
            continue;
        }
        candidates.push((number, file, md5));
    }
    candidates.sort_by(|left, right| {
        (left.0, &left.1.name, &left.1.id).cmp(&(right.0, &right.1.name, &right.1.id))
    });
    for (number, file, expected_md5) in candidates {
        let authenticated = known.iter().find_map(|record| {
            if record.id != file.id {
                return None;
            }
            record
                .authenticated
                .filter(|known| known.number == number && file.md5() == Some(known.md5))
        });
        let generation = match authenticated {
            Some(known) => known.generation,
            None => {
                let bytes = match remote.provider.download_bytes(file, MAX_ROOT_RECORD) {
                    Ok(bytes) => bytes,
                    Err(RemoteError::Integrity(detail)) => {
                        remote.note(&format!(
                            "warning: ignoring damaged root record {}: {detail}",
                            file.name
                        ));
                        continue;
                    }
                    Err(error) => return Err(error),
                };
                if md5_bytes(&bytes) != expected_md5 {
                    remote.note(&format!(
                        "warning: ignoring damaged root record {}: downloaded bytes do not match root record name md5",
                        file.name
                    ));
                    continue;
                }
                match store::decode_root(key, bytes) {
                    Ok(generation) => generation,
                    Err(error) => {
                        remote.note(&format!(
                            "warning: ignoring unauthenticatable root record {}: {error}",
                            file.name
                        ));
                        continue;
                    }
                }
            }
        };
        if chain.get(&number) != Some(&generation) {
            return Err(concurrent_publication(number));
        }
    }
    Ok(())
}

/// Re-reads the remote head and epoch fence after publishing: a rival record
/// at the same or a higher number, or in `[before, head.number)` on a different
/// lineage, is a fork; an absent one is listing lag, confirmed by id. If a
/// remote GC advanced the epoch concurrently across `publish_root`, retracts
/// the root record if this push created it and returns a retryable conflict.
#[allow(clippy::too_many_arguments)]
fn confirm_root(
    remote: &Remote<'_>,
    layout: &Layout,
    state: &mut RemoteState,
    key: &StoreKey,
    before: u64,
    head: &CommitState,
    chain: &HashMap<u64, ObjectRef>,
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
        authenticated: record.md5().map(|md5| Authenticated {
            number: head.number(),
            generation: head.generation,
            md5,
        }),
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
        Some(found)
            if found.number == head.number()
                && found.generation == head.generation
                && found.rivals == 0 => {}
        Some(found) if found.number >= head.number() => {
            return Err(concurrent_publication(found.number));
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
    check_intermediate_roots(remote, &listing, key, before, head.number(), chain, known)?;
    require_intact_epochs(&post_epochs)?;
    if post_epochs.current != planned_epoch {
        let keep_fence = match on_epoch_change {
            OnEpochChange::KeepRoot => {
                return Err(RemoteError::Conflict(format!(
                    "remote GC advanced the epoch from {planned_epoch} to {} while repairing generation {}; retry push to repair",
                    post_epochs.current,
                    head.number()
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
                    "remote GC advanced the epoch from {planned_epoch} to {} while publishing generation {}; retracted the new root record - retry push",
                    post_epochs.current,
                    head.number()
                )));
            }
            Err(error) => {
                return Err(RemoteError::Integrity(format!(
                    "remote GC advanced the epoch from {planned_epoch} to {} while publishing generation {} and retracting root record {} failed ({error}); retry push to repair",
                    post_epochs.current,
                    head.number(),
                    record.name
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
    /// Local generation after the pull.
    pub(crate) number: u64,
    pub(crate) previous: Option<u64>,
    pub(crate) generations: usize,
    pub(crate) objects: usize,
    pub(crate) packs: usize,
    pub(crate) bytes: u64,
}

/// Fast-forwards the local store to the remote head.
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
    if !layout.holds_kdf(local.kdf_bytes) {
        return Err(RemoteError::Diverged(
            "the remote folder holds a store with different key material".to_string(),
        ));
    }
    let head = local.head()?.state;
    let mut report = PullReport {
        number: head.number(),
        previous: Some(head.number()),
        ..PullReport::default()
    };
    let Some(found) = remote_head(
        remote,
        &layout,
        roots,
        local.key,
        &known_records(remote, &layout, &state.record)?,
        None,
    )?
    .head
    else {
        report.outcome = PullOutcome::RemoteEmpty;
        return Ok(report);
    };
    refuse_forks(&found)?;
    if found.generation == head.generation {
        record_synced(
            state,
            local.display,
            found.number,
            &found.generation,
            &found.record,
        )?;
        return Ok(report);
    }
    let mut walker = ClosureWalker::new(local.objects());
    if found.number <= head.number() {
        match walker.chain(
            head.generation,
            ChainBase::Ancestor {
                number: found.number,
                reference: found.generation,
            },
            &mut |_, _| Ok(()),
        ) {
            Ok(ChainOutcome::Extends(_)) => {
                report.outcome = PullOutcome::LocalAhead;
                return Ok(report);
            }
            Ok(ChainOutcome::Diverged) => return Err(diverged(found.number, head.number())),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(RemoteError::Local(format!(
                    "local history between remote generation {} and local origin checkpoint was compacted; restore the GC quarantine or sync from a replica holding that range",
                    found.number
                )));
            }
            Err(error) => return Err(error.into()),
        }
    }

    let index = remote_index(remote, remote.provider.list(&layout.packs)?, state, false)?;
    let pack_cache = state.load_pack_cache()?;
    let mut fetcher = Fetcher::new(
        remote,
        &index,
        state.incoming_dir(),
        state.damaged_dir(),
        local.base,
        local.pin,
    );
    let wanted = fetcher.plan_wanted(true, &pack_cache)?;
    fetcher.prefetch(&wanted)?;
    let mut ensure =
        |reference: ObjectRef, _bound: u64| fetcher.ensure(reference).map_err(std::io::Error::from);
    let generations = match walker.chain(
        found.generation,
        ChainBase::Ancestor {
            number: head.number(),
            reference: head.generation,
        },
        &mut ensure,
    ) {
        Ok(ChainOutcome::Extends(generations)) => generations,
        Ok(ChainOutcome::Diverged) => return Err(diverged(found.number, head.number())),
        Err(error) => {
            let remote_err = RemoteError::from(error);
            if matches!(remote_err, RemoteError::NotFound(_)) {
                let mut cache = EpochSessionCache::new();
                if let Ok(epochs) = gc::read_remote_epochs(
                    remote,
                    &folder_listing,
                    &layout.kdf_md5,
                    local.key,
                    &mut cache,
                ) && let Some((floor, _)) = epochs.max_retained_floor
                    && head.number() < floor
                {
                    return Err(RemoteError::NotFound(format!(
                        "remote history before generation {floor} was reclaimed by remote garbage collection (local replica is at generation {}); re-bootstrap a fresh replica into an empty directory with `zdrive remote pull`",
                        head.number()
                    )));
                }
            }
            return Err(remote_err);
        }
    };
    check_chain_head(&generations, &found)?;
    walker.mark_complete(head.generation)?;
    for info in &generations {
        walker.generation(info, &mut ensure)?;
    }
    drop(walker);
    fetcher.release_handles();
    // One authentication of every changed file of the final generation
    // replaces a per-generation pass over files later generations replace.
    replica::validate_generation_delta(local.objects(), Some(head.generation), found.generation)?;
    // Unconditional: an interrupted earlier pull may have installed objects
    // this one found intact but that no barrier made durable yet.
    replica::sync_installed(local.base, local.pin)?;
    let mut current = head;
    for info in &generations {
        current = store::fast_forward(
            local.objects(),
            &current,
            info.reference,
            ChildFiles::ValidatedChain,
        )
        .map_err(|failure| {
            let advice = if failure.recovery_required {
                "; open the store again to run crash recovery"
            } else {
                ""
            };
            RemoteError::Local(format!(
                "fast-forward to generation {}: {}{advice}",
                info.number, failure.error
            ))
        })?;
    }
    report.objects = fetcher.installed;
    report.packs = fetcher.downloaded;
    report.bytes = fetcher.downloaded_bytes;
    #[cfg(test)]
    record_incoming_before_clear(&state.incoming_dir());
    state.clear_incoming()?;
    record_synced(
        state,
        local.display,
        current.number(),
        &current.generation,
        &found.record,
    )?;
    let next_cache = fetcher.updated_pack_cache(&pack_cache);
    if next_cache != pack_cache {
        state.save_pack_cache(&next_cache)?;
    }
    report.outcome = PullOutcome::Advanced;
    report.number = current.number();
    report.generations = generations.len();
    Ok(report)
}

fn no_remote_store() -> RemoteError {
    RemoteError::NotFound("the remote folder holds no zdrive store; push one first".to_string())
}

/// The walked chain must end at the record's generation and number.
fn check_chain_head(generations: &[GenerationInfo], found: &RemoteHead) -> Result<(), RemoteError> {
    match generations.last() {
        Some(last) if last.reference == found.generation && last.number == found.number => Ok(()),
        _ => Err(RemoteError::Integrity(format!(
            "root record {} does not name the generation it holds",
            found.record.name
        ))),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PackStatus {
    /// Downloaded and verified by `download_to`.
    Ready,
    /// Failed download verification; noted once and skipped thereafter.
    Damaged,
}

#[cfg(test)]
#[derive(Clone, Debug, Default)]
struct IncomingProbe {
    evictions: usize,
    incoming_after_eviction: Vec<u64>,
    peak_combined_bytes: u64,
    installed_bytes: u64,
    files_before_clear: usize,
    bytes_before_clear: u64,
}

#[cfg(test)]
#[derive(Clone, Debug, Default)]
struct PushWalkProbe {
    took_origin_repair: bool,
    walked_generations: Vec<u64>,
}

#[cfg(test)]
type PushTestHook = Box<dyn FnOnce() + Send>;

#[cfg(test)]
std::thread_local! {
    static TEST_PACK_HANDLE_LIMIT: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
    static TEST_PEAK_PACK_HANDLES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static TEST_PACK_OPENS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static TEST_FREE_BYTES: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
    static TEST_INCOMING_PROBE: std::cell::RefCell<Option<IncomingProbe>> = const { std::cell::RefCell::new(None) };
    static TEST_PUSH_WALK_PROBE: std::cell::RefCell<Option<PushWalkProbe>> = const { std::cell::RefCell::new(None) };
    static TEST_PLAN_OBJECT_CHECKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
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
struct PushWalkProbeGuard {
    previous: Option<PushWalkProbe>,
}

#[cfg(test)]
impl PushWalkProbeGuard {
    fn new() -> Self {
        let previous =
            TEST_PUSH_WALK_PROBE.with(|cell| cell.replace(Some(PushWalkProbe::default())));
        Self { previous }
    }

    fn snapshot(&self) -> PushWalkProbe {
        TEST_PUSH_WALK_PROBE.with(|cell| cell.borrow().clone().unwrap_or_default())
    }
}

#[cfg(test)]
impl Drop for PushWalkProbeGuard {
    fn drop(&mut self) {
        TEST_PUSH_WALK_PROBE.with(|cell| cell.replace(self.previous.take()));
    }
}

#[cfg(test)]
fn record_push_walk(took_origin_repair: bool, walk: &[GenerationInfo]) {
    TEST_PUSH_WALK_PROBE.with(|cell| {
        if let Some(probe) = cell.borrow_mut().as_mut() {
            probe.took_origin_repair = took_origin_repair;
            probe.walked_generations = walk.iter().map(|info| info.number).collect();
        }
    });
}

#[cfg(test)]
struct PlanObjectChecksGuard {
    previous: usize,
}

#[cfg(test)]
impl PlanObjectChecksGuard {
    fn new() -> Self {
        let previous = TEST_PLAN_OBJECT_CHECKS.with(|cell| cell.replace(0));
        Self { previous }
    }

    fn count(&self) -> usize {
        TEST_PLAN_OBJECT_CHECKS.with(std::cell::Cell::get)
    }
}

#[cfg(test)]
impl Drop for PlanObjectChecksGuard {
    fn drop(&mut self) {
        TEST_PLAN_OBJECT_CHECKS.with(|cell| cell.set(self.previous));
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

#[cfg(test)]
struct IncomingProbeGuard {
    previous: Option<IncomingProbe>,
}

#[cfg(test)]
impl IncomingProbeGuard {
    fn new() -> Self {
        let previous =
            TEST_INCOMING_PROBE.with(|cell| cell.replace(Some(IncomingProbe::default())));
        Self { previous }
    }

    fn snapshot(&self) -> IncomingProbe {
        TEST_INCOMING_PROBE.with(|cell| cell.borrow().clone().unwrap_or_default())
    }
}

#[cfg(test)]
impl Drop for IncomingProbeGuard {
    fn drop(&mut self) {
        TEST_INCOMING_PROBE.with(|cell| cell.replace(self.previous.take()));
    }
}

#[cfg(test)]
fn dir_usage(dir: &Path) -> (u64, usize) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return (0, 0);
    };
    let mut bytes = 0u64;
    let mut files = 0usize;
    for entry in entries.flatten() {
        if let Ok(meta) = entry.metadata()
            && meta.is_file()
        {
            bytes = bytes.saturating_add(meta.len());
            files += 1;
        }
    }
    (bytes, files)
}

#[cfg(test)]
fn record_incoming_before_clear(dir: &Path) {
    TEST_INCOMING_PROBE.with(|cell| {
        if let Some(probe) = cell.borrow_mut().as_mut() {
            let (bytes, files) = dir_usage(dir);
            probe.bytes_before_clear = bytes;
            probe.files_before_clear = files;
        }
    });
}

pub(crate) fn incoming_free_bytes(path: &Path) -> std::io::Result<u64> {
    #[cfg(test)]
    if let Some(bytes) = TEST_FREE_BYTES.with(std::cell::Cell::get) {
        return Ok(bytes);
    }
    crate::plain::free_space(path)
}

#[cfg(test)]
struct PackHandleLimitGuard {
    previous_limit: Option<usize>,
    previous_peak: usize,
    previous_opens: usize,
}

#[cfg(test)]
impl PackHandleLimitGuard {
    fn new(limit: usize) -> Self {
        let previous_limit = TEST_PACK_HANDLE_LIMIT.with(|cell| cell.replace(Some(limit)));
        let previous_peak = TEST_PEAK_PACK_HANDLES.with(|cell| cell.replace(0));
        let previous_opens = TEST_PACK_OPENS.with(|cell| cell.replace(0));
        Self {
            previous_limit,
            previous_peak,
            previous_opens,
        }
    }

    fn peak(&self) -> usize {
        TEST_PEAK_PACK_HANDLES.with(std::cell::Cell::get)
    }

    fn opens(&self) -> usize {
        TEST_PACK_OPENS.with(std::cell::Cell::get)
    }
}

#[cfg(test)]
impl Drop for PackHandleLimitGuard {
    fn drop(&mut self) {
        TEST_PACK_HANDLE_LIMIT.with(|cell| cell.set(self.previous_limit));
        TEST_PEAK_PACK_HANDLES.with(|cell| cell.set(self.previous_peak));
        TEST_PACK_OPENS.with(|cell| cell.set(self.previous_opens));
    }
}

fn default_pack_handles() -> usize {
    #[cfg(test)]
    if let Some(limit) = TEST_PACK_HANDLE_LIMIT.with(std::cell::Cell::get) {
        return limit;
    }
    PACK_HANDLES
}

/// Makes remote objects locally present, from downloaded packs.
struct Fetcher<'a> {
    remote: &'a Remote<'a>,
    index: &'a RemoteIndex,
    incoming: PathBuf,
    damaged: PathBuf,
    base: &'a Path,
    pin: &'a NamespacePin,
    /// Download status of each pack; files are opened on demand in `handles`.
    packs: HashMap<usize, PackStatus>,
    /// Bounded LRU cache of open pack handles (front = least recently used).
    handles: VecDeque<(usize, File)>,
    max_handles: usize,
    /// Objects not yet locally present when the walk began.
    missing: HashSet<ObjectRef>,
    /// Remaining missing objects per pack; when a pack reaches zero, its handle
    /// is closed and its `incoming/` file is deleted.
    remaining: Vec<usize>,
    /// Missing objects per pack immediately after `plan_wanted`.
    initial_remaining: Vec<usize>,
    /// Packs skipped during `plan_wanted` because the side cache marked them
    /// already present or orphan.
    skipped: Vec<bool>,
    /// Packs that were prefetched and verified intact.
    prefetched: Vec<bool>,
    /// Packs whose download failed integrity verification.
    damaged_on_download: Vec<bool>,
    /// Packs downloaded lazily in `ensure()` rather than prefetched.
    lazily_downloaded: HashSet<usize>,
    /// Number of objects installed from each pack during this pull/bootstrap.
    installed_from_pack: Vec<usize>,
    #[cfg(test)]
    peak_handles: usize,
    #[cfg(test)]
    installed_bytes: u64,
    installed: usize,
    downloaded: usize,
    downloaded_bytes: u64,
}

impl<'a> Fetcher<'a> {
    fn new(
        remote: &'a Remote<'a>,
        index: &'a RemoteIndex,
        incoming: PathBuf,
        damaged: PathBuf,
        base: &'a Path,
        pin: &'a NamespacePin,
    ) -> Self {
        Self::with_handle_limit(
            remote,
            index,
            incoming,
            damaged,
            base,
            pin,
            default_pack_handles(),
        )
    }

    fn with_handle_limit(
        remote: &'a Remote<'a>,
        index: &'a RemoteIndex,
        incoming: PathBuf,
        damaged: PathBuf,
        base: &'a Path,
        pin: &'a NamespacePin,
        max_handles: usize,
    ) -> Self {
        let max_handles = max_handles.max(1);
        Self {
            remote,
            index,
            incoming,
            damaged,
            base,
            pin,
            packs: HashMap::new(),
            handles: VecDeque::with_capacity(max_handles),
            max_handles,
            missing: HashSet::new(),
            remaining: vec![0; index.packs.len()],
            initial_remaining: vec![0; index.packs.len()],
            skipped: vec![false; index.packs.len()],
            prefetched: vec![false; index.packs.len()],
            damaged_on_download: vec![false; index.packs.len()],
            lazily_downloaded: HashSet::new(),
            installed_from_pack: vec![0; index.packs.len()],
            #[cfg(test)]
            peak_handles: 0,
            #[cfg(test)]
            installed_bytes: 0,
            installed: 0,
            downloaded: 0,
            downloaded_bytes: 0,
        }
    }

    /// Counts each non-skipped pack's not-yet-present entries and returns the
    /// indices of packs that hold at least one missing object.
    fn plan_wanted(
        &mut self,
        check_existing: bool,
        skip_packs: &PackCache,
    ) -> Result<Vec<usize>, RemoteError> {
        self.missing.clear();
        self.remaining.fill(0);
        self.initial_remaining.fill(0);
        self.skipped.fill(false);
        let mut checked_present = HashSet::new();
        for (pack, remote_pack) in self.index.packs.iter().enumerate() {
            let name = &remote_pack.file.name;
            if check_existing
                && (skip_packs.present_packs.contains(name)
                    || skip_packs.orphan_packs.contains(name))
            {
                self.skipped[pack] = true;
                continue;
            }
            for entry in &remote_pack.entries {
                let reference = entry.reference;
                let is_missing = if self.missing.contains(&reference) {
                    true
                } else if !check_existing {
                    self.missing.insert(reference);
                    true
                } else if checked_present.contains(&reference) {
                    false
                } else {
                    #[cfg(test)]
                    TEST_PLAN_OBJECT_CHECKS.with(|count| count.set(count.get() + 1));
                    if replica::object_exists(self.base, self.pin, &reference)? {
                        checked_present.insert(reference);
                        false
                    } else {
                        self.missing.insert(reference);
                        true
                    }
                };
                if is_missing {
                    self.remaining[pack] += 1;
                }
            }
        }
        self.initial_remaining.copy_from_slice(&self.remaining);
        Ok((0..self.index.packs.len())
            .filter(|&pack| self.remaining[pack] > 0)
            .collect())
    }

    fn path(&self, pack: usize) -> PathBuf {
        incoming_pack_path(&self.incoming, &self.index.packs[pack].file.id)
    }

    /// Bytes still to transfer into `incoming/` for `packs`, subtracting any
    /// partial or complete files already present on disk from an earlier run.
    fn needed_download_bytes(&self, packs: &[usize]) -> u64 {
        let mut needed = 0u64;
        for &pack in packs {
            let size = self.index.packs[pack].file.size().unwrap_or(0);
            let on_disk = match std::fs::metadata(self.path(pack)) {
                Ok(meta) if meta.is_file() && meta.len() <= size => meta.len(),
                _ => 0,
            };
            needed = needed.saturating_add(size - on_disk);
        }
        needed
    }

    /// Refuses early before downloading when `incoming/` lacks space for the
    /// remaining bytes of `packs` plus [`INCOMING_FREE_RESERVE`].
    fn check_free_space(&self, packs: &[usize]) -> Result<(), RemoteError> {
        let needed = self.needed_download_bytes(packs);
        if needed == 0 {
            return Ok(());
        }
        let Ok(free) = incoming_free_bytes(&self.incoming) else {
            return Ok(());
        };
        let required = needed.saturating_add(INCOMING_FREE_RESERVE);
        if free < required {
            return Err(RemoteError::Local(format!(
                "not enough free space in {} to download {} pack(s): need {required} bytes ({needed} bytes remaining plus {INCOMING_FREE_RESERVE} bytes reserve), only {free} bytes available; free space and retry",
                self.incoming.display(),
                packs.len(),
            )));
        }
        Ok(())
    }

    fn download(&self, pack: usize) -> Result<(), RemoteError> {
        self.remote
            .provider
            .download_to(&self.index.packs[pack].file, &self.path(pack))
    }

    /// Closes any cached handle for `pack` and deletes its `incoming/` file.
    /// Removes a ready pack from `self.packs` so an unexpected later repair
    /// (e.g. a torn local object) can re-download it cleanly on demand.
    fn evict_pack(&mut self, pack: usize) -> Result<(), RemoteError> {
        if self.packs.get(&pack) != Some(&PackStatus::Ready) {
            return Ok(());
        }
        if let Some(pos) = self.handles.iter().position(|(id, _)| *id == pack) {
            self.handles.remove(pos);
        }
        self.packs.remove(&pack);
        let path = self.path(pack);
        match std::fs::remove_file(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        #[cfg(test)]
        TEST_INCOMING_PROBE.with(|cell| {
            if let Some(probe) = cell.borrow_mut().as_mut() {
                probe.evictions += 1;
                probe
                    .incoming_after_eviction
                    .push(dir_usage(&self.incoming).0);
            }
        });
        Ok(())
    }

    /// Records that `reference` is now installed locally, decrementing every
    /// pack that held it and evicting any pack with no remaining needed entries.
    fn note_installed(
        &mut self,
        reference: &ObjectRef,
        used_pack: usize,
    ) -> Result<(), RemoteError> {
        if self.missing.remove(reference)
            && let Some(locations) = self.index.locations.get(reference)
        {
            for &(pack, _) in locations {
                self.remaining[pack] = self.remaining[pack].saturating_sub(1);
                if self.remaining[pack] == 0 && !self.lazily_downloaded.contains(&pack) {
                    self.evict_pack(pack)?;
                }
            }
        } else if self.remaining[used_pack] == 0 && !self.lazily_downloaded.contains(&used_pack) {
            self.evict_pack(used_pack)?;
        }
        Ok(())
    }

    fn release_handles(&mut self) {
        self.handles.clear();
    }

    #[cfg(test)]
    fn record_peak_combined(&self) {
        TEST_INCOMING_PROBE.with(|cell| {
            if let Some(probe) = cell.borrow_mut().as_mut() {
                let combined = dir_usage(&self.incoming)
                    .0
                    .saturating_add(self.installed_bytes);
                probe.installed_bytes = self.installed_bytes;
                probe.peak_combined_bytes = probe.peak_combined_bytes.max(combined);
            }
        });
    }

    fn opened(
        &mut self,
        pack: usize,
        result: Result<(), RemoteError>,
        from_prefetch: bool,
    ) -> Result<(), RemoteError> {
        let status = match result {
            Ok(()) => {
                self.downloaded += 1;
                self.downloaded_bytes += self.index.packs[pack].file.size().unwrap_or(0);
                if from_prefetch {
                    self.prefetched[pack] = true;
                }
                PackStatus::Ready
            }
            Err(RemoteError::Integrity(message)) => {
                self.remote.note(&format!("warning: {message}"));
                self.damaged_on_download[pack] = true;
                PackStatus::Damaged
            }
            Err(error) => return Err(error),
        };
        self.packs.insert(pack, status);
        Ok(())
    }

    /// Returns a handle to a downloaded pack, opening it on demand and
    /// evicting the least recently used handle before opening when full.
    fn handle(&mut self, pack: usize) -> Result<&File, RemoteError> {
        if let Some(pos) = self.handles.iter().position(|(id, _)| *id == pack) {
            if pos + 1 != self.handles.len() {
                let entry = self.handles.remove(pos).expect("position in bounds");
                self.handles.push_back(entry);
            }
            return Ok(&self.handles.back().expect("cache non-empty").1);
        }
        while self.handles.len() >= self.max_handles {
            self.handles.pop_front();
        }
        let file = File::open(self.path(pack))?;
        self.handles.push_back((pack, file));
        #[cfg(test)]
        {
            self.peak_handles = self.peak_handles.max(self.handles.len());
            TEST_PEAK_PACK_HANDLES.with(|peak| peak.set(peak.get().max(self.peak_handles)));
            TEST_PACK_OPENS.with(|opens| opens.set(opens.get() + 1));
        }
        Ok(&self.handles.back().expect("just pushed").1)
    }

    /// Downloads packs in parallel; a pack failing verification is skipped
    /// and its objects are taken from other packs.
    fn prefetch(&mut self, packs: &[usize]) -> Result<(), RemoteError> {
        if packs.is_empty() {
            return Ok(());
        }
        self.check_free_space(packs)?;
        self.remote
            .note(&format!("downloading {} pack(s)", packs.len()));
        let results = parallel_map(packs, DOWNLOAD_PARALLELISM, &|&pack| self.download(pack));
        first_fatal(&results)?;
        for (&pack, result) in packs.iter().zip(results) {
            if let Some(result) = result {
                self.opened(pack, result, true)?;
            }
        }
        Ok(())
    }

    fn ensure(&mut self, reference: ObjectRef) -> Result<(), RemoteError> {
        if replica::object_exists(self.base, self.pin, &reference)?
            && !self.remove_damaged(&reference)?
        {
            return Ok(());
        }
        let locations = self.index.locations.get(&reference).ok_or_else(|| {
            RemoteError::NotFound(format!(
                "the remote closure is incomplete: object {} is in no intact pack",
                hex(reference.id())
            ))
        })?;
        // Prefer packs already downloaded in incoming/ so a duplicated object
        // never triggers a lazy download of a skipped pack unnecessarily.
        let mut already_ready_packs = Vec::new();
        for &(pack, slot) in locations {
            if self.packs.get(&pack) != Some(&PackStatus::Ready) {
                continue;
            }
            if !already_ready_packs.contains(&pack) {
                already_ready_packs.push(pack);
            }
            if self.try_install_from_pack(reference, pack, slot)? {
                return Ok(());
            }
        }
        for &(pack, slot) in locations {
            if already_ready_packs.contains(&pack) {
                continue;
            }
            if !self.packs.contains_key(&pack) {
                self.check_free_space(&[pack])?;
                let result = self.download(pack);
                self.opened(pack, result, false)?;
                self.lazily_downloaded.insert(pack);
            }
            if self.packs.get(&pack) != Some(&PackStatus::Ready) {
                continue;
            }
            if self.try_install_from_pack(reference, pack, slot)? {
                return Ok(());
            }
        }
        Err(RemoteError::Integrity(format!(
            "no intact remote copy of object {} exists",
            hex(reference.id())
        )))
    }

    fn try_install_from_pack(
        &mut self,
        reference: ObjectRef,
        pack: usize,
        slot: usize,
    ) -> Result<bool, RemoteError> {
        let entry = &self.index.packs[pack].entries[slot];
        let mut bytes = vec![0u8; entry.len as usize];
        self.handle(pack)?.read_exact_at(&mut bytes, entry.offset)?;
        if replica::ciphertext_digest(&bytes) != *reference.digest() {
            self.remote.note(&format!(
                "warning: pack {} holds a damaged copy of object {}",
                self.index.packs[pack].file.name,
                hex(reference.id())
            ));
            return Ok(false);
        }
        if replica::install_ciphertext(self.base, self.pin, &reference, &bytes)? {
            self.installed += 1;
            self.installed_from_pack[pack] += 1;
            #[cfg(test)]
            {
                self.installed_bytes += bytes.len() as u64;
                self.record_peak_combined();
            }
        }
        self.note_installed(&reference, pack)?;
        Ok(true)
    }

    /// Computes the updated `PackCache` after a successful pull or bootstrap,
    /// pruning any pack name that is no longer listed intact in `self.index`.
    fn updated_pack_cache(&self, previous: &PackCache) -> PackCache {
        let mut next = PackCache::default();
        next.compensated_damaged = previous.compensated_damaged.clone();
        for (pack, remote_pack) in self.index.packs.iter().enumerate() {
            let name = &remote_pack.file.name;
            if self.damaged_on_download[pack] || self.lazily_downloaded.contains(&pack) {
                continue;
            }
            if self.skipped[pack] {
                if previous.present_packs.contains(name) {
                    next.orphan_packs.remove(name);
                    next.present_packs.insert(name.clone());
                } else if previous.orphan_packs.contains(name) && !next.present_packs.contains(name)
                {
                    next.orphan_packs.insert(name.clone());
                }
                continue;
            }
            if self.remaining[pack] == 0 {
                next.orphan_packs.remove(name);
                next.present_packs.insert(name.clone());
            } else if self.prefetched[pack]
                && self.installed_from_pack[pack] == 0
                && self.remaining[pack] == self.initial_remaining[pack]
                && !next.present_packs.contains(name)
            {
                next.orphan_packs.insert(name.clone());
            }
        }
        next
    }

    /// Removes a local copy of `reference` whose bytes miss its authenticated
    /// digest, as a crash between an install and its barrier can leave it,
    /// after keeping those bytes as evidence. Whether it was removed.
    fn remove_damaged(&self, reference: &ObjectRef) -> Result<bool, RemoteError> {
        let name = hex(reference.id());
        let mut kept = None;
        let removed =
            replica::remove_damaged_object(self.base, self.pin, reference, &mut |bytes| {
                ensure_private_dir(&self.damaged)?;
                let stamp = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos();
                let path = self.damaged.join(format!("{name}.{stamp}.z2"));
                write_private_file(&path, bytes)?;
                kept = Some((path, bytes.len()));
                Ok(())
            })?;
        if removed && let Some((path, len)) = kept {
            telemetry::counter("remote.damaged_objects_replaced", 1);
            self.remote.note(&format!(
                "warning: local object {name} was damaged; kept its {len} bytes at {} and \
                 installing the authenticated copy",
                path.display()
            ));
        }
        Ok(removed)
    }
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

/// The remote store's `_kdf.json`, which gives a new replica its key, with the
/// layout that vouches for it.
pub(crate) struct RemoteKdf {
    layout: Layout,
    pub(crate) bytes: Vec<u8>,
}

/// Reads the exact `_kdf.json` the remote marker commits to.
pub(crate) fn remote_kdf(remote: &Remote<'_>) -> Result<RemoteKdf, RemoteError> {
    let listing = remote.provider.list(remote.folder_id)?;
    let layout = read_layout(remote, &listing)?.ok_or_else(no_remote_store)?;
    let file = match listing.iter().find(|file| file.id == layout.kdf_file) {
        Some(file) => file.clone(),
        None => remote.provider.get(&layout.kdf_file)?,
    };
    let bytes = remote.provider.download_bytes(&file, MAX_SMALL_FILE)?;
    if !layout.holds_kdf(&bytes) {
        return Err(RemoteError::Integrity(format!(
            "the remote {KDF_NAME} does not match its marker"
        )));
    }
    Ok(RemoteKdf { layout, bytes })
}

/// The exact bytes of the head's root record.
fn head_bytes(remote: &Remote<'_>, head: &RemoteHead) -> Result<Vec<u8>, RemoteError> {
    match &head.bytes {
        Some(bytes) => Ok(bytes.clone()),
        None => remote
            .provider
            .download_bytes(&head.record, MAX_ROOT_RECORD),
    }
}

/// Fills the empty directory `base` with a complete replica of the remote
/// head. A pending marker makes an interrupted bootstrap resumable and keeps
/// the half-filled directory from being mounted.
pub(crate) fn bootstrap(
    remote: &Remote<'_>,
    base: &Path,
    display: &str,
    key: &StoreKey,
    kdf: &RemoteKdf,
    state: &mut RemoteState,
) -> Result<PullReport, RemoteError> {
    let started = Instant::now();
    let result = bootstrap_unrecorded(remote, base, display, key, kdf, state);
    record_transfer(&BOOTSTRAP, started, pulled(&result));
    result
}

fn bootstrap_unrecorded(
    remote: &Remote<'_>,
    base: &Path,
    display: &str,
    key: &StoreKey,
    kdf: &RemoteKdf,
    state: &mut RemoteState,
) -> Result<PullReport, RemoteError> {
    let layout = &kdf.layout;
    let kdf_bytes = kdf.bytes.as_slice();
    remember_layout(state, Some(layout))?;
    let pending = base.join(PULL_PENDING_FILE);
    let resuming = entry_exists(&pending)?;
    if resuming && let Some(root) = replica::read_root_bytes(base)? {
        // The root was published just before an interruption.
        replica::prepare_bootstrap(base, kdf_bytes)?;
        let pin = NamespacePin::capture(base)?;
        let objects = Objects {
            base_path: base,
            key,
            pin: &pin,
        };
        let head = replica::finish_bootstrap(objects, &root)?;
        finish_pending(base, &pending)?;
        state.clear_incoming()?;
        state.clear_pack_cache()?;
        return Ok(PullReport {
            outcome: PullOutcome::Bootstrapped,
            number: head.number(),
            ..PullReport::default()
        });
    }
    let roots = remote.provider.list(&layout.roots)?;
    let found = remote_head(
        remote,
        layout,
        roots,
        key,
        &[],
        Some(|message| RemoteError::Auth(format!("{message}; check the passphrase"))),
    )?
    .head
    .ok_or_else(|| RemoteError::NotFound("the remote holds no generation yet".to_string()))?;
    refuse_forks(&found)?;
    if !resuming {
        if std::fs::read_dir(base)?.next().is_some() {
            return Err(RemoteError::Conflict(format!(
                "{display} is not empty; a first pull needs an empty directory"
            )));
        }
        state.clear_pack_cache()?;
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
    replica::prepare_bootstrap(base, kdf_bytes)?;
    let pin = NamespacePin::capture(base)?;
    let index = remote_index(remote, remote.provider.list(&layout.packs)?, state, false)?;
    let mut fetcher = Fetcher::new(
        remote,
        &index,
        state.incoming_dir(),
        state.damaged_dir(),
        base,
        &pin,
    );
    let empty_cache = PackCache::default();
    let wanted = fetcher.plan_wanted(resuming, &empty_cache)?;
    fetcher.prefetch(&wanted)?;
    let objects = Objects {
        base_path: base,
        key,
        pin: &pin,
    };
    let mut walker = ClosureWalker::new(objects);
    let mut ensure =
        |reference: ObjectRef, _bound: u64| fetcher.ensure(reference).map_err(std::io::Error::from);
    let generations = match walker.chain(found.generation, ChainBase::Origin, &mut ensure)? {
        ChainOutcome::Extends(generations) => generations,
        ChainOutcome::Diverged => {
            return Err(RemoteError::Integrity(
                "the remote lineage does not reach its origin".to_string(),
            ));
        }
    };
    check_chain_head(&generations, &found)?;
    for info in &generations {
        walker.generation(info, &mut ensure)?;
    }
    drop(walker);
    fetcher.release_handles();
    replica::sync_installed(base, &pin)?;
    let root = head_bytes(remote, &found)?;
    let head = replica::finish_bootstrap(objects, &root)?;
    if head.generation != found.generation {
        return Err(RemoteError::Integrity(
            "the published bootstrap root names another generation".to_string(),
        ));
    }
    let report = PullReport {
        outcome: PullOutcome::Bootstrapped,
        number: head.number(),
        previous: None,
        generations: generations.len(),
        objects: fetcher.installed,
        packs: fetcher.downloaded,
        bytes: fetcher.downloaded_bytes,
    };
    finish_pending(base, &pending)?;
    #[cfg(test)]
    record_incoming_before_clear(&state.incoming_dir());
    state.clear_incoming()?;
    record_synced(
        state,
        display,
        head.number(),
        &head.generation,
        &found.record,
    )?;
    let next_cache = fetcher.updated_pack_cache(&empty_cache);
    state.save_pack_cache(&next_cache)?;
    Ok(report)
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
}

pub(crate) fn status(
    remote: &Remote<'_>,
    local: &LocalStore<'_>,
    state: &mut RemoteState,
) -> Result<StatusReport, RemoteError> {
    let head = local.head()?.state;
    let mut report = StatusReport {
        local: head.number(),
        remote: None,
        relation: Relation::NoRemoteStore,
        packs: 0,
        pack_bytes: 0,
        damaged: 0,
        damaged_roots: 0,
        queued: state.outgoing_packs()?.len(),
        synced: state.record.synced.clone(),
    };
    let Some(Snapshot {
        layout,
        roots,
        packs,
        ..
    }) = snapshot(remote, state, true)?
    else {
        return Ok(report);
    };
    if !layout.holds_kdf(local.kdf_bytes) {
        report.relation = Relation::DifferentStore;
        return Ok(report);
    }
    let index = remote_index(remote, packs_listing(remote, &layout, packs)?, state, false)?;
    report.packs = index.packs.len();
    report.pack_bytes = index.bytes;
    report.damaged = index.damaged.len();
    let roots = remote_head(
        remote,
        &layout,
        roots,
        local.key,
        &known_records(remote, &layout, &state.record)?,
        None,
    )?;
    report.damaged_roots = roots.damaged.len();
    let Some(found) = roots.head else {
        report.relation = Relation::RemoteEmpty;
        return Ok(report);
    };
    report.remote = Some(found.number);
    report.relation = relate(local, &head, &found)?;
    Ok(report)
}

fn relate(
    local: &LocalStore<'_>,
    head: &CommitState,
    found: &RemoteHead,
) -> Result<Relation, RemoteError> {
    Ok(if found.rivals > 0 {
        Relation::Forked
    } else if found.generation == head.generation {
        Relation::Equal
    } else if found.number > head.number() {
        Relation::RemoteAhead
    } else {
        match ClosureWalker::new(local.objects()).chain(
            head.generation,
            ChainBase::Ancestor {
                number: found.number,
                reference: found.generation,
            },
            &mut |_, _| Ok(()),
        ) {
            Ok(ChainOutcome::Extends(_)) => Relation::LocalAhead,
            Ok(ChainOutcome::Diverged) => Relation::Diverged,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(RemoteError::Local(format!(
                    "local history between remote generation {} and local origin checkpoint was compacted; restore the GC quarantine or sync from a replica holding that range",
                    found.number
                )));
            }
            Err(error) => return Err(error.into()),
        }
    })
}

/// What a periodic check during a mount learned.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Watch {
    pub(crate) relation: Relation,
    pub(crate) remote: Option<u64>,
    pub(crate) local: u64,
}

/// A cheap check for another writer: it lists the folder and `roots/`,
/// never `packs/`, and reads only root records it has not seen.
pub(crate) fn watch(
    remote: &Remote<'_>,
    local: &LocalStore<'_>,
    state: &mut RemoteState,
) -> Result<Watch, RemoteError> {
    let head = local.head()?.state;
    let mut watch = Watch {
        relation: Relation::NoRemoteStore,
        remote: None,
        local: head.number(),
    };
    let Some(Snapshot { layout, roots, .. }) = snapshot(remote, state, false)? else {
        return Ok(watch);
    };
    if !layout.holds_kdf(local.kdf_bytes) {
        watch.relation = Relation::DifferentStore;
        return Ok(watch);
    }
    let Some(found) = remote_head(
        remote,
        &layout,
        roots,
        local.key,
        &known_records(remote, &layout, &state.record)?,
        None,
    )?
    .head
    else {
        watch.relation = Relation::RemoteEmpty;
        return Ok(watch);
    };
    watch.remote = Some(found.number);
    watch.relation = relate(local, &head, &found)?;
    Ok(watch)
}

#[derive(Debug, Default)]
pub(crate) struct VerifyReport {
    pub(crate) number: Option<u64>,
    pub(crate) generations: usize,
    pub(crate) objects: usize,
    pub(crate) packs: usize,
    pub(crate) bytes: u64,
    /// Every finding; an empty list means the remote verified completely.
    pub(crate) problems: Vec<String>,
}

/// Audits the remote: layout, root records, fresh pack headers and, through
/// the local replica, that every object of the remote head's closure is in
/// an intact pack. `full` downloads every pack and checks each object's
/// digest.
pub(crate) fn verify(
    remote: &Remote<'_>,
    local: &LocalStore<'_>,
    state: &RemoteState,
    full: bool,
) -> Result<VerifyReport, RemoteError> {
    let listing = remote.provider.list(remote.folder_id)?;
    let layout = read_layout(remote, &listing)?.ok_or_else(no_remote_store)?;
    if !layout.holds_kdf(local.kdf_bytes) {
        return Err(RemoteError::Diverged(
            "the remote folder holds a store with different key material".to_string(),
        ));
    }
    let mut report = VerifyReport::default();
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
    let epochs = gc::read_remote_epochs(
        remote,
        &listing,
        &layout.kdf_md5,
        local.key,
        &mut epoch_cache,
    )?;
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
        report.number = Some(found.number);
        if found.rivals > 0 {
            report.problems.push(format!(
                "{} different generations are published as number {}",
                found.rivals + 1,
                found.number
            ));
        }
        if replica::object_exists(local.base, local.pin, &found.generation)? {
            let mut walker = ClosureWalker::new(local.objects());
            let mut missing = 0usize;
            let mut seen = HashSet::new();
            let mut check = |reference: ObjectRef, _bound: u64| -> std::io::Result<()> {
                if seen.insert(reference) && !index.contains(&reference) {
                    missing += 1;
                }
                Ok(())
            };
            let ChainOutcome::Extends(generations) =
                walker.chain(found.generation, ChainBase::Origin, &mut check)?
            else {
                return Err(RemoteError::Integrity(
                    "the remote lineage does not reach its origin".to_string(),
                ));
            };
            check_chain_head(&generations, found)?;
            for info in &generations {
                walker.generation(info, &mut check)?;
            }
            report.generations = generations.len();
            report.objects = seen.len();
            if missing > 0 {
                report.problems.push(format!(
                    "{missing} objects of generation {} are in no intact pack",
                    found.number
                ));
            }
        } else {
            report.problems.push(format!(
                "the local replica lacks remote generation {}; pull to verify its closure",
                found.number
            ));
        }
    }
    if full {
        let incoming = state.incoming_dir();
        // The state lock excludes other audits. Reap only our interrupted
        // scratch files, never the resumable .zpk files next to them.
        for entry in std::fs::read_dir(&incoming)? {
            let entry = entry?;
            if entry
                .file_name()
                .to_str()
                .and_then(|name| name.strip_prefix(VERIFY_PREFIX))
                .and_then(unhex::<16>)
                .is_some()
                && entry.file_type()?.is_file()
            {
                std::fs::remove_file(entry.path())?;
            }
        }
        let packs: Vec<&RemotePack> = index.packs.iter().collect();
        let results = parallel_map(&packs, DOWNLOAD_PARALLELISM, &|pack| {
            verify_pack(remote.provider, pack, &incoming)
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

/// Flat local scratch filename under `incoming/` for one remote pack id.
/// Preserves `<id>.zpk` for flat Drive ids and hashes path-style provider ids
/// (such as `disk:/...`) so slashes never become local subdirectories.
pub(crate) fn incoming_pack_path(incoming: &Path, file_id: &str) -> PathBuf {
    if valid_gdrive_id(file_id) {
        incoming.join(format!("{file_id}.zpk"))
    } else {
        use sha2::{Digest, Sha256};
        let digest = Sha256::digest(file_id.as_bytes());
        incoming.join(format!("{}.zpk", hex(&digest[..16])))
    }
}

const VERIFY_PREFIX: &str = ".verify-";

/// Downloads one pack, checks every entry's digest, and deletes the copy.
fn verify_pack(
    provider: &dyn RemoteProvider,
    pack: &RemotePack,
    incoming: &Path,
) -> Result<Vec<String>, RemoteError> {
    // Both providers resume from an existing file. Never audit a prior
    // download or consume the prefix saved by an interrupted pull.
    let mut nonce = [0; 16];
    crate::crypto::fill_random(&mut nonce);
    let path = incoming.join(format!("{VERIFY_PREFIX}{}", hex(&nonce)));
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)?;
    let result = (|| -> Result<Vec<String>, RemoteError> {
        provider.download_to(&pack.file, &path)?;
        let file = File::open(&path)?;
        let mut problems = Vec::new();
        for entry in &pack.entries {
            let mut bytes = vec![0u8; entry.len as usize];
            file.read_exact_at(&mut bytes, entry.offset)?;
            if replica::ciphertext_digest(&bytes) != *entry.reference.digest() {
                problems.push(format!(
                    "pack {} holds a damaged copy of object {}",
                    pack.file.name,
                    hex(entry.reference.id())
                ));
            }
        }
        Ok(problems)
    })();
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    result
}

#[cfg(test)]
#[path = "sync_tests.rs"]
pub(crate) mod tests;
