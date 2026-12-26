// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, PoisonError, RwLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use fuser::{
    FileAttr, FileHandle, FileType, Filesystem, FopenFlags, Generation, INodeNo, ReplyAttr,
    ReplyCreate, ReplyData, ReplyDirectory, ReplyEmpty, ReplyEntry, ReplyOpen, ReplyStatfs,
    ReplyWrite, Request,
};

use crate::crypto::{StoreKey, UnlockError};
use crate::store::content::{self, ChunkUpdate, FileContent};
use crate::store::index::{FileIndex, InodeEntry, InodeKind};
use crate::store::saves::{SaveFailure, Saves};
use crate::store::{self, Note, Saved, Store};

macro_rules! trace {
    ($($arg:tt)*) => {{
        if cfg!(debug_assertions) {
            eprintln!($($arg)*);
        }
    }};
}

const TTL: Duration = Duration::from_secs(1);
const BLKSIZE: u32 = 4096;
const NAME_MAX: usize = 255;
const DEBOUNCE_QUIET_INTERVAL: Duration = Duration::from_secs(5);
const MAX_DIRTY_INTERVAL: Duration = Duration::from_secs(30);
/// Unsaved file contents are kept in memory up to this many bytes.
const DIRTY_BYTE_LIMIT: usize = 64 * 1024 * 1024;
/// Unsaved changes may concern at most this many files and directories.
const DIRTY_INODE_LIMIT: usize = 4096;

#[derive(Clone, Copy, Debug)]
struct DirtyTiming {
    first: Instant,
    last: Instant,
}

impl DirtyTiming {
    fn new(now: Instant) -> Self {
        Self {
            first: now,
            last: now,
        }
    }

    /// After a quiet interval, but never later than the maximum age. Otherwise
    /// a program that keeps writing would keep its changes in memory forever.
    fn due(self) -> Instant {
        (self.last + DEBOUNCE_QUIET_INTERVAL).min(self.first + MAX_DIRTY_INTERVAL)
    }
}

#[derive(Debug)]
struct DirtyFile {
    base: FileContent,
    base_size: u64,
    logical_size: u64,
    /// The earliest acknowledged shrink since `base`. Bytes at and after
    /// this point remain logically zero even if the file is grown again before
    /// the overlay is materialized.
    discard_from: Option<u64>,
    chunks: BTreeMap<u64, Vec<u8>>,
}

impl DirtyFile {
    fn new(base: FileContent, base_size: u64) -> Self {
        Self {
            base,
            base_size,
            logical_size: base_size,
            discard_from: None,
            chunks: BTreeMap::new(),
        }
    }

    fn is_unchanged(&self) -> bool {
        self.chunks.is_empty() && self.discard_from.is_none() && self.logical_size == self.base_size
    }

    fn visible_base_size(&self) -> u64 {
        self.base_size
            .min(self.discard_from.unwrap_or(self.base_size))
    }

    /// Bytes of the unsaved chunks.
    fn bytes(&self) -> usize {
        self.chunks.values().map(Vec::len).sum()
    }

    /// Where `chunk` starts, and how many bytes the last save has for it.
    fn visible_base_chunk(&self, chunk: u64) -> std::io::Result<(u64, usize)> {
        let offset = chunk
            .checked_mul(store::CHUNK_SIZE as u64)
            .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EFBIG))?;
        let len = self
            .visible_base_size()
            .saturating_sub(offset)
            .min(store::CHUNK_SIZE as u64);
        Ok((offset, len as usize))
    }

    fn load_visible_base_chunk(&self, saves: &Saves, chunk: u64) -> std::io::Result<Vec<u8>> {
        let (offset, len) = self.visible_base_chunk(chunk)?;
        if len == 0 {
            return Ok(Vec::new());
        }
        content::read_range(saves, &self.base, self.base_size, offset, len)
    }

    fn reserve_compact_chunk(chunk: &mut Vec<u8>, required_len: usize) -> std::io::Result<()> {
        if required_len > store::CHUNK_SIZE {
            return Err(std::io::Error::from_raw_os_error(libc::EFBIG));
        }
        if required_len == 0 {
            return Ok(());
        }
        if chunk.capacity() >= required_len {
            return Ok(());
        }
        // A small first allocation plus capped doubling avoids both the old
        // eager 4 MiB tail and quadratic copying under sequential appends.
        let target_capacity = required_len
            .max(4 * 1024)
            .max(chunk.capacity().saturating_mul(2))
            .min(store::CHUNK_SIZE);
        chunk
            .try_reserve_exact(target_capacity.saturating_sub(chunk.len()))
            .map_err(|_| std::io::Error::from_raw_os_error(libc::ENOMEM))
    }

    /// Adds `data` at `offset` and returns how many bytes of memory this took.
    fn write(&mut self, saves: &Saves, offset: u64, data: &[u8]) -> std::io::Result<usize> {
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EFBIG))?;
        let first = offset / store::CHUNK_SIZE as u64;
        let last = (end - 1) / store::CHUNK_SIZE as u64;
        // Chunk, first written byte in it, and the byte after the last one.
        let mut parts = Vec::with_capacity((last - first + 1) as usize);
        let mut planned = 0usize;
        while planned < data.len() {
            let absolute = offset
                .checked_add(planned as u64)
                .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EFBIG))?;
            let chunk_index = absolute / store::CHUNK_SIZE as u64;
            let within = (absolute % store::CHUNK_SIZE as u64) as usize;
            let take = (store::CHUNK_SIZE - within).min(data.len() - planned);
            parts.push((chunk_index, within, within + take));
            planned += take;
        }

        // Read every missing chunk and reserve all memory before anything
        // changes, so that a failed write leaves the file as it was. A short
        // chunk stays short: a one-byte file does not take 4 MiB.
        let mut added = 0;
        let mut staged = Vec::new();
        for &(chunk_index, start, end) in &parts {
            if self.chunks.contains_key(&chunk_index) {
                continue;
            }
            if self.visible_base_size() > 0 {
                content::check_change(saves, &self.base, chunk_index)?;
            }
            let (_, base_len) = self.visible_base_chunk(chunk_index)?;
            // Nothing of the old chunk stays if the write covers all of it.
            let mut chunk = if start == 0 && end >= base_len {
                Vec::new()
            } else {
                self.load_visible_base_chunk(saves, chunk_index)?
            };
            if chunk.len() < end {
                Self::reserve_compact_chunk(&mut chunk, end)?;
                chunk.resize(end, 0);
            }
            added += chunk.len();
            staged.push((chunk_index, chunk));
        }
        for &(chunk_index, _, end) in &parts {
            let Some(chunk) = self.chunks.get_mut(&chunk_index) else {
                continue;
            };
            if chunk.len() < end {
                Self::reserve_compact_chunk(chunk, end)?;
                added += end - chunk.len();
            }
        }
        self.chunks.extend(staged);

        let mut consumed = 0;
        for (chunk_index, start, end) in parts {
            let chunk = self
                .chunks
                .get_mut(&chunk_index)
                .ok_or_else(|| std::io::Error::other("staged dirty chunk is missing"))?;
            if chunk.len() < end {
                chunk.resize(end, 0);
            }
            let next = consumed + end - start;
            chunk[start..end].copy_from_slice(&data[consumed..next]);
            consumed = next;
        }
        self.logical_size = self.logical_size.max(end);
        Ok(added)
    }

    /// Reads what a save needs after a shrink to `new_size`, so that damaged
    /// data fails the shrink instead of every later save. Returns how
    /// many bytes of memory this took.
    fn prepare_truncate(&mut self, saves: &Saves, new_size: u64) -> std::io::Result<usize> {
        if new_size == 0 || new_size >= self.visible_base_size() {
            return Ok(0);
        }
        content::check_change(saves, &self.base, (new_size - 1) / store::CHUNK_SIZE as u64)?;
        let chunk = new_size / store::CHUNK_SIZE as u64;
        let tail = (new_size % store::CHUNK_SIZE as u64) as usize;
        if tail == 0 || self.chunks.contains_key(&chunk) {
            return Ok(0);
        }
        let (offset, _) = self.visible_base_chunk(chunk)?;
        let bytes = content::read_range(saves, &self.base, self.base_size, offset, tail)?;
        let added = bytes.len();
        self.chunks.insert(chunk, bytes);
        Ok(added)
    }

    /// Returns how many bytes of memory this freed.
    fn truncate(&mut self, new_size: u64) -> usize {
        if new_size >= self.logical_size {
            self.logical_size = new_size;
            return 0;
        }
        let before = self.bytes();
        self.discard_from = Some(
            self.discard_from
                .map_or(new_size, |discard| discard.min(new_size)),
        );
        self.logical_size = new_size;
        let first_removed = new_size.div_ceil(store::CHUNK_SIZE as u64);
        self.chunks.retain(|chunk, _| *chunk < first_removed);
        let tail = (new_size % store::CHUNK_SIZE as u64) as usize;
        if tail != 0
            && let Some(chunk) = self.chunks.get_mut(&(new_size / store::CHUNK_SIZE as u64))
        {
            // The bytes after the new end must not come back when the file
            // grows again.
            chunk.truncate(tail);
        }
        before - self.bytes()
    }
}

#[derive(Default, Debug)]
struct DirtyOverlay {
    files: BTreeMap<u64, DirtyFile>,
    /// Bytes of all unsaved chunks.
    bytes: usize,
}

impl DirtyOverlay {
    fn remove_inode(&mut self, ino: u64) {
        if let Some(file) = self.files.remove(&ino) {
            self.bytes = self.bytes.saturating_sub(file.bytes());
        }
    }
}

fn ensure_new_store_directory_empty(base_path: &std::path::Path) -> Result<(), String> {
    let entries = fs::read_dir(base_path)
        .map_err(|e| format!("cannot inspect new store {}: {e}", base_path.display()))?;
    let mut unexpected = Vec::new();
    for entry in entries {
        let name = entry
            .map_err(|e| {
                format!(
                    "cannot inspect an entry in new store {}: {e}",
                    base_path.display()
                )
            })?
            .file_name();
        unexpected.push(name);
        if unexpected.len() == 5 {
            break;
        }
    }
    if unexpected.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "refusing to initialize a new store in {} because it is not empty (found {:?}); wait for cloud sync to finish or choose a new empty backing directory",
            base_path.display(),
            unexpected
        ))
    }
}

/// Whether `name` looks like a second copy of a part of the store, or like a
/// part of a store of an older version.
fn is_unexpected_control_name(name: &str) -> bool {
    if name == "_kdf.json" || name == store::STORE_DIR {
        return false;
    }
    let lower = name.to_ascii_lowercase();
    ["_kdf", "zdrive-v", "_index", "_root", "_write", "_z3-"]
        .iter()
        .any(|marker| lower.contains(marker))
}

/// Return `false` only when the directory entry itself is absent. Unlike
/// `Path::try_exists`, this does not follow a dangling symlink and accidentally
/// classify ambiguous provider materialization as absence.
pub(crate) fn backing_entry_exists(path: &Path) -> std::io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

/// Refuses a store with a second copy of its key file or directory, for example
/// `_kdf 2.json` or `_zdrive-v4 (conflicted copy)` from a sync program, and
/// with files of older store formats. Choosing one copy could lose the other.
pub(crate) fn ensure_no_head_siblings(base_path: &Path) -> std::io::Result<()> {
    let mut siblings = Vec::new();
    for entry in fs::read_dir(base_path)? {
        let entry = entry?;
        let name = entry.file_name();
        if name.to_str().is_none_or(is_unexpected_control_name) {
            siblings.push(name);
            if siblings.len() == 5 {
                break;
            }
        }
    }
    if siblings.is_empty() {
        return Ok(());
    }
    siblings.sort();
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        format!(
            "possible cloud-conflict backing file(s) found in {}: {:?}; refusing to choose between them or overwrite one of them - stop synchronization, preserve every copy, and reconcile the store before mounting",
            base_path.display(),
            siblings
        ),
    ))
}

// --- FUSE filesystem ---

/// What a rename must restore when the commit that should make it durable
/// fails.
struct ReplacedTarget {
    ino: u64,
    entry: InodeEntry,
    /// An open file stays usable without its name.
    open: bool,
    source: u64,
    source_ctime_ns: i64,
}

pub(crate) struct FsInner {
    pub(crate) base_path: PathBuf,
    pub(crate) key: StoreKey,
    pub(crate) state: RwLock<FileIndex>,
    /// Files without a name that are still open. No save has them, but one may
    /// hold their data, see [`FsInner::files_to_save`]. Dropped on the last
    /// `release`. Lock order: always acquired after `state` if both are held.
    pub(crate) orphan_inodes: RwLock<HashMap<u64, InodeEntry>>,
    pub(crate) store: Store,
    /// The newest save, which the next one continues.
    pub(crate) saved: Mutex<Option<Saved>>,
    /// Remembers the newest save outside the store.
    note: Note,
    /// File contents that no save has yet, limited by [`DIRTY_BYTE_LIMIT`].
    dirty_overlay: Mutex<DirtyOverlay>,
    /// Per-inode open reference count. The last `release` persists the inode's
    /// pending changes.
    pub(crate) open_counts: Mutex<HashMap<u64, u32>>,
    /// Monotonic non-zero FUSE file handle allocator.
    next_fh: AtomicU64,
    /// The exact `_kdf.json` this mount was unlocked with.
    key_file: Vec<u8>,
    pub(crate) read_only: AtomicBool,
    /// Conflicting change by another computer detected after mount. Once latched,
    /// writes and persistence stay disabled until remount even if a provider
    /// later hides the conflicting artifact again.
    persistence_failure: Mutex<Option<String>>,
    /// Set when automatic remote sync finds another writer. New writes fail
    /// with EROFS until remount, while writes already accepted still persist
    /// locally.
    remote_write_block: Mutex<Option<String>>,
    /// Called after every save, with the persistence lock held; automatic
    /// remote sync only queues a push from it.
    commit_observer: OnceLock<Box<dyn Fn() + Send + Sync>>,
    /// Set when the latest save failed but may be on the disk anyway. A rename
    /// that replaced a file must not be undone then.
    failed_save_may_exist: AtomicBool,
    /// Serializes every change of the drive and every save.
    pub(crate) persistence_mutex: Mutex<()>,
    /// Set by metadata-mutating ops; cleared by the debounce thread after flushing.
    index_dirty: AtomicBool,
    dirty_timing: Mutex<Option<DirtyTiming>>,
    /// Signals the debounce thread to wake up (dirty flag set) or shut down (stop flag).
    debounce_notify: Condvar,
    debounce_mutex: Mutex<bool>, // value = stop requested
}

/// Refuses a store without its key file before anything can create a new one.
/// The check does not follow symlinks, so a placeholder of a sync program never
/// looks like a missing file.
pub(crate) fn ensure_controls_have_kdf(base_path: &Path) -> Result<(), String> {
    let exists = |name: &str| {
        backing_entry_exists(&base_path.join(name))
            .map_err(|error| format!("cannot inspect {}: {error}", base_path.join(name).display()))
    };
    if exists(store::STORE_DIR)? && !exists("_kdf.json")? {
        return Err(format!(
            "{} contains encrypted files but no _kdf.json. Without this file nobody can decrypt them. Wait until your sync program has finished, or restore the file",
            base_path.display()
        ));
    }
    Ok(())
}

/// Guards the only place that creates a key file. Encrypted files that a sync
/// program delivers at the last moment belong to another key and must win.
fn ensure_new_kdf_publication_safe(base_path: &Path) -> Result<(), String> {
    let mut found = Vec::new();
    for name in [store::STORE_DIR, "_root.age", "_index.age"] {
        if backing_entry_exists(&base_path.join(name)).map_err(|error| {
            format!(
                "cannot inspect {} before creating the key file: {error}",
                base_path.join(name).display()
            )
        })? {
            found.push(name);
        }
    }
    if found.is_empty() {
        return Ok(());
    }
    Err(format!(
        "encrypted files {found:?} appeared while creating a new drive in {}; refusing to create a key file for them",
        base_path.display()
    ))
}

impl FsInner {
    /// The files whose unsaved data belongs into the next save. That of a file
    /// without a name is only written to make room in memory.
    fn files_to_save(&self, overlay: &DirtyOverlay) -> Vec<u64> {
        let orphans = self.orphan_inodes.read().unwrap();
        let (nameless, mut files): (Vec<_>, Vec<_>) = overlay
            .files
            .keys()
            .copied()
            .partition(|ino| orphans.contains_key(ino));
        let bytes: usize = nameless.iter().map(|ino| overlay.files[ino].bytes()).sum();
        if bytes > DIRTY_BYTE_LIMIT / 2 || nameless.len() > DIRTY_INODE_LIMIT / 2 {
            files.extend(nameless);
        }
        files
    }

    pub(crate) fn persistence_error(&self) -> Option<std::io::Error> {
        match self.persistence_failure.lock() {
            Ok(failure) => failure.as_ref().map(|message| {
                std::io::Error::other(format!("persistence is disabled until remount: {message}"))
            }),
            Err(_) => Some(std::io::Error::other(
                "persistence is disabled until remount: failure-state lock is poisoned",
            )),
        }
    }

    fn latch_persistence_failure(&self, error: std::io::Error) -> std::io::Error {
        let incoming = error.to_string();
        let message = match self.persistence_failure.lock() {
            Ok(mut failure) => failure.get_or_insert(incoming).clone(),
            Err(_) => "failure-state lock is poisoned".to_string(),
        };
        self.read_only.store(true, Ordering::SeqCst);
        std::io::Error::other(format!("persistence is disabled until remount: {message}"))
    }

    /// When the background thread should save, if there is anything to save and
    /// saving is still possible.
    fn save_due(&self) -> Option<Instant> {
        if !self.index_dirty.load(Ordering::Acquire) || self.persistence_error().is_some() {
            return None;
        }
        self.dirty_timing.lock().unwrap().map(DirtyTiming::due)
    }

    /// Refuses new writes until remount because the remote replica moved on
    /// without this mount. Unlike a persistence failure, already accepted
    /// writes still reach the local store. Returns false when writes were
    /// already blocked for a remote reason.
    pub(crate) fn block_writes_for_remote(&self, reason: String) -> bool {
        let first = match self.remote_write_block.lock() {
            Ok(mut block) => {
                let first = block.is_none();
                block.get_or_insert(reason);
                first
            }
            Err(_) => false,
        };
        self.read_only.store(true, Ordering::SeqCst);
        first
    }

    /// Registers the single commit observer. Returns false if one exists.
    pub(crate) fn observe_commits(&self, observer: Box<dyn Fn() + Send + Sync>) -> bool {
        self.commit_observer.set(observer).is_ok()
    }

    /// The exact `_kdf.json` this mount was unlocked with.
    pub(crate) fn key_file(&self) -> &[u8] {
        &self.key_file
    }

    pub(crate) fn saves(&self) -> &Saves {
        self.store.saves()
    }

    fn ensure_writable(&self) -> std::io::Result<()> {
        if let Some(error) = self.persistence_error() {
            return Err(error);
        }
        if self.read_only.load(Ordering::SeqCst) {
            return Err(std::io::Error::from_raw_os_error(libc::EROFS));
        }
        Ok(())
    }

    /// Checks before each save that the store directory is still the same one.
    /// Whether another program added saves is checked when a save starts.
    fn ensure_store_unchanged(&self) -> std::io::Result<()> {
        if let Some(error) = self.persistence_error() {
            return Err(error);
        }
        // Problems with reading can go away. Only a store that did change stops
        // all writes until the next mount.
        if let Err(error) = ensure_no_head_siblings(&self.base_path) {
            if error.kind() == std::io::ErrorKind::AlreadyExists {
                return Err(self.latch_persistence_failure(error));
            }
            return Err(error);
        }
        let kdf_path = self.base_path.join("_kdf.json");
        let key_file = crate::crypto::read_key_file(&self.base_path).map_err(|e| {
            std::io::Error::other(format!(
                "cannot verify KDF metadata {} before commit: {e}",
                kdf_path.display()
            ))
        })?;
        // A sync program may replace the file by deleting and creating it.
        let Some(key_file) = key_file else {
            return Err(std::io::Error::other(format!(
                "KDF metadata {} is missing; nothing was written",
                kdf_path.display()
            )));
        };
        // A passphrase change keeps the store id and the data key.
        let same_store = key_file == self.key_file
            || crate::crypto::KeyFile::parse(&key_file)
                .is_ok_and(|file| file.store_id == self.key.store_id);
        if !same_store {
            return Err(self.inner_latch_error(format!(
                "KDF metadata {} changed externally; refusing to write ciphertext under a key that may no longer match the store",
                kdf_path.display()
            )));
        }
        Ok(())
    }

    fn inner_latch_error(&self, message: String) -> std::io::Error {
        self.latch_persistence_failure(std::io::Error::other(message))
    }
}

/// The `max_write` and `max_readahead` to negotiate at FUSE init: the store's
/// chunk and read bounds.
const MAX_WRITE: u32 = store::CHUNK_SIZE as u32;
const MAX_READAHEAD: u32 = store::MAX_READ as u32;
/// The FUSE kernel ABI's floor, `FUSE_MIN_MAX_WRITE`.
const _: () = assert!(MAX_WRITE >= 4096);

pub struct ZeroTrustFs {
    pub(crate) inner: Arc<FsInner>,
    debounce_thread: Mutex<Option<thread::JoinHandle<()>>>,
}

/// `path` as an operator can find it: the drive runs relative to its store,
/// so a refusal would otherwise name `.`.
fn shown_path(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

/// Report a store that cannot be mounted and end the process.
fn startup_failure(message: impl std::fmt::Display) -> ! {
    eprintln!("zerotrust-drive: error: {message}");
    std::process::exit(1);
}

impl ZeroTrustFs {
    /// Open the store in `base_path`, creating one in an empty directory.
    /// Startup problems are reported and end the process: a drive must never
    /// mount a store it could not authenticate completely.
    ///
    /// `state_dir` is where this computer remembers the newest save of each
    /// store. `accept_older_state` permits a store that lost saves this
    /// computer has seen.
    pub(crate) fn open(
        passphrase: &str,
        base_path: PathBuf,
        state_dir: &Path,
        accept_older_state: bool,
    ) -> Self {
        fs::create_dir_all(&base_path).unwrap_or_else(|error| {
            startup_failure(format!("cannot create {}: {error}", base_path.display()))
        });
        ensure_no_head_siblings(&base_path).unwrap_or_else(|error| startup_failure(error));
        let stored_key_file = crate::crypto::load_key_file(&base_path)
            .unwrap_or_else(|error| startup_failure(format!("invalid KDF metadata: {error}")));
        ensure_controls_have_kdf(&base_path).unwrap_or_else(|error| startup_failure(error));
        if stored_key_file.is_none()
            && let Err(error) = ensure_new_store_directory_empty(&base_path)
        {
            startup_failure(error);
        }
        let (key_file, key, note) = match stored_key_file {
            Some(stored) => {
                let key = stored
                    .file
                    .unlock(passphrase)
                    .unwrap_or_else(|error| match error {
                        // A wrong passphrase stays wrong: a service refuses
                        // instead of restarting.
                        UnlockError::WrongPassphrase => {
                            crate::refusal::exit(crate::refusal::Failure::refused(
                                crate::refusal::Class::Passphrase,
                                format!(
                                    "wrong passphrase: it does not open {}",
                                    shown_path(&base_path).display()
                                ),
                            ))
                        }
                        UnlockError::Failed(error) => {
                            startup_failure(format!("cannot derive encryption key: {error}"))
                        }
                    });
                let note = Note::open(state_dir, &key.store_id, &base_path);
                (stored, key, note)
            }
            None => {
                let key = StoreKey::random();
                let mut note = Note::open(state_dir, &key.store_id, &base_path);
                note.start();
                let created = crate::crypto::create_key_file(&base_path, passphrase, &key, |_| {
                    ensure_new_kdf_publication_safe(&base_path)
                })
                .unwrap_or_else(|error| {
                    startup_failure(format!("cannot create KDF metadata: {error}"))
                });
                (created, key, note)
            }
        };

        let cannot_open = |error: std::io::Error| -> ! {
            startup_failure(format!(
                "cannot open {}: {error}",
                shown_path(&base_path).display()
            ))
        };
        match note.check_empty() {
            Ok(()) => {
                Store::create_directories(&base_path).unwrap_or_else(|error| cannot_open(error));
            }
            Err(error) => {
                let saves = base_path.join(store::STORE_DIR).join(store::SAVES_DIR);
                if !backing_entry_exists(&saves).unwrap_or_else(|error| cannot_open(error)) {
                    cannot_open(error);
                }
            }
        }
        let (store, state) = Store::open_checked(&base_path, &key, &note, accept_older_state)
            .unwrap_or_else(|error| cannot_open(error));
        let (saved, index) = match state {
            Some(state) => (Some(state.saved), state.index),
            None => {
                let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
                (None, FileIndex::empty(uid, gid, now_ns()))
            }
        };

        let is_new = saved.is_none();
        let inner = Arc::new(FsInner {
            base_path,
            key,
            state: RwLock::new(index),
            orphan_inodes: RwLock::new(HashMap::new()),
            store,
            saved: Mutex::new(saved),
            note,
            dirty_overlay: Mutex::new(DirtyOverlay::default()),
            open_counts: Mutex::new(HashMap::new()),
            next_fh: AtomicU64::new(1),
            key_file: key_file.bytes,
            read_only: AtomicBool::new(false),
            persistence_failure: Mutex::new(None),
            remote_write_block: Mutex::new(None),
            commit_observer: OnceLock::new(),
            failed_save_may_exist: AtomicBool::new(false),
            persistence_mutex: Mutex::new(()),
            index_dirty: AtomicBool::new(false),
            dirty_timing: Mutex::new(None),
            debounce_notify: Condvar::new(),
            debounce_mutex: Mutex::new(false),
        });

        let debounce_inner = Arc::clone(&inner);
        let debounce_thread = thread::spawn(move || Self::save_later(&debounce_inner));

        let zfs = Self {
            inner,
            debounce_thread: Mutex::new(Some(debounce_thread)),
        };
        if is_new {
            let _persistence = zfs.inner.persistence_mutex.lock().unwrap();
            zfs.flush_pending_state_locked(true)
                .unwrap_or_else(|error| {
                    startup_failure(format!("cannot save a new drive: {error}"))
                });
        }
        zfs
    }

    /// Saves changes that no close or fsync saved, and syncs the note. Runs in
    /// its own thread until the drive stops.
    fn save_later(inner: &Arc<FsInner>) {
        let mut stop = inner.debounce_mutex.lock().unwrap();
        while !*stop {
            let now = Instant::now();
            let save = inner.save_due();
            let sync = inner.note.sync_due();
            let next = save.into_iter().chain(sync).min();
            match next {
                None => stop = inner.debounce_notify.wait(stop).unwrap(),
                Some(at) if at > now => {
                    stop = inner
                        .debounce_notify
                        .wait_timeout(stop, at - now)
                        .unwrap()
                        .0;
                }
                Some(_) => {
                    drop(stop);
                    if save.is_some_and(|at| at <= now) {
                        let zfs = ZeroTrustFs {
                            inner: Arc::clone(inner),
                            debounce_thread: Mutex::new(None),
                        };
                        // Only the persistence lock lets a change be taken for
                        // saved. Otherwise an fsync could return before this
                        // save is complete.
                        let _persistence = inner.persistence_mutex.lock().unwrap();
                        if let Err(e) = zfs.flush_pending_state_locked(false) {
                            eprintln!("zerotrust-drive: ERROR: debounce flush failed: {e}");
                        }
                    }
                    if sync.is_some_and(|at| at <= now) {
                        inner.note.sync();
                    }
                    stop = inner.debounce_mutex.lock().unwrap();
                }
            }
        }
    }

    /// Like [`Self::open`], with what this computer remembers in the build
    /// directory.
    #[cfg(test)]
    pub(crate) fn new(passphrase: &str, base_path: PathBuf) -> Self {
        Self::open(passphrase, base_path, Path::new("target/test-state"), false)
    }

    fn inode_to_attr(ino: u64, entry: &InodeEntry) -> FileAttr {
        FileAttr {
            ino: INodeNo(ino),
            size: entry.size,
            blocks: entry.size.div_ceil(512),
            atime: system_time(entry.atime_ns),
            mtime: system_time(entry.mtime_ns),
            ctime: system_time(entry.ctime_ns),
            crtime: system_time(entry.ctime_ns),
            kind: file_type(entry.kind),
            perm: entry.perm,
            nlink: entry.nlink,
            uid: entry.uid,
            gid: entry.gid,
            rdev: 0,
            blksize: BLKSIZE,
            flags: 0,
        }
    }

    /// List directory `ino` from the FUSE readdir cookie `offset`, as
    /// `(inode, next offset, kind, name)` tuples in reply order.
    ///
    /// '.' and '..' keep the cookies 1 and 2. A child's cookie is its inode
    /// plus two rather than its position in the directory, because unlink,
    /// rmdir and rename shift later positions between two FUSE_READDIR
    /// calls: a positional cookie then resumes past live entries (so
    /// `remove_dir_all` hits ENOTEMPTY) or lists a renamed entry twice.
    /// Child inodes are at least 2, so child cookies never collide with the
    /// fixed ones, and children are emitted in ascending inode order so the
    /// cookie alone says where to resume.
    pub(crate) fn readdir_entries(
        state: &FileIndex,
        ino: u64,
        offset: u64,
    ) -> Result<Vec<(u64, u64, FileType, &str)>, fuser::Errno> {
        let parent_ino = match state.get(ino) {
            Some(entry) if entry.kind == InodeKind::Directory => entry.parent,
            _ => return Err(fuser::Errno::ENOTDIR),
        };
        let mut entries = Vec::new();
        if offset == 0 {
            entries.push((ino, 1, FileType::Directory, "."));
        }
        if offset <= 1 {
            entries.push((parent_ino, 2, FileType::Directory, ".."));
        }
        let first = offset.saturating_sub(1).max(2);
        entries.extend(state.children(ino, first).filter_map(|(inode, entry)| {
            let cookie = inode.checked_add(2)?;
            Some((inode, cookie, file_type(entry.kind), &*entry.name))
        }));
        Ok(entries)
    }

    fn would_create_directory_cycle(state: &FileIndex, source: u64, new_parent: u64) -> bool {
        let mut current = new_parent;
        let mut visited = HashSet::new();
        loop {
            if current == source {
                return true;
            }
            if !visited.insert(current) {
                // A pre-existing corrupt parent cycle must not be extended.
                return true;
            }
            let Some(entry) = state.get(current) else {
                return false;
            };
            if entry.parent == current {
                return false;
            }
            current = entry.parent;
        }
    }

    // --- Open / release / truncate / fsync core logic ---------------------
    //
    // Extracted from the FUSE handlers so they can be unit-tested without a
    // mount. The handlers are thin wrappers that map the `io::Result` to a
    // FUSE reply (errno = the error's raw OS code, or EIO).

    fn allocate_fh(&self) -> u64 {
        loop {
            let fh = self.inner.next_fh.fetch_add(1, Ordering::Relaxed);
            if fh != 0 {
                return fh;
            }
        }
    }

    /// Counts one more user of an open file and returns a new handle.
    pub(crate) fn open_inode(&self, ino: u64) -> std::io::Result<u64> {
        let _persistence = self.inner.persistence_mutex.lock().unwrap();
        self.file_content(ino)?;
        *self
            .inner
            .open_counts
            .lock()
            .unwrap()
            .entry(ino)
            .or_insert(0) += 1;
        Ok(self.allocate_fh())
    }

    /// Drops one user of an open file. The last one saves its pending changes,
    /// or forgets the file if it has no name any more.
    pub(crate) fn release_inode(&self, ino: u64) -> std::io::Result<()> {
        let _persistence = self.inner.persistence_mutex.lock().unwrap();
        let remaining = {
            let mut counts = self.inner.open_counts.lock().unwrap();
            match counts.get_mut(&ino) {
                Some(c) => {
                    *c = c.saturating_sub(1);
                    let r = *c;
                    if r == 0 {
                        counts.remove(&ino);
                    }
                    r
                }
                None => 0,
            }
        };
        if remaining > 0 {
            return Ok(()); // other handles still hold this inode open
        }
        if self.is_orphan(ino) {
            self.forget_removed_inode(ino);
        }
        if let Some(error) = self.inner.persistence_error() {
            return Err(error);
        }
        // If disk I/O fails, the pending content stays in memory so destroy or
        // a later open/release can retry instead of silently discarding the
        // only copy.
        if self.inode_has_pending_changes_locked(ino) {
            self.flush_pending_state_locked(false)?;
        }
        Ok(())
    }

    /// Whether a write of `len` bytes would exceed the limits for unsaved
    /// changes. `size` is the current size of the file.
    fn write_needs_flush(
        &self,
        ino: u64,
        size: u64,
        offset: u64,
        len: usize,
    ) -> std::io::Result<bool> {
        let end = offset
            .checked_add(len as u64)
            .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EFBIG))?;
        if end == offset {
            return Ok(false);
        }
        let overlay = self.inner.dirty_overlay.lock().unwrap();
        let file = overlay.files.get(&ino);
        if file.is_none() && overlay.files.len() >= DIRTY_INODE_LIMIT {
            return Ok(true);
        }
        let base_size = file.map_or(size, DirtyFile::visible_base_size);
        let chunk_size = store::CHUNK_SIZE as u64;
        let mut added = 0u64;
        for chunk in offset / chunk_size..=(end - 1) / chunk_size {
            let start = chunk * chunk_size;
            let written = (end - start).min(chunk_size);
            added += match file.and_then(|file| file.chunks.get(&chunk)) {
                Some(bytes) => written.saturating_sub(bytes.len() as u64),
                None => written.max(base_size.saturating_sub(start).min(chunk_size)),
            };
        }
        Ok(overlay.bytes as u64 + added > DIRTY_BYTE_LIMIT as u64)
    }

    /// Fails if the drive cannot be changed, and saves first if too many files
    /// and directories have unsaved changes. The caller holds the persistence
    /// lock and no state lock.
    fn begin_change(&self) -> std::io::Result<()> {
        self.inner.ensure_writable()?;
        if self.inner.state.read().unwrap().changed_count() < DIRTY_INODE_LIMIT {
            return Ok(());
        }
        self.flush_pending_state_locked(false)
    }

    /// Contents as of the last save, and the current size, of a file that has a
    /// name or is open.
    fn file_content(&self, ino: u64) -> std::io::Result<(FileContent, u64)> {
        let state = self.inner.state.read().unwrap();
        let orphans = self.inner.orphan_inodes.read().unwrap();
        match state.get(ino).or_else(|| orphans.get(&ino)) {
            Some(entry) if entry.kind == InodeKind::File => Ok((entry.content.clone(), entry.size)),
            Some(_) => Err(std::io::Error::from_raw_os_error(libc::EISDIR)),
            None => Err(std::io::Error::from_raw_os_error(libc::ENOENT)),
        }
    }

    /// Changes the attributes of a file or directory. Those of a file without a
    /// name are never saved.
    fn change_attributes<T>(
        &self,
        ino: u64,
        change: impl FnOnce(&mut InodeEntry) -> T,
    ) -> std::io::Result<T> {
        let mut state = self.inner.state.write().unwrap();
        if let Some(entry) = state.get_mut(ino) {
            let result = change(entry);
            drop(state);
            self.mark_dirty();
            return Ok(result);
        }
        match self.inner.orphan_inodes.write().unwrap().get_mut(&ino) {
            Some(entry) => Ok(change(entry)),
            None => Err(std::io::Error::from_raw_os_error(libc::ENOENT)),
        }
    }

    fn is_open(&self, ino: u64) -> bool {
        self.inner.open_counts.lock().unwrap().contains_key(&ino)
    }

    /// Whether `ino` is an open file that has no name any more.
    fn is_orphan(&self, ino: u64) -> bool {
        self.inner.orphan_inodes.read().unwrap().contains_key(&ino)
    }

    fn has_dirty_inode(&self, ino: u64) -> bool {
        self.inner
            .dirty_overlay
            .lock()
            .unwrap()
            .files
            .contains_key(&ino)
    }

    /// Read a range, including changes that are not saved yet.
    pub(crate) fn read_inode_range(
        &self,
        ino: u64,
        offset: u64,
        requested: usize,
    ) -> std::io::Result<Vec<u8>> {
        if requested > store::MAX_READ {
            return Err(std::io::Error::from_raw_os_error(libc::EFBIG));
        }
        let persistence = self.inner.persistence_mutex.lock().unwrap();
        let (content, logical_size) = self.file_content(ino)?;
        let response_len =
            usize::try_from(logical_size.saturating_sub(offset).min(requested as u64))
                .map_err(|_| std::io::Error::from_raw_os_error(libc::EFBIG))?;
        if response_len == 0 {
            return Ok(Vec::new());
        }
        let read_indexed = || {
            content::read_range(
                self.inner.saves(),
                &content,
                logical_size,
                offset,
                response_len,
            )
        };
        let overlay = self.inner.dirty_overlay.lock().unwrap();
        let Some(dirty) = overlay.files.get(&ino) else {
            // Saved contents never change, so other requests can go on.
            drop(overlay);
            drop(persistence);
            return read_indexed();
        };
        if dirty.base != content || dirty.logical_size != logical_size {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("dirty overlay for inode {ino} does not match indexed state"),
            ));
        }

        let visible_base = dirty.visible_base_size();
        let base_len =
            usize::try_from(visible_base.saturating_sub(offset).min(response_len as u64))
                .map_err(|_| std::io::Error::from_raw_os_error(libc::EFBIG))?;
        let mut result = if base_len == 0 {
            Vec::new()
        } else {
            content::read_range(
                self.inner.saves(),
                &dirty.base,
                dirty.base_size,
                offset,
                base_len,
            )?
        };
        result
            .try_reserve_exact(response_len.saturating_sub(result.len()))
            .map_err(|_| std::io::Error::from_raw_os_error(libc::ENOMEM))?;
        result.resize(response_len, 0);

        let response_end = offset
            .checked_add(response_len as u64)
            .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EFBIG))?;
        let first = offset / store::CHUNK_SIZE as u64;
        let last = (response_end - 1) / store::CHUNK_SIZE as u64;
        for (&chunk_index, chunk) in dirty.chunks.range(first..=last) {
            let chunk_start = chunk_index
                .checked_mul(store::CHUNK_SIZE as u64)
                .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EFBIG))?;
            // `u64::MAX` is a valid exclusive file end. The final logical
            // chunk therefore has no representable grid-aligned exclusive
            // end; saturating at the file-size ceiling keeps an acknowledged
            // write at `u64::MAX - 1` readable without wrapping or rejecting
            // that otherwise valid sparse range.
            let logical_chunk_end = chunk_start
                .saturating_add(store::CHUNK_SIZE as u64)
                .min(logical_size);
            let overlap_start = offset.max(chunk_start);
            let overlap_end = response_end.min(logical_chunk_end);
            if overlap_start >= overlap_end {
                continue;
            }
            let destination_start = (overlap_start - offset) as usize;
            let destination_end = (overlap_end - offset) as usize;
            result[destination_start..destination_end].fill(0);

            let chunk_data_end = chunk_start.saturating_add(chunk.len() as u64);
            let copy_end = overlap_end.min(chunk_data_end);
            if overlap_start < copy_end {
                let source_start = (overlap_start - chunk_start) as usize;
                let source_end = (copy_end - chunk_start) as usize;
                let destination_end = destination_start + source_end - source_start;
                result[destination_start..destination_end]
                    .copy_from_slice(&chunk[source_start..source_end]);
            }
        }
        Ok(result)
    }

    /// Resize a file to `new_size`, open or not.
    #[cfg(test)]
    pub(crate) fn truncate_inode(&self, ino: u64, new_size: u64) -> std::io::Result<()> {
        let _persistence = self.inner.persistence_mutex.lock().unwrap();
        self.truncate_inode_locked(ino, new_size)
    }

    /// Caller must hold `persistence_mutex` so writability cannot change
    /// between validation, content resize, and indexed metadata publication.
    fn truncate_inode_locked(&self, ino: u64, new_size: u64) -> std::io::Result<()> {
        self.inner.ensure_writable()?;
        if self.file_content(ino)?.1 == new_size {
            return self.change_attributes(ino, |entry| entry.mtime_ns = now_ns());
        }
        let needs_flush = {
            let overlay = self.inner.dirty_overlay.lock().unwrap();
            !overlay.files.contains_key(&ino) && overlay.files.len() >= DIRTY_INODE_LIMIT
                || overlay.bytes + store::CHUNK_SIZE > DIRTY_BYTE_LIMIT
        };
        if needs_flush {
            self.flush_pending_state_locked(false)?;
        }
        let (content, old_size) = self.file_content(ino)?;
        let new_logical_size = {
            let mut overlay = self.inner.dirty_overlay.lock().unwrap();
            let dirty = overlay
                .files
                .entry(ino)
                .or_insert_with(|| DirtyFile::new(content.clone(), old_size));
            if dirty.base != content || dirty.logical_size != old_size {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("dirty overlay for inode {ino} does not match indexed state"),
                ));
            }
            let added = match dirty.prepare_truncate(self.inner.saves(), new_size) {
                Ok(added) => added,
                Err(error) => {
                    if dirty.is_unchanged() {
                        overlay.remove_inode(ino);
                    }
                    return Err(error);
                }
            };
            let removed = dirty.truncate(new_size);
            let logical_size = dirty.logical_size;
            overlay.bytes = (overlay.bytes + added).saturating_sub(removed);
            logical_size
        };
        self.change_attributes(ino, |entry| {
            entry.size = new_logical_size;
            entry.mtime_ns = now_ns();
        })
    }

    /// Apply a checked write to an open inode and mark its exact buffer dirty.
    pub(crate) fn write_inode_content(
        &self,
        ino: u64,
        offset: u64,
        data: &[u8],
    ) -> std::io::Result<u32> {
        if data.is_empty() {
            return Ok(0);
        }
        let written = u32::try_from(data.len())
            .map_err(|_| std::io::Error::from_raw_os_error(libc::EFBIG))?;
        offset
            .checked_add(data.len() as u64)
            .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EFBIG))?;
        let _persistence = self.inner.persistence_mutex.lock().unwrap();
        self.inner.ensure_writable()?;
        if data.len() > store::CHUNK_SIZE {
            return Err(std::io::Error::from_raw_os_error(libc::EFBIG));
        }
        let (_, size) = self.file_content(ino)?;
        if !self.is_open(ino) {
            return Err(std::io::Error::from_raw_os_error(libc::EBADF));
        }
        if self.write_needs_flush(ino, size, offset, data.len())? {
            self.flush_pending_state_locked(false)?;
        }
        let (content, old_size) = self.file_content(ino)?;
        let new_size = {
            let mut overlay = self.inner.dirty_overlay.lock().unwrap();
            let dirty = overlay
                .files
                .entry(ino)
                .or_insert_with(|| DirtyFile::new(content.clone(), old_size));
            if dirty.base != content || dirty.logical_size != old_size {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("dirty overlay for inode {ino} does not match indexed state"),
                ));
            }
            let added = dirty.write(self.inner.saves(), offset, data);
            let logical_size = dirty.logical_size;
            match added {
                Ok(added) => overlay.bytes += added,
                Err(error) => {
                    if dirty.is_unchanged() {
                        overlay.remove_inode(ino);
                    }
                    return Err(error);
                }
            }
            logical_size
        };
        self.change_attributes(ino, |entry| {
            entry.size = new_size;
            entry.mtime_ns = now_ns();
        })?;
        Ok(written)
    }

    /// Check access permissions for `ino` against the mount's read-only state.
    pub(crate) fn access_inode(
        &self,
        ino: u64,
        mask: fuser::AccessFlags,
    ) -> Result<(), fuser::Errno> {
        let exists = {
            let state = self.inner.state.read().unwrap();
            state.contains(ino) || self.inner.orphan_inodes.read().unwrap().contains_key(&ino)
        };
        let read_only =
            self.inner.read_only.load(Ordering::SeqCst) || self.inner.persistence_error().is_some();
        check_access(exists, read_only, mask)
    }

    /// Persist pending changes for `ino` on FUSE `flush`.
    /// Saves nothing when `ino` has no dirty content and
    /// no pending metadata changes of its own, so closing a read-only handle
    /// on an untouched file does not materialize or commit unrelated pending
    /// state.
    pub(crate) fn flush_inode(&self, ino: u64) -> std::io::Result<()> {
        if let Some(error) = self.inner.persistence_error() {
            return Err(error);
        }
        let _persistence = self
            .inner
            .persistence_mutex
            .lock()
            .map_err(|_| std::io::Error::other("persistence gate is poisoned"))?;
        if let Some(error) = self.inner.persistence_error() {
            return Err(error);
        }
        if !self.inode_has_pending_changes_locked(ino) {
            return Ok(());
        }
        self.flush_pending_state_locked(false)
    }

    /// Report whether `ino` itself has content or metadata changes that a save
    /// has to keep.
    /// Caller must hold `persistence_mutex`.
    fn inode_has_pending_changes_locked(&self, ino: u64) -> bool {
        !self.is_orphan(ino)
            && (self.has_dirty_inode(ino) || self.inner.state.read().unwrap().has_changed(ino))
    }

    /// Durably persist an inode's dirty open content and pending metadata.
    /// A clean fsync is a no-op because the last save is already
    /// durable, and another one would create needless uploads. So is one of a
    /// file without a name, which no computer could find after a crash.
    /// Backs the FUSE `fsync` handler.
    pub(crate) fn fsync_inode(&self, ino: u64) -> std::io::Result<()> {
        let _persistence = self
            .inner
            .persistence_mutex
            .lock()
            .map_err(|_| std::io::Error::other("persistence gate is poisoned"))?;
        if !self.inner.state.read().unwrap().contains(ino) {
            if !self.is_orphan(ino) {
                return Err(std::io::Error::from_raw_os_error(libc::ENOENT));
            }
            return self.inner.persistence_error().map_or(Ok(()), Err);
        }
        self.flush_pending_state_locked(false)
    }

    /// Mark the index as dirty so the debounce thread will save it soon.
    /// Used by metadata-mutating ops instead of calling flush_state() directly.
    fn mark_dirty(&self) {
        self.inner.index_dirty.store(true, Ordering::Release);
        let now = Instant::now();
        let mut timing = self.inner.dirty_timing.lock().unwrap();
        match timing.as_mut() {
            Some(timing) => timing.last = now,
            None => *timing = Some(DirtyTiming::new(now)),
        }
        drop(timing);
        self.wake_debounce_thread();
    }

    fn wake_debounce_thread(&self) {
        // Without passing the mutex, the notification could fall between the
        // thread's check and its wait, and the change would stay in memory.
        drop(self.inner.debounce_mutex.lock().unwrap());
        self.inner.debounce_notify.notify_one();
    }

    /// Writes the next save with every change so far. If this fails, all
    /// changes stay in memory. Caller must hold `persistence_mutex`.
    fn flush_state_locked(&self) -> Result<(), std::io::Error> {
        self.inner.ensure_store_unchanged()?;
        let mut overlay = self.inner.dirty_overlay.lock().unwrap();
        let files = self.inner.files_to_save(&overlay);
        let dirty_files = || files.iter().map(|&ino| (ino, &overlay.files[&ino]));
        {
            let state = self.inner.state.read().unwrap();
            let orphans = self.inner.orphan_inodes.read().unwrap();
            for (ino, dirty) in dirty_files() {
                let entry = state.get(ino).or_else(|| orphans.get(&ino));
                let matches_index = entry.is_some_and(|entry| {
                    entry.kind == InodeKind::File
                        && entry.content == dirty.base
                        && entry.size == dirty.logical_size
                });
                if !matches_index {
                    return Err(self.inner.latch_persistence_failure(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("dirty overlay for inode {ino} does not match indexed state"),
                    )));
                }
            }
        }
        // Saves of another writer, and an index that fails its own checks, do
        // not get better by retrying. Then no more writes are accepted.
        let latch = |error: std::io::Error| match error.kind() {
            std::io::ErrorKind::AlreadyExists | std::io::ErrorKind::InvalidData => {
                self.inner.latch_persistence_failure(error)
            }
            _ => error,
        };
        let mut saved = self.inner.saved.lock().unwrap();
        let mut writer = self.inner.store.begin(saved.as_ref()).map_err(latch)?;
        let mut contents = BTreeMap::new();
        for (ino, dirty) in dirty_files() {
            let updates = dirty
                .chunks
                .iter()
                .map(|(&chunk, bytes)| ChunkUpdate { chunk, bytes });
            let content = content::write_chunks(
                &mut writer,
                &dirty.base,
                dirty.base_size,
                dirty.logical_size,
                dirty.discard_from,
                updates,
            )
            .map_err(|error| match error.kind() {
                std::io::ErrorKind::AlreadyExists => latch(error),
                _ => error,
            })?;
            contents.insert(ino, content);
        }
        let orphans: Vec<_> = {
            let orphans = self.inner.orphan_inodes.read().unwrap();
            contents
                .extract_if(.., |ino, _| orphans.contains_key(ino))
                .collect()
        };
        let result = {
            let state = self.inner.state.read().unwrap();
            self.inner
                .store
                .commit(writer, &mut saved, &state, &contents)
        };
        if let Err(SaveFailure { error, reopen }) = result {
            self.inner
                .failed_save_may_exist
                .store(reopen, Ordering::Release);
            return Err(if reopen {
                self.inner.latch_persistence_failure(error)
            } else {
                latch(error)
            });
        }
        if let Some(saved) = &*saved {
            self.inner.note.write(&saved.save);
        }
        drop(saved);
        self.inner.state.write().unwrap().committed(contents);
        for (ino, content) in orphans {
            if let Some(entry) = self.inner.orphan_inodes.write().unwrap().get_mut(&ino) {
                entry.content = content;
            }
        }
        for ino in files {
            overlay.remove_inode(ino);
        }
        drop(overlay);
        // It also syncs the note.
        self.wake_debounce_thread();
        if let Some(observer) = self.inner.commit_observer.get() {
            observer();
        }
        Ok(())
    }

    /// Flush pending content/index state, or force an index sync for fsync.
    /// Caller must hold `persistence_mutex`.
    fn flush_pending_state_locked(&self, force: bool) -> Result<(), std::io::Error> {
        self.inner
            .failed_save_may_exist
            .store(false, Ordering::Release);
        if let Some(error) = self.inner.persistence_error() {
            return Err(error);
        }
        let had_index_dirty = self.inner.index_dirty.swap(false, Ordering::AcqRel);
        let has_dirty_content = {
            let overlay = self.inner.dirty_overlay.lock().unwrap();
            !self.inner.files_to_save(&overlay).is_empty()
        };
        if !force && !had_index_dirty && !has_dirty_content {
            *self.inner.dirty_timing.lock().unwrap() = None;
            return Ok(());
        }
        if let Err(e) = self.flush_state_locked() {
            self.inner.index_dirty.store(true, Ordering::Release);
            if self.inner.persistence_error().is_none() {
                *self.inner.dirty_timing.lock().unwrap() = Some(DirtyTiming::new(Instant::now()));
                self.wake_debounce_thread();
            }
            return Err(e);
        }
        *self.inner.dirty_timing.lock().unwrap() = None;
        Ok(())
    }

    /// Create a regular file entry without opening it (backs FUSE `mknod`).
    fn mknod_name(
        &self,
        parent: u64,
        name_str: &str,
        mode: u16,
        owner: fuser::Owner,
    ) -> std::io::Result<(u64, FileAttr)> {
        let _persistence = self.inner.persistence_mutex.lock().unwrap();
        self.add_entry_locked(parent, name_str, InodeKind::File, mode, owner)
    }

    /// Add an empty file or directory. Caller must hold `persistence_mutex`.
    fn add_entry_locked(
        &self,
        parent: u64,
        name: &str,
        kind: InodeKind,
        mode: u16,
        owner: fuser::Owner,
    ) -> std::io::Result<(u64, FileAttr)> {
        if name.len() > NAME_MAX {
            return Err(std::io::Error::from_raw_os_error(libc::ENAMETOOLONG));
        }
        self.begin_change()?;
        let added = {
            let mut state = self.inner.state.write().unwrap();
            ensure_directory(&state, parent)?;
            if state.child(parent, name).is_some() {
                return Err(std::io::Error::from_raw_os_error(libc::EEXIST));
            }
            let now = now_ns();
            let ino = state.create(InodeEntry {
                name: name.into(),
                kind,
                content: FileContent::default(),
                size: 0,
                perm: mode & 0o7777,
                // fuser passes the kernel-chosen Owner directly for inode
                // creation (matching the caller on non-idmapped single-user mounts).
                uid: owner.uid,
                gid: owner.gid,
                atime_ns: now,
                mtime_ns: now,
                ctime_ns: now,
                nlink: 0,
                parent,
            });
            let entry = state
                .get(ino)
                .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EIO))?;
            (ino, Self::inode_to_attr(ino, entry))
        };
        self.mark_dirty();
        Ok(added)
    }

    /// Create and open a regular file entry (backs FUSE `create`).
    fn create_name(
        &self,
        parent: u64,
        name_str: &str,
        mode: u16,
        owner: fuser::Owner,
    ) -> std::io::Result<(u64, FileAttr, u64)> {
        let _persistence = self.inner.persistence_mutex.lock().unwrap();
        let (ino, attr) = self.add_entry_locked(parent, name_str, InodeKind::File, mode, owner)?;
        // create returns an open file handle — count it so the matching
        // release persists+evicts at the right time (refcount model).
        *self
            .inner
            .open_counts
            .lock()
            .unwrap()
            .entry(ino)
            .or_insert(0) += 1;
        Ok((ino, attr, self.allocate_fh()))
    }

    /// Create a directory entry (backs FUSE `mkdir`).
    fn mkdir_name(
        &self,
        parent: u64,
        name_str: &str,
        mode: u16,
        owner: fuser::Owner,
    ) -> std::io::Result<(u64, FileAttr)> {
        let _persistence = self.inner.persistence_mutex.lock().unwrap();
        self.add_entry_locked(parent, name_str, InodeKind::Directory, mode, owner)
    }

    /// Remove an empty directory entry (backs FUSE `rmdir`).
    fn rmdir_name(&self, parent: u64, name_str: &str) -> std::io::Result<()> {
        let _persistence = self.inner.persistence_mutex.lock().unwrap();
        self.begin_change()?;
        {
            let mut state = self.inner.state.write().unwrap();
            let ino = state
                .child(parent, name_str)
                .ok_or_else(|| std::io::Error::from_raw_os_error(libc::ENOENT))?;
            ensure_directory(&state, ino)?;
            if state.has_children(ino) {
                return Err(std::io::Error::from_raw_os_error(libc::ENOTEMPTY));
            }
            state.remove(ino);
        }
        self.mark_dirty();
        Ok(())
    }

    /// Perform an unlink as one testable namespace mutation. An open file stays
    /// usable without its name until its last `release`. Persistence is
    /// deferred via `mark_dirty` because unlinking deletes no immutable backing
    /// object.
    fn unlink_name(&self, parent: u64, name: &str) -> Result<(), std::io::Error> {
        let _persistence = self.inner.persistence_mutex.lock().unwrap();
        self.begin_change()?;
        let (ino, open) = {
            let mut state = self.inner.state.write().unwrap();
            ensure_directory(&state, parent)?;
            let ino = state
                .child(parent, name)
                .ok_or_else(|| std::io::Error::from_raw_os_error(libc::ENOENT))?;
            match state.get(ino) {
                Some(entry) if entry.kind == InodeKind::File => {}
                Some(_) => return Err(std::io::Error::from_raw_os_error(libc::EISDIR)),
                None => return Err(std::io::Error::from_raw_os_error(libc::EIO)),
            }
            let open = self.is_open(ino);
            if let Some(entry) = state.remove(ino)
                && open
            {
                self.keep_orphan(ino, entry);
            }
            (ino, open)
        };
        self.mark_dirty();
        if !open {
            self.forget_removed_inode(ino);
        }
        Ok(())
    }

    /// Keep an inode without a name usable for its open handles.
    fn keep_orphan(&self, ino: u64, mut entry: InodeEntry) {
        entry.nlink = 0;
        entry.ctime_ns = now_ns();
        self.inner.orphan_inodes.write().unwrap().insert(ino, entry);
    }

    /// Drop every in-memory trace of an inode without a name that is not open.
    fn forget_removed_inode(&self, ino: u64) {
        self.inner.orphan_inodes.write().unwrap().remove(&ino);
        self.inner.dirty_overlay.lock().unwrap().remove_inode(ino);
    }

    /// Rename a directory entry without special flags.
    #[cfg(test)]
    fn rename_name(
        &self,
        parent: u64,
        name: &str,
        newparent: u64,
        newname: &str,
    ) -> Result<(), std::io::Error> {
        self.rename_name_with_flags(
            parent,
            name,
            newparent,
            newname,
            fuser::RenameFlags::empty(),
        )
    }

    /// Perform the rename core without a FUSE reply dependency, supporting
    /// `RENAME_NOREPLACE` (Linux) / `RENAME_EXCL` (macOS) and rejecting any
    /// other non-empty flag with `EINVAL`. A replacement is committed
    /// immediately even when the old file is empty, so no acknowledged
    /// overwrite depends only on debounce timing. A replaced file that is open
    /// stays usable without its name until its last `release`.
    fn rename_name_with_flags(
        &self,
        parent: u64,
        name: &str,
        newparent: u64,
        newname: &str,
        flags: fuser::RenameFlags,
    ) -> Result<(), std::io::Error> {
        if has_unsupported_rename_flags(flags) {
            return Err(std::io::Error::from_raw_os_error(libc::EINVAL));
        }
        let no_replace = (flags.bits() & RENAME_NO_REPLACE_FLAG.bits()) != 0;
        let _persistence = self.inner.persistence_mutex.lock().unwrap();
        self.begin_change()?;
        let replaced = {
            let mut state = self.inner.state.write().unwrap();
            ensure_directory(&state, parent)?;
            ensure_directory(&state, newparent)?;
            let ino = state
                .child(parent, name)
                .ok_or_else(|| std::io::Error::from_raw_os_error(libc::ENOENT))?;
            let (source_kind, source_ctime_ns) = state
                .get(ino)
                .map(|entry| (entry.kind, entry.ctime_ns))
                .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EIO))?;
            if source_kind == InodeKind::Directory
                && Self::would_create_directory_cycle(&state, ino, newparent)
            {
                return Err(std::io::Error::from_raw_os_error(libc::EINVAL));
            }
            let mut overwritten = None;
            if let Some(existing) = state.child(newparent, newname) {
                if no_replace {
                    return Err(std::io::Error::from_raw_os_error(libc::EEXIST));
                }
                if existing == ino {
                    return Ok(());
                }
                let target = state
                    .get(existing)
                    .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EIO))?;
                match (source_kind, target.kind) {
                    (InodeKind::File, InodeKind::Directory) => {
                        return Err(std::io::Error::from_raw_os_error(libc::EISDIR));
                    }
                    (InodeKind::Directory, InodeKind::File) => {
                        return Err(std::io::Error::from_raw_os_error(libc::ENOTDIR));
                    }
                    _ => {}
                }
                if state.has_children(existing) {
                    return Err(std::io::Error::from_raw_os_error(libc::ENOTEMPTY));
                }
                overwritten = Some(existing);
            }
            let replaced = overwritten.and_then(|existing| {
                let entry = state.remove(existing)?;
                // Until the save succeeds, its unsaved data must stay as well.
                self.keep_orphan(existing, entry.clone());
                Some(ReplacedTarget {
                    ino: existing,
                    entry,
                    open: self.is_open(existing),
                    source: ino,
                    source_ctime_ns,
                })
            });
            state.rename(ino, newparent, newname);
            if let Some(entry) = state.get_mut(ino) {
                entry.ctime_ns = now_ns();
            }
            replaced
        };
        let Some(replaced) = replaced else {
            self.mark_dirty();
            return Ok(());
        };
        if let Err(error) = self.flush_pending_state_locked(true) {
            if !self
                .inner
                .failed_save_may_exist
                .swap(false, Ordering::AcqRel)
            {
                self.undo_replacement(replaced, parent, name);
            } else if !replaced.open {
                self.forget_removed_inode(replaced.ino);
            }
            return Err(error);
        }
        if !replaced.open {
            self.forget_removed_inode(replaced.ino);
        }
        Ok(())
    }

    /// Restore the names that a rename changed before its commit failed.
    fn undo_replacement(&self, replaced: ReplacedTarget, parent: u64, name: &str) {
        let mut state = self.inner.state.write().unwrap();
        state.rename(replaced.source, parent, name);
        if let Some(entry) = state.get_mut(replaced.source) {
            entry.ctime_ns = replaced.source_ctime_ns;
        }
        state.insert(replaced.ino, replaced.entry);
        self.inner
            .orphan_inodes
            .write()
            .unwrap()
            .remove(&replaced.ino);
    }

    /// Read attributes for `ino`, also of an open file without a name.
    pub(crate) fn getattr_inode(&self, ino: u64) -> std::io::Result<FileAttr> {
        let state = self.inner.state.read().unwrap();
        if let Some(entry) = state.get(ino) {
            return Ok(Self::inode_to_attr(ino, entry));
        }
        self.inner
            .orphan_inodes
            .read()
            .unwrap()
            .get(&ino)
            .map(|entry| Self::inode_to_attr(ino, entry))
            .ok_or_else(|| std::io::Error::from_raw_os_error(libc::ENOENT))
    }

    /// Apply requested metadata and size changes to `ino` under
    /// `persistence_mutex`, returning the updated attributes. Truncation runs
    /// first so an explicit `mtime` wins over the truncate's current-time
    /// update.
    #[allow(clippy::too_many_arguments)]
    fn setattr_inode(
        &self,
        ino: u64,
        mode: Option<u16>,
        uid: Option<u32>,
        gid: Option<u32>,
        size: Option<u64>,
        atime: Option<fuser::TimeOrNow>,
        mtime: Option<fuser::TimeOrNow>,
    ) -> std::io::Result<FileAttr> {
        let _persistence = self.inner.persistence_mutex.lock().unwrap();
        self.begin_change()?;
        if let Some(new_size) = size {
            // Validate and persist/dirty the content before publishing the new
            // size. A missing non-empty backing blob must not become zero data.
            self.truncate_inode_locked(ino, new_size)?;
        }
        let apply_metadata = |entry: &mut InodeEntry| {
            if let Some(m) = mode {
                entry.perm = m & 0o7777;
            }
            if let Some(u) = uid {
                entry.uid = u;
            }
            if let Some(g) = gid {
                entry.gid = g;
            }
            let now = now_ns();
            if let Some(atime) = atime {
                entry.atime_ns = resolve_time_or_now(atime, now);
            }
            if let Some(mtime) = mtime {
                entry.mtime_ns = resolve_time_or_now(mtime, now);
            }
            entry.ctime_ns = now;
            Self::inode_to_attr(ino, entry)
        };
        self.change_attributes(ino, apply_metadata)
    }

    /// Serialize a complete commit against other persistence operations.
    #[cfg(test)]
    pub(crate) fn flush_state(&self) -> Result<(), std::io::Error> {
        let _persistence = self.inner.persistence_mutex.lock().unwrap();
        self.flush_pending_state_locked(true)
    }

    /// Saves what is left. An unchanged drive gets no new save.
    fn save_at_the_end(&self) -> std::io::Result<()> {
        let result = {
            let _persistence = self.inner.persistence_mutex.lock().unwrap();
            self.flush_pending_state_locked(false)
        };
        self.inner.note.sync();
        result
    }

    /// Stop the debounce thread and wait for it; `None` when it is already
    /// stopped.
    fn stop_debounce_thread(&self) -> Option<thread::Result<()>> {
        let handle = self
            .debounce_thread
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()?;
        *self.inner.debounce_mutex.lock().unwrap() = true;
        self.inner.debounce_notify.notify_one();
        Some(handle.join())
    }

    /// Creates a file in the root directory and saves it.
    #[cfg(test)]
    pub(crate) fn add_test_file(&self, name: &str, bytes: &[u8]) -> u64 {
        let owner = fuser::Owner {
            uid: 501,
            gid: 20,
            supplementary_gid: None,
        };
        let (inode, _, _) = self.create_name(1, name, 0o600, owner).unwrap();
        self.write_inode_content(inode, 0, bytes).unwrap();
        self.release_inode(inode).unwrap();
        inode
    }

    /// Remove wall-clock scheduling from tests that require deterministic
    /// flush ownership. The caller must explicitly fsync or release every
    /// accepted mutation because Drop no longer owns a worker to stop.
    #[cfg(test)]
    pub(crate) fn stop_debounce_thread_for_test(&mut self) {
        let Some(stopped) = self.stop_debounce_thread() else {
            return;
        };
        stopped.expect("debounce test worker must stop cleanly");
    }
}

impl Drop for ZeroTrustFs {
    fn drop(&mut self) {
        let Some(stopped) = self.stop_debounce_thread() else {
            return;
        };
        if stopped.is_err() {
            eprintln!("zerotrust-drive: ERROR: debounce thread panicked during shutdown");
        }
        if let Err(e) = self.save_at_the_end() {
            eprintln!("zerotrust-drive: ERROR: failed to persist filesystem on drop: {e}");
        }
    }
}

fn ensure_directory(state: &FileIndex, ino: u64) -> std::io::Result<()> {
    match state.get(ino) {
        Some(entry) if entry.kind == InodeKind::Directory => Ok(()),
        _ => Err(std::io::Error::from_raw_os_error(libc::ENOTDIR)),
    }
}

fn file_type(kind: InodeKind) -> FileType {
    match kind {
        InodeKind::File => FileType::RegularFile,
        InodeKind::Directory => FileType::Directory,
    }
}

fn now_ns() -> i64 {
    unix_ns(SystemTime::now())
}

/// `time` in nanoseconds since 1970, limited to the years 1677 to 2262 that
/// the store can represent.
fn unix_ns(time: SystemTime) -> i64 {
    match time.duration_since(SystemTime::UNIX_EPOCH) {
        Ok(after) => i64::try_from(after.as_nanos()).unwrap_or(i64::MAX),
        Err(before) => i64::try_from(before.duration().as_nanos()).map_or(i64::MIN, |nanos| -nanos),
    }
}

fn system_time(unix_ns: i64) -> SystemTime {
    let distance = Duration::from_nanos(unix_ns.unsigned_abs());
    if unix_ns < 0 {
        SystemTime::UNIX_EPOCH - distance
    } else {
        SystemTime::UNIX_EPOCH + distance
    }
}

fn resolve_time_or_now(time: fuser::TimeOrNow, now: i64) -> i64 {
    match time {
        fuser::TimeOrNow::Now => now,
        fuser::TimeOrNow::SpecificTime(time) => unix_ns(time),
    }
}

#[derive(Debug)]
struct BackingStatfs {
    blocks: u64,
    bfree: u64,
    bavail: u64,
    files: u64,
    ffree: u64,
    bsize: u32,
    namelen: u32,
    frsize: u32,
}

#[cfg(unix)]
#[allow(clippy::unnecessary_cast)]
fn backing_statfs(path: &std::path::Path) -> std::io::Result<BackingStatfs> {
    use std::os::fd::AsRawFd;

    let directory = std::fs::File::open(path)?;
    let mut raw = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    if unsafe { libc::fstatvfs(directory.as_raw_fd(), raw.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let raw = unsafe { raw.assume_init() };
    let bsize = u32::try_from(raw.f_bsize).unwrap_or(u32::MAX);
    let frsize = if raw.f_frsize == 0 {
        bsize
    } else {
        u32::try_from(raw.f_frsize).unwrap_or(u32::MAX)
    };
    Ok(BackingStatfs {
        blocks: raw.f_blocks as u64,
        bfree: raw.f_bfree as u64,
        bavail: raw.f_bavail as u64,
        files: raw.f_files as u64,
        ffree: raw.f_ffree as u64,
        bsize,
        namelen: u32::try_from(raw.f_namemax).unwrap_or(u32::MAX),
        frsize,
    })
}

#[cfg(not(unix))]
fn backing_statfs(_path: &std::path::Path) -> std::io::Result<BackingStatfs> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "backing filesystem statistics are unavailable on this platform",
    ))
}

/// Validate FUSE `access()` against inode presence and mount writability.
fn check_access(
    exists: bool,
    read_only: bool,
    mask: fuser::AccessFlags,
) -> Result<(), fuser::Errno> {
    if !exists {
        return Err(fuser::Errno::ENOENT);
    }
    if read_only && mask.contains(fuser::AccessFlags::W_OK) {
        return Err(fuser::Errno::EROFS);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
const RENAME_NO_REPLACE_FLAG: fuser::RenameFlags = fuser::RenameFlags::RENAME_NOREPLACE;
#[cfg(target_os = "macos")]
const RENAME_NO_REPLACE_FLAG: fuser::RenameFlags = fuser::RenameFlags::RENAME_EXCL;
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
const RENAME_NO_REPLACE_FLAG: fuser::RenameFlags = fuser::RenameFlags::empty();

fn has_unsupported_rename_flags(flags: fuser::RenameFlags) -> bool {
    (flags.bits() & !RENAME_NO_REPLACE_FLAG.bits()) != 0
}

/// Map an `io::Error` to a FUSE errno: the underlying OS code when present
/// (e.g. ENOENT/EISDIR set via `from_raw_os_error`), otherwise EIO.
fn io_to_errno(e: &std::io::Error) -> fuser::Errno {
    fuser::Errno::from_i32(e.raw_os_error().unwrap_or(libc::EIO))
}

impl Filesystem for ZeroTrustFs {
    fn init(&mut self, _req: &Request, config: &mut fuser::KernelConfig) -> std::io::Result<()> {
        let _call = crate::telemetry::FuseCall::begin(crate::telemetry::FuseOp::Init);
        config.set_max_write(MAX_WRITE).map_err(|allowed| {
            std::io::Error::other(format!(
                "kernel rejected bounded write size {MAX_WRITE} (allowed {allowed})"
            ))
        })?;
        if let Err(maximum) = config.set_max_readahead(MAX_READAHEAD) {
            // Some kernels advertise a smaller ceiling. Preserve that
            // stricter bound rather than failing an otherwise valid mount.
            if maximum != 0 {
                config.set_max_readahead(maximum).map_err(|rejected| {
                    std::io::Error::other(format!(
                        "kernel rejected bounded read size (maximum {rejected})"
                    ))
                })?;
            }
        }
        Ok(())
    }

    fn destroy(&self) {
        let _call = crate::telemetry::FuseCall::begin(crate::telemetry::FuseOp::Destroy);
        // Stop the debounce thread first
        if self
            .stop_debounce_thread()
            .is_some_and(|stopped| stopped.is_err())
        {
            eprintln!("zerotrust-drive: ERROR: debounce thread panicked during shutdown");
        }

        if let Err(e) = self.save_at_the_end() {
            eprintln!("zerotrust-drive: ERROR: failed to persist filesystem on destroy: {e}");
            // Let the process report the unflushed shutdown in its exit status.
            self.inner.latch_persistence_failure(e);
        }
    }

    fn lookup(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        let call = crate::telemetry::FuseCall::begin(crate::telemetry::FuseOp::Lookup);
        trace!("FUSE: lookup parent={} name={:?}", parent.0, name);
        let name_str = match name.to_str() {
            Some(s) => s,
            None => {
                reply.error(call.fail(fuser::Errno::ENOENT));
                return;
            }
        };
        let state = self.inner.state.read().unwrap();
        if let Some(ino) = state.child(parent.0, name_str)
            && let Some(entry) = state.get(ino)
        {
            reply.entry(&TTL, &Self::inode_to_attr(ino, entry), Generation(0));
            return;
        }
        reply.error(call.fail(fuser::Errno::ENOENT));
    }

    fn getattr(&self, _req: &Request, ino: INodeNo, _fh: Option<FileHandle>, reply: ReplyAttr) {
        let call = crate::telemetry::FuseCall::begin(crate::telemetry::FuseOp::Getattr);
        trace!("FUSE: getattr ino={}", ino.0);
        match self.getattr_inode(ino.0) {
            Ok(attr) => reply.attr(&TTL, &attr),
            Err(error) => reply.error(call.fail(io_to_errno(&error))),
        }
    }

    fn setattr(
        &self,
        _req: &Request,
        ino: INodeNo,
        changes: fuser::SetAttr,
        _fh: Option<FileHandle>,
        // FUSE_HANDLE_KILLPRIV_V2 is not negotiated, so the kernel clears suid/sgid itself.
        _kill_suid_gid: bool,
        reply: ReplyAttr,
    ) {
        let call = crate::telemetry::FuseCall::begin(crate::telemetry::FuseOp::Setattr);
        if self.inner.read_only.load(Ordering::Relaxed) {
            reply.error(call.fail(fuser::Errno::EROFS));
            return;
        }
        match self.setattr_inode(
            ino.0,
            changes.mode.map(|mode| mode.bits()),
            changes.uid,
            changes.gid,
            changes.size,
            changes.atime,
            changes.mtime,
        ) {
            Ok(attr) => reply.attr(&TTL, &attr),
            Err(error) => reply.error(call.fail(io_to_errno(&error))),
        }
    }

    fn open(
        &self,
        _req: &Request,
        ino: INodeNo,
        _flags: fuser::OpenFlags,
        // FUSE_HANDLE_KILLPRIV_V2 is not negotiated, so the kernel clears suid/sgid itself.
        _kill_suid_gid: bool,
        reply: ReplyOpen,
    ) {
        let call = crate::telemetry::FuseCall::begin(crate::telemetry::FuseOp::Open);
        match self.open_inode(ino.0) {
            Ok(fh) => reply.opened(FileHandle(fh), FopenFlags::empty()),
            Err(e) => {
                // InvalidData = decrypt failure or genuinely-missing backing
                // blob; worth logging since it signals corruption/data loss.
                if e.kind() == std::io::ErrorKind::InvalidData {
                    eprintln!("zerotrust-drive: ERROR: open inode {}: {e}", ino.0);
                }
                reply.error(call.fail(io_to_errno(&e)));
            }
        }
    }

    fn read(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        size: u32,
        _flags: fuser::OpenFlags,
        _lock_owner: Option<fuser::LockOwner>,
        reply: ReplyData,
    ) {
        let call = crate::telemetry::FuseCall::begin(crate::telemetry::FuseOp::Read);
        match self.read_inode_range(ino.0, offset, size as usize) {
            Ok(data) => {
                call.bytes(data.len() as u64);
                reply.data(&data);
            }
            Err(error) => {
                eprintln!("zerotrust-drive: ERROR: read inode {}: {error}", ino.0);
                reply.error(call.fail(io_to_errno(&error)));
            }
        }
    }

    fn write(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        data: &[u8],
        _write_flags: fuser::WriteFlags,
        _flags: fuser::OpenFlags,
        _lock_owner: Option<fuser::LockOwner>,
        reply: ReplyWrite,
    ) {
        let call = crate::telemetry::FuseCall::begin(crate::telemetry::FuseOp::Write);
        if self.inner.read_only.load(Ordering::Relaxed) {
            reply.error(call.fail(fuser::Errno::EROFS));
            return;
        }
        trace!(
            "FUSE: write ino={} offset={} len={}",
            ino.0,
            offset,
            data.len()
        );
        match self.write_inode_content(ino.0, offset, data) {
            Ok(written) => {
                call.bytes(u64::from(written));
                reply.written(written);
            }
            Err(e) => {
                eprintln!("zerotrust-drive: ERROR: write inode {}: {e}", ino.0);
                reply.error(call.fail(io_to_errno(&e)));
            }
        }
    }

    fn flush(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        _lock_owner: fuser::LockOwner,
        reply: ReplyEmpty,
    ) {
        let call = crate::telemetry::FuseCall::begin(crate::telemetry::FuseOp::Flush);
        trace!("FUSE: flush ino={}", ino.0);
        match self.flush_inode(ino.0) {
            Ok(()) => reply.ok(),
            Err(e) => {
                eprintln!("zerotrust-drive: ERROR: flush inode {}: {e}", ino.0);
                reply.error(call.fail(io_to_errno(&e)));
            }
        }
    }

    fn release(
        &self,
        _req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        _flags: fuser::OpenFlags,
        _lock_owner: Option<fuser::LockOwner>,
        _flush: bool,
        reply: ReplyEmpty,
    ) {
        let call = crate::telemetry::FuseCall::begin(crate::telemetry::FuseOp::Release);
        trace!("FUSE: release ino={} fh={}", ino.0, fh.0);
        match self.release_inode(ino.0) {
            Ok(()) => reply.ok(),
            Err(e) => {
                eprintln!("zerotrust-drive: ERROR: release inode {}: {e}", ino.0);
                reply.error(call.fail(io_to_errno(&e)));
            }
        }
    }

    fn fsync(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        _datasync: bool,
        reply: ReplyEmpty,
    ) {
        let call = crate::telemetry::FuseCall::begin(crate::telemetry::FuseOp::Fsync);
        if let Some(error) = self.inner.persistence_error() {
            eprintln!("zerotrust-drive: ERROR: fsync inode {}: {error}", ino.0);
            reply.error(call.fail(io_to_errno(&error)));
            return;
        }
        trace!("FUSE: fsync ino={}", ino.0);
        match self.fsync_inode(ino.0) {
            Ok(()) => reply.ok(),
            Err(e) => {
                eprintln!("zerotrust-drive: ERROR: fsync inode {}: {e}", ino.0);
                reply.error(call.fail(io_to_errno(&e)));
            }
        }
    }

    fn mknod(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        kind: FileType,
        mode: fuser::Mode,
        _umask: fuser::Mode,
        _rdev: u32,
        owner: fuser::Owner,
        _security_contexts: &[fuser::SecurityContext<'_>],
        reply: ReplyEntry,
    ) {
        let call = crate::telemetry::FuseCall::begin(crate::telemetry::FuseOp::Mknod);
        if self.inner.read_only.load(Ordering::Relaxed) {
            reply.error(call.fail(fuser::Errno::EROFS));
            return;
        }
        trace!(
            "FUSE: mknod parent={} name={:?} kind={:?} mode={:#o}",
            parent.0,
            name,
            kind,
            mode.bits()
        );
        let name_str = match name.to_str() {
            Some(s) => s,
            None => {
                reply.error(call.fail(fuser::Errno::EINVAL));
                return;
            }
        };
        if kind != FileType::RegularFile {
            reply.error(call.fail(fuser::Errno::ENOSYS));
            return;
        }
        match self.mknod_name(parent.0, name_str, mode.bits(), owner) {
            Ok((ino, attr)) => {
                reply.entry(&TTL, &attr, Generation(0));
                trace!("FUSE: mknod replied ino={}", ino);
            }
            Err(error) => reply.error(call.fail(io_to_errno(&error))),
        }
    }

    fn create(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        mode: fuser::Mode,
        _umask: fuser::Mode,
        _flags: fuser::OpenFlags,
        // FUSE_HANDLE_KILLPRIV_V2 is not negotiated, so the kernel clears suid/sgid itself.
        _kill_suid_gid: bool,
        owner: fuser::Owner,
        _security_contexts: &[fuser::SecurityContext<'_>],
        reply: ReplyCreate,
    ) {
        let call = crate::telemetry::FuseCall::begin(crate::telemetry::FuseOp::Create);
        if self.inner.read_only.load(Ordering::Relaxed) {
            reply.error(call.fail(fuser::Errno::EROFS));
            return;
        }
        trace!(
            "FUSE: create parent={} name={:?} mode={:#o}",
            parent.0,
            name,
            mode.bits()
        );
        let name_str = match name.to_str() {
            Some(s) => s,
            None => {
                reply.error(call.fail(fuser::Errno::EINVAL));
                return;
            }
        };
        match self.create_name(parent.0, name_str, mode.bits(), owner) {
            Ok((ino, attr, fh)) => {
                reply.created(
                    &TTL,
                    &attr,
                    Generation(0),
                    FileHandle(fh),
                    FopenFlags::empty(),
                );
                trace!("FUSE: create replied ino={} fh={}", ino, fh);
            }
            Err(error) => reply.error(call.fail(io_to_errno(&error))),
        }
    }

    fn mkdir(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        mode: fuser::Mode,
        _umask: fuser::Mode,
        owner: fuser::Owner,
        _security_contexts: &[fuser::SecurityContext<'_>],
        reply: ReplyEntry,
    ) {
        let call = crate::telemetry::FuseCall::begin(crate::telemetry::FuseOp::Mkdir);
        if self.inner.read_only.load(Ordering::Relaxed) {
            reply.error(call.fail(fuser::Errno::EROFS));
            return;
        }
        let name_str = match name.to_str() {
            Some(s) => s,
            None => {
                reply.error(call.fail(fuser::Errno::EINVAL));
                return;
            }
        };
        match self.mkdir_name(parent.0, name_str, mode.bits(), owner) {
            Ok((_ino, attr)) => reply.entry(&TTL, &attr, Generation(0)),
            Err(error) => reply.error(call.fail(io_to_errno(&error))),
        }
    }

    fn unlink(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        let call = crate::telemetry::FuseCall::begin(crate::telemetry::FuseOp::Unlink);
        if self.inner.read_only.load(Ordering::Relaxed) {
            reply.error(call.fail(fuser::Errno::EROFS));
            return;
        }
        let name_str = match name.to_str() {
            Some(s) => s,
            None => {
                reply.error(call.fail(fuser::Errno::ENOENT));
                return;
            }
        };
        match self.unlink_name(parent.0, name_str) {
            Ok(()) => reply.ok(),
            Err(error) => {
                if !matches!(error.raw_os_error(), Some(libc::ENOENT | libc::EISDIR)) {
                    eprintln!("zerotrust-drive: ERROR: failed to unlink {name_str:?}: {error}");
                }
                reply.error(call.fail(io_to_errno(&error)));
            }
        }
    }

    fn rmdir(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        let call = crate::telemetry::FuseCall::begin(crate::telemetry::FuseOp::Rmdir);
        if self.inner.read_only.load(Ordering::Relaxed) {
            reply.error(call.fail(fuser::Errno::EROFS));
            return;
        }
        let name_str = match name.to_str() {
            Some(s) => s,
            None => {
                reply.error(call.fail(fuser::Errno::ENOENT));
                return;
            }
        };
        match self.rmdir_name(parent.0, name_str) {
            Ok(()) => reply.ok(),
            Err(error) => reply.error(call.fail(io_to_errno(&error))),
        }
    }

    fn rename(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        newparent: INodeNo,
        newname: &OsStr,
        flags: fuser::RenameFlags,
        // Only populated for RENAME_WHITEOUT, which we reject below with EINVAL.
        _owner: Option<fuser::Owner>,
        reply: ReplyEmpty,
    ) {
        let call = crate::telemetry::FuseCall::begin(crate::telemetry::FuseOp::Rename);
        if self.inner.read_only.load(Ordering::Relaxed) {
            reply.error(call.fail(fuser::Errno::EROFS));
            return;
        }
        if has_unsupported_rename_flags(flags) {
            // fuser forwards macOS renamex_np flags and requires EINVAL for
            // unsupported rename flags; silently ignoring RENAME_EXCHANGE/SWAP
            // or RENAME_WHITEOUT could destroy data.
            reply.error(call.fail(fuser::Errno::EINVAL));
            return;
        }
        let name_str = match name.to_str() {
            Some(s) => s,
            None => {
                reply.error(call.fail(fuser::Errno::EINVAL));
                return;
            }
        };
        let newname_str = match newname.to_str() {
            Some(s) => s,
            None => {
                reply.error(call.fail(fuser::Errno::EINVAL));
                return;
            }
        };
        if newname_str.len() > NAME_MAX {
            reply.error(call.fail(fuser::Errno::ENAMETOOLONG));
            return;
        }
        match self.rename_name_with_flags(parent.0, name_str, newparent.0, newname_str, flags) {
            Ok(()) => reply.ok(),
            Err(error) => {
                if !matches!(
                    error.raw_os_error(),
                    Some(
                        libc::ENOENT
                            | libc::EISDIR
                            | libc::ENOTDIR
                            | libc::EINVAL
                            | libc::ENOTEMPTY
                            | libc::EEXIST
                    )
                ) {
                    eprintln!(
                        "zerotrust-drive: ERROR: failed to rename {name_str:?} to {newname_str:?}: {error}"
                    );
                }
                reply.error(call.fail(io_to_errno(&error)));
            }
        }
    }

    fn readdir(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        mut reply: ReplyDirectory,
    ) {
        let call = crate::telemetry::FuseCall::begin(crate::telemetry::FuseOp::Readdir);
        let state = self.inner.state.read().unwrap();
        let entries = match Self::readdir_entries(&state, ino.0, offset) {
            Ok(entries) => entries,
            Err(errno) => {
                reply.error(call.fail(errno));
                return;
            }
        };
        for (entry_ino, next_offset, kind, name) in entries {
            if reply.add(INodeNo(entry_ino), next_offset, kind, name) {
                break;
            }
        }
        reply.ok();
    }

    fn fsyncdir(
        &self,
        _req: &Request,
        _ino: INodeNo,
        _fh: FileHandle,
        _datasync: bool,
        reply: ReplyEmpty,
    ) {
        let call = crate::telemetry::FuseCall::begin(crate::telemetry::FuseOp::Fsyncdir);
        if let Some(error) = self.inner.persistence_error() {
            eprintln!("zerotrust-drive: ERROR: fsyncdir failed: {error}");
            reply.error(call.fail(io_to_errno(&error)));
            return;
        }
        let result = {
            self.inner
                .persistence_mutex
                .lock()
                .map_err(|_| std::io::Error::other("persistence gate is poisoned"))
                .and_then(|_persistence| self.flush_pending_state_locked(false))
        };
        match result {
            Ok(()) => reply.ok(),
            Err(e) => {
                eprintln!("zerotrust-drive: ERROR: fsyncdir failed: {e}");
                reply.error(call.fail(io_to_errno(&e)));
            }
        }
    }

    fn statfs(&self, _req: &Request, _ino: INodeNo, reply: ReplyStatfs) {
        let call = crate::telemetry::FuseCall::begin(crate::telemetry::FuseOp::Statfs);
        match backing_statfs(&self.inner.base_path) {
            Ok(stat) => reply.statfs(
                stat.blocks,
                stat.bfree,
                stat.bavail,
                stat.files,
                stat.ffree,
                stat.bsize,
                stat.namelen,
                stat.frsize,
            ),
            Err(e) => reply.error(call.fail(io_to_errno(&e))),
        }
    }

    fn access(&self, _req: &Request, ino: INodeNo, mask: fuser::AccessFlags, reply: ReplyEmpty) {
        let call = crate::telemetry::FuseCall::begin(crate::telemetry::FuseOp::Access);
        match self.access_inode(ino.0, mask) {
            Ok(()) => reply.ok(),
            Err(errno) => reply.error(call.fail(errno)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::KdfPublicationPhase;
    use crate::store::testing::{copy_tree, file_entry};

    #[test]
    fn inode_to_attr_file() {
        let entry = InodeEntry {
            name: "hello.txt".into(),
            kind: InodeKind::File,
            content: FileContent::Zeros,
            size: 1024,
            perm: 0o644,
            uid: 501,
            gid: 20,
            atime_ns: 1_000_000_000_000,
            mtime_ns: 2_000_000_000_000,
            ctime_ns: 3_000_000_000_000,
            nlink: 1,
            parent: 1,
        };
        let attr = ZeroTrustFs::inode_to_attr(5, &entry);
        assert_eq!(attr.ino, INodeNo(5));
        assert_eq!(attr.size, 1024);
        assert_eq!(attr.kind, FileType::RegularFile);
        assert_eq!(attr.perm, 0o644);
    }

    #[test]
    fn inode_to_attr_directory() {
        let entry = InodeEntry {
            name: "docs".into(),
            kind: InodeKind::Directory,
            content: FileContent::Zeros,
            size: 0,
            perm: 0o755,
            uid: 501,
            gid: 20,
            atime_ns: 1_000_000_000_000,
            mtime_ns: 1_000_000_000_000,
            ctime_ns: 1_000_000_000_000,
            nlink: 2,
            parent: 1,
        };
        let attr = ZeroTrustFs::inode_to_attr(3, &entry);
        assert_eq!(attr.kind, FileType::Directory);
        assert_eq!(attr.perm, 0o755);
        assert_eq!(attr.nlink, 2);
    }

    #[test]
    fn file_contents_survive_updates_removal_and_reopen() {
        let dir = PathBuf::from("target/test-crud-lifecycle");
        let _ = fs::remove_dir_all(&dir);
        let ztfs = ZeroTrustFs::new("crud-pw", dir.clone());
        let mut inodes = Vec::new();
        for (name, content) in [
            ("alpha.txt", b"content alpha" as &[u8]),
            ("beta.txt", b"content beta"),
            ("gamma.txt", b"content gamma"),
        ] {
            let ino = add_file(&ztfs, name);
            ztfs.open_inode(ino).unwrap();
            ztfs.write_inode_content(ino, 0, content).unwrap();
            ztfs.release_inode(ino).unwrap();
            assert_eq!(whole_file(&ztfs, ino), content);
            inodes.push(ino);
        }
        ztfs.open_inode(inodes[1]).unwrap();
        ztfs.write_inode_content(inodes[1], 0, b"beta has been updated")
            .unwrap();
        ztfs.release_inode(inodes[1]).unwrap();
        ztfs.unlink_name(1, "alpha.txt").unwrap();
        ztfs.flush_state().unwrap();
        drop(ztfs);

        let reopened = ZeroTrustFs::new("crud-pw", dir.clone());
        {
            let state = reopened.inner.state.read().unwrap();
            assert!(state.child(1, "alpha.txt").is_none());
            assert_eq!(state.child(1, "beta.txt"), Some(inodes[1]));
        }
        assert_eq!(whole_file(&reopened, inodes[1]), b"beta has been updated");
        assert_eq!(whole_file(&reopened, inodes[2]), b"content gamma");
        let _ = fs::remove_dir_all(&dir);
    }

    fn whole_file(ztfs: &ZeroTrustFs, ino: u64) -> Vec<u8> {
        let size = ztfs.inner.state.read().unwrap().get(ino).unwrap().size;
        ztfs.read_inode_range(ino, 0, usize::try_from(size).unwrap())
            .unwrap()
    }

    /// Every regular file below `directory` with its bytes.
    fn stored_files(directory: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
        let mut files = BTreeMap::new();
        let mut pending = vec![directory.to_path_buf()];
        while let Some(directory) = pending.pop() {
            for entry in fs::read_dir(&directory).unwrap() {
                let entry = entry.unwrap();
                if entry.file_type().unwrap().is_dir() {
                    pending.push(entry.path());
                } else {
                    files.insert(entry.path(), fs::read(entry.path()).unwrap());
                }
            }
        }
        files
    }

    #[test]
    fn name_max_is_255() {
        assert_eq!(NAME_MAX, 255);
        let exactly_255 = "a".repeat(255);
        assert_eq!(exactly_255.len(), NAME_MAX);
        let too_long = "a".repeat(256);
        assert!(too_long.len() > NAME_MAX);
    }

    #[test]
    fn continuous_notifications_still_honor_maximum_dirty_age() {
        let start = Instant::now();
        let timing = DirtyTiming {
            first: start,
            last: start + Duration::from_secs(29),
        };
        assert_eq!(timing.due(), start + MAX_DIRTY_INTERVAL);
    }

    /// The save files of a store by name, oldest first.
    fn save_names(directory: &Path) -> Vec<String> {
        let saves = directory.join(store::STORE_DIR).join("saves");
        crate::store::testing::names(&saves)
    }

    fn newest_save(directory: &Path) -> PathBuf {
        let name = save_names(directory).pop().unwrap();
        directory.join(store::STORE_DIR).join("saves").join(name)
    }

    #[test]
    fn a_save_of_another_writer_latches_the_mount_and_stays() {
        let dir = PathBuf::from("target/test-conflict");
        let _ = fs::remove_dir_all(&dir);
        let ztfs = ZeroTrustFs::new("conflict-pw", dir.clone());
        let ino = add_file(&ztfs, "data.txt");
        ztfs.open_inode(ino).unwrap();
        ztfs.write_inode_content(ino, 0, b"before").unwrap();
        ztfs.flush_state().unwrap();

        // Another computer that uses the same directory saved at the same time.
        ztfs.write_inode_content(ino, 0, b"after!").unwrap();
        let newest = ztfs.inner.saved.lock().unwrap().as_ref().unwrap().save;
        let foreign = dir
            .join(store::STORE_DIR)
            .join("saves")
            .join(store::SaveId::new(newest.number + 1).file_name());
        fs::write(&foreign, b"a save of another computer").unwrap();
        let before = stored_files(&dir);
        // The background check and the upload also read the store while it is
        // mounted. The mount must not take what they see for its own saves.
        ztfs.inner.store.load().unwrap_err();

        let error = ztfs.flush_state().unwrap_err();
        assert!(
            error.to_string().contains("disabled until remount"),
            "unexpected error: {error}"
        );
        assert_eq!(stored_files(&dir), before);
        assert!(ztfs.inner.read_only.load(Ordering::SeqCst));

        // This mount stays stopped even if the other save disappears again.
        fs::remove_file(&foreign).unwrap();
        let latched = ztfs.flush_state().unwrap_err();
        assert!(
            latched.to_string().contains("disabled until remount"),
            "unexpected error: {latched}"
        );
        drop(ztfs);

        let reopened = ZeroTrustFs::new("conflict-pw", dir.clone());
        assert_eq!(whole_file(&reopened, ino), b"before");
        drop(reopened);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_replaced_saves_directory_is_not_written() {
        let dir = PathBuf::from("target/test-replaced-saves");
        let _ = fs::remove_dir_all(&dir);
        let ztfs = ZeroTrustFs::new("conflict-pw", dir.clone());
        let saves = dir.join(store::STORE_DIR).join("saves");
        let displaced = dir.join("displaced");
        fs::rename(&saves, &displaced).unwrap();
        fs::create_dir(&saves).unwrap();
        add_file(&ztfs, "data.txt");

        let error = ztfs.flush_state().unwrap_err();
        assert!(error.to_string().contains("moved or replaced"), "{error}");
        assert_eq!(fs::read_dir(&saves).unwrap().count(), 0);
        assert_eq!(fs::read_dir(&displaced).unwrap().count(), 1);

        // Nothing is lost once the directory is back.
        fs::remove_dir(&saves).unwrap();
        fs::rename(&displaced, &saves).unwrap();
        ztfs.flush_state().unwrap();
        assert_eq!(save_count(&dir), 2);
        drop(ztfs);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_interrupted_creation_is_finished_with_the_same_passphrase() {
        let dir = PathBuf::from("target/test-interrupted-creation");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let key = StoreKey::random();
        Note::open(Path::new("target/test-state"), &key.store_id, &dir).start();
        crate::crypto::create_key_file(&dir, "creation-pw", &key, |_| Ok(())).unwrap();
        let key_file = fs::read(dir.join("_kdf.json")).unwrap();
        let ztfs = ZeroTrustFs::new("creation-pw", dir.clone());
        assert_eq!(fs::read(dir.join("_kdf.json")).unwrap(), key_file);
        assert_eq!(save_names(&dir).len(), 1);
        drop(ztfs);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_replaced_key_file_stops_saving_until_the_next_mount() {
        let dir = PathBuf::from("target/test-kdf-conflict");
        let _ = fs::remove_dir_all(&dir);
        let ztfs = ZeroTrustFs::new("conflict-pw", dir.clone());
        let ino = add_file(&ztfs, "data.txt");
        ztfs.open_inode(ino).unwrap();
        ztfs.write_inode_content(ino, 0, b"before").unwrap();
        ztfs.flush_state().unwrap();
        let kdf_before = fs::read(dir.join("_kdf.json")).unwrap();

        ztfs.write_inode_content(ino, 0, b"after!").unwrap();
        fs::write(dir.join("_kdf.json"), b"provider replacement").unwrap();
        let before = stored_files(&dir);
        let error = ztfs.flush_state().unwrap_err();
        assert!(
            error.to_string().contains("KDF metadata")
                && error.to_string().contains("changed externally"),
            "unexpected error: {error}"
        );
        assert_eq!(stored_files(&dir), before);
        assert!(ztfs.inner.read_only.load(Ordering::SeqCst));

        fs::write(dir.join("_kdf.json"), kdf_before).unwrap();
        assert!(
            ztfs.flush_state()
                .unwrap_err()
                .to_string()
                .contains("disabled until remount")
        );
        drop(ztfs);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn briefly_missing_key_file_delays_the_flush_without_latching() {
        let dir = PathBuf::from("target/test-kdf-briefly-missing");
        let _ = fs::remove_dir_all(&dir);
        let mut ztfs = ZeroTrustFs::new("conflict-pw", dir.clone());
        ztfs.stop_debounce_thread_for_test();
        let ino = add_file(&ztfs, "data.txt");
        ztfs.open_inode(ino).unwrap();
        ztfs.write_inode_content(ino, 0, b"kept").unwrap();
        let key_file = fs::read(dir.join("_kdf.json")).unwrap();
        fs::remove_file(dir.join("_kdf.json")).unwrap();
        let before = stored_files(&dir);
        let error = ztfs.flush_state().unwrap_err();
        assert!(error.to_string().contains("is missing"), "{error}");
        assert_eq!(stored_files(&dir), before);
        assert!(!ztfs.inner.read_only.load(Ordering::SeqCst));

        fs::write(dir.join("_kdf.json"), key_file).unwrap();
        ztfs.flush_state().unwrap();
        drop(ztfs);
        let reopened = ZeroTrustFs::new("conflict-pw", dir.clone());
        assert_eq!(whole_file(&reopened, ino), b"kept");
        drop(reopened);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn persistence_gate_rechecks_latched_writability_before_mutation() {
        let dir = PathBuf::from("target/test-gated-conflict-race");
        let _ = fs::remove_dir_all(&dir);
        let ztfs = ZeroTrustFs::new("conflict-pw", dir.clone());
        let before = ztfs.inner.state.read().unwrap().clone();
        let held_gate = ztfs.inner.persistence_mutex.lock().unwrap();
        let inner = Arc::clone(&ztfs.inner);
        let mutation = thread::spawn(move || -> std::io::Result<()> {
            let _gate = inner.persistence_mutex.lock().unwrap();
            inner.ensure_writable()?;
            inner.state.write().unwrap().get_mut(1).unwrap().perm = 0;
            Ok(())
        });

        ztfs.inner
            .latch_persistence_failure(std::io::Error::other("simulated cloud conflict"));
        drop(held_gate);
        assert!(mutation.join().unwrap().is_err());
        assert_eq!(*ztfs.inner.state.read().unwrap(), before);

        drop(ztfs);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn a_new_drive_needs_an_empty_directory() {
        let dir = PathBuf::from("target/test-new-store-not-empty");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        ensure_new_store_directory_empty(&dir).unwrap();
        fs::write(dir.join("notes.txt"), b"something else").unwrap();
        let error = ensure_new_store_directory_empty(&dir).unwrap_err();
        assert!(error.contains("notes.txt"), "unexpected error: {error}");
        assert!(error.contains("is not empty"), "unexpected error: {error}");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn detects_provider_generated_and_interrupted_control_siblings() {
        let dir = PathBuf::from("target/test-index-sibling-names");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        for name in [
            "_kdf.json",
            store::STORE_DIR,
            // Not ours, but harmless.
            ".DS_Store",
            "notes.txt",
        ] {
            fs::write(dir.join(name), b"canonical").unwrap();
        }
        ensure_no_head_siblings(&dir).unwrap();

        for sibling in [
            "_index 2.age",
            "_index (conflicted copy).age",
            "_INDEX.AGE",
            "._index.age.icloud",
            "._index.age.123.456.tmp",
            "Copy of _index.age",
            "_kdf 2.json",
            "._kdf.json.icloud",
            "._kdf.json.123.456.tmp",
            "_root 2.age",
            "_root (conflicted copy).age",
            "._root.age.icloud",
            "_write 2.manifest",
            "_z3-head-0123456789abcdef0123456789abcdeg.ready",
            "._z3-head-0123456789abcdef0123456789abcdef.ready",
            "_index.age",
            "_root.age",
            "_zdrive-v2",
            "_zdrive-v3",
            "_zdrive-v4 2",
            "_zdrive-v4 (conflicted copy)",
        ] {
            fs::write(dir.join(sibling), b"alternate generation").unwrap();
            let error = ensure_no_head_siblings(&dir).unwrap_err();
            assert!(error.to_string().contains(sibling), "{sibling}: {error}");
            fs::remove_file(dir.join(sibling)).unwrap();
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_control_sibling_refuses_every_mutation_before_the_store_is_touched() {
        let dir = PathBuf::from("target/test-index-sibling-conflict");
        let _ = fs::remove_dir_all(&dir);
        let ztfs = ZeroTrustFs::new("conflict-pw", dir.clone());
        let ino = add_file(&ztfs, "data.txt");
        ztfs.open_inode(ino).unwrap();
        ztfs.write_inode_content(ino, 0, b"before").unwrap();
        ztfs.flush_state().unwrap();

        ztfs.write_inode_content(ino, 0, b"after!").unwrap();
        let sibling = dir.join("_kdf 2.json");
        fs::write(&sibling, b"provider conflict").unwrap();
        let before = stored_files(&dir);

        let error = ztfs.flush_state().unwrap_err();
        assert!(
            error.to_string().contains("cloud-conflict backing"),
            "unexpected error: {error}"
        );
        assert!(ztfs.truncate_inode(ino, 4).is_err());
        assert_eq!(stored_files(&dir), before);
        assert!(ztfs.inner.read_only.load(Ordering::SeqCst));

        fs::remove_file(sibling).unwrap();
        let latched = ztfs.flush_state().unwrap_err();
        assert!(latched.to_string().contains("disabled until remount"));
        drop(ztfs);

        let reopened = ZeroTrustFs::new("conflict-pw", dir.clone());
        assert_eq!(whole_file(&reopened, ino), b"before");
        drop(reopened);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn encrypted_files_without_their_key_file_are_left_alone() {
        let directory = PathBuf::from("target/test-store-without-kdf");
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(directory.join(store::STORE_DIR)).unwrap();

        let error = ensure_controls_have_kdf(&directory).unwrap_err();
        assert!(error.contains("no _kdf.json"), "{error}");

        fs::write(directory.join("_kdf.json"), b"provider KDF").unwrap();
        ensure_controls_have_kdf(&directory).unwrap();
        fs::remove_dir(directory.join(store::STORE_DIR)).unwrap();
        fs::remove_file(directory.join("_kdf.json")).unwrap();
        ensure_controls_have_kdf(&directory).unwrap();

        let _ = fs::remove_dir_all(directory);
    }

    #[test]
    fn new_kdf_publication_rechecks_every_control_before_and_after_publish() {
        for (control, arrival_phase) in [
            ("_index.age", KdfPublicationPhase::Before),
            ("_root.age", KdfPublicationPhase::Before),
            (store::STORE_DIR, KdfPublicationPhase::Before),
            ("_index.age", KdfPublicationPhase::After),
            ("_root.age", KdfPublicationPhase::After),
            (store::STORE_DIR, KdfPublicationPhase::After),
        ] {
            let label = control.trim_matches(['_', '.']).replace(['.', '/'], "-");
            let directory = PathBuf::from(format!(
                "target/test-kdf-publication-{label}-phase-{arrival_phase:?}"
            ));
            let _ = fs::remove_dir_all(&directory);
            fs::create_dir_all(&directory).unwrap();
            let injected = std::cell::Cell::new(false);

            let key = StoreKey::random();
            let error =
                crate::crypto::create_key_file(&directory, "publication-pw", &key, |phase| {
                    if phase == arrival_phase && !injected.replace(true) {
                        fs::write(directory.join(control), b"provider control evidence")
                            .map_err(|error| error.to_string())?;
                    }
                    ensure_new_kdf_publication_safe(&directory)
                })
                .unwrap_err();

            assert!(injected.get());
            assert!(error.contains("appeared"), "{error}");
            assert_eq!(
                fs::read(directory.join(control)).unwrap(),
                b"provider control evidence"
            );
            assert_eq!(
                backing_entry_exists(&directory.join("_kdf.json")).unwrap(),
                arrival_phase == KdfPublicationPhase::After,
                "the canonical KDF must be absent before publication and preserved after publication"
            );
            let retained_temps = fs::read_dir(&directory)
                .unwrap()
                .filter_map(Result::ok)
                .filter(|entry| {
                    entry
                        .file_name()
                        .to_string_lossy()
                        .starts_with("._kdf.json.")
                })
                .count();
            assert_eq!(
                retained_temps, 1,
                "a durable KDF staging file must remain as initialization evidence"
            );
            if arrival_phase == KdfPublicationPhase::After {
                assert!(crate::crypto::load_key_file(&directory).unwrap().is_some());
            }

            let _ = fs::remove_dir_all(directory);
        }
    }

    // --- Regression tests for the open/release/truncate/fsync fixes -------

    fn add_file(ztfs: &ZeroTrustFs, name: &str) -> u64 {
        ztfs.inner
            .state
            .write()
            .unwrap()
            .create(file_entry(name, &FileContent::Zeros, 0))
    }

    fn save_count(directory: &Path) -> usize {
        save_names(directory).len()
    }

    fn unsaved_chunks(ztfs: &ZeroTrustFs) -> usize {
        let overlay = ztfs.inner.dirty_overlay.lock().unwrap();
        overlay.files.values().map(|file| file.chunks.len()).sum()
    }

    fn newest_number(ztfs: &ZeroTrustFs) -> u64 {
        ztfs.inner
            .saved
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .save
            .number
    }

    fn regular_file_summary(directory: &Path) -> (usize, u64) {
        let mut count = 0usize;
        let mut bytes = 0u64;
        let mut stack = vec![directory.to_path_buf()];
        while let Some(parent) = stack.pop() {
            for entry in fs::read_dir(parent).unwrap() {
                let entry = entry.unwrap();
                let metadata = entry.metadata().unwrap();
                if metadata.is_dir() {
                    stack.push(entry.path());
                } else {
                    assert!(metadata.is_file());
                    count += 1;
                    bytes = bytes.checked_add(metadata.len()).unwrap();
                }
            }
        }
        (count, bytes)
    }

    fn report_small_file_measurement(
        label: &str,
        directory: &Path,
        object_count_before: usize,
        file_summary_before: (usize, u64),
        checkpoints: &[crate::fault::DurabilityCheckpoint],
        elapsed: Duration,
    ) {
        use crate::fault::DurabilityEvent;

        let (file_count, bytes) = regular_file_summary(directory);
        let count = |event| {
            checkpoints
                .iter()
                .filter(|checkpoint| checkpoint.event == event)
                .count()
        };
        eprintln!(
            "ZDRIVE_SMALL_FILE_MEASUREMENT label={label} added_objects={} added_backing_regular_files={} added_backing_regular_file_st_size_bytes={} checkpoints={} writes={} file_syncs={} renames={} directory_syncs={} cleanups={} elapsed_ms={}",
            save_count(directory) - object_count_before,
            file_count - file_summary_before.0,
            bytes - file_summary_before.1,
            checkpoints.len(),
            count(DurabilityEvent::Write),
            count(DurabilityEvent::FileSync),
            count(DurabilityEvent::Rename),
            count(DurabilityEvent::DirectorySync),
            count(DurabilityEvent::Cleanup),
            elapsed.as_millis(),
        );
    }

    fn require_small_file_measurement_opt_in() {
        assert_eq!(
            std::env::var("ZDRIVE_RUN_SMALL_FILE_MEASUREMENTS").as_deref(),
            Ok("1"),
            "manual measurements require ZDRIVE_RUN_SMALL_FILE_MEASUREMENTS=1"
        );
    }

    #[test]
    #[ignore = "manual structural small-file measurement"]
    fn measure_batch_of_1000_empty_files() {
        use crate::fault::FaultInjectionGuard;

        require_small_file_measurement_opt_in();
        let process = std::process::id();
        let directory = PathBuf::from(format!("target/measure-small-files-{process}-empty"));
        let _ = fs::remove_dir_all(&directory);
        let mut ztfs = ZeroTrustFs::new("pw", directory.clone());
        ztfs.stop_debounce_thread_for_test();
        let objects_before = save_count(&directory);
        let files_before = regular_file_summary(&directory);
        let recorder = FaultInjectionGuard::record();
        let started = Instant::now();
        for index in 0..1_000 {
            add_file(&ztfs, &format!("e{index:06}"));
        }
        ztfs.mark_dirty();
        ztfs.flush_state().unwrap();
        let elapsed = started.elapsed();
        let checkpoints = recorder.checkpoints();
        drop(recorder);
        report_small_file_measurement(
            "1000-empty",
            &directory,
            objects_before,
            files_before,
            &checkpoints,
            elapsed,
        );
        drop(ztfs);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    #[ignore = "manual structural small-file measurement"]
    fn measure_batch_of_1000_one_byte_files() {
        use crate::fault::FaultInjectionGuard;

        require_small_file_measurement_opt_in();
        let process = std::process::id();
        let directory = PathBuf::from(format!("target/measure-small-files-{process}-one-byte"));
        let _ = fs::remove_dir_all(&directory);
        let mut ztfs = ZeroTrustFs::new("pw", directory.clone());
        ztfs.stop_debounce_thread_for_test();
        let objects_before = save_count(&directory);
        let files_before = regular_file_summary(&directory);
        let recorder = FaultInjectionGuard::record();
        let started = Instant::now();
        let mut opened = Vec::with_capacity(1_000);
        for index in 0..1_000 {
            let ino = add_file(&ztfs, &format!("t{index:06}"));
            ztfs.open_inode(ino).unwrap();
            ztfs.write_inode_content(ino, 0, &[((index % 255) + 1) as u8])
                .unwrap();
            opened.push(ino);
        }
        ztfs.flush_state().unwrap();
        for ino in opened {
            ztfs.release_inode(ino).unwrap();
        }
        let elapsed = started.elapsed();
        let checkpoints = recorder.checkpoints();
        drop(recorder);
        report_small_file_measurement(
            "1000-one-byte",
            &directory,
            objects_before,
            files_before,
            &checkpoints,
            elapsed,
        );
        drop(ztfs);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    #[ignore = "manual structural small-file measurement"]
    fn measure_100_one_byte_files_with_last_close() {
        use crate::fault::FaultInjectionGuard;

        require_small_file_measurement_opt_in();
        let process = std::process::id();
        let directory = PathBuf::from(format!("target/measure-small-files-{process}-last-close"));
        let _ = fs::remove_dir_all(&directory);
        let mut ztfs = ZeroTrustFs::new("pw", directory.clone());
        ztfs.stop_debounce_thread_for_test();
        let objects_before = save_count(&directory);
        let files_before = regular_file_summary(&directory);
        let recorder = FaultInjectionGuard::record();
        let started = Instant::now();
        for index in 0..100 {
            let ino = add_file(&ztfs, &format!("c{index:06}"));
            ztfs.open_inode(ino).unwrap();
            ztfs.write_inode_content(ino, 0, &[((index % 255) + 1) as u8])
                .unwrap();
            ztfs.release_inode(ino).unwrap();
        }
        let elapsed = started.elapsed();
        let checkpoints = recorder.checkpoints();
        drop(recorder);
        report_small_file_measurement(
            "100-one-byte-last-close",
            &directory,
            objects_before,
            files_before,
            &checkpoints,
            elapsed,
        );
        drop(ztfs);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    #[ignore = "manual structural small-file measurement"]
    fn measure_one_byte_file_with_100_fsyncs() {
        use crate::fault::FaultInjectionGuard;

        require_small_file_measurement_opt_in();
        let process = std::process::id();
        let directory = PathBuf::from(format!("target/measure-small-files-{process}-fsync"));
        let _ = fs::remove_dir_all(&directory);
        let mut ztfs = ZeroTrustFs::new("pw", directory.clone());
        ztfs.stop_debounce_thread_for_test();
        let objects_before = save_count(&directory);
        let files_before = regular_file_summary(&directory);
        let ino = add_file(&ztfs, "repeated");
        ztfs.open_inode(ino).unwrap();
        let recorder = FaultInjectionGuard::record();
        let started = Instant::now();
        for index in 0..100u8 {
            ztfs.write_inode_content(ino, 0, &[1 + (index & 1)])
                .unwrap();
            ztfs.fsync_inode(ino).unwrap();
        }
        let elapsed = started.elapsed();
        let checkpoints = recorder.checkpoints();
        drop(recorder);
        report_small_file_measurement(
            "one-byte-100-fsyncs",
            &directory,
            objects_before,
            files_before,
            &checkpoints,
            elapsed,
        );
        drop(ztfs);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    #[ignore = "manual structural small-file measurement"]
    fn measure_unlink_1000_files() {
        use crate::fault::FaultInjectionGuard;

        require_small_file_measurement_opt_in();
        let process = std::process::id();
        let directory = PathBuf::from(format!("target/measure-small-files-{process}-unlink"));
        let _ = fs::remove_dir_all(&directory);
        let mut ztfs = ZeroTrustFs::new("pw", directory.clone());
        ztfs.stop_debounce_thread_for_test();
        for index in 0..1_000 {
            add_file(&ztfs, &format!("u{index:06}"));
        }
        ztfs.mark_dirty();
        ztfs.flush_state().unwrap();
        let objects_before = save_count(&directory);
        let files_before = regular_file_summary(&directory);
        let recorder = FaultInjectionGuard::record();
        let started = Instant::now();
        for index in 0..1_000 {
            ztfs.unlink_name(1, &format!("u{index:06}")).unwrap();
        }
        ztfs.fsync_inode(1).unwrap();
        let elapsed = started.elapsed();
        let checkpoints = recorder.checkpoints();
        drop(recorder);
        report_small_file_measurement(
            "unlink-1000-empty",
            &directory,
            objects_before,
            files_before,
            &checkpoints,
            elapsed,
        );
        drop(ztfs);
        fs::remove_dir_all(directory).unwrap();
    }

    /// Costs of a store with `ZDRIVE_MEASURE_FILES` files of
    /// `ZDRIVE_MEASURE_BYTES` bytes. Run it in a release build.
    #[test]
    #[ignore = "manual structural scale measurement"]
    fn measure_store_at_scale() {
        require_small_file_measurement_opt_in();
        let setting = |name: &str| -> usize { std::env::var(name).expect(name).parse().unwrap() };
        let files = setting("ZDRIVE_MEASURE_FILES");
        let payload = vec![7u8; setting("ZDRIVE_MEASURE_BYTES")];
        let directory = PathBuf::from(format!(
            "target/measure-scale-{}-{files}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&directory);
        let mut ztfs = ZeroTrustFs::new("pw", directory.clone());
        ztfs.stop_debounce_thread_for_test();
        let measure = |label: &str, step: &mut dyn FnMut()| {
            let before = regular_file_summary(&directory);
            let started = Instant::now();
            step();
            let elapsed = started.elapsed();
            let after = regular_file_summary(&directory);
            eprintln!(
                "ZDRIVE_SCALE files={files} bytes={} step={label} added_files={} added_bytes={} elapsed_ms={}",
                payload.len(),
                after.0 as i64 - before.0 as i64,
                after.1 as i64 - before.1 as i64,
                elapsed.as_millis()
            );
        };

        let mut inodes = Vec::with_capacity(files);
        measure("populate", &mut || {
            while inodes.len() < files {
                let first = inodes.len();
                for index in first..files.min(first + 1_000) {
                    let ino = add_file(&ztfs, &format!("document-{index:08}.txt"));
                    ztfs.open_inode(ino).unwrap();
                    if !payload.is_empty() {
                        ztfs.write_inode_content(ino, 0, &payload).unwrap();
                    }
                    inodes.push(ino);
                }
                ztfs.mark_dirty();
                ztfs.flush_state().unwrap();
                for &ino in &inodes[first..] {
                    ztfs.release_inode(ino).unwrap();
                }
            }
        });
        measure("save-existing-x10", &mut || {
            for round in 0..10usize {
                let ino = inodes[(round * 7919) % files];
                ztfs.open_inode(ino).unwrap();
                ztfs.write_inode_content(ino, 0, b"x").unwrap();
                ztfs.fsync_inode(ino).unwrap();
                ztfs.release_inode(ino).unwrap();
            }
        });
        measure("save-new-x10", &mut || {
            for round in 0..10usize {
                let ino = add_file(&ztfs, &format!("new-{round}"));
                ztfs.open_inode(ino).unwrap();
                ztfs.write_inode_content(ino, 0, b"n").unwrap();
                ztfs.release_inode(ino).unwrap();
            }
        });
        let remount = |ztfs: ZeroTrustFs, label: &str| {
            drop(ztfs);
            let mut mounted = None;
            measure(label, &mut || {
                mounted = Some(ZeroTrustFs::new("pw", directory.clone()));
            });
            mounted.unwrap()
        };
        ztfs = remount(ztfs, "mount");
        // Keep every 50th file, so nearly every index page stays, almost empty.
        measure("delete-all-but-every-50th", &mut || {
            for index in (0..files).filter(|index| index % 50 != 0) {
                ztfs.unlink_name(1, &format!("document-{index:08}.txt"))
                    .unwrap();
            }
            ztfs.fsync_inode(1).unwrap();
        });
        let ztfs = remount(ztfs, "mount-after-delete");
        assert_eq!(
            ztfs.inner.state.read().unwrap().len(),
            files.div_ceil(50) + 11
        );
        drop(ztfs);
        fs::remove_dir_all(directory).unwrap();
    }

    fn leave_overlay_after_failed_last_release(ztfs: &ZeroTrustFs, ino: u64) {
        use crate::fault::FaultInjectionGuard;

        let injector = FaultInjectionGuard::fail_at(1);
        let error = ztfs.release_inode(ino).unwrap_err();
        drop(injector);
        assert!(
            error.to_string().contains("deterministic injected crash"),
            "last release failed for an unexpected reason: {error}"
        );
        assert_eq!(
            ztfs.inner.open_counts.lock().unwrap().get(&ino).copied(),
            None,
            "the failed last release must leave no open-handle count"
        );
        assert!(
            ztfs.has_dirty_inode(ino),
            "the failed last release discarded its dirty overlay"
        );
        assert!(
            ztfs.inner.persistence_error().is_none(),
            "an early injected failure should remain retryable"
        );
    }

    fn copy_test_directory(source: &Path, destination: &Path) {
        let _ = fs::remove_dir_all(destination);
        copy_tree(source, destination);
    }

    #[test]
    fn a_second_open_and_a_first_release_keep_unwritten_content() {
        let dir = PathBuf::from("target/test-last-release");
        let _ = fs::remove_dir_all(&dir);
        let ztfs = ZeroTrustFs::new("pw", dir.clone());
        let ino = add_file(&ztfs, "shared.txt");
        ztfs.flush_state().unwrap();
        ztfs.open_inode(ino).unwrap();
        ztfs.write_inode_content(ino, 0, b"final").unwrap();
        ztfs.open_inode(ino).unwrap();
        assert_eq!(whole_file(&ztfs, ino), b"final");

        let before = stored_files(&dir);
        ztfs.release_inode(ino).unwrap();
        assert_eq!(
            stored_files(&dir),
            before,
            "must not persist before the last release"
        );
        ztfs.release_inode(ino).unwrap();
        assert!(!ztfs.has_dirty_inode(ino));
        drop(ztfs);
        let reopened = ZeroTrustFs::new("pw", dir.clone());
        assert_eq!(whole_file(&reopened, ino), b"final");
        drop(reopened);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn truncating_a_closed_file_shrinks_and_zero_fills() {
        let dir = PathBuf::from("target/test-truncate-closed");
        let _ = fs::remove_dir_all(&dir);
        let ztfs = ZeroTrustFs::new("pw", dir.clone());
        let ino = add_file(&ztfs, "log.txt");
        ztfs.open_inode(ino).unwrap();
        ztfs.write_inode_content(ino, 0, b"0123456789").unwrap();
        ztfs.release_inode(ino).unwrap();

        ztfs.truncate_inode(ino, 4).unwrap();
        ztfs.flush_state().unwrap();
        assert_eq!(whole_file(&ztfs, ino), b"0123");
        ztfs.truncate_inode(ino, 6).unwrap();
        ztfs.flush_state().unwrap();
        drop(ztfs);
        let reopened = ZeroTrustFs::new("pw", dir.clone());
        assert_eq!(whole_file(&reopened, ino), b"0123\0\0");
        drop(reopened);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn truncating_an_open_file_resizes_unwritten_content() {
        let dir = PathBuf::from("target/test-truncate-open");
        let _ = fs::remove_dir_all(&dir);
        let ztfs = ZeroTrustFs::new("pw", dir.clone());
        let ino = add_file(&ztfs, "buf.txt");
        ztfs.open_inode(ino).unwrap();
        ztfs.write_inode_content(ino, 0, b"abcdef").unwrap();
        ztfs.truncate_inode(ino, 3).unwrap();
        assert!(
            ztfs.inner.index_dirty.load(Ordering::Acquire),
            "an open-file truncate must wake the debounce persistence path"
        );
        assert_eq!(whole_file(&ztfs, ino), b"abc");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fsync_persists_open_content_even_while_writes_are_paused() {
        let dir = PathBuf::from("target/test-fsync");
        let _ = fs::remove_dir_all(&dir);
        let ztfs = ZeroTrustFs::new("pw", dir.clone());
        let ino = add_file(&ztfs, "data.txt");
        ztfs.open_inode(ino).unwrap();
        ztfs.write_inode_content(ino, 0, b"synced").unwrap();
        assert!(
            ztfs.inner.index_dirty.load(Ordering::Acquire),
            "a content write must wake the debounce persistence path"
        );
        // A remote conflict blocks new writes. Content accepted before that
        // must still become durable, never be reported as such from memory.
        assert!(ztfs.inner.block_writes_for_remote("test".to_string()));
        ztfs.fsync_inode(ino).unwrap();

        let copy = PathBuf::from("target/test-fsync-copy");
        copy_test_directory(&dir, &copy);
        let reopened = ZeroTrustFs::new("pw", copy.clone());
        assert_eq!(whole_file(&reopened, ino), b"synced");
        drop(reopened);
        let _ = fs::remove_dir_all(&copy);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fsync_persists_pending_metadata_without_a_forced_clean_rewrite() {
        let dir = PathBuf::from("target/test-fsync-metadata");
        let _ = fs::remove_dir_all(&dir);
        let ino;
        {
            let ztfs = ZeroTrustFs::new("pw", dir.clone());
            ino = add_file(&ztfs, "metadata.txt");
            ztfs.flush_state().unwrap();
            ztfs.inner.state.write().unwrap().get_mut(ino).unwrap().perm = 0o600;
            ztfs.mark_dirty();
            ztfs.fsync_inode(ino).unwrap();
        }

        let reopened = ZeroTrustFs::new("pw", dir.clone());
        assert_eq!(
            reopened.inner.state.read().unwrap().get(ino).unwrap().perm,
            0o600
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// Reading, closing and syncing a clean file must not write anything:
    /// new random nonces would upload unchanged content again.
    #[test]
    fn clean_open_fsync_and_release_write_nothing() {
        let dir = PathBuf::from("target/test-clean-fsync");
        let _ = fs::remove_dir_all(&dir);
        let ztfs = ZeroTrustFs::new("pw", dir.clone());
        let ino = add_file(&ztfs, "clean.txt");
        ztfs.open_inode(ino).unwrap();
        ztfs.write_inode_content(ino, 0, b"unchanged").unwrap();
        ztfs.release_inode(ino).unwrap();
        ztfs.flush_state().unwrap();
        let before = stored_files(&dir);

        ztfs.open_inode(ino).unwrap();
        assert_eq!(whole_file(&ztfs, ino), b"unchanged");
        ztfs.fsync_inode(ino).unwrap();
        ztfs.release_inode(ino).unwrap();

        assert_eq!(stored_files(&dir), before);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A clean mount lifecycle must leave the store byte-for-byte unchanged
    /// instead of creating a spurious cloud sync revision.
    #[test]
    fn clean_reopen_and_drop_write_nothing() {
        let dir = PathBuf::from("target/test-clean-reopen");
        let _ = fs::remove_dir_all(&dir);
        drop(ZeroTrustFs::new("pw", dir.clone()));
        let before = stored_files(&dir);
        drop(ZeroTrustFs::new("pw", dir.clone()));
        assert_eq!(stored_files(&dir), before);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A truncate after fsync is a new dirty generation and must survive the
    /// final release.
    #[test]
    fn truncate_after_fsync_is_persisted() {
        let dir = PathBuf::from("target/test-truncate-after-fsync");
        let _ = fs::remove_dir_all(&dir);
        let ztfs = ZeroTrustFs::new("pw", dir.clone());
        let ino = add_file(&ztfs, "data.txt");
        ztfs.open_inode(ino).unwrap();
        ztfs.write_inode_content(ino, 0, b"abcdef").unwrap();
        ztfs.fsync_inode(ino).unwrap();
        ztfs.truncate_inode(ino, 3).unwrap();
        ztfs.release_inode(ino).unwrap();
        drop(ztfs);
        let reopened = ZeroTrustFs::new("pw", dir.clone());
        assert_eq!(whole_file(&reopened, ino), b"abc");
        drop(reopened);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn huge_write_offset_is_rejected_without_panicking() {
        let dir = PathBuf::from("target/test-write-overflow");
        let _ = fs::remove_dir_all(&dir);
        let ztfs = ZeroTrustFs::new("pw", dir.clone());
        let ino = add_file(&ztfs, "data.txt");
        ztfs.open_inode(ino).unwrap();
        let error = ztfs.write_inode_content(ino, u64::MAX, b"x").unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EFBIG));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn statfs_uses_real_backing_filesystem_capacity() {
        let dir = PathBuf::from("target/test-backing-statfs");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let stat = backing_statfs(&dir).unwrap();
        assert!(stat.blocks > 0);
        assert!(stat.bsize > 0);
        assert!(stat.frsize > 0);
        assert!(stat.bavail <= stat.blocks);

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn a_change_never_overwrites_an_older_save() {
        let dir = PathBuf::from("target/test-bounded-io");
        let _ = fs::remove_dir_all(&dir);
        let ztfs = ZeroTrustFs::new("pw", dir.clone());

        let ino = add_file(&ztfs, "large-sparse.bin");
        ztfs.open_inode(ino).unwrap();
        let offset = store::CHUNK_SIZE as u64 * 4 + 23;
        ztfs.write_inode_content(ino, offset, b"first-generation")
            .unwrap();
        ztfs.fsync_inode(ino).unwrap();

        let before = stored_files(&dir);
        ztfs.write_inode_content(ino, offset, b"second-generation")
            .unwrap();
        ztfs.fsync_inode(ino).unwrap();
        let after = stored_files(&dir);
        assert_eq!(after.len(), before.len() + 1);
        for (path, bytes) in &before {
            assert_eq!(after.get(path), Some(bytes), "{}", path.display());
        }
        ztfs.release_inode(ino).unwrap();
        drop(ztfs);

        let reopened = ZeroTrustFs::new("pw", dir.clone());
        assert_eq!(
            reopened
                .read_inode_range(ino, offset, "second-generation".len())
                .unwrap(),
            b"second-generation"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn small_writes_coalesce_in_bounded_overlay_until_fsync() {
        let dir = PathBuf::from("target/test-dirty-overlay-coalesce");
        let _ = fs::remove_dir_all(&dir);
        let ztfs = ZeroTrustFs::new("pw", dir.clone());
        let ino = add_file(&ztfs, "coalesced.bin");
        ztfs.open_inode(ino).unwrap();
        let before = save_count(&dir);

        ztfs.write_inode_content(ino, 0, b"b").unwrap();
        {
            let overlay = ztfs.inner.dirty_overlay.lock().unwrap();
            let chunk = &overlay.files[&ino].chunks[&0];
            assert_eq!(chunk.len(), 1);
            assert!(chunk.capacity() < store::CHUNK_SIZE);
        }
        for (offset, byte) in b"ounded-overlay".iter().copied().enumerate() {
            let offset = offset + 1;
            ztfs.write_inode_content(ino, offset as u64, &[byte])
                .unwrap();
        }

        assert_eq!(save_count(&dir), before);
        {
            let overlay = ztfs.inner.dirty_overlay.lock().unwrap();
            let chunk = &overlay.files[&ino].chunks[&0];
            assert_eq!(chunk.len(), b"bounded-overlay".len());
            assert!(chunk.capacity() < store::CHUNK_SIZE);
        }
        assert_eq!(
            ztfs.read_inode_range(ino, 0, 64).unwrap(),
            b"bounded-overlay"
        );

        ztfs.fsync_inode(ino).unwrap();
        assert_eq!(save_count(&dir), before + 1);
        assert_eq!(unsaved_chunks(&ztfs), 0);
        ztfs.release_inode(ino).unwrap();
        drop(ztfs);

        let reopened = ZeroTrustFs::new("pw", dir.clone());
        assert_eq!(
            reopened.read_inode_range(ino, 0, 64).unwrap(),
            b"bounded-overlay"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn overlay_grows_only_to_the_highest_written_byte_within_a_chunk() {
        let dir = PathBuf::from("target/test-dirty-overlay-compact-growth");
        let _ = fs::remove_dir_all(&dir);
        let ztfs = ZeroTrustFs::new("pw", dir.clone());
        let ino = add_file(&ztfs, "compact-growth.bin");
        ztfs.open_inode(ino).unwrap();
        let offset = 64 * 1024 + 7;

        ztfs.write_inode_content(ino, offset as u64, b"x").unwrap();
        {
            let overlay = ztfs.inner.dirty_overlay.lock().unwrap();
            let chunk = &overlay.files[&ino].chunks[&0];
            assert_eq!(chunk.len(), offset + 1);
            assert!(chunk.capacity() < store::CHUNK_SIZE);
        }
        assert_eq!(
            ztfs.read_inode_range(ino, offset as u64 - 2, 3).unwrap(),
            b"\0\0x"
        );

        ztfs.write_inode_content(ino, store::CHUNK_SIZE as u64 - 1, b"z")
            .unwrap();
        {
            let overlay = ztfs.inner.dirty_overlay.lock().unwrap();
            let chunk = &overlay.files[&ino].chunks[&0];
            assert_eq!(chunk.len(), store::CHUNK_SIZE);
        }
        assert_eq!(
            ztfs.read_inode_range(ino, store::CHUNK_SIZE as u64 - 3, 3)
                .unwrap(),
            b"\0\0z"
        );
        ztfs.fsync_inode(ino).unwrap();
        ztfs.release_inode(ino).unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn compact_overlay_uses_capped_geometric_growth_for_byte_appends() {
        let dir = PathBuf::from("target/test-dirty-overlay-geometric-growth");
        let _ = fs::remove_dir_all(&dir);
        let mut ztfs = ZeroTrustFs::new("pw", dir.clone());
        ztfs.stop_debounce_thread_for_test();
        let ino = add_file(&ztfs, "geometric-growth.bin");
        ztfs.open_inode(ino).unwrap();
        let mut previous_capacity = 0usize;
        let mut capacity_changes = 0usize;

        for offset in 0..=8 * 1024 {
            ztfs.write_inode_content(ino, offset as u64, b"x").unwrap();
            let capacity =
                ztfs.inner.dirty_overlay.lock().unwrap().files[&ino].chunks[&0].capacity();
            if capacity != previous_capacity {
                capacity_changes += 1;
                previous_capacity = capacity;
            }
            if offset == 0 {
                assert!(capacity >= 4 * 1024);
                assert!(capacity < store::CHUNK_SIZE);
            }
        }

        let overlay = ztfs.inner.dirty_overlay.lock().unwrap();
        assert_eq!(overlay.files[&ino].chunks[&0].len(), 8 * 1024 + 1);
        assert!(
            capacity_changes <= 3,
            "observed {capacity_changes} reallocations"
        );
        drop(overlay);
        ztfs.fsync_inode(ino).unwrap();
        ztfs.release_inode(ino).unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn overlay_handles_cross_chunk_write_and_read() {
        let dir = PathBuf::from("target/test-dirty-overlay-cross-chunk");
        let _ = fs::remove_dir_all(&dir);
        let ztfs = ZeroTrustFs::new("pw", dir.clone());
        let ino = add_file(&ztfs, "boundary.bin");
        ztfs.open_inode(ino).unwrap();
        let offset = store::CHUNK_SIZE as u64 - 3;

        ztfs.write_inode_content(ino, offset, b"abcdef").unwrap();

        {
            let overlay = ztfs.inner.dirty_overlay.lock().unwrap();
            assert_eq!(overlay.bytes, store::CHUNK_SIZE + 3);
            assert_eq!(overlay.files[&ino].chunks[&0].len(), store::CHUNK_SIZE);
            assert_eq!(overlay.files[&ino].chunks[&1].len(), 3);
            assert!(overlay.files[&ino].chunks[&1].capacity() < store::CHUNK_SIZE);
        }
        assert_eq!(
            ztfs.read_inode_range(ino, offset - 2, 10).unwrap(),
            b"\0\0abcdef"
        );
        ztfs.fsync_inode(ino).unwrap();
        assert_eq!(
            ztfs.read_inode_range(ino, offset - 2, 10).unwrap(),
            b"\0\0abcdef"
        );
        ztfs.release_inode(ino).unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn overlay_reads_last_representable_sparse_byte_before_and_after_flush() {
        let dir = PathBuf::from("target/test-dirty-overlay-u64-boundary");
        let _ = fs::remove_dir_all(&dir);
        let ztfs = ZeroTrustFs::new("pw", dir.clone());
        let ino = add_file(&ztfs, "boundary.bin");
        ztfs.open_inode(ino).unwrap();
        let offset = u64::MAX - 1;

        assert_eq!(ztfs.write_inode_content(ino, offset, b"x").unwrap(), 1);
        assert_eq!(
            ztfs.read_inode_range(ino, offset, 1).unwrap(),
            b"x",
            "the dirty final chunk must be readable before persistence"
        );
        ztfs.fsync_inode(ino).unwrap();
        ztfs.release_inode(ino).unwrap();
        drop(ztfs);

        let reopened = ZeroTrustFs::new("pw", dir.clone());
        assert_eq!(
            reopened.read_inode_range(ino, offset, 1).unwrap(),
            b"x",
            "the final sparse byte must remain readable after root-last persistence"
        );
        drop(reopened);
        let _ = fs::remove_dir_all(&dir);
    }

    /// Fills the memory for unsaved data with one file.
    fn fill_unsaved_memory(ztfs: &ZeroTrustFs, ino: u64) -> usize {
        let chunks = DIRTY_BYTE_LIMIT / store::CHUNK_SIZE;
        for chunk in 0..chunks {
            let offset = (chunk * store::CHUNK_SIZE) as u64;
            ztfs.write_inode_content(ino, offset, &vec![chunk as u8; store::CHUNK_SIZE])
                .unwrap();
        }
        assert_eq!(unsaved_chunks(ztfs), chunks);
        assert_eq!(
            ztfs.inner.dirty_overlay.lock().unwrap().bytes,
            DIRTY_BYTE_LIMIT
        );
        chunks
    }

    #[test]
    fn full_memory_is_saved_before_another_write_is_accepted() {
        let dir = crate::remote::TestDir::new("dirty-overlay-pressure");
        let dir = dir.path().join("store");
        let mut ztfs = ZeroTrustFs::new("pw", dir.clone());
        ztfs.stop_debounce_thread_for_test();
        let ino = add_file(&ztfs, "pressure.bin");
        ztfs.open_inode(ino).unwrap();
        let before = save_count(&dir);
        let chunks = fill_unsaved_memory(&ztfs, ino);
        assert_eq!(save_count(&dir), before);

        // Changing unsaved bytes needs no more memory.
        ztfs.write_inode_content(ino, 7, b"x").unwrap();
        assert_eq!(save_count(&dir), before);

        let end = (chunks * store::CHUNK_SIZE) as u64;
        ztfs.write_inode_content(ino, end, &[chunks as u8]).unwrap();
        assert_eq!(save_count(&dir), before + 1);
        assert_eq!(ztfs.inner.dirty_overlay.lock().unwrap().bytes, 1);
        for chunk in 0..=chunks {
            let offset = (chunk * store::CHUNK_SIZE) as u64;
            assert_eq!(
                ztfs.read_inode_range(ino, offset, 1).unwrap(),
                [chunk as u8]
            );
        }
        ztfs.fsync_inode(ino).unwrap();
        ztfs.release_inode(ino).unwrap();
    }

    #[test]
    fn many_changed_files_are_saved_before_the_next_change() {
        let dir = crate::remote::TestDir::new("dirty-inode-pressure");
        let dir = dir.path().join("store");
        let mut ztfs = ZeroTrustFs::new("pw", dir.clone());
        ztfs.stop_debounce_thread_for_test();
        let before = save_count(&dir);
        let owner = fuser::Owner {
            uid: 501,
            gid: 20,
            supplementary_gid: None,
        };
        for index in 0..DIRTY_INODE_LIMIT {
            ztfs.mknod_name(1, &format!("f{index}"), 0o644, owner)
                .unwrap();
        }
        assert_eq!(save_count(&dir), before);
        ztfs.mknod_name(1, "last", 0o644, owner).unwrap();
        assert_eq!(save_count(&dir), before + 1);
        assert_eq!(ztfs.inner.state.read().unwrap().changed_count(), 1);
    }

    #[test]
    fn a_failed_save_of_full_memory_refuses_the_next_write() {
        use crate::fault::FaultInjectionGuard;

        let dir = crate::remote::TestDir::new("dirty-overlay-pressure-failure");
        let dir = dir.path().join("store");
        let mut ztfs = ZeroTrustFs::new("pw", dir.clone());
        ztfs.stop_debounce_thread_for_test();
        let ino = add_file(&ztfs, "pressure-failure.bin");
        ztfs.open_inode(ino).unwrap();
        let chunks = fill_unsaved_memory(&ztfs, ino);
        let end = (chunks * store::CHUNK_SIZE) as u64;

        let injector = FaultInjectionGuard::fail_at(1);
        assert!(ztfs.write_inode_content(ino, end, b"x").is_err());
        drop(injector);

        assert_eq!(
            ztfs.inner.state.read().unwrap().get(ino).unwrap().size,
            end,
            "a refused write must not change the file"
        );
        assert_eq!(unsaved_chunks(&ztfs), chunks);
        assert_eq!(
            ztfs.inner.dirty_overlay.lock().unwrap().bytes,
            DIRTY_BYTE_LIMIT
        );
        assert!(ztfs.read_inode_range(ino, end, 1).unwrap().is_empty());
        for chunk in 0..chunks {
            let offset = (chunk * store::CHUNK_SIZE) as u64;
            assert_eq!(
                ztfs.read_inode_range(ino, offset, 1).unwrap(),
                [chunk as u8],
                "the failed save lost chunk {chunk}"
            );
        }
        // The next one works.
        ztfs.write_inode_content(ino, end, b"x").unwrap();
        assert_eq!(ztfs.read_inode_range(ino, end, 1).unwrap(), b"x");
    }

    /// A damaged chunk must fail the operation that needs it, and nothing
    /// else: not a later save, and not a write that replaces the chunk.
    #[test]
    fn a_damaged_chunk_fails_only_the_changes_that_need_it() {
        let dir = crate::remote::TestDir::new("damaged-chunk");
        let dir = dir.path().join("store");
        let ztfs = ZeroTrustFs::new("pw", dir.clone());
        let ino = add_file(&ztfs, "damaged.bin");
        ztfs.open_inode(ino).unwrap();
        ztfs.write_inode_content(ino, 0, &vec![1; 100_000]).unwrap();
        ztfs.fsync_inode(ino).unwrap();
        let path = newest_save(&dir);
        let mut bytes = fs::read(&path).unwrap();
        bytes[1_000] ^= 1;
        fs::write(&path, bytes).unwrap();
        ztfs.release_inode(ino).unwrap();
        drop(ztfs);

        let ztfs = ZeroTrustFs::new("pw", dir.clone());
        ztfs.open_inode(ino).unwrap();
        assert!(ztfs.read_inode_range(ino, 0, 10).is_err());
        assert_eq!(ztfs.read_inode_range(ino, 90_000, 2).unwrap(), [1, 1]);
        assert!(ztfs.truncate_inode(ino, 5_000).is_err());
        assert!(ztfs.write_inode_content(ino, 10, b"x").is_err());
        assert_eq!(unsaved_chunks(&ztfs), 0);
        assert_eq!(
            ztfs.inner.state.read().unwrap().get(ino).unwrap().size,
            100_000
        );

        // Other files still work, and so does replacing the damaged data.
        let other = add_file(&ztfs, "other.bin");
        ztfs.open_inode(other).unwrap();
        ztfs.write_inode_content(other, 0, b"fine").unwrap();
        ztfs.release_inode(other).unwrap();
        ztfs.write_inode_content(ino, 0, &vec![2; 100_000]).unwrap();
        ztfs.release_inode(ino).unwrap();
        assert_eq!(whole_file(&ztfs, ino), vec![2; 100_000]);
        assert_eq!(whole_file(&ztfs, other), b"fine");
    }

    #[test]
    fn a_damaged_tree_node_fails_only_the_changes_that_need_it() {
        const CHUNK: usize = store::CHUNK_SIZE;
        let dir = crate::remote::TestDir::new("damaged-tree");
        let dir = dir.path().join("store");
        let ztfs = ZeroTrustFs::new("pw", dir.clone());
        let ino = add_file(&ztfs, "damaged.bin");
        let other = add_file(&ztfs, "other.bin");
        ztfs.open_inode(ino).unwrap();
        ztfs.open_inode(other).unwrap();
        for chunk in 0..3 {
            let bytes = vec![chunk as u8 + 1; CHUNK];
            ztfs.write_inode_content(ino, (chunk * CHUNK) as u64, &bytes)
                .unwrap();
        }
        ztfs.fsync_inode(ino).unwrap();
        // The tree node is behind the data, in the last page of the save.
        let path = newest_save(&dir);
        let mut bytes = fs::read(&path).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        fs::write(&path, bytes).unwrap();
        ztfs.inner.saves().drop_caches();

        let whole_chunk = vec![9; CHUNK];
        for offset in [0, CHUNK as u64, 3 * CHUNK as u64] {
            assert!(
                ztfs.write_inode_content(ino, offset, &whole_chunk).is_err(),
                "write at {offset}"
            );
        }
        for size in [CHUNK as u64, 2 * CHUNK as u64, CHUNK as u64 + 5] {
            assert!(ztfs.truncate_inode(ino, size).is_err(), "shrink to {size}");
        }
        assert_eq!(unsaved_chunks(&ztfs), 0);

        ztfs.write_inode_content(other, 0, b"fine").unwrap();
        ztfs.fsync_inode(other).unwrap();
        ztfs.truncate_inode(ino, 0).unwrap();
        ztfs.write_inode_content(ino, 0, b"new").unwrap();
        ztfs.fsync_inode(ino).unwrap();
        ztfs.release_inode(ino).unwrap();
        ztfs.release_inode(other).unwrap();
        drop(ztfs);

        let ztfs = ZeroTrustFs::new("pw", dir.clone());
        assert_eq!(whole_file(&ztfs, ino), b"new");
        assert_eq!(whole_file(&ztfs, other), b"fine");
    }

    #[test]
    fn overlay_shrink_then_grow_never_resurrects_discarded_bytes() {
        let dir = PathBuf::from("target/test-dirty-overlay-truncate");
        let _ = fs::remove_dir_all(&dir);
        let ztfs = ZeroTrustFs::new("pw", dir.clone());
        let ino = add_file(&ztfs, "truncate.bin");
        ztfs.open_inode(ino).unwrap();
        ztfs.write_inode_content(ino, 0, b"abcdefgh").unwrap();
        ztfs.fsync_inode(ino).unwrap();

        ztfs.truncate_inode(ino, 3).unwrap();
        ztfs.truncate_inode(ino, 8).unwrap();
        assert_eq!(ztfs.read_inode_range(ino, 0, 16).unwrap(), b"abc\0\0\0\0\0");
        ztfs.fsync_inode(ino).unwrap();
        ztfs.release_inode(ino).unwrap();
        drop(ztfs);

        let reopened = ZeroTrustFs::new("pw", dir.clone());
        assert_eq!(
            reopened.read_inode_range(ino, 0, 16).unwrap(),
            b"abc\0\0\0\0\0"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn compact_overlay_grow_shrink_never_panics_or_reveals_discarded_bytes() {
        let dir = PathBuf::from("target/test-compact-overlay-truncate");
        let _ = fs::remove_dir_all(&dir);
        let ztfs = ZeroTrustFs::new("pw", dir.clone());
        let ino = add_file(&ztfs, "compact-truncate.bin");
        ztfs.open_inode(ino).unwrap();

        ztfs.write_inode_content(ino, 0, b"x").unwrap();
        ztfs.truncate_inode(ino, 1_000).unwrap();
        ztfs.truncate_inode(ino, 500).unwrap();
        {
            let overlay = ztfs.inner.dirty_overlay.lock().unwrap();
            assert_eq!(overlay.files[&ino].chunks[&0].len(), 1);
        }
        assert_eq!(
            ztfs.read_inode_range(ino, 0, 500).unwrap(),
            [&b"x"[..], &vec![0; 499]].concat()
        );

        ztfs.truncate_inode(ino, 1_000).unwrap();
        ztfs.write_inode_content(ino, 900, b"y").unwrap();
        assert_eq!(
            ztfs.inner.dirty_overlay.lock().unwrap().files[&ino].chunks[&0].len(),
            901
        );
        ztfs.truncate_inode(ino, 500).unwrap();
        assert_eq!(
            ztfs.inner.dirty_overlay.lock().unwrap().files[&ino].chunks[&0].len(),
            500
        );
        ztfs.truncate_inode(ino, 1_000).unwrap();
        assert_eq!(ztfs.read_inode_range(ino, 899, 3).unwrap(), b"\0\0\0");

        ztfs.fsync_inode(ino).unwrap();
        ztfs.release_inode(ino).unwrap();
        drop(ztfs);
        let reopened = ZeroTrustFs::new("pw", dir.clone());
        assert_eq!(reopened.read_inode_range(ino, 899, 3).unwrap(), b"\0\0\0");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_file_with_unsaved_changes_can_be_deleted() {
        let dir = crate::remote::TestDir::new("unlink-unsaved");
        let ztfs = ZeroTrustFs::new("pw", dir.path().to_path_buf());
        let ino = add_file(&ztfs, "dirty.txt");
        ztfs.open_inode(ino).unwrap();
        ztfs.write_inode_content(ino, 0, b"unsaved").unwrap();
        leave_overlay_after_failed_last_release(&ztfs, ino);

        ztfs.unlink_name(1, "dirty.txt").unwrap();
        assert!(!ztfs.has_dirty_inode(ino));
        assert_eq!(ztfs.inner.dirty_overlay.lock().unwrap().bytes, 0);
        assert!(ztfs.inner.orphan_inodes.read().unwrap().is_empty());
        assert_eq!(
            ztfs.getattr_inode(ino).unwrap_err().raw_os_error(),
            Some(libc::ENOENT)
        );
        ztfs.flush_state().unwrap();
        drop(ztfs);

        let reopened = ZeroTrustFs::new("pw", dir.path().to_path_buf());
        let state = reopened.inner.state.read().unwrap();
        assert!(state.child(1, "dirty.txt").is_none());
    }

    #[test]
    fn unlink_core_rejects_a_non_directory_parent() {
        let dir = PathBuf::from(format!(
            "target/test-unlink-nondirectory-parent-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let ztfs = ZeroTrustFs::new("pw", dir.clone());
        let file = add_file(&ztfs, "not-a-directory");

        let error = ztfs.unlink_name(file, "child").unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::ENOTDIR));
        assert_eq!(
            ztfs.inner.state.read().unwrap().child(1, "not-a-directory"),
            Some(file)
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unlink_1000_files_batches_into_one_commit() {
        use std::sync::atomic::AtomicUsize;

        use crate::fault::FaultInjectionGuard;

        let dir = crate::remote::TestDir::new("unlink-1000-batch");
        let mut ztfs = ZeroTrustFs::new("pw", dir.path().to_path_buf());
        ztfs.stop_debounce_thread_for_test();
        for index in 0..1_000 {
            add_file(&ztfs, &format!("u{index:06}"));
        }
        ztfs.mark_dirty();
        ztfs.flush_state().unwrap();

        let observed_commits = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&observed_commits);
        assert!(ztfs.inner.observe_commits(Box::new(move || {
            counter.fetch_add(1, Ordering::SeqCst);
        })));
        let commit_before = newest_number(&ztfs);
        let root_before = save_names(dir.path());

        let recorder = FaultInjectionGuard::record();
        for index in 0..1_000 {
            ztfs.unlink_name(1, &format!("u{index:06}")).unwrap();
        }
        let unlink_events = recorder.events();
        drop(recorder);

        assert!(
            unlink_events.is_empty(),
            "unlink_name must defer persistence instead of committing per file: {unlink_events:?}"
        );
        assert_eq!(observed_commits.load(Ordering::SeqCst), 0);
        assert_eq!(newest_number(&ztfs), commit_before);
        assert_eq!(save_names(dir.path()), root_before);
        assert!(ztfs.inner.index_dirty.load(Ordering::Acquire));

        ztfs.fsync_inode(1).unwrap();
        assert_eq!(observed_commits.load(Ordering::SeqCst), 1);
        assert_eq!(newest_number(&ztfs), commit_before + 1);
        assert_ne!(save_names(dir.path()), root_before);
        drop(ztfs);

        let reopened = ZeroTrustFs::new("pw", dir.path().to_path_buf());
        let state = reopened.inner.state.read().unwrap();
        assert!(
            !state.has_children(1),
            "reopened store must have persisted all 1,000 unlinks"
        );
    }

    #[test]
    fn unlink_drop_persists_pending_removal() {
        let dir = crate::remote::TestDir::new("unlink-drop-persists");
        {
            let ztfs = ZeroTrustFs::new("pw", dir.path().to_path_buf());
            let ino = add_file(&ztfs, "gone-on-drop.txt");
            ztfs.fsync_inode(ino).unwrap();
            ztfs.unlink_name(1, "gone-on-drop.txt").unwrap();
            // Drop runs the same shutdown flush path as FUSE destroy.
        }

        let reopened = ZeroTrustFs::new("pw", dir.path().to_path_buf());
        assert!(
            reopened
                .inner
                .state
                .read()
                .unwrap()
                .child(1, "gone-on-drop.txt")
                .is_none()
        );
    }

    #[test]
    fn unlink_crash_recovery_reverts_uncommitted_and_persists_committed() {
        use crate::fault::{DurabilityEvent, FaultInjectionGuard};

        let root_dir = crate::remote::TestDir::new("unlink-crash-recovery");
        let baseline = root_dir.path().join("baseline");
        let kept;
        let target;
        {
            let ztfs = ZeroTrustFs::new("pw", baseline.clone());
            kept = add_file(&ztfs, "kept.txt");
            ztfs.open_inode(kept).unwrap();
            ztfs.write_inode_content(kept, 0, b"still-here").unwrap();
            ztfs.fsync_inode(kept).unwrap();
            ztfs.release_inode(kept).unwrap();

            target = add_file(&ztfs, "target.txt");
            ztfs.open_inode(target).unwrap();
            ztfs.write_inode_content(target, 0, b"payload").unwrap();
            ztfs.fsync_inode(target).unwrap();
            ztfs.release_inode(target).unwrap();
        }
        let old_root = save_names(&baseline);

        // Crash before commit: an uncommitted unlink rolls back cleanly on remount.
        let uncommitted = root_dir.path().join("uncommitted");
        copy_test_directory(&baseline, &uncommitted);
        {
            let mut ztfs = ZeroTrustFs::new("pw", uncommitted.clone());
            ztfs.stop_debounce_thread_for_test();
            ztfs.unlink_name(1, "target.txt").unwrap();
            assert!(
                ztfs.inner
                    .state
                    .read()
                    .unwrap()
                    .child(1, "target.txt")
                    .is_none()
            );
            assert_eq!(save_names(&uncommitted), old_root);
            // Drop with debounce stopped simulates a crash before flush/unmount.
        }
        {
            let reopened = ZeroTrustFs::new("pw", uncommitted.clone());
            let state = reopened.inner.state.read().unwrap();
            assert_eq!(state.child(1, "target.txt"), Some(target));
            assert_eq!(state.child(1, "kept.txt"), Some(kept));
            drop(state);
            assert_eq!(
                reopened.read_inode_range(target, 0, 32).unwrap(),
                b"payload"
            );
            assert_eq!(
                reopened.read_inode_range(kept, 0, 32).unwrap(),
                b"still-here"
            );
            assert_eq!(save_names(&uncommitted), old_root);
        }

        // Committed unlink via fsync persists durably; record every durability checkpoint.
        let successful = root_dir.path().join("successful");
        copy_test_directory(&baseline, &successful);
        let events = {
            let mut ztfs = ZeroTrustFs::new("pw", successful.clone());
            ztfs.stop_debounce_thread_for_test();
            ztfs.unlink_name(1, "target.txt").unwrap();
            let recorder = FaultInjectionGuard::record();
            ztfs.fsync_inode(1).unwrap();
            let events = recorder.events();
            drop(recorder);
            events
        };
        for required in [
            DurabilityEvent::Write,
            DurabilityEvent::FileSync,
            DurabilityEvent::Rename,
            DurabilityEvent::DirectorySync,
        ] {
            assert!(
                events.contains(&required),
                "unlink commit trace omitted {required:?}"
            );
        }
        assert_ne!(save_names(&successful), old_root);
        {
            let reopened = ZeroTrustFs::new("pw", successful.clone());
            let state = reopened.inner.state.read().unwrap();
            assert!(state.child(1, "target.txt").is_none());
            assert_eq!(state.child(1, "kept.txt"), Some(kept));
            drop(state);
            assert_eq!(
                reopened.read_inode_range(kept, 0, 32).unwrap(),
                b"still-here"
            );
        }

        // Crash at every durability checkpoint during fsync recovers cleanly to old or new.
        for checkpoint in 1..=events.len() {
            let crashed = root_dir.path().join(format!("checkpoint-{checkpoint}"));
            copy_test_directory(&baseline, &crashed);
            {
                let mut ztfs = ZeroTrustFs::new("pw", crashed.clone());
                ztfs.stop_debounce_thread_for_test();
                ztfs.unlink_name(1, "target.txt").unwrap();
                let injector = FaultInjectionGuard::fail_at(checkpoint);
                let result = ztfs.fsync_inode(1);
                drop(injector);
                assert!(result.is_err(), "checkpoint {checkpoint} was not exercised");
            }

            let reopened = ZeroTrustFs::new("pw", crashed.clone());
            let state = reopened.inner.state.read().unwrap();
            assert_eq!(state.child(1, "kept.txt"), Some(kept));
            let target_visible = state.child(1, "target.txt");
            drop(state);
            assert_eq!(
                reopened.read_inode_range(kept, 0, 32).unwrap(),
                b"still-here"
            );
            let visible_root = save_names(&crashed);
            match target_visible {
                Some(ino) => {
                    assert_eq!(ino, target);
                    assert_eq!(
                        visible_root, old_root,
                        "checkpoint {checkpoint} changed root while target remained"
                    );
                    assert_eq!(
                        reopened.read_inode_range(target, 0, 32).unwrap(),
                        b"payload"
                    );
                }
                None => {
                    assert_ne!(
                        visible_root, old_root,
                        "checkpoint {checkpoint} removed target while keeping old root"
                    );
                }
            }
            drop(reopened);
            fs::remove_dir_all(crashed).unwrap();
        }
    }

    /// One FUSE_READDIR batch of at most `limit` entries from `offset`, as
    /// `(inode, next offset, name)`.
    fn readdir_batch(
        ztfs: &ZeroTrustFs,
        ino: u64,
        offset: u64,
        limit: usize,
    ) -> Vec<(u64, u64, String)> {
        let state = ztfs.inner.state.read().unwrap();
        ZeroTrustFs::readdir_entries(&state, ino, offset)
            .unwrap()
            .into_iter()
            .take(limit)
            .map(|(entry_ino, next, _, name)| (entry_ino, next, name.to_string()))
            .collect()
    }

    /// Page through the rest of a directory from `offset`, `limit` entries
    /// per batch, the way the kernel resumes with the last returned cookie.
    fn readdir_rest(
        ztfs: &ZeroTrustFs,
        ino: u64,
        mut offset: u64,
        limit: usize,
    ) -> Vec<(u64, u64, String)> {
        let mut listed = Vec::new();
        loop {
            let batch = readdir_batch(ztfs, ino, offset, limit);
            let Some(last) = batch.last() else {
                return listed;
            };
            offset = last.1;
            listed.extend(batch);
        }
    }

    #[test]
    fn readdir_fixed_entries_keep_offsets_one_and_two() {
        let dir = PathBuf::from(format!("target/test-readdir-fixed-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let ztfs = ZeroTrustFs::new("pw", dir.clone());
        let sub = {
            let mut state = ztfs.inner.state.write().unwrap();
            let mut entry = state.get(1).unwrap().clone();
            entry.name = "sub".into();
            state.create(entry)
        };
        let file = add_file(&ztfs, "file.txt");

        let state = ztfs.inner.state.read().unwrap();
        let at_zero = ZeroTrustFs::readdir_entries(&state, sub, 0).unwrap();
        assert_eq!(
            at_zero,
            vec![
                (sub, 1, FileType::Directory, "."),
                (1, 2, FileType::Directory, ".."),
            ]
        );
        assert_eq!(
            ZeroTrustFs::readdir_entries(&state, sub, 1).unwrap(),
            vec![(1, 2, FileType::Directory, "..")]
        );
        assert!(
            ZeroTrustFs::readdir_entries(&state, sub, 2)
                .unwrap()
                .is_empty()
        );

        let root_from_two = ZeroTrustFs::readdir_entries(&state, 1, 2).unwrap();
        assert_eq!(
            root_from_two,
            vec![
                (sub, sub + 2, FileType::Directory, "sub"),
                (file, file + 2, FileType::RegularFile, "file.txt"),
            ]
        );
        assert_eq!(
            ZeroTrustFs::readdir_entries(&state, file, 0),
            Err(fuser::Errno::ENOTDIR)
        );
        assert_eq!(
            ZeroTrustFs::readdir_entries(&state, file + 1, 0),
            Err(fuser::Errno::ENOTDIR)
        );
        drop(state);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn readdir_offsets_survive_unlink_between_batches() {
        let dir = PathBuf::from(format!("target/test-readdir-unlink-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let ztfs = ZeroTrustFs::new("pw", dir.clone());
        let names: Vec<String> = (0..300).map(|i| format!("file-{i:03}")).collect();
        for name in &names {
            add_file(&ztfs, name);
        }

        // First batch: '.', '..' and the first 100 children.
        let first = readdir_batch(&ztfs, 1, 0, 102);
        assert_eq!(first[0].2, ".");
        assert_eq!(first[1].2, "..");
        let first_children = &first[2..];
        assert_eq!(first_children.len(), 100);
        // remove_dir_all unlinks a batch before it reads the next one.
        for (_, _, name) in first_children {
            ztfs.unlink_name(1, name).unwrap();
        }

        let offset = first.last().unwrap().1;
        let rest = readdir_rest(&ztfs, 1, offset, 100);
        let mut listed: Vec<&str> = rest.iter().map(|(_, _, name)| name.as_str()).collect();
        listed.sort_unstable();
        let expected: Vec<&str> = names[100..].iter().map(String::as_str).collect();
        assert_eq!(listed, expected);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn readdir_offsets_survive_rename_between_batches() {
        let dir = PathBuf::from(format!("target/test-readdir-rename-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let ztfs = ZeroTrustFs::new("pw", dir.clone());
        let mut inodes = Vec::new();
        for i in 0..300 {
            inodes.push(add_file(&ztfs, &format!("file-{i:03}")));
        }

        let first = readdir_batch(&ztfs, 1, 0, 102);
        let first_children = &first[2..];
        assert_eq!(first_children.len(), 100);
        // One renamed entry has been listed already, the other has not.
        ztfs.rename_name(1, &first_children[0].2, 1, "renamed-listed")
            .unwrap();
        ztfs.rename_name(1, "file-250", 1, "renamed-unlisted")
            .unwrap();

        let offset = first.last().unwrap().1;
        let rest = readdir_rest(&ztfs, 1, offset, 100);
        let mut listed_inodes: Vec<u64> = first_children
            .iter()
            .chain(&rest)
            .map(|(entry_ino, _, _)| *entry_ino)
            .collect();
        listed_inodes.sort_unstable();
        assert_eq!(listed_inodes, inodes, "every entry is listed exactly once");
        let rest_names: Vec<&str> = rest.iter().map(|(_, _, name)| name.as_str()).collect();
        assert!(!rest_names.contains(&"renamed-listed"));
        assert!(rest_names.contains(&"renamed-unlisted"));
        assert!(!rest_names.contains(&"file-250"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn dirty_rename_preserves_overlay_and_commits_new_namespace() {
        let dir = PathBuf::from("target/test-dirty-rename-core");
        let _ = fs::remove_dir_all(&dir);
        let ztfs = ZeroTrustFs::new("pw", dir.clone());
        let ino = add_file(&ztfs, "before.txt");
        ztfs.open_inode(ino).unwrap();
        ztfs.write_inode_content(ino, 0, b"dirty-content-follows-inode")
            .unwrap();
        leave_overlay_after_failed_last_release(&ztfs, ino);

        ztfs.rename_name(1, "before.txt", 1, "after.txt").unwrap();
        let state = ztfs.inner.state.read().unwrap();
        assert!(state.child(1, "before.txt").is_none());
        assert_eq!(state.child(1, "after.txt"), Some(ino));
        assert_eq!(&*state.get(ino).unwrap().name, "after.txt");
        drop(state);
        assert_eq!(
            ztfs.read_inode_range(ino, 0, 64).unwrap(),
            b"dirty-content-follows-inode"
        );

        ztfs.fsync_inode(ino).unwrap();
        drop(ztfs);
        let reopened = ZeroTrustFs::new("pw", dir.clone());
        let state = reopened.inner.state.read().unwrap();
        assert!(state.child(1, "before.txt").is_none());
        assert_eq!(state.child(1, "after.txt"), Some(ino));
        drop(state);
        assert_eq!(
            reopened.read_inode_range(ino, 0, 64).unwrap(),
            b"dirty-content-follows-inode"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_file_with_unsaved_changes_can_be_replaced() {
        let dir = crate::remote::TestDir::new("replace-unsaved");
        let mut ztfs = ZeroTrustFs::new("pw", dir.path().to_path_buf());
        ztfs.stop_debounce_thread_for_test();
        let source = ztfs.add_test_file("source.txt", b"source");
        let target = add_file(&ztfs, "target.txt");
        ztfs.open_inode(target).unwrap();
        ztfs.write_inode_content(target, 0, b"unsaved").unwrap();
        leave_overlay_after_failed_last_release(&ztfs, target);

        // If the save fails, both files are as before, with the unsaved data.
        let injector = crate::fault::FaultInjectionGuard::fail_at(1);
        ztfs.rename_name(1, "source.txt", 1, "target.txt")
            .unwrap_err();
        drop(injector);
        {
            let state = ztfs.inner.state.read().unwrap();
            assert_eq!(state.child(1, "source.txt"), Some(source));
            assert_eq!(state.child(1, "target.txt"), Some(target));
        }
        assert!(ztfs.inner.orphan_inodes.read().unwrap().is_empty());
        assert_eq!(ztfs.read_inode_range(target, 0, 64).unwrap(), b"unsaved");

        ztfs.rename_name(1, "source.txt", 1, "target.txt").unwrap();
        assert_eq!(ztfs.inner.dirty_overlay.lock().unwrap().bytes, 0);
        assert!(ztfs.inner.orphan_inodes.read().unwrap().is_empty());
        drop(ztfs);

        let reopened = ZeroTrustFs::new("pw", dir.path().to_path_buf());
        let state = reopened.inner.state.read().unwrap();
        assert!(state.child(1, "source.txt").is_none());
        assert_eq!(state.child(1, "target.txt"), Some(source));
        assert!(!state.contains(target));
        drop(state);
        assert_eq!(reopened.read_inode_range(source, 0, 64).unwrap(), b"source");
    }

    #[test]
    fn rename_over_clean_empty_target_commits_before_return() {
        let dir = PathBuf::from("target/test-rename-clean-empty-target");
        let _ = fs::remove_dir_all(&dir);
        let ztfs = ZeroTrustFs::new("pw", dir.clone());
        let source = add_file(&ztfs, "source.txt");
        let target = add_file(&ztfs, "target.txt");
        ztfs.open_inode(source).unwrap();
        ztfs.write_inode_content(source, 0, b"source survives overwrite")
            .unwrap();
        ztfs.fsync_inode(source).unwrap();
        ztfs.release_inode(source).unwrap();
        assert!(
            ztfs.inner
                .state
                .read()
                .unwrap()
                .get(target)
                .unwrap()
                .content
                == FileContent::Zeros,
            "the overwrite target must exercise the path without any content"
        );
        let root_before = save_names(&dir);

        ztfs.rename_name(1, "source.txt", 1, "target.txt").unwrap();
        let root_after = save_names(&dir);
        assert_ne!(
            root_after, root_before,
            "a successful overwrite must publish its namespace before returning"
        );
        drop(ztfs);

        let reopened = ZeroTrustFs::new("pw", dir.clone());
        let state = reopened.inner.state.read().unwrap();
        assert!(state.child(1, "source.txt").is_none());
        assert_eq!(state.child(1, "target.txt"), Some(source));
        assert!(!state.contains(target));
        drop(state);
        assert_eq!(
            reopened.read_inode_range(source, 0, 64).unwrap(),
            b"source survives overwrite"
        );
        drop(reopened);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn every_clean_empty_target_overwrite_checkpoint_recovers_old_or_new() {
        use crate::fault::{DurabilityEvent, FaultInjectionGuard};

        let process = std::process::id();
        let baseline = PathBuf::from(format!("target/test-empty-overwrite-baseline-{process}"));
        let successful = PathBuf::from(format!("target/test-empty-overwrite-success-{process}"));
        let _ = fs::remove_dir_all(&baseline);
        let _ = fs::remove_dir_all(&successful);
        let (source, target);
        {
            let ztfs = ZeroTrustFs::new("pw", baseline.clone());
            source = add_file(&ztfs, "source.txt");
            target = add_file(&ztfs, "target.txt");
            ztfs.open_inode(source).unwrap();
            ztfs.write_inode_content(source, 0, b"source generation")
                .unwrap();
            ztfs.fsync_inode(source).unwrap();
            ztfs.release_inode(source).unwrap();
        }
        let old_root = save_names(&baseline);

        copy_test_directory(&baseline, &successful);
        let ztfs = ZeroTrustFs::new("pw", successful.clone());
        let recorder = FaultInjectionGuard::record();
        ztfs.rename_name(1, "source.txt", 1, "target.txt").unwrap();
        let events = recorder.events();
        drop(recorder);
        for required in [
            DurabilityEvent::Write,
            DurabilityEvent::FileSync,
            DurabilityEvent::Rename,
            DurabilityEvent::DirectorySync,
        ] {
            assert!(
                events.contains(&required),
                "overwrite trace omitted {required:?}"
            );
        }
        let new_root = save_names(&successful);
        assert_ne!(new_root, old_root);
        drop(ztfs);
        fs::remove_dir_all(&successful).unwrap();

        for checkpoint in 1..=events.len() {
            let crashed = PathBuf::from(format!(
                "target/test-empty-overwrite-{process}-checkpoint-{checkpoint}"
            ));
            copy_test_directory(&baseline, &crashed);
            fs::write(crashed.join("rename-evidence.keep"), b"preserve me").unwrap();
            let ztfs = ZeroTrustFs::new("pw", crashed.clone());
            let injector = FaultInjectionGuard::fail_at(checkpoint);
            let result = ztfs.rename_name(1, "source.txt", 1, "target.txt");
            drop(injector);
            assert!(result.is_err(), "checkpoint {checkpoint} was not exercised");
            *ztfs.inner.persistence_failure.lock().unwrap() =
                Some("stop test retry before simulated remount".to_string());
            drop(ztfs);

            let reopened = ZeroTrustFs::new("pw", crashed.clone());
            let state = reopened.inner.state.read().unwrap();
            let source_name = state.child(1, "source.txt");
            let target_name = state.child(1, "target.txt");
            let old_visible = source_name == Some(source) && target_name == Some(target);
            let new_visible = source_name.is_none() && target_name == Some(source);
            assert!(
                old_visible || new_visible,
                "checkpoint {checkpoint} exposed a mixed overwrite namespace"
            );
            let visible_root = save_names(&crashed);
            if old_visible {
                assert_eq!(
                    visible_root, old_root,
                    "checkpoint {checkpoint} changed the exact old root"
                );
            } else {
                assert_ne!(
                    visible_root, old_root,
                    "checkpoint {checkpoint} exposed the old root with the new namespace"
                );
            }
            drop(state);
            assert_eq!(
                reopened.read_inode_range(source, 0, 64).unwrap(),
                b"source generation"
            );
            assert_eq!(
                fs::read(crashed.join("rename-evidence.keep")).unwrap(),
                b"preserve me"
            );
            drop(reopened);
            fs::remove_dir_all(crashed).unwrap();
        }

        fs::remove_dir_all(baseline).unwrap();
    }

    #[test]
    fn flush_conflict_keeps_dirty_overlay_readable() {
        let dir = PathBuf::from("target/test-dirty-overlay-conflict");
        let _ = fs::remove_dir_all(&dir);
        let ztfs = ZeroTrustFs::new("pw", dir.clone());
        let ino = add_file(&ztfs, "retained.bin");
        ztfs.open_inode(ino).unwrap();
        ztfs.write_inode_content(ino, 0, b"not-lost").unwrap();
        let old_root = save_names(&dir);
        fs::write(dir.join("_kdf (conflicted copy).json"), b"evidence").unwrap();

        assert!(ztfs.fsync_inode(ino).is_err());
        assert_eq!(save_names(&dir), old_root);
        assert!(ztfs.has_dirty_inode(ino));
        assert_eq!(ztfs.read_inode_range(ino, 0, 32).unwrap(), b"not-lost");
        {
            let overlay = ztfs.inner.dirty_overlay.lock().unwrap();
            let chunk = &overlay.files[&ino].chunks[&0];
            assert_eq!(chunk.len(), b"not-lost".len());
            assert!(chunk.capacity() < store::CHUNK_SIZE);
        }
        assert_eq!(
            fs::read(dir.join("_kdf (conflicted copy).json")).unwrap(),
            b"evidence"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn every_overlay_flush_checkpoint_recovers_old_or_new_and_keeps_evidence() {
        use crate::fault::{DurabilityEvent, FaultInjectionGuard};

        // Keep the long exhaustive fixture isolated from a second test
        // process using the same checkout (for example a reviewer or another
        // Cargo invocation). The per-test fault injector is thread-local, but
        // fixed backing paths would still let two processes replace each
        // other's crash-visible roots.
        let process = std::process::id();
        let baseline = PathBuf::from(format!("target/test-overlay-crash-{process}-baseline"));
        let successful = PathBuf::from(format!("target/test-overlay-crash-{process}-success"));
        let _ = fs::remove_dir_all(&baseline);
        let _ = fs::remove_dir_all(&successful);
        let ino;
        {
            let ztfs = ZeroTrustFs::new("pw", baseline.clone());
            ino = add_file(&ztfs, "generation.bin");
            ztfs.open_inode(ino).unwrap();
            ztfs.write_inode_content(ino, 0, b"old-generation").unwrap();
            ztfs.fsync_inode(ino).unwrap();
            ztfs.release_inode(ino).unwrap();
        }
        let old_root = save_names(&baseline);

        copy_test_directory(&baseline, &successful);
        let ztfs = ZeroTrustFs::new("pw", successful.clone());
        ztfs.open_inode(ino).unwrap();
        ztfs.write_inode_content(ino, 0, b"new-generation").unwrap();
        let recorder = FaultInjectionGuard::record();
        ztfs.fsync_inode(ino).unwrap();
        let events = recorder.events();
        drop(recorder);
        assert!(events.contains(&DurabilityEvent::Write));
        assert!(events.contains(&DurabilityEvent::FileSync));
        assert!(events.contains(&DurabilityEvent::Rename));
        assert!(events.contains(&DurabilityEvent::DirectorySync));
        ztfs.release_inode(ino).unwrap();
        drop(ztfs);
        fs::remove_dir_all(&successful).unwrap();

        for checkpoint in 1..=events.len() {
            let crashed = PathBuf::from(format!(
                "target/test-overlay-crash-{process}-checkpoint-{checkpoint}"
            ));
            copy_test_directory(&baseline, &crashed);
            fs::write(crashed.join("conflict-evidence.keep"), b"preserve me").unwrap();
            let ztfs = ZeroTrustFs::new("pw", crashed.clone());
            ztfs.open_inode(ino).unwrap();
            ztfs.write_inode_content(ino, 0, b"new-generation").unwrap();
            let injector = FaultInjectionGuard::fail_at(checkpoint);
            let result = ztfs.fsync_inode(ino);
            drop(injector);
            assert!(result.is_err(), "checkpoint {checkpoint} was not exercised");
            assert_eq!(
                ztfs.read_inode_range(ino, 0, 64).unwrap(),
                b"new-generation",
                "checkpoint {checkpoint} discarded the acknowledged overlay"
            );
            {
                let overlay = ztfs.inner.dirty_overlay.lock().unwrap();
                let chunk = &overlay.files[&ino].chunks[&0];
                assert_eq!(chunk.len(), b"new-generation".len());
                assert!(chunk.capacity() < store::CHUNK_SIZE);
            }
            *ztfs.inner.persistence_failure.lock().unwrap() =
                Some("stop test retry before simulated remount".to_string());
            drop(ztfs);

            let reopened = ZeroTrustFs::new("pw", crashed.clone());
            let visible = reopened.read_inode_range(ino, 0, 64).unwrap();
            assert!(
                visible == b"old-generation" || visible == b"new-generation",
                "checkpoint {checkpoint} exposed a mixed generation: {visible:?}"
            );
            if visible == b"old-generation" {
                assert_eq!(
                    save_names(&crashed),
                    old_root,
                    "checkpoint {checkpoint} changed the exact old root"
                );
            }
            assert_eq!(
                fs::read(crashed.join("conflict-evidence.keep")).unwrap(),
                b"preserve me"
            );
            drop(reopened);
            fs::remove_dir_all(crashed).unwrap();
        }

        fs::remove_dir_all(baseline).unwrap();
    }

    #[test]
    fn a_file_of_an_older_format_latches_a_live_mount_read_only() {
        let dir = PathBuf::from("target/test-delayed-old-head");
        let _ = fs::remove_dir_all(&dir);
        let ztfs = ZeroTrustFs::new("pw", dir.clone());
        let saves = save_names(&dir);

        fs::write(dir.join("_index.age"), b"delayed provider head").unwrap();
        let error = ztfs.inner.ensure_store_unchanged().unwrap_err();
        assert!(error.to_string().contains("_index.age"), "{error}");
        assert!(ztfs.inner.read_only.load(Ordering::SeqCst));
        assert_eq!(save_names(&dir), saves);
        assert_eq!(
            fs::read(dir.join("_index.age")).unwrap(),
            b"delayed provider head"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    // Committed format fixtures pin the on-disk layout across dependency
    // upgrades: every later build must still open and read them byte-exactly.
    // Regenerate only for a deliberate, versioned format change that ships an
    // upgrade script.
    const FORMAT_FIXTURE_PASSPHRASE: &str = "format-fixture-passphrase";

    /// A file name and the bytes written at each offset.
    type FixtureFile = (&'static str, Vec<(u64, Vec<u8>)>);

    /// One file per way to store content: in the index, as one chunk, and as
    /// chunks below a tree node.
    fn format_fixture_files() -> [FixtureFile; 3] {
        [
            (
                "hello.txt",
                vec![(0, b"zerotrust-drive format fixture\n".to_vec())],
            ),
            ("one-chunk.bin", vec![(0, vec![0x5a; 1_000])]),
            (
                "two-chunks.bin",
                vec![
                    (0, vec![0xa5; 1_000]),
                    (store::CHUNK_SIZE as u64, b"second chunk".to_vec()),
                ],
            ),
        ]
    }

    fn committed_format_fixture(format: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/format")
            .join(format)
    }

    fn working_copy_of_format_fixture(format: &str) -> PathBuf {
        let directory = PathBuf::from(format!(
            "target/test-format-fixture-{format}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&directory);
        copy_tree(&committed_format_fixture(format), &directory);
        directory
    }

    #[test]
    #[ignore = "regenerates the committed format fixtures"]
    fn generate_committed_format_fixtures() {
        assert_eq!(
            std::env::var("ZDRIVE_REGENERATE_FORMAT_FIXTURES").as_deref(),
            Ok("1"),
            "regenerating format fixtures requires ZDRIVE_REGENERATE_FORMAT_FIXTURES=1"
        );

        let directory = committed_format_fixture("v4");
        let _ = fs::remove_dir_all(&directory);
        let mut ztfs = ZeroTrustFs::new(FORMAT_FIXTURE_PASSPHRASE, directory);
        ztfs.stop_debounce_thread_for_test();
        for (name, content) in format_fixture_files() {
            let ino = add_file(&ztfs, name);
            ztfs.open_inode(ino).unwrap();
            for (offset, bytes) in content {
                ztfs.write_inode_content(ino, offset, &bytes).unwrap();
            }
            ztfs.flush_state().unwrap();
            ztfs.release_inode(ino).unwrap();
        }
        drop(ztfs);
    }

    #[test]
    fn committed_format_fixture_still_decrypts() {
        let directory = working_copy_of_format_fixture("v4");
        let ztfs = ZeroTrustFs::new(FORMAT_FIXTURE_PASSPHRASE, directory.clone());
        for (name, content) in format_fixture_files() {
            let ino = ztfs
                .inner
                .state
                .read()
                .unwrap()
                .child(1, name)
                .unwrap_or_else(|| panic!("{name} must be listed"));
            let mut expected = Vec::new();
            for (offset, bytes) in content {
                expected.resize(usize::try_from(offset).unwrap(), 0);
                expected.extend_from_slice(&bytes);
            }
            assert_eq!(whole_file(&ztfs, ino), expected, "{name}");
        }
        drop(ztfs);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn setattr_applies_specific_mtime_and_atime_and_persists() {
        let dir = crate::remote::TestDir::new("setattr-specific");
        let expected_atime = SystemTime::UNIX_EPOCH + Duration::from_secs(1_500_000_000);
        let expected_mtime = SystemTime::UNIX_EPOCH + Duration::from_secs(1_577_836_800);

        {
            let mut ztfs = ZeroTrustFs::new("pw", dir.path().to_path_buf());
            ztfs.stop_debounce_thread_for_test();
            let ino = add_file(&ztfs, "dated.txt");
            ztfs.open_inode(ino).unwrap();
            ztfs.write_inode_content(ino, 0, b"payload").unwrap();

            let attr = ztfs
                .setattr_inode(
                    ino,
                    None,
                    None,
                    None,
                    None,
                    Some(fuser::TimeOrNow::SpecificTime(expected_atime)),
                    Some(fuser::TimeOrNow::SpecificTime(expected_mtime)),
                )
                .unwrap();
            assert_eq!(attr.atime, expected_atime);
            assert_eq!(attr.mtime, expected_mtime);
            assert_eq!(attr.size, 7);

            ztfs.flush_state().unwrap();
            ztfs.release_inode(ino).unwrap();
        }

        let reopened = ZeroTrustFs::new("pw", dir.path().to_path_buf());
        let state = reopened.inner.state.read().unwrap();
        let ino = state
            .child(1, "dated.txt")
            .expect("dated.txt must persist across reopen");
        let attr = ZeroTrustFs::inode_to_attr(ino, state.get(ino).unwrap());
        assert_eq!(attr.atime, expected_atime);
        assert_eq!(attr.mtime, expected_mtime);
        assert_eq!(attr.size, 7);
    }

    #[test]
    fn setattr_now_moves_mtime_forward() {
        let dir = crate::remote::TestDir::new("setattr-now");
        let mut ztfs = ZeroTrustFs::new("pw", dir.path().to_path_buf());
        ztfs.stop_debounce_thread_for_test();
        let ino = add_file(&ztfs, "touch-now.txt");

        let past_atime = SystemTime::UNIX_EPOCH + Duration::from_secs(1_500_000_000);
        let past_mtime = SystemTime::UNIX_EPOCH + Duration::from_secs(1_577_836_800);
        ztfs.setattr_inode(
            ino,
            None,
            None,
            None,
            None,
            Some(fuser::TimeOrNow::SpecificTime(past_atime)),
            Some(fuser::TimeOrNow::SpecificTime(past_mtime)),
        )
        .unwrap();

        let before = now_ns();
        let attr = ztfs
            .setattr_inode(
                ino,
                None,
                None,
                None,
                None,
                None,
                Some(fuser::TimeOrNow::Now),
            )
            .unwrap();
        let state = ztfs.inner.state.read().unwrap();
        let entry = &state.get(ino).unwrap();
        assert!(
            entry.mtime_ns >= before,
            "expected mtime_ns {} >= {before}",
            entry.mtime_ns
        );
        assert!(attr.mtime >= system_time(before));
        assert_eq!(attr.atime, past_atime);
    }

    #[test]
    fn setattr_size_and_mtime_keeps_explicit_mtime() {
        let dir = crate::remote::TestDir::new("setattr-size-mtime");
        let expected_mtime = SystemTime::UNIX_EPOCH + Duration::from_secs(1_577_836_800);

        {
            let mut ztfs = ZeroTrustFs::new("pw", dir.path().to_path_buf());
            ztfs.stop_debounce_thread_for_test();
            let ino = add_file(&ztfs, "truncated.txt");
            ztfs.open_inode(ino).unwrap();
            ztfs.write_inode_content(ino, 0, b"0123456789").unwrap();

            let attr = ztfs
                .setattr_inode(
                    ino,
                    None,
                    None,
                    None,
                    Some(4),
                    None,
                    Some(fuser::TimeOrNow::SpecificTime(expected_mtime)),
                )
                .unwrap();
            assert_eq!(attr.size, 4);
            assert_eq!(attr.mtime, expected_mtime);
            assert_eq!(ztfs.read_inode_range(ino, 0, 4).unwrap(), b"0123");

            ztfs.flush_state().unwrap();
            ztfs.release_inode(ino).unwrap();
        }

        let reopened = ZeroTrustFs::new("pw", dir.path().to_path_buf());
        let state = reopened.inner.state.read().unwrap();
        let ino = state.child(1, "truncated.txt").unwrap();
        let attr = ZeroTrustFs::inode_to_attr(ino, state.get(ino).unwrap());
        assert_eq!(attr.size, 4);
        assert_eq!(attr.mtime, expected_mtime);
    }

    #[test]
    fn setattr_keeps_a_time_before_1970_and_a_missing_inode_returns_enoent() {
        let dir = crate::remote::TestDir::new("setattr-pre-epoch");
        let mut ztfs = ZeroTrustFs::new("pw", dir.path().to_path_buf());
        ztfs.stop_debounce_thread_for_test();
        let ino = add_file(&ztfs, "ancient.txt");

        let pre_epoch = SystemTime::UNIX_EPOCH - Duration::from_millis(86_400_500);
        let attr = ztfs
            .setattr_inode(
                ino,
                None,
                None,
                None,
                None,
                Some(fuser::TimeOrNow::SpecificTime(pre_epoch)),
                Some(fuser::TimeOrNow::SpecificTime(pre_epoch)),
            )
            .unwrap();
        assert_eq!(attr.atime, pre_epoch);
        assert_eq!(attr.mtime, pre_epoch);
        {
            let state = ztfs.inner.state.read().unwrap();
            let entry = &state.get(ino).unwrap();
            assert_eq!(entry.atime_ns, -86_400_500_000_000);
            assert_eq!(entry.mtime_ns, -86_400_500_000_000);
        }

        let err = ztfs
            .setattr_inode(
                999_999,
                None,
                None,
                None,
                None,
                None,
                Some(fuser::TimeOrNow::Now),
            )
            .unwrap_err();
        assert_eq!(io_to_errno(&err), fuser::Errno::ENOENT);
    }

    #[test]
    fn check_access_enforces_read_only_w_ok_and_missing_ino() {
        use fuser::AccessFlags;

        for read_only in [false, true] {
            for mask in [
                AccessFlags::F_OK,
                AccessFlags::R_OK,
                AccessFlags::W_OK,
                AccessFlags::X_OK,
                AccessFlags::R_OK | AccessFlags::W_OK,
            ] {
                assert_eq!(
                    check_access(false, read_only, mask),
                    Err(fuser::Errno::ENOENT)
                );
            }
        }

        for mask in [
            AccessFlags::F_OK,
            AccessFlags::R_OK,
            AccessFlags::W_OK,
            AccessFlags::X_OK,
            AccessFlags::R_OK | AccessFlags::W_OK | AccessFlags::X_OK,
        ] {
            assert_eq!(check_access(true, false, mask), Ok(()));
        }

        assert_eq!(check_access(true, true, AccessFlags::F_OK), Ok(()));
        assert_eq!(check_access(true, true, AccessFlags::R_OK), Ok(()));
        assert_eq!(check_access(true, true, AccessFlags::X_OK), Ok(()));
        assert_eq!(
            check_access(true, true, AccessFlags::R_OK | AccessFlags::X_OK),
            Ok(())
        );
        assert_eq!(
            check_access(true, true, AccessFlags::W_OK),
            Err(fuser::Errno::EROFS)
        );
        assert_eq!(
            check_access(true, true, AccessFlags::R_OK | AccessFlags::W_OK),
            Err(fuser::Errno::EROFS)
        );
    }

    #[test]
    fn access_inode_returns_erofs_for_w_ok_when_read_only_or_latched() {
        use fuser::AccessFlags;

        let dir = crate::remote::TestDir::new("access-read-only");
        let mut ztfs = ZeroTrustFs::new("pw", dir.path().to_path_buf());
        ztfs.stop_debounce_thread_for_test();
        let ino = add_file(&ztfs, "doc.txt");

        assert_eq!(ztfs.access_inode(ino, AccessFlags::W_OK), Ok(()));
        assert_eq!(ztfs.access_inode(ino, AccessFlags::R_OK), Ok(()));
        assert_eq!(
            ztfs.access_inode(999_999, AccessFlags::W_OK),
            Err(fuser::Errno::ENOENT)
        );

        // Permanent remote write block latch.
        assert!(
            ztfs.inner
                .block_writes_for_remote("remote head moved".to_string())
        );
        assert_eq!(
            ztfs.access_inode(ino, AccessFlags::W_OK),
            Err(fuser::Errno::EROFS)
        );
        assert_eq!(
            ztfs.access_inode(ino, AccessFlags::R_OK | AccessFlags::W_OK),
            Err(fuser::Errno::EROFS)
        );
        assert_eq!(ztfs.access_inode(ino, AccessFlags::R_OK), Ok(()));
        assert_eq!(ztfs.access_inode(ino, AccessFlags::F_OK), Ok(()));
        assert_eq!(
            ztfs.access_inode(999_999, AccessFlags::W_OK),
            Err(fuser::Errno::ENOENT)
        );

        // Permanent persistence-failure latch on a fresh mount.
        let dir2 = crate::remote::TestDir::new("access-persistence-latch");
        let mut ztfs2 = ZeroTrustFs::new("pw", dir2.path().to_path_buf());
        ztfs2.stop_debounce_thread_for_test();
        let ino2 = add_file(&ztfs2, "latched.txt");
        let _ = ztfs2
            .inner
            .latch_persistence_failure(std::io::Error::other("cloud conflict"));
        assert_eq!(
            ztfs2.access_inode(ino2, AccessFlags::W_OK),
            Err(fuser::Errno::EROFS)
        );
        assert_eq!(ztfs2.access_inode(ino2, AccessFlags::R_OK), Ok(()));
    }

    #[test]
    fn clean_inode_flush_and_release_skip_commit_while_dirty_inode_commits() {
        let dir = crate::remote::TestDir::new("clean-flush-skip");
        let (writer, reader) = {
            let mut ztfs = ZeroTrustFs::new("pw", dir.path().to_path_buf());
            ztfs.stop_debounce_thread_for_test();
            let writer = add_file(&ztfs, "writer.txt");
            let reader = add_file(&ztfs, "reader.txt");
            ztfs.open_inode(reader).unwrap();
            ztfs.write_inode_content(reader, 0, b"steady").unwrap();
            ztfs.flush_state().unwrap();
            ztfs.release_inode(reader).unwrap();

            let saves_before = save_count(dir.path());

            // Leave `writer` with uncommitted dirty content.
            ztfs.open_inode(writer).unwrap();
            ztfs.write_inode_content(writer, 0, b"partial-write")
                .unwrap();
            assert!(ztfs.has_dirty_inode(writer));

            // Open, read, flush, and release the untouched `reader`.
            ztfs.open_inode(reader).unwrap();
            assert_eq!(ztfs.read_inode_range(reader, 0, 6).unwrap(), b"steady");
            ztfs.flush_inode(reader).unwrap();
            ztfs.release_inode(reader).unwrap();

            assert_eq!(
                save_count(dir.path()),
                saves_before,
                "closing a clean read-only inode must not advance the generation"
            );
            assert!(
                ztfs.has_dirty_inode(writer),
                "unrelated dirty overlay must stay pending after clean inode close"
            );

            // Flushing the dirty inode itself commits the new generation.
            ztfs.flush_inode(writer).unwrap();
            assert_eq!(save_count(dir.path()), saves_before + 1);
            assert!(!ztfs.has_dirty_inode(writer));
            ztfs.release_inode(writer).unwrap();
            assert_eq!(
                save_count(dir.path()),
                saves_before + 1,
                "release after flush on a now-clean inode must not advance generation again"
            );
            (writer, reader)
        };

        let reopened = ZeroTrustFs::new("pw", dir.path().to_path_buf());
        assert_eq!(
            reopened.read_inode_range(writer, 0, 13).unwrap(),
            b"partial-write"
        );
        assert_eq!(reopened.read_inode_range(reader, 0, 6).unwrap(), b"steady");
    }

    #[test]
    fn metadata_dirty_inode_flush_commits_while_clean_inode_skips() {
        let dir = crate::remote::TestDir::new("metadata-flush-skip");
        let meta = {
            let mut ztfs = ZeroTrustFs::new("pw", dir.path().to_path_buf());
            ztfs.stop_debounce_thread_for_test();
            let meta = add_file(&ztfs, "meta.txt");
            let clean = add_file(&ztfs, "clean.txt");
            ztfs.flush_state().unwrap();

            let saves_before = save_count(dir.path());

            // Change metadata only on `meta` (no content write).
            ztfs.setattr_inode(meta, Some(0o640), None, None, None, None, None)
                .unwrap();

            // Flushing and releasing unrelated `clean` must not commit `meta`.
            ztfs.open_inode(clean).unwrap();
            ztfs.flush_inode(clean).unwrap();
            ztfs.release_inode(clean).unwrap();
            assert_eq!(
                save_count(dir.path()),
                saves_before,
                "clean inode flush must not commit unrelated pending metadata"
            );

            // Flushing `meta` commits its pending metadata change.
            ztfs.flush_inode(meta).unwrap();
            assert_eq!(save_count(dir.path()), saves_before + 1);
            meta
        };

        let reopened = ZeroTrustFs::new("pw", dir.path().to_path_buf());
        assert_eq!(
            reopened.inner.state.read().unwrap().get(meta).unwrap().perm,
            0o640
        );
    }

    #[test]
    fn unlink_clean_open_file_serves_orphan_reads_and_getattr_until_last_release() {
        let dir = crate::remote::TestDir::new("unlink-clean-open-orphan");
        let (old_ino, new_ino) = {
            let mut ztfs = ZeroTrustFs::new("pw", dir.path().to_path_buf());
            ztfs.stop_debounce_thread_for_test();
            let ino = add_file(&ztfs, "doc.txt");
            ztfs.open_inode(ino).unwrap();
            ztfs.write_inode_content(ino, 0, b"immutable-old-bytes")
                .unwrap();
            ztfs.flush_state().unwrap();
            ztfs.release_inode(ino).unwrap();

            ztfs.open_inode(ino).unwrap();
            ztfs.open_inode(ino).unwrap();
            assert_eq!(
                ztfs.inner.open_counts.lock().unwrap().get(&ino).copied(),
                Some(2)
            );

            ztfs.unlink_name(1, "doc.txt").unwrap();
            {
                let state = ztfs.inner.state.read().unwrap();
                assert!(state.child(1, "doc.txt").is_none());
                assert!(!state.contains(ino));
            }
            assert!(ztfs.inner.orphan_inodes.read().unwrap().contains_key(&ino));

            assert_eq!(
                ztfs.read_inode_range(ino, 0, 64).unwrap(),
                b"immutable-old-bytes"
            );
            assert_eq!(ztfs.read_inode_range(ino, 10, 8).unwrap(), b"old-byte");
            let attr = ztfs.getattr_inode(ino).unwrap();
            assert_eq!(attr.size, 19);
            assert_eq!(attr.nlink, 0);
            assert_eq!(attr.ino, INodeNo(ino));

            // Flush, fsync, and access on an open orphan succeed cleanly.
            ztfs.flush_inode(ino).unwrap();
            ztfs.fsync_inode(ino).unwrap();
            assert_eq!(ztfs.access_inode(ino, fuser::AccessFlags::F_OK), Ok(()));
            assert_eq!(ztfs.access_inode(ino, fuser::AccessFlags::R_OK), Ok(()));

            // Recreating the same name allocates a fresh inode without disturbing the orphan.
            let replacement = add_file(&ztfs, "doc.txt");
            assert_ne!(replacement, ino);
            ztfs.open_inode(replacement).unwrap();
            ztfs.write_inode_content(replacement, 0, b"replacement")
                .unwrap();
            ztfs.flush_state().unwrap();
            ztfs.release_inode(replacement).unwrap();

            assert_eq!(
                ztfs.read_inode_range(ino, 0, 64).unwrap(),
                b"immutable-old-bytes"
            );
            assert_eq!(
                ztfs.read_inode_range(replacement, 0, 64).unwrap(),
                b"replacement"
            );

            // Releasing the first of two open handles keeps the orphan alive.
            ztfs.release_inode(ino).unwrap();
            assert_eq!(
                ztfs.inner.open_counts.lock().unwrap().get(&ino).copied(),
                Some(1)
            );
            assert!(ztfs.inner.orphan_inodes.read().unwrap().contains_key(&ino));
            assert_eq!(
                ztfs.read_inode_range(ino, 0, 64).unwrap(),
                b"immutable-old-bytes"
            );
            assert_eq!(ztfs.getattr_inode(ino).unwrap().nlink, 0);

            // Releasing the last open handle drops the orphan tombstone.
            ztfs.release_inode(ino).unwrap();
            assert!(!ztfs.inner.open_counts.lock().unwrap().contains_key(&ino));
            assert!(!ztfs.inner.orphan_inodes.read().unwrap().contains_key(&ino));
            assert_eq!(
                ztfs.read_inode_range(ino, 0, 64)
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::ENOENT)
            );
            assert_eq!(
                ztfs.getattr_inode(ino).unwrap_err().raw_os_error(),
                Some(libc::ENOENT)
            );
            (ino, replacement)
        };

        let reopened = ZeroTrustFs::new("pw", dir.path().to_path_buf());
        let state = reopened.inner.state.read().unwrap();
        assert_eq!(state.child(1, "doc.txt"), Some(new_ino));
        assert!(!state.contains(old_ino));
        drop(state);
        assert_eq!(
            reopened.read_inode_range(new_ino, 0, 64).unwrap(),
            b"replacement"
        );
    }

    #[test]
    fn rename_over_clean_open_target_keeps_old_immutable_contents_until_release() {
        let dir = crate::remote::TestDir::new("rename-over-clean-open-target");
        let (source, target) = {
            let mut ztfs = ZeroTrustFs::new("pw", dir.path().to_path_buf());
            ztfs.stop_debounce_thread_for_test();
            let target = add_file(&ztfs, "target.txt");
            ztfs.open_inode(target).unwrap();
            ztfs.write_inode_content(target, 0, b"old-version").unwrap();
            ztfs.flush_state().unwrap();
            ztfs.release_inode(target).unwrap();

            // Reader holds `target.txt` open read-only.
            ztfs.open_inode(target).unwrap();

            // Atomic-save editor writes `target.tmp` (even with pending dirty data)
            // and renames it over `target.txt`.
            let source = add_file(&ztfs, "target.tmp");
            ztfs.open_inode(source).unwrap();
            ztfs.write_inode_content(source, 0, b"new-atomic-save")
                .unwrap();
            ztfs.flush_inode(source).unwrap();
            ztfs.release_inode(source).unwrap();

            let root_before = save_names(dir.path());
            ztfs.rename_name(1, "target.tmp", 1, "target.txt").unwrap();
            let root_after = save_names(dir.path());
            assert_ne!(
                root_after, root_before,
                "overwriting an open target must still commit synchronously"
            );

            {
                let state = ztfs.inner.state.read().unwrap();
                assert!(state.child(1, "target.tmp").is_none());
                assert_eq!(state.child(1, "target.txt"), Some(source));
                assert!(!state.contains(target));
            }
            assert!(
                ztfs.inner
                    .orphan_inodes
                    .read()
                    .unwrap()
                    .contains_key(&target)
            );

            // Existing reader still sees old immutable contents and nlink=0.
            assert_eq!(
                ztfs.read_inode_range(target, 0, 64).unwrap(),
                b"old-version"
            );
            let orphan_attr = ztfs.getattr_inode(target).unwrap();
            assert_eq!(orphan_attr.size, 11);
            assert_eq!(orphan_attr.nlink, 0);

            // New lookups see the replacement file.
            assert_eq!(
                ztfs.read_inode_range(source, 0, 64).unwrap(),
                b"new-atomic-save"
            );
            assert_eq!(ztfs.getattr_inode(source).unwrap().nlink, 1);

            // Closing the reader drops the orphan tombstone.
            ztfs.release_inode(target).unwrap();
            assert!(
                !ztfs
                    .inner
                    .orphan_inodes
                    .read()
                    .unwrap()
                    .contains_key(&target)
            );
            assert_eq!(
                ztfs.read_inode_range(target, 0, 64)
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::ENOENT)
            );
            assert_eq!(
                ztfs.getattr_inode(target).unwrap_err().raw_os_error(),
                Some(libc::ENOENT)
            );
            (source, target)
        };

        let reopened = ZeroTrustFs::new("pw", dir.path().to_path_buf());
        let state = reopened.inner.state.read().unwrap();
        assert!(state.child(1, "target.tmp").is_none());
        assert_eq!(state.child(1, "target.txt"), Some(source));
        assert!(!state.contains(target));
        drop(state);
        assert_eq!(
            reopened.read_inode_range(source, 0, 64).unwrap(),
            b"new-atomic-save"
        );
    }

    #[test]
    fn an_open_file_stays_usable_after_it_was_deleted_or_replaced() {
        let dir = crate::remote::TestDir::new("orphan-writes");
        let mut ztfs = ZeroTrustFs::new("pw", dir.path().to_path_buf());
        ztfs.stop_debounce_thread_for_test();

        for replace in [false, true] {
            let file = ztfs.add_test_file("file.txt", b"saved bytes");
            let other = ztfs.add_test_file("other.txt", b"other");
            ztfs.open_inode(file).unwrap();
            ztfs.write_inode_content(file, 0, b"SAVED").unwrap();
            if replace {
                ztfs.rename_name(1, "other.txt", 1, "file.txt").unwrap();
            } else {
                ztfs.unlink_name(1, "file.txt").unwrap();
                ztfs.flush_state().unwrap();
            }
            let saves = save_names(dir.path());

            assert_eq!(ztfs.read_inode_range(file, 0, 64).unwrap(), b"SAVED bytes");
            ztfs.write_inode_content(file, 11, b" and more").unwrap();
            ztfs.truncate_inode(file, 15).unwrap();
            ztfs.truncate_inode(file, 17).unwrap();
            assert_eq!(
                ztfs.read_inode_range(file, 0, 64).unwrap(),
                b"SAVED bytes and\0\0"
            );
            let attributes = ztfs
                .setattr_inode(file, Some(0o600), None, None, Some(5), None, None)
                .unwrap();
            assert_eq!((attributes.perm, attributes.size), (0o600, 5));
            assert_eq!(attributes.nlink, 0);

            // A second user can open it, for example over /proc/self/fd.
            ztfs.open_inode(file).unwrap();
            ztfs.release_inode(file).unwrap();
            assert_eq!(ztfs.read_inode_range(file, 0, 64).unwrap(), b"SAVED");

            // Nothing of this belongs into the store.
            ztfs.flush_inode(file).unwrap();
            ztfs.fsync_inode(file).unwrap();
            ztfs.release_inode(file).unwrap();
            assert_eq!(save_names(dir.path()), saves);
            assert!(!ztfs.inner.state.read().unwrap().has_changed(file));
            assert_eq!(ztfs.inner.dirty_overlay.lock().unwrap().bytes, 0);
            assert!(ztfs.inner.orphan_inodes.read().unwrap().is_empty());
            assert!(ztfs.inner.open_counts.lock().unwrap().is_empty());
            assert_eq!(
                ztfs.open_inode(file).unwrap_err().raw_os_error(),
                Some(libc::ENOENT)
            );
            assert_eq!(ztfs.read_inode_range(other, 0, 64).unwrap(), b"other");
            ztfs.unlink_name(1, if replace { "file.txt" } else { "other.txt" })
                .unwrap();
        }
    }

    #[test]
    fn closing_a_deleted_file_saves_nothing() {
        let dir = crate::remote::TestDir::new("orphan-close");
        let mut ztfs = ZeroTrustFs::new("pw", dir.path().to_path_buf());
        ztfs.stop_debounce_thread_for_test();
        let temporary = ztfs.add_test_file("temporary", b"saved");
        ztfs.open_inode(temporary).unwrap();
        ztfs.write_inode_content(temporary, 0, b"scratch").unwrap();
        ztfs.unlink_name(1, "temporary").unwrap();
        let saves = save_names(dir.path());
        ztfs.flush_inode(temporary).unwrap();
        ztfs.release_inode(temporary).unwrap();
        assert_eq!(save_names(dir.path()), saves);
    }

    #[test]
    fn unsaved_data_of_a_deleted_file_is_written_only_to_make_room() {
        let dir = crate::remote::TestDir::new("orphan-limit");
        let mut ztfs = ZeroTrustFs::new("pw", dir.path().to_path_buf());
        ztfs.stop_debounce_thread_for_test();
        let deleted = add_file(&ztfs, "deleted.bin");
        let kept = add_file(&ztfs, "kept.txt");
        ztfs.open_inode(deleted).unwrap();
        ztfs.open_inode(kept).unwrap();
        ztfs.unlink_name(1, "deleted.bin").unwrap();

        let chunk = |index: u64| vec![index as u8 + 1; store::CHUNK_SIZE];
        let half = (DIRTY_BYTE_LIMIT / store::CHUNK_SIZE / 2) as u64;
        let write = |index: u64| {
            ztfs.write_inode_content(deleted, index * store::CHUNK_SIZE as u64, &chunk(index))
                .unwrap();
        };
        (0..half).for_each(write);
        ztfs.write_inode_content(kept, 0, b"kept").unwrap();
        ztfs.fsync_inode(kept).unwrap();
        assert_eq!(unsaved_chunks(&ztfs), half as usize);

        (half..3 * half).for_each(write);
        assert!(unsaved_chunks(&ztfs) <= 2 * half as usize);
        for index in 0..3 * half {
            let offset = index * store::CHUNK_SIZE as u64;
            assert!(
                ztfs.read_inode_range(deleted, offset, store::CHUNK_SIZE)
                    .unwrap()
                    == chunk(index),
                "chunk {index}"
            );
        }
        ztfs.release_inode(deleted).unwrap();
        ztfs.release_inode(kept).unwrap();
        assert_eq!(unsaved_chunks(&ztfs), 0);
        drop(ztfs);

        let reopened = ZeroTrustFs::new("pw", dir.path().to_path_buf());
        let state = reopened.inner.state.read().unwrap();
        assert!(!state.contains(deleted));
        assert_eq!(state.child(1, "kept.txt"), Some(kept));
        drop(state);
        assert_eq!(reopened.read_inode_range(kept, 0, 64).unwrap(), b"kept");
    }

    #[test]
    fn rename_over_open_target_rollback_unmount_and_latched_release() {
        use crate::fault::FaultInjectionGuard;

        let dir = crate::remote::TestDir::new("orphan-rollback-unmount");
        let (source, target) = {
            let mut ztfs = ZeroTrustFs::new("pw", dir.path().to_path_buf());
            ztfs.stop_debounce_thread_for_test();

            let target = add_file(&ztfs, "target.txt");
            let source = add_file(&ztfs, "source.txt");
            ztfs.open_inode(target).unwrap();
            ztfs.write_inode_content(target, 0, b"old-target").unwrap();
            ztfs.open_inode(source).unwrap();
            ztfs.write_inode_content(source, 0, b"new-source").unwrap();
            ztfs.flush_state().unwrap();
            ztfs.release_inode(target).unwrap();
            ztfs.release_inode(source).unwrap();

            // Open target read-only, then fail the overwrite commit at checkpoint 1.
            ztfs.open_inode(target).unwrap();
            let injector = FaultInjectionGuard::fail_at(1);
            let err = ztfs
                .rename_name(1, "source.txt", 1, "target.txt")
                .unwrap_err();
            drop(injector);
            assert_eq!(err.kind(), std::io::ErrorKind::Other, "{err}");

            // Rollback must restore target in state and remove any orphan entry.
            {
                let state = ztfs.inner.state.read().unwrap();
                assert_eq!(state.child(1, "source.txt"), Some(source));
                assert_eq!(state.child(1, "target.txt"), Some(target));
                assert!(state.contains(target));
            }
            assert!(ztfs.inner.orphan_inodes.read().unwrap().is_empty());
            assert_eq!(ztfs.getattr_inode(target).unwrap().nlink, 1);
            assert_eq!(ztfs.read_inode_range(target, 0, 64).unwrap(), b"old-target");

            // Now unlink the still-open target and drop (unmount) without releasing it.
            ztfs.unlink_name(1, "target.txt").unwrap();
            assert!(
                ztfs.inner
                    .orphan_inodes
                    .read()
                    .unwrap()
                    .contains_key(&target)
            );
            ztfs.flush_state().unwrap();
            (source, target)
        };

        // Reopen: unlinked open target must be absent; source must remain intact.
        let mut reopened = ZeroTrustFs::new("pw", dir.path().to_path_buf());
        reopened.stop_debounce_thread_for_test();
        {
            let state = reopened.inner.state.read().unwrap();
            assert!(state.child(1, "target.txt").is_none());
            assert!(!state.contains(target));
            assert_eq!(state.child(1, "source.txt"), Some(source));
        }

        // Release on a persistence-latched mount must still drop the orphan tombstone.
        reopened.open_inode(source).unwrap();
        reopened.unlink_name(1, "source.txt").unwrap();
        assert!(
            reopened
                .inner
                .orphan_inodes
                .read()
                .unwrap()
                .contains_key(&source)
        );
        let _ = reopened
            .inner
            .latch_persistence_failure(std::io::Error::other("simulated cloud conflict"));
        assert_eq!(
            reopened.read_inode_range(source, 0, 64).unwrap(),
            b"new-source"
        );
        assert_eq!(reopened.getattr_inode(source).unwrap().nlink, 0);
        assert!(reopened.release_inode(source).is_err());
        assert!(reopened.inner.orphan_inodes.read().unwrap().is_empty());
    }

    #[test]
    fn rename_flags_support_noreplace_and_reject_unsupported_with_einval() {
        let dir = crate::remote::TestDir::new("rename-flags");
        let mut ztfs = ZeroTrustFs::new("pw", dir.path().to_path_buf());
        ztfs.stop_debounce_thread_for_test();

        let source = add_file(&ztfs, "source.txt");
        let target = add_file(&ztfs, "target.txt");
        ztfs.open_inode(source).unwrap();
        ztfs.write_inode_content(source, 0, b"source-data").unwrap();
        ztfs.open_inode(target).unwrap();
        ztfs.write_inode_content(target, 0, b"target-data").unwrap();
        ztfs.flush_state().unwrap();
        ztfs.release_inode(source).unwrap();
        ztfs.release_inode(target).unwrap();

        #[cfg(target_os = "macos")]
        let unsupported_flags = [
            fuser::RenameFlags::RENAME_SWAP,
            fuser::RenameFlags::RENAME_EXCL | fuser::RenameFlags::RENAME_SWAP,
            fuser::RenameFlags::from_bits_retain(1 << 31),
        ];
        #[cfg(target_os = "linux")]
        let unsupported_flags = [
            fuser::RenameFlags::RENAME_EXCHANGE,
            fuser::RenameFlags::RENAME_WHITEOUT,
            fuser::RenameFlags::RENAME_NOREPLACE | fuser::RenameFlags::RENAME_EXCHANGE,
            fuser::RenameFlags::from_bits_retain(1 << 31),
        ];
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let unsupported_flags = [fuser::RenameFlags::from_bits_retain(1 << 31)];

        for flags in unsupported_flags {
            let err = ztfs
                .rename_name_with_flags(1, "source.txt", 1, "target.txt", flags)
                .unwrap_err();
            assert_eq!(
                err.raw_os_error(),
                Some(libc::EINVAL),
                "unsupported rename flags {flags:?} must return EINVAL"
            );
        }

        if !RENAME_NO_REPLACE_FLAG.is_empty() {
            // Overwriting an existing target must fail with EEXIST.
            let err = ztfs
                .rename_name_with_flags(1, "source.txt", 1, "target.txt", RENAME_NO_REPLACE_FLAG)
                .unwrap_err();
            assert_eq!(err.raw_os_error(), Some(libc::EEXIST));

            // Self-rename with NOREPLACE/EXCL also fails with EEXIST.
            let self_err = ztfs
                .rename_name_with_flags(1, "source.txt", 1, "source.txt", RENAME_NO_REPLACE_FLAG)
                .unwrap_err();
            assert_eq!(self_err.raw_os_error(), Some(libc::EEXIST));

            // Both files stay intact after refused renames.
            assert_eq!(
                ztfs.read_inode_range(source, 0, 64).unwrap(),
                b"source-data"
            );
            assert_eq!(
                ztfs.read_inode_range(target, 0, 64).unwrap(),
                b"target-data"
            );

            // Moving to an absent name succeeds with NOREPLACE/EXCL.
            ztfs.rename_name_with_flags(1, "source.txt", 1, "fresh.txt", RENAME_NO_REPLACE_FLAG)
                .unwrap();
            {
                let state = ztfs.inner.state.read().unwrap();
                assert!(state.child(1, "source.txt").is_none());
                assert_eq!(state.child(1, "fresh.txt"), Some(source));
                assert_eq!(state.child(1, "target.txt"), Some(target));
            }
            assert_eq!(
                ztfs.read_inode_range(source, 0, 64).unwrap(),
                b"source-data"
            );
        }
    }

    #[test]
    fn many_changed_chunks_are_one_save() {
        use crate::fault::{DurabilityEvent, FaultInjectionGuard};

        const CHUNKS: usize = 16;
        let dir = crate::remote::TestDir::new("batched-16-chunk-flush");
        let mut ztfs = ZeroTrustFs::new("pw", dir.path().to_path_buf());
        ztfs.stop_debounce_thread_for_test();
        let ino = add_file(&ztfs, "sixteen.bin");
        ztfs.open_inode(ino).unwrap();
        let write_all = |seed: u8| {
            for chunk in 0..CHUNKS {
                let offset = (chunk * store::CHUNK_SIZE) as u64;
                ztfs.write_inode_content(ino, offset, &[chunk as u8 + seed; 32])
                    .unwrap();
            }
        };
        let content = || {
            let state = ztfs.inner.state.read().unwrap();
            state.get(ino).unwrap().content.clone()
        };

        for seed in [1, 100] {
            write_all(seed);
            assert_eq!(unsaved_chunks(&ztfs), CHUNKS);
            let before = save_count(dir.path());
            let recorder = FaultInjectionGuard::record();
            ztfs.fsync_inode(ino).unwrap();
            let checkpoints = recorder.checkpoints();
            drop(recorder);
            assert_eq!(save_count(dir.path()), before + 1);
            let events: Vec<_> = checkpoints
                .iter()
                .map(|checkpoint| (checkpoint.event, checkpoint.context.as_ref()))
                .collect();
            assert_eq!(
                events,
                [
                    (DurabilityEvent::Write, "save"),
                    (DurabilityEvent::FileSync, "save"),
                    (DurabilityEvent::Rename, "save"),
                    (DurabilityEvent::DirectorySync, "saves"),
                ]
            );
        }

        // The same bytes again only store the new times.
        let before = content();
        write_all(100);
        ztfs.fsync_inode(ino).unwrap();
        assert_eq!(content(), before);

        // After a cut, the same first bytes are not the same content.
        let cut = add_file(&ztfs, "cut.bin");
        ztfs.open_inode(cut).unwrap();
        ztfs.write_inode_content(cut, 0, b"abcdefghij").unwrap();
        ztfs.fsync_inode(cut).unwrap();
        ztfs.truncate_inode(cut, 5).unwrap();
        ztfs.write_inode_content(cut, 0, b"a").unwrap();
        ztfs.fsync_inode(cut).unwrap();
        ztfs.release_inode(cut).unwrap();
        ztfs.release_inode(ino).unwrap();
        drop(ztfs);

        let reopened = ZeroTrustFs::new("pw", dir.path().to_path_buf());
        for chunk in 0..CHUNKS {
            let offset = (chunk * store::CHUNK_SIZE) as u64;
            assert_eq!(
                reopened.read_inode_range(ino, offset, 32).unwrap(),
                vec![chunk as u8 + 100; 32]
            );
        }
        assert_eq!(reopened.read_inode_range(cut, 0, 16).unwrap(), b"abcde");
    }

    #[test]
    fn reads_of_any_size_return_the_newest_bytes() {
        let dir = crate::remote::TestDir::new("read-sizes");
        let payload = crate::store::testing::pattern(store::CHUNK_SIZE + 70_001, 3);
        let mut ztfs = ZeroTrustFs::new("pw", dir.path().to_path_buf());
        ztfs.stop_debounce_thread_for_test();
        let ino = add_file(&ztfs, "chunk.bin");
        ztfs.open_inode(ino).unwrap();
        for (index, part) in payload.chunks(store::CHUNK_SIZE).enumerate() {
            ztfs.write_inode_content(ino, (index * store::CHUNK_SIZE) as u64, part)
                .unwrap();
        }
        ztfs.fsync_inode(ino).unwrap();
        ztfs.release_inode(ino).unwrap();

        for step in [4_096, 65_537, 128 * 1024, payload.len()] {
            let mut read = Vec::with_capacity(payload.len());
            for offset in (0..payload.len()).step_by(step) {
                read.extend(ztfs.read_inode_range(ino, offset as u64, step).unwrap());
            }
            assert!(read == payload, "reads of {step} bytes");
        }

        // A file that is deleted while open keeps its bytes, and a new file
        // with the same name does not get them.
        ztfs.open_inode(ino).unwrap();
        ztfs.unlink_name(1, "chunk.bin").unwrap();
        let new = add_file(&ztfs, "chunk.bin");
        ztfs.open_inode(new).unwrap();
        for bytes in [&b"first"[..], b"second"] {
            ztfs.write_inode_content(new, 0, bytes).unwrap();
            ztfs.fsync_inode(new).unwrap();
            assert_eq!(whole_file(&ztfs, new), bytes);
        }
        assert_eq!(
            ztfs.read_inode_range(ino, 70_000, 64).unwrap(),
            &payload[70_000..70_064]
        );
        ztfs.release_inode(ino).unwrap();
        ztfs.release_inode(new).unwrap();
    }

    #[test]
    fn child_name_index_consistent_across_mutations_rollbacks_and_orphans() {
        use crate::fault::FaultInjectionGuard;

        let owner = fuser::Owner {
            uid: 501,
            gid: 20,
            supplementary_gid: None,
        };
        let assert_consistent = |ztfs: &ZeroTrustFs| {
            ztfs.inner.state.read().unwrap().assert_consistent();
        };

        // --- create, mknod, mkdir, rename, overwrite, orphan, unlink, rmdir, rollback, reopen ---
        let dir = crate::remote::TestDir::new("child-name-index");
        {
            let mut ztfs = ZeroTrustFs::new("pw", dir.path().to_path_buf());
            ztfs.stop_debounce_thread_for_test();
            assert_consistent(&ztfs);

            // create_name + EEXIST
            let (f1, _, _) = ztfs.create_name(1, "created.txt", 0o600, owner).unwrap();
            assert_consistent(&ztfs);
            assert_eq!(
                ztfs.inner.state.read().unwrap().child(1, "created.txt"),
                Some(f1)
            );
            assert_eq!(
                ztfs.create_name(1, "created.txt", 0o600, owner)
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::EEXIST)
            );
            ztfs.write_inode_content(f1, 0, b"first").unwrap();
            ztfs.fsync_inode(f1).unwrap();
            ztfs.release_inode(f1).unwrap();
            assert_consistent(&ztfs);

            // mknod_name + EEXIST
            let (f2, _) = ztfs.mknod_name(1, "mknod.txt", 0o600, owner).unwrap();
            assert_consistent(&ztfs);
            assert_eq!(
                ztfs.inner.state.read().unwrap().child(1, "mknod.txt"),
                Some(f2)
            );
            assert_eq!(
                ztfs.mknod_name(1, "mknod.txt", 0o600, owner)
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::EEXIST)
            );

            // mkdir_name + same filename inside subdirectory (verifies parent scoping)
            let (dir_a, _) = ztfs.mkdir_name(1, "dir_a", 0o755, owner).unwrap();
            let (dir_b, _) = ztfs.mkdir_name(1, "dir_b", 0o755, owner).unwrap();
            assert_consistent(&ztfs);
            let (nested, _) = ztfs.mknod_name(dir_a, "created.txt", 0o600, owner).unwrap();
            assert_consistent(&ztfs);
            assert_ne!(nested, f1);
            assert_eq!(
                ztfs.inner.state.read().unwrap().child(1, "created.txt"),
                Some(f1)
            );
            assert_eq!(
                ztfs.inner.state.read().unwrap().child(dir_a, "created.txt"),
                Some(nested)
            );

            // Non-empty rmdir fails with ENOTEMPTY and leaves index untouched.
            assert_eq!(
                ztfs.rmdir_name(1, "dir_a").unwrap_err().raw_os_error(),
                Some(libc::ENOTEMPTY)
            );
            assert_consistent(&ztfs);

            // Rename within same directory, then across directories.
            ztfs.rename_name(dir_a, "created.txt", dir_a, "moved.txt")
                .unwrap();
            assert_consistent(&ztfs);
            assert_eq!(
                ztfs.inner.state.read().unwrap().child(dir_a, "created.txt"),
                None
            );
            assert_eq!(
                ztfs.inner.state.read().unwrap().child(dir_a, "moved.txt"),
                Some(nested)
            );

            ztfs.rename_name(dir_a, "moved.txt", dir_b, "in_b.txt")
                .unwrap();
            assert_consistent(&ztfs);
            assert_eq!(
                ztfs.inner.state.read().unwrap().child(dir_a, "moved.txt"),
                None
            );
            assert_eq!(
                ztfs.inner.state.read().unwrap().child(dir_b, "in_b.txt"),
                Some(nested)
            );

            // Empty dir_a can now be removed via rmdir_name.
            ztfs.rmdir_name(1, "dir_a").unwrap();
            assert_consistent(&ztfs);
            assert_eq!(ztfs.inner.state.read().unwrap().child(1, "dir_a"), None);

            // Clean open-file orphaning via unlink_name, replacement creation, and orphan release.
            ztfs.open_inode(f1).unwrap();
            ztfs.unlink_name(1, "created.txt").unwrap();
            assert_consistent(&ztfs);
            assert_eq!(
                ztfs.inner.state.read().unwrap().child(1, "created.txt"),
                None
            );
            let (f1_new, _) = ztfs.mknod_name(1, "created.txt", 0o600, owner).unwrap();
            assert_consistent(&ztfs);
            assert_eq!(
                ztfs.inner.state.read().unwrap().child(1, "created.txt"),
                Some(f1_new)
            );
            assert_eq!(ztfs.read_inode_range(f1, 0, 16).unwrap(), b"first");
            ztfs.release_inode(f1).unwrap();
            assert_consistent(&ztfs);

            // Failed overwrite-rename commit rolls back both children and child_names.
            ztfs.flush_state().unwrap();
            let injector = FaultInjectionGuard::fail_at(1);
            assert!(ztfs.rename_name(1, "mknod.txt", 1, "created.txt").is_err());
            drop(injector);
            assert_consistent(&ztfs);
            {
                let state = ztfs.inner.state.read().unwrap();
                assert_eq!(state.child(1, "mknod.txt"), Some(f2));
                assert_eq!(state.child(1, "created.txt"), Some(f1_new));
            }

            // Succeed overwrite-rename and verify updated index.
            ztfs.rename_name(1, "mknod.txt", 1, "created.txt").unwrap();
            assert_consistent(&ztfs);
            {
                let state = ztfs.inner.state.read().unwrap();
                assert_eq!(state.child(1, "mknod.txt"), None);
                assert_eq!(state.child(1, "created.txt"), Some(f2));
            }
            ztfs.flush_state().unwrap();
        }

        // Reopen the store: the directory lists are rebuilt from the index pages.
        {
            let mut reopened = ZeroTrustFs::new("pw", dir.path().to_path_buf());
            reopened.stop_debounce_thread_for_test();
            assert_consistent(&reopened);
            let state = reopened.inner.state.read().unwrap();
            assert!(state.child(1, "created.txt").is_some());
            assert!(state.child(1, "mknod.txt").is_none());
            let dir_b = state.child(1, "dir_b").unwrap();
            assert!(state.child(dir_b, "in_b.txt").is_some());
        }
    }

    #[test]
    fn large_directory_5000_entries_o1_lookup_measurement() {
        const COUNT: usize = 5_000;
        let dir = crate::remote::TestDir::new("child-name-index-5000");
        let mut ztfs = ZeroTrustFs::new("pw", dir.path().to_path_buf());
        ztfs.stop_debounce_thread_for_test();
        let owner = fuser::Owner {
            uid: 501,
            gid: 20,
            supplementary_gid: None,
        };

        let mut expected = Vec::with_capacity(COUNT);
        let create_start = Instant::now();
        for i in 0..COUNT {
            let name = format!("entry-{i:05}.txt");
            let (ino, _) = ztfs.mknod_name(1, &name, 0o600, owner).unwrap();
            expected.push((name, ino));
        }
        let create_elapsed = create_start.elapsed();

        let state = ztfs.inner.state.read().unwrap();
        state.assert_consistent();

        let lookup_start = Instant::now();
        for (name, ino) in &expected {
            assert_eq!(state.child(1, name), Some(*ino));
        }
        for i in 0..1_000 {
            let missing = format!("missing-{i:05}.txt");
            assert_eq!(state.child(1, &missing), None);
        }
        let lookup_elapsed = lookup_start.elapsed();

        // Measure tail-entry lookups vs head-entry lookups to verify O(1)
        // position independence (linear scan would be ~5000x slower at tail).
        let head_name = &expected[0].0;
        let tail_name = &expected[COUNT - 1].0;
        let mut hits = 0usize;
        let head_start = Instant::now();
        for _ in 0..1_000 {
            if state.child(1, head_name).is_some() {
                hits += 1;
            }
        }
        let head_elapsed = head_start.elapsed();
        let tail_start = Instant::now();
        for _ in 0..1_000 {
            if state.child(1, tail_name).is_some() {
                hits += 1;
            }
        }
        let tail_elapsed = tail_start.elapsed();
        assert_eq!(hits, 2_000);
        assert!(
            lookup_elapsed < Duration::from_secs(2),
            "6,000 O(1) lookups in a 5,000-entry directory took unexpectedly long: {lookup_elapsed:?} (create={create_elapsed:?}, head={head_elapsed:?}, tail={tail_elapsed:?})"
        );
        eprintln!(
            "large_directory_5000_entries_o1_lookup_measurement: create_5000={:.2}ms lookup_6000={:.2}ms head_1000={:.2}ms tail_1000={:.2}ms",
            create_elapsed.as_secs_f64() * 1000.0,
            lookup_elapsed.as_secs_f64() * 1000.0,
            head_elapsed.as_secs_f64() * 1000.0,
            tail_elapsed.as_secs_f64() * 1000.0,
        );
    }
}
