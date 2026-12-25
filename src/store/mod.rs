// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! The encrypted store, described in `docs/store-format-v3.md`.
//!
//! Objects are immutable. Large files are sparse trees of authenticated
//! chunks, the index is a tree of pages, and every commit adds a generation
//! record. `_root.age` is the only mutable pointer and is switched atomically
//! after everything it reaches is durable.

use std::collections::{BTreeMap, HashMap};
use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

#[cfg(unix)]
use std::os::fd::{AsRawFd, FromRawFd};
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(all(test, target_os = "linux"))]
use std::os::unix::ffi::OsStringExt;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

use blake2::{Blake2s256, Digest};

use crate::crypto::{
    CIPHERTEXT_OVERHEAD, RecoveryFingerprint, StoreKey, ciphertext_bytes_fingerprint,
    decrypt_bytes_owned, encrypt_bytes,
};
use crate::fault::{self, DurabilityEvent};
use crate::fs::{backing_entry_exists, ensure_no_head_siblings, read_bounded_backing_file};
use crate::storage::{AccessIntent, RelativeStorePath, StoreRoot};

mod content;
mod gc;
mod graph;
mod index;
pub(crate) mod ledger;
pub(crate) mod replica;
mod wire;
pub(crate) use content::{
    DirtyChunkUpdate, FileContent, ReadCache, ValidatedObjectCache, read_range, write_chunks,
};
pub(crate) use gc::{gc_preview, gc_quarantine, gc_restore};
pub(crate) use graph::{NodeKind, decode_children};
pub(crate) use index::{FileIndex, InodeEntry, InodeKind};
use index::{IndexRoot, PageMap};
pub(crate) use ledger::{CompactOptions, compact};
use wire::{Wire, wire_struct};

pub(crate) const ROOT_FILE: &str = "_root.age";
pub(crate) const WRITE_MANIFEST: &str = "_write.manifest";
pub(crate) const OBJECT_DIRECTORY: &str = "_zdrive-v3";
pub(crate) const CHUNK_SIZE: usize = 4 * 1024 * 1024;
/// Hard cap for one cached FUSE read response. This matches fuser's
/// maximum request buffer and stays independent of the complete file size.
pub(crate) const MAX_FUSE_READ_SIZE: usize = 16 * 1024 * 1024;
pub(crate) const FORMAT_VERSION: u32 = 3;

pub(crate) const fn platform_supports_atomic_exchange() -> bool {
    cfg!(any(target_os = "linux", target_os = "macos"))
}

pub(crate) fn probe_atomic_exchange(base_path: &Path) -> std::io::Result<()> {
    if !platform_supports_atomic_exchange() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "this platform has no atomic exchange rename",
        ));
    }
    ensure_layout(base_path)?;
    probe_atomic_exchange_internal(base_path, None)
}

pub(crate) fn probe_atomic_exchange_with_pin(
    base_path: &Path,
    namespace_pin: &NamespacePin,
) -> std::io::Result<()> {
    namespace_pin.verify(base_path)?;
    probe_atomic_exchange_internal(base_path, Some(namespace_pin))
}

fn probe_atomic_exchange_internal(
    base_path: &Path,
    namespace_pin: Option<&NamespacePin>,
) -> std::io::Result<()> {
    if !platform_supports_atomic_exchange() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "this platform has no atomic exchange rename",
        ));
    }
    let evidence = namespace_directory(base_path).join(EVIDENCE_DIRECTORY);
    let mut id = [0u8; 16];
    crate::crypto::fill_random(&mut id);
    let prefix = format!("{EXCHANGE_PROBE_PREFIX}{}", to_hex(&id));
    let first = evidence.join(format!("{prefix}-a"));
    let second = evidence.join(format!("{prefix}-b"));
    if let Err(error) = exchange_probe_files(&first, &second) {
        let _ = fs::remove_file(&first);
        let _ = fs::remove_file(&second);
        return Err(error);
    }
    fs::remove_file(&first)?;
    fault::checkpoint(DurabilityEvent::Cleanup, "clean atomic exchange probe")?;
    fs::remove_file(&second)?;
    fault::checkpoint(DurabilityEvent::Cleanup, "clean atomic exchange probe")?;
    File::open(&evidence)?.sync_all()?;
    fault::checkpoint(
        DurabilityEvent::DirectorySync,
        "persist atomic exchange probe cleanup",
    )?;
    if let Some(pin) = namespace_pin {
        pin.verify(base_path)?;
    }
    Ok(())
}

/// Whether `name` is what an interrupted probe left in `evidence/`, possibly
/// half written. Such a file proves nothing and is left alone.
fn is_exchange_probe_name(name: &str) -> bool {
    name.strip_prefix(EXCHANGE_PROBE_PREFIX)
        .and_then(|rest| rest.strip_suffix("-a").or_else(|| rest.strip_suffix("-b")))
        .is_some_and(|id| from_hex::<16>(id).is_some())
}

fn exchange_probe_files(first: &Path, second: &Path) -> std::io::Result<()> {
    write_new_file(first, b"first", "stage atomic-exchange capability probe")?;
    write_new_file(second, b"second", "stage atomic-exchange capability probe")?;
    rename_exchange(first, second)?;
    fault::checkpoint(
        DurabilityEvent::Rename,
        "probe backing-directory atomic exchange support",
    )?;
    if read_bounded_regular(first, 6)? != b"second" || read_bounded_regular(second, 5)? != b"first"
    {
        return Err(io_invalid(
            "backing directory did not preserve both files across atomic exchange",
        ));
    }
    Ok(())
}

pub(crate) const OBJECTS_DIRECTORY: &str = "objects";
pub(crate) const EVIDENCE_DIRECTORY: &str = "evidence";
const EXCHANGE_PROBE_PREFIX: &str = "exchange-probe-";
pub(crate) const ROOT_READY_PREFIX: &str = "_z3-head-";
pub(crate) const MANIFEST_READY_PREFIX: &str = "_z3-manifest-";
/// Bound of an index page before encryption.
const MAX_INDEX_PAGE: u64 = 256 * 1024;
/// The largest object is a full data chunk.
pub(crate) const MAX_OBJECT_CIPHERTEXT: u64 = CHUNK_SIZE as u64 + CIPHERTEXT_OVERHEAD;
const OBJECT_SUFFIX: &str = ".z3";
/// Bound of every other metadata object before encryption.
const MAX_METADATA_OBJECT: u64 = 64 * 1024;
pub(crate) const MAX_ROOT_CIPHERTEXT: u64 = MAX_METADATA_OBJECT + CIPHERTEXT_OVERHEAD;
const MAX_MANIFEST_CIPHERTEXT: u64 = 256 * 1024;
const MAX_EVIDENCE_ENTRIES: usize = 250_000;
const MAX_VALIDATED_OBJECT_CACHE_ENTRIES: usize = 131_072;
const MAX_VALIDATED_GENERATIONS_CACHE: usize = 131_072;
/// Most data chunks in a mount's read cache (4 x 4 MiB = 16 MiB at worst).
pub(crate) const READ_CACHE_DATA_CHUNKS: usize = 4;
/// Most tree nodes in a mount's read cache.
pub(crate) const READ_CACHE_TREE_NODES: usize = 128;
const EVIDENCE_COUNT_UNKNOWN: usize = usize::MAX;

fn max_evidence_entries() -> usize {
    #[cfg(test)]
    if let Some(limit) = evidence_entry_limit_override::current() {
        return limit;
    }
    MAX_EVIDENCE_ENTRIES
}
/// The value of format 2 on purpose: an upgrade copies data chunks unchanged.
const DATA_AAD_PREFIX: &[u8] = b"zerotrust-drive\0v2\0object\0data\0";
const ROOT_AAD: &[u8] = b"zerotrust-drive\0v3\0root";
const MANIFEST_AAD: &[u8] = b"zerotrust-drive\0v3\0write-manifest";

/// When an immutable object file written through a [`NamespacePin`]
/// becomes durable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ObjectDurability {
    /// The file and its directory entry are on stable storage on return.
    Immediate,
    /// The file is handed to the device with a plain `fsync`; the caller runs
    /// [`NamespacePin::sync_objects`] before publishing anything that
    /// reaches it, and checks an existing file's digest before trusting it.
    Deferred,
}

/// Pins the exact immutable namespace selected for one mounted writer or
/// recovery transaction. Immutable object publication uses the retained
/// `objects` descriptor rather than resolving the provider-controlled path for
/// each file. Publication-boundary verification additionally requires the
/// canonical namespace, objects, and evidence names to still resolve to these
/// same inodes.
pub(crate) struct NamespacePin {
    namespace_path: PathBuf,
    objects_path: PathBuf,
    evidence_path: PathBuf,
    namespace: File,
    objects: File,
    evidence: File,
    /// Direct-only backing-store boundary for the exact immutable-object write
    /// family.
    store_root: StoreRoot,
    objects_relative_path: PathBuf,
    #[cfg(unix)]
    namespace_identity: (u64, u64),
    #[cfg(unix)]
    objects_identity: (u64, u64),
    #[cfg(unix)]
    evidence_identity: (u64, u64),
    /// Objects were written that no directory sync covers yet.
    pending_deferred_objects: std::sync::Mutex<bool>,
    evidence_entries: AtomicUsize,
}

impl NamespacePin {
    pub(crate) fn capture(base_path: &Path) -> std::io::Result<Self> {
        #[cfg(not(unix))]
        {
            let _ = base_path;
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "pinned namespace descriptors require Unix openat semantics",
            ));
        }
        #[cfg(unix)]
        {
            let namespace_path = namespace_directory(base_path);
            let objects_path = namespace_path.join(OBJECTS_DIRECTORY);
            let evidence_path = namespace_path.join(EVIDENCE_DIRECTORY);
            let namespace = open_directory_nofollow(&namespace_path)?;
            let objects = open_directory_nofollow(&objects_path)?;
            let evidence = open_directory_nofollow(&evidence_path)?;
            let namespace_name = namespace_path
                .file_name()
                .ok_or_else(|| io_invalid("selected immutable namespace has no final component"))?;
            let objects_relative_path = PathBuf::from(namespace_name).join(OBJECTS_DIRECTORY);
            RelativeStorePath::new(&objects_relative_path)?;
            let store_root = StoreRoot::open_direct(base_path)?;
            let namespace_identity = directory_identity(&namespace, &namespace_path)?;
            let objects_identity = directory_identity(&objects, &objects_path)?;
            let evidence_identity = directory_identity(&evidence, &evidence_path)?;
            let pin = Self {
                namespace_path,
                objects_path,
                evidence_path,
                namespace,
                objects,
                evidence,
                store_root,
                objects_relative_path,
                namespace_identity,
                objects_identity,
                evidence_identity,
                pending_deferred_objects: std::sync::Mutex::new(false),
                evidence_entries: AtomicUsize::new(EVIDENCE_COUNT_UNKNOWN),
            };
            pin.verify(base_path)?;
            Ok(pin)
        }
    }

    pub(crate) fn verify(&self, base_path: &Path) -> std::io::Result<()> {
        #[cfg(not(unix))]
        {
            let _ = base_path;
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "pinned namespace verification requires Unix inode identity",
            ))
        }
        #[cfg(unix)]
        {
            let selected = namespace_directory(base_path);
            if selected != self.namespace_path {
                return Err(namespace_changed(
                    "the selected immutable namespace name changed during a transaction",
                ));
            }
            verify_pinned_directory(
                &self.namespace,
                &self.namespace_path,
                self.namespace_identity,
                "immutable namespace",
            )?;
            verify_pinned_directory(
                &self.objects,
                &self.objects_path,
                self.objects_identity,
                "immutable objects directory",
            )?;
            verify_pinned_directory(
                &self.evidence,
                &self.evidence_path,
                self.evidence_identity,
                "immutable evidence directory",
            )
        }
    }

    pub(crate) fn verify_at(
        &self,
        base_path: &Path,
        _context: &'static str,
    ) -> std::io::Result<()> {
        #[cfg(test)]
        namespace_test_hook::checkpoint(_context);
        self.verify(base_path)
    }

    fn write_object_file(
        &self,
        base_path: &Path,
        name: &str,
        bytes: &[u8],
        durability: ObjectDurability,
        context: &str,
    ) -> std::io::Result<bool> {
        self.verify(base_path)?;
        #[cfg(not(unix))]
        {
            let _ = (name, bytes, durability, context);
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "pinned immutable-object publication requires Unix openat semantics",
            ));
        }
        #[cfg(unix)]
        {
            let relative = RelativeStorePath::new(&self.objects_relative_path.join(name))?;
            let entry = self.store_root.entry(relative)?;
            let created = self.store_root.coordinate_one(
                &entry,
                false,
                AccessIntent::Write,
                |parent, exact_name| {
                    require_same_directory(
                        &self.objects,
                        parent.as_file(),
                        "immutable objects directory",
                    )?;
                    write_exclusive_verified_file_at(
                        parent.as_file(),
                        exact_name,
                        bytes,
                        durability,
                        context,
                    )
                },
            )?;
            if created && durability == ObjectDurability::Deferred {
                *self.pending_objects() = true;
            }
            self.verify(base_path)?;
            Ok(created)
        }
    }

    /// Makes every object written with [`ObjectDurability::Deferred`] durable
    /// with one flush of the objects directory. On macOS that is an
    /// `F_FULLFSYNC`, which also drains the device cache holding the data the
    /// per-file `fsync`s handed over; on Linux it persists the new entries.
    pub(crate) fn sync_objects(&self, base_path: &Path, context: &str) -> std::io::Result<()> {
        self.verify(base_path)?;
        // Held during the sync: an object written meanwhile stays pending, and
        // nobody takes an unfinished sync for a finished one.
        let mut pending = self.pending_objects();
        let started = std::time::Instant::now();
        self.objects.sync_all()?;
        crate::telemetry::duration("store.objects_barrier", started.elapsed());
        fault::checkpoint(DurabilityEvent::DirectorySync, context)?;
        self.verify(base_path)?;
        *pending = false;
        Ok(())
    }

    fn pending_objects(&self) -> std::sync::MutexGuard<'_, bool> {
        self.pending_deferred_objects
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Runs [`Self::sync_objects`] once if any deferred object was written
    /// through this pin since the last completed barrier.
    pub(crate) fn sync_pending_objects(
        &self,
        base_path: &Path,
        context: &str,
    ) -> std::io::Result<()> {
        let pending = *self.pending_objects();
        if pending {
            self.sync_objects(base_path, context)?;
        }
        Ok(())
    }

    /// Unlinks the regular object file `name` if its complete bytes do not
    /// hash to `digest`, after handing those bytes to `keep`; an intact file
    /// stays. Whether it was removed. Anything other than a bounded regular
    /// file is refused, never removed.
    pub(crate) fn remove_damaged_object_file(
        &self,
        base_path: &Path,
        name: &str,
        digest: &[u8; 32],
        max_len: u64,
        keep: &mut dyn FnMut(&[u8]) -> std::io::Result<()>,
        context: &str,
    ) -> std::io::Result<bool> {
        self.verify(base_path)?;
        #[cfg(not(unix))]
        {
            let _ = (name, digest, max_len, keep, context);
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "pinned immutable-object removal requires Unix openat semantics",
            ));
        }
        #[cfg(unix)]
        {
            let relative = RelativeStorePath::new(&self.objects_relative_path.join(name))?;
            let entry = self.store_root.entry(relative)?;
            let removed = self.store_root.coordinate_one(
                &entry,
                false,
                AccessIntent::Delete,
                |parent, exact_name| {
                    require_same_directory(
                        &self.objects,
                        parent.as_file(),
                        "immutable objects directory",
                    )?;
                    remove_damaged_file_at(parent.as_file(), exact_name, digest, max_len, keep)
                },
            )?;
            if removed {
                fault::checkpoint(DurabilityEvent::Cleanup, context)?;
            }
            self.verify(base_path)?;
            Ok(removed)
        }
    }

    /// Length of an immutable object file, without following a symlink.
    pub(crate) fn object_file_len(&self, base_path: &Path, name: &str) -> std::io::Result<u64> {
        self.verify(base_path)?;
        #[cfg(not(unix))]
        {
            let _ = name;
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "pinned immutable-object metadata requires Unix openat semantics",
            ));
        }
        #[cfg(unix)]
        {
            let c_name =
                CString::new(name).map_err(|_| io_invalid("immutable object name contains NUL"))?;
            let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
            // SAFETY: the descriptor is owned by this pin, the name is a valid
            // C string and `stat` is a correctly sized output buffer.
            let result = unsafe {
                libc::fstatat(
                    self.objects.as_raw_fd(),
                    c_name.as_ptr(),
                    stat.as_mut_ptr(),
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            };
            if result != 0 {
                return Err(std::io::Error::last_os_error());
            }
            // SAFETY: fstatat succeeded, so it initialized the buffer.
            let stat = unsafe { stat.assume_init() };
            if stat.st_mode & libc::S_IFMT != libc::S_IFREG {
                return Err(io_invalid(format!(
                    "pinned immutable object {name:?} is not a regular file"
                )));
            }
            u64::try_from(stat.st_size).map_err(|_| io_invalid("negative object length"))
        }
    }

    fn read_object_file(
        &self,
        base_path: &Path,
        name: &str,
        max_len: u64,
    ) -> std::io::Result<Vec<u8>> {
        self.verify(base_path)?;
        #[cfg(test)]
        namespace_test_hook::checkpoint("before pinned object read");
        #[cfg(not(unix))]
        {
            let _ = (name, max_len);
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "pinned immutable-object reads require Unix openat semantics",
            ));
        }
        #[cfg(unix)]
        {
            let name =
                CString::new(name).map_err(|_| io_invalid("immutable object name contains NUL"))?;
            let fd = unsafe {
                libc::openat(
                    self.objects.as_raw_fd(),
                    name.as_ptr(),
                    libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let file = unsafe { File::from_raw_fd(fd) };
            let metadata = file.metadata()?;
            if !metadata.is_file() || metadata.len() > max_len {
                return Err(io_invalid(format!(
                    "pinned immutable object {name:?} is not a bounded regular file"
                )));
            }
            let capacity = usize::try_from(metadata.len())
                .map_err(|_| std::io::Error::from_raw_os_error(libc::EFBIG))?;
            let mut bytes = Vec::new();
            bytes
                .try_reserve_exact(capacity)
                .map_err(|_| std::io::Error::from_raw_os_error(libc::ENOMEM))?;
            file.take(max_len.saturating_add(1))
                .read_to_end(&mut bytes)?;
            if bytes.len() as u64 != metadata.len() {
                return Err(io_invalid(format!(
                    "pinned immutable object {name:?} changed size while being read"
                )));
            }
            self.verify(base_path)?;
            Ok(bytes)
        }
    }

    fn set_evidence_entry_count(&self, count: usize) {
        self.evidence_entries.store(count, Ordering::Relaxed);
    }

    fn evidence_entry_count(&self) -> usize {
        self.evidence_entries.load(Ordering::Relaxed)
    }

    fn record_evidence_entries_added(&self, added: usize) {
        let mut current = self.evidence_entries.load(Ordering::Relaxed);
        while current != EVIDENCE_COUNT_UNKNOWN {
            let next = current.saturating_add(added);
            let next = if next == EVIDENCE_COUNT_UNKNOWN {
                EVIDENCE_COUNT_UNKNOWN - 1
            } else {
                next
            };
            match self.evidence_entries.compare_exchange_weak(
                current,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(observed) => current = observed,
            }
        }
    }

    fn count_evidence_entries_now(&self) -> std::io::Result<usize> {
        let mut count = 0usize;
        for_each_directory_entry_name(&self.evidence, |_| {
            count = count.saturating_add(1);
            Ok(())
        })?;
        let stored = if count == EVIDENCE_COUNT_UNKNOWN {
            EVIDENCE_COUNT_UNKNOWN - 1
        } else {
            count
        };
        self.set_evidence_entry_count(stored);
        Ok(count)
    }

    fn object_exists(&self, reference: &ObjectRef) -> std::io::Result<bool> {
        entry_exists_at(&self.objects, OsStr::new(&object_name(&reference.id)))
    }

    fn for_each_evidence_entry_unbounded(
        &self,
        base_path: &Path,
        visit: impl FnMut(&OsStr) -> std::io::Result<()>,
    ) -> std::io::Result<usize> {
        self.verify(base_path)?;
        #[cfg(test)]
        namespace_test_hook::checkpoint("before pinned evidence inventory");
        let mut visit = visit;
        let mut count = 0usize;
        for_each_directory_entry_name(&self.evidence, |name| {
            count = count
                .checked_add(1)
                .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EFBIG))?;
            visit(name)
        })?;
        self.verify(base_path)?;
        Ok(count)
    }

    fn for_each_evidence_entry(
        &self,
        base_path: &Path,
        visit: impl FnMut(&OsStr) -> std::io::Result<()>,
    ) -> std::io::Result<()> {
        self.verify(base_path)?;
        #[cfg(test)]
        namespace_test_hook::checkpoint("before pinned evidence inventory");
        let mut visit = visit;
        let mut count = 0usize;
        for_each_directory_entry_name(&self.evidence, |name| {
            count = count
                .checked_add(1)
                .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EFBIG))?;
            if count > max_evidence_entries() {
                return Err(std::io::Error::from_raw_os_error(libc::EFBIG));
            }
            visit(name)
        })?;
        self.set_evidence_entry_count(count);
        self.verify(base_path)?;
        Ok(())
    }

    fn evidence_entry_exists(&self, name: &OsStr) -> std::io::Result<bool> {
        entry_exists_at(&self.evidence, name)
    }

    fn read_evidence_file(&self, name: &OsStr, max_len: u64) -> std::io::Result<Vec<u8>> {
        read_bounded_regular_at(&self.evidence, name, max_len)
    }
}

#[cfg(unix)]
fn require_same_directory(first: &File, second: &File, label: &str) -> std::io::Result<()> {
    let first = first.metadata()?;
    let second = second.metadata()?;
    if !first.is_dir()
        || !second.is_dir()
        || first.ino() == 0
        || second.ino() == 0
        || (first.dev(), first.ino()) != (second.dev(), second.ino())
    {
        return Err(namespace_changed(format!(
            "the StoreRoot {label} capability differs from the transaction pin"
        )));
    }
    Ok(())
}

#[cfg(unix)]
fn write_exclusive_verified_file_at(
    directory: &File,
    name: &OsStr,
    bytes: &[u8],
    durability: ObjectDurability,
    context: &str,
) -> std::io::Result<bool> {
    let mut file = match openat_nofollow(
        directory,
        name,
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
        0o600,
    ) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => return Ok(false),
        Err(error) => return Err(error),
    };
    let created_metadata = file.metadata()?;
    if !created_metadata.is_file() || created_metadata.nlink() != 1 {
        return Err(namespace_changed(
            "new immutable object did not begin as an exclusive regular file",
        ));
    }
    let created_identity = (created_metadata.dev(), created_metadata.ino());
    let write_and_sync = (|| -> std::io::Result<()> {
        file.write_all(bytes)?;
        fault::checkpoint(DurabilityEvent::Write, context)?;
        let synced = std::time::Instant::now();
        match durability {
            ObjectDurability::Immediate => {
                file.sync_all()?;
                crate::telemetry::duration("store.fsync", synced.elapsed());
            }
            ObjectDurability::Deferred => {
                // A plain fsync even on macOS, where `sync_all` would also drain
                // the device cache; `sync_objects` does that once per batch.
                // SAFETY: the descriptor is owned by `file` and stays open.
                if unsafe { libc::fsync(file.as_raw_fd()) } != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                crate::telemetry::duration("store.deferred_fsync", synced.elapsed());
            }
        }
        Ok(())
    })();
    if let Err(error) = write_and_sync {
        // Keep `file` open across the (dev, ino) check and unlink so the
        // kernel cannot recycle its inode to another file first.
        unlink_partial_exclusive_file_at(directory, name, created_identity);
        drop(file);
        return Err(error);
    }
    fault::checkpoint(DurabilityEvent::FileSync, context)?;
    drop(file);
    if durability == ObjectDurability::Immediate {
        directory.sync_all()?;
        fault::checkpoint(DurabilityEvent::DirectorySync, context)?;
    }
    #[cfg(test)]
    namespace_test_hook::checkpoint("before pinned object name verification");
    let mut verified = openat_nofollow(directory, name, libc::O_RDONLY, 0).map_err(|error| {
        namespace_changed(format!(
            "new immutable object {name:?} disappeared before publication verification: {error}"
        ))
    })?;
    let verified_metadata = verified.metadata()?;
    if !verified_metadata.is_file()
        || verified_metadata.nlink() != 1
        || (verified_metadata.dev(), verified_metadata.ino()) != created_identity
        || verified_metadata.len() != bytes.len() as u64
    {
        return Err(namespace_changed(format!(
            "new immutable object {name:?} changed identity, link count, type, or length before publication verification"
        )));
    }
    let mut compared = 0usize;
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = verified.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        let end = compared
            .checked_add(read)
            .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EFBIG))?;
        if bytes.get(compared..end) != Some(&buffer[..read]) {
            return Err(namespace_changed(format!(
                "new immutable object {name:?} changed bytes before publication verification"
            )));
        }
        compared = end;
    }
    if compared != bytes.len() {
        return Err(namespace_changed(format!(
            "new immutable object {name:?} changed length while being verified"
        )));
    }
    Ok(true)
}

/// Best-effort cleanup for a partial file this call itself created with
/// `O_CREAT | O_EXCL` whose write or fsync failed. Re-checks `(dev, ino)`
/// and link count before unlinking so a replaced or hard-linked entry is
/// never disturbed.
#[cfg(unix)]
fn unlink_partial_exclusive_file_at(directory: &File, name: &OsStr, created_identity: (u64, u64)) {
    let Ok(current) = openat_nofollow(directory, name, libc::O_RDONLY | libc::O_NONBLOCK, 0)
        .and_then(|file| file.metadata())
    else {
        return;
    };
    if !current.is_file()
        || current.nlink() != 1
        || (current.dev(), current.ino()) != created_identity
    {
        return;
    }
    let Ok(c_name) = c_name(name, "pinned entry name") else {
        return;
    };
    // SAFETY: the descriptor is owned by the caller and the name is a single
    // NUL-free path component verified to still match `created_identity`.
    unsafe {
        libc::unlinkat(directory.as_raw_fd(), c_name.as_ptr(), 0);
    }
}

/// Reads the regular file `name` without following a symlink and, when its
/// bytes do not hash to `digest`, hands them to `keep` and unlinks it after
/// checking that the name still refers to the file that was read.
#[cfg(unix)]
fn remove_damaged_file_at(
    directory: &File,
    name: &OsStr,
    digest: &[u8; 32],
    max_len: u64,
    keep: &mut dyn FnMut(&[u8]) -> std::io::Result<()>,
) -> std::io::Result<bool> {
    let file = openat_nofollow(directory, name, libc::O_RDONLY | libc::O_NONBLOCK, 0)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > max_len {
        return Err(io_invalid(format!(
            "immutable object {name:?} is not a bounded regular file; preserving it"
        )));
    }
    let mut bytes = Vec::new();
    (&file)
        .take(max_len.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 != metadata.len() {
        return Err(namespace_changed(format!(
            "immutable object {name:?} changed size while being checked"
        )));
    }
    if digest_bytes(&bytes) == *digest {
        return Ok(false);
    }
    keep(&bytes)?;
    let current =
        openat_nofollow(directory, name, libc::O_RDONLY | libc::O_NONBLOCK, 0)?.metadata()?;
    if (current.dev(), current.ino()) != (metadata.dev(), metadata.ino()) {
        return Err(namespace_changed(format!(
            "immutable object {name:?} was replaced while being checked"
        )));
    }
    let c_name = c_name(name, "pinned entry name")?;
    // SAFETY: the descriptor is owned by the caller and the name is a single
    // NUL-free path component.
    if unsafe { libc::unlinkat(directory.as_raw_fd(), c_name.as_ptr(), 0) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(true)
}

#[cfg(unix)]
fn c_name(name: &OsStr, label: &str) -> std::io::Result<CString> {
    if name.as_bytes().is_empty() || name.as_bytes().contains(&b'/') {
        return Err(io_invalid(format!(
            "{label} is not a single path component"
        )));
    }
    CString::new(name.as_bytes()).map_err(|_| io_invalid(format!("{label} contains NUL")))
}

#[cfg(unix)]
fn openat_nofollow(
    directory: &File,
    name: &OsStr,
    flags: libc::c_int,
    mode: libc::mode_t,
) -> std::io::Result<File> {
    let name = c_name(name, "pinned entry name")?;
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            libc::c_uint::from(mode),
        )
    };
    if fd < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(unsafe { File::from_raw_fd(fd) })
    }
}

#[cfg(unix)]
fn entry_exists_at(directory: &File, name: &OsStr) -> std::io::Result<bool> {
    let name = c_name(name, "pinned entry name")?;
    let mut metadata = std::mem::MaybeUninit::<libc::stat>::uninit();
    let result = unsafe {
        libc::fstatat(
            directory.as_raw_fd(),
            name.as_ptr(),
            metadata.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if result == 0 {
        Ok(true)
    } else {
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::NotFound {
            Ok(false)
        } else {
            Err(error)
        }
    }
}

#[cfg(not(unix))]
fn entry_exists_at(_directory: &File, _name: &OsStr) -> std::io::Result<bool> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "pinned entry inspection requires openat",
    ))
}

#[cfg(unix)]
fn read_bounded_regular_at(
    directory: &File,
    name: &OsStr,
    max_len: u64,
) -> std::io::Result<Vec<u8>> {
    let file = openat_nofollow(directory, name, libc::O_RDONLY, 0)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > max_len {
        return Err(io_invalid(format!(
            "pinned entry {name:?} is not a bounded regular file"
        )));
    }
    let capacity = usize::try_from(metadata.len())
        .map_err(|_| std::io::Error::from_raw_os_error(libc::EFBIG))?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(capacity)
        .map_err(|_| std::io::Error::from_raw_os_error(libc::ENOMEM))?;
    file.take(max_len.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 != metadata.len() {
        return Err(io_invalid(format!(
            "pinned entry {name:?} changed size while being read"
        )));
    }
    Ok(bytes)
}

#[cfg(not(unix))]
fn read_bounded_regular_at(
    _directory: &File,
    _name: &OsStr,
    _max_len: u64,
) -> std::io::Result<Vec<u8>> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "pinned reads require openat",
    ))
}

#[cfg(unix)]
fn set_readdir_errno_zero() {
    #[cfg(target_os = "linux")]
    unsafe {
        *libc::__errno_location() = 0;
    }
    #[cfg(target_os = "macos")]
    unsafe {
        *libc::__error() = 0;
    }
}

#[cfg(unix)]
fn for_each_directory_entry_name(
    directory: &File,
    mut visit: impl FnMut(&OsStr) -> std::io::Result<()>,
) -> std::io::Result<()> {
    let dot = CString::new(".").expect("literal has no NUL");
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            dot.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let stream = unsafe { libc::fdopendir(fd) };
    if stream.is_null() {
        let error = std::io::Error::last_os_error();
        unsafe {
            libc::close(fd);
        }
        return Err(error);
    }
    let result = loop {
        set_readdir_errno_zero();
        let entry = unsafe { libc::readdir(stream) };
        if entry.is_null() {
            let error = std::io::Error::last_os_error();
            break if error.raw_os_error() == Some(0) {
                Ok(())
            } else {
                Err(error)
            };
        }
        let raw_name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }.to_bytes();
        if raw_name != b"." && raw_name != b".." {
            // `readdir` owns this buffer until the next call. The callback is
            // synchronous, so it can inspect the exact non-UTF-8 name without
            // allocating an OsString for every directory entry.
            if let Err(error) = visit(OsStr::from_bytes(raw_name)) {
                break Err(error);
            }
        }
    };
    let close_result = unsafe { libc::closedir(stream) };
    result?;
    if close_result != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(unix))]
fn for_each_directory_entry_name(
    _directory: &File,
    _visit: impl FnMut(&OsStr) -> std::io::Result<()>,
) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "pinned directory scans require openat",
    ))
}

#[cfg(unix)]
fn open_directory_nofollow(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC);
    options.open(path)
}

#[cfg(unix)]
fn directory_identity(file: &File, path: &Path) -> std::io::Result<(u64, u64)> {
    let metadata = file.metadata()?;
    if !metadata.is_dir() || metadata.ino() == 0 {
        return Err(io_invalid(format!(
            "{} has no stable directory identity",
            path.display()
        )));
    }
    Ok((metadata.dev(), metadata.ino()))
}

#[cfg(unix)]
fn verify_pinned_directory(
    file: &File,
    path: &Path,
    expected: (u64, u64),
    label: &str,
) -> std::io::Result<()> {
    if directory_identity(file, path)? != expected {
        return Err(namespace_changed(format!(
            "the pinned {label} descriptor changed identity"
        )));
    }
    let metadata = fs::symlink_metadata(path).map_err(|error| {
        namespace_changed(format!(
            "the canonical {label} {} cannot be revalidated: {error}",
            path.display()
        ))
    })?;
    if !metadata.file_type().is_dir()
        || metadata.file_type().is_symlink()
        || (metadata.dev(), metadata.ino()) != expected
    {
        return Err(namespace_changed(format!(
            "the canonical {label} {} no longer resolves to the pinned directory",
            path.display()
        )));
    }
    Ok(())
}

fn namespace_changed(message: impl Into<String>) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::AlreadyExists, message.into())
}

#[cfg(test)]
mod evidence_entry_limit_override {
    use std::cell::Cell;

    thread_local! {
        static LIMIT: Cell<Option<usize>> = const { Cell::new(None) };
    }

    pub(super) struct Guard {
        previous: Option<usize>,
    }

    impl Guard {
        pub(super) fn set(limit: usize) -> Self {
            let previous = LIMIT.with(|cell| cell.replace(Some(limit)));
            Self { previous }
        }
    }

    impl Drop for Guard {
        fn drop(&mut self) {
            LIMIT.with(|cell| cell.set(self.previous));
        }
    }

    pub(super) fn current() -> Option<usize> {
        LIMIT.with(Cell::get)
    }
}

#[cfg(test)]
mod namespace_test_hook {
    use std::cell::RefCell;

    struct Hook {
        context: &'static str,
        action: Option<Box<dyn FnOnce()>>,
    }

    thread_local! {
        static HOOK: RefCell<Option<Hook>> = const { RefCell::new(None) };
    }

    pub(super) struct Guard;

    impl Guard {
        pub(super) fn arm(context: &'static str, action: impl FnOnce() + 'static) -> Self {
            HOOK.with(|hook| {
                *hook.borrow_mut() = Some(Hook {
                    context,
                    action: Some(Box::new(action)),
                });
            });
            Self
        }
    }

    impl Drop for Guard {
        fn drop(&mut self) {
            HOOK.with(|hook| *hook.borrow_mut() = None);
        }
    }

    pub(super) fn checkpoint(context: &'static str) {
        let action = HOOK.with(|hook| {
            let mut hook = hook.borrow_mut();
            let hook = hook.as_mut()?;
            (hook.context == context)
                .then(|| hook.action.take())
                .flatten()
        });
        if let Some(action) = action {
            action();
        }
    }
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ObjectCounts {
    pub(crate) data: usize,
    pub(crate) tree: usize,
    pub(crate) index: usize,
    pub(crate) generation: usize,
}

#[cfg(test)]
impl ObjectCounts {
    pub(crate) fn total(self) -> usize {
        self.data + self.tree + self.index + self.generation
    }

    fn add(&mut self, kind: ObjectKind) {
        match kind {
            ObjectKind::Data => self.data += 1,
            ObjectKind::Tree => self.tree += 1,
            ObjectKind::Index => self.index += 1,
            ObjectKind::Generation => self.generation += 1,
        }
    }
}

/// Counts the objects that the current thread reads or writes while the guard
/// lives.
#[cfg(test)]
macro_rules! object_counter {
    ($module:ident, $guard:ident) => {
        mod $module {
            use super::{ObjectCounts, ObjectKind};
            use std::cell::Cell;

            thread_local! {
                static COUNTS: Cell<ObjectCounts> = Cell::new(ObjectCounts::default());
            }

            pub(crate) struct Guard {
                previous: ObjectCounts,
            }

            impl Guard {
                pub(crate) fn start() -> Self {
                    let previous = COUNTS.replace(ObjectCounts::default());
                    Self { previous }
                }

                pub(crate) fn snapshot(&self) -> ObjectCounts {
                    COUNTS.get()
                }

                pub(crate) fn reset(&self) {
                    COUNTS.set(ObjectCounts::default());
                }
            }

            impl Drop for Guard {
                fn drop(&mut self) {
                    COUNTS.set(self.previous);
                }
            }

            pub(super) fn record(kind: ObjectKind) {
                let mut counts = COUNTS.get();
                counts.add(kind);
                COUNTS.set(counts);
            }
        }

        pub(crate) use $module::Guard as $guard;
    };
}

#[cfg(test)]
object_counter!(object_read_counter, ObjectReadCounterGuard);
#[cfg(test)]
object_counter!(object_write_counter, ObjectWriteCounterGuard);

/// Serialized only inside the encrypted epoch records of a remote; the store
/// itself uses the binary encoding in `wire`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub(crate) struct ObjectRef {
    id: [u8; 16],
    digest: [u8; 32],
}

wire_struct!(ObjectRef {
    id: [u8; 16],
    digest: [u8; 32],
});

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ObjectKind {
    Data,
    Tree,
    Index,
    Generation,
}

impl ObjectKind {
    fn max_plaintext_len(self) -> u64 {
        match self {
            Self::Data => CHUNK_SIZE as u64,
            Self::Index => MAX_INDEX_PAGE,
            Self::Tree | Self::Generation => MAX_METADATA_OBJECT,
        }
    }

    fn max_ciphertext_len(self) -> u64 {
        self.max_plaintext_len() + CIPHERTEXT_OVERHEAD
    }

    /// Binds a ciphertext to its kind and object id.
    fn aad(self, id: &[u8; 16]) -> Vec<u8> {
        let prefix: &[u8] = match self {
            Self::Data => DATA_AAD_PREFIX,
            Self::Tree => b"zerotrust-drive\0v3\0object\0tree\0",
            Self::Index => b"zerotrust-drive\0v3\0object\0index\0",
            Self::Generation => b"zerotrust-drive\0v3\0object\0generation\0",
        };
        [prefix, id].concat()
    }
}

/// What the only mutable file, `_root.age`, says.
#[derive(Clone, Debug, PartialEq, Eq)]
struct RootPointer {
    format_version: u32,
    generation: ObjectRef,
}

wire_struct!(RootPointer {
    format_version: u32,
    generation: ObjectRef,
});

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct OriginCheckpoint {
    /// Strictly monotonic compaction sequence (1 for first origin checkpoint, prior + 1 thereafter).
    pub(crate) sequence: u64,
    /// Exact generation reference that was canonical head immediately before this checkpoint.
    pub(crate) prior_head: ObjectRef,
    /// Generation number of `prior_head` (must equal the checkpoint's number - 1).
    pub(crate) prior_head_number: u64,
    /// Active lineage origin immediately before this checkpoint (`G_1` or prior `OriginCheckpoint`).
    pub(crate) prior_origin: ObjectRef,
    /// Generation number of `prior_origin` (`1` or prior checkpoint number).
    pub(crate) prior_origin_number: u64,
    /// Immutable generation-1 reference of the lineage, carried forward across repeated
    /// compactions so every later head stays bound to the first generation.
    pub(crate) genesis_origin: ObjectRef,
}

wire_struct!(OriginCheckpoint {
    sequence: u64,
    prior_head: ObjectRef,
    prior_head_number: u64,
    prior_origin: ObjectRef,
    prior_origin_number: u64,
    genesis_origin: ObjectRef,
});

impl OriginCheckpoint {
    pub(crate) fn validate(
        &self,
        generation_number: u64,
        self_ref: Option<ObjectRef>,
    ) -> std::io::Result<()> {
        if self.sequence == 0
            || self.prior_head_number.checked_add(1) != Some(generation_number)
            || self.prior_origin_number == 0
            || self.prior_origin_number > self.prior_head_number
            || (self.sequence == 1
                && (self.prior_origin_number != 1 || self.prior_origin != self.genesis_origin))
            || (self.sequence > 1 && self.prior_origin_number == 1)
            || (self.prior_head_number == self.prior_origin_number
                && self.prior_head != self.prior_origin)
            || self_ref.is_some_and(|r| {
                r == self.prior_head || r == self.prior_origin || r == self.genesis_origin
            })
        {
            return Err(io_invalid(
                "authenticated origin checkpoint metadata is malformed",
            ));
        }
        Ok(())
    }
}

/// The place of a generation in the history of its store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GenerationLink {
    number: u64,
    lineage_id: [u8; 16],
    /// The generation this one replaced.
    previous: Option<ObjectRef>,
    /// The oldest generation that is still reachable through `previous`.
    origin: Option<ObjectRef>,
    /// Only a checkpoint has this, and then neither `previous` nor `origin`.
    checkpoint: Option<OriginCheckpoint>,
}

wire_struct!(GenerationLink {
    number: u64,
    lineage_id: [u8; 16],
    previous: Option<ObjectRef>,
    origin: Option<ObjectRef>,
    checkpoint: Option<OriginCheckpoint>,
});

impl GenerationLink {
    fn check(&self, reference: ObjectRef) -> std::io::Result<()> {
        if self.number == 0 {
            return Err(io_invalid("authenticated generation is malformed"));
        }
        if self.previous == Some(reference) {
            return Err(io_invalid("authenticated generation references itself"));
        }
        match &self.checkpoint {
            None => {
                let first = self.number == 1;
                if self.previous.is_none() != first || self.origin.is_none() != first {
                    return Err(io_invalid(
                        "authenticated generation has inconsistent parent/origin metadata",
                    ));
                }
            }
            Some(checkpoint) => {
                if self.number == 1 || self.previous.is_some() || self.origin.is_some() {
                    return Err(io_invalid(
                        "authenticated origin-checkpoint generation has invalid parent/origin metadata",
                    ));
                }
                checkpoint.validate(self.number, Some(reference))?;
            }
        }
        Ok(())
    }

    /// The oldest reachable generation; `reference` is this generation.
    fn origin_or(&self, reference: ObjectRef) -> ObjectRef {
        self.origin.unwrap_or(reference)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Generation {
    format_version: u32,
    store_id: [u8; 16],
    link: GenerationLink,
    index: IndexRoot,
}

wire_struct!(Generation {
    format_version: u32,
    store_id: [u8; 16],
    link: GenerationLink,
    index: IndexRoot,
});

/// The published generation that the next commit replaces.
#[derive(Clone, Debug)]
pub(crate) struct CommitState {
    pub(crate) generation: ObjectRef,
    pub(crate) link: GenerationLink,
    pub(crate) root_fingerprint: RecoveryFingerprint,
    /// Which index pages the generation already has.
    pages: Arc<PageMap>,
}

impl CommitState {
    pub(crate) fn number(&self) -> u64 {
        self.link.number
    }
}

#[derive(Debug)]
pub(crate) struct CommitFailure {
    pub(crate) error: std::io::Error,
    pub(crate) recovery_required: bool,
    pub(crate) own_intent_may_be_durable: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct WriteManifest {
    format_version: u32,
    transaction_id: [u8; 16],
    store_id: [u8; 16],
    old_root: Option<RecoveryFingerprint>,
    new_root: RecoveryFingerprint,
    previous_generation: Option<ObjectRef>,
    origin_generation: Option<ObjectRef>,
    new_generation: ObjectRef,
    generation_number: u64,
    lineage_id: [u8; 16],
    root_ready_name: String,
    manifest_ready_name: String,
    /// Present only when `new_generation` is a checkpoint.
    checkpoint_origin: Option<OriginCheckpoint>,
}

wire_struct!(WriteManifest {
    format_version: u32,
    transaction_id: [u8; 16],
    store_id: [u8; 16],
    old_root: Option<RecoveryFingerprint>,
    new_root: RecoveryFingerprint,
    previous_generation: Option<ObjectRef>,
    origin_generation: Option<ObjectRef>,
    new_generation: ObjectRef,
    generation_number: u64,
    lineage_id: [u8; 16],
    root_ready_name: String,
    manifest_ready_name: String,
    checkpoint_origin: Option<OriginCheckpoint>,
});

impl WriteManifest {
    /// The link that the generation record of this commit must have.
    fn link(&self) -> GenerationLink {
        let continues = self.checkpoint_origin.is_none();
        GenerationLink {
            number: self.generation_number,
            lineage_id: self.lineage_id,
            previous: self.previous_generation.filter(|_| continues),
            origin: self.origin_generation.filter(|_| continues),
            checkpoint: self.checkpoint_origin.clone(),
        }
    }
}

fn io_invalid(message: impl Into<String>) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, message.into())
}

fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

fn from_hex<const N: usize>(value: &str) -> Option<[u8; N]> {
    if value.len() != N * 2 {
        return None;
    }
    let mut result = [0u8; N];
    // The exact-length check above guarantees an empty remainder.
    let (pairs, []) = value.as_bytes().as_chunks::<2>() else {
        return None;
    };
    for (index, &[high, low]) in pairs.iter().enumerate() {
        let nibble = |byte: u8| match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            _ => None,
        };
        result[index] = (nibble(high)? << 4) | nibble(low)?;
    }
    Some(result)
}

fn digest_bytes(bytes: &[u8]) -> [u8; 32] {
    Blake2s256::digest(bytes).into()
}

fn canonical_chunk_slice(bytes: &[u8]) -> &[u8] {
    let end = bytes
        .iter()
        .rposition(|&byte| byte != 0)
        .map_or(0, |index| index + 1);
    &bytes[..end]
}

/// Canonical digest of a chunk's logical bytes, trimming trailing zeroes
/// because sparse reads synthesize zeroes past a stored chunk tail.
pub(crate) fn canonical_chunk_digest(bytes: &[u8]) -> [u8; 32] {
    digest_bytes(canonical_chunk_slice(bytes))
}

fn object_name(id: &[u8; 16]) -> String {
    format!("{}{OBJECT_SUFFIX}", to_hex(id))
}

pub(crate) fn namespace_directory(base_path: &Path) -> PathBuf {
    base_path.join(OBJECT_DIRECTORY)
}

fn object_path(base_path: &Path, reference: &ObjectRef) -> PathBuf {
    namespace_directory(base_path)
        .join(OBJECTS_DIRECTORY)
        .join(object_name(&reference.id))
}

fn ensure_directory(path: &Path, parent: &Path) -> std::io::Result<()> {
    match fs::create_dir(path) {
        Ok(()) => {
            fault::checkpoint(DurabilityEvent::Write, "create directory")?;
            File::open(parent)?.sync_all()?;
            fault::checkpoint(DurabilityEvent::DirectorySync, "persist directory")?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_dir() || metadata.file_type().is_symlink() {
        return Err(io_invalid(format!(
            "{} is not a real backing directory",
            path.display()
        )));
    }
    Ok(())
}

pub(crate) fn ensure_layout(base_path: &Path) -> std::io::Result<()> {
    let namespace = namespace_directory(base_path);
    ensure_directory(&namespace, base_path)?;
    ensure_directory(&namespace.join(OBJECTS_DIRECTORY), &namespace)?;
    ensure_directory(&namespace.join(EVIDENCE_DIRECTORY), &namespace)
}

fn open_new_file(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    options.open(path)
}

pub(crate) fn write_new_file(path: &Path, bytes: &[u8], context: &str) -> std::io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io_invalid("target has no parent directory"))?;
    let mut file = open_new_file(path)?;
    // A full disk must not leave half a file that later runs have to judge.
    let discard = |error| {
        let _ = fs::remove_file(path);
        error
    };
    file.write_all(bytes).map_err(discard)?;
    fault::checkpoint(DurabilityEvent::Write, context)?;
    let synced = std::time::Instant::now();
    file.sync_all().map_err(discard)?;
    crate::telemetry::duration("store.fsync", synced.elapsed());
    fault::checkpoint(DurabilityEvent::FileSync, context)?;
    drop(file);
    File::open(parent)?.sync_all()?;
    fault::checkpoint(DurabilityEvent::DirectorySync, context)
}

fn read_bounded_regular(path: &Path, max_len: u64) -> std::io::Result<Vec<u8>> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > max_len {
        return Err(io_invalid(format!(
            "{} is not a bounded regular file ({} bytes; maximum {max_len})",
            path.display(),
            metadata.len()
        )));
    }
    let capacity = usize::try_from(metadata.len())
        .map_err(|_| std::io::Error::from_raw_os_error(libc::EFBIG))?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(capacity)
        .map_err(|_| std::io::Error::from_raw_os_error(libc::ENOMEM))?;
    file.take(max_len.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 != metadata.len() {
        return Err(io_invalid(format!(
            "{} changed size while being read",
            path.display()
        )));
    }
    Ok(bytes)
}

/// The objects of one open store: where they are, the key that opens them and
/// the directories they are reached through.
#[derive(Clone, Copy)]
pub(crate) struct Objects<'a> {
    pub(crate) base_path: &'a Path,
    pub(crate) key: &'a StoreKey,
    pub(crate) pin: &'a NamespacePin,
}

impl Objects<'_> {
    /// Encrypts `plaintext` into a new object under a fresh random name.
    fn write(
        self,
        kind: ObjectKind,
        plaintext: &[u8],
        durability: ObjectDurability,
    ) -> std::io::Result<ObjectRef> {
        if plaintext.len() as u64 > kind.max_plaintext_len() {
            return Err(std::io::Error::from_raw_os_error(libc::EFBIG));
        }
        loop {
            let mut id = [0u8; 16];
            crate::crypto::fill_random(&mut id);
            let ciphertext = encrypt_bytes(&self.key.data_key, plaintext, &kind.aad(&id))
                .map_err(std::io::Error::other)?;
            let reference = ObjectRef {
                id,
                digest: digest_bytes(&ciphertext),
            };
            if self.pin.write_object_file(
                self.base_path,
                &object_name(&reference.id),
                &ciphertext,
                durability,
                "publish immutable object",
            )? {
                #[cfg(test)]
                object_write_counter::record(kind);
                crate::telemetry::counter("store.objects_written", 1);
                crate::telemetry::counter("store.bytes_written", ciphertext.len() as u64);
                return Ok(reference);
            }
        }
    }

    /// Reads an object and checks its digest, encryption and size.
    fn read(self, kind: ObjectKind, reference: &ObjectRef) -> std::io::Result<Vec<u8>> {
        #[cfg(test)]
        object_read_counter::record(kind);
        let name = object_name(&reference.id);
        let ciphertext = self
            .pin
            .read_object_file(self.base_path, &name, kind.max_ciphertext_len())
            .map_err(|error| match error.kind() {
                std::io::ErrorKind::NotFound => std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("immutable object {name} is missing"),
                ),
                _ => error,
            })?;
        if digest_bytes(&ciphertext) != reference.digest {
            return Err(io_invalid(format!(
                "immutable object {} has the wrong complete ciphertext digest",
                self.pin.objects_path.join(&name).display()
            )));
        }
        decrypt_bytes_owned(&self.key.data_key, ciphertext, &kind.aad(&reference.id))
            .map_err(io_invalid)
    }

    fn read_generation(self, reference: ObjectRef) -> std::io::Result<Generation> {
        let bytes = self.read(ObjectKind::Generation, &reference)?;
        parse_generation(self.key, reference, &bytes)
    }
}

/// Opens object bytes that did not come from this store's directory.
fn decrypt_object_bytes(
    key: &StoreKey,
    kind: ObjectKind,
    reference: &ObjectRef,
    ciphertext: &[u8],
) -> std::io::Result<Vec<u8>> {
    if ciphertext.len() as u64 > kind.max_ciphertext_len() {
        return Err(io_invalid("immutable object exceeds its ciphertext bound"));
    }
    if digest_bytes(ciphertext) != reference.digest {
        return Err(io_invalid(format!(
            "immutable object {} has the wrong complete ciphertext digest",
            object_name(&reference.id)
        )));
    }
    crate::crypto::decrypt_bytes(&key.data_key, ciphertext, &kind.aad(&reference.id))
        .map_err(io_invalid)
}

fn parse_generation(
    key: &StoreKey,
    reference: ObjectRef,
    bytes: &[u8],
) -> std::io::Result<Generation> {
    let generation: Generation = wire::from_bytes(bytes)
        .map_err(|error| io_invalid(format!("parse authenticated generation: {error}")))?;
    if generation.format_version != FORMAT_VERSION {
        return Err(io_invalid("authenticated generation is malformed"));
    }
    if generation.store_id != key.store_id {
        return Err(io_invalid("generation belongs to a different store"));
    }
    generation.link.check(reference)?;
    generation.index.check()?;
    Ok(generation)
}

/// Writes the changed index pages and the generation record for the commit
/// after `previous`. Nothing is durable yet.
fn write_generation(
    objects: Objects<'_>,
    index: &FileIndex,
    contents: &BTreeMap<u64, FileContent>,
    previous: Option<&CommitState>,
) -> std::io::Result<(ObjectRef, GenerationLink, PageMap)> {
    let (root, pages) = index::write(
        objects,
        previous.map(|state| state.pages.as_ref()),
        index,
        contents,
        ObjectDurability::Deferred,
    )?;
    let link = match previous {
        Some(state) => GenerationLink {
            number: state
                .link
                .number
                .checked_add(1)
                .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EOVERFLOW))?,
            lineage_id: state.link.lineage_id,
            previous: Some(state.generation),
            origin: Some(state.link.origin_or(state.generation)),
            checkpoint: None,
        },
        None => {
            let mut lineage_id = [0u8; 16];
            crate::crypto::fill_random(&mut lineage_id);
            GenerationLink {
                number: 1,
                lineage_id,
                previous: None,
                origin: None,
                checkpoint: None,
            }
        }
    };
    let reference = write_generation_record(objects, link.clone(), root)?;
    Ok((reference, link, pages))
}

fn write_generation_record(
    objects: Objects<'_>,
    link: GenerationLink,
    index: IndexRoot,
) -> std::io::Result<ObjectRef> {
    let generation = Generation {
        format_version: FORMAT_VERSION,
        store_id: objects.key.store_id,
        link,
        index,
    };
    objects.write(
        ObjectKind::Generation,
        &wire::to_bytes(&generation),
        ObjectDurability::Deferred,
    )
}

/// Encrypts a control record. Its fingerprint identifies the exact bytes.
fn seal_record<T: Wire>(
    key: &StoreKey,
    record: &T,
    aad: &[u8],
) -> std::io::Result<(Vec<u8>, RecoveryFingerprint)> {
    let ciphertext = encrypt_bytes(&key.data_key, &wire::to_bytes(record), aad)
        .map_err(std::io::Error::other)?;
    let fingerprint = ciphertext_bytes_fingerprint(&ciphertext).map_err(std::io::Error::other)?;
    Ok((ciphertext, fingerprint))
}

/// Opens a control record, which [`seal_record`] wrote.
fn open_record<T: Wire>(
    key: &StoreKey,
    ciphertext: Vec<u8>,
    aad: &[u8],
    what: &str,
) -> std::io::Result<T> {
    let plaintext = decrypt_bytes_owned(&key.data_key, ciphertext, aad)
        .map_err(|error| io_invalid(format!("authenticate {what}: {error}")))?;
    wire::from_bytes(&plaintext)
        .map_err(|error| io_invalid(format!("parse authenticated {what}: {error}")))
}

fn prepare_root(
    key: &StoreKey,
    generation: ObjectRef,
) -> std::io::Result<(Vec<u8>, RecoveryFingerprint)> {
    let pointer = RootPointer {
        format_version: FORMAT_VERSION,
        generation,
    };
    seal_record(key, &pointer, ROOT_AAD)
}

/// The generation that the bytes of a `_root.age` file point to.
pub(crate) fn decode_root(key: &StoreKey, ciphertext: Vec<u8>) -> std::io::Result<ObjectRef> {
    if ciphertext.len() as u64 > MAX_ROOT_CIPHERTEXT {
        return Err(io_invalid("root record exceeds its size bound"));
    }
    let pointer: RootPointer = open_record(key, ciphertext, ROOT_AAD, "root")?;
    if pointer.format_version != FORMAT_VERSION {
        return Err(io_invalid("authenticated root has an unsupported format"));
    }
    Ok(pointer.generation)
}

fn root_fingerprint(base_path: &Path) -> std::io::Result<Option<RecoveryFingerprint>> {
    let path = base_path.join(ROOT_FILE);
    match fs::symlink_metadata(&path) {
        Ok(_) => {
            let bytes = read_bounded_backing_file(&path, MAX_ROOT_CIPHERTEXT)?;
            ciphertext_bytes_fingerprint(&bytes)
                .map(Some)
                .map_err(std::io::Error::other)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// Refuses to go on when `_kdf.json` is missing, damaged or belongs to another
/// store. A passphrase change keeps the store id, so it is no difference.
///
/// Only a file that was read and does not fit gives `InvalidData`. A missing or
/// unreadable one may be back in a moment, so the caller can try again.
fn check_store_identity(base_path: &Path, key: &StoreKey) -> std::io::Result<()> {
    let bytes = crate::crypto::read_key_file(base_path)
        .map_err(std::io::Error::other)?
        .ok_or_else(|| std::io::Error::other("_kdf.json is missing"))?;
    let file = crate::crypto::KeyFile::parse(&bytes)
        .map_err(|error| io_invalid(format!("_kdf.json is damaged: {error}")))?;
    if file.store_id != key.store_id {
        return Err(io_invalid("_kdf.json belongs to a different store"));
    }
    Ok(())
}

fn validate_manifest(key: &StoreKey, manifest: &WriteManifest) -> std::io::Result<()> {
    if manifest.store_id != key.store_id {
        return Err(io_invalid("write manifest belongs to a different store"));
    }
    let transaction_hex = to_hex(&manifest.transaction_id);
    let canonical_ready_names = manifest.root_ready_name
        == format!("{ROOT_READY_PREFIX}{transaction_hex}.ready")
        && manifest.manifest_ready_name
            == format!("{MANIFEST_READY_PREFIX}{transaction_hex}.ready");
    let first = manifest.generation_number == 1;
    if manifest.format_version != FORMAT_VERSION
        || manifest.generation_number == 0
        || manifest.old_root.is_none() != first
        || manifest.previous_generation.is_none() != first
        || manifest.origin_generation.is_none() != first
        || (first && manifest.checkpoint_origin.is_some())
        || !canonical_ready_names
    {
        return Err(io_invalid("authenticated write manifest is malformed"));
    }
    if let Some(checkpoint) = &manifest.checkpoint_origin {
        checkpoint.validate(manifest.generation_number, Some(manifest.new_generation))?;
        if manifest.previous_generation != Some(checkpoint.prior_head)
            || manifest.origin_generation != Some(checkpoint.prior_origin)
        {
            return Err(io_invalid(
                "authenticated checkpoint write manifest disagrees with its origin checkpoint",
            ));
        }
    }
    Ok(())
}

fn decode_manifest(key: &StoreKey, ciphertext: Vec<u8>) -> std::io::Result<WriteManifest> {
    let manifest: WriteManifest = open_record(key, ciphertext, MANIFEST_AAD, "write manifest")?;
    validate_manifest(key, &manifest)?;
    Ok(manifest)
}

/// What one mount, recovery or cleanup has completely checked already.
#[derive(Debug, Default)]
pub(crate) struct Validation {
    pub(crate) contents: ValidatedObjectCache,
    /// Generations whose history down to the origin was checked too.
    generations: HashMap<ObjectRef, GenerationLink>,
}

impl Validation {
    pub(crate) fn covers(&self, generation: &ObjectRef) -> bool {
        self.generations.contains_key(generation)
    }

    fn link(&self, objects: Objects<'_>, reference: ObjectRef) -> std::io::Result<GenerationLink> {
        match self.generations.get(&reference) {
            Some(link) => Ok(link.clone()),
            None => Ok(objects.read_generation(reference)?.link),
        }
    }

    fn remember(&mut self, reference: ObjectRef, link: GenerationLink) {
        if self.generations.len() < MAX_VALIDATED_GENERATIONS_CACHE
            && self.generations.try_reserve(1).is_ok()
        {
            self.generations.insert(reference, link);
        }
    }
}

/// Reads everything that the files of `index` consist of.
pub(crate) fn validate_files(
    objects: Objects<'_>,
    index: &FileIndex,
    validation: &mut Validation,
) -> std::io::Result<()> {
    index
        .iter()
        .try_for_each(|(inode, entry)| validate_file(objects, inode, entry, validation))
}

fn validate_file(
    objects: Objects<'_>,
    inode: u64,
    entry: &InodeEntry,
    validation: &mut Validation,
) -> std::io::Result<()> {
    content::validate(
        objects,
        &entry.content,
        entry.size,
        &mut validation.contents,
    )
    .map_err(|error| {
        io_invalid(format!(
            "encrypted file inode {inode} is not completely materialized and authenticated: {error}"
        ))
    })
}

/// Checks a generation and every older one down to its origin.
///
/// The newest one is checked completely. An older one costs only the index
/// pages in which it differs from the next newer one, and the files on them
/// that the newest one does not have in the same state.
fn validate_lineage(
    objects: Objects<'_>,
    newest: ObjectRef,
    validation: &mut Validation,
) -> std::io::Result<()> {
    let checked = walk_lineage(objects, newest, validation);
    if checked.is_err() {
        // The walk remembers generations before it has seen their origin.
        validation.generations.clear();
    }
    checked
}

fn walk_lineage(
    objects: Objects<'_>,
    newest: ObjectRef,
    validation: &mut Validation,
) -> std::io::Result<()> {
    if validation.covers(&newest) {
        return Ok(());
    }
    let generation = objects.read_generation(newest)?;
    let (head, mut pages) = index::load(objects, &generation.index)?;
    validate_files(objects, &head, validation)?;

    let origin = generation.link.origin_or(newest);
    let mut reference = newest;
    let mut link = generation.link;
    loop {
        validation.remember(reference, link.clone());
        // The last one is the declared origin: a generation without a parent
        // is its own origin, and every parent was compared with it below.
        let Some(parent_reference) = link.previous else {
            return Ok(());
        };
        let known = validation.generations.get(&parent_reference).cloned();
        let (parent, parent_index) = match known {
            Some(parent) => (parent, None),
            None => {
                let parent = objects.read_generation(parent_reference)?;
                (parent.link, Some(parent.index))
            }
        };
        if parent.number.checked_add(1) != Some(link.number)
            || parent.lineage_id != link.lineage_id
            || parent.origin_or(parent_reference) != origin
        {
            return Err(io_invalid(
                "authenticated generation lineage has an inconsistent parent",
            ));
        }
        let Some(parent_index) = parent_index else {
            return Ok(());
        };
        pages.follow(objects, &parent_index, &mut |records| {
            records
                .iter()
                .filter(|(inode, entry)| {
                    head.get(*inode)
                        .is_none_or(|new| new.content != entry.content || new.size != entry.size)
                })
                .try_for_each(|(inode, entry)| validate_file(objects, *inode, entry, validation))
        })?;
        reference = parent_reference;
        link = parent;
    }
}

/// Checks the current history and the retained manifests of finished commits before a missing
/// `_write.manifest` counts as a finished commit. A sync provider can replace
/// that file between our comparison and the move into `evidence/`; the wrong
/// bytes then have a transaction-bound name and are refused here.
fn audit_manifest_evidence(
    objects: Objects<'_>,
    validation: &mut Validation,
) -> std::io::Result<()> {
    audit_manifest_evidence_inner(objects, validation, true)
}

fn audit_manifest_evidence_inner(
    objects: Objects<'_>,
    validation: &mut Validation,
    enforce_cap: bool,
) -> std::io::Result<()> {
    // The current history first: it must be complete whatever the evidence
    // says, and nearly every manifest belongs to it, so this costs one walk
    // instead of one per manifest. Before the first commit there is no root.
    match read_bounded_regular(&objects.base_path.join(ROOT_FILE), MAX_ROOT_CIPHERTEXT) {
        Ok(root) => {
            let root = decode_root(objects.key, root)?;
            validate_lineage(objects, root, validation).map_err(|error| {
                std::io::Error::new(
                    error.kind(),
                    format!("the history of the current state is not complete: {error}"),
                )
            })?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let visit = |raw_name: &OsStr| audit_manifest_evidence_entry(objects, raw_name, validation);
    if enforce_cap {
        objects
            .pin
            .for_each_evidence_entry(objects.base_path, visit)
    } else {
        let count = objects
            .pin
            .for_each_evidence_entry_unbounded(objects.base_path, visit)?;
        objects.pin.set_evidence_entry_count(count);
        Ok(())
    }
}

enum EvidenceKind {
    /// A manifest that was published as `_write.manifest`.
    Manifest {
        durable: bool,
    },
    ManifestReady,
    Root,
}

/// Splits the name of a transaction's evidence file into the hexadecimal
/// transaction id and its kind. Other names do not start with `normal-`.
fn parse_evidence_name(raw_name: &OsStr) -> std::io::Result<Option<(&str, EvidenceKind)>> {
    let name = raw_name
        .to_str()
        .ok_or_else(|| io_invalid("evidence directory contains a non-UTF-8 entry"))?;
    let Some(rest) = name.strip_prefix("normal-") else {
        return Ok(None);
    };
    let (transaction, suffix) = rest
        .split_at_checked(32)
        .ok_or_else(|| io_invalid("evidence has a truncated transaction name"))?;
    if from_hex::<16>(transaction).is_none() {
        return Err(io_invalid(
            "manifest evidence has an invalid transaction name",
        ));
    }
    let is_retained = |value: &str| {
        value == "retained"
            || value.strip_prefix("retained-").is_some_and(|number| {
                !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit())
            })
    };
    let kind = if suffix == "-manifest.durable" {
        Some(EvidenceKind::Manifest { durable: true })
    } else if suffix.strip_prefix("-manifest.").is_some_and(is_retained) {
        Some(EvidenceKind::Manifest { durable: false })
    } else if suffix
        .strip_prefix("-manifest-ready.")
        .is_some_and(is_retained)
    {
        Some(EvidenceKind::ManifestReady)
    } else if suffix.strip_prefix("-root.").is_some_and(is_retained) {
        Some(EvidenceKind::Root)
    } else {
        None
    };
    kind.map(|kind| Some((transaction, kind))).ok_or_else(|| {
        io_invalid(format!(
            "evidence directory contains an unexpected or provider-conflicted transaction entry {name:?}"
        ))
    })
}

fn audit_manifest_evidence_entry(
    objects: Objects<'_>,
    raw_name: &OsStr,
    validation: &mut Validation,
) -> std::io::Result<()> {
    let Some((transaction, kind)) = parse_evidence_name(raw_name)? else {
        return Ok(());
    };
    let (label, published) = match kind {
        EvidenceKind::Root => return Ok(()),
        EvidenceKind::Manifest { .. } => ("manifest evidence", true),
        EvidenceKind::ManifestReady => ("manifest-ready evidence", false),
    };
    let path = objects.pin.evidence_path.join(raw_name);
    let path = path.display();

    let ciphertext = objects
        .pin
        .read_evidence_file(raw_name, MAX_MANIFEST_CIPHERTEXT)?;
    let manifest = decode_manifest(objects.key, ciphertext.clone()).map_err(|error| {
        io_invalid(format!("retained {label} {path} is not authentic: {error}"))
    })?;
    if from_hex(transaction) != Some(manifest.transaction_id) {
        return Err(io_invalid(format!(
            "retained {label} {path} is bound to a different transaction"
        )));
    }
    if published && let Some(expected) = &manifest.old_root {
        let root = objects
            .pin
            .read_evidence_file(
                OsStr::new(&format!("normal-{transaction}-root.retained")),
                MAX_ROOT_CIPHERTEXT,
            )
            .map_err(|error| {
                io_invalid(format!(
                    "completed {label} {path} has no readable displaced-root evidence: {error}"
                ))
            })?;
        validate_replaced_root(objects, &manifest, expected, root, validation).map_err(
            |error| {
                io_invalid(format!(
                    "displaced-root evidence for completed {label} {path} cannot be verified: {error}"
                ))
            },
        )?;
    }
    validate_new_generation(objects, &manifest, validation).map_err(|error| {
        io_invalid(format!(
            "retained {label} {path} does not retain its complete authenticated new-generation lineage: {error}"
        ))
    })?;
    if matches!(kind, EvidenceKind::Manifest { durable: false }) {
        let expected = objects
            .pin
            .read_evidence_file(
                OsStr::new(&format!("normal-{transaction}-manifest.durable")),
                MAX_MANIFEST_CIPHERTEXT,
            )
            .map_err(|error| {
                io_invalid(format!(
                    "retained {label} {path} has no readable durable anchor: {error}"
                ))
            })?;
        if ciphertext != expected {
            return Err(io_invalid(format!(
                "retained {label} {path} differs from its durable anchor"
            )));
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn rename_noreplace(source: &Path, target: &Path) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let source = CString::new(source.as_os_str().as_bytes())?;
    let target = CString::new(target.as_os_str().as_bytes())?;
    let result = unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            source.as_ptr(),
            libc::AT_FDCWD,
            target.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(target_os = "macos")]
fn rename_noreplace(source: &Path, target: &Path) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let source = CString::new(source.as_os_str().as_bytes())?;
    let target = CString::new(target.as_os_str().as_bytes())?;
    let result = unsafe {
        libc::renameatx_np(
            libc::AT_FDCWD,
            source.as_ptr(),
            libc::AT_FDCWD,
            target.as_ptr(),
            libc::RENAME_EXCL,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn rename_noreplace(_source: &Path, _target: &Path) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "atomic no-replace rename is unavailable",
    ))
}

#[cfg(target_os = "linux")]
fn renameat_noreplace(
    source_directory: &File,
    source_name: &OsStr,
    target_directory: &File,
    target_name: &OsStr,
) -> std::io::Result<()> {
    let source_name = c_name(source_name, "evidence source name")?;
    let target_name = c_name(target_name, "evidence target name")?;
    let result = unsafe {
        libc::renameat2(
            source_directory.as_raw_fd(),
            source_name.as_ptr(),
            target_directory.as_raw_fd(),
            target_name.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(target_os = "macos")]
fn renameat_noreplace(
    source_directory: &File,
    source_name: &OsStr,
    target_directory: &File,
    target_name: &OsStr,
) -> std::io::Result<()> {
    let source_name = c_name(source_name, "evidence source name")?;
    let target_name = c_name(target_name, "evidence target name")?;
    let result = unsafe {
        libc::renameatx_np(
            source_directory.as_raw_fd(),
            source_name.as_ptr(),
            target_directory.as_raw_fd(),
            target_name.as_ptr(),
            libc::RENAME_EXCL,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn renameat_noreplace(
    _source_directory: &File,
    _source_name: &OsStr,
    _target_directory: &File,
    _target_name: &OsStr,
) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "atomic pinned no-replace rename is unavailable",
    ))
}

#[cfg(unix)]
fn linkat_noreplace(
    source_directory: &File,
    source_name: &OsStr,
    target_directory: &File,
    target_name: &OsStr,
) -> std::io::Result<()> {
    let source_name = c_name(source_name, "evidence source name")?;
    let target_name = c_name(target_name, "evidence target name")?;
    let result = unsafe {
        libc::linkat(
            source_directory.as_raw_fd(),
            source_name.as_ptr(),
            target_directory.as_raw_fd(),
            target_name.as_ptr(),
            0,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(not(unix))]
fn linkat_noreplace(
    _source_directory: &File,
    _source_name: &OsStr,
    _target_directory: &File,
    _target_name: &OsStr,
) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "atomic pinned evidence linking is unavailable",
    ))
}

#[cfg(target_os = "linux")]
fn rename_exchange(first: &Path, second: &Path) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let first = CString::new(first.as_os_str().as_bytes())?;
    let second = CString::new(second.as_os_str().as_bytes())?;
    let result = unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            first.as_ptr(),
            libc::AT_FDCWD,
            second.as_ptr(),
            libc::RENAME_EXCHANGE,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(target_os = "macos")]
fn rename_exchange(first: &Path, second: &Path) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let first = CString::new(first.as_os_str().as_bytes())?;
    let second = CString::new(second.as_os_str().as_bytes())?;
    let result = unsafe {
        libc::renameatx_np(
            libc::AT_FDCWD,
            first.as_ptr(),
            libc::AT_FDCWD,
            second.as_ptr(),
            libc::RENAME_SWAP,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn rename_exchange(_first: &Path, _second: &Path) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "atomic exchange rename is unavailable",
    ))
}

pub(crate) fn publish_noreplace(source: &Path, target: &Path) -> std::io::Result<bool> {
    match rename_noreplace(source, target) {
        Ok(()) => {
            fault::checkpoint(DurabilityEvent::Rename, "publish authenticated manifest")?;
            Ok(false)
        }
        Err(rename_error) if rename_error.kind() == std::io::ErrorKind::AlreadyExists => {
            Err(rename_error)
        }
        Err(rename_error) => match fs::hard_link(source, target) {
            Ok(()) => {
                fault::checkpoint(DurabilityEvent::Rename, "publish authenticated manifest")?;
                Ok(true)
            }
            Err(link_error) => Err(std::io::Error::other(format!(
                "cannot publish {} without replacement (no-replace rename: {rename_error}; hard link: {link_error})",
                target.display()
            ))),
        },
    }
}

fn fingerprint_file(path: &Path, max_len: u64) -> std::io::Result<RecoveryFingerprint> {
    let bytes = read_bounded_regular(path, max_len)?;
    ciphertext_bytes_fingerprint(&bytes).map_err(std::io::Error::other)
}

/// Publish the staged root without ever overwriting unexamined bytes. Updates
/// exchange the staged and canonical names atomically, leaving the displaced
/// old root at the staging name. An initial generation uses no-replace
/// publication. Thus every namespace state contains either the complete old
/// root, the complete new root, or both.
fn publish_root(
    base_path: &Path,
    root_ready: &Path,
    manifest: &WriteManifest,
) -> std::io::Result<bool> {
    let root_path = base_path.join(ROOT_FILE);
    if root_fingerprint(base_path)? != manifest.old_root
        || fingerprint_file(root_ready, MAX_ROOT_CIPHERTEXT)? != manifest.new_root
    {
        return Err(io_invalid(
            "canonical or staged root changed immediately before atomic publication",
        ));
    }
    let retained_ready = if manifest.old_root.is_some() {
        rename_exchange(root_ready, &root_path)?;
        fault::checkpoint(
            DurabilityEvent::Rename,
            "atomically exchange authenticated root",
        )?;
        true
    } else {
        publish_noreplace(root_ready, &root_path)?
    };
    File::open(base_path)?.sync_all()?;
    fault::checkpoint(
        DurabilityEvent::DirectorySync,
        "persist authenticated root publication",
    )?;

    // Inspect the displaced name first. If it is the exact old root, we can
    // safely restore it even when the new canonical name became unreadable due
    // to a same-path provider race.
    let displaced = if retained_ready {
        fingerprint_file(root_ready, MAX_ROOT_CIPHERTEXT).map(Some)
    } else {
        Ok(None)
    };
    let canonical = root_fingerprint(base_path);
    let expected_displaced = manifest.old_root.as_ref().unwrap_or(&manifest.new_root);
    if canonical
        .as_ref()
        .is_ok_and(|value| value.as_ref() == Some(&manifest.new_root))
        && displaced
            .as_ref()
            .is_ok_and(|value| !retained_ready || value.as_ref() == Some(expected_displaced))
    {
        return Ok(retained_ready);
    }

    // If the atomic exchange displaced the exact authenticated old root, put
    // it back before failing. Whatever raced into the canonical name is moved
    // to the staging name and remains evidence. A crash around either exchange
    // is still recoverable from the durable manifest.
    if manifest.old_root.is_some()
        && displaced
            .as_ref()
            .is_ok_and(|value| value.as_ref() == manifest.old_root.as_ref())
        && backing_entry_exists(root_ready)?
        && backing_entry_exists(&root_path)?
    {
        rename_exchange(root_ready, &root_path)?;
        fault::checkpoint(
            DurabilityEvent::Rename,
            "roll back conflicted authenticated root exchange",
        )?;
        File::open(base_path)?.sync_all()?;
        fault::checkpoint(
            DurabilityEvent::DirectorySync,
            "persist conflicted root rollback",
        )?;
    }
    Err(io_invalid(
        "root publication encountered changed canonical or staging bytes; preserving all generations and transaction evidence",
    ))
}

fn evidence_name(stem: &str, suffix: &str) -> std::io::Result<String> {
    if stem.is_empty()
        || stem.len() > 160
        || !stem
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err(io_invalid("invalid evidence name"));
    }
    if suffix.is_empty()
        || suffix.len() > 32
        || !suffix
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        return Err(io_invalid("invalid evidence suffix"));
    }
    Ok(format!("{stem}.{suffix}"))
}

fn retained_fingerprint(
    base_path: &Path,
    evidence_stem: &str,
    max_len: u64,
    namespace_pin: &NamespacePin,
) -> std::io::Result<Option<RecoveryFingerprint>> {
    namespace_pin.verify(base_path)?;
    let retained = OsString::from(evidence_name(evidence_stem, "retained")?);
    let fingerprint = match namespace_pin.read_evidence_file(&retained, max_len) {
        Ok(bytes) => ciphertext_bytes_fingerprint(&bytes)
            .map(Some)
            .map_err(std::io::Error::other),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }?;
    namespace_pin.verify(base_path)?;
    Ok(fingerprint)
}

fn verify_retained_at(
    namespace_pin: &NamespacePin,
    name: &OsStr,
    expected: &[u8],
) -> std::io::Result<()> {
    let actual = namespace_pin.read_evidence_file(name, expected.len() as u64)?;
    if actual != expected {
        return Err(io_invalid(format!(
            "retained pinned transaction evidence {name:?} differs from its authenticated expected bytes"
        )));
    }
    Ok(())
}

fn source_parent_and_name(path: &Path) -> std::io::Result<(File, OsString)> {
    let parent = path
        .parent()
        .ok_or_else(|| io_invalid("transaction evidence has no parent directory"))?;
    let name = path
        .file_name()
        .ok_or_else(|| io_invalid("transaction evidence has no file name"))?
        .to_os_string();
    Ok((open_directory_nofollow(parent)?, name))
}

pub(crate) fn retain_known_file(
    base_path: &Path,
    path: &Path,
    expected: &[u8],
    evidence_stem: &str,
    context: &str,
    namespace_pin: &NamespacePin,
) -> std::io::Result<()> {
    namespace_pin.verify(base_path)?;
    let retained = OsString::from(evidence_name(evidence_stem, "retained")?);
    let (source_parent, source_name) = source_parent_and_name(path)?;
    match read_bounded_regular_at(&source_parent, &source_name, expected.len() as u64) {
        Ok(actual) if actual == expected => {}
        Ok(_) => {
            return Err(io_invalid(format!(
                "refusing to retain changed transaction evidence as if it were known {}",
                path.display()
            )));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return match namespace_pin.evidence_entry_exists(&retained)? {
                true => {
                    verify_retained_at(namespace_pin, &retained, expected)?;
                    namespace_pin.evidence.sync_all()?;
                    fault::checkpoint(DurabilityEvent::DirectorySync, context)?;
                    source_parent.sync_all()?;
                    fault::checkpoint(DurabilityEvent::DirectorySync, context)?;
                    namespace_pin.verify(base_path)
                }
                false => Err(namespace_changed(format!(
                    "known transaction evidence {} disappeared before it reached the pinned evidence directory",
                    path.display()
                ))),
            };
        }
        Err(error) => return Err(error),
    }
    let target = if !namespace_pin.evidence_entry_exists(&retained)? {
        retained
    } else {
        verify_retained_at(namespace_pin, &retained, expected)?;
        let mut duplicate = None;
        for number in 1..=1024u16 {
            let candidate =
                OsString::from(evidence_name(evidence_stem, &format!("retained-{number}"))?);
            if namespace_pin.evidence_entry_exists(&candidate)? {
                verify_retained_at(namespace_pin, &candidate, expected)?;
            } else {
                duplicate = Some(candidate);
                break;
            }
        }
        duplicate.ok_or_else(|| io_invalid("too many replayed evidence names"))?
    };
    #[cfg(test)]
    namespace_test_hook::checkpoint("before pinned evidence rename");
    renameat_noreplace(
        &source_parent,
        &source_name,
        &namespace_pin.evidence,
        &target,
    )?;
    fault::checkpoint(DurabilityEvent::Rename, context)?;
    fault::checkpoint(DurabilityEvent::Cleanup, context)?;
    namespace_pin.evidence.sync_all()?;
    fault::checkpoint(DurabilityEvent::DirectorySync, context)?;
    source_parent.sync_all()?;
    fault::checkpoint(DurabilityEvent::DirectorySync, context)?;
    #[cfg(test)]
    namespace_test_hook::checkpoint("before pinned evidence target verification");
    verify_retained_at(namespace_pin, &target, expected)?;
    namespace_pin.verify(base_path)
}

fn retain_manifest_last(
    base_path: &Path,
    path: &Path,
    expected: &[u8],
    evidence_stem: &str,
    namespace_pin: &NamespacePin,
) -> std::io::Result<()> {
    namespace_pin.verify(base_path)?;
    let durable = OsString::from(evidence_name(evidence_stem, "durable")?);
    let (source_parent, source_name) = source_parent_and_name(path)?;
    let source_bytes =
        read_bounded_regular_at(&source_parent, &source_name, expected.len() as u64)?;
    if source_bytes != expected {
        return Err(io_invalid(format!(
            "refusing to retain changed manifest {} as authenticated durable evidence",
            path.display()
        )));
    }
    if namespace_pin.evidence_entry_exists(&durable)? {
        verify_retained_at(namespace_pin, &durable, expected)?;
    } else {
        #[cfg(test)]
        namespace_test_hook::checkpoint("before pinned manifest evidence link");
        match linkat_noreplace(
            &source_parent,
            &source_name,
            &namespace_pin.evidence,
            &durable,
        ) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                verify_retained_at(namespace_pin, &durable, expected)?;
            }
            Err(error) => return Err(error),
        }
        fault::checkpoint(
            DurabilityEvent::Write,
            "create durable pinned manifest evidence link",
        )?;
    }
    verify_retained_at(namespace_pin, &durable, expected)?;
    let durable_file = openat_nofollow(&namespace_pin.evidence, &durable, libc::O_RDONLY, 0)?;
    durable_file.sync_all()?;
    fault::checkpoint(
        DurabilityEvent::FileSync,
        "persist durable pinned manifest evidence",
    )?;
    namespace_pin.evidence.sync_all()?;
    fault::checkpoint(
        DurabilityEvent::DirectorySync,
        "persist durable pinned manifest evidence name",
    )?;
    retain_known_file(
        base_path,
        path,
        expected,
        evidence_stem,
        "retain committed write manifest last",
        namespace_pin,
    )
}

fn read_manifest(
    base_path: &Path,
    key: &StoreKey,
) -> std::io::Result<Option<(WriteManifest, Vec<u8>)>> {
    let path = base_path.join(WRITE_MANIFEST);
    let ciphertext = match read_bounded_regular(&path, MAX_MANIFEST_CIPHERTEXT) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let manifest = decode_manifest(key, ciphertext.clone())?;
    Ok(Some((manifest, ciphertext)))
}

pub(crate) fn authenticate_recovery_intent_before_probe(
    objects: Objects<'_>,
    validation: &mut Validation,
) -> std::io::Result<()> {
    let Objects {
        base_path,
        key,
        pin,
    } = objects;
    pin.verify(base_path)?;
    audit_manifest_evidence(objects, validation)?;
    let Some((manifest, _)) = read_manifest(base_path, key)? else {
        return Err(io_invalid(
            "recovery intent disappeared before atomic-exchange preflight",
        ));
    };
    check_store_identity(base_path, key)?;
    let current = root_fingerprint(base_path)?;
    if current != manifest.old_root && current.as_ref() != Some(&manifest.new_root) {
        return Err(io_invalid(
            "canonical root is neither the authenticated old nor new generation",
        ));
    }
    pin.verify(base_path)
}

/// Checks the root that a commit replaced: its exact bytes, and that the
/// manifest continues the history it points to.
fn validate_replaced_root(
    objects: Objects<'_>,
    manifest: &WriteManifest,
    expected: &RecoveryFingerprint,
    root: Vec<u8>,
    validation: &mut Validation,
) -> std::io::Result<()> {
    if ciphertext_bytes_fingerprint(&root).map_err(std::io::Error::other)? != *expected {
        return Err(io_invalid("it differs from the authenticated old root"));
    }
    let reference = decode_root(objects.key, root)?;
    let link = validation.link(objects, reference)?;
    if manifest.previous_generation != Some(reference)
        || link.number.checked_add(1) != Some(manifest.generation_number)
        || link.lineage_id != manifest.lineage_id
        || manifest.origin_generation != Some(link.origin_or(reference))
    {
        return Err(io_invalid(
            "displaced root does not match the manifest's authenticated parent lineage",
        ));
    }
    validate_lineage(objects, reference, validation)
}

fn validate_new_generation(
    objects: Objects<'_>,
    manifest: &WriteManifest,
    validation: &mut Validation,
) -> std::io::Result<()> {
    if validation.link(objects, manifest.new_generation)? != manifest.link() {
        return Err(io_invalid(
            "new generation does not match its authenticated write manifest",
        ));
    }
    validate_lineage(objects, manifest.new_generation, validation)
}

/// Checks both sides of an unfinished commit before recovery finishes it.
fn validate_pending_manifest(
    objects: Objects<'_>,
    manifest: &WriteManifest,
    current: Option<&RecoveryFingerprint>,
    root_ready: &Path,
    root_evidence_stem: &str,
    validation: &mut Validation,
) -> std::io::Result<()> {
    let old_root = manifest.old_root.as_ref();
    if current != old_root && current != Some(&manifest.new_root) {
        return Err(io_invalid(
            "canonical root is neither the authenticated old nor new generation; preserving conflict evidence",
        ));
    }
    if let Some(expected) = old_root {
        let root = if current == old_root {
            read_bounded_backing_file(&objects.base_path.join(ROOT_FILE), MAX_ROOT_CIPHERTEXT)?
        } else if backing_entry_exists(root_ready)? {
            read_bounded_regular(root_ready, MAX_ROOT_CIPHERTEXT)?
        } else {
            let retained = OsString::from(evidence_name(root_evidence_stem, "retained")?);
            objects
                .pin
                .read_evidence_file(&retained, MAX_ROOT_CIPHERTEXT)
                .map_err(|error| {
                    io_invalid(format!(
                        "pending write intent has no readable displaced-root evidence: {error}"
                    ))
                })?
        };
        validate_replaced_root(objects, manifest, expected, root, validation).map_err(|error| {
            io_invalid(format!(
                "pending write intent does not retain its complete authenticated old-generation lineage: {error}"
            ))
        })?;
    }
    validate_new_generation(objects, manifest, validation).map_err(|error| {
        io_invalid(format!(
            "pending write intent does not retain its complete authenticated new-generation lineage: {error}"
        ))
    })?;
    objects.pin.verify(objects.base_path)
}

/// Loads the published generation. This checks its record and its index, not
/// the files that the index lists.
pub(crate) fn load(objects: Objects<'_>) -> std::io::Result<(FileIndex, CommitState)> {
    objects.pin.verify(objects.base_path)?;
    let root = read_bounded_backing_file(&objects.base_path.join(ROOT_FILE), MAX_ROOT_CIPHERTEXT)?;
    let loaded = load_root(objects, root)?;
    objects.pin.verify(objects.base_path)?;
    Ok(loaded)
}

/// Loads the generation that the bytes of a `_root.age` file point to.
fn load_root(objects: Objects<'_>, root: Vec<u8>) -> std::io::Result<(FileIndex, CommitState)> {
    let root_fingerprint = ciphertext_bytes_fingerprint(&root).map_err(std::io::Error::other)?;
    let reference = decode_root(objects.key, root)?;
    let generation = objects.read_generation(reference)?;
    let (index, pages) = index::load(objects, &generation.index)?;
    Ok((
        index,
        CommitState {
            generation: reference,
            link: generation.link,
            root_fingerprint,
            pages: Arc::new(pages),
        },
    ))
}

pub(crate) fn active_origin_checkpoint(
    objects: Objects<'_>,
    current: &CommitState,
) -> std::io::Result<Option<OriginCheckpoint>> {
    match current.link.origin {
        None => Ok(current.link.checkpoint.clone()),
        Some(origin) => Ok(objects.read_generation(origin)?.link.checkpoint),
    }
}

/// Publishes `index` as the generation after `previous`. `contents` replaces
/// the content of those inodes, whose objects the caller has written already;
/// everything the new generation needs is synced before it is published.
pub(crate) fn commit(
    objects: Objects<'_>,
    index: &FileIndex,
    contents: &BTreeMap<u64, FileContent>,
    previous: Option<&CommitState>,
) -> Result<CommitState, CommitFailure> {
    let Objects { base_path, pin, .. } = objects;
    let started = std::time::Instant::now();
    let mut intent = IntentState::default();
    let result = (|| -> std::io::Result<CommitState> {
        pin.verify_at(base_path, "before commit")?;
        if backing_entry_exists(&base_path.join(WRITE_MANIFEST))? {
            intent.recovery_required = true;
            return Err(io_invalid(
                "an authenticated write manifest is already pending recovery",
            ));
        }
        if root_fingerprint(base_path)?.as_ref() != previous.map(|state| &state.root_fingerprint) {
            intent.recovery_required = true;
            return Err(io_invalid(
                "root changed before copy-on-write generation preparation",
            ));
        }
        let (generation, link, pages) = write_generation(objects, index, contents, previous)?;
        pin.sync_pending_objects(base_path, "sync deferred objects before commit")?;
        #[cfg(all(test, debug_assertions))]
        assert_generation_reads_back(objects, generation, index, contents, &pages);
        publish_prepared_generation(
            objects,
            previous,
            PreparedGeneration {
                reference: generation,
                link,
                pages: Arc::new(pages),
            },
            true,
            &mut intent,
        )
    })();
    record_commit(
        "store.commit",
        "store.commit_failed",
        started,
        result.is_ok(),
    );
    result.map_err(|error| intent.failure(error))
}

/// A partial index write must leave exactly the index that a complete one
/// would. Left out of optimized test builds, which measure speed.
#[cfg(all(test, debug_assertions))]
fn assert_generation_reads_back(
    objects: Objects<'_>,
    generation: ObjectRef,
    index: &FileIndex,
    contents: &BTreeMap<u64, FileContent>,
    pages: &PageMap,
) {
    let _uncounted = ObjectReadCounterGuard::start();
    let mut expected = index.clone();
    expected.committed(contents.clone());
    let record = objects.read_generation(generation).unwrap();
    let (loaded, loaded_pages) = index::load(objects, &record.index).unwrap();
    assert_eq!(loaded, expected);
    assert_eq!(&loaded_pages, pages);
}

/// How far a failed publication may have come.
#[derive(Clone, Copy, Debug, Default)]
struct IntentState {
    recovery_required: bool,
    own_intent_may_be_durable: bool,
}

impl IntentState {
    fn failure(self, error: std::io::Error) -> CommitFailure {
        CommitFailure {
            error,
            recovery_required: self.recovery_required,
            own_intent_may_be_durable: self.own_intent_may_be_durable,
        }
    }
}

/// A generation whose objects are all durable.
struct PreparedGeneration {
    reference: ObjectRef,
    link: GenerationLink,
    pages: Arc<PageMap>,
}

/// Three-state classifier for reading back `_write.manifest` after
/// `publish_noreplace` returns an error:
/// - `Ok(actual)` => `actual == expected_ciphertext` (durable iff it is ours)
/// - `Err(NotFound | InvalidData)` => `false` (absent or not a valid bounded regular manifest)
/// - any other `Err(_)` (e.g. `EIO`, `EACCES`, `EINTR`, `ENOMEM`) => `true`
///   (conservative unknown: keep the mount latched and let recovery decide)
fn manifest_readback_indicates_own_intent(
    readback: &std::io::Result<Vec<u8>>,
    expected_ciphertext: &[u8],
) -> bool {
    match readback {
        Ok(actual) => actual.as_slice() == expected_ciphertext,
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::InvalidData
            ) =>
        {
            false
        }
        Err(_) => true,
    }
}

/// Publishes an already materialized generation through the crash-safe
/// manifest, root exchange and evidence protocol shared by local commits and
/// remote fast-forwards. The caller has verified that no manifest is pending
/// and that the canonical root still equals `previous`.
fn publish_prepared_generation(
    objects: Objects<'_>,
    previous: Option<&CommitState>,
    prepared: PreparedGeneration,
    allow_auto_fold: bool,
    intent: &mut IntentState,
) -> std::io::Result<CommitState> {
    let Objects {
        base_path,
        key,
        pin,
    } = objects;
    let check_identity = |stage: &str| {
        check_store_identity(base_path, key).map_err(|error| {
            std::io::Error::new(error.kind(), format!("cannot publish {stage}: {error}"))
        })
    };
    let old_root = previous.map(|state| state.root_fingerprint.clone());
    pin.verify_at(base_path, "after generation preparation")?;
    let (root_ciphertext, new_root) = prepare_root(key, prepared.reference)?;

    let mut transaction_id = [0u8; 16];
    crate::crypto::fill_random(&mut transaction_id);
    let transaction_hex = to_hex(&transaction_id);
    let root_ready_name = format!("{ROOT_READY_PREFIX}{transaction_hex}.ready");
    let manifest_ready_name = format!("{MANIFEST_READY_PREFIX}{transaction_hex}.ready");
    let root_ready = base_path.join(&root_ready_name);
    let manifest_ready = base_path.join(&manifest_ready_name);
    let manifest_path = base_path.join(WRITE_MANIFEST);
    let evidence_prefix = format!("normal-{transaction_hex}");
    write_new_file(&root_ready, &root_ciphertext, "stage authenticated root")?;

    let manifest = WriteManifest {
        format_version: FORMAT_VERSION,
        transaction_id,
        store_id: key.store_id,
        old_root,
        new_root,
        previous_generation: previous.map(|state| state.generation),
        origin_generation: previous.map(|state| state.link.origin_or(state.generation)),
        new_generation: prepared.reference,
        generation_number: prepared.link.number,
        lineage_id: prepared.link.lineage_id,
        root_ready_name,
        manifest_ready_name,
        checkpoint_origin: prepared.link.checkpoint.clone(),
    };
    validate_manifest(key, &manifest)?;
    if manifest.link() != prepared.link {
        return Err(io_invalid(
            "prepared generation does not continue the published one",
        ));
    }
    let (manifest_ciphertext, _) = seal_record(key, &manifest, MANIFEST_AAD)?;
    if manifest_ciphertext.len() as u64 > MAX_MANIFEST_CIPHERTEXT {
        return Err(std::io::Error::from_raw_os_error(libc::EFBIG));
    }
    write_new_file(
        &manifest_ready,
        &manifest_ciphertext,
        "stage authenticated write manifest",
    )?;
    if root_fingerprint(base_path)? != manifest.old_root {
        intent.recovery_required = true;
        return Err(io_invalid(
            "root changed during generation preparation; refusing to publish write intent",
        ));
    }
    if let Err(error) = ensure_no_head_siblings(base_path) {
        if error.kind() == std::io::ErrorKind::AlreadyExists {
            intent.recovery_required = true;
        }
        return Err(error);
    }
    if let Err(error) = check_identity("the write intent") {
        if error.kind() == std::io::ErrorKind::InvalidData {
            intent.recovery_required = true;
        }
        return Err(error);
    }
    pin.verify_at(base_path, "before write intent publication")?;
    // From this point onward, even an error returned immediately after a
    // completed namespace operation may have published authenticated intent.
    // The caller must latch read-only and recover before retrying.
    intent.recovery_required = true;
    let retained_ready = match publish_noreplace(&manifest_ready, &manifest_path) {
        Ok(retained) => {
            intent.own_intent_may_be_durable = true;
            retained
        }
        Err(error) => {
            #[cfg(test)]
            namespace_test_hook::checkpoint("before manifest publish failure readback");
            let readback = read_bounded_regular(&manifest_path, MAX_MANIFEST_CIPHERTEXT);
            intent.own_intent_may_be_durable =
                manifest_readback_indicates_own_intent(&readback, &manifest_ciphertext);
            return Err(error);
        }
    };
    File::open(base_path)?.sync_all()?;
    fault::checkpoint(
        DurabilityEvent::DirectorySync,
        "persist authenticated write manifest",
    )?;
    if retained_ready {
        retain_known_file(
            base_path,
            &manifest_ready,
            &manifest_ciphertext,
            &format!("{evidence_prefix}-manifest-ready"),
            "retain published manifest staging evidence",
            pin,
        )?;
    }
    pin.verify_at(base_path, "after write intent publication")?;

    if root_fingerprint(base_path)? != manifest.old_root {
        return Err(io_invalid(
            "root changed after manifest publication; preserving all transaction evidence",
        ));
    }
    ensure_no_head_siblings(base_path)?;
    check_identity("the root")?;
    pin.verify_at(base_path, "before root publication")?;
    let retained_root_ready = publish_root(base_path, &root_ready, &manifest)?;
    pin.verify_at(base_path, "after root publication")?;
    ensure_no_head_siblings(base_path)?;
    check_identity("the displaced root")?;
    if retained_root_ready {
        let expected = manifest.old_root.as_ref().unwrap_or(&manifest.new_root);
        let displaced = read_bounded_regular(&root_ready, MAX_ROOT_CIPHERTEXT)?;
        if ciphertext_bytes_fingerprint(&displaced).map_err(std::io::Error::other)? != *expected {
            return Err(io_invalid(
                "displaced root changed before evidence retention; preserving the write manifest",
            ));
        }
        retain_known_file(
            base_path,
            &root_ready,
            &displaced,
            &format!("{evidence_prefix}-root"),
            "retain displaced authenticated root evidence",
            pin,
        )?;
    }
    if root_fingerprint(base_path)?.as_ref() != Some(&manifest.new_root) {
        return Err(io_invalid(
            "canonical root changed before manifest-last completion; preserving transaction evidence",
        ));
    }
    ensure_no_head_siblings(base_path)?;
    check_identity("the manifest evidence")?;
    pin.verify_at(base_path, "before manifest completion")?;
    retain_manifest_last(
        base_path,
        &manifest_path,
        &manifest_ciphertext,
        &format!("{evidence_prefix}-manifest"),
        pin,
    )?;
    pin.verify_at(base_path, "after manifest completion")?;
    pin.record_evidence_entries_added(
        2 + usize::from(retained_root_ready) + usize::from(retained_ready),
    );
    let state = CommitState {
        generation: prepared.reference,
        link: prepared.link,
        root_fingerprint: manifest.new_root,
        pages: prepared.pages,
    };
    if allow_auto_fold {
        fold_evidence_when_due(objects, &state)?;
    }
    Ok(state)
}

fn fold_evidence_when_due(objects: Objects<'_>, state: &CommitState) -> std::io::Result<()> {
    let threshold = ledger::evidence_fold_threshold();
    let known = objects.pin.evidence_entry_count();
    let due = if known != EVIDENCE_COUNT_UNKNOWN {
        known >= threshold
    } else if threshold <= 64 || state.number().is_multiple_of(256) {
        objects.pin.count_evidence_entries_now()? >= threshold
    } else {
        false
    };
    if due {
        ledger::fold_completed_evidence(
            objects,
            state,
            ledger::FoldMode::AutoBatch(ledger::AUTO_FOLD_BATCH_TRANSACTIONS),
        )?;
    }
    Ok(())
}

fn record_commit(
    duration: &'static str,
    failed: &'static str,
    started: std::time::Instant,
    ok: bool,
) {
    crate::telemetry::duration(duration, started.elapsed());
    if !ok {
        crate::telemetry::counter(failed, 1);
    }
}

/// How `fast_forward` proves a child's changed files are complete.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ChildFiles {
    /// Authenticate every file of the child that differs from its parent.
    Validate,
    /// The caller installed every object of the child against its digest and
    /// already authenticated the final generation of the chain it publishes
    /// step by step, against the generation that chain started from. Skips
    /// re-reading files that intermediate generations change again.
    ValidatedChain,
}

/// Whether `child` directly continues the published generation.
fn continues(
    objects: Objects<'_>,
    current: &CommitState,
    child: &GenerationLink,
) -> std::io::Result<bool> {
    let origin = current.link.origin_or(current.generation);
    if current.link.number.checked_add(1) != Some(child.number)
        || child.lineage_id != current.link.lineage_id
    {
        return Ok(false);
    }
    let Some(checkpoint) = &child.checkpoint else {
        return Ok(child.previous == Some(current.generation) && child.origin == Some(origin));
    };
    Ok(*checkpoint == next_checkpoint(objects, current)?)
}

/// The checkpoint that would replace everything up to `current`.
fn next_checkpoint(
    objects: Objects<'_>,
    current: &CommitState,
) -> std::io::Result<OriginCheckpoint> {
    let origin = current.link.origin_or(current.generation);
    let origin_link = if origin == current.generation {
        current.link.clone()
    } else {
        objects.read_generation(origin)?.link
    };
    let (sequence, genesis_origin) = match &origin_link.checkpoint {
        None => (1, origin),
        Some(earlier) => (
            earlier
                .sequence
                .checked_add(1)
                .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EOVERFLOW))?,
            earlier.genesis_origin,
        ),
    };
    Ok(OriginCheckpoint {
        sequence,
        prior_head: current.generation,
        prior_head_number: current.link.number,
        prior_origin: origin,
        prior_origin_number: origin_link.number,
        genesis_origin,
    })
}

/// Advances the canonical root by exactly one already-materialized child
/// generation, as a remote pull does. The child must extend `previous` on the
/// same authenticated lineage. Files whose content and size are unchanged
/// share `previous`'s objects; every other file must be completely present and
/// authenticated before the shared manifest protocol publishes it.
pub(crate) fn fast_forward(
    objects: Objects<'_>,
    previous: &CommitState,
    generation: ObjectRef,
    child_files: ChildFiles,
) -> Result<CommitState, CommitFailure> {
    let Objects { base_path, pin, .. } = objects;
    let started = std::time::Instant::now();
    let mut intent = IntentState::default();
    let result = (|| -> std::io::Result<CommitState> {
        pin.verify_at(base_path, "before fast-forward")?;
        if backing_entry_exists(&base_path.join(WRITE_MANIFEST))? {
            intent.recovery_required = true;
            return Err(io_invalid(
                "an authenticated write manifest is already pending recovery",
            ));
        }
        if root_fingerprint(base_path)?.as_ref() != Some(&previous.root_fingerprint) {
            intent.recovery_required = true;
            return Err(io_invalid("root changed before fast-forward"));
        }
        let child = objects.read_generation(generation)?;
        if !continues(objects, previous, &child.link)? {
            return Err(io_invalid(
                "fast-forward target is not the authenticated child of the current generation",
            ));
        }
        if child_files == ChildFiles::Validate {
            replica::validate_generation_delta(objects, Some(previous.generation), generation)?;
        }
        let mut pages = PageMap::clone(&previous.pages);
        pages.follow(objects, &child.index, &mut |_| Ok(()))?;
        pin.sync_pending_objects(base_path, "sync deferred objects before fast-forward")?;
        publish_prepared_generation(
            objects,
            Some(previous),
            PreparedGeneration {
                reference: generation,
                link: child.link,
                pages: Arc::new(pages),
            },
            true,
            &mut intent,
        )
    })();
    record_commit(
        "store.fast_forward",
        "store.fast_forward_failed",
        started,
        result.is_ok(),
    );
    result.map_err(|error| intent.failure(error))
}

/// Finishes interrupted work. Returns whether there was any.
pub(crate) fn recover(objects: Objects<'_>, validation: &mut Validation) -> std::io::Result<bool> {
    recover_with_evidence_limit(objects, validation, true)
}

fn recover_with_evidence_limit(
    objects: Objects<'_>,
    validation: &mut Validation,
    enforce_evidence_cap: bool,
) -> std::io::Result<bool> {
    let Objects {
        base_path,
        key,
        pin,
    } = objects;
    let ledger_recovered = ledger::ledger_exists(pin)? && {
        let recovered = ledger::recover_ledger(objects)?;
        ledger::audit_ledger(objects)?;
        recovered
    };
    audit_manifest_evidence_inner(objects, validation, enforce_evidence_cap)?;
    let Some((manifest, manifest_ciphertext)) = read_manifest(base_path, key)? else {
        return Ok(ledger_recovered);
    };
    pin.verify_at(base_path, "before recovery")?;
    ensure_no_head_siblings(base_path)?;
    fault::checkpoint(DurabilityEvent::Recovery, "authenticate write intent")?;
    check_store_identity(base_path, key)?;
    let evidence_prefix = format!("normal-{}", to_hex(&manifest.transaction_id));
    let root_ready = base_path.join(&manifest.root_ready_name);
    let manifest_ready = base_path.join(&manifest.manifest_ready_name);
    let root_evidence_stem = format!("{evidence_prefix}-root");
    // What the root exchange leaves at the staging name.
    let displaced_root = manifest.old_root.as_ref().unwrap_or(&manifest.new_root);
    let current = root_fingerprint(base_path)?;
    validate_pending_manifest(
        objects,
        &manifest,
        current.as_ref(),
        &root_ready,
        &root_evidence_stem,
        validation,
    )?;
    fault::checkpoint(
        DurabilityEvent::Recovery,
        "validate pending manifest lineages",
    )?;
    let retained_root_ready = if current == manifest.old_root {
        let ready = read_bounded_regular(&root_ready, MAX_ROOT_CIPHERTEXT)?;
        if ciphertext_bytes_fingerprint(&ready).map_err(std::io::Error::other)? != manifest.new_root
        {
            return Err(io_invalid(
                "staged root differs from authenticated recovery intent",
            ));
        }
        if decode_root(key, ready)? != manifest.new_generation {
            return Err(io_invalid(
                "staged root generation differs from authenticated recovery intent",
            ));
        }
        pin.verify_at(base_path, "after staged recovery generation validation")?;
        fault::checkpoint(DurabilityEvent::Recovery, "validate old generation")?;
        pin.verify_at(base_path, "before recovery root publication")?;
        let retained = publish_root(base_path, &root_ready, &manifest)?;
        pin.verify_at(base_path, "after recovery root publication")?;
        retained
    } else if backing_entry_exists(&root_ready)? {
        if fingerprint_file(&root_ready, MAX_ROOT_CIPHERTEXT)? != *displaced_root {
            return Err(io_invalid(
                "root staging name differs from the authenticated displaced root; preserving all evidence",
            ));
        }
        true
    } else {
        let retained =
            retained_fingerprint(base_path, &root_evidence_stem, MAX_ROOT_CIPHERTEXT, pin)?;
        if retained
            .as_ref()
            .is_some_and(|actual| actual != displaced_root)
        {
            return Err(io_invalid(
                "retained root evidence differs from the authenticated write manifest",
            ));
        }
        if manifest.old_root.is_some() && retained.is_none() {
            return Err(io_invalid(
                "authenticated old root is missing from both its staging and retained evidence names",
            ));
        }
        false
    };
    ensure_no_head_siblings(base_path)?;
    check_store_identity(base_path, key)?;
    pin.verify_at(base_path, "before canonical recovery validation")?;
    fault::checkpoint(DurabilityEvent::Recovery, "validate new generation")?;
    let (_, state) = load(objects)?;
    if state.root_fingerprint != manifest.new_root
        || state.generation != manifest.new_generation
        || state.link != manifest.link()
    {
        return Err(io_invalid(
            "canonical root does not name the authenticated recovery generation",
        ));
    }
    pin.verify_at(base_path, "after canonical recovery validation")?;

    if retained_root_ready {
        let displaced = read_bounded_regular(&root_ready, MAX_ROOT_CIPHERTEXT)?;
        if ciphertext_bytes_fingerprint(&displaced).map_err(std::io::Error::other)?
            != *displaced_root
        {
            return Err(io_invalid(
                "displaced root changed before recovery evidence retention",
            ));
        }
        retain_known_file(
            base_path,
            &root_ready,
            &displaced,
            &root_evidence_stem,
            "retain verified displaced root evidence",
            pin,
        )?;
    }
    if backing_entry_exists(&manifest_ready)? {
        retain_known_file(
            base_path,
            &manifest_ready,
            &manifest_ciphertext,
            &format!("{evidence_prefix}-manifest-ready"),
            "retain verified duplicate manifest staging evidence",
            pin,
        )?;
    }
    if root_fingerprint(base_path)?.as_ref() != Some(&manifest.new_root) {
        return Err(io_invalid(
            "canonical root changed before recovery manifest-last completion",
        ));
    }
    ensure_no_head_siblings(base_path)?;
    check_store_identity(base_path, key)?;
    pin.verify_at(base_path, "before recovery manifest completion")?;
    retain_manifest_last(
        base_path,
        &base_path.join(WRITE_MANIFEST),
        &manifest_ciphertext,
        &format!("{evidence_prefix}-manifest"),
        pin,
    )?;
    pin.verify_at(base_path, "after recovery manifest completion")?;
    fault::checkpoint(DurabilityEvent::Recovery, "finish recovery")?;
    Ok(true)
}

#[cfg(all(test, unix))]
mod process_crash_tests;

#[cfg(test)]
pub(crate) mod testing;
#[cfg(test)]
mod tests;
