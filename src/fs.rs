// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

use std::borrow::Borrow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::OsStr;
use std::fs;
use std::hash::{Hash, Hasher};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, RwLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use fuser::{
    FileAttr, FileHandle, FileType, Filesystem, FopenFlags, Generation, INodeNo, ReplyAttr,
    ReplyCreate, ReplyData, ReplyDirectory, ReplyEmpty, ReplyEntry, ReplyOpen, ReplyStatfs,
    ReplyWrite, Request,
};
use serde::{Deserialize, Serialize};

use crate::crypto::{
    CIPHERTEXT_OVERHEAD, RecoveryFingerprint, ciphertext_fingerprint_bounded, exact_fingerprint,
};
use crate::store::{self, CommitState as StoreCommit};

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
const INDEX_FILE: &str = "_index.age";
const MAX_INDEX_CIPHERTEXT_LEN: u64 = 64 * 1024 * 1024;
const MAX_INDEX_PLAINTEXT_LEN: u64 = MAX_INDEX_CIPHERTEXT_LEN - CIPHERTEXT_OVERHEAD;
const DEBOUNCE_QUIET_INTERVAL: Duration = Duration::from_secs(5);
const MAX_DIRTY_INTERVAL: Duration = Duration::from_secs(30);
/// At most sixteen 4 MiB plaintext chunks are retained between durable v2
/// generations. Budgeting a full slot per entry keeps the limit independent
/// of sparse/tail chunk length and allocator behavior.
const DIRTY_CHUNK_LIMIT: usize = 16;
/// Truncate-only files consume no chunk slots, so cap their bookkeeping too.
const DIRTY_FILE_LIMIT: usize = 256;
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

    fn next_wait(self, now: Instant) -> Duration {
        let quiet = (self.last + DEBOUNCE_QUIET_INTERVAL).saturating_duration_since(now);
        let maximum = (self.first + MAX_DIRTY_INTERVAL).saturating_duration_since(now);
        quiet.min(maximum)
    }
}

#[derive(Debug)]
struct DirtyFile {
    base_root: String,
    base_size: u64,
    logical_size: u64,
    /// The earliest acknowledged shrink since `base_root`. Bytes at and after
    /// this point remain logically zero even if the file is grown again before
    /// the overlay is materialized.
    discard_from: Option<u64>,
    chunks: BTreeMap<u64, Vec<u8>>,
    /// Canonical digests of untouched base chunks from `base_root` (valid only
    /// for chunks strictly before any `discard_from` shrink) so flushing an
    /// identical rewrite avoids emitting new immutable objects.
    base_chunk_digests: BTreeMap<u64, [u8; 32]>,
}

impl DirtyFile {
    fn new(base_root: String, base_size: u64) -> Self {
        Self {
            base_root,
            base_size,
            logical_size: base_size,
            discard_from: None,
            chunks: BTreeMap::new(),
            base_chunk_digests: BTreeMap::new(),
        }
    }

    fn visible_base_size(&self) -> u64 {
        self.base_size
            .min(self.discard_from.unwrap_or(self.base_size))
    }

    fn untouched_base_chunk_digest(&self, chunk_index: u64, base_chunk: &[u8]) -> Option<[u8; 32]> {
        let visible = self.visible_base_size();
        if visible == self.base_size || chunk_index < visible / store::CHUNK_SIZE as u64 {
            Some(store::canonical_chunk_digest(base_chunk))
        } else {
            None
        }
    }

    fn missing_chunks(&self, first: u64, last: u64) -> usize {
        (first..=last)
            .filter(|chunk| !self.chunks.contains_key(chunk))
            .count()
    }

    fn load_visible_base_chunk(
        &self,
        base_path: &Path,
        key: &[u8; 32],
        chunk_index: u64,
        namespace_pin: Option<&store::NamespacePin>,
        read_cache: Option<&store::ReadCache>,
    ) -> std::io::Result<Vec<u8>> {
        let offset = chunk_index
            .checked_mul(store::CHUNK_SIZE as u64)
            .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EFBIG))?;
        let visible = self.visible_base_size();
        if offset >= visible {
            return Ok(Vec::new());
        }
        let requested = usize::try_from((visible - offset).min(store::CHUNK_SIZE as u64))
            .map_err(|_| std::io::Error::from_raw_os_error(libc::EFBIG))?;
        store::read_file_range_with_pin_and_cache(
            base_path,
            key,
            &self.base_root,
            self.base_size,
            offset,
            requested,
            namespace_pin,
            read_cache,
        )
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
        // Sixteen slots can still grow to at most sixteen complete chunks.
        let target_capacity = required_len
            .max(4 * 1024)
            .max(chunk.capacity().saturating_mul(2))
            .min(store::CHUNK_SIZE);
        chunk
            .try_reserve_exact(target_capacity.saturating_sub(chunk.len()))
            .map_err(|_| std::io::Error::from_raw_os_error(libc::ENOMEM))
    }

    fn write(
        &mut self,
        base_path: &Path,
        key: &[u8; 32],
        offset: u64,
        data: &[u8],
        namespace_pin: Option<&store::NamespacePin>,
        read_cache: Option<&store::ReadCache>,
    ) -> std::io::Result<usize> {
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EFBIG))?;
        let first = offset / store::CHUNK_SIZE as u64;
        let last = (end - 1) / store::CHUNK_SIZE as u64;
        let mut required_lengths = Vec::with_capacity(2);
        let mut planned = 0usize;
        while planned < data.len() {
            let absolute = offset
                .checked_add(planned as u64)
                .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EFBIG))?;
            let chunk_index = absolute / store::CHUNK_SIZE as u64;
            let within = (absolute % store::CHUNK_SIZE as u64) as usize;
            let take = (store::CHUNK_SIZE - within).min(data.len() - planned);
            required_lengths.push((chunk_index, within + take));
            planned += take;
        }

        // Authenticate every missing base chunk and reserve every affected
        // vector before changing acknowledged bytes or logical size. Compact
        // tails avoid turning a one-byte write into a 4 MiB allocation, while
        // the unchanged sixteen-slot limit still bounds the worst case.
        let mut staged = Vec::with_capacity(self.missing_chunks(first, last));
        for &(chunk_index, required_len) in &required_lengths {
            if self.chunks.contains_key(&chunk_index) {
                continue;
            }
            let mut chunk = self.load_visible_base_chunk(
                base_path,
                key,
                chunk_index,
                namespace_pin,
                read_cache,
            )?;
            let base_digest = self.untouched_base_chunk_digest(chunk_index, &chunk);
            if chunk.len() < required_len {
                Self::reserve_compact_chunk(&mut chunk, required_len)?;
                chunk.resize(required_len, 0);
            }
            staged.push((chunk_index, chunk, base_digest));
        }
        for &(chunk_index, required_len) in &required_lengths {
            let Some(chunk) = self.chunks.get_mut(&chunk_index) else {
                continue;
            };
            if chunk.len() < required_len {
                Self::reserve_compact_chunk(chunk, required_len)?;
            }
        }
        let inserted = staged.len();
        for (chunk_index, chunk, base_digest) in staged {
            self.chunks.insert(chunk_index, chunk);
            if let Some(digest) = base_digest {
                self.base_chunk_digests.insert(chunk_index, digest);
            }
        }
        for &(chunk_index, required_len) in &required_lengths {
            let chunk = self
                .chunks
                .get_mut(&chunk_index)
                .ok_or_else(|| std::io::Error::other("staged dirty chunk is missing"))?;
            if chunk.len() < required_len {
                chunk.resize(required_len, 0);
            }
        }

        let mut consumed = 0usize;
        while consumed < data.len() {
            let absolute = offset
                .checked_add(consumed as u64)
                .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EFBIG))?;
            let chunk_index = absolute / store::CHUNK_SIZE as u64;
            let within = (absolute % store::CHUNK_SIZE as u64) as usize;
            let take = (store::CHUNK_SIZE - within).min(data.len() - consumed);
            let chunk = self
                .chunks
                .get_mut(&chunk_index)
                .ok_or_else(|| std::io::Error::other("staged dirty chunk is missing"))?;
            let required = within + take;
            chunk[within..required].copy_from_slice(&data[consumed..consumed + take]);
            consumed += take;
        }
        self.logical_size = self.logical_size.max(end);
        Ok(inserted)
    }

    fn truncate(&mut self, new_size: u64) -> usize {
        if new_size >= self.logical_size {
            self.logical_size = new_size;
            return 0;
        }
        self.discard_from = Some(
            self.discard_from
                .map_or(new_size, |discard| discard.min(new_size)),
        );
        self.logical_size = new_size;
        let first_removed = new_size.div_ceil(store::CHUNK_SIZE as u64);
        let before = self.chunks.len();
        self.chunks.retain(|chunk, _| *chunk < first_removed);
        self.base_chunk_digests
            .retain(|chunk, _| *chunk < first_removed);
        let visible_base = self.visible_base_size();
        if visible_base < self.base_size {
            let boundary = visible_base / store::CHUNK_SIZE as u64;
            self.base_chunk_digests.retain(|chunk, _| *chunk < boundary);
        }
        if new_size != 0 {
            let last = (new_size - 1) / store::CHUNK_SIZE as u64;
            let tail = (new_size % store::CHUNK_SIZE as u64) as usize;
            if tail != 0
                && let Some(chunk) = self.chunks.get_mut(&last)
            {
                // Bytes beyond the compact tail are no longer part of the
                // dirty generation. Dropping them both prevents resurrection
                // after a later grow and avoids indexing past a shorter sparse
                // vector when the logical file was previously extended.
                chunk.truncate(tail);
            }
        }
        before - self.chunks.len()
    }
}

#[derive(Default, Debug)]
struct DirtyOverlay {
    files: BTreeMap<u64, DirtyFile>,
    chunk_count: usize,
}

impl DirtyOverlay {
    fn clear(&mut self) {
        self.files.clear();
        self.chunk_count = 0;
    }

    fn remove_inode(&mut self, ino: u64) {
        if let Some(file) = self.files.remove(&ino) {
            self.chunk_count = self.chunk_count.saturating_sub(file.chunks.len());
        }
    }
}

// --- Persistent index ---

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub(crate) enum InodeKind {
    File,
    Directory,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub(crate) struct InodeEntry {
    pub name: String,
    pub kind: InodeKind,
    pub disk_filename: String,
    pub size: u64,
    pub perm: u16,
    pub uid: u32,
    pub gid: u32,
    pub atime_secs: u64,
    pub mtime_secs: u64,
    pub ctime_secs: u64,
    pub nlink: u32,
    pub parent: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub(crate) struct DirChild {
    pub name: String,
    pub inode: u64,
}

trait ChildNameKey {
    fn key_parts(&self) -> (u64, &str);
}

impl PartialEq for dyn ChildNameKey + '_ {
    fn eq(&self, other: &Self) -> bool {
        self.key_parts() == other.key_parts()
    }
}

impl Eq for dyn ChildNameKey + '_ {}

impl Hash for dyn ChildNameKey + '_ {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.key_parts().hash(state);
    }
}

impl ChildNameKey for (u64, String) {
    fn key_parts(&self) -> (u64, &str) {
        (self.0, self.1.as_str())
    }
}

impl ChildNameKey for (u64, &str) {
    fn key_parts(&self) -> (u64, &str) {
        (self.0, self.1)
    }
}

impl<'a> Borrow<dyn ChildNameKey + 'a> for (u64, String) {
    fn borrow(&self) -> &(dyn ChildNameKey + 'a) {
        self
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub(crate) struct DiskIndex {
    pub next_inode: u64,
    pub next_file_id: u64,
    pub inodes: HashMap<u64, InodeEntry>,
    pub children: HashMap<u64, Vec<DirChild>>,
    /// In-memory per-directory `(parent, name) -> inode` index for O(1) child
    /// lookups. Never serialized into the on-disk index JSON; rebuilt on load
    /// and every wholesale state replacement, and updated alongside `children`
    /// on directory mutations.
    #[serde(skip)]
    pub(crate) child_names: HashMap<(u64, String), u64>,
}

impl PartialEq for DiskIndex {
    fn eq(&self, other: &Self) -> bool {
        self.next_inode == other.next_inode
            && self.next_file_id == other.next_file_id
            && self.inodes == other.inodes
            && self.children == other.children
    }
}

impl Eq for DiskIndex {}

impl DiskIndex {
    pub(crate) fn rebuild_child_names(&mut self) {
        let total: usize = self.children.values().map(Vec::len).sum();
        self.child_names.clear();
        self.child_names.reserve(total);
        for (&parent, children) in &self.children {
            for child in children {
                self.child_names
                    .insert((parent, child.name.clone()), child.inode);
            }
        }
    }

    pub(crate) fn insert_child(&mut self, parent: u64, name: String, inode: u64) {
        self.child_names.insert((parent, name.clone()), inode);
        self.children
            .entry(parent)
            .or_default()
            .push(DirChild { name, inode });
    }

    pub(crate) fn remove_child_by_inode(&mut self, parent: u64, inode: u64) {
        if let Some(children) = self.children.get_mut(&parent) {
            children.retain(|child| {
                if child.inode == inode {
                    self.child_names
                        .remove(&(parent, child.name.as_str()) as &dyn ChildNameKey);
                    false
                } else {
                    true
                }
            });
        }
    }

    pub(crate) fn remove_directory_children(&mut self, dir_ino: u64) {
        if let Some(children) = self.children.remove(&dir_ino) {
            for child in children {
                self.child_names
                    .remove(&(dir_ino, child.name.as_str()) as &dyn ChildNameKey);
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn assert_child_names_consistent(&self) {
        let mut expected = HashMap::new();
        for (&parent, children) in &self.children {
            for child in children {
                let duplicate = expected.insert((parent, child.name.clone()), child.inode);
                assert!(
                    duplicate.is_none(),
                    "duplicate child {:?} under parent {parent}",
                    child.name
                );
            }
        }
        assert_eq!(
            self.child_names, expected,
            "in-memory child_names index diverged from children"
        );
    }
}

fn index_allocation_error(what: &str) -> String {
    format!("cannot allocate while validating encrypted index {what}")
}

fn validate_index_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.bytes().any(|byte| byte == b'/' || byte == 0)
}

pub(crate) fn validate_disk_index(index: &DiskIndex) -> Result<(), String> {
    if index.inodes.contains_key(&0) {
        return Err("encrypted index contains reserved inode 0".to_string());
    }
    let root = index
        .inodes
        .get(&1)
        .ok_or_else(|| "encrypted index is missing root inode 1".to_string())?;
    if root.kind != InodeKind::Directory
        || !root.name.is_empty()
        || root.parent != 1
        || !root.disk_filename.is_empty()
    {
        return Err("encrypted index root inode is malformed".to_string());
    }
    let max_inode = index.inodes.keys().copied().max().unwrap_or(1);
    if index.next_inode < 2 || index.next_inode <= max_inode || index.next_inode == u64::MAX {
        return Err(format!(
            "encrypted index has unsafe next_inode {} for maximum live inode {max_inode}",
            index.next_inode
        ));
    }

    let mut file_roots = HashSet::new();
    file_roots
        .try_reserve(index.inodes.len())
        .map_err(|_| index_allocation_error("file-root set"))?;
    for (&inode, entry) in &index.inodes {
        if inode != 1 && !validate_index_name(&entry.name) {
            return Err(format!(
                "encrypted index inode {inode} has an invalid name component"
            ));
        }
        match entry.kind {
            InodeKind::Directory => {
                if !entry.disk_filename.is_empty() || entry.size != 0 {
                    return Err(format!(
                        "encrypted index directory inode {inode} has invalid file storage metadata"
                    ));
                }
            }
            InodeKind::File => {
                if entry.disk_filename.is_empty() {
                    if entry.size != 0 {
                        return Err(format!(
                            "encrypted index file inode {inode} has data but no file root"
                        ));
                    }
                } else {
                    store::decode_file_root(&entry.disk_filename).ok_or_else(|| {
                        format!(
                            "encrypted index file inode {inode} has invalid file-root reference"
                        )
                    })?;
                    if !file_roots.insert(entry.disk_filename.as_str()) {
                        return Err(format!(
                            "encrypted index aliases file root {} between inodes",
                            entry.disk_filename
                        ));
                    }
                }
            }
        }
    }
    if index.next_file_id < 1 || index.next_file_id == u64::MAX {
        return Err(format!(
            "encrypted index has unsafe next_file_id {}",
            index.next_file_id
        ));
    }

    let mut referenced = HashSet::new();
    referenced
        .try_reserve(index.inodes.len())
        .map_err(|_| index_allocation_error("reference set"))?;
    for (&parent, children) in &index.children {
        let parent_entry = index
            .inodes
            .get(&parent)
            .ok_or_else(|| format!("encrypted index has children for missing inode {parent}"))?;
        if parent_entry.kind != InodeKind::Directory {
            return Err(format!(
                "encrypted index file inode {parent} owns a child list"
            ));
        }
        let mut names = HashSet::new();
        names
            .try_reserve(children.len())
            .map_err(|_| index_allocation_error("directory-name set"))?;
        for child in children {
            if !validate_index_name(&child.name) {
                return Err(format!(
                    "encrypted index directory inode {parent} has an invalid child name"
                ));
            }
            if !names.insert(child.name.as_str()) {
                return Err(format!(
                    "encrypted index directory inode {parent} has duplicate child name {:?}",
                    child.name
                ));
            }
            if child.inode == 1 || !referenced.insert(child.inode) {
                return Err(format!(
                    "encrypted index inode {} has multiple directory links or aliases the root",
                    child.inode
                ));
            }
            let target = index.inodes.get(&child.inode).ok_or_else(|| {
                format!(
                    "encrypted index child {:?} points to missing inode {}",
                    child.name, child.inode
                )
            })?;
            if target.parent != parent || target.name != child.name {
                return Err(format!(
                    "encrypted index child {:?} disagrees with inode {} parent/name metadata",
                    child.name, child.inode
                ));
            }
        }
    }
    if referenced.len() + 1 != index.inodes.len() {
        return Err("encrypted index contains an unlinked inode".to_string());
    }

    let mut visited = HashSet::new();
    visited
        .try_reserve(index.inodes.len())
        .map_err(|_| index_allocation_error("reachability set"))?;
    let mut pending = Vec::new();
    pending
        .try_reserve(index.inodes.len())
        .map_err(|_| index_allocation_error("reachability stack"))?;
    pending.push(1u64);
    while let Some(inode) = pending.pop() {
        if !visited.insert(inode) {
            return Err(format!(
                "encrypted index directory graph contains a cycle at inode {inode}"
            ));
        }
        if let Some(children) = index.children.get(&inode) {
            pending.extend(children.iter().map(|child| child.inode));
        }
    }
    if visited.len() != index.inodes.len() {
        return Err("encrypted index contains an unreachable inode or directory cycle".to_string());
    }
    Ok(())
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn validate_reachable_files(
    base_path: &Path,
    key: &[u8; 32],
    index: &DiskIndex,
) -> Result<(), String> {
    let mut validated_objects = store::ValidatedObjectCache::new();
    validate_reachable_files_with_cache(base_path, key, index, &mut validated_objects)
}

pub(crate) fn validate_reachable_files_with_cache(
    base_path: &Path,
    key: &[u8; 32],
    index: &DiskIndex,
    validated_objects: &mut store::ValidatedObjectCache,
) -> Result<(), String> {
    for (&inode, entry) in index
        .inodes
        .iter()
        .filter(|(_, entry)| entry.kind == InodeKind::File)
    {
        if entry.disk_filename.is_empty() {
            continue;
        }
        store::validate_reachable_file_with_cache(
            base_path,
            key,
            &entry.disk_filename,
            entry.size,
            validated_objects,
        )
        .map_err(|error| {
            format!(
                "encrypted file inode {inode} is not completely materialized and authenticated: {error}"
            )
        })?;
    }
    Ok(())
}

pub(crate) fn validate_reachable_files_with_pin(
    base_path: &Path,
    key: &[u8; 32],
    index: &DiskIndex,
    namespace_pin: &store::NamespacePin,
    validated_objects: &mut store::ValidatedObjectCache,
) -> Result<(), String> {
    for (&inode, entry) in index
        .inodes
        .iter()
        .filter(|(_, entry)| entry.kind == InodeKind::File)
    {
        if entry.disk_filename.is_empty() {
            continue;
        }
        store::validate_reachable_file_with_pin_cached(
            base_path,
            key,
            &entry.disk_filename,
            entry.size,
            namespace_pin,
            validated_objects,
        )
        .map_err(|error| {
            format!(
                "encrypted file inode {inode} is not completely materialized and authenticated: {error}"
            )
        })?;
    }
    Ok(())
}

struct BoundedIndexWriter {
    bytes: Vec<u8>,
    max_len: usize,
    limit_exceeded: bool,
}

impl Write for BoundedIndexWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let new_len = self
            .bytes
            .len()
            .checked_add(buf.len())
            .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EFBIG))?;
        if new_len > self.max_len {
            self.limit_exceeded = true;
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "serialized index exceeds the {}-byte plaintext limit",
                    self.max_len
                ),
            ));
        }
        self.bytes
            .try_reserve(buf.len())
            .map_err(|_| std::io::Error::from_raw_os_error(libc::ENOMEM))?;
        self.bytes.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub(crate) fn serialize_index_bounded(index: &DiskIndex) -> std::io::Result<Vec<u8>> {
    validate_disk_index(index).map_err(|error| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("refuse to serialize invalid encrypted index: {error}"),
        )
    })?;
    let max_len = usize::try_from(MAX_INDEX_PLAINTEXT_LEN)
        .map_err(|_| std::io::Error::from_raw_os_error(libc::EFBIG))?;
    let mut writer = BoundedIndexWriter {
        bytes: Vec::new(),
        max_len,
        limit_exceeded: false,
    };
    if let Err(error) = serde_json::to_writer(&mut writer, index) {
        let kind = if writer.limit_exceeded {
            std::io::ErrorKind::InvalidData
        } else {
            std::io::ErrorKind::Other
        };
        return Err(std::io::Error::new(
            kind,
            format!("serialize encrypted index: {error}"),
        ));
    }
    Ok(writer.bytes)
}

/// Read one already-opened file with allocation and race bounds. Using the
/// descriptor's metadata avoids allocating from an untrusted path size and
/// keeps a provider-side replacement from switching the inode mid-read.
fn read_bounded_file(
    path: &Path,
    expected_len: Option<u64>,
    max_len: u64,
) -> std::io::Result<Vec<u8>> {
    let file = {
        let mut options = fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW);
        }
        options.open(path)?
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("{} is not a regular backing file", path.display()),
        ));
    }
    let observed_len = metadata.len();
    if observed_len > max_len {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "{} is unexpectedly large ({observed_len} bytes; maximum {max_len})",
                path.display()
            ),
        ));
    }
    if let Some(expected_len) = expected_len
        && observed_len != expected_len
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "{} has {observed_len} ciphertext bytes; expected {expected_len}",
                path.display()
            ),
        ));
    }

    let read_len = expected_len.unwrap_or(observed_len);
    let capacity =
        usize::try_from(read_len).map_err(|_| std::io::Error::from_raw_os_error(libc::EFBIG))?;
    let limit = read_len
        .checked_add(1)
        .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EFBIG))?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(capacity)
        .map_err(|_| std::io::Error::from_raw_os_error(libc::ENOMEM))?;
    file.take(limit).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != read_len {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "{} changed size while being read (expected {read_len}, read {})",
                path.display(),
                bytes.len()
            ),
        ));
    }
    Ok(bytes)
}

pub(crate) fn read_bounded_backing_file(path: &Path, max_len: u64) -> std::io::Result<Vec<u8>> {
    read_bounded_file(path, None, max_len)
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

/// The exact names a commit stages its next root and manifest under.
fn is_ready_name(name: &str) -> bool {
    [store::ROOT_READY_PREFIX, store::MANIFEST_READY_PREFIX]
        .iter()
        .any(|prefix| {
            name.strip_prefix(prefix)
                .and_then(|value| value.strip_suffix(".ready"))
                .is_some_and(|id| {
                    id.len() == 32
                        && id
                            .bytes()
                            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
                })
        })
}

fn is_possible_head_sibling_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("_index") || (name != store::ROOT_FILE && lower.contains("_root"))
}

fn is_possible_kdf_sibling_name(name: &str) -> bool {
    name != "_kdf.json" && name.to_ascii_lowercase().contains("_kdf")
}

fn is_possible_object_directory_sibling_name(name: &str) -> bool {
    name != store::OBJECT_DIRECTORY && name.to_ascii_lowercase().contains("zdrive-v")
}

fn is_possible_transaction_sibling_name(name: &str) -> bool {
    if name == store::WRITE_MANIFEST || is_ready_name(name) {
        return false;
    }
    let lower = name.to_ascii_lowercase();
    ["_write", "_z2-"]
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

/// Refuse provider-generated alternate control names such as `_root 2.age`,
/// `_root (conflicted copy).age`, `._root.age.icloud`, or conflicted recovery
/// manifests, and the heads and maintenance files of older store formats.
/// These files cannot be merged safely, and silently choosing one generation
/// could strand otherwise valid objects or discard committed recovery
/// evidence. A stale durable-write temp is likewise evidence of an interrupted
/// commit and must not be ignored.
pub(crate) fn ensure_no_head_siblings(base_path: &Path) -> std::io::Result<()> {
    let mut siblings = Vec::new();
    for entry in fs::read_dir(base_path)? {
        let entry = entry?;
        let name = entry.file_name();
        if name.to_str().is_none_or(|name| {
            is_possible_head_sibling_name(name)
                || is_possible_kdf_sibling_name(name)
                || is_possible_object_directory_sibling_name(name)
                || is_possible_transaction_sibling_name(name)
        }) {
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
            "possible cloud-conflict backing file(s) found in {}: {:?}; refusing to choose, overwrite, or discard a data/metadata generation - stop synchronization, preserve every copy, and reconcile the store before mounting",
            base_path.display(),
            siblings
        ),
    ))
}

// --- FUSE filesystem ---

/// Tracks open writable handles (`O_WRONLY`/`O_RDWR`) per inode, keyed by the
/// exact FUSE file handle so `release` decrements the right handle even if a
/// kernel strips or alters open flags on release.
#[derive(Default)]
struct WritableOpens {
    counts: HashMap<u64, u32>,
    handles: HashMap<u64, u64>,
}

impl WritableOpens {
    fn record(&mut self, fh: u64, ino: u64) {
        self.handles.insert(fh, ino);
        *self.counts.entry(ino).or_insert(0) += 1;
    }

    fn release_handle(&mut self, fh: u64) {
        if let Some(ino) = self.handles.remove(&fh)
            && let Some(count) = self.counts.get_mut(&ino)
        {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.counts.remove(&ino);
            }
        }
    }

    fn clear_inode(&mut self, ino: u64) {
        self.counts.remove(&ino);
        self.handles.retain(|_, &mut entry_ino| entry_ino != ino);
    }

    fn has_writable(&self, ino: u64) -> bool {
        self.counts.get(&ino).copied().unwrap_or(0) > 0
    }
}

pub(crate) struct FsInner {
    pub(crate) base_path: PathBuf,
    pub(crate) key: RwLock<[u8; 32]>,
    pub(crate) state: RwLock<DiskIndex>,
    /// In-memory metadata snapshots for clean, read-only open files that
    /// were unlinked or overwritten by rename while still referenced by an open
    /// handle. Never serialized into `DiskIndex` or persisted; dropped on last
    /// `release`. Lock order: always acquired after `state` if both are held.
    pub(crate) orphan_inodes: RwLock<HashMap<u64, InodeEntry>>,
    store_commit: Mutex<Option<StoreCommit>>,
    /// Exact immutable namespace held open for the lifetime of the mount.
    /// Immutable objects use its retained descriptor and each root
    /// publication revalidates the canonical namespace identities.
    namespace_pin: store::NamespacePin,
    /// Bounded mount-wide LRU cache of already-authenticated immutable
    /// data chunks, tree nodes, and file roots keyed by `ObjectRef`.
    read_cache: store::ReadCache,
    /// Bounded plaintext write-back cache. Content becomes immutable
    /// objects only when the generation is flushed, avoiding one COW path per
    /// small write while retaining a hard file-size-independent memory limit.
    dirty_overlay: Mutex<DirtyOverlay>,
    /// Per-inode open reference count. The last `release` persists the inode's
    /// pending changes.
    pub(crate) open_counts: Mutex<HashMap<u64, u32>>,
    /// Active writable FUSE handles (`O_WRONLY`/`O_RDWR`), so clean open-file
    /// orphaning refuses to unlink or overwrite an inode while any writable
    /// handle remains open.
    writable_opens: Mutex<WritableOpens>,
    /// Monotonic non-zero FUSE file handle allocator.
    next_fh: AtomicU64,
    pub(crate) index_mtime: Mutex<Option<SystemTime>>,
    pub(crate) index_fingerprint: Mutex<Option<RecoveryFingerprint>>,
    kdf_fingerprint: RecoveryFingerprint,
    format_controls: FormatControlSnapshot,
    pub(crate) read_only: AtomicBool,
    /// Fatal cloud-generation conflict detected after mount. Once latched,
    /// writes and persistence stay disabled until remount even if a provider
    /// later hides the conflicting artifact again.
    persistence_failure: Mutex<Option<String>>,
    /// Set when automatic remote sync finds another writer. New writes fail
    /// with EROFS until remount, while writes already accepted still persist
    /// locally.
    remote_write_block: Mutex<Option<String>>,
    /// Called after every root publication, with the persistence lock
    /// held; automatic remote sync only queues a push from it.
    commit_observer: OnceLock<Box<dyn Fn() + Send + Sync>>,
    /// Set only when this mount's current commit may have published its own
    /// authenticated manifest before returning an error. Synchronous namespace
    /// handlers use it to decide whether rollback would contradict recovery.
    prospective_intent_may_be_durable: AtomicBool,
    /// Inodes whose metadata or directory membership changed since the last
    /// committed generation. Used by `flush` and `release` so closing a clean
    /// read-only descriptor does not materialize or commit unrelated pending
    /// state, while closing a newly created or metadata-modified inode still
    /// commits its changes.
    pending_metadata_inodes: Mutex<HashSet<u64>>,
    /// Serializes a complete local commit from the first object write through
    /// the root publication.
    pub(crate) persistence_mutex: Mutex<()>,
    /// Set by metadata-mutating ops; cleared by the debounce thread after flushing.
    index_dirty: AtomicBool,
    dirty_timing: Mutex<Option<DirtyTiming>>,
    /// Signals the debounce thread to wake up (dirty flag set) or shut down (stop flag).
    debounce_notify: Condvar,
    debounce_mutex: Mutex<bool>, // value = stop requested
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DirectoryIdentity {
    #[cfg(unix)]
    device: u64,
    #[cfg(unix)]
    inode: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ImmutableNamespaceSnapshot {
    namespace: Option<DirectoryIdentity>,
    objects: Option<DirectoryIdentity>,
    evidence: Option<DirectoryIdentity>,
}

impl ImmutableNamespaceSnapshot {
    fn capture(base_path: &Path) -> std::io::Result<Self> {
        let namespace_path = base_path.join(store::OBJECT_DIRECTORY);
        let namespace = optional_directory_identity(&namespace_path)?;
        let (objects, evidence) = if namespace.is_some() {
            (
                optional_directory_identity(&namespace_path.join(store::OBJECTS_DIRECTORY))?,
                optional_directory_identity(&namespace_path.join(store::EVIDENCE_DIRECTORY))?,
            )
        } else {
            (None, None)
        };
        Ok(Self {
            namespace,
            objects,
            evidence,
        })
    }
}

/// The control topology a mount started with: one immutable namespace and no
/// recovery intent of another writer.
#[derive(Clone, Debug)]
struct FormatControlSnapshot {
    write_manifest: Option<RecoveryFingerprint>,
    namespace: ImmutableNamespaceSnapshot,
}

impl FormatControlSnapshot {
    fn capture(base_path: &Path) -> std::io::Result<Self> {
        let snapshot = Self {
            write_manifest: optional_control_fingerprint(base_path, store::WRITE_MANIFEST)?,
            namespace: ImmutableNamespaceSnapshot::capture(base_path)?,
        };
        if snapshot.namespace.namespace.is_none() {
            return Err(control_topology_changed(format!(
                "the store has no immutable-object directory {}",
                store::OBJECT_DIRECTORY
            )));
        }
        snapshot.verify(base_path)?;
        Ok(snapshot)
    }

    fn verify(&self, base_path: &Path) -> std::io::Result<()> {
        if ImmutableNamespaceSnapshot::capture(base_path)? != self.namespace {
            return Err(control_topology_changed(
                "the immutable-object directory topology changed after mount: namespace, objects, or evidence identity differs",
            ));
        }
        let changed = || {
            control_topology_changed(format!(
                "canonical control {} changed, appeared, or disappeared after mount",
                store::WRITE_MANIFEST
            ))
        };
        if self.write_manifest.is_none()
            && backing_entry_exists(&base_path.join(store::WRITE_MANIFEST))?
        {
            return Err(changed());
        }
        if optional_control_fingerprint(base_path, store::WRITE_MANIFEST)? != self.write_manifest {
            return Err(changed());
        }
        Ok(())
    }
}

fn optional_directory_identity(path: &Path) -> std::io::Result<Option<DirectoryIdentity>> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    if !metadata.file_type().is_dir() || metadata.file_type().is_symlink() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("{} is not a real backing directory", path.display()),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.ino() == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                format!("{} has no stable directory inode", path.display()),
            ));
        }
        Ok(Some(DirectoryIdentity {
            device: metadata.dev(),
            inode: metadata.ino(),
        }))
    }
    #[cfg(not(unix))]
    {
        Ok(Some(DirectoryIdentity {}))
    }
}

fn optional_control_fingerprint(
    base_path: &Path,
    name: &'static str,
) -> std::io::Result<Option<RecoveryFingerprint>> {
    let path = base_path.join(name);
    if !backing_entry_exists(&path)? {
        return Ok(None);
    }
    ciphertext_fingerprint_bounded(&path, store::MAX_ROOT_CIPHERTEXT)
        .map(Some)
        .map_err(std::io::Error::other)
}

fn control_topology_changed(message: impl Into<String>) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::AlreadyExists, message.into())
}

/// Refuse a partially materialized control plane before any startup
/// recovery or maintenance path can mutate the backing directory. Entry
/// existence is checked without following symlinks so an ambiguous provider
/// placeholder never looks like an absent file.
pub(crate) fn ensure_controls_have_kdf(base_path: &Path) -> Result<(), String> {
    let root_exists = backing_entry_exists(&base_path.join(store::ROOT_FILE)).map_err(|error| {
        format!(
            "cannot inspect the store root {}: {error}",
            base_path.join(store::ROOT_FILE).display()
        )
    })?;
    let write_recovery_exists = backing_entry_exists(&base_path.join(store::WRITE_MANIFEST))
        .map_err(|error| {
            format!(
                "cannot inspect the recovery intent {}: {error}",
                base_path.join(store::WRITE_MANIFEST).display()
            )
        })?;
    let kdf_exists = backing_entry_exists(&base_path.join("_kdf.json")).map_err(|error| {
        format!(
            "cannot inspect KDF metadata {}: {error}",
            base_path.join("_kdf.json").display()
        )
    })?;
    if (root_exists || write_recovery_exists) && !kdf_exists {
        return Err(format!(
            "{} contains a store root or recovery intent but no _kdf.json; refusing to create replacement key metadata because cloud synchronization or recovery may be incomplete",
            base_path.display()
        ));
    }
    Ok(())
}

/// Guard the only path that publishes a KDF into an apparently empty store.
/// A head or recovery intent arriving from synchronization must be preserved
/// and must win over local initialization, even if it appears after the
/// initial empty-directory inspection.
fn ensure_new_kdf_publication_safe(base_path: &Path) -> Result<(), String> {
    let mut controls = Vec::new();
    for name in [INDEX_FILE, store::ROOT_FILE, store::WRITE_MANIFEST] {
        if backing_entry_exists(&base_path.join(name)).map_err(|error| {
            format!(
                "cannot inspect {} while guarding new KDF publication: {error}",
                base_path.join(name).display()
            )
        })? {
            controls.push(name);
        }
    }
    if controls.is_empty() {
        return Ok(());
    }
    Err(format!(
        "encrypted control file(s) {controls:?} appeared while initializing {}; refusing to publish or accept replacement KDF metadata",
        base_path.display()
    ))
}

impl FsInner {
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

    /// The exact `_kdf.json` this mount authenticated at startup.
    pub(crate) fn kdf_fingerprint(&self) -> &RecoveryFingerprint {
        &self.kdf_fingerprint
    }

    /// The immutable namespace this mount holds open.
    pub(crate) fn namespace_pin(&self) -> &store::NamespacePin {
        &self.namespace_pin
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

    pub(crate) fn ensure_index_unchanged(&self) -> Result<(), std::io::Error> {
        if let Some(error) = self.persistence_error() {
            return Err(error);
        }
        // Inspection/materialization failures are retryable: no write intent
        // exists yet. Only positively observed ambiguity or identity changes
        // permanently latch the live mount read-only.
        if let Err(error) = ensure_no_head_siblings(&self.base_path) {
            if error.kind() == std::io::ErrorKind::AlreadyExists {
                return Err(self.latch_persistence_failure(error));
            }
            return Err(error);
        }
        if let Err(error) = self.format_controls.verify(&self.base_path) {
            if error.kind() == std::io::ErrorKind::AlreadyExists {
                return Err(self.latch_persistence_failure(error));
            }
            return Err(error);
        }
        let kdf_path = self.base_path.join("_kdf.json");
        let actual_kdf = exact_fingerprint(&kdf_path).map_err(|e| {
            std::io::Error::other(format!(
                "cannot verify KDF metadata {} before commit: {e}",
                kdf_path.display()
            ))
        })?;
        if actual_kdf != self.kdf_fingerprint {
            return Err(self.inner_latch_error(format!(
                "KDF metadata {} changed externally; refusing to write ciphertext under a key that may no longer match the store",
                kdf_path.display()
            )));
        }
        let expected = self.index_fingerprint.lock().unwrap().clone();
        let index_path = self.base_path.join(store::ROOT_FILE);
        let Some(expected) = expected else {
            return match fs::symlink_metadata(&index_path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(std::io::Error::other(format!(
                    "cannot verify that new-store index {} is still absent: {e}",
                    index_path.display()
                ))),
                Ok(_) => Err(self.inner_latch_error(format!(
                    "encrypted index {} appeared externally while initializing a new store; refusing to overwrite it",
                    index_path.display()
                ))),
            };
        };
        let actual = ciphertext_fingerprint_bounded(&index_path, store::MAX_ROOT_CIPHERTEXT)
            .map_err(|e| {
                std::io::Error::other(format!(
                    "cannot verify encrypted index {} before commit: {e}",
                    index_path.display()
                ))
            })?;
        if actual != expected {
            return Err(self.inner_latch_error(format!(
                "encrypted index {} changed externally; refusing to overwrite it - unmount and reconcile cloud synchronization first",
                index_path.display()
            )));
        }
        Ok(())
    }

    fn inner_latch_error(&self, message: String) -> std::io::Error {
        self.latch_persistence_failure(std::io::Error::other(message))
    }
}

/// Minimum `max_write` accepted by fuser 0.19 and honored by the FUSE kernel
/// ABI (`FUSE_MIN_MAX_WRITE` = 4 KiB).
const FUSE_MIN_MAX_WRITE: u32 = 4096;
const _: () = assert!(store::CHUNK_SIZE >= FUSE_MIN_MAX_WRITE as usize);

/// The `max_write` and `max_readahead` to negotiate at FUSE init: the store's
/// chunk and read bounds, each capped by the transport's `limit` and floored to
/// the kernel minimums (`max_write >= 4096`, `max_readahead >= 1`).
fn transfer_bounds(limit: Option<u32>) -> (u32, u32) {
    let cap = |size: usize| {
        let size = u32::try_from(size).unwrap_or(u32::MAX);
        limit.map_or(size, |limit| size.min(limit))
    };
    (
        cap(store::CHUNK_SIZE).max(FUSE_MIN_MAX_WRITE),
        cap(store::MAX_FUSE_READ_SIZE).max(1),
    )
}

pub struct ZeroTrustFs {
    pub(crate) inner: Arc<FsInner>,
    debounce_thread: Option<thread::JoinHandle<()>>,
    /// Largest READ or WRITE payload the FUSE transport can carry.
    transfer_limit: Option<u32>,
}

/// A refusal when `key` does not open the root of `base_path`. An absent
/// or unreadable root is left to the checks that follow, which report it.
fn wrong_passphrase(base_path: &Path, key: &[u8; 32]) -> Option<crate::refusal::Failure> {
    let root = store::replica::read_root_bytes(base_path).ok()??;
    (!store::replica::root_opens(key, &root)).then(|| {
        crate::refusal::Failure::refused(
            crate::refusal::Class::Passphrase,
            format!(
                "wrong passphrase: it does not open the root of {}",
                shown_path(base_path).display()
            ),
        )
    })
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
    pub fn new(passphrase: &str, base_path: PathBuf) -> Self {
        fs::create_dir_all(&base_path).expect("failed to create base path");
        if !store::platform_supports_atomic_exchange() {
            startup_failure(
                "writable mounts require an atomic exchange rename; this platform is unsupported",
            );
        }

        ensure_no_head_siblings(&base_path).unwrap_or_else(|error| startup_failure(error));

        let root_path = base_path.join(store::ROOT_FILE);
        let root_exists = || {
            backing_entry_exists(&root_path).unwrap_or_else(|error| {
                startup_failure(format!("cannot inspect {}: {error}", root_path.display()))
            })
        };
        let had_root = root_exists();
        let stored_kdf = crate::crypto::load_kdf_with_fingerprint(&base_path)
            .unwrap_or_else(|error| startup_failure(format!("invalid KDF metadata: {error}")));
        let write_recovery_exists = backing_entry_exists(&base_path.join(store::WRITE_MANIFEST))
            .unwrap_or_else(|error| {
                startup_failure(format!("cannot inspect the recovery intent: {error}"))
            });
        ensure_controls_have_kdf(&base_path).unwrap_or_else(|error| startup_failure(error));
        if !had_root
            && !write_recovery_exists
            && let Err(error) = ensure_new_store_directory_empty(&base_path)
        {
            startup_failure(error);
        }
        // Argon2id key derived from the drive's per-drive salt
        // (`_kdf.json`), created on first use for a brand-new drive.
        let (kdf, kdf_fingerprint) = match stored_kdf {
            Some(loaded) => loaded,
            None => crate::crypto::load_or_create_kdf_with_fingerprint_guarded(&base_path, |_| {
                ensure_new_kdf_publication_safe(&base_path)
            })
            .unwrap_or_else(|error| {
                startup_failure(format!("cannot create KDF metadata: {error}"))
            }),
        };
        let key = crate::crypto::try_derive_key(passphrase, &kdf).unwrap_or_else(|error| {
            startup_failure(format!("cannot derive encryption key: {error}"))
        });
        // A wrong passphrase stays wrong: a service refuses instead of
        // restarting.
        if had_root && let Some(failure) = wrong_passphrase(&base_path, &key) {
            crate::refusal::exit(failure);
        }

        let probe_failure = |error: std::io::Error| -> ! {
            startup_failure(format!(
                "backing directory {} cannot provide the atomic exchange required for reliable commits: {error}",
                base_path.display()
            ))
        };
        let mut exchange_probed = false;
        let mut existing_pin = None;
        let mut validated_objects = store::ValidatedObjectCache::new();
        if write_recovery_exists || had_root {
            let namespace_pin = store::NamespacePin::capture(&base_path).unwrap_or_else(|error| {
                startup_failure(format!(
                    "cannot pin the complete existing immutable namespace before audit/recovery: {error}"
                ))
            });
            if write_recovery_exists {
                store::authenticate_recovery_intent_before_probe(
                    &base_path,
                    &key,
                    &kdf_fingerprint,
                    &namespace_pin,
                    &mut validated_objects,
                )
                .unwrap_or_else(|error| {
                    startup_failure(format!(
                        "cannot authenticate the recovery intent before backing-store preflight: {error}"
                    ))
                });
                store::probe_atomic_exchange_with_pin(&base_path, &namespace_pin)
                    .unwrap_or_else(|error| probe_failure(error));
                exchange_probed = true;
            }
            existing_pin = Some(namespace_pin);
        }

        match existing_pin.as_ref() {
            Some(namespace_pin) => store::recover_with_namespace_pin(
                &base_path,
                &key,
                &kdf_fingerprint,
                namespace_pin,
                &mut validated_objects,
            ),
            None => store::recover(&base_path, &key, &kdf_fingerprint),
        }
        .unwrap_or_else(|error| startup_failure(format!("write recovery failed: {error}")));
        let has_root = root_exists();

        // A brand-new store needs its layout before it can be pinned. For an
        // existing root, do not create missing provider directories here:
        // capture must fail closed before the startup reachability scrub.
        if !has_root && !exchange_probed {
            store::probe_atomic_exchange(&base_path).unwrap_or_else(|error| probe_failure(error));
            exchange_probed = true;
        }
        let namespace_pin = existing_pin.unwrap_or_else(|| {
            store::NamespacePin::capture(&base_path).unwrap_or_else(|error| {
                startup_failure(format!(
                    "cannot pin the exact immutable namespace before loading it: {error}"
                ))
            })
        });

        let mut initial_index_fingerprint = None;
        let mut initial_commit = None;
        let mut state = if has_root {
            let (index, commit) = store::load_with_pin(&base_path, &key, &namespace_pin)
                .unwrap_or_else(|error| {
                    startup_failure(format!(
                        "cannot load authenticated generation {}: {error}",
                        root_path.display()
                    ))
                });
            initial_index_fingerprint = Some(commit.root_fingerprint.clone());
            initial_commit = Some(commit);
            index
        } else {
            let uid = unsafe { libc::getuid() };
            let gid = unsafe { libc::getgid() };
            let now = now_secs();

            let mut inodes = HashMap::new();
            inodes.insert(
                1,
                InodeEntry {
                    name: String::new(),
                    kind: InodeKind::Directory,
                    disk_filename: String::new(),
                    size: 0,
                    perm: 0o755,
                    uid,
                    gid,
                    atime_secs: now,
                    mtime_secs: now,
                    ctime_secs: now,
                    nlink: 2,
                    parent: 1,
                },
            );
            let mut children = HashMap::new();
            children.insert(1u64, Vec::new());
            DiskIndex {
                next_inode: 2,
                next_file_id: 1,
                inodes,
                children,
                child_names: HashMap::new(),
            }
        };

        validate_disk_index(&state).unwrap_or_else(|error| {
            startup_failure(format!(
                "encrypted metadata is structurally invalid: {error}"
            ))
        });
        state.rebuild_child_names();
        validate_reachable_files_with_pin(
            &base_path,
            &key,
            &state,
            &namespace_pin,
            &mut validated_objects,
        )
        .unwrap_or_else(|error| {
            eprintln!("zerotrust-drive: error: {error}");
            eprintln!(
                "zerotrust-drive: wait for the cloud provider to finish downloading every referenced object, then remount before making changes"
            );
            std::process::exit(1);
        });
        if !exchange_probed {
            store::probe_atomic_exchange(&base_path).unwrap_or_else(|error| probe_failure(error));
        }
        namespace_pin.verify(&base_path).unwrap_or_else(|error| {
            startup_failure(format!(
                "immutable namespace changed during startup validation: {error}"
            ))
        });

        let format_controls = FormatControlSnapshot::capture(&base_path).unwrap_or_else(|error| {
            startup_failure(format!("backing control topology is unsafe: {error}"))
        });

        let initial_index_mtime = fs::metadata(&root_path)
            .and_then(|meta| meta.modified())
            .ok();
        let inner = Arc::new(FsInner {
            base_path,
            key: RwLock::new(key),
            state: RwLock::new(state),
            orphan_inodes: RwLock::new(HashMap::new()),
            store_commit: Mutex::new(initial_commit),
            namespace_pin,
            read_cache: store::ReadCache::new(),
            dirty_overlay: Mutex::new(DirtyOverlay::default()),
            open_counts: Mutex::new(HashMap::new()),
            writable_opens: Mutex::new(WritableOpens::default()),
            next_fh: AtomicU64::new(1),
            index_mtime: Mutex::new(initial_index_mtime),
            index_fingerprint: Mutex::new(initial_index_fingerprint),
            kdf_fingerprint,
            format_controls,
            read_only: AtomicBool::new(false),
            persistence_failure: Mutex::new(None),
            remote_write_block: Mutex::new(None),
            commit_observer: OnceLock::new(),
            prospective_intent_may_be_durable: AtomicBool::new(false),
            pending_metadata_inodes: Mutex::new(HashSet::new()),
            persistence_mutex: Mutex::new(()),
            index_dirty: AtomicBool::new(false),
            dirty_timing: Mutex::new(None),
            debounce_notify: Condvar::new(),
            debounce_mutex: Mutex::new(false),
        });

        // Spawn debounce thread that coalesces frequent index writes
        let debounce_inner = Arc::clone(&inner);
        let debounce_thread = thread::spawn(move || {
            let mut guard = debounce_inner.debounce_mutex.lock().unwrap();
            loop {
                while !*guard
                    && (!debounce_inner.index_dirty.load(Ordering::Acquire)
                        || debounce_inner.persistence_error().is_some())
                {
                    guard = debounce_inner.debounce_notify.wait(guard).unwrap();
                }
                if *guard {
                    break;
                }

                // Flush after either a quiet interval or an absolute dirty-age
                // deadline. Continuous writers cannot keep acknowledged data
                // RAM-only forever by repeatedly resetting the quiet timer.
                let wait_for = debounce_inner
                    .dirty_timing
                    .lock()
                    .unwrap()
                    .map(|timing| timing.next_wait(Instant::now()))
                    .unwrap_or(DEBOUNCE_QUIET_INTERVAL);
                let (next_guard, timeout) = debounce_inner
                    .debounce_notify
                    .wait_timeout(guard, wait_for)
                    .unwrap();
                guard = next_guard;
                if *guard {
                    break;
                }
                if !timeout.timed_out() {
                    continue;
                }

                drop(guard);
                let zfs = ZeroTrustFs {
                    inner: Arc::clone(&debounce_inner),
                    debounce_thread: None,
                    transfer_limit: None,
                };
                let flush_result = {
                    // Consume the dirty marker only after taking the same gate
                    // used by fsync. Otherwise fsync could observe "clean" and
                    // return while this delayed write was still waiting.
                    let _persistence = debounce_inner.persistence_mutex.lock().unwrap();
                    zfs.flush_pending_state_locked(false)
                };
                if let Err(e) = flush_result {
                    eprintln!("zerotrust-drive: ERROR: debounce flush failed: {e}");
                }
                guard = debounce_inner.debounce_mutex.lock().unwrap();
            }
        });

        let zfs = Self {
            inner,
            debounce_thread: Some(debounce_thread),
            transfer_limit: None,
        };
        if zfs.inner.index_fingerprint.lock().unwrap().is_none() {
            let json = serialize_index_bounded(&zfs.inner.state.read().unwrap())
                .expect("failed to serialize index");
            zfs.persist_index(json)
                .expect("failed to write initial index");
        }
        zfs
    }

    /// Bound every FUSE READ and WRITE to `limit` bytes, for a transport that
    /// cannot carry larger messages (macFUSE's FSKit bridge).
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub(crate) fn limit_transfers(&mut self, limit: u32) {
        self.transfer_limit = Some(limit);
    }

    /// Commit a serialized index as the next generation. No state lock held.
    pub(crate) fn persist_index(&self, json: Vec<u8>) -> Result<(), std::io::Error> {
        self.inner.ensure_index_unchanged()?;
        self.inner
            .prospective_intent_may_be_durable
            .store(false, Ordering::Release);
        let previous = self.inner.store_commit.lock().unwrap().clone();
        let committed = store::commit_with_phase_pinned(
            &self.inner.base_path,
            &self.inner.key.read().unwrap(),
            &json,
            previous.as_ref(),
            &self.inner.kdf_fingerprint,
            &self.inner.namespace_pin,
        )
        .map_err(|failure| {
            self.inner
                .prospective_intent_may_be_durable
                .store(failure.own_intent_may_be_durable, Ordering::Release);
            if failure.recovery_required
                || failure.error.kind() == std::io::ErrorKind::AlreadyExists
            {
                self.inner.latch_persistence_failure(failure.error)
            } else {
                failure.error
            }
        })?;
        *self.inner.index_fingerprint.lock().unwrap() = Some(committed.root_fingerprint.clone());
        *self.inner.store_commit.lock().unwrap() = Some(committed);
        let root_path = self.inner.base_path.join(store::ROOT_FILE);
        if let Ok(metadata) = fs::metadata(root_path)
            && let Ok(mtime) = metadata.modified()
        {
            *self.inner.index_mtime.lock().unwrap() = Some(mtime);
        }
        if let Some(observer) = self.inner.commit_observer.get() {
            observer();
        }
        Ok(())
    }

    pub(crate) fn allocate_inode(state: &mut DiskIndex) -> u64 {
        let ino = state.next_inode;
        state.next_inode += 1;
        ino
    }

    fn inode_to_attr(ino: u64, entry: &InodeEntry) -> FileAttr {
        let time = |secs: u64| SystemTime::UNIX_EPOCH + Duration::from_secs(secs);
        FileAttr {
            ino: INodeNo(ino),
            size: entry.size,
            blocks: entry.size.div_ceil(512),
            atime: time(entry.atime_secs),
            mtime: time(entry.mtime_secs),
            ctime: time(entry.ctime_secs),
            crtime: time(entry.ctime_secs),
            kind: match entry.kind {
                InodeKind::File => FileType::RegularFile,
                InodeKind::Directory => FileType::Directory,
            },
            perm: entry.perm,
            nlink: entry.nlink,
            uid: entry.uid,
            gid: entry.gid,
            rdev: 0,
            blksize: BLKSIZE,
            flags: 0,
        }
    }

    pub(crate) fn find_child(state: &DiskIndex, parent: u64, name: &str) -> Option<u64> {
        state
            .child_names
            .get(&(parent, name) as &dyn ChildNameKey)
            .copied()
    }

    /// List directory `ino` from the FUSE readdir cookie `offset`, as
    /// `(inode, next offset, kind, name)` tuples in reply order.
    ///
    /// '.' and '..' keep the cookies 1 and 2. A child's cookie is its inode
    /// plus two rather than its position in `children`, because unlink,
    /// rmdir and rename shift later positions between two FUSE_READDIR
    /// calls: a positional cookie then resumes past live entries (so
    /// `remove_dir_all` hits ENOTEMPTY) or lists a renamed entry twice.
    /// Child inodes are at least 2, so child cookies never collide with the
    /// fixed ones, and children are emitted in ascending inode order so the
    /// cookie alone says where to resume. `children` itself is never
    /// reordered.
    pub(crate) fn readdir_entries(
        state: &DiskIndex,
        ino: u64,
        offset: u64,
    ) -> Result<Vec<(u64, u64, FileType, &str)>, fuser::Errno> {
        let parent_ino = match state.inodes.get(&ino) {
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
        let Some(children) = state.children.get(&ino) else {
            return Ok(entries);
        };
        let child_cookie = |child: &DirChild| child.inode.checked_add(2);
        let remaining: Vec<&DirChild> = if children.is_sorted_by_key(|child| child.inode) {
            let start = children.partition_point(|child| {
                child_cookie(child).is_some_and(|cookie| cookie <= offset)
            });
            children[start..].iter().collect()
        } else {
            let mut sorted: Vec<&DirChild> = children.iter().collect();
            sorted.sort_unstable_by_key(|child| child.inode);
            sorted
                .into_iter()
                .filter(|child| child_cookie(child).is_some_and(|cookie| cookie > offset))
                .collect()
        };
        entries.reserve(remaining.len());
        for child in remaining {
            let Some(cookie) = child_cookie(child) else {
                continue;
            };
            let kind = state
                .inodes
                .get(&child.inode)
                .map(|entry| match entry.kind {
                    InodeKind::File => FileType::RegularFile,
                    InodeKind::Directory => FileType::Directory,
                })
                .unwrap_or(FileType::RegularFile);
            entries.push((child.inode, cookie, kind, child.name.as_str()));
        }
        Ok(entries)
    }

    fn would_create_directory_cycle(state: &DiskIndex, source: u64, new_parent: u64) -> bool {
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
            let Some(entry) = state.inodes.get(&current) else {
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

    /// Open `ino` read-only without keeping its handle number.
    #[cfg(test)]
    pub(crate) fn open_inode(&self, ino: u64) -> std::io::Result<()> {
        self.open_inode_with_mode(ino, false).map(|_| ())
    }

    /// Open `ino`, tracking whether this handle was opened writable
    /// (`O_WRONLY`/`O_RDWR`) so clean open-file orphaning refuses to unlink or
    /// overwrite an inode while any writable handle remains open.
    pub(crate) fn open_inode_with_mode(&self, ino: u64, writable: bool) -> std::io::Result<u64> {
        let _persistence = self.inner.persistence_mutex.lock().unwrap();
        match self.inner.state.read().unwrap().inodes.get(&ino) {
            Some(entry) if entry.kind == InodeKind::File => {}
            Some(_) => return Err(std::io::Error::from_raw_os_error(libc::EISDIR)),
            None => return Err(std::io::Error::from_raw_os_error(libc::ENOENT)),
        }
        let fh = self.allocate_fh();
        *self
            .inner
            .open_counts
            .lock()
            .unwrap()
            .entry(ino)
            .or_insert(0) += 1;
        if writable {
            self.inner.writable_opens.lock().unwrap().record(fh, ino);
        }
        Ok(fh)
    }

    /// Drop one open reference. The last release persists pending changes.
    #[cfg(test)]
    pub(crate) fn release_inode(&self, ino: u64) -> std::io::Result<()> {
        self.release_inode_handle(ino, 0)
    }

    /// Drop one open reference associated with FUSE file handle `fh` (or `0`
    /// for handle-less unit-test releases). When the last handle to an
    /// orphaned inode closes, its in-memory tombstone is dropped.
    pub(crate) fn release_inode_handle(&self, ino: u64, fh: u64) -> std::io::Result<()> {
        let _persistence = self.inner.persistence_mutex.lock().unwrap();
        if fh != 0 {
            self.inner.writable_opens.lock().unwrap().release_handle(fh);
        }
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
        self.inner.writable_opens.lock().unwrap().clear_inode(ino);
        self.inner.orphan_inodes.write().unwrap().remove(&ino);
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

    fn overlay_needs_flush_for_range(
        &self,
        ino: u64,
        offset: u64,
        len: usize,
    ) -> std::io::Result<bool> {
        let end = offset
            .checked_add(len as u64)
            .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EFBIG))?;
        if end == offset {
            return Ok(false);
        }
        let first = offset / store::CHUNK_SIZE as u64;
        let last = (end - 1) / store::CHUNK_SIZE as u64;
        let overlay = self.inner.dirty_overlay.lock().unwrap();
        let missing = overlay.files.get(&ino).map_or_else(
            || (last - first + 1) as usize,
            |file| file.missing_chunks(first, last),
        );
        Ok(
            overlay.chunk_count.saturating_add(missing) > DIRTY_CHUNK_LIMIT
                || (!overlay.files.contains_key(&ino) && overlay.files.len() >= DIRTY_FILE_LIMIT),
        )
    }

    fn has_dirty_inode(&self, ino: u64) -> bool {
        self.inner
            .dirty_overlay
            .lock()
            .unwrap()
            .files
            .contains_key(&ino)
    }

    fn materialize_dirty_file(&self, dirty: &DirtyFile) -> std::io::Result<(String, u64)> {
        let key = *self.inner.key.read().unwrap();
        let namespace_pin = &self.inner.namespace_pin;
        let mut updates = Vec::with_capacity(dirty.chunks.len());
        for (&chunk_index, chunk) in &dirty.chunks {
            let offset = chunk_index
                .checked_mul(store::CHUNK_SIZE as u64)
                .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EFBIG))?;
            if offset >= dirty.logical_size {
                continue;
            }
            let len = usize::try_from(
                (dirty.logical_size - offset)
                    .min(chunk.len() as u64)
                    .min(store::CHUNK_SIZE as u64),
            )
            .map_err(|_| std::io::Error::from_raw_os_error(libc::EFBIG))?;
            updates.push(store::DirtyChunkUpdate {
                chunk_index,
                bytes: &chunk[..len],
                base_canonical_digest: dirty.base_chunk_digests.get(&chunk_index).copied(),
            });
        }
        store::write_file_chunks_with_pin(
            &self.inner.base_path,
            &key,
            &dirty.base_root,
            dirty.base_size,
            dirty.logical_size,
            dirty.discard_from,
            updates,
            store::ObjectDurability::Deferred,
            Some(namespace_pin),
        )
    }

    /// Read a v2 range through the pending overlay. One bounded response and
    /// the globally bounded dirty slots are the only plaintext allocations;
    /// complete file size never controls memory use.
    pub(crate) fn read_inode_range(
        &self,
        ino: u64,
        offset: u64,
        requested: usize,
    ) -> std::io::Result<Vec<u8>> {
        if requested > store::MAX_FUSE_READ_SIZE {
            return Err(std::io::Error::from_raw_os_error(libc::EFBIG));
        }
        let _persistence = self.inner.persistence_mutex.lock().unwrap();
        let (encoded_root, logical_size, is_orphan) = {
            let state = self.inner.state.read().unwrap();
            if let Some(entry) = state.inodes.get(&ino) {
                if entry.kind != InodeKind::File {
                    return Err(std::io::Error::from_raw_os_error(libc::EISDIR));
                }
                (entry.disk_filename.clone(), entry.size, false)
            } else {
                let orphans = self.inner.orphan_inodes.read().unwrap();
                let entry = orphans
                    .get(&ino)
                    .ok_or_else(|| std::io::Error::from_raw_os_error(libc::ENOENT))?;
                if entry.kind != InodeKind::File {
                    return Err(std::io::Error::from_raw_os_error(libc::EISDIR));
                }
                (entry.disk_filename.clone(), entry.size, true)
            }
        };
        let response_len =
            usize::try_from(logical_size.saturating_sub(offset).min(requested as u64))
                .map_err(|_| std::io::Error::from_raw_os_error(libc::EFBIG))?;
        if response_len == 0 {
            return Ok(Vec::new());
        }
        let key = *self.inner.key.read().unwrap();
        let namespace_pin = &self.inner.namespace_pin;
        if is_orphan {
            return store::read_file_range_with_pin_and_cache(
                &self.inner.base_path,
                &key,
                &encoded_root,
                logical_size,
                offset,
                response_len,
                Some(namespace_pin),
                Some(&self.inner.read_cache),
            );
        }

        let overlay = self.inner.dirty_overlay.lock().unwrap();
        let Some(dirty) = overlay.files.get(&ino) else {
            return store::read_file_range_with_pin_and_cache(
                &self.inner.base_path,
                &key,
                &encoded_root,
                logical_size,
                offset,
                response_len,
                Some(namespace_pin),
                Some(&self.inner.read_cache),
            );
        };
        if dirty.base_root != encoded_root || dirty.logical_size != logical_size {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("v2 dirty overlay for inode {ino} does not match indexed state"),
            ));
        }

        let visible_base = dirty.visible_base_size();
        let base_len =
            usize::try_from(visible_base.saturating_sub(offset).min(response_len as u64))
                .map_err(|_| std::io::Error::from_raw_os_error(libc::EFBIG))?;
        let mut result = if base_len == 0 {
            Vec::new()
        } else {
            store::read_file_range_with_pin_and_cache(
                &self.inner.base_path,
                &key,
                &dirty.base_root,
                dirty.base_size,
                offset,
                base_len,
                Some(namespace_pin),
                Some(&self.inner.read_cache),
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
        let old_size = {
            let state = self.inner.state.read().unwrap();
            match state.inodes.get(&ino) {
                Some(e) if e.kind == InodeKind::File => e.size,
                Some(_) => return Err(std::io::Error::from_raw_os_error(libc::EISDIR)),
                None => {
                    if self.inner.orphan_inodes.read().unwrap().contains_key(&ino) {
                        return Err(std::io::Error::from_raw_os_error(libc::EBADF));
                    }
                    return Err(std::io::Error::from_raw_os_error(libc::ENOENT));
                }
            }
        };
        if old_size == new_size {
            if let Some(entry) = self.inner.state.write().unwrap().inodes.get_mut(&ino) {
                entry.mtime_secs = now_secs();
            }
            self.mark_inode_dirty(ino);
            return Ok(());
        }
        let needs_flush = {
            let overlay = self.inner.dirty_overlay.lock().unwrap();
            !overlay.files.contains_key(&ino) && overlay.files.len() >= DIRTY_FILE_LIMIT
        };
        if needs_flush {
            self.flush_pending_state_locked(false)?;
        }
        let (disk_filename, old_size) = {
            let state = self.inner.state.read().unwrap();
            let entry = state
                .inodes
                .get(&ino)
                .ok_or_else(|| std::io::Error::from_raw_os_error(libc::ENOENT))?;
            (entry.disk_filename.clone(), entry.size)
        };
        let new_logical_size = {
            let mut overlay = self.inner.dirty_overlay.lock().unwrap();
            let dirty = overlay
                .files
                .entry(ino)
                .or_insert_with(|| DirtyFile::new(disk_filename.clone(), old_size));
            if dirty.base_root != disk_filename || dirty.logical_size != old_size {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("v2 dirty overlay for inode {ino} does not match indexed state"),
                ));
            }
            let removed = dirty.truncate(new_size);
            let logical_size = dirty.logical_size;
            overlay.chunk_count = overlay.chunk_count.saturating_sub(removed);
            logical_size
        };
        let mut state = self.inner.state.write().unwrap();
        let entry = state
            .inodes
            .get_mut(&ino)
            .ok_or_else(|| std::io::Error::from_raw_os_error(libc::ENOENT))?;
        entry.size = new_logical_size;
        entry.mtime_secs = now_secs();
        drop(state);
        self.mark_inode_dirty(ino);
        Ok(())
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
        {
            let state = self.inner.state.read().unwrap();
            let entry = match state.inodes.get(&ino) {
                Some(entry) => entry,
                None => {
                    if self.inner.orphan_inodes.read().unwrap().contains_key(&ino) {
                        return Err(std::io::Error::from_raw_os_error(libc::EBADF));
                    }
                    return Err(std::io::Error::from_raw_os_error(libc::ENOENT));
                }
            };
            if entry.kind != InodeKind::File {
                return Err(std::io::Error::from_raw_os_error(libc::EISDIR));
            }
            if self
                .inner
                .open_counts
                .lock()
                .unwrap()
                .get(&ino)
                .copied()
                .unwrap_or(0)
                == 0
            {
                return Err(std::io::Error::from_raw_os_error(libc::EBADF));
            }
        }
        if self.overlay_needs_flush_for_range(ino, offset, data.len())? {
            self.flush_pending_state_locked(false)?;
        }
        let (encoded_root, old_size) = {
            let state = self.inner.state.read().unwrap();
            let entry = state
                .inodes
                .get(&ino)
                .ok_or_else(|| std::io::Error::from_raw_os_error(libc::ENOENT))?;
            if entry.kind != InodeKind::File {
                return Err(std::io::Error::from_raw_os_error(libc::EISDIR));
            }
            if self
                .inner
                .open_counts
                .lock()
                .unwrap()
                .get(&ino)
                .copied()
                .unwrap_or(0)
                == 0
            {
                return Err(std::io::Error::from_raw_os_error(libc::EBADF));
            }
            (entry.disk_filename.clone(), entry.size)
        };
        let key = *self.inner.key.read().unwrap();
        let new_size = {
            let mut overlay = self.inner.dirty_overlay.lock().unwrap();
            let dirty = overlay
                .files
                .entry(ino)
                .or_insert_with(|| DirtyFile::new(encoded_root.clone(), old_size));
            if dirty.base_root != encoded_root || dirty.logical_size != old_size {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("v2 dirty overlay for inode {ino} does not match indexed state"),
                ));
            }
            let inserted = dirty.write(
                &self.inner.base_path,
                &key,
                offset,
                data,
                Some(&self.inner.namespace_pin),
                Some(&self.inner.read_cache),
            )?;
            let logical_size = dirty.logical_size;
            overlay.chunk_count = overlay
                .chunk_count
                .checked_add(inserted)
                .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EFBIG))?;
            logical_size
        };
        let mut state = self.inner.state.write().unwrap();
        let entry = state
            .inodes
            .get_mut(&ino)
            .ok_or_else(|| std::io::Error::from_raw_os_error(libc::ENOENT))?;
        entry.size = new_size;
        entry.mtime_secs = now_secs();
        drop(state);
        self.mark_inode_dirty(ino);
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
            state.inodes.contains_key(&ino)
                || self.inner.orphan_inodes.read().unwrap().contains_key(&ino)
        };
        let read_only =
            self.inner.read_only.load(Ordering::SeqCst) || self.inner.persistence_error().is_some();
        check_access(exists, read_only, mask)
    }

    /// Persist pending changes for `ino` on FUSE `flush`.
    /// Skips committing a full generation when `ino` has no dirty content and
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

    /// Report whether `ino` itself has uncommitted content or metadata changes.
    /// Caller must hold `persistence_mutex`.
    fn inode_has_pending_changes_locked(&self, ino: u64) -> bool {
        self.has_dirty_inode(ino)
            || self
                .inner
                .pending_metadata_inodes
                .lock()
                .unwrap()
                .contains(&ino)
    }

    /// Durably persist an inode's dirty open content and pending metadata.
    /// A clean fsync is a no-op because the last committed generation is
    /// already durable; re-encrypting it would create needless cloud churn.
    /// Backs the FUSE `fsync` handler.
    pub(crate) fn fsync_inode(&self, ino: u64) -> std::io::Result<()> {
        let _persistence = self
            .inner
            .persistence_mutex
            .lock()
            .map_err(|_| std::io::Error::other("persistence gate is poisoned"))?;
        let is_orphan = {
            let state = self.inner.state.read().unwrap();
            if state.inodes.contains_key(&ino) {
                false
            } else if self.inner.orphan_inodes.read().unwrap().contains_key(&ino) {
                true
            } else {
                return Err(std::io::Error::from_raw_os_error(libc::ENOENT));
            }
        };
        if is_orphan {
            if let Some(error) = self.inner.persistence_error() {
                return Err(error);
            }
            return Ok(());
        }
        self.flush_pending_state_locked(false)
    }

    /// Mark the index as dirty so the debounce thread will flush it soon.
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
        self.inner.debounce_notify.notify_one();
    }

    fn mark_inode_dirty(&self, ino: u64) {
        self.inner
            .pending_metadata_inodes
            .lock()
            .unwrap()
            .insert(ino);
        self.mark_dirty();
    }

    fn mark_inodes_dirty(&self, inos: &[u64]) {
        {
            let mut pending = self.inner.pending_metadata_inodes.lock().unwrap();
            for &ino in inos {
                pending.insert(ino);
            }
        }
        self.mark_dirty();
    }

    /// Write every dirty file's objects before committing the index that
    /// describes them. Caller must hold `persistence_mutex`.
    fn flush_state_locked(&self) -> Result<(), std::io::Error> {
        // Refuse a conflicting cloud generation before writing any object.
        // Publication repeats this immediately before exchanging the root.
        self.inner.ensure_index_unchanged()?;
        let mut prospective = self.inner.state.read().unwrap().clone();
        let mut overlay = self.inner.dirty_overlay.lock().unwrap();
        for (&ino, dirty) in &overlay.files {
            let entry = prospective.inodes.get(&ino).ok_or_else(|| {
                self.inner.latch_persistence_failure(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("v2 dirty inode {ino} is missing from the prospective index"),
                ))
            })?;
            if entry.kind != InodeKind::File
                || entry.disk_filename != dirty.base_root
                || entry.size != dirty.logical_size
            {
                return Err(self.inner.latch_persistence_failure(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("v2 dirty overlay for inode {ino} does not match indexed state"),
                )));
            }
        }
        for (&ino, dirty) in &overlay.files {
            let (root, size) = self.materialize_dirty_file(dirty).map_err(|error| {
                if error.kind() == std::io::ErrorKind::AlreadyExists {
                    self.inner.latch_persistence_failure(error)
                } else {
                    error
                }
            })?;
            let entry = prospective.inodes.get_mut(&ino).ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("v2 dirty inode {ino} disappeared while materializing"),
                )
            })?;
            entry.disk_filename = root;
            entry.size = size;
        }
        let index_json = serialize_index_bounded(&prospective).map_err(|error| {
            if error.kind() == std::io::ErrorKind::InvalidData {
                self.inner.latch_persistence_failure(error)
            } else {
                error
            }
        })?;
        self.persist_index(index_json)?;
        prospective.rebuild_child_names();
        *self.inner.state.write().unwrap() = prospective;
        overlay.clear();
        Ok(())
    }

    /// Flush pending content/index state, or force an index sync for fsync.
    /// Caller must hold `persistence_mutex`.
    fn flush_pending_state_locked(&self, force: bool) -> Result<(), std::io::Error> {
        self.inner
            .prospective_intent_may_be_durable
            .store(false, Ordering::Release);
        if let Some(error) = self.inner.persistence_error() {
            return Err(error);
        }
        let had_index_dirty = self.inner.index_dirty.swap(false, Ordering::AcqRel);
        let has_dirty_content = !self.inner.dirty_overlay.lock().unwrap().files.is_empty();
        if !force && !had_index_dirty && !has_dirty_content {
            self.inner.pending_metadata_inodes.lock().unwrap().clear();
            *self.inner.dirty_timing.lock().unwrap() = None;
            return Ok(());
        }
        if let Err(e) = self.flush_state_locked() {
            self.inner.index_dirty.store(true, Ordering::Release);
            if self.inner.persistence_error().is_none() {
                *self.inner.dirty_timing.lock().unwrap() = Some(DirtyTiming::new(Instant::now()));
                self.inner.debounce_notify.notify_one();
            }
            return Err(e);
        }
        self.inner.pending_metadata_inodes.lock().unwrap().clear();
        *self.inner.dirty_timing.lock().unwrap() = None;
        Ok(())
    }

    /// Create a regular file entry without opening it (backs FUSE `mknod`).
    fn mknod_name(
        &self,
        parent: u64,
        name_str: &str,
        mode: u32,
        owner: fuser::Owner,
    ) -> std::io::Result<(u64, FileAttr)> {
        // mode_t is u16 on macOS and u32 on Linux, so the casts matter on one
        // platform and are no-ops on the other.
        #[allow(clippy::unnecessary_cast)]
        let (format_mask, regular) = (libc::S_IFMT as u32, libc::S_IFREG as u32);
        let file_type = mode & format_mask;
        if file_type != regular && file_type != 0 {
            return Err(std::io::Error::from_raw_os_error(libc::ENOSYS));
        }
        if name_str.len() > NAME_MAX {
            return Err(std::io::Error::from_raw_os_error(libc::ENAMETOOLONG));
        }
        let persistence = self.inner.persistence_mutex.lock().unwrap();
        self.inner.ensure_writable()?;
        let (ino, attr) = {
            let mut state = self.inner.state.write().unwrap();
            match state.inodes.get(&parent) {
                Some(e) if e.kind == InodeKind::Directory => {}
                _ => return Err(std::io::Error::from_raw_os_error(libc::ENOTDIR)),
            }
            if Self::find_child(&state, parent, name_str).is_some() {
                return Err(std::io::Error::from_raw_os_error(libc::EEXIST));
            }
            let ino = Self::allocate_inode(&mut state);
            let now = now_secs();
            let entry = InodeEntry {
                name: name_str.to_string(),
                kind: InodeKind::File,
                disk_filename: String::new(),
                size: 0,
                perm: (mode & 0o7777) as u16,
                // fuser 0.19 passes the kernel-chosen Owner directly for inode
                // creation (matching the caller on non-idmapped single-user mounts).
                uid: owner.uid,
                gid: owner.gid,
                atime_secs: now,
                mtime_secs: now,
                ctime_secs: now,
                nlink: 1,
                parent,
            };
            let attr = Self::inode_to_attr(ino, &entry);
            state.inodes.insert(ino, entry);
            state.insert_child(parent, name_str.to_string(), ino);
            (ino, attr)
        };
        self.mark_inodes_dirty(&[ino, parent]);
        drop(persistence);
        Ok((ino, attr))
    }

    /// Create and open a regular file entry (backs FUSE `create`).
    fn create_name(
        &self,
        parent: u64,
        name_str: &str,
        mode: u32,
        flags: i32,
        owner: fuser::Owner,
    ) -> std::io::Result<(u64, FileAttr, u64)> {
        if name_str.len() > NAME_MAX {
            return Err(std::io::Error::from_raw_os_error(libc::ENAMETOOLONG));
        }
        let persistence = self.inner.persistence_mutex.lock().unwrap();
        self.inner.ensure_writable()?;

        let (ino, attr) = {
            let mut state = self.inner.state.write().unwrap();
            match state.inodes.get(&parent) {
                Some(e) if e.kind == InodeKind::Directory => {}
                _ => return Err(std::io::Error::from_raw_os_error(libc::ENOTDIR)),
            }
            if Self::find_child(&state, parent, name_str).is_some() {
                return Err(std::io::Error::from_raw_os_error(libc::EEXIST));
            }
            let ino = Self::allocate_inode(&mut state);
            let now = now_secs();
            let entry = InodeEntry {
                name: name_str.to_string(),
                kind: InodeKind::File,
                disk_filename: String::new(),
                size: 0,
                perm: (mode & 0o7777) as u16,
                // fuser 0.19 passes the kernel-chosen Owner directly for inode
                // creation (matching the caller on non-idmapped single-user mounts).
                uid: owner.uid,
                gid: owner.gid,
                atime_secs: now,
                mtime_secs: now,
                ctime_secs: now,
                nlink: 1,
                parent,
            };
            let attr = Self::inode_to_attr(ino, &entry);
            state.inodes.insert(ino, entry);
            state.insert_child(parent, name_str.to_string(), ino);
            (ino, attr)
        };
        let fh = self.allocate_fh();
        let writable = fuser::OpenFlags(flags).acc_mode() != fuser::OpenAccMode::O_RDONLY;
        // create returns an open file handle — count it so the matching
        // release persists+evicts at the right time (refcount model).
        *self
            .inner
            .open_counts
            .lock()
            .unwrap()
            .entry(ino)
            .or_insert(0) += 1;
        if writable {
            self.inner.writable_opens.lock().unwrap().record(fh, ino);
        }
        self.mark_inodes_dirty(&[ino, parent]);
        drop(persistence);
        Ok((ino, attr, fh))
    }

    /// Create a directory entry (backs FUSE `mkdir`).
    fn mkdir_name(
        &self,
        parent: u64,
        name_str: &str,
        mode: u32,
        owner: fuser::Owner,
    ) -> std::io::Result<(u64, FileAttr)> {
        if name_str.len() > NAME_MAX {
            return Err(std::io::Error::from_raw_os_error(libc::ENAMETOOLONG));
        }
        let persistence = self.inner.persistence_mutex.lock().unwrap();
        self.inner.ensure_writable()?;

        let (ino, attr) = {
            let mut state = self.inner.state.write().unwrap();
            match state.inodes.get(&parent) {
                Some(e) if e.kind == InodeKind::Directory => {}
                _ => return Err(std::io::Error::from_raw_os_error(libc::ENOTDIR)),
            }
            if Self::find_child(&state, parent, name_str).is_some() {
                return Err(std::io::Error::from_raw_os_error(libc::EEXIST));
            }
            let ino = Self::allocate_inode(&mut state);
            let now = now_secs();
            let entry = InodeEntry {
                name: name_str.to_string(),
                kind: InodeKind::Directory,
                disk_filename: String::new(),
                size: 0,
                perm: (mode & 0o7777) as u16,
                // fuser 0.19 passes the kernel-chosen Owner directly for inode
                // creation (matching the caller on non-idmapped single-user mounts).
                uid: owner.uid,
                gid: owner.gid,
                atime_secs: now,
                mtime_secs: now,
                ctime_secs: now,
                nlink: 2,
                parent,
            };
            let attr = Self::inode_to_attr(ino, &entry);
            state.inodes.insert(ino, entry);
            state.children.insert(ino, Vec::new());
            state.insert_child(parent, name_str.to_string(), ino);
            if let Some(p) = state.inodes.get_mut(&parent) {
                p.nlink += 1;
            }
            (ino, attr)
        };
        self.mark_inodes_dirty(&[ino, parent]);
        drop(persistence);
        Ok((ino, attr))
    }

    /// Remove an empty directory entry (backs FUSE `rmdir`).
    fn rmdir_name(&self, parent: u64, name_str: &str) -> std::io::Result<()> {
        let persistence = self.inner.persistence_mutex.lock().unwrap();
        self.inner.ensure_writable()?;
        let ino = {
            let mut state = self.inner.state.write().unwrap();
            let ino = Self::find_child(&state, parent, name_str)
                .ok_or_else(|| std::io::Error::from_raw_os_error(libc::ENOENT))?;
            match state.inodes.get(&ino) {
                Some(e) if e.kind == InodeKind::Directory => {}
                _ => return Err(std::io::Error::from_raw_os_error(libc::ENOTDIR)),
            }
            if state.children.get(&ino).is_some_and(|ch| !ch.is_empty()) {
                return Err(std::io::Error::from_raw_os_error(libc::ENOTEMPTY));
            }
            state.inodes.remove(&ino);
            state.remove_directory_children(ino);
            state.remove_child_by_inode(parent, ino);
            if let Some(p) = state.inodes.get_mut(&parent) {
                p.nlink = p.nlink.saturating_sub(1);
            }
            ino
        };
        self.inner
            .pending_metadata_inodes
            .lock()
            .unwrap()
            .remove(&ino);
        self.mark_inode_dirty(parent);
        drop(persistence);
        Ok(())
    }

    /// Perform an unlink as one testable namespace mutation. Clean read-only
    /// open files move into the in-memory `orphan_inodes` table so open handles
    /// keep serving immutable reads and `getattr` until their last `release`.
    /// Dirty files and files with an open writable handle remain fail-closed
    /// with `EBUSY`. Persistence is deferred via `mark_dirty` because unlinking
    /// deletes no immutable backing object.
    fn unlink_name(&self, parent: u64, name: &str) -> Result<(), std::io::Error> {
        let _persistence = self.inner.persistence_mutex.lock().unwrap();
        self.inner.ensure_writable()?;
        let (ino, orphan) = {
            let mut state = self.inner.state.write().unwrap();
            match state.inodes.get(&parent) {
                Some(entry) if entry.kind == InodeKind::Directory => {}
                _ => return Err(std::io::Error::from_raw_os_error(libc::ENOTDIR)),
            }
            let ino = Self::find_child(&state, parent, name)
                .ok_or_else(|| std::io::Error::from_raw_os_error(libc::ENOENT))?;
            match state.inodes.get(&ino) {
                Some(entry) if entry.kind == InodeKind::File => {}
                Some(_) => return Err(std::io::Error::from_raw_os_error(libc::EISDIR)),
                None => return Err(std::io::Error::from_raw_os_error(libc::EIO)),
            }
            let open_count = self
                .inner
                .open_counts
                .lock()
                .unwrap()
                .get(&ino)
                .copied()
                .unwrap_or(0);
            let is_dirty = self.has_dirty_inode(ino);
            let has_writable_open = self.inner.writable_opens.lock().unwrap().has_writable(ino);
            let orphan = if open_count > 0 {
                if !is_dirty && !has_writable_open {
                    true
                } else {
                    return Err(std::io::Error::from_raw_os_error(libc::EBUSY));
                }
            } else if is_dirty {
                return Err(std::io::Error::from_raw_os_error(libc::EBUSY));
            } else {
                false
            };
            let removed_entry = state.inodes.remove(&ino);
            state.remove_child_by_inode(parent, ino);
            if orphan && let Some(mut entry) = removed_entry {
                entry.nlink = 0;
                entry.ctime_secs = now_secs();
                self.inner.orphan_inodes.write().unwrap().insert(ino, entry);
            }
            (ino, orphan)
        };
        self.inner
            .pending_metadata_inodes
            .lock()
            .unwrap()
            .remove(&ino);
        self.mark_inode_dirty(parent);
        if !orphan {
            self.forget_removed_inode(ino);
        }
        Ok(())
    }

    /// Drop every in-memory trace of an inode that left the namespace without
    /// an open reader.
    fn forget_removed_inode(&self, ino: u64) {
        self.inner.open_counts.lock().unwrap().remove(&ino);
        self.inner.writable_opens.lock().unwrap().clear_inode(ino);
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
    /// immediately even when its old file root is empty, so no acknowledged
    /// overwrite depends only on debounce timing. Overwriting a clean read-only
    /// open file moves the replaced inode into `orphan_inodes` so open
    /// readers keep seeing its immutable snapshot until their last `release`.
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
        self.inner.ensure_writable()?;
        let (ino, overwritten_ino, previous_state, orphan_overwritten) = {
            let mut state = self.inner.state.write().unwrap();
            match state.inodes.get(&parent) {
                Some(entry) if entry.kind == InodeKind::Directory => {}
                _ => return Err(std::io::Error::from_raw_os_error(libc::ENOTDIR)),
            }
            match state.inodes.get(&newparent) {
                Some(entry) if entry.kind == InodeKind::Directory => {}
                _ => return Err(std::io::Error::from_raw_os_error(libc::ENOTDIR)),
            }
            let ino = Self::find_child(&state, parent, name)
                .ok_or_else(|| std::io::Error::from_raw_os_error(libc::ENOENT))?;
            let source_kind = state
                .inodes
                .get(&ino)
                .map(|entry| entry.kind.clone())
                .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EIO))?;
            if source_kind == InodeKind::Directory
                && Self::would_create_directory_cycle(&state, ino, newparent)
            {
                return Err(std::io::Error::from_raw_os_error(libc::EINVAL));
            }
            let mut overwritten = None;
            let mut orphan_existing = false;
            if let Some(existing) = Self::find_child(&state, newparent, newname) {
                if no_replace {
                    return Err(std::io::Error::from_raw_os_error(libc::EEXIST));
                }
                if existing == ino {
                    return Ok(());
                }
                let target = state
                    .inodes
                    .get(&existing)
                    .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EIO))?;
                match (&source_kind, &target.kind) {
                    (InodeKind::File, InodeKind::Directory) => {
                        return Err(std::io::Error::from_raw_os_error(libc::EISDIR));
                    }
                    (InodeKind::Directory, InodeKind::File) => {
                        return Err(std::io::Error::from_raw_os_error(libc::ENOTDIR));
                    }
                    _ => {}
                }
                if target.kind == InodeKind::Directory
                    && state
                        .children
                        .get(&existing)
                        .is_some_and(|children| !children.is_empty())
                {
                    return Err(std::io::Error::from_raw_os_error(libc::ENOTEMPTY));
                }
                let existing_open_count = self
                    .inner
                    .open_counts
                    .lock()
                    .unwrap()
                    .get(&existing)
                    .copied()
                    .unwrap_or(0);
                let existing_dirty = self.has_dirty_inode(existing);
                let existing_writable_open = self
                    .inner
                    .writable_opens
                    .lock()
                    .unwrap()
                    .has_writable(existing);
                orphan_existing = if existing_open_count > 0 {
                    if target.kind == InodeKind::File && !existing_dirty && !existing_writable_open
                    {
                        true
                    } else {
                        return Err(std::io::Error::from_raw_os_error(libc::EBUSY));
                    }
                } else if existing_dirty {
                    return Err(std::io::Error::from_raw_os_error(libc::EBUSY));
                } else {
                    false
                };
                overwritten = Some(existing);
            }
            let previous_state = overwritten.map(|_| state.clone());
            if let Some(existing) = overwritten {
                let target_was_directory = state
                    .inodes
                    .get(&existing)
                    .is_some_and(|entry| entry.kind == InodeKind::Directory);
                let removed_entry = state.inodes.remove(&existing);
                if target_was_directory {
                    state.remove_directory_children(existing);
                    if let Some(parent_entry) = state.inodes.get_mut(&newparent) {
                        parent_entry.nlink = parent_entry.nlink.saturating_sub(1);
                    }
                }
                state.remove_child_by_inode(newparent, existing);
                if orphan_existing && let Some(mut entry) = removed_entry {
                    entry.nlink = 0;
                    entry.ctime_secs = now_secs();
                    self.inner
                        .orphan_inodes
                        .write()
                        .unwrap()
                        .insert(existing, entry);
                }
            }
            state.remove_child_by_inode(parent, ino);
            state.insert_child(newparent, newname.to_string(), ino);
            if source_kind == InodeKind::Directory && parent != newparent {
                if let Some(old_parent) = state.inodes.get_mut(&parent) {
                    old_parent.nlink = old_parent.nlink.saturating_sub(1);
                }
                if let Some(new_parent) = state.inodes.get_mut(&newparent) {
                    new_parent.nlink = new_parent.nlink.saturating_add(1);
                }
            }
            if let Some(entry) = state.inodes.get_mut(&ino) {
                entry.name = newname.to_string();
                entry.parent = newparent;
                entry.ctime_secs = now_secs();
            }
            (ino, overwritten, previous_state, orphan_existing)
        };
        if overwritten_ino.is_some() {
            if let Err(error) = self.flush_pending_state_locked(true) {
                if !self
                    .inner
                    .prospective_intent_may_be_durable
                    .swap(false, Ordering::AcqRel)
                {
                    let mut previous =
                        previous_state.expect("overwrite rename retains rollback state");
                    previous.rebuild_child_names();
                    let mut state = self.inner.state.write().unwrap();
                    *state = previous;
                    if orphan_overwritten && let Some(existing) = overwritten_ino {
                        self.inner.orphan_inodes.write().unwrap().remove(&existing);
                    }
                } else if let Some(existing) = overwritten_ino {
                    if !orphan_overwritten {
                        self.forget_removed_inode(existing);
                    }
                    self.inner
                        .pending_metadata_inodes
                        .lock()
                        .unwrap()
                        .remove(&existing);
                }
                return Err(error);
            }
        } else {
            self.mark_inodes_dirty(&[ino, parent, newparent]);
        }
        if let Some(existing) = overwritten_ino {
            if !orphan_overwritten {
                self.forget_removed_inode(existing);
            }
            self.inner
                .pending_metadata_inodes
                .lock()
                .unwrap()
                .remove(&existing);
        }
        Ok(())
    }

    /// Read attributes for `ino`, falling back to `orphan_inodes` for clean
    /// open files that were unlinked or overwritten by rename.
    pub(crate) fn getattr_inode(&self, ino: u64) -> std::io::Result<FileAttr> {
        let state = self.inner.state.read().unwrap();
        if let Some(entry) = state.inodes.get(&ino) {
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
        mode: Option<u32>,
        uid: Option<u32>,
        gid: Option<u32>,
        size: Option<u64>,
        atime: Option<fuser::TimeOrNow>,
        mtime: Option<fuser::TimeOrNow>,
    ) -> std::io::Result<FileAttr> {
        let _persistence = self.inner.persistence_mutex.lock().unwrap();
        self.inner.ensure_writable()?;
        if let Some(new_size) = size {
            // Validate and persist/dirty the content before publishing the new
            // size. A missing non-empty backing blob must not become zero data.
            self.truncate_inode_locked(ino, new_size)?;
        }
        let apply_metadata = |entry: &mut InodeEntry| {
            if let Some(m) = mode {
                entry.perm = (m & 0o7777) as u16;
            }
            if let Some(u) = uid {
                entry.uid = u;
            }
            if let Some(g) = gid {
                entry.gid = g;
            }
            let now = now_secs();
            if let Some(atime) = atime {
                entry.atime_secs = resolve_time_or_now(atime, now);
            }
            if let Some(mtime) = mtime {
                entry.mtime_secs = resolve_time_or_now(mtime, now);
            }
            entry.ctime_secs = now;
            Self::inode_to_attr(ino, entry)
        };
        let (attr, persisted) = {
            let mut state = self.inner.state.write().unwrap();
            if let Some(entry) = state.inodes.get_mut(&ino) {
                (apply_metadata(entry), true)
            } else if let Some(entry) = self.inner.orphan_inodes.write().unwrap().get_mut(&ino) {
                (apply_metadata(entry), false)
            } else {
                return Err(std::io::Error::from_raw_os_error(libc::ENOENT));
            }
        };
        if persisted {
            self.mark_inode_dirty(ino);
        }
        Ok(attr)
    }

    /// Serialize a complete commit against other persistence operations.
    #[cfg(test)]
    pub(crate) fn flush_state(&self) -> Result<(), std::io::Error> {
        let _persistence = self.inner.persistence_mutex.lock().unwrap();
        self.flush_pending_state_locked(true)
    }

    /// Remove wall-clock scheduling from tests that require deterministic
    /// flush ownership. The caller must explicitly fsync or release every
    /// accepted mutation because Drop no longer owns a worker to stop.
    #[cfg(test)]
    pub(crate) fn stop_debounce_thread_for_test(&mut self) {
        let Some(handle) = self.debounce_thread.take() else {
            return;
        };
        {
            let mut stop = self.inner.debounce_mutex.lock().unwrap();
            *stop = true;
            self.inner.debounce_notify.notify_one();
        }
        handle
            .join()
            .expect("debounce test worker must stop cleanly");
    }
}

impl Drop for ZeroTrustFs {
    fn drop(&mut self) {
        let Some(handle) = self.debounce_thread.take() else {
            return;
        };
        {
            let mut stop = self.inner.debounce_mutex.lock().unwrap();
            *stop = true;
            self.inner.debounce_notify.notify_one();
        }
        if handle.join().is_err() {
            eprintln!("zerotrust-drive: ERROR: debounce thread panicked during shutdown");
        }
        let result = {
            let _persistence = self.inner.persistence_mutex.lock().unwrap();
            self.flush_pending_state_locked(false)
        };
        if let Err(e) = result {
            eprintln!("zerotrust-drive: ERROR: failed to persist filesystem on drop: {e}");
        }
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn resolve_time_or_now(time: fuser::TimeOrNow, now: u64) -> u64 {
    match time {
        fuser::TimeOrNow::Now => now,
        fuser::TimeOrNow::SpecificTime(t) => t
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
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
        let (max_write, max_readahead) = transfer_bounds(self.transfer_limit);
        config.set_max_write(max_write).map_err(|allowed| {
            std::io::Error::other(format!(
                "kernel rejected bounded write size {max_write} (allowed {allowed})"
            ))
        })?;
        if let Err(maximum) = config.set_max_readahead(max_readahead) {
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

    fn destroy(&mut self) {
        let _call = crate::telemetry::FuseCall::begin(crate::telemetry::FuseOp::Destroy);
        // Stop the debounce thread first
        {
            let mut stop = self.inner.debounce_mutex.lock().unwrap();
            *stop = true;
            self.inner.debounce_notify.notify_one();
        }
        if let Some(handle) = self.debounce_thread.take()
            && handle.join().is_err()
        {
            eprintln!("zerotrust-drive: ERROR: debounce thread panicked during shutdown");
        }

        // Commit only pending state. A clean unmount must not rotate the index's
        // random AEAD nonce and force an otherwise needless cloud upload.
        let result = {
            let _persistence = self.inner.persistence_mutex.lock().unwrap();
            self.flush_pending_state_locked(false)
        };
        if let Err(e) = result {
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
        if let Some(ino) = Self::find_child(&state, parent.0, name_str)
            && let Some(entry) = state.inodes.get(&ino)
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
        mode: Option<u32>,
        uid: Option<u32>,
        gid: Option<u32>,
        size: Option<u64>,
        atime: Option<fuser::TimeOrNow>,
        mtime: Option<fuser::TimeOrNow>,
        _ctime: Option<SystemTime>,
        _fh: Option<FileHandle>,
        _crtime: Option<SystemTime>,
        _chgtime: Option<SystemTime>,
        _bkuptime: Option<SystemTime>,
        _flags: Option<fuser::BsdFileFlags>,
        // FUSE_HANDLE_KILLPRIV_V2 is not negotiated, so the kernel clears suid/sgid itself.
        _kill_suid_gid: bool,
        reply: ReplyAttr,
    ) {
        let call = crate::telemetry::FuseCall::begin(crate::telemetry::FuseOp::Setattr);
        if self.inner.read_only.load(Ordering::Relaxed) {
            reply.error(call.fail(fuser::Errno::EROFS));
            return;
        }
        match self.setattr_inode(ino.0, mode, uid, gid, size, atime, mtime) {
            Ok(attr) => reply.attr(&TTL, &attr),
            Err(error) => reply.error(call.fail(io_to_errno(&error))),
        }
    }

    fn open(
        &self,
        _req: &Request,
        ino: INodeNo,
        flags: fuser::OpenFlags,
        // FUSE_HANDLE_KILLPRIV_V2 is not negotiated, so the kernel clears suid/sgid itself.
        _kill_suid_gid: bool,
        reply: ReplyOpen,
    ) {
        let call = crate::telemetry::FuseCall::begin(crate::telemetry::FuseOp::Open);
        let writable = flags.acc_mode() != fuser::OpenAccMode::O_RDONLY;
        match self.open_inode_with_mode(ino.0, writable) {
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
        match self.release_inode_handle(ino.0, fh.0) {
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
        mode: u32,
        _umask: u32,
        _rdev: u32,
        owner: fuser::Owner,
        reply: ReplyEntry,
    ) {
        let call = crate::telemetry::FuseCall::begin(crate::telemetry::FuseOp::Mknod);
        if self.inner.read_only.load(Ordering::Relaxed) {
            reply.error(call.fail(fuser::Errno::EROFS));
            return;
        }
        trace!(
            "FUSE: mknod parent={} name={:?} mode={:#o}",
            parent.0, name, mode
        );
        let name_str = match name.to_str() {
            Some(s) => s,
            None => {
                reply.error(call.fail(fuser::Errno::EINVAL));
                return;
            }
        };
        match self.mknod_name(parent.0, name_str, mode, owner) {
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
        mode: u32,
        _umask: u32,
        flags: i32,
        // FUSE_HANDLE_KILLPRIV_V2 is not negotiated, so the kernel clears suid/sgid itself.
        _kill_suid_gid: bool,
        owner: fuser::Owner,
        reply: ReplyCreate,
    ) {
        let call = crate::telemetry::FuseCall::begin(crate::telemetry::FuseOp::Create);
        if self.inner.read_only.load(Ordering::Relaxed) {
            reply.error(call.fail(fuser::Errno::EROFS));
            return;
        }
        trace!(
            "FUSE: create parent={} name={:?} mode={:#o}",
            parent.0, name, mode
        );
        let name_str = match name.to_str() {
            Some(s) => s,
            None => {
                reply.error(call.fail(fuser::Errno::EINVAL));
                return;
            }
        };
        match self.create_name(parent.0, name_str, mode, flags, owner) {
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
        mode: u32,
        _umask: u32,
        owner: fuser::Owner,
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
        match self.mkdir_name(parent.0, name_str, mode, owner) {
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
                if !matches!(
                    error.raw_os_error(),
                    Some(libc::ENOENT | libc::EISDIR | libc::EBUSY)
                ) {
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
            // fuser 0.19 forwards macOS renamex_np flags and requires EINVAL for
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
                            | libc::EBUSY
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
    use crate::crypto::{
        FORMAT_VERSION, KdfParams, KdfPublicationPhase, SALT_LEN, decrypt_bytes, derive_key,
        encrypt_bytes,
    };

    #[test]
    fn transfer_bounds_follow_the_transport_limit_and_the_kernel_minimums() {
        let chunk = store::CHUNK_SIZE as u32;
        let read = store::MAX_FUSE_READ_SIZE as u32;
        assert_eq!(transfer_bounds(None), (chunk, read));
        assert_eq!(transfer_bounds(Some(4 << 20)), (4 << 20, 4 << 20));
        assert_eq!(transfer_bounds(Some(1 << 20)), (1 << 20, 1 << 20));
        assert_eq!(transfer_bounds(Some(64 << 20)), (chunk, read));
        // fuser 0.19 rejects set_max_write(< 4096) and set_max_readahead(0).
        assert_eq!(transfer_bounds(Some(512)), (4096, 512));
        assert_eq!(transfer_bounds(Some(0)), (4096, 1));
    }

    /// Derive a key with a fixed cheap test salt+params. Keeps the
    /// crypto-level unit tests fast and self-contained (no drive dir).
    fn tkey(pw: &str) -> [u8; 32] {
        derive_key(
            pw,
            &KdfParams {
                format_version: FORMAT_VERSION,
                algorithm: "argon2id".to_string(),
                salt: vec![3u8; SALT_LEN],
                m_cost: 8,
                t_cost: 1,
                p_cost: 1,
            },
        )
    }

    fn structurally_valid_index() -> DiskIndex {
        let root = InodeEntry {
            name: String::new(),
            kind: InodeKind::Directory,
            disk_filename: String::new(),
            size: 0,
            perm: 0o755,
            uid: 501,
            gid: 20,
            atime_secs: 1,
            mtime_secs: 1,
            ctime_secs: 1,
            nlink: 2,
            parent: 1,
        };
        let directory = InodeEntry {
            name: "docs".to_string(),
            kind: InodeKind::Directory,
            disk_filename: String::new(),
            parent: 1,
            ..root.clone()
        };
        let file = InodeEntry {
            name: "note.txt".to_string(),
            kind: InodeKind::File,
            disk_filename: format!("z2:{}:{}", "0a".repeat(16), "0b".repeat(32)),
            size: 4,
            nlink: 1,
            parent: 2,
            ..root.clone()
        };
        let mut index = DiskIndex {
            next_inode: 4,
            next_file_id: 2,
            inodes: HashMap::from([(1, root), (2, directory), (3, file)]),
            children: HashMap::from([
                (
                    1,
                    vec![DirChild {
                        name: "docs".to_string(),
                        inode: 2,
                    }],
                ),
                (
                    2,
                    vec![DirChild {
                        name: "note.txt".to_string(),
                        inode: 3,
                    }],
                ),
            ]),
            child_names: HashMap::new(),
        };
        index.rebuild_child_names();
        index
    }

    #[test]
    fn validates_index_graph_blob_identity_and_allocation_counters() {
        let valid = structurally_valid_index();
        validate_disk_index(&valid).unwrap();

        let assert_invalid = |index: DiskIndex| assert!(validate_disk_index(&index).is_err());

        let mut index = valid.clone();
        index.inodes.remove(&1);
        assert_invalid(index);

        let mut index = valid.clone();
        index.inodes.get_mut(&1).unwrap().parent = 2;
        assert_invalid(index);

        let mut index = valid.clone();
        index.children.get_mut(&1).unwrap().push(DirChild {
            name: "missing".to_string(),
            inode: 99,
        });
        assert_invalid(index);

        let mut index = valid.clone();
        index.children.get_mut(&1).unwrap().push(DirChild {
            name: "docs".to_string(),
            inode: 3,
        });
        assert_invalid(index);

        let mut index = valid.clone();
        index.children.get_mut(&1).unwrap().push(DirChild {
            name: "alias".to_string(),
            inode: 3,
        });
        assert_invalid(index);

        let mut index = valid.clone();
        index.inodes.get_mut(&3).unwrap().parent = 1;
        assert_invalid(index);

        let mut index = valid.clone();
        index.children.insert(3, Vec::new());
        assert_invalid(index);

        let mut index = valid.clone();
        let template = index.inodes.get(&2).unwrap().clone();
        index.inodes.insert(
            4,
            InodeEntry {
                name: "cycle-a".to_string(),
                parent: 5,
                ..template.clone()
            },
        );
        index.inodes.insert(
            5,
            InodeEntry {
                name: "cycle-b".to_string(),
                parent: 4,
                ..template
            },
        );
        index.children.insert(
            4,
            vec![DirChild {
                name: "cycle-b".to_string(),
                inode: 5,
            }],
        );
        index.children.insert(
            5,
            vec![DirChild {
                name: "cycle-a".to_string(),
                inode: 4,
            }],
        );
        index.next_inode = 6;
        assert_invalid(index);

        let mut index = valid.clone();
        let duplicate_blob = InodeEntry {
            name: "copy.txt".to_string(),
            parent: 1,
            ..index.inodes.get(&3).unwrap().clone()
        };
        index.inodes.insert(4, duplicate_blob);
        index.children.get_mut(&1).unwrap().push(DirChild {
            name: "copy.txt".to_string(),
            inode: 4,
        });
        index.next_inode = 5;
        assert_invalid(index);

        let mut index = valid.clone();
        index.inodes.get_mut(&3).unwrap().disk_filename = "z2:1".to_string();
        assert_invalid(index);

        let mut index = valid.clone();
        index.next_inode = 3;
        assert_invalid(index);

        let mut index = valid;
        index.next_file_id = 0;
        assert_invalid(index);
    }

    #[test]
    fn encrypt_decrypt_round_trip() {
        let key = tkey("pw");
        let plaintext = b"round trip test data";
        let ciphertext = encrypt_bytes(&key, plaintext, b"aad").unwrap();
        let decrypted = decrypt_bytes(&key, &ciphertext, b"aad").unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn wrong_passphrase_fails() {
        let right = tkey("right");
        let wrong = tkey("wrong");
        let ciphertext = encrypt_bytes(&right, b"secret", b"aad").unwrap();
        assert!(decrypt_bytes(&wrong, &ciphertext, b"aad").is_err());
    }

    #[test]
    fn index_serialization_round_trip() {
        let mut inodes = HashMap::new();
        inodes.insert(
            1,
            InodeEntry {
                name: String::new(),
                kind: InodeKind::Directory,
                disk_filename: String::new(),
                size: 0,
                perm: 0o755,
                uid: 501,
                gid: 20,
                atime_secs: 1000,
                mtime_secs: 1000,
                ctime_secs: 1000,
                nlink: 2,
                parent: 1,
            },
        );
        inodes.insert(
            2,
            InodeEntry {
                name: "test.txt".to_string(),
                kind: InodeKind::File,
                disk_filename: "000001.age".to_string(),
                size: 42,
                perm: 0o644,
                uid: 501,
                gid: 20,
                atime_secs: 2000,
                mtime_secs: 2000,
                ctime_secs: 2000,
                nlink: 1,
                parent: 1,
            },
        );
        let mut children = HashMap::new();
        children.insert(
            1,
            vec![DirChild {
                name: "test.txt".to_string(),
                inode: 2,
            }],
        );
        let mut index = DiskIndex {
            next_inode: 3,
            next_file_id: 2,
            inodes,
            children,
            child_names: HashMap::new(),
        };
        index.rebuild_child_names();

        let json = serde_json::to_vec(&index).unwrap();
        assert!(
            !std::str::from_utf8(&json).unwrap().contains("child_names"),
            "in-memory child_names index must never appear in on-disk JSON"
        );
        let key = tkey("test-pw");
        let encrypted = encrypt_bytes(&key, &json, b"aad").unwrap();
        let decrypted = decrypt_bytes(&key, &encrypted, b"aad").unwrap();
        let restored: DiskIndex = serde_json::from_slice(&decrypted).unwrap();

        assert_eq!(restored.next_inode, 3);
        assert_eq!(restored.next_file_id, 2);
        assert_eq!(restored.inodes.len(), 2);
        assert_eq!(restored.inodes[&2].name, "test.txt");
        assert_eq!(restored.children[&1][0].name, "test.txt");
    }

    #[test]
    fn inode_to_attr_file() {
        let entry = InodeEntry {
            name: "hello.txt".to_string(),
            kind: InodeKind::File,
            disk_filename: "000001.age".to_string(),
            size: 1024,
            perm: 0o644,
            uid: 501,
            gid: 20,
            atime_secs: 1000,
            mtime_secs: 2000,
            ctime_secs: 3000,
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
            name: "docs".to_string(),
            kind: InodeKind::Directory,
            disk_filename: String::new(),
            size: 0,
            perm: 0o755,
            uid: 501,
            gid: 20,
            atime_secs: 1000,
            mtime_secs: 1000,
            ctime_secs: 1000,
            nlink: 2,
            parent: 1,
        };
        let attr = ZeroTrustFs::inode_to_attr(3, &entry);
        assert_eq!(attr.kind, FileType::Directory);
        assert_eq!(attr.perm, 0o755);
        assert_eq!(attr.nlink, 2);
    }

    #[test]
    fn find_child_exists() {
        let mut children = HashMap::new();
        children.insert(
            1,
            vec![
                DirChild {
                    name: "a.txt".to_string(),
                    inode: 2,
                },
                DirChild {
                    name: "b.txt".to_string(),
                    inode: 3,
                },
            ],
        );
        let mut index = DiskIndex {
            next_inode: 4,
            next_file_id: 3,
            inodes: HashMap::new(),
            children,
            child_names: HashMap::new(),
        };
        index.rebuild_child_names();
        index.assert_child_names_consistent();
        assert_eq!(ZeroTrustFs::find_child(&index, 1, "a.txt"), Some(2));
        assert_eq!(ZeroTrustFs::find_child(&index, 1, "b.txt"), Some(3));
        assert_eq!(ZeroTrustFs::find_child(&index, 1, "c.txt"), None);
    }

    #[test]
    fn different_length_passphrases_produce_different_keys() {
        // "a" vs "aa" must produce different keys (length is folded into state)
        let k1 = tkey("a");
        let k2 = tkey("aa");
        assert_ne!(k1, k2);
    }

    #[test]
    fn empty_passphrase_produces_valid_key() {
        let k = tkey("");
        // Should not be all zeros
        assert!(k.iter().any(|&b| b != 0));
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
            assert!(ZeroTrustFs::find_child(&state, 1, "alpha.txt").is_none());
            assert_eq!(
                ZeroTrustFs::find_child(&state, 1, "beta.txt"),
                Some(inodes[1])
            );
        }
        assert_eq!(whole_file(&reopened, inodes[1]), b"beta has been updated");
        assert_eq!(whole_file(&reopened, inodes[2]), b"content gamma");
        let _ = fs::remove_dir_all(&dir);
    }

    fn whole_file(ztfs: &ZeroTrustFs, ino: u64) -> Vec<u8> {
        let size = ztfs.inner.state.read().unwrap().inodes[&ino].size;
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
        assert_eq!(
            timing.next_wait(start + Duration::from_secs(29)),
            Duration::from_secs(1)
        );
        assert_eq!(timing.next_wait(start + MAX_DIRTY_INTERVAL), Duration::ZERO);
    }

    #[test]
    fn an_external_root_change_latches_the_mount_and_keeps_both_generations() {
        let dir = PathBuf::from("target/test-conflict");
        let _ = fs::remove_dir_all(&dir);
        let ztfs = ZeroTrustFs::new("conflict-pw", dir.clone());
        let ino = add_file(&ztfs, "data.txt");
        ztfs.open_inode(ino).unwrap();
        ztfs.write_inode_content(ino, 0, b"before").unwrap();
        ztfs.flush_state().unwrap();
        let root = dir.join(store::ROOT_FILE);
        let original_root = fs::read(&root).unwrap();

        // Keep a dirty local generation pending, then replace the root as
        // cloud synchronization could do.
        ztfs.write_inode_content(ino, 0, b"after!").unwrap();
        let mut external = original_root.clone();
        external[30] ^= 1;
        fs::write(&root, &external).unwrap();

        let error = ztfs.flush_state().unwrap_err();
        assert!(
            error.to_string().contains("changed externally"),
            "unexpected error: {error}"
        );
        assert_eq!(fs::read(&root).unwrap(), external);
        assert!(ztfs.inner.read_only.load(Ordering::SeqCst));

        // A provider making the conflict disappear must not silently resume
        // this mount. Restoring the known generation still requires remount.
        fs::write(&root, original_root).unwrap();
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
    fn canonical_kdf_replacement_latches_before_touching_dirty_generation() {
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
    fn persistence_gate_rechecks_latched_writability_before_mutation() {
        let dir = PathBuf::from("target/test-gated-conflict-race");
        let _ = fs::remove_dir_all(&dir);
        let ztfs = ZeroTrustFs::new("conflict-pw", dir.clone());
        let next_inode = ztfs.inner.state.read().unwrap().next_inode;
        let held_gate = ztfs.inner.persistence_mutex.lock().unwrap();
        let inner = Arc::clone(&ztfs.inner);
        let mutation = thread::spawn(move || -> std::io::Result<()> {
            let _gate = inner.persistence_mutex.lock().unwrap();
            inner.ensure_writable()?;
            inner.state.write().unwrap().next_inode += 1;
            Ok(())
        });

        ztfs.inner
            .latch_persistence_failure(std::io::Error::other("simulated cloud conflict"));
        drop(held_gate);
        assert!(mutation.join().unwrap().is_err());
        assert_eq!(ztfs.inner.state.read().unwrap().next_inode, next_inode);

        drop(ztfs);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn new_store_precondition_refuses_an_index_that_appeared_late() {
        let dir = PathBuf::from("target/test-new-store-late-index");
        let _ = fs::remove_dir_all(&dir);
        let ztfs = ZeroTrustFs::new("conflict-pw", dir.clone());

        // Recreate the initialization precondition after construction, then
        // model a provider materializing the canonical index before publish.
        *ztfs.inner.index_fingerprint.lock().unwrap() = None;
        let error = ztfs.inner.ensure_index_unchanged().unwrap_err();
        assert!(
            error.to_string().contains("appeared externally"),
            "unexpected error: {error}"
        );
        assert!(ztfs.inner.read_only.load(Ordering::SeqCst));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn detects_provider_generated_and_interrupted_control_siblings() {
        let dir = PathBuf::from("target/test-index-sibling-names");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        for name in [
            store::ROOT_FILE.to_string(),
            store::WRITE_MANIFEST.to_string(),
            "_kdf.json".to_string(),
            store::OBJECT_DIRECTORY.to_string(),
            format!(
                "{}0123456789abcdef0123456789abcdef.ready",
                store::ROOT_READY_PREFIX
            ),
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
            "_z2-head-0123456789abcdef0123456789abcdeg.ready",
            "._z2-head-0123456789abcdef0123456789abcdef.ready",
            "_index.age",
            ".zdrive-v2",
            "_zdrive-v2 2",
            ".zdrive-v2 (conflicted copy)",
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
        let sibling = dir.join("_root 2.age");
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
    fn bounded_read_rejects_sparse_oversized_cloud_file() {
        let dir = PathBuf::from("target/test-bounded-cloud-read");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("oversized.age");
        fs::File::create(&path)
            .unwrap()
            .set_len(1024 * 1024 * 1024)
            .unwrap();

        let error = read_bounded_file(&path, None, 1024).unwrap_err();
        assert!(
            error.to_string().contains("unexpectedly large"),
            "unexpected error: {error}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn bounded_read_refuses_backing_symlink() {
        use std::os::unix::fs::symlink;

        let dir = PathBuf::from("target/test-bounded-symlink-read");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("real.age"), b"ciphertext").unwrap();
        let link = dir.join("linked.age");
        symlink("real.age", &link).unwrap();

        assert!(read_bounded_file(&link, None, 1024).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_index_refuses_kdf_only_cloud_state() {
        let dir = PathBuf::from("target/test-kdf-only-new-store-refusal");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("_kdf.json"), b"partially materialized").unwrap();

        let error = ensure_new_store_directory_empty(&dir).unwrap_err();
        assert!(error.contains("_kdf.json"), "unexpected error: {error}");
        assert!(error.contains("is not empty"), "unexpected error: {error}");

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn root_without_kdf_refuses_replacement_key_metadata() {
        let directory = PathBuf::from("target/test-v2-root-without-kdf");
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(&directory).unwrap();
        fs::write(directory.join(store::ROOT_FILE), b"provider root").unwrap();
        fs::write(
            directory.join("_rekey.manifest"),
            b"unresolved recovery evidence",
        )
        .unwrap();

        let error = ensure_controls_have_kdf(&directory).unwrap_err();
        assert!(error.contains("store root or recovery intent"), "{error}");
        assert!(error.contains("no _kdf.json"), "{error}");
        assert_eq!(
            fs::read(directory.join(store::ROOT_FILE)).unwrap(),
            b"provider root"
        );
        assert_eq!(
            fs::read(directory.join("_rekey.manifest")).unwrap(),
            b"unresolved recovery evidence",
            "KDF preflight must fail before startup cleanup can alter recovery evidence"
        );

        fs::write(directory.join("_kdf.json"), b"provider KDF").unwrap();
        ensure_controls_have_kdf(&directory).unwrap();
        fs::remove_file(directory.join(store::ROOT_FILE)).unwrap();
        fs::remove_file(directory.join("_kdf.json")).unwrap();
        fs::remove_file(directory.join("_rekey.manifest")).unwrap();
        ensure_controls_have_kdf(&directory).unwrap();

        let _ = fs::remove_dir_all(directory);
    }

    #[test]
    fn new_kdf_publication_rechecks_every_control_before_and_after_publish() {
        for (control, arrival_phase) in [
            (INDEX_FILE, KdfPublicationPhase::Before),
            (store::ROOT_FILE, KdfPublicationPhase::Before),
            (store::WRITE_MANIFEST, KdfPublicationPhase::Before),
            (INDEX_FILE, KdfPublicationPhase::After),
            (store::ROOT_FILE, KdfPublicationPhase::After),
            (store::WRITE_MANIFEST, KdfPublicationPhase::After),
        ] {
            let label = control.trim_matches(['_', '.']).replace(['.', '/'], "-");
            let directory = PathBuf::from(format!(
                "target/test-kdf-publication-{label}-phase-{arrival_phase:?}"
            ));
            let _ = fs::remove_dir_all(&directory);
            fs::create_dir_all(&directory).unwrap();
            let injected = std::cell::Cell::new(false);

            let error =
                crate::crypto::load_or_create_kdf_with_fingerprint_guarded(&directory, |phase| {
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
                assert!(
                    crate::crypto::load_kdf_with_fingerprint(&directory)
                        .unwrap()
                        .is_some()
                );
            }

            let _ = fs::remove_dir_all(directory);
        }
    }

    #[test]
    fn recovery_intent_without_kdf_refuses_replacement_key_metadata() {
        let directory = PathBuf::from("target/test-v2-intent-without-kdf");
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(&directory).unwrap();
        fs::write(directory.join(store::WRITE_MANIFEST), b"provider intent").unwrap();

        let error = ensure_controls_have_kdf(&directory).unwrap_err();
        assert!(error.contains("store root or recovery intent"), "{error}");
        assert!(error.contains("no _kdf.json"), "{error}");

        let _ = fs::remove_dir_all(directory);
    }

    #[cfg(unix)]
    #[test]
    fn commit_snapshot_rejects_replaced_namespace_and_object_directory() {
        for child in [None, Some(store::OBJECTS_DIRECTORY)] {
            let label = child.unwrap_or("namespace");
            let directory = PathBuf::from(format!(
                "target/test-v2-replaced-directory-{}",
                label.replace('/', "-")
            ));
            let _ = fs::remove_dir_all(&directory);
            let ztfs = ZeroTrustFs::new("replacement-pw", directory.clone());
            let snapshot = ztfs.inner.format_controls.clone();
            let namespace = directory.join(store::OBJECT_DIRECTORY);
            let target = child.map_or_else(|| namespace.clone(), |name| namespace.join(name));
            let displaced = target.with_extension("displaced");
            fs::rename(&target, &displaced).unwrap();
            fs::create_dir(&target).unwrap();
            if child.is_none() {
                fs::create_dir(target.join(store::OBJECTS_DIRECTORY)).unwrap();
                fs::create_dir(target.join(store::EVIDENCE_DIRECTORY)).unwrap();
            }

            let error = snapshot.verify(&directory).unwrap_err();
            let message = error.to_string();
            assert!(message.contains("topology changed"), "{error}");
            assert!(message.contains("identity"), "{error}");

            drop(ztfs);
            let _ = fs::remove_dir_all(directory);
        }
    }

    // --- Regression tests for the open/release/truncate/fsync fixes -------

    fn add_file(ztfs: &ZeroTrustFs, name: &str) -> u64 {
        let mut state = ztfs.inner.state.write().unwrap();
        let ino = ZeroTrustFs::allocate_inode(&mut state);
        state.inodes.insert(
            ino,
            InodeEntry {
                name: name.to_string(),
                kind: InodeKind::File,
                disk_filename: String::new(),
                size: 0,
                perm: 0o600,
                uid: 501,
                gid: 20,
                atime_secs: 1,
                mtime_secs: 1,
                ctime_secs: 1,
                nlink: 1,
                parent: 1,
            },
        );
        state.insert_child(1, name.to_string(), ino);
        ino
    }

    fn object_count(directory: &Path) -> usize {
        fs::read_dir(directory.join(store::OBJECT_DIRECTORY).join("objects"))
            .unwrap()
            .count()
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
            object_count(directory) - object_count_before,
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
        let directory = PathBuf::from(format!("target/measure-v2-small-files-{process}-empty"));
        let _ = fs::remove_dir_all(&directory);
        let mut ztfs = ZeroTrustFs::new("pw", directory.clone());
        ztfs.stop_debounce_thread_for_test();
        let objects_before = object_count(&directory);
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
        let directory = PathBuf::from(format!("target/measure-v2-small-files-{process}-one-byte"));
        let _ = fs::remove_dir_all(&directory);
        let mut ztfs = ZeroTrustFs::new("pw", directory.clone());
        ztfs.stop_debounce_thread_for_test();
        let objects_before = object_count(&directory);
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
        let directory = PathBuf::from(format!(
            "target/measure-v2-small-files-{process}-last-close"
        ));
        let _ = fs::remove_dir_all(&directory);
        let mut ztfs = ZeroTrustFs::new("pw", directory.clone());
        ztfs.stop_debounce_thread_for_test();
        let objects_before = object_count(&directory);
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
        let directory = PathBuf::from(format!("target/measure-v2-small-files-{process}-fsync"));
        let _ = fs::remove_dir_all(&directory);
        let mut ztfs = ZeroTrustFs::new("pw", directory.clone());
        ztfs.stop_debounce_thread_for_test();
        let objects_before = object_count(&directory);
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
        let directory = PathBuf::from(format!("target/measure-v2-small-files-{process}-unlink"));
        let _ = fs::remove_dir_all(&directory);
        let mut ztfs = ZeroTrustFs::new("pw", directory.clone());
        ztfs.stop_debounce_thread_for_test();
        for index in 0..1_000 {
            add_file(&ztfs, &format!("u{index:06}"));
        }
        ztfs.mark_dirty();
        ztfs.flush_state().unwrap();
        let objects_before = object_count(&directory);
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
        fs::create_dir_all(destination).unwrap();
        for entry in fs::read_dir(source).unwrap() {
            let entry = entry.unwrap();
            let target = destination.join(entry.file_name());
            if entry.file_type().unwrap().is_dir() {
                copy_test_directory(&entry.path(), &target);
            } else {
                fs::copy(entry.path(), target).unwrap();
            }
        }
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
            ztfs.inner
                .state
                .write()
                .unwrap()
                .inodes
                .get_mut(&ino)
                .unwrap()
                .perm = 0o600;
            ztfs.mark_dirty();
            ztfs.fsync_inode(ino).unwrap();
        }

        let reopened = ZeroTrustFs::new("pw", dir.clone());
        assert_eq!(
            reopened
                .inner
                .state
                .read()
                .unwrap()
                .inodes
                .get(&ino)
                .unwrap()
                .perm,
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

    #[cfg(unix)]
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
    fn mount_uses_bounded_chunk_io_and_never_overwrites_old_objects() {
        let dir = PathBuf::from("target/test-v2-bounded-io");
        let _ = fs::remove_dir_all(&dir);
        let ztfs = ZeroTrustFs::new("pw", dir.clone());

        let ino = {
            let mut state = ztfs.inner.state.write().unwrap();
            let ino = ZeroTrustFs::allocate_inode(&mut state);
            state.inodes.insert(
                ino,
                InodeEntry {
                    name: "large-sparse.bin".to_string(),
                    kind: InodeKind::File,
                    disk_filename: String::new(),
                    size: 0,
                    perm: 0o600,
                    uid: 501,
                    gid: 20,
                    atime_secs: 1,
                    mtime_secs: 1,
                    ctime_secs: 1,
                    nlink: 1,
                    parent: 1,
                },
            );
            state.insert_child(1, "large-sparse.bin".to_string(), ino);
            ino
        };
        ztfs.open_inode(ino).unwrap();
        let offset = store::CHUNK_SIZE as u64 * 4 + 23;
        ztfs.write_inode_content(ino, offset, b"first-generation")
            .unwrap();
        ztfs.fsync_inode(ino).unwrap();

        let objects = dir.join(store::OBJECT_DIRECTORY).join("objects");
        let before: HashMap<_, _> = fs::read_dir(&objects)
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                (entry.file_name(), fs::read(entry.path()).unwrap())
            })
            .collect();
        ztfs.write_inode_content(ino, offset, b"second-generation")
            .unwrap();
        ztfs.fsync_inode(ino).unwrap();
        for (name, bytes) in before {
            assert_eq!(
                fs::read(objects.join(name)).unwrap(),
                bytes,
                "a referenced immutable v2 object was overwritten"
            );
        }
        ztfs.release_inode(ino).unwrap();
        drop(ztfs);

        let reopened = ZeroTrustFs::new("pw", dir.clone());
        let entry = reopened.inner.state.read().unwrap().inodes[&ino].clone();
        let content = store::read_file_range(
            &dir,
            &reopened.inner.key.read().unwrap(),
            &entry.disk_filename,
            entry.size,
            offset,
            "second-generation".len(),
        )
        .unwrap();
        assert_eq!(content, b"second-generation");

        let state = reopened.inner.state.read().unwrap().clone();
        let key = *reopened.inner.key.read().unwrap();
        drop(reopened);
        for object in fs::read_dir(&objects).unwrap() {
            fs::remove_file(object.unwrap().path()).unwrap();
        }
        let error = validate_reachable_files(&dir, &key, &state).unwrap_err();
        assert!(error.contains("not completely materialized"), "{error}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn small_writes_coalesce_in_bounded_overlay_until_fsync() {
        let dir = PathBuf::from("target/test-v2-dirty-overlay-coalesce");
        let _ = fs::remove_dir_all(&dir);
        let ztfs = ZeroTrustFs::new("pw", dir.clone());
        let ino = add_file(&ztfs, "coalesced.bin");
        ztfs.open_inode(ino).unwrap();
        let before = object_count(&dir);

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

        assert_eq!(object_count(&dir), before);
        {
            let overlay = ztfs.inner.dirty_overlay.lock().unwrap();
            assert_eq!(overlay.chunk_count, 1);
            let chunk = &overlay.files[&ino].chunks[&0];
            assert_eq!(chunk.len(), b"bounded-overlay".len());
            assert!(chunk.capacity() < store::CHUNK_SIZE);
        }
        assert_eq!(
            ztfs.read_inode_range(ino, 0, 64).unwrap(),
            b"bounded-overlay"
        );

        ztfs.fsync_inode(ino).unwrap();
        assert!(object_count(&dir) > before);
        assert_eq!(ztfs.inner.dirty_overlay.lock().unwrap().chunk_count, 0);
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
        let dir = PathBuf::from("target/test-v2-dirty-overlay-compact-growth");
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
        let dir = PathBuf::from("target/test-v2-dirty-overlay-geometric-growth");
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
        let dir = PathBuf::from("target/test-v2-dirty-overlay-cross-chunk");
        let _ = fs::remove_dir_all(&dir);
        let ztfs = ZeroTrustFs::new("pw", dir.clone());
        let ino = add_file(&ztfs, "boundary.bin");
        ztfs.open_inode(ino).unwrap();
        let offset = store::CHUNK_SIZE as u64 - 3;

        ztfs.write_inode_content(ino, offset, b"abcdef").unwrap();

        {
            let overlay = ztfs.inner.dirty_overlay.lock().unwrap();
            assert_eq!(overlay.chunk_count, 2);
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
        let dir = PathBuf::from("target/test-v2-dirty-overlay-u64-boundary");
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

    #[test]
    fn overlay_pressure_flushes_before_accepting_another_chunk() {
        let dir = PathBuf::from(format!(
            "target/test-v2-dirty-overlay-pressure-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let mut ztfs = ZeroTrustFs::new("pw", dir.clone());
        ztfs.stop_debounce_thread_for_test();
        let ino = add_file(&ztfs, "pressure.bin");
        ztfs.open_inode(ino).unwrap();
        let before = object_count(&dir);

        for chunk in 0..DIRTY_CHUNK_LIMIT {
            let offset = chunk as u64 * store::CHUNK_SIZE as u64;
            ztfs.write_inode_content(ino, offset, &[chunk as u8])
                .unwrap();
        }

        {
            let overlay = ztfs.inner.dirty_overlay.lock().unwrap();
            assert_eq!(overlay.chunk_count, DIRTY_CHUNK_LIMIT);
            assert_eq!(
                overlay
                    .files
                    .values()
                    .flat_map(|file| file.chunks.values())
                    .map(Vec::len)
                    .sum::<usize>(),
                DIRTY_CHUNK_LIMIT
            );
            assert!(
                overlay
                    .files
                    .values()
                    .flat_map(|file| file.chunks.values())
                    .all(|chunk| chunk.capacity() < store::CHUNK_SIZE)
            );
        }

        let incoming = DIRTY_CHUNK_LIMIT;
        ztfs.write_inode_content(
            ino,
            incoming as u64 * store::CHUNK_SIZE as u64,
            &[incoming as u8],
        )
        .unwrap();

        let overlay = ztfs.inner.dirty_overlay.lock().unwrap();
        assert_eq!(overlay.chunk_count, 1);
        assert!(overlay.chunk_count <= DIRTY_CHUNK_LIMIT);
        assert_eq!(overlay.files[&ino].chunks[&(incoming as u64)].len(), 1);
        assert!(overlay.files[&ino].chunks[&(incoming as u64)].capacity() < store::CHUNK_SIZE);
        drop(overlay);
        assert!(object_count(&dir) > before);
        for chunk in 0..=DIRTY_CHUNK_LIMIT {
            let offset = chunk as u64 * store::CHUNK_SIZE as u64;
            assert_eq!(
                ztfs.read_inode_range(ino, offset, 1).unwrap(),
                [chunk as u8]
            );
        }
        ztfs.fsync_inode(ino).unwrap();
        ztfs.release_inode(ino).unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn overlay_pressure_failure_does_not_partially_accept_incoming_write() {
        use crate::fault::FaultInjectionGuard;

        let dir = PathBuf::from(format!(
            "target/test-v2-dirty-overlay-pressure-failure-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let mut ztfs = ZeroTrustFs::new("pw", dir.clone());
        ztfs.stop_debounce_thread_for_test();
        let ino = add_file(&ztfs, "pressure-failure.bin");
        ztfs.open_inode(ino).unwrap();
        for chunk in 0..DIRTY_CHUNK_LIMIT {
            ztfs.write_inode_content(ino, chunk as u64 * store::CHUNK_SIZE as u64, &[chunk as u8])
                .unwrap();
        }
        let size_before = ztfs.inner.state.read().unwrap().inodes[&ino].size;

        let injector = FaultInjectionGuard::fail_at(1);
        let incoming_offset = DIRTY_CHUNK_LIMIT as u64 * store::CHUNK_SIZE as u64;
        let result = ztfs.write_inode_content(ino, incoming_offset, b"x");
        drop(injector);

        assert!(result.is_err());
        assert_eq!(
            ztfs.inner.state.read().unwrap().inodes[&ino].size,
            size_before
        );
        assert_eq!(ztfs.inner.dirty_overlay.lock().unwrap().chunk_count, 16);
        {
            let overlay = ztfs.inner.dirty_overlay.lock().unwrap();
            assert_eq!(
                overlay
                    .files
                    .values()
                    .flat_map(|file| file.chunks.values())
                    .map(Vec::len)
                    .sum::<usize>(),
                DIRTY_CHUNK_LIMIT
            );
            assert!(
                overlay
                    .files
                    .values()
                    .flat_map(|file| file.chunks.values())
                    .all(|chunk| chunk.capacity() < store::CHUNK_SIZE)
            );
        }
        assert!(
            ztfs.read_inode_range(ino, incoming_offset, 1)
                .unwrap()
                .is_empty(),
            "failed pressure flush must not acknowledge the incoming chunk"
        );
        for chunk in 0..DIRTY_CHUNK_LIMIT {
            assert_eq!(
                ztfs.read_inode_range(ino, chunk as u64 * store::CHUNK_SIZE as u64, 1)
                    .unwrap(),
                [chunk as u8],
                "failed pressure flush discarded prior chunk {chunk}"
            );
        }
        *ztfs.inner.persistence_failure.lock().unwrap() =
            Some("stop pressure-failure test retry".to_string());
        drop(ztfs);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn overlay_shrink_then_grow_never_resurrects_discarded_bytes() {
        let dir = PathBuf::from("target/test-v2-dirty-overlay-truncate");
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
        let dir = PathBuf::from("target/test-v2-compact-overlay-truncate");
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
    fn dirty_unlink_fails_closed_without_discarding_overlay() {
        let dir = PathBuf::from("target/test-v2-dirty-unlink-core");
        let _ = fs::remove_dir_all(&dir);
        let ztfs = ZeroTrustFs::new("pw", dir.clone());
        let ino = add_file(&ztfs, "dirty.txt");
        ztfs.open_inode(ino).unwrap();
        ztfs.write_inode_content(ino, 0, b"acknowledged-dirty-bytes")
            .unwrap();
        let root_before = fs::read(dir.join(store::ROOT_FILE)).unwrap();
        leave_overlay_after_failed_last_release(&ztfs, ino);

        let error = ztfs.unlink_name(1, "dirty.txt").unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EBUSY));
        assert_eq!(
            ZeroTrustFs::find_child(&ztfs.inner.state.read().unwrap(), 1, "dirty.txt"),
            Some(ino)
        );
        assert_eq!(
            ztfs.read_inode_range(ino, 0, 64).unwrap(),
            b"acknowledged-dirty-bytes"
        );
        assert!(ztfs.has_dirty_inode(ino));
        assert_eq!(fs::read(dir.join(store::ROOT_FILE)).unwrap(), root_before);

        ztfs.fsync_inode(ino).unwrap();
        ztfs.unlink_name(1, "dirty.txt").unwrap();
        assert!(
            ZeroTrustFs::find_child(&ztfs.inner.state.read().unwrap(), 1, "dirty.txt").is_none()
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unlink_core_rejects_a_non_directory_parent() {
        let dir = PathBuf::from(format!(
            "target/test-v2-unlink-nondirectory-parent-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let ztfs = ZeroTrustFs::new("pw", dir.clone());
        let file = add_file(&ztfs, "not-a-directory");

        let error = ztfs.unlink_name(file, "child").unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::ENOTDIR));
        assert_eq!(
            ZeroTrustFs::find_child(&ztfs.inner.state.read().unwrap(), 1, "not-a-directory"),
            Some(file)
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unlink_1000_files_batches_into_one_commit() {
        use std::sync::atomic::AtomicUsize;

        use crate::fault::FaultInjectionGuard;

        let dir = crate::remote::TestDir::new("v2-unlink-1000-batch");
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
        let commit_before = ztfs
            .inner
            .store_commit
            .lock()
            .unwrap()
            .as_ref()
            .expect("initial v2 flush records commit state")
            .number;
        let root_before = fs::read(dir.path().join(store::ROOT_FILE)).unwrap();

        let recorder = FaultInjectionGuard::record();
        for index in 0..1_000 {
            ztfs.unlink_name(1, &format!("u{index:06}")).unwrap();
        }
        let unlink_events = recorder.events();
        drop(recorder);

        assert!(
            unlink_events.is_empty(),
            "v2 unlink_name must defer persistence instead of committing per file: {unlink_events:?}"
        );
        assert_eq!(observed_commits.load(Ordering::SeqCst), 0);
        assert_eq!(
            ztfs.inner
                .store_commit
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .number,
            commit_before
        );
        assert_eq!(
            fs::read(dir.path().join(store::ROOT_FILE)).unwrap(),
            root_before
        );
        assert!(ztfs.inner.index_dirty.load(Ordering::Acquire));

        ztfs.fsync_inode(1).unwrap();
        assert_eq!(observed_commits.load(Ordering::SeqCst), 1);
        assert_eq!(
            ztfs.inner
                .store_commit
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .number,
            commit_before + 1
        );
        assert_ne!(
            fs::read(dir.path().join(store::ROOT_FILE)).unwrap(),
            root_before
        );
        drop(ztfs);

        let reopened = ZeroTrustFs::new("pw", dir.path().to_path_buf());
        let state = reopened.inner.state.read().unwrap();
        assert!(
            state
                .children
                .get(&1)
                .is_none_or(|children| children.is_empty()),
            "reopened store must have persisted all 1,000 unlinks"
        );
    }

    #[test]
    fn unlink_drop_persists_pending_removal() {
        let dir = crate::remote::TestDir::new("v2-unlink-drop-persists");
        {
            let ztfs = ZeroTrustFs::new("pw", dir.path().to_path_buf());
            let ino = add_file(&ztfs, "gone-on-drop.txt");
            ztfs.fsync_inode(ino).unwrap();
            ztfs.unlink_name(1, "gone-on-drop.txt").unwrap();
            // Drop runs the same shutdown flush path as FUSE destroy.
        }

        let reopened = ZeroTrustFs::new("pw", dir.path().to_path_buf());
        assert!(
            ZeroTrustFs::find_child(&reopened.inner.state.read().unwrap(), 1, "gone-on-drop.txt")
                .is_none()
        );
    }

    #[test]
    fn unlink_crash_recovery_reverts_uncommitted_and_persists_committed() {
        use crate::fault::{DurabilityEvent, FaultInjectionGuard};

        let root_dir = crate::remote::TestDir::new("v2-unlink-crash-recovery");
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
        let old_root = fs::read(baseline.join(store::ROOT_FILE)).unwrap();

        // Crash before commit: an uncommitted v2 unlink rolls back cleanly on remount.
        let uncommitted = root_dir.path().join("uncommitted");
        copy_test_directory(&baseline, &uncommitted);
        {
            let mut ztfs = ZeroTrustFs::new("pw", uncommitted.clone());
            ztfs.stop_debounce_thread_for_test();
            ztfs.unlink_name(1, "target.txt").unwrap();
            assert!(
                ZeroTrustFs::find_child(&ztfs.inner.state.read().unwrap(), 1, "target.txt")
                    .is_none()
            );
            assert_eq!(
                fs::read(uncommitted.join(store::ROOT_FILE)).unwrap(),
                old_root
            );
            // Drop with debounce stopped simulates a crash before flush/unmount.
        }
        {
            let reopened = ZeroTrustFs::new("pw", uncommitted.clone());
            let state = reopened.inner.state.read().unwrap();
            assert_eq!(
                ZeroTrustFs::find_child(&state, 1, "target.txt"),
                Some(target)
            );
            assert_eq!(ZeroTrustFs::find_child(&state, 1, "kept.txt"), Some(kept));
            drop(state);
            assert_eq!(
                reopened.read_inode_range(target, 0, 32).unwrap(),
                b"payload"
            );
            assert_eq!(
                reopened.read_inode_range(kept, 0, 32).unwrap(),
                b"still-here"
            );
            assert_eq!(
                fs::read(uncommitted.join(store::ROOT_FILE)).unwrap(),
                old_root
            );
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
            DurabilityEvent::Cleanup,
        ] {
            assert!(
                events.contains(&required),
                "v2 unlink commit trace omitted {required:?}"
            );
        }
        assert_ne!(
            fs::read(successful.join(store::ROOT_FILE)).unwrap(),
            old_root
        );
        {
            let reopened = ZeroTrustFs::new("pw", successful.clone());
            let state = reopened.inner.state.read().unwrap();
            assert!(ZeroTrustFs::find_child(&state, 1, "target.txt").is_none());
            assert_eq!(ZeroTrustFs::find_child(&state, 1, "kept.txt"), Some(kept));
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
            assert_eq!(ZeroTrustFs::find_child(&state, 1, "kept.txt"), Some(kept));
            let target_visible = ZeroTrustFs::find_child(&state, 1, "target.txt");
            drop(state);
            assert_eq!(
                reopened.read_inode_range(kept, 0, 32).unwrap(),
                b"still-here"
            );
            let visible_root = fs::read(crashed.join(store::ROOT_FILE)).unwrap();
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
        let dir = PathBuf::from(format!(
            "target/test-v2-readdir-fixed-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let ztfs = ZeroTrustFs::new("pw", dir.clone());
        let sub = {
            let mut state = ztfs.inner.state.write().unwrap();
            let sub = ZeroTrustFs::allocate_inode(&mut state);
            let mut entry = state.inodes[&1].clone();
            entry.name = "sub".to_string();
            entry.parent = 1;
            state.inodes.insert(sub, entry);
            state.children.insert(sub, Vec::new());
            state.insert_child(1, "sub".to_string(), sub);
            sub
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
            ZeroTrustFs::readdir_entries(&state, state.next_inode, 0),
            Err(fuser::Errno::ENOTDIR)
        );
        drop(state);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn readdir_offsets_survive_unlink_between_batches() {
        let dir = PathBuf::from(format!(
            "target/test-v2-readdir-unlink-{}",
            std::process::id()
        ));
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
        let dir = PathBuf::from(format!(
            "target/test-v2-readdir-rename-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let ztfs = ZeroTrustFs::new("pw", dir.clone());
        let mut inodes = Vec::new();
        for i in 0..300 {
            inodes.push(add_file(&ztfs, &format!("file-{i:03}")));
        }

        let first = readdir_batch(&ztfs, 1, 0, 102);
        let first_children = &first[2..];
        assert_eq!(first_children.len(), 100);
        // A listed entry moves to the end of the child list under a new name,
        // and so does one that has not been listed yet.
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
        let dir = PathBuf::from("target/test-v2-dirty-rename-core");
        let _ = fs::remove_dir_all(&dir);
        let ztfs = ZeroTrustFs::new("pw", dir.clone());
        let ino = add_file(&ztfs, "before.txt");
        ztfs.open_inode(ino).unwrap();
        ztfs.write_inode_content(ino, 0, b"dirty-content-follows-inode")
            .unwrap();
        leave_overlay_after_failed_last_release(&ztfs, ino);

        ztfs.rename_name(1, "before.txt", 1, "after.txt").unwrap();
        let state = ztfs.inner.state.read().unwrap();
        assert!(ZeroTrustFs::find_child(&state, 1, "before.txt").is_none());
        assert_eq!(ZeroTrustFs::find_child(&state, 1, "after.txt"), Some(ino));
        assert_eq!(state.inodes[&ino].name, "after.txt");
        drop(state);
        assert_eq!(
            ztfs.read_inode_range(ino, 0, 64).unwrap(),
            b"dirty-content-follows-inode"
        );

        ztfs.fsync_inode(ino).unwrap();
        drop(ztfs);
        let reopened = ZeroTrustFs::new("pw", dir.clone());
        let state = reopened.inner.state.read().unwrap();
        assert!(ZeroTrustFs::find_child(&state, 1, "before.txt").is_none());
        assert_eq!(ZeroTrustFs::find_child(&state, 1, "after.txt"), Some(ino));
        drop(state);
        assert_eq!(
            reopened.read_inode_range(ino, 0, 64).unwrap(),
            b"dirty-content-follows-inode"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rename_over_dirty_target_is_busy_and_preserves_both_names() {
        let dir = PathBuf::from("target/test-v2-dirty-rename-target-core");
        let _ = fs::remove_dir_all(&dir);
        let ztfs = ZeroTrustFs::new("pw", dir.clone());
        let source = add_file(&ztfs, "source.txt");
        let target = add_file(&ztfs, "target.txt");
        ztfs.open_inode(target).unwrap();
        ztfs.write_inode_content(target, 0, b"target-dirty-evidence")
            .unwrap();
        let root_before = fs::read(dir.join(store::ROOT_FILE)).unwrap();
        leave_overlay_after_failed_last_release(&ztfs, target);

        let error = ztfs
            .rename_name(1, "source.txt", 1, "target.txt")
            .unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EBUSY));
        let state = ztfs.inner.state.read().unwrap();
        assert_eq!(
            ZeroTrustFs::find_child(&state, 1, "source.txt"),
            Some(source)
        );
        assert_eq!(
            ZeroTrustFs::find_child(&state, 1, "target.txt"),
            Some(target)
        );
        drop(state);
        assert_eq!(
            ztfs.read_inode_range(target, 0, 64).unwrap(),
            b"target-dirty-evidence"
        );
        assert_eq!(fs::read(dir.join(store::ROOT_FILE)).unwrap(), root_before);
        ztfs.fsync_inode(target).unwrap();
        drop(ztfs);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rename_over_clean_empty_target_commits_before_return() {
        let dir = PathBuf::from("target/test-v2-rename-clean-empty-target");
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
            ztfs.inner.state.read().unwrap().inodes[&target]
                .disk_filename
                .is_empty(),
            "the overwrite target must exercise the clean empty-root path"
        );
        let root_before = fs::read(dir.join(store::ROOT_FILE)).unwrap();

        ztfs.rename_name(1, "source.txt", 1, "target.txt").unwrap();
        let root_after = fs::read(dir.join(store::ROOT_FILE)).unwrap();
        assert_ne!(
            root_after, root_before,
            "a successful overwrite must publish its namespace before returning"
        );
        drop(ztfs);

        let reopened = ZeroTrustFs::new("pw", dir.clone());
        let state = reopened.inner.state.read().unwrap();
        assert!(ZeroTrustFs::find_child(&state, 1, "source.txt").is_none());
        assert_eq!(
            ZeroTrustFs::find_child(&state, 1, "target.txt"),
            Some(source)
        );
        assert!(!state.inodes.contains_key(&target));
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
        let baseline = PathBuf::from(format!("target/test-v2-empty-overwrite-baseline-{process}"));
        let successful = PathBuf::from(format!("target/test-v2-empty-overwrite-success-{process}"));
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
        let old_root = fs::read(baseline.join(store::ROOT_FILE)).unwrap();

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
            DurabilityEvent::Cleanup,
        ] {
            assert!(
                events.contains(&required),
                "overwrite trace omitted {required:?}"
            );
        }
        let new_root = fs::read(successful.join(store::ROOT_FILE)).unwrap();
        assert_ne!(new_root, old_root);
        drop(ztfs);
        fs::remove_dir_all(&successful).unwrap();

        for checkpoint in 1..=events.len() {
            let crashed = PathBuf::from(format!(
                "target/test-v2-empty-overwrite-{process}-checkpoint-{checkpoint}"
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
            let source_name = ZeroTrustFs::find_child(&state, 1, "source.txt");
            let target_name = ZeroTrustFs::find_child(&state, 1, "target.txt");
            let old_visible = source_name == Some(source) && target_name == Some(target);
            let new_visible = source_name.is_none() && target_name == Some(source);
            assert!(
                old_visible || new_visible,
                "checkpoint {checkpoint} exposed a mixed overwrite namespace"
            );
            let visible_root = fs::read(crashed.join(store::ROOT_FILE)).unwrap();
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
        let dir = PathBuf::from("target/test-v2-dirty-overlay-conflict");
        let _ = fs::remove_dir_all(&dir);
        let ztfs = ZeroTrustFs::new("pw", dir.clone());
        let ino = add_file(&ztfs, "retained.bin");
        ztfs.open_inode(ino).unwrap();
        ztfs.write_inode_content(ino, 0, b"not-lost").unwrap();
        let old_root = fs::read(dir.join(store::ROOT_FILE)).unwrap();
        fs::write(dir.join("_root (conflicted copy).age"), b"evidence").unwrap();

        assert!(ztfs.fsync_inode(ino).is_err());
        assert_eq!(fs::read(dir.join(store::ROOT_FILE)).unwrap(), old_root);
        assert!(ztfs.has_dirty_inode(ino));
        assert_eq!(ztfs.read_inode_range(ino, 0, 32).unwrap(), b"not-lost");
        {
            let overlay = ztfs.inner.dirty_overlay.lock().unwrap();
            let chunk = &overlay.files[&ino].chunks[&0];
            assert_eq!(chunk.len(), b"not-lost".len());
            assert!(chunk.capacity() < store::CHUNK_SIZE);
        }
        assert_eq!(
            fs::read(dir.join("_root (conflicted copy).age")).unwrap(),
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
        let baseline = PathBuf::from(format!("target/test-v2-overlay-crash-{process}-baseline"));
        let successful = PathBuf::from(format!("target/test-v2-overlay-crash-{process}-success"));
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
        let old_root = fs::read(baseline.join(store::ROOT_FILE)).unwrap();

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
        assert!(events.contains(&DurabilityEvent::Cleanup));
        ztfs.release_inode(ino).unwrap();
        drop(ztfs);
        fs::remove_dir_all(&successful).unwrap();

        for checkpoint in 1..=events.len() {
            let crashed = PathBuf::from(format!(
                "target/test-v2-overlay-crash-{process}-checkpoint-{checkpoint}"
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
                    fs::read(crashed.join(store::ROOT_FILE)).unwrap(),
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
    fn provider_generated_root_sibling_is_conflict_evidence() {
        let dir = PathBuf::from("target/test-v2-root-sibling");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("_root (conflicted copy).age"), b"evidence").unwrap();
        let error = ensure_no_head_siblings(&dir).unwrap_err();
        assert!(error.to_string().contains("_root"));
        assert_eq!(
            fs::read(dir.join("_root (conflicted copy).age")).unwrap(),
            b"evidence"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_delayed_old_head_latches_a_live_mount_read_only() {
        let dir = PathBuf::from("target/test-delayed-v1-head-on-v2");
        let _ = fs::remove_dir_all(&dir);
        let ztfs = ZeroTrustFs::new("pw", dir.clone());
        let committed = fs::read(dir.join(store::ROOT_FILE)).unwrap();

        fs::write(dir.join(INDEX_FILE), b"delayed provider v1 head").unwrap();
        let error = ztfs.inner.ensure_index_unchanged().unwrap_err();
        assert!(error.to_string().contains(INDEX_FILE), "{error}");
        assert!(ztfs.inner.read_only.load(Ordering::SeqCst));
        assert_eq!(fs::read(dir.join(store::ROOT_FILE)).unwrap(), committed);
        assert_eq!(
            fs::read(dir.join(INDEX_FILE)).unwrap(),
            b"delayed provider v1 head"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    // Committed format fixtures pin the on-disk layout across dependency
    // upgrades: they were generated by the 0.15.1 dependency set and every
    // later build must still open and read them byte-exactly. Regenerate only
    // for a deliberate, versioned format change that ships a migration.
    const FORMAT_FIXTURE_PASSPHRASE: &str = "format-fixture-passphrase";
    const FORMAT_FIXTURE_NAME: &str = "hello.txt";
    const FORMAT_FIXTURE_CONTENT: &[u8] = b"zerotrust-drive format fixture\n";

    fn committed_format_fixture(format: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/format")
            .join(format)
    }

    fn copy_tree(source: &Path, target: &Path) {
        fs::create_dir_all(target).unwrap();
        for entry in fs::read_dir(source).unwrap() {
            let entry = entry.unwrap();
            let destination = target.join(entry.file_name());
            if entry.file_type().unwrap().is_dir() {
                copy_tree(&entry.path(), &destination);
            } else {
                fs::copy(entry.path(), destination).unwrap();
            }
        }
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

        let v2 = committed_format_fixture("v2");
        let _ = fs::remove_dir_all(&v2);
        let mut ztfs = ZeroTrustFs::new(FORMAT_FIXTURE_PASSPHRASE, v2.clone());
        ztfs.stop_debounce_thread_for_test();
        let ino = add_file(&ztfs, FORMAT_FIXTURE_NAME);
        ztfs.open_inode(ino).unwrap();
        ztfs.write_inode_content(ino, 0, FORMAT_FIXTURE_CONTENT)
            .unwrap();
        ztfs.flush_state().unwrap();
        ztfs.release_inode(ino).unwrap();
        drop(ztfs);
    }

    #[test]
    fn a_wrong_passphrase_is_refused_before_the_root_is_used() {
        let v2 = committed_format_fixture("v2");
        let kdf = crate::crypto::load_kdf_with_fingerprint(&v2)
            .unwrap()
            .unwrap()
            .0;
        let right = crate::crypto::try_derive_key(FORMAT_FIXTURE_PASSPHRASE, &kdf).unwrap();
        // The valid control: the right key opens the committed root.
        assert_eq!(wrong_passphrase(&v2, &right), None);
        let wrong = crate::crypto::try_derive_key("not-the-passphrase", &kdf).unwrap();
        let failure = wrong_passphrase(&v2, &wrong).unwrap();
        assert_eq!(failure.class, Some(crate::refusal::Class::Passphrase));
        assert_eq!(
            failure.message,
            format!(
                "wrong passphrase: it does not open the root of {}",
                std::fs::canonicalize(&v2).unwrap().display()
            )
        );
        // A new store has no root to check.
        let empty = crate::remote::TestDir::new("wrong-passphrase-no-root");
        assert_eq!(wrong_passphrase(empty.path(), &wrong), None);
    }

    #[test]
    fn committed_v2_format_fixture_still_decrypts() {
        let directory = working_copy_of_format_fixture("v2");
        assert!(directory.join(store::ROOT_FILE).exists());
        let ztfs = ZeroTrustFs::new(FORMAT_FIXTURE_PASSPHRASE, directory.clone());
        let ino = {
            let state = ztfs.inner.state.read().unwrap();
            let ino = ZeroTrustFs::find_child(&state, 1, FORMAT_FIXTURE_NAME)
                .expect("fixture file must be listed");
            assert_eq!(state.inodes[&ino].size, FORMAT_FIXTURE_CONTENT.len() as u64);
            ino
        };
        assert_eq!(
            ztfs.read_inode_range(ino, 0, FORMAT_FIXTURE_CONTENT.len())
                .unwrap(),
            FORMAT_FIXTURE_CONTENT
        );
        drop(ztfs);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn setattr_applies_specific_mtime_and_atime_and_persists() {
        let dir = crate::remote::TestDir::new("setattr-specific-v2");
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
        let ino = ZeroTrustFs::find_child(&state, 1, "dated.txt")
            .expect("dated.txt must persist across reopen");
        let attr = ZeroTrustFs::inode_to_attr(ino, &state.inodes[&ino]);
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

        let before = now_secs();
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
        let entry = &state.inodes[&ino];
        assert!(
            entry.mtime_secs >= before,
            "expected mtime_secs {} >= {before}",
            entry.mtime_secs
        );
        assert!(attr.mtime >= SystemTime::UNIX_EPOCH + Duration::from_secs(before));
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
        let ino = ZeroTrustFs::find_child(&state, 1, "truncated.txt").unwrap();
        let attr = ZeroTrustFs::inode_to_attr(ino, &state.inodes[&ino]);
        assert_eq!(attr.size, 4);
        assert_eq!(attr.mtime, expected_mtime);
    }

    #[test]
    fn setattr_pre_epoch_time_saturates_to_zero_and_missing_inode_returns_enoent() {
        let dir = crate::remote::TestDir::new("setattr-pre-epoch");
        let mut ztfs = ZeroTrustFs::new("pw", dir.path().to_path_buf());
        ztfs.stop_debounce_thread_for_test();
        let ino = add_file(&ztfs, "ancient.txt");

        let pre_epoch = SystemTime::UNIX_EPOCH - Duration::from_secs(86_400);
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
        assert_eq!(attr.atime, SystemTime::UNIX_EPOCH);
        assert_eq!(attr.mtime, SystemTime::UNIX_EPOCH);
        {
            let state = ztfs.inner.state.read().unwrap();
            let entry = &state.inodes[&ino];
            assert_eq!(entry.atime_secs, 0);
            assert_eq!(entry.mtime_secs, 0);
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
        let dir = crate::remote::TestDir::new("v2-clean-flush-skip");
        let (writer, reader) = {
            let mut ztfs = ZeroTrustFs::new("pw", dir.path().to_path_buf());
            ztfs.stop_debounce_thread_for_test();
            let writer = add_file(&ztfs, "writer.txt");
            let reader = add_file(&ztfs, "reader.txt");
            ztfs.open_inode(reader).unwrap();
            ztfs.write_inode_content(reader, 0, b"steady").unwrap();
            ztfs.flush_state().unwrap();
            ztfs.release_inode(reader).unwrap();

            let key = *ztfs.inner.key.read().unwrap();
            let gen_before = store::load(dir.path(), &key).unwrap().1.number;
            let objects_before = object_count(dir.path());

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
                store::load(dir.path(), &key).unwrap().1.number,
                gen_before,
                "closing a clean read-only inode must not advance the v2 generation"
            );
            assert_eq!(
                object_count(dir.path()),
                objects_before,
                "closing a clean read-only inode must not materialize dirty objects"
            );
            assert!(
                ztfs.has_dirty_inode(writer),
                "unrelated dirty overlay must stay pending after clean inode close"
            );

            // Flushing the dirty inode itself commits the new generation.
            ztfs.flush_inode(writer).unwrap();
            assert_eq!(
                store::load(dir.path(), &key).unwrap().1.number,
                gen_before + 1
            );
            assert!(!ztfs.has_dirty_inode(writer));
            ztfs.release_inode(writer).unwrap();
            assert_eq!(
                store::load(dir.path(), &key).unwrap().1.number,
                gen_before + 1,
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
        let dir = crate::remote::TestDir::new("v2-metadata-flush-skip");
        let meta = {
            let mut ztfs = ZeroTrustFs::new("pw", dir.path().to_path_buf());
            ztfs.stop_debounce_thread_for_test();
            let meta = add_file(&ztfs, "meta.txt");
            let clean = add_file(&ztfs, "clean.txt");
            ztfs.flush_state().unwrap();

            let key = *ztfs.inner.key.read().unwrap();
            let gen_before = store::load(dir.path(), &key).unwrap().1.number;

            // Change metadata only on `meta` (no content write).
            ztfs.setattr_inode(meta, Some(0o640), None, None, None, None, None)
                .unwrap();

            // Flushing and releasing unrelated `clean` must not commit `meta`.
            ztfs.open_inode(clean).unwrap();
            ztfs.flush_inode(clean).unwrap();
            ztfs.release_inode(clean).unwrap();
            assert_eq!(
                store::load(dir.path(), &key).unwrap().1.number,
                gen_before,
                "clean inode flush must not commit unrelated pending metadata"
            );

            // Flushing `meta` commits its pending metadata change.
            ztfs.flush_inode(meta).unwrap();
            assert_eq!(
                store::load(dir.path(), &key).unwrap().1.number,
                gen_before + 1
            );
            meta
        };

        let reopened = ZeroTrustFs::new("pw", dir.path().to_path_buf());
        assert_eq!(
            reopened.inner.state.read().unwrap().inodes[&meta].perm,
            0o640
        );
    }

    #[test]
    fn unlink_clean_open_file_serves_orphan_reads_and_getattr_until_last_release() {
        let dir = crate::remote::TestDir::new("v2-unlink-clean-open-orphan");
        let (old_ino, new_ino) = {
            let mut ztfs = ZeroTrustFs::new("pw", dir.path().to_path_buf());
            ztfs.stop_debounce_thread_for_test();
            let ino = add_file(&ztfs, "doc.txt");
            ztfs.open_inode(ino).unwrap();
            ztfs.write_inode_content(ino, 0, b"immutable-v2-bytes")
                .unwrap();
            ztfs.flush_state().unwrap();
            ztfs.release_inode(ino).unwrap();

            let fh1 = ztfs.open_inode_with_mode(ino, false).unwrap();
            let fh2 = ztfs.open_inode_with_mode(ino, false).unwrap();
            assert_eq!(
                ztfs.inner.open_counts.lock().unwrap().get(&ino).copied(),
                Some(2)
            );

            ztfs.unlink_name(1, "doc.txt").unwrap();
            {
                let state = ztfs.inner.state.read().unwrap();
                assert!(ZeroTrustFs::find_child(&state, 1, "doc.txt").is_none());
                assert!(!state.inodes.contains_key(&ino));
            }
            assert!(ztfs.inner.orphan_inodes.read().unwrap().contains_key(&ino));

            assert_eq!(
                ztfs.read_inode_range(ino, 0, 64).unwrap(),
                b"immutable-v2-bytes"
            );
            assert_eq!(ztfs.read_inode_range(ino, 10, 8).unwrap(), b"v2-bytes");
            let attr = ztfs.getattr_inode(ino).unwrap();
            assert_eq!(attr.size, 18);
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
                b"immutable-v2-bytes"
            );
            assert_eq!(
                ztfs.read_inode_range(replacement, 0, 64).unwrap(),
                b"replacement"
            );

            // Releasing the first of two open handles keeps the orphan alive.
            ztfs.release_inode_handle(ino, fh1).unwrap();
            assert_eq!(
                ztfs.inner.open_counts.lock().unwrap().get(&ino).copied(),
                Some(1)
            );
            assert!(ztfs.inner.orphan_inodes.read().unwrap().contains_key(&ino));
            assert_eq!(
                ztfs.read_inode_range(ino, 0, 64).unwrap(),
                b"immutable-v2-bytes"
            );
            assert_eq!(ztfs.getattr_inode(ino).unwrap().nlink, 0);

            // Releasing the last open handle drops the orphan tombstone.
            ztfs.release_inode_handle(ino, fh2).unwrap();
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
        assert_eq!(ZeroTrustFs::find_child(&state, 1, "doc.txt"), Some(new_ino));
        assert!(!state.inodes.contains_key(&old_ino));
        drop(state);
        assert_eq!(
            reopened.read_inode_range(new_ino, 0, 64).unwrap(),
            b"replacement"
        );
    }

    #[test]
    fn rename_over_clean_open_target_keeps_old_immutable_contents_until_release() {
        let dir = crate::remote::TestDir::new("v2-rename-over-clean-open-target");
        let (source, target) = {
            let mut ztfs = ZeroTrustFs::new("pw", dir.path().to_path_buf());
            ztfs.stop_debounce_thread_for_test();
            let target = add_file(&ztfs, "target.txt");
            ztfs.open_inode(target).unwrap();
            ztfs.write_inode_content(target, 0, b"old-version").unwrap();
            ztfs.flush_state().unwrap();
            ztfs.release_inode(target).unwrap();

            // Reader holds `target.txt` open read-only.
            let reader_fh = ztfs.open_inode_with_mode(target, false).unwrap();

            // Atomic-save editor writes `target.tmp` (even with pending dirty data)
            // and renames it over `target.txt`.
            let source = add_file(&ztfs, "target.tmp");
            let writer_fh = ztfs.open_inode_with_mode(source, true).unwrap();
            ztfs.write_inode_content(source, 0, b"new-atomic-save")
                .unwrap();
            ztfs.flush_inode(source).unwrap();
            ztfs.release_inode_handle(source, writer_fh).unwrap();

            let root_before = fs::read(dir.path().join(store::ROOT_FILE)).unwrap();
            ztfs.rename_name(1, "target.tmp", 1, "target.txt").unwrap();
            let root_after = fs::read(dir.path().join(store::ROOT_FILE)).unwrap();
            assert_ne!(
                root_after, root_before,
                "overwriting an open target must still commit synchronously"
            );

            {
                let state = ztfs.inner.state.read().unwrap();
                assert!(ZeroTrustFs::find_child(&state, 1, "target.tmp").is_none());
                assert_eq!(
                    ZeroTrustFs::find_child(&state, 1, "target.txt"),
                    Some(source)
                );
                assert!(!state.inodes.contains_key(&target));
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
            ztfs.release_inode_handle(target, reader_fh).unwrap();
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
        assert!(ZeroTrustFs::find_child(&state, 1, "target.tmp").is_none());
        assert_eq!(
            ZeroTrustFs::find_child(&state, 1, "target.txt"),
            Some(source)
        );
        assert!(!state.inodes.contains_key(&target));
        drop(state);
        assert_eq!(
            reopened.read_inode_range(source, 0, 64).unwrap(),
            b"new-atomic-save"
        );
    }

    #[test]
    fn open_unlink_and_rename_refuse_dirty_and_writable_handles_and_reject_orphan_writes() {
        let dir = crate::remote::TestDir::new("v2-orphan-guards");
        let mut ztfs = ZeroTrustFs::new("pw", dir.path().to_path_buf());
        ztfs.stop_debounce_thread_for_test();

        let target = add_file(&ztfs, "target.txt");
        let source = add_file(&ztfs, "source.txt");
        ztfs.open_inode(target).unwrap();
        ztfs.write_inode_content(target, 0, b"committed").unwrap();
        ztfs.flush_state().unwrap();
        ztfs.release_inode(target).unwrap();

        // 1. Dirty open v2 file returns EBUSY on both unlink and overwrite rename.
        ztfs.open_inode(target).unwrap();
        ztfs.write_inode_content(target, 0, b"dirty-unflushed")
            .unwrap();
        assert_eq!(
            ztfs.unlink_name(1, "target.txt")
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EBUSY)
        );
        assert_eq!(
            ztfs.rename_name(1, "source.txt", 1, "target.txt")
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EBUSY)
        );
        ztfs.flush_state().unwrap();
        ztfs.release_inode(target).unwrap();

        // 2. Clean file with an open writable handle (O_RDWR/O_WRONLY) returns EBUSY.
        let writer_fh = ztfs.open_inode_with_mode(target, true).unwrap();
        let reader_fh = ztfs.open_inode_with_mode(target, false).unwrap();
        assert_eq!(
            ztfs.unlink_name(1, "target.txt")
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EBUSY)
        );
        assert_eq!(
            ztfs.rename_name(1, "source.txt", 1, "target.txt")
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EBUSY)
        );
        assert_eq!(
            ZeroTrustFs::find_child(&ztfs.inner.state.read().unwrap(), 1, "source.txt"),
            Some(source)
        );
        assert!(ztfs.inner.orphan_inodes.read().unwrap().is_empty());

        // Closing the writable handle leaves only the clean read-only handle,
        // so unlink now succeeds and orphans the inode.
        ztfs.release_inode_handle(target, writer_fh).unwrap();
        ztfs.unlink_name(1, "target.txt").unwrap();
        assert!(
            ztfs.inner
                .orphan_inodes
                .read()
                .unwrap()
                .contains_key(&target)
        );

        // 3. Defense-in-depth: writes, truncates, size-changing setattr, and
        // reopening on an orphaned inode fail cleanly without dirtying state.
        assert_eq!(
            ztfs.write_inode_content(target, 0, b"nope")
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EBADF)
        );
        assert_eq!(
            ztfs.truncate_inode(target, 0).unwrap_err().raw_os_error(),
            Some(libc::EBADF)
        );
        let perm_before = ztfs.getattr_inode(target).unwrap().perm;
        assert_eq!(
            ztfs.setattr_inode(target, Some(0o600), None, None, Some(1), None, None)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EBADF)
        );
        assert_eq!(ztfs.getattr_inode(target).unwrap().perm, perm_before);
        assert!(!ztfs.has_dirty_inode(target));

        // Non-size metadata setattr updates only the in-memory orphan snapshot.
        let updated = ztfs
            .setattr_inode(target, Some(0o600), None, None, None, None, None)
            .unwrap();
        assert_eq!(updated.perm, 0o600);
        assert_eq!(updated.nlink, 0);
        assert!(
            !ztfs
                .inner
                .pending_metadata_inodes
                .lock()
                .unwrap()
                .contains(&target)
        );
        assert_eq!(
            ztfs.open_inode(target).unwrap_err().raw_os_error(),
            Some(libc::ENOENT)
        );
        assert_eq!(
            ztfs.read_inode_range(target, 0, 64).unwrap(),
            b"dirty-unflushed"
        );

        ztfs.release_inode_handle(target, reader_fh).unwrap();
        assert!(ztfs.inner.orphan_inodes.read().unwrap().is_empty());
    }

    #[test]
    fn rename_over_open_target_rollback_unmount_and_latched_release() {
        use crate::fault::FaultInjectionGuard;

        let dir = crate::remote::TestDir::new("v2-orphan-rollback-unmount");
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
            assert!(
                err.raw_os_error() != Some(libc::EBUSY),
                "fault injection should fail commit rather than EBUSY: {err}"
            );

            // Rollback must restore target in state and remove any orphan entry.
            {
                let state = ztfs.inner.state.read().unwrap();
                assert_eq!(
                    ZeroTrustFs::find_child(&state, 1, "source.txt"),
                    Some(source)
                );
                assert_eq!(
                    ZeroTrustFs::find_child(&state, 1, "target.txt"),
                    Some(target)
                );
                assert!(state.inodes.contains_key(&target));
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
            assert!(ZeroTrustFs::find_child(&state, 1, "target.txt").is_none());
            assert!(!state.inodes.contains_key(&target));
            assert_eq!(
                ZeroTrustFs::find_child(&state, 1, "source.txt"),
                Some(source)
            );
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
                assert!(ZeroTrustFs::find_child(&state, 1, "source.txt").is_none());
                assert_eq!(
                    ZeroTrustFs::find_child(&state, 1, "fresh.txt"),
                    Some(source)
                );
                assert_eq!(
                    ZeroTrustFs::find_child(&state, 1, "target.txt"),
                    Some(target)
                );
            }
            assert_eq!(
                ztfs.read_inode_range(source, 0, 64).unwrap(),
                b"source-data"
            );
        }
    }

    #[test]
    fn mount_reuses_recovery_validated_object_cache() {
        let dir = crate::remote::TestDir::new("v2-mount-memoize");
        {
            let mut ztfs = ZeroTrustFs::new("pw", dir.path().to_path_buf());
            ztfs.stop_debounce_thread_for_test();

            // Create an unchanged 3-chunk file (`big.bin`) and a 1-chunk file
            // (`small.txt`) updated across 6 flushed generations.
            let big = add_file(&ztfs, "big.bin");
            let small = add_file(&ztfs, "small.txt");
            ztfs.open_inode(big).unwrap();
            for (chunk_idx, marker) in [(0u64, b'A'), (1, b'B'), (2, b'C')] {
                ztfs.write_inode_content(big, chunk_idx * store::CHUNK_SIZE as u64, &[marker; 64])
                    .unwrap();
            }
            ztfs.open_inode(small).unwrap();
            ztfs.write_inode_content(small, 0, b"gen-1").unwrap();
            ztfs.flush_state().unwrap();
            ztfs.release_inode(big).unwrap();

            for gen_num in 2..=6u8 {
                let payload = format!("gen-{gen_num}");
                ztfs.write_inode_content(small, 0, payload.as_bytes())
                    .unwrap();
                ztfs.flush_state().unwrap();
            }
            ztfs.release_inode(small).unwrap();
        }

        // Mounting the 6-generation store runs recovery audit AND startup
        // snapshot validation. Every unique chunk, tree node, and file root
        // should be read and decrypted once:
        // - Data: 3 (big.bin) + 6 (small.txt x 6) = 9
        // - Tree: 1 (big.bin) + 6 (small.txt x 6) = 7
        // - FileRoot: 1 (big.bin) + 6 (small.txt x 6) = 7
        let counter = store::ObjectReadCounterGuard::start();
        let mut reopened = ZeroTrustFs::new("pw", dir.path().to_path_buf());
        reopened.stop_debounce_thread_for_test();
        let counts = counter.snapshot();
        assert_eq!(counts.data, 9);
        assert_eq!(counts.tree, 7);
        assert_eq!(counts.file_root, 7);

        let small = {
            let state = reopened.inner.state.read().unwrap();
            ZeroTrustFs::find_child(&state, 1, "small.txt").unwrap()
        };
        assert_eq!(reopened.read_inode_range(small, 0, 16).unwrap(), b"gen-6");
    }

    #[cfg(unix)]
    #[test]
    fn overlay_flush_of_16_dirty_chunks_batches_objects_and_sync_barrier() {
        use crate::fault::{DurabilityEvent, FaultInjectionGuard};

        let dir = crate::remote::TestDir::new("v2-batched-16-chunk-flush");
        let mut ztfs = ZeroTrustFs::new("pw", dir.path().to_path_buf());
        ztfs.stop_debounce_thread_for_test();
        let ino = add_file(&ztfs, "sixteen.bin");
        ztfs.open_inode(ino).unwrap();

        // 1. Write 16 distinct dirty chunks into the overlay (at DIRTY_CHUNK_LIMIT).
        for chunk in 0..DIRTY_CHUNK_LIMIT {
            let offset = chunk as u64 * store::CHUNK_SIZE as u64;
            ztfs.write_inode_content(ino, offset, &[chunk as u8 + 1; 32])
                .unwrap();
        }
        assert_eq!(ztfs.inner.dirty_overlay.lock().unwrap().chunk_count, 16);

        let objects_before = object_count(dir.path());
        let writes = store::ObjectWriteCounterGuard::start();
        let reads = store::ObjectReadCounterGuard::start();
        let recorder = FaultInjectionGuard::record();
        ztfs.fsync_inode(ino).unwrap();
        let checkpoints = recorder.checkpoints();
        let write_counts = writes.snapshot();
        let read_counts = reads.snapshot();
        drop(recorder);

        // 16 data + 1 tree + 1 file root = 18 file objects (+ 1 index + 1 generation = 20 total).
        assert_eq!(write_counts.data, 16);
        assert_eq!(write_counts.tree, 1);
        assert_eq!(write_counts.file_root, 1);
        assert_eq!(write_counts.index, 1);
        assert_eq!(write_counts.generation, 1);
        assert_eq!(write_counts.total(), 20);
        assert_eq!(object_count(dir.path()) - objects_before, 20);
        assert_eq!(read_counts.data, 0);

        let barrier_positions: Vec<usize> = checkpoints
            .iter()
            .enumerate()
            .filter_map(|(idx, cp)| {
                (cp.event == DurabilityEvent::DirectorySync
                    && cp.context == "sync deferred v2 objects before generation commit")
                    .then_some(idx)
            })
            .collect();
        assert_eq!(
            barrier_positions.len(),
            1,
            "expected exactly one objects-directory barrier for the 16-chunk flush"
        );
        let barrier_idx = barrier_positions[0];
        let before_barrier = &checkpoints[..barrier_idx];
        assert_eq!(
            before_barrier
                .iter()
                .filter(|cp| cp.event == DurabilityEvent::FileSync)
                .count(),
            18,
            "16 data + 1 tree + 1 file root deferred writes must emit 18 FileSyncs before the barrier"
        );
        assert_eq!(
            before_barrier
                .iter()
                .filter(|cp| cp.event == DurabilityEvent::DirectorySync)
                .count(),
            0,
            "deferred object writes must emit zero DirectorySyncs before the barrier"
        );
        let root_stage_idx = checkpoints
            .iter()
            .position(|cp| cp.context == "stage authenticated v2 root")
            .expect("root staging checkpoint must follow the barrier");
        assert!(
            barrier_idx < root_stage_idx,
            "the deferred-objects barrier must precede generation commit and root staging"
        );

        // 2. Overwrite all 16 chunks of the now-committed 16-chunk file.
        for chunk in 0..DIRTY_CHUNK_LIMIT {
            let offset = chunk as u64 * store::CHUNK_SIZE as u64;
            ztfs.write_inode_content(ino, offset, &[chunk as u8 + 100; 32])
                .unwrap();
        }
        let objects_before = object_count(dir.path());
        writes.reset();
        reads.reset();
        let recorder = FaultInjectionGuard::record();
        ztfs.fsync_inode(ino).unwrap();
        let update_checkpoints = recorder.checkpoints();
        let update_writes = writes.snapshot();
        let update_reads = reads.snapshot();
        drop(recorder);

        assert_eq!(update_writes.data, 16);
        assert_eq!(update_writes.tree, 1);
        assert_eq!(update_writes.file_root, 1);
        assert_eq!(update_writes.index, 1);
        assert_eq!(update_writes.generation, 1);
        assert_eq!(update_writes.total(), 20);
        assert_eq!(object_count(dir.path()) - objects_before, 20);
        assert_eq!(
            update_reads.data, 0,
            "batched flush must use overlay bytes directly without re-reading base chunks"
        );
        assert_eq!(update_reads.tree, 1);
        assert_eq!(update_reads.file_root, 1);

        let update_barrier_idx = update_checkpoints
            .iter()
            .position(|cp| {
                cp.event == DurabilityEvent::DirectorySync
                    && cp.context == "sync deferred v2 objects before generation commit"
            })
            .expect("overwrite flush must emit the single deferred-objects barrier");
        assert_eq!(
            update_checkpoints[..update_barrier_idx]
                .iter()
                .filter(|cp| cp.event == DurabilityEvent::FileSync)
                .count(),
            18
        );
        assert_eq!(
            update_checkpoints[..update_barrier_idx]
                .iter()
                .filter(|cp| cp.event == DurabilityEvent::DirectorySync)
                .count(),
            0
        );

        // 3. Rewriting all 16 chunks with identical bytes produces zero new file objects
        //    and reuses the exact same encoded file root.
        let root_before_noop = ztfs.inner.state.read().unwrap().inodes[&ino]
            .disk_filename
            .clone();
        for chunk in 0..DIRTY_CHUNK_LIMIT {
            let offset = chunk as u64 * store::CHUNK_SIZE as u64;
            ztfs.write_inode_content(ino, offset, &[chunk as u8 + 100; 32])
                .unwrap();
        }
        writes.reset();
        let recorder = FaultInjectionGuard::record();
        ztfs.fsync_inode(ino).unwrap();
        let noop_checkpoints = recorder.checkpoints();
        let noop_writes = writes.snapshot();
        drop(recorder);

        assert_eq!(noop_writes.data, 0);
        assert_eq!(noop_writes.tree, 0);
        assert_eq!(noop_writes.file_root, 0);
        assert_eq!(
            ztfs.inner.state.read().unwrap().inodes[&ino].disk_filename,
            root_before_noop,
            "identical rewrite of all 16 chunks must reuse the existing file root"
        );
        assert!(
            !noop_checkpoints
                .iter()
                .any(|cp| cp.context == "sync deferred v2 objects before generation commit"),
            "no-op file flush writes no deferred objects and needs no objects-directory barrier"
        );

        // 4. Shrink then rewrite identical prefix on the shrunk boundary chunk must still
        //    truncate the on-disk chunk rather than falsely skipping it as a no-op.
        let shrink_ino = add_file(&ztfs, "shrink-prefix.bin");
        ztfs.open_inode(shrink_ino).unwrap();
        ztfs.write_inode_content(shrink_ino, 0, b"abcdefghij")
            .unwrap();
        ztfs.fsync_inode(shrink_ino).unwrap();
        ztfs.truncate_inode(shrink_ino, 5).unwrap();
        ztfs.write_inode_content(shrink_ino, 0, b"a").unwrap();
        ztfs.fsync_inode(shrink_ino).unwrap();
        ztfs.release_inode(shrink_ino).unwrap();
        ztfs.release_inode(ino).unwrap();
        drop(writes);
        drop(reads);
        drop(ztfs);

        // Reopen proves root-last recovery and full reachability validation of both files.
        let reopened = ZeroTrustFs::new("pw", dir.path().to_path_buf());
        for chunk in 0..DIRTY_CHUNK_LIMIT {
            let offset = chunk as u64 * store::CHUNK_SIZE as u64;
            assert_eq!(
                reopened.read_inode_range(ino, offset, 32).unwrap(),
                vec![chunk as u8 + 100; 32]
            );
        }
        assert_eq!(
            reopened.read_inode_range(shrink_ino, 0, 16).unwrap(),
            b"abcde"
        );
    }

    #[cfg(unix)]
    #[test]
    fn overlay_flush_crash_before_barrier_recovers_old_and_gc_handles_orphans() {
        use crate::fault::{DurabilityCheckpoint, DurabilityEvent, FaultInjectionGuard};

        let root_dir = crate::remote::TestDir::new("v2-pre-barrier-crash");
        let baseline = root_dir.path().join("baseline");
        let ino;
        {
            let mut ztfs = ZeroTrustFs::new("pw", baseline.clone());
            ztfs.stop_debounce_thread_for_test();
            ino = add_file(&ztfs, "sixteen.bin");
            ztfs.open_inode(ino).unwrap();
            ztfs.write_inode_content(ino, 0, b"old-generation").unwrap();
            ztfs.fsync_inode(ino).unwrap();
            ztfs.release_inode(ino).unwrap();
        }
        let old_root = fs::read(baseline.join(store::ROOT_FILE)).unwrap();
        let baseline_preview = store::gc_preview(&baseline, "pw").unwrap();
        assert_eq!(baseline_preview.candidate_objects, 0);

        let fault_cases = [
            (
                "mid-data-fsync",
                DurabilityCheckpoint::new(DurabilityEvent::FileSync, "publish immutable v2 object"),
                8usize,
            ),
            (
                "file-root-fsync",
                DurabilityCheckpoint::new(DurabilityEvent::FileSync, "publish immutable v2 object"),
                18usize,
            ),
            (
                "objects-barrier",
                DurabilityCheckpoint::new(
                    DurabilityEvent::DirectorySync,
                    "sync deferred v2 objects before generation commit",
                ),
                1usize,
            ),
        ];

        for (label, checkpoint, occurrence) in fault_cases {
            let crashed = root_dir.path().join(label);
            copy_test_directory(&baseline, &crashed);
            {
                let mut ztfs = ZeroTrustFs::new("pw", crashed.clone());
                ztfs.stop_debounce_thread_for_test();
                ztfs.open_inode(ino).unwrap();
                for chunk in 0..DIRTY_CHUNK_LIMIT {
                    let offset = chunk as u64 * store::CHUNK_SIZE as u64;
                    ztfs.write_inode_content(ino, offset, &[chunk as u8 + 50; 16])
                        .unwrap();
                }
                let injector = FaultInjectionGuard::fail_at_matching(checkpoint, occurrence);
                let result = ztfs.fsync_inode(ino);
                drop(injector);
                assert!(result.is_err(), "{label}: expected injected crash");
                // Stop Drop from flushing after the simulated crash.
                *ztfs.inner.persistence_failure.lock().unwrap() =
                    Some("simulated crash before barrier".to_string());
            }

            // Simulate a torn deferred object file left behind in objects/ on power loss.
            let objects_dir = crashed
                .join(store::OBJECT_DIRECTORY)
                .join(store::OBJECTS_DIRECTORY);
            let torn_name = "deadbeefdeadbeefdeadbeefdeadbeef.z2";
            fs::write(objects_dir.join(torn_name), b"torn-deferred-bytes").unwrap();

            // Reopen must recover the exact old generation untouched.
            assert_eq!(fs::read(crashed.join(store::ROOT_FILE)).unwrap(), old_root);
            {
                let reopened = ZeroTrustFs::new("pw", crashed.clone());
                assert_eq!(
                    reopened.read_inode_range(ino, 0, 32).unwrap(),
                    b"old-generation",
                    "{label}: chunk 0 did not recover exact old generation"
                );
                assert!(
                    reopened
                        .read_inode_range(ino, store::CHUNK_SIZE as u64, 16)
                        .unwrap()
                        .is_empty(),
                    "{label}: old generation must not grow past original EOF"
                );
            }

            // GC preview must see the exact baseline reachable set, classify the
            // unreachable deferred objects as candidates, and preserve the torn file.
            let preview = store::gc_preview(&crashed, "pw").unwrap();
            assert_eq!(
                preview.reachable_objects, baseline_preview.reachable_objects,
                "{label}: reachable object count changed across pre-barrier crash"
            );
            assert!(
                preview.candidate_objects > 0,
                "{label}: expected unreachable deferred objects to be detected as GC candidates"
            );
            assert_eq!(
                preview.preserved_unidentified_objects, 1,
                "{label}: expected the torn deferred object to be preserved cleanly by C5 GC"
            );
            fs::remove_dir_all(&crashed).unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    fn mount_read_cache_eliminates_sequential_read_amplification() {
        let dir = crate::remote::TestDir::new("v2-mount-read-cache");
        let payload: Vec<u8> = (0..store::CHUNK_SIZE)
            .map(|i| ((i.wrapping_mul(73) ^ (i >> 7)) & 0xff) as u8)
            .collect();

        {
            let mut ztfs = ZeroTrustFs::new("pw", dir.path().to_path_buf());
            ztfs.stop_debounce_thread_for_test();
            let ino = add_file(&ztfs, "chunk.bin");
            ztfs.open_inode(ino).unwrap();
            ztfs.write_inode_content(ino, 0, &payload).unwrap();
            ztfs.fsync_inode(ino).unwrap();
            ztfs.release_inode(ino).unwrap();
        }

        // Remount cleanly so dirty overlay is empty and read path goes through
        // the mount's NamespacePin and read_cache.
        let mut reopened = ZeroTrustFs::new("pw", dir.path().to_path_buf());
        reopened.stop_debounce_thread_for_test();
        let ino =
            ZeroTrustFs::find_child(&reopened.inner.state.read().unwrap(), 1, "chunk.bin").unwrap();

        let slice_len = 128 * 1024;
        let slices = store::CHUNK_SIZE / slice_len;
        let counter = store::ObjectReadCounterGuard::start();
        let mut assembled = Vec::with_capacity(store::CHUNK_SIZE);
        for step in 0..slices {
            let offset = (step * slice_len) as u64;
            let part = reopened.read_inode_range(ino, offset, slice_len).unwrap();
            assembled.extend_from_slice(&part);
        }
        let counts = counter.snapshot();
        assert_eq!(assembled, payload);
        assert_eq!(
            counts.data, 1,
            "32 x 128 KiB reads of one 4 MiB chunk must authenticate only 1 data object"
        );
        assert_eq!(counts.tree, 1);
        assert_eq!(counts.file_root, 1);
        assert_eq!(reopened.inner.read_cache.counts(), (1, 1, 1));

        // Clean read-only open file unlinked into orphan_inodes also serves from
        // the same immutable read cache without re-reading disk.
        let fh = reopened.open_inode_with_mode(ino, false).unwrap();
        reopened.unlink_name(1, "chunk.bin").unwrap();
        reopened
            .inner
            .state
            .read()
            .unwrap()
            .assert_child_names_consistent();
        counter.reset();
        let orphan_tail = reopened
            .read_inode_range(ino, (store::CHUNK_SIZE - 64) as u64, 64)
            .unwrap();
        assert_eq!(orphan_tail, &payload[store::CHUNK_SIZE - 64..]);
        assert_eq!(counter.snapshot().data, 0);
        reopened.release_inode_handle(ino, fh).unwrap();

        // Writing a new file generation produces new ObjectRefs so cached
        // immutable objects never serve stale content.
        let owner = fuser::Owner { uid: 501, gid: 20 };
        let (new_ino, _, new_fh) = reopened
            .create_name(1, "chunk.bin", 0o600, libc::O_RDWR, owner)
            .unwrap();
        reopened
            .write_inode_content(new_ino, 0, b"gen-one")
            .unwrap();
        reopened.fsync_inode(new_ino).unwrap();
        assert_eq!(
            reopened.read_inode_range(new_ino, 0, 16).unwrap(),
            b"gen-one"
        );
        reopened
            .write_inode_content(new_ino, 0, b"gen-two!")
            .unwrap();
        reopened.fsync_inode(new_ino).unwrap();
        assert_eq!(
            reopened.read_inode_range(new_ino, 0, 16).unwrap(),
            b"gen-two!"
        );
        reopened.release_inode_handle(new_ino, new_fh).unwrap();
    }

    #[test]
    fn child_name_key_hash_matches_owned_tuple() {
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};

        fn hash_of<T: Hash + ?Sized>(value: &T) -> u64 {
            let mut hasher = DefaultHasher::new();
            value.hash(&mut hasher);
            hasher.finish()
        }

        for (parent, name) in [
            (1u64, ""),
            (1, "alpha.txt"),
            (42, "nested-file-with-unicode-λ.bin"),
            (u64::MAX, "edge"),
        ] {
            let owned = (parent, name.to_string());
            let borrowed: &dyn ChildNameKey = &(parent, name);
            assert_eq!(hash_of(&owned), hash_of(borrowed));
        }
    }

    #[cfg(unix)]
    #[test]
    fn child_name_index_consistent_across_mutations_rollbacks_orphans_and_fast_forward() {
        use crate::fault::FaultInjectionGuard;

        let owner = fuser::Owner { uid: 501, gid: 20 };
        let assert_consistent = |ztfs: &ZeroTrustFs| {
            ztfs.inner
                .state
                .read()
                .unwrap()
                .assert_child_names_consistent();
        };

        // --- V2 store: create, mknod, mkdir, rename, overwrite, orphan, unlink, rmdir, rollback, reopen ---
        let dir = crate::remote::TestDir::new("child-name-index-v2");
        {
            let mut ztfs = ZeroTrustFs::new("pw", dir.path().to_path_buf());
            ztfs.stop_debounce_thread_for_test();
            assert_consistent(&ztfs);

            // create_name + EEXIST
            let (f1, _, fh1) = ztfs
                .create_name(1, "created.txt", 0o600, libc::O_RDWR, owner)
                .unwrap();
            assert_consistent(&ztfs);
            assert_eq!(
                ZeroTrustFs::find_child(&ztfs.inner.state.read().unwrap(), 1, "created.txt"),
                Some(f1)
            );
            assert_eq!(
                ztfs.create_name(1, "created.txt", 0o600, libc::O_RDWR, owner)
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::EEXIST)
            );
            ztfs.write_inode_content(f1, 0, b"first").unwrap();
            ztfs.fsync_inode(f1).unwrap();
            ztfs.release_inode_handle(f1, fh1).unwrap();
            assert_consistent(&ztfs);

            // mknod_name + EEXIST
            let (f2, _) = ztfs.mknod_name(1, "mknod.txt", 0o600, owner).unwrap();
            assert_consistent(&ztfs);
            assert_eq!(
                ZeroTrustFs::find_child(&ztfs.inner.state.read().unwrap(), 1, "mknod.txt"),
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
                ZeroTrustFs::find_child(&ztfs.inner.state.read().unwrap(), 1, "created.txt"),
                Some(f1)
            );
            assert_eq!(
                ZeroTrustFs::find_child(&ztfs.inner.state.read().unwrap(), dir_a, "created.txt"),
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
                ZeroTrustFs::find_child(&ztfs.inner.state.read().unwrap(), dir_a, "created.txt"),
                None
            );
            assert_eq!(
                ZeroTrustFs::find_child(&ztfs.inner.state.read().unwrap(), dir_a, "moved.txt"),
                Some(nested)
            );

            ztfs.rename_name(dir_a, "moved.txt", dir_b, "in_b.txt")
                .unwrap();
            assert_consistent(&ztfs);
            assert_eq!(
                ZeroTrustFs::find_child(&ztfs.inner.state.read().unwrap(), dir_a, "moved.txt"),
                None
            );
            assert_eq!(
                ZeroTrustFs::find_child(&ztfs.inner.state.read().unwrap(), dir_b, "in_b.txt"),
                Some(nested)
            );

            // Empty dir_a can now be removed via rmdir_name.
            ztfs.rmdir_name(1, "dir_a").unwrap();
            assert_consistent(&ztfs);
            assert_eq!(
                ZeroTrustFs::find_child(&ztfs.inner.state.read().unwrap(), 1, "dir_a"),
                None
            );

            // Clean open-file orphaning via unlink_name, replacement creation, and orphan release.
            let orphan_fh = ztfs.open_inode_with_mode(f1, false).unwrap();
            ztfs.unlink_name(1, "created.txt").unwrap();
            assert_consistent(&ztfs);
            assert_eq!(
                ZeroTrustFs::find_child(&ztfs.inner.state.read().unwrap(), 1, "created.txt"),
                None
            );
            let (f1_new, _) = ztfs.mknod_name(1, "created.txt", 0o600, owner).unwrap();
            assert_consistent(&ztfs);
            assert_eq!(
                ZeroTrustFs::find_child(&ztfs.inner.state.read().unwrap(), 1, "created.txt"),
                Some(f1_new)
            );
            assert_eq!(ztfs.read_inode_range(f1, 0, 16).unwrap(), b"first");
            ztfs.release_inode_handle(f1, orphan_fh).unwrap();
            assert_consistent(&ztfs);

            // Failed overwrite-rename commit rolls back both children and child_names.
            ztfs.flush_state().unwrap();
            let injector = FaultInjectionGuard::fail_at(1);
            assert!(ztfs.rename_name(1, "mknod.txt", 1, "created.txt").is_err());
            drop(injector);
            assert_consistent(&ztfs);
            {
                let state = ztfs.inner.state.read().unwrap();
                assert_eq!(ZeroTrustFs::find_child(&state, 1, "mknod.txt"), Some(f2));
                assert_eq!(
                    ZeroTrustFs::find_child(&state, 1, "created.txt"),
                    Some(f1_new)
                );
            }

            // Succeed overwrite-rename and verify updated index.
            ztfs.rename_name(1, "mknod.txt", 1, "created.txt").unwrap();
            assert_consistent(&ztfs);
            {
                let state = ztfs.inner.state.read().unwrap();
                assert_eq!(ZeroTrustFs::find_child(&state, 1, "mknod.txt"), None);
                assert_eq!(ZeroTrustFs::find_child(&state, 1, "created.txt"), Some(f2));
            }
            ztfs.flush_state().unwrap();
        }

        // Reopen V2 store and confirm child_names is rebuilt from on-disk index JSON.
        {
            let mut reopened = ZeroTrustFs::new("pw", dir.path().to_path_buf());
            reopened.stop_debounce_thread_for_test();
            assert_consistent(&reopened);
            let state = reopened.inner.state.read().unwrap();
            assert!(ZeroTrustFs::find_child(&state, 1, "created.txt").is_some());
            assert!(ZeroTrustFs::find_child(&state, 1, "mknod.txt").is_none());
            let dir_b = ZeroTrustFs::find_child(&state, 1, "dir_b").unwrap();
            assert!(ZeroTrustFs::find_child(&state, dir_b, "in_b.txt").is_some());
        }

        // --- V2 remote fast-forward: fast_forward_pinned + store::load_with_pin rebuild child_names ---
        let ff_source = crate::remote::TestDir::new("child-name-index-ff-src");
        let ff_target = crate::remote::TestDir::new("child-name-index-ff-dst");
        {
            let mut src = ZeroTrustFs::new("pw", ff_source.path().to_path_buf());
            src.stop_debounce_thread_for_test();
            src.mknod_name(1, "gen1.txt", 0o600, owner).unwrap();
            src.flush_state().unwrap();
        }
        // Clone generation 1 to target, then advance source to generation 2.
        fn copy_dir_recursive(from: &Path, to: &Path) {
            fs::create_dir_all(to).unwrap();
            for entry in fs::read_dir(from).unwrap() {
                let entry = entry.unwrap();
                let dst = to.join(entry.file_name());
                if entry.file_type().unwrap().is_dir() {
                    copy_dir_recursive(&entry.path(), &dst);
                } else {
                    fs::copy(entry.path(), dst).unwrap();
                }
            }
        }
        copy_dir_recursive(ff_source.path(), ff_target.path());
        {
            let mut src = ZeroTrustFs::new("pw", ff_source.path().to_path_buf());
            src.stop_debounce_thread_for_test();
            src.mknod_name(1, "gen2.txt", 0o600, owner).unwrap();
            src.unlink_name(1, "gen1.txt").unwrap();
            src.flush_state().unwrap();
        }
        // Copy new immutable objects from source to target and fast-forward target.
        let src_objects = ff_source
            .path()
            .join(store::OBJECT_DIRECTORY)
            .join(store::OBJECTS_DIRECTORY);
        let dst_objects = ff_target
            .path()
            .join(store::OBJECT_DIRECTORY)
            .join(store::OBJECTS_DIRECTORY);
        for entry in fs::read_dir(&src_objects).unwrap() {
            let entry = entry.unwrap();
            let dst = dst_objects.join(entry.file_name());
            if !dst.exists() {
                fs::copy(entry.path(), dst).unwrap();
            }
        }
        let (kdf, kdf_fp) = crate::crypto::load_kdf_with_fingerprint(ff_target.path())
            .unwrap()
            .unwrap();
        let key = crate::crypto::try_derive_key("pw", &kdf).unwrap();
        let pin = store::NamespacePin::capture(ff_target.path()).unwrap();
        let (_, current_state) = store::load_with_pin(ff_target.path(), &key, &pin).unwrap();
        let (_, target_state) = store::load(ff_source.path(), &key).unwrap();
        store::fast_forward_pinned(
            ff_target.path(),
            &key,
            &current_state,
            target_state.generation,
            &kdf_fp,
            &pin,
            store::ChildFiles::Validate,
        )
        .unwrap();

        let (loaded_index, _) = store::load_with_pin(ff_target.path(), &key, &pin).unwrap();
        loaded_index.assert_child_names_consistent();
        assert_eq!(ZeroTrustFs::find_child(&loaded_index, 1, "gen1.txt"), None);
        assert!(ZeroTrustFs::find_child(&loaded_index, 1, "gen2.txt").is_some());

        let mut mounted_target = ZeroTrustFs::new("pw", ff_target.path().to_path_buf());
        mounted_target.stop_debounce_thread_for_test();
        assert_consistent(&mounted_target);
        {
            let state = mounted_target.inner.state.read().unwrap();
            assert_eq!(ZeroTrustFs::find_child(&state, 1, "gen1.txt"), None);
            assert!(ZeroTrustFs::find_child(&state, 1, "gen2.txt").is_some());
        }
    }

    #[cfg(unix)]
    #[test]
    fn large_directory_5000_entries_o1_lookup_measurement() {
        const COUNT: usize = 5_000;
        let dir = crate::remote::TestDir::new("child-name-index-5000");
        let mut ztfs = ZeroTrustFs::new("pw", dir.path().to_path_buf());
        ztfs.stop_debounce_thread_for_test();
        let owner = fuser::Owner { uid: 501, gid: 20 };

        let mut expected = Vec::with_capacity(COUNT);
        let create_start = Instant::now();
        for i in 0..COUNT {
            let name = format!("entry-{i:05}.txt");
            let (ino, _) = ztfs.mknod_name(1, &name, 0o600, owner).unwrap();
            expected.push((name, ino));
        }
        let create_elapsed = create_start.elapsed();

        let state = ztfs.inner.state.read().unwrap();
        state.assert_child_names_consistent();

        let lookup_start = Instant::now();
        for (name, ino) in &expected {
            assert_eq!(ZeroTrustFs::find_child(&state, 1, name), Some(*ino));
        }
        for i in 0..1_000 {
            let missing = format!("missing-{i:05}.txt");
            assert_eq!(ZeroTrustFs::find_child(&state, 1, &missing), None);
        }
        let lookup_elapsed = lookup_start.elapsed();

        // Measure tail-entry lookups vs head-entry lookups to verify O(1)
        // position independence (linear scan would be ~5000x slower at tail).
        let head_name = &expected[0].0;
        let tail_name = &expected[COUNT - 1].0;
        let mut hits = 0usize;
        let head_start = Instant::now();
        for _ in 0..1_000 {
            if ZeroTrustFs::find_child(&state, 1, head_name).is_some() {
                hits += 1;
            }
        }
        let head_elapsed = head_start.elapsed();
        let tail_start = Instant::now();
        for _ in 0..1_000 {
            if ZeroTrustFs::find_child(&state, 1, tail_name).is_some() {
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

    #[cfg(unix)]
    #[test]
    #[ignore = "micro-benchmark for 50,000-entry directory find_child lookup (run with --release -- --ignored --nocapture)"]
    fn bench_find_child_50k_entries() {
        const COUNT: usize = 50_000;
        let dir = crate::remote::TestDir::new("bench-find-child-50k");
        let mut ztfs = ZeroTrustFs::new("pw", dir.path().to_path_buf());
        ztfs.stop_debounce_thread_for_test();
        let owner = fuser::Owner { uid: 501, gid: 20 };

        let mut names = Vec::with_capacity(COUNT);
        let create_start = Instant::now();
        for i in 0..COUNT {
            let name = format!("file-{i:06}.dat");
            let (ino, _) = ztfs.mknod_name(1, &name, 0o600, owner).unwrap();
            names.push((name, ino));
        }
        let create_ms = create_start.elapsed().as_secs_f64() * 1000.0;

        let state = ztfs.inner.state.read().unwrap();
        state.assert_child_names_consistent();

        let indexed_start = Instant::now();
        for (name, ino) in &names {
            assert_eq!(ZeroTrustFs::find_child(&state, 1, name), Some(*ino));
        }
        let indexed_ms = indexed_start.elapsed().as_secs_f64() * 1000.0;

        // Measure a bounded 2,000-entry sample of linear scan on the same
        // 50,000-entry directory and extrapolate for comparison without taking
        // tens of seconds in debug mode.
        let sample = 2_000usize;
        let linear_start = Instant::now();
        for (name, ino) in names.iter().step_by(COUNT / sample) {
            let found = state
                .children
                .get(&1)
                .unwrap()
                .iter()
                .find(|c| c.name == *name)
                .map(|c| c.inode);
            assert_eq!(found, Some(*ino));
        }
        let linear_sample_ms = linear_start.elapsed().as_secs_f64() * 1000.0;
        let linear_est_50k_ms = linear_sample_ms * (COUNT as f64 / sample as f64);

        eprintln!(
            "bench_find_child_50k_entries: create_50k={create_ms:.1} ms, indexed_50k_lookups={indexed_ms:.2} ms, linear_scan_50k_est={linear_est_50k_ms:.1} ms (speedup={:.1}x)",
            linear_est_50k_ms / indexed_ms.max(0.001)
        );
    }
}
