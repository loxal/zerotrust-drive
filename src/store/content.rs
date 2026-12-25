// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! File contents: inline bytes, one data chunk, or a copy-on-write tree of
//! chunks. See `docs/store-format-v3.md`.

use super::wire::{Reader, Wire, wire_struct};
use super::{
    CHUNK_SIZE, FORMAT_VERSION, MAX_FUSE_READ_SIZE, MAX_VALIDATED_OBJECT_CACHE_ENTRIES,
    ObjectDurability, ObjectKind, ObjectRef, Objects, READ_CACHE_DATA_CHUNKS,
    READ_CACHE_TREE_NODES, canonical_chunk_slice, digest_bytes, io_invalid,
};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex};

const CHUNK: u64 = CHUNK_SIZE as u64;

/// Contents up to this length live in the inode record instead of an object.
pub(crate) const INLINE_LIMIT: usize = 256;

/// The stored bytes of one file. Bytes after the stored ones, up to the size
/// in the inode record, are zero.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) enum FileContent {
    /// Nothing is stored.
    #[default]
    Zeros,
    /// The first bytes of the file, without trailing zeros.
    Inline(Box<[u8]>),
    /// `levels == 0` refers to the only data chunk, anything higher to the top
    /// tree node of that level.
    Stored { levels: u8, reference: ObjectRef },
}

impl Wire for FileContent {
    const MIN_LEN: usize = 1;
    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Self::Zeros => out.push(0),
            Self::Inline(bytes) => {
                out.push(1);
                super::wire::encode_count(bytes.len(), out);
                out.extend_from_slice(bytes);
            }
            Self::Stored { levels, reference } => {
                out.push(2);
                levels.encode(out);
                reference.encode(out);
            }
        }
    }
    fn decode(input: &mut Reader<'_>) -> std::io::Result<Self> {
        Ok(match u8::decode(input)? {
            0 => Self::Zeros,
            1 => {
                let len = input.count(1)?;
                Self::Inline(input.take(len)?.into())
            }
            2 => Self::Stored {
                levels: Wire::decode(input)?,
                reference: Wire::decode(input)?,
            },
            _ => return Err(io_invalid("file content has an unknown kind")),
        })
    }
}

impl FileContent {
    /// Checks everything a record can show without reading an object.
    pub(crate) fn check(&self, size: u64) -> std::io::Result<()> {
        let valid = match self {
            Self::Zeros => true,
            Self::Inline(bytes) => {
                bytes.len() <= INLINE_LIMIT
                    && bytes.len() as u64 <= size
                    && bytes.last().is_some_and(|&byte| byte != 0)
            }
            Self::Stored { levels, .. } => size > 0 && *levels <= levels_for((size - 1) / CHUNK),
        };
        if valid {
            Ok(())
        } else {
            Err(io_invalid("file content does not fit the file size"))
        }
    }

    /// The object this content starts at.
    pub(crate) fn object(&self) -> Option<(u8, ObjectRef)> {
        match self {
            Self::Stored { levels, reference } => Some((*levels, *reference)),
            Self::Zeros | Self::Inline(_) => None,
        }
    }
}

/// One child of a tree node or of an index branch page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Slot {
    pub(super) slot: u8,
    pub(super) child: ObjectRef,
}

wire_struct!(Slot {
    slot: u8,
    child: ObjectRef,
});

/// Slots are sorted, unique and not empty.
pub(super) fn check_slots(slots: &[Slot]) -> std::io::Result<()> {
    if slots.is_empty() || !slots.is_sorted_by(|left, right| left.slot < right.slot) {
        return Err(io_invalid("slots are empty or not strictly ordered"));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct TreeNode {
    version: u32,
    level: u8,
    pub(super) slots: Vec<Slot>,
}

wire_struct!(TreeNode {
    version: u32,
    level: u8,
    slots: Vec<Slot>,
});

impl TreeNode {
    /// The level that a node without a known parent claims to have.
    pub(super) fn claimed_level(bytes: &[u8]) -> std::io::Result<u8> {
        let node: Self = super::wire::from_bytes(bytes)?;
        if node.level == 0 || node.level > levels_for(u64::MAX / CHUNK) {
            return Err(io_invalid("tree node has an impossible level"));
        }
        Ok(node.level)
    }

    pub(super) fn parse(level: u8, bytes: &[u8]) -> std::io::Result<Self> {
        let node: Self = super::wire::from_bytes(bytes)?;
        if node.version != FORMAT_VERSION || node.level != level {
            return Err(io_invalid("tree node has the wrong version or level"));
        }
        check_slots(&node.slots)?;
        Ok(node)
    }

    fn child(&self, slot: u8) -> Option<ObjectRef> {
        self.slots
            .binary_search_by_key(&slot, |entry| entry.slot)
            .ok()
            .map(|index| self.slots[index].child)
    }
}

/// Levels of tree nodes that a file needs above its data when `chunk` is its
/// last stored chunk. At most 6, because a size is a `u64`.
fn levels_for(chunk: u64) -> u8 {
    let mut levels = 0;
    let mut rest = chunk;
    while rest > 0 {
        rest >>= 8;
        levels += 1;
    }
    levels
}

/// The slot that leads to `chunk` in a node of `level`.
fn digit(chunk: u64, level: u8) -> u8 {
    ((chunk >> (u32::from(level - 1) * 8)) & 0xff) as u8
}

/// The number of chunks a subtree of `level` covers.
fn span(level: u8) -> u64 {
    1 << (u32::from(level) * 8)
}

fn read_tree(
    objects: Objects<'_>,
    reference: &ObjectRef,
    level: u8,
    cache: Option<&ReadCache>,
) -> std::io::Result<Arc<TreeNode>> {
    if let Some(node) = cache.and_then(|cache| cache.trees.lock().unwrap().get(reference)) {
        if node.level != level {
            return Err(io_invalid("tree node has the wrong version or level"));
        }
        return Ok(node);
    }
    let bytes = objects.read(ObjectKind::Tree, reference)?;
    let node = Arc::new(TreeNode::parse(level, &bytes)?);
    if let Some(cache) = cache {
        cache
            .trees
            .lock()
            .unwrap()
            .insert(*reference, Arc::clone(&node));
    }
    Ok(node)
}

fn load_chunk(
    objects: Objects<'_>,
    content: &FileContent,
    chunk: u64,
    cache: Option<&ReadCache>,
) -> std::io::Result<Option<Arc<Vec<u8>>>> {
    let (levels, mut reference) = match content {
        FileContent::Zeros => return Ok(None),
        FileContent::Inline(bytes) => {
            return Ok((chunk == 0).then(|| Arc::new(bytes.to_vec())));
        }
        FileContent::Stored { levels, reference } => (*levels, *reference),
    };
    // A low tree addresses fewer chunks than the file may have. Without this
    // check a far sparse read would wrap around to a low chunk.
    if levels_for(chunk) > levels {
        return Ok(None);
    }
    for level in (1..=levels).rev() {
        match read_tree(objects, &reference, level, cache)?.child(digit(chunk, level)) {
            Some(child) => reference = child,
            None => return Ok(None),
        }
    }
    if let Some(bytes) = cache.and_then(|cache| cache.chunks.lock().unwrap().get(&reference)) {
        return Ok(Some(bytes));
    }
    let bytes = Arc::new(objects.read(ObjectKind::Data, &reference)?);
    if let Some(cache) = cache {
        cache
            .chunks
            .lock()
            .unwrap()
            .insert(reference, Arc::clone(&bytes));
    }
    Ok(Some(bytes))
}

/// Reads up to `requested` bytes at `offset`. The result is shorter only at
/// the end of the file: a cached FUSE read that ends early would make the
/// kernel fill the rest with zeros.
pub(crate) fn read_range(
    objects: Objects<'_>,
    content: &FileContent,
    size: u64,
    offset: u64,
    requested: usize,
    cache: Option<&ReadCache>,
) -> std::io::Result<Vec<u8>> {
    let len = size.saturating_sub(offset).min(requested as u64);
    let len = usize::try_from(len)
        .ok()
        .filter(|&len| len <= MAX_FUSE_READ_SIZE)
        .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EFBIG))?;
    let mut result = Vec::new();
    result
        .try_reserve_exact(len)
        .map_err(|_| std::io::Error::from_raw_os_error(libc::ENOMEM))?;

    let mut done = 0;
    while done < len {
        let position = offset + done as u64;
        let within = (position % CHUNK) as usize;
        let take = (CHUNK_SIZE - within).min(len - done);
        let mut copied = 0;
        if let Some(bytes) = load_chunk(objects, content, position / CHUNK, cache)?
            && let Some(stored) = bytes.get(within..)
        {
            let stored = &stored[..stored.len().min(take)];
            result.extend_from_slice(stored);
            copied = stored.len();
        }
        if copied < take {
            result.resize(result.len() + (take - copied), 0);
        }
        done += take;
    }
    Ok(result)
}

/// All visible bytes of one changed chunk.
#[derive(Clone, Copy, Debug)]
pub(crate) struct DirtyChunkUpdate<'a> {
    pub(crate) chunk_index: u64,
    pub(crate) bytes: &'a [u8],
    /// Digest of the stored chunk without its trailing zeros. An update with
    /// the same digest writes nothing. Ignored for chunks that a truncation
    /// has reached.
    pub(crate) base_canonical_digest: Option<[u8; 32]>,
}

/// A subtree that is stored already or still being built. New nodes are
/// written only when the final shape of the tree is known.
enum Branch {
    Stored(ObjectRef),
    New(BTreeMap<u8, Branch>),
}

struct Rewrite<'a> {
    objects: Objects<'a>,
    durability: ObjectDurability,
}

impl Rewrite<'_> {
    /// Applies sorted `updates` to the subtree at `level` and keeps only the
    /// first `keep` chunks of `base`. `base` may have fewer levels than its
    /// position; it then belongs under slot 0 of every missing level.
    fn apply(
        &self,
        base: Option<(u8, ObjectRef)>,
        level: u8,
        keep: u64,
        updates: &[(u64, Option<ObjectRef>)],
    ) -> std::io::Result<Option<Branch>> {
        let base = base.filter(|_| keep > 0);
        if level == 0 {
            return Ok(match updates.last() {
                Some((_, data)) => data.map(Branch::Stored),
                None => base.map(|(_, data)| Branch::Stored(data)),
            });
        }
        let full_height = base.is_none_or(|(base_level, _)| base_level == level);
        if updates.is_empty() && keep >= span(level) && full_height {
            return Ok(base.map(|(_, reference)| Branch::Stored(reference)));
        }

        let mut old = BTreeMap::new();
        match base {
            Some((_, reference)) if full_height => {
                let node = read_tree(self.objects, &reference, level, None)?;
                old.extend(
                    node.slots
                        .iter()
                        .map(|entry| (entry.slot, (level - 1, entry.child))),
                );
            }
            Some(lower) => {
                old.insert(0, lower);
            }
            None => {}
        }
        let mut slots: BTreeSet<u8> = old.keys().copied().collect();
        slots.extend(updates.iter().map(|&(chunk, _)| digit(chunk, level)));

        let mut unchanged = full_height;
        let mut children = BTreeMap::new();
        let mut rest = updates;
        for slot in slots {
            let (group, later) =
                rest.split_at(rest.partition_point(|&(chunk, _)| digit(chunk, level) <= slot));
            rest = later;
            let before = old.get(&slot).copied();
            let start = u64::from(slot) * span(level - 1);
            let after = self.apply(before, level - 1, keep.saturating_sub(start), group)?;
            unchanged &= match (&after, before) {
                (None, None) => true,
                (Some(Branch::Stored(after)), Some((_, before))) => *after == before,
                _ => false,
            };
            if let Some(after) = after {
                children.insert(slot, after);
            }
        }
        Ok(match base {
            Some((_, reference)) if unchanged => Some(Branch::Stored(reference)),
            _ => (!children.is_empty()).then_some(Branch::New(children)),
        })
    }

    /// Removes every top level that holds only slot 0, so that the tree has
    /// as few levels as its last chunk needs.
    fn lower(&self, mut top: Branch, mut level: u8) -> std::io::Result<(Branch, u8)> {
        while level > 0 {
            let only_child = match &mut top {
                Branch::New(children) if children.len() == 1 => children.remove(&0),
                Branch::New(_) => None,
                Branch::Stored(reference) => {
                    let node = read_tree(self.objects, reference, level, None)?;
                    match node.slots[..] {
                        [Slot { slot: 0, child }] => Some(Branch::Stored(child)),
                        _ => None,
                    }
                }
            };
            let Some(child) = only_child else { break };
            top = child;
            level -= 1;
        }
        Ok((top, level))
    }

    fn save(&self, branch: Branch, level: u8) -> std::io::Result<ObjectRef> {
        let children = match branch {
            Branch::Stored(reference) => return Ok(reference),
            Branch::New(children) => children,
        };
        let mut slots = Vec::with_capacity(children.len());
        for (slot, child) in children {
            slots.push(Slot {
                slot,
                child: self.save(child, level - 1)?,
            });
        }
        let node = TreeNode {
            version: FORMAT_VERSION,
            level,
            slots,
        };
        self.objects.write(
            ObjectKind::Tree,
            &super::wire::to_bytes(&node),
            self.durability,
        )
    }
}

/// Applies changed chunks and an optional truncation to `base` in one pass and
/// returns the new content for `logical_size`. Each changed chunk and each
/// changed tree node is written once.
///
/// `discard_from` is the lowest size the file had since `base`; base bytes
/// from there on read as zeros even if the file has grown again.
///
/// With [`ObjectDurability::Deferred`] the commit that publishes the result
/// first makes the objects durable.
pub(crate) fn write_chunks<'a>(
    objects: Objects<'_>,
    base: &FileContent,
    base_size: u64,
    logical_size: u64,
    discard_from: Option<u64>,
    chunks: impl IntoIterator<Item = DirtyChunkUpdate<'a>>,
    durability: ObjectDurability,
) -> std::io::Result<FileContent> {
    let kept = base_size
        .min(logical_size)
        .min(discard_from.unwrap_or(u64::MAX));
    let shrunk = kept < base_size;

    let mut pending: BTreeMap<u64, Option<Cow<'_, [u8]>>> = BTreeMap::new();
    for update in chunks {
        let offset = update
            .chunk_index
            .checked_mul(CHUNK)
            .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EFBIG))?;
        if offset >= logical_size {
            continue;
        }
        let visible = (logical_size - offset).min(CHUNK) as usize;
        let bytes = canonical_chunk_slice(&update.bytes[..update.bytes.len().min(visible)]);
        let same_as_base = update
            .base_canonical_digest
            .is_some_and(|digest| digest == digest_bytes(bytes))
            && !(shrunk && update.chunk_index >= kept / CHUNK);
        if !same_as_base {
            pending.insert(
                update.chunk_index,
                (!bytes.is_empty()).then_some(Cow::Borrowed(bytes)),
            );
        }
    }
    if pending.is_empty() && !shrunk {
        return Ok(base.clone());
    }

    let kept_chunks = kept.div_ceil(CHUNK);
    let tail = (kept % CHUNK) as usize;
    if shrunk
        && tail != 0
        && !pending.contains_key(&(kept_chunks - 1))
        && let Some(bytes) = load_chunk(objects, base, kept_chunks - 1, None)?
        && bytes.len() > tail
    {
        let bytes = canonical_chunk_slice(&bytes[..tail]);
        pending.insert(
            kept_chunks - 1,
            (!bytes.is_empty()).then(|| Cow::Owned(bytes.to_vec())),
        );
    }
    if let FileContent::Inline(bytes) = base
        && kept > 0
    {
        pending
            .entry(0)
            .or_insert_with(|| Some(Cow::Owned(bytes.to_vec())));
    }

    // The part of the base that `pending` does not replace.
    let base = base.object().filter(|&(levels, _)| {
        kept > 0 && !((levels == 0 || kept_chunks == 1) && pending.contains_key(&0))
    });
    let stored = |entry: &Option<Cow<'_, [u8]>>| entry.is_some();
    if base.is_none()
        && pending
            .iter()
            .all(|(&chunk, entry)| chunk == 0 || !stored(entry))
    {
        match pending.get(&0) {
            Some(Some(bytes)) if bytes.len() <= INLINE_LIMIT => {
                return Ok(FileContent::Inline(bytes.as_ref().into()));
            }
            Some(Some(_)) => {}
            _ => return Ok(FileContent::Zeros),
        }
    }

    let written_levels = pending
        .iter()
        .filter(|(_, entry)| stored(entry))
        .map(|(&chunk, _)| levels_for(chunk))
        .max()
        .unwrap_or(0);
    let level = written_levels.max(base.map_or(0, |(levels, _)| levels));
    let mut updates = Vec::with_capacity(pending.len());
    for (chunk, entry) in pending {
        let data = entry
            .map(|bytes| objects.write(ObjectKind::Data, &bytes, durability))
            .transpose()?;
        // Clearing a chunk above the tree does nothing, and its slot number
        // would match a low chunk.
        if data.is_some() || levels_for(chunk) <= level {
            updates.push((chunk, data));
        }
    }

    let rewrite = Rewrite {
        objects,
        durability,
    };
    let keep = if shrunk { kept_chunks } else { u64::MAX };
    let Some(top) = rewrite.apply(base, level, keep, &updates)? else {
        return Ok(FileContent::Zeros);
    };
    let (top, levels) = rewrite.lower(top, level)?;
    Ok(FileContent::Stored {
        levels,
        reference: rewrite.save(top, levels)?,
    })
}

/// What a complete check of a subtree found, relative to its first chunk.
#[derive(Clone, Copy, Debug)]
struct SubtreeSummary {
    last_chunk: u64,
    last_chunk_len: u32,
}

/// Trees and chunks that one mount, recovery or cleanup has completely
/// checked. When it is full, further objects are checked again when they are
/// reached again.
#[derive(Debug)]
pub(crate) struct ValidatedObjectCache {
    trees: HashMap<(ObjectRef, u8), SubtreeSummary>,
    chunks: HashMap<ObjectRef, u32>,
    max_entries: usize,
}

impl Default for ValidatedObjectCache {
    fn default() -> Self {
        Self::with_max_entries(MAX_VALIDATED_OBJECT_CACHE_ENTRIES)
    }
}

impl ValidatedObjectCache {
    pub(crate) fn with_max_entries(max_entries: usize) -> Self {
        Self {
            trees: HashMap::new(),
            chunks: HashMap::new(),
            max_entries,
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.trees.len() + self.chunks.len()
    }
}

/// Reads everything `content` reaches and checks that it is canonical: no
/// data beyond the end of the file, no empty or all-zero chunk, and no more
/// tree levels than needed.
pub(crate) fn validate(
    objects: Objects<'_>,
    content: &FileContent,
    size: u64,
    cache: &mut ValidatedObjectCache,
) -> std::io::Result<()> {
    content.check(size)?;
    let Some((levels, reference)) = content.object() else {
        return Ok(());
    };
    let summary = validate_subtree(objects, reference, levels, cache)?;
    let last_chunk = (size - 1) / CHUNK;
    let tail_len = (size - 1) % CHUNK + 1;
    if summary.last_chunk > last_chunk
        || (summary.last_chunk == last_chunk && u64::from(summary.last_chunk_len) > tail_len)
    {
        return Err(io_invalid("file content reaches beyond the end of file"));
    }
    if levels_for(summary.last_chunk) != levels {
        return Err(io_invalid("file content has unneeded tree levels"));
    }
    Ok(())
}

fn validate_subtree(
    objects: Objects<'_>,
    reference: ObjectRef,
    level: u8,
    cache: &mut ValidatedObjectCache,
) -> std::io::Result<SubtreeSummary> {
    if level == 0 {
        let last_chunk_len = match cache.chunks.get(&reference) {
            Some(&len) => len,
            None => {
                let bytes = objects.read(ObjectKind::Data, &reference)?;
                if bytes.iter().all(|&byte| byte == 0) {
                    return Err(io_invalid("a data chunk is empty or holds only zeros"));
                }
                let len = bytes.len() as u32;
                if cache.len() < cache.max_entries && cache.chunks.try_reserve(1).is_ok() {
                    cache.chunks.insert(reference, len);
                }
                len
            }
        };
        return Ok(SubtreeSummary {
            last_chunk: 0,
            last_chunk_len,
        });
    }
    if let Some(summary) = cache.trees.get(&(reference, level)) {
        return Ok(*summary);
    }
    let node = read_tree(objects, &reference, level, None)?;
    let mut summary = None;
    for entry in &node.slots {
        let child = validate_subtree(objects, entry.child, level - 1, cache)?;
        summary = Some(SubtreeSummary {
            last_chunk: u64::from(entry.slot) * span(level - 1) + child.last_chunk,
            last_chunk_len: child.last_chunk_len,
        });
    }
    let summary = summary.ok_or_else(|| io_invalid("tree node is empty"))?;
    if cache.len() < cache.max_entries && cache.trees.try_reserve(1).is_ok() {
        cache.trees.insert((reference, level), summary);
    }
    Ok(summary)
}

#[derive(Debug)]
struct LruCache<V> {
    entries: HashMap<ObjectRef, (V, u64)>,
    capacity: usize,
    clock: u64,
}

impl<V: Clone> LruCache<V> {
    fn new(capacity: usize) -> Self {
        Self {
            entries: HashMap::new(),
            capacity,
            clock: 0,
        }
    }

    fn get(&mut self, key: &ObjectRef) -> Option<V> {
        self.clock += 1;
        let (value, last_used) = self.entries.get_mut(key)?;
        *last_used = self.clock;
        Some(value.clone())
    }

    fn insert(&mut self, key: ObjectRef, value: V) {
        self.clock += 1;
        if self.capacity == 0 {
            return;
        }
        if self.entries.len() >= self.capacity
            && !self.entries.contains_key(&key)
            && let Some(&oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, (_, last_used))| *last_used)
                .map(|(key, _)| key)
        {
            self.entries.remove(&oldest);
        }
        if self.entries.try_reserve(1).is_ok() {
            self.entries.insert(key, (value, self.clock));
        }
    }
}

/// The most recently read chunks and tree nodes of one mount.
///
/// Entries are inserted only after their digest, encryption and structure were
/// checked. Objects never change, so an entry stays valid for as long as the
/// mount uses the same key.
#[derive(Debug)]
pub(crate) struct ReadCache {
    chunks: Mutex<LruCache<Arc<Vec<u8>>>>,
    trees: Mutex<LruCache<Arc<TreeNode>>>,
}

impl Default for ReadCache {
    fn default() -> Self {
        Self::with_capacities(READ_CACHE_DATA_CHUNKS, READ_CACHE_TREE_NODES)
    }
}

impl ReadCache {
    pub(crate) fn with_capacities(chunks: usize, trees: usize) -> Self {
        Self {
            chunks: Mutex::new(LruCache::new(chunks)),
            trees: Mutex::new(LruCache::new(trees)),
        }
    }

    #[cfg(test)]
    pub(crate) fn counts(&self) -> (usize, usize) {
        (
            self.chunks.lock().unwrap().entries.len(),
            self.trees.lock().unwrap().entries.len(),
        )
    }
}

#[cfg(test)]
mod tests;
