// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! File contents: inline bytes, one data chunk, or a copy-on-write tree of
//! chunks. See `docs/store-format-v4.md`.

use super::saves::{ObjectRef, SaveId, SaveWriter, Saves};
use super::wire::{Reader, Wire, wire_struct};
use super::{CHUNK_SIZE, FORMAT_VERSION, MAX_READ, Objects, io_invalid};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io;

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
    fn decode(input: &mut Reader<'_>) -> io::Result<Self> {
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
    pub(crate) fn check(&self, size: u64) -> io::Result<()> {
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
pub(super) fn check_slots(slots: &[Slot]) -> io::Result<()> {
    if slots.is_empty() || !slots.is_sorted_by(|left, right| left.slot < right.slot) {
        return Err(io_invalid("slots are empty or not strictly ordered"));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TreeNode {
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
    pub(super) fn parse(level: u8, bytes: &[u8]) -> io::Result<Self> {
        let node: Self = super::wire::from_bytes(bytes)?;
        if node.version != FORMAT_VERSION || node.level != level {
            return Err(io_invalid("tree node has the wrong version or level"));
        }
        check_slots(&node.slots)?;
        Ok(node)
    }

    pub(super) fn level(&self) -> u8 {
        self.level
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

/// Finds chunk number `chunk`. `None` if nothing is stored there.
fn find_chunk(
    objects: &dyn Objects,
    levels: u8,
    top: ObjectRef,
    chunk: u64,
) -> io::Result<Option<ObjectRef>> {
    // A low tree addresses fewer chunks than the file may have. Without this
    // check a far sparse read would wrap around to a low chunk.
    if levels_for(chunk) > levels {
        return Ok(None);
    }
    let mut reference = top;
    for level in (1..=levels).rev() {
        match objects
            .read_tree(&reference, level)?
            .child(digit(chunk, level))
        {
            Some(child) => reference = child,
            None => return Ok(None),
        }
    }
    if reference.len as usize > CHUNK_SIZE {
        return Err(io_invalid("a data chunk is too long"));
    }
    Ok(Some(reference))
}

/// Reads the tree nodes that a later [`write_chunks`] needs to change `chunk`
/// or to make it the last one. A change of a file is accepted only after this:
/// otherwise a damaged node would fail every later save of the whole drive.
pub(crate) fn check_change(saves: &Saves, content: &FileContent, chunk: u64) -> io::Result<()> {
    if let Some((levels, reference)) = content.object() {
        find_chunk(saves, levels, reference, chunk)?;
        // The tree may get lower, and then the nodes on this side matter.
        find_chunk(saves, levels, reference, 0)?;
    }
    Ok(())
}

/// Reads up to `requested` bytes at `offset`. The result is shorter only at
/// the end of the file: a cached FUSE read that ends early would make the
/// kernel fill the rest with zeros.
pub(crate) fn read_range(
    saves: &Saves,
    content: &FileContent,
    size: u64,
    offset: u64,
    requested: usize,
) -> io::Result<Vec<u8>> {
    let len = size.saturating_sub(offset).min(requested as u64);
    let len = usize::try_from(len)
        .ok()
        .filter(|&len| len <= MAX_READ)
        .ok_or_else(|| io::Error::from_raw_os_error(libc::EFBIG))?;
    let mut result = Vec::new();
    result
        .try_reserve_exact(len)
        .map_err(|_| io::Error::from_raw_os_error(libc::ENOMEM))?;
    result.resize(len, 0);

    let mut done = 0;
    while done < len {
        let position = offset + done as u64;
        let within = (position % CHUNK) as usize;
        let take = (CHUNK_SIZE - within).min(len - done);
        let out = &mut result[done..done + take];
        match content {
            FileContent::Zeros => {}
            FileContent::Inline(bytes) => {
                if position < CHUNK
                    && let Some(bytes) = bytes.get(within..)
                {
                    let stored = bytes.len().min(take);
                    out[..stored].copy_from_slice(&bytes[..stored]);
                }
            }
            FileContent::Stored { levels, reference } => {
                if let Some(chunk) = find_chunk(saves, *levels, *reference, position / CHUNK)? {
                    let stored = (chunk.len as usize).saturating_sub(within).min(take);
                    if stored > 0 {
                        saves.read_into(&chunk, within as u32, &mut out[..stored])?;
                    }
                }
            }
        }
        done += take;
    }
    Ok(result)
}

/// Bytes after the last one that is not zero are not stored.
fn without_trailing_zeros(bytes: &[u8]) -> &[u8] {
    // Whole words first: most chunks end in data, but a sparse one can hold
    // megabytes of zeros.
    let mut end = bytes.len();
    while end >= 16 && bytes[end - 16..end] == [0; 16] {
        end -= 16;
    }
    while end > 0 && bytes[end - 1] == 0 {
        end -= 1;
    }
    &bytes[..end]
}

/// All visible bytes of one changed chunk.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ChunkUpdate<'a> {
    pub(crate) chunk: u64,
    pub(crate) bytes: &'a [u8],
}

/// A subtree that is stored already or still being built. New nodes are
/// written only when the final shape of the tree is known.
enum Branch {
    Stored(ObjectRef),
    New(BTreeMap<u8, Branch>),
}

struct Rewrite<'w, 's> {
    writer: &'w mut SaveWriter<'s>,
}

impl Rewrite<'_, '_> {
    /// Applies sorted `updates` to the subtree at `level` and keeps only the
    /// first `keep` chunks of `base`. `base` may have fewer levels than its
    /// position; it then belongs under slot 0 of every missing level.
    fn apply(
        &mut self,
        base: Option<(u8, ObjectRef)>,
        level: u8,
        keep: u64,
        updates: &[(u64, Option<ObjectRef>)],
    ) -> io::Result<Option<Branch>> {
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
                let node = self.writer.saves().read_tree(&reference, level)?;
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
    fn lower(&mut self, mut top: Branch, mut level: u8) -> io::Result<(Branch, u8)> {
        while level > 0 {
            let only_child = match &mut top {
                Branch::New(children) if children.len() == 1 => children.remove(&0),
                Branch::New(_) => None,
                Branch::Stored(reference) => {
                    let node = self.writer.saves().read_tree(reference, level)?;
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

    fn save(&mut self, branch: Branch, level: u8) -> io::Result<ObjectRef> {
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
        self.writer.append(&super::wire::to_bytes(&node))
    }
}

/// Whether chunk number `chunk` of `base` has exactly these stored bytes. A
/// chunk that cannot be read counts as different: writing it again is always
/// right, and it replaces damaged data.
fn is_stored(saves: &Saves, base: &FileContent, chunk: u64, bytes: &[u8]) -> bool {
    let compare = || {
        Ok::<_, io::Error>(match base {
            FileContent::Zeros => bytes.is_empty(),
            FileContent::Inline(stored) if chunk == 0 => **stored == *bytes,
            FileContent::Inline(_) => bytes.is_empty(),
            FileContent::Stored { levels, reference } => {
                match find_chunk(saves, *levels, *reference, chunk)? {
                    Some(reference) => saves.equals(&reference, bytes)?,
                    None => bytes.is_empty(),
                }
            }
        })
    };
    compare().unwrap_or(false)
}

/// The first `len` bytes of a chunk that has more than that.
fn first_bytes_beyond(
    saves: &Saves,
    base: &FileContent,
    chunk: u64,
    len: usize,
) -> io::Result<Option<Vec<u8>>> {
    match base {
        FileContent::Inline(bytes) if chunk == 0 && bytes.len() > len => {
            Ok(Some(bytes[..len].to_vec()))
        }
        FileContent::Zeros | FileContent::Inline(_) => Ok(None),
        FileContent::Stored { levels, reference } => {
            let Some(reference) = find_chunk(saves, *levels, *reference, chunk)?
                .filter(|reference| reference.len as usize > len)
            else {
                return Ok(None);
            };
            let mut bytes = vec![0; len];
            saves.read_into(&reference, 0, &mut bytes)?;
            Ok(Some(bytes))
        }
    }
}

/// Applies changed chunks and an optional truncation to `base` in one pass and
/// returns the new content for `logical_size`. Each changed chunk and each
/// changed tree node is written once.
///
/// `discard_from` is the lowest size the file had since `base`; base bytes
/// from there on read as zeros even if the file has grown again.
pub(crate) fn write_chunks<'a>(
    writer: &mut SaveWriter<'_>,
    base: &FileContent,
    base_size: u64,
    logical_size: u64,
    discard_from: Option<u64>,
    chunks: impl IntoIterator<Item = ChunkUpdate<'a>>,
) -> io::Result<FileContent> {
    let kept = base_size
        .min(logical_size)
        .min(discard_from.unwrap_or(u64::MAX));
    let shrunk = kept < base_size;

    let mut pending: BTreeMap<u64, Option<Cow<'_, [u8]>>> = BTreeMap::new();
    for update in chunks {
        let offset = update
            .chunk
            .checked_mul(CHUNK)
            .ok_or_else(|| io::Error::from_raw_os_error(libc::EFBIG))?;
        if offset >= logical_size {
            continue;
        }
        let visible = (logical_size - offset).min(CHUNK) as usize;
        let bytes = without_trailing_zeros(&update.bytes[..update.bytes.len().min(visible)]);
        let truncated = shrunk && update.chunk >= kept / CHUNK;
        if truncated || !is_stored(writer.saves(), base, update.chunk, bytes) {
            pending.insert(
                update.chunk,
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
        && let Some(bytes) = first_bytes_beyond(writer.saves(), base, kept_chunks - 1, tail)?
    {
        let bytes = without_trailing_zeros(&bytes);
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
        let data = entry.map(|bytes| writer.append(&bytes)).transpose()?;
        // Clearing a chunk above the tree does nothing, and its slot number
        // would match a low chunk.
        if data.is_some() || levels_for(chunk) <= level {
            updates.push((chunk, data));
        }
    }

    let mut rewrite = Rewrite { writer };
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

/// Calls `visit` for every object `content` needs, and checks everything the
/// tree nodes and references show: no data beyond the end of the file and no
/// more tree levels than needed. Data itself is not read.
pub(crate) fn visit(
    objects: &dyn Objects,
    content: &FileContent,
    size: u64,
    visit: &mut dyn FnMut(ObjectRef) -> io::Result<()>,
) -> io::Result<()> {
    visit_levels(objects, content, size, &mut |reference, _| visit(reference))
}

/// Like [`visit`], and also passes each object's tree level (`0` for data
/// chunks, higher for tree nodes).
pub(crate) fn visit_levels(
    objects: &dyn Objects,
    content: &FileContent,
    size: u64,
    visit: &mut dyn FnMut(ObjectRef, u8) -> io::Result<()>,
) -> io::Result<()> {
    content.check(size)?;
    let Some((levels, reference)) = content.object() else {
        return Ok(());
    };
    let (chunk, len) = visit_subtree(objects, levels, reference, visit)?;
    let end = chunk
        .checked_mul(CHUNK)
        .and_then(|start| start.checked_add(u64::from(len)));
    if end.is_none_or(|end| end > size) {
        return Err(io_invalid("file content reaches beyond the end of file"));
    }
    if levels_for(chunk) != levels {
        return Err(io_invalid("file content has unneeded tree levels"));
    }
    Ok(())
}

/// Returns the last chunk of the subtree, counted from its first one, and the
/// length of that chunk.
fn visit_subtree(
    objects: &dyn Objects,
    level: u8,
    reference: ObjectRef,
    visit: &mut dyn FnMut(ObjectRef, u8) -> io::Result<()>,
) -> io::Result<(u64, u32)> {
    visit(reference, level)?;
    if level == 0 {
        if reference.len as usize > CHUNK_SIZE {
            return Err(io_invalid("a data chunk is too long"));
        }
        return Ok((0, reference.len));
    }
    let mut last = (0, 0);
    for entry in &objects.read_tree(&reference, level)?.slots {
        let (chunk, len) = visit_subtree(objects, level - 1, entry.child, visit)?;
        last = (u64::from(entry.slot) * span(level - 1) + chunk, len);
    }
    Ok(last)
}

/// Copies objects of `content` out of `victims` until `budget` bytes of data
/// were copied. `None` if nothing had to move.
pub(super) fn relocate(
    content: &FileContent,
    victims: &HashSet<SaveId>,
    budget: &mut u64,
    writer: &mut SaveWriter<'_>,
) -> io::Result<Option<FileContent>> {
    let Some((levels, reference)) = content.object() else {
        return Ok(None);
    };
    let moved = relocate_subtree(levels, reference, victims, budget, writer)?;
    Ok((moved != reference).then_some(FileContent::Stored {
        levels,
        reference: moved,
    }))
}

fn relocate_subtree(
    level: u8,
    reference: ObjectRef,
    victims: &HashSet<SaveId>,
    budget: &mut u64,
    writer: &mut SaveWriter<'_>,
) -> io::Result<ObjectRef> {
    let mut changed = *budget > 0 && victims.contains(&reference.save);
    if level == 0 {
        if !changed {
            return Ok(reference);
        }
        *budget = budget.saturating_sub(reference.len.into());
        let bytes = writer.saves().read(&reference)?;
        return writer.append(&bytes);
    }
    let mut node = TreeNode::clone(&*writer.saves().read_tree(&reference, level)?);
    for entry in &mut node.slots {
        let moved = relocate_subtree(level - 1, entry.child, victims, budget, writer)?;
        changed |= moved != entry.child;
        entry.child = moved;
    }
    if !changed {
        return Ok(reference);
    }
    writer.append(&super::wire::to_bytes(&node))
}

#[cfg(test)]
mod tests;
