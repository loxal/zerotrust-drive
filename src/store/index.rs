// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! The file index: every inode record in memory, and the copy-on-write tree of
//! pages that stores the records. A commit writes only the pages that hold
//! changed records. See `docs/store-format-v3.md`.

use super::content::{FileContent, Slot, check_slots};
use super::wire::{Reader, Wire, wire_struct};
use super::{FORMAT_VERSION, ObjectDurability, ObjectKind, ObjectRef, Objects, io_invalid};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// Records per leaf page.
const INODES_PER_PAGE: u64 = 128;
/// Child pages per branch page, and per index root.
const PAGE_FANOUT: u64 = 256;
/// Levels above the leaves that a 64-bit inode number can need.
const MAX_PAGE_LEVEL: u8 = 7;
/// The longest name a record may hold. New names are limited to 255 bytes,
/// but older versions accepted longer ones.
const MAX_NAME_LEN: usize = 1024;

const ROOT_INODE: u64 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum InodeKind {
    File,
    Directory,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct InodeEntry {
    pub(crate) name: String,
    pub(crate) kind: InodeKind,
    pub(crate) content: FileContent,
    pub(crate) size: u64,
    pub(crate) perm: u16,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    /// Times are nanoseconds since 1970.
    pub(crate) atime_ns: i64,
    pub(crate) mtime_ns: i64,
    pub(crate) ctime_ns: i64,
    /// Follows from the other records, so it is not stored: 1 for a file, and
    /// 2 plus the number of subdirectories for a directory.
    pub(crate) nlink: u32,
    pub(crate) parent: u64,
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME_LEN
        && name != "."
        && name != ".."
        && !name.bytes().any(|byte| byte == b'/' || byte == 0)
}

/// Checks everything that one record shows on its own. `content` is what the
/// record will hold once it is written.
fn check_record(inode: u64, entry: &InodeEntry, content: &FileContent) -> std::io::Result<()> {
    if inode == 0 {
        return Err(io_invalid("the index contains reserved inode 0"));
    }
    if inode == ROOT_INODE {
        if entry.kind != InodeKind::Directory
            || !entry.name.is_empty()
            || entry.parent != ROOT_INODE
        {
            return Err(io_invalid("the index root inode is malformed"));
        }
    } else if !valid_name(&entry.name) {
        return Err(io_invalid(format!(
            "index inode {inode} has an invalid name component"
        )));
    }
    match entry.kind {
        InodeKind::Directory if entry.size != 0 || *content != FileContent::Zeros => Err(
            io_invalid(format!("index directory inode {inode} has file contents")),
        ),
        InodeKind::Directory => Ok(()),
        InodeKind::File => content
            .check(entry.size)
            .map_err(|error| io_invalid(format!("index file inode {inode}: {error}"))),
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct Directory {
    names: HashMap<String, u64>,
    /// The same children in the order `readdir` lists them.
    inodes: BTreeSet<u64>,
}

/// Every file and directory of one generation.
///
/// The records are the only source of truth. Directory lists and link counts
/// are derived from them and kept up to date by the methods that add, remove
/// or move an inode. The index also remembers which inodes changed since the
/// last commit, so that the commit can leave all other pages alone.
#[derive(Clone, Debug, Default)]
pub(crate) struct FileIndex {
    next_inode: u64,
    inodes: BTreeMap<u64, InodeEntry>,
    directories: HashMap<u64, Directory>,
    changed: BTreeSet<u64>,
}

impl PartialEq for FileIndex {
    fn eq(&self, other: &Self) -> bool {
        self.next_inode == other.next_inode && self.inodes == other.inodes
    }
}

impl Eq for FileIndex {}

impl FileIndex {
    /// The index of a new store: an empty root directory.
    pub(crate) fn empty(uid: u32, gid: u32, now_ns: i64) -> Self {
        let mut index = Self {
            next_inode: ROOT_INODE + 1,
            ..Self::default()
        };
        index.insert(
            ROOT_INODE,
            InodeEntry {
                name: String::new(),
                kind: InodeKind::Directory,
                content: FileContent::Zeros,
                size: 0,
                perm: 0o755,
                uid,
                gid,
                atime_ns: now_ns,
                mtime_ns: now_ns,
                ctime_ns: now_ns,
                nlink: 0,
                parent: ROOT_INODE,
            },
        );
        index
    }

    /// Builds an index from stored records and checks that they form exactly
    /// one directory tree.
    fn build(next_inode: u64, inodes: BTreeMap<u64, InodeEntry>) -> std::io::Result<Self> {
        if !inodes.contains_key(&ROOT_INODE) {
            return Err(io_invalid("the index is missing root inode 1"));
        }
        let last_inode = inodes
            .last_key_value()
            .map_or(ROOT_INODE, |(&last, _)| last);
        if next_inode < 2 || next_inode <= last_inode || next_inode == u64::MAX {
            return Err(io_invalid(format!(
                "the index has unsafe next inode {next_inode} for maximum live inode {last_inode}"
            )));
        }
        let mut contents = HashSet::new();
        for (&inode, entry) in &inodes {
            check_record(inode, entry, &entry.content)?;
            if let Some((_, reference)) = entry.content.object()
                && !contents.insert(reference)
            {
                return Err(io_invalid(format!(
                    "index inode {inode} shares its contents with another inode"
                )));
            }
        }

        let mut index = Self {
            next_inode,
            inodes,
            ..Self::default()
        };
        let links: Vec<(u64, u64, String)> = index
            .inodes
            .iter()
            .filter(|&(&inode, _)| inode != ROOT_INODE)
            .map(|(&inode, entry)| (inode, entry.parent, entry.name.clone()))
            .collect();
        for (inode, parent, name) in links {
            match index.get(parent) {
                None => {
                    return Err(io_invalid(format!(
                        "index inode {inode} has missing parent {parent}"
                    )));
                }
                Some(entry) if entry.kind != InodeKind::Directory => {
                    return Err(io_invalid(format!(
                        "index inode {inode} has parent {parent}, which is a file"
                    )));
                }
                Some(_) => {}
            }
            let directory = index.directories.entry(parent).or_default();
            directory.inodes.insert(inode);
            if directory.names.insert(name.clone(), inode).is_some() {
                return Err(io_invalid(format!(
                    "index directory inode {parent} has duplicate child name {name:?}"
                )));
            }
        }
        for inode in index.inodes.keys().copied().collect::<Vec<_>>() {
            index.set_link_count(inode);
        }

        // Every inode has one parent, so an inode that the root does not
        // reach can only belong to a cycle.
        let mut reached = 0usize;
        let mut pending = vec![ROOT_INODE];
        while let Some(inode) = pending.pop() {
            reached += 1;
            pending.extend(
                index
                    .directories
                    .get(&inode)
                    .into_iter()
                    .flat_map(|directory| directory.inodes.iter().copied()),
            );
        }
        if reached != index.inodes.len() {
            return Err(io_invalid("the index contains a directory cycle"));
        }
        Ok(index)
    }

    fn set_link_count(&mut self, inode: u64) {
        let subdirectories = self.directories.get(&inode).map_or(0, |directory| {
            directory
                .inodes
                .iter()
                .filter(|child| {
                    self.inodes
                        .get(child)
                        .is_some_and(|entry| entry.kind == InodeKind::Directory)
                })
                .count()
        });
        if let Some(entry) = self.inodes.get_mut(&inode) {
            entry.nlink = match entry.kind {
                InodeKind::File => 1,
                InodeKind::Directory => u32::try_from(subdirectories).unwrap_or(u32::MAX - 2) + 2,
            };
        }
    }

    fn link(&mut self, inode: u64) {
        let Some(entry) = self.inodes.get(&inode) else {
            return;
        };
        let (parent, name) = (entry.parent, entry.name.clone());
        let is_directory = entry.kind == InodeKind::Directory;
        if inode == ROOT_INODE {
            return;
        }
        let directory = self.directories.entry(parent).or_default();
        if let Some(hidden) = directory.names.insert(name, inode) {
            // The next commit must notice an inode that lost its name.
            self.changed.insert(hidden);
        }
        directory.inodes.insert(inode);
        if is_directory && let Some(parent) = self.inodes.get_mut(&parent) {
            parent.nlink = parent.nlink.saturating_add(1);
        }
    }

    fn unlink(&mut self, inode: u64) {
        let Some(entry) = self.inodes.get(&inode) else {
            return;
        };
        let parent = entry.parent;
        let is_directory = entry.kind == InodeKind::Directory;
        if inode == ROOT_INODE {
            return;
        }
        if let Some(directory) = self.directories.get_mut(&parent) {
            directory.names.remove(&entry.name);
            directory.inodes.remove(&inode);
            if directory.inodes.is_empty() {
                self.directories.remove(&parent);
            }
        }
        if is_directory && let Some(parent) = self.inodes.get_mut(&parent) {
            parent.nlink = parent.nlink.saturating_sub(1);
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.inodes.len()
    }

    pub(crate) fn contains(&self, inode: u64) -> bool {
        self.inodes.contains_key(&inode)
    }

    pub(crate) fn get(&self, inode: u64) -> Option<&InodeEntry> {
        self.inodes.get(&inode)
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = (u64, &InodeEntry)> {
        self.inodes.iter().map(|(&inode, entry)| (inode, entry))
    }

    /// Gives access to the attributes of `inode` and marks it as changed. Its
    /// name and parent must only change through [`Self::rename`].
    pub(crate) fn get_mut(&mut self, inode: u64) -> Option<&mut InodeEntry> {
        let entry = self.inodes.get_mut(&inode)?;
        self.changed.insert(inode);
        Some(entry)
    }

    /// Adds `entry` under the next free inode number.
    pub(crate) fn create(&mut self, entry: InodeEntry) -> u64 {
        let inode = self.next_inode;
        self.next_inode += 1;
        self.insert(inode, entry);
        inode
    }

    /// Adds or replaces `inode`. The caller has checked that its parent is a
    /// directory without another child of that name.
    pub(crate) fn insert(&mut self, inode: u64, entry: InodeEntry) {
        self.unlink(inode);
        self.inodes.insert(inode, entry);
        self.set_link_count(inode);
        self.link(inode);
        self.changed.insert(inode);
    }

    /// Removes a file or an empty directory.
    pub(crate) fn remove(&mut self, inode: u64) -> Option<InodeEntry> {
        self.unlink(inode);
        let entry = self.inodes.remove(&inode)?;
        self.changed.insert(inode);
        Some(entry)
    }

    pub(crate) fn rename(&mut self, inode: u64, parent: u64, name: &str) {
        self.unlink(inode);
        if let Some(entry) = self.inodes.get_mut(&inode) {
            entry.parent = parent;
            entry.name = name.to_owned();
            self.changed.insert(inode);
        }
        self.link(inode);
    }

    pub(crate) fn child(&self, parent: u64, name: &str) -> Option<u64> {
        self.directories.get(&parent)?.names.get(name).copied()
    }

    pub(crate) fn has_children(&self, inode: u64) -> bool {
        self.directories.contains_key(&inode)
    }

    /// The children of `parent` from inode `first` on, in ascending order.
    pub(crate) fn children(
        &self,
        parent: u64,
        first: u64,
    ) -> impl Iterator<Item = (u64, &InodeEntry)> {
        self.directories
            .get(&parent)
            .into_iter()
            .flat_map(move |directory| directory.inodes.range(first..))
            .filter_map(|&inode| Some((inode, self.inodes.get(&inode)?)))
    }

    /// Compares everything derived with a rebuild from the records.
    #[cfg(test)]
    pub(crate) fn assert_consistent(&self) {
        let rebuilt = Self::build(self.next_inode, self.inodes.clone()).unwrap();
        assert_eq!(rebuilt.inodes, self.inodes, "link counts");
        let occupied = |index: &Self| -> BTreeMap<u64, Directory> {
            let directories = index.directories.iter();
            directories
                .filter(|(_, directory)| !directory.inodes.is_empty())
                .map(|(&inode, directory)| (inode, directory.clone()))
                .collect()
        };
        assert_eq!(occupied(&rebuilt), occupied(self), "directory lists");
    }

    /// Whether `inode` exists and differs from the last committed generation.
    pub(crate) fn has_changed(&self, inode: u64) -> bool {
        self.changed.contains(&inode) && self.contains(inode)
    }

    /// Records that everything so far is part of a committed generation in
    /// which these files have new contents.
    pub(crate) fn committed(&mut self, contents: BTreeMap<u64, FileContent>) {
        for (inode, content) in contents {
            if let Some(entry) = self.inodes.get_mut(&inode) {
                entry.content = content;
            }
        }
        self.changed.clear();
    }

    /// Checks every changed record against the records it depends on. A
    /// commit calls this instead of a check of the whole index.
    fn check_changed(&self, contents: &BTreeMap<u64, FileContent>) -> std::io::Result<()> {
        for &inode in &self.changed {
            let Some(entry) = self.get(inode) else {
                if self.has_children(inode) {
                    return Err(io_invalid(format!(
                        "index inode {inode} was removed but still has children"
                    )));
                }
                continue;
            };
            let content = contents.get(&inode).unwrap_or(&entry.content);
            check_record(inode, entry, content)?;
            if inode >= self.next_inode {
                return Err(io_invalid(format!(
                    "index inode {inode} is not below the next inode {}",
                    self.next_inode
                )));
            }
            if inode != ROOT_INODE && self.child(entry.parent, &entry.name) != Some(inode) {
                return Err(io_invalid(format!(
                    "index inode {inode} is not listed in its parent"
                )));
            }
            let mut current = inode;
            let mut steps = 0;
            while current != ROOT_INODE {
                let parent = self
                    .get(current)
                    .map(|entry| entry.parent)
                    .filter(|&parent| {
                        self.get(parent)
                            .is_some_and(|entry| entry.kind == InodeKind::Directory)
                    });
                steps += 1;
                match parent {
                    Some(parent) if steps <= self.len() => current = parent,
                    _ => {
                        return Err(io_invalid(format!(
                            "index inode {inode} is not below the root directory"
                        )));
                    }
                }
            }
        }
        Ok(())
    }
}

/// What a file has beyond a directory.
#[derive(Clone, Debug, PartialEq, Eq)]
enum RecordKind {
    Directory,
    File { size: u64, content: FileContent },
}

impl Wire for RecordKind {
    const MIN_LEN: usize = 1;
    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Self::Directory => out.push(0),
            Self::File { size, content } => {
                out.push(1);
                size.encode(out);
                content.encode(out);
            }
        }
    }
    fn decode(input: &mut Reader<'_>) -> std::io::Result<Self> {
        Ok(match u8::decode(input)? {
            0 => Self::Directory,
            1 => Self::File {
                size: Wire::decode(input)?,
                content: Wire::decode(input)?,
            },
            _ => return Err(io_invalid("inode record has an unknown kind")),
        })
    }
}

struct Record {
    slot: u8,
    name: String,
    parent: u64,
    perm: u16,
    uid: u32,
    gid: u32,
    atime_ns: i64,
    mtime_ns: i64,
    ctime_ns: i64,
    kind: RecordKind,
}

wire_struct!(Record {
    slot: u8,
    name: String,
    parent: u64,
    perm: u16,
    uid: u32,
    gid: u32,
    atime_ns: i64,
    mtime_ns: i64,
    ctime_ns: i64,
    kind: RecordKind,
});

impl Record {
    fn new(slot: u8, entry: &InodeEntry, content: Option<&FileContent>) -> Self {
        Self {
            slot,
            name: entry.name.clone(),
            parent: entry.parent,
            perm: entry.perm,
            uid: entry.uid,
            gid: entry.gid,
            atime_ns: entry.atime_ns,
            mtime_ns: entry.mtime_ns,
            ctime_ns: entry.ctime_ns,
            kind: match entry.kind {
                InodeKind::Directory => RecordKind::Directory,
                InodeKind::File => RecordKind::File {
                    size: entry.size,
                    content: content.unwrap_or(&entry.content).clone(),
                },
            },
        }
    }

    fn into_entry(self) -> InodeEntry {
        let (kind, size, content) = match self.kind {
            RecordKind::Directory => (InodeKind::Directory, 0, FileContent::Zeros),
            RecordKind::File { size, content } => (InodeKind::File, size, content),
        };
        InodeEntry {
            name: self.name,
            kind,
            content,
            size,
            perm: self.perm,
            uid: self.uid,
            gid: self.gid,
            atime_ns: self.atime_ns,
            mtime_ns: self.mtime_ns,
            ctime_ns: self.ctime_ns,
            nlink: 1,
            parent: self.parent,
        }
    }
}

struct PageHeader {
    version: u32,
    level: u8,
    number: u64,
}

wire_struct!(PageHeader {
    version: u32,
    level: u8,
    number: u64,
});

struct Page<T> {
    header: PageHeader,
    entries: Vec<T>,
}

impl<T: Wire> Wire for Page<T> {
    const MIN_LEN: usize = PageHeader::MIN_LEN + <Vec<T> as Wire>::MIN_LEN;
    fn encode(&self, out: &mut Vec<u8>) {
        self.header.encode(out);
        self.entries.encode(out);
    }
    fn decode(input: &mut Reader<'_>) -> std::io::Result<Self> {
        Ok(Self {
            header: Wire::decode(input)?,
            entries: Wire::decode(input)?,
        })
    }
}

/// The checked contents of one index page.
#[derive(Debug)]
pub(super) enum IndexPage {
    Leaf(Vec<(u64, InodeEntry)>),
    /// Numbers and references of pages one level below.
    Branch(Vec<(u64, ObjectRef)>),
}

fn parse_entries<T: Wire>(level: u8, number: u64, bytes: &[u8]) -> std::io::Result<Vec<T>> {
    let Page { header, entries } = super::wire::from_bytes(bytes)?;
    if header.version != FORMAT_VERSION || header.level != level || header.number != number {
        return Err(io_invalid(format!(
            "index page {number} of level {level} has the wrong version or position"
        )));
    }
    Ok(entries)
}

/// The level and number that a page without a known parent claims to have.
pub(super) fn claimed_position(bytes: &[u8]) -> std::io::Result<(u8, u64)> {
    let header = PageHeader::decode(&mut Reader::new(bytes))?;
    if header.level > MAX_PAGE_LEVEL {
        return Err(io_invalid("index page has an impossible level"));
    }
    Ok((header.level, header.number))
}

impl IndexPage {
    /// Parses the page that its parent names as `number` of `level`.
    pub(super) fn parse(level: u8, number: u64, bytes: &[u8]) -> std::io::Result<Self> {
        if level > 0 {
            let slots: Vec<Slot> = parse_entries(level, number, bytes)?;
            check_slots(&slots)?;
            return Ok(Self::Branch(child_pages(number, &slots)?));
        }
        let records: Vec<Record> = parse_entries(level, number, bytes)?;
        if records.is_empty()
            || !records.is_sorted_by(|left, right| left.slot < right.slot)
            || records
                .last()
                .is_some_and(|record| u64::from(record.slot) >= INODES_PER_PAGE)
        {
            return Err(io_invalid(format!(
                "index page {number} is empty or its records are not strictly ordered"
            )));
        }
        records
            .into_iter()
            .map(|record| {
                let inode = number
                    .checked_mul(INODES_PER_PAGE)
                    .and_then(|first| first.checked_add(u64::from(record.slot)))
                    .ok_or_else(|| io_invalid("index page number is too large"))?;
                let entry = record.into_entry();
                check_record(inode, &entry, &entry.content)?;
                Ok((inode, entry))
            })
            .collect::<std::io::Result<_>>()
            .map(Self::Leaf)
    }
}

fn child_pages(number: u64, slots: &[Slot]) -> std::io::Result<Vec<(u64, ObjectRef)>> {
    slots
        .iter()
        .map(|entry| {
            number
                .checked_mul(PAGE_FANOUT)
                .and_then(|first| first.checked_add(u64::from(entry.slot)))
                .map(|child| (child, entry.child))
                .ok_or_else(|| io_invalid("index page number is too large"))
        })
        .collect()
}

/// The top of the page tree. It is part of the generation record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct IndexRoot {
    pub(super) next_inode: u64,
    /// The level of the pages that the slots refer to.
    pub(super) levels: u8,
    pub(super) slots: Vec<Slot>,
}

wire_struct!(IndexRoot {
    next_inode: u64,
    levels: u8,
    slots: Vec<Slot>,
});

impl IndexRoot {
    pub(super) fn check(&self) -> std::io::Result<()> {
        check_slots(&self.slots)?;
        let unneeded_level =
            self.levels > 0 && self.slots.last().is_none_or(|entry| entry.slot == 0);
        if self.levels > MAX_PAGE_LEVEL || unneeded_level {
            return Err(io_invalid("the index root has the wrong number of levels"));
        }
        if self.next_inode < 2 || self.next_inode == u64::MAX {
            return Err(io_invalid("the index root has an unsafe next inode"));
        }
        Ok(())
    }

    /// The level, numbers and references of the topmost pages.
    pub(super) fn pages(&self) -> (u8, impl Iterator<Item = (u64, ObjectRef)>) {
        (
            self.levels,
            self.slots
                .iter()
                .map(|entry| (u64::from(entry.slot), entry.child)),
        )
    }
}

/// The reference of every page of one generation, by level and number.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct PageMap {
    levels: Vec<BTreeMap<u64, ObjectRef>>,
}

fn child_range(number: u64) -> std::ops::RangeInclusive<u64> {
    let first = number.saturating_mul(PAGE_FANOUT);
    first..=first.saturating_add(PAGE_FANOUT - 1)
}

impl PageMap {
    /// Makes this map describe `root`. Only pages that the map does not know
    /// already are read, and `visit` gets the records of each such leaf in
    /// ascending order. After an error the map is unusable.
    pub(super) fn follow(
        &mut self,
        objects: Objects<'_>,
        root: &IndexRoot,
        visit: &mut dyn FnMut(Vec<(u64, InodeEntry)>) -> std::io::Result<()>,
    ) -> std::io::Result<()> {
        root.check()?;
        let (level, pages) = root.pages();
        let level = usize::from(level);
        let same_height = self.levels.len() == level + 1;
        self.levels.resize(level + 1, BTreeMap::new());

        let pages: BTreeMap<u64, ObjectRef> = pages.collect();
        let gone: Vec<u64> = self.levels[level]
            .keys()
            .filter(|number| !pages.contains_key(number))
            .copied()
            .collect();
        for number in gone {
            self.forget(level, number);
        }
        for (number, reference) in pages {
            self.follow_page(objects, level, number, reference, visit)?;
        }
        if !same_height {
            // Pages from before the change of height may have no parent now.
            for level in (0..level).rev() {
                let (below, above) = self.levels.split_at_mut(level + 1);
                below[level].retain(|number, _| above[0].contains_key(&(number / PAGE_FANOUT)));
            }
        }
        Ok(())
    }

    fn follow_page(
        &mut self,
        objects: Objects<'_>,
        level: usize,
        number: u64,
        reference: ObjectRef,
        visit: &mut dyn FnMut(Vec<(u64, InodeEntry)>) -> std::io::Result<()>,
    ) -> std::io::Result<()> {
        if self.levels[level].get(&number) == Some(&reference) {
            return Ok(());
        }
        let bytes = objects.read(ObjectKind::Index, &reference)?;
        match IndexPage::parse(level as u8, number, &bytes)? {
            IndexPage::Leaf(records) => visit(records)?,
            IndexPage::Branch(children) => {
                let kept: BTreeSet<u64> = children.iter().map(|&(child, _)| child).collect();
                let gone: Vec<u64> = self.levels[level - 1]
                    .range(child_range(number))
                    .map(|(&child, _)| child)
                    .filter(|child| !kept.contains(child))
                    .collect();
                for child in gone {
                    self.forget(level - 1, child);
                }
                for (child, reference) in children {
                    self.follow_page(objects, level - 1, child, reference, visit)?;
                }
            }
        }
        self.levels[level].insert(number, reference);
        Ok(())
    }

    /// Drops a page and everything below it.
    fn forget(&mut self, level: usize, number: u64) {
        self.levels[level].remove(&number);
        if level > 0 {
            let children: Vec<u64> = self.levels[level - 1]
                .range(child_range(number))
                .map(|(&child, _)| child)
                .collect();
            for child in children {
                self.forget(level - 1, child);
            }
        }
    }

    /// Writes the pages of `index` that differ from this map and returns the
    /// new root and map. `contents` replaces the contents of some files.
    fn write(
        &self,
        objects: Objects<'_>,
        index: &FileIndex,
        contents: &BTreeMap<u64, FileContent>,
        changed: impl Iterator<Item = u64>,
        durability: ObjectDurability,
    ) -> std::io::Result<(IndexRoot, Self)> {
        let mut levels = self.levels.clone();
        let known_levels = levels.len();
        if levels.is_empty() {
            levels.push(BTreeMap::new());
        }

        let mut dirty: BTreeSet<u64> = changed.map(|inode| inode / INODES_PER_PAGE).collect();
        for &number in &dirty {
            let first = number * INODES_PER_PAGE;
            let records: Vec<Record> = index
                .inodes
                .range(first..=first.saturating_add(INODES_PER_PAGE - 1))
                .map(|(&inode, entry)| {
                    Record::new((inode - first) as u8, entry, contents.get(&inode))
                })
                .collect();
            write_page(objects, &mut levels[0], 0, number, records, durability)?;
        }

        let mut height = 1;
        let last_leaf = levels[0].last_key_value().map_or(0, |(&last, _)| last);
        let mut rest = last_leaf / PAGE_FANOUT;
        while rest > 0 {
            rest /= PAGE_FANOUT;
            height += 1;
        }
        levels.resize(height, BTreeMap::new());

        for level in 1..height {
            let (below, above) = levels.split_at_mut(level);
            let below = &below[level - 1];
            dirty = if level < known_levels {
                dirty.iter().map(|number| number / PAGE_FANOUT).collect()
            } else {
                below.keys().map(|number| number / PAGE_FANOUT).collect()
            };
            for &number in &dirty {
                let slots = slots_of(below.range(child_range(number)));
                write_page(
                    objects,
                    &mut above[0],
                    level as u8,
                    number,
                    slots,
                    durability,
                )?;
            }
        }
        let root = IndexRoot {
            next_inode: index.next_inode,
            levels: (height - 1) as u8,
            slots: slots_of(levels[height - 1].iter()),
        };
        root.check()?;
        Ok((root, Self { levels }))
    }
}

fn slots_of<'a>(pages: impl Iterator<Item = (&'a u64, &'a ObjectRef)>) -> Vec<Slot> {
    pages
        .map(|(number, &child)| Slot {
            slot: (number % PAGE_FANOUT) as u8,
            child,
        })
        .collect()
}

fn write_page<T: Wire>(
    objects: Objects<'_>,
    known: &mut BTreeMap<u64, ObjectRef>,
    level: u8,
    number: u64,
    entries: Vec<T>,
    durability: ObjectDurability,
) -> std::io::Result<()> {
    if entries.is_empty() {
        known.remove(&number);
        return Ok(());
    }
    let page = Page {
        header: PageHeader {
            version: FORMAT_VERSION,
            level,
            number,
        },
        entries,
    };
    let reference = objects.write(ObjectKind::Index, &super::wire::to_bytes(&page), durability)?;
    known.insert(number, reference);
    Ok(())
}

/// Reads and checks the complete index of one generation.
pub(super) fn load(
    objects: Objects<'_>,
    root: &IndexRoot,
) -> std::io::Result<(FileIndex, PageMap)> {
    let mut pages = PageMap::default();
    let mut inodes = BTreeMap::new();
    pages.follow(objects, root, &mut |records| {
        inodes.extend(records);
        Ok(())
    })?;
    Ok((FileIndex::build(root.next_inode, inodes)?, pages))
}

/// Writes the pages in which `index` differs from the generation that
/// `previous` describes, or the whole index without one.
pub(super) fn write(
    objects: Objects<'_>,
    previous: Option<&PageMap>,
    index: &FileIndex,
    contents: &BTreeMap<u64, FileContent>,
    durability: ObjectDurability,
) -> std::io::Result<(IndexRoot, PageMap)> {
    index.check_changed(contents)?;
    for (&inode, content) in contents {
        let entry = index
            .get(inode)
            .filter(|entry| entry.kind == InodeKind::File)
            .ok_or_else(|| io_invalid(format!("index inode {inode} cannot have contents")))?;
        content.check(entry.size)?;
    }
    match previous {
        Some(pages) => pages.write(
            objects,
            index,
            contents,
            index.changed.iter().chain(contents.keys()).copied(),
            durability,
        ),
        None => PageMap::default().write(
            objects,
            index,
            contents,
            index.inodes.keys().copied(),
            durability,
        ),
    }
}

#[cfg(test)]
mod tests;
