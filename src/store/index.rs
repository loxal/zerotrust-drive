// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! The file index: every inode record in memory, and the copy-on-write tree of
//! pages that stores the records. A save writes only the pages that hold
//! changed records. See `docs/store-format-v4.md`.

use super::content::{self, FileContent, Slot, check_slots};
use super::saves::{ObjectRef, SaveId, SaveWriter};
use super::wire::{Reader, Wire, wire_struct};
use super::{FORMAT_VERSION, Objects, io_invalid};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io;
use std::sync::Arc;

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
    /// Shared with the list of names in the parent directory.
    pub(crate) name: Arc<str>,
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
fn check_record(inode: u64, entry: &InodeEntry, content: &FileContent) -> io::Result<()> {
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

/// All records, grouped like the pages that store them. That takes far less
/// memory than one map entry per record, and a page can be written as it is.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Inodes {
    pages: BTreeMap<u64, Vec<(u8, InodeEntry)>>,
    len: usize,
}

impl Inodes {
    fn position(inode: u64) -> (u64, u8) {
        (inode / INODES_PER_PAGE, (inode % INODES_PER_PAGE) as u8)
    }

    /// The records of one page. No page is empty.
    fn page(&self, number: u64) -> &[(u8, InodeEntry)] {
        self.pages.get(&number).map_or(&[], Vec::as_slice)
    }

    fn get(&self, inode: u64) -> Option<&InodeEntry> {
        let (number, slot) = Self::position(inode);
        let page = self.page(number);
        let index = page.binary_search_by_key(&slot, |entry| entry.0).ok()?;
        Some(&page[index].1)
    }

    fn get_mut(&mut self, inode: u64) -> Option<&mut InodeEntry> {
        let (number, slot) = Self::position(inode);
        let page = self.pages.get_mut(&number)?;
        let index = page.binary_search_by_key(&slot, |entry| entry.0).ok()?;
        Some(&mut page[index].1)
    }

    fn insert(&mut self, inode: u64, entry: InodeEntry) {
        let (number, slot) = Self::position(inode);
        let page = self.pages.entry(number).or_default();
        match page.binary_search_by_key(&slot, |entry| entry.0) {
            Ok(index) => page[index].1 = entry,
            Err(index) => {
                page.insert(index, (slot, entry));
                self.len += 1;
            }
        }
    }

    fn remove(&mut self, inode: u64) -> Option<InodeEntry> {
        let (number, slot) = Self::position(inode);
        let page = self.pages.get_mut(&number)?;
        let index = page.binary_search_by_key(&slot, |entry| entry.0).ok()?;
        let (_, entry) = page.remove(index);
        if page.is_empty() {
            self.pages.remove(&number);
        }
        self.len -= 1;
        Some(entry)
    }

    fn iter(&self) -> impl DoubleEndedIterator<Item = (u64, &InodeEntry)> {
        self.pages.iter().flat_map(|(number, page)| {
            page.iter()
                .map(move |(slot, entry)| (number * INODES_PER_PAGE + u64::from(*slot), entry))
        })
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct Directory {
    names: HashMap<Arc<str>, u64>,
    /// The same children in the order `readdir` lists them.
    inodes: BTreeSet<u64>,
}

/// Every file and directory of the drive.
///
/// The records are the only source of truth. Directory lists and link counts
/// are derived from them and kept up to date by the methods that add, remove
/// or move an inode. The index also remembers which inodes changed since the
/// last save, so that the next one can leave all other pages alone.
#[derive(Clone, Debug, Default)]
pub(crate) struct FileIndex {
    next_inode: u64,
    inodes: Inodes,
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
                name: Arc::default(),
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
    fn build(next_inode: u64, inodes: Inodes) -> io::Result<Self> {
        if inodes.get(ROOT_INODE).is_none() {
            return Err(io_invalid("the index is missing root inode 1"));
        }
        let last_inode = inodes
            .iter()
            .next_back()
            .map_or(ROOT_INODE, |(last, _)| last);
        if next_inode <= last_inode || next_inode == u64::MAX {
            return Err(io_invalid(format!(
                "the index has unsafe next inode {next_inode} for maximum live inode {last_inode}"
            )));
        }
        let mut directories: HashMap<u64, Directory> = HashMap::new();
        for (inode, entry) in inodes.iter() {
            check_record(inode, entry, &entry.content)?;
            if inode == ROOT_INODE {
                continue;
            }
            let parent = entry.parent;
            match inodes.get(parent) {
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
            let directory = directories.entry(parent).or_default();
            directory.inodes.insert(inode);
            if directory.names.insert(entry.name.clone(), inode).is_some() {
                return Err(io_invalid(format!(
                    "index directory inode {parent} has duplicate child name {:?}",
                    entry.name
                )));
            }
        }

        // Every inode has one parent, so an inode that the root does not
        // reach can only belong to a cycle.
        let mut reached = 0usize;
        let mut pending = vec![ROOT_INODE];
        while let Some(inode) = pending.pop() {
            reached += 1;
            pending.extend(
                directories
                    .get(&inode)
                    .into_iter()
                    .flat_map(|directory| directory.inodes.iter().copied()),
            );
        }
        if reached != inodes.len {
            return Err(io_invalid("the index contains a directory cycle"));
        }

        let mut index = Self {
            next_inode,
            inodes,
            directories,
            changed: BTreeSet::new(),
        };
        let parents: Vec<u64> = index
            .inodes
            .iter()
            .filter(|(_, entry)| entry.kind == InodeKind::Directory)
            .map(|(inode, _)| inode)
            .collect();
        for inode in parents {
            index.set_link_count(inode);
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
                        .get(**child)
                        .is_some_and(|entry| entry.kind == InodeKind::Directory)
                })
                .count()
        });
        if let Some(entry) = self.inodes.get_mut(inode) {
            entry.nlink = match entry.kind {
                InodeKind::File => 1,
                InodeKind::Directory => u32::try_from(subdirectories).unwrap_or(u32::MAX - 2) + 2,
            };
        }
    }

    fn link(&mut self, inode: u64) {
        let Some(entry) = self.inodes.get(inode) else {
            return;
        };
        let (parent, name) = (entry.parent, entry.name.clone());
        let is_directory = entry.kind == InodeKind::Directory;
        if inode == ROOT_INODE {
            return;
        }
        let directory = self.directories.entry(parent).or_default();
        if let Some(hidden) = directory.names.insert(name, inode) {
            // The next save must notice an inode that lost its name.
            self.changed.insert(hidden);
        }
        directory.inodes.insert(inode);
        if is_directory && let Some(parent) = self.inodes.get_mut(parent) {
            parent.nlink = parent.nlink.saturating_add(1);
        }
    }

    fn unlink(&mut self, inode: u64) {
        let Some(entry) = self.inodes.get(inode) else {
            return;
        };
        let parent = entry.parent;
        let is_directory = entry.kind == InodeKind::Directory;
        if inode == ROOT_INODE {
            return;
        }
        if let Some(directory) = self.directories.get_mut(&parent) {
            directory.names.remove(&*entry.name);
            directory.inodes.remove(&inode);
            if directory.inodes.is_empty() {
                self.directories.remove(&parent);
            }
        }
        if is_directory && let Some(parent) = self.inodes.get_mut(parent) {
            parent.nlink = parent.nlink.saturating_sub(1);
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.inodes.len
    }

    pub(crate) fn contains(&self, inode: u64) -> bool {
        self.inodes.get(inode).is_some()
    }

    pub(crate) fn get(&self, inode: u64) -> Option<&InodeEntry> {
        self.inodes.get(inode)
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = (u64, &InodeEntry)> {
        self.inodes.iter()
    }

    /// Gives access to the attributes of `inode` and marks it as changed. Its
    /// name and parent must only change through [`Self::rename`].
    pub(crate) fn get_mut(&mut self, inode: u64) -> Option<&mut InodeEntry> {
        let entry = self.inodes.get_mut(inode)?;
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
        let entry = self.inodes.remove(inode)?;
        self.changed.insert(inode);
        Some(entry)
    }

    pub(crate) fn rename(&mut self, inode: u64, parent: u64, name: &str) {
        self.unlink(inode);
        if let Some(entry) = self.inodes.get_mut(inode) {
            entry.parent = parent;
            entry.name = name.into();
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
            .filter_map(|&inode| Some((inode, self.inodes.get(inode)?)))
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

    /// How many inodes were changed or removed since the last save.
    pub(crate) fn changed_count(&self) -> usize {
        self.changed.len()
    }

    /// Whether `inode` exists and differs from the last save.
    pub(crate) fn has_changed(&self, inode: u64) -> bool {
        self.changed.contains(&inode) && self.contains(inode)
    }

    /// Records that everything so far was saved, and that these files have new
    /// contents.
    pub(crate) fn committed(&mut self, contents: BTreeMap<u64, FileContent>) {
        for (inode, content) in contents {
            if let Some(entry) = self.inodes.get_mut(inode) {
                entry.content = content;
            }
        }
        self.changed.clear();
    }

    /// Checks every changed record against the records it depends on. A save
    /// calls this instead of a check of the whole index.
    fn check_changed(&self, contents: &BTreeMap<u64, FileContent>) -> io::Result<()> {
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
    fn decode(input: &mut Reader<'_>) -> io::Result<Self> {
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
    name: Arc<str>,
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
    name: Arc<str>,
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
    fn decode(input: &mut Reader<'_>) -> io::Result<Self> {
        Ok(Self {
            header: Wire::decode(input)?,
            entries: Wire::decode(input)?,
        })
    }
}

fn parse_entries<T: Wire>(level: u8, number: u64, bytes: &[u8]) -> io::Result<Vec<T>> {
    let Page { header, entries } = super::wire::from_bytes(bytes)?;
    if header.version != FORMAT_VERSION || header.level != level || header.number != number {
        return Err(io_invalid(format!(
            "index page {number} of level {level} has the wrong version or position"
        )));
    }
    Ok(entries)
}

/// The records of page `number`. What a record shows on its own is checked
/// later, when the whole index is built.
fn parse_leaf(number: u64, bytes: &[u8]) -> io::Result<Vec<(u8, InodeEntry)>> {
    let records: Vec<Record> = parse_entries(0, number, bytes)?;
    if records.is_empty()
        || !records.is_sorted_by(|left, right| left.slot < right.slot)
        || records
            .last()
            .is_some_and(|record| u64::from(record.slot) >= INODES_PER_PAGE)
        || number > u64::MAX / INODES_PER_PAGE
    {
        return Err(io_invalid(format!(
            "index page {number} is empty or its records are out of order"
        )));
    }
    Ok(records
        .into_iter()
        .map(|record| (record.slot, record.into_entry()))
        .collect())
}

/// The top of the page tree. It is part of the save record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct IndexRoot {
    next_inode: u64,
    /// The level of the pages that the slots refer to.
    levels: u8,
    slots: Vec<Slot>,
}

wire_struct!(IndexRoot {
    next_inode: u64,
    levels: u8,
    slots: Vec<Slot>,
});

impl IndexRoot {
    fn check(&self) -> io::Result<()> {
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
}

/// The reference of every index page of one save, by level and number.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct PageMap {
    levels: Vec<BTreeMap<u64, ObjectRef>>,
}

/// How a save changes a [`PageMap`]. The map itself changes only after the
/// save succeeded.
#[derive(Debug)]
pub(super) struct PageChanges {
    /// For each level the new pages, or `None` for a page that is gone.
    levels: Vec<BTreeMap<u64, Option<ObjectRef>>>,
}

fn child_range(number: u64) -> std::ops::RangeInclusive<u64> {
    let first = number.saturating_mul(PAGE_FANOUT);
    first..=first.saturating_add(PAGE_FANOUT - 1)
}

impl PageMap {
    fn read(
        &mut self,
        objects: &dyn Objects,
        level: u8,
        number: u64,
        slots: &[Slot],
        inodes: &mut Inodes,
    ) -> io::Result<()> {
        objects.will_need(&mut slots.iter().map(|slot| slot.child.save))?;
        for &Slot { slot, child } in slots {
            let number = number
                .checked_mul(PAGE_FANOUT)
                .and_then(|first| first.checked_add(slot.into()))
                .ok_or_else(|| io_invalid("index page number is too large"))?;
            let bytes = objects.read(&child)?;
            if level == 0 {
                let records = parse_leaf(number, &bytes)?;
                inodes.len += records.len();
                inodes.pages.insert(number, records);
            } else {
                let slots: Vec<Slot> = parse_entries(level, number, &bytes)?;
                check_slots(&slots)?;
                self.read(objects, level - 1, number, &slots, inodes)?;
            }
            self.levels[usize::from(level)].insert(number, child);
        }
        Ok(())
    }

    pub(super) fn apply(&mut self, changes: PageChanges) {
        self.levels.resize(changes.levels.len(), BTreeMap::new());
        for (known, changes) in self.levels.iter_mut().zip(changes.levels) {
            for (number, reference) in changes {
                match reference {
                    Some(reference) => known.insert(number, reference),
                    None => known.remove(&number),
                };
            }
        }
    }

    /// Calls `visit` for every page.
    pub(super) fn visit(
        &self,
        visit: &mut dyn FnMut(ObjectRef) -> io::Result<()>,
    ) -> io::Result<()> {
        self.levels
            .iter()
            .flat_map(BTreeMap::values)
            .try_for_each(|page| visit(*page))
    }

    /// Writes the pages of `index` that contain a changed inode or are in one
    /// of the `victims`, and all pages above those. `contents` replaces the
    /// contents of some files.
    pub(super) fn write(
        &self,
        writer: &mut SaveWriter<'_>,
        index: &FileIndex,
        contents: &BTreeMap<u64, FileContent>,
        victims: &HashSet<SaveId>,
    ) -> io::Result<(IndexRoot, PageChanges)> {
        index.check_changed(contents)?;
        for (&inode, content) in contents {
            let entry = index
                .get(inode)
                .filter(|entry| entry.kind == InodeKind::File)
                .ok_or_else(|| io_invalid(format!("index inode {inode} cannot have contents")))?;
            content.check(entry.size)?;
        }

        let nothing = BTreeMap::new();
        let known = |level: usize| self.levels.get(level).unwrap_or(&nothing);
        let in_victims = |level: usize| {
            let pages = (!victims.is_empty())
                .then(|| known(level))
                .into_iter()
                .flatten();
            pages
                .filter(|(_, page)| victims.contains(&page.save))
                .map(|(&number, _)| number)
        };

        let mut dirty: BTreeSet<u64> = if self.levels.is_empty() {
            index.inodes.pages.keys().copied().collect()
        } else {
            let changed = index.changed.iter().chain(contents.keys());
            changed.map(|inode| inode / INODES_PER_PAGE).collect()
        };
        dirty.extend(in_victims(0));
        let mut leaves = BTreeMap::new();
        for &number in &dirty {
            let records: Vec<Record> = index
                .inodes
                .page(number)
                .iter()
                .map(|(slot, entry)| {
                    let inode = number * INODES_PER_PAGE + u64::from(*slot);
                    Record::new(*slot, entry, contents.get(&inode))
                })
                .collect();
            leaves.insert(number, write_page(writer, 0, number, records)?);
        }

        let mut levels = vec![leaves];
        let mut last = index
            .inodes
            .pages
            .last_key_value()
            .map_or(0, |(&last, _)| last);
        while last >= PAGE_FANOUT {
            last /= PAGE_FANOUT;
            let level = levels.len();
            let (known_below, below) = (known(level - 1), &levels[level - 1]);
            dirty = if level < self.levels.len() {
                dirty.iter().map(|number| number / PAGE_FANOUT).collect()
            } else {
                // The level is new, so it needs all pages below.
                let children = known_below.keys().chain(below.keys());
                children.map(|number| number / PAGE_FANOUT).collect()
            };
            dirty.extend(in_victims(level));
            let mut pages = BTreeMap::new();
            for &number in &dirty {
                let slots = slots(known_below, below, child_range(number));
                pages.insert(number, write_page(writer, level as u8, number, slots)?);
            }
            levels.push(pages);
        }

        let top = levels.len() - 1;
        let root = IndexRoot {
            next_inode: index.next_inode,
            levels: top as u8,
            slots: slots(known(top), &levels[top], 0..=PAGE_FANOUT - 1),
        };
        root.check()?;
        Ok((root, PageChanges { levels }))
    }
}

/// The pages of one level within `range`, with their changes.
fn slots(
    known: &BTreeMap<u64, ObjectRef>,
    changes: &BTreeMap<u64, Option<ObjectRef>>,
    range: std::ops::RangeInclusive<u64>,
) -> Vec<Slot> {
    let mut pages: BTreeMap<u64, Option<ObjectRef>> = known
        .range(range.clone())
        .map(|(&number, &page)| (number, Some(page)))
        .collect();
    pages.extend(changes.range(range).map(|(&number, &page)| (number, page)));
    pages
        .into_iter()
        .filter_map(|(number, page)| {
            Some(Slot {
                slot: (number % PAGE_FANOUT) as u8,
                child: page?,
            })
        })
        .collect()
}

/// Returns `None` for a page without entries, which is not stored.
fn write_page<T: Wire>(
    writer: &mut SaveWriter<'_>,
    level: u8,
    number: u64,
    entries: Vec<T>,
) -> io::Result<Option<ObjectRef>> {
    if entries.is_empty() {
        return Ok(None);
    }
    let page = Page {
        header: PageHeader {
            version: FORMAT_VERSION,
            level,
            number,
        },
        entries,
    };
    writer.append(&super::wire::to_bytes(&page)).map(Some)
}

/// Reads and checks the complete index of one save.
pub(super) fn load(objects: &dyn Objects, root: &IndexRoot) -> io::Result<(FileIndex, PageMap)> {
    root.check()?;
    let mut pages = PageMap {
        levels: vec![BTreeMap::new(); usize::from(root.levels) + 1],
    };
    let mut inodes = Inodes::default();
    pages.read(objects, root.levels, 0, &root.slots, &mut inodes)?;
    Ok((FileIndex::build(root.next_inode, inodes)?, pages))
}

impl FileIndex {
    /// Copies contents out of `victims` until `budget` bytes were copied, and
    /// returns the new contents of the affected files.
    pub(super) fn relocate_contents(
        &self,
        victims: &HashSet<SaveId>,
        budget: &mut u64,
        writer: &mut SaveWriter<'_>,
    ) -> io::Result<BTreeMap<u64, FileContent>> {
        let mut moved = BTreeMap::new();
        for (inode, entry) in self.iter() {
            if *budget == 0 {
                break;
            }
            if let Some(content) = content::relocate(&entry.content, victims, budget, writer)? {
                moved.insert(inode, content);
            }
        }
        Ok(moved)
    }
}

#[cfg(test)]
mod tests;
