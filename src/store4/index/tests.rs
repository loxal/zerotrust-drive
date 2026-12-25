// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

use std::io;

use super::super::content::INLINE_LIMIT;
use super::super::dir::Dir;
use super::super::saves::Saves;
use super::super::testing::{empty_index, file_entry, test_key};
use super::super::wire;
use super::*;
use crate::remote::TestDir;

/// Every write is one save with nothing but index pages.
struct Pages {
    _dir: TestDir,
    saves: Saves,
    map: PageMap,
    root: Option<IndexRoot>,
    last: u64,
}

impl Pages {
    fn new(label: &str) -> Self {
        let dir = TestDir::new(label);
        let saves = Saves::new(Dir::open(dir.path()).unwrap(), &test_key());
        saves.list().unwrap();
        Self {
            _dir: dir,
            saves,
            map: PageMap::default(),
            root: None,
            last: 0,
        }
    }

    fn try_write(
        &mut self,
        index: &FileIndex,
        contents: &BTreeMap<u64, FileContent>,
    ) -> io::Result<usize> {
        let mut writer = self.saves.begin(self.last + 1)?;
        let (root, changes) = self
            .map
            .write(&mut writer, index, contents, &HashSet::new())?;
        let written = changes
            .levels
            .iter()
            .flat_map(BTreeMap::values)
            .flatten()
            .count();
        writer.finish(b"x").unwrap();
        self.last += 1;
        self.map.apply(changes);
        self.root = Some(root);
        Ok(written)
    }

    /// Writes the changes of `index`, compares the result with what a mount
    /// reads, and returns the number of pages.
    fn write(&mut self, index: &mut FileIndex) -> usize {
        let written = self.try_write(index, &BTreeMap::new()).unwrap();
        let (loaded, map) = load(&self.saves, self.root.as_ref().unwrap()).unwrap();
        assert!(loaded == *index);
        assert_eq!(map, self.map);
        index.committed(BTreeMap::new());
        written
    }
}

fn empty_file(name: &str) -> InodeEntry {
    file_entry(name, &FileContent::Zeros, 0)
}

fn directory(name: &str, parent: u64) -> InodeEntry {
    InodeEntry {
        kind: InodeKind::Directory,
        perm: 0o755,
        parent,
        ..empty_file(name)
    }
}

fn error_text<T: std::fmt::Debug>(result: io::Result<T>) -> String {
    let error = result.expect_err("the index must be refused");
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    error.to_string()
}

const REFERENCE: ObjectRef = ObjectRef {
    save: SaveId {
        number: 0x0102,
        id: [0x11; 16],
    },
    offset: 0x0304,
    len: 0x0506,
};

fn page<T: Wire>(level: u8, number: u64, entries: Vec<T>) -> Vec<u8> {
    wire::to_bytes(&Page {
        header: PageHeader {
            version: FORMAT_VERSION,
            level,
            number,
        },
        entries,
    })
}

/// One leaf page with the root directory, one directory and three files. The
/// upgrade script must write the same bytes.
#[test]
fn leaf_page_encoding_is_stable() {
    let stored = FileContent::Stored {
        levels: 2,
        reference: REFERENCE,
    };
    let mut index = empty_index();
    index.create(directory("dir", 1));
    index.create(InodeEntry {
        parent: 2,
        mtime_ns: -1,
        ..file_entry("big", &stored, 5 << 30)
    });
    index.create(file_entry(
        "tiny",
        &FileContent::Inline(Box::from(&b"abc"[..])),
        9,
    ));
    index.create(empty_file("empty"));
    let records = index
        .iter()
        .map(|(inode, entry)| Record::new(inode as u8, entry, None))
        .collect();
    let bytes = page::<Record>(0, 0, records);
    let hex = crate::remote::hex(&bytes);
    assert_eq!(hex, include_str!("leaf-page.hex").replace('\n', ""));
    let mut inodes = Inodes::default();
    inodes.pages.insert(0, parse_leaf(0, &bytes).unwrap());
    inodes.len = 5;
    assert!(FileIndex::build(6, inodes).unwrap() == index);

    assert!(parse_leaf(1, &bytes).is_err());
    assert!(parse_entries::<Record>(1, 0, &bytes).is_err());
    for len in 0..bytes.len() {
        assert!(parse_leaf(0, &bytes[..len]).is_err(), "{len}");
    }
    let mut longer = bytes.clone();
    longer.push(0);
    assert!(parse_leaf(0, &longer).is_err());
}

#[test]
fn every_partial_write_equals_a_full_rebuild() {
    let mut pages = Pages::new("index-partial");
    let mut index = empty_index();
    assert_eq!(pages.write(&mut index), 1);

    // A small deterministic generator picks the changes. The index grows over
    // several leaf pages and shrinks again.
    let mut random = 0x1234_5678_9abc_def0u64;
    let mut next = || {
        random ^= random << 13;
        random ^= random >> 7;
        random ^= random << 17;
        random
    };
    for round in 0..40u64 {
        for step in 0..if round < 20 { 60 } else { 20 } {
            index.create(empty_file(&format!("file-{round}-{step}")));
        }
        let live: Vec<u64> = index.iter().map(|(inode, _)| inode).skip(1).collect();
        for _ in 0..if round < 20 { 10 } else { 70 } {
            let inode = live[(next() % live.len() as u64) as usize];
            if !index.contains(inode) {
                continue;
            }
            match next() % 3 {
                0 => index.rename(inode, 1, &format!("renamed-{round}-{inode}")),
                1 => index.get_mut(inode).unwrap().mtime_ns = round as i64,
                _ => drop(index.remove(inode)),
            }
        }
        index.assert_consistent();
        pages.write(&mut index);
    }
}

#[test]
fn the_page_tree_grows_and_shrinks_with_the_highest_inode() {
    let mut pages = Pages::new("index-height");
    let mut index = empty_index();
    pages.write(&mut index);

    // The first inode of the first page that a single level cannot reach, and
    // the first one that needs a third level.
    let second_level = PAGE_FANOUT * INODES_PER_PAGE;
    let third_level = PAGE_FANOUT * second_level;
    for (inode, height) in [
        (second_level - 1, 1),
        (second_level, 2),
        (third_level - 1, 2),
        (third_level, 3),
    ] {
        index.next_inode = inode;
        assert_eq!(index.create(empty_file(&format!("file-{inode}"))), inode);
        pages.write(&mut index);
        assert_eq!(pages.map.levels.len(), height, "inode {inode}");
    }
    for (inode, height) in [
        (third_level, 2),
        (third_level - 1, 2),
        (second_level, 1),
        (second_level - 1, 1),
    ] {
        index.remove(inode).unwrap();
        pages.write(&mut index);
        assert_eq!(pages.map.levels.len(), height, "inode {inode}");
    }
}

#[test]
fn a_small_change_in_a_large_index_writes_one_page_per_level() {
    let mut pages = Pages::new("index-small-change");
    let mut index = empty_index();
    for number in 0..PAGE_FANOUT * INODES_PER_PAGE + 10 {
        index.create(empty_file(&format!("file-{number}")));
    }
    pages.write(&mut index);
    index.get_mut(5000).unwrap().mtime_ns = 7;
    assert_eq!(pages.write(&mut index), 2);
}

#[test]
fn stored_records_must_form_one_directory_tree() {
    let mut index = empty_index();
    index.create(directory("a", 1));
    index.create(directory("b", 2));
    index.create(empty_file("file"));
    let build = |change: &dyn Fn(&mut BTreeMap<u64, InodeEntry>)| {
        let mut entries = index
            .iter()
            .map(|(inode, entry)| (inode, entry.clone()))
            .collect();
        change(&mut entries);
        let mut inodes = Inodes::default();
        for (inode, entry) in entries {
            inodes.insert(inode, entry);
        }
        FileIndex::build(index.next_inode, inodes)
    };
    assert!(build(&|_| ()).unwrap() == index);

    type Change<'a> = &'a dyn Fn(&mut BTreeMap<u64, InodeEntry>);
    let cases: [(&str, Change<'_>); 7] = [
        ("missing root inode", &|inodes| drop(inodes.remove(&1))),
        ("missing parent 9", &|inodes| {
            inodes.get_mut(&4).unwrap().parent = 9;
        }),
        ("which is a file", &|inodes| {
            inodes.get_mut(&3).unwrap().parent = 4;
        }),
        ("duplicate child name", &|inodes| {
            inodes.get_mut(&4).unwrap().name = "a".into();
        }),
        ("directory cycle", &|inodes| {
            inodes.get_mut(&2).unwrap().parent = 3;
        }),
        ("unsafe next inode", &|inodes| {
            let entry = inodes[&4].clone();
            inodes.insert(
                5,
                InodeEntry {
                    name: "b".into(),
                    ..entry
                },
            );
        }),
        ("name", &|inodes| {
            inodes.get_mut(&4).unwrap().name = "x/y".into();
        }),
    ];
    for (expected, change) in cases {
        let error = error_text(build(change));
        assert!(error.contains(expected), "{expected}: {error}");
    }
}

#[test]
fn a_save_refuses_an_index_that_cannot_be_loaded_again() {
    let mut pages = Pages::new("index-refusals");
    let mut index = empty_index();
    index.create(directory("a", 1));
    index.create(directory("b", 2));
    index.create(empty_file("file"));
    pages.write(&mut index);

    let mut refused = |change: &dyn Fn(&mut FileIndex), contents: &BTreeMap<u64, FileContent>| {
        let mut changed = index.clone();
        change(&mut changed);
        error_text(pages.try_write(&changed, contents))
    };
    let none = BTreeMap::new();
    let inline = |inode| BTreeMap::from([(inode, FileContent::Inline(Box::from(&b"abc"[..])))]);
    for (expected, error) in [
        (
            "still has children",
            refused(&|index| drop(index.remove(2)), &none),
        ),
        (
            "not below the root",
            refused(&|index| index.rename(2, 3, "a"), &none),
        ),
        (
            "not listed in its parent",
            refused(
                &|index| {
                    index.create(empty_file("file"));
                },
                &none,
            )
            .replace("inode 4", "inode"),
        ),
        (
            "not below the next inode",
            refused(
                &|index| {
                    index.next_inode = 4;
                    index.get_mut(4).unwrap();
                },
                &none,
            ),
        ),
        ("cannot have contents", refused(&|_| (), &inline(2))),
        ("cannot have contents", refused(&|_| (), &inline(99))),
        ("does not fit the file size", refused(&|_| (), &inline(4))),
    ] {
        assert!(error.contains(expected), "{expected}: {error}");
    }
}

#[test]
fn malformed_pages_and_roots_are_refused() {
    let slot = |slot| Slot {
        slot,
        child: REFERENCE,
    };
    for (entries, valid) in [
        (vec![slot(0), slot(255)], true),
        (vec![], false),
        (vec![slot(1), slot(1)], false),
        (vec![slot(2), slot(1)], false),
    ] {
        let entries: Vec<Slot> = parse_entries(1, 2, &page(1, 2, entries)).unwrap();
        assert_eq!(check_slots(&entries).is_ok(), valid);
    }

    let record = |slot| Record::new(slot, &empty_file("file"), None);
    for (number, records, valid) in [
        (1, vec![record(0), record(127)], true),
        (1, vec![], false),
        (1, vec![record(1), record(1)], false),
        (1, vec![record(2), record(1)], false),
        (1, vec![record(128)], false),
        (u64::MAX, vec![record(1)], false),
    ] {
        let result = parse_leaf(number, &page(0, number, records));
        assert_eq!(result.is_ok(), valid);
    }

    let root = |next_inode, levels, slots| IndexRoot {
        next_inode,
        levels,
        slots,
    };
    root(3, 0, vec![slot(0)]).check().unwrap();
    root(3, MAX_PAGE_LEVEL, vec![slot(1)]).check().unwrap();
    for refused in [
        root(3, 0, vec![]),
        root(1, 0, vec![slot(0)]),
        root(u64::MAX, 0, vec![slot(0)]),
        root(3, 1, vec![slot(0)]),
        root(3, MAX_PAGE_LEVEL + 1, vec![slot(1)]),
    ] {
        assert!(refused.check().is_err(), "{refused:?}");
    }
}

/// The largest index page must fit into one object, whatever the names are.
#[test]
fn a_page_of_the_largest_records_is_far_below_the_object_limit() {
    let content = FileContent::Inline(vec![0xff; INLINE_LIMIT].into_boxed_slice());
    let entry = file_entry(&"n".repeat(MAX_NAME_LEN), &content, INLINE_LIMIT as u64);
    let records = (0..INODES_PER_PAGE)
        .map(|slot| Record::new(slot as u8, &entry, None))
        .collect();
    assert!(page::<Record>(0, u64::MAX, records).len() < 1 << 20);
}
