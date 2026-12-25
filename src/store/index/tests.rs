// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

use super::super::testing::{empty_index, file_entry, prepare_store, test_key, with_objects};
use super::super::{MAX_INDEX_PAGE, ObjectWriteCounterGuard, content::INLINE_LIMIT, wire};
use super::*;
use std::path::{Path, PathBuf};

fn store(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("zdrive-index-{label}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    prepare_store(&dir, &test_key());
    dir
}

fn write_index(
    dir: &Path,
    previous: Option<&PageMap>,
    index: &FileIndex,
) -> std::io::Result<(IndexRoot, PageMap)> {
    with_objects(dir, &test_key(), |objects| {
        write(
            objects,
            previous,
            index,
            &BTreeMap::new(),
            ObjectDurability::Deferred,
        )
    })
}

fn load_index(dir: &Path, root: &IndexRoot) -> std::io::Result<(FileIndex, PageMap)> {
    with_objects(dir, &test_key(), |objects| load(objects, root))
}

fn empty_file(name: String) -> InodeEntry {
    file_entry(&name, &FileContent::Zeros, 0)
}

fn directory(name: &str, parent: u64) -> InodeEntry {
    InodeEntry {
        kind: InodeKind::Directory,
        perm: 0o755,
        parent,
        ..empty_file(name.to_owned())
    }
}

fn error_text<T: std::fmt::Debug>(result: std::io::Result<T>) -> String {
    let error = result.expect_err("the index must be refused");
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    error.to_string()
}

/// One leaf page with the root directory, one directory and three files. The
/// upgrade script must write the same bytes.
#[test]
fn leaf_page_encoding_is_stable() {
    let stored = FileContent::Stored {
        levels: 2,
        reference: ObjectRef {
            id: [0x11; 16],
            digest: [0x22; 32],
        },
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
    index.create(empty_file("empty".to_owned()));
    let page = Page {
        header: PageHeader {
            version: FORMAT_VERSION,
            level: 0,
            number: 0,
        },
        entries: index
            .iter()
            .map(|(inode, entry)| Record::new(inode as u8, entry, None))
            .collect::<Vec<_>>(),
    };
    let bytes = wire::to_bytes(&page);
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    assert_eq!(hex, include_str!("leaf-page.hex").replace('\n', ""));
    let IndexPage::Leaf(records) = IndexPage::parse(0, 0, &bytes).unwrap() else {
        panic!("level 0 is a leaf");
    };
    assert_eq!(
        FileIndex::build(6, records.into_iter().collect()).unwrap(),
        index
    );

    for (level, number) in [(0, 1), (1, 0)] {
        assert!(IndexPage::parse(level, number, &bytes).is_err());
    }
    for len in 0..bytes.len() {
        assert!(IndexPage::parse(0, 0, &bytes[..len]).is_err(), "{len}");
    }
    let mut longer = bytes.clone();
    longer.push(0);
    assert!(IndexPage::parse(0, 0, &longer).is_err());
}

#[test]
fn every_partial_write_equals_a_full_rebuild() {
    let dir = store("partial");
    let mut index = empty_index();
    let (root, mut pages) = write_index(&dir, None, &index).unwrap();
    assert_eq!((root.levels, root.slots.len()), (0, 1));
    index.committed(BTreeMap::new());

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
        let before = pages.clone();
        for step in 0..if round < 20 { 60 } else { 20 } {
            index.create(empty_file(format!("file-{round}-{step}")));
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
        let (root, written) = write_index(&dir, Some(&pages), &index).unwrap();
        let (loaded, loaded_pages) = load_index(&dir, &root).unwrap();
        assert_eq!(loaded, index, "round {round}");
        assert_eq!(loaded_pages, written, "round {round}");

        // Following the change must lead to the same map in both directions.
        let mut forward = before.clone();
        let mut backward = written.clone();
        with_objects(&dir, &test_key(), |objects| {
            forward.follow(objects, &root, &mut |_| Ok(()))?;
            let old = IndexRoot {
                next_inode: 2,
                levels: (before.levels.len() - 1) as u8,
                slots: slots_of(before.levels.last().unwrap().iter()),
            };
            backward.follow(objects, &old, &mut |_| Ok(()))
        })
        .unwrap();
        assert_eq!(forward, written, "round {round}");
        assert_eq!(backward, before, "round {round}");
        pages = written;
        index.committed(BTreeMap::new());
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn the_page_tree_grows_and_shrinks_with_the_highest_inode() {
    let dir = store("height");
    let mut index = empty_index();
    let (_, flat) = write_index(&dir, None, &index).unwrap();
    index.committed(BTreeMap::new());

    // The first inode of the first page that a single level cannot reach, and
    // the first one that needs a third level.
    let second_level = PAGE_FANOUT * INODES_PER_PAGE;
    let third_level = PAGE_FANOUT * second_level;
    let mut maps = vec![flat];
    for (inode, height) in [
        (second_level - 1, 1),
        (second_level, 2),
        (third_level - 1, 2),
        (third_level, 3),
    ] {
        index.next_inode = inode;
        assert_eq!(index.create(empty_file(format!("file-{inode}"))), inode);
        let (root, pages) = write_index(&dir, maps.last(), &index).unwrap();
        assert_eq!(pages.levels.len(), height, "inode {inode}");
        let (loaded, loaded_pages) = load_index(&dir, &root).unwrap();
        assert_eq!((&loaded, &loaded_pages), (&index, &pages));
        index.committed(BTreeMap::new());
        maps.push(pages);
    }
    for (inode, height) in [
        (third_level, 2),
        (third_level - 1, 2),
        (second_level, 1),
        (second_level - 1, 1),
    ] {
        index.remove(inode).unwrap();
        let (root, pages) = write_index(&dir, maps.last(), &index).unwrap();
        assert_eq!(pages.levels.len(), height, "inode {inode}");
        let (loaded, loaded_pages) = load_index(&dir, &root).unwrap();
        assert_eq!((&loaded, &loaded_pages), (&index, &pages));
        let mut followed = maps[4].clone();
        with_objects(&dir, &test_key(), |objects| {
            followed.follow(objects, &root, &mut |_| Ok(()))
        })
        .unwrap();
        assert_eq!(followed, pages, "inode {inode}");
        index.committed(BTreeMap::new());
        maps.push(pages);
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_small_change_in_a_large_index_writes_one_page_per_level() {
    let dir = store("small-change");
    let mut index = empty_index();
    for number in 0..PAGE_FANOUT * INODES_PER_PAGE + 10 {
        index.create(empty_file(format!("file-{number}")));
    }
    let (_, pages) = write_index(&dir, None, &index).unwrap();
    index.committed(BTreeMap::new());
    index.get_mut(5000).unwrap().mtime_ns = 7;
    let counter = ObjectWriteCounterGuard::start();
    let (root, _) = write_index(&dir, Some(&pages), &index).unwrap();
    assert_eq!(counter.snapshot().index, 2);
    drop(counter);
    assert_eq!(load_index(&dir, &root).unwrap().0, index);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn stored_records_must_form_one_directory_tree() {
    let mut index = empty_index();
    index.create(directory("a", 1));
    index.create(directory("b", 2));
    index.create(empty_file("file".to_owned()));
    let build = |change: &dyn Fn(&mut BTreeMap<u64, InodeEntry>)| {
        let mut inodes = index.inodes.clone();
        change(&mut inodes);
        FileIndex::build(index.next_inode, inodes)
    };
    assert_eq!(build(&|_| ()).unwrap(), index);

    let stored = FileContent::Stored {
        levels: 0,
        reference: ObjectRef {
            id: [1; 16],
            digest: [2; 32],
        },
    };
    type Change<'a> = &'a dyn Fn(&mut BTreeMap<u64, InodeEntry>);
    let cases: [(&str, Change<'_>); 8] = [
        ("missing root inode", &|inodes| drop(inodes.remove(&1))),
        ("missing parent 9", &|inodes| {
            inodes.get_mut(&4).unwrap().parent = 9;
        }),
        ("which is a file", &|inodes| {
            inodes.get_mut(&3).unwrap().parent = 4;
        }),
        ("duplicate child name", &|inodes| {
            inodes.get_mut(&4).unwrap().name = "a".to_owned();
        }),
        ("directory cycle", &|inodes| {
            inodes.get_mut(&2).unwrap().parent = 3;
        }),
        ("unsafe next inode", &|inodes| {
            let entry = inodes[&4].clone();
            inodes.insert(
                5,
                InodeEntry {
                    name: "b".to_owned(),
                    ..entry
                },
            );
        }),
        ("shares its contents", &|inodes| {
            let entry = inodes.get_mut(&4).unwrap();
            entry.content = stored.clone();
            entry.size = 1;
            let copy = InodeEntry {
                parent: 2,
                ..entry.clone()
            };
            inodes.insert(3, copy);
        }),
        ("name", &|inodes| {
            inodes.get_mut(&4).unwrap().name = "x/y".to_owned();
        }),
    ];
    for (expected, change) in cases {
        let error = error_text(build(change));
        assert!(error.contains(expected), "{expected}: {error}");
    }
}

#[test]
fn a_commit_refuses_an_index_that_cannot_be_loaded_again() {
    let dir = store("refusals");
    let mut index = empty_index();
    index.create(directory("a", 1));
    index.create(directory("b", 2));
    index.create(empty_file("file".to_owned()));
    let (_, pages) = write_index(&dir, None, &index).unwrap();
    index.committed(BTreeMap::new());

    let refused = |change: &dyn Fn(&mut FileIndex), contents: &BTreeMap<u64, FileContent>| {
        let mut changed = index.clone();
        change(&mut changed);
        error_text(with_objects(&dir, &test_key(), |objects| {
            write(
                objects,
                Some(&pages),
                &changed,
                contents,
                ObjectDurability::Deferred,
            )
        }))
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
                    index.create(empty_file("file".to_owned()));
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
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn malformed_pages_and_roots_are_refused() {
    let reference = ObjectRef {
        id: [1; 16],
        digest: [2; 32],
    };
    let slot = |slot| Slot {
        slot,
        child: reference,
    };
    let page = |number, entries: Vec<Slot>| {
        wire::to_bytes(&Page {
            header: PageHeader {
                version: FORMAT_VERSION,
                level: 1,
                number,
            },
            entries,
        })
    };
    assert!(IndexPage::parse(1, 2, &page(2, vec![slot(0), slot(255)])).is_ok());
    for (number, entries) in [
        (2, vec![]),
        (2, vec![slot(1), slot(1)]),
        (2, vec![slot(2), slot(1)]),
        (u64::MAX, vec![slot(1)]),
    ] {
        assert!(IndexPage::parse(1, number, &page(number, entries)).is_err());
    }

    let record = |slot| Record::new(slot, &empty_file("file".to_owned()), None);
    let leaf = |entries: Vec<Record>| {
        wire::to_bytes(&Page {
            header: PageHeader {
                version: FORMAT_VERSION,
                level: 0,
                number: 1,
            },
            entries,
        })
    };
    assert!(IndexPage::parse(0, 1, &leaf(vec![record(0), record(127)])).is_ok());
    for entries in [
        vec![],
        vec![record(1), record(1)],
        vec![record(2), record(1)],
        vec![record(128)],
    ] {
        assert!(IndexPage::parse(0, 1, &leaf(entries)).is_err());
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

#[test]
fn a_full_page_of_the_largest_records_fits_its_object() {
    let content = FileContent::Inline(vec![0xff; INLINE_LIMIT].into_boxed_slice());
    let entry = InodeEntry {
        size: u64::MAX,
        perm: u16::MAX,
        uid: u32::MAX,
        gid: u32::MAX,
        atime_ns: i64::MIN,
        mtime_ns: i64::MIN,
        ctime_ns: i64::MIN,
        parent: u64::MAX,
        ..file_entry(&"n".repeat(MAX_NAME_LEN), &content, 0)
    };
    let page = Page {
        header: PageHeader {
            version: FORMAT_VERSION,
            level: 0,
            number: u64::MAX,
        },
        entries: (0..INODES_PER_PAGE)
            .map(|slot| Record::new(slot as u8, &entry, None))
            .collect::<Vec<_>>(),
    };
    let len = wire::to_bytes(&page).len() as u64;
    assert!(len <= MAX_INDEX_PAGE, "{len}");
}
