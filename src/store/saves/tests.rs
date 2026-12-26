// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

use std::fs;

use super::super::testing::{names, pattern, test_key};
use super::*;
use crate::fault::FaultInjectionGuard;
use crate::remote::TestDir;

fn open(dir: &TestDir) -> Saves {
    let saves = Saves::new(Dir::open(dir.path()).unwrap(), &test_key());
    saves.list().unwrap();
    saves
}

/// One save with `objects` and a short record.
fn save(saves: &Saves, number: u64, objects: &[&[u8]]) -> (SaveId, Vec<ObjectRef>) {
    let mut writer = saves.begin(number).unwrap();
    let references = objects
        .iter()
        .map(|object| writer.append(object).unwrap())
        .collect();
    (writer.finish(b"record").unwrap(), references)
}

fn error_kind<T: std::fmt::Debug>(result: io::Result<T>) -> io::ErrorKind {
    result.expect_err("this must be refused").kind()
}

#[test]
fn names_have_one_spelling() {
    let save = SaveId {
        number: 42,
        id: [0xab; 16],
    };
    let name = save.file_name();
    assert_eq!(
        name,
        "00000000000000000042-abababababababababababababababab"
    );
    assert_eq!(SaveId::parse(&name), Some(save));
    for refused in [
        "",
        "42-abababababababababababababababab",
        "00000000000000000042-ABABABABABABABABABABABABABABABAB",
        "00000000000000000042-abababababababababababababababab ",
        "00000000000000000042_abababababababababababababababab",
        "+0000000000000000042-abababababababababababababababab",
        "00000000000000000000-abababababababababababababababab",
        "99999999999999999999-abababababababababababababababab",
    ] {
        assert_eq!(SaveId::parse(refused), None, "{refused}");
    }
}

#[test]
fn objects_of_all_sizes_can_be_read_at_every_offset() {
    let dir = TestDir::new("save-sizes");
    let saves = open(&dir);
    let sizes = [
        1,
        PAGE_LEN - 1,
        PAGE_LEN,
        PAGE_LEN + 1,
        17,
        BATCH_PAGES * PAGE_LEN,
        3 * BATCH_PAGES * PAGE_LEN + 5,
    ];
    let objects: Vec<Vec<u8>> = (0..).zip(sizes).map(|(at, len)| pattern(len, at)).collect();
    let borrowed: Vec<&[u8]> = objects.iter().map(Vec::as_slice).collect();
    let (id, references) = save(&saves, 1, &borrowed);

    let plain = sizes.iter().sum::<usize>() + b"record".len() + 4;
    assert_eq!(saves.plain_len(&id).unwrap(), plain as u64);
    assert_eq!(names(dir.path()), [id.file_name()]);
    for saves in [&saves, &open(&dir)] {
        assert_eq!(saves.read_record(&id).unwrap(), b"record");
        for (object, reference) in objects.iter().zip(&references) {
            assert_eq!(&saves.read(reference).unwrap(), object);
            assert!(saves.equals(reference, object).unwrap());
            let mut other = object.clone();
            *other.last_mut().unwrap() ^= 1;
            assert!(!saves.equals(reference, &other).unwrap());
            assert!(!saves.equals(reference, &object[1..]).unwrap());
            for offset in [0, 1, PAGE_LEN - 1, PAGE_LEN, 2 * PAGE_LEN + 3] {
                for len in [0, 1, 4096, PAGE_LEN, 5 * PAGE_LEN + 9] {
                    let Some(expected) = object.get(offset..offset + len) else {
                        continue;
                    };
                    let mut out = vec![0; len];
                    saves.read_into(reference, offset as u32, &mut out).unwrap();
                    assert!(out == expected, "{len} bytes at {offset}");
                }
            }
            let mut beyond = [0; 2];
            assert!(
                saves
                    .read_into(reference, reference.len - 1, &mut beyond)
                    .is_err()
            );
        }
        assert!(damaged_pages(saves, &id).is_empty());
    }
}

fn damaged_pages(saves: &Saves, save: &SaveId) -> Vec<u64> {
    saves.verify(save, &mut |_| true).unwrap().unwrap()
}

#[test]
fn an_object_must_have_a_size_that_a_reference_can_hold() {
    let dir = TestDir::new("save-limits");
    let saves = open(&dir);
    let mut writer = saves.begin(1).unwrap();
    assert!(writer.append(b"").is_err());
    writer.plain = u32::MAX - 2;
    let error = writer.append(b"abc").unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::EFBIG));
    drop(writer);
    assert!(names(dir.path()).is_empty(), "an abandoned save is removed");
}

/// The order of the steps is what makes a save safe.
#[test]
fn a_save_is_on_the_disk_before_it_gets_its_name() {
    let dir = TestDir::new("save-order");
    let saves = open(&dir);
    let recorder = FaultInjectionGuard::record();
    save(&saves, 1, &[b"data"]);
    use DurabilityEvent::{DirectorySync, FileSync, Rename, Write};
    assert_eq!(recorder.events(), [Write, FileSync, Rename, DirectorySync]);
}

#[test]
fn every_change_to_a_save_file_is_noticed() {
    let dir = TestDir::new("save-damage");
    let saves = open(&dir);
    let object = pattern(3 * PAGE_LEN + 100, 1);
    let (id, references) = save(&saves, 1, &[&object]);
    let (other, _) = save(&saves, 2, &[&object]);
    let path = dir.path().join(id.file_name());
    let good = fs::read(&path).unwrap();
    assert_eq!(good.len(), dir_len(&dir, &other), "same size, other key");

    // Every read and the full check must refuse the file.
    let refused = |bytes: &[u8], what: &str| {
        fs::write(&path, bytes).unwrap();
        let fresh = open(&dir);
        let checked = fresh.verify(&id, &mut |_| true);
        assert!(
            !matches!(checked, Ok(Some(pages)) if pages.is_empty()),
            "{what}"
        );
        let read = fresh.read(&references[0]).is_err();
        assert!(read | fresh.read_record(&id).is_err(), "{what}");
    };
    for page in 0..4 {
        for at in [0, 1000, PAGE_LEN, SEALED_PAGE_LEN - 1] {
            let Some(at) = Some(page * SEALED_PAGE_LEN + at).filter(|&at| at < good.len()) else {
                continue;
            };
            let mut bad = good.clone();
            bad[at] ^= 1;
            refused(&bad, &format!("changed byte {at}"));
        }
    }
    let mut swapped = good.clone();
    let (first, rest) = swapped.split_at_mut(SEALED_PAGE_LEN);
    first.swap_with_slice(&mut rest[..SEALED_PAGE_LEN]);
    refused(&swapped, "swapped pages");
    for len in [
        good.len() - 1,
        3 * SEALED_PAGE_LEN,
        SEALED_PAGE_LEN,
        TAG_LEN + 5,
        TAG_LEN,
        0,
    ] {
        refused(&good[..len], &format!("cut to {len} bytes"));
    }
    let mut longer = good.clone();
    longer.extend_from_slice(&good[..SEALED_PAGE_LEN]);
    refused(&longer, "one page more");
    let mut longer = good.clone();
    longer.push(0);
    refused(&longer, "one byte more");
    let foreign = fs::read(dir.path().join(other.file_name())).unwrap();
    refused(&foreign, "contents of another save");

    fs::write(&path, &good).unwrap();
    let fresh = open(&dir);
    assert!(damaged_pages(&fresh, &id).is_empty());
    assert_eq!(fresh.read(&references[0]).unwrap(), object);

    for key in [
        StoreKey {
            data_key: [9; 32],
            ..test_key()
        },
        StoreKey {
            store_id: [9; 16],
            ..test_key()
        },
    ] {
        let wrong = Saves::new(Dir::open(dir.path()).unwrap(), &key);
        assert!(wrong.read_record(&id).is_err());
        assert!(wrong.read(&references[0]).is_err());
    }
}

fn dir_len(dir: &TestDir, save: &SaveId) -> usize {
    fs::metadata(dir.path().join(save.file_name()))
        .unwrap()
        .len() as usize
}

#[test]
fn damage_in_one_page_leaves_the_others_readable() {
    let dir = TestDir::new("save-one-page");
    let saves = open(&dir);
    let object = pattern(4 * PAGE_LEN, 1);
    let (id, references) = save(&saves, 1, &[&object]);
    let path = dir.path().join(id.file_name());
    let mut bytes = fs::read(&path).unwrap();
    bytes[SEALED_PAGE_LEN + 7] ^= 1;
    fs::write(&path, bytes).unwrap();

    let saves = open(&dir);
    let mut out = vec![0; PAGE_LEN];
    for (page, readable) in [(0, true), (1, false), (2, true), (3, true)] {
        let result = saves.read_into(&references[0], (page * PAGE_LEN) as u32, &mut out);
        assert_eq!(result.is_ok(), readable, "page {page}");
        // The second attempt must not find a bad page in the cache.
        let result = saves.read_into(&references[0], (page * PAGE_LEN + 1) as u32, &mut out[..9]);
        assert_eq!(result.is_ok(), readable, "page {page}");
    }
    assert_eq!(damaged_pages(&saves, &id), [1]);
}

#[test]
fn only_names_that_zdrive_made_are_accepted() {
    let dir = TestDir::new("save-names");
    let saves = open(&dir);
    let (id, _) = save(&saves, 1, &[b"x"]);
    for ignored in [".DS_Store", ".localized", "._x"] {
        fs::write(dir.path().join(ignored), b"").unwrap();
    }
    let unfinished = SaveId::new(2).file_name() + PARTIAL_SUFFIX;
    fs::write(dir.path().join(&unfinished), b"half").unwrap();
    let listing = saves.list().unwrap();
    assert_eq!(listing.saves, [id]);
    assert_eq!(listing.unfinished, std::slice::from_ref(&unfinished));
    saves.remove_unfinished(&listing).unwrap();
    assert!(!dir.path().join(&unfinished).exists());

    for refused in [
        id.file_name() + " (1)",
        id.file_name() + ".partial.partial",
        "x.partial".to_owned(),
        "notes.txt".to_owned(),
    ] {
        let path = dir.path().join(&refused);
        fs::write(&path, b"").unwrap();
        assert_eq!(error_kind(saves.list()), io::ErrorKind::InvalidData);
        fs::remove_file(path).unwrap();
    }
    saves.list().unwrap();
}

/// The time stamp of a directory can stay the same for two quick changes.
fn wait_for_the_next_time_stamp() {
    std::thread::sleep(std::time::Duration::from_millis(20));
}

#[test]
fn a_save_stops_if_another_program_added_or_removed_one() {
    let dir = TestDir::new("save-interference");
    let saves = open(&dir);
    let (first, _) = save(&saves, 1, &[b"1"]);
    let (second, _) = save(&saves, 2, &[b"2"]);
    let path = |save: &SaveId| dir.path().join(save.file_name());
    let away = dir.path().join("._away");
    wait_for_the_next_time_stamp();

    // A file that disappears and comes back changes nothing.
    fs::rename(path(&first), &away).unwrap();
    fs::rename(&away, path(&first)).unwrap();
    fs::write(dir.path().join(".DS_Store"), b"").unwrap();
    let (third, _) = save(&saves, 3, &[b"3"]);
    wait_for_the_next_time_stamp();

    let foreign = SaveId::new(4);
    let refused = |saves: &Saves| {
        let writer = saves.begin(4).unwrap();
        let failure = writer.finish(b"record").unwrap_err();
        assert!(failure.reopen, "{}", failure.error);
        assert_eq!(saves.list().unwrap().unfinished, [""; 0]);
    };
    fs::write(path(&foreign), b"").unwrap();
    refused(&saves);
    fs::remove_file(path(&foreign)).unwrap();

    saves.list().unwrap();
    wait_for_the_next_time_stamp();
    fs::rename(path(&second), &away).unwrap();
    refused(&saves);
    fs::rename(&away, path(&second)).unwrap();

    // One gone and another one there is not the same either.
    saves.list().unwrap();
    wait_for_the_next_time_stamp();
    fs::rename(path(&third), path(&foreign)).unwrap();
    refused(&saves);
    fs::rename(path(&foreign), path(&third)).unwrap();

    saves.list().unwrap();
    save(&saves, 4, &[b"4"]);
}

/// After a failed rename nobody knows what the disk holds.
#[test]
fn a_save_that_may_be_on_the_disk_needs_a_new_look() {
    for (checkpoint, reopen) in [(1, false), (2, false), (3, true), (4, true)] {
        let dir = TestDir::new("save-failure");
        let saves = open(&dir);
        let writer = saves.begin(1).unwrap();
        let _fault = FaultInjectionGuard::fail_at(checkpoint);
        let failure = writer.finish(b"record").unwrap_err();
        assert!(crate::fault::is_injected_crash(&failure.error));
        assert_eq!(failure.reopen, reopen, "step {checkpoint}");
        assert_eq!(names(dir.path()).len(), usize::from(reopen));
    }
}

#[test]
fn the_cache_forgets_what_was_not_used_for_the_longest_time() {
    let mut cache = LruCache::new(3);
    for key in 0..3 {
        cache.insert(key, key * 10);
    }
    assert_eq!(cache.get(&0), Some(0));
    cache.insert(3, 30);
    assert_eq!(cache.get(&1), None);
    assert_eq!(
        [cache.get(&0), cache.get(&2), cache.get(&3)],
        [Some(0), Some(20), Some(30)]
    );
}
