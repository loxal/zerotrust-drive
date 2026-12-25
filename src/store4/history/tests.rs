// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

use std::collections::BTreeMap;

use super::super::dir::Dir;
use super::super::saves::Saves;
use super::super::testing::test_key;
use super::*;
use crate::remote::TestDir;

fn id(number: u64) -> Id {
    let mut id = [0xa5; 16];
    id[..8].copy_from_slice(&number.to_le_bytes());
    id
}

fn save(number: u64) -> SaveId {
    SaveId {
        number,
        id: id(number),
    }
}

/// The histories of some saves of one long chain. All pages are in few files.
struct Chain {
    _dir: TestDir,
    saves: Saves,
    files: Vec<SaveId>,
    histories: BTreeMap<u64, History>,
}

impl Chain {
    fn new(label: &str, wanted: &[u64], numbers_per_file: u64) -> Self {
        let dir = TestDir::new(label);
        let saves = Saves::new(Dir::open(dir.path()).unwrap(), &test_key());
        saves.list().unwrap();
        let mut histories = BTreeMap::new();
        let mut files = Vec::new();
        let mut history = History::default();
        let last = *wanted.last().unwrap();
        let mut writer = saves.begin(1).unwrap();
        for number in 1..=last {
            history.check(number).unwrap();
            if wanted.contains(&number) {
                histories.insert(number, history.clone());
            }
            history = history.after(&save(number), &mut writer).unwrap();
            if number % numbers_per_file == 0 {
                files.push(writer.finish(b"record").unwrap());
                writer = saves.begin(files.len() as u64 + 1).unwrap();
            }
        }
        files.push(writer.finish(b"record").unwrap());
        Self {
            _dir: dir,
            saves,
            files,
            histories,
        }
    }
}

fn assert_knows_all_earlier(objects: &dyn Objects, number: u64, history: &History) {
    let mut reader = HistoryReader::new(objects, save(number), history);
    let step = if number > 40_000 { 251 } else { 1 };
    for earlier in (1..number).step_by(step).chain([number - 1, number / 2]) {
        let expected = (earlier > 0).then(|| id(earlier));
        assert_eq!(
            reader.id(earlier).unwrap(),
            expected,
            "{earlier} of {number}"
        );
    }
    assert!(reader.includes(&save(number)).unwrap());
    let foreign = |number| SaveId {
        number,
        id: [1; 16],
    };
    for other in [number, number + 1, number.saturating_sub(1).max(1)] {
        assert!(!reader.includes(&foreign(other)).unwrap());
    }
    assert!(!reader.includes(&save(number + 1)).unwrap());
    assert_eq!(reader.id(0).unwrap(), None);
    assert_eq!(reader.id(number).unwrap(), None);
}

/// Page boundaries of the first three levels.
#[test]
fn every_earlier_save_is_known() {
    const LEVEL_1: u64 = 256 * 64;
    const LEVEL_2: u64 = LEVEL_1 * 64;
    let numbers = [
        1,
        2,
        256,
        257,
        258,
        512,
        513,
        LEVEL_1,
        LEVEL_1 + 1,
        LEVEL_1 + 257,
        3 * LEVEL_1 + 700,
        LEVEL_2,
        LEVEL_2 + 1,
        LEVEL_2 + LEVEL_1 + 300,
    ];
    let chain = Chain::new("history", &numbers, u64::MAX);
    for (&number, history) in &chain.histories {
        assert_knows_all_earlier(&chain.saves, number, history);
    }
    let shape = |number| {
        let pages = &chain.histories[&number].pages;
        pages.iter().map(Vec::len).collect::<Vec<_>>()
    };
    assert_eq!(shape(256), [0; 0]);
    assert_eq!(shape(257), [1]);
    assert_eq!(shape(LEVEL_1 + 1), [0, 1]);
    assert_eq!(shape(LEVEL_2 + 1), [0, 0, 1]);

    // A history belongs to one number only.
    let history = &chain.histories[&(LEVEL_1 + 257)];
    for wrong in [0, 1, 257, LEVEL_1 + 1, LEVEL_1 + 256, LEVEL_1 + 258] {
        assert!(history.check(wrong).is_err(), "{wrong}");
    }
}

#[test]
fn pages_can_be_copied_out_of_old_files() {
    let number = 256 * 64 * 2 + 256 * 5 + 9;
    let mut chain = Chain::new("history-copy", &[number], 6000);
    let mut history = chain.histories.remove(&number).unwrap();
    let used = |history: &History| {
        let mut files = HashSet::new();
        history
            .visit(&chain.saves, number, &mut |page| {
                files.insert(page.save);
                Ok(())
            })
            .unwrap();
        files
    };
    assert_eq!(used(&history), chain.files.iter().copied().collect());

    let victims: HashSet<SaveId> = [chain.files[0], chain.files[3]].into();
    let mut writer = chain.saves.begin(100).unwrap();
    history.relocate(number, &victims, &mut writer).unwrap();
    let new = writer.finish(b"record").unwrap();
    let mut expected: HashSet<SaveId> = chain.files.iter().copied().collect();
    expected.retain(|file| !victims.contains(file));
    expected.insert(new);
    assert_eq!(used(&history), expected);
    assert_knows_all_earlier(&chain.saves, number, &history);
}

#[test]
fn a_page_in_the_wrong_place_is_refused() {
    let number = 256 * 64 + 256 * 3;
    let chain = Chain::new("history-order", &[number], u64::MAX);
    let good = &chain.histories[&number];
    assert_eq!((good.pages[0].len(), good.pages[1].len()), (2, 1));

    let mut swapped = good.clone();
    swapped.pages[0].swap(0, 1);
    let mut wrong_level = good.clone();
    wrong_level.pages[1][0] = good.pages[0][0];
    for (history, wanted) in [(swapped, 256 * 64 + 1), (wrong_level, 1)] {
        history.check(number).unwrap();
        let mut reader = HistoryReader::new(&chain.saves, save(number), &history);
        assert!(reader.id(wanted).is_err());
        let result = history.visit(&chain.saves, number, &mut |_| Ok(()));
        assert_eq!(result.is_err(), wanted == 1);
    }
}
