// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! The encrypted store. Every save is one new file that holds everything the
//! save changed. `docs/store-format-v4.md` defines the format and explains why
//! a crash cannot damage it.

pub(crate) mod check;
mod compact;
pub(crate) mod content;
pub(crate) mod dir;
mod graph;
pub(crate) mod history;
pub(crate) mod index;
pub(crate) mod install;
mod note;
pub(crate) mod saves;
#[cfg(test)]
pub(crate) mod testing;
mod wire;

use std::collections::{BTreeMap, HashSet};
use std::io;
use std::path::Path;
use std::sync::Arc;

#[allow(unused_imports)]
pub(crate) use compact::{Plan, compact};
use content::{FileContent, TreeNode};
use dir::Dir;
use graph::Usage;
use history::{History, HistoryReader};
use index::{FileIndex, IndexRoot, PageMap};
pub(crate) use note::Note;
use saves::{Listing, ObjectRef, SaveFailure, SaveId, SaveWriter, Saves, two_writers};
use wire::wire_struct;

use crate::crypto::StoreKey;

pub(crate) const FORMAT_VERSION: u32 = 4;
pub(crate) const STORE_DIR: &str = "_zdrive-v4";
const SAVES_DIR: &str = "saves";
const QUARANTINE_DIR: &str = "quarantine";

pub(crate) const CHUNK_SIZE: usize = 4 * 1024 * 1024;
/// The largest read that zdrive answers. Kernels ask for far less.
const MAX_READ: usize = 16 * 1024 * 1024;

pub(crate) fn io_invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

/// Access to the objects inside save files, wherever those are.
pub(crate) trait Objects {
    fn read(&self, reference: &ObjectRef) -> io::Result<Vec<u8>>;

    fn read_tree(&self, reference: &ObjectRef, level: u8) -> io::Result<Arc<TreeNode>> {
        Ok(Arc::new(TreeNode::parse(level, &self.read(reference)?)?))
    }
}

/// The last object of every save file.
struct SaveRecord {
    version: u32,
    store_id: [u8; 16],
    number: u64,
    history: History,
    index: IndexRoot,
}

wire_struct!(SaveRecord {
    version: u32,
    store_id: [u8; 16],
    number: u64,
    history: History,
    index: IndexRoot,
});

/// What the next save must know about the current one.
#[derive(Clone, Debug)]
pub(crate) struct Saved {
    pub(crate) save: SaveId,
    history: History,
    pages: PageMap,
}

impl Saved {
    /// Reads the record and the complete index of `save`.
    pub(crate) fn load(
        objects: &dyn Objects,
        store_id: &[u8; 16],
        save: SaveId,
        record: &[u8],
    ) -> io::Result<(Self, FileIndex)> {
        let record: SaveRecord = wire::from_bytes(record)?;
        if record.version != FORMAT_VERSION
            || record.store_id != *store_id
            || record.number != save.number
        {
            return Err(io_invalid(format!(
                "the record of save {save} belongs to another store, save or version"
            )));
        }
        record.history.check(save.number)?;
        let (index, pages) = index::load(objects, &record.index)?;
        let saved = Self {
            save,
            history: record.history,
            pages,
        };
        Ok((saved, index))
    }

    /// Looks up the saves that this state was made from.
    pub(crate) fn history<'h>(&'h self, objects: &'h dyn Objects) -> HistoryReader<'h> {
        HistoryReader::new(objects, self.save, &self.history)
    }
}

/// The current state of a store after a complete check of everything but the
/// file contents.
#[derive(Debug)]
pub(crate) struct State {
    pub(crate) saved: Saved,
    pub(crate) index: FileIndex,
    pub(crate) usage: Usage,
}

#[derive(Debug)]
pub(crate) struct Store {
    root: Dir,
    saves: Saves,
}

impl Store {
    /// Creates the directories of a store if they do not exist.
    pub(crate) fn create_directories(base: &Path) -> io::Result<()> {
        let base = Dir::open(base)?;
        let root = match base.existing_subdir(STORE_DIR)? {
            Some(root) => root,
            None => base.create_subdir(STORE_DIR)?,
        };
        if root.existing_subdir(SAVES_DIR)?.is_none() {
            root.create_subdir(SAVES_DIR)?;
        }
        // Also when both existed: an interrupted attempt may not have synced.
        root.sync()?;
        base.sync()
    }

    pub(crate) fn open(base: &Path, key: &StoreKey) -> io::Result<Self> {
        let root = Dir::open(base)?.subdir(STORE_DIR)?;
        let saves = Saves::new(root.subdir(SAVES_DIR)?, key);
        Ok(Self { root, saves })
    }

    /// Opens the store for a mount or another command that writes to it. The
    /// caller holds the lock of the store. `None` means that nothing was saved
    /// yet.
    ///
    /// Until every check has passed, this only finishes a complete download.
    pub(crate) fn open_checked(
        base: &Path,
        key: &StoreKey,
        note: &Note,
        accept_older_state: bool,
    ) -> io::Result<(Self, Option<State>)> {
        let store = Self::open(base, key)?;
        install::finish(&store)?;
        // The last save may have its name but not be on the disk yet.
        store.saves.dir().sync()?;
        let (listing, state) = store.read_state()?;
        if state.is_none() {
            store.check_never_used()?;
        }
        note.check(&store.saves, state.as_ref(), accept_older_state)?;
        store.saves.remove_unfinished(&listing)?;
        install::remove_partial(&store.root)?;
        if let Some(state) = &state {
            note.write(&state.saved.save);
            note.sync();
        }
        Ok((store, state))
    }

    pub(crate) fn saves(&self) -> &Saves {
        &self.saves
    }

    /// Reads and checks the current state without changing anything.
    pub(crate) fn load(&self) -> io::Result<Option<State>> {
        install::check_none_complete(&self.root)?;
        Ok(self.read_state()?.1)
    }

    fn read_state(&self) -> io::Result<(Listing, Option<State>)> {
        let listing = self.saves.list()?;
        let state = read_state(&self.saves, &listing)?;
        Ok((listing, state))
    }

    /// Without any save, files that a cleanup set aside mean that the saves got
    /// lost.
    fn check_never_used(&self) -> io::Result<()> {
        let names = match self.root.existing_subdir(QUARANTINE_DIR)? {
            Some(quarantine) => quarantine.names()?,
            None => return Ok(()),
        };
        if names
            .iter()
            .all(|name| saves::is_ignored(&name.to_string_lossy()))
        {
            return Ok(());
        }
        Err(io_invalid(format!(
            "{} has no saves, but earlier ones were set aside. The saves are missing",
            self.root.path().display()
        )))
    }

    /// Starts the save after `saved`.
    pub(crate) fn begin(&self, saved: Option<&Saved>) -> io::Result<SaveWriter<'_>> {
        let number = saved
            .map_or(0, |saved| saved.save.number)
            .checked_add(1)
            .ok_or_else(|| io_invalid("the store has no save numbers left"))?;
        self.saves.begin(number)
    }

    /// Finishes a save that [`Self::begin`] started from the same `saved`.
    /// `contents` replaces the contents of those files, and `writer` holds what
    /// they need. `saved` changes only if this succeeds.
    pub(crate) fn commit(
        &self,
        writer: SaveWriter<'_>,
        saved: &mut Option<Saved>,
        index: &FileIndex,
        contents: &BTreeMap<u64, FileContent>,
    ) -> Result<(), SaveFailure> {
        self.commit_without(writer, saved, index, contents, &HashSet::new())
    }

    /// Like [`Self::commit`], and copies index and history out of `victims`.
    fn commit_without(
        &self,
        mut writer: SaveWriter<'_>,
        saved: &mut Option<Saved>,
        index: &FileIndex,
        contents: &BTreeMap<u64, FileContent>,
        victims: &HashSet<SaveId>,
    ) -> Result<(), SaveFailure> {
        let first = PageMap::default();
        let (history, pages) = match &*saved {
            Some(saved) => {
                let mut history = saved.history.clone();
                if !victims.is_empty() {
                    history.relocate(saved.save.number, victims, &mut writer)?;
                }
                (history.after(&saved.save, &mut writer)?, &saved.pages)
            }
            None => (History::default(), &first),
        };
        let (root, changes) = pages.write(&mut writer, index, contents, victims)?;
        let record = wire::to_bytes(&SaveRecord {
            version: FORMAT_VERSION,
            store_id: *self.saves.store_id(),
            number: writer.number(),
            history: history.clone(),
            index: root,
        });
        let save = writer.finish(&record)?;
        let mut pages = saved.take().map_or(first, |saved| saved.pages);
        pages.apply(changes);
        let saved = saved.insert(Saved {
            save,
            history,
            pages,
        });
        if cfg!(test) {
            self.assert_saved(saved, index, contents);
        }
        Ok(())
    }

    /// Tests compare every save with what a mount would read.
    fn assert_saved(
        &self,
        saved: &Saved,
        index: &FileIndex,
        contents: &BTreeMap<u64, FileContent>,
    ) {
        let record = self.saves.read_record(&saved.save).unwrap();
        let (stored, stored_index) =
            Saved::load(&self.saves, self.saves.store_id(), saved.save, &record).unwrap();
        let mut expected = index.clone();
        expected.committed(contents.clone());
        assert!(stored_index == expected, "save {} differs", saved.save);
        assert_eq!(stored.pages, saved.pages);
        assert_eq!(stored.history, saved.history);
    }
}

/// Reads and checks the newest save in `listing`, and that all others are its
/// predecessors.
fn read_state(saves: &Saves, listing: &Listing) -> io::Result<Option<State>> {
    let Some(&newest) = listing.saves.last() else {
        return Ok(None);
    };
    for pair in listing.saves.windows(2) {
        if pair[0].number == pair[1].number {
            return Err(two_writers(&pair[0]));
        }
    }
    let record = saves.read_record(&newest)?;
    let (saved, index) = Saved::load(saves, saves.store_id(), newest, &record)?;
    let mut history = saved.history(saves);
    for save in &listing.saves {
        if !history.includes(save)? {
            return Err(two_writers(save));
        }
    }
    let usage = Usage::of(saves, &saved, &index)?;
    usage.check(saves, &mut history)?;
    drop(history);
    Ok(Some(State {
        saved,
        index,
        usage,
    }))
}

#[cfg(test)]
mod tests;
