// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! Adds downloaded saves to a store, all of them or none.
//!
//! They are collected in `incoming.partial/`. Once they are complete, checked
//! and on the disk, the directory is renamed to `incoming-<newest save>/`.
//! From then on every start moves the files into `saves/` until that is done.

use std::fs::File;
use std::io;

use super::dir::Dir;
use super::saves::{SaveId, Saves, is_ignored};
use super::{State, Store, io_invalid, read_state};
use crate::fault::{self, DurabilityEvent};

const PARTIAL_DIR: &str = "incoming.partial";
const COMPLETE_PREFIX: &str = "incoming-";

/// A download that is not complete yet.
#[derive(Debug)]
pub(crate) struct Incoming<'s> {
    store: &'s Store,
    dir: Dir,
}

impl<'s> Incoming<'s> {
    /// Starts an empty download. The caller holds the lock of the store.
    pub(crate) fn start(store: &'s Store) -> io::Result<Self> {
        check_none_complete(&store.root)?;
        remove_partial(&store.root)?;
        let dir = store.root.create_subdir(PARTIAL_DIR)?;
        Ok(Self { store, dir })
    }

    /// Creates the file for a downloaded save. The caller writes and syncs it.
    pub(crate) fn create(&self, save: &SaveId) -> io::Result<File> {
        self.dir.create_file(&save.file_name())
    }

    /// The saves of the store together with the downloaded ones.
    pub(crate) fn saves(&self) -> io::Result<Saves> {
        self.store
            .saves()
            .with_incoming(self.store.root.subdir(PARTIAL_DIR)?)
    }

    /// Checks the store together with the download as a mount would do, and
    /// then adds the download. `head` must be the newest save afterwards.
    pub(crate) fn publish(self, head: &SaveId) -> io::Result<State> {
        let saves = self.saves()?;
        let listing = saves.list()?;
        let state = read_state(&saves, &listing)?
            .filter(|state| state.saved.save == *head)
            .ok_or_else(|| io_invalid(format!("the download does not end with save {head}")))?;
        self.dir.sync()?;
        let root = &self.store.root;
        root.rename(PARTIAL_DIR, root, &complete_name(head))?;
        fault::checkpoint(DurabilityEvent::Rename, "download")?;
        root.sync()?;
        finish(self.store)?;
        Ok(state)
    }
}

fn complete_name(head: &SaveId) -> String {
    format!("{COMPLETE_PREFIX}{}", head.file_name())
}

/// The complete download that still has to be moved into place.
fn complete(root: &Dir) -> io::Result<Option<SaveId>> {
    let mut found = None;
    for name in root.names()? {
        let head = name
            .to_str()
            .and_then(|name| name.strip_prefix(COMPLETE_PREFIX))
            .and_then(SaveId::parse);
        if let Some(head) = head
            && let Some(other) = found.replace(head)
        {
            return Err(io_invalid(format!(
                "{} has two downloads, up to save {head} and up to save {other}",
                root.path().display()
            )));
        }
    }
    Ok(found)
}

/// Commands that only read cannot use a store in the middle of a download.
pub(super) fn check_none_complete(root: &Dir) -> io::Result<()> {
    match complete(root)? {
        None => Ok(()),
        Some(head) => Err(io_invalid(format!(
            "a download up to save {head} was interrupted. Mounting the drive finishes it"
        ))),
    }
}

/// Moves a complete download into place, however often that was interrupted.
pub(super) fn finish(store: &Store) -> io::Result<()> {
    let root = &store.root;
    let Some(head) = complete(root)? else {
        return Ok(());
    };
    // Its new name may not be on the disk yet, and the files must not get
    // into `saves/` before it.
    root.sync()?;
    let name = complete_name(&head);
    let dir = root.subdir(&name)?;
    let saves = store.saves().dir();
    let mut moved = Vec::new();
    let mut ignored = Vec::new();
    for name in dir.names()? {
        let name = name.to_string_lossy().into_owned();
        match SaveId::parse(&name) {
            Some(save) => moved.push(save),
            None if is_ignored(&name) => ignored.push(name),
            None => {
                return Err(io_invalid(format!(
                    "{} is not a file that zdrive made. Move it away",
                    dir.path().join(name).display()
                )));
            }
        }
    }
    moved.sort_unstable();
    for save in &moved {
        let name = save.file_name();
        dir.rename(&name, saves, &name)?;
        fault::checkpoint(DurabilityEvent::Rename, "downloaded save")?;
    }
    if saves.file_len(&head.file_name()).is_err() {
        return Err(io_invalid(format!(
            "a download was interrupted, and its newest save {head} is missing"
        )));
    }
    saves.sync()?;
    for name in &ignored {
        dir.remove_file(name)?;
    }
    root.remove_subdir(&name)?;
    fault::checkpoint(DurabilityEvent::Cleanup, "download")?;
    root.sync()
}

/// Removes what an interrupted download left behind.
pub(super) fn remove_partial(root: &Dir) -> io::Result<()> {
    let Some(dir) = root.existing_subdir(PARTIAL_DIR)? else {
        return Ok(());
    };
    for name in dir.names()? {
        let name = name.to_string_lossy().into_owned();
        if SaveId::parse(&name).is_none() && !is_ignored(&name) {
            return Err(io_invalid(format!(
                "{} is not a file that zdrive made. Move it away",
                dir.path().join(name).display()
            )));
        }
        dir.remove_file(&name)?;
    }
    root.remove_subdir(PARTIAL_DIR)?;
    fault::checkpoint(DurabilityEvent::Cleanup, "incomplete download")
}

#[cfg(test)]
mod tests;
