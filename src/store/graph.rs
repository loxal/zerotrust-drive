// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! Which parts of which save files the current state of a drive needs.

use std::collections::HashMap;
use std::io;

use super::history::HistoryReader;
use super::index::FileIndex;
use super::saves::{ObjectRef, SaveId, Saves, two_writers};
use super::{Objects, Saved, content, io_invalid};

/// What the current state needs from one save file.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Use {
    /// The plaintext must be at least this long.
    pub(crate) end: u64,
    /// Bytes of all objects in use.
    pub(crate) live: u64,
}

/// Every save file that a state needs, including its own.
#[derive(Debug, Default)]
pub(crate) struct Usage(HashMap<SaveId, Use>);

impl Usage {
    /// Follows every reference of `saved` except to the data itself, which has
    /// none.
    pub(crate) fn of(objects: &dyn Objects, saved: &Saved, index: &FileIndex) -> io::Result<Self> {
        let mut usage = Self::default();
        usage.0.insert(saved.save, Use::default());
        let mut add = |reference: ObjectRef| {
            let part = usage.0.entry(reference.save).or_default();
            part.end = part.end.max(reference.end());
            part.live += u64::from(reference.len);
            Ok(())
        };
        saved.history.visit(objects, saved.save.number, &mut add)?;
        saved.pages.visit(&mut add)?;
        let mut contents = index
            .iter()
            .filter_map(|(_, entry)| Some(entry.content.object()?.1.save));
        objects.will_need(&mut contents)?;
        for (inode, entry) in index.iter() {
            content::visit(objects, &entry.content, entry.size, &mut add).map_err(|error| {
                // Other errors say nothing about the file.
                if error.kind() != io::ErrorKind::InvalidData {
                    return error;
                }
                io_invalid(format!("index file inode {inode}: {error}"))
            })?;
        }
        Ok(usage)
    }

    pub(crate) fn get(&self, save: &SaveId) -> Option<Use> {
        self.0.get(save).copied()
    }

    /// In ascending order.
    pub(crate) fn saves(&self) -> Vec<SaveId> {
        let mut saves: Vec<_> = self.0.keys().copied().collect();
        saves.sort_unstable();
        saves
    }

    /// Checks that every file is there and long enough, and that `history`
    /// knows it. Contents are not read.
    pub(crate) fn check(&self, saves: &Saves, history: &mut HistoryReader<'_>) -> io::Result<()> {
        for save in self.saves() {
            if !history.includes(&save)? {
                return Err(two_writers(&save));
            }
            if saves.plain_len(&save)? < self.0[&save].end {
                return Err(io_invalid(format!(
                    "save {save} is damaged: it is shorter than the drive needs"
                )));
            }
        }
        Ok(())
    }
}
