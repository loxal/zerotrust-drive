// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! Sets save files aside that the drive does not need any more. What is still
//! needed from mostly unused files is copied into new saves first.

use std::collections::HashSet;
use std::io;

use super::graph::Usage;
use super::saves::{SaveFailure, SaveId};
use super::{Note, QUARANTINE_DIR, State, Store};

/// The most data that one save copies.
const COPY_PER_SAVE: u64 = 64 * 1024 * 1024;

/// What a compaction would do.
#[derive(Debug, Default)]
pub(crate) struct Plan {
    /// Files that are at least half unused. Their used parts get copied.
    copied_from: HashSet<SaveId>,
    /// Number of files that will be set aside, and their size.
    pub(crate) files: usize,
    pub(crate) bytes: u64,
    /// Bytes to copy.
    pub(crate) copied: u64,
    copy_per_save: u64,
}

impl Plan {
    #[cfg(test)]
    pub(crate) fn new(store: &Store, state: &State) -> io::Result<Self> {
        Self::with_damaged(store, state, &HashSet::new())
    }

    pub(crate) fn with_damaged(
        store: &Store,
        state: &State,
        damaged: &HashSet<SaveId>,
    ) -> io::Result<Self> {
        let mut plan = Self {
            copy_per_save: COPY_PER_SAVE,
            ..Self::default()
        };
        for save in store.saves().list()?.saves {
            let is_damaged = damaged.contains(&save);
            if save == state.saved.save && !is_damaged {
                continue;
            }
            let len = store.saves().plain_len(&save)?;
            if let Some(needed) = state.usage.get(&save) {
                if !is_damaged && needed.live.saturating_mul(2) >= len {
                    continue;
                }
                plan.copied += needed.live;
                plan.copied_from.insert(save);
            }
            plan.files += 1;
            plan.bytes += len;
        }
        Ok(plan)
    }
}

/// Carries out `plan`, which was made from the same `state`.
pub(crate) fn compact(
    store: &Store,
    state: State,
    plan: &Plan,
    note: &Note,
) -> Result<State, SaveFailure> {
    let State {
        saved,
        mut index,
        usage: _,
    } = state;
    let mut saved = Some(saved);
    let unmoved = HashSet::new();
    let mut last = plan.copied_from.is_empty();
    while !last {
        let mut writer = store.begin(saved.as_ref())?;
        let mut budget = plan.copy_per_save;
        let contents = index.relocate_contents(&plan.copied_from, &mut budget, &mut writer)?;
        // Index and history change with every save, so they move only once.
        last = budget > 0;
        let victims = if last { &plan.copied_from } else { &unmoved };
        store.commit_without(writer, &mut saved, &index, &contents, victims)?;
        index.committed(contents);
        note.write(&saved.as_ref().expect("a save was made").save);
    }
    let saved = saved.expect("the plan was made from a save");
    let usage = Usage::of(store.saves(), &saved, &index)?;
    set_aside_unused(store, &usage)?;
    note.sync();
    Ok(State {
        saved,
        index,
        usage,
    })
}

fn set_aside_unused(store: &Store, usage: &Usage) -> io::Result<()> {
    // A save that another computer added since would look unused.
    store
        .saves()
        .check_unchanged()
        .map_err(|failure| failure.error)?;
    let unused: Vec<SaveId> = store
        .saves()
        .list()?
        .saves
        .into_iter()
        .filter(|save| usage.get(save).is_none())
        .collect();
    if unused.is_empty() {
        return Ok(());
    }
    let quarantine = match store.root.existing_subdir(QUARANTINE_DIR)? {
        Some(quarantine) => quarantine,
        None => store.root.create_subdir(QUARANTINE_DIR)?,
    };
    store.root.sync()?;
    for save in &unused {
        store.saves().set_aside(save, &quarantine)?;
    }
    quarantine.sync()?;
    store.saves().dir().sync()
}

#[cfg(test)]
mod tests;
