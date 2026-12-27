// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! Reads all save files that a drive needs, to find damaged data before
//! somebody misses it. A mount checks everything but the contents of files.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::index::FileIndex;
use super::saves::{ObjectRef, SaveId, Saves};
use super::{State, content, io_invalid, note};
use crate::crypto::load_key_file;
use crate::remote::{hex, read_private_file, write_private_file};
use crate::sealed::PAGE_LEN;

const FILE_NAME: &str = "data-check.json";
const RECORD_VERSION: u32 = 1;
const MAX_RECORD_LEN: u64 = 16 * 1024 * 1024;
/// A finished check starts again after this many seconds.
const REPEAT_AFTER: u64 = 30 * 24 * 60 * 60;
/// The position is written down after this many bytes.
const RECORD_EVERY: u64 = 1024 * 1024 * 1024;
/// Small files take longer than their size says.
const FILE_COST: usize = 64 * 1024;

/// A save file with damaged data. This is kept unencrypted outside the store,
/// so it never holds names of files.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct DamagedSave {
    pub(crate) save: String,
    /// The damaged pages. Empty if the file cannot be read at all.
    pub(crate) pages: Vec<u64>,
    pub(crate) problem: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Record {
    version: u32,
    /// Path of the store, for [`known`].
    folder: String,
    /// Where an unfinished check goes on.
    next: Option<u64>,
    /// When the last complete check ended, in seconds since 1970.
    finished: Option<u64>,
    damaged: Vec<DamagedSave>,
}

/// What this computer knows about the data of one store.
#[derive(Debug)]
pub(crate) struct DataCheck {
    path: PathBuf,
    record: Record,
}

impl DataCheck {
    /// An unreadable record only means that the check starts again.
    pub(crate) fn open(state: &Path, store_id: &[u8; 16], base: &Path) -> io::Result<Self> {
        let path = note::directory(state, store_id, base)?.join(FILE_NAME);
        let mut record = read_record(&path).unwrap_or_default();
        record.folder = base.canonicalize()?.to_string_lossy().into_owned();
        Ok(Self { path, record })
    }

    pub(crate) fn health(&self) -> Health {
        Health::of(&self.record)
    }

    pub(crate) fn damaged(&self) -> &[DamagedSave] {
        &self.record.damaged
    }

    /// Whether a check was interrupted or it is time for the next one.
    pub(crate) fn is_due(&self, now: u64) -> bool {
        self.record.next.is_some()
            || self
                .record
                .finished
                .is_none_or(|finished| now.abs_diff(finished) >= REPEAT_AFTER)
    }

    /// The next check reads everything again.
    pub(crate) fn start_over(&mut self) {
        self.record.next = None;
    }

    /// Checks the files in `used`, which are in ascending order. Goes on where
    /// the last check stopped. `pause` is called for every few megabytes and
    /// ends the check by returning `false`. Returns whether it was completed.
    pub(crate) fn run(
        &mut self,
        saves: &Saves,
        used: &[SaveId],
        now: impl FnOnce() -> u64,
        pause: &mut dyn FnMut(usize) -> bool,
    ) -> io::Result<bool> {
        let next = self.record.next.unwrap_or(0);
        let mut unrecorded = 0;
        for save in used.iter().filter(|save| save.number >= next) {
            let damage = match saves.verify(save, pause) {
                Ok(None) => {
                    self.record.next = Some(save.number);
                    self.write()?;
                    return Ok(false);
                }
                Ok(Some(pages)) if pages.is_empty() => None,
                Ok(Some(pages)) => Some((pages, "damaged".to_string())),
                Err(error) => Some((Vec::new(), error.to_string())),
            };
            let name = save.file_name();
            let known = self.record.damaged.len();
            self.record.damaged.retain(|damaged| damaged.save != name);
            let mut changed = self.record.damaged.len() != known;
            if let Some((pages, problem)) = damage {
                crate::telemetry::counter("store.damaged_saves", 1);
                self.record.damaged.push(DamagedSave {
                    save: name,
                    pages,
                    problem,
                });
                changed = true;
            }
            self.record.next = Some(save.number.saturating_add(1));
            unrecorded += saves.plain_len(save).unwrap_or(0).max(FILE_COST as u64);
            if changed || unrecorded >= RECORD_EVERY {
                self.write()?;
                unrecorded = 0;
            }
            if !pause(FILE_COST) {
                self.write()?;
                return Ok(false);
            }
        }
        let used: BTreeSet<_> = used.iter().map(SaveId::file_name).collect();
        self.record
            .damaged
            .retain(|damaged| used.contains(&damaged.save));
        self.record.next = None;
        self.record.finished = Some(now());
        self.write()?;
        Ok(true)
    }

    /// Drops recorded damage for save files that `usage` no longer needs,
    /// writing the updated record if anything changed.
    pub(crate) fn retain_used(&mut self, usage: &super::graph::Usage) -> io::Result<()> {
        let before = self.record.damaged.len();
        self.record.damaged.retain(|damaged| {
            SaveId::parse(&damaged.save).is_some_and(|save| usage.get(&save).is_some())
        });
        if self.record.damaged.len() != before {
            self.write()?;
        }
        Ok(())
    }

    /// Records or replaces the damage entry for `save` and persists the record.
    pub(crate) fn record_damage(
        &mut self,
        save: &SaveId,
        pages: Vec<u64>,
        problem: String,
    ) -> io::Result<()> {
        self.record_damage_inner(save, pages, problem, true)
    }

    /// Restores a previously counted fallback damage entry when a follow-up
    /// scan cleared it without finding damaged save files on disk.
    pub(crate) fn restore_damage(
        &mut self,
        save: &SaveId,
        pages: Vec<u64>,
        problem: String,
    ) -> io::Result<()> {
        self.record_damage_inner(save, pages, problem, false)
    }

    fn record_damage_inner(
        &mut self,
        save: &SaveId,
        pages: Vec<u64>,
        problem: String,
        count_telemetry: bool,
    ) -> io::Result<()> {
        let name = save.file_name();
        self.record.damaged.retain(|damaged| damaged.save != name);
        if count_telemetry {
            crate::telemetry::counter("store.damaged_saves", 1);
        }
        self.record.damaged.push(DamagedSave {
            save: name,
            pages,
            problem,
        });
        self.write()
    }

    fn write(&mut self) -> io::Result<()> {
        self.record.version = RECORD_VERSION;
        let bytes = serde_json::to_vec(&self.record).map_err(io::Error::other)?;
        write_private_file(&self.path, &bytes).map_err(|error| io::Error::other(error.to_string()))
    }
}

fn read_record(path: &Path) -> Option<Record> {
    let bytes = read_private_file(path, MAX_RECORD_LEN).ok()??;
    let record: Record = serde_json::from_slice(&bytes).ok()?;
    (record.version == RECORD_VERSION).then_some(record)
}

/// What the last check of one store found.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct Health {
    pub(crate) store: String,
    /// When the last complete check ended, in seconds since 1970.
    pub(crate) checked_at: Option<u64>,
    pub(crate) damaged_files: usize,
}

impl Health {
    fn of(record: &Record) -> Self {
        Self {
            store: record.folder.clone(),
            checked_at: record.finished,
            damaged_files: record.damaged.len(),
        }
    }

    pub(crate) fn summary(&self) -> String {
        let checked = self.checked_at.map_or_else(
            || "not checked completely yet".to_string(),
            |at| {
                format!(
                    "last checked completely on {}",
                    crate::refusal::utc_text(at)
                )
            },
        );
        match self.damaged_files {
            0 => format!("no known damage, {checked}"),
            files => format!("{files} damaged encrypted file(s), {checked}"),
        }
    }

    pub(crate) fn problem(&self) -> Option<String> {
        (self.damaged_files > 0).then(|| {
            format!(
                "{} has {} damaged encrypted file(s). To list your files that need them: zdrive verify --encrypted-dir {}",
                self.store,
                self.damaged_files,
                crate::service::shell_word(&self.store)
            )
        })
    }
}

/// Every store of this computer that was checked and is still there.
pub(crate) fn known(state: &Path) -> Vec<Health> {
    let Ok(entries) = std::fs::read_dir(state.join("stores")) else {
        return Vec::new();
    };
    let mut known: Vec<Health> = entries
        .flatten()
        .filter_map(|entry| {
            let record = read_record(&entry.path().join(FILE_NAME))?;
            let key_file = load_key_file(Path::new(&record.folder)).ok()??;
            let name = entry.file_name();
            let store_id = hex(&key_file.file.store_id);
            name.to_str()?
                .starts_with(&store_id)
                .then(|| Health::of(&record))
        })
        .collect();
    known.sort_by(|left, right| left.store.cmp(&right.store));
    known
}

/// What damaged data means for the user.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Affected {
    /// Paths of the files that cannot be read completely.
    pub(crate) files: Vec<String>,
    /// The drive will not mount again.
    pub(crate) index: bool,
}

/// Finds everything in `state` that needs the damaged pages.
pub(crate) fn affected(
    saves: &Saves,
    state: &State,
    damaged: &[DamagedSave],
) -> io::Result<Affected> {
    let mut pages = BTreeMap::new();
    for damaged in damaged {
        let save = SaveId::parse(&damaged.save)
            .ok_or_else(|| io_invalid("the record of damaged data is damaged itself"))?;
        let len = saves.plain_len(&save).unwrap_or(0);
        pages.insert(save, (damaged.pages.as_slice(), len));
    }
    let is_damaged = |reference: &ObjectRef| {
        let page = |byte: u64| byte / PAGE_LEN as u64;
        let object = page(reference.offset.into())..=page(reference.end() - 1);
        pages.get(&reference.save).is_some_and(|(pages, len)| {
            pages.is_empty()
                || reference.end() > *len
                || pages.iter().any(|page| object.contains(page))
        })
    };
    let mut affected = Affected::default();
    let State { saved, index, .. } = state;
    let mut found = false;
    let mut visit = |reference: ObjectRef| {
        found |= is_damaged(&reference);
        Ok(())
    };
    let readable = saved
        .history
        .visit(saves, saved.save.number, &mut visit)
        .and_then(|()| saved.pages.visit(&mut visit));
    // The record follows the last object of the newest save.
    let record = state
        .usage
        .get(&saved.save)
        .map_or(0, |used| used.end / PAGE_LEN as u64);
    let record = pages
        .get(&saved.save)
        .is_some_and(|(pages, _)| pages.is_empty() || pages.iter().any(|page| *page >= record));
    let missing_or_short = state.usage.saves().into_iter().any(|save| {
        let used = state.usage.get(&save).unwrap_or_default();
        !saves.plain_len(&save).is_ok_and(|len| len >= used.end)
            || pages
                .get(&save)
                .is_some_and(|(pages, len)| pages.is_empty() || used.end > *len)
    });
    affected.index = found || record || readable.is_err() || missing_or_short;
    for (inode, entry) in index.iter() {
        let mut found = false;
        let mut tree_damaged = false;
        let readable = content::visit_levels(
            saves,
            &entry.content,
            entry.size,
            &mut |reference, level| {
                if is_damaged(&reference) {
                    found = true;
                    if level > 0 {
                        tree_damaged = true;
                    }
                }
                Ok(())
            },
        );
        if tree_damaged || readable.is_err() {
            affected.index = true;
        }
        if found || tree_damaged || readable.is_err() {
            affected.files.push(path_of(index, inode));
        }
    }
    affected.files.sort_unstable();
    Ok(affected)
}

fn path_of(index: &FileIndex, inode: u64) -> String {
    let mut names = Vec::new();
    let mut at = inode;
    while let Some(entry) = index.get(at).filter(|entry| entry.parent != at) {
        names.push(&*entry.name);
        at = entry.parent;
    }
    names.reverse();
    names.join("/")
}

#[cfg(test)]
mod tests;
