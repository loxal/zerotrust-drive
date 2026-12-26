// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! Reads saves out of the packs of a remote, and downloads them into a store.

use std::collections::{HashSet, VecDeque};
use std::io::{self, Read as _};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use super::RemoteError;
use super::provider::RangeReader;
use super::sync::{
    DOWNLOAD_PARALLELISM, INCOMING_FREE_RESERVE, Remote, RemoteIndex, first_fatal,
    incoming_free_bytes, lock, parallel_map,
};
use crate::sealed::{self, PAGE_LEN, SEALED_PAGE_LEN, TAG_LEN};
use crate::store::install::Incoming;
use crate::store::saves::{ObjectRef, Saves, save_key};
use crate::store::{Objects, SaveId, SaveRecord, io_invalid};

/// Read at once when only a part of a save is needed.
const WINDOW_PAGES: u64 = 16;
const CACHED_WINDOWS: usize = 8;
/// Bytes that a download reads and throws away sooner than starting another
/// request.
pub(super) const SKIPPED: u64 = 1 << 20;

/// Decrypted pages of one save.
struct Window {
    save: SaveId,
    start: u64,
    plain: Vec<u8>,
    /// Whether the save ends here.
    last: bool,
}

/// The saves of a store and those in a remote. Local files are preferred.
pub(crate) struct RemoteSaves<'a> {
    remote: &'a Remote<'a>,
    index: &'a RemoteIndex,
    /// Includes what `incoming` holds.
    local: &'a Saves,
    /// Where to put saves that are needed completely. Without it, only the
    /// necessary parts of them are read.
    incoming: Option<&'a Incoming<'a>>,
    windows: Mutex<VecDeque<Arc<Window>>>,
    downloaded_saves: AtomicU64,
    downloaded_bytes: AtomicU64,
}

/// One entry of a pack.
#[derive(Clone, Copy)]
struct Entry {
    save: SaveId,
    offset: u64,
    len: u64,
}

/// Entries of one pack that a single request fetches.
struct Run {
    pack: usize,
    entries: Vec<Entry>,
}

impl<'a> RemoteSaves<'a> {
    pub(crate) fn new(remote: &'a Remote<'a>, index: &'a RemoteIndex, local: &'a Saves) -> Self {
        Self {
            remote,
            index,
            local,
            incoming: None,
            windows: Mutex::default(),
            downloaded_saves: AtomicU64::new(0),
            downloaded_bytes: AtomicU64::new(0),
        }
    }

    /// `local` must come from `incoming`.
    pub(crate) fn downloading(
        remote: &'a Remote<'a>,
        index: &'a RemoteIndex,
        local: &'a Saves,
        incoming: &'a Incoming<'a>,
    ) -> Self {
        Self {
            incoming: Some(incoming),
            ..Self::new(remote, index, local)
        }
    }

    /// The number and size of the saves downloaded so far.
    pub(crate) fn downloaded(&self) -> (u64, u64) {
        (
            self.downloaded_saves.load(Ordering::Relaxed),
            self.downloaded_bytes.load(Ordering::Relaxed),
        )
    }

    pub(crate) fn record(&self, save: &SaveId) -> io::Result<SaveRecord> {
        SaveRecord::parse(self.local.store_id(), save, &self.record_bytes(save)?)
    }

    pub(crate) fn record_bytes(&self, save: &SaveId) -> io::Result<Vec<u8>> {
        if self.local.contains(save)? {
            return self.local.read_record(save);
        }
        let window = self.window(save, None)?;
        let too_short = || io_invalid(format!("save {save} is damaged: it is too short"));
        let (rest, len) = window.plain.split_last_chunk::<4>().ok_or_else(too_short)?;
        let end = window.start + rest.len() as u64;
        let len = u32::from_le_bytes(*len);
        let start = end.checked_sub(u64::from(len)).ok_or_else(too_short)?;
        let mut record = vec![0; len as usize];
        self.read_plain(save, start, &mut record)?;
        Ok(record)
    }

    fn read_plain(&self, save: &SaveId, start: u64, out: &mut [u8]) -> io::Result<()> {
        let mut done = 0;
        while done < out.len() {
            let at = start + done as u64;
            let window = self.window(save, Some(at / PAGE_LEN as u64))?;
            let part = usize::try_from(at - window.start)
                .ok()
                .and_then(|from| window.plain.get(from..))
                .filter(|part| !part.is_empty())
                .ok_or_else(|| io_invalid(format!("save {save} is damaged: it is too short")))?;
            let take = part.len().min(out.len() - done);
            out[done..done + take].copy_from_slice(&part[..take]);
            done += take;
        }
        Ok(())
    }

    /// Fetches the pages around `page`, or the last ones, from the first pack
    /// with an intact copy of them.
    fn window(&self, save: &SaveId, page: Option<u64>) -> io::Result<Arc<Window>> {
        let mut windows = lock(&self.windows);
        let holds = |window: &Arc<Window>| {
            window.save == *save
                && page.map_or(window.last, |page| {
                    let start = page * PAGE_LEN as u64;
                    (window.start..window.start + window.plain.len() as u64).contains(&start)
                })
        };
        if let Some(position) = windows.iter().position(holds)
            && let Some(window) = windows.remove(position)
        {
            windows.push_back(Arc::clone(&window));
            return Ok(window);
        }
        for (pack, entry) in self.copies(save)? {
            let Some(window) = self.fetch_window(pack, &entry, page)? else {
                self.warn_damaged(pack, save);
                continue;
            };
            let window = Arc::new(window);
            if windows.len() == CACHED_WINDOWS {
                windows.pop_front();
            }
            windows.push_back(Arc::clone(&window));
            return Ok(window);
        }
        Err(no_intact_copy(save).into())
    }

    /// `None` if this copy is damaged.
    fn fetch_window(
        &self,
        pack: usize,
        entry: &Entry,
        page: Option<u64>,
    ) -> io::Result<Option<Window>> {
        const SEALED: u64 = SEALED_PAGE_LEN as u64;
        let pages = entry.len.div_ceil(SEALED);
        let page = page.unwrap_or(pages.saturating_sub(1));
        if sealed::plain_len(entry.len).is_none() || page >= pages {
            return Ok(None);
        }
        // Counted from the end, so that one request returns a whole record.
        let end = pages - (pages - 1 - page) / WINDOW_PAGES * WINDOW_PAGES;
        let first = end.saturating_sub(WINDOW_PAGES);
        let start = first * SEALED;
        let len = (end * SEALED).min(entry.len) - start;
        let file = &self.index.packs[pack].file;
        let bytes = self
            .remote
            .provider
            .download_range(&file.id, entry.offset + start, len)?;
        let key = save_key(self.local.keys(), &entry.save);
        let mut plain = vec![0; bytes.len() - (end - first) as usize * TAG_LEN];
        let sealed = bytes.chunks(SEALED_PAGE_LEN);
        for (page, (sealed, plain)) in (first..).zip(sealed.zip(plain.chunks_mut(PAGE_LEN))) {
            if key
                .open_into(page, page + 1 == pages, sealed, plain)
                .is_err()
            {
                return Ok(None);
            }
        }
        Ok(Some(Window {
            save: entry.save,
            start: first * PAGE_LEN as u64,
            plain,
            last: end == pages,
        }))
    }

    /// Every intact pack with a copy of `save`.
    fn copies(&self, save: &SaveId) -> Result<Vec<(usize, Entry)>, RemoteError> {
        let locations = self.index.locations.get(save).ok_or_else(|| {
            RemoteError::NotFound(format!(
                "the remote closure is incomplete: save {save} is in no intact pack"
            ))
        })?;
        let copies = locations.iter().map(|&(pack, slot)| {
            let entry = &self.index.packs[pack].entries[slot];
            let entry = Entry {
                save: *save,
                offset: entry.offset,
                len: entry.len,
            };
            (pack, entry)
        });
        Ok(copies.collect())
    }

    fn warn_damaged(&self, pack: usize, save: &SaveId) {
        self.remote.note(&format!(
            "warning: pack {} holds a damaged copy of save {save}",
            self.index.packs[pack].file.name
        ));
    }

    /// Downloads those of `saves` that are not local yet.
    pub(crate) fn fetch(
        &self,
        incoming: &Incoming<'_>,
        saves: &mut dyn Iterator<Item = SaveId>,
    ) -> Result<(), RemoteError> {
        let mut missing = Vec::new();
        let mut seen = HashSet::new();
        for save in saves {
            if seen.insert(save) && !self.local.contains(&save)? {
                missing.push(self.copies(&save)?);
            }
        }
        if missing.is_empty() {
            return Ok(());
        }
        self.check_free_space(&missing)?;
        for attempt in 0.. {
            let mut entries = Vec::with_capacity(missing.len());
            for copies in &missing {
                let (_, first) = copies[0];
                entries.push(
                    *copies
                        .get(attempt)
                        .ok_or_else(|| no_intact_copy(&first.save))?,
                );
            }
            let runs = join_runs(entries);
            let results = parallel_map(&runs, DOWNLOAD_PARALLELISM, &|run| {
                self.fetch_run(incoming, run)
            });
            first_fatal(&results)?;
            let mut damaged = HashSet::new();
            for (run, result) in runs.iter().zip(results) {
                for save in result.transpose()?.unwrap_or_default() {
                    self.warn_damaged(run.pack, &save);
                    damaged.insert(save);
                }
            }
            missing.retain(|copies| damaged.contains(&copies[0].1.save));
            if missing.is_empty() {
                break;
            }
        }
        Ok(())
    }

    /// Returns the saves whose copies in this pack are damaged.
    fn fetch_run(&self, incoming: &Incoming<'_>, run: &Run) -> Result<Vec<SaveId>, RemoteError> {
        let (Some(first), Some(last)) = (run.entries.first(), run.entries.last()) else {
            return Ok(Vec::new());
        };
        let pack = &self.index.packs[run.pack].file;
        let len = last.offset + last.len - first.offset;
        let mut stream = RangeReader::new(self.remote.provider, &pack.id, first.offset, len);
        let mut at = first.offset;
        let mut damaged = Vec::new();
        for entry in &run.entries {
            let skipped = entry.offset - at;
            io::copy(&mut (&mut stream).take(skipped), &mut io::sink())?;
            at = entry.offset;
            let intact = incoming.add(&entry.save, entry.len, &mut |_, buffer| {
                at += buffer.len() as u64;
                stream.read_exact(buffer)
            })?;
            if intact {
                self.downloaded_saves.fetch_add(1, Ordering::Relaxed);
                self.downloaded_bytes
                    .fetch_add(entry.len, Ordering::Relaxed);
            } else {
                damaged.push(entry.save);
            }
        }
        Ok(damaged)
    }

    fn check_free_space(&self, missing: &[Vec<(usize, Entry)>]) -> Result<(), RemoteError> {
        let needed: u64 = missing.iter().map(|copies| copies[0].1.len).sum();
        let directory = self.local.dir().path();
        let Ok(free) = incoming_free_bytes(directory) else {
            return Ok(());
        };
        let required = needed.saturating_add(INCOMING_FREE_RESERVE);
        if free < required {
            return Err(RemoteError::Local(format!(
                "not enough free space in {} to download {} save(s): need {required} bytes ({needed} bytes plus {INCOMING_FREE_RESERVE} bytes reserve), only {free} bytes available; free space and retry",
                directory.display(),
                missing.len(),
            )));
        }
        Ok(())
    }
}

impl Objects for RemoteSaves<'_> {
    fn read(&self, reference: &ObjectRef) -> io::Result<Vec<u8>> {
        if self.local.contains(&reference.save)? {
            return self.local.read(reference);
        }
        let longest = self
            .copies(&reference.save)?
            .iter()
            .filter_map(|(_, entry)| sealed::plain_len(entry.len))
            .max();
        if longest.is_none_or(|len| reference.end() > len) {
            return Err(io_invalid(format!(
                "save {} is damaged: it is too short",
                reference.save
            )));
        }
        let mut bytes = vec![0; reference.len as usize];
        self.read_plain(&reference.save, u64::from(reference.offset), &mut bytes)?;
        Ok(bytes)
    }

    fn will_need(&self, saves: &mut dyn Iterator<Item = SaveId>) -> io::Result<()> {
        match self.incoming {
            Some(incoming) => Ok(self.fetch(incoming, saves)?),
            None => Ok(()),
        }
    }
}

fn no_intact_copy(save: &SaveId) -> RemoteError {
    RemoteError::Integrity(format!("no intact remote copy of save {save} exists"))
}

/// Sorts entries by pack and joins neighbours into one request each.
fn join_runs(mut entries: Vec<(usize, Entry)>) -> Vec<Run> {
    entries.sort_unstable_by_key(|(pack, entry)| (*pack, entry.offset));
    let mut runs: Vec<Run> = Vec::new();
    for (pack, entry) in entries {
        if let Some(run) = runs.last_mut()
            && run.pack == pack
            && let Some(last) = run.entries.last()
            && entry.offset - (last.offset + last.len) <= SKIPPED
        {
            run.entries.push(entry);
        } else {
            let entries = vec![entry];
            runs.push(Run { pack, entries });
        }
    }
    runs
}
