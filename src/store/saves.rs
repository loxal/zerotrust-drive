// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! Save files: their names, how one is written and published, and how parts of
//! one are read. See `docs/store-format-v4.md`.

use std::collections::HashMap;
use std::fmt;
use std::fs::File;
use std::hash::Hash;
use std::io::{self, Write as _};
use std::os::unix::fs::FileExt as _;
use std::sync::{Arc, Mutex};

use super::content::TreeNode;
use super::dir::{Dir, Modified, Sync, sync_file};
use super::wire::{self, wire_struct};
use super::{Objects, io_invalid};
use crate::crypto::{StoreKey, fill_random};
use crate::fault::{self, DurabilityEvent};
use crate::sealed::{self, KeySource, PAGE_LEN, PageKey, SEALED_PAGE_LEN, TAG_LEN};

pub(super) const PARTIAL_SUFFIX: &str = ".partial";
const NUMBER_DIGITS: usize = 20;
/// Written to the file at once, and read at once by large reads.
const BATCH_PAGES: usize = 16;
/// Pages of which a read needed only a part. The next read of a program that
/// reads in order starts in the same page.
const CACHED_PAGES: usize = 64;
const CACHED_TREE_NODES: usize = 128;

/// Identifies one save. The number says when it was made, the random id by
/// which attempt.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct SaveId {
    pub(crate) number: u64,
    pub(crate) id: [u8; 16],
}

wire_struct!(SaveId {
    number: u64,
    id: [u8; 16],
});

impl SaveId {
    pub(crate) fn new(number: u64) -> Self {
        let mut id = [0; 16];
        fill_random(&mut id);
        Self { number, id }
    }

    pub(crate) fn file_name(&self) -> String {
        format!("{:020}-{}", self.number, crate::remote::hex(&self.id))
    }

    /// Accepts exactly what [`Self::file_name`] returns.
    pub(crate) fn parse(name: &str) -> Option<Self> {
        let (number, id) = name.split_once('-')?;
        if number.len() != NUMBER_DIGITS || !number.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        let save = Self {
            number: number.parse().ok().filter(|&number| number > 0)?,
            id: crate::remote::unhex(id)?,
        };
        (save.file_name() == name).then_some(save)
    }
}

impl fmt::Display for SaveId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.file_name())
    }
}

impl fmt::Debug for SaveId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.file_name())
    }
}

/// Where the plaintext of an object is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct ObjectRef {
    pub(crate) save: SaveId,
    pub(crate) offset: u32,
    pub(crate) len: u32,
}

impl ObjectRef {
    pub(crate) fn end(&self) -> u64 {
        u64::from(self.offset) + u64::from(self.len)
    }
}

impl wire::Wire for ObjectRef {
    const MIN_LEN: usize = 32;
    fn encode(&self, out: &mut Vec<u8>) {
        self.save.encode(out);
        self.offset.encode(out);
        self.len.encode(out);
    }
    fn decode(input: &mut wire::Reader<'_>) -> io::Result<Self> {
        let reference = Self {
            save: wire::Wire::decode(input)?,
            offset: wire::Wire::decode(input)?,
            len: wire::Wire::decode(input)?,
        };
        if reference.save.number == 0 || reference.len == 0 {
            return Err(io_invalid("a reference names no save or no bytes"));
        }
        Ok(reference)
    }
}

fn purpose(save: &SaveId) -> [u8; 24] {
    let mut bytes = [0; 24];
    bytes[..8].copy_from_slice(&save.number.to_le_bytes());
    bytes[8..].copy_from_slice(&save.id);
    bytes
}

pub(crate) fn save_key(keys: &KeySource, save: &SaveId) -> PageKey {
    keys.page_key(&[b"zerotrust-drive v4 save", &purpose(save)])
}

/// Copies the bytes of one save file as they are, and decrypts every page on
/// the way. `false` means that a page is damaged. It and what comes after it
/// are not copied.
///
/// `read` fills its buffer from the given offset on.
pub(crate) fn copy_checked(
    keys: &KeySource,
    save: &SaveId,
    file_len: u64,
    read: &mut dyn FnMut(u64, &mut [u8]) -> io::Result<()>,
    write: &mut dyn FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<bool> {
    const BATCH: u64 = (BATCH_PAGES * SEALED_PAGE_LEN) as u64;
    if sealed::plain_len(file_len).is_none() {
        return Ok(false);
    }
    let key = save_key(keys, save);
    let mut buffer = vec![0; file_len.min(BATCH) as usize];
    let mut plain = vec![0; PAGE_LEN];
    let mut page = 0;
    for start in (0..file_len).step_by(BATCH as usize) {
        let batch = &mut buffer[..(file_len - start).min(BATCH) as usize];
        read(start, batch)?;
        for sealed in batch.chunks(SEALED_PAGE_LEN) {
            let last = (page + 1) * SEALED_PAGE_LEN as u64 >= file_len;
            let plain = &mut plain[..sealed.len() - TAG_LEN];
            if key.open_into(page, last, sealed, plain).is_err() {
                return Ok(false);
            }
            page += 1;
        }
        write(batch)?;
    }
    Ok(true)
}

/// What [`Saves::list`] found.
#[derive(Debug, Default)]
pub(crate) struct Listing {
    /// In ascending order.
    pub(crate) saves: Vec<SaveId>,
    /// Names of saves that were never finished.
    pub(crate) unfinished: Vec<String>,
    /// The state of the directory before its names were read.
    modified: Option<Modified>,
}

/// The save files that we expect in the directory. The ids are random, so their
/// number and sum tell two sets apart.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Known {
    count: usize,
    sum: u128,
}

impl Known {
    fn add(&mut self, save: &SaveId) {
        self.count += 1;
        self.sum = self.sum.wrapping_add(u128::from_le_bytes(save.id));
    }

    fn remove(&mut self, save: &SaveId) {
        self.count -= 1;
        self.sum = self.sum.wrapping_sub(u128::from_le_bytes(save.id));
    }
}

impl<'s> FromIterator<&'s SaveId> for Known {
    fn from_iter<I: IntoIterator<Item = &'s SaveId>>(saves: I) -> Self {
        let mut known = Self::default();
        saves.into_iter().for_each(|save| known.add(save));
        known
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct Seen {
    /// The state of the directory when we last looked at its names or changed
    /// it ourselves.
    modified: Option<Modified>,
    known: Known,
}

/// Decrypted pages by save and page number.
type PageCache = LruCache<(SaveId, u64), Arc<Vec<u8>>>;

/// The save files of one store.
#[derive(Debug)]
pub(crate) struct Saves {
    dir: Dir,
    /// Save files that are not part of the store yet.
    incoming: Option<Dir>,
    keys: KeySource,
    store_id: [u8; 16],
    seen: Mutex<Seen>,
    pages: Mutex<PageCache>,
    trees: Mutex<LruCache<ObjectRef, Arc<TreeNode>>>,
}

fn unreadable(save: &SaveId, error: &io::Error) -> io::Error {
    if error.kind() == io::ErrorKind::NotFound {
        io_invalid(format!(
            "the drive needs save {save}, but that file is missing"
        ))
    } else {
        io::Error::new(error.kind(), format!("cannot open save {save}: {error}"))
    }
}

impl Saves {
    pub(crate) fn new(dir: Dir, key: &StoreKey) -> Self {
        Self::with_keys(dir, None, KeySource::new(key), key.store_id)
    }

    fn with_keys(dir: Dir, incoming: Option<Dir>, keys: KeySource, store_id: [u8; 16]) -> Self {
        Self {
            dir,
            incoming,
            keys,
            store_id,
            seen: Mutex::default(),
            pages: Mutex::new(LruCache::new(CACHED_PAGES)),
            trees: Mutex::new(LruCache::new(CACHED_TREE_NODES)),
        }
    }

    /// The same store, and also the save files in `incoming`.
    pub(super) fn with_incoming(&self, incoming: Dir) -> io::Result<Self> {
        let dir = Dir::open(self.dir.path())?;
        Ok(Self::with_keys(
            dir,
            Some(incoming),
            self.keys.clone(),
            self.store_id,
        ))
    }

    pub(crate) fn dir(&self) -> &Dir {
        &self.dir
    }

    pub(crate) fn store_id(&self) -> &[u8; 16] {
        &self.store_id
    }

    pub(crate) fn keys(&self) -> &KeySource {
        &self.keys
    }

    /// Lists the directory. Any name that zdrive did not make is an error,
    /// because it may be a save that a sync program renamed or is still
    /// downloading.
    pub(crate) fn list(&self) -> io::Result<Listing> {
        let mut listing = Listing {
            modified: Some(self.dir.modified()?),
            ..Listing::default()
        };
        for dir in [Some(&self.dir), self.incoming.as_ref()]
            .into_iter()
            .flatten()
        {
            for name in dir.names()? {
                let name = name.to_string_lossy().into_owned();
                if is_ignored(&name) {
                    continue;
                }
                if let Some(save) = SaveId::parse(&name) {
                    listing.saves.push(save);
                } else if name
                    .strip_suffix(PARTIAL_SUFFIX)
                    .and_then(SaveId::parse)
                    .is_some()
                {
                    listing.unfinished.push(name);
                } else {
                    return Err(io_invalid(format!(
                        "{} is not a file that zdrive made. If another program syncs \
                         this directory, wait until it has finished. Otherwise move the file away",
                        dir.path().join(name).display()
                    )));
                }
            }
        }
        listing.saves.sort_unstable();
        listing.saves.dedup();
        Ok(listing)
    }

    /// Takes a checked `listing` as what this process knows about the
    /// directory. Only whoever is about to save calls this. Somebody who just
    /// reads the store of a mount must not: a save of another computer would
    /// then look like one of our own.
    pub(super) fn adopt(&self, listing: &Listing) {
        *self.seen.lock().unwrap() = Seen {
            modified: listing.modified,
            known: listing.saves.iter().collect(),
        };
    }

    /// Makes the next read go to the files again.
    #[cfg(test)]
    pub(crate) fn drop_caches(&self) {
        *self.pages.lock().unwrap() = LruCache::new(CACHED_PAGES);
        *self.trees.lock().unwrap() = LruCache::new(CACHED_TREE_NODES);
    }

    /// Whether somebody else may have changed the directory since we last
    /// looked at it or changed it.
    fn may_have_changed(&self) -> io::Result<bool> {
        self.dir.check_in_place()?;
        Ok(self.seen.lock().unwrap().modified != Some(self.dir.modified()?))
    }

    /// Fails if another program added or removed a save.
    pub(super) fn check_unchanged(&self) -> Result<(), SaveFailure> {
        if !self.may_have_changed()? {
            return Ok(());
        }
        let before = self.dir.modified()?;
        let names = self.dir.names()?;
        let found: Vec<SaveId> = names
            .iter()
            .filter_map(|name| SaveId::parse(name.to_str()?))
            .collect();
        let mut seen = self.seen.lock().unwrap();
        if seen.known != found.iter().collect() {
            return Err(SaveFailure {
                error: io_invalid(format!(
                    "another program added or removed files in {}. Mount the drive again, \
                     so that zdrive checks them",
                    self.dir.path().display()
                )),
                reopen: true,
            });
        }
        seen.modified = Some(before);
        Ok(())
    }

    /// Makes a change of our own to the directory. Changes by others that came
    /// before it still count as unseen.
    fn change<T>(&self, change: impl FnOnce(&Dir) -> io::Result<T>) -> io::Result<T> {
        let unseen = self.may_have_changed()?;
        let result = change(&self.dir)?;
        if !unseen {
            self.seen.lock().unwrap().modified = self.dir.modified().ok();
        }
        Ok(result)
    }

    pub(super) fn remove_unfinished(&self, listing: &Listing) -> io::Result<()> {
        for name in &listing.unfinished {
            self.change(|dir| dir.remove_file(name))?;
            fault::checkpoint(DurabilityEvent::Cleanup, "unfinished save")?;
        }
        Ok(())
    }

    /// Moves a save file that nothing needs any more to another directory.
    pub(super) fn set_aside(&self, save: &SaveId, to: &Dir) -> io::Result<()> {
        let name = save.file_name();
        self.change(|dir| dir.rename(&name, to, &name))?;
        self.seen.lock().unwrap().known.remove(save);
        fault::checkpoint(DurabilityEvent::Rename, "unused save")
    }

    /// Starts save number `number`.
    pub(crate) fn begin(&self, number: u64) -> io::Result<SaveWriter<'_>> {
        let save = SaveId::new(number);
        let partial = save.file_name() + PARTIAL_SUFFIX;
        let file = self.change(|dir| dir.create_file(&partial))?;
        Ok(SaveWriter {
            saves: self,
            save,
            key: save_key(&self.keys, &save),
            partial: Some(partial),
            file,
            buffer: Vec::new(),
            page_start: 0,
            page: 0,
            plain: 0,
            written: 0,
        })
    }

    fn open(&self, save: &SaveId) -> io::Result<OpenSave> {
        let name = save.file_name();
        let file = match self.dir.open_file(&name) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => match &self.incoming {
                Some(incoming) => incoming.open_file(&name),
                None => Err(error),
            },
            result => result,
        }
        .map_err(|error| unreadable(save, &error))?;
        let sealed = file.metadata()?.len();
        let plain = sealed::plain_len(sealed)
            .ok_or_else(|| io_invalid(format!("save {save} has an impossible size")))?;
        Ok(OpenSave {
            save: *save,
            file,
            key: save_key(&self.keys, save),
            sealed,
            plain,
        })
    }

    fn find(&self, save: &SaveId) -> io::Result<u64> {
        let name = save.file_name();
        match (self.dir.file_len(&name), &self.incoming) {
            (Err(error), Some(incoming)) if error.kind() == io::ErrorKind::NotFound => {
                incoming.file_len(&name)
            }
            (result, _) => result,
        }
    }

    pub(crate) fn contains(&self, save: &SaveId) -> io::Result<bool> {
        match self.find(save) {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// The size of a save file.
    pub(crate) fn file_len(&self, save: &SaveId) -> io::Result<u64> {
        self.find(save).map_err(|error| unreadable(save, &error))
    }

    /// Passes the bytes of a save file on after checking them.
    pub(crate) fn copy(
        &self,
        save: &SaveId,
        write: &mut dyn FnMut(&[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        let open = self.open(save)?;
        let mut read = |start, batch: &mut [u8]| open.read_at(start, batch);
        if copy_checked(&self.keys, save, open.sealed, &mut read, write)? {
            Ok(())
        } else {
            Err(io_invalid(format!("save {save} is damaged")))
        }
    }

    /// The number of plaintext bytes in a save file, from its size alone.
    pub(crate) fn plain_len(&self, save: &SaveId) -> io::Result<u64> {
        let sealed = self.file_len(save)?;
        sealed::plain_len(sealed)
            .ok_or_else(|| io_invalid(format!("save {save} has an impossible size")))
    }

    /// Fills `out` with the bytes of the object from `offset` on.
    pub(crate) fn read_into(
        &self,
        reference: &ObjectRef,
        offset: u32,
        out: &mut [u8],
    ) -> io::Result<()> {
        let start = u64::from(reference.offset) + u64::from(offset);
        if start + out.len() as u64 > reference.end() {
            return Err(io_invalid("a read goes beyond the end of its object"));
        }
        self.read_plain(&reference.save, None, start, out)
    }

    fn read_plain(
        &self,
        save: &SaveId,
        open: Option<OpenSave>,
        start: u64,
        out: &mut [u8],
    ) -> io::Result<()> {
        const PAGE: u64 = PAGE_LEN as u64;
        let mut open = open;
        let mut sealed = Vec::new();
        let mut done = 0;
        while done < out.len() {
            let at = start + done as u64;
            let (page, within) = (at / PAGE, (at % PAGE) as usize);
            let whole_pages = if within == 0 {
                ((out.len() - done) / PAGE_LEN).min(BATCH_PAGES)
            } else {
                0
            };
            if whole_pages > 0 {
                let open = self.opened(save, &mut open)?;
                let out = &mut out[done..done + whole_pages * PAGE_LEN];
                open.read_whole_pages(page, &mut sealed, out)?;
                done += out.len();
                continue;
            }
            let key = (*save, page);
            let cached = self.pages.lock().unwrap().get(&key);
            let bytes = match cached {
                Some(bytes) => bytes,
                None => {
                    let bytes = Arc::new(self.opened(save, &mut open)?.read_page(page)?);
                    self.pages.lock().unwrap().insert(key, Arc::clone(&bytes));
                    bytes
                }
            };
            let take = (PAGE_LEN - within).min(out.len() - done);
            let part = bytes
                .get(within..within + take)
                .ok_or_else(|| ends_early(save))?;
            out[done..done + take].copy_from_slice(part);
            done += take;
        }
        Ok(())
    }

    fn opened<'o>(
        &self,
        save: &SaveId,
        open: &'o mut Option<OpenSave>,
    ) -> io::Result<&'o OpenSave> {
        Ok(match open {
            Some(open) => open,
            None => open.insert(self.open(save)?),
        })
    }

    /// Whether the stored object has exactly these bytes. Stops at the first
    /// difference.
    pub(crate) fn equals(&self, reference: &ObjectRef, bytes: &[u8]) -> io::Result<bool> {
        if bytes.len() != reference.len as usize {
            return Ok(false);
        }
        let mut stored = vec![0; bytes.len().min(4 * PAGE_LEN)];
        for (number, part) in bytes.chunks(4 * PAGE_LEN).enumerate() {
            let stored = &mut stored[..part.len()];
            self.read_into(reference, (number * 4 * PAGE_LEN) as u32, stored)?;
            if stored != part {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Reads the record at the end of a save file.
    pub(crate) fn read_record(&self, save: &SaveId) -> io::Result<Vec<u8>> {
        let open = self.open(save)?;
        let plain = open.plain;
        let end = plain.checked_sub(4).ok_or_else(|| ends_early(save))?;
        let mut len = [0; 4];
        self.read_plain(save, Some(open), end, &mut len)?;
        let start = end
            .checked_sub(u64::from(u32::from_le_bytes(len)))
            .ok_or_else(|| ends_early(save))?;
        let mut record = vec![0; (end - start) as usize];
        self.read_plain(save, None, start, &mut record)?;
        Ok(record)
    }

    /// Decrypts every page of a save file and returns the numbers of the
    /// damaged ones. `pause` is called after each batch with its size. If it
    /// returns `false`, the check stops and the result is `None`.
    pub(crate) fn verify(
        &self,
        save: &SaveId,
        pause: &mut dyn FnMut(usize) -> bool,
    ) -> io::Result<Option<Vec<u64>>> {
        let open = self.open(save)?;
        let pages = open.sealed.div_ceil(SEALED_PAGE_LEN as u64);
        let mut damaged = Vec::new();
        let mut buffer = vec![0; (BATCH_PAGES * SEALED_PAGE_LEN).min(open.sealed as usize)];
        for first in (0..pages).step_by(BATCH_PAGES) {
            let start = first * SEALED_PAGE_LEN as u64;
            let len = (open.sealed - start).min(buffer.len() as u64) as usize;
            let batch = &mut buffer[..len];
            if open.read_at(start, batch).is_ok() {
                for (number, page) in (first..).zip(batch.chunks_mut(SEALED_PAGE_LEN)) {
                    if open.key.open(number, open.is_last(number), page).is_err() {
                        damaged.push(number);
                    }
                }
            } else {
                // The disk may have lost only some of these pages.
                let batch = first..pages.min(first + BATCH_PAGES as u64);
                damaged.extend(batch.filter(|&page| open.read_page(page).is_err()));
            }
            if !pause(len) {
                return Ok(None);
            }
        }
        Ok(Some(damaged))
    }
}

impl Objects for Saves {
    fn read(&self, reference: &ObjectRef) -> io::Result<Vec<u8>> {
        // A damaged file could be far shorter than the reference says.
        if reference.len as usize > PAGE_LEN && reference.end() > self.plain_len(&reference.save)? {
            return Err(ends_early(&reference.save));
        }
        let mut bytes = vec![0; reference.len as usize];
        self.read_into(reference, 0, &mut bytes)?;
        Ok(bytes)
    }

    fn read_tree(&self, reference: &ObjectRef, level: u8) -> io::Result<Arc<TreeNode>> {
        let known = self.trees.lock().unwrap().get(reference);
        if let Some(node) = known.filter(|node| node.level() == level) {
            return Ok(node);
        }
        let node = Arc::new(TreeNode::parse(level, &self.read(reference)?)?);
        self.trees
            .lock()
            .unwrap()
            .insert(*reference, Arc::clone(&node));
        Ok(node)
    }
}

/// Files that desktop programs put into any directory.
pub(super) fn is_ignored(name: &str) -> bool {
    matches!(name, ".DS_Store" | ".localized") || name.starts_with("._")
}

fn ends_early(save: &SaveId) -> io::Error {
    io_invalid(format!("save {save} is damaged: it is too short"))
}

fn damaged(save: &SaveId, page: u64, error: &io::Error) -> io::Error {
    io::Error::new(
        error.kind(),
        format!("save {save} is damaged at page {page}: {error}"),
    )
}

/// One save file that is open for reading.
struct OpenSave {
    save: SaveId,
    file: File,
    key: PageKey,
    sealed: u64,
    plain: u64,
}

impl OpenSave {
    fn is_last(&self, page: u64) -> bool {
        (page + 1) * SEALED_PAGE_LEN as u64 >= self.sealed
    }

    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> io::Result<()> {
        if offset + buffer.len() as u64 > self.sealed {
            return Err(ends_early(&self.save));
        }
        self.file.read_exact_at(buffer, offset)
    }

    fn read_page(&self, page: u64) -> io::Result<Vec<u8>> {
        let start = page * SEALED_PAGE_LEN as u64;
        let len = self
            .sealed
            .saturating_sub(start)
            .min(SEALED_PAGE_LEN as u64);
        if len <= TAG_LEN as u64 {
            return Err(ends_early(&self.save));
        }
        let mut bytes = vec![0; len as usize];
        self.read_at(start, &mut bytes)?;
        self.key
            .open(page, self.is_last(page), &mut bytes)
            .map_err(|error| damaged(&self.save, page, &error))?;
        bytes.truncate(len as usize - TAG_LEN);
        Ok(bytes)
    }

    /// `sealed` is only working space.
    fn read_whole_pages(&self, first: u64, sealed: &mut Vec<u8>, out: &mut [u8]) -> io::Result<()> {
        sealed.resize(out.len() / PAGE_LEN * SEALED_PAGE_LEN, 0);
        self.read_at(first * SEALED_PAGE_LEN as u64, sealed)?;
        let pages = sealed
            .as_chunks::<SEALED_PAGE_LEN>()
            .0
            .iter()
            .zip(out.as_chunks_mut::<PAGE_LEN>().0);
        for (page, (sealed, out)) in (first..).zip(pages) {
            self.key
                .open_into(page, self.is_last(page), sealed, out)
                .map_err(|error| damaged(&self.save, page, &error))?;
        }
        Ok(())
    }
}

/// Why a save did not succeed.
#[derive(Debug)]
pub(crate) struct SaveFailure {
    pub(crate) error: io::Error,
    /// Nothing may be written until the store was opened again: the disk may
    /// hold the save nevertheless, or another program changed the store.
    pub(crate) reopen: bool,
}

impl From<io::Error> for SaveFailure {
    fn from(error: io::Error) -> Self {
        Self {
            error,
            reopen: false,
        }
    }
}

/// A save that is being written. Dropping it gives the attempt up.
pub(crate) struct SaveWriter<'s> {
    saves: &'s Saves,
    save: SaveId,
    key: PageKey,
    /// `None` once the file has its final name, or may have it.
    partial: Option<String>,
    file: File,
    /// Encrypted pages that are not written yet, then the plaintext of the
    /// current page.
    buffer: Vec<u8>,
    page_start: usize,
    page: u64,
    plain: u32,
    written: u64,
}

impl<'s> SaveWriter<'s> {
    pub(crate) fn saves(&self) -> &'s Saves {
        self.saves
    }

    pub(crate) fn number(&self) -> u64 {
        self.save.number
    }

    pub(crate) fn append(&mut self, object: &[u8]) -> io::Result<ObjectRef> {
        let too_large = || io::Error::from_raw_os_error(libc::EFBIG);
        let len = u32::try_from(object.len()).map_err(|_| too_large())?;
        let end = self.plain.checked_add(len).ok_or_else(too_large)?;
        if len == 0 {
            return Err(io_invalid("an object cannot be empty"));
        }
        let reference = ObjectRef {
            save: self.save,
            offset: self.plain,
            len,
        };
        let mut rest = object;
        while !rest.is_empty() {
            if self.buffer.len() - self.page_start == PAGE_LEN {
                self.seal_page(false);
                if self.page_start >= BATCH_PAGES * SEALED_PAGE_LEN {
                    self.write_buffer()?;
                }
            }
            let room = PAGE_LEN - (self.buffer.len() - self.page_start);
            let (now, later) = rest.split_at(room.min(rest.len()));
            self.buffer.extend_from_slice(now);
            rest = later;
        }
        self.plain = end;
        Ok(reference)
    }

    fn seal_page(&mut self, last: bool) {
        let tag = self
            .key
            .seal(self.page, last, &mut self.buffer[self.page_start..]);
        self.buffer.extend_from_slice(&tag);
        self.page_start = self.buffer.len();
        self.page += 1;
    }

    fn write_buffer(&mut self) -> io::Result<()> {
        self.file.write_all(&self.buffer)?;
        self.written += self.buffer.len() as u64;
        self.buffer.clear();
        self.page_start = 0;
        fault::checkpoint(DurabilityEvent::Write, "save")
    }

    /// Adds the record and makes this the newest save of the store.
    pub(crate) fn finish(mut self, record: &[u8]) -> Result<SaveId, SaveFailure> {
        self.append(record)?;
        self.append(&(record.len() as u32).to_le_bytes())?;
        self.seal_page(true);
        self.write_buffer()?;
        sync_file(&self.file, Sync::Ordered)?;
        fault::checkpoint(DurabilityEvent::FileSync, "save")?;

        self.saves.check_unchanged()?;
        let Some(partial) = self.partial.take() else {
            unreachable!("a save is finished once");
        };
        self.saves
            .change(|dir| {
                dir.rename(&partial, dir, &self.save.file_name())?;
                fault::checkpoint(DurabilityEvent::Rename, "save")?;
                dir.sync()
            })
            .map_err(|error| SaveFailure {
                error,
                reopen: true,
            })?;
        self.saves.seen.lock().unwrap().known.add(&self.save);
        crate::telemetry::counter("store.saves", 1);
        crate::telemetry::counter("store.bytes_written", self.written);
        Ok(self.save)
    }
}

pub(crate) fn two_writers(other: &SaveId) -> io::Error {
    io_invalid(format!(
        "save {other} is not part of the newest state of this drive. Two computers have \
         changed it at the same time, so zdrive changes nothing"
    ))
}

impl Drop for SaveWriter<'_> {
    fn drop(&mut self) {
        let Some(partial) = self.partial.take() else {
            return;
        };
        // The next mount removes the file if this fails.
        let _ = self.saves.change(|dir| dir.remove_file(&partial));
    }
}

/// Keeps the entries that were used last.
pub(crate) struct LruCache<K, V> {
    entries: HashMap<K, (V, u64)>,
    capacity: usize,
    clock: u64,
}

impl<K, V> fmt::Debug for LruCache<K, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} of {} entries", self.entries.len(), self.capacity)
    }
}

impl<K: Copy + Eq + Hash, V: Clone> LruCache<K, V> {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            entries: HashMap::new(),
            capacity,
            clock: 0,
        }
    }

    pub(crate) fn get(&mut self, key: &K) -> Option<V> {
        self.clock += 1;
        let (value, last_used) = self.entries.get_mut(key)?;
        *last_used = self.clock;
        Some(value.clone())
    }

    pub(crate) fn insert(&mut self, key: K, value: V) {
        self.clock += 1;
        if self.entries.len() >= self.capacity
            && !self.entries.contains_key(&key)
            && let Some(&oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, (_, last_used))| *last_used)
                .map(|(key, _)| key)
        {
            self.entries.remove(&oldest);
        }
        self.entries.insert(key, (value, self.clock));
    }
}

#[cfg(test)]
mod tests;
