// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! Remembers the newest save of a store outside the store. If the newest saves
//! go missing, what is left looks like a complete older drive. Only this note
//! shows the difference.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use aws_lc_rs::digest::{Context, SHA256, digest};

use super::dir::{Sync, sync_file};
use super::saves::{SaveId, Saves};
use super::{State, io_invalid};
use crate::remote::hex;

const MAGIC: [u8; 8] = *b"ZDNOTE04";
/// Magic, store id, save number, save id and 16 bytes of a checksum. One write
/// of this size cannot be torn.
const LEN: usize = 64;
const CHECKED: usize = 48;
/// What the note names between creating a store and its first save, which has
/// number 1.
const NOTHING_SAVED: SaveId = SaveId {
    number: 0,
    id: [0; 16],
};
/// How long the note may stay behind on the disk.
const SYNC_WITHIN: Duration = Duration::from_secs(5);

#[derive(Debug)]
pub(crate) struct Note {
    store_id: [u8; 16],
    /// `None` if this computer cannot remember anything.
    file: Option<File>,
    newest: Option<SaveId>,
    /// Since when something waits for [`Self::sync`].
    unsynced: Mutex<Option<Instant>>,
}

impl Note {
    /// The note for the store in `base`. Two copies of one store have
    /// different notes. Without a usable state directory the drive works, but
    /// says that it cannot notice missing newest saves.
    pub(crate) fn open(state: &Path, store_id: &[u8; 16], base: &Path) -> Self {
        let (file, newest) = match Self::open_file(state, store_id, base) {
            Ok((file, newest)) => (Some(file), newest),
            Err(error) => {
                eprintln!(
                    "zerotrust-drive: warning: cannot use {}: {error}. If the newest saves of \
                     this drive go missing, zdrive will not notice it",
                    state.display()
                );
                (None, None)
            }
        };
        Self {
            store_id: *store_id,
            file,
            newest,
            unsynced: Mutex::new(None),
        }
    }

    fn open_file(
        state: &Path,
        store_id: &[u8; 16],
        base: &Path,
    ) -> io::Result<(File, Option<SaveId>)> {
        let dir = directory(state, store_id, base)?;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)?;
        let path = dir.join("newest-save");
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)?;
        let mut bytes = Vec::new();
        file.by_ref().take(LEN as u64 + 1).read_to_end(&mut bytes)?;
        let newest = decode(store_id, &bytes);
        if newest.is_none() && !bytes.is_empty() {
            eprintln!(
                "zerotrust-drive: warning: {} is damaged. zdrive cannot tell whether the newest \
                 saves of this drive are missing",
                path.display()
            );
        }
        Ok((file, newest))
    }

    /// Remembers that this computer is about to create the store. Comes before
    /// the key file, so that [`Self::check_empty`] can tell an interrupted
    /// creation from a store whose saves are missing.
    pub(crate) fn start(&mut self) {
        self.newest = Some(NOTHING_SAVED);
        self.write(&NOTHING_SAVED);
        self.sync();
    }

    /// Fails unless this computer created the store and never saved anything.
    pub(crate) fn check_empty(&self) -> io::Result<()> {
        Err(io_invalid(match self.newest {
            Some(NOTHING_SAVED) => return Ok(()),
            Some(newest) => format!(
                "this drive has no saves any more, but this computer has seen save {newest}. \
                 Restore the files of the drive"
            ),
            None => "this drive has a key file but no saves. Wait until your sync program has \
                 finished, or restore the missing files. Only if nothing was ever saved in this \
                 drive, delete its _kdf.json and create it again"
                .to_string(),
        }))
    }

    /// Fails if the store lost saves that this computer has seen. `accept`
    /// permits that, except for a store that has no saves left at all.
    pub(super) fn check(
        &self,
        saves: &Saves,
        state: Option<&State>,
        accept: bool,
    ) -> io::Result<()> {
        let Some(state) = state else {
            return self.check_empty();
        };
        let Some(newest) = self.newest else {
            return Ok(());
        };
        let current = state.saved.save;
        let known = current == newest
            || newest == NOTHING_SAVED
            || current.number > newest.number && state.saved.history(saves).includes(&newest)?;
        if known || accept {
            return Ok(());
        }
        Err(io_invalid(format!(
            "this drive is at save {current}, but this computer has already seen save {newest}, \
             which is not part of it. Wait until your sync program has finished, or restore the \
             missing files. To go on without the changes in them, mount once with \
             --accept-older-state"
        )))
    }

    /// Remembers `save`. A crash of the computer may undo this until
    /// [`Self::sync`], and then the note protects an older save.
    pub(crate) fn write(&self, save: &SaveId) {
        let Some(file) = &self.file else {
            return;
        };
        if let Err(error) = file.write_all_at(&encode(&self.store_id, save), 0) {
            report(&error);
            return;
        }
        self.unsynced().get_or_insert_with(Instant::now);
    }

    /// When [`Self::sync`] should be called next, if at all.
    pub(crate) fn sync_due(&self) -> Option<Instant> {
        self.unsynced().map(|since| since + SYNC_WITHIN)
    }

    fn unsynced(&self) -> std::sync::MutexGuard<'_, Option<Instant>> {
        self.unsynced.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn sync(&self) {
        if let Some(file) = &self.file
            && self.unsynced().take().is_some()
            && let Err(error) = sync_file(file, Sync::Durable)
        {
            report(&error);
        }
    }
}

fn report(error: &io::Error) {
    crate::telemetry::counter("store.note_failed", 1);
    eprintln!("zerotrust-drive: warning: cannot remember the newest save of the drive: {error}");
}

/// Where this computer keeps what it knows about the store in `base`.
pub(super) fn directory(state: &Path, store_id: &[u8; 16], base: &Path) -> io::Result<PathBuf> {
    let base = fs::canonicalize(base)?;
    let place = digest(&SHA256, base.as_os_str().as_bytes());
    Ok(state
        .join("stores")
        .join(format!("{}-{}", hex(store_id), hex(&place.as_ref()[..8]))))
}

fn checksum(bytes: &[u8]) -> [u8; 16] {
    let mut context = Context::new(&SHA256);
    context.update(bytes);
    let digest = context.finish();
    std::array::from_fn(|at| digest.as_ref()[at])
}

fn encode(store_id: &[u8; 16], save: &SaveId) -> [u8; LEN] {
    let mut bytes = [0; LEN];
    bytes[..8].copy_from_slice(&MAGIC);
    bytes[8..24].copy_from_slice(store_id);
    bytes[24..32].copy_from_slice(&save.number.to_le_bytes());
    bytes[32..CHECKED].copy_from_slice(&save.id);
    let checksum = checksum(&bytes[..CHECKED]);
    bytes[CHECKED..].copy_from_slice(&checksum);
    bytes
}

fn decode(store_id: &[u8; 16], bytes: &[u8]) -> Option<SaveId> {
    let bytes: &[u8; LEN] = bytes.try_into().ok()?;
    let save = SaveId {
        number: u64::from_le_bytes(bytes[24..32].try_into().ok()?),
        id: bytes[32..CHECKED].try_into().ok()?,
    };
    (encode(store_id, &save) == *bytes).then_some(save)
}

#[cfg(test)]
mod tests;
