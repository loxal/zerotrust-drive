// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! Small stores for tests.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};

use super::content::{ChunkUpdate, FileContent, read_range, write_chunks};
use super::index::{FileIndex, InodeEntry, InodeKind};
use super::note::Note;
use super::saves::{SaveFailure, SaveId};
use super::{CHUNK_SIZE, SAVES_DIR, STORE_DIR, State, Store};
use crate::crypto::{KdfParams, KeyFile, StoreKey, save_key_file};
use crate::remote::TestDir;

pub(crate) const TEST_PASSPHRASE: &str = "store-test-passphrase";

pub(crate) fn test_key() -> StoreKey {
    StoreKey {
        data_key: [7; 32],
        store_id: [8; 16],
    }
}

/// The cheapest key derivation that the settings check accepts.
pub(crate) fn cheap_kdf() -> KdfParams {
    KdfParams {
        m_cost: 8,
        t_cost: 1,
        p_cost: 1,
        ..KdfParams::new_random()
    }
}

/// Writes a `_kdf.json` for `key`, which [`TEST_PASSPHRASE`] opens.
pub(crate) fn write_key_file(base: &Path, key: &StoreKey) {
    let file = KeyFile::lock(TEST_PASSPHRASE, key, cheap_kdf()).unwrap();
    save_key_file(base, &file).unwrap();
}

/// An index with an empty root directory. Its attributes never change.
pub(crate) fn empty_index() -> FileIndex {
    FileIndex::empty(501, 20, 1_000_000_000)
}

pub(crate) fn file_entry(name: &str, content: &FileContent, size: u64) -> InodeEntry {
    InodeEntry {
        name: name.into(),
        kind: InodeKind::File,
        content: content.clone(),
        size,
        perm: 0o600,
        uid: 501,
        gid: 20,
        atime_ns: 1_000_000_000,
        mtime_ns: 1_000_000_000,
        ctime_ns: 1_000_000_000,
        nlink: 1,
        parent: 1,
    }
}

/// Bytes that differ from page to page and do not end in a zero.
pub(crate) fn pattern(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed ^ 0x9e37_79b9_7f4a_7c15;
    let mut bytes: Vec<u8> = (0..len)
        .map(|_| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            (state >> 56) as u8
        })
        .collect();
    if let Some(last) = bytes.last_mut() {
        *last |= 1;
    }
    bytes
}

/// A mounted store without the file system in front of it.
pub(crate) struct TestStore {
    dir: TestDir,
    pub(crate) store: Store,
    pub(crate) note: Note,
    pub(crate) state: Option<State>,
    pub(crate) index: FileIndex,
}

impl TestStore {
    pub(crate) fn new(label: &str) -> Self {
        let dir = TestDir::new(label);
        let base = dir.path().join("store");
        std::fs::create_dir(&base).unwrap();
        Store::create_directories(&base).unwrap();
        let mut note = open_note(dir.path());
        note.start();
        let (store, state) = Store::open_checked(&base, &test_key(), &note, false).unwrap();
        assert!(state.is_none());
        Self {
            dir,
            store,
            note,
            state,
            index: empty_index(),
        }
    }

    pub(crate) fn base(&self) -> PathBuf {
        self.dir.path().join("store")
    }

    pub(crate) fn root(&self) -> PathBuf {
        self.base().join(STORE_DIR)
    }

    pub(crate) fn save_path(&self, save: &SaveId) -> PathBuf {
        self.root().join(SAVES_DIR).join(save.file_name())
    }

    pub(crate) fn save_files(&self) -> Vec<String> {
        names(&self.root().join(SAVES_DIR))
    }

    /// Opens the store again, as a mount without a remote would.
    pub(crate) fn mount(&mut self) -> io::Result<()> {
        self.mount_with(false)
    }

    pub(crate) fn mount_with(&mut self, accept_older_state: bool) -> io::Result<()> {
        self.note = open_note(self.dir.path());
        let (store, state) =
            Store::open_checked(&self.base(), &test_key(), &self.note, accept_older_state)?;
        store.discard_download()?;
        self.store = store;
        self.index = state
            .as_ref()
            .map_or_else(empty_index, |state| state.index.clone());
        self.state = state;
        Ok(())
    }

    pub(crate) fn head(&self) -> SaveId {
        self.state
            .as_ref()
            .expect("the store has a save")
            .saved
            .save
    }

    pub(crate) fn state(&self) -> &State {
        self.state.as_ref().expect("the store has a save")
    }

    /// Saves the index together with changed file contents.
    pub(crate) fn save_chunks(
        &mut self,
        inode: u64,
        chunks: &[(u64, &[u8])],
    ) -> Result<SaveId, SaveFailure> {
        let mut saved = self.state.as_ref().map(|state| state.saved.clone());
        let mut writer = self.store.begin(saved.as_ref())?;
        let mut contents = BTreeMap::new();
        if !chunks.is_empty() {
            let entry = self.index.get(inode).unwrap();
            let updates = chunks
                .iter()
                .map(|&(chunk, bytes)| ChunkUpdate { chunk, bytes });
            let content = write_chunks(
                &mut writer,
                &entry.content,
                entry.size,
                entry.size,
                None,
                updates,
            )?;
            contents.insert(inode, content);
        }
        self.store
            .commit(writer, &mut saved, &self.index, &contents)?;
        self.index.committed(contents);
        let saved = saved.unwrap();
        self.note.write(&saved.save);
        let usage = super::graph::Usage::of(self.store.saves(), &saved, &self.index).unwrap();
        let save = saved.save;
        self.state = Some(State {
            saved,
            index: self.index.clone(),
            usage,
        });
        Ok(save)
    }

    /// Saves the index alone.
    pub(crate) fn save(&mut self) -> SaveId {
        self.save_chunks(0, &[]).unwrap()
    }

    /// Creates a file with these bytes and saves it.
    pub(crate) fn add_file(&mut self, name: &str, bytes: &[u8]) -> u64 {
        let inode = self
            .index
            .create(file_entry(name, &FileContent::Zeros, bytes.len() as u64));
        self.replace(inode, bytes);
        inode
    }

    /// Replaces the bytes of a file and saves that.
    pub(crate) fn replace(&mut self, inode: u64, bytes: &[u8]) -> SaveId {
        self.index.get_mut(inode).unwrap().size = bytes.len() as u64;
        let chunks: Vec<_> = (0..).zip(bytes.chunks(CHUNK_SIZE)).collect();
        self.save_chunks(inode, &chunks).unwrap()
    }

    pub(crate) fn read(&self, inode: u64) -> io::Result<Vec<u8>> {
        read_file(&self.store, &self.index, inode)
    }

    /// The name and the bytes of every file in the root directory.
    pub(crate) fn files(&self) -> BTreeMap<String, Vec<u8>> {
        files(&self.store, &self.index)
    }
}

pub(crate) fn open_note(state: &Path) -> Note {
    Note::open(state, &test_key().store_id, &state.join("store"))
}

/// Loads the state the way a mount does that goes on to save.
pub(crate) fn load_to_save(store: &Store) -> State {
    let state = store.load().unwrap().unwrap();
    let saves = store.saves();
    saves.adopt(&saves.list().unwrap());
    state
}

pub(crate) fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort_unstable();
    names
}

pub(crate) fn read_file(store: &Store, index: &FileIndex, inode: u64) -> io::Result<Vec<u8>> {
    let entry = index.get(inode).unwrap();
    let mut bytes = Vec::new();
    while (bytes.len() as u64) < entry.size {
        let offset = bytes.len() as u64;
        bytes.extend(read_range(
            store.saves(),
            &entry.content,
            entry.size,
            offset,
            CHUNK_SIZE,
        )?);
    }
    Ok(bytes)
}

pub(crate) fn files(store: &Store, index: &FileIndex) -> BTreeMap<String, Vec<u8>> {
    index
        .iter()
        .filter(|(_, entry)| entry.kind == InodeKind::File)
        .map(|(inode, entry)| {
            (
                entry.name.to_string(),
                read_file(store, index, inode).unwrap(),
            )
        })
        .collect()
}

pub(crate) fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for name in names(from) {
        let (from, to) = (from.join(&name), to.join(&name));
        if from.is_dir() {
            copy_tree(&from, &to);
        } else {
            std::fs::copy(from, to).unwrap();
        }
    }
}
