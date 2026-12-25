// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! Helpers for the tests of the store and of the remotes. They write through
//! the same functions as the mounted drive.

use super::*;
use crate::crypto::{KdfParams, KeyFile, save_key_file};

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

/// Creates what a store has before its first commit: key file and directories.
pub(crate) fn prepare_store(base: &Path, key: &StoreKey) {
    fs::create_dir_all(base).unwrap();
    if !base.join("_kdf.json").exists() {
        write_key_file(base, key);
    }
    ensure_layout(base).unwrap();
}

/// Runs `action` with the directories of the store pinned as they are now.
pub(crate) fn with_objects<T>(
    base: &Path,
    key: &StoreKey,
    action: impl FnOnce(Objects<'_>) -> std::io::Result<T>,
) -> std::io::Result<T> {
    let pin = NamespacePin::capture(base)?;
    action(Objects {
        base_path: base,
        key,
        pin: &pin,
    })
}

pub(crate) fn load(base: &Path, key: &StoreKey) -> std::io::Result<(FileIndex, CommitState)> {
    with_objects(base, key, super::load)
}

pub(crate) fn recover(base: &Path, key: &StoreKey) -> std::io::Result<bool> {
    with_objects(base, key, |objects| {
        super::recover(objects, &mut Validation::default())
    })
}

pub(crate) fn commit_index(
    base: &Path,
    key: &StoreKey,
    index: &FileIndex,
    previous: Option<&CommitState>,
) -> std::io::Result<CommitState> {
    prepare_store(base, key);
    with_objects(base, key, |objects| {
        commit(objects, index, &BTreeMap::new(), previous).map_err(|failure| failure.error)
    })
}

/// An index with an empty root directory. Its attributes never change.
pub(crate) fn empty_index() -> FileIndex {
    FileIndex::empty(501, 20, 1_000_000_000)
}

pub(crate) fn file_entry(name: &str, content: &FileContent, size: u64) -> InodeEntry {
    InodeEntry {
        name: name.to_owned(),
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

/// Files directly below the root directory, from inode 2 on.
pub(crate) fn index_with_files(files: &[(&str, &FileContent, u64)]) -> FileIndex {
    let mut index = empty_index();
    for (name, content, size) in files {
        index.create(file_entry(name, content, *size));
    }
    index
}

/// One empty file, which is inode 2.
pub(crate) fn index_with_file(name: &str) -> FileIndex {
    index_with_files(&[(name, &FileContent::Zeros, 0)])
}

pub(crate) fn read_file_range(
    base: &Path,
    key: &StoreKey,
    content: &FileContent,
    size: u64,
    offset: u64,
    len: usize,
) -> std::io::Result<Vec<u8>> {
    with_objects(base, key, |objects| {
        read_range(objects, content, size, offset, len, None)
    })
}

/// Writes `bytes` at `offset` the way a flush does: every touched chunk is read,
/// changed and written as a whole.
pub(crate) fn write_file_range(
    base: &Path,
    key: &StoreKey,
    content: &FileContent,
    size: u64,
    offset: u64,
    bytes: &[u8],
) -> std::io::Result<(FileContent, u64)> {
    const CHUNK: u64 = CHUNK_SIZE as u64;
    let end = offset + bytes.len() as u64;
    let new_size = size.max(end);
    if bytes.is_empty() {
        return Ok((content.clone(), new_size));
    }
    prepare_store(base, key);
    with_objects(base, key, |objects| {
        let mut chunks = Vec::new();
        for chunk in offset / CHUNK..=(end - 1) / CHUNK {
            let first = chunk * CHUNK;
            let mut stored = read_range(objects, content, size, first, CHUNK_SIZE, None)?;
            let digest = canonical_chunk_digest(&stored);
            let start = offset.max(first);
            let stop = end.min(first + CHUNK);
            let within = (start - first) as usize..(stop - first) as usize;
            if stored.len() < within.end {
                stored.resize(within.end, 0);
            }
            stored[within]
                .copy_from_slice(&bytes[(start - offset) as usize..(stop - offset) as usize]);
            chunks.push((chunk, stored, digest));
        }
        let content = write_chunks(
            objects,
            content,
            size,
            new_size,
            None,
            chunks
                .iter()
                .map(|(chunk, stored, digest)| DirtyChunkUpdate {
                    chunk_index: *chunk,
                    bytes: stored,
                    base_canonical_digest: Some(*digest),
                }),
            ObjectDurability::Immediate,
        )?;
        Ok((content, new_size))
    })
}

pub(crate) fn truncate_file(
    base: &Path,
    key: &StoreKey,
    content: &FileContent,
    old_size: u64,
    new_size: u64,
) -> std::io::Result<FileContent> {
    prepare_store(base, key);
    with_objects(base, key, |objects| {
        write_chunks(
            objects,
            content,
            old_size,
            new_size,
            None,
            [],
            ObjectDurability::Immediate,
        )
    })
}
