#!/usr/bin/env -S cargo +nightly-2026-10-08 -Zscript
---cargo
[package]
name = "upgrade-store"
version = "1.1.0"
edition = "2024"
publish = false

[dependencies]
aes-gcm = { version = "=0.11.1", default-features = false, features = ["aes", "zeroize"] }
argon2 = { version = "=0.6.0", default-features = false, features = ["alloc"] }
blake2 = "=0.11.0"
chacha20poly1305 = "=0.11.0"
getrandom = "=0.4.4"
hkdf = "=0.13.0"
libc = "=0.2.192"
serde = { version = "=1.0.230", features = ["derive"] }
serde_json = "=1.0.157"
sha2 = "=0.11.3"

[profile.dev]
opt-level = 3
debug = false

[profile.test]
opt-level = 3
---
// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! Upgrades an encrypted zerotrust-drive store of format 0, 1, 2 or 3 to
//! format 4, which zerotrust-drive 0.30.0 and later use.
//!
//!   cargo +nightly-2026-10-08 -Zscript upgrade-store.rs -- [--dry-run] STORE
//!   cargo +nightly-2026-10-08 -Zscript test --manifest-path upgrade-store.rs
//!
//! The old store is only read. The new one is built beside it, read back and
//! compared with the old one, and then takes its place in one atomic step.
//! The old store stays next to it as `STORE.v3-backup` (or `.v0-`, `.v1-`,
//! `.v2-`) until you delete it. The script can be stopped at any time and run again.
//!
//! The passphrase comes from `ZEROTRUST_PASSPHRASE` or a prompt. Only the
//! current files are upgraded; older states stay in the backup. All data is
//! encrypted again with a new key, so the disk needs room for a second copy.
//!
//! `docs/store-format-v4.md` describes the format written here.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::{CString, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, FileExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

type Result<T, E = String> = std::result::Result<T, E>;
type Key = [u8; 32];

const CHUNK: usize = 4 * 1024 * 1024;
const ROOT_INODE: u64 = 1;

fn main() -> ExitCode {
    let options = match Options::parse(std::env::args_os().skip(1)) {
        Ok(Some(options)) => options,
        Ok(None) => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Err(error) => {
            eprintln!("upgrade-store: {error}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    match upgrade(&options, read_passphrase) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("upgrade-store: {error}");
            ExitCode::FAILURE
        }
    }
}

const USAGE: &str = "\
Upgrades an encrypted zerotrust-drive store of format 0, 1, 2 or 3 to format 4.

Usage: upgrade-store.rs [OPTIONS] STORE

  --dry-run               Read and check the whole store, but write nothing.
  --accept-older-state    Upgrade a store whose history names a newer state than
                          the one it now holds.
  --accept-other-lengths  Upgrade files that are longer or shorter than the file
                          index says (format 1). All their stored bytes are kept.

Unmount the store first. If it lies in a folder that a sync program watches,
pause that program first. The passphrase is read from ZEROTRUST_PASSPHRASE or
asked for.";

#[derive(Debug)]
struct Options {
    store: PathBuf,
    dry_run: bool,
    accept: Accept,
    /// Only tests change this.
    save_bytes: u64,
}

/// What the user has looked at and wants upgraded as it is.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct Accept {
    older_state: bool,
    other_lengths: bool,
}

impl Options {
    fn parse(arguments: impl Iterator<Item = OsString>) -> Result<Option<Self>> {
        let mut store = None;
        let mut dry_run = false;
        let mut accept = Accept::default();
        let mut only_paths = false;
        // `cargo -Zscript FILE -- ARGUMENTS` hands over the `--` as well.
        let mut arguments = arguments.peekable();
        arguments.next_if(|argument| argument == "--");
        for argument in arguments {
            match argument.to_str() {
                Some("--help" | "-h") if !only_paths => return Ok(None),
                Some("--dry-run") if !only_paths => dry_run = true,
                Some("--accept-older-state") if !only_paths => accept.older_state = true,
                Some("--accept-other-lengths") if !only_paths => accept.other_lengths = true,
                Some("--") if !only_paths => only_paths = true,
                Some(option) if option.starts_with('-') && !only_paths => {
                    return Err(format!("unknown option {option}"));
                }
                _ if store.is_some() => return Err("give exactly one store".into()),
                _ => store = Some(PathBuf::from(argument)),
            }
        }
        Ok(Some(Self {
            store: store.ok_or("give the path of the store")?,
            dry_run,
            accept,
            save_bytes: SAVE_BYTES,
        }))
    }
}

// ---------------------------------------------------------------------------
// The upgrade
// ---------------------------------------------------------------------------

fn upgrade(options: &Options, passphrase: impl FnOnce() -> Result<String>) -> Result<()> {
    let store = fs::canonicalize(&options.store)
        .map_err(|error| format!("cannot open {}: {error}", options.store.display()))?;
    let metadata = fs::metadata(&store).map_err(|error| at(&store, error))?;
    if !metadata.is_dir() {
        return Err(format!("{} is not a directory", store.display()));
    }
    let parent = store
        .parent()
        .ok_or("the root directory cannot be a store")?;
    // SAFETY: `geteuid` has no preconditions.
    if metadata.uid() != unsafe { libc::geteuid() } {
        return Err(format!(
            "{} belongs to another user; run this script as its owner",
            store.display()
        ));
    }
    if fs::metadata(parent)
        .map_err(|error| at(parent, error))?
        .dev()
        != metadata.dev()
    {
        return Err(format!(
            "{} is the top directory of a disk, which cannot be exchanged for a new one; \
             move the store into a directory on that disk first",
            store.display()
        ));
    }

    let work = beside(&store, ".upgrade-unfinished");
    let _lock = lock(&store)?;
    let Some(format) = detect(&store)? else {
        return finish_interrupted(options, &store, &work);
    };
    let backup = beside(&store, format.backup_suffix());
    if exists(&backup)? {
        return Err(format!(
            "{} already exists; move it away first",
            backup.display()
        ));
    }
    check_leftover_work(&work)?;

    let passphrase = passphrase()?;
    println!(
        "Checking {} (format {}) ...",
        store.display(),
        format.number()
    );
    let old = OldStore::open(&store, format, &passphrase, options.accept)?;
    let files = old.entries.values().filter(|entry| entry.is_file()).count();
    println!(
        "It holds {files} files and {} directories.",
        old.entries.len() - files
    );
    for name in &old.unknown {
        println!(
            "Not part of the store, stays in the backup: {}",
            printable(name)
        );
    }

    if options.dry_run {
        let mut target = Target::new(None, options.save_bytes, &old.entries[&ROOT_INODE])?;
        convert(&old, &mut target, &passphrase)?;
        old.check_unchanged()?;
        println!(
            "The store can be upgraded. That needs {} of free space; {} are free.",
            human(target.space),
            human(free_space(parent)?)
        );
        return Ok(());
    }

    let needed = old.space_estimate();
    let free = free_space(parent)?;
    if free < needed {
        return Err(format!(
            "not enough free space: the new store needs about {}, but only {} are free",
            human(needed),
            human(free)
        ));
    }

    discard_work(&work)?;
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&work)
        .map_err(|error| format!("cannot create {}: {error}", work.display()))?;
    step("work directory created");
    let _new_lock = lock(&work)?;
    check_exchange(&work)?;

    println!("Building the new store ...");
    let build = || -> Result<()> {
        let mut target = Target::new(Some(&work), options.save_bytes, &old.entries[&ROOT_INODE])?;
        let expected = convert(&old, &mut target, &passphrase)?;
        target.sync()?;
        fs::set_permissions(&work, metadata.permissions()).map_err(|error| at(&work, error))?;
        step("new store written");

        println!("Checking the new store ...");
        let new = NewStore::open(&work, &passphrase)?;
        compare(&expected, &new)?;
        sync_directory(&work)?;
        old.check_unchanged()?;

        step("before exchange");
        rename_with(&work, &store, Rename::Exchange).map_err(|error| {
            format!(
                "cannot put the new store in place of {}: {error}",
                store.display()
            )
        })
    };
    build().map_err(|error| format!("{error}\n{} was not changed.", store.display()))?;
    step("exchanged");
    keep_backup(&store, &work, &backup)?;
    report(&store, &backup);
    Ok(())
}

/// The store is already format 4. If an earlier run was stopped right after
/// the exchange, the old store still has the temporary name.
fn finish_interrupted(options: &Options, store: &Path, work: &Path) -> Result<()> {
    if exists(work)?
        && let Some(format) = detect(work)?
    {
        let backup = beside(store, format.backup_suffix());
        if options.dry_run {
            println!(
                "{} is already upgraded. Run this again without --dry-run to rename the old store to {}.",
                store.display(),
                backup.display()
            );
            return Ok(());
        }
        let _lock = lock(work)?;
        keep_backup(store, work, &backup)?;
        report(store, &backup);
        return Ok(());
    }
    println!(
        "{} already has format 4. There is nothing to do.",
        store.display()
    );
    Ok(())
}

fn keep_backup(store: &Path, work: &Path, backup: &Path) -> Result<()> {
    let parent = store.parent().ok_or("the store has no parent directory")?;
    sync_directory(parent)?;
    rename_with(work, backup, Rename::KeepExisting).map_err(|error| {
        format!(
            "{} is upgraded, but the old store at {} could not be renamed to {}: {error}",
            store.display(),
            work.display(),
            backup.display()
        )
    })?;
    step("backup renamed");
    sync_directory(parent)
}

fn report(store: &Path, backup: &Path) {
    println!("Done. {} now has format 4.", store.display());
    println!(
        "The old store is unchanged at {}. Delete it once you have checked your files.",
        backup.display()
    );
}

/// What a finished upgrade must contain, taken from the old store alone.
struct Expected {
    next_inode: u64,
    entries: BTreeMap<u64, (Entry, [u8; 32])>,
}

fn convert(old: &OldStore, target: &mut Target, passphrase: &str) -> Result<Expected> {
    let mut progress = Progress::new(old.entries.len());
    let mut records = Vec::new();
    let mut entries = BTreeMap::new();
    for (&inode, entry) in &old.entries {
        let (content, digest) = convert_file(old, entry, target)
            .map_err(|error| format!("{}: {error}", old.path_of(inode)))?;
        records.push((inode, encode_record(inode, entry, &content)));
        entries.insert(
            inode,
            (
                Entry {
                    content: OldContent::None,
                    ..entry.clone()
                },
                digest,
            ),
        );
        progress.advance();
    }
    target.finish(&records, old.next_inode)?;
    let key_file = lock_key(passphrase, old.costs, &target.key, target.store_id)?;
    target.put_file("_kdf.json", &key_file)?;
    Ok(Expected {
        next_inode: old.next_inode,
        entries,
    })
}

fn convert_file(
    old: &OldStore,
    entry: &Entry,
    target: &mut Target,
) -> Result<(Content<Place>, [u8; 32])> {
    let mut digest = ContentDigest::new(entry.size);
    // A short first chunk waits here until it is known to be the only one.
    let mut short_first: Option<Vec<u8>> = None;
    let mut stored = Vec::new();
    old.read_chunks(entry, &mut |number, bytes| {
        digest.add(number, bytes);
        if number == 0 && bytes.len() <= INLINE_LIMIT {
            short_first = Some(bytes.to_vec());
            return Ok(());
        }
        if let Some(bytes) = short_first.take() {
            stored.push((0, target.put(&bytes)?));
        }
        stored.push((number, target.put(bytes)?));
        Ok(())
    })?;
    let content = match (short_first, stored.last()) {
        (Some(bytes), _) => Content::Inline(bytes),
        (None, None) => Content::Zeros,
        (None, Some(&(last, _))) => {
            let (levels, top) = write_tree(&mut |_, node| target.put(node), stored, last)?;
            Content::Stored { levels, top }
        }
    };
    Ok((content, digest.finish()))
}

fn compare(expected: &Expected, new: &NewStore) -> Result<()> {
    let differs = |what: String| {
        Err(format!(
            "the new store differs from the old one ({what}); the old store is unchanged"
        ))
    };
    if new.next_inode != expected.next_inode || new.records.len() != expected.entries.len() {
        return differs("number of files".into());
    }
    let mut progress = Progress::new(new.records.len());
    for ((&inode, (entry, digest)), (&new_inode, record)) in
        expected.entries.iter().zip(&new.records)
    {
        if inode != new_inode || record.entry != *entry {
            return differs(format!("inode {inode}, {:?}", entry.name));
        }
        if new.content_digest(record)? != *digest {
            return differs(format!("contents of inode {inode}, {:?}", entry.name));
        }
        progress.advance();
    }
    new.check_all_bytes_are_used()
}

// ---------------------------------------------------------------------------
// What all formats share
// ---------------------------------------------------------------------------

/// A file or directory. Times are nanoseconds since 1970.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Entry {
    name: String,
    parent: u64,
    directory: bool,
    mode: u16,
    uid: u32,
    gid: u32,
    accessed: i64,
    modified: i64,
    changed: i64,
    size: u64,
    content: OldContent,
}

impl Entry {
    fn is_file(&self) -> bool {
        !self.directory
    }
}

/// Where the bytes of a file are in the old store.
#[derive(Clone, Debug, PartialEq, Eq)]
enum OldContent {
    None,
    /// Formats 0 and 1: one encrypted file.
    Blob(String),
    /// Format 3: the first bytes of a short file.
    Inline(Vec<u8>),
    /// Formats 2 and 3: the stored chunks in ascending order.
    Chunks(Vec<(u64, ObjectRef)>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Deserialize)]
#[serde(deny_unknown_fields)]
struct ObjectRef {
    id: [u8; 16],
    digest: [u8; 32],
}

/// Checks that all entries form one tree. The names are the ones that every
/// format allows.
fn check_tree(entries: &BTreeMap<u64, Entry>, next_inode: u64) -> Result<()> {
    match entries.get(&ROOT_INODE) {
        Some(root) if root.directory && root.name.is_empty() && root.parent == ROOT_INODE => {}
        _ => return Err("the root directory record is damaged".into()),
    }
    let last = *entries.keys().next_back().ok_or("the index is empty")?;
    if entries.contains_key(&0) || next_inode <= last || next_inode == u64::MAX {
        return Err("the index has invalid inode numbers".into());
    }
    let mut names = HashSet::new();
    let mut children: HashMap<u64, Vec<u64>> = HashMap::new();
    for (&inode, entry) in entries.iter().filter(|&(&inode, _)| inode != ROOT_INODE) {
        let name = &entry.name;
        if name.is_empty()
            || name.len() > 1024
            || name == "."
            || name == ".."
            || name.contains(['/', '\0'])
        {
            return Err(format!("inode {inode} has the invalid name {name:?}"));
        }
        if !entries
            .get(&entry.parent)
            .is_some_and(|parent| parent.directory)
        {
            return Err(format!("inode {inode} is in no directory"));
        }
        if !names.insert((entry.parent, name.as_str())) {
            return Err(format!("a directory has two entries named {name:?}"));
        }
        children.entry(entry.parent).or_default().push(inode);
    }
    let mut reached = 0;
    let mut pending = vec![ROOT_INODE];
    while let Some(inode) = pending.pop() {
        reached += 1;
        pending.extend(children.remove(&inode).unwrap_or_default());
    }
    if reached != entries.len() {
        return Err("some directories contain each other".into());
    }
    Ok(())
}

/// Identifies the contents of a file by its size and its bytes other than
/// long runs of zeros, so that a sparse file costs only what it stores.
struct ContentDigest(sha2::Sha256);

impl ContentDigest {
    fn new(size: u64) -> Self {
        use sha2::Digest;
        Self(sha2::Sha256::new().chain_update(size.to_le_bytes()))
    }

    fn add(&mut self, number: u64, trimmed: &[u8]) {
        use sha2::Digest;
        self.0.update(number.to_le_bytes());
        self.0.update((trimmed.len() as u64).to_le_bytes());
        self.0.update(trimmed);
    }

    fn finish(self) -> [u8; 32] {
        use sha2::Digest;
        self.0.finalize().into()
    }
}

fn trim_zeros(bytes: &[u8]) -> &[u8] {
    let length = bytes
        .iter()
        .rposition(|&byte| byte != 0)
        .map_or(0, |at| at + 1);
    &bytes[..length]
}

// ---------------------------------------------------------------------------
// Encryption
// ---------------------------------------------------------------------------

const NONCE: usize = 24;
const TAG: usize = 16;

fn open(key: &Key, associated: &[u8], wire: &[u8]) -> Option<Vec<u8>> {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    let (nonce, ciphertext) = wire.split_first_chunk::<NONCE>()?;
    chacha20poly1305::XChaCha20Poly1305::new(key.into())
        .decrypt(
            &(*nonce).into(),
            Payload {
                msg: ciphertext,
                aad: associated,
            },
        )
        .ok()
}

/// Format 0: a 12-byte nonce and nothing that ties the bytes to their name.
fn open_v0(key: &Key, wire: &[u8]) -> Option<Vec<u8>> {
    use chacha20poly1305::aead::{Aead, KeyInit};
    let (nonce, ciphertext) = wire.split_first_chunk::<12>()?;
    chacha20poly1305::ChaCha20Poly1305::new(key.into())
        .decrypt(&(*nonce).into(), ciphertext)
        .ok()
}

fn fingerprint(bytes: &[u8]) -> [u8; 32] {
    use blake2::Digest;
    blake2::Blake2s256::digest(bytes).into()
}

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|error| format!("no random numbers: {error}"))?;
    Ok(bytes)
}

/// Argon2id settings: memory in KiB, passes and lanes.
#[derive(Clone, Copy, Debug)]
struct Costs {
    memory: u32,
    passes: u32,
    lanes: u32,
}

const DEFAULT_COSTS: Costs = Costs {
    memory: 19 * 1024,
    passes: 2,
    lanes: 1,
};

fn derive_key(passphrase: &str, salt: &[u8], costs: Costs) -> Result<Key> {
    if costs.memory > 256 * 1024 || costs.passes > 10 || costs.lanes > 16 {
        return Err("_kdf.json asks for more work than any zerotrust-drive version wrote".into());
    }
    let parameters = argon2::Params::new(costs.memory, costs.passes, costs.lanes, Some(32))
        .map_err(|error| format!("invalid settings in _kdf.json: {error}"))?;
    let mut key = [0; 32];
    argon2::Argon2::new(
        argon2::Algorithm::Argon2id,
        argon2::Version::V0x13,
        parameters,
    )
    .hash_password_into(passphrase.as_bytes(), salt, &mut key)
    .map_err(|error| format!("cannot derive the key: {error}"))?;
    Ok(key)
}

/// Format 0 had two derivations. 0.6.1 added the passphrase length and ten
/// times as many rounds.
fn derive_key_v0(passphrase: &str, rounds: u32, with_length: bool) -> Key {
    let mut state = [0u8; 64];
    for (index, byte) in passphrase.bytes().enumerate() {
        state[index % 64] ^= byte;
    }
    if with_length {
        for (index, byte) in (passphrase.len() as u64).to_le_bytes().iter().enumerate() {
            state[56 + index] ^= byte;
        }
    }
    for _ in 0..rounds {
        for index in 0..64 {
            state[index] = state[index]
                .wrapping_add(state[(index + 1) % 64])
                .wrapping_mul(7)
                .wrapping_add(0x9e);
        }
    }
    let mut key = [0; 32];
    key.copy_from_slice(&state[..32]);
    key
}

// ---------------------------------------------------------------------------
// Reading formats 0 to 3
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Format {
    V0,
    V1,
    V2,
    V3,
}

impl Format {
    fn number(self) -> u32 {
        self as u32
    }

    fn backup_suffix(self) -> &'static str {
        match self {
            Self::V0 => ".v0-backup",
            Self::V1 => ".v1-backup",
            Self::V2 => ".v2-backup",
            Self::V3 => ".v3-backup",
        }
    }
}

#[derive(Deserialize)]
struct KeyFileVersion {
    format_version: u32,
}

/// The format of a store, or `None` for format 4.
fn detect(store: &Path) -> Result<Option<Format>> {
    let has = |name: &str| exists(&store.join(name));
    let key_file = store.join("_kdf.json");
    if has("_kdf.json")? {
        let bytes = read_bounded(&key_file, MAX_KEY_FILE)?;
        let KeyFileVersion { format_version } = serde_json::from_slice(&bytes)
            .map_err(|error| format!("{} is damaged: {error}", key_file.display()))?;
        match format_version {
            1 => {}
            2 => return detect_v3(store),
            3 => return Ok(None),
            newer => {
                return Err(format!(
                    "{} was made by a newer zerotrust-drive (key file version {newer})",
                    store.display()
                ));
            }
        }
        if has("_root.age")? {
            return Ok(Some(Format::V2));
        }
        if has("_index.age")? {
            return Ok(Some(Format::V1));
        }
        if has("_zdrive-v2")? || has(".zdrive-v2")? {
            return Err(format!(
                "{} is incomplete: _root.age is missing",
                store.display()
            ));
        }
        if fs::read_dir(store)
            .map_err(|error| at(store, error))?
            .count()
            > 1
        {
            return Err(format!(
                "{} is incomplete: _index.age is missing",
                store.display()
            ));
        }
        return Err(format!(
            "{} holds a key file but no files yet; delete this directory to start over",
            store.display()
        ));
    }
    if has("_root.age")?
        || has("_zdrive-v2")?
        || has(".zdrive-v2")?
        || has("_zdrive-v3")?
        || has(NAMESPACE)?
    {
        return Err(format!(
            "{} is incomplete: _kdf.json is missing",
            store.display()
        ));
    }
    if has("_index.age")? {
        return Ok(Some(Format::V0));
    }
    Err(format!(
        "{} is not an encrypted zerotrust-drive store",
        store.display()
    ))
}

fn detect_v3(store: &Path) -> Result<Option<Format>> {
    let missing = ["_root.age", "_zdrive-v3"]
        .into_iter()
        .find_map(|name| match exists(&store.join(name)) {
            Ok(true) => None,
            Ok(false) => Some(Ok(name)),
            Err(error) => Some(Err(error)),
        })
        .transpose()?;
    match missing {
        None => Ok(Some(Format::V3)),
        Some(name) if exists(&store.join("_zdrive-v3"))? || name != "_root.age" => Err(format!(
            "{} is incomplete: {name} is missing",
            store.display()
        )),
        Some(_) => Err(format!(
            "{} holds a key file but no files yet; delete this directory to start over",
            store.display()
        )),
    }
}

const MAX_KEY_FILE: u64 = 64 * 1024;
const MAX_INDEX: u64 = 64 * 1024 * 1024;
const MAX_METADATA: u64 = 64 * 1024;
const MAX_MANIFEST: u64 = 256 * 1024;
const WRONG_PASSPHRASE: &str = "the passphrase is wrong, or the store is damaged. \
A store created without a passphrase uses zerotrust-demo-passphrase";

struct OldStore {
    format: Format,
    path: PathBuf,
    /// Formats 2 and 3: where the objects are.
    namespace: PathBuf,
    key: Key,
    costs: Costs,
    next_inode: u64,
    entries: BTreeMap<u64, Entry>,
    /// Encrypted bytes that belong to current files.
    data_bytes: u64,
    /// Top-level names that no zerotrust-drive version wrote.
    unknown: Vec<String>,
    /// The file that a commit replaces, and what it held.
    head: (PathBuf, [u8; 32]),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OldKeyFile {
    #[serde(rename = "format_version")]
    _format_version: u32,
    algorithm: String,
    salt: Vec<u8>,
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
    /// Format 3 has a random data key, which the passphrase only locks.
    store_id: Option<[u8; 16]>,
    locked_data_key: Option<Vec<u8>>,
    /// MD5 of the key files before this one, in hexadecimal digits.
    #[serde(default)]
    replaces: Vec<String>,
}

impl OldKeyFile {
    /// Opens the data key of format 3.
    fn unlock(&self, passphrase_key: &Key) -> Option<Key> {
        let mut label = b"zerotrust-drive\0v3\0data-key\0".to_vec();
        label.extend_from_slice(&self.store_id?);
        label.extend_from_slice(&self.salt);
        for cost in [self.m_cost, self.t_cost, self.p_cost] {
            label.extend_from_slice(&cost.to_le_bytes());
        }
        label.extend(self.replaces.iter().flat_map(|md5| md5.bytes()));
        let key = open(passphrase_key, &label, self.locked_data_key.as_ref()?)?;
        Key::try_from(key).ok()
    }
}

#[derive(Deserialize)]
struct OldIndex {
    next_inode: u64,
    inodes: BTreeMap<u64, OldInode>,
    children: BTreeMap<u64, Vec<OldChild>>,
}

#[derive(Deserialize)]
struct OldInode {
    name: String,
    kind: OldKind,
    disk_filename: String,
    size: u64,
    perm: u16,
    uid: u32,
    gid: u32,
    atime_secs: u64,
    mtime_secs: u64,
    ctime_secs: u64,
    parent: u64,
}

#[derive(Deserialize, PartialEq)]
enum OldKind {
    File,
    Directory,
}

#[derive(Deserialize)]
struct OldChild {
    name: String,
    inode: u64,
}

/// Gets the number of a chunk and its bytes without the zeros at the end.
type Visitor<'a> = dyn FnMut(u64, &[u8]) -> Result<()> + 'a;

impl OldStore {
    fn open(path: &Path, format: Format, passphrase: &str, accept: Accept) -> Result<Self> {
        let unknown = check_names(path, format)?;
        let mut store = Self {
            format,
            path: path.to_path_buf(),
            namespace: PathBuf::new(),
            key: [0; 32],
            costs: DEFAULT_COSTS,
            next_inode: 0,
            entries: BTreeMap::new(),
            data_bytes: 0,
            unknown,
            head: (PathBuf::new(), [0; 32]),
        };
        let mut key_file_bytes = Vec::new();
        let mut store_id = [0; 16];
        if format != Format::V0 {
            key_file_bytes = read_bounded(&path.join("_kdf.json"), MAX_KEY_FILE)?;
            let file: OldKeyFile = serde_json::from_slice(&key_file_bytes)
                .map_err(|error| format!("_kdf.json is damaged: {error}"))?;
            if file.algorithm != "argon2id"
                || file.salt.len() != 16
                || file.store_id.is_some() != (format == Format::V3)
                || file.locked_data_key.is_some() != (format == Format::V3)
            {
                return Err("_kdf.json has unknown settings".into());
            }
            store.costs = Costs {
                memory: file.m_cost,
                passes: file.t_cost,
                lanes: file.p_cost,
            };
            store.key = derive_key(passphrase, &file.salt, store.costs)?;
            if let Some(id) = file.store_id {
                store.key = file.unlock(&store.key).ok_or(WRONG_PASSPHRASE)?;
                store_id = id;
            }
        }
        let index = match format {
            Format::V0 => {
                let wire = store.read_head("_index.age", MAX_INDEX)?;
                let keys = [
                    derive_key_v0(passphrase, 100_000, true),
                    derive_key_v0(passphrase, 10_000, false),
                ];
                let (key, index) = keys
                    .into_iter()
                    .find_map(|key| Some((key, open_v0(&key, &wire)?)))
                    .ok_or(WRONG_PASSPHRASE)?;
                store.key = key;
                index
            }
            Format::V1 => {
                let wire = store.read_head("_index.age", MAX_INDEX)?;
                open(&store.key, b"zerotrust-drive\0v1\0index", &wire).ok_or(WRONG_PASSPHRASE)?
            }
            Format::V2 => store.open_v2(&key_file_bytes, accept.older_state)?,
            Format::V3 => {
                store.open_v3(store_id, accept.older_state)?;
                return Ok(store);
            }
        };
        store.read_index(&index)?;
        if format == Format::V1 {
            store.use_stored_lengths(accept.other_lengths)?;
        }
        Ok(store)
    }

    /// Format 1 replaces the file before the index, so a crash between the two
    /// leaves the index with the old length. 0.6.0 also kept the old bytes of a
    /// file that it shortened, and `--migrate-format` took them over.
    fn use_stored_lengths(&mut self, accepted: bool) -> Result<()> {
        let mut differing = Vec::new();
        for (&inode, entry) in &self.entries {
            let OldContent::Blob(name) = &entry.content else {
                continue;
            };
            let path = self.path.join(name);
            let wire = fs::symlink_metadata(&path)
                .map_err(|error| at(&path, error))?
                .len();
            // A shorter file cannot be opened at all, which is reported later.
            if let Some(stored) = wire.checked_sub((NONCE + TAG) as u64)
                && stored != entry.size
            {
                differing.push((inode, stored));
            }
        }
        if differing.is_empty() {
            return Ok(());
        }
        let mut lines = String::new();
        for &(inode, stored) in &differing {
            lines += &format!(
                "\n  {}: {stored} bytes are stored, the index says {}",
                self.path_of(inode),
                self.entries[&inode].size
            );
        }
        if !accepted {
            return Err(format!(
                "these files have another length than the file index says:{lines}\n\
                 This happens when the computer stopped while a file was being saved, when \
                 version 0.6.0 shortened a file, and when a sync program or a backup put an older \
                 file back. In the last case restore the newer file first. Otherwise add \
                 --accept-other-lengths, which keeps everything that is stored for these files, \
                 and check them after the upgrade"
            ));
        }
        println!("Taking these files with all their stored bytes:{lines}");
        for (inode, stored) in differing {
            let entry = self.entries.get_mut(&inode).expect("listed above");
            self.data_bytes += stored.saturating_sub(entry.size);
            entry.size = stored;
        }
        Ok(())
    }

    fn read_head(&mut self, name: &str, limit: u64) -> Result<Vec<u8>> {
        let path = self.path.join(name);
        let wire = read_bounded(&path, limit)?;
        self.head = (path, fingerprint(&wire));
        Ok(wire)
    }

    /// Old versions do not all share this script's lock, and a sync program
    /// has none.
    fn check_unchanged(&self) -> Result<()> {
        let (path, digest) = &self.head;
        if fingerprint(&read_bounded(path, MAX_INDEX)?) != *digest {
            return Err(format!(
                "{} changed during the upgrade. Unmount the store, pause sync programs and run this again",
                self.path.display()
            ));
        }
        Ok(())
    }

    fn read_index(&mut self, plaintext: &[u8]) -> Result<()> {
        let index: OldIndex = serde_json::from_slice(plaintext)
            .map_err(|error| format!("the file index is damaged: {error}"))?;
        let mut linked = 0;
        for (parent, children) in &index.children {
            for child in children {
                let matches = child.inode != ROOT_INODE
                    && index
                        .inodes
                        .get(&child.inode)
                        .is_some_and(|inode| inode.parent == *parent && inode.name == child.name);
                if !matches {
                    return Err(format!(
                        "the file index is damaged: directory {parent} and its entry {:?} disagree",
                        child.name
                    ));
                }
                linked += 1;
            }
        }
        if linked + 1 != index.inodes.len() {
            return Err("the file index is damaged: a file is in no directory or in two".into());
        }

        self.next_inode = index.next_inode;
        let mut sources = HashSet::new();
        for (inode, old) in index.inodes {
            let directory = old.kind == OldKind::Directory;
            let content = if directory {
                if !old.disk_filename.is_empty() || (self.format == Format::V2 && old.size != 0) {
                    return Err(format!("directory inode {inode} has file contents"));
                }
                OldContent::None
            } else {
                if !old.disk_filename.is_empty() && !sources.insert(old.disk_filename.clone()) {
                    return Err(format!(
                        "inode {inode} shares its contents with another file"
                    ));
                }
                self.locate_content(&old)
                    .map_err(|error| format!("{:?} (inode {inode}): {error}", old.name))?
            };
            self.entries.insert(
                inode,
                Entry {
                    name: old.name,
                    parent: old.parent,
                    directory,
                    mode: old.perm & 0o7777,
                    uid: old.uid,
                    gid: old.gid,
                    accessed: nanoseconds(old.atime_secs),
                    modified: nanoseconds(old.mtime_secs),
                    changed: nanoseconds(old.ctime_secs),
                    size: if directory { 0 } else { old.size },
                    content,
                },
            );
        }
        check_tree(&self.entries, self.next_inode)
            .map_err(|error| format!("the file index is damaged: {error}"))
    }

    fn locate_content(&mut self, inode: &OldInode) -> Result<OldContent> {
        let name = &inode.disk_filename;
        if self.format == Format::V2 {
            if name.is_empty() {
                return if inode.size == 0 {
                    Ok(OldContent::None)
                } else {
                    Err("its contents are missing from the index".into())
                };
            }
            let chunks = self.list_chunks(parse_file_root(name)?, inode.size)?;
            return self.locate_chunks(chunks, inode.size);
        }
        if !is_blob_name(name) {
            return Err(format!("its contents have the invalid name {name:?}"));
        }
        let path = self.path.join(name);
        match fs::symlink_metadata(&path) {
            Ok(metadata) => self.data_bytes += metadata.len().min(inode.size),
            Err(error) if error.kind() == io::ErrorKind::NotFound && inode.size == 0 => {
                return Ok(OldContent::None);
            }
            Err(error) => return Err(at(&path, error)),
        }
        Ok(OldContent::Blob(name.clone()))
    }

    fn locate_chunks(&mut self, chunks: Vec<(u64, ObjectRef)>, size: u64) -> Result<OldContent> {
        if let Some(&(last, _)) = chunks.last()
            && (size == 0 || last > (size - 1) / CHUNK as u64)
        {
            return Err("it has data after its end".into());
        }
        for (_, reference) in &chunks {
            let path = self.object_path(reference);
            let metadata = fs::symlink_metadata(&path).map_err(|error| at(&path, error))?;
            self.data_bytes += metadata.len();
        }
        Ok(OldContent::Chunks(chunks))
    }

    /// Calls `visit` with every chunk that has a byte other than zero.
    fn read_chunks(&self, entry: &Entry, visit: &mut Visitor<'_>) -> Result<()> {
        match &entry.content {
            OldContent::None => Ok(()),
            OldContent::Blob(name) => {
                let path = self.path.join(name);
                let wire = read_bounded(&path, u64::MAX)?;
                let mut bytes = match self.format {
                    Format::V0 => open_v0(&self.key, &wire),
                    _ => {
                        let associated = [b"zerotrust-drive\0v1\0blob\0", name.as_bytes()].concat();
                        open(&self.key, &associated, &wire)
                    }
                }
                .ok_or_else(|| format!("{} is damaged", path.display()))?;
                drop(wire);
                if self.format == Format::V0 {
                    // 0.6.0 left the old bytes behind when it shortened a file
                    // and stored no zeros when it made one longer.
                    bytes.truncate(usize::try_from(entry.size).unwrap_or(usize::MAX));
                } else if bytes.len() as u64 != entry.size {
                    return Err(format!(
                        "{} changed during the upgrade. Unmount the store, pause sync programs and \
                         run this again",
                        path.display()
                    ));
                }
                for (number, chunk) in bytes.chunks(CHUNK).enumerate() {
                    let trimmed = trim_zeros(chunk);
                    if !trimmed.is_empty() {
                        visit(number as u64, trimmed)?;
                    }
                }
                Ok(())
            }
            OldContent::Inline(bytes) => visit(0, bytes),
            OldContent::Chunks(chunks) => {
                for (number, reference) in chunks {
                    let bytes = self.object("data", reference, CHUNK as u64)?;
                    let room = entry.size.saturating_sub(number * CHUNK as u64);
                    let trimmed = trim_zeros(&bytes);
                    if bytes.len() as u64 > room || trimmed.is_empty() {
                        return Err(format!("chunk {number} does not fit the file"));
                    }
                    visit(*number, trimmed)?;
                }
                Ok(())
            }
        }
    }

    /// The new store needs this much space, a little more than less.
    fn space_estimate(&self) -> u64 {
        (1 << 20) + 1024 * self.entries.len() as u64 + self.data_bytes + self.data_bytes / 2048
    }

    fn path_of(&self, inode: u64) -> String {
        let mut names = Vec::new();
        let mut inode = inode;
        while inode != ROOT_INODE
            && let Some(entry) = self.entries.get(&inode)
        {
            names.push(entry.name.as_str());
            inode = entry.parent;
        }
        names.reverse();
        printable(&format!("/{}", names.join("/")))
    }
}

/// A name of a file in the drive can hold line breaks and terminal codes.
fn printable(text: &str) -> String {
    let mut shown = String::with_capacity(text.len());
    for character in text.chars() {
        if character.is_control() {
            shown.extend(character.escape_default());
        } else {
            shown.push(character);
        }
    }
    shown
}

fn nanoseconds(seconds: u64) -> i64 {
    i64::try_from(seconds)
        .ok()
        .and_then(|seconds| seconds.checked_mul(1_000_000_000))
        .unwrap_or(i64::MAX)
}

/// `000001.age` and so on: at least six hexadecimal digits, no needless zeros.
fn is_blob_name(name: &str) -> bool {
    name.strip_suffix(".age")
        .filter(|id| id.len() <= 16 && !id.starts_with('+'))
        .and_then(|id| u64::from_str_radix(id, 16).ok())
        .is_some_and(|id| id > 0 && format!("{id:06x}.age") == name)
}

const MIGRATION_PLAN: &str = "_v2_migrate.plan.age";
const MIGRATION_DONE: &str = "_v2_migrate.complete.age";

/// Refuses a store that an old version did not finish changing and one with
/// copies made by a sync program. Returns the names that nobody knows.
fn check_names(store: &Path, format: Format) -> Result<Vec<String>> {
    const UNFINISHED: [&str; 6] = [
        "_rekey.manifest",
        "_rekey.lock",
        ".rekey_staging",
        "_migrate.manifest",
        "_migrate.lock",
        ".migrate_staging",
    ];
    const MARKS: [&str; 12] = [
        "_index",
        "_root",
        "_kdf",
        "zdrive-v",
        "zdrive-pull",
        "_rekey",
        "rekey_staging",
        "_migrate",
        "migrate_staging",
        "_write",
        "_z2-",
        "_z3-",
    ];
    let mut names = HashSet::new();
    let mut unknown = Vec::new();
    let mut copies = Vec::new();
    for entry in fs::read_dir(store).map_err(|error| at(store, error))? {
        let name = entry.map_err(|error| at(store, error))?.file_name();
        let Some(name) = name.to_str() else {
            copies.push(name.to_string_lossy().into_owned());
            continue;
        };
        if UNFINISHED.contains(&name) {
            return Err(format!(
                "{name} shows that an old rekey or migration did not finish. \
                 Open the store once with zerotrust-drive 0.27.0 to finish it, then run this again"
            ));
        }
        if format == Format::V3 && name == "_zdrive-pull.pending" {
            return Err(
                "the first download of this store did not finish. Finish it with \
                 zerotrust-drive 0.28.0, or upgrade the computer that filled the cloud folder"
                    .into(),
            );
        }
        let known = match name {
            _ if format == Format::V3 => {
                ["_kdf.json", "_root.age", "_write.manifest", "_zdrive-v3"].contains(&name)
                    || is_ready_name(name, &READY_V3)
                    || is_staged_key_file(name)
            }
            "_index.age" => true,
            "_kdf.json" => format != Format::V0,
            "_root.age" | "_write.manifest" => format == Format::V2,
            // An upgrade to format 2 that stopped before its plan was written
            // left this directory behind. The store is still format 1.
            "_zdrive-v2" | ".zdrive-v2" => format != Format::V0,
            MIGRATION_PLAN | MIGRATION_DONE | ".v2_migrate_progress" => true,
            _ => is_blob_name(name) || is_ready_name(name, &READY_V2),
        };
        if !known {
            let lower = name.to_ascii_lowercase();
            let numbered = lower.contains(".age")
                && lower.as_bytes().windows(6).any(|part| {
                    part.iter()
                        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
                });
            if numbered || MARKS.iter().any(|mark| lower.contains(mark)) {
                copies.push(name.to_string());
            } else {
                unknown.push(name.to_string());
            }
        }
        names.insert(name.to_string());
    }
    if !copies.is_empty() {
        copies.sort();
        copies.truncate(5);
        return Err(format!(
            "{} holds files that look like copies of store files, made by a sync program or an \
             interrupted save: {}. Find out which ones belong to the store and move the others out of it",
            store.display(),
            copies.join(", ")
        ));
    }
    let has = |name: &str| names.contains(name);
    if format == Format::V2 && has("_zdrive-v2") && has(".zdrive-v2") {
        return Err("both _zdrive-v2 and .zdrive-v2 exist; only one of them is the store".into());
    }
    let (plan, done) = (has(MIGRATION_PLAN), has(MIGRATION_DONE));
    if plan != done {
        return Err("an upgrade from format 1 to format 2 did not finish. \
             Run zerotrust-drive 0.27.0 with --migrate-v2 to finish it, then run this again"
            .into());
    }
    if format == Format::V3 {
        unknown.sort();
        return Ok(unknown);
    }
    if format == Format::V2 && has("_index.age") != plan {
        return Err(
            "_index.age and _root.age are both there, but not the record of an upgrade between \
             them; a sync program may have merged two stores"
                .into(),
        );
    }
    if format != Format::V2 && plan {
        return Err("the store was upgraded to format 2, but _root.age is missing".into());
    }
    unknown.sort();
    Ok(unknown)
}

const READY_V2: [&str; 4] = [
    "_z2-head-",
    "_z2-manifest-",
    "_z2-migration-plan-",
    "_z2-migration-completion-",
];

const READY_V3: [&str; 2] = ["_z3-head-", "_z3-manifest-"];

/// Prepared files that an interrupted save may leave behind.
fn is_ready_name(name: &str, prefixes: &[&str]) -> bool {
    let name = name.strip_prefix('.').unwrap_or(name);
    prefixes
        .iter()
        .filter_map(|prefix| name.strip_prefix(prefix)?.strip_suffix(".ready"))
        .any(is_hex_id)
}

/// `._kdf.json.<process>.<number>.tmp`, left by an interrupted change of the
/// passphrase.
fn is_staged_key_file(name: &str) -> bool {
    name.strip_prefix("._kdf.json.")
        .and_then(|rest| rest.strip_suffix(".tmp"))
        .and_then(|rest| rest.split_once('.'))
        .is_some_and(|(process, number)| {
            [process, number]
                .iter()
                .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
        })
}

fn is_hex_id(text: &str) -> bool {
    text.len() == 32
        && text
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

// Format 2 records. Fields that the upgrade does not need are still named, so
// that an unknown field is an error.

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OldRoot {
    magic: String,
    format_version: u32,
    generation: ObjectRef,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OldGeneration {
    format_version: u32,
    number: u64,
    #[serde(rename = "lineage_id")]
    _lineage_id: [u8; 16],
    index: ObjectRef,
    #[serde(rename = "previous", default)]
    _previous: Option<ObjectRef>,
    #[serde(rename = "origin", default)]
    _origin: Option<ObjectRef>,
    #[serde(rename = "checkpoint", default)]
    _checkpoint: Option<serde_json::Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OldFileRoot {
    format_version: u32,
    size: u64,
    height: u8,
    #[serde(default)]
    tree: Option<ObjectRef>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OldTreeNode {
    format_version: u32,
    height: u8,
    slots: Vec<OldSlot>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OldSlot {
    slot: u8,
    child: ObjectRef,
}

/// The parts of a write record that show which root it leads to.
#[derive(Deserialize)]
struct OldManifest {
    manifest_version: u32,
    /// Only format 2 has it.
    kdf_fingerprint: Option<OldFingerprint>,
    #[serde(default)]
    old_root: Option<OldFingerprint>,
    new_root: OldFingerprint,
    generation_number: u64,
    root_ready_name: String,
}

/// The parts of the record of older saves that show how many there were.
#[derive(Deserialize)]
struct OldLedgerTip {
    ledger_version: u32,
    folded_through_generation: u64,
    active_origin_number: u64,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
enum OldFingerprint {
    Exact { bytes: Vec<u8> },
    Ciphertext { len: u64, digest: [u8; 32] },
}

impl OldManifest {
    fn decode_v3(plaintext: &[u8]) -> Result<Self> {
        let mut record = Decoder(plaintext);
        record.expect(3)?;
        let _transaction: [u8; 16] = record.array()?;
        let _store: [u8; 16] = record.array()?;
        let old_root = record.option(OldFingerprint::decode_v3)?;
        let new_root = OldFingerprint::decode_v3(&mut record)?;
        let _previous = record.option(ObjectRef::decode)?;
        let _origin = record.option(ObjectRef::decode)?;
        let _generation = ObjectRef::decode(&mut record)?;
        let generation_number = record.u64()?;
        let _lineage: [u8; 16] = record.array()?;
        let root_ready_name = record.text()?;
        let _manifest_ready_name = record.text()?;
        record.option(skip_checkpoint)?;
        record.end()?;
        Ok(Self {
            manifest_version: 3,
            kdf_fingerprint: None,
            old_root,
            new_root,
            generation_number,
            root_ready_name,
        })
    }
}

impl OldLedgerTip {
    fn decode_v3(plaintext: &[u8]) -> Result<Self> {
        let mut record = Decoder(plaintext);
        record.expect(3)?;
        let _sequence = record.u64()?;
        let _store_and_lineage: [u8; 32] = record.array()?;
        // Its last segment: sequence, id, digest and length.
        record.option(|record| record.array::<64>())?;
        let _chain: [u8; 32] = record.array()?;
        let _transactions = record.u64()?;
        let folded_through_generation = record.u64()?;
        let _origin = ObjectRef::decode(&mut record)?;
        let active_origin_number = record.u64()?;
        // Two older saves that are kept: reference and number of each.
        record.option(|record| record.array::<112>())?;
        record.end()?;
        Ok(Self {
            ledger_version: 3,
            folded_through_generation,
            active_origin_number,
        })
    }
}

/// Sequence, then three saves: reference and number, but no number for the
/// last one.
fn skip_checkpoint(record: &mut Decoder<'_>) -> Result<()> {
    record.take(8 + (48 + 8) + (48 + 8) + 48).map(|_| ())
}

impl OldFingerprint {
    fn decode_v3(record: &mut Decoder<'_>) -> Result<Self> {
        Ok(Self::Ciphertext {
            len: record.u64()?,
            digest: record.array()?,
        })
    }

    fn matches(&self, bytes: &[u8]) -> bool {
        match self {
            Self::Exact { bytes: expected } => expected == bytes,
            Self::Ciphertext { len, digest } => {
                *len == bytes.len() as u64 && fingerprint(bytes) == *digest
            }
        }
    }
}

impl OldStore {
    /// Returns the plaintext of the current file index.
    fn open_v2(&mut self, key_file: &[u8], accept_older_state: bool) -> Result<Vec<u8>> {
        self.namespace = ["_zdrive-v2", ".zdrive-v2"]
            .iter()
            .map(|name| self.path.join(name))
            .find(|path| path.is_dir())
            .ok_or("the store is incomplete: _zdrive-v2 is missing")?;
        let mut root = self.read_head("_root.age", MAX_METADATA)?;
        if let Some(staged) = self.pending_root(&root, key_file)? {
            root = staged;
        }
        let root: OldRoot = parse(
            "_root.age",
            &open(&self.key, b"zerotrust-drive\0v2\0root\0", &root).ok_or(WRONG_PASSPHRASE)?,
        )?;
        if root.magic != "zerotrust-drive-v2-root" || root.format_version != 2 {
            return Err("_root.age is damaged".into());
        }
        let generation: OldGeneration = parse(
            "the generation record",
            &self.object("generation", &root.generation, MAX_METADATA)?,
        )?;
        if generation.format_version != 2 {
            return Err("the generation record is damaged".into());
        }
        if !accept_older_state {
            self.refuse_older_state(generation.number)?;
        }
        self.object("index", &generation.index, MAX_INDEX)
    }

    fn open_v3(&mut self, store_id: [u8; 16], accept_older_state: bool) -> Result<()> {
        self.namespace = self.path.join("_zdrive-v3");
        let mut root = self.read_head("_root.age", MAX_METADATA)?;
        if let Some(staged) = self.pending_root(&root, &[])? {
            root = staged;
        }
        let root = open(&self.key, b"zerotrust-drive\0v3\0root", &root)
            .ok_or("_root.age is damaged or belongs to another store")?;
        let mut root = Decoder(&root);
        root.expect(3)?;
        let generation = ObjectRef::decode(&mut root)?;
        root.end()?;

        let generation = self.object("generation", &generation, MAX_METADATA)?;
        let mut generation = Decoder(&generation);
        generation.expect(3)?;
        if generation.array()? != store_id {
            return Err("_root.age belongs to another store".into());
        }
        let number = generation.u64()?;
        let _lineage: [u8; 16] = generation.array()?;
        let _previous = generation.option(ObjectRef::decode)?;
        let _origin = generation.option(ObjectRef::decode)?;
        generation.option(skip_checkpoint)?;
        let index = Index::read(generation, &mut |kind, page| {
            self.object(kind, page, MAX_MANIFEST)
        })?;
        if !accept_older_state {
            self.refuse_older_state(number)?;
        }

        self.next_inode = index.next_inode;
        self.entries = index.entries();
        for (inode, record) in index.records {
            let content = match record.content {
                Content::Zeros => OldContent::None,
                Content::Inline(bytes) => OldContent::Inline(bytes),
                Content::Stored { levels, top } => {
                    let get =
                        &mut |kind: &str, node: &ObjectRef| self.object(kind, node, MAX_METADATA);
                    read_tree(get, top, levels, record.entry.size)
                        .and_then(|chunks| self.locate_chunks(chunks, record.entry.size))
                        .map_err(|error| format!("{}: {error}", self.path_of(inode)))?
                }
            };
            if let Some(entry) = self.entries.get_mut(&inode) {
                entry.content = content;
            }
        }
        Ok(())
    }

    fn refuse_older_state(&self, number: u64) -> Result<()> {
        let newest = self.newest_recorded_generation()?;
        if newest > number {
            return Err(format!(
                "_root.age holds save number {number}, but the history of the store already \
                 names save number {newest}. A sync program or a backup may have put an older \
                 _root.age back. Restore the newest one, or add --accept-older-state to upgrade \
                 what is there now"
            ));
        }
        Ok(())
    }

    /// The root that an interrupted save had already prepared. Everything it
    /// needs was written before its record, so the version that wrote it finishes
    /// such a save.
    fn pending_root(&self, current: &[u8], key_file: &[u8]) -> Result<Option<Vec<u8>>> {
        let path = self.path.join("_write.manifest");
        if !exists(&path)? {
            return Ok(None);
        }
        let wire = read_bounded(&path, MAX_MANIFEST)?;
        // Only the key file of format 3 shows whether the passphrase is right.
        let (unreadable, ready_names, version) = match self.format {
            Format::V3 => ("_write.manifest is damaged", &READY_V3[..], "0.28.0"),
            _ => (WRONG_PASSPHRASE, &READY_V2[..], "0.27.0"),
        };
        let manifest = self.manifest(&wire).ok_or(unreadable)?;
        if manifest
            .kdf_fingerprint
            .is_none_or(|fingerprint| fingerprint.matches(key_file))
        {
            if manifest.new_root.matches(current) {
                return Ok(None);
            }
            let ready = &manifest.root_ready_name;
            if manifest.old_root.is_some_and(|root| root.matches(current))
                && is_ready_name(ready, ready_names)
            {
                let staged = read_bounded(&self.path.join(ready), MAX_METADATA)?;
                if manifest.new_root.matches(&staged) {
                    return Ok(Some(staged));
                }
            }
        }
        Err(format!(
            "an interrupted save does not match the store. \
             Open the store once with zerotrust-drive {version}, then run this again"
        ))
    }

    fn manifest(&self, wire: &[u8]) -> Option<OldManifest> {
        if self.format == Format::V3 {
            let plaintext = open(&self.key, b"zerotrust-drive\0v3\0write-manifest", wire)?;
            return OldManifest::decode_v3(&plaintext).ok();
        }
        let plaintext = open(
            &self.key,
            b"zerotrust-drive\0v2\0normal-write-manifest\0",
            wire,
        )?;
        let manifest: OldManifest = serde_json::from_slice(&plaintext).ok()?;
        (manifest.manifest_version == 1 && manifest.kdf_fingerprint.is_some()).then_some(manifest)
    }

    fn newest_recorded_generation(&self) -> Result<u64> {
        let mut newest = self.newest_folded_generation()?;
        let evidence = self.namespace.join("evidence");
        if !exists(&evidence)? {
            return Ok(newest);
        }
        for entry in fs::read_dir(&evidence).map_err(|error| at(&evidence, error))? {
            let entry = entry.map_err(|error| at(&evidence, error))?;
            if entry.file_name().to_string_lossy().contains("-manifest.")
                && let Ok(wire) = read_bounded(&entry.path(), MAX_MANIFEST)
                && let Some(manifest) = self.manifest(&wire)
            {
                newest = newest.max(manifest.generation_number);
            }
        }
        Ok(newest)
    }

    /// Compaction and long use move the records of saves into a ledger, whose
    /// tip names the last of them.
    fn newest_folded_generation(&self) -> Result<u64> {
        let path = self.namespace.join("ledger/_tip.age");
        if !exists(&path)? {
            return Ok(0);
        }
        let wire = read_bounded(&path, MAX_METADATA + (NONCE + TAG) as u64)?;
        match self.format {
            Format::V3 => open(
                &self.key,
                b"zerotrust-drive\0v3\0evidence-ledger-tip\0",
                &wire,
            )
            .and_then(|plaintext| OldLedgerTip::decode_v3(&plaintext).ok()),
            _ => open(
                &self.key,
                b"zerotrust-drive\0v2\0evidence-ledger-tip\0",
                &wire,
            )
            .and_then(|plaintext| serde_json::from_slice::<OldLedgerTip>(&plaintext).ok())
            .filter(|tip| tip.ledger_version == 1),
        }
        .map(|tip| tip.folded_through_generation.max(tip.active_origin_number))
        .ok_or_else(|| {
            format!(
                "{} is damaged, so an older _root.age that a sync program put back would go \
                 unnoticed. Restore this file, or add --accept-older-state to upgrade what is \
                 there now",
                path.display()
            )
        })
    }

    fn object_path(&self, reference: &ObjectRef) -> PathBuf {
        let suffix = if self.format == Format::V3 {
            "z3"
        } else {
            "z2"
        };
        self.namespace
            .join("objects")
            .join(format!("{}.{suffix}", hex(&reference.id)))
    }

    fn object(&self, kind: &str, reference: &ObjectRef, limit: u64) -> Result<Vec<u8>> {
        let path = self.object_path(reference);
        let wire = read_bounded(&path, limit + (NONCE + TAG) as u64)?;
        if fingerprint(&wire) != reference.digest {
            return Err(format!("{} is damaged", path.display()));
        }
        // Format 3 took over the data of format 2 as it was.
        let version = match (self.format, kind) {
            (Format::V3, "data") | (Format::V2, _) => "v2",
            _ => "v3",
        };
        open(
            &self.key,
            &object_label(version, kind, &reference.id),
            &wire,
        )
        .ok_or_else(|| format!("{} cannot be decrypted", path.display()))
    }

    fn list_chunks(&self, root: ObjectRef, size: u64) -> Result<Vec<(u64, ObjectRef)>> {
        let root: OldFileRoot = parse(
            "the file record",
            &self.object("file-root", &root, MAX_METADATA)?,
        )?;
        let mut chunks = Vec::new();
        if root.format_version != 2
            || root.size != size
            || root.height > 7
            || (root.tree.is_none() && root.height != 0)
        {
            return Err("its file record is damaged".into());
        }
        if let Some(tree) = root.tree {
            self.walk_tree(&tree, root.height, 0, &mut chunks)?;
        }
        Ok(chunks)
    }

    fn walk_tree(
        &self,
        node: &ObjectRef,
        height: u8,
        prefix: u64,
        chunks: &mut Vec<(u64, ObjectRef)>,
    ) -> Result<()> {
        let node: OldTreeNode = parse("a chunk list", &self.object("tree", node, MAX_METADATA)?)?;
        if node.format_version != 2
            || node.height != height
            || node.slots.is_empty()
            || !node
                .slots
                .is_sorted_by(|left, right| left.slot < right.slot)
        {
            return Err("a chunk list is damaged".into());
        }
        for OldSlot { slot, child } in node.slots {
            let number = prefix | u64::from(slot) << (8 * u32::from(height));
            if height == 0 {
                chunks.push((number, child));
            } else {
                self.walk_tree(&child, height - 1, number, chunks)?;
            }
        }
        Ok(())
    }
}

fn parse<'a, T: Deserialize<'a>>(what: &str, plaintext: &'a [u8]) -> Result<T> {
    serde_json::from_slice(plaintext).map_err(|error| format!("{what} is damaged: {error}"))
}

/// `z2:<id>:<digest>` in hexadecimal digits.
fn parse_file_root(text: &str) -> Result<ObjectRef> {
    let parts = text
        .strip_prefix("z2:")
        .and_then(|text| text.split_once(':'))
        .and_then(|(id, digest)| Some((unhex(id)?, unhex(digest)?)));
    let (id, digest) = parts.ok_or("its file record has an invalid name")?;
    Ok(ObjectRef { id, digest })
}

fn object_label(version: &str, kind: &str, id: &[u8; 16]) -> Vec<u8> {
    let mut label = format!("zerotrust-drive\0{version}\0object\0{kind}\0").into_bytes();
    label.extend_from_slice(id);
    label
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != 2 * N || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let mut bytes = [0; N];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * index..2 * index + 2], 16).ok()?;
    }
    Some(bytes)
}

// ---------------------------------------------------------------------------
// Records of formats 3 and 4
// ---------------------------------------------------------------------------

/// Files up to this size are part of the file index.
const INLINE_LIMIT: usize = 256;
const INODES_PER_PAGE: u64 = 128;
const FANOUT: u64 = 256;

/// How a format refers to an object. Apart from that and the version, the
/// index and the chunk lists of formats 3 and 4 are the same.
trait Reference: Copy {
    const FORMAT: u32;
    fn encode(&self, encoder: &mut Encoder);
    fn decode(decoder: &mut Decoder<'_>) -> Result<Self>;
}

impl Reference for ObjectRef {
    const FORMAT: u32 = 3;

    fn encode(&self, encoder: &mut Encoder) {
        encoder.raw(&self.id).raw(&self.digest);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self> {
        Ok(Self {
            id: decoder.array()?,
            digest: decoder.array()?,
        })
    }
}

/// Where an object of format 4 is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct Place {
    save: SaveId,
    offset: u32,
    length: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct SaveId {
    number: u64,
    id: [u8; 16],
}

impl SaveId {
    fn file_name(&self) -> String {
        format!("{:020}-{}", self.number, hex(&self.id))
    }
}

impl Reference for Place {
    const FORMAT: u32 = 4;

    fn encode(&self, encoder: &mut Encoder) {
        encoder
            .u64(self.save.number)
            .raw(&self.save.id)
            .u32(self.offset)
            .u32(self.length);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self> {
        Ok(Self {
            save: SaveId {
                number: decoder.u64()?,
                id: decoder.array()?,
            },
            offset: decoder.u32()?,
            length: decoder.u32()?,
        })
    }
}

/// Where the bytes of a file are.
enum Content<R> {
    Zeros,
    Inline(Vec<u8>),
    Stored { levels: u8, top: R },
}

/// Integers are little endian. A list and a text start with their length.
#[derive(Default)]
struct Encoder(Vec<u8>);

impl Encoder {
    fn u8(&mut self, value: u8) -> &mut Self {
        self.0.push(value);
        self
    }

    fn raw(&mut self, value: &[u8]) -> &mut Self {
        self.0.extend_from_slice(value);
        self
    }

    fn u32(&mut self, value: u32) -> &mut Self {
        self.raw(&value.to_le_bytes())
    }

    fn u64(&mut self, value: u64) -> &mut Self {
        self.raw(&value.to_le_bytes())
    }

    fn bytes(&mut self, value: &[u8]) -> &mut Self {
        self.u32(value.len() as u32).raw(value)
    }

    fn slots<R: Reference>(&mut self, slots: &[(u8, R)]) -> &mut Self {
        self.u32(slots.len() as u32);
        for (slot, child) in slots {
            child.encode(self.u8(*slot));
        }
        self
    }
}

/// Stores an object of the named kind.
type Put<'a, R> = dyn FnMut(&str, &[u8]) -> Result<R> + 'a;

/// Levels of the chunk tree above the data: none for a file of one chunk.
fn levels_for(last_chunk: u64) -> u8 {
    (u64::BITS - last_chunk.leading_zeros()).div_ceil(8) as u8
}

fn write_tree<R: Reference>(
    put: &mut Put<'_, R>,
    chunks: Vec<(u64, R)>,
    last: u64,
) -> Result<(u8, R)> {
    let levels = levels_for(last);
    let mut nodes = chunks;
    for level in 1..=levels {
        nodes = write_level(put, nodes, "tree", |encoder, _| {
            encoder.u32(R::FORMAT).u8(level);
        })?;
    }
    match nodes.as_slice() {
        [(0, top)] => Ok((levels, *top)),
        _ => Err("the chunk list has more than one top node".into()),
    }
}

/// Groups numbered children by 256 and writes one object for each group.
fn write_level<R: Reference>(
    put: &mut Put<'_, R>,
    children: Vec<(u64, R)>,
    kind: &str,
    header: impl Fn(&mut Encoder, u64),
) -> Result<Vec<(u64, R)>> {
    let mut parents = Vec::new();
    for group in children.chunk_by(|left, right| left.0 / FANOUT == right.0 / FANOUT) {
        let number = group[0].0 / FANOUT;
        let slots: Vec<(u8, R)> = group
            .iter()
            .map(|&(child, reference)| ((child % FANOUT) as u8, reference))
            .collect();
        let mut encoder = Encoder::default();
        header(&mut encoder, number);
        encoder.slots(&slots);
        parents.push((number, put(kind, &encoder.0)?));
    }
    Ok(parents)
}

fn encode_record<R: Reference>(inode: u64, entry: &Entry, content: &Content<R>) -> Vec<u8> {
    let mut encoder = Encoder::default();
    encoder
        .u8((inode % INODES_PER_PAGE) as u8)
        .bytes(entry.name.as_bytes())
        .u64(entry.parent)
        .raw(&entry.mode.to_le_bytes())
        .u32(entry.uid)
        .u32(entry.gid)
        .raw(&entry.accessed.to_le_bytes())
        .raw(&entry.modified.to_le_bytes())
        .raw(&entry.changed.to_le_bytes());
    if entry.directory {
        encoder.u8(0);
        return encoder.0;
    }
    encoder.u8(1).u64(entry.size);
    match content {
        Content::Zeros => {
            encoder.u8(0);
        }
        Content::Inline(bytes) => {
            encoder.u8(1).bytes(bytes);
        }
        Content::Stored { levels, top } => top.encode(encoder.u8(2).u8(*levels)),
    }
    encoder.0
}

/// Writes the pages of a file index and returns its root in encoded form.
fn write_index<R: Reference>(
    put: &mut Put<'_, R>,
    records: &[(u64, Vec<u8>)],
    next_inode: u64,
) -> Result<Vec<u8>> {
    let mut pages = Vec::new();
    let same_page =
        |left: &(u64, _), right: &(u64, _)| left.0 / INODES_PER_PAGE == right.0 / INODES_PER_PAGE;
    for page in records.chunk_by(same_page) {
        let number = page[0].0 / INODES_PER_PAGE;
        let mut encoder = Encoder::default();
        encoder
            .u32(R::FORMAT)
            .u8(0)
            .u64(number)
            .u32(page.len() as u32);
        for (_, record) in page {
            encoder.raw(record);
        }
        pages.push((number, put("index", &encoder.0)?));
    }
    let mut level = 0;
    while pages.last().is_some_and(|&(number, _)| number >= FANOUT) {
        level += 1;
        pages = write_level(put, pages, "index", |encoder, number| {
            encoder.u32(R::FORMAT).u8(level).u64(number);
        })?;
    }
    let slots: Vec<(u8, R)> = pages
        .iter()
        .map(|&(number, reference)| (number as u8, reference))
        .collect();
    let mut root = Encoder::default();
    root.u64(next_inode).u8(level).slots(&slots);
    Ok(root.0)
}

struct Decoder<'a>(&'a [u8]);

impl<'a> Decoder<'a> {
    fn take(&mut self, length: usize) -> Result<&'a [u8]> {
        let (value, rest) = self
            .0
            .split_at_checked(length)
            .ok_or("a record is too short")?;
        self.0 = rest;
        Ok(value)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?
            .try_into()
            .map_err(|_| "a record is too short".into())
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(self.array::<1>()?[0])
    }

    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    fn i64(&mut self) -> Result<i64> {
        Ok(i64::from_le_bytes(self.array()?))
    }

    fn bytes(&mut self) -> Result<&'a [u8]> {
        let length = self.u32()?;
        self.take(length as usize)
    }

    fn text(&mut self) -> Result<String> {
        String::from_utf8(self.bytes()?.to_vec()).map_err(|_| "a record has invalid text".into())
    }

    fn option<T>(&mut self, value: impl FnOnce(&mut Self) -> Result<T>) -> Result<Option<T>> {
        match self.u8()? {
            0 => Ok(None),
            1 => value(self).map(Some),
            _ => Err("a record has an invalid option".into()),
        }
    }

    /// Children in strictly rising order.
    fn slots<R: Reference>(&mut self) -> Result<Vec<(u8, R)>> {
        let mut slots: Vec<(u8, R)> = Vec::new();
        for _ in 0..self.u32()? {
            let slot = self.u8()?;
            if slots.last().is_some_and(|&(last, _)| last >= slot) {
                return Err("the children of a record are out of order".into());
            }
            slots.push((slot, R::decode(self)?));
        }
        if slots.is_empty() {
            return Err("a record has no children".into());
        }
        Ok(slots)
    }

    fn expect(&mut self, value: u32) -> Result<()> {
        if self.u32()? != value {
            return Err("a record has a wrong version".into());
        }
        Ok(())
    }

    fn end(self) -> Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err("a record has bytes after its end".into())
        }
    }
}

/// Reads an object of the named kind.
type Get<'a, R> = dyn FnMut(&str, &R) -> Result<Vec<u8>> + 'a;

struct Record<R> {
    entry: Entry,
    content: Content<R>,
}

impl<R: Reference> Record<R> {
    fn decode(page: &mut Decoder<'_>) -> Result<Self> {
        let mut entry = Entry {
            name: page.text()?,
            parent: page.u64()?,
            directory: false,
            mode: u16::from_le_bytes(page.array()?),
            uid: page.u32()?,
            gid: page.u32()?,
            accessed: page.i64()?,
            modified: page.i64()?,
            changed: page.i64()?,
            size: 0,
            content: OldContent::None,
        };
        let mut content = Content::Zeros;
        match page.u8()? {
            0 => entry.directory = true,
            1 => {
                entry.size = page.u64()?;
                content = match page.u8()? {
                    0 => Content::Zeros,
                    1 => Content::Inline(page.bytes()?.to_vec()),
                    2 => Content::Stored {
                        levels: page.u8()?,
                        top: R::decode(page)?,
                    },
                    _ => return Err("a record has unknown contents".into()),
                };
            }
            _ => return Err("a record has an unknown type".into()),
        }
        if let Content::Inline(bytes) = &content
            && (bytes.is_empty()
                || bytes.len() > 256
                || bytes.len() as u64 > entry.size
                || bytes.last() == Some(&0))
        {
            return Err("the short contents of a record are wrong".into());
        }
        Ok(Self { entry, content })
    }
}

struct Index<R> {
    next_inode: u64,
    records: BTreeMap<u64, Record<R>>,
}

impl<R: Reference> Index<R> {
    /// Reads the root from the end of `parent`, then all pages.
    fn read(mut parent: Decoder<'_>, get: &mut Get<'_, R>) -> Result<Self> {
        let mut index = Self {
            next_inode: parent.u64()?,
            records: BTreeMap::new(),
        };
        let level = parent.u8()?;
        let pages = parent.slots()?;
        parent.end()?;
        if level > 0 && pages.last().is_none_or(|&(slot, _)| slot == 0) {
            return Err("the file index has a needless level".into());
        }
        for (slot, page) in pages {
            index.read_page(&page, level, u64::from(slot), get)?;
        }
        let entries = index.entries();
        check_tree(&entries, index.next_inode)
            .map_err(|error| format!("the file index is wrong: {error}"))?;
        Ok(index)
    }

    fn entries(&self) -> BTreeMap<u64, Entry> {
        self.records
            .iter()
            .map(|(&inode, record)| (inode, record.entry.clone()))
            .collect()
    }

    fn read_page(&mut self, page: &R, level: u8, number: u64, get: &mut Get<'_, R>) -> Result<()> {
        let page = get("index", page)?;
        let mut page = Decoder(&page);
        page.expect(R::FORMAT)?;
        if page.u8()? != level || page.u64()? != number {
            return Err("an index page is in the wrong place".into());
        }
        if level > 0 {
            let children = page.slots()?;
            page.end()?;
            for (slot, child) in children {
                self.read_page(&child, level - 1, number * 256 + u64::from(slot), get)?;
            }
            return Ok(());
        }
        let count = page.u32()?;
        for _ in 0..count {
            let slot = page.u8()?;
            let inode = number * 128 + u64::from(slot);
            if slot >= 128
                || self
                    .records
                    .last_key_value()
                    .is_some_and(|(&last, _)| last >= inode)
            {
                return Err("an index page is out of order".into());
            }
            self.records.insert(inode, Record::decode(&mut page)?);
        }
        if count == 0 {
            return Err("an index page is empty".into());
        }
        page.end()
    }
}

/// Lists the stored chunks of a file in ascending order.
fn read_tree<R: Reference>(
    get: &mut Get<'_, R>,
    top: R,
    levels: u8,
    size: u64,
) -> Result<Vec<(u64, R)>> {
    fn walk<R: Reference>(
        get: &mut Get<'_, R>,
        node: R,
        level: u8,
        first: u64,
        chunks: &mut Vec<(u64, R)>,
    ) -> Result<()> {
        if level == 0 {
            chunks.push((first, node));
            return Ok(());
        }
        let node = get("tree", &node)?;
        let mut node = Decoder(&node);
        node.expect(R::FORMAT)?;
        if node.u8()? != level {
            return Err("a chunk list is in the wrong place".into());
        }
        let children = node.slots()?;
        node.end()?;
        for (slot, child) in children {
            let number = first + (u64::from(slot) << (8 * (u32::from(level) - 1)));
            walk(get, child, level - 1, number, chunks)?;
        }
        Ok(())
    }

    // 64-bit sizes have at most 2^42 chunks of 4 MiB.
    if levels > 6 {
        return Err("a chunk list has too many levels".into());
    }
    let mut chunks = Vec::new();
    walk(get, top, levels, 0, &mut chunks)?;
    let last = chunks.last().map_or(0, |&(last, _)| last);
    if levels > 0 && last < 1 << (8 * (u32::from(levels) - 1)) {
        return Err("a chunk list has a needless level".into());
    }
    if size == 0 || last > (size - 1) / CHUNK as u64 {
        return Err("it has data after its end".into());
    }
    Ok(chunks)
}

// ---------------------------------------------------------------------------
// Encryption of format 4
// ---------------------------------------------------------------------------

/// Every page of a message is encrypted alone and followed by its tag.
const PAGE: usize = 64 * 1024;

fn derive(secret: &Key, store_id: &[u8; 16], purpose: &[&[u8]]) -> Key {
    let mut key = [0; 32];
    hkdf::Hkdf::<sha2::Sha256>::new(Some(store_id), secret)
        .expand(&purpose.concat(), &mut key)
        .expect("HKDF can always give 32 bytes");
    key
}

fn save_key(key: &Key, store_id: &[u8; 16], save: &SaveId) -> Key {
    derive(
        key,
        store_id,
        &[
            b"zerotrust-drive v4 save",
            &save.number.to_le_bytes(),
            &save.id,
        ],
    )
}

/// The key of a save is used for no other file, so page numbers are enough.
fn page_nonce(number: u64, last: bool) -> [u8; 12] {
    let mut nonce = [0; 12];
    nonce[3..11].copy_from_slice(&number.to_be_bytes());
    nonce[11] = last.into();
    nonce
}

fn seal_v4(key: &Key, nonce: [u8; 12], label: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    aes_gcm::Aes256Gcm::new(key.into())
        .encrypt(
            &nonce.into(),
            Payload {
                msg: plaintext,
                aad: label,
            },
        )
        .map_err(|_| "encryption failed".into())
}

fn open_v4(key: &Key, nonce: [u8; 12], label: &[u8], wire: &[u8]) -> Option<Vec<u8>> {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    aes_gcm::Aes256Gcm::new(key.into())
        .decrypt(
            &nonce.into(),
            Payload {
                msg: wire,
                aad: label,
            },
        )
        .ok()
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyFile {
    format_version: u32,
    cipher: String,
    algorithm: String,
    salt: [u8; 16],
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
    store_id: [u8; 16],
    passphrase_check: Key,
    locked_data_key: Vec<u8>,
}

const PASSPHRASE_CHECK: &[u8] = b"zerotrust-drive v4 passphrase check";
const LOCK: &[u8] = b"zerotrust-drive v4 lock";

impl KeyFile {
    /// Ties the locked key to every other value of the file.
    fn label(&self) -> Vec<u8> {
        let mut label = Encoder(b"zerotrust-drive v4 key file".to_vec());
        label
            .u32(self.format_version)
            .bytes(self.cipher.as_bytes())
            .bytes(self.algorithm.as_bytes())
            .bytes(&self.salt)
            .u32(self.m_cost)
            .u32(self.t_cost)
            .u32(self.p_cost)
            .raw(&self.store_id)
            // This key file replaces no other one.
            .u32(0);
        label.0
    }
}

fn lock_key(passphrase: &str, costs: Costs, key: &Key, store_id: [u8; 16]) -> Result<Vec<u8>> {
    let salt = random()?;
    let costs = Costs {
        memory: costs.memory.max(DEFAULT_COSTS.memory),
        passes: costs.passes.max(DEFAULT_COSTS.passes),
        lanes: costs.lanes.max(DEFAULT_COSTS.lanes),
    };
    let passphrase_key = derive_key(passphrase, &salt, costs)?;
    let mut file = KeyFile {
        format_version: 3,
        cipher: "aes-256-gcm".into(),
        algorithm: "argon2id".into(),
        salt,
        m_cost: costs.memory,
        t_cost: costs.passes,
        p_cost: costs.lanes,
        store_id,
        passphrase_check: derive(&passphrase_key, &store_id, &[PASSPHRASE_CHECK]),
        locked_data_key: Vec::new(),
    };
    // The salt is new, so this key locks nothing else.
    let lock = derive(&passphrase_key, &store_id, &[LOCK]);
    file.locked_data_key = seal_v4(&lock, [0; 12], &file.label(), key)?;
    serde_json::to_vec_pretty(&file).map_err(|error| format!("cannot write the key file: {error}"))
}

// ---------------------------------------------------------------------------
// Writing format 4
// ---------------------------------------------------------------------------

const NAMESPACE: &str = "_zdrive-v4";
const SAVES: &str = "saves";
/// A save file gets no more objects once it has this size.
const SAVE_BYTES: u64 = 64 << 20;
/// How many ids of earlier saves a history page holds.
const IDS_PER_PAGE: usize = 256;
/// How many history pages the next level combines.
const PAGES_PER_PAGE: usize = 64;

/// Receives the files of the new store. Without a directory it only counts.
///
/// The data is spread over several saves, because later versions of the drive
/// replace whole files. Every save but the last describes an empty drive.
struct Target {
    directory: Option<PathBuf>,
    key: Key,
    store_id: [u8; 16],
    save_bytes: u64,
    /// The index record of the root directory.
    root: Vec<u8>,
    save: OpenSave,
    /// The ids of the last saves that no history page lists yet.
    recent: Vec<[u8; 16]>,
    /// For each level, the history pages that no higher page lists yet.
    pages: Vec<Vec<Place>>,
    written: Vec<PathBuf>,
    /// Space for all files so far, in blocks of 4 KiB.
    space: u64,
}

struct OpenSave {
    id: SaveId,
    key: Key,
    file: Option<File>,
    path: PathBuf,
    /// Bytes that are not encrypted yet: at least one, once there are any,
    /// because only the end of the file shows which page is the last.
    buffer: Vec<u8>,
    pages: u64,
    length: u64,
    holds_objects: bool,
}

impl Target {
    fn new(directory: Option<&Path>, save_bytes: u64, root: &Entry) -> Result<Self> {
        if let Some(directory) = directory {
            for path in [
                directory.join(NAMESPACE),
                directory.join(NAMESPACE).join(SAVES),
            ] {
                fs::DirBuilder::new()
                    .mode(0o700)
                    .create(&path)
                    .map_err(|error| format!("cannot create {}: {error}", path.display()))?;
                step("directory created");
            }
        }
        let key = random()?;
        let store_id = random()?;
        Ok(Self {
            save: OpenSave::create(directory, &key, &store_id, 1)?,
            directory: directory.map(Path::to_path_buf),
            key,
            store_id,
            save_bytes,
            root: encode_record(ROOT_INODE, root, &Content::<Place>::Zeros),
            recent: Vec::new(),
            pages: Vec::new(),
            written: Vec::new(),
            space: 0,
        })
    }

    fn put(&mut self, object: &[u8]) -> Result<Place> {
        if self.save.holds_objects && self.save.length + object.len() as u64 > self.save_bytes {
            self.next_save()?;
        }
        self.save.holds_objects = true;
        self.save.append(object)
    }

    /// Writes the index and with it the last save.
    fn finish(&mut self, records: &[(u64, Vec<u8>)], next_inode: u64) -> Result<()> {
        let index = write_index(&mut |_, object| self.put(object), records, next_inode)?;
        self.finish_save(&index)
    }

    fn next_save(&mut self) -> Result<()> {
        let empty_drive = [(ROOT_INODE, self.root.clone())];
        let save = &mut self.save;
        let index = write_index(
            &mut |_, object| save.append(object),
            &empty_drive,
            ROOT_INODE + 1,
        )?;
        self.finish_save(&index)?;

        let SaveId { number, id } = self.save.id;
        self.save = OpenSave::create(
            self.directory.as_deref(),
            &self.key,
            &self.store_id,
            number + 1,
        )?;
        self.recent.push(id);
        if self.recent.len() < IDS_PER_PAGE {
            return Ok(());
        }
        let mut covered = IDS_PER_PAGE as u64;
        let mut page = Encoder::default();
        page.u32(Place::FORMAT)
            .u8(0)
            .u64(number / covered - 1)
            .u32(self.recent.len() as u32)
            .raw(self.recent.as_flattened());
        self.recent.clear();
        for level in 0.. {
            let place = self.save.append(&page.0)?;
            if self.pages.len() == level {
                self.pages.push(Vec::new());
            }
            self.pages[level].push(place);
            if self.pages[level].len() < PAGES_PER_PAGE {
                break;
            }
            covered *= PAGES_PER_PAGE as u64;
            page = Encoder::default();
            page.u32(Place::FORMAT)
                .u8(level as u8 + 1)
                .u64(number / covered - 1);
            encode_places(&mut page, &self.pages[level]);
            self.pages[level].clear();
        }
        Ok(())
    }

    fn finish_save(&mut self, index: &[u8]) -> Result<()> {
        let mut record = Encoder::default();
        record
            .u32(Place::FORMAT)
            .raw(&self.store_id)
            .u64(self.save.id.number)
            .u32(self.recent.len() as u32)
            .raw(self.recent.as_flattened())
            .u32(self.pages.len() as u32);
        for pages in &self.pages {
            encode_places(&mut record, pages);
        }
        record.raw(index);
        let length = record.0.len() as u32;
        record.u32(length);
        self.space += blocks(self.save.finish(&record.0)?);
        if self.directory.is_some() {
            self.written.push(self.save.path.clone());
            step("save written");
        }
        Ok(())
    }

    fn put_file(&mut self, name: &str, bytes: &[u8]) -> Result<()> {
        self.space += blocks(bytes.len() as u64);
        if let Some(directory) = &self.directory {
            let path = directory.join(name);
            create_file(&path)?
                .write_all(bytes)
                .map_err(|error| format!("cannot write {}: {error}", path.display()))?;
            self.written.push(path);
            step("file written");
        }
        Ok(())
    }

    fn sync(&self) -> Result<()> {
        let Some(directory) = &self.directory else {
            return Ok(());
        };
        for path in &self.written {
            sync_file(path)?;
        }
        step("files synced");
        sync_directory(&directory.join(NAMESPACE).join(SAVES))?;
        sync_directory(&directory.join(NAMESPACE))?;
        sync_directory(directory)
    }
}

impl OpenSave {
    fn create(
        directory: Option<&Path>,
        key: &Key,
        store_id: &[u8; 16],
        number: u64,
    ) -> Result<Self> {
        let id = SaveId {
            number,
            id: random()?,
        };
        let mut save = Self {
            id,
            key: save_key(key, store_id, &id),
            file: None,
            path: PathBuf::new(),
            buffer: Vec::new(),
            pages: 0,
            length: 0,
            holds_objects: false,
        };
        if let Some(directory) = directory {
            save.path = directory.join(NAMESPACE).join(SAVES).join(id.file_name());
            save.file = Some(create_file(&save.path)?);
            step("save created");
        }
        Ok(save)
    }

    fn append(&mut self, object: &[u8]) -> Result<Place> {
        let too_long = |_| "a save file became too long".to_string();
        let place = Place {
            save: self.id,
            offset: self.length.try_into().map_err(too_long)?,
            length: object.len().try_into().map_err(too_long)?,
        };
        self.length += object.len() as u64;
        self.buffer.extend_from_slice(object);
        let complete = self.buffer.len().saturating_sub(1) / PAGE * PAGE;
        let rest = self.buffer.split_off(complete);
        let pages = std::mem::replace(&mut self.buffer, rest);
        self.write_pages(&pages, false)?;
        Ok(place)
    }

    /// Adds the save record and returns the length of the file.
    fn finish(&mut self, record: &[u8]) -> Result<u64> {
        self.append(record)?;
        let last = std::mem::take(&mut self.buffer);
        self.write_pages(&last, true)?;
        self.file = None;
        Ok(self.length + self.pages * TAG as u64)
    }

    fn write_pages(&mut self, plaintext: &[u8], last: bool) -> Result<()> {
        for page in plaintext.chunks(PAGE) {
            if let Some(file) = &mut self.file {
                let wire = seal_v4(&self.key, page_nonce(self.pages, last), b"", page)?;
                file.write_all(&wire)
                    .map_err(|error| format!("cannot write {}: {error}", self.path.display()))?;
            }
            self.pages += 1;
        }
        Ok(())
    }
}

fn encode_places(encoder: &mut Encoder, places: &[Place]) {
    encoder.u32(places.len() as u32);
    for place in places {
        place.encode(encoder);
    }
}

fn create_file(path: &Path) -> Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|error| format!("cannot create {}: {error}", path.display()))
}

fn blocks(bytes: u64) -> u64 {
    bytes.next_multiple_of(4096)
}

// ---------------------------------------------------------------------------
// Reading format 4 back. Shares only key derivation with the writer
// ---------------------------------------------------------------------------

struct NewStore {
    directory: PathBuf,
    saves: Vec<NewSave>,
    next_inode: u64,
    records: BTreeMap<u64, Record<Place>>,
    /// Everything that was read so far.
    used: RefCell<BTreeSet<Place>>,
    /// The page that was read last. Most objects are small and side by side.
    page: RefCell<Option<NewPage>>,
}

struct NewSave {
    id: SaveId,
    key: Key,
    /// Length of the plaintext.
    length: u64,
    /// Length of the part before the save record.
    objects: u64,
}

struct NewPage {
    save: u64,
    file: File,
    number: u64,
    bytes: Vec<u8>,
}

impl NewStore {
    fn open(path: &Path, passphrase: &str) -> Result<Self> {
        let key_file: KeyFile = parse(
            "the new key file",
            &read_bounded(&path.join("_kdf.json"), MAX_KEY_FILE)?,
        )?;
        let costs = Costs {
            memory: key_file.m_cost,
            passes: key_file.t_cost,
            lanes: key_file.p_cost,
        };
        let store_id = key_file.store_id;
        let passphrase_key = derive_key(passphrase, &key_file.salt, costs)?;
        if derive(&passphrase_key, &store_id, &[PASSPHRASE_CHECK]) != key_file.passphrase_check {
            return Err("the new key file has a wrong passphrase check".into());
        }
        let lock = derive(&passphrase_key, &store_id, &[LOCK]);
        let key = open_v4(&lock, [0; 12], &key_file.label(), &key_file.locked_data_key)
            .and_then(|key| Key::try_from(key).ok())
            .ok_or("the new key file cannot be opened")?;

        if names_in(&path.join(NAMESPACE))? != [SAVES] {
            return Err("the new store has unknown files".into());
        }
        let directory = path.join(NAMESPACE).join(SAVES);
        let mut store = Self {
            saves: Vec::new(),
            directory,
            next_inode: 0,
            records: BTreeMap::new(),
            used: RefCell::default(),
            page: RefCell::new(None),
        };
        for name in names_in(&store.directory)? {
            let number = store.saves.len() as u64 + 1;
            let id = name
                .strip_prefix(&format!("{number:020}-"))
                .and_then(unhex)
                .ok_or("a new save is missing or has a wrong name")?;
            let id = SaveId { number, id };
            let path = store.directory.join(&name);
            let length = fs::symlink_metadata(&path)
                .map_err(|error| at(&path, error))?
                .len();
            store.saves.push(NewSave {
                id,
                key: save_key(&key, &store_id, &id),
                length: length - length.div_ceil((PAGE + TAG) as u64) * TAG as u64,
                objects: 0,
            });
        }
        let mut checked = HashSet::new();
        for number in 0..store.saves.len() {
            let index = store.read_save(number, &store_id, &mut checked)?;
            if number + 1 < store.saves.len() {
                if index.records.len() != 1 || index.next_inode != 2 {
                    return Err("an unfinished state of the new store has files".into());
                }
            } else {
                store.next_inode = index.next_inode;
                store.records = index.records;
            }
        }
        if store.records.is_empty() {
            return Err("the new store has no saves".into());
        }
        Ok(store)
    }

    fn read_save(
        &mut self,
        number: usize,
        store_id: &[u8; 16],
        checked: &mut HashSet<Place>,
    ) -> Result<Index<Place>> {
        let save = &self.saves[number];
        let end = save.length.checked_sub(4).ok_or("a new save is empty")?;
        let length = self.read_range(save, end, 4)?;
        let length = Decoder(&length).u32()?;
        let start = end
            .checked_sub(length.into())
            .ok_or("a new save record is too long")?;
        let record = self.read_range(save, start, length as usize)?;
        self.saves[number].objects = start;

        let mut record = Decoder(&record);
        record.expect(4)?;
        if record.array::<16>()? != *store_id || record.u64()? != number as u64 + 1 {
            return Err("a new save record is in the wrong file".into());
        }
        // The saves before this one: `number` of them.
        let paged = number / 256;
        if record.u32()? as usize != number % 256 {
            return Err("a new save lists a wrong number of earlier saves".into());
        }
        for earlier in &self.saves[paged * 256..number] {
            if record.array()? != earlier.id.id {
                return Err("a new save names a wrong earlier save".into());
            }
        }
        let mut lists = Vec::new();
        for _ in 0..record.u32()? {
            let mut places = Vec::new();
            for _ in 0..record.u32()? {
                places.push(Place::decode(&mut record)?);
            }
            lists.push(places);
        }
        // Pages of all levels together, oldest first.
        let mut covered = 0;
        for (level, places) in lists.iter().enumerate().rev() {
            for &place in places {
                covered = self.check_history(place, level, covered, checked)?;
            }
            if places.len() > 63 {
                return Err("a new save lists too many history pages".into());
            }
        }
        if covered != paged || lists.last().is_some_and(Vec::is_empty) {
            return Err("a new save lists wrong history pages".into());
        }
        Index::read(record, &mut |kind, place| self.object(kind, place))
    }

    /// Checks a history page that starts at the id page `first`, and returns
    /// the id page after it.
    fn check_history(
        &self,
        place: Place,
        level: usize,
        first: usize,
        checked: &mut HashSet<Place>,
    ) -> Result<usize> {
        let wrong = "a history page of the new store is wrong";
        let covers = 64_usize.checked_pow(level as u32).ok_or(wrong)?;
        if !checked.insert(place) {
            return Ok(first + covers);
        }
        let page = self.object("history", &place)?;
        let mut page = Decoder(&page);
        page.expect(4)?;
        if usize::from(page.u8()?) != level || page.u64()? != (first / covers) as u64 {
            return Err(wrong.into());
        }
        if level == 0 {
            let saves = self.saves.get(first * 256..(first + 1) * 256);
            let saves = saves.filter(|_| page.u32() == Ok(256)).ok_or(wrong)?;
            for save in saves {
                if page.array()? != save.id.id {
                    return Err(wrong.into());
                }
            }
        } else {
            if page.u32()? != 64 {
                return Err(wrong.into());
            }
            let mut next = first;
            for _ in 0..64 {
                next = self.check_history(Place::decode(&mut page)?, level - 1, next, checked)?;
            }
        }
        page.end()?;
        Ok(first + covers)
    }

    fn object(&self, kind: &str, place: &Place) -> Result<Vec<u8>> {
        let limit = match kind {
            "data" => CHUNK,
            "index" => 256 * 1024,
            _ => 64 * 1024,
        };
        let end = u64::from(place.offset) + u64::from(place.length);
        let save = place
            .save
            .number
            .checked_sub(1)
            .and_then(|number| self.saves.get(number as usize))
            .filter(|save| save.id == place.save && end <= save.objects)
            .ok_or("the new store refers to something that it does not hold")?;
        if place.length == 0 || place.length as usize > limit {
            return Err(format!("a new {kind} object has a wrong length"));
        }
        self.used.borrow_mut().insert(*place);
        self.read_range(save, place.offset.into(), place.length as usize)
    }

    fn read_range(&self, save: &NewSave, offset: u64, length: usize) -> Result<Vec<u8>> {
        let mut bytes = Vec::with_capacity(length);
        while bytes.len() < length {
            let position = offset + bytes.len() as u64;
            let number = position / 65_536;
            let start = (position % 65_536) as usize;
            let mut cache = self.page.borrow_mut();
            let page = match cache.take() {
                Some(page) if page.save == save.id.number && page.number == number => page,
                last => self.read_page(save, number, last)?,
            };
            let available = page
                .bytes
                .get(start..)
                .filter(|rest| !rest.is_empty())
                .ok_or("a new save is too short")?;
            let take = available.len().min(length - bytes.len());
            bytes.extend_from_slice(&available[..take]);
            *cache = Some(page);
        }
        Ok(bytes)
    }

    fn read_page(&self, save: &NewSave, number: u64, last: Option<NewPage>) -> Result<NewPage> {
        let path = self.directory.join(save.id.file_name());
        let file = match last {
            Some(page) if page.save == save.id.number => page.file,
            _ => File::open(&path).map_err(|error| at(&path, error))?,
        };
        let start = number * 65_536;
        let length = save.length.saturating_sub(start).min(65_536) as usize;
        let mut wire = vec![0; length + 16];
        file.read_exact_at(&mut wire, number * 65_552)
            .map_err(|error| at(&path, error))?;
        let mut nonce = [0; 12];
        nonce[3..11].copy_from_slice(&number.to_be_bytes());
        nonce[11] = u8::from(start + 65_536 >= save.length);
        let bytes = open_v4(&save.key, nonce, b"", &wire)
            .ok_or_else(|| format!("{} was not written correctly", path.display()))?;
        Ok(NewPage {
            save: save.id.number,
            file,
            number,
            bytes,
        })
    }

    /// Reads a whole file.
    fn content_digest(&self, record: &Record<Place>) -> Result<[u8; 32]> {
        let size = record.entry.size;
        let mut digest = ContentDigest::new(size);
        match &record.content {
            Content::Zeros => {}
            Content::Inline(bytes) => digest.add(0, bytes),
            Content::Stored { levels, top } => {
                let get = &mut |kind: &str, place: &Place| self.object(kind, place);
                for (number, place) in read_tree(get, *top, *levels, size)? {
                    let bytes = self.object("data", &place)?;
                    if bytes.last() == Some(&0) || bytes.len() as u64 > size - number * CHUNK as u64
                    {
                        return Err("a new chunk does not fit its file".into());
                    }
                    digest.add(number, &bytes);
                }
            }
        }
        Ok(digest.finish())
    }

    /// After all files were read: every byte of every save must have been one
    /// of the objects in use or the save record, and none of them two.
    fn check_all_bytes_are_used(&self) -> Result<()> {
        let mut ends = vec![0; self.saves.len()];
        for place in self.used.borrow().iter() {
            let end = &mut ends[place.save.number as usize - 1];
            if u64::from(place.offset) != *end {
                return Err("the new store has unused or shared bytes".into());
            }
            *end += u64::from(place.length);
        }
        if ends.iter().ne(self.saves.iter().map(|save| &save.objects)) {
            return Err("the new store has unused bytes".into());
        }
        Ok(())
    }
}

/// The names in a directory, sorted.
fn names_in(directory: &Path) -> Result<Vec<String>> {
    let mut names = fs::read_dir(directory)
        .and_then(|entries| {
            entries
                .map(|entry| Ok(entry?.file_name().to_string_lossy().into_owned()))
                .collect::<std::io::Result<Vec<_>>>()
        })
        .map_err(|error| at(directory, error))?;
    names.sort();
    Ok(names)
}

// ---------------------------------------------------------------------------
// Files and directories
// ---------------------------------------------------------------------------

fn at(path: &Path, error: io::Error) -> String {
    format!("{}: {error}", path.display())
}

/// `STORE` with a suffix, in the same directory.
fn beside(store: &Path, suffix: &str) -> PathBuf {
    let mut path = store.as_os_str().to_os_string();
    path.push(suffix);
    path.into()
}

/// A dangling link exists as well.
fn exists(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(at(path, error)),
    }
}

/// Reads a file that must be a regular one and not larger than `limit`.
fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|error| at(path, error))?;
    let metadata = file.metadata().map_err(|error| at(path, error))?;
    if !metadata.is_file() || metadata.len() > limit {
        return Err(format!("{} is not a valid store file", path.display()));
    }
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(metadata.len() as usize)
        .map_err(|_| format!("{} does not fit into memory", path.display()))?;
    file.read_to_end(&mut bytes)
        .map_err(|error| at(path, error))?;
    if bytes.len() as u64 > limit {
        return Err(format!("{} is not a valid store file", path.display()));
    }
    Ok(bytes)
}

/// Takes the lock that zerotrust-drive itself holds while it uses a store.
fn lock(store: &Path) -> Result<File> {
    let identity = fs::metadata(store).map_err(|error| at(store, error))?;
    // SAFETY: `geteuid` has no preconditions.
    let user = unsafe { libc::geteuid() };
    let private = format!("zerotrust-drive-locks-{user}");
    let mut candidates = vec![
        Path::new("/tmp").join(&private),
        Path::new("/var/tmp").join(&private),
        std::env::temp_dir().join(&private),
    ];
    if let Some(home) = std::env::var_os("HOME") {
        candidates.push(Path::new(&home).join(".cache/zerotrust-drive/locks"));
    }
    let directory = candidates
        .into_iter()
        .find(|directory| {
            let _ = fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(directory);
            fs::symlink_metadata(directory)
                .is_ok_and(|metadata| metadata.is_dir() && metadata.uid() == user)
                && fs::canonicalize(directory).is_ok_and(|path| !path.starts_with(store))
        })
        .ok_or("no private directory for lock files")?;
    let path = directory.join(format!(
        "fs-{:016x}-{:016x}.lock",
        identity.dev(),
        identity.ino()
    ));
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)
        .map_err(|error| at(&path, error))?;
    // SAFETY: the descriptor belongs to `file`, which is open.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let error = io::Error::last_os_error();
        return Err(if error.kind() == io::ErrorKind::WouldBlock {
            format!(
                "{} is in use by zerotrust-drive or another upgrade. Unmount it, stop its \
                 background service and run this again",
                store.display()
            )
        } else {
            at(&path, error)
        });
    }
    Ok(file)
}

/// Only an unfinished new store may have the temporary name.
fn check_leftover_work(work: &Path) -> Result<()> {
    if !exists(work)? {
        return Ok(());
    }
    let ours = ["_kdf.json", NAMESPACE, "_probe-a", "_probe-b", ".DS_Store"];
    let is_ours = fs::symlink_metadata(work).is_ok_and(|metadata| metadata.is_dir())
        && fs::read_dir(work)
            .map_err(|error| at(work, error))?
            .all(|entry| {
                entry.is_ok_and(|entry| ours.iter().any(|name| entry.file_name() == *name))
            })
        && (!exists(&work.join("_kdf.json"))? || detect(work).is_ok_and(|format| format.is_none()));
    if is_ours {
        Ok(())
    } else {
        Err(format!(
            "{} is not an unfinished upgrade; move it away first",
            work.display()
        ))
    }
}

fn discard_work(work: &Path) -> Result<()> {
    check_leftover_work(work)?;
    if exists(work)? {
        fs::remove_dir_all(work).map_err(|error| at(work, error))?;
    }
    Ok(())
}

enum Rename {
    /// Both paths exist and trade places in one step.
    Exchange,
    /// Fails if the target exists.
    KeepExisting,
}

fn rename_with(from: &Path, to: &Path, how: Rename) -> io::Result<()> {
    let from = CString::new(from.as_os_str().as_bytes())?;
    let to = CString::new(to.as_os_str().as_bytes())?;
    #[cfg(target_os = "macos")]
    // SAFETY: both arguments are NUL-terminated strings that outlive the call.
    let result = unsafe {
        let flag = match how {
            Rename::Exchange => libc::RENAME_SWAP,
            Rename::KeepExisting => libc::RENAME_EXCL,
        };
        libc::renamex_np(from.as_ptr(), to.as_ptr(), flag)
    };
    #[cfg(target_os = "linux")]
    // SAFETY: both arguments are NUL-terminated strings that outlive the call.
    let result = unsafe {
        let flag = match how {
            Rename::Exchange => libc::RENAME_EXCHANGE,
            Rename::KeepExisting => libc::RENAME_NOREPLACE,
        };
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            from.as_ptr(),
            libc::AT_FDCWD,
            to.as_ptr(),
            flag,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Finds out before the long part whether this disk can exchange directories.
fn check_exchange(work: &Path) -> Result<()> {
    let probes = [work.join("_probe-a"), work.join("_probe-b")];
    for probe in &probes {
        fs::create_dir(probe).map_err(|error| at(probe, error))?;
    }
    let result = rename_with(&probes[0], &probes[1], Rename::Exchange);
    for probe in &probes {
        fs::remove_dir(probe).map_err(|error| at(probe, error))?;
    }
    result.map_err(|error| {
        let _ = fs::remove_dir(work);
        format!(
            "this disk cannot exchange two directories in one step ({error}). Copy the store to \
             another disk, upgrade it there and copy it back"
        )
    })
}

/// On macOS a plain `fsync` hands the bytes to the disk; the last
/// `sync_directory` then makes the disk store everything it was given.
fn sync_file(path: &Path) -> Result<()> {
    let file = File::open(path).map_err(|error| at(path, error))?;
    // SAFETY: the descriptor belongs to `file`, which is open.
    if unsafe { libc::fsync(file.as_raw_fd()) } != 0 {
        return Err(at(path, io::Error::last_os_error()));
    }
    Ok(())
}

fn sync_directory(path: &Path) -> Result<()> {
    let directory = File::open(path).map_err(|error| at(path, error))?;
    match directory.sync_all() {
        // Some network disks know only the plain form.
        Err(error)
            if matches!(
                error.raw_os_error(),
                Some(libc::ENOTSUP | libc::EINVAL | libc::ENOTTY)
            ) =>
        {
            sync_file(path)
        }
        result => result.map_err(|error| at(path, error)),
    }
}

fn free_space(path: &Path) -> Result<u64> {
    let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|error| error.to_string())?;
    // SAFETY: `statvfs` is plain data, and the call only writes to it.
    let info = unsafe {
        let mut info: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(c_path.as_ptr(), &mut info) != 0 {
            return Err(at(path, io::Error::last_os_error()));
        }
        info
    };
    #[allow(clippy::unnecessary_cast, reason = "the types differ between systems")]
    Ok((info.f_bavail as u64).saturating_mul(info.f_frsize as u64))
}

fn human(bytes: u64) -> String {
    match bytes {
        0..10_000_000 => format!("{} KB", bytes.div_ceil(1000)),
        10_000_000..10_000_000_000 => format!("{} MB", bytes.div_ceil(1_000_000)),
        _ => format!("{} GB", bytes.div_ceil(1_000_000_000)),
    }
}

/// Prints a line every ten seconds.
struct Progress {
    total: usize,
    done: usize,
    next: Instant,
}

impl Progress {
    fn new(total: usize) -> Self {
        Self {
            total,
            done: 0,
            next: Instant::now() + Duration::from_secs(10),
        }
    }

    fn advance(&mut self) {
        self.done += 1;
        if Instant::now() >= self.next {
            println!("  {} of {} files and directories", self.done, self.total);
            self.next = Instant::now() + Duration::from_secs(10);
        }
    }
}

// ---------------------------------------------------------------------------
// Passphrase
// ---------------------------------------------------------------------------

fn read_passphrase() -> Result<String> {
    if let Some(passphrase) = std::env::var_os("ZEROTRUST_PASSPHRASE") {
        return passphrase
            .into_string()
            .map_err(|_| "ZEROTRUST_PASSPHRASE is not UTF-8".into());
    }
    let mut terminal = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|_| "no terminal to ask for the passphrase; set ZEROTRUST_PASSPHRASE")?;
    let _echo = EchoOff::new(terminal.as_raw_fd())?;
    let mut line = Vec::new();
    terminal
        .write_all(b"Passphrase of the store: ")
        .and_then(|()| {
            io::BufRead::read_until(&mut io::BufReader::new(&terminal), b'\n', &mut line)
        })
        .map_err(|error| format!("cannot read the passphrase: {error}"))?;
    if line.pop_if(|byte| *byte == b'\n').is_none() {
        return Err("no passphrase given".into());
    }
    String::from_utf8(line).map_err(|_| "the passphrase is not UTF-8".into())
}

/// Hides what is typed, and shows it again even if Ctrl-C ends the script.
struct EchoOff;

static mut TERMINAL: Option<(i32, libc::termios)> = None;
const SIGNALS: [i32; 4] = [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGQUIT];

extern "C" fn restore_and_die(signal: i32) {
    // SAFETY: these calls are allowed in a signal handler, and `TERMINAL` is
    // written only while the handler is not installed.
    unsafe {
        restore_terminal();
        libc::signal(signal, libc::SIG_DFL);
        libc::raise(signal);
    }
}

/// # Safety
/// `TERMINAL` must not be written at the same time.
unsafe fn restore_terminal() {
    // SAFETY: the caller rules out a concurrent write.
    unsafe {
        if let Some((terminal, settings)) = (&raw const TERMINAL).read() {
            libc::tcsetattr(terminal, libc::TCSANOW, &settings);
        }
    }
}

impl EchoOff {
    fn new(terminal: i32) -> Result<Self> {
        // SAFETY: the script has one thread, `termios` is plain data, and the
        // handler is installed after `TERMINAL` is complete.
        unsafe {
            let mut settings: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(terminal, &mut settings) != 0 {
                return Err(format!(
                    "cannot read the terminal: {}",
                    io::Error::last_os_error()
                ));
            }
            TERMINAL = Some((terminal, settings));
            for signal in SIGNALS {
                libc::signal(signal, restore_and_die as *const () as libc::sighandler_t);
            }
            settings.c_lflag &= !libc::ECHO;
            settings.c_lflag |= libc::ECHONL;
            libc::tcsetattr(terminal, libc::TCSAFLUSH, &settings);
        }
        Ok(Self)
    }
}

impl Drop for EchoOff {
    fn drop(&mut self) {
        // SAFETY: the script has one thread.
        unsafe {
            restore_terminal();
            for signal in SIGNALS {
                libc::signal(signal, libc::SIG_DFL);
            }
        }
    }
}

/// Tests stop the script here. It does nothing otherwise.
#[cfg(not(test))]
fn step(_name: &str) {}

#[cfg(test)]
use tests::step;

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::process::ExitStatusExt;
    use std::process::Command;
    use std::sync::atomic::{AtomicU32, Ordering};

    const PASSPHRASE: &str = "format-fixture-passphrase";
    const OLD_PASSPHRASE: &str = "old stores passphrase";
    const FIXTURES: [(&str, &str); 4] = [
        ("v0", OLD_PASSPHRASE),
        ("v1", PASSPHRASE),
        ("v2", PASSPHRASE),
        ("v3", PASSPHRASE),
    ];

    /// Kills the process at the step whose number `UPGRADE_TEST_KILL_AT` holds.
    pub(super) fn step(_name: &str) {
        static STEPS: AtomicU32 = AtomicU32::new(0);
        let Some(limit) = std::env::var_os("UPGRADE_TEST_KILL_AT") else {
            return;
        };
        let limit: u32 = limit.to_str().unwrap().parse().unwrap();
        if STEPS.fetch_add(1, Ordering::Relaxed) + 1 == limit {
            // SAFETY: the signal ends this process.
            unsafe { libc::raise(libc::SIGKILL) };
        }
    }

    /// A private directory that holds a copy of a store named `store`.
    struct Scene {
        directory: PathBuf,
    }

    impl Scene {
        fn empty() -> Self {
            static NUMBER: AtomicU32 = AtomicU32::new(0);
            let directory = std::env::temp_dir().join(format!(
                "upgrade-store-{}-{}",
                std::process::id(),
                NUMBER.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&directory).unwrap();
            Self {
                directory: fs::canonicalize(directory).unwrap(),
            }
        }

        fn fixture(name: &str) -> Self {
            let scene = Self::empty();
            let fixture = Path::new(file!())
                .canonicalize()
                .unwrap()
                .parent()
                .unwrap()
                .join("../tests/fixtures/format")
                .join(name);
            copy_tree(&fixture, &scene.store());
            scene
        }

        fn store(&self) -> PathBuf {
            self.directory.join("store")
        }

        fn path(&self, name: &str) -> PathBuf {
            self.store().join(name)
        }

        fn upgrade(&self, passphrase: &str) -> Result<()> {
            self.upgrade_with(passphrase, false, Accept::default())
        }

        fn upgrade_with(&self, passphrase: &str, dry_run: bool, accept: Accept) -> Result<()> {
            let options = Options {
                store: self.store(),
                dry_run,
                accept,
                save_bytes: SAVE_BYTES,
            };
            upgrade(&options, || Ok(passphrase.to_string()))
        }

        /// An error must leave everything as it was.
        fn refused(&self, passphrase: &str) -> String {
            let before = snapshot(&self.directory);
            let error = self.upgrade(passphrase).unwrap_err();
            assert_eq!(snapshot(&self.directory), before, "{error}");
            error
        }
    }

    impl Drop for Scene {
        fn drop(&mut self) {
            if !std::thread::panicking() {
                let _ = fs::remove_dir_all(&self.directory);
            }
        }
    }

    fn copy_tree(from: &Path, to: &Path) {
        fs::create_dir(to).unwrap();
        for entry in fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            let target = to.join(entry.file_name());
            if entry.file_type().unwrap().is_dir() {
                copy_tree(&entry.path(), &target);
            } else {
                fs::copy(entry.path(), target).unwrap();
            }
        }
    }

    /// All names below a directory with their contents.
    fn snapshot(directory: &Path) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
        fn visit(base: &Path, at: &Path, all: &mut BTreeMap<PathBuf, Option<Vec<u8>>>) {
            for entry in fs::read_dir(at).unwrap() {
                let path = entry.unwrap().path();
                let name = path.strip_prefix(base).unwrap().to_path_buf();
                if path.is_dir() {
                    all.insert(name, None);
                    visit(base, &path, all);
                } else {
                    all.insert(name, Some(fs::read(&path).unwrap()));
                }
            }
        }
        let mut all = BTreeMap::new();
        visit(directory, directory, &mut all);
        all
    }

    fn seal(key: &Key, associated: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        use chacha20poly1305::aead::{Aead, KeyInit, Payload};
        let nonce: [u8; NONCE] = random()?;
        let ciphertext = chacha20poly1305::XChaCha20Poly1305::new(key.into())
            .encrypt(
                &nonce.into(),
                Payload {
                    msg: plaintext,
                    aad: associated,
                },
            )
            .map_err(|_| "encryption failed")?;
        Ok([&nonce[..], &ciphertext].concat())
    }

    fn digest_of(bytes: &[u8]) -> [u8; 32] {
        let mut digest = ContentDigest::new(bytes.len() as u64);
        for (number, chunk) in bytes.chunks(CHUNK).enumerate() {
            let trimmed = trim_zeros(chunk);
            if !trimmed.is_empty() {
                digest.add(number as u64, trimmed);
            }
        }
        digest.finish()
    }

    /// The bytes that made the test stores of the old versions.
    fn generated(seed: &str, length: usize) -> Vec<u8> {
        use blake2::Digest;
        (0..)
            .flat_map(|number| blake2::Blake2b512::digest(format!("{seed}:{number}")))
            .take(length)
            .collect()
    }

    fn fixture_files(name: &str) -> BTreeMap<String, Vec<u8>> {
        let mut files = BTreeMap::new();
        let mut add = |path: &str, bytes: Vec<u8>| files.insert(path.to_string(), bytes);
        if name == "v0" {
            add("/empty", Vec::new());
            add("/one", b"x".to_vec());
            add("/n255", generated("a", 255));
            add("/n256", generated("b", 256));
            add("/n257", generated("c", 257));
            add("/Grüße 世界.txt", generated("u", 1000));
            add("/dir/inner", generated("i", 5000));
            return files;
        }
        add("/hello.txt", b"zerotrust-drive format fixture\n".to_vec());
        if name == "v3" {
            let mut two_chunks = vec![0xa5; 1000];
            two_chunks.resize(CHUNK, 0);
            two_chunks.extend(b"second chunk");
            add("/one-object.bin", vec![0x5a; 1000]);
            add("/two-objects.bin", two_chunks);
        }
        files
    }

    const OLDER: Accept = Accept {
        older_state: true,
        other_lengths: false,
    };

    /// Opens an upgraded store and checks it against the known files.
    fn check_upgraded(scene: &Scene, name: &str, passphrase: &str) -> NewStore {
        check_files(scene, fixture_files(name), passphrase)
    }

    fn check_files(
        scene: &Scene,
        mut files: BTreeMap<String, Vec<u8>>,
        passphrase: &str,
    ) -> NewStore {
        let new = NewStore::open(&scene.store(), passphrase).unwrap();
        let path_of = |inode: u64| {
            let mut path = String::new();
            let mut inode = inode;
            while inode != ROOT_INODE {
                let entry = &new.records[&inode].entry;
                path = format!("/{}{path}", entry.name);
                inode = entry.parent;
            }
            path
        };
        for (&inode, record) in &new.records {
            if record.entry.is_file() {
                let path = path_of(inode);
                let bytes = files.remove(&path).unwrap_or_else(|| panic!("{path}"));
                assert_eq!(record.entry.size, bytes.len() as u64, "{path}");
                assert_eq!(
                    new.content_digest(record).unwrap(),
                    digest_of(&bytes),
                    "{path}"
                );
            }
        }
        assert!(files.is_empty(), "missing: {:?}", files.keys());
        new.check_all_bytes_are_used().unwrap();
        new
    }

    #[test]
    fn every_old_format_upgrades_and_keeps_its_backup() {
        for (name, passphrase) in FIXTURES {
            let scene = Scene::fixture(name);
            fs::write(scene.path("notes.txt"), "mine").unwrap();
            fs::set_permissions(scene.store(), fs::Permissions::from_mode(0o750)).unwrap();
            let old = snapshot(&scene.store());

            scene.upgrade(passphrase).unwrap();

            check_upgraded(&scene, name, passphrase);
            let mode = fs::metadata(scene.store()).unwrap().permissions().mode();
            assert_eq!(mode & 0o7777, 0o750);
            let backup = scene.directory.join(format!("store.{name}-backup"));
            assert_eq!(snapshot(&backup), old);
            assert_eq!(fs::read_dir(&scene.directory).unwrap().count(), 2);

            // A second run has nothing to do.
            let upgraded = snapshot(&scene.directory);
            scene.upgrade(passphrase).unwrap();
            assert_eq!(snapshot(&scene.directory), upgraded);

            // After going back, the old backup name is taken.
            fs::rename(scene.store(), scene.directory.join("newer")).unwrap();
            copy_tree(&backup, &scene.store());
            assert!(scene.refused(passphrase).contains("already exists"));
        }
    }

    #[test]
    fn metadata_survives() {
        let scene = Scene::fixture("v0");
        scene.upgrade(OLD_PASSPHRASE).unwrap();
        let new = check_upgraded(&scene, "v0", OLD_PASSPHRASE);
        let entry = |name: &str| {
            let mut found = new
                .records
                .values()
                .filter(|record| record.entry.name == name);
            found.next().unwrap().entry.clone()
        };
        assert_eq!(entry("").mode, 0o755);
        assert_eq!(entry("dir").mode, 0o775);
        assert_eq!(entry("inner").mode, 0o600);
        let greeting = entry("Grüße 世界.txt");
        assert_eq!(
            (greeting.mode, greeting.uid, greeting.gid),
            (0o640, 1000, 1000)
        );
        assert_eq!(greeting.modified, 1_798_173_893_000_000_000);
    }

    /// Puts one large sparse file in place of the contents of the format 2
    /// fixture. Its chunk list needs two levels.
    fn put_large_file(scene: &Scene, chunks: &[(u64, &[u8])], size: u64) {
        let store =
            OldStore::open(&scene.store(), Format::V2, PASSPHRASE, Accept::default()).unwrap();
        let put = |kind: &str, plaintext: &[u8]| {
            let id: [u8; 16] = random().unwrap();
            let wire = seal(&store.key, &object_label("v2", kind, &id), plaintext).unwrap();
            let digest = fingerprint(&wire);
            let reference = ObjectRef { id, digest };
            fs::write(store.object_path(&reference), wire).unwrap();
            serde_json::json!({"id": id, "digest": digest})
        };
        let node = |height: u8, slots: Vec<serde_json::Value>| {
            serde_json::json!({"format_version": 2, "height": height, "slots": slots}).to_string()
        };
        let mut leaves: BTreeMap<u64, Vec<serde_json::Value>> = BTreeMap::new();
        for (number, bytes) in chunks {
            let child = put("data", bytes);
            let slot = serde_json::json!({"slot": number % 256, "child": child});
            leaves.entry(number / 256).or_default().push(slot);
        }
        let slots = leaves
            .into_iter()
            .map(|(number, slots)| {
                let child = put("tree", node(0, slots).as_bytes());
                serde_json::json!({"slot": number, "child": child})
            })
            .collect();
        let tree = put("tree", node(1, slots).as_bytes());
        let file =
            serde_json::json!({"format_version": 2, "size": size, "height": 1, "tree": tree});
        let file: ObjectRef =
            serde_json::from_value(put("file-root", file.to_string().as_bytes())).unwrap();

        let root = open(
            &store.key,
            b"zerotrust-drive\0v2\0root\0",
            &fs::read(scene.path("_root.age")).unwrap(),
        );
        let mut root: serde_json::Value = serde_json::from_slice(&root.unwrap()).unwrap();
        let generation: ObjectRef = serde_json::from_value(root["generation"].clone()).unwrap();
        let generation = store.object("generation", &generation, MAX_METADATA);
        let mut generation: serde_json::Value =
            serde_json::from_slice(&generation.unwrap()).unwrap();
        let index: ObjectRef = serde_json::from_value(generation["index"].clone()).unwrap();
        let index = store.object("index", &index, MAX_INDEX).unwrap();
        let mut index: serde_json::Value = serde_json::from_slice(&index).unwrap();
        for inode in index["inodes"].as_object_mut().unwrap().values_mut() {
            if inode["name"] == "hello.txt" {
                inode["size"] = size.into();
                inode["disk_filename"] =
                    format!("z2:{}:{}", hex(&file.id), hex(&file.digest)).into();
            }
        }
        generation["index"] = put("index", index.to_string().as_bytes());
        root["generation"] = put("generation", generation.to_string().as_bytes());
        let root = seal(
            &store.key,
            b"zerotrust-drive\0v2\0root\0",
            root.to_string().as_bytes(),
        );
        fs::write(scene.path("_root.age"), root.unwrap()).unwrap();
    }

    #[test]
    fn chunk_lists_of_format_2_survive() {
        let size = 300 * CHUNK as u64 + 9;
        for chunks in [
            &[
                (0, &b"start"[..]),
                (255, b"last in list"),
                (256, b"next list"),
                (300, b"end"),
            ][..],
            &[(299, &[7; CHUNK][..])],
            // Its chunk list is higher than it needs to be.
            &[(0, b"short")],
            &[(0, &[7; 257])],
        ] {
            let scene = Scene::fixture("v2");
            put_large_file(&scene, chunks, size);
            scene.upgrade(PASSPHRASE).unwrap();
            let new = NewStore::open(&scene.store(), PASSPHRASE).unwrap();
            let file = new
                .records
                .values()
                .find(|record| record.entry.is_file())
                .unwrap();
            let mut digest = ContentDigest::new(size);
            for (number, bytes) in chunks {
                digest.add(*number, bytes);
            }
            assert_eq!(file.entry.size, size);
            assert_eq!(new.content_digest(file).unwrap(), digest.finish());
        }
        for damaged in [
            &[(301, &b"past the end"[..])][..],
            &[(300, b"too long..")],
            &[(1, &[0; 9])],
        ] {
            let scene = Scene::fixture("v2");
            put_large_file(&scene, damaged, size);
            scene
                .upgrade_with(PASSPHRASE, true, Accept::default())
                .unwrap_err();
        }
    }

    #[test]
    fn every_upgrade_makes_a_new_key() {
        let old = OldStore::open(
            &Scene::fixture("v3").store(),
            Format::V3,
            PASSPHRASE,
            Accept::default(),
        )
        .unwrap()
        .key;
        let keys = [(); 2].map(|()| {
            let scene = Scene::fixture("v3");
            scene.upgrade(PASSPHRASE).unwrap();
            fs::read(scene.path("_kdf.json")).unwrap()
        });
        let keys = keys.map(|file| {
            let file: KeyFile = serde_json::from_slice(&file).unwrap();
            let costs = Costs {
                memory: file.m_cost,
                passes: file.t_cost,
                lanes: file.p_cost,
            };
            let passphrase_key = derive_key(PASSPHRASE, &file.salt, costs).unwrap();
            let lock = derive(&passphrase_key, &file.store_id, &[LOCK]);
            open_v4(&lock, [0; 12], &file.label(), &file.locked_data_key).unwrap()
        });
        assert_ne!(keys[0], keys[1]);
        assert!(!keys.contains(&old.to_vec()));
    }

    /// A store of format 3 with contents that the fixture does not have.
    struct V3 {
        scene: Scene,
        key: Key,
        store_id: [u8; 16],
    }

    const V3_ROOT: &[u8] = b"zerotrust-drive\0v3\0root";

    impl V3 {
        fn new(replaces: &[&str]) -> Self {
            let scene = Scene::empty();
            for directory in [
                "",
                "_zdrive-v3",
                "_zdrive-v3/objects",
                "_zdrive-v3/evidence",
            ] {
                fs::create_dir(scene.path(directory)).unwrap();
            }
            let (key, store_id, salt) = ([5; 32], [6; 16], [7; 16]);
            let costs = Costs {
                memory: 8,
                passes: 1,
                lanes: 1,
            };
            let mut label = b"zerotrust-drive\0v3\0data-key\0".to_vec();
            label.extend([store_id, salt].concat());
            label.extend(
                [costs.memory, costs.passes, costs.lanes]
                    .map(u32::to_le_bytes)
                    .concat(),
            );
            label.extend(replaces.concat().bytes());
            let passphrase_key = derive_key(PASSPHRASE, &salt, costs).unwrap();
            let mut file = serde_json::json!({
                "format_version": 2, "algorithm": "argon2id", "salt": salt,
                "m_cost": costs.memory, "t_cost": costs.passes, "p_cost": costs.lanes,
                "store_id": store_id,
                "locked_data_key": seal(&passphrase_key, &label, &key).unwrap(),
            });
            if !replaces.is_empty() {
                file["replaces"] = replaces.into();
            }
            fs::write(scene.path("_kdf.json"), file.to_string()).unwrap();
            Self {
                scene,
                key,
                store_id,
            }
        }

        fn put(&self, kind: &str, plaintext: &[u8]) -> Result<ObjectRef> {
            let id = random()?;
            // Data objects did not change with format 3.
            let version = if kind == "data" { "v2" } else { "v3" };
            let wire = seal(&self.key, &object_label(version, kind, &id), plaintext)?;
            let name = format!("_zdrive-v3/objects/{}.z3", hex(&id));
            fs::write(self.scene.path(&name), &wire).unwrap();
            Ok(ObjectRef {
                id,
                digest: fingerprint(&wire),
            })
        }

        /// Makes the chunk list of a file.
        fn content(&self, chunks: &[(u64, &[u8])]) -> Content<ObjectRef> {
            let last = chunks.last().unwrap().0;
            let chunks = chunks
                .iter()
                .map(|(number, bytes)| (*number, self.put("data", bytes).unwrap()))
                .collect();
            let (levels, top) =
                write_tree(&mut |kind, node| self.put(kind, node), chunks, last).unwrap();
            Content::Stored { levels, top }
        }

        /// Writes save `number` with these files and returns its root file.
        fn save(&self, number: u64, files: &[(u64, u64, Content<ObjectRef>)]) -> Vec<u8> {
            let entry = |name: String, directory: bool, size: u64| Entry {
                name,
                parent: ROOT_INODE,
                directory,
                mode: 0o640,
                uid: 1,
                gid: 2,
                accessed: -3,
                modified: 4_000_000_005,
                changed: 6,
                size,
                content: OldContent::None,
            };
            let mut records = vec![(
                ROOT_INODE,
                encode_record::<ObjectRef>(
                    ROOT_INODE,
                    &entry(String::new(), true, 0),
                    &Content::Zeros,
                ),
            )];
            for (inode, size, content) in files {
                let entry = entry(format!("file{inode}"), false, *size);
                records.push((*inode, encode_record(*inode, &entry, content)));
            }
            let next = records.last().unwrap().0 + 1;
            let index = write_index(&mut |kind, page| self.put(kind, page), &records, next);
            let mut generation = Encoder::default();
            generation
                .u32(3)
                .raw(&self.store_id)
                .u64(number)
                .raw(&[8; 16]);
            if number == 1 {
                generation.raw(&[0, 0, 0]);
            } else {
                // The save before it, the first save and a checkpoint.
                generation.u8(1).raw(&[9; 48]).u8(1).raw(&[10; 48]);
                generation.u8(1).raw(&[11; 8 + 56 + 56 + 48]);
            }
            generation.raw(&index.unwrap());
            let generation = self.put("generation", &generation.0).unwrap();
            let mut root = Encoder::default();
            generation.encode(root.u32(3));
            seal(&self.key, V3_ROOT, &root.0).unwrap()
        }

        fn set_root(&self, root: &[u8]) {
            fs::write(self.scene.path("_root.age"), root).unwrap();
        }

        /// The record of a save that replaces one root file by another.
        fn manifest(&self, number: u64, old: Option<&[u8]>, new: &[u8], ready: &str) -> Vec<u8> {
            let mut record = Encoder::default();
            record.u32(3).raw(&[1; 16]).raw(&self.store_id);
            if let Some(old) = old {
                record.u8(1).u64(old.len() as u64).raw(&fingerprint(old));
            } else {
                record.u8(0);
            }
            record.u64(new.len() as u64).raw(&fingerprint(new));
            // The save before it, but no first save.
            record.u8(1).raw(&[9; 48]).u8(0).raw(&[12; 48]);
            record.u64(number).raw(&[8; 16]);
            for name in [ready, "_z3-manifest-000102030405060708090a0b0c0d0e0f.ready"] {
                record.bytes(name.as_bytes());
            }
            record.u8(0);
            seal(&self.key, b"zerotrust-drive\0v3\0write-manifest", &record.0).unwrap()
        }
    }

    #[test]
    fn an_older_state_of_format_3_needs_consent() {
        let tip = |folded: u64, origin: u64| {
            let mut tip = Encoder::default();
            tip.u32(3).u64(1).raw(&[6; 16]).raw(&[8; 16]);
            tip.u8(1).raw(&[1; 64]).raw(&[2; 32]).u64(3).u64(folded);
            tip.raw(&[4; 48]).u64(origin).u8(1).raw(&[5; 112]);
            tip.0
        };
        let evidence = "evidence/normal-000102030405060708090a0b0c0d0e0f-manifest.durable";
        let ledger = "ledger/_tip.age";
        // Save 5 is there. What names save 7 shows that it is not the newest.
        for (path, plaintext, expected) in [
            (evidence, None, "save number 7"),
            (ledger, Some(tip(7, 1)), "save number 7"),
            (ledger, Some(tip(1, 7)), "save number 7"),
            (ledger, Some(tip(5, 5)), ""),
            (ledger, Some(b"not a tip".to_vec()), "_tip.age is damaged"),
        ] {
            let store = V3::new(&[]);
            store.set_root(&store.save(5, &[]));
            let label = b"zerotrust-drive\0v3\0evidence-ledger-tip\0";
            let wire = match plaintext {
                Some(plaintext) => seal(&store.key, label, &plaintext).unwrap(),
                None => store.manifest(7, None, b"newer", "_z3-head-7.ready"),
            };
            let path = store.scene.path("_zdrive-v3").join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, wire).unwrap();
            if expected.is_empty() {
                store.scene.upgrade(PASSPHRASE).unwrap();
                continue;
            }
            let error = store.scene.refused(PASSPHRASE);
            assert!(
                error.contains(expected) && error.contains("--accept-older-state"),
                "{error}"
            );
            store.scene.upgrade_with(PASSPHRASE, false, OLDER).unwrap();
        }
    }

    #[test]
    fn a_prepared_save_of_format_3_is_finished_first() {
        let store = V3::new(&[]);
        let ready = "_z3-head-000102030405060708090a0b0c0d0e0f.ready";
        let older = store.save(4, &[]);
        let newer = store.save(5, &[(2, 3, Content::Inline(b"new".to_vec()))]);
        let write = |name: &str, bytes: &[u8]| fs::write(store.scene.path(name), bytes).unwrap();
        store.set_root(&older);
        write(
            "_write.manifest",
            &store.manifest(5, Some(&older), &newer, ready),
        );
        assert!(store.scene.refused(PASSPHRASE).contains(ready));
        write(ready, b"something else");
        assert!(store.scene.refused(PASSPHRASE).contains("0.28.0"));
        write(
            "_write.manifest",
            b"damaged, but long enough to hold a nonce and a tag",
        );
        assert!(
            store
                .scene
                .refused(PASSPHRASE)
                .contains("_write.manifest is damaged")
        );
        // The record of another save.
        write(
            "_write.manifest",
            &store.manifest(5, Some(b"?"), &newer, ready),
        );
        write(ready, &newer);
        assert!(store.scene.refused(PASSPHRASE).contains("0.28.0"));

        write(
            "_write.manifest",
            &store.manifest(5, Some(&older), &newer, ready),
        );
        store.scene.upgrade(PASSPHRASE).unwrap();
        let new = NewStore::open(&store.scene.store(), PASSPHRASE).unwrap();
        assert_eq!(
            new.content_digest(&new.records[&2]).unwrap(),
            digest_of(b"new")
        );
    }

    #[test]
    fn contents_of_format_3_survive() {
        let store = V3::new(&[
            "0123456789abcdef0123456789abcdef",
            "00ff00ff00ff00ff00ff00ff00ff00ff",
        ]);
        let full = generated("full", CHUNK);
        let large = 70_000 * CHUNK as u64;
        let files: [(u64, u64, &[(u64, &[u8])]); 5] = [
            (2, 0, &[]),
            (3, 9, &[(0, b"inline")]),
            (4, CHUNK as u64 + 1, &[(0, &full), (1, b"!")]),
            // The file index has two levels, and this chunk list has three.
            (
                40_000,
                large,
                &[(0, b"a"), (255, b"b"), (256, b"c"), (69_999, &full)],
            ),
            // Format 2 did not drop zeros at the end of a chunk.
            (
                40_001,
                1000,
                &[(0, &[b"zeros".as_slice(), &[0; 400]].concat())],
            ),
        ];
        let contents = files.map(|(inode, size, chunks)| {
            let content = match chunks {
                [] => Content::Zeros,
                [(0, bytes)] if inode == 3 => Content::Inline(bytes.to_vec()),
                _ => store.content(chunks),
            };
            (inode, size, content)
        });
        store.set_root(&store.save(7, &contents));
        store.scene.upgrade(PASSPHRASE).unwrap();
        let new = NewStore::open(&store.scene.store(), PASSPHRASE).unwrap();
        assert_eq!((new.records.len(), new.next_inode), (6, 40_002));
        for (inode, size, chunks) in files {
            let record = &new.records[&inode];
            let entry = &record.entry;
            assert_eq!(
                (entry.size, entry.mode, entry.uid, entry.gid),
                (size, 0o640, 1, 2)
            );
            assert_eq!(
                (entry.accessed, entry.modified, entry.changed),
                (-3, 4_000_000_005, 6)
            );
            let mut digest = ContentDigest::new(size);
            for (number, bytes) in chunks {
                digest.add(*number, trim_zeros(bytes));
            }
            assert_eq!(
                new.content_digest(record).unwrap(),
                digest.finish(),
                "{inode}"
            );
        }
    }

    #[test]
    fn damage_of_format_3_is_named() {
        let store = V3::new(&[]);
        let good = generated("good", 1000);
        for (chunks, size) in [
            (
                &[(0, &good[..]), (2, b"past the end")][..],
                2 * CHUNK as u64,
            ),
            (&[(0, &good[..])], 999),
        ] {
            store.set_root(&store.save(1, &[(2, size, store.content(chunks))]));
            let error = store.scene.upgrade(PASSPHRASE).unwrap_err();
            assert!(error.starts_with("/file2: "), "{error}");
        }
        store.set_root(&store.save(1, &[(2, 5, Content::Inline(b"zero\0".to_vec()))]));
        assert!(store.scene.refused(PASSPHRASE).contains("short contents"));

        let content = store.content(&[(0, &good)]);
        let Content::Stored { top, .. } = &content else {
            unreachable!()
        };
        let object = format!("_zdrive-v3/objects/{}.z3", hex(&top.id));
        store.set_root(&store.save(1, &[(2, 1000, content)]));
        flip_last_byte(&store.scene.path(&object));
        let error = store.scene.upgrade(PASSPHRASE).unwrap_err();
        assert!(
            error.starts_with("/file2: ") && error.contains("damaged"),
            "{error}"
        );
        fs::remove_file(store.scene.path(&object)).unwrap();
        assert!(store.scene.refused(PASSPHRASE).contains("/file2: "));
    }

    /// A store that is larger than one save, with a history that needs all
    /// kinds of history pages.
    #[test]
    fn many_saves_have_a_complete_history() {
        let scene = Scene::empty();
        fs::create_dir(scene.store()).unwrap();
        let root = Entry {
            name: String::new(),
            parent: ROOT_INODE,
            directory: true,
            mode: 0o755,
            uid: 0,
            gid: 0,
            accessed: 0,
            modified: 0,
            changed: 0,
            size: 0,
            content: OldContent::None,
        };
        // 256 saves fill a page, and 64 of them the page above.
        const SAVES: u64 = 256 * 64 + 2 * 256 + 3;
        let mut target = Target::new(Some(&scene.store()), 1, &root).unwrap();
        let mut records = vec![(ROOT_INODE, target.root.clone())];
        for inode in 2..=SAVES {
            let place = target.put(trim_zeros(&inode.to_le_bytes())).unwrap();
            assert_eq!(place.save.number, inode - 1);
            let file = Entry {
                name: inode.to_string(),
                directory: false,
                size: 8,
                ..root.clone()
            };
            let content = Content::Stored {
                levels: 0,
                top: place,
            };
            records.push((inode, encode_record(inode, &file, &content)));
        }
        // Everything else fits in one more save.
        target.save_bytes = u64::MAX;
        target.finish(&records, SAVES + 1).unwrap();
        let costs = DEFAULT_COSTS;
        let key_file = lock_key(PASSPHRASE, costs, &target.key, target.store_id).unwrap();
        target.put_file("_kdf.json", &key_file).unwrap();
        assert_eq!(target.save.id.number, SAVES - 1);
        assert_eq!((target.recent.len(), target.pages.len()), (1, 2));

        let new = NewStore::open(&scene.store(), PASSPHRASE).unwrap();
        assert_eq!(new.saves.len() as u64, SAVES - 1);
        for (inode, record) in new.records.iter().skip(1) {
            let expected = digest_of(&inode.to_le_bytes());
            assert_eq!(new.content_digest(record).unwrap(), expected);
        }
        new.check_all_bytes_are_used().unwrap();
    }

    #[test]
    fn a_dry_run_writes_nothing() {
        for (name, passphrase) in FIXTURES {
            let scene = Scene::fixture(name);
            let before = snapshot(&scene.directory);
            scene
                .upgrade_with(passphrase, true, Accept::default())
                .unwrap();
            assert_eq!(snapshot(&scene.directory), before);
        }
    }

    /// The child process of `a_kill_at_any_step_loses_nothing`.
    #[test]
    #[ignore = "started by a_kill_at_any_step_loses_nothing"]
    fn upgrade_in_a_child_process() {
        let options = Options {
            store: std::env::var_os("UPGRADE_TEST_STORE").unwrap().into(),
            dry_run: false,
            accept: Accept::default(),
            // Every object gets a save of its own.
            save_bytes: 1,
        };
        upgrade(&options, || {
            Ok(std::env::var("UPGRADE_TEST_PASSPHRASE").unwrap())
        })
        .unwrap();
    }

    #[test]
    fn a_kill_at_any_step_loses_nothing() {
        for (name, passphrase) in FIXTURES {
            let backup = format!("store.{name}-backup");
            let mut kills = 0;
            for limit in 1.. {
                let scene = Scene::fixture(name);
                let old = snapshot(&scene.store());
                let status = Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", "tests::upgrade_in_a_child_process", "--ignored"])
                    .env("UPGRADE_TEST_STORE", scene.store())
                    .env("UPGRADE_TEST_PASSPHRASE", passphrase)
                    .env("UPGRADE_TEST_KILL_AT", limit.to_string())
                    .output()
                    .unwrap()
                    .status;
                if status.success() {
                    break;
                }
                assert_eq!(status.signal(), Some(libc::SIGKILL), "{name}, step {limit}");
                kills += 1;

                // The old store is complete, under one of three names.
                let places = ["store", "store.upgrade-unfinished", &backup];
                let unchanged = places
                    .iter()
                    .map(|name| scene.directory.join(name))
                    .filter(|path| path.exists() && snapshot(path) == old);
                assert_eq!(unchanged.count(), 1, "{name}, step {limit}");
                if detect(&scene.store()).unwrap().is_none() {
                    check_upgraded(&scene, name, passphrase);
                }

                scene.upgrade(passphrase).unwrap();
                check_upgraded(&scene, name, passphrase);
                assert_eq!(snapshot(&scene.directory.join(&backup)), old);
                assert_eq!(fs::read_dir(&scene.directory).unwrap().count(), 2);
            }
            assert!(kills >= 11, "{name}: only {kills} steps");
        }
    }

    #[test]
    fn a_wrong_passphrase_changes_nothing() {
        for (name, _) in FIXTURES {
            let error = Scene::fixture(name).refused("wrong");
            assert!(error.contains("passphrase is wrong"), "{name}: {error}");
        }
    }

    #[test]
    fn a_damaged_file_is_named() {
        let scene = Scene::fixture("v1");
        flip_last_byte(&scene.path("000001.age"));
        let error = scene.upgrade(PASSPHRASE).unwrap_err();
        assert!(
            error.contains("/hello.txt") && error.contains("damaged"),
            "{error}"
        );
        assert!(error.ends_with("was not changed."), "{error}");
        assert!(scene.path("_index.age").exists());

        for (name, objects) in [("v2", "_zdrive-v2/objects"), ("v3", "_zdrive-v3/objects")] {
            let scene = Scene::fixture(name);
            let largest = fs::read_dir(scene.path(objects))
                .unwrap()
                .map(|entry| entry.unwrap())
                .max_by_key(|entry| entry.metadata().unwrap().len())
                .unwrap();
            flip_last_byte(&largest.path());
            let error = scene
                .upgrade_with(PASSPHRASE, true, Accept::default())
                .unwrap_err();
            assert!(error.contains("damaged"), "{error}");
            assert!(scene.path("_root.age").exists());
        }
    }

    #[test]
    fn names_are_printed_without_control_characters() {
        assert_eq!(printable("/a\nb/\u{1b}[2J 世界"), "/a\\nb/\\u{1b}[2J 世界");
    }

    fn flip_last_byte(path: &Path) {
        let mut bytes = fs::read(path).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        fs::write(path, bytes).unwrap();
    }

    #[test]
    fn doubtful_stores_are_refused() {
        for (fixture, name, expected) in [
            ("v1", "_index 2.age", "copies of store files"),
            ("v2", "_root (1).age", "copies of store files"),
            ("v2", "._z2-head-1.tmp", "copies of store files"),
            ("v1", "000001 2.age", "copies of store files"),
            ("v1", "_rekey.manifest", "0.27.0"),
            ("v0", "_migrate.lock", "0.27.0"),
            ("v1", "_v2_migrate.plan.age", "--migrate-v2"),
            ("v2", "_index.age", "merged two stores"),
            ("v2", ".zdrive-v2", "only one of them"),
            ("v3", "_root 2.age", "copies of store files"),
            ("v3", "_index.age", "copies of store files"),
            (
                "v3",
                "_zdrive-v3 (conflicted copy)",
                "copies of store files",
            ),
            ("v3", "_zdrive-pull.pending", "first download"),
        ] {
            let scene = Scene::fixture(fixture);
            fs::write(scene.path(name), "x").unwrap();
            let passphrase = if fixture == "v0" {
                OLD_PASSPHRASE
            } else {
                PASSPHRASE
            };
            let error = scene.refused(passphrase);
            assert!(error.contains(expected), "{name}: {error}");
        }

        // 0.27.0 made the directory of format 2 before the plan of the upgrade.
        let scene = Scene::fixture("v1");
        fs::create_dir_all(scene.path("_zdrive-v2/objects")).unwrap();
        fs::write(scene.path("_v2_migrate.plan.age"), "x").unwrap();
        assert!(scene.refused(PASSPHRASE).contains("--migrate-v2"));

        let scene = Scene::fixture("v1");
        fs::remove_file(scene.path("_index.age")).unwrap();
        assert!(scene.refused(PASSPHRASE).contains("_index.age is missing"));

        for (name, passphrase) in FIXTURES {
            let missing = if name == "v0" {
                "_index.age"
            } else {
                "_kdf.json"
            };
            let scene = Scene::fixture(name);
            fs::remove_file(scene.path(missing)).unwrap();
            let error = scene.refused(passphrase);
            match name {
                // Without its key file, format 1 looks like format 0.
                "v0" => assert!(error.contains("not an encrypted"), "{error}"),
                "v1" => assert!(error.contains("passphrase is wrong"), "{error}"),
                _ => assert!(error.contains("_kdf.json is missing"), "{error}"),
            }
        }
        for missing in ["_root.age", "_zdrive-v3"] {
            let scene = Scene::fixture("v3");
            fs::rename(scene.path(missing), scene.directory.join("elsewhere")).unwrap();
            assert!(
                scene
                    .refused(PASSPHRASE)
                    .contains(&format!("{missing} is missing"))
            );
        }

        let scene = Scene::fixture("v1");
        fs::create_dir(scene.directory.join("store.upgrade-unfinished")).unwrap();
        fs::write(scene.directory.join("store.upgrade-unfinished/letter"), "x").unwrap();
        assert!(
            scene
                .refused(PASSPHRASE)
                .contains("not an unfinished upgrade")
        );

        let scene = Scene::empty();
        fs::create_dir(scene.store()).unwrap();
        fs::write(scene.path("letter"), "x").unwrap();
        assert!(scene.refused(PASSPHRASE).contains("not an encrypted"));
    }

    #[test]
    fn a_format_1_store_with_an_upgrade_that_never_began_is_upgraded() {
        for name in ["_zdrive-v2", ".zdrive-v2"] {
            let scene = Scene::fixture("v1");
            fs::create_dir_all(scene.path(name).join("objects")).unwrap();
            fs::write(scene.path(name).join("objects/left-over"), "x").unwrap();
            scene.upgrade(PASSPHRASE).unwrap();
            check_upgraded(&scene, "v1", PASSPHRASE);
        }
    }

    #[test]
    fn format_1_files_of_another_length_need_consent() {
        let scene = Scene::fixture("v1");
        let old =
            OldStore::open(&scene.store(), Format::V1, PASSPHRASE, Accept::default()).unwrap();
        let save = |name: &str, bytes: &[u8]| {
            let associated = [b"zerotrust-drive\0v1\0blob\0", name.as_bytes()].concat();
            let wire = seal(&old.key, &associated, bytes).unwrap();
            fs::write(scene.path(name), wire).unwrap();
        };
        // A second file, as a crash during its first save leaves it.
        let label = b"zerotrust-drive\0v1\0index";
        let wire = fs::read(scene.path("_index.age")).unwrap();
        let mut index: serde_json::Value =
            serde_json::from_slice(&open(&old.key, label, &wire).unwrap()).unwrap();
        let next = index["next_inode"].as_u64().unwrap();
        let hello = index["children"]["1"][0].clone();
        let mut inode = index["inodes"][hello["inode"].to_string()].clone();
        inode["name"] = "new".into();
        inode["inode"] = next.into();
        inode["size"] = 0.into();
        inode["disk_filename"] = "000777.age".into();
        let mut child = hello.clone();
        child["name"] = "new".into();
        child["inode"] = next.into();
        index["inodes"][next.to_string()] = inode;
        index["children"]["1"].as_array_mut().unwrap().push(child);
        index["next_inode"] = (next + 1).into();
        let wire = seal(&old.key, label, index.to_string().as_bytes()).unwrap();
        fs::write(scene.path("_index.age"), wire).unwrap();

        let hello = b"zerotrust-drive format fixture\n";
        let new = generated("new", CHUNK + 5);
        save("000001.age", &hello[..9]);
        save("000777.age", &new);

        let error = scene.refused(PASSPHRASE);
        for expected in [
            "/hello.txt: 9 bytes are stored, the index says 31",
            "/new: 4194309 bytes are stored, the index says 0",
            "--accept-other-lengths",
        ] {
            assert!(error.contains(expected), "{error}");
        }
        let accept = Accept {
            other_lengths: true,
            ..Accept::default()
        };
        scene.upgrade_with(PASSPHRASE, true, accept).unwrap();
        scene.upgrade_with(PASSPHRASE, false, accept).unwrap();
        let files = [("/hello.txt", hello[..9].to_vec()), ("/new", new)];
        let files = files.map(|(path, bytes)| (path.to_string(), bytes));
        check_files(&scene, files.into(), PASSPHRASE);
    }

    #[test]
    fn a_store_in_use_is_refused() {
        let scene = Scene::fixture("v1");
        let lock = lock(&scene.store()).unwrap();
        assert!(scene.refused(PASSPHRASE).contains("in use"));
        drop(lock);
        scene.upgrade(PASSPHRASE).unwrap();
    }

    #[test]
    fn an_older_state_needs_consent() {
        let scene = Scene::fixture("v2");
        let evidence = scene.path("_zdrive-v2/evidence");
        let store =
            OldStore::open(&scene.store(), Format::V2, PASSPHRASE, Accept::default()).unwrap();
        // A record of a later save, as a sync program leaves it behind when it
        // puts an older `_root.age` back.
        let exact = |byte: u8| serde_json::json!({"kind": "exact", "bytes": [byte]});
        let manifest = serde_json::json!({
            "manifest_version": 1,
            "kdf_fingerprint": exact(0),
            "old_root": exact(1),
            "new_root": exact(2),
            "generation_number": 1_000_000,
            "root_ready_name": "",
        });
        let wire = seal(
            &store.key,
            b"zerotrust-drive\0v2\0normal-write-manifest\0",
            manifest.to_string().as_bytes(),
        )
        .unwrap();
        fs::write(evidence.join("normal-manifest.00"), wire).unwrap();
        fs::write(evidence.join("normal-manifest.01"), "not a record").unwrap();

        let error = scene.refused(PASSPHRASE);
        assert!(error.contains("--accept-older-state"), "{error}");
        scene.upgrade_with(PASSPHRASE, false, OLDER).unwrap();
        check_upgraded(&scene, "v2", PASSPHRASE);
    }

    #[test]
    fn an_older_state_is_noticed_after_a_compaction() {
        let tip = |folded: u64, origin: u64| {
            serde_json::json!({
                "ledger_version": 1,
                "tip_sequence": 1,
                "folded_through_generation": folded,
                "active_origin_number": origin,
            })
            .to_string()
            .into_bytes()
        };
        for (plaintext, expected) in [
            (tip(1, 1), None),
            (tip(1_000_000, 1), Some("save number 1000000")),
            (tip(1, 1_000_000), Some("save number 1000000")),
            (b"not a tip".to_vec(), Some("_tip.age is damaged")),
        ] {
            let scene = Scene::fixture("v2");
            let store =
                OldStore::open(&scene.store(), Format::V2, PASSPHRASE, Accept::default()).unwrap();
            let label = b"zerotrust-drive\0v2\0evidence-ledger-tip\0";
            let wire = seal(&store.key, label, &plaintext).unwrap();
            fs::create_dir(scene.path("_zdrive-v2/ledger")).unwrap();
            fs::write(scene.path("_zdrive-v2/ledger/_tip.age"), wire).unwrap();
            if let Some(expected) = expected {
                let error = scene.refused(PASSPHRASE);
                assert!(
                    error.contains(expected) && error.contains("--accept-older-state"),
                    "{error}"
                );
            }
            scene
                .upgrade_with(
                    PASSPHRASE,
                    false,
                    expected.map_or(Accept::default(), |_| OLDER),
                )
                .unwrap();
            check_upgraded(&scene, "v2", PASSPHRASE);
        }
    }

    #[test]
    fn a_prepared_save_is_finished_first() {
        // The state after a crash between the record of a save and the new
        // root: the old root is still in place, the new one lies beside it.
        let scene = Scene::fixture("v2");
        let store =
            OldStore::open(&scene.store(), Format::V2, PASSPHRASE, Accept::default()).unwrap();
        let newer = fs::read(scene.path("_root.age")).unwrap();
        let older = seal(&store.key, b"zerotrust-drive\0v2\0root\0", b"older").unwrap();
        let ready = "_z2-head-000102030405060708090a0b0c0d0e0f.ready";
        let print = |bytes: &[u8]| {
            serde_json::json!({
                "kind": "ciphertext", "len": bytes.len(), "nonce": bytes[..24],
                "tag": bytes[bytes.len() - 16..], "digest": fingerprint(bytes),
            })
        };
        let manifest = serde_json::json!({
            "manifest_version": 1,
            "kdf_fingerprint":
                {"kind": "exact", "bytes": fs::read(scene.path("_kdf.json")).unwrap()},
            "old_root": print(&older),
            "new_root": print(&newer),
            "generation_number": 1,
            "root_ready_name": ready,
        });
        let wire = seal(
            &store.key,
            b"zerotrust-drive\0v2\0normal-write-manifest\0",
            manifest.to_string().as_bytes(),
        )
        .unwrap();
        fs::write(scene.path("_write.manifest"), wire).unwrap();
        fs::write(scene.path("_root.age"), older).unwrap();
        assert!(scene.refused(PASSPHRASE).contains(ready));

        fs::write(scene.path(ready), newer).unwrap();
        scene.upgrade(PASSPHRASE).unwrap();
        check_upgraded(&scene, "v2", PASSPHRASE);
    }

    #[test]
    fn a_size_that_0_6_0_changed_without_its_blob_counts() {
        let scene = Scene::fixture("v0");
        let key = derive_key_v0(OLD_PASSPHRASE, 10_000, false);
        let index = fs::read(scene.path("_index.age")).unwrap();
        let mut index: serde_json::Value =
            serde_json::from_slice(&open_v0(&key, &index).unwrap()).unwrap();
        let inodes = index["inodes"].as_object_mut().unwrap();
        for inode in inodes.values_mut() {
            if inode["name"] == "inner" {
                inode["size"] = 10.into();
            } else if inode["name"] == "one" {
                inode["size"] = 5000.into();
            }
        }
        fs::write(
            scene.path("_index.age"),
            seal_v0(&key, index.to_string().as_bytes()),
        )
        .unwrap();

        scene.upgrade(OLD_PASSPHRASE).unwrap();
        let new = NewStore::open(&scene.store(), OLD_PASSPHRASE).unwrap();
        let mut grown = b"x".to_vec();
        grown.resize(5000, 0);
        for (name, content) in [("inner", generated("i", 10)), ("one", grown)] {
            let file = new.records.values().find(|file| file.entry.name == name);
            let digest = new.content_digest(file.unwrap());
            assert_eq!(digest.unwrap(), digest_of(&content));
        }
    }

    fn seal_v0(key: &Key, plaintext: &[u8]) -> Vec<u8> {
        use chacha20poly1305::aead::{Aead, KeyInit};
        let nonce: [u8; 12] = random().unwrap();
        let ciphertext = chacha20poly1305::ChaCha20Poly1305::new(key.into())
            .encrypt(&nonce.into(), plaintext)
            .unwrap();
        [&nonce[..], &ciphertext].concat()
    }

    /// A store of format 1 with the given files, to reach sizes that the
    /// fixtures do not have.
    fn build_v1(files: &[(u64, Vec<u8>)], extra_directories: u64) -> Scene {
        let scene = Scene::empty();
        fs::create_dir(scene.store()).unwrap();
        let salt = [7u8; 16];
        let costs = Costs {
            memory: 8,
            passes: 1,
            lanes: 1,
        };
        let key = derive_key(PASSPHRASE, &salt, costs).unwrap();
        fs::write(
            scene.path("_kdf.json"),
            serde_json::json!({
                "format_version": 1, "algorithm": "argon2id", "salt": salt,
                "m_cost": costs.memory, "t_cost": costs.passes, "p_cost": costs.lanes,
            })
            .to_string(),
        )
        .unwrap();
        let inode = |name: String, kind: &str, blob: String, size: usize| {
            serde_json::json!({
                "name": name, "kind": kind, "disk_filename": blob, "size": size,
                "perm": 0o644, "uid": 1, "gid": 2, "atime_secs": 3, "mtime_secs": 4,
                "ctime_secs": 5, "nlink": 1, "parent": 1,
            })
        };
        let mut inodes = serde_json::Map::new();
        let mut children = Vec::new();
        inodes.insert(
            "1".into(),
            inode(String::new(), "Directory", String::new(), 0),
        );
        for (number, bytes) in files {
            let (name, blob) = (format!("file{number}"), format!("{number:06x}.age"));
            let label = format!("zerotrust-drive\0v1\0blob\0{blob}");
            fs::write(
                scene.path(&blob),
                seal(&key, label.as_bytes(), bytes).unwrap(),
            )
            .unwrap();
            children.push(serde_json::json!({"name": name, "inode": number}));
            inodes.insert(number.to_string(), inode(name, "File", blob, bytes.len()));
        }
        let first = files
            .iter()
            .map(|(number, _)| number + 1)
            .max()
            .unwrap_or(2);
        for number in first..first + extra_directories {
            let name = format!("directory{number}");
            children.push(serde_json::json!({"name": name, "inode": number}));
            inodes.insert(
                number.to_string(),
                inode(name, "Directory", String::new(), 0),
            );
        }
        let index = serde_json::json!({
            "next_inode": first + extra_directories,
            "next_file_id": first,
            "inodes": inodes,
            "children": {"1": children},
        });
        let wire = seal(
            &key,
            b"zerotrust-drive\0v1\0index",
            index.to_string().as_bytes(),
        );
        fs::write(scene.path("_index.age"), wire.unwrap()).unwrap();
        scene
    }

    #[test]
    fn sizes_around_every_limit_survive() {
        let with_hole = |size: usize, at: usize| {
            let mut bytes = vec![0; size];
            bytes[at] = 1;
            bytes
        };
        // Inode numbers on both sides of page limits, one of them far away.
        let files = [
            (2, vec![1; 256]),
            (3, vec![1; 257]),
            (127, with_hole(CHUNK, 255)),
            (128, with_hole(CHUNK, 256)),
            (129, vec![1; CHUNK]),
            (32_767, vec![1; CHUNK + 1]),
            (32_768, with_hole(3 * CHUNK, 0)),
            (9_000_000, vec![0; 2 * CHUNK]),
            (9_000_001, with_hole(257 * CHUNK + 5, 256 * CHUNK)),
        ];
        let scene = build_v1(&files, 0);
        scene.upgrade(PASSPHRASE).unwrap();
        let new = NewStore::open(&scene.store(), PASSPHRASE).unwrap();
        assert_eq!(new.next_inode, 9_000_002);
        for (number, bytes) in files {
            let digest = new.content_digest(&new.records[&number]);
            assert_eq!(digest.unwrap(), digest_of(&bytes), "{number}");
        }
    }

    #[test]
    fn many_directories_need_several_page_levels() {
        let count = INODES_PER_PAGE * FANOUT + 10;
        let scene = build_v1(&[], count);
        scene.upgrade(PASSPHRASE).unwrap();
        let new = NewStore::open(&scene.store(), PASSPHRASE).unwrap();
        assert_eq!(new.records.len() as u64, count + 1);
    }

    #[test]
    fn known_ciphertexts_open() {
        let key: Key = std::array::from_fn(|index| 0x80 + index as u8);
        let bytes = |text: &str| {
            (0..text.len() / 2)
                .map(|index| u8::from_str_radix(&text[2 * index..2 * index + 2], 16).unwrap())
                .collect::<Vec<_>>()
        };
        let blob = bytes(
            "404142434445464748494a4b4c4d4e4f50515253545556578b69019b2f8281298f3f13a19fd8f8754476520c\
             692bfebd9dd92e8c6223bc3ffc04d7a684cd1c",
        );
        assert_eq!(
            open(&key, b"zerotrust-drive\0v1\0blob\x00000001.age", &blob).unwrap(),
            b"zerotrust-drive v1 blob"
        );
        assert_eq!(
            open(&key, b"zerotrust-drive\0v1\0blob\x00000002.age", &blob),
            None
        );
        let index = bytes(
            "404142434445464748494a4b4c4d4e4f50515253545556578a2e1a9a3f958c78c16605a693d366c01fbc4050\
             03a44a85fa022ab9e815",
        );
        assert_eq!(
            open(&key, b"zerotrust-drive\0v1\0index", &index).unwrap(),
            br#"{"index":true}"#
        );
        // The derivation of 0.6.1 and later; the fixture covers 0.6.0.
        let old = bytes("101112131415161718191a1b98eb885080d5702d104e0c4a9e358fe4bf21d26faa7956");
        let key = derive_key_v0("old-passphrase", 100_000, true);
        assert_eq!(open_v0(&key, &old).unwrap(), b"v0 data");
    }

    #[test]
    fn arguments() {
        let parse = |arguments: &[&str]| Options::parse(arguments.iter().map(OsString::from));
        let options = parse(&["--", "--dry-run", "/store"]).unwrap().unwrap();
        assert!(options.dry_run && options.accept == Accept::default());
        assert_eq!(options.store, Path::new("/store"));
        let options = parse(&["--accept-older-state", "--", "--store"])
            .unwrap()
            .unwrap();
        assert!(options.accept == OLDER && options.store == Path::new("--store"));
        assert!(parse(&["--help"]).unwrap().is_none());
        for wrong in [&[][..], &["--"], &["a", "b"], &["--force", "a"]] {
            parse(wrong).unwrap_err();
        }
    }
}
