#!/usr/bin/env -S cargo +nightly-2026-10-08 -Zscript
---cargo
[package]
name = "upgrade-store"
version = "1.0.0"
edition = "2024"
publish = false

[dependencies]
argon2 = { version = "=0.6.0", default-features = false, features = ["alloc"] }
blake2 = "=0.11.0"
chacha20poly1305 = "=0.11.0"
getrandom = "=0.4.4"
libc = "=0.2.192"
serde = { version = "=1.0.230", features = ["derive"] }
serde_json = "=1.0.157"

[profile.dev]
opt-level = 3
debug = false

[profile.test]
opt-level = 3
---
// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! Upgrades an encrypted zerotrust-drive store of format 0, 1 or 2 to
//! format 3, which zerotrust-drive 0.28.0 and later use.
//!
//!   cargo +nightly-2026-10-08 -Zscript upgrade-store.rs -- [--dry-run] STORE
//!   cargo +nightly-2026-10-08 -Zscript test --manifest-path upgrade-store.rs
//!
//! The old store is only read. The new one is built beside it, read back and
//! compared with the old one, and then takes its place in one atomic step.
//! The old store stays next to it as `STORE.v2-backup` (or `.v0-`, `.v1-`)
//! until you delete it. The script can be stopped at any time and run again.
//!
//! The passphrase comes from `ZEROTRUST_PASSPHRASE` or a prompt. Only the
//! current files are upgraded; older generations stay in the backup.
//!
//! `docs/store-format-v3.md` describes the format written here.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::{CString, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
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
Upgrades an encrypted zerotrust-drive store of format 0, 1 or 2 to format 3.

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
        println!("Not part of the store, stays in the backup: {name}");
    }

    let shares_blocks = shares_blocks(parent)?;
    if options.dry_run {
        let mut target = Target::measure();
        convert(&old, &mut target, &passphrase)?;
        old.check_unchanged()?;
        let needed = target.needed(shares_blocks && format == Format::V2);
        println!(
            "The store can be upgraded. That needs {} of free space; {} are free.",
            human(needed),
            human(free_space(parent)?)
        );
        return Ok(());
    }

    let needed = old.space_estimate(shares_blocks && format == Format::V2);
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
    let mut target = Target::create(&work)?;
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
    })?;
    step("exchanged");
    keep_backup(&store, &work, &backup)?;
    report(&store, &backup);
    Ok(())
}

/// The store is already format 3. If an earlier run was stopped right after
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
        "{} already has format 3. There is nothing to do.",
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
    println!("Done. {} now has format 3.", store.display());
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
    let store_id: [u8; 16] = random()?;
    // Format 2 encrypted its data with the key derived from the passphrase.
    // The new store keeps that key, so the encrypted data stays as it is. Data
    // of the older formats is encrypted again, with a new random key.
    let data_key = match old.format {
        Format::V2 => old.key,
        Format::V0 | Format::V1 => random()?,
    };
    target.key = data_key;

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
    write_metadata(target, records, old.next_inode, store_id)?;
    let key_file = lock_key(passphrase, old.costs, data_key, store_id)?;
    target.put_file("_kdf.json", &key_file)?;
    Ok(Expected {
        next_inode: old.next_inode,
        entries,
    })
}

/// Where the bytes of a file are in the new store.
enum NewContent {
    Zeros,
    Inline(Vec<u8>),
    Stored { levels: u8, reference: ObjectRef },
}

fn convert_file(
    old: &OldStore,
    entry: &Entry,
    target: &mut Target,
) -> Result<(NewContent, [u8; 32])> {
    let mut digest = ContentDigest::new(entry.size);
    // A short first chunk waits here until it is known to be the only one.
    let mut short_first: Option<(Vec<u8>, Option<ObjectRef>)> = None;
    let mut stored = Vec::new();
    old.read_chunks(entry, &mut |number, bytes, source| {
        let trimmed = trim_zeros(bytes);
        digest.add(number, trimmed);
        if number == 0 && trimmed.len() <= INLINE_LIMIT {
            short_first = Some((bytes.to_vec(), source));
            return Ok(());
        }
        if let Some((bytes, source)) = short_first.take() {
            stored.push((0, target.put_chunk(old, &bytes, source)?));
        }
        stored.push((number, target.put_chunk(old, bytes, source)?));
        Ok(())
    })?;
    let content = match (short_first, stored.last()) {
        (Some((bytes, _)), _) => NewContent::Inline(trim_zeros(&bytes).to_vec()),
        (None, None) => NewContent::Zeros,
        (None, Some(&(last, _))) => {
            let (levels, reference) = write_tree(target, stored, last)?;
            NewContent::Stored { levels, reference }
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
    let mut objects = new.metadata_objects.clone();
    for ((&inode, (entry, digest)), (&new_inode, record)) in
        expected.entries.iter().zip(&new.records)
    {
        if inode != new_inode || record.entry != *entry {
            return differs(format!("inode {inode}, {:?}", entry.name));
        }
        if new.content_digest(record, &mut objects)? != *digest {
            return differs(format!("contents of inode {inode}, {:?}", entry.name));
        }
        progress.advance();
    }
    if objects != new.object_names()? {
        return differs("unused or missing objects".into());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// What both formats share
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
    /// Format 2: the stored chunks in ascending order.
    Chunks(Vec<(u64, ObjectRef)>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Deserialize)]
#[serde(deny_unknown_fields)]
struct ObjectRef {
    id: [u8; 16],
    digest: [u8; 32],
}

/// Checks that all entries form one tree and returns nothing else. The names
/// are the ones both formats allow.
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
struct ContentDigest(blake2::Blake2s256);

impl ContentDigest {
    fn new(size: u64) -> Self {
        use blake2::Digest;
        Self(blake2::Blake2s256::new().chain_update(size.to_le_bytes()))
    }

    fn add(&mut self, number: u64, trimmed: &[u8]) {
        use blake2::Digest;
        if trimmed.is_empty() {
            return;
        }
        self.0.update(number.to_le_bytes());
        self.0.update((trimmed.len() as u64).to_le_bytes());
        self.0.update(trimmed);
    }

    fn finish(self) -> [u8; 32] {
        use blake2::Digest;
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
// Reading formats 0, 1 and 2
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Format {
    V0,
    V1,
    V2,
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
        }
    }
}

#[derive(Deserialize)]
struct KeyFileVersion {
    format_version: u32,
}

/// The format of a store, or `None` for format 3.
fn detect(store: &Path) -> Result<Option<Format>> {
    let has = |name: &str| exists(&store.join(name));
    let key_file = store.join("_kdf.json");
    if has("_kdf.json")? {
        let bytes = read_bounded(&key_file, MAX_KEY_FILE)?;
        let KeyFileVersion { format_version } = serde_json::from_slice(&bytes)
            .map_err(|error| format!("{} is damaged: {error}", key_file.display()))?;
        match format_version {
            1 => {}
            2 => return Ok(None),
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
    if has("_root.age")? || has("_zdrive-v2")? || has(".zdrive-v2")? {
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

const MAX_KEY_FILE: u64 = 64 * 1024;
const MAX_INDEX: u64 = 64 * 1024 * 1024;
const MAX_METADATA: u64 = 64 * 1024;
const MAX_MANIFEST: u64 = 256 * 1024;
const WRONG_PASSPHRASE: &str = "the passphrase is wrong, or the store is damaged. \
A store created without a passphrase uses zerotrust-demo-passphrase";

struct OldStore {
    format: Format,
    path: PathBuf,
    /// Format 2: where the objects are.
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

/// Gets the number of a chunk, its bytes and, for format 2, its stored form.
type Visitor<'a> = dyn FnMut(u64, &[u8], Option<ObjectRef>) -> Result<()> + 'a;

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
        if format != Format::V0 {
            key_file_bytes = read_bounded(&path.join("_kdf.json"), MAX_KEY_FILE)?;
            let file: OldKeyFile = serde_json::from_slice(&key_file_bytes)
                .map_err(|error| format!("_kdf.json is damaged: {error}"))?;
            if file.algorithm != "argon2id" || file.salt.len() != 16 {
                return Err("_kdf.json has unknown settings".into());
            }
            store.costs = Costs {
                memory: file.m_cost,
                passes: file.t_cost,
                lanes: file.p_cost,
            };
            store.key = derive_key(passphrase, &file.salt, store.costs)?;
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
        const SHOWN: usize = 20;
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
        for &(inode, stored) in differing.iter().take(SHOWN) {
            lines += &format!(
                "\n  {}: {stored} bytes are stored, the index says {}",
                self.path_of(inode),
                self.entries[&inode].size
            );
        }
        if differing.len() > SHOWN {
            lines += &format!("\n  and {} more", differing.len() - SHOWN);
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
            for (_, reference) in &chunks {
                let path = self.object_path(reference);
                let metadata = fs::symlink_metadata(&path).map_err(|error| at(&path, error))?;
                self.data_bytes += metadata.len();
            }
            return Ok(OldContent::Chunks(chunks));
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
                        visit(number as u64, trimmed, None)?;
                    }
                }
                Ok(())
            }
            OldContent::Chunks(chunks) => {
                for &(number, reference) in chunks {
                    let bytes = self.object("data", &reference, CHUNK as u64)?;
                    let room = entry.size.saturating_sub(number * CHUNK as u64);
                    if bytes.len() as u64 > room || trim_zeros(&bytes).is_empty() {
                        return Err(format!("chunk {number} does not fit the file"));
                    }
                    visit(number, &bytes, Some(reference))?;
                }
                Ok(())
            }
        }
    }

    /// The new store needs this much space, a little more than less.
    fn space_estimate(&self, data_is_shared: bool) -> u64 {
        let metadata = (1 << 20) + 1024 * self.entries.len() as u64 + self.data_bytes / 16384;
        metadata + if data_is_shared { 0 } else { self.data_bytes }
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
        format!("/{}", names.join("/"))
    }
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
    const MARKS: [&str; 11] = [
        "_index",
        "_root",
        "_kdf",
        "zdrive-v",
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
        let known = match name {
            "_index.age" => true,
            "_kdf.json" => format != Format::V0,
            "_root.age" | "_write.manifest" => format == Format::V2,
            // An upgrade to format 2 that stopped before its plan was written
            // left this directory behind. The store is still format 1.
            "_zdrive-v2" | ".zdrive-v2" => format != Format::V0,
            MIGRATION_PLAN | MIGRATION_DONE | ".v2_migrate_progress" => true,
            _ => is_blob_name(name) || is_ready_name(name),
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

/// Prepared files that an interrupted save of format 2 may leave behind.
fn is_ready_name(name: &str) -> bool {
    let name = name.strip_prefix('.').unwrap_or(name);
    [
        "_z2-head-",
        "_z2-manifest-",
        "_z2-migration-plan-",
        "_z2-migration-completion-",
    ]
    .iter()
    .filter_map(|prefix| name.strip_prefix(prefix)?.strip_suffix(".ready"))
    .any(is_hex_id)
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
    kdf_fingerprint: OldFingerprint,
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

impl OldFingerprint {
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
            let newest = self.newest_recorded_generation()?;
            if newest > generation.number {
                return Err(format!(
                    "_root.age holds save number {}, but the history of the store already names \
                     save number {newest}. A sync program or a backup may have put an older \
                     _root.age back. Restore the newest one, or add --accept-older-state to \
                     upgrade what is there now",
                    generation.number
                ));
            }
        }
        self.object("index", &generation.index, MAX_INDEX)
    }

    /// The root that an interrupted save had already prepared. Everything it
    /// needs was written before its record, so 0.27.0 finishes such a save.
    fn pending_root(&self, current: &[u8], key_file: &[u8]) -> Result<Option<Vec<u8>>> {
        let path = self.path.join("_write.manifest");
        if !exists(&path)? {
            return Ok(None);
        }
        let wire = read_bounded(&path, MAX_MANIFEST)?;
        let manifest = self.manifest(&wire).ok_or(WRONG_PASSPHRASE)?;
        if manifest.kdf_fingerprint.matches(key_file) {
            if manifest.new_root.matches(current) {
                return Ok(None);
            }
            let ready = &manifest.root_ready_name;
            if manifest.old_root.is_some_and(|root| root.matches(current)) && is_ready_name(ready) {
                let staged = read_bounded(&self.path.join(ready), MAX_METADATA)?;
                if manifest.new_root.matches(&staged) {
                    return Ok(Some(staged));
                }
            }
        }
        Err("an interrupted save does not match the store. \
             Open the store once with zerotrust-drive 0.27.0, then run this again"
            .into())
    }

    fn manifest(&self, wire: &[u8]) -> Option<OldManifest> {
        let plaintext = open(
            &self.key,
            b"zerotrust-drive\0v2\0normal-write-manifest\0",
            wire,
        )?;
        let manifest: OldManifest = serde_json::from_slice(&plaintext).ok()?;
        (manifest.manifest_version == 1).then_some(manifest)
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
        open(
            &self.key,
            b"zerotrust-drive\0v2\0evidence-ledger-tip\0",
            &wire,
        )
        .and_then(|plaintext| serde_json::from_slice::<OldLedgerTip>(&plaintext).ok())
        .filter(|tip| tip.ledger_version == 1)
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
        self.namespace
            .join("objects")
            .join(format!("{}.z2", hex(&reference.id)))
    }

    fn object(&self, kind: &str, reference: &ObjectRef, limit: u64) -> Result<Vec<u8>> {
        let path = self.object_path(reference);
        let wire = read_bounded(&path, limit + (NONCE + TAG) as u64)?;
        if fingerprint(&wire) != reference.digest {
            return Err(format!("{} is damaged", path.display()));
        }
        open(&self.key, &object_label("v2", kind, &reference.id), &wire)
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
        if let Some(&(last, _)) = chunks.last()
            && (size == 0 || last > (size - 1) / CHUNK as u64)
        {
            return Err("it has data after its end".into());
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
// Writing format 3
// ---------------------------------------------------------------------------

const INLINE_LIMIT: usize = 256;
const INODES_PER_PAGE: u64 = 128;
const FANOUT: u64 = 256;
const NAMESPACE: &str = "_zdrive-v3";
const FORMAT: u32 = 3;

/// Receives the files of the new store. Without a directory it only counts.
struct Target {
    directory: Option<PathBuf>,
    key: Key,
    written: Vec<PathBuf>,
    copied: HashMap<[u8; 16], [u8; 32]>,
    metadata_bytes: u64,
    data_bytes: u64,
}

impl Target {
    fn measure() -> Self {
        Self {
            directory: None,
            key: [0; 32],
            written: Vec::new(),
            copied: HashMap::new(),
            metadata_bytes: 0,
            data_bytes: 0,
        }
    }

    fn create(directory: &Path) -> Result<Self> {
        for name in ["", "objects", "evidence", "gc", "ledger"] {
            let path = directory.join(NAMESPACE).join(name);
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&path)
                .map_err(|error| format!("cannot create {}: {error}", path.display()))?;
            step("directory created");
        }
        Ok(Self {
            directory: Some(directory.to_path_buf()),
            ..Self::measure()
        })
    }

    /// Space for the files that were counted, in blocks of 4 KiB.
    fn needed(&self, data_is_shared: bool) -> u64 {
        self.metadata_bytes + if data_is_shared { 0 } else { self.data_bytes }
    }

    fn write(&mut self, path: PathBuf, bytes: &[u8]) -> Result<()> {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .and_then(|mut file| file.write_all(bytes))
            .map_err(|error| format!("cannot write {}: {error}", path.display()))?;
        self.written.push(path);
        step("file written");
        Ok(())
    }

    fn put_file(&mut self, name: &str, bytes: &[u8]) -> Result<()> {
        self.metadata_bytes += blocks(bytes.len());
        match &self.directory {
            Some(directory) => self.write(directory.join(name), bytes),
            None => Ok(()),
        }
    }

    /// Data keeps the label of format 2, so that its encrypted form can stay.
    fn put_object(&mut self, kind: &str, plaintext: &[u8]) -> Result<ObjectRef> {
        let version = if kind == "data" { "v2" } else { "v3" };
        let id: [u8; 16] = random()?;
        let wire = seal(&self.key, &object_label(version, kind, &id), plaintext)?;
        if kind == "data" {
            self.data_bytes += blocks(wire.len());
        } else {
            self.metadata_bytes += blocks(wire.len());
        }
        if let Some(directory) = &self.directory {
            self.write(object_path(directory, &id), &wire)?;
        }
        Ok(ObjectRef {
            id,
            digest: fingerprint(&wire),
        })
    }

    /// Copies the encrypted bytes if the old store has them in the same form.
    fn put_chunk(
        &mut self,
        old: &OldStore,
        bytes: &[u8],
        source: Option<ObjectRef>,
    ) -> Result<ObjectRef> {
        let Some(reference) = source else {
            return self.put_object("data", bytes);
        };
        match self.copied.insert(reference.id, reference.digest) {
            None => {}
            Some(digest) if digest == reference.digest => return Ok(reference),
            Some(_) => return Err("two different chunks have the same name".into()),
        }
        self.data_bytes += blocks(bytes.len() + NONCE + TAG);
        if let Some(directory) = &self.directory {
            let from = old.object_path(&reference);
            let to = object_path(directory, &reference.id);
            fs::copy(&from, &to).map_err(|error| {
                format!(
                    "cannot copy {} to {}: {error}",
                    from.display(),
                    to.display()
                )
            })?;
            self.written.push(to);
            step("chunk copied");
        }
        Ok(reference)
    }

    fn sync(&self) -> Result<()> {
        let Some(directory) = &self.directory else {
            return Ok(());
        };
        for path in &self.written {
            sync_file(path)?;
        }
        step("files synced");
        for name in ["objects", "evidence", "gc", "ledger", ""] {
            sync_directory(&directory.join(NAMESPACE).join(name))?;
        }
        sync_directory(directory)
    }
}

fn object_path(directory: &Path, id: &[u8; 16]) -> PathBuf {
    directory
        .join(NAMESPACE)
        .join("objects")
        .join(format!("{}.z3", hex(id)))
}

fn blocks(bytes: usize) -> u64 {
    (bytes as u64).next_multiple_of(4096)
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

    fn reference(&mut self, value: &ObjectRef) -> &mut Self {
        self.raw(&value.id).raw(&value.digest)
    }

    fn slots(&mut self, slots: &[(u8, ObjectRef)]) -> &mut Self {
        self.u32(slots.len() as u32);
        for (slot, child) in slots {
            self.u8(*slot).reference(child);
        }
        self
    }
}

/// Levels of the chunk tree above the data: none for a file of one chunk.
fn levels_for(last_chunk: u64) -> u8 {
    (u64::BITS - last_chunk.leading_zeros()).div_ceil(8) as u8
}

fn write_tree(
    target: &mut Target,
    chunks: Vec<(u64, ObjectRef)>,
    last: u64,
) -> Result<(u8, ObjectRef)> {
    let levels = levels_for(last);
    let mut nodes = chunks;
    for level in 1..=levels {
        nodes = write_level(target, nodes, "tree", |encoder, _| {
            encoder.u32(FORMAT).u8(level);
        })?;
    }
    match nodes.as_slice() {
        [(0, top)] => Ok((levels, *top)),
        _ => Err("the chunk list has more than one top node".into()),
    }
}

/// Groups numbered children by 256 and writes one object for each group.
fn write_level(
    target: &mut Target,
    children: Vec<(u64, ObjectRef)>,
    kind: &str,
    header: impl Fn(&mut Encoder, u64),
) -> Result<Vec<(u64, ObjectRef)>> {
    let mut parents = Vec::new();
    for group in children.chunk_by(|left, right| left.0 / FANOUT == right.0 / FANOUT) {
        let number = group[0].0 / FANOUT;
        let slots: Vec<(u8, ObjectRef)> = group
            .iter()
            .map(|(child, reference)| ((child % FANOUT) as u8, *reference))
            .collect();
        let mut encoder = Encoder::default();
        header(&mut encoder, number);
        encoder.slots(&slots);
        parents.push((number, target.put_object(kind, &encoder.0)?));
    }
    Ok(parents)
}

fn encode_record(inode: u64, entry: &Entry, content: &NewContent) -> Vec<u8> {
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
        NewContent::Zeros => encoder.u8(0),
        NewContent::Inline(bytes) => encoder.u8(1).bytes(bytes),
        NewContent::Stored { levels, reference } => encoder.u8(2).u8(*levels).reference(reference),
    };
    encoder.0
}

/// Writes the index pages, the generation record and `_root.age`.
fn write_metadata(
    target: &mut Target,
    records: Vec<(u64, Vec<u8>)>,
    next_inode: u64,
    store_id: [u8; 16],
) -> Result<()> {
    let mut pages = Vec::new();
    let same_page =
        |left: &(u64, _), right: &(u64, _)| left.0 / INODES_PER_PAGE == right.0 / INODES_PER_PAGE;
    for page in records.chunk_by(same_page) {
        let number = page[0].0 / INODES_PER_PAGE;
        let mut encoder = Encoder::default();
        encoder.u32(FORMAT).u8(0).u64(number).u32(page.len() as u32);
        for (_, record) in page {
            encoder.raw(record);
        }
        pages.push((number, target.put_object("index", &encoder.0)?));
    }
    let mut level = 0;
    while pages.last().is_some_and(|&(number, _)| number >= FANOUT) {
        level += 1;
        pages = write_level(target, pages, "index", |encoder, number| {
            encoder.u32(FORMAT).u8(level).u64(number);
        })?;
    }
    let slots: Vec<(u8, ObjectRef)> = pages
        .iter()
        .map(|&(number, reference)| (number as u8, reference))
        .collect();

    let mut generation = Encoder::default();
    generation
        .u32(FORMAT)
        .raw(&store_id)
        .u64(1)
        .raw(&random::<16>()?)
        // No previous generation, no origin and no checkpoint.
        .raw(&[0, 0, 0])
        .u64(next_inode)
        .u8(level)
        .slots(&slots);
    let generation = target.put_object("generation", &generation.0)?;

    let mut root = Encoder::default();
    root.u32(FORMAT).reference(&generation);
    let root = seal(&target.key, b"zerotrust-drive\0v3\0root", &root.0)?;
    target.put_file("_root.age", &root)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyFile {
    format_version: u32,
    algorithm: String,
    salt: Vec<u8>,
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
    store_id: [u8; 16],
    locked_data_key: Vec<u8>,
}

impl KeyFile {
    /// Ties the locked key to every other value of the file.
    fn label(&self) -> Vec<u8> {
        [
            b"zerotrust-drive\0v3\0data-key\0".as_slice(),
            &self.store_id,
            &self.salt,
            &self.m_cost.to_le_bytes(),
            &self.t_cost.to_le_bytes(),
            &self.p_cost.to_le_bytes(),
        ]
        .concat()
    }
}

fn lock_key(passphrase: &str, costs: Costs, key: Key, store_id: [u8; 16]) -> Result<Vec<u8>> {
    let salt: [u8; 16] = random()?;
    let costs = Costs {
        memory: costs.memory.max(DEFAULT_COSTS.memory),
        passes: costs.passes.max(DEFAULT_COSTS.passes),
        lanes: costs.lanes.max(DEFAULT_COSTS.lanes),
    };
    let passphrase_key = derive_key(passphrase, &salt, costs)?;
    let mut file = KeyFile {
        format_version: 2,
        algorithm: "argon2id".into(),
        salt: salt.to_vec(),
        m_cost: costs.memory,
        t_cost: costs.passes,
        p_cost: costs.lanes,
        store_id,
        locked_data_key: Vec::new(),
    };
    file.locked_data_key = seal(&passphrase_key, &file.label(), &key)?;
    serde_json::to_vec_pretty(&file).map_err(|error| format!("cannot write the key file: {error}"))
}

// ---------------------------------------------------------------------------
// Reading format 3 back, without any code of the writer
// ---------------------------------------------------------------------------

struct NewStore {
    path: PathBuf,
    key: Key,
    next_inode: u64,
    records: BTreeMap<u64, NewRecord>,
    metadata_objects: HashSet<OsString>,
}

struct NewRecord {
    entry: Entry,
    content: NewContent,
}

struct Decoder<'a>(&'a [u8]);

impl<'a> Decoder<'a> {
    fn take(&mut self, length: usize) -> Result<&'a [u8]> {
        let (value, rest) = self
            .0
            .split_at_checked(length)
            .ok_or("a new record is too short")?;
        self.0 = rest;
        Ok(value)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?
            .try_into()
            .map_err(|_| "a new record is too short".into())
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

    fn reference(&mut self) -> Result<ObjectRef> {
        Ok(ObjectRef {
            id: self.array()?,
            digest: self.array()?,
        })
    }

    /// Children in strictly rising order.
    fn slots(&mut self) -> Result<Vec<(u8, ObjectRef)>> {
        let mut slots = Vec::new();
        for _ in 0..self.u32()? {
            let slot = self.u8()?;
            if slots.last().is_some_and(|&(last, _)| last >= slot) {
                return Err("the children of a new record are out of order".into());
            }
            slots.push((slot, self.reference()?));
        }
        if slots.is_empty() {
            return Err("a new record has no children".into());
        }
        Ok(slots)
    }

    fn expect(&mut self, value: u32) -> Result<()> {
        if self.u32()? != value {
            return Err("a new record has a wrong version".into());
        }
        Ok(())
    }

    fn end(self) -> Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err("a new record has bytes after its end".into())
        }
    }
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
        let passphrase_key = derive_key(passphrase, &key_file.salt, costs)?;
        let key = open(
            &passphrase_key,
            &key_file.label(),
            &key_file.locked_data_key,
        )
        .and_then(|key| Key::try_from(key).ok())
        .ok_or("the new key file cannot be opened")?;
        let mut store = Self {
            path: path.to_path_buf(),
            key,
            next_inode: 0,
            records: BTreeMap::new(),
            metadata_objects: HashSet::new(),
        };

        let wire = read_bounded(&path.join("_root.age"), 4096)?;
        let root = open(&store.key, b"zerotrust-drive\0v3\0root", &wire)
            .ok_or("the new _root.age cannot be decrypted")?;
        let mut root = Decoder(&root);
        root.expect(3)?;
        let generation = root.reference()?;
        root.end()?;

        let generation = store.metadata("generation", &generation)?;
        let mut generation = Decoder(&generation);
        generation.expect(3)?;
        if generation.array::<16>()? != key_file.store_id || generation.u64()? != 1 {
            return Err("the new generation record is wrong".into());
        }
        generation.array::<16>()?;
        if generation.array::<3>()? != [0, 0, 0] {
            return Err("the new store names an older generation".into());
        }
        store.next_inode = generation.u64()?;
        let level = generation.u8()?;
        let pages = generation.slots()?;
        generation.end()?;
        if level > 0 && pages.last().is_none_or(|&(slot, _)| slot == 0) {
            return Err("the new index has a needless level".into());
        }
        for (slot, page) in pages {
            store.read_page(&page, level, u64::from(slot))?;
        }
        let entries = store
            .records
            .iter()
            .map(|(&inode, record)| (inode, record.entry.clone()))
            .collect();
        check_tree(&entries, store.next_inode)
            .map_err(|error| format!("the new index is wrong: {error}"))?;
        Ok(store)
    }

    fn wire(&self, reference: &ObjectRef, limit: usize) -> Result<Vec<u8>> {
        let path = self
            .path
            .join("_zdrive-v3/objects")
            .join(format!("{}.z3", hex(&reference.id)));
        let wire = read_bounded(&path, limit as u64 + 40)?;
        if fingerprint(&wire) != reference.digest {
            return Err(format!("{} was not written correctly", path.display()));
        }
        Ok(wire)
    }

    fn metadata(&mut self, kind: &str, reference: &ObjectRef) -> Result<Vec<u8>> {
        self.metadata_objects
            .insert(format!("{}.z3", hex(&reference.id)).into());
        let limit = if kind == "index" { 256 } else { 64 } * 1024;
        let label = [
            b"zerotrust-drive\0v3\0object\0".as_slice(),
            kind.as_bytes(),
            b"\0",
            &reference.id,
        ]
        .concat();
        open(&self.key, &label, &self.wire(reference, limit)?)
            .ok_or_else(|| format!("a new {kind} record cannot be decrypted"))
    }

    fn read_page(&mut self, page: &ObjectRef, level: u8, number: u64) -> Result<()> {
        let page = self.metadata("index", page)?;
        let mut page = Decoder(&page);
        page.expect(3)?;
        if page.u8()? != level || page.u64()? != number {
            return Err("a new index page is in the wrong place".into());
        }
        if level > 0 {
            let children = page.slots()?;
            page.end()?;
            for (slot, child) in children {
                self.read_page(&child, level - 1, number * 256 + u64::from(slot))?;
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
                return Err("a new index page is out of order".into());
            }
            let record = NewRecord::decode(&mut page)?;
            self.records.insert(inode, record);
        }
        if count == 0 {
            return Err("a new index page is empty".into());
        }
        page.end()
    }

    /// Reads a whole file and notes the objects that it uses.
    fn content_digest(
        &self,
        record: &NewRecord,
        objects: &mut HashSet<OsString>,
    ) -> Result<[u8; 32]> {
        let size = record.entry.size;
        let mut digest = ContentDigest::new(size);
        match &record.content {
            NewContent::Zeros => {}
            NewContent::Inline(bytes) => {
                if bytes.is_empty()
                    || bytes.len() > 256
                    || bytes.len() as u64 > size
                    || bytes.last() == Some(&0)
                {
                    return Err("the short contents of a new record are wrong".into());
                }
                digest.add(0, bytes);
            }
            NewContent::Stored { levels, reference } => {
                let last = size
                    .checked_sub(1)
                    .ok_or("an empty file has contents in the new store")?
                    / CHUNK as u64;
                let highest =
                    self.digest_tree(reference, *levels, 0, last, size, objects, &mut digest)?;
                if *levels > 0 && highest < 1 << (8 * (u32::from(*levels) - 1)) {
                    return Err("a new chunk list has a needless level".into());
                }
            }
        }
        Ok(digest.finish())
    }

    /// Returns the highest chunk number below `node`.
    #[allow(clippy::too_many_arguments)]
    fn digest_tree(
        &self,
        node: &ObjectRef,
        level: u8,
        first: u64,
        last: u64,
        size: u64,
        objects: &mut HashSet<OsString>,
        digest: &mut ContentDigest,
    ) -> Result<u64> {
        let name = format!("{}.z3", hex(&node.id));
        objects.insert(name.into());
        if level == 0 {
            let wire = self.wire(node, CHUNK)?;
            let label = [b"zerotrust-drive\0v2\0object\0data\0".as_slice(), &node.id].concat();
            let bytes = open(&self.key, &label, &wire).ok_or("a new chunk cannot be decrypted")?;
            let trimmed = trim_zeros(&bytes);
            if first > last
                || trimmed.is_empty()
                || bytes.len() as u64 > size - first * CHUNK as u64
            {
                return Err("a new chunk does not fit its file".into());
            }
            digest.add(first, trimmed);
            return Ok(first);
        }
        let label = [b"zerotrust-drive\0v3\0object\0tree\0".as_slice(), &node.id].concat();
        let plaintext = open(&self.key, &label, &self.wire(node, 64 * 1024)?)
            .ok_or("a new chunk list cannot be decrypted")?;
        let mut decoder = Decoder(&plaintext);
        decoder.expect(3)?;
        if decoder.u8()? != level {
            return Err("a new chunk list is in the wrong place".into());
        }
        let children = decoder.slots()?;
        decoder.end()?;
        let mut highest = first;
        for (slot, child) in children {
            let number = first + (u64::from(slot) << (8 * (u32::from(level) - 1)));
            highest = self.digest_tree(&child, level - 1, number, last, size, objects, digest)?;
        }
        Ok(highest)
    }

    fn object_names(&self) -> Result<HashSet<OsString>> {
        let directory = self.path.join("_zdrive-v3/objects");
        fs::read_dir(&directory)
            .and_then(|entries| entries.map(|entry| Ok(entry?.file_name())).collect())
            .map_err(|error| at(&directory, error))
    }
}

impl NewRecord {
    fn decode(page: &mut Decoder<'_>) -> Result<Self> {
        let name = String::from_utf8(page.bytes()?.to_vec())
            .map_err(|_| "a new record has an invalid name")?;
        let mut entry = Entry {
            name,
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
        let mut content = NewContent::Zeros;
        match page.u8()? {
            0 => entry.directory = true,
            1 => {
                entry.size = page.u64()?;
                content = match page.u8()? {
                    0 => NewContent::Zeros,
                    1 => NewContent::Inline(page.bytes()?.to_vec()),
                    2 => NewContent::Stored {
                        levels: page.u8()?,
                        reference: page.reference()?,
                    },
                    _ => return Err("a new record has unknown contents".into()),
                };
            }
            _ => return Err("a new record has an unknown type".into()),
        }
        Ok(Self { entry, content })
    }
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
    let ours = [
        "_kdf.json",
        "_root.age",
        NAMESPACE,
        "_probe-a",
        "_probe-b",
        ".DS_Store",
    ];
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

/// Whether a copied file shares its blocks with the original on this disk.
fn shares_blocks(path: &Path) -> Result<bool> {
    let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|error| error.to_string())?;
    // SAFETY: `statfs` is plain data, and the call only writes to it.
    let info = unsafe {
        let mut info: libc::statfs = std::mem::zeroed();
        if libc::statfs(c_path.as_ptr(), &mut info) != 0 {
            return Err(at(path, io::Error::last_os_error()));
        }
        info
    };
    #[cfg(target_os = "macos")]
    let shares = info
        .f_fstypename
        .starts_with(&b"apfs\0".map(|byte| byte as libc::c_char));
    #[cfg(target_os = "linux")]
    let shares = i128::from(info.f_type) == i128::from(libc::BTRFS_SUPER_MAGIC);
    Ok(shares)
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
    const FIXTURES: [(&str, &str); 3] = [
        ("v0", OLD_PASSPHRASE),
        ("v1", PASSPHRASE),
        ("v2", PASSPHRASE),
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

    fn digest_of(bytes: &[u8]) -> [u8; 32] {
        let mut digest = ContentDigest::new(bytes.len() as u64);
        for (number, chunk) in bytes.chunks(CHUNK).enumerate() {
            digest.add(number as u64, trim_zeros(chunk));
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
        let mut objects = HashSet::new();
        for (&inode, record) in &new.records {
            if record.entry.is_file() {
                let path = path_of(inode);
                let bytes = files.remove(&path).unwrap_or_else(|| panic!("{path}"));
                assert_eq!(record.entry.size, bytes.len() as u64, "{path}");
                assert_eq!(
                    new.content_digest(record, &mut objects).unwrap(),
                    digest_of(&bytes),
                    "{path}"
                );
            }
        }
        assert!(files.is_empty(), "missing: {:?}", files.keys());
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
            assert_eq!(
                new.content_digest(file, &mut HashSet::new()).unwrap(),
                digest.finish()
            );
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
    fn data_of_format_2_is_copied_and_older_data_gets_a_new_key() {
        let scene = Scene::fixture("v2");
        put_large_file(&scene, &[(0, &[1; 300]), (1, &[2; 300])], 2 * CHUNK as u64);
        let before = snapshot(&scene.store());
        scene.upgrade(PASSPHRASE).unwrap();
        let after = snapshot(&scene.store());
        let objects = |files: &BTreeMap<PathBuf, Option<Vec<u8>>>, suffix: &str| {
            files
                .iter()
                .filter(|(name, _)| name.extension().is_some_and(|found| found == suffix))
                .map(|(name, bytes)| (name.file_stem().unwrap().to_owned(), bytes.clone()))
                .collect::<BTreeMap<_, _>>()
        };
        let (before, after) = (objects(&before, "z2"), objects(&after, "z3"));
        let kept = after
            .iter()
            .filter(|(name, bytes)| before.get(*name) == Some(bytes));
        assert_eq!(kept.count(), 2);

        let keys = [(); 2].map(|()| {
            let scene = Scene::fixture("v1");
            scene.upgrade(PASSPHRASE).unwrap();
            NewStore::open(&scene.store(), PASSPHRASE).unwrap().key
        });
        assert_ne!(keys[0], keys[1]);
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
            assert!(kills >= 14, "{name}: only {kills} steps");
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
        assert!(scene.path("_index.age").exists());

        let scene = Scene::fixture("v2");
        let objects = scene.path("_zdrive-v2/objects");
        let largest = fs::read_dir(objects)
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
            let digest = new.content_digest(file.unwrap(), &mut HashSet::new());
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
            let digest = new.content_digest(&new.records[&number], &mut HashSet::new());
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
