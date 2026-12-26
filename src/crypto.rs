// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! The passphrase and the keys of the encrypted store.
//!
//! A random data key is the source of all keys of a store. It is kept in
//! `_kdf.json`, locked with a key that comes from the passphrase through
//! Argon2id with a random salt, so changing the passphrase rewrites only that
//! file. Argon2id is memory-hard, so guessing a passphrase against files copied
//! from cloud storage stays expensive.
//!
//! `docs/store-format-v4.md` defines the file, and `sealed.rs` encrypts the
//! data.

use crate::remote::unhex;
use crate::sealed::{PageKey, derive};
use crate::store::wire::{Wire, encode_count};
use argon2::{Algorithm, Argon2, Params, Version};
use aws_lc_rs::constant_time::verify_slices_are_equal;
use serde::{Deserialize, Serialize};
use std::io::Read;
use std::sync::atomic::{AtomicU64, Ordering};

/// Version of [`KdfParams`] and of the encryption they belong to where they are
/// stored on their own, beside a saved sign-in. Up to 0.29 it was 1.
pub const FORMAT_VERSION: u32 = 2;

/// Version of `_kdf.json`. Version 1 belongs to stores from before 0.28, and
/// version 2 to stores of 0.28 and 0.29.
pub(crate) const KEY_FILE_VERSION: u32 = 3;

const CIPHER: &str = "aes-256-gcm";

/// Associated data of the locked data key, before the values it covers.
const KEY_FILE_AAD: &[u8] = b"zerotrust-drive v4 key file";
const PASSPHRASE_CHECK_INFO: &[u8] = b"zerotrust-drive v4 passphrase check";
const LOCK_INFO: &[u8] = b"zerotrust-drive v4 lock";
const LOCKED_DATA_KEY_LEN: usize = 32 + crate::sealed::TAG_LEN;

/// Argon2id salt length. 16 bytes is well above Argon2's 8-byte
/// minimum and matches common practice.
pub const SALT_LEN: usize = 16;

/// Reject cloud-supplied KDF settings that would turn metadata parsing into a
/// resource-exhaustion attack. Existing drives use about 19 MiB, two passes,
/// and one lane; these caps leave ample room for future strengthening.
const MAX_KDF_FILE_LEN: u64 = 64 * 1024;
const MAX_M_COST_KIB: u32 = 256 * 1024;
const MAX_T_COST: u32 = 10;
const MAX_P_COST: u32 = 16;

static KDF_TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Argon2id settings and salt. The salt is not secret: it defeats precomputed
/// tables and makes two stores with the same passphrase derive different keys.
/// The costs are recorded too, so changing the defaults never locks anyone out.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct KdfParams {
    pub format_version: u32,
    pub algorithm: String,
    pub salt: Vec<u8>,
    pub m_cost: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

/// Fill `bytes` from the operating-system CSPRNG. Without a working system
/// RNG no salt, nonce or identifier can be generated safely, so this fails
/// loudly instead of degrading, exactly as `OsRng` did before.
pub(crate) fn fill_random(bytes: &mut [u8]) {
    if let Err(error) = getrandom::fill(bytes) {
        panic!("operating-system CSPRNG unavailable: {error}");
    }
}

impl KdfParams {
    /// Fresh params with a CSPRNG-generated salt and the current
    /// Argon2id cost defaults (OWASP baseline: 19 MiB, t=2, p=1).
    pub fn new_random() -> Self {
        let mut salt = vec![0u8; SALT_LEN];
        fill_random(&mut salt);
        Self {
            format_version: FORMAT_VERSION,
            algorithm: "argon2id".to_string(),
            salt,
            m_cost: Params::DEFAULT_M_COST,
            t_cost: Params::DEFAULT_T_COST,
            p_cost: Params::DEFAULT_P_COST,
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.format_version != FORMAT_VERSION {
            return Err(format!(
                "unsupported KDF format version {} (expected {FORMAT_VERSION})",
                self.format_version
            ));
        }
        if self.algorithm != "argon2id" {
            return Err(format!(
                "unsupported KDF algorithm {:?} (expected argon2id)",
                self.algorithm
            ));
        }
        if self.salt.len() != SALT_LEN {
            return Err(format!(
                "invalid Argon2id salt length {} (expected {SALT_LEN})",
                self.salt.len()
            ));
        }
        if self.m_cost > MAX_M_COST_KIB || self.t_cost > MAX_T_COST || self.p_cost > MAX_P_COST {
            return Err(format!(
                "KDF resource parameters exceed safety caps (m_cost <= {MAX_M_COST_KIB} KiB, t_cost <= {MAX_T_COST}, p_cost <= {MAX_P_COST})"
            ));
        }
        Params::new(self.m_cost, self.t_cost, self.p_cost, Some(32))
            .map_err(|e| format!("invalid Argon2id parameters: {e}"))?;
        Ok(())
    }
}

/// Path to the per-drive KDF metadata file.
pub fn kdf_path(base_path: &std::path::Path) -> std::path::PathBuf {
    base_path.join("_kdf.json")
}

/// The keys of one open store.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct StoreKey {
    pub(crate) data_key: [u8; 32],
    /// Fixed for the life of the store. A passphrase change keeps it.
    pub(crate) store_id: [u8; 16],
}

impl StoreKey {
    pub(crate) fn random() -> Self {
        let mut key = Self {
            data_key: [0; 32],
            store_id: [0; 16],
        };
        fill_random(&mut key.data_key);
        fill_random(&mut key.store_id);
        key
    }
}

impl std::fmt::Debug for StoreKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("StoreKey")
            .field("store_id", &self.store_id)
            .finish_non_exhaustive()
    }
}

/// Why a passphrase did not open a store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum UnlockError {
    /// It does not match `_kdf.json`. A damaged `_kdf.json` can look the same.
    WrongPassphrase,
    /// The passphrase could not be tried, or it is right and the file is
    /// damaged.
    Failed(String),
}

impl std::fmt::Display for UnlockError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::WrongPassphrase => formatter.write_str("wrong passphrase"),
            Self::Failed(error) => formatter.write_str(error),
        }
    }
}

/// Content of `_kdf.json`, the only plaintext file of a store.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct KeyFile {
    format_version: u32,
    cipher: String,
    algorithm: String,
    salt: Vec<u8>,
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
    pub(crate) store_id: [u8; 16],
    /// Shows whether a passphrase is right before anything is decrypted.
    passphrase_check: [u8; 32],
    locked_data_key: Vec<u8>,
    /// MD5 of the key files this one replaced, oldest first. It tells an older
    /// key record of a remote from a change made on another computer.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    replaces: Vec<String>,
}

/// How many replaced key files are remembered.
const MAX_REPLACED_KEY_FILES: usize = 16;

impl KeyFile {
    /// Locks `key` with a passphrase.
    pub(crate) fn lock(
        passphrase: &str,
        key: &StoreKey,
        settings: KdfParams,
    ) -> Result<Self, String> {
        Self::lock_replacing(passphrase, key, settings, Vec::new())
    }

    fn lock_replacing(
        passphrase: &str,
        key: &StoreKey,
        settings: KdfParams,
        replaces: Vec<String>,
    ) -> Result<Self, String> {
        let passphrase_key = try_derive_key(passphrase, &settings)?;
        let mut file = Self {
            format_version: KEY_FILE_VERSION,
            cipher: CIPHER.to_string(),
            algorithm: settings.algorithm,
            salt: settings.salt,
            m_cost: settings.m_cost,
            t_cost: settings.t_cost,
            p_cost: settings.p_cost,
            store_id: key.store_id,
            passphrase_check: derive(&passphrase_key, &key.store_id, &[PASSPHRASE_CHECK_INFO]),
            locked_data_key: key.data_key.to_vec(),
            replaces,
        };
        let aad = file.aad();
        let tag =
            file.lock_key(&passphrase_key)
                .seal_with(LOCK_NONCE, &aad, &mut file.locked_data_key);
        file.locked_data_key.extend_from_slice(&tag);
        Ok(file)
    }

    pub(crate) fn unlock(&self, passphrase: &str) -> Result<StoreKey, UnlockError> {
        let passphrase_key =
            try_derive_key(passphrase, &self.settings()).map_err(UnlockError::Failed)?;
        let check = derive(&passphrase_key, &self.store_id, &[PASSPHRASE_CHECK_INFO]);
        verify_slices_are_equal(&check, &self.passphrase_check)
            .map_err(|_| UnlockError::WrongPassphrase)?;
        let mut data_key = [0; 32];
        self.lock_key(&passphrase_key)
            .open_with(
                LOCK_NONCE,
                &self.aad(),
                &self.locked_data_key,
                &mut data_key,
            )
            .map_err(|_| {
                UnlockError::Failed(
                    "the passphrase is right, but the key file _kdf.json is damaged".into(),
                )
            })?;
        Ok(StoreKey {
            data_key,
            store_id: self.store_id,
        })
    }

    fn lock_key(&self, passphrase_key: &[u8; 32]) -> PageKey {
        PageKey::new(&derive(passphrase_key, &self.store_id, &[LOCK_INFO]))
    }

    /// Parses and checks the file. Nothing is derived from unchecked settings.
    pub(crate) fn parse(bytes: &[u8]) -> Result<Self, String> {
        #[derive(Deserialize)]
        struct Version {
            format_version: u32,
        }
        let Version { format_version } =
            serde_json::from_slice(bytes).map_err(|error| error.to_string())?;
        if format_version != KEY_FILE_VERSION {
            return Err(format!(
                "unsupported key file version {format_version} (expected {KEY_FILE_VERSION})"
            ));
        }
        let file: Self = serde_json::from_slice(bytes).map_err(|error| error.to_string())?;
        if file.cipher != CIPHER {
            return Err(format!(
                "unsupported cipher {:?} (expected {CIPHER})",
                file.cipher
            ));
        }
        file.settings().validate()?;
        if file.locked_data_key.len() != LOCKED_DATA_KEY_LEN {
            return Err("the locked data key has a wrong length".to_string());
        }
        if file.replaces.len() > MAX_REPLACED_KEY_FILES
            || file.replaces.iter().any(|md5| unhex::<16>(md5).is_none())
        {
            return Err("the list of replaced key files is malformed".to_string());
        }
        Ok(file)
    }

    pub(crate) fn to_bytes(&self) -> Result<Vec<u8>, String> {
        serde_json::to_vec_pretty(self).map_err(|error| error.to_string())
    }

    fn settings(&self) -> KdfParams {
        KdfParams {
            format_version: FORMAT_VERSION,
            algorithm: self.algorithm.clone(),
            salt: self.salt.clone(),
            m_cost: self.m_cost,
            t_cost: self.t_cost,
            p_cost: self.p_cost,
        }
    }

    /// Covers every other value of the file, so parts of two files cannot be
    /// combined. Only `passphrase_check` is missing, which is checked itself.
    fn aad(&self) -> Vec<u8> {
        let replaces: Vec<[u8; 16]> = self
            .replaces
            .iter()
            .map(|md5| unhex(md5).expect("parsed and created key files hold valid MD5s"))
            .collect();
        let mut aad = KEY_FILE_AAD.to_vec();
        self.format_version.encode(&mut aad);
        encode_bytes(self.cipher.as_bytes(), &mut aad);
        encode_bytes(self.algorithm.as_bytes(), &mut aad);
        encode_bytes(&self.salt, &mut aad);
        self.m_cost.encode(&mut aad);
        self.t_cost.encode(&mut aad);
        self.p_cost.encode(&mut aad);
        self.store_id.encode(&mut aad);
        replaces.encode(&mut aad);
        aad
    }
}

/// Every lock has a new salt and therefore a key that is used once.
const LOCK_NONCE: [u8; 12] = [0; 12];

fn encode_bytes(bytes: &[u8], out: &mut Vec<u8>) {
    encode_count(bytes.len(), out);
    out.extend_from_slice(bytes);
}

/// `_kdf.json` with the exact bytes it was parsed from, which a remote needs.
#[derive(Clone, Debug)]
pub(crate) struct StoredKeyFile {
    pub(crate) file: KeyFile,
    pub(crate) bytes: Vec<u8>,
}

impl StoredKeyFile {
    /// Locks the same data key with another passphrase.
    pub(crate) fn relock(
        &self,
        passphrase: &str,
        key: &StoreKey,
        settings: KdfParams,
    ) -> Result<KeyFile, String> {
        let mut replaces = self.file.replaces.clone();
        replaces.push(key_file_md5(&self.bytes));
        let forgotten = replaces.len().saturating_sub(MAX_REPLACED_KEY_FILES);
        replaces.drain(..forgotten);
        KeyFile::lock_replacing(passphrase, key, settings, replaces)
    }

    /// Whether this key file came later than the one in `bytes`.
    pub(crate) fn replaced(&self, bytes: &[u8]) -> bool {
        self.file.replaced(&key_file_md5(bytes))
    }
}

impl KeyFile {
    /// Whether this key file came later than the one with this MD5.
    pub(crate) fn replaced(&self, md5: &str) -> bool {
        self.replaces.iter().any(|replaced| replaced == md5)
    }
}

fn key_file_md5(bytes: &[u8]) -> String {
    crate::remote::hex(&crate::remote::md5_bytes(bytes))
}

/// Reads `_kdf.json` without checking its contents. `Ok(None)` means there is
/// none yet.
pub(crate) fn read_key_file(base_path: &std::path::Path) -> Result<Option<Vec<u8>>, String> {
    let path = kdf_path(base_path);
    let file = {
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW);
        }
        match options.open(&path) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("open {}: {e}", path.display())),
        }
    };
    let metadata = file
        .metadata()
        .map_err(|e| format!("stat {}: {e}", path.display()))?;
    if !metadata.is_file() {
        return Err(format!(
            "{} is not a regular KDF metadata file",
            path.display()
        ));
    }
    let len = metadata.len();
    if len > MAX_KDF_FILE_LEN {
        return Err(format!(
            "{} is unexpectedly large ({len} bytes; maximum {MAX_KDF_FILE_LEN})",
            path.display()
        ));
    }
    let mut bytes = Vec::with_capacity(len as usize);
    file.take(MAX_KDF_FILE_LEN + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    if bytes.len() as u64 > MAX_KDF_FILE_LEN {
        return Err(format!(
            "{} grew beyond the {MAX_KDF_FILE_LEN}-byte maximum while being read",
            path.display()
        ));
    }
    Ok(Some(bytes))
}

/// Reads and checks `_kdf.json`. `Ok(None)` means there is none yet.
pub(crate) fn load_key_file(base_path: &std::path::Path) -> Result<Option<StoredKeyFile>, String> {
    let Some(bytes) = read_key_file(base_path)? else {
        return Ok(None);
    };
    let file = KeyFile::parse(&bytes)
        .map_err(|error| format!("read {}: {error}", kdf_path(base_path).display()))?;
    Ok(Some(StoredKeyFile { file, bytes }))
}

/// Publish a new `_kdf.json` without ever replacing an existing one. A delayed
/// cloud copy appearing during initialization must win rather than becoming
/// undecryptable. A hard-link publication keeps the fully fsynced
/// temp atomic; filesystems without hard links use `create_new` and fail
/// closed with a partial target after a crash.
#[cfg(test)]
pub(crate) fn save_key_file(base_path: &std::path::Path, file: &KeyFile) -> Result<(), String> {
    publish_key_file(base_path, file, |_| Ok(()))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum KdfPublicationPhase {
    Before,
    After,
}

fn create_key_file_temp(
    base_path: &std::path::Path,
) -> Result<(std::path::PathBuf, std::fs::File), String> {
    loop {
        let sequence = KDF_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp = base_path.join(format!("._kdf.json.{}.{sequence}.tmp", std::process::id()));
        let mut options = std::fs::OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW);
        }
        match options.open(&tmp) {
            Ok(file) => return Ok((tmp, file)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("create {}: {e}", tmp.display())),
        }
    }
}

/// Deletes the staging files `._kdf.json.<process>.<number>.tmp` that an
/// interrupted write left beside a complete `_kdf.json`. A file that belongs to
/// another store stays, and so do all names a sync program would make. The
/// caller holds the operation lock of the store.
pub(crate) fn remove_staged_key_files(base_path: &std::path::Path) -> Result<(), String> {
    // A missing or damaged key file is reported by the checks that follow.
    let Ok(Some(current)) = load_key_file(base_path) else {
        return Ok(());
    };
    let describe = |error: std::io::Error| format!("read {}: {error}", base_path.display());
    for entry in std::fs::read_dir(base_path).map_err(describe)? {
        let entry = entry.map_err(describe)?;
        let name = entry.file_name();
        if !name.to_str().is_some_and(is_staged_key_file_name) {
            continue;
        }
        let path = entry.path();
        let metadata = std::fs::symlink_metadata(&path).map_err(describe)?;
        if !metadata.is_file() || metadata.len() > MAX_KDF_FILE_LEN {
            continue;
        }
        let bytes =
            std::fs::read(&path).map_err(|error| format!("read {}: {error}", path.display()))?;
        if KeyFile::parse(&bytes).is_ok_and(|staged| staged.store_id != current.file.store_id) {
            continue;
        }
        std::fs::remove_file(&path)
            .map_err(|error| format!("remove {}: {error}", path.display()))?;
    }
    Ok(())
}

fn is_staged_key_file_name(name: &str) -> bool {
    let is_number = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
    name.strip_prefix("._kdf.json.")
        .and_then(|rest| rest.strip_suffix(".tmp"))
        .and_then(|rest| rest.split_once('.'))
        .is_some_and(|(process, sequence)| is_number(process) && is_number(sequence))
}

/// Gives a store that a first pull fills the key file of the remote, or a newer
/// one after an interruption. The caller holds the operation lock of the store.
pub(crate) fn install_key_file(base_path: &std::path::Path, bytes: &[u8]) -> Result<(), String> {
    remove_staged_key_files(base_path)?;
    let current = load_key_file(base_path)?;
    if let Some(current) = &current {
        if current.bytes == bytes {
            return Ok(());
        }
        if KeyFile::parse(bytes)?.store_id != current.file.store_id {
            return Err(format!(
                "{} belongs to a different store and is not replaced",
                kdf_path(base_path).display()
            ));
        }
    }
    write_key_file(base_path, current.map(|file| file.bytes).as_deref(), bytes)
}

/// Replaces the bytes of `_kdf.json` in one step, provided that they are still
/// `expected`. The caller holds the operation lock of the store. After an error
/// or a crash the store has either the old file or the new one.
pub(crate) fn replace_key_file(
    base_path: &std::path::Path,
    expected: &[u8],
    bytes: &[u8],
) -> Result<(), String> {
    write_key_file(base_path, Some(expected), bytes)
}

fn write_key_file(
    base_path: &std::path::Path,
    expected: Option<&[u8]>,
    bytes: &[u8],
) -> Result<(), String> {
    use std::io::Write;
    let path = kdf_path(base_path);
    let (temp, mut staged) = create_key_file_temp(base_path)?;
    let replaced = staged
        .write_all(bytes)
        .and_then(|()| staged.sync_all())
        .map_err(|error| format!("write {}: {error}", temp.display()))
        .and_then(|()| {
            if read_key_file(base_path)?.as_deref() == expected {
                Ok(())
            } else {
                Err(format!("{} changed in the meantime", path.display()))
            }
        })
        .and_then(|()| {
            std::fs::rename(&temp, &path)
                .map_err(|error| format!("replace {}: {error}", path.display()))
        });
    if replaced.is_err() {
        let _ = std::fs::remove_file(&temp);
        return replaced;
    }
    std::fs::File::open(base_path)
        .and_then(|directory| directory.sync_all())
        .map_err(|error| format!("sync {}: {error}", base_path.display()))
}

/// Publish brand-new KDF metadata while a caller-supplied read-only guard
/// verifies that no encrypted head or recovery intent arrived concurrently.
/// The guard runs after the durable temp is staged, immediately before the
/// canonical name is created, and immediately after it becomes visible. A
/// failed guard preserves the staged temp and any canonical KDF already
/// published so no local or provider evidence is silently discarded.
fn publish_key_file<F>(
    base_path: &std::path::Path,
    file: &KeyFile,
    mut publication_guard: F,
) -> Result<(), String>
where
    F: FnMut(KdfPublicationPhase) -> Result<(), String>,
{
    use std::io::Write;
    let path = kdf_path(base_path);
    let json = file.to_bytes()?;
    let (tmp, mut f) = create_key_file_temp(base_path)?;
    let mut preserve_temp_on_error = false;
    let sync_parent = || {
        std::fs::File::open(base_path)
            .map_err(|e| format!("open KDF parent {}: {e}", base_path.display()))?
            .sync_all()
            .map_err(|e| format!("sync KDF parent {}: {e}", base_path.display()))
    };
    let result = (|| -> Result<(), String> {
        f.write_all(&json).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
        drop(f);
        // Make the complete temp name durable before attempting publication.
        sync_parent()?;
        preserve_temp_on_error = true;
        publication_guard(KdfPublicationPhase::Before)
            .map_err(|error| format!("refuse new KDF publication: {error}"))?;
        match std::fs::hard_link(&tmp, &path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(format!(
                    "refusing to replace KDF metadata that appeared at {}",
                    path.display()
                ));
            }
            Err(link_error) => {
                // The failed hard-link attempt may have taken arbitrarily
                // long. Recheck immediately before the non-atomic fallback
                // makes its canonical name visible.
                publication_guard(KdfPublicationPhase::Before)
                    .map_err(|error| format!("refuse fallback KDF publication: {error}"))?;
                let mut options = std::fs::OpenOptions::new();
                options.create_new(true).write(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    options.custom_flags(libc::O_NOFOLLOW);
                }
                let mut target = options.open(&path).map_err(|e| {
                    format!(
                        "publish new KDF metadata {} after hard-link publication failed ({link_error}): {e}",
                        path.display()
                    )
                })?;
                target
                    .write_all(&json)
                    .map_err(|e| format!("write new KDF metadata {}: {e}", path.display()))?;
                target
                    .sync_all()
                    .map_err(|e| format!("sync new KDF metadata {}: {e}", path.display()))?;
            }
        }
        publication_guard(KdfPublicationPhase::After).map_err(|error| {
            format!(
                "encrypted controls appeared across new KDF publication; preserving the canonical KDF and its durable staging file: {error}"
            )
        })?;
        // Persist the canonical publication before dropping its recovery name.
        sync_parent()?;
        std::fs::remove_file(&tmp)
            .map_err(|e| format!("remove published KDF temp {}: {e}", tmp.display()))?;
        sync_parent()
    })();
    if result.is_err() && !preserve_temp_on_error {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// Creates the key file of a new store: the random `key`, locked with
/// `passphrase`.
///
/// Only for a directory that holds no store. Beside existing ciphertext, a new
/// data key could not open it.
pub(crate) fn create_key_file<F>(
    base_path: &std::path::Path,
    passphrase: &str,
    key: &StoreKey,
    publication_guard: F,
) -> Result<StoredKeyFile, String>
where
    F: FnMut(KdfPublicationPhase) -> Result<(), String>,
{
    let file = KeyFile::lock(passphrase, key, KdfParams::new_random())?;
    publish_key_file(base_path, &file, publication_guard)?;
    let stored = load_key_file(base_path)?.ok_or_else(|| {
        format!(
            "new KDF metadata {} disappeared immediately after publication",
            kdf_path(base_path).display()
        )
    })?;
    if stored.file != file {
        return Err(format!(
            "{} changed immediately after publication",
            kdf_path(base_path).display()
        ));
    }
    Ok(stored)
}

/// Derives a 256-bit key from a passphrase with Argon2id, using the stored salt
/// and costs.
pub fn try_derive_key(passphrase: &str, kdf: &KdfParams) -> Result<[u8; 32], String> {
    kdf.validate()?;
    let params = Params::new(kdf.m_cost, kdf.t_cost, kdf.p_cost, Some(32))
        .map_err(|e| format!("invalid Argon2id parameters: {e}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = [0u8; 32];
    argon2
        .hash_password_into(passphrase.as_bytes(), &kdf.salt, &mut key)
        .map_err(|e| format!("Argon2id key derivation failed: {e}"))?;
    Ok(key)
}

#[cfg(test)]
pub(crate) fn derive_key(passphrase: &str, kdf: &KdfParams) -> [u8; 32] {
    try_derive_key(passphrase, kdf).expect("argon2 key derivation failed")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_kdf() -> KdfParams {
        // Cheap params keep the test suite fast — production drives use
        // the OWASP defaults via `KdfParams::new_random`.
        KdfParams {
            format_version: FORMAT_VERSION,
            algorithm: "argon2id".to_string(),
            salt: vec![7u8; SALT_LEN],
            m_cost: 8, // KiB — minimum-ish, fast
            t_cost: 1,
            p_cost: 1,
        }
    }

    #[test]
    fn derive_key_is_deterministic_per_salt() {
        let kdf = test_kdf();
        assert_eq!(derive_key("pw", &kdf), derive_key("pw", &kdf));
    }

    #[test]
    fn different_salt_yields_different_key() {
        let mut a = test_kdf();
        a.salt = vec![1u8; SALT_LEN];
        let mut b = test_kdf();
        b.salt = vec![2u8; SALT_LEN];
        assert_ne!(derive_key("pw", &a), derive_key("pw", &b));
    }

    fn test_store_key() -> StoreKey {
        StoreKey {
            data_key: [0x33; 32],
            store_id: [0x44; 16],
        }
    }

    #[test]
    fn a_key_file_opens_only_with_its_passphrase() {
        let key = test_store_key();
        let file = KeyFile::lock("right", &key, test_kdf()).unwrap();
        let read = KeyFile::parse(&file.to_bytes().unwrap()).unwrap();
        assert_eq!(read, file);
        assert_eq!(read.unlock("right").unwrap(), key);
        assert_eq!(read.unlock("wrong"), Err(UnlockError::WrongPassphrase));
        assert!(!format!("{key:?}").contains("51"), "{key:?}");
    }

    #[test]
    fn a_new_passphrase_keeps_the_keys() {
        let key = test_store_key();
        let mut settings = test_kdf();
        settings.salt = vec![9; SALT_LEN];
        let changed = KeyFile::lock("new", &key, settings).unwrap();
        assert_eq!(changed.unlock("new").unwrap(), key);
        assert_eq!(changed.unlock("old"), Err(UnlockError::WrongPassphrase));
    }

    #[test]
    fn parts_of_two_key_files_cannot_be_combined() {
        let file = KeyFile::lock("pw", &test_store_key(), test_kdf()).unwrap();
        for change in [
            (|file: &mut KeyFile| file.store_id[0] ^= 1) as fn(&mut KeyFile),
            |file| file.salt[0] ^= 1,
            |file| file.m_cost += 8,
            |file| file.t_cost += 1,
            |file| file.passphrase_check[31] ^= 1,
        ] {
            let mut changed = file.clone();
            change(&mut changed);
            assert_eq!(changed.unlock("pw"), Err(UnlockError::WrongPassphrase));
        }
        // The passphrase can be told apart from the damage here.
        for change in [
            (|file: &mut KeyFile| file.locked_data_key[30] ^= 1) as fn(&mut KeyFile),
            |file| file.locked_data_key[47] ^= 1,
            |file| file.replaces.push("00".repeat(16)),
            |file| file.format_version += 1,
            |file| file.cipher = "aes-256-gcm ".into(),
        ] {
            let mut changed = file.clone();
            change(&mut changed);
            assert!(matches!(changed.unlock("pw"), Err(UnlockError::Failed(_))));
            assert_eq!(changed.unlock("no"), Err(UnlockError::WrongPassphrase));
        }
    }

    #[test]
    fn a_new_store_gets_its_own_random_keys() {
        let dir = std::path::PathBuf::from("target/test-key-file-create");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        assert!(load_key_file(&dir).unwrap().is_none());

        let key = StoreKey::random();
        let stored = create_key_file(&dir, "pw", &key, |_| Ok(())).unwrap();
        let loaded = load_key_file(&dir).unwrap().unwrap();
        assert_eq!(loaded.file, stored.file);
        assert_eq!(loaded.bytes, std::fs::read(kdf_path(&dir)).unwrap());
        assert_eq!(loaded.file.unlock("pw").unwrap(), key);
        assert_eq!(loaded.file.store_id, key.store_id);
        assert_ne!(StoreKey::random(), StoreKey::random());

        let before = std::fs::read(kdf_path(&dir)).unwrap();
        assert!(create_key_file(&dir, "pw", &key, |_| Ok(())).is_err());
        assert_eq!(std::fs::read(kdf_path(&dir)).unwrap(), before);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn kdf_io_does_not_follow_metadata_or_predictable_temp_symlinks() {
        use std::os::unix::fs::symlink;

        let root = std::path::PathBuf::from("target/test-kdf-symlinks");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let outside = root.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        let sentinel = outside.join("sentinel");
        std::fs::write(&sentinel, b"unchanged").unwrap();

        let save_dir = root.join("save");
        std::fs::create_dir_all(&save_dir).unwrap();
        symlink(&sentinel, save_dir.join("_kdf.json.tmp")).unwrap();
        let file = KeyFile::lock("pw", &test_store_key(), test_kdf()).unwrap();
        save_key_file(&save_dir, &file).unwrap();
        assert_eq!(std::fs::read(&sentinel).unwrap(), b"unchanged");

        let load_dir = root.join("load");
        std::fs::create_dir_all(&load_dir).unwrap();
        symlink("../save/_kdf.json", load_dir.join("_kdf.json")).unwrap();
        assert!(load_key_file(&load_dir).is_err());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn staging_files_of_an_interrupted_key_change_are_removed() {
        let dir = std::env::temp_dir().join(format!("zdrive-staged-key-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let staged = |name: &str| dir.join(name);
        let own = StoreKey::random();
        let lock = |key: &StoreKey| {
            let file = KeyFile::lock("pw", key, test_kdf()).unwrap();
            (file.to_bytes().unwrap(), file)
        };
        let ours = staged("._kdf.json.71.3.tmp");
        std::fs::write(&ours, lock(&own).0).unwrap();

        // Without a key file this one may be all that opens the data.
        remove_staged_key_files(&dir).unwrap();
        assert!(ours.exists());

        save_key_file(&dir, &lock(&own).1).unwrap();
        let torn = staged("._kdf.json.72.0.tmp");
        std::fs::write(&torn, b"{\"version\":").unwrap();
        let foreign = staged("._kdf.json.73.0.tmp");
        std::fs::write(&foreign, lock(&StoreKey::random()).0).unwrap();
        let conflict = staged("._kdf.json.74.0 (1).tmp");
        std::fs::write(&conflict, b"").unwrap();
        remove_staged_key_files(&dir).unwrap();
        assert!(!ours.exists() && !torn.exists());
        assert!(foreign.exists() && conflict.exists());

        // The same with a damaged key file as without one.
        std::fs::write(&ours, lock(&own).0).unwrap();
        std::fs::write(kdf_path(&dir), b"damaged").unwrap();
        remove_staged_key_files(&dir).unwrap();
        assert!(ours.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_key_file_remembers_a_bounded_number_of_replaced_ones() {
        let key = StoreKey::random();
        let mut stored = Vec::new();
        for _ in 0..MAX_REPLACED_KEY_FILES + 3 {
            let file = match stored.last() {
                None => KeyFile::lock("pw", &key, test_kdf()),
                Some(last) => StoredKeyFile::relock(last, "pw", &key, test_kdf()),
            }
            .unwrap();
            let bytes = file.to_bytes().unwrap();
            let file = KeyFile::parse(&bytes).unwrap();
            assert_eq!(file.unlock("pw").unwrap(), key);
            stored.push(StoredKeyFile { file, bytes });
        }
        let newest = stored.pop().unwrap();
        let remembered: Vec<bool> = stored
            .iter()
            .map(|older| newest.replaced(&older.bytes))
            .collect();
        assert_eq!(remembered[..2], [false; 2]);
        assert!(remembered[2..].iter().all(|known| *known));

        // Whoever can write the store cannot make a change look older.
        let mut forged = newest.file.clone();
        forged.replaces.pop();
        assert!(forged.unlock("pw").is_err());
    }

    #[test]
    fn a_download_replaces_a_key_file_only_with_one_of_the_same_store() {
        let dir = crate::remote::TestDir::new("install-key-file");
        let lock = |passphrase, key: &StoreKey| {
            let file = KeyFile::lock(passphrase, key, test_kdf()).unwrap();
            file.to_bytes().unwrap()
        };
        let key = test_store_key();
        let (old, new) = (lock("old", &key), lock("new", &key));
        for bytes in [&old, &old, &new] {
            install_key_file(dir.path(), bytes).unwrap();
            assert_eq!(read_key_file(dir.path()).unwrap().unwrap(), *bytes);
        }
        let other = lock("new", &StoreKey::random());
        let error = install_key_file(dir.path(), &other).unwrap_err();
        assert!(error.contains("different store"), "{error}");
        assert_eq!(read_key_file(dir.path()).unwrap().unwrap(), new);
    }

    #[test]
    fn untrusted_key_files_are_refused_before_derivation() {
        let valid = KeyFile::lock("pw", &test_store_key(), test_kdf()).unwrap();
        for change in [
            (|file: &mut KeyFile| file.format_version = 1) as fn(&mut KeyFile),
            |file| file.format_version = 2,
            |file| file.format_version = KEY_FILE_VERSION + 1,
            |file| file.cipher = "xchacha20-poly1305".to_string(),
            |file| file.algorithm = "argon2i".to_string(),
            |file| {
                file.salt.pop();
            },
            |file| file.m_cost = MAX_M_COST_KIB + 1,
            |file| file.t_cost = MAX_T_COST + 1,
            |file| file.p_cost = MAX_P_COST + 1,
            |file| file.m_cost = 1,
            |file| {
                file.locked_data_key.pop();
            },
            |file| file.replaces.push("not an MD5".to_string()),
            |file| file.replaces = vec!["00".repeat(16); MAX_REPLACED_KEY_FILES + 1],
        ] {
            let mut file = valid.clone();
            change(&mut file);
            assert!(
                KeyFile::parse(&file.to_bytes().unwrap()).is_err(),
                "must be refused: {file:?}"
            );
        }
        let mut extra: serde_json::Value =
            serde_json::from_slice(&valid.to_bytes().unwrap()).unwrap();
        extra["extra"] = 1.into();
        assert!(KeyFile::parse(&serde_json::to_vec(&extra).unwrap()).is_err());

        let dir = std::path::PathBuf::from("target/test-kdf-validation");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(kdf_path(&dir), vec![b' '; MAX_KDF_FILE_LEN as usize + 1]).unwrap();
        assert!(
            load_key_file(&dir)
                .unwrap_err()
                .contains("unexpectedly large")
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    // Known-answer tests pin the key file across dependency upgrades. A failure
    // here means that existing stores would stop opening: never "fix" it by
    // updating the expected values without a new format version and an upgrade
    // script.

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    // Computed with an independent implementation: OpenSSL's Argon2id, HKDF and
    // AES-GCM through Python's `cryptography`.
    #[test]
    fn kat_key_file_is_stable() {
        for (replaces, aad, locked) in [
            (
                Vec::new(),
                KAT_KEY_FILE_AAD.to_string() + "00000000",
                KAT_LOCKED_DATA_KEY,
            ),
            (
                vec!["a1".repeat(16), "b2".repeat(16)],
                KAT_KEY_FILE_AAD.to_string() + "02000000" + &"a1".repeat(16) + &"b2".repeat(16),
                KAT_RELOCKED_DATA_KEY,
            ),
        ] {
            let passphrase = "correct horse battery staple";
            let file = KeyFile::lock_replacing(passphrase, &test_store_key(), test_kdf(), replaces)
                .unwrap();
            assert_eq!(hex(&file.passphrase_check), KAT_PASSPHRASE_CHECK);
            assert_eq!(hex(&file.aad()), aad);
            assert_eq!(hex(&file.locked_data_key), locked);
            assert_eq!(file.unlock(passphrase).unwrap(), test_store_key());
        }
    }

    const KAT_PASSPHRASE_CHECK: &str =
        "733e93d75909fc26c4b014cdd78065b75dca74bbab3ba78f239d43d9ff008870";
    const KAT_KEY_FILE_AAD: &str = "7a65726f74727573742d6472697665207634206b65792066696c65030000000b0000006165732d3235362d67636d080000006172676f6e326964100000000707070707070707070707070707070708000000010000000100000044444444444444444444444444444444";
    const KAT_LOCKED_DATA_KEY: &str = "05bab6be60165cd90dad7138e7b52b5b2ed2501c0fc2d30e13e37adbc48690146ad7db0352f01dc8eb55efa92cb1c087";
    const KAT_RELOCKED_DATA_KEY: &str = "05bab6be60165cd90dad7138e7b52b5b2ed2501c0fc2d30e13e37adbc4869014cf3d0c32c3216bb7467c48cb86e073aa";

    #[test]
    fn kat_argon2id_key_derivation_is_stable() {
        let cheap = test_kdf();
        assert_eq!(
            hex(&derive_key("correct horse battery staple", &cheap)),
            "6d9d4cd2bf048c1f142287a80b105d85f868b75b4e15f51ba23c513f1ffb4cb1"
        );

        let production = KdfParams {
            salt: (0u8..SALT_LEN as u8).collect(),
            ..KdfParams::new_random()
        };
        assert_eq!(
            (production.m_cost, production.t_cost, production.p_cost),
            (19 * 1024, 2, 1),
            "new drives must keep the OWASP Argon2id baseline"
        );
        assert_eq!(
            hex(&derive_key("correct horse battery staple", &production)),
            "818259b6310026a8e0dbac5d2e6927abcfdb07b32258fac4f61b18b80f929085"
        );
    }
}
