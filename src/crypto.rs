// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! Key derivation + authenticated encryption for the encrypted store.
//!
//! A random data key encrypts every object of a store. It is kept in
//! `_kdf.json`, locked with a key that comes from the passphrase through
//! Argon2id with a random salt, so changing the passphrase rewrites only that
//! file. Argon2id is memory-hard, so guessing a passphrase against files copied
//! from cloud storage stays expensive.
//!
//! Every ciphertext uses XChaCha20-Poly1305 with a random 24-byte nonce. One
//! long-lived key encrypts all objects of a store, and a repeated nonce would
//! be catastrophic; 192 random bits make that practically impossible, which a
//! 96-bit nonce would not.

use argon2::{Algorithm, Argon2, Params, Version};
use blake2::{Blake2s256, Digest};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, AeadInOut, KeyInit, Payload},
};
use serde::{Deserialize, Serialize};
use std::io::Read;
use std::sync::atomic::{AtomicU64, Ordering};

/// Version of [`KdfParams`] where they are stored on their own, beside a saved
/// sign-in.
pub const FORMAT_VERSION: u32 = 1;

/// Version of `_kdf.json`. Version 1 belongs to stores from before 0.28.
pub(crate) const KEY_FILE_VERSION: u32 = 2;

/// Associated data of the locked data key, before the values it covers.
const DATA_KEY_AAD: &[u8] = b"zerotrust-drive\0v3\0data-key\0";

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

/// XChaCha20-Poly1305 extended nonce length (192-bit).
#[cfg(test)]
pub(crate) const XNONCE_LEN: usize = 24;
#[cfg(not(test))]
const XNONCE_LEN: usize = 24;

/// Poly1305 authentication-tag length appended to every ciphertext.
const TAG_LEN: usize = 16;

/// Bytes added to each plaintext: 24-byte nonce + 16-byte tag.
pub(crate) const CIPHERTEXT_OVERHEAD: u64 = (XNONCE_LEN + TAG_LEN) as u64;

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
    /// It does not open the locked data key. A damaged `_kdf.json` looks the
    /// same.
    WrongPassphrase,
    /// The passphrase could not be tried.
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
    algorithm: String,
    salt: Vec<u8>,
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
    pub(crate) store_id: [u8; 16],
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
            algorithm: settings.algorithm,
            salt: settings.salt,
            m_cost: settings.m_cost,
            t_cost: settings.t_cost,
            p_cost: settings.p_cost,
            store_id: key.store_id,
            locked_data_key: Vec::new(),
            replaces,
        };
        file.locked_data_key = encrypt_bytes(&passphrase_key, &key.data_key, &file.aad())?;
        Ok(file)
    }

    pub(crate) fn unlock(&self, passphrase: &str) -> Result<StoreKey, UnlockError> {
        let passphrase_key =
            try_derive_key(passphrase, &self.settings()).map_err(UnlockError::Failed)?;
        let data_key = decrypt_bytes(&passphrase_key, &self.locked_data_key, &self.aad())
            .map_err(|_| UnlockError::WrongPassphrase)?;
        Ok(StoreKey {
            data_key: data_key.try_into().map_err(|_| {
                UnlockError::Failed("the locked data key has a wrong length".into())
            })?,
            store_id: self.store_id,
        })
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
        file.settings().validate()?;
        if file.locked_data_key.len() as u64 != 32 + CIPHERTEXT_OVERHEAD {
            return Err("the locked data key has a wrong length".to_string());
        }
        if file.replaces.len() > MAX_REPLACED_KEY_FILES
            || file
                .replaces
                .iter()
                .any(|md5| crate::remote::unhex::<16>(md5).is_none())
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
    /// combined.
    fn aad(&self) -> Vec<u8> {
        [
            DATA_KEY_AAD,
            &self.store_id,
            &self.salt,
            &self.m_cost.to_le_bytes(),
            &self.t_cost.to_le_bytes(),
            &self.p_cost.to_le_bytes(),
            self.replaces.concat().as_bytes(),
        ]
        .concat()
    }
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

/// Replaces the bytes of `_kdf.json` in one step, provided that they are still
/// `expected`. The caller holds the operation lock of the store. After an error
/// or a crash the store has either the old file or the new one.
pub(crate) fn replace_key_file(
    base_path: &std::path::Path,
    expected: &[u8],
    bytes: &[u8],
) -> Result<(), String> {
    use std::io::Write;
    let path = kdf_path(base_path);
    let (temp, mut staged) = create_key_file_temp(base_path)?;
    let replaced = staged
        .write_all(bytes)
        .and_then(|()| staged.sync_all())
        .map_err(|error| format!("write {}: {error}", temp.display()))
        .and_then(|()| match read_key_file(base_path)? {
            Some(current) if current == expected => Ok(()),
            _ => Err(format!("{} changed in the meantime", path.display())),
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

/// Creates the key file of a new store: a random data key, locked with
/// `passphrase`.
///
/// Only for a directory that holds no store. Beside existing ciphertext, a new
/// data key could not open it.
pub(crate) fn create_key_file<F>(
    base_path: &std::path::Path,
    passphrase: &str,
    publication_guard: F,
) -> Result<(StoredKeyFile, StoreKey), String>
where
    F: FnMut(KdfPublicationPhase) -> Result<(), String>,
{
    let key = StoreKey::random();
    let file = KeyFile::lock(passphrase, &key, KdfParams::new_random())?;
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
    Ok((stored, key))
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

/// Identity of one exact ciphertext: its length and the BLAKE2s-256 digest of
/// every byte.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct RecoveryFingerprint {
    pub(crate) len: u64,
    pub(crate) digest: [u8; 32],
}

/// Fingerprints a file without reading it into memory. Fails if its size
/// changes meanwhile.
pub(crate) fn ciphertext_fingerprint_bounded(
    path: &std::path::Path,
    max_len: u64,
) -> Result<RecoveryFingerprint, String> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = options
        .open(path)
        .map_err(|e| format!("open {}: {e}", path.display()))?;
    let metadata = file
        .metadata()
        .map_err(|e| format!("stat {}: {e}", path.display()))?;
    if !metadata.is_file() {
        return Err(format!(
            "{} is not a regular ciphertext file",
            path.display()
        ));
    }
    let len = metadata.len();
    if len > max_len {
        return Err(format!(
            "{} is unexpectedly large ({len} bytes; maximum {max_len})",
            path.display()
        ));
    }
    if len < CIPHERTEXT_OVERHEAD {
        return Err(format!(
            "{} is too short to be an XChaCha20-Poly1305 ciphertext",
            path.display()
        ));
    }
    let mut hasher = Blake2s256::new();
    let mut total = 0u64;
    let mut chunk = [0u8; 64 * 1024];
    loop {
        let read = file
            .read(&mut chunk)
            .map_err(|e| format!("hash {}: {e}", path.display()))?;
        if read == 0 {
            break;
        }
        total = total
            .checked_add(read as u64)
            .ok_or_else(|| format!("{} is too large to fingerprint", path.display()))?;
        if total > len {
            return Err(format!(
                "{} grew while its ciphertext fingerprint was read",
                path.display()
            ));
        }
        hasher.update(&chunk[..read]);
    }
    let final_len = file
        .metadata()
        .map_err(|e| format!("restat {}: {e}", path.display()))?
        .len();
    if final_len != len || total != len {
        return Err(format!(
            "{} changed size while its ciphertext fingerprint was read (expected {len}, read {total}, final {final_len} bytes)",
            path.display()
        ));
    }
    Ok(RecoveryFingerprint {
        len,
        digest: hasher.finalize().into(),
    })
}

pub(crate) fn ciphertext_bytes_fingerprint(bytes: &[u8]) -> Result<RecoveryFingerprint, String> {
    if (bytes.len() as u64) < CIPHERTEXT_OVERHEAD {
        return Err("data is too short to be an XChaCha20-Poly1305 ciphertext".to_string());
    }
    Ok(RecoveryFingerprint {
        len: bytes.len() as u64,
        digest: Blake2s256::digest(bytes).into(),
    })
}

// Every caller binds a ciphertext to its logical identity through the
// associated data (AAD), so bytes swapped between two names or two kinds of
// object do not authenticate. AAD does not stop an attacker from restoring an
// older authenticated copy under the same name; that needs a trusted monotonic
// anchor the on-disk scheme does not have.

/// Encrypts with XChaCha20-Poly1305 and the given AAD. The random 24-byte
/// nonce is prepended.
pub fn encrypt_bytes(key: &[u8; 32], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, String> {
    let mut nonce_bytes = [0u8; XNONCE_LEN];
    fill_random(&mut nonce_bytes);
    encrypt_bytes_with_nonce(key, plaintext, aad, nonce_bytes)
}

/// Deterministic core of [`encrypt_bytes`]: lays out `[nonce | ciphertext | tag]`
/// in one allocation without shifting the ciphertext after encryption.
fn encrypt_bytes_with_nonce(
    key: &[u8; 32],
    plaintext: &[u8],
    aad: &[u8],
    nonce_bytes: [u8; XNONCE_LEN],
) -> Result<Vec<u8>, String> {
    let total_len = plaintext
        .len()
        .checked_add(XNONCE_LEN + TAG_LEN)
        .ok_or_else(|| "cannot allocate ciphertext buffer: length overflow".to_string())?;
    let mut output = Vec::new();
    output
        .try_reserve_exact(total_len)
        .map_err(|e| format!("cannot allocate ciphertext buffer: {e}"))?;
    output.extend_from_slice(&nonce_bytes);
    output.extend_from_slice(plaintext);

    let cipher = XChaCha20Poly1305::new(key.into());
    let nonce = XNonce::from(nonce_bytes);
    let tag = cipher
        .encrypt_inout_detached(&nonce, aad, (&mut output[XNONCE_LEN..]).into())
        .map_err(|e| e.to_string())?;
    output.extend_from_slice(&tag);
    Ok(output)
}

/// Decrypts XChaCha20-Poly1305 with the given AAD; the first 24 bytes are the
/// nonce. Fails if the AAD does not match the one used to encrypt.
pub fn decrypt_bytes(key: &[u8; 32], data: &[u8], aad: &[u8]) -> Result<Vec<u8>, String> {
    if data.len() < XNONCE_LEN + TAG_LEN {
        return Err("ciphertext too short".to_string());
    }
    let cipher = XChaCha20Poly1305::new(key.into());
    let nonce = XNonce::try_from(&data[..XNONCE_LEN]).map_err(|e| e.to_string())?;
    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: &data[XNONCE_LEN..],
                aad,
            },
        )
        .map_err(|e| e.to_string())
}

/// Encrypt an owned buffer in place, avoiding a second full-size allocation.
/// The returned layout is identical to [`encrypt_bytes`].
#[cfg(test)]
fn encrypt_bytes_owned(key: &[u8; 32], plaintext: Vec<u8>, aad: &[u8]) -> Result<Vec<u8>, String> {
    let mut nonce_bytes = [0u8; XNONCE_LEN];
    fill_random(&mut nonce_bytes);
    encrypt_bytes_owned_with_nonce(key, plaintext, aad, nonce_bytes)
}

/// Deterministic core of [`encrypt_bytes_owned`]. Known-answer and ledger
/// tests pin the exact wire format with a fixed nonce.
#[cfg(test)]
pub(crate) fn encrypt_bytes_owned_with_nonce(
    key: &[u8; 32],
    mut plaintext: Vec<u8>,
    aad: &[u8],
    nonce_bytes: [u8; XNONCE_LEN],
) -> Result<Vec<u8>, String> {
    plaintext
        .try_reserve(XNONCE_LEN + TAG_LEN)
        .map_err(|e| format!("cannot allocate ciphertext buffer: {e}"))?;

    let cipher = XChaCha20Poly1305::new(key.into());
    let nonce = XNonce::from(nonce_bytes);
    cipher
        .encrypt_in_place(&nonce, aad, &mut plaintext)
        .map_err(|e| e.to_string())?;

    let ciphertext_len = plaintext.len();
    plaintext.resize(ciphertext_len + XNONCE_LEN, 0);
    plaintext.copy_within(0..ciphertext_len, XNONCE_LEN);
    plaintext[..XNONCE_LEN].copy_from_slice(&nonce_bytes);
    Ok(plaintext)
}

/// Decrypt an owned buffer in place. This keeps peak memory near one copy
/// of the file instead of retaining both ciphertext and plaintext buffers.
pub(crate) fn decrypt_bytes_owned(
    key: &[u8; 32],
    mut data: Vec<u8>,
    aad: &[u8],
) -> Result<Vec<u8>, String> {
    if data.len() < XNONCE_LEN + TAG_LEN {
        return Err("ciphertext too short".to_string());
    }
    let mut nonce_bytes = [0u8; XNONCE_LEN];
    nonce_bytes.copy_from_slice(&data[..XNONCE_LEN]);
    let encrypted_len = data.len() - XNONCE_LEN;
    data.copy_within(XNONCE_LEN.., 0);
    data.truncate(encrypted_len);

    let cipher = XChaCha20Poly1305::new(key.into());
    cipher
        .decrypt_in_place(&XNonce::from(nonce_bytes), aad, &mut data)
        .map_err(|e| e.to_string())?;
    Ok(data)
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
    fn encryption_roundtrip() {
        let key = derive_key("correct horse battery staple", &test_kdf());
        let pt = b"the quick brown fox";
        let ct = encrypt_bytes(&key, pt, b"aad").unwrap();
        // Nonce (24) + tag (16) overhead, and ciphertext != plaintext.
        assert!(ct.len() >= pt.len() + 24 + 16);
        assert_ne!(&ct[24..], pt);
        let rt = decrypt_bytes(&key, &ct, b"aad").unwrap();
        assert_eq!(rt, pt);
    }

    #[test]
    fn owned_buffers_keep_their_allocation_and_authentication() {
        let key = derive_key("pw", &test_kdf());
        let plaintext = b"owned buffer".to_vec();

        let mut owned =
            Vec::with_capacity(plaintext.len() + usize::try_from(CIPHERTEXT_OVERHEAD).unwrap());
        owned.extend_from_slice(&plaintext);
        let allocation = owned.as_ptr();
        let ciphertext = encrypt_bytes_owned(&key, owned, b"name").unwrap();
        assert_eq!(ciphertext.as_ptr(), allocation);
        assert_eq!(
            ciphertext.len() as u64,
            plaintext.len() as u64 + CIPHERTEXT_OVERHEAD
        );
        assert_eq!(
            decrypt_bytes(&key, &ciphertext, b"name").unwrap(),
            plaintext
        );
        assert!(decrypt_bytes_owned(&key, ciphertext.clone(), b"other").is_err());

        let allocation = ciphertext.as_ptr();
        let decrypted = decrypt_bytes_owned(&key, ciphertext, b"name").unwrap();
        assert_eq!(decrypted.as_ptr(), allocation);
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn ciphertext_fingerprint_covers_middle_bytes() {
        let dir = std::path::PathBuf::from("target/test-full-ciphertext-fingerprint");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let key = derive_key("pw", &test_kdf());
        let path = dir.join("000001.age");
        let mut ciphertext = encrypt_bytes(&key, b"fingerprinted body", b"name").unwrap();
        std::fs::write(&path, &ciphertext).unwrap();
        let before = ciphertext_fingerprint_bounded(&path, u64::MAX).unwrap();

        ciphertext[XNONCE_LEN + 1] ^= 0x80;
        std::fs::write(&path, &ciphertext).unwrap();
        let after = ciphertext_fingerprint_bounded(&path, u64::MAX).unwrap();
        assert_ne!(before, after);

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn nonce_is_24_bytes_and_random() {
        let key = derive_key("pw", &test_kdf());
        let a = encrypt_bytes(&key, b"x", b"").unwrap();
        let b = encrypt_bytes(&key, b"x", b"").unwrap();
        // Same plaintext, different nonce → different ciphertext prefix.
        assert_ne!(a[..24], b[..24], "nonces must differ between calls");
    }

    #[test]
    fn wrong_key_fails_to_decrypt() {
        let k1 = derive_key("right", &test_kdf());
        let mut other = test_kdf();
        other.salt = vec![9u8; SALT_LEN];
        let k2 = derive_key("right", &other); // same pw, different salt
        let ct = encrypt_bytes(&k1, b"secret", b"").unwrap();
        assert!(decrypt_bytes(&k2, &ct, b"").is_err());
    }

    #[test]
    fn aad_mismatch_fails_to_decrypt() {
        // The core anti-swap property: bytes encrypted under one name must not
        // decrypt under another.
        let key = derive_key("pw", &test_kdf());
        let ct = encrypt_bytes(&key, b"file five", b"five").unwrap();
        assert!(decrypt_bytes(&key, &ct, b"three").is_err());
        assert_eq!(decrypt_bytes(&key, &ct, b"five").unwrap(), b"file five");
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
            |file| file.locked_data_key[30] ^= 1,
        ] {
            let mut changed = file.clone();
            change(&mut changed);
            assert_eq!(changed.unlock("pw"), Err(UnlockError::WrongPassphrase));
        }
    }

    #[test]
    fn a_new_store_gets_its_own_random_keys() {
        let dir = std::path::PathBuf::from("target/test-key-file-create");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        assert!(load_key_file(&dir).unwrap().is_none());

        let (stored, key) = create_key_file(&dir, "pw", |_| Ok(())).unwrap();
        let loaded = load_key_file(&dir).unwrap().unwrap();
        assert_eq!(loaded.file, stored.file);
        assert_eq!(loaded.bytes, std::fs::read(kdf_path(&dir)).unwrap());
        assert_eq!(loaded.file.unlock("pw").unwrap(), key);
        assert_eq!(loaded.file.store_id, key.store_id);
        assert_ne!(StoreKey::random(), StoreKey::random());

        let before = std::fs::read(kdf_path(&dir)).unwrap();
        assert!(create_key_file(&dir, "pw", |_| Ok(())).is_err());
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
    fn untrusted_key_files_are_refused_before_derivation() {
        let valid = KeyFile::lock("pw", &test_store_key(), test_kdf()).unwrap();
        for change in [
            (|file: &mut KeyFile| file.format_version = 1) as fn(&mut KeyFile),
            |file| file.format_version = KEY_FILE_VERSION + 1,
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

    #[test]
    fn short_ciphertext_is_rejected() {
        let key = derive_key("pw", &test_kdf());
        assert!(decrypt_bytes(&key, &[0u8; 10], b"").is_err());
    }

    // Known-answer tests: the expected bytes were captured from the 0.15.1
    // dependency set (chacha20poly1305 0.10, argon2 0.5, blake2 0.10) and pin
    // the on-disk format across dependency upgrades. A failure here means
    // existing stores would stop decrypting - never "fix" it by updating the
    // expected values without a versioned format change and an upgrade script.

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn unhex(value: &str) -> Vec<u8> {
        (0..value.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&value[i..i + 2], 16).unwrap())
            .collect()
    }

    fn kat_key() -> [u8; 32] {
        std::array::from_fn(|i| 0x80 + i as u8)
    }

    fn kat_nonce() -> [u8; XNONCE_LEN] {
        std::array::from_fn(|i| 0x40 + i as u8)
    }

    const KAT_WIRE: &str = "404142434445464748494a4b4c4d4e4f50515253545556578b69019b2f8281298f3f13a19fd8f8754476520c692bfebd9dd92e8c6223bc3ffc04d7a684cd1c";

    const KAT_LOCKED_DATA_KEY: &str = "404142434445464748494a4b4c4d4e4f5051525354555657c1c977d0f078c441add9e144bcfb19b020a5cbbeed6a4d8ae3844fcb6fee39b97c27b7167a7db911be5926da3cfaa4a9";

    #[test]
    fn kat_ciphertext_wire_format_is_stable() {
        let key = kat_key();
        let aad = b"zerotrust-drive\x00v1\x00blob\x00000001.age";
        let ciphertext =
            encrypt_bytes_with_nonce(&key, b"zerotrust-drive v1 blob", aad, kat_nonce()).unwrap();
        assert_eq!(hex(&ciphertext), KAT_WIRE);
        let owned_ciphertext = encrypt_bytes_owned_with_nonce(
            &key,
            b"zerotrust-drive v1 blob".to_vec(),
            aad,
            kat_nonce(),
        )
        .unwrap();
        assert_eq!(hex(&owned_ciphertext), KAT_WIRE);
        assert_eq!(
            decrypt_bytes_owned(&key, unhex(KAT_WIRE), aad).unwrap(),
            b"zerotrust-drive v1 blob"
        );
    }

    #[test]
    fn kat_key_file_is_stable() {
        let settings = test_kdf();
        let mut file = KeyFile::lock("pw", &test_store_key(), settings.clone()).unwrap();
        file.locked_data_key = encrypt_bytes_with_nonce(
            &derive_key("pw", &settings),
            &test_store_key().data_key,
            &file.aad(),
            kat_nonce(),
        )
        .unwrap();
        let mut aad = b"zerotrust-drive\0v3\0data-key\0".to_vec();
        aad.extend_from_slice(&test_store_key().store_id);
        aad.extend_from_slice(&settings.salt);
        aad.extend_from_slice(&[8, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0]);
        assert_eq!(hex(&file.aad()), hex(&aad));
        assert_eq!(hex(&file.locked_data_key), KAT_LOCKED_DATA_KEY);
        assert_eq!(file.unlock("pw").unwrap(), test_store_key());
    }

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

    #[test]
    fn kat_blake2s256_matches_rfc_7693() {
        assert_eq!(
            hex(&Blake2s256::digest(b"abc")),
            "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"
        );
    }
}
