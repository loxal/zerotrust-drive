// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! Key derivation + authenticated encryption for the encrypted store.
//!
//! The key comes from the passphrase through Argon2id with a random salt per
//! store, recorded in `_kdf.json`. Argon2id is memory-hard, so guessing a
//! passphrase against files copied from cloud storage stays expensive.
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
use std::io::{Read, Seek, SeekFrom};
use std::sync::atomic::{AtomicU64, Ordering};

/// Format version recorded in `_kdf.json`.
pub const FORMAT_VERSION: u32 = 1;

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

/// `_kdf.json` is tiny. This bound prevents a malformed recovery manifest
/// from making startup retain an unexpectedly large exact fingerprint.
const MAX_EXACT_FINGERPRINT_LEN: u64 = 64 * 1024;
static KDF_TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Argon2id parameters + per-drive salt, persisted unencrypted as
/// `_kdf.json`. The salt is not secret — its job is to defeat
/// precomputation/rainbow-table attacks and to make two drives with
/// the same passphrase derive different keys. The cost parameters are
/// recorded too so a future parameter change never locks anyone out of
/// an existing drive: its key is always reproducible from its own
/// recorded params.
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

/// Read `_kdf.json` if present. `Ok(None)` means the drive has no KDF
/// file yet.
pub(crate) fn load_kdf_with_fingerprint(
    base_path: &std::path::Path,
) -> Result<Option<(KdfParams, RecoveryFingerprint)>, String> {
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
    let params: KdfParams =
        serde_json::from_slice(&bytes).map_err(|e| format!("parse {}: {e}", path.display()))?;
    params
        .validate()
        .map_err(|e| format!("validate {}: {e}", path.display()))?;
    let fingerprint = RecoveryFingerprint::Exact { bytes };
    Ok(Some((params, fingerprint)))
}

/// Persist brand-new KDF params without ever replacing an existing salt.
/// A delayed cloud copy appearing during initialization must win rather than
/// becoming undecryptable. A hard-link publication keeps the fully fsynced
/// temp atomic; filesystems without hard links use `create_new` and fail
/// closed with a partial target after a crash.
#[cfg_attr(not(test), allow(dead_code))]
pub fn save_kdf(base_path: &std::path::Path, params: &KdfParams) -> Result<(), String> {
    save_kdf_with_publication_guard(base_path, params, |_| Ok(()))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum KdfPublicationPhase {
    Before,
    After,
}

/// Publish brand-new KDF metadata while a caller-supplied read-only guard
/// verifies that no encrypted head or recovery intent arrived concurrently.
/// The guard runs after the durable temp is staged, immediately before the
/// canonical name is created, and immediately after it becomes visible. A
/// failed guard preserves the staged temp and any canonical KDF already
/// published so no local or provider evidence is silently discarded.
fn save_kdf_with_publication_guard<F>(
    base_path: &std::path::Path,
    params: &KdfParams,
    mut publication_guard: F,
) -> Result<(), String>
where
    F: FnMut(KdfPublicationPhase) -> Result<(), String>,
{
    use std::io::Write;
    params.validate()?;
    let path = kdf_path(base_path);
    let json = serde_json::to_vec_pretty(params).map_err(|e| e.to_string())?;
    let (tmp, mut f) = loop {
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
            Ok(file) => break (tmp, file),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("create {}: {e}", tmp.display())),
        }
    };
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

/// Load the drive's KDF params, creating + persisting fresh random
/// params if none exist.
///
/// **Caller contract:** only safe on an empty store or one that already has its
/// KDF file. Creating new parameters beside existing ciphertext would derive a
/// key that cannot open it.
pub(crate) fn load_or_create_kdf_with_fingerprint_guarded<F>(
    base_path: &std::path::Path,
    publication_guard: F,
) -> Result<(KdfParams, RecoveryFingerprint), String>
where
    F: FnMut(KdfPublicationPhase) -> Result<(), String>,
{
    if let Some(loaded) = load_kdf_with_fingerprint(base_path)? {
        return Ok(loaded);
    }
    let params = KdfParams::new_random();
    save_kdf_with_publication_guard(base_path, &params, publication_guard)?;
    load_kdf_with_fingerprint(base_path)?.ok_or_else(|| {
        format!(
            "new KDF metadata {} disappeared immediately after publication",
            kdf_path(base_path).display()
        )
    })
}

/// Derive a 256-bit key from a passphrase with Argon2id, using the
/// drive's stored salt and cost parameters. Memory-hard — the primary
/// defense against offline passphrase guessing against the blobs.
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

/// Infallible compatibility wrapper for callers that already validated their
/// in-memory parameters. Production metadata paths should use
/// [`try_derive_key`] so resource/allocation failures remain recoverable.
#[cfg_attr(not(test), allow(dead_code))]
pub fn derive_key(passphrase: &str, kdf: &KdfParams) -> [u8; 32] {
    try_derive_key(passphrase, kdf).expect("argon2 key derivation failed")
}

/// Compact identity for recovery artifacts. Ciphertexts include a streaming
/// BLAKE2s-256 digest of every byte; nonce, tag, and length retain diagnostics
/// and compatibility with manifests created before full digests were added.
/// `_kdf.json` uses an exact fingerprint because it is plaintext and tiny.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Hash)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum RecoveryFingerprint {
    Ciphertext {
        len: u64,
        nonce: Vec<u8>,
        tag: Vec<u8>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        digest: Option<Vec<u8>>,
    },
    Exact {
        bytes: Vec<u8>,
    },
}

impl RecoveryFingerprint {
    pub(crate) fn is_exact(&self) -> bool {
        matches!(self, Self::Exact { .. })
    }

    pub(crate) fn has_full_content_identity(&self) -> bool {
        match self {
            Self::Ciphertext { digest, .. } => {
                digest.as_ref().is_some_and(|value| value.len() == 32)
            }
            Self::Exact { .. } => true,
        }
    }
}

pub(crate) fn ciphertext_fingerprint_bounded(
    path: &std::path::Path,
    max_len: u64,
) -> Result<RecoveryFingerprint, String> {
    ciphertext_fingerprint_with_bounds(path, None, max_len)
}

fn ciphertext_fingerprint_with_bounds(
    path: &std::path::Path,
    expected_len: Option<u64>,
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
    if let Some(expected_len) = expected_len
        && len != expected_len
    {
        return Err(format!(
            "{} has {len} bytes; expected {expected_len}",
            path.display()
        ));
    }
    if len < (XNONCE_LEN + TAG_LEN) as u64 {
        return Err(format!(
            "{} is too short to be an XChaCha20-Poly1305 ciphertext",
            path.display()
        ));
    }

    let mut nonce = vec![0u8; XNONCE_LEN];
    file.read_exact(&mut nonce)
        .map_err(|e| format!("read nonce from {}: {e}", path.display()))?;
    file.seek(SeekFrom::End(-(TAG_LEN as i64)))
        .map_err(|e| format!("seek tag in {}: {e}", path.display()))?;
    let mut tag = vec![0u8; TAG_LEN];
    file.read_exact(&mut tag)
        .map_err(|e| format!("read tag from {}: {e}", path.display()))?;
    file.seek(SeekFrom::Start(0))
        .map_err(|e| format!("rewind {} for hashing: {e}", path.display()))?;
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
    let digest = Some(hasher.finalize().to_vec());

    Ok(RecoveryFingerprint::Ciphertext {
        len,
        nonce,
        tag,
        digest,
    })
}

pub(crate) fn ciphertext_bytes_fingerprint(bytes: &[u8]) -> Result<RecoveryFingerprint, String> {
    if bytes.len() < XNONCE_LEN + TAG_LEN {
        return Err("data is too short to be an XChaCha20-Poly1305 ciphertext".to_string());
    }
    Ok(RecoveryFingerprint::Ciphertext {
        len: bytes.len() as u64,
        nonce: bytes[..XNONCE_LEN].to_vec(),
        tag: bytes[bytes.len() - TAG_LEN..].to_vec(),
        digest: Some(Blake2s256::digest(bytes).to_vec()),
    })
}

pub(crate) fn exact_fingerprint(path: &std::path::Path) -> Result<RecoveryFingerprint, String> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let file = options
        .open(path)
        .map_err(|e| format!("open {}: {e}", path.display()))?;
    let metadata = file
        .metadata()
        .map_err(|e| format!("stat {}: {e}", path.display()))?;
    if !metadata.is_file() {
        return Err(format!("{} is not a regular metadata file", path.display()));
    }
    let len = metadata.len();
    if len > MAX_EXACT_FINGERPRINT_LEN {
        return Err(format!(
            "{} is unexpectedly large ({len} bytes)",
            path.display()
        ));
    }
    let capacity = usize::try_from(len)
        .map_err(|_| format!("{} is too large for this platform", path.display()))?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(capacity)
        .map_err(|_| format!("cannot allocate {len} bytes to read {}", path.display()))?;
    file.take(MAX_EXACT_FINGERPRINT_LEN + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    if bytes.len() as u64 != len {
        return Err(format!(
            "{} changed size while being fingerprinted (expected {len}, read {})",
            path.display(),
            bytes.len()
        ));
    }
    Ok(RecoveryFingerprint::Exact { bytes })
}

// Every caller binds a ciphertext to its logical identity through the
// associated data (AAD), so bytes swapped between two names or two kinds of
// object do not authenticate. AAD does not stop an attacker from restoring an
// older authenticated copy under the same name; that needs a trusted monotonic
// anchor the on-disk scheme does not have.

/// Encrypts with XChaCha20-Poly1305 and the given AAD. The random 24-byte
/// nonce is prepended.
pub fn encrypt_bytes(key: &[u8; 32], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, String> {
    let mut owned = Vec::new();
    owned
        .try_reserve(plaintext.len().saturating_add(XNONCE_LEN + TAG_LEN))
        .map_err(|e| format!("cannot allocate plaintext encryption buffer: {e}"))?;
    owned.extend_from_slice(plaintext);
    encrypt_bytes_owned(key, owned, aad)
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
fn encrypt_bytes_owned(key: &[u8; 32], plaintext: Vec<u8>, aad: &[u8]) -> Result<Vec<u8>, String> {
    let mut nonce_bytes = [0u8; XNONCE_LEN];
    fill_random(&mut nonce_bytes);
    encrypt_bytes_owned_with_nonce(key, plaintext, aad, nonce_bytes)
}

/// Deterministic core of [`encrypt_bytes_owned`]. Production always passes a
/// fresh random nonce; known-answer tests pin the exact wire format with a
/// fixed one.
#[cfg(test)]
pub(crate) fn encrypt_bytes_owned_with_nonce(
    key: &[u8; 32],
    plaintext: Vec<u8>,
    aad: &[u8],
    nonce_bytes: [u8; XNONCE_LEN],
) -> Result<Vec<u8>, String> {
    encrypt_bytes_owned_with_nonce_inner(key, plaintext, aad, nonce_bytes)
}

#[cfg(not(test))]
fn encrypt_bytes_owned_with_nonce(
    key: &[u8; 32],
    plaintext: Vec<u8>,
    aad: &[u8],
    nonce_bytes: [u8; XNONCE_LEN],
) -> Result<Vec<u8>, String> {
    encrypt_bytes_owned_with_nonce_inner(key, plaintext, aad, nonce_bytes)
}

fn encrypt_bytes_owned_with_nonce_inner(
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
        assert!(before.has_full_content_identity());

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

    #[test]
    fn kdf_load_or_create_is_stable() {
        let dir = std::path::PathBuf::from("target/test-kdf-stable");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let a = load_or_create_kdf_with_fingerprint_guarded(&dir, |_| Ok(()))
            .unwrap()
            .0;
        let b = load_or_create_kdf_with_fingerprint_guarded(&dir, |_| Ok(()))
            .unwrap()
            .0;
        assert_eq!(a.salt, b.salt, "second load must return the persisted salt");
        assert_eq!(a.format_version, FORMAT_VERSION);
        assert_eq!(a.salt.len(), SALT_LEN);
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
        save_kdf(&save_dir, &test_kdf()).unwrap();
        assert_eq!(std::fs::read(&sentinel).unwrap(), b"unchanged");

        let existing = std::fs::read(save_dir.join("_kdf.json")).unwrap();
        assert!(save_kdf(&save_dir, &KdfParams::new_random()).is_err());
        assert_eq!(std::fs::read(save_dir.join("_kdf.json")).unwrap(), existing);

        let load_dir = root.join("load");
        std::fs::create_dir_all(&load_dir).unwrap();
        symlink("../save/_kdf.json", load_dir.join("_kdf.json")).unwrap();
        assert!(load_kdf_with_fingerprint(&load_dir).is_err());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn load_kdf_rejects_untrusted_metadata_before_derivation() {
        let dir = std::path::PathBuf::from("target/test-kdf-validation");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let mut invalid = Vec::new();
        let mut value = test_kdf();
        value.format_version = FORMAT_VERSION + 1;
        invalid.push(value);
        let mut value = test_kdf();
        value.algorithm = "argon2i".to_string();
        invalid.push(value);
        let mut value = test_kdf();
        value.salt.pop();
        invalid.push(value);
        let mut value = test_kdf();
        value.m_cost = MAX_M_COST_KIB + 1;
        invalid.push(value);
        let mut value = test_kdf();
        value.t_cost = MAX_T_COST + 1;
        invalid.push(value);
        let mut value = test_kdf();
        value.p_cost = MAX_P_COST + 1;
        invalid.push(value);
        let mut value = test_kdf();
        value.m_cost = 1;
        invalid.push(value);

        for params in invalid {
            std::fs::write(kdf_path(&dir), serde_json::to_vec(&params).unwrap()).unwrap();
            assert!(
                load_kdf_with_fingerprint(&dir).is_err(),
                "invalid metadata must be rejected: {params:?}"
            );
        }

        std::fs::write(kdf_path(&dir), vec![b' '; MAX_KDF_FILE_LEN as usize + 1]).unwrap();
        assert!(
            load_kdf_with_fingerprint(&dir)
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
    // expected values without a versioned format change and a migration.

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

    #[test]
    fn kat_ciphertext_wire_format_is_stable() {
        let key = kat_key();
        let aad = b"zerotrust-drive\x00v1\x00blob\x00000001.age";
        let ciphertext = encrypt_bytes_owned_with_nonce(
            &key,
            b"zerotrust-drive v1 blob".to_vec(),
            aad,
            kat_nonce(),
        )
        .unwrap();
        assert_eq!(hex(&ciphertext), KAT_WIRE);
        assert_eq!(
            decrypt_bytes_owned(&key, unhex(KAT_WIRE), aad).unwrap(),
            b"zerotrust-drive v1 blob"
        );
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
