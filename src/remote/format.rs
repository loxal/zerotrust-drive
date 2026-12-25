// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! Remote layout, version 2. Every name and header here is an untrusted
//! locator: objects are accepted only after their ciphertext matches the
//! digest committed by the authenticated generation graph.
//!
//! ```text
//! <folder>/zdrive-remote.json        marker, created last during init
//! <folder>/key-<store id>-<n>-<md5>.json exact copies of the store's
//!                                    `_kdf.json`, see `keys`
//! <folder>/packs/<md5>-<size>.zpk    append-only object packs
//! <folder>/roots/<gen:020>-<md5>.zr  append-only exact `_root.age` copies
//! <folder>/leases/<host>-<id>.json   advisory writer leases
//! <folder>/epochs/<epoch:016x>-<id:32hex>.ze append-only authenticated GC epoch records (lazy)
//! ```

use serde::{Deserialize, Serialize};

use super::{RemoteError, hex, unhex};
use crate::crypto::{StoreKey, decrypt_bytes, encrypt_bytes};
use crate::store::{MAX_OBJECT_CIPHERTEXT, ObjectRef};

pub(crate) const MARKER_NAME: &str = "zdrive-remote.json";
pub(crate) const PACKS_DIR: &str = "packs";
pub(crate) const ROOTS_DIR: &str = "roots";
pub(crate) const LEASES_DIR: &str = "leases";
pub(crate) const EPOCHS_DIR: &str = "epochs";
pub(crate) const MAX_SMALL_FILE: u64 = 64 * 1024;
pub(crate) const MAX_EPOCH_RECORD: u64 = 16 * 1024;
pub(crate) const EPOCH_RECORD_FORMAT: &str = "zerotrust-drive-remote-epoch";
pub(crate) const EPOCH_RECORD_VERSION: u32 = 1;

const EPOCH_KEY_DOMAIN: &[u8] = b"zerotrust-drive\0remote-v2\0epoch-key\0";
const EPOCH_RECORD_AAD_PREFIX: &[u8] = b"zerotrust-drive\0remote-v2\0epoch-record\0";

const MARKER_FORMAT: &str = "zerotrust-drive-remote";
pub(crate) const REMOTE_FORMAT_VERSION: u32 = 2;
const STORE_FORMAT_VERSION: u32 = 3;

pub(crate) const PACK_MAGIC: &[u8; 8] = b"ZDRVPK01";
pub(crate) const PACK_PREFIX_LEN: u64 = 12;
const PACK_ENTRY_LEN: u64 = 16 + 32 + 8;
/// Bounds a header to 14.7 MB even for packs of tiny metadata objects.
pub(crate) const MAX_PACK_OBJECTS: u32 = 1 << 18;
/// A pack is closed once its body reaches this size.
pub(crate) const TARGET_PACK_BYTES: u64 = 64 << 20;

/// Layout commit marker. Folder ids make concurrent initialization
/// deterministic: only the folders a marker names are part of the remote. It
/// never changes after init; a passphrase change adds a key record instead.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Marker {
    pub(crate) format: String,
    pub(crate) remote_format_version: u32,
    pub(crate) store_format_version: u32,
    pub(crate) created_by: String,
    pub(crate) packs_folder_id: String,
    pub(crate) roots_folder_id: String,
    pub(crate) leases_folder_id: String,
    /// Lowercase hex id of the store, from its `_kdf.json`.
    pub(crate) store_id: String,
}

/// The fields every marker version has.
#[derive(Deserialize)]
struct MarkerHeader {
    format: String,
    remote_format_version: u32,
}

impl Marker {
    pub(crate) fn new(packs: &str, roots: &str, leases: &str, store_id: &[u8; 16]) -> Self {
        Self {
            format: MARKER_FORMAT.to_string(),
            remote_format_version: REMOTE_FORMAT_VERSION,
            store_format_version: STORE_FORMAT_VERSION,
            created_by: concat!("zerotrust-drive ", env!("CARGO_PKG_VERSION")).to_string(),
            packs_folder_id: packs.to_string(),
            roots_folder_id: roots.to_string(),
            leases_folder_id: leases.to_string(),
            store_id: hex(store_id),
        }
    }

    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut bytes = serde_json::to_vec_pretty(self).expect("marker serializes");
        bytes.push(b'\n');
        bytes
    }

    /// A marker of another version is a `Format` error, so its other fields
    /// are not interpreted.
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, RemoteError> {
        let malformed = |error: serde_json::Error| {
            RemoteError::Protocol(format!("parse remote marker {MARKER_NAME}: {error}"))
        };
        let header: MarkerHeader = serde_json::from_slice(bytes).map_err(malformed)?;
        if header.format != MARKER_FORMAT {
            return Err(RemoteError::Protocol(format!(
                "{MARKER_NAME} is not a zerotrust-drive remote marker"
            )));
        }
        if header.remote_format_version != REMOTE_FORMAT_VERSION {
            return Err(RemoteError::Format(crate::upgrade::remote_advice(
                header.remote_format_version,
                REMOTE_FORMAT_VERSION,
            )));
        }
        let marker: Self = serde_json::from_slice(bytes).map_err(malformed)?;
        if marker.store_format_version != STORE_FORMAT_VERSION {
            return Err(RemoteError::Format(format!(
                "the remote holds a store of format {}, but this version reads format {STORE_FORMAT_VERSION}; upgrade zdrive",
                marker.store_format_version
            )));
        }
        for id in [
            &marker.packs_folder_id,
            &marker.roots_folder_id,
            &marker.leases_folder_id,
        ] {
            if !valid_file_id(id) {
                return Err(RemoteError::Protocol(format!(
                    "{MARKER_NAME} names an invalid file id"
                )));
            }
        }
        if unhex::<16>(&marker.store_id).is_none() {
            return Err(RemoteError::Protocol(format!(
                "{MARKER_NAME} names an invalid store id"
            )));
        }
        Ok(marker)
    }
}

/// Google Drive file ids are opaque and never need quoting in queries or paths.
pub(crate) fn valid_gdrive_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 256
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

/// Canonical Yandex Disk resource paths begin with `disk:/` or `app:/` and
/// contain no traversal segments, empty segments, backslashes, or control
/// characters.
pub(crate) fn valid_yandex_path(path: &str) -> bool {
    if path.len() > 1024 || path.chars().any(char::is_control) {
        return false;
    }
    let Some(rest) = path
        .strip_prefix("disk:/")
        .or_else(|| path.strip_prefix("app:/"))
    else {
        return false;
    };
    if rest.is_empty() {
        return true;
    }
    if rest.starts_with('/') || rest.ends_with('/') {
        return false;
    }
    rest.split('/').all(|segment| {
        !segment.is_empty()
            && segment.len() <= 255
            && segment != "."
            && segment != ".."
            && !segment.contains('\\')
    })
}

/// Provider file ids accepted in remote markers and replica state: either a
/// Google-style opaque identifier or a canonical Yandex Disk path.
pub(crate) fn valid_file_id(id: &str) -> bool {
    valid_gdrive_id(id) || valid_yandex_path(id)
}

pub(crate) fn pack_name(md5: &[u8; 16], size: u64) -> String {
    format!("{}-{size}.zpk", hex(md5))
}

pub(crate) fn parse_pack_name(name: &str) -> Option<([u8; 16], u64)> {
    let stem = name.strip_suffix(".zpk")?;
    let (md5, size) = stem.split_once('-')?;
    if size.is_empty() || size.len() > 20 || !size.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    if size.len() > 1 && size.starts_with('0') {
        return None;
    }
    Some((unhex::<16>(md5)?, size.parse().ok()?))
}

pub(crate) fn root_record_name(number: u64, md5: &[u8; 16]) -> String {
    format!("{number:020}-{}.zr", hex(md5))
}

pub(crate) fn parse_root_record_name(name: &str) -> Option<(u64, [u8; 16])> {
    let stem = name.strip_suffix(".zr")?;
    let (number, md5) = stem.split_once('-')?;
    if number.len() != 20 || !number.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let number: u64 = number.parse().ok()?;
    if number == 0 {
        return None;
    }
    Some((number, unhex::<16>(md5)?))
}

pub(crate) fn epoch_record_name(epoch: u64, record_id: &[u8; 16]) -> String {
    format!("{epoch:016x}-{}.ze", hex(record_id))
}

/// Strictly parses `<16 lowercase hex>-<32 lowercase hex>.ze`, rejecting epoch == 0.
pub(crate) fn parse_epoch_record_name(name: &str) -> Option<(u64, [u8; 16])> {
    let stem = name.strip_suffix(".ze")?;
    let (epoch_hex, id_hex) = stem.split_once('-')?;
    if epoch_hex.len() != 16
        || !epoch_hex
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
    {
        return None;
    }
    let epoch = u64::from_str_radix(epoch_hex, 16).ok()?;
    if epoch == 0 {
        return None;
    }
    Some((epoch, unhex::<16>(id_hex)?))
}

/// Derives a domain-separated subkey for encrypting and authenticating remote
/// GC epoch records without reusing the data key directly.
pub(crate) fn derive_remote_epoch_key(store_key: &StoreKey) -> [u8; 32] {
    use blake2::{Blake2s256, Digest};
    let mut hasher = Blake2s256::new();
    hasher.update(EPOCH_KEY_DOMAIN);
    hasher.update(store_key.data_key);
    hasher.finalize().into()
}

/// Associated data binding an epoch record ciphertext to its filename `(epoch,
/// record_id)` and the store id.
pub(crate) fn epoch_record_aad(epoch: u64, record_id: &[u8; 16], store_id: &[u8; 16]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(EPOCH_RECORD_AAD_PREFIX.len() + 8 + 16 + 16);
    aad.extend_from_slice(EPOCH_RECORD_AAD_PREFIX);
    aad.extend_from_slice(&epoch.to_le_bytes());
    aad.extend_from_slice(record_id);
    aad.extend_from_slice(store_id);
    aad
}

/// Authenticated payload of one append-only `epochs/<epoch>-<id>.ze` record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EpochRecord {
    pub(crate) format: String,
    pub(crate) version: u32,
    pub(crate) epoch: u64,
    pub(crate) record_id: [u8; 16],
    pub(crate) previous_epoch: u64,
    pub(crate) store_id: [u8; 16],
    pub(crate) actor_id: [u8; 16],
    pub(crate) created_unix_seconds: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) head_number: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) head_generation: Option<ObjectRef>,
    /// Lowest generation retained by this GC run (`Some(1)` for default GC,
    /// `Some(ckpt.number)` for `--prune-pre-checkpoint`, `None` if remote had no roots).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) retained_floor_number: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) retained_floor_generation: Option<ObjectRef>,
    pub(crate) planned_delete_packs: u64,
    pub(crate) planned_delete_roots: u64,
}

impl EpochRecord {
    pub(crate) fn validate(
        &self,
        expected_epoch: u64,
        expected_id: &[u8; 16],
        expected_store_id: &[u8; 16],
    ) -> Result<(), String> {
        if self.format != EPOCH_RECORD_FORMAT {
            return Err(format!("epoch record format is not {EPOCH_RECORD_FORMAT}"));
        }
        if self.version != EPOCH_RECORD_VERSION {
            return Err(format!(
                "epoch record version {} is not supported (expected {EPOCH_RECORD_VERSION})",
                self.version
            ));
        }
        if self.epoch == 0 || self.epoch != expected_epoch {
            return Err(format!(
                "epoch record number {} does not match filename epoch {expected_epoch}",
                self.epoch
            ));
        }
        if &self.record_id != expected_id {
            return Err("epoch record id does not match filename id".to_string());
        }
        if self.previous_epoch != self.epoch - 1 {
            return Err(format!(
                "epoch record previous_epoch {} is not epoch - 1 ({})",
                self.previous_epoch,
                self.epoch - 1
            ));
        }
        if &self.store_id != expected_store_id {
            return Err("epoch record store_id does not match the remote store".to_string());
        }
        if self.head_number.is_some() != self.head_generation.is_some() {
            return Err("epoch record head metadata is incomplete".to_string());
        }
        if self.head_number.is_some_and(|number| number == 0) {
            return Err("epoch record head_number must be >= 1".to_string());
        }
        if self.retained_floor_number.is_some() != self.retained_floor_generation.is_some() {
            return Err("epoch record retained floor metadata is incomplete".to_string());
        }
        if self.retained_floor_number.is_some_and(|number| number == 0) {
            return Err("epoch record retained_floor_number must be >= 1".to_string());
        }
        if let (Some(head), Some(floor)) = (self.head_number, self.retained_floor_number)
            && (floor < 1 || floor > head)
        {
            return Err(format!(
                "epoch record retained floor {floor} is outside 1..={head}"
            ));
        }
        Ok(())
    }
}

pub(crate) fn encode_epoch_record(
    epoch_key: &[u8; 32],
    record: &EpochRecord,
) -> Result<Vec<u8>, String> {
    record.validate(record.epoch, &record.record_id, &record.store_id)?;
    let plaintext = serde_json::to_vec(record)
        .map_err(|error| format!("serialize remote epoch record: {error}"))?;
    let aad = epoch_record_aad(record.epoch, &record.record_id, &record.store_id);
    let ciphertext = encrypt_bytes(epoch_key, &plaintext, &aad)?;
    if ciphertext.len() as u64 > MAX_EPOCH_RECORD {
        return Err(format!(
            "encoded epoch record exceeds {MAX_EPOCH_RECORD} bytes"
        ));
    }
    Ok(ciphertext)
}

pub(crate) fn decode_epoch_record(
    epoch_key: &[u8; 32],
    filename_epoch: u64,
    filename_id: &[u8; 16],
    expected_store_id: &[u8; 16],
    ciphertext: &[u8],
) -> Result<EpochRecord, String> {
    if filename_epoch == 0 {
        return Err("epoch record filename epoch must be >= 1".to_string());
    }
    if ciphertext.is_empty() || ciphertext.len() as u64 > MAX_EPOCH_RECORD {
        return Err(format!(
            "epoch record size {} is outside 1..={MAX_EPOCH_RECORD}",
            ciphertext.len()
        ));
    }
    let aad = epoch_record_aad(filename_epoch, filename_id, expected_store_id);
    let plaintext = decrypt_bytes(epoch_key, ciphertext, &aad)?;
    let record: EpochRecord = serde_json::from_slice(&plaintext)
        .map_err(|error| format!("parse authenticated epoch record: {error}"))?;
    record.validate(filename_epoch, filename_id, expected_store_id)?;
    Ok(record)
}

/// One object inside a pack.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PackEntry {
    pub(crate) reference: ObjectRef,
    pub(crate) offset: u64,
    pub(crate) len: u64,
}

pub(crate) fn pack_header_len(count: u32) -> u64 {
    PACK_PREFIX_LEN + u64::from(count) * PACK_ENTRY_LEN
}

/// Serializes the header for objects that follow it in this exact order.
pub(crate) fn encode_pack_header(objects: &[(ObjectRef, u64)]) -> Result<Vec<u8>, String> {
    let count = u32::try_from(objects.len())
        .ok()
        .filter(|count| (1..=MAX_PACK_OBJECTS).contains(count))
        .ok_or_else(|| format!("a pack holds 1 to {MAX_PACK_OBJECTS} objects"))?;
    let mut header = Vec::with_capacity(pack_header_len(count) as usize);
    header.extend_from_slice(PACK_MAGIC);
    header.extend_from_slice(&count.to_le_bytes());
    for (reference, len) in objects {
        if *len == 0 || *len > MAX_OBJECT_CIPHERTEXT {
            return Err("pack object length is outside the object bound".to_string());
        }
        header.extend_from_slice(reference.id());
        header.extend_from_slice(reference.digest());
        header.extend_from_slice(&len.to_le_bytes());
    }
    Ok(header)
}

/// Object count from the fixed-size prefix.
pub(crate) fn parse_pack_prefix(bytes: &[u8]) -> Result<u32, String> {
    if bytes.len() < PACK_PREFIX_LEN as usize || &bytes[..8] != PACK_MAGIC {
        return Err("pack does not start with the ZDRVPK01 magic".to_string());
    }
    let count = u32::from_le_bytes(bytes[8..12].try_into().expect("four bytes"));
    if count == 0 || count > MAX_PACK_OBJECTS {
        return Err(format!("pack object count {count} is out of bounds"));
    }
    Ok(count)
}

/// Parses a complete header and proves that its entries exactly tile a
/// remote file of `file_len` bytes.
pub(crate) fn parse_pack_header(bytes: &[u8], file_len: u64) -> Result<Vec<PackEntry>, String> {
    let count = parse_pack_prefix(bytes)?;
    let header_len = pack_header_len(count);
    if (bytes.len() as u64) < header_len {
        return Err("pack header is truncated".to_string());
    }
    let mut entries = Vec::with_capacity(count as usize);
    let mut seen = std::collections::HashSet::with_capacity(count as usize);
    let mut offset = header_len;
    for raw in bytes[PACK_PREFIX_LEN as usize..header_len as usize]
        .as_chunks::<56>()
        .0
    {
        let id: [u8; 16] = raw[..16].try_into().expect("16 bytes");
        let digest: [u8; 32] = raw[16..48].try_into().expect("32 bytes");
        let len = u64::from_le_bytes(raw[48..56].try_into().expect("8 bytes"));
        if len == 0 || len > MAX_OBJECT_CIPHERTEXT {
            return Err("pack entry length is outside the object bound".to_string());
        }
        let reference = ObjectRef::from_parts(id, digest);
        if !seen.insert(reference) {
            return Err("pack lists the same object twice".to_string());
        }
        entries.push(PackEntry {
            reference,
            offset,
            len,
        });
        offset = offset
            .checked_add(len)
            .ok_or_else(|| "pack entries overflow".to_string())?;
    }
    if offset != file_len {
        return Err(format!(
            "pack entries cover {offset} bytes but the remote file has {file_len}"
        ));
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reference(seed: u8) -> ObjectRef {
        ObjectRef::from_parts([seed; 16], [seed.wrapping_add(1); 32])
    }

    #[test]
    fn pack_header_round_trips_and_tiles_the_file() {
        let objects = [(reference(1), 10), (reference(2), 3)];
        let header = encode_pack_header(&objects).unwrap();
        assert_eq!(header.len() as u64, pack_header_len(2));
        let total = header.len() as u64 + 13;
        let entries = parse_pack_header(&header, total).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].reference, reference(1));
        assert_eq!(entries[0].offset, pack_header_len(2));
        assert_eq!(entries[1].offset, pack_header_len(2) + 10);
        assert_eq!(entries[1].len, 3);
    }

    #[test]
    fn pack_header_rejects_malformed_or_inconsistent_input() {
        let header = encode_pack_header(&[(reference(1), 10)]).unwrap();
        let total = header.len() as u64 + 10;
        assert!(parse_pack_header(&header, total + 1).is_err());
        assert!(parse_pack_header(&header[..header.len() - 1], total).is_err());
        let mut bad_magic = header.clone();
        bad_magic[0] ^= 1;
        assert!(parse_pack_header(&bad_magic, total).is_err());
        let mut zero_count = header.clone();
        zero_count[8..12].copy_from_slice(&0u32.to_le_bytes());
        assert!(parse_pack_header(&zero_count, total).is_err());
        let mut huge_count = header.clone();
        huge_count[8..12].copy_from_slice(&(MAX_PACK_OBJECTS + 1).to_le_bytes());
        assert!(parse_pack_header(&huge_count, total).is_err());
        let mut zero_len = header.clone();
        let at = PACK_PREFIX_LEN as usize + 48;
        zero_len[at..at + 8].copy_from_slice(&0u64.to_le_bytes());
        assert!(parse_pack_header(&zero_len, header.len() as u64).is_err());
        let duplicate = encode_pack_header(&[(reference(1), 1), (reference(1), 1)]).unwrap();
        assert!(parse_pack_header(&duplicate, duplicate.len() as u64 + 2).is_err());
        assert!(encode_pack_header(&[]).is_err());
        assert!(encode_pack_header(&[(reference(1), MAX_OBJECT_CIPHERTEXT + 1)]).is_err());
    }

    #[test]
    fn names_round_trip_and_reject_lookalikes() {
        let md5 = [0xab; 16];
        let pack = pack_name(&md5, 4096);
        assert_eq!(parse_pack_name(&pack), Some((md5, 4096)));
        assert_eq!(parse_pack_name("x.zpk"), None);
        assert_eq!(parse_pack_name(&format!("{}-01.zpk", hex(&md5))), None);
        assert_eq!(parse_pack_name(&format!("{}-1.zpk.part", hex(&md5))), None);
        let root = root_record_name(7, &md5);
        assert!(root.starts_with("00000000000000000007-"));
        assert_eq!(parse_root_record_name(&root), Some((7, md5)));
        assert_eq!(parse_root_record_name(&root_record_name(0, &md5)), None);
        assert_eq!(parse_root_record_name(&format!("7-{}.zr", hex(&md5))), None);
        assert_eq!(parse_root_record_name(".DS_Store"), None);
    }

    #[test]
    fn marker_round_trips_and_refuses_other_versions() {
        let marker = Marker::new("packs_1", "roots-2", "leases3", &[7; 16]);
        assert_eq!(Marker::decode(&marker.encode()).unwrap(), marker);
        let mut newer = serde_json::to_value(&marker).unwrap();
        newer["remote_format_version"] = serde_json::json!(REMOTE_FORMAT_VERSION + 1);
        newer["store_id"] = serde_json::json!({"changed": "shape"});
        assert!(matches!(
            Marker::decode(&serde_json::to_vec(&newer).unwrap()),
            Err(RemoteError::Format(message)) if message.contains("newer")
        ));
        // As v0.27.0 wrote it.
        let old = br#"{"format":"zerotrust-drive-remote","remote_format_version":1,
            "store_format_version":2,"created_by":"zerotrust-drive 0.27.0",
            "packs_folder_id":"p","roots_folder_id":"r","leases_folder_id":"l",
            "kdf_file_id":"k","kdf_md5":"00112233445566778899aabbccddeeff"}"#;
        assert!(matches!(
            Marker::decode(old),
            Err(RemoteError::Format(message)) if message.contains("zdrive remote push")
        ));
        let mut hostile = marker.clone();
        hostile.roots_folder_id = "x' or '1'='1".to_string();
        assert!(Marker::decode(&serde_json::to_vec(&hostile).unwrap()).is_err());
        let mut bad_store_id = marker;
        bad_store_id.store_id = "ABC".to_string();
        assert!(Marker::decode(&serde_json::to_vec(&bad_store_id).unwrap()).is_err());
    }

    #[test]
    fn epoch_record_names_round_trip_and_reject_invalid() {
        let id = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54,
            0x32, 0x10,
        ];
        let name = epoch_record_name(1, &id);
        assert_eq!(name, "0000000000000001-0123456789abcdeffedcba9876543210.ze");
        assert_eq!(parse_epoch_record_name(&name), Some((1, id)));
        let max_name = epoch_record_name(u64::MAX, &id);
        assert_eq!(parse_epoch_record_name(&max_name), Some((u64::MAX, id)));

        // Reject epoch == 0, uppercase hex, wrong lengths, lookalikes.
        assert_eq!(parse_epoch_record_name(&epoch_record_name(0, &id)), None);
        assert_eq!(
            parse_epoch_record_name("000000000000000A-0123456789abcdeffedcba9876543210.ze"),
            None
        );
        assert_eq!(
            parse_epoch_record_name("0000000000000001-0123456789ABCDEFFEDCBA9876543210.ze"),
            None
        );
        assert_eq!(
            parse_epoch_record_name("000000000000001-0123456789abcdeffedcba9876543210.ze"),
            None
        );
        assert_eq!(
            parse_epoch_record_name("0000000000000001-0123456789abcdef.ze"),
            None
        );
        assert_eq!(parse_epoch_record_name(".DS_Store"), None);
        assert_eq!(
            parse_epoch_record_name("0000000000000001-0123456789abcdeffedcba9876543210.ze.tmp"),
            None
        );
    }

    #[test]
    fn epoch_record_crypto_kat_round_trip_and_tamper_rejection() {
        let data_key = [0x42u8; 32];
        let epoch_key = derive_remote_epoch_key(&StoreKey {
            data_key,
            store_id: [0x24; 16],
        });
        // Pin domain-separated Blake2s-256 derivation against accidental drift.
        assert_ne!(epoch_key, data_key);
        assert_eq!(
            hex(&epoch_key),
            hex(&{
                use blake2::{Blake2s256, Digest};
                let mut h = Blake2s256::new();
                h.update(b"zerotrust-drive\0remote-v2\0epoch-key\0");
                h.update(data_key);
                let out: [u8; 32] = h.finalize().into();
                out
            })
        );

        let record_id = [0x11u8; 16];
        let store_id = [0x22u8; 16];
        let aad = epoch_record_aad(3, &record_id, &store_id);
        assert!(aad.starts_with(b"zerotrust-drive\0remote-v2\0epoch-record\0"));
        assert_eq!(
            aad.len(),
            b"zerotrust-drive\0remote-v2\0epoch-record\0".len() + 8 + 16 + 16
        );
        assert_eq!(&aad[aad.len() - 40..aad.len() - 32], &3u64.to_le_bytes());
        assert_eq!(&aad[aad.len() - 32..aad.len() - 16], &record_id);
        assert_eq!(&aad[aad.len() - 16..], &store_id);

        let record = EpochRecord {
            format: EPOCH_RECORD_FORMAT.to_string(),
            version: EPOCH_RECORD_VERSION,
            epoch: 3,
            record_id,
            previous_epoch: 2,
            store_id,
            actor_id: [0x33u8; 16],
            created_unix_seconds: 1_700_000_000,
            head_number: Some(7),
            head_generation: Some(reference(7)),
            retained_floor_number: Some(5),
            retained_floor_generation: Some(reference(5)),
            planned_delete_packs: 2,
            planned_delete_roots: 4,
        };
        let ct = encode_epoch_record(&epoch_key, &record).unwrap();
        let decoded = decode_epoch_record(&epoch_key, 3, &record_id, &store_id, &ct).unwrap();
        assert_eq!(decoded, record);

        // Renamed filename (wrong epoch or wrong id) fails AEAD.
        assert!(decode_epoch_record(&epoch_key, 4, &record_id, &store_id, &ct).is_err());
        assert!(decode_epoch_record(&epoch_key, 3, &[0x99u8; 16], &store_id, &ct).is_err());
        // Cross-store transplant (different store_id) fails AEAD.
        assert!(decode_epoch_record(&epoch_key, 3, &record_id, &[0x88u8; 16], &ct).is_err());
        // Wrong key fails AEAD.
        assert!(decode_epoch_record(&[0x01u8; 32], 3, &record_id, &store_id, &ct).is_err());
        // Bit-flipped ciphertext fails AEAD.
        let mut flipped = ct.clone();
        flipped[30] ^= 0x01;
        assert!(decode_epoch_record(&epoch_key, 3, &record_id, &store_id, &flipped).is_err());
        // Oversized ciphertext rejected before decryption.
        let oversized = vec![0u8; (MAX_EPOCH_RECORD as usize) + 1];
        assert!(decode_epoch_record(&epoch_key, 3, &record_id, &store_id, &oversized).is_err());

        // Tampered JSON field encrypted under right AAD fails validation.
        let mut bad_prev = record.clone();
        bad_prev.previous_epoch = 0;
        let bad_ct =
            encrypt_bytes(&epoch_key, &serde_json::to_vec(&bad_prev).unwrap(), &aad).unwrap();
        assert!(decode_epoch_record(&epoch_key, 3, &record_id, &store_id, &bad_ct).is_err());
        // Unknown JSON field fails deny_unknown_fields.
        let mut raw: serde_json::Value = serde_json::to_value(&record).unwrap();
        raw["extra"] = serde_json::json!(true);
        let extra_ct = encrypt_bytes(&epoch_key, &serde_json::to_vec(&raw).unwrap(), &aad).unwrap();
        assert!(decode_epoch_record(&epoch_key, 3, &record_id, &store_id, &extra_ct).is_err());
        // Floor > head rejected.
        let mut bad_floor = record;
        bad_floor.retained_floor_number = Some(8);
        assert!(encode_epoch_record(&epoch_key, &bad_floor).is_err());
    }
}
