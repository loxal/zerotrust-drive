// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! Remote layout, version 3. A remote holds the save files of one store exactly
//! as they are on the disk, collected in packs. The provider can read every name
//! and header here, so none of them is trusted: a save counts only once its pages
//! were decrypted, and a root only once its authenticator was checked.
//!
//! ```text
//! <folder>/zdrive-remote.json        marker, created last during init
//! <folder>/key-<store id>-<n>-<md5>.json exact copies of the store's
//!                                    `_kdf.json`, see `keys`
//! <folder>/packs/<md5>-<size>.zpk    append-only packs of save files
//! <folder>/roots/<save:020>-<md5>.zr append-only root records
//! <folder>/leases/<replica:32hex>.json advisory writer leases
//! <folder>/epochs/<epoch:016x>-<id:32hex>.ze append-only authenticated GC epoch records (lazy)
//! ```
//!
//! A pack is `ZDRVPK02`, the number of saves (32 bits), the GC epoch (64 bits),
//! then for each save its number (64), its id (16 bytes) and the length of its
//! file (64), and then the files in the same order. Integers are little endian.
//!
//! A root record says that everything a save needs is in the packs. It is the
//! number of the save (64), its id, and 32 bytes that only somebody with the
//! data key can make: HKDF-SHA256 as in `docs/store-format-v4.md`, with the info
//! `zerotrust-drive v4 remote head` || number || id. The same save always gives
//! the same record, so a repeated push finds the record of the first attempt.

use serde::{Deserialize, Serialize};

use super::{RemoteError, hex, unhex};
use crate::sealed::{self, KeySource};
use crate::store::SaveId;

pub(crate) const MARKER_NAME: &str = "zdrive-remote.json";
pub(crate) const PACKS_DIR: &str = "packs";
pub(crate) const ROOTS_DIR: &str = "roots";
pub(crate) const LEASES_DIR: &str = "leases";
pub(crate) const EPOCHS_DIR: &str = "epochs";
pub(crate) const MAX_SMALL_FILE: u64 = 64 * 1024;
pub(crate) const MAX_EPOCH_RECORD: u64 = 16 * 1024;
pub(crate) const EPOCH_RECORD_FORMAT: &str = "zerotrust-drive-remote-epoch";
pub(crate) const EPOCH_RECORD_VERSION: u32 = 2;
pub(crate) const ROOT_RECORD_LEN: u64 = 56;

const EPOCH_PURPOSE: &[u8] = b"zerotrust-drive v4 remote epoch";

const MARKER_FORMAT: &str = "zerotrust-drive-remote";
pub(crate) const REMOTE_FORMAT_VERSION: u32 = 3;
const STORE_FORMAT_VERSION: u32 = crate::store::FORMAT_VERSION;

pub(crate) const PACK_MAGIC: &[u8; 8] = b"ZDRVPK02";
/// Magic, number of saves, epoch.
pub(crate) const PACK_PREFIX_LEN: u64 = 8 + 4 + 8;
const PACK_ENTRY_LEN: u64 = 8 + 16 + 8;
/// Bounds a header to 8 MiB even for packs of tiny saves.
pub(crate) const MAX_PACK_SAVES: u32 = 1 << 18;
/// The largest file that a save can have.
const MAX_SAVE_BYTES: u64 = sealed::sealed_len(u32::MAX as u64);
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

fn root_authenticator(keys: &KeySource, save: &SaveId) -> [u8; 32] {
    keys.derive(&[
        b"zerotrust-drive v4 remote head",
        &save.number.to_le_bytes(),
        &save.id,
    ])
}

pub(crate) fn encode_root(keys: &KeySource, save: &SaveId) -> Vec<u8> {
    let mut record = save.number.to_le_bytes().to_vec();
    record.extend_from_slice(&save.id);
    record.extend_from_slice(&root_authenticator(keys, save));
    record
}

/// `None` if this is not a root record that a computer with this key made.
pub(crate) fn decode_root(keys: &KeySource, record: &[u8]) -> Option<SaveId> {
    let (number, rest) = record.split_first_chunk::<8>()?;
    let (id, authenticator) = rest.split_first_chunk::<16>()?;
    let save = SaveId {
        number: u64::from_le_bytes(*number),
        id: *id,
    };
    let expected = root_authenticator(keys, &save);
    aws_lc_rs::constant_time::verify_slices_are_equal(authenticator, &expected)
        .ok()
        .filter(|()| save.number > 0)?;
    Some(save)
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
    pub(crate) head_id: Option<[u8; 16]>,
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
        if self.head_number.is_some() != self.head_id.is_some() {
            return Err("epoch record head metadata is incomplete".to_string());
        }
        if self.head_number.is_some_and(|number| number == 0) {
            return Err("epoch record head_number must be >= 1".to_string());
        }
        Ok(())
    }
}

fn seal_epoch_record(
    keys: &KeySource,
    epoch: u64,
    record_id: &[u8; 16],
    plaintext: &[u8],
) -> Vec<u8> {
    keys.seal_message(&[EPOCH_PURPOSE, &epoch.to_le_bytes(), record_id], plaintext)
}

/// `keys` are those of the store that the record names.
pub(crate) fn encode_epoch_record(
    keys: &KeySource,
    record: &EpochRecord,
) -> Result<Vec<u8>, String> {
    record.validate(record.epoch, &record.record_id, &record.store_id)?;
    let plaintext = serde_json::to_vec(record)
        .map_err(|error| format!("serialize remote epoch record: {error}"))?;
    let sealed = seal_epoch_record(keys, record.epoch, &record.record_id, &plaintext);
    if sealed.len() as u64 > MAX_EPOCH_RECORD {
        return Err(format!(
            "encoded epoch record exceeds {MAX_EPOCH_RECORD} bytes"
        ));
    }
    Ok(sealed)
}

pub(crate) fn decode_epoch_record(
    keys: &KeySource,
    filename_epoch: u64,
    filename_id: &[u8; 16],
    expected_store_id: &[u8; 16],
    sealed: &[u8],
) -> Result<EpochRecord, String> {
    if filename_epoch == 0 {
        return Err("epoch record filename epoch must be >= 1".to_string());
    }
    if sealed.is_empty() || sealed.len() as u64 > MAX_EPOCH_RECORD {
        return Err(format!(
            "epoch record size {} is outside 1..={MAX_EPOCH_RECORD}",
            sealed.len()
        ));
    }
    let plaintext = keys
        .open_message(
            &[EPOCH_PURPOSE, &filename_epoch.to_le_bytes(), filename_id],
            sealed,
        )
        .map_err(|error| error.to_string())?;
    let record: EpochRecord = serde_json::from_slice(&plaintext)
        .map_err(|error| format!("parse authenticated epoch record: {error}"))?;
    record.validate(filename_epoch, filename_id, expected_store_id)?;
    Ok(record)
}

/// One save file inside a pack.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PackEntry {
    pub(crate) save: SaveId,
    pub(crate) offset: u64,
    pub(crate) len: u64,
}

/// What the header of a pack says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PackHeader {
    /// The newest cleanup of the remote that its writer knew of. No earlier
    /// cleanup can have planned to delete this pack.
    pub(crate) epoch: u64,
    pub(crate) entries: Vec<PackEntry>,
}

pub(crate) fn pack_header_len(count: u32) -> u64 {
    PACK_PREFIX_LEN + u64::from(count) * PACK_ENTRY_LEN
}

fn possible_save_len(len: u64) -> bool {
    len <= MAX_SAVE_BYTES && sealed::plain_len(len).is_some()
}

/// Serializes the header for save files that follow it in this exact order.
pub(crate) fn encode_pack_header(epoch: u64, saves: &[(SaveId, u64)]) -> Result<Vec<u8>, String> {
    let count = u32::try_from(saves.len())
        .ok()
        .filter(|count| (1..=MAX_PACK_SAVES).contains(count))
        .ok_or_else(|| format!("a pack holds 1 to {MAX_PACK_SAVES} saves"))?;
    let mut header = Vec::with_capacity(pack_header_len(count) as usize);
    header.extend_from_slice(PACK_MAGIC);
    header.extend_from_slice(&count.to_le_bytes());
    header.extend_from_slice(&epoch.to_le_bytes());
    for (save, len) in saves {
        if !possible_save_len(*len) {
            return Err(format!("save {save} has an impossible size"));
        }
        header.extend_from_slice(&save.number.to_le_bytes());
        header.extend_from_slice(&save.id);
        header.extend_from_slice(&len.to_le_bytes());
    }
    Ok(header)
}

/// Number of saves from the fixed-size prefix.
pub(crate) fn parse_pack_prefix(bytes: &[u8]) -> Result<u32, String> {
    let count = bytes
        .strip_prefix(PACK_MAGIC)
        .and_then(|rest| rest.first_chunk())
        .map(|count| u32::from_le_bytes(*count))
        .ok_or("pack does not start with the ZDRVPK02 magic")?;
    if count == 0 || count > MAX_PACK_SAVES {
        return Err(format!("pack save count {count} is out of bounds"));
    }
    Ok(count)
}

/// Parses a complete header and proves that its entries exactly tile a
/// remote file of `file_len` bytes.
pub(crate) fn parse_pack_header(bytes: &[u8], file_len: u64) -> Result<PackHeader, String> {
    let count = parse_pack_prefix(bytes)?;
    let epoch = bytes
        .get(12..PACK_PREFIX_LEN as usize)
        .and_then(|raw| raw.first_chunk())
        .map(|epoch| u64::from_le_bytes(*epoch))
        .ok_or("pack header is truncated")?;
    let mut offset = pack_header_len(count);
    let raw = bytes
        .get(PACK_PREFIX_LEN as usize..offset as usize)
        .ok_or("pack header is truncated")?;
    let mut entries = Vec::with_capacity(count as usize);
    let mut seen = std::collections::HashSet::with_capacity(count as usize);
    for raw in raw.as_chunks::<{ PACK_ENTRY_LEN as usize }>().0 {
        let number = |at: usize| u64::from_le_bytes(raw[at..at + 8].try_into().expect("8 bytes"));
        let save = SaveId {
            number: number(0),
            id: raw[8..24].try_into().expect("16 bytes"),
        };
        let len = number(24);
        if save.number == 0 || !possible_save_len(len) {
            return Err("a pack entry is out of bounds".to_string());
        }
        if !seen.insert(save) {
            return Err("pack lists the same save twice".to_string());
        }
        entries.push(PackEntry { save, offset, len });
        offset = offset
            .checked_add(len)
            .ok_or_else(|| "pack entries overflow".to_string())?;
    }
    if offset != file_len {
        return Err(format!(
            "pack entries cover {offset} bytes but the remote file has {file_len}"
        ));
    }
    Ok(PackHeader { epoch, entries })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn save(seed: u8) -> SaveId {
        SaveId {
            number: seed.into(),
            id: [seed; 16],
        }
    }

    fn keys() -> KeySource {
        KeySource::from_secret(&[0x33; 32], &[0x44; 16])
    }

    #[test]
    fn pack_header_round_trips_and_tiles_the_file() {
        let header = encode_pack_header(0x0102, &[(save(1), 20), (save(2), 17)]).unwrap();
        assert_eq!(header.len() as u64, pack_header_len(2));
        let mut expected = b"ZDRVPK02\x02\0\0\0\x02\x01\0\0\0\0\0\0".to_vec();
        for (seed, len) in [(1, 20), (2, 17)] {
            expected.extend([seed, 0, 0, 0, 0, 0, 0, 0]);
            expected.extend([seed; 16]);
            expected.extend([len, 0, 0, 0, 0, 0, 0, 0]);
        }
        assert_eq!(header, expected);
        let total = header.len() as u64 + 37;
        let parsed = parse_pack_header(&header, total).unwrap();
        assert_eq!(parsed.epoch, 0x0102);
        let offset = pack_header_len(2);
        let entry = |seed, offset, len| PackEntry {
            save: save(seed),
            offset,
            len,
        };
        assert_eq!(
            parsed.entries,
            [entry(1, offset, 20), entry(2, offset + 20, 17)]
        );
    }

    #[test]
    fn pack_header_rejects_malformed_or_inconsistent_input() {
        let header = encode_pack_header(0, &[(save(1), 20)]).unwrap();
        let total = header.len() as u64 + 20;
        assert!(parse_pack_header(&header[..PACK_PREFIX_LEN as usize - 1], total).is_err());
        assert!(parse_pack_header(&header, total + 1).is_err());
        assert!(parse_pack_header(&header[..header.len() - 1], total).is_err());
        let mut bad_magic = header.clone();
        bad_magic[0] ^= 1;
        assert!(parse_pack_header(&bad_magic, total).is_err());
        let mut zero_count = header.clone();
        zero_count[8..12].copy_from_slice(&0u32.to_le_bytes());
        assert!(parse_pack_header(&zero_count, total).is_err());
        let mut huge_count = header.clone();
        huge_count[8..12].copy_from_slice(&(MAX_PACK_SAVES + 1).to_le_bytes());
        assert!(parse_pack_header(&huge_count, total).is_err());
        let mut no_number = header.clone();
        no_number[PACK_PREFIX_LEN as usize] = 0;
        assert!(parse_pack_header(&no_number, total).is_err());
        // Shorter than one encrypted byte, and larger than a save can be.
        for len in [0, 16, MAX_SAVE_BYTES + 1] {
            let mut bad_len = header.clone();
            let at = PACK_PREFIX_LEN as usize + 24;
            bad_len[at..at + 8].copy_from_slice(&len.to_le_bytes());
            assert!(parse_pack_header(&bad_len, header.len() as u64 + len).is_err());
            assert!(encode_pack_header(0, &[(save(1), len)]).is_err());
        }
        let duplicate = encode_pack_header(0, &[(save(1), 17), (save(1), 17)]).unwrap();
        assert!(parse_pack_header(&duplicate, duplicate.len() as u64 + 34).is_err());
        assert!(encode_pack_header(0, &[]).is_err());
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
        // As v0.27.0 and v0.28.0 wrote them.
        for old in [
            r#"{"format":"zerotrust-drive-remote","remote_format_version":1,
            "store_format_version":2,"created_by":"zerotrust-drive 0.27.0",
            "packs_folder_id":"p","roots_folder_id":"r","leases_folder_id":"l",
            "kdf_file_id":"k","kdf_md5":"00112233445566778899aabbccddeeff"}"#,
            r#"{"format":"zerotrust-drive-remote","remote_format_version":2,
            "store_format_version":3,"created_by":"zerotrust-drive 0.28.0",
            "packs_folder_id":"p","roots_folder_id":"r","leases_folder_id":"l",
            "store_id":"00112233445566778899aabbccddeeff"}"#,
        ] {
            assert!(matches!(
                Marker::decode(old.as_bytes()),
                Err(RemoteError::Format(message)) if message.contains("zdrive remote push")
            ));
        }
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
    fn root_records_are_fixed_and_authenticated() {
        let head = SaveId {
            number: 7,
            id: std::array::from_fn(|at| 0x40 + at as u8),
        };
        let record = encode_root(&keys(), &head);
        // Computed with another implementation of HKDF.
        assert_eq!(
            hex(&record),
            "0700000000000000404142434445464748494a4b4c4d4e4f986284122cfa77ea119ea112e33b79eaf49b58a48b95629d91884c777de326de"
        );
        assert_eq!(record.len() as u64, ROOT_RECORD_LEN);
        assert_eq!(decode_root(&keys(), &record), Some(head));

        for at in 0..record.len() {
            let mut altered = record.clone();
            altered[at] ^= 1;
            assert_eq!(decode_root(&keys(), &altered), None, "byte {at}");
        }
        assert_eq!(decode_root(&keys(), &record[..55]), None);
        assert_eq!(
            decode_root(&keys(), &[record.as_slice(), &[0]].concat()),
            None
        );
        let other_store = KeySource::from_secret(&[0x33; 32], &[0x45; 16]);
        assert_eq!(decode_root(&other_store, &record), None);
        let nothing = SaveId { number: 0, ..head };
        assert_eq!(decode_root(&keys(), &encode_root(&keys(), &nothing)), None);
    }

    #[test]
    fn epoch_records_are_bound_to_their_name_and_store() {
        let record_id = [0x11; 16];
        let store_id = [0x44; 16];
        let record = EpochRecord {
            format: EPOCH_RECORD_FORMAT.to_string(),
            version: EPOCH_RECORD_VERSION,
            epoch: 3,
            record_id,
            previous_epoch: 2,
            store_id,
            actor_id: [0x33; 16],
            created_unix_seconds: 1_700_000_000,
            head_number: Some(7),
            head_id: Some([0x77; 16]),
            planned_delete_packs: 2,
            planned_delete_roots: 4,
        };
        let sealed = encode_epoch_record(&keys(), &record).unwrap();
        let decode = |epoch, id: &[u8; 16], store_id: &[u8; 16], sealed: &[u8]| {
            decode_epoch_record(&keys(), epoch, id, store_id, sealed)
        };
        assert_eq!(decode(3, &record_id, &store_id, &sealed).unwrap(), record);

        // Another name, another store, another key.
        assert!(decode(4, &record_id, &store_id, &sealed).is_err());
        assert!(decode(3, &[0x99; 16], &store_id, &sealed).is_err());
        assert!(decode(3, &record_id, &[0x88; 16], &sealed).is_err());
        let other_key = KeySource::from_secret(&[1; 32], &store_id);
        assert!(decode_epoch_record(&other_key, 3, &record_id, &store_id, &sealed).is_err());
        for at in 0..sealed.len() {
            let mut altered = sealed.clone();
            altered[at] ^= 1;
            assert!(decode(3, &record_id, &store_id, &altered).is_err());
        }
        let oversized = vec![0; MAX_EPOCH_RECORD as usize + 1];
        assert!(decode(3, &record_id, &store_id, &oversized).is_err());

        // Authentic, but with contents that no zdrive writes.
        let seal = |value: &serde_json::Value| {
            seal_epoch_record(&keys(), 3, &record_id, value.to_string().as_bytes())
        };
        let good = serde_json::to_value(&record).unwrap();
        assert!(decode(3, &record_id, &store_id, &seal(&good)).is_ok());
        for (field, value) in [
            ("previous_epoch", serde_json::json!(0)),
            ("version", serde_json::json!(1)),
            ("head_id", serde_json::Value::Null),
            ("extra", serde_json::json!(true)),
        ] {
            let mut bad = good.clone();
            bad[field] = value;
            let result = decode(3, &record_id, &store_id, &seal(&bad));
            assert!(result.is_err(), "{field}");
        }
    }
}
