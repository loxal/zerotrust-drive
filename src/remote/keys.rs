// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! Key records: exact copies of a store's `_kdf.json` in its remote folder.
//!
//! A passphrase change replaces `_kdf.json` but keeps the data key, so every
//! change publishes a new record with the next number:
//!
//! ```text
//! key-<store id>-<number:010>-<md5>.json
//! ```
//!
//! The record with the highest number is the current one. Two computers that
//! change the passphrase at the same time publish the same number; the smaller
//! md5 then wins on every computer. A computer never takes over a passphrase
//! by itself: it keeps the new record beside its sync state, keeps syncing
//! with its own `_kdf.json`, and `zdrive change-passphrase` takes it over.

use std::collections::BTreeMap;
use std::path::Path;

use super::format::MAX_SMALL_FILE;
use super::provider::RemoteFile;
use super::state::{KeyRef, RemoteState};
use super::sync::{LocalStore, Remote, generate_ids};
use super::{RemoteError, hex, md5_bytes, unhex};
use crate::crypto::KeyFile;

/// Largest number the fixed-width record name can hold.
const MAX_NUMBER: u64 = 9_999_999_999;

fn record_name(store_id: &[u8; 16], number: u64, md5: &[u8; 16]) -> String {
    format!("key-{}-{number:010}-{}.json", hex(store_id), hex(md5))
}

/// Store id, number and md5 of a key record name.
fn parse_record_name(name: &str) -> Option<([u8; 16], u64, [u8; 16])> {
    let mut parts = name.strip_prefix("key-")?.strip_suffix(".json")?.split('-');
    let (store_id, number, md5) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some()
        || number.len() != 10
        || !number.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    let number = number.parse().ok().filter(|number| *number > 0)?;
    Some((unhex(store_id)?, number, unhex(md5)?))
}

/// How the passphrase of the remote relates to the one of this computer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum KeyStatus {
    #[default]
    Agreed,
    /// Changed on this computer; the next push publishes it.
    Unpublished,
    /// Changed on another computer; `zdrive change-passphrase` takes it over.
    ChangedElsewhere,
}

impl KeyStatus {
    /// What `status`, `push` and `pull` say about it.
    pub(crate) fn line(self, display: &str) -> Option<String> {
        match self {
            Self::Agreed => None,
            Self::Unpublished => Some(
                "passphrase: the remote does not have the passphrase of this computer yet; the next push publishes it"
                    .to_string(),
            ),
            Self::ChangedElsewhere => Some(format!("passphrase: {}", take_over_advice(display))),
        }
    }
}

fn take_over_advice(display: &str) -> String {
    format!(
        "changed on another computer. This computer keeps syncing with its own; to take over the new one, unmount and run `zdrive change-passphrase --encrypted-dir {}`",
        crate::service::shell_word(display)
    )
}

/// One key record found on the remote.
#[derive(Clone, Debug)]
pub(crate) struct KeyRecord {
    file: RemoteFile,
    number: u64,
    md5: [u8; 16],
    /// False for a known record that a lagging listing omits.
    listed: bool,
}

impl KeyRecord {
    /// `file` as a key record of the store, unless its name or its listed md5
    /// says otherwise.
    fn of(remote: &Remote<'_>, file: &RemoteFile, store_id: &[u8; 16]) -> Option<Self> {
        let (owner, number, md5) = parse_record_name(&file.name)?;
        if file.is_folder() || file.trashed || owner != *store_id {
            return None;
        }
        if file.md5().is_some_and(|listed| listed != md5) {
            remote.note(&format!(
                "warning: ignoring the damaged key record {}",
                file.name
            ));
            return None;
        }
        Some(Self {
            file: file.clone(),
            number,
            md5,
            listed: true,
        })
    }

    pub(crate) fn reference(&self) -> KeyRef {
        KeyRef {
            file_id: self.file.id.clone(),
            number: self.number,
            md5: hex(&self.md5),
        }
    }

    fn is(&self, known: &KeyRef) -> bool {
        self.number == known.number && hex(&self.md5) == known.md5
    }
}

/// The key records of the store, newest first. A record of `known` that
/// `listing` omits is looked up by its id, because a listing may lag.
fn records(
    remote: &Remote<'_>,
    listing: &[RemoteFile],
    store_id: &[u8; 16],
    known: &[KeyRef],
) -> Result<Vec<KeyRecord>, RemoteError> {
    let mut records: Vec<KeyRecord> = listing
        .iter()
        .filter_map(|file| KeyRecord::of(remote, file, store_id))
        .collect();
    for known in known {
        if records
            .iter()
            .any(|record| record.number > known.number || record.file.id == known.file_id)
        {
            continue;
        }
        match remote.provider.get(&known.file_id) {
            Ok(file) => records.extend(
                KeyRecord::of(remote, &file, store_id)
                    .filter(|record| record.is(known))
                    .map(|record| KeyRecord {
                        listed: false,
                        ..record
                    }),
            ),
            Err(RemoteError::NotFound(_)) => {}
            Err(error) => return Err(error),
        }
    }
    records.sort_by(|left, right| {
        (right.number, left.md5, &left.file.id).cmp(&(left.number, right.md5, &right.file.id))
    });
    Ok(records)
}

/// The bytes of a record, or `None` with a warning when they are not a key
/// file of this store.
fn download(
    remote: &Remote<'_>,
    record: &KeyRecord,
    store_id: &[u8; 16],
) -> Result<Option<Vec<u8>>, RemoteError> {
    let problem = match remote.provider.download_bytes(&record.file, MAX_SMALL_FILE) {
        Ok(bytes) if md5_bytes(&bytes) != record.md5 => {
            "its content does not match its name".to_string()
        }
        Ok(bytes) => match KeyFile::parse(&bytes) {
            Ok(file) if file.store_id == *store_id => return Ok(Some(bytes)),
            Ok(_) => "it belongs to another store".to_string(),
            Err(error) => error,
        },
        Err(RemoteError::Integrity(error)) => error,
        Err(RemoteError::NotFound(_)) => {
            return Err(RemoteError::Network(format!(
                "the key record {} was replaced a moment ago; retry shortly",
                record.file.name
            )));
        }
        Err(error) => return Err(error),
    };
    remote.note(&format!(
        "warning: ignoring the damaged key record {}: {problem}",
        record.file.name
    ));
    Ok(None)
}

/// The newest usable key record, which gives a new replica its `_kdf.json`.
pub(crate) fn newest(
    remote: &Remote<'_>,
    listing: &[RemoteFile],
    store_id: &[u8; 16],
) -> Result<(KeyRecord, Vec<u8>), RemoteError> {
    for record in records(remote, listing, store_id, &[])? {
        if let Some(bytes) = download(remote, &record, store_id)? {
            return Ok((record, bytes));
        }
    }
    Err(RemoteError::Network(format!(
        "{} lists no usable key record for this store yet; retry shortly, and if that does not help, run `zdrive remote push` on a computer that has the store",
        remote.provider.display_name()
    )))
}

/// Findings of an audit about the key records.
pub(crate) fn audit(
    remote: &Remote<'_>,
    listing: &[RemoteFile],
    store_id: &[u8; 16],
    state: &RemoteState,
) -> Result<Vec<String>, RemoteError> {
    let mut problems: Vec<String> = listing
        .iter()
        .filter(|file| {
            parse_record_name(&file.name).is_some_and(|(owner, _, md5)| {
                owner == *store_id && file.md5().is_some_and(|listed| listed != md5)
            })
        })
        .map(|file| format!("key record {} is damaged", file.name))
        .collect();
    let mut usable = false;
    for record in records(remote, listing, store_id, &known(state))? {
        if download(remote, &record, store_id)?.is_some() {
            usable = true;
        } else {
            problems.push(format!("key record {} is damaged", record.file.name));
        }
    }
    if !usable {
        problems.push(
            "the remote holds no usable key record, so no other computer can open it; `zdrive remote push` writes a new one"
                .to_string(),
        );
    }
    Ok(problems)
}

fn known(state: &RemoteState) -> Vec<KeyRef> {
    let record = &state.record;
    [&record.key, &record.pending_key]
        .into_iter()
        .flatten()
        .cloned()
        .collect()
}

/// Compares the key records of the remote with the `_kdf.json` of this
/// computer. With `publish`, a passphrase changed here is written to the
/// remote and the records it replaces are deleted.
pub(crate) fn sync_key(
    remote: &Remote<'_>,
    local: &LocalStore<'_>,
    state: &mut RemoteState,
    listing: &[RemoteFile],
    publish: bool,
) -> Result<KeyStatus, RemoteError> {
    let store_id = &local.key.store_id;
    let own = md5_bytes(local.kdf_bytes);
    let own_file = KeyFile::parse(local.kdf_bytes).map_err(RemoteError::Local)?;
    let known = known(state);
    let records = records(remote, listing, store_id, &known)?;
    // Damaged records count, because their names are taken.
    let highest = listing
        .iter()
        .filter_map(|file| parse_record_name(&file.name))
        .filter(|(owner, _, _)| owner == store_id)
        .map(|(_, number, _)| number)
        .chain(records.iter().map(|record| record.number))
        .max();
    for record in &records {
        if record.md5 == own {
            agree(remote, state, &records, record, publish)?;
            return Ok(KeyStatus::Agreed);
        }
        if known.iter().any(|known| record.is(known)) || own_file.replaced(&hex(&record.md5)) {
            // The passphrase of this computer came after it.
            if !publish {
                return Ok(KeyStatus::Unpublished);
            }
            state.record.key = Some(record.reference());
            write(remote, local, state, next(highest), &own)?;
            remote.note("published the changed passphrase to the remote");
            drop_replaced(remote, state, store_id, &own)?;
            return Ok(KeyStatus::Agreed);
        }
        if keep_foreign(remote, local, state, record)? {
            return Ok(KeyStatus::ChangedElsewhere);
        }
    }
    // A changed passphrase seen earlier stays the newer one while its record is
    // missing from a lagging listing or damaged.
    if foreign_key(state.dir())?.is_some_and(|bytes| {
        let md5 = md5_bytes(&bytes);
        md5 != own && !own_file.replaced(&hex(&md5))
    }) {
        return Ok(KeyStatus::ChangedElsewhere);
    }
    if !publish {
        return Ok(KeyStatus::Unpublished);
    }
    // Without any record, reuse the last known number: a newer record that is
    // not listed yet must win over this one.
    let number = match highest {
        Some(_) => next(highest),
        None => known.iter().map(|known| known.number).max().unwrap_or(1),
    };
    write(remote, local, state, number, &own)?;
    Ok(KeyStatus::Agreed)
}

fn next(highest: Option<u64>) -> u64 {
    highest.map_or(1, |number| (number + 1).min(MAX_NUMBER))
}

/// Records that `current` holds the `_kdf.json` of this computer, and with
/// `clean` deletes the records it replaced.
fn agree(
    remote: &Remote<'_>,
    state: &mut RemoteState,
    records: &[KeyRecord],
    current: &KeyRecord,
    clean: bool,
) -> Result<(), RemoteError> {
    let reference = current.reference();
    if state.record.key.as_ref() != Some(&reference) || state.record.pending_key.is_some() {
        state.record.key = Some(reference);
        state.record.pending_key = None;
        state.save()?;
    }
    state.clear_foreign_key()?;
    // While the current record is not listed, other computers may still need
    // an older one.
    if !clean || !current.listed {
        return Ok(());
    }
    let replaced = records
        .iter()
        .skip_while(|record| record.file.id != current.file.id)
        .skip(1);
    for record in replaced {
        match remote.provider.delete_permanent(&record.file.id) {
            Ok(()) | Err(RemoteError::NotFound(_)) => {}
            Err(error) => {
                remote.note(&format!(
                    "warning: could not delete the replaced key record {}: {error}; the next push tries again",
                    record.file.name
                ));
                break;
            }
        }
    }
    Ok(())
}

/// Lists the folder again after a passphrase change and deletes what the new
/// record replaced. The next push repeats it if the listing lags.
fn drop_replaced(
    remote: &Remote<'_>,
    state: &mut RemoteState,
    store_id: &[u8; 16],
    own: &[u8; 16],
) -> Result<(), RemoteError> {
    let Ok(listing) = remote.provider.list(remote.folder_id) else {
        return Ok(());
    };
    let records = records(remote, &listing, store_id, &[])?;
    match records.iter().find(|record| record.md5 == *own) {
        Some(current) => agree(remote, state, &records, current, true),
        None => Ok(()),
    }
}

/// Uploads the `_kdf.json` of this computer as record `number`. The id is
/// saved first, so a retry after a lost answer finds the same file.
fn write(
    remote: &Remote<'_>,
    local: &LocalStore<'_>,
    state: &mut RemoteState,
    number: u64,
    own: &[u8; 16],
) -> Result<(), RemoteError> {
    let name = record_name(&local.key.store_id, number, own);
    let reserved = match &state.record.pending_key {
        Some(pending) if pending.number == number && pending.md5 == hex(own) => pending.clone(),
        _ => {
            let id = generate_ids(remote.provider, 1)?.remove(0);
            let pending = KeyRef {
                file_id: remote.provider.created_id(remote.folder_id, &name, &id)?,
                number,
                md5: hex(own),
            };
            state.record.pending_key = Some(pending.clone());
            state.save()?;
            pending
        }
    };
    let file = remote.provider.upload_small(
        remote.folder_id,
        &name,
        &reserved.file_id,
        local.kdf_bytes,
        &BTreeMap::new(),
    )?;
    let stored = match file.md5() {
        Some(md5) => md5,
        None => md5_bytes(&remote.provider.download_bytes(&file, MAX_SMALL_FILE)?),
    };
    if stored != *own {
        return Err(RemoteError::Integrity(format!(
            "the key record {name} was stored with other content"
        )));
    }
    state.record.key = Some(KeyRef {
        file_id: file.id,
        ..reserved
    });
    state.record.pending_key = None;
    state.save()?;
    state.clear_foreign_key()
}

/// Keeps a record that another computer published, for
/// `zdrive change-passphrase`. False when the record is unusable.
fn keep_foreign(
    remote: &Remote<'_>,
    local: &LocalStore<'_>,
    state: &RemoteState,
    record: &KeyRecord,
) -> Result<bool, RemoteError> {
    let kept = foreign_key(state.dir())?;
    if kept.is_some_and(|bytes| md5_bytes(&bytes) == record.md5) {
        return Ok(true);
    }
    let Some(bytes) = download(remote, record, &local.key.store_id)? else {
        return Ok(false);
    };
    state.save_foreign_key(&bytes)?;
    remote.note(&format!(
        "the passphrase of this store was {}",
        take_over_advice(local.display)
    ));
    Ok(true)
}

/// The key file another computer published, as kept in the replica state
/// directory `dir`.
pub(crate) fn foreign_key(dir: &Path) -> Result<Option<Vec<u8>>, RemoteError> {
    super::read_private_file(&dir.join(super::state::FOREIGN_KEY_FILE), MAX_SMALL_FILE)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_names_round_trip_and_reject_variants() {
        let name = record_name(&[0xab; 16], 7, &[0x01; 16]);
        assert_eq!(
            name,
            format!(
                "key-{}-0000000007-{}.json",
                "ab".repeat(16),
                "01".repeat(16)
            )
        );
        assert_eq!(parse_record_name(&name), Some(([0xab; 16], 7, [0x01; 16])));
        for bad in [
            name.replace("0000000007", "0000000000"),
            name.replace("0000000007", "7"),
            name.replace("0000000007", "+000000007"),
            name.replace("ab", "AB"),
            name.replace(".json", ""),
            name.replace(".json", "-1.json"),
            name.replace("key-", "kex-"),
            "_kdf.json".to_string(),
        ] {
            assert_eq!(parse_record_name(&bad), None, "{bad}");
        }
        assert_eq!(next(Some(MAX_NUMBER)), MAX_NUMBER);
        assert!(parse_record_name(&record_name(&[1; 16], MAX_NUMBER, &[2; 16])).is_some());
    }
}
