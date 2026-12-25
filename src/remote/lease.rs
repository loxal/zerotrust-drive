// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! Advisory writer leases.
//!
//! A replica mounted with automatic sync keeps one file in the remote
//! `leases/` folder and refreshes its `heartbeat` app property while it runs.
//! Before a writable mount, a fresh active lease of another replica makes the
//! mount read-only. Leases depend on clocks and on listings that may lag, so
//! they only avoid surprises; fork detection on every push stays the actual
//! guarantee. A lease names a random replica id, never a host or user.

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::format::MAX_SMALL_FILE;
use super::provider::{RemoteFile, RemoteProvider};
use super::state::{LeaseRecord, RemoteState};
use super::{RemoteError, hex};

/// How often a mounted replica refreshes its lease.
pub(crate) const HEARTBEAT: Duration = Duration::from_secs(120);
/// How long a heartbeat keeps a lease fresh.
pub(crate) const FRESH: Duration = Duration::from_secs(600);
const STATE: &str = "state";
const BEAT: &str = "heartbeat";
const ACTIVE: &str = "active";
const RELEASED: &str = "released";
const FORMAT: &str = "zerotrust-drive-lease";

pub(crate) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// Another replica whose active lease is fresh.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Peer {
    pub(crate) replica: String,
    /// Seconds since its last heartbeat; zero for one from the future.
    pub(crate) age: u64,
}

/// The fresh active leases in `folder` other than this replica's own.
pub(crate) fn fresh_peers<P: RemoteProvider + ?Sized>(
    provider: &P,
    folder: &str,
    own: Option<&LeaseRecord>,
    now: u64,
) -> Result<Vec<Peer>, RemoteError> {
    let listing = provider.list(folder)?;
    fresh_peers_in_listing(provider, &listing, own, now)
}

/// Evaluates fresh active leases from an already-fetched `leases/` listing.
pub(crate) fn fresh_peers_in_listing<P: RemoteProvider + ?Sized>(
    provider: &P,
    listing: &[RemoteFile],
    own: Option<&LeaseRecord>,
    now: u64,
) -> Result<Vec<Peer>, RemoteError> {
    if provider.capabilities().properties {
        return Ok(listing
            .iter()
            .filter(|file| own.is_none_or(|lease| file.id != lease.file_id))
            .filter_map(|file| peer(file, now))
            .collect());
    }
    // Without properties a file's id is its path, so a lease whose creation
    // was interrupted is still saved under a placeholder id.
    let own = own.map(|lease| format!("{}.json", lease.replica));
    let mut peers = Vec::new();
    for file in listing {
        if file.is_folder()
            || !file.name.ends_with(".json")
            || own.as_ref().is_some_and(|name| file.name == *name)
        {
            continue;
        }
        let bytes = match provider.download_bytes(file, MAX_SMALL_FILE) {
            Ok(bytes) => bytes,
            // Another replica may replace or remove its lease concurrently.
            Err(RemoteError::NotFound(_) | RemoteError::Integrity(_)) => continue,
            Err(error) => return Err(error),
        };
        if let Some(found) = peer_from_body(&file.name, &bytes, now) {
            peers.push(found);
        }
    }
    Ok(peers)
}

fn peer(file: &RemoteFile, now: u64) -> Option<Peer> {
    let state = file.properties.get(STATE).map(String::as_str)?;
    let beat: u64 = file.properties.get(BEAT)?.parse().ok()?;
    fresh_peer(&file.name, state, beat, now)
}

fn peer_from_body(name: &str, bytes: &[u8], now: u64) -> Option<Peer> {
    let value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let state = value.get(STATE)?.as_str()?;
    let beat = match value.get(BEAT)? {
        serde_json::Value::Number(number) => number.as_u64()?,
        serde_json::Value::String(text) => text.parse().ok()?,
        _ => return None,
    };
    fresh_peer(name, state, beat, now)
}

fn fresh_peer(name: &str, state: &str, beat: u64, now: u64) -> Option<Peer> {
    if state != ACTIVE {
        return None;
    }
    let fresh = FRESH.as_secs();
    // Clocks drift, so a heartbeat slightly in the future still counts; one
    // far ahead is implausible and must not lock other replicas out.
    if beat > now.saturating_add(fresh) || now.saturating_sub(beat) >= fresh {
        return None;
    }
    let replica = name.strip_suffix(".json").unwrap_or(name);
    Some(Peer {
        replica: replica.to_string(),
        age: now.saturating_sub(beat),
    })
}

fn properties(state: &str, now: u64) -> BTreeMap<String, String> {
    BTreeMap::from([
        (STATE.to_string(), state.to_string()),
        (BEAT.to_string(), now.to_string()),
    ])
}

fn lease_body(replica: &str, inline_state: Option<(&str, u64)>) -> Result<Vec<u8>, RemoteError> {
    let payload = match inline_state {
        Some((state, now)) => serde_json::json!({
            "format": FORMAT,
            "version": 1,
            "replica": replica,
            STATE: state,
            BEAT: now,
        }),
        None => serde_json::json!({
            "format": FORMAT,
            "version": 1,
            "replica": replica,
        }),
    };
    serde_json::to_vec(&payload).map_err(|error| RemoteError::Local(error.to_string()))
}

/// Creates this replica's lease in `folder`, or renews the existing one, as
/// active.
pub(crate) fn acquire<P: RemoteProvider + ?Sized>(
    provider: &P,
    folder: &str,
    state: &mut RemoteState,
    now: u64,
) -> Result<(), RemoteError> {
    let uses_props = provider.capabilities().properties;
    let current = state
        .record
        .lease
        .clone()
        .filter(|lease| lease.folder == folder);
    if let Some(lease) = &current
        && lease.created
    {
        if uses_props {
            match heartbeat(provider, lease, now) {
                // Someone removed it: a new lease replaces it below.
                Err(RemoteError::NotFound(_)) => {}
                other => return other,
            }
        } else {
            let created = replace_lease_file(provider, lease, ACTIVE, now)?;
            if let Some(saved) = state.record.lease.as_mut() {
                saved.file_id = created.id;
            }
            return state.save();
        }
    }
    let lease = match current.filter(|lease| !lease.created) {
        Some(pending) => pending,
        None => {
            let mut random = [0u8; 16];
            crate::crypto::fill_random(&mut random);
            let file_id = provider.reserve_ids(1)?.into_iter().next().ok_or_else(|| {
                RemoteError::Protocol(format!("{} generated no file id", provider.display_name()))
            })?;
            let lease = LeaseRecord {
                replica: hex(&random),
                file_id,
                folder: folder.to_string(),
                created: false,
            };
            state.record.lease = Some(lease.clone());
            state.save()?;
            lease
        }
    };
    let (body, props) = if uses_props {
        (lease_body(&lease.replica, None)?, properties(ACTIVE, now))
    } else {
        (
            lease_body(&lease.replica, Some((ACTIVE, now)))?,
            BTreeMap::new(),
        )
    };
    let name = format!("{}.json", lease.replica);
    let created = match provider.upload_small(folder, &name, &lease.file_id, &body, &props) {
        // An interrupted create left this replica's lease with an older
        // heartbeat; without properties only a new file renews it.
        Err(RemoteError::Conflict(_)) if !uses_props => {
            let file_id = provider.created_id(folder, &name, &lease.file_id)?;
            replace_lease_file(provider, &LeaseRecord { file_id, ..lease }, ACTIVE, now)?
        }
        other => other?,
    };
    if let Some(saved) = state.record.lease.as_mut() {
        saved.file_id = created.id;
        saved.created = true;
    }
    state.save()
}

fn replace_lease_file<P: RemoteProvider + ?Sized>(
    provider: &P,
    lease: &LeaseRecord,
    lease_state: &str,
    now: u64,
) -> Result<RemoteFile, RemoteError> {
    match provider.delete(&lease.file_id) {
        Ok(()) | Err(RemoteError::NotFound(_)) => {}
        Err(error) => return Err(error),
    }
    let next_id = provider.reserve_ids(1)?.into_iter().next().ok_or_else(|| {
        RemoteError::Protocol(format!("{} generated no file id", provider.display_name()))
    })?;
    let body = lease_body(&lease.replica, Some((lease_state, now)))?;
    provider.upload_small(
        &lease.folder,
        &format!("{}.json", lease.replica),
        &next_id,
        &body,
        &BTreeMap::new(),
    )
}

/// Refreshes an acquired lease's heartbeat.
pub(crate) fn heartbeat<P: RemoteProvider + ?Sized>(
    provider: &P,
    lease: &LeaseRecord,
    now: u64,
) -> Result<(), RemoteError> {
    if provider.capabilities().properties {
        provider
            .set_properties(&lease.file_id, &properties(ACTIVE, now))
            .map(drop)
    } else {
        replace_lease_file(provider, lease, ACTIVE, now).map(drop)
    }
}

/// Marks an acquired lease released. On property-capable backends the file
/// stays; on backends without mutable properties the lease file is deleted.
pub(crate) fn release<P: RemoteProvider + ?Sized>(
    provider: &P,
    lease: &LeaseRecord,
    now: u64,
) -> Result<(), RemoteError> {
    if provider.capabilities().properties {
        provider
            .set_properties(&lease.file_id, &properties(RELEASED, now))
            .map(drop)
    } else {
        match provider.delete(&lease.file_id) {
            Ok(()) | Err(RemoteError::NotFound(_)) => Ok(()),
            Err(error) => Err(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(name: &str, props: &[(&str, &str)]) -> RemoteFile {
        RemoteFile {
            id: "lease-id".to_string(),
            name: name.to_string(),
            is_folder: false,
            size: None,
            md5: None,
            parents: Vec::new(),
            trashed: false,
            properties: props
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect(),
        }
    }

    #[test]
    fn only_recent_active_heartbeats_are_fresh() {
        let now = 1_000_000;
        let beat = |offset: i64| (now as i64 + offset).to_string();
        let fresh = file("ab.json", &[("state", "active"), ("heartbeat", &beat(-30))]);
        assert_eq!(
            peer(&fresh, now),
            Some(Peer {
                replica: "ab".to_string(),
                age: 30
            })
        );
        let ahead = file("ab.json", &[("state", "active"), ("heartbeat", &beat(60))]);
        assert_eq!(peer(&ahead, now).map(|peer| peer.age), Some(0));
        for stale in [
            file(
                "ab.json",
                &[("state", "active"), ("heartbeat", &beat(-600))],
            ),
            file("ab.json", &[("state", "active"), ("heartbeat", &beat(601))]),
            file("ab.json", &[("state", "released"), ("heartbeat", &beat(0))]),
            file("ab.json", &[("state", "active"), ("heartbeat", "soon")]),
            file("ab.json", &[("state", "active")]),
            file("ab.json", &[]),
        ] {
            assert_eq!(peer(&stale, now), None, "{stale:?}");
        }
    }
}
