// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! Provider-neutral interface for encrypted store replication.
//!
//! `sync`, `lease`, and `mount` talk only to [`RemoteProvider`] so additional
//! backends (such as Yandex Disk REST alongside Google Drive) can reuse the
//! entire append-only pack, root-record, fork-detection, and lease protocol
//! without coupling to Google Drive's wire format.

use std::collections::BTreeMap;
use std::io::{self, Read};
use std::path::Path;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use ureq::Body;
use ureq::http::Response;

use super::RemoteError;
use crate::telemetry::{self, RequestClass};

/// Pacing and retry bounds. Tests shrink the delays; production uses
/// [`RetryPolicy::PRODUCTION`].
#[derive(Clone, Copy, Debug)]
pub(crate) struct RetryPolicy {
    pub(crate) base: Duration,
    pub(crate) cap: Duration,
    pub(crate) attempts: u32,
    pub(crate) min_interval: Duration,
    /// Requests that may start together before `min_interval` spacing
    /// applies, so concurrent listings cost one round trip. The sustained
    /// rate stays one per `min_interval`; writes are never bursted.
    pub(crate) burst: u32,
    pub(crate) write_interval: Duration,
}

impl RetryPolicy {
    pub(crate) const PRODUCTION: Self = Self {
        base: Duration::from_secs(1),
        cap: Duration::from_secs(64),
        attempts: 10,
        min_interval: Duration::from_millis(100),
        burst: 8,
        write_interval: Duration::from_millis(400),
    };

    /// This pacing with a smaller retry budget, for callers that have their
    /// own fallback: a mount goes offline, the replicator backs off.
    pub(crate) fn bounded(self, attempts: u32, cap: Duration) -> Self {
        Self {
            attempts: self.attempts.min(attempts),
            cap: self.cap.min(cap),
            ..self
        }
    }

    /// Full jitter: uniform in `[0, min(cap, base * 2^attempt)]`.
    pub(crate) fn delay(&self, attempt: u32) -> Duration {
        let ceiling = self
            .base
            .saturating_mul(1u32 << attempt.min(16))
            .min(self.cap);
        let mut random = [0u8; 8];
        crate::crypto::fill_random(&mut random);
        let fraction = (u64::from_le_bytes(random) >> 11) as f64 / (1u64 << 53) as f64;
        ceiling.mul_f64(fraction)
    }
}

/// Persistent identity of one in-flight pack upload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct UploadCheckpoint {
    pub(crate) file_id: String,
    #[serde(default)]
    pub(crate) session_uri: Option<String>,
}

/// Provider-neutral metadata for one remote file or folder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RemoteFile {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) is_folder: bool,
    pub(crate) size: Option<u64>,
    pub(crate) md5: Option<[u8; 16]>,
    pub(crate) parents: Vec<String>,
    pub(crate) trashed: bool,
    pub(crate) properties: BTreeMap<String, String>,
}

impl RemoteFile {
    pub(crate) fn is_folder(&self) -> bool {
        self.is_folder
    }

    pub(crate) fn size(&self) -> Option<u64> {
        self.size
    }

    pub(crate) fn md5(&self) -> Option<[u8; 16]> {
        self.md5
    }
}

/// Backend capabilities that shape replication and lease behavior.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ProviderCapabilities {
    /// Whether the backend issues pre-generated opaque ids via
    /// [`RemoteProvider::reserve_ids`] that make creates idempotent by id
    /// across retries. Path-based backends set this to `false` and rely on
    /// `overwrite=false` / unique-name reconciliation instead.
    pub(crate) reserved_ids: bool,
    /// Whether large file uploads support persisted resumable sessions via
    /// [`UploadCheckpoint::session_uri`].
    pub(crate) resumable_uploads: bool,
    /// Whether [`RemoteProvider::list`] and [`RemoteProvider::get`] report
    /// MD5 checksums for regular files.
    pub(crate) list_md5: bool,
    /// Whether items carry provider-managed string properties updated in place
    /// via [`RemoteProvider::set_properties`] (e.g. Google Drive
    /// `appProperties` or Yandex Disk `custom_properties`).
    pub(crate) properties: bool,
    /// Whether [`RemoteProvider::delete`] moves items to a provider trash/bin
    /// instead of permanently removing them (Google Drive = true, Yandex Disk = false).
    pub(crate) soft_delete: bool,
}

/// Cloud storage operations needed to replicate an encrypted store.
///
/// Implementations must be `Send + Sync` so replication can list folders,
/// upload packs, and download packs concurrently across scoped worker threads.
pub(crate) trait RemoteProvider: Send + Sync {
    /// Human-readable backend name for status and log lines (e.g. `"Google Drive"`).
    fn display_name(&self) -> &'static str;

    /// Backend capabilities consulted by sync and lease logic.
    fn capabilities(&self) -> ProviderCapabilities;

    /// Fetches metadata for a single remote file or folder by id.
    fn get(&self, id: &str) -> Result<RemoteFile, RemoteError>;

    /// Lists non-trashed direct children of `parent`, each once.
    ///
    /// Every child the backend reports throughout the call is returned: a
    /// listing cut short, or shifted by a change between two pages, is an
    /// error, never a shorter list. A backend may still report a recent
    /// create late, so callers that act on an absence must check the ids
    /// they know with [`Self::get`].
    fn list(&self, parent: &str) -> Result<Vec<RemoteFile>, RemoteError>;

    /// Pre-allocates `count` opaque ids for idempotent creates when
    /// `capabilities().reserved_ids` is true.
    ///
    /// Path-based backends (`reserved_ids == false`) may use this default
    /// implementation to supply valid placeholder ids without a network round
    /// trip and return the canonical [`RemoteFile::id`] from create/upload.
    fn reserve_ids(&self, count: usize) -> Result<Vec<String>, RemoteError> {
        let mut ids = Vec::with_capacity(count);
        for _ in 0..count {
            let mut random = [0u8; 16];
            crate::crypto::fill_random(&mut random);
            ids.push(super::hex(&random));
        }
        Ok(ids)
    }

    /// The id under which a create as `name` in `parent` with the reserved id
    /// `reserved` is found, including one whose outcome was lost.
    /// Path-based backends must derive it from `parent` and `name`.
    fn created_id(
        &self,
        _parent: &str,
        _name: &str,
        reserved: &str,
    ) -> Result<String, RemoteError> {
        Ok(reserved.to_string())
    }

    /// Creates a subfolder named `name` inside `parent`, using `id` when
    /// `capabilities().reserved_ids` is true. Retrying after an ambiguous
    /// failure must reconcile a matching existing folder instead of creating a
    /// duplicate.
    fn create_folder(&self, parent: &str, name: &str, id: &str) -> Result<RemoteFile, RemoteError>;

    /// Uploads a small immutable file (`_kdf.json`, marker, root record, lease)
    /// into `parent` with `overwrite=false` / idempotent-if-identical semantics.
    ///
    /// `id` is a reserved id when `capabilities().reserved_ids` is true;
    /// `props` are stored when `capabilities().properties` is true.
    fn upload_small(
        &self,
        parent: &str,
        name: &str,
        id: &str,
        bytes: &[u8],
        props: &BTreeMap<String, String>,
    ) -> Result<RemoteFile, RemoteError>;

    /// Uploads a local immutable file (such as a `.zpk` pack) into `parent`
    /// with `overwrite=false` / idempotent-if-identical semantics.
    ///
    /// Backends with `capabilities().resumable_uploads == true` update
    /// `checkpoint` and call `persist` before sending chunks so an interrupted
    /// upload resumes across restarts. Backends without resumable sessions
    /// ignore `checkpoint.session_uri` and upload the file directly.
    fn upload_file(
        &self,
        parent: &str,
        name: &str,
        source: &Path,
        checkpoint: &mut UploadCheckpoint,
        persist: &mut dyn FnMut(&UploadCheckpoint) -> std::io::Result<()>,
    ) -> Result<RemoteFile, RemoteError>;

    /// Asks for `len` bytes of `id` from byte `offset` on, and returns their
    /// stream. It may break off early. [`RangeReader`] resumes it.
    fn open_range(
        &self,
        id: &str,
        offset: u64,
        len: u64,
    ) -> Result<Box<dyn Read + Send>, RemoteError>;

    /// Reads exactly `len` bytes of `id` starting at byte `offset`.
    fn download_range(&self, id: &str, offset: u64, len: u64) -> Result<Vec<u8>, RemoteError> {
        let len_in_memory = usize::try_from(len)
            .map_err(|_| RemoteError::Protocol(format!("a range of {len} bytes is too long")))?;
        let mut bytes = vec![0; len_in_memory];
        RangeReader::new(self, id, offset, len).read_exact(&mut bytes)?;
        Ok(bytes)
    }

    /// Downloads a whole small file into memory, refusing files larger than
    /// `max_len` bytes and checking `file.md5` when present.
    fn download_bytes(&self, file: &RemoteFile, max_len: u64) -> Result<Vec<u8>, RemoteError>;

    /// Replaces provider-managed string properties on `id` (used for lease
    /// heartbeats and releases when `capabilities().properties` is true).
    fn set_properties(
        &self,
        _id: &str,
        _props: &BTreeMap<String, String>,
    ) -> Result<RemoteFile, RemoteError> {
        Err(RemoteError::Protocol(format!(
            "{} does not support item properties",
            self.display_name()
        )))
    }

    /// Deletes (or moves to trash/bin) the remote item `id`. Returns
    /// [`RemoteError::NotFound`] if `id` does not exist. Used for non-property
    /// leases and remote GC.
    fn delete(&self, id: &str) -> Result<(), RemoteError>;

    /// Permanently deletes `id`, bypassing any provider trash/bin to free
    /// storage quota immediately. Returns [`RemoteError::NotFound`] if absent.
    /// Backends whose [`Self::delete`] is already permanent inherit this default.
    fn delete_permanent(&self, id: &str) -> Result<(), RemoteError> {
        self.delete(id)
    }

    /// Current retry and pacing policy.
    fn retry_policy(&self) -> RetryPolicy {
        RetryPolicy::PRODUCTION
    }

    /// Replaces the retry and pacing policy for subsequent requests.
    fn set_retry_policy(&mut self, _policy: RetryPolicy) {}

    /// Active shared wall-clock deadline across requests, if any.
    fn deadline(&self) -> Option<Instant> {
        None
    }

    /// Sets or clears a shared wall-clock deadline across subsequent requests.
    fn set_deadline(&mut self, _deadline: Option<Instant>) {}
}

/// Reads a range of a remote file. When the stream breaks off, it asks for the
/// rest, and gives up only after several attempts in a row without a byte.
pub(crate) struct RangeReader<'p, P: RemoteProvider + ?Sized> {
    provider: &'p P,
    id: &'p str,
    offset: u64,
    end: u64,
    body: Option<Box<dyn Read + Send>>,
    failures: u32,
}

impl<'p, P: RemoteProvider + ?Sized> RangeReader<'p, P> {
    pub(crate) fn new(provider: &'p P, id: &'p str, offset: u64, len: u64) -> Self {
        Self {
            provider,
            id,
            offset,
            end: offset.saturating_add(len),
            body: None,
            failures: 0,
        }
    }

    fn wait_after(&mut self, problem: &str) -> Result<(), RemoteError> {
        self.body = None;
        self.failures += 1;
        let policy = self.provider.retry_policy();
        if self.failures >= policy.attempts {
            return Err(RemoteError::Network(format!(
                "download: {problem} after {} attempts",
                self.failures
            )));
        }
        let delay = policy.delay(self.failures);
        if let Some(deadline) = self.provider.deadline()
            && Instant::now() + delay >= deadline
        {
            return Err(RemoteError::Network(format!(
                "download: operation deadline exceeded ({problem})"
            )));
        }
        telemetry::retry(RequestClass::Download, "body", delay);
        std::thread::sleep(delay);
        Ok(())
    }
}

impl<P: RemoteProvider + ?Sized> Read for RangeReader<'_, P> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let left = usize::try_from(self.end - self.offset).unwrap_or(usize::MAX);
        let wanted = buffer.len().min(left);
        if wanted == 0 {
            return Ok(0);
        }
        loop {
            let body = match &mut self.body {
                Some(body) => body,
                None => {
                    let len = self.end - self.offset;
                    let body = self.provider.open_range(self.id, self.offset, len)?;
                    self.body.insert(body)
                }
            };
            match body.read(&mut buffer[..wanted]) {
                Ok(0) => self.wait_after("the file ended early")?,
                Ok(read) => {
                    self.offset += read as u64;
                    self.failures = 0;
                    return Ok(read);
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => return Err(error),
                Err(error) => self.wait_after(&error.to_string())?,
            }
        }
    }
}

/// Checks that a response to a range request carries that range. A server may
/// ignore the range and send the whole file, which is of use only at offset 0.
pub(super) fn check_range(
    response: &Response<Body>,
    offset: u64,
    len: u64,
) -> Result<(), RemoteError> {
    let expected = format!("bytes {offset}-{}/", offset + len - 1);
    let status = response.status().as_u16();
    let mut ranges = response.headers().get_all("content-range").iter();
    match (status, ranges.next(), ranges.next()) {
        (200, None, None) if offset == 0 => Ok(()),
        (206, Some(range), None)
            if (range.as_bytes().get(..expected.len()))
                .is_some_and(|start| start.eq_ignore_ascii_case(expected.as_bytes())) =>
        {
            Ok(())
        }
        (_, range, _) => Err(RemoteError::Protocol(format!(
            "download: asked for {expected}..., but got HTTP {status} with the range {range:?}"
        ))),
    }
}

impl<P: RemoteProvider + ?Sized> RemoteProvider for Box<P> {
    fn display_name(&self) -> &'static str {
        (**self).display_name()
    }

    fn capabilities(&self) -> ProviderCapabilities {
        (**self).capabilities()
    }

    fn get(&self, id: &str) -> Result<RemoteFile, RemoteError> {
        (**self).get(id)
    }

    fn list(&self, parent: &str) -> Result<Vec<RemoteFile>, RemoteError> {
        (**self).list(parent)
    }

    fn reserve_ids(&self, count: usize) -> Result<Vec<String>, RemoteError> {
        (**self).reserve_ids(count)
    }

    fn created_id(&self, parent: &str, name: &str, reserved: &str) -> Result<String, RemoteError> {
        (**self).created_id(parent, name, reserved)
    }

    fn create_folder(&self, parent: &str, name: &str, id: &str) -> Result<RemoteFile, RemoteError> {
        (**self).create_folder(parent, name, id)
    }

    fn upload_small(
        &self,
        parent: &str,
        name: &str,
        id: &str,
        bytes: &[u8],
        props: &BTreeMap<String, String>,
    ) -> Result<RemoteFile, RemoteError> {
        (**self).upload_small(parent, name, id, bytes, props)
    }

    fn upload_file(
        &self,
        parent: &str,
        name: &str,
        source: &Path,
        checkpoint: &mut UploadCheckpoint,
        persist: &mut dyn FnMut(&UploadCheckpoint) -> std::io::Result<()>,
    ) -> Result<RemoteFile, RemoteError> {
        (**self).upload_file(parent, name, source, checkpoint, persist)
    }

    fn open_range(
        &self,
        id: &str,
        offset: u64,
        len: u64,
    ) -> Result<Box<dyn Read + Send>, RemoteError> {
        (**self).open_range(id, offset, len)
    }

    fn download_bytes(&self, file: &RemoteFile, max_len: u64) -> Result<Vec<u8>, RemoteError> {
        (**self).download_bytes(file, max_len)
    }

    fn set_properties(
        &self,
        id: &str,
        props: &BTreeMap<String, String>,
    ) -> Result<RemoteFile, RemoteError> {
        (**self).set_properties(id, props)
    }

    fn delete(&self, id: &str) -> Result<(), RemoteError> {
        (**self).delete(id)
    }

    fn delete_permanent(&self, id: &str) -> Result<(), RemoteError> {
        (**self).delete_permanent(id)
    }

    fn retry_policy(&self) -> RetryPolicy {
        (**self).retry_policy()
    }

    fn set_retry_policy(&mut self, policy: RetryPolicy) {
        (**self).set_retry_policy(policy);
    }

    fn deadline(&self) -> Option<Instant> {
        (**self).deadline()
    }

    fn set_deadline(&mut self, deadline: Option<Instant>) {
        (**self).set_deadline(deadline);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::remote::fake::{FakeDrive, Fault, Op, ROOT_ID};
    use crate::remote::format::{MARKER_NAME, root_record_name};
    use crate::remote::lease;
    use crate::remote::sync::tests::{Store, content, quiet};
    use crate::remote::sync::{self, PullOutcome, Relation, Remote};
    use crate::remote::{TestDir, md5_bytes};

    #[derive(Clone)]
    struct StoredItem {
        id: String,
        parent: Option<String>,
        name: String,
        is_folder: bool,
        bytes: Vec<u8>,
        properties: BTreeMap<String, String>,
    }

    struct MemoryState {
        next_id: u64,
        items: HashMap<String, StoredItem>,
        deletes: Vec<String>,
    }

    /// In-memory path-addressed [`RemoteProvider`] with configurable
    /// capabilities (`reserved_ids = false`, `resumable_uploads = false`,
    /// `overwrite = false`). Deliberately assigns server-side canonical ids
    /// distinct from any client placeholder id.
    #[derive(Clone)]
    pub(crate) struct MemoryPathProvider {
        state: Arc<Mutex<MemoryState>>,
        capabilities: ProviderCapabilities,
        policy: RetryPolicy,
        deadline: Option<Instant>,
    }

    impl MemoryPathProvider {
        pub(crate) fn new(list_md5: bool, properties: bool) -> (Self, String) {
            let root_id = "mem_root".to_string();
            let mut items = HashMap::new();
            items.insert(
                root_id.clone(),
                StoredItem {
                    id: root_id.clone(),
                    parent: None,
                    name: "root".to_string(),
                    is_folder: true,
                    bytes: Vec::new(),
                    properties: BTreeMap::new(),
                },
            );
            let provider = Self {
                state: Arc::new(Mutex::new(MemoryState {
                    next_id: 1,
                    items,
                    deletes: Vec::new(),
                })),
                capabilities: ProviderCapabilities {
                    reserved_ids: false,
                    resumable_uploads: false,
                    list_md5,
                    properties,
                    soft_delete: false,
                },
                policy: RetryPolicy::PRODUCTION,
                deadline: None,
            };
            (provider, root_id)
        }

        fn to_remote_file(&self, item: &StoredItem) -> RemoteFile {
            let (size, md5) = if item.is_folder {
                (None, None)
            } else {
                (
                    Some(item.bytes.len() as u64),
                    self.capabilities.list_md5.then(|| md5_bytes(&item.bytes)),
                )
            };
            RemoteFile {
                id: item.id.clone(),
                name: item.name.clone(),
                is_folder: item.is_folder,
                size,
                md5,
                parents: item.parent.iter().cloned().collect(),
                trashed: false,
                properties: if self.capabilities.properties {
                    item.properties.clone()
                } else {
                    BTreeMap::new()
                },
            }
        }

        pub(crate) fn insert_raw(&self, parent: &str, name: &str, bytes: &[u8]) -> String {
            let mut state = self.state.lock().unwrap();
            let id = format!("mem_{}", state.next_id);
            state.next_id += 1;
            state.items.insert(
                id.clone(),
                StoredItem {
                    id: id.clone(),
                    parent: Some(parent.to_string()),
                    name: name.to_string(),
                    is_folder: false,
                    bytes: bytes.to_vec(),
                    properties: BTreeMap::new(),
                },
            );
            id
        }

        pub(crate) fn child_names(&self, parent: &str) -> Vec<String> {
            let state = self.state.lock().unwrap();
            let mut names: Vec<String> = state
                .items
                .values()
                .filter(|item| item.parent.as_deref() == Some(parent))
                .map(|item| item.name.clone())
                .collect();
            names.sort();
            names
        }

        pub(crate) fn deleted_ids(&self) -> Vec<String> {
            self.state.lock().unwrap().deletes.clone()
        }
    }

    impl RemoteProvider for MemoryPathProvider {
        fn display_name(&self) -> &'static str {
            "Memory Path Remote"
        }

        fn capabilities(&self) -> ProviderCapabilities {
            self.capabilities
        }

        fn get(&self, id: &str) -> Result<RemoteFile, RemoteError> {
            let state = self.state.lock().unwrap();
            state
                .items
                .get(id)
                .map(|item| self.to_remote_file(item))
                .ok_or_else(|| RemoteError::NotFound(format!("missing {id}")))
        }

        fn list(&self, parent: &str) -> Result<Vec<RemoteFile>, RemoteError> {
            let state = self.state.lock().unwrap();
            if !state.items.get(parent).is_some_and(|item| item.is_folder) {
                return Err(RemoteError::NotFound(format!("missing folder {parent}")));
            }
            Ok(state
                .items
                .values()
                .filter(|item| item.parent.as_deref() == Some(parent))
                .map(|item| self.to_remote_file(item))
                .collect())
        }

        fn create_folder(
            &self,
            parent: &str,
            name: &str,
            _id: &str,
        ) -> Result<RemoteFile, RemoteError> {
            let mut state = self.state.lock().unwrap();
            if !state.items.get(parent).is_some_and(|item| item.is_folder) {
                return Err(RemoteError::NotFound(format!("missing parent {parent}")));
            }
            if let Some(existing) = state
                .items
                .values()
                .find(|item| item.parent.as_deref() == Some(parent) && item.name == name)
            {
                return if existing.is_folder {
                    Ok(self.to_remote_file(existing))
                } else {
                    Err(RemoteError::Conflict(format!("{name} exists as a file")))
                };
            }
            let id = format!("mem_{}", state.next_id);
            state.next_id += 1;
            let item = StoredItem {
                id: id.clone(),
                parent: Some(parent.to_string()),
                name: name.to_string(),
                is_folder: true,
                bytes: Vec::new(),
                properties: BTreeMap::new(),
            };
            let remote = self.to_remote_file(&item);
            state.items.insert(id, item);
            Ok(remote)
        }

        fn upload_small(
            &self,
            parent: &str,
            name: &str,
            _id: &str,
            bytes: &[u8],
            props: &BTreeMap<String, String>,
        ) -> Result<RemoteFile, RemoteError> {
            let mut state = self.state.lock().unwrap();
            if !state.items.get(parent).is_some_and(|item| item.is_folder) {
                return Err(RemoteError::NotFound(format!("missing parent {parent}")));
            }
            if let Some(existing) = state
                .items
                .values()
                .find(|item| item.parent.as_deref() == Some(parent) && item.name == name)
            {
                return if !existing.is_folder && existing.bytes == bytes {
                    Ok(self.to_remote_file(existing))
                } else {
                    Err(RemoteError::Conflict(format!(
                        "{name} already exists with different content"
                    )))
                };
            }
            let id = format!("mem_{}", state.next_id);
            state.next_id += 1;
            let item = StoredItem {
                id: id.clone(),
                parent: Some(parent.to_string()),
                name: name.to_string(),
                is_folder: false,
                bytes: bytes.to_vec(),
                properties: if self.capabilities.properties {
                    props.clone()
                } else {
                    BTreeMap::new()
                },
            };
            let remote = self.to_remote_file(&item);
            state.items.insert(id, item);
            Ok(remote)
        }

        fn upload_file(
            &self,
            parent: &str,
            name: &str,
            source: &Path,
            _checkpoint: &mut UploadCheckpoint,
            _persist: &mut dyn FnMut(&UploadCheckpoint) -> std::io::Result<()>,
        ) -> Result<RemoteFile, RemoteError> {
            let bytes = std::fs::read(source)?;
            self.upload_small(parent, name, "", &bytes, &BTreeMap::new())
        }

        fn open_range(
            &self,
            id: &str,
            offset: u64,
            len: u64,
        ) -> Result<Box<dyn Read + Send>, RemoteError> {
            let state = self.state.lock().unwrap();
            let item = state
                .items
                .get(id)
                .ok_or_else(|| RemoteError::NotFound(format!("missing {id}")))?;
            let start = usize::try_from(offset)
                .map_err(|_| RemoteError::Protocol("offset overflow".to_string()))?;
            let end = start
                .checked_add(
                    usize::try_from(len)
                        .map_err(|_| RemoteError::Protocol("len overflow".to_string()))?,
                )
                .ok_or_else(|| RemoteError::Protocol("range overflow".to_string()))?;
            item.bytes
                .get(start..end)
                .map(|slice| Box::new(io::Cursor::new(slice.to_vec())) as Box<dyn Read + Send>)
                .ok_or_else(|| RemoteError::Protocol("range out of bounds".to_string()))
        }

        fn download_bytes(&self, file: &RemoteFile, max_len: u64) -> Result<Vec<u8>, RemoteError> {
            let state = self.state.lock().unwrap();
            let item = state
                .items
                .get(&file.id)
                .ok_or_else(|| RemoteError::NotFound(format!("missing {}", file.id)))?;
            if item.bytes.len() as u64 > max_len {
                return Err(RemoteError::Integrity(format!(
                    "{} exceeds {max_len} bytes",
                    file.name
                )));
            }
            if file.md5.is_some_and(|md5| md5 != md5_bytes(&item.bytes)) {
                return Err(RemoteError::Integrity(format!(
                    "{} does not match its md5",
                    file.name
                )));
            }
            Ok(item.bytes.clone())
        }

        fn set_properties(
            &self,
            id: &str,
            props: &BTreeMap<String, String>,
        ) -> Result<RemoteFile, RemoteError> {
            if !self.capabilities.properties {
                return Err(RemoteError::Protocol(format!(
                    "{} does not support item properties",
                    self.display_name()
                )));
            }
            let mut state = self.state.lock().unwrap();
            let item = state
                .items
                .get_mut(id)
                .ok_or_else(|| RemoteError::NotFound(format!("missing {id}")))?;
            item.properties = props.clone();
            Ok(self.to_remote_file(item))
        }

        fn delete(&self, id: &str) -> Result<(), RemoteError> {
            let mut state = self.state.lock().unwrap();
            if state.items.remove(id).is_none() {
                return Err(RemoteError::NotFound(format!("missing {id}")));
            }
            state.deletes.push(id.to_string());
            Ok(())
        }

        fn retry_policy(&self) -> RetryPolicy {
            self.policy
        }

        fn set_retry_policy(&mut self, policy: RetryPolicy) {
            self.policy = policy;
        }

        fn deadline(&self) -> Option<Instant> {
            self.deadline
        }

        fn set_deadline(&mut self, deadline: Option<Instant>) {
            self.deadline = deadline;
        }
    }

    #[test]
    fn google_drive_provider_trait_delegates_all_operations_including_delete() {
        let fake = FakeDrive::start();
        let boxed: Box<dyn RemoteProvider> = Box::new(fake.client());
        assert_eq!(boxed.display_name(), "Google Drive");
        assert_eq!(
            boxed.capabilities(),
            ProviderCapabilities {
                reserved_ids: true,
                resumable_uploads: true,
                list_md5: true,
                properties: true,
                soft_delete: true,
            }
        );

        let ids = boxed.reserve_ids(2).unwrap();
        let folder = boxed.create_folder(ROOT_ID, "sub", &ids[0]).unwrap();
        assert!(folder.is_folder());
        assert_eq!(folder.id, ids[0]);

        let props = BTreeMap::from([("state".to_string(), "active".to_string())]);
        let file = boxed
            .upload_small(&folder.id, "item.bin", &ids[1], b"0123456789", &props)
            .unwrap();
        assert_eq!(file.id, ids[1]);
        assert_eq!(file.size(), Some(10));
        assert_eq!(file.md5(), Some(md5_bytes(b"0123456789")));
        assert_eq!(
            file.properties.get("state").map(String::as_str),
            Some("active")
        );

        assert_eq!(boxed.download_range(&file.id, 2, 5).unwrap(), b"23456");
        assert_eq!(boxed.download_bytes(&file, 64).unwrap(), b"0123456789");

        fake.fault(Op::Media, Fault::TruncateBody(3));
        fake.fault(Op::Media, Fault::Drop);
        assert_eq!(boxed.download_range(&file.id, 1, 9).unwrap(), b"123456789");
        assert_eq!(boxed.download_range(&file.id, 1, 0).unwrap(), b"");

        let updated = boxed
            .set_properties(
                &file.id,
                &BTreeMap::from([("state".to_string(), "released".to_string())]),
            )
            .unwrap();
        assert_eq!(
            updated.properties.get("state").map(String::as_str),
            Some("released")
        );

        boxed.delete(&file.id).unwrap();
        assert!(boxed.list(&folder.id).unwrap().is_empty());
        assert!(boxed.get(&file.id).unwrap().trashed);
        assert!(matches!(
            boxed.delete("nonexistent-id"),
            Err(RemoteError::NotFound(_))
        ));
    }

    #[test]
    fn path_based_provider_runs_full_sync_and_non_property_lease_lifecycle() {
        let (provider, folder) = MemoryPathProvider::new(true, false);
        let remote = Remote {
            provider: &provider,
            folder_id: &folder,
            log: &quiet,
        };

        let mut origin = Store::origin("provider-mem-origin");
        let first = sync::push(&remote, &origin.local(), &mut origin.state(&folder)).unwrap();
        assert!(!first.up_to_date);
        assert_eq!(first.number, origin.head.number);
        assert!(
            provider
                .child_names(&folder)
                .contains(&MARKER_NAME.to_string())
        );

        // Bootstrap a fresh replica from the path-based provider.
        let replica_dir = TestDir::new("provider-mem-replica");
        let replica_base = replica_dir.path().join("store");
        std::fs::create_dir(&replica_base).unwrap();
        let found = sync::remote_key(&remote).unwrap();
        let mut replica_state =
            crate::remote::state::RemoteState::open(&replica_dir.path().join("state"), &folder)
                .unwrap();
        let bootstrapped = sync::bootstrap(
            &remote,
            &replica_base,
            "replica",
            &origin.key,
            &found,
            &mut replica_state,
        )
        .unwrap();
        assert_eq!(bootstrapped.outcome, PullOutcome::Bootstrapped);
        drop(replica_state);
        let mut replica = Store::open(replica_dir, &origin.key);
        assert_eq!(replica.contents(), origin.contents());

        // Second edit + push, then watch + pull + verify --full on replica.
        origin.write("b.txt", content(7, 32 * 1024));
        let second = sync::push(&remote, &origin.local(), &mut origin.state(&folder)).unwrap();
        assert_eq!(second.number, origin.head.number);

        let watched = sync::watch(&remote, &replica.local(), &mut replica.state(&folder)).unwrap();
        assert_eq!(watched.relation, Relation::RemoteAhead);

        let pulled = sync::pull(&remote, &replica.local(), &mut replica.state(&folder)).unwrap();
        assert_eq!(pulled.outcome, PullOutcome::Advanced);
        replica.reload();
        assert_eq!(replica.contents(), origin.contents());

        let status = sync::status(&remote, &replica.local(), &mut replica.state(&folder)).unwrap();
        assert_eq!(status.relation, Relation::Equal);
        let verified =
            sync::verify(&remote, &replica.local(), &replica.state(&folder), true).unwrap();
        assert!(verified.problems.is_empty(), "{verified:?}");

        // Exercise non-property lease acquire, peer visibility, heartbeat renewal, and delete on release.
        let leases_folder = origin
            .state(&folder)
            .record
            .layout
            .as_ref()
            .unwrap()
            .leases
            .clone();
        let now = 2_000_000;
        let mut origin_state = origin.state(&folder);
        lease::acquire(&provider, &leases_folder, &mut origin_state, now).unwrap();
        let first_lease_id = origin_state.record.lease.as_ref().unwrap().file_id.clone();

        let peers = lease::fresh_peers(&provider, &leases_folder, None, now + 10).unwrap();
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].age, 10);

        // Renew replaces the lease file by deleting the old one and uploading the updated body.
        lease::acquire(&provider, &leases_folder, &mut origin_state, now + 60).unwrap();
        let renewed_lease = origin_state.record.lease.clone().unwrap();
        assert!(provider.deleted_ids().contains(&first_lease_id));
        let peers = lease::fresh_peers(&provider, &leases_folder, None, now + 65).unwrap();
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].age, 5);

        // Release deletes the lease file on non-property backends.
        lease::release(&provider, &renewed_lease, now + 70).unwrap();
        assert!(provider.deleted_ids().contains(&renewed_lease.file_id));
        assert!(
            lease::fresh_peers(&provider, &leases_folder, None, now + 75)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn provider_without_list_md5_verifies_root_and_pack_integrity_on_download() {
        let (provider, folder) = MemoryPathProvider::new(false, false);
        let remote = Remote {
            provider: &provider,
            folder_id: &folder,
            log: &quiet,
        };

        let mut origin = Store::origin("provider-nomd5-origin");
        sync::push(&remote, &origin.local(), &mut origin.state(&folder)).unwrap();

        // Inject a root record whose bytes contradict the md5 in its name.
        let roots_folder = origin
            .state(&folder)
            .record
            .layout
            .as_ref()
            .unwrap()
            .roots
            .clone();
        let bad_name = root_record_name(origin.head.number + 1, &[0xcd; 16]);
        provider.insert_raw(&roots_folder, &bad_name, b"corrupted-root-bytes");

        // Status skips the corrupted root (caught by download-time md5 check) and stays Equal.
        let status = sync::status(&remote, &origin.local(), &mut origin.state(&folder)).unwrap();
        assert_eq!(status.relation, Relation::Equal);
        assert_eq!(status.damaged_roots, 1);

        // Full verify reports the damaged root while confirming all objects of the valid head.
        let verified =
            sync::verify(&remote, &origin.local(), &origin.state(&folder), true).unwrap();
        assert_eq!(verified.number, Some(origin.head.number));
        assert_eq!(verified.problems.len(), 1);
        assert!(verified.problems[0].contains(&bad_name), "{verified:?}");

        // Bootstrap and incremental pull still work with list_md5 = false.
        let replica_dir = TestDir::new("provider-nomd5-replica");
        let replica_base = replica_dir.path().join("store");
        std::fs::create_dir(&replica_base).unwrap();
        let found = sync::remote_key(&remote).unwrap();
        let mut replica_state =
            crate::remote::state::RemoteState::open(&replica_dir.path().join("state"), &folder)
                .unwrap();
        sync::bootstrap(
            &remote,
            &replica_base,
            "replica",
            &origin.key,
            &found,
            &mut replica_state,
        )
        .unwrap();
        drop(replica_state);
        let mut replica = Store::open(replica_dir, &origin.key);
        assert_eq!(replica.contents(), origin.contents());

        origin.write("c.txt", content(11, 4096));
        sync::push(&remote, &origin.local(), &mut origin.state(&folder)).unwrap();
        let pulled = sync::pull(&remote, &replica.local(), &mut replica.state(&folder)).unwrap();
        assert_eq!(pulled.outcome, PullOutcome::Advanced);
        replica.reload();
        assert_eq!(replica.contents(), origin.contents());
    }

    #[test]
    fn a_download_goes_on_where_it_broke_off_until_nothing_arrives() {
        let fake = FakeDrive::start();
        let client = fake.client();
        let bytes = content(1, 1000);
        let id = fake.insert(ROOT_ID, "file", None, &bytes);
        let attempts = client.retry_policy().attempts;
        let download = |cut: usize, times: u32| {
            for _ in 0..times {
                fake.fault(Op::Media, Fault::TruncateBody(cut));
            }
            let mut received = Vec::new();
            RangeReader::new(&client, &id, 100, 800)
                .read_to_end(&mut received)
                .map(|_| received)
        };
        // Each of these answers brings something, so none counts as a failure.
        assert_eq!(download(10, 3 * attempts).unwrap(), bytes[100..900]);
        assert_eq!(download(0, attempts - 1).unwrap(), bytes[100..900]);
        let error = download(0, attempts).unwrap_err().to_string();
        assert!(
            error.contains(&format!("after {attempts} attempts")),
            "{error}"
        );
    }
}
