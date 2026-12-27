// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! Minimal Google Drive v3 REST client for append-only replication.
//!
//! Every create uses a pre-generated file id, so a retry after an ambiguous
//! outcome either creates the file once or receives 409 and reconciles the
//! existing file by id, size and md5. Large files use resumable sessions
//! whose URIs are persisted by the caller, so an upload survives a crash.
//! Requests are paced below Drive's sustained per-user write rate and
//! retried with full-jitter exponential backoff on throttling and 5xx.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde::de::DeserializeOwned;
use ureq::http::Response;
use ureq::{Body, RequestExt};

use super::format::{MARKER_NAME, valid_gdrive_id};
pub(crate) use super::provider::{
    ProviderCapabilities, RemoteFile, RemoteProvider, RetryPolicy, UploadCheckpoint,
};
use super::provider::{RangeReader, check_range};
use super::tls::{self, TlsPolicy};
use super::{RemoteError, hex, md5_file, md5_open, unhex};
use crate::telemetry::{self, RequestClass};

pub(crate) const GOOGLE_API: &str = "https://www.googleapis.com";
pub(crate) const FOLDER_MIME: &str = "application/vnd.google-apps.folder";
/// Drive's alias for the root of My Drive.
pub(crate) const MY_DRIVE: &str = "root";
/// The app property that marks folders zerotrust-drive created.
pub(crate) const MARKER_KEY: &str = "zdrive";
/// [`MARKER_KEY`] value of an encrypted store folder.
pub(crate) const STORE_MARKER: &str = "store-v3";
/// [`MARKER_KEY`] values of the encrypted store folders of older versions,
/// newest first. This version leaves them alone.
pub(crate) const OLD_STORE_MARKERS: [&str; 2] = ["store-v2", "store-v1"];
/// [`MARKER_KEY`] value of a plain-mode sync folder.
pub(crate) const PLAIN_MARKER: &str = "plain-v1";

/// What zdrive uses one of its own Drive folders for, by its marker.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FolderUse {
    Store,
    Plain,
}

/// `None` for a folder that zdrive did not create.
pub(crate) fn folder_use(folder: &DriveFile) -> Option<FolderUse> {
    match folder.app_properties.get(MARKER_KEY)?.as_str() {
        STORE_MARKER => Some(FolderUse::Store),
        old if OLD_STORE_MARKERS.contains(&old) => Some(FolderUse::Store),
        PLAIN_MARKER => Some(FolderUse::Plain),
        _ => None,
    }
}

const FILE_FIELDS: &str = "id,name,size,md5Checksum,mimeType,parents,appProperties,trashed,modifiedTime,version,capabilities(canEdit,canTrash,canDownload)";
const LIST_FIELDS: &str = "nextPageToken,files(id,name,size,md5Checksum,mimeType,parents,appProperties,modifiedTime,version,capabilities(canEdit,canTrash,canDownload))";
/// Marked folders also report who owns them and since when, so a join or
/// a refusal can tell them apart.
const MARKED_FIELDS: &str = "nextPageToken,files(id,name,mimeType,parents,appProperties,modifiedTime,version,createdTime,owners(displayName,emailAddress,me))";
/// 403 reasons that refuse one item to this account: its owner or sharing
/// settings forbid the step, or Drive blocks downloading it. A scope that
/// is too narrow (`insufficientPermissions`) is a configuration problem
/// instead and stays a protocol error.
const ITEM_DENIALS: &[&str] = &[
    "insufficientFilePermissions",
    "insufficientParentPermissions",
    "appNotAuthorizedToFile",
    "cannotDownloadFile",
    "cannotDownloadAbusiveFile",
    "downloadQuotaExceeded",
    "cannotModifyViewersCanCopyContent",
    "cannotMoveTrashedItemOutOfTrash",
    "domainPolicy",
];
/// Folders whose children one listing request asks for; their ids keep
/// the query a few KiB long.
const PARENTS_PER_QUERY: usize = 50;
/// Items counted at a folder's top level before reporting "more than".
pub(crate) const ITEM_COUNT_CAP: usize = 1000;
/// Marked folders described in full when several refuse a join.
const DESCRIBED_FOLDERS: usize = 10;
const CHANGE_FIELDS: &str = "nextPageToken,newStartPageToken,changes(changeType,fileId,removed,file(id,name,size,md5Checksum,mimeType,parents,appProperties,trashed,modifiedTime,version,capabilities(canEdit,canTrash,canDownload)))";
/// Longest page token accepted from the changes feed.
const MAX_PAGE_TOKEN: usize = 1024;
/// Files up to this size are created in one multipart request.
pub(crate) const MULTIPART_LIMIT: u64 = 5 << 20;
/// Resumable chunk size; Drive requires a multiple of 256 KiB.
pub(crate) const UPLOAD_CHUNK: u64 = 16 << 20;
const MAX_JSON_RESPONSE: u64 = 32 << 20;
const MAX_ERROR_BODY: u64 = 64 << 10;
const MAX_SESSION_RESTARTS: u32 = 3;

/// Supplies OAuth bearer tokens.
pub(crate) trait TokenSource: Send + Sync {
    /// Obtains a fresh access token and its remaining lifetime.
    fn fetch(&self, agent: &ureq::Agent) -> Result<(String, Duration), RemoteError>;
}

pub(crate) struct Pacer {
    next_any: Mutex<Instant>,
    next_write: Mutex<Instant>,
}

impl Pacer {
    pub(crate) fn new() -> Self {
        let now = Instant::now();
        Self {
            next_any: Mutex::new(now),
            next_write: Mutex::new(now),
        }
    }

    /// Generic cell rate algorithm: `slot` holds the theoretical arrival
    /// time of the next request. Returns when a request arriving at `now`
    /// may start.
    fn admit(slot: &mut Instant, now: Instant, interval: Duration, burst: u32) -> Instant {
        let arrival = (*slot).max(now);
        *slot = arrival + interval;
        let tolerance = interval.saturating_mul(burst.saturating_sub(1));
        arrival
            .checked_sub(tolerance)
            .map_or(now, |start| start.max(now))
    }

    fn reserve(
        slot: &Mutex<Instant>,
        interval: Duration,
        burst: u32,
        deadline: Option<Instant>,
    ) -> bool {
        let now = Instant::now();
        if deadline.is_some_and(|limit| now >= limit) {
            return false;
        }
        let start = {
            let mut slot = slot.lock().unwrap_or_else(|poison| poison.into_inner());
            let mut candidate = *slot;
            let next = Self::admit(&mut candidate, now, interval, burst);
            if deadline.is_some_and(|limit| next >= limit) {
                return false;
            }
            *slot = candidate;
            next
        };
        let now = Instant::now();
        if start > now {
            if deadline.is_some_and(|limit| start >= limit) {
                return false;
            }
            std::thread::sleep(start - now);
        }
        deadline.is_none_or(|limit| Instant::now() < limit)
    }

    pub(crate) fn wait(
        &self,
        policy: &RetryPolicy,
        write: bool,
        deadline: Option<Instant>,
    ) -> bool {
        if write && !Self::reserve(&self.next_write, policy.write_interval, 1, deadline) {
            return false;
        }
        Self::reserve(&self.next_any, policy.min_interval, policy.burst, deadline)
    }
}

/// Drive file metadata, limited to the fields replication reads.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DriveFile {
    pub(crate) id: String,
    pub(crate) name: String,
    #[serde(default)]
    size: Option<String>,
    #[serde(default)]
    md5_checksum: Option<String>,
    #[serde(default)]
    pub(crate) mime_type: String,
    #[serde(default)]
    pub(crate) parents: Vec<String>,
    #[serde(default)]
    pub(crate) app_properties: BTreeMap<String, String>,
    /// Only `get` and the changes feed report this; listings exclude
    /// trashed files.
    #[serde(default)]
    pub(crate) trashed: bool,
    /// RFC 3339 time of the last content or metadata change.
    #[serde(default)]
    pub(crate) modified_time: Option<String>,
    /// Drive's monotonically increasing version of this file.
    #[serde(default)]
    pub(crate) version: Option<String>,
    /// RFC 3339 creation time; only marked-folder lookups request it.
    #[serde(default)]
    pub(crate) created_time: Option<String>,
    /// Only marked-folder lookups request this; Drive reports no owner for
    /// items in a shared drive.
    #[serde(default)]
    pub(crate) owners: Vec<Owner>,
    /// What the signed-in account may do with the item; absent when not
    /// asked, which allows everything.
    #[serde(default)]
    pub(crate) capabilities: Option<Capabilities>,
}

/// The subset of Drive's per-item capabilities that sync consults.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Capabilities {
    #[serde(default)]
    pub(crate) can_edit: Option<bool>,
    #[serde(default)]
    pub(crate) can_trash: Option<bool>,
    #[serde(default)]
    pub(crate) can_download: Option<bool>,
}

/// An owner of a Drive item.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Owner {
    #[serde(default)]
    pub(crate) display_name: Option<String>,
    #[serde(default)]
    pub(crate) email_address: Option<String>,
    /// The signed-in account owns the item.
    #[serde(default)]
    pub(crate) me: bool,
}

/// The items at a folder's top level, counted up to [`ITEM_COUNT_CAP`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ItemCount {
    pub(crate) items: usize,
    /// The folder holds more than `items`.
    pub(crate) more: bool,
}

impl DriveFile {
    /// My Drive under its [`MY_DRIVE`] alias, for when its real id is
    /// hidden.
    fn my_drive() -> Self {
        Self {
            id: MY_DRIVE.to_string(),
            name: "My Drive".to_string(),
            size: None,
            md5_checksum: None,
            mime_type: FOLDER_MIME.to_string(),
            parents: Vec::new(),
            app_properties: BTreeMap::new(),
            trashed: false,
            modified_time: None,
            version: None,
            created_time: None,
            owners: Vec::new(),
            capabilities: None,
        }
    }

    /// Whether the account may change the content; true when not reported.
    pub(crate) fn can_edit(&self) -> bool {
        self.capabilities
            .and_then(|caps| caps.can_edit)
            .unwrap_or(true)
    }

    /// Whether the account may move the item to the bin.
    pub(crate) fn can_trash(&self) -> bool {
        self.capabilities
            .and_then(|caps| caps.can_trash)
            .unwrap_or(true)
    }

    /// Whether the account may download the content.
    pub(crate) fn can_download(&self) -> bool {
        self.capabilities
            .and_then(|caps| caps.can_download)
            .unwrap_or(true)
    }

    pub(crate) fn size(&self) -> Option<u64> {
        self.size.as_deref()?.parse().ok()
    }

    pub(crate) fn md5(&self) -> Option<[u8; 16]> {
        unhex::<16>(self.md5_checksum.as_deref()?)
    }

    pub(crate) fn is_folder(&self) -> bool {
        self.mime_type == FOLDER_MIME
    }
}

impl From<DriveFile> for RemoteFile {
    fn from(file: DriveFile) -> Self {
        let is_folder = file.is_folder();
        let size = file.size();
        let md5 = file.md5();
        Self {
            id: file.id,
            name: file.name,
            is_folder,
            size,
            md5,
            parents: file.parents,
            trashed: file.trashed,
            properties: file.app_properties,
        }
    }
}

/// One entry of the Drive changes feed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Change {
    pub(crate) file_id: String,
    /// The file was deleted forever or this client lost access to it.
    pub(crate) removed: bool,
    /// Current metadata, absent for a removal. A trashed file is reported
    /// with `trashed` set rather than as removed.
    pub(crate) file: Option<DriveFile>,
}

/// One page of the changes feed. Exactly one of the tokens is present:
/// `next_page_token` continues this listing, `new_start_page_token` is
/// where the next poll starts.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ChangesPage {
    pub(crate) changes: Vec<Change>,
    pub(crate) next_page_token: Option<String>,
    pub(crate) new_start_page_token: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawChangesPage {
    #[serde(default)]
    changes: Vec<RawChange>,
    #[serde(default)]
    next_page_token: Option<String>,
    #[serde(default)]
    new_start_page_token: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawChange {
    #[serde(default)]
    change_type: Option<String>,
    #[serde(default)]
    file_id: Option<String>,
    #[serde(default)]
    removed: bool,
    #[serde(default)]
    file: Option<DriveFile>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct StartPageToken {
    #[serde(default)]
    start_page_token: Option<String>,
}

fn valid_page_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= MAX_PAGE_TOKEN
        && token.bytes().all(|byte| byte.is_ascii_graphic())
}

/// Size, modification time and inode of an open file, taken before reading it,
/// so an upload can prove its source did not change while it was read or
/// between an interruption and a resumed session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SourceStamp {
    size: u64,
    mtime: (i64, i64),
    inode: u64,
}

impl SourceStamp {
    fn of(file: &File) -> std::io::Result<Self> {
        use std::os::unix::fs::MetadataExt;
        let metadata = file.metadata()?;
        Ok(Self {
            size: metadata.len(),
            mtime: (metadata.mtime(), metadata.mtime_nsec()),
            inode: metadata.ino(),
        })
    }

    fn mtime_ns(self) -> i64 {
        self.mtime
            .0
            .saturating_mul(1_000_000_000)
            .saturating_add(self.mtime.1)
    }

    fn unchanged(&self, file: &File, source: &Path) -> Result<(), RemoteError> {
        if Self::of(file)? == *self {
            Ok(())
        } else {
            Err(RemoteError::Local(format!(
                "{} changed while uploading",
                source.display()
            )))
        }
    }
}

/// Opens a regular upload source without following a symlink, and returns
/// its stamp and md5, proven to belong to that stamp.
fn open_source(local: &Path) -> Result<(File, SourceStamp, [u8; 16]), RemoteError> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(local)?;
    if !file.metadata()?.is_file() {
        return Err(RemoteError::Local(format!(
            "{} is not a regular file",
            local.display()
        )));
    }
    let stamp = SourceStamp::of(&file)?;
    let (md5, len) = md5_open(&mut file)?;
    stamp.unchanged(&file, local)?;
    if len != stamp.size {
        return Err(RemoteError::Local(format!(
            "{} changed while uploading",
            local.display()
        )));
    }
    Ok((file, stamp, md5))
}

/// The whole content of an opened source, proven unchanged since `stamp`.
fn read_source(
    file: &mut File,
    stamp: &SourceStamp,
    md5: [u8; 16],
    local: &Path,
) -> Result<Vec<u8>, RemoteError> {
    file.seek(SeekFrom::Start(0))?;
    let mut bytes = Vec::with_capacity(usize::try_from(stamp.size).unwrap_or(0));
    file.read_to_end(&mut bytes)?;
    stamp.unchanged(file, local)?;
    if bytes.len() as u64 != stamp.size || super::md5_bytes(&bytes) != md5 {
        return Err(RemoteError::Local(format!(
            "{} changed while uploading",
            local.display()
        )));
    }
    Ok(bytes)
}

/// Persistent identity of one resumable upload session tied to a mutable
/// local source file. Resumed only while the opened source still matches
/// `size`, `mtime_ns`, `inode` and `md5`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SessionCheckpoint {
    pub(crate) file_id: String,
    pub(crate) session_uri: Option<String>,
    pub(crate) size: u64,
    pub(crate) mtime_ns: i64,
    pub(crate) inode: u64,
    pub(crate) md5: String,
}

impl SessionCheckpoint {
    fn matches(&self, current: &Self) -> bool {
        self.file_id == current.file_id
            && self.size == current.size
            && self.mtime_ns == current.mtime_ns
            && self.inode == current.inode
            && self.md5 == current.md5
    }
}

#[derive(Deserialize)]
struct ErrorEnvelope {
    error: ErrorBody,
}

#[derive(Deserialize)]
struct ErrorBody {
    #[serde(default)]
    message: String,
    #[serde(default)]
    errors: Vec<ErrorItem>,
}

#[derive(Deserialize)]
struct ErrorItem {
    #[serde(default)]
    reason: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FileList {
    #[serde(default)]
    next_page_token: Option<String>,
    #[serde(default)]
    files: Vec<DriveFile>,
}

#[derive(Deserialize)]
struct GeneratedIds {
    ids: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct About {
    #[serde(default)]
    user: Option<AboutUser>,
    #[serde(default)]
    storage_quota: Option<StorageQuota>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AboutUser {
    #[serde(default)]
    email_address: String,
}

#[derive(Deserialize)]
struct StorageQuota {
    #[serde(default)]
    limit: Option<String>,
    #[serde(default)]
    usage: Option<String>,
}

/// Account identity and storage quota.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AccountInfo {
    pub(crate) email: String,
    pub(crate) limit: Option<u64>,
    pub(crate) usage: Option<u64>,
}

/// Result of one HTTP attempt. A retry carries its telemetry reason.
enum Outcome {
    Done(Response<Body>),
    Retry(String, Option<Duration>, &'static str),
    Unauthorized(String),
    Fail(RemoteError),
}

/// Result of consuming a successful response body.
enum Step<T> {
    Done(T),
    Retry(String),
    Fail(RemoteError),
}

enum SessionStatus {
    Complete(Box<DriveFile>),
    Offset(u64),
    Expired,
}

/// Clamps each HTTP exchange (and its body read) to the client's active
/// operation deadline while keeping the agent's connection pool intact.
struct DeadlineMiddleware(Arc<Mutex<Option<Instant>>>);

impl ureq::middleware::Middleware for DeadlineMiddleware {
    fn handle(
        &self,
        request: ureq::http::Request<ureq::SendBody>,
        next: ureq::middleware::MiddlewareNext,
    ) -> Result<Response<Body>, ureq::Error> {
        let deadline = *self.0.lock().unwrap_or_else(|poison| poison.into_inner());
        let Some(deadline) = deadline else {
            return next.handle(request);
        };
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Err(ureq::Error::Timeout(ureq::Timeout::Global));
        };
        if remaining.is_zero() {
            return Err(ureq::Error::Timeout(ureq::Timeout::Global));
        }
        let Some(config) = request.middleware_config() else {
            return Err(ureq::Error::Timeout(ureq::Timeout::Global));
        };
        next.handle(config.timeout_global(Some(remaining)).build())
    }
}

fn http_agent_config() -> ureq::config::ConfigBuilder<ureq::typestate::AgentScope> {
    ureq::Agent::config_builder()
        .tls_config(TlsPolicy::required().tls_config())
        .http_status_as_error(false)
        // Resumable uploads answer 308 without a Location; never follow it.
        .max_redirects(0)
        .user_agent(concat!("zerotrust-drive/", env!("CARGO_PKG_VERSION")))
        .timeout_connect(Some(Duration::from_secs(30)))
        .timeout_recv_response(Some(Duration::from_secs(120)))
        .timeout_send_body(Some(Duration::from_secs(600)))
        .timeout_recv_body(Some(Duration::from_secs(600)))
}

#[cfg(test)]
pub(crate) fn http_agent() -> ureq::Agent {
    http_agent_for(&TlsPolicy::required())
}

pub(crate) fn http_agent_for(tls: &TlsPolicy) -> ureq::Agent {
    tls.agent(http_agent_config())
}

pub(crate) fn http_agent_with_deadline(deadline: Arc<Mutex<Option<Instant>>>) -> ureq::Agent {
    http_agent_with_deadline_for(deadline, &TlsPolicy::required())
}

pub(crate) fn http_agent_with_deadline_for(
    deadline: Arc<Mutex<Option<Instant>>>,
    tls: &TlsPolicy,
) -> ureq::Agent {
    http_agent_with_deadline_for_https(deadline, tls, false)
}

fn http_agent_with_deadline_for_https(
    deadline: Arc<Mutex<Option<Instant>>>,
    tls: &TlsPolicy,
    https_only: bool,
) -> ureq::Agent {
    tls.agent(
        http_agent_config()
            .https_only(https_only)
            .middleware(DeadlineMiddleware(deadline)),
    )
}

fn origin(url: &str) -> Option<&str> {
    let (scheme, rest) = url.split_once("://")?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    if end == 0 {
        return None;
    }
    Some(&url[..scheme.len() + 3 + end])
}

pub(crate) fn header<'a>(response: &'a Response<Body>, name: &str) -> Option<&'a str> {
    response.headers().get(name)?.to_str().ok()
}

pub(crate) fn retry_after(response: &Response<Body>) -> Option<Duration> {
    header(response, "retry-after")?
        .trim()
        .parse::<u64>()
        .ok()
        .map(Duration::from_secs)
}

fn classify(op: &str, result: Result<Response<Body>, ureq::Error>) -> Outcome {
    let mut response = match result {
        Ok(response) => response,
        Err(ureq::Error::Timeout(ureq::Timeout::Global)) => {
            return Outcome::Fail(RemoteError::Network(format!(
                "{op}: operation deadline exceeded"
            )));
        }
        Err(error) => {
            return match tls::refused(&error) {
                Some(refusal) => Outcome::Fail(refusal),
                None => Outcome::Retry(format!("{op}: {error}"), None, "network"),
            };
        }
    };
    let status = response.status().as_u16();
    if (200..300).contains(&status) || status == 308 {
        return Outcome::Done(response);
    }
    let after = retry_after(&response);
    let body = response
        .body_mut()
        .with_config()
        .limit(MAX_ERROR_BODY)
        .read_to_vec()
        .unwrap_or_default();
    let (message, reasons) = match serde_json::from_slice::<ErrorEnvelope>(&body) {
        Ok(envelope) => (
            envelope.error.message,
            envelope
                .error
                .errors
                .into_iter()
                .map(|item| item.reason)
                .collect::<Vec<_>>(),
        ),
        Err(_) => (String::new(), Vec::new()),
    };
    let has = |wanted: &[&str]| {
        reasons
            .iter()
            .any(|reason| wanted.contains(&reason.as_str()))
    };
    let detail = if message.is_empty() {
        format!("{op}: HTTP {status}")
    } else {
        format!("{op}: HTTP {status}: {message}")
    };
    match status {
        401 => Outcome::Unauthorized(detail),
        403 if has(&["rateLimitExceeded", "userRateLimitExceeded"]) => {
            Outcome::Retry(detail, after, "rate_limit")
        }
        403 if has(&["backendError"]) => Outcome::Retry(detail, after, "server"),
        403 if has(&["storageQuotaExceeded", "teamDriveFileLimitExceeded"]) => {
            Outcome::Fail(RemoteError::Quota(detail))
        }
        403 if has(&["dailyLimitExceeded"]) => Outcome::Fail(RemoteError::Quota(detail)),
        403 if has(ITEM_DENIALS) => Outcome::Fail(RemoteError::Denied(detail)),
        404 | 410 => Outcome::Fail(RemoteError::NotFound(detail)),
        409 => Outcome::Fail(RemoteError::Conflict(detail)),
        408 => Outcome::Retry(detail, after, "timeout"),
        429 => Outcome::Retry(detail, after, "rate_limit"),
        500 | 502 | 503 | 504 => Outcome::Retry(detail, after, "server"),
        _ => Outcome::Fail(RemoteError::Protocol(detail)),
    }
}

/// Telemetry class of an operation label; labels never carry names or ids.
/// The first matching keyword wins, so the specific ones come first.
pub(crate) fn request_class(op: &str) -> RequestClass {
    const CLASSES: [(&str, RequestClass); 13] = [
        ("update file content", RequestClass::Upload),
        ("update file", RequestClass::Update),
        ("upload", RequestClass::Upload),
        ("download", RequestClass::Download),
        ("changes", RequestClass::Changes),
        ("list", RequestClass::List),
        ("find", RequestClass::List),
        ("account", RequestClass::About),
        ("metadata", RequestClass::Get),
        ("create", RequestClass::Create),
        ("bin", RequestClass::Trash),
        ("delete", RequestClass::Trash),
        ("token", RequestClass::Token),
    ];
    CLASSES
        .iter()
        .find(|(keyword, _)| op.contains(keyword))
        .map_or(RequestClass::Other, |(_, class)| *class)
}

/// The token source reports errors rather than statuses: a rejected grant is
/// a 4xx answer and a failure without an answer counts as network.
pub(crate) fn token_status<T>(fetched: &Result<T, RemoteError>) -> Option<u16> {
    match fetched {
        Ok(_) => Some(200),
        Err(RemoteError::Network(_) | RemoteError::PostQuantum(_)) => None,
        Err(RemoteError::Auth(_)) => Some(401),
        Err(_) => Some(400),
    }
}

fn parse_json<T: DeserializeOwned>(op: &str, mut response: Response<Body>) -> Step<T> {
    match response
        .body_mut()
        .with_config()
        .limit(MAX_JSON_RESPONSE)
        .read_to_vec()
    {
        Ok(bytes) => match serde_json::from_slice(&bytes) {
            Ok(value) => Step::Done(value),
            Err(error) => Step::Fail(RemoteError::Protocol(format!(
                "{op}: unexpected response: {error}"
            ))),
        },
        Err(ureq::Error::Timeout(ureq::Timeout::Global)) => Step::Fail(RemoteError::Network(
            format!("{op}: operation deadline exceeded"),
        )),
        Err(error) => Step::Retry(format!("{op}: read response: {error}")),
    }
}

/// `2026-10-18T09:41:07.123Z` as `on 2026-10-18 09:41 UTC`; anything else
/// verbatim (debug-escaped).
fn utc_minute(time: &str) -> String {
    let parts = (time.get(..10), time.get(10..11), time.get(11..16));
    match parts {
        (Some(date), Some("T"), Some(minute)) if time.ends_with('Z') && time.is_ascii() => {
            format!("on {date} {minute} UTC")
        }
        _ => format!("at {time:?}"),
    }
}

fn require_id(id: &str) -> Result<(), RemoteError> {
    if valid_gdrive_id(id) {
        Ok(())
    } else {
        Err(RemoteError::Protocol(format!(
            "invalid Drive file id {id:?}"
        )))
    }
}

/// Google Drive v3 client.
pub(crate) struct GoogleDrive {
    agent: ureq::Agent,
    api_base: String,
    tokens: Box<dyn TokenSource>,
    cached: Mutex<Option<(String, Instant)>>,
    policy: RetryPolicy,
    deadline: Arc<Mutex<Option<Instant>>>,
    pacer: Pacer,
    multipart_limit: u64,
    chunk: u64,
    /// `ZDRIVE_TRACE_HTTP=1`: one stderr line per request with its operation,
    /// outcome and latency; never a URL, header or body.
    trace: bool,
}

impl GoogleDrive {
    pub(crate) fn new(tokens: Box<dyn TokenSource>, tls: &TlsPolicy) -> Self {
        Self::with_endpoint(GOOGLE_API, tokens, RetryPolicy::PRODUCTION).with_tls(tls)
    }

    /// Replaces the default, which requires the post-quantum key exchange.
    pub(crate) fn with_tls(mut self, tls: &TlsPolicy) -> Self {
        self.agent = http_agent_with_deadline_for_https(
            Arc::clone(&self.deadline),
            tls,
            self.api_base.starts_with("https://"),
        );
        self
    }

    pub(crate) fn with_endpoint(
        api_base: &str,
        tokens: Box<dyn TokenSource>,
        policy: RetryPolicy,
    ) -> Self {
        let deadline = Arc::new(Mutex::new(None));
        let api_base = api_base.trim_end_matches('/').to_string();
        let https_only = api_base.starts_with("https://");
        Self {
            agent: http_agent_with_deadline_for_https(
                Arc::clone(&deadline),
                &TlsPolicy::required(),
                https_only,
            ),
            api_base,
            tokens,
            cached: Mutex::new(None),
            policy,
            deadline,
            pacer: Pacer::new(),
            multipart_limit: MULTIPART_LIMIT,
            chunk: UPLOAD_CHUNK,
            trace: std::env::var_os("ZDRIVE_TRACE_HTTP").is_some_and(|value| value == "1"),
        }
    }

    pub(crate) fn retry_policy(&self) -> RetryPolicy {
        self.policy
    }

    /// Applies to every later request.
    pub(crate) fn set_retry_policy(&mut self, policy: RetryPolicy) {
        self.policy = policy;
    }

    /// Sets or clears a shared wall-clock deadline across subsequent requests
    /// and retries; `None` restores unbounded per-request timeouts.
    pub(crate) fn set_deadline(&mut self, deadline: Option<Instant>) {
        *self
            .deadline
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = deadline;
    }

    pub(crate) fn deadline(&self) -> Option<Instant> {
        *self
            .deadline
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    fn deadline_exceeded(&self) -> bool {
        self.deadline().is_some_and(|limit| Instant::now() >= limit)
    }

    /// Sleeps `delay` before a retry unless the operation deadline leaves no
    /// room for another attempt; returns `false` when the budget is spent.
    fn sleep_before_retry(
        &self,
        class: RequestClass,
        reason: &'static str,
        delay: Duration,
    ) -> bool {
        let delay = match self.deadline() {
            Some(limit) => {
                let Some(remaining) = limit.checked_duration_since(Instant::now()) else {
                    return false;
                };
                if remaining.is_zero() || delay >= remaining {
                    return false;
                }
                delay
            }
            None => delay,
        };
        telemetry::retry(class, reason, delay);
        std::thread::sleep(delay);
        !self.deadline_exceeded()
    }

    /// Smaller upload thresholds let tests exercise multi-chunk sessions.
    #[cfg(test)]
    pub(crate) fn with_upload_sizes(mut self, multipart_limit: u64, chunk: u64) -> Self {
        assert!(
            chunk > 0 && chunk.is_multiple_of(256 << 10),
            "Drive chunks are multiples of 256 KiB"
        );
        self.multipart_limit = multipart_limit;
        self.chunk = chunk;
        self
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.api_base)
    }

    fn bearer(&self) -> Result<String, RemoteError> {
        let mut cached = self
            .cached
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if let Some((token, expires)) = cached.as_ref()
            && *expires > Instant::now() + Duration::from_secs(60)
        {
            return Ok(format!("Bearer {token}"));
        }
        let started = Instant::now();
        let fetched = self.tokens.fetch(&self.agent);
        telemetry::remote_request(
            RequestClass::Token,
            token_status(&fetched),
            started.elapsed(),
            1,
        );
        let (token, lifetime) = fetched?;
        *cached = Some((token.clone(), Instant::now() + lifetime));
        Ok(format!("Bearer {token}"))
    }

    fn invalidate(&self, rejected: &str) {
        let mut cached = self
            .cached
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if cached
            .as_ref()
            .is_some_and(|(token, _)| rejected.strip_prefix("Bearer ") == Some(token.as_str()))
        {
            *cached = None;
        }
    }

    /// One paced HTTP attempt with a current bearer token; `number` counts
    /// the attempts of this request for telemetry.
    fn attempt<S>(&self, op: &str, write: bool, number: u32, send: &mut S) -> (Outcome, String)
    where
        S: FnMut(&ureq::Agent, &str) -> Result<Response<Body>, ureq::Error>,
    {
        let deadline = self.deadline();
        let queued = Instant::now();
        if !self.pacer.wait(&self.policy, write, deadline) {
            return (
                Outcome::Fail(RemoteError::Network(format!(
                    "{op}: operation deadline exceeded"
                ))),
                String::new(),
            );
        }
        let paced = queued.elapsed();
        let authorizing = Instant::now();
        let bearer = match self.bearer() {
            Ok(bearer) => bearer,
            Err(RemoteError::Network(detail)) => {
                if self.deadline_exceeded() {
                    return (
                        Outcome::Fail(RemoteError::Network(format!(
                            "{detail} (operation deadline exceeded)"
                        ))),
                        String::new(),
                    );
                }
                return (Outcome::Retry(detail, None, "network"), String::new());
            }
            Err(error) => return (Outcome::Fail(error), String::new()),
        };
        let token_wait = authorizing.elapsed();
        if self.deadline_exceeded() {
            return (
                Outcome::Fail(RemoteError::Network(format!(
                    "{op}: operation deadline exceeded"
                ))),
                bearer,
            );
        }
        let started = Instant::now();
        let sent = send(&self.agent, &bearer);
        let status = sent
            .as_ref()
            .ok()
            .map(|response| response.status().as_u16());
        telemetry::remote_request(request_class(op), status, started.elapsed(), number);
        let outcome = classify(op, sent);
        if self.trace {
            let result = match &outcome {
                Outcome::Done(response) => format!("HTTP {}", response.status().as_u16()),
                Outcome::Retry(detail, _, _) => format!("retry ({detail})"),
                Outcome::Unauthorized(_) => "unauthorized".to_string(),
                Outcome::Fail(error) => format!("failed ({error})"),
            };
            eprintln!(
                "zerotrust-drive: http {op}: {result} after {:.0?} (paced {:.0?}, token {:.0?})",
                started.elapsed(),
                paced,
                token_wait
            );
        }
        (outcome, bearer)
    }

    /// Runs an idempotent request with throttling/5xx retries and one token
    /// refresh, then consumes its body with `finish`, which may also ask
    /// for a retry after a truncated body.
    fn run<T, S, F>(
        &self,
        op: &str,
        write: bool,
        mut send: S,
        mut finish: F,
    ) -> Result<T, RemoteError>
    where
        S: FnMut(&ureq::Agent, &str) -> Result<Response<Body>, ureq::Error>,
        F: FnMut(Response<Body>) -> Step<T>,
    {
        let mut refreshed = false;
        let mut attempt = 0u32;
        let mut tries = 0u32;
        loop {
            if self.deadline_exceeded() {
                return Err(RemoteError::Network(format!(
                    "{op}: operation deadline exceeded"
                )));
            }
            tries += 1;
            let (outcome, bearer) = self.attempt(op, write, tries, &mut send);
            let detail = match outcome {
                Outcome::Done(response) => match finish(response) {
                    Step::Done(value) => return Ok(value),
                    Step::Fail(error) => return Err(error),
                    Step::Retry(detail) => (detail, None, "body"),
                },
                Outcome::Unauthorized(detail) => {
                    if refreshed {
                        return Err(RemoteError::Auth(detail));
                    }
                    refreshed = true;
                    self.invalidate(&bearer);
                    continue;
                }
                Outcome::Retry(detail, after, reason) => (detail, after, reason),
                Outcome::Fail(error) => return Err(error),
            };
            attempt += 1;
            if attempt >= self.policy.attempts {
                return Err(RemoteError::Network(format!(
                    "{} after {attempt} attempts",
                    detail.0
                )));
            }
            if self.deadline_exceeded() {
                return Err(RemoteError::Network(format!(
                    "{} (operation deadline exceeded)",
                    detail.0
                )));
            }
            let delay = detail
                .1
                .map(|after| after.min(self.policy.cap))
                .unwrap_or_else(|| self.policy.delay(attempt));
            if !self.sleep_before_retry(request_class(op), detail.2, delay) {
                return Err(RemoteError::Network(format!(
                    "{} (operation deadline exceeded)",
                    detail.0
                )));
            }
        }
    }

    fn run_json<T: DeserializeOwned, S>(
        &self,
        op: &str,
        write: bool,
        send: S,
    ) -> Result<T, RemoteError>
    where
        S: FnMut(&ureq::Agent, &str) -> Result<Response<Body>, ureq::Error>,
    {
        self.run(op, write, send, |response| parse_json(op, response))
    }

    pub(crate) fn about(&self) -> Result<AccountInfo, RemoteError> {
        let url = self.url("/drive/v3/about");
        let about: About = self.run_json("read account", false, |agent, bearer| {
            agent
                .get(&url)
                .header("Authorization", bearer)
                .query("fields", "user(emailAddress),storageQuota(limit,usage)")
                .call()
        })?;
        let quota = about.storage_quota;
        Ok(AccountInfo {
            email: about
                .user
                .map(|user| user.email_address)
                .unwrap_or_default(),
            limit: quota
                .as_ref()
                .and_then(|quota| quota.limit.as_deref()?.parse().ok()),
            usage: quota
                .as_ref()
                .and_then(|quota| quota.usage.as_deref()?.parse().ok()),
        })
    }

    pub(crate) fn get(&self, id: &str) -> Result<DriveFile, RemoteError> {
        require_id(id)?;
        let url = self.url(&format!("/drive/v3/files/{id}"));
        self.run_json("read file metadata", false, |agent, bearer| {
            agent
                .get(&url)
                .header("Authorization", bearer)
                .query("fields", FILE_FIELDS)
                .query("supportsAllDrives", "true")
                .call()
        })
    }

    /// The folder `id`. My Drive itself stays usable through the [`MY_DRIVE`]
    /// alias as a parent, in queries and in creates even where `drive.file`
    /// hides it from `files.get`, so that refusal yields the alias instead.
    pub(crate) fn folder(&self, id: &str) -> Result<DriveFile, RemoteError> {
        match self.get(id) {
            Err(RemoteError::NotFound(_)) if id == MY_DRIVE => Ok(DriveFile::my_drive()),
            result => result,
        }
    }

    /// Every non-trashed child of `parent`, across all pages.
    pub(crate) fn list(
        &self,
        parent: &str,
        folders_only: bool,
    ) -> Result<Vec<DriveFile>, RemoteError> {
        require_id(parent)?;
        let mut query = format!("'{parent}' in parents and trashed = false");
        if folders_only {
            query.push_str(&format!(" and mimeType = '{FOLDER_MIME}'"));
        }
        self.query_all("list folder", &query, LIST_FIELDS)
    }

    /// Every non-trashed folder anywhere in the Drive that carries the app
    /// property [`MARKER_KEY`]`=marker`. Under `drive.file` only folders
    /// this app created are visible, whatever they were renamed to.
    pub(crate) fn find_marked_folders(&self, marker: &str) -> Result<Vec<DriveFile>, RemoteError> {
        if marker.is_empty()
            || !marker
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        {
            return Err(RemoteError::Protocol(format!(
                "invalid folder marker {marker:?}"
            )));
        }
        let query = format!(
            "appProperties has {{ key='{MARKER_KEY}' and value='{marker}' }} and mimeType = '{FOLDER_MIME}' and trashed = false"
        );
        self.query_all("find marked folders", &query, MARKED_FIELDS)
    }

    /// The single folder marked `marker`, or a new one named `name` in My
    /// Drive when none exists; `true` when it was created. Several marked
    /// folders are refused with their ids, so two installs never split one
    /// drive between them.
    pub(crate) fn find_or_create_marked_folder(
        &self,
        marker: &str,
        name: &str,
    ) -> Result<(DriveFile, bool), RemoteError> {
        let mut found = self.find_marked_folders(marker)?;
        match found.len() {
            0 => {
                let id = self.generate_ids(1)?.remove(0);
                let props = BTreeMap::from([(MARKER_KEY.to_string(), marker.to_string())]);
                let folder = self.create_folder_with(MY_DRIVE, name, &id, &props)?;
                Ok((folder, true))
            }
            1 => Ok((found.remove(0), false)),
            _ => {
                let mut details: Vec<String> = found
                    .iter()
                    .take(DESCRIBED_FOLDERS)
                    .map(|folder| self.describe_folder(folder))
                    .collect();
                if found.len() > DESCRIBED_FOLDERS {
                    details.push(format!("and {} more", found.len() - DESCRIBED_FOLDERS));
                }
                Err(RemoteError::Conflict(format!(
                    "{} Drive folders are marked as zerotrust-drive {marker} folders:\n  {}\nmove all but one to the bin, or choose one with --folder-id",
                    found.len(),
                    details.join("\n  ")
                )))
            }
        }
    }

    /// The items at the top level of `parent`, from one bounded listing.
    pub(crate) fn count_items(&self, parent: &str) -> Result<ItemCount, RemoteError> {
        require_id(parent)?;
        let url = self.url("/drive/v3/files");
        let query = format!("'{parent}' in parents and trashed = false");
        let page: FileList = self.run_json("count folder items", false, |agent, bearer| {
            agent
                .get(&url)
                .header("Authorization", bearer)
                .query("q", &query)
                .query("fields", "nextPageToken,files(id,name)")
                .query("pageSize", ITEM_COUNT_CAP.to_string())
                .query("supportsAllDrives", "true")
                .query("includeItemsFromAllDrives", "true")
                .call()
        })?;
        Ok(ItemCount {
            items: page.files.len(),
            more: page.next_page_token.is_some_and(|token| !token.is_empty()),
        })
    }

    /// One line that tells an existing folder apart from its namesakes:
    /// name, id, creation time, owner and top-level item count. A failed
    /// count is reported, not fatal.
    pub(crate) fn describe_folder(&self, folder: &DriveFile) -> String {
        let created = folder
            .created_time
            .as_deref()
            .map(utc_minute)
            .unwrap_or_else(|| "at an unknown time".to_string());
        let owner = match folder.owners.first() {
            Some(owner) => {
                let who = owner
                    .email_address
                    .as_deref()
                    .or(owner.display_name.as_deref())
                    .filter(|who| !who.is_empty());
                match (owner.me, who) {
                    (true, Some(who)) => format!("owned by you ({who:?})"),
                    (true, None) => "owned by you".to_string(),
                    (false, Some(who)) => format!("owned by {who:?}"),
                    (false, None) => "owner not reported".to_string(),
                }
            }
            None => "owner not reported".to_string(),
        };
        let items = match self.count_items(&folder.id) {
            Ok(ItemCount { items: 0, .. }) => "empty".to_string(),
            Ok(ItemCount {
                items: 1,
                more: false,
            }) => "1 item at its top level".to_string(),
            Ok(ItemCount { items, more: false }) => format!("{items} items at its top level"),
            Ok(ItemCount { items, more: true }) => {
                format!("more than {items} items at its top level")
            }
            Err(error) => format!("item count unavailable ({error})"),
        };
        format!(
            "{:?} (id {}), created {created}, {owner}, {items}",
            folder.name, folder.id
        )
    }

    /// Every non-trashed item below the folder `root`, level by level, with
    /// the children of up to [`PARENTS_PER_QUERY`] folders in one request
    /// (as rclone's fast list does): about one request per that many folders
    /// instead of one per folder. A corpus-wide query would be one request
    /// per thousand items in theory, but Drive pages slowly through every
    /// item shared with the account to answer it. Folders for which
    /// `descend` is false are listed but not entered, and neither is a
    /// folder holding a zerotrust-drive store's [`MARKER_NAME`].
    pub(crate) fn list_below(
        &self,
        root: &str,
        descend: &dyn Fn(&DriveFile) -> bool,
    ) -> Result<Vec<DriveFile>, RemoteError> {
        require_id(root)?;
        let mut found = Vec::new();
        let mut level = vec![root.to_string()];
        while !level.is_empty() {
            let mut children = Vec::new();
            for batch in level.chunks(PARENTS_PER_QUERY) {
                for parent in batch {
                    require_id(parent)?;
                }
                let parents: Vec<String> = batch
                    .iter()
                    .map(|parent| format!("'{parent}' in parents"))
                    .collect();
                let query = format!("({}) and trashed = false", parents.join(" or "));
                children.extend(self.query_all("list folders", &query, LIST_FIELDS)?);
            }
            let stores: std::collections::HashSet<&str> = children
                .iter()
                .filter(|child| child.name == MARKER_NAME && !child.is_folder())
                .filter_map(|child| child.parents.first().map(String::as_str))
                .collect();
            let next: Vec<String> = children
                .iter()
                .filter(|child| child.is_folder() && descend(child))
                .filter(|child| !stores.contains(child.id.as_str()))
                .map(|child| child.id.clone())
                .collect();
            found.extend(children);
            level = next;
        }
        Ok(found)
    }

    fn query_all(
        &self,
        op: &'static str,
        query: &str,
        fields: &str,
    ) -> Result<Vec<DriveFile>, RemoteError> {
        let url = self.url("/drive/v3/files");
        let mut files = Vec::new();
        let mut page_token: Option<String> = None;
        loop {
            let page: FileList = self.run_json(op, false, |agent, bearer| {
                let mut request = agent
                    .get(&url)
                    .header("Authorization", bearer)
                    .query("q", query)
                    .query("fields", fields)
                    .query("pageSize", "1000")
                    .query("supportsAllDrives", "true")
                    .query("includeItemsFromAllDrives", "true");
                if let Some(token) = page_token.as_deref() {
                    request = request.query("pageToken", token);
                }
                request.call()
            })?;
            files.extend(page.files);
            match page.next_page_token {
                Some(token) if !token.is_empty() => page_token = Some(token),
                _ => break,
            }
        }
        Ok(files)
    }

    pub(crate) fn generate_ids(&self, count: usize) -> Result<Vec<String>, RemoteError> {
        let count = count.clamp(1, 1000);
        let url = self.url("/drive/v3/files/generateIds");
        let generated: GeneratedIds =
            self.run_json("generate file ids", false, |agent, bearer| {
                agent
                    .get(&url)
                    .header("Authorization", bearer)
                    .query("count", count.to_string())
                    .query("space", "drive")
                    .query("type", "files")
                    .call()
            })?;
        if generated.ids.len() != count || !generated.ids.iter().all(|id| valid_gdrive_id(id)) {
            return Err(RemoteError::Protocol(
                "generateIds returned an unexpected id list".to_string(),
            ));
        }
        Ok(generated.ids)
    }

    /// Reconciles a 409 for a pre-generated id: the existing file must be
    /// exactly the one this client meant to create.
    fn reconcile(
        &self,
        id: &str,
        parent: &str,
        name: &str,
        content: Option<(u64, [u8; 16])>,
        folder: bool,
    ) -> Result<DriveFile, RemoteError> {
        let existing = self.get(id)?;
        let content_matches = match content {
            Some((size, md5)) => existing.size() == Some(size) && existing.md5() == Some(md5),
            None => true,
        };
        if existing.name == name
            && existing.is_folder() == folder
            && content_matches
            && self.placed_in(&existing, parent)?
        {
            Ok(existing)
        } else {
            Err(RemoteError::Conflict(format!(
                "Drive file id {id} already exists with different identity or content"
            )))
        }
    }

    /// Whether `file` sits directly in `parent`. Drive reports My Drive's
    /// real id in `parents`, never the [`MY_DRIVE`] alias a caller passed,
    /// and `drive.file` hides that real id, so the alias is checked by
    /// listing My Drive's children instead.
    fn placed_in(&self, file: &DriveFile, parent: &str) -> Result<bool, RemoteError> {
        if file.parents.iter().any(|candidate| candidate == parent) {
            return Ok(true);
        }
        if parent != MY_DRIVE {
            return Ok(false);
        }
        Ok(self
            .list(MY_DRIVE, file.is_folder())?
            .iter()
            .any(|child| child.id == file.id))
    }

    fn metadata_json(
        id: &str,
        parent: &str,
        name: &str,
        mime: Option<&str>,
        props: &BTreeMap<String, String>,
    ) -> Vec<u8> {
        let mut metadata = serde_json::json!({ "id": id, "name": name, "parents": [parent] });
        if let Some(mime) = mime {
            metadata["mimeType"] = serde_json::Value::String(mime.to_string());
        }
        if !props.is_empty() {
            metadata["appProperties"] = serde_json::to_value(props).expect("string map");
        }
        serde_json::to_vec(&metadata).expect("metadata serializes")
    }

    pub(crate) fn create_folder(
        &self,
        parent: &str,
        name: &str,
        id: &str,
    ) -> Result<DriveFile, RemoteError> {
        self.create_folder_with(parent, name, id, &BTreeMap::new())
    }

    /// Creates a folder carrying the app properties `props`.
    pub(crate) fn create_folder_with(
        &self,
        parent: &str,
        name: &str,
        id: &str,
        props: &BTreeMap<String, String>,
    ) -> Result<DriveFile, RemoteError> {
        require_id(parent)?;
        require_id(id)?;
        let url = self.url("/drive/v3/files");
        let body = Self::metadata_json(id, parent, name, Some(FOLDER_MIME), props);
        match self.run_json("create folder", true, |agent, bearer| {
            agent
                .post(&url)
                .header("Authorization", bearer)
                .header("Content-Type", "application/json; charset=UTF-8")
                .query("fields", FILE_FIELDS)
                .query("supportsAllDrives", "true")
                .send(&body[..])
        }) {
            Err(RemoteError::Conflict(_)) => self.reconcile(id, parent, name, None, true),
            other => other,
        }
    }

    /// Runs `create` with the id reserved for it. An earlier attempt may have
    /// created the file, and someone may have moved it to the bin or deleted
    /// it since. An id is never free again, so `create` then gets a new one.
    fn create_outside_the_bin(
        &self,
        name: &str,
        create: &mut dyn FnMut(Option<String>) -> Result<DriveFile, RemoteError>,
    ) -> Result<RemoteFile, RemoteError> {
        match create(None) {
            Ok(file) if !file.trashed => return Ok(file.into()),
            Ok(_) | Err(RemoteError::NotFound(_)) => {}
            Err(error) => return Err(error),
        }
        let file = create(Some(self.generate_ids(1)?.remove(0)))?;
        if file.trashed {
            return Err(RemoteError::Conflict(format!(
                "Google Drive put {name} into the bin, because its folder is there; restore that \
                 folder, then try again"
            )));
        }
        Ok(file.into())
    }

    /// Creates a small immutable file in one multipart request.
    pub(crate) fn create_small(
        &self,
        parent: &str,
        name: &str,
        id: &str,
        bytes: &[u8],
        props: &BTreeMap<String, String>,
    ) -> Result<DriveFile, RemoteError> {
        require_id(parent)?;
        require_id(id)?;
        let md5 = super::md5_bytes(bytes);
        let metadata = Self::metadata_json(id, parent, name, None, props);
        let (body, content_type) = multipart_body(&metadata, bytes);
        let url = self.url("/upload/drive/v3/files");
        let created = match self.run_json::<DriveFile, _>("upload file", true, |agent, bearer| {
            agent
                .post(&url)
                .header("Authorization", bearer)
                .header("Content-Type", &content_type)
                .query("uploadType", "multipart")
                .query("fields", FILE_FIELDS)
                .query("supportsAllDrives", "true")
                .send(&body[..])
        }) {
            Err(RemoteError::Conflict(_)) => {
                return self.reconcile(id, parent, name, Some((bytes.len() as u64, md5)), false);
            }
            other => other?,
        };
        self.verify_created(&created, id, bytes.len() as u64, md5)
    }

    /// Proves Drive stored exactly the bytes sent under the intended id.
    /// A response without size or md5 is completed from file metadata.
    fn verify_created(
        &self,
        file: &DriveFile,
        id: &str,
        size: u64,
        md5: [u8; 16],
    ) -> Result<DriveFile, RemoteError> {
        let fetched;
        let file = if file.size().is_none() || file.md5().is_none() {
            fetched = self.get(id)?;
            &fetched
        } else {
            file
        };
        if file.id != id || file.size() != Some(size) || file.md5() != Some(md5) {
            return Err(RemoteError::Integrity(format!(
                "Drive stored {} with a different id, size or md5 than was sent",
                file.name
            )));
        }
        Ok(file.clone())
    }

    /// Uploads a local immutable file under the checkpoint's pre-generated
    /// id. `persist` durably records the checkpoint before a session is
    /// used, so a restarted process resumes instead of re-sending.
    pub(crate) fn upload_file(
        &self,
        parent: &str,
        name: &str,
        source: &Path,
        checkpoint: &mut UploadCheckpoint,
        persist: &mut dyn FnMut(&UploadCheckpoint) -> std::io::Result<()>,
    ) -> Result<DriveFile, RemoteError> {
        require_id(parent)?;
        require_id(&checkpoint.file_id)?;
        let (md5, size) = md5_file(source)?;
        if checkpoint
            .session_uri
            .as_deref()
            .is_some_and(|uri| !self.same_origin(uri))
        {
            checkpoint.session_uri = None;
            persist(checkpoint)?;
        }
        if size <= self.multipart_limit {
            let bytes = std::fs::read(source)?;
            if bytes.len() as u64 != size {
                return Err(RemoteError::Local(format!(
                    "{} changed while uploading",
                    source.display()
                )));
            }
            return self.create_small(parent, name, &checkpoint.file_id, &bytes, &BTreeMap::new());
        }
        let mut file = File::open(source)?;
        let mut restarts = 0u32;
        loop {
            let session = match checkpoint.session_uri.clone() {
                Some(session) => session,
                None => match self.start_session(parent, name, &checkpoint.file_id, size)? {
                    Some(session) => {
                        checkpoint.session_uri = Some(session.clone());
                        persist(checkpoint)?;
                        session
                    }
                    None => {
                        return self.reconcile(
                            &checkpoint.file_id,
                            parent,
                            name,
                            Some((size, md5)),
                            false,
                        );
                    }
                },
            };
            let status = match self.send_session(&session, &mut file, size, None) {
                // Another attempt already completed this id.
                Err(RemoteError::Conflict(_)) => {
                    return self.reconcile(
                        &checkpoint.file_id,
                        parent,
                        name,
                        Some((size, md5)),
                        false,
                    );
                }
                other => other?,
            };
            match status {
                SessionStatus::Complete(created) => {
                    return self.verify_created(&created, &checkpoint.file_id, size, md5);
                }
                SessionStatus::Expired => {
                    restarts += 1;
                    if restarts > MAX_SESSION_RESTARTS {
                        return Err(RemoteError::Network(format!(
                            "resumable upload of {name} kept expiring"
                        )));
                    }
                    // A completed upload under this id answers 409 on restart.
                    checkpoint.session_uri = None;
                    persist(checkpoint)?;
                }
                SessionStatus::Offset(_) => {
                    unreachable!("send_session returns only terminal states")
                }
            }
        }
    }

    fn same_origin(&self, uri: &str) -> bool {
        let expected = origin(&self.api_base);
        expected.is_some() && origin(uri) == expected
    }

    /// Starts a resumable session; `None` means the id already exists.
    fn start_session(
        &self,
        parent: &str,
        name: &str,
        id: &str,
        size: u64,
    ) -> Result<Option<String>, RemoteError> {
        let metadata = Self::metadata_json(id, parent, name, None, &BTreeMap::new());
        self.open_session(None, &metadata, size)
    }

    /// Opens a resumable session that creates a file (`update` is `None`)
    /// or replaces the content of the file `update` names.
    fn open_session(
        &self,
        update: Option<&str>,
        metadata: &[u8],
        size: u64,
    ) -> Result<Option<String>, RemoteError> {
        let url = match update {
            Some(id) => self.url(&format!("/upload/drive/v3/files/{id}")),
            None => self.url("/upload/drive/v3/files"),
        };
        let expected_origin = origin(&self.api_base).map(str::to_string);
        let result = self.run(
            "start resumable upload",
            true,
            |agent, bearer| {
                let request = match update {
                    Some(_) => agent.patch(&url),
                    None => agent.post(&url),
                };
                request
                    .header("Authorization", bearer)
                    .header("Content-Type", "application/json; charset=UTF-8")
                    .header("X-Upload-Content-Type", "application/octet-stream")
                    .header("X-Upload-Content-Length", size.to_string())
                    .query("uploadType", "resumable")
                    .query("fields", FILE_FIELDS)
                    .query("supportsAllDrives", "true")
                    .send(metadata)
            },
            |response| match header(&response, "location") {
                Some(location)
                    if origin(location).map(str::to_string) == expected_origin
                        && expected_origin.is_some() =>
                {
                    Step::Done(location.to_string())
                }
                _ => Step::Fail(RemoteError::Protocol(
                    "resumable upload session has no same-origin Location".to_string(),
                )),
            },
        );
        match result {
            Ok(session) => Ok(Some(session)),
            Err(RemoteError::Conflict(_)) => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn session_outcome(response: Response<Body>) -> Step<SessionStatus> {
        if response.status().as_u16() == 308 {
            let offset = match header(&response, "range") {
                None => 0,
                Some(range) => match range
                    .strip_prefix("bytes=0-")
                    .and_then(|end| end.parse::<u64>().ok())
                {
                    Some(end) => end + 1,
                    None => {
                        return Step::Fail(RemoteError::Protocol(format!(
                            "resumable upload answered an unexpected Range {range:?}"
                        )));
                    }
                },
            };
            return Step::Done(SessionStatus::Offset(offset));
        }
        match parse_json::<DriveFile>("finish resumable upload", response) {
            Step::Done(file) => Step::Done(SessionStatus::Complete(Box::new(file))),
            Step::Retry(detail) => Step::Retry(detail),
            Step::Fail(error) => Step::Fail(error),
        }
    }

    fn query_session(&self, session: &str, size: u64) -> Result<SessionStatus, RemoteError> {
        match self.run(
            "query resumable upload",
            false,
            |agent, bearer| {
                agent
                    .put(session)
                    .header("Authorization", bearer)
                    .header("Content-Range", format!("bytes */{size}"))
                    .send_empty()
            },
            Self::session_outcome,
        ) {
            Err(RemoteError::NotFound(_)) => Ok(SessionStatus::Expired),
            other => other,
        }
    }

    /// Sends the remaining bytes of a session. Every interrupted chunk is
    /// followed by a status query, because Drive may have kept part of it.
    /// With a `stamp`, every chunk is checked against it after being read,
    /// so the final chunk, which completes the upload, is never sent from a
    /// source that changed since its first byte was read.
    fn send_session(
        &self,
        session: &str,
        file: &mut File,
        size: u64,
        stamp: Option<(&SourceStamp, &Path)>,
    ) -> Result<SessionStatus, RemoteError> {
        let mut offset = match self.query_session(session, size)? {
            SessionStatus::Offset(offset) if offset <= size => offset,
            SessionStatus::Offset(_) => {
                return Err(RemoteError::Protocol(
                    "resumable upload offset exceeds the file".to_string(),
                ));
            }
            terminal => return Ok(terminal),
        };
        let mut failures = 0u32;
        let mut refreshed = false;
        let mut tries = 0u32;
        let mut chunk = Vec::new();
        loop {
            if self.deadline_exceeded() {
                return Err(RemoteError::Network(
                    "upload chunk: operation deadline exceeded".to_string(),
                ));
            }
            let len = self.chunk.min(size - offset);
            if len == 0 {
                // Everything was acknowledged but no metadata was returned yet.
                return match self.query_session(session, size)? {
                    SessionStatus::Offset(_) => Err(RemoteError::Protocol(
                        "resumable upload acknowledged every byte without completing".to_string(),
                    )),
                    terminal => Ok(terminal),
                };
            }
            chunk.resize(len as usize, 0);
            file.seek(SeekFrom::Start(offset))?;
            file.read_exact(&mut chunk)?;
            if let Some((stamp, source)) = stamp {
                stamp.unchanged(file, source)?;
            }
            let range = format!("bytes {offset}-{}/{size}", offset + len - 1);
            tries += 1;
            let (outcome, bearer) = self.attempt(
                "upload chunk",
                false,
                tries,
                &mut |agent: &ureq::Agent, bearer: &str| {
                    agent
                        .put(session)
                        .header("Authorization", bearer)
                        .header("Content-Range", &range)
                        .send(&chunk[..])
                },
            );
            let detail = match outcome {
                Outcome::Done(response) => match Self::session_outcome(response) {
                    Step::Done(SessionStatus::Offset(next)) if next > offset && next <= size => {
                        offset = next;
                        failures = 0;
                        refreshed = false;
                        tries = 0;
                        continue;
                    }
                    Step::Done(SessionStatus::Offset(_)) => {
                        ("upload chunk made no progress".to_string(), None, "stalled")
                    }
                    Step::Done(terminal) => return Ok(terminal),
                    Step::Retry(detail) => (detail, None, "body"),
                    Step::Fail(error) => return Err(error),
                },
                Outcome::Unauthorized(detail) => {
                    if refreshed {
                        return Err(RemoteError::Auth(detail));
                    }
                    refreshed = true;
                    self.invalidate(&bearer);
                    offset = match self.query_session(session, size)? {
                        SessionStatus::Offset(confirmed) if confirmed <= size => confirmed,
                        SessionStatus::Offset(_) => {
                            return Err(RemoteError::Protocol(
                                "resumable upload offset exceeds the file".to_string(),
                            ));
                        }
                        terminal => return Ok(terminal),
                    };
                    continue;
                }
                Outcome::Retry(detail, after, reason) => (detail, after, reason),
                Outcome::Fail(RemoteError::NotFound(_)) => return Ok(SessionStatus::Expired),
                Outcome::Fail(error) => return Err(error),
            };
            failures += 1;
            if failures >= self.policy.attempts {
                return Err(RemoteError::Network(format!(
                    "{} after {failures} attempts",
                    detail.0
                )));
            }
            if self.deadline_exceeded() {
                return Err(RemoteError::Network(format!(
                    "{} (operation deadline exceeded)",
                    detail.0
                )));
            }
            let delay = detail
                .1
                .map(|after| after.min(self.policy.cap))
                .unwrap_or_else(|| self.policy.delay(failures));
            if !self.sleep_before_retry(RequestClass::Upload, detail.2, delay) {
                return Err(RemoteError::Network(format!(
                    "{} (operation deadline exceeded)",
                    detail.0
                )));
            }
            offset = match self.query_session(session, size)? {
                SessionStatus::Offset(confirmed) if confirmed <= size => confirmed,
                SessionStatus::Offset(_) => {
                    return Err(RemoteError::Protocol(
                        "resumable upload offset exceeds the file".to_string(),
                    ));
                }
                terminal => return Ok(terminal),
            };
        }
    }

    /// Exactly `len` bytes starting at `offset`.
    pub(crate) fn read_range(
        &self,
        id: &str,
        offset: u64,
        len: u64,
    ) -> Result<Vec<u8>, RemoteError> {
        require_id(id)?;
        if len == 0 {
            return Ok(Vec::new());
        }
        RemoteProvider::download_range(self, id, offset, len)
    }

    /// Reads a whole small file, bounded by `max_len`.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn read_small(
        &self,
        file: &DriveFile,
        max_len: u64,
    ) -> Result<Vec<u8>, RemoteError> {
        self.read_small_meta(&file.id, &file.name, file.size(), file.md5(), max_len)
    }

    fn read_small_meta(
        &self,
        id: &str,
        name: &str,
        size: Option<u64>,
        md5: Option<[u8; 16]>,
        max_len: u64,
    ) -> Result<Vec<u8>, RemoteError> {
        let size = size.ok_or_else(|| RemoteError::Protocol(format!("{name} has no size")))?;
        if size > max_len {
            return Err(RemoteError::Integrity(format!(
                "{name} is {size} bytes; at most {max_len} are allowed"
            )));
        }
        let bytes = self.read_range(id, 0, size)?;
        if md5.is_some_and(|md5| md5 != super::md5_bytes(&bytes)) {
            return Err(RemoteError::Integrity(format!(
                "{name} does not match its Drive md5"
            )));
        }
        Ok(bytes)
    }

    /// Downloads a whole file into `dest`, resuming from its current length,
    /// then checks the size and md5 Drive reported for it.
    pub(crate) fn download_to(&self, file: &DriveFile, dest: &Path) -> Result<(), RemoteError> {
        self.download_to_meta(&file.id, &file.name, file.size(), file.md5(), dest)
    }

    fn download_to_meta(
        &self,
        id: &str,
        name: &str,
        size: Option<u64>,
        md5: Option<[u8; 16]>,
        dest: &Path,
    ) -> Result<(), RemoteError> {
        require_id(id)?;
        let size = size.ok_or_else(|| RemoteError::Protocol(format!("{name} has no size")))?;
        let md5 = md5.ok_or_else(|| RemoteError::Protocol(format!("{name} has no md5")))?;
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut output = options.open(dest)?;
        let mut have = output.metadata()?.len();
        if have > size {
            output.set_len(0)?;
            have = 0;
        }
        output.seek(SeekFrom::Start(have))?;
        let mut reader = RangeReader::new(self, id, have, size - have);
        match copy(&mut reader, &mut output) {
            Ok(()) => {}
            Err(CopyFailure::Read(error)) => {
                return Err(match RemoteError::from(error) {
                    RemoteError::Network(problem) => {
                        RemoteError::Network(format!("{name}: {problem}"))
                    }
                    other => other,
                });
            }
            // A full disk or another local failure: retrying the
            // transfer cannot help, and it is not a network problem.
            Err(CopyFailure::Write(error)) => {
                return Err(RemoteError::Local(format!(
                    "write the download of {name}: {error}"
                )));
            }
        }
        output.flush()?;
        output.sync_all()?;
        drop(output);
        let (actual, len) = md5_file(dest)?;
        if len != size || actual != md5 {
            std::fs::remove_file(dest)?;
            return Err(RemoteError::Integrity(format!(
                "downloaded {name} does not match its Drive size and md5"
            )));
        }
        Ok(())
    }

    /// Replaces the given app properties, as lease heartbeats do.
    pub(crate) fn set_app_properties(
        &self,
        id: &str,
        props: &BTreeMap<String, String>,
    ) -> Result<DriveFile, RemoteError> {
        require_id(id)?;
        let url = self.url(&format!("/drive/v3/files/{id}"));
        let body =
            serde_json::to_vec(&serde_json::json!({ "appProperties": props })).expect("serializes");
        self.run_json("update file properties", true, |agent, bearer| {
            agent
                .patch(&url)
                .header("Authorization", bearer)
                .header("Content-Type", "application/json; charset=UTF-8")
                .query("fields", FILE_FIELDS)
                .query("supportsAllDrives", "true")
                .send(&body[..])
        })
    }

    /// Replaces the content of the existing file `id` with the local file
    /// `local`, keeping its id, name and parents; Drive keeps the previous
    /// content as a revision. Small files go in one multipart request,
    /// larger ones through a resumable session. A source that changes while
    /// it is read fails with [`RemoteError::Local`] before the upload can
    /// complete, and the stored size and md5 are verified.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn update_content(&self, id: &str, local: &Path) -> Result<DriveFile, RemoteError> {
        self.update_content_resumable(id, local, None, &mut |_| Ok(()))
    }

    /// Like [`Self::update_content`], resuming `resumed` when its file id,
    /// stamp, md5 and session origin still match the opened source, and
    /// invoking `persist` before the first chunk of a new session or when a
    /// stale or expired session is cleared.
    pub(crate) fn update_content_resumable(
        &self,
        id: &str,
        local: &Path,
        resumed: Option<SessionCheckpoint>,
        persist: &mut dyn FnMut(&SessionCheckpoint) -> std::io::Result<()>,
    ) -> Result<DriveFile, RemoteError> {
        require_id(id)?;
        let (mut file, stamp, md5) = open_source(local)?;
        let size = stamp.size;
        let mut checkpoint = SessionCheckpoint {
            file_id: id.to_string(),
            session_uri: None,
            size,
            mtime_ns: stamp.mtime_ns(),
            inode: stamp.inode,
            md5: super::hex(&md5),
        };
        let mut stale = false;
        if let Some(saved) = resumed {
            if saved.matches(&checkpoint)
                && saved
                    .session_uri
                    .as_deref()
                    .is_some_and(|uri| self.same_origin(uri))
            {
                checkpoint.session_uri = saved.session_uri;
            } else if saved.session_uri.is_some() {
                stale = true;
            }
        }
        if size <= self.multipart_limit {
            if stale {
                persist(&checkpoint)?;
            }
            let bytes = read_source(&mut file, &stamp, md5, local)?;
            let (body, content_type) = multipart_body(b"{}", &bytes);
            let url = self.url(&format!("/upload/drive/v3/files/{id}"));
            let updated: DriveFile =
                self.run_json("update file content", true, |agent, bearer| {
                    agent
                        .patch(&url)
                        .header("Authorization", bearer)
                        .header("Content-Type", &content_type)
                        .query("uploadType", "multipart")
                        .query("fields", FILE_FIELDS)
                        .query("supportsAllDrives", "true")
                        .send(&body[..])
                })?;
            return self.verify_created(&updated, id, size, md5);
        }
        if stale {
            persist(&checkpoint)?;
        }
        let mut restarts = 0u32;
        loop {
            let session = match checkpoint.session_uri.clone() {
                Some(session) => session,
                None => {
                    let session = self.open_session(Some(id), b"{}", size)?.ok_or_else(|| {
                        RemoteError::Conflict(format!(
                            "Drive refused to update the content of {id}"
                        ))
                    })?;
                    checkpoint.session_uri = Some(session.clone());
                    persist(&checkpoint)?;
                    session
                }
            };
            let status = match self.send_session(&session, &mut file, size, Some((&stamp, local))) {
                Err(RemoteError::Local(message)) => {
                    checkpoint.session_uri = None;
                    persist(&checkpoint)?;
                    return Err(RemoteError::Local(message));
                }
                Err(RemoteError::Conflict(message)) => {
                    checkpoint.session_uri = None;
                    persist(&checkpoint)?;
                    return Err(RemoteError::Conflict(message));
                }
                other => other?,
            };
            match status {
                SessionStatus::Complete(updated) => {
                    return self.verify_created(&updated, id, size, md5);
                }
                SessionStatus::Expired => {
                    restarts += 1;
                    checkpoint.session_uri = None;
                    persist(&checkpoint)?;
                    if restarts > MAX_SESSION_RESTARTS {
                        return Err(RemoteError::Network(format!(
                            "resumable update of {id} kept expiring"
                        )));
                    }
                }
                SessionStatus::Offset(_) => {
                    return Err(RemoteError::Protocol(
                        "resumable update ended without a terminal state".to_string(),
                    ));
                }
            }
        }
    }

    /// Creates `name` in `parent` from the local file `local`, under `id`
    /// when given (a pre-generated id makes a retried create idempotent:
    /// an existing file with that id must match exactly) or a fresh one.
    /// Like [`Self::update_content`], a source that changes while it is
    /// read fails before the upload completes. Use
    /// [`Self::create_file_resumable`] to persist and resume large sessions
    /// across restarts.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn create_file(
        &self,
        parent: &str,
        name: &str,
        id: Option<&str>,
        local: &Path,
    ) -> Result<DriveFile, RemoteError> {
        self.create_file_resumable(parent, name, id, local, None, &mut |_| Ok(()))
    }

    /// Like [`Self::create_file`], resuming `resumed` when its file id,
    /// stamp, md5 and session origin still match the opened source, and
    /// invoking `persist` before the first chunk of a new session or when a
    /// stale, conflicted or expired session is cleared.
    pub(crate) fn create_file_resumable(
        &self,
        parent: &str,
        name: &str,
        id: Option<&str>,
        local: &Path,
        resumed: Option<SessionCheckpoint>,
        persist: &mut dyn FnMut(&SessionCheckpoint) -> std::io::Result<()>,
    ) -> Result<DriveFile, RemoteError> {
        require_id(parent)?;
        let id =
            match id {
                Some(id) => id.to_string(),
                None => self.generate_ids(1)?.into_iter().next().ok_or_else(|| {
                    RemoteError::Protocol("Drive generated no file id".to_string())
                })?,
            };
        require_id(&id)?;
        let (mut file, stamp, md5) = open_source(local)?;
        let size = stamp.size;
        let mut checkpoint = SessionCheckpoint {
            file_id: id.clone(),
            session_uri: None,
            size,
            mtime_ns: stamp.mtime_ns(),
            inode: stamp.inode,
            md5: super::hex(&md5),
        };
        let mut stale = false;
        if let Some(saved) = resumed {
            if saved.matches(&checkpoint)
                && saved
                    .session_uri
                    .as_deref()
                    .is_some_and(|uri| self.same_origin(uri))
            {
                checkpoint.session_uri = saved.session_uri;
            } else if saved.session_uri.is_some() {
                stale = true;
            }
        }
        if size <= self.multipart_limit {
            if stale {
                persist(&checkpoint)?;
            }
            let bytes = read_source(&mut file, &stamp, md5, local)?;
            return self.create_small(parent, name, &id, &bytes, &BTreeMap::new());
        }
        if stale {
            persist(&checkpoint)?;
        }
        let mut restarts = 0u32;
        loop {
            let session = match checkpoint.session_uri.clone() {
                Some(session) => session,
                None => match self.start_session(parent, name, &id, size)? {
                    Some(session) => {
                        checkpoint.session_uri = Some(session.clone());
                        persist(&checkpoint)?;
                        session
                    }
                    None => {
                        return self.reconcile(&id, parent, name, Some((size, md5)), false);
                    }
                },
            };
            let status = match self.send_session(&session, &mut file, size, Some((&stamp, local))) {
                Err(RemoteError::Conflict(_)) => {
                    checkpoint.session_uri = None;
                    persist(&checkpoint)?;
                    return self.reconcile(&id, parent, name, Some((size, md5)), false);
                }
                Err(RemoteError::Local(message)) => {
                    checkpoint.session_uri = None;
                    persist(&checkpoint)?;
                    return Err(RemoteError::Local(message));
                }
                other => other?,
            };
            match status {
                SessionStatus::Complete(created) => {
                    return self.verify_created(&created, &id, size, md5);
                }
                SessionStatus::Expired => {
                    restarts += 1;
                    checkpoint.session_uri = None;
                    persist(&checkpoint)?;
                    if restarts > MAX_SESSION_RESTARTS {
                        return Err(RemoteError::Network(format!(
                            "resumable upload of {name} kept expiring"
                        )));
                    }
                }
                SessionStatus::Offset(_) => {
                    return Err(RemoteError::Protocol(
                        "resumable upload ended without a terminal state".to_string(),
                    ));
                }
            }
        }
    }

    /// Renames and/or moves `id`, keeping its id and content. A move names
    /// the parent to add and the parent to remove.
    pub(crate) fn update_metadata(
        &self,
        id: &str,
        new_name: Option<&str>,
        add_parent: Option<&str>,
        remove_parent: Option<&str>,
    ) -> Result<DriveFile, RemoteError> {
        require_id(id)?;
        for parent in [add_parent, remove_parent].into_iter().flatten() {
            require_id(parent)?;
        }
        let mut metadata = serde_json::json!({});
        if let Some(name) = new_name {
            if name.is_empty() {
                return Err(RemoteError::Protocol(
                    "a Drive name cannot be empty".to_string(),
                ));
            }
            metadata["name"] = serde_json::Value::String(name.to_string());
        }
        let body = serde_json::to_vec(&metadata).expect("metadata serializes");
        let url = self.url(&format!("/drive/v3/files/{id}"));
        self.run_json("update file metadata", true, |agent, bearer| {
            let mut request = agent
                .patch(&url)
                .header("Authorization", bearer)
                .header("Content-Type", "application/json; charset=UTF-8")
                .query("fields", FILE_FIELDS)
                .query("supportsAllDrives", "true");
            if let Some(parent) = add_parent {
                request = request.query("addParents", parent);
            }
            if let Some(parent) = remove_parent {
                request = request.query("removeParents", parent);
            }
            request.send(&body[..])
        })
    }

    /// The token from which [`Self::changes_page`] reports later changes.
    pub(crate) fn changes_start_token(&self) -> Result<String, RemoteError> {
        let url = self.url("/drive/v3/changes/startPageToken");
        let token: StartPageToken =
            self.run_json("read changes start token", false, |agent, bearer| {
                agent
                    .get(&url)
                    .header("Authorization", bearer)
                    .query("supportsAllDrives", "true")
                    .call()
            })?;
        match token.start_page_token {
            Some(token) if valid_page_token(&token) => Ok(token),
            _ => Err(RemoteError::Protocol(
                "Drive returned no valid changes start token".to_string(),
            )),
        }
    }

    /// One page of changes from `token`, including removals and trashed
    /// files. Changes to shared drives themselves are left out. A change
    /// that is neither removed nor carries file metadata keeps `file`
    /// `None`; the caller reads the file to learn its state.
    pub(crate) fn changes_page(&self, token: &str) -> Result<ChangesPage, RemoteError> {
        if !valid_page_token(token) {
            return Err(RemoteError::Protocol(format!(
                "invalid changes page token {token:?}"
            )));
        }
        let url = self.url("/drive/v3/changes");
        let raw: RawChangesPage = self.run_json("list changes", false, |agent, bearer| {
            agent
                .get(&url)
                .header("Authorization", bearer)
                .query("pageToken", token)
                .query("fields", CHANGE_FIELDS)
                .query("pageSize", "1000")
                .query("includeRemoved", "true")
                .query("spaces", "drive")
                .query("supportsAllDrives", "true")
                .query("includeItemsFromAllDrives", "true")
                .call()
        })?;
        let mut changes = Vec::with_capacity(raw.changes.len());
        for change in raw.changes {
            if change
                .change_type
                .as_deref()
                .is_some_and(|kind| kind != "file")
            {
                continue;
            }
            let file_id = change.file_id.unwrap_or_default();
            require_id(&file_id)?;
            let file = if change.removed { None } else { change.file };
            if let Some(file) = &file
                && file.id != file_id
            {
                return Err(RemoteError::Protocol(format!(
                    "change for {file_id} carries the metadata of {}",
                    file.id
                )));
            }
            changes.push(Change {
                file_id,
                removed: change.removed,
                file,
            });
        }
        let valid = |token: &Option<String>| token.as_deref().is_none_or(valid_page_token);
        if !valid(&raw.next_page_token)
            || !valid(&raw.new_start_page_token)
            || raw.next_page_token.is_some() == raw.new_start_page_token.is_some()
        {
            return Err(RemoteError::Protocol(
                "changes page has no single valid continuation token".to_string(),
            ));
        }
        Ok(ChangesPage {
            changes,
            next_page_token: raw.next_page_token,
            new_start_page_token: raw.new_start_page_token,
        })
    }

    /// Moves a file or folder to the Drive bin, where it stays recoverable
    /// for 30 days. Plain sync mirrors a local deletion with it, and remote
    /// GC uses it by default unless `--permanent` is requested.
    pub(crate) fn trash(&self, id: &str) -> Result<DriveFile, RemoteError> {
        require_id(id)?;
        let url = self.url(&format!("/drive/v3/files/{id}"));
        let body = br#"{"trashed":true}"#;
        self.run_json("move to the bin", true, |agent, bearer| {
            agent
                .patch(&url)
                .header("Authorization", bearer)
                .header("Content-Type", "application/json; charset=UTF-8")
                .query("fields", FILE_FIELDS)
                .query("supportsAllDrives", "true")
                .send(&body[..])
        })
    }

    /// Permanently deletes a file or folder, bypassing the Drive bin so
    /// storage quota is freed immediately. Returns [`RemoteError::NotFound`]
    /// if absent.
    pub(crate) fn delete_permanent(&self, id: &str) -> Result<(), RemoteError> {
        require_id(id)?;
        let url = self.url(&format!("/drive/v3/files/{id}"));
        self.run(
            "delete file permanently",
            true,
            |agent, bearer| {
                agent
                    .delete(&url)
                    .header("Authorization", bearer)
                    .query("supportsAllDrives", "true")
                    .call()
            },
            |response| match response.status().as_u16() {
                200 | 204 => Step::Done(()),
                status => Step::Fail(RemoteError::Protocol(format!(
                    "delete file permanently: unexpected status {status}"
                ))),
            },
        )
    }

    /// Resolves `path` (slash-separated folder names) below `parent`,
    /// creating missing folders when asked. Duplicate names are refused.
    pub(crate) fn resolve_folder_path(
        &self,
        parent: &str,
        path: &str,
        create: bool,
    ) -> Result<DriveFile, RemoteError> {
        let mut current = self.folder(parent)?;
        if !current.is_folder() {
            return Err(RemoteError::Conflict(format!(
                "{} is not a folder",
                current.name
            )));
        }
        for component in path.split('/').filter(|component| !component.is_empty()) {
            if component == "." || component == ".." {
                return Err(RemoteError::Protocol(format!(
                    "unsupported path component {component:?}"
                )));
            }
            let mut matches: Vec<DriveFile> = self
                .list(&current.id, true)?
                .into_iter()
                .filter(|child| child.name == component)
                .collect();
            current = match matches.len() {
                0 if create => {
                    let id = self.generate_ids(1)?.remove(0);
                    self.create_folder(&current.id, component, &id)?
                }
                0 => {
                    return Err(RemoteError::NotFound(format!(
                        "folder {component:?} does not exist"
                    )));
                }
                1 => matches.remove(0),
                _ => {
                    return Err(RemoteError::Conflict(format!(
                        "{} folders are named {component:?}; rename or pass --folder-id",
                        matches.len()
                    )));
                }
            };
        }
        Ok(current)
    }
}

impl RemoteProvider for GoogleDrive {
    fn display_name(&self) -> &'static str {
        "Google Drive"
    }

    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            reserved_ids: true,
            resumable_uploads: true,
            list_md5: true,
            properties: true,
            soft_delete: true,
        }
    }

    fn get(&self, id: &str) -> Result<RemoteFile, RemoteError> {
        GoogleDrive::get(self, id).map(RemoteFile::from)
    }

    fn list(&self, parent: &str) -> Result<Vec<RemoteFile>, RemoteError> {
        GoogleDrive::list(self, parent, false)
            .map(|files| files.into_iter().map(RemoteFile::from).collect())
    }

    fn reserve_ids(&self, count: usize) -> Result<Vec<String>, RemoteError> {
        GoogleDrive::generate_ids(self, count)
    }

    fn create_folder(&self, parent: &str, name: &str, id: &str) -> Result<RemoteFile, RemoteError> {
        self.create_outside_the_bin(name, &mut |fresh| {
            GoogleDrive::create_folder(self, parent, name, fresh.as_deref().unwrap_or(id))
        })
    }

    fn upload_small(
        &self,
        parent: &str,
        name: &str,
        id: &str,
        bytes: &[u8],
        props: &BTreeMap<String, String>,
    ) -> Result<RemoteFile, RemoteError> {
        self.create_outside_the_bin(name, &mut |fresh| {
            let id = fresh.as_deref().unwrap_or(id);
            GoogleDrive::create_small(self, parent, name, id, bytes, props)
        })
    }

    fn upload_file(
        &self,
        parent: &str,
        name: &str,
        source: &Path,
        checkpoint: &mut UploadCheckpoint,
        persist: &mut dyn FnMut(&UploadCheckpoint) -> std::io::Result<()>,
    ) -> Result<RemoteFile, RemoteError> {
        self.create_outside_the_bin(name, &mut |fresh| {
            if let Some(file_id) = fresh {
                *checkpoint = UploadCheckpoint {
                    file_id,
                    session_uri: None,
                };
                persist(checkpoint)?;
            }
            let resumed = checkpoint
                .session_uri
                .as_deref()
                .is_some_and(|uri| self.same_origin(uri));
            let file = GoogleDrive::upload_file(self, parent, name, source, checkpoint, persist)?;
            // A session that had finished earlier may answer with what it
            // created then, not with where the file is now.
            if resumed {
                self.get(&file.id)
            } else {
                Ok(file)
            }
        })
    }

    fn open_range(
        &self,
        id: &str,
        offset: u64,
        len: u64,
    ) -> Result<Box<dyn Read + Send>, RemoteError> {
        require_id(id)?;
        let url = self.url(&format!("/drive/v3/files/{id}"));
        let range = format!("bytes={offset}-{}", offset + len - 1);
        self.run(
            "download file",
            false,
            |agent, bearer| {
                agent
                    .get(&url)
                    .header("Authorization", bearer)
                    .header("Range", &range)
                    .query("alt", "media")
                    .query("supportsAllDrives", "true")
                    .call()
            },
            |response| match check_range(&response, offset, len) {
                Ok(()) => Step::Done(Box::new(response.into_body().into_reader()) as _),
                Err(error) => Step::Fail(error),
            },
        )
    }

    fn download_bytes(&self, file: &RemoteFile, max_len: u64) -> Result<Vec<u8>, RemoteError> {
        self.read_small_meta(&file.id, &file.name, file.size, file.md5, max_len)
    }

    fn set_properties(
        &self,
        id: &str,
        props: &BTreeMap<String, String>,
    ) -> Result<RemoteFile, RemoteError> {
        GoogleDrive::set_app_properties(self, id, props).map(RemoteFile::from)
    }

    fn delete(&self, id: &str) -> Result<(), RemoteError> {
        GoogleDrive::trash(self, id).map(drop)
    }

    fn delete_permanent(&self, id: &str) -> Result<(), RemoteError> {
        GoogleDrive::delete_permanent(self, id)
    }

    fn retry_policy(&self) -> RetryPolicy {
        GoogleDrive::retry_policy(self)
    }

    fn set_retry_policy(&mut self, policy: RetryPolicy) {
        GoogleDrive::set_retry_policy(self, policy);
    }

    fn deadline(&self) -> Option<Instant> {
        GoogleDrive::deadline(self)
    }

    fn set_deadline(&mut self, deadline: Option<Instant>) {
        GoogleDrive::set_deadline(self, deadline);
    }
}

/// A `multipart/related` body of JSON metadata and media, with its
/// content type.
fn multipart_body(metadata: &[u8], bytes: &[u8]) -> (Vec<u8>, String) {
    let mut boundary_bytes = [0u8; 16];
    crate::crypto::fill_random(&mut boundary_bytes);
    let boundary = format!("zdrive-{}", hex(&boundary_bytes));
    let mut body = Vec::with_capacity(bytes.len() + metadata.len() + 256);
    body.extend_from_slice(
        format!("--{boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n").as_bytes(),
    );
    body.extend_from_slice(metadata);
    body.extend_from_slice(
        format!("\r\n--{boundary}\r\nContent-Type: application/octet-stream\r\n\r\n").as_bytes(),
    );
    body.extend_from_slice(bytes);
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    (body, format!("multipart/related; boundary={boundary}"))
}

/// Which side of a copy failed.
enum CopyFailure {
    /// Reading the response body: the connection.
    Read(std::io::Error),
    /// Writing the local file: the disk.
    Write(std::io::Error),
}

fn copy(reader: &mut dyn Read, writer: &mut File) -> Result<(), CopyFailure> {
    let mut buffer = vec![0u8; 1 << 20];
    loop {
        match reader.read(&mut buffer) {
            Ok(0) => return Ok(()),
            Ok(read) => writer
                .write_all(&buffer[..read])
                .map_err(CopyFailure::Write)?,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(CopyFailure::Read(error)),
        }
    }
}

/// Queues the transient failures Drive answers under load for the next
/// listings: throttling, an unavailable backend and a dropped connection.
#[cfg(test)]
pub(crate) fn fault_listings(fake: &super::fake::FakeDrive) {
    use super::fake::{Fault, Op};
    fake.fault(Op::List, Fault::Status(429, "rateLimitExceeded"));
    fake.fault(Op::List, Fault::Status(503, "backendError"));
    fake.fault(Op::List, Fault::Drop);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pacer_admits_a_burst_then_keeps_the_sustained_interval() {
        let interval = Duration::from_millis(100);
        let now = Instant::now();
        let mut slot = now;
        let starts: Vec<Duration> = (0..6)
            .map(|_| Pacer::admit(&mut slot, now, interval, 4) - now)
            .collect();
        let ms = Duration::from_millis;
        assert_eq!(starts, [ms(0), ms(0), ms(0), ms(0), ms(100), ms(200)]);
        // After an idle second the full burst is available again.
        let later = now + Duration::from_secs(2);
        assert_eq!(Pacer::admit(&mut slot, later, interval, 4), later);

        let mut strict = now;
        let starts: Vec<Duration> = (0..3)
            .map(|_| Pacer::admit(&mut strict, now, interval, 1) - now)
            .collect();
        assert_eq!(starts, [ms(0), ms(100), ms(200)]);
    }

    #[test]
    fn origin_compares_scheme_host_and_port_only() {
        assert_eq!(
            origin("https://www.googleapis.com/upload/x?y=1"),
            Some("https://www.googleapis.com")
        );
        assert_eq!(
            origin("http://127.0.0.1:8080"),
            Some("http://127.0.0.1:8080")
        );
        assert_eq!(
            origin("http://127.0.0.1:8080?x"),
            Some("http://127.0.0.1:8080")
        );
        assert_eq!(origin("https:///x"), None);
        assert_eq!(origin("no-scheme"), None);
    }

    use crate::remote::fake::{FakeDrive, Fault, Op, ROOT_ID, ROOT_REAL_ID};

    fn pattern(len: usize) -> Vec<u8> {
        (0..len)
            .map(|index| (index * 31 + index / 7) as u8)
            .collect()
    }

    fn temp_file(bytes: &[u8]) -> (crate::remote::TestDir, std::path::PathBuf) {
        let dir = crate::remote::TestDir::new("upload");
        let path = dir.path().join("payload");
        std::fs::write(&path, bytes).unwrap();
        (dir, path)
    }

    #[test]
    fn small_files_round_trip_with_verified_md5() {
        let fake = FakeDrive::start();
        let drive = fake.client();
        let id = drive.generate_ids(1).unwrap().remove(0);
        let bytes = pattern(1000);
        let created = drive
            .create_small(ROOT_ID, "a.bin", &id, &bytes, &BTreeMap::new())
            .unwrap();
        assert_eq!(created.size(), Some(1000));
        assert_eq!(drive.read_range(&id, 10, 20).unwrap(), bytes[10..30]);
        assert_eq!(drive.read_small(&created, 1000).unwrap(), bytes);
        assert!(matches!(
            drive.read_small(&created, 999),
            Err(RemoteError::Integrity(_))
        ));
        let listed = drive.list(ROOT_ID, false).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].md5(), Some(crate::remote::md5_bytes(&bytes)));
        let account = drive.about().unwrap();
        assert_eq!(account.email, "tester@example.com");
        assert_eq!(account.usage, Some(1000));
    }

    #[test]
    fn marked_folders_are_created_once_joined_by_marker_and_never_split() {
        let fake = FakeDrive::start();
        let drive = fake.client();
        // An unmarked folder of the same name is not ours to join.
        fake.insert(ROOT_ID, "ZeroTrust Drive", Some(FOLDER_MIME), b"");
        let (created, fresh) = drive
            .find_or_create_marked_folder(STORE_MARKER, "ZeroTrust Drive")
            .unwrap();
        assert!(fresh);
        let stored = fake.file(&created.id).unwrap();
        assert_eq!(stored.parents, [ROOT_REAL_ID]);
        assert_eq!(stored.mime, FOLDER_MIME);
        assert_eq!(
            stored.app_properties.get(MARKER_KEY).map(String::as_str),
            Some(STORE_MARKER)
        );

        // A second install joins the same folder, even after a rename, and
        // the other mode's marker stays separate.
        let (joined, fresh) = drive
            .find_or_create_marked_folder(STORE_MARKER, "Renamed")
            .unwrap();
        assert!(!fresh);
        assert_eq!(joined.id, created.id);
        let (plain, fresh) = drive
            .find_or_create_marked_folder(PLAIN_MARKER, "ZeroTrust Drive (plain)")
            .unwrap();
        assert!(fresh);
        assert_ne!(plain.id, created.id);

        // Two marked folders are refused rather than guessed between.
        let props = BTreeMap::from([(MARKER_KEY.to_string(), STORE_MARKER.to_string())]);
        let second = drive.generate_ids(1).unwrap().remove(0);
        drive
            .create_folder_with(MY_DRIVE, "Other", &second, &props)
            .unwrap();
        let error = drive
            .find_or_create_marked_folder(STORE_MARKER, "ZeroTrust Drive")
            .unwrap_err();
        assert!(matches!(error, RemoteError::Conflict(_)), "{error}");
        assert!(error.to_string().contains(&created.id), "{error}");
        assert!(error.to_string().contains(&second), "{error}");
        // Each one is described, so the user can tell which to keep.
        assert!(error.to_string().contains("\"Other\""), "{error}");
        assert_eq!(
            error.to_string().matches("owned by you").count(),
            2,
            "{error}"
        );
        assert_eq!(error.to_string().matches(", empty").count(), 2, "{error}");

        // Markers never reach the query unescaped.
        assert!(matches!(
            drive.find_marked_folders("x' or name contains '"),
            Err(RemoteError::Protocol(_))
        ));
    }

    #[test]
    fn a_found_folder_is_described_by_creation_owner_and_items() {
        let fake = FakeDrive::start();
        let drive = fake.client();
        let (created, _) = drive
            .find_or_create_marked_folder(PLAIN_MARKER, "Sync \u{1b}[31m")
            .unwrap();
        let (found, fresh) = drive
            .find_or_create_marked_folder(PLAIN_MARKER, "Sync")
            .unwrap();
        assert!(!fresh);
        // The lookup reports what real Drive reports for the owner.
        assert_eq!(found.owners.len(), 1);
        assert!(found.owners[0].me, "{found:?}");
        assert!(found.created_time.is_some(), "{found:?}");
        let described = drive.describe_folder(&found);
        assert!(described.contains(&created.id), "{described}");
        assert!(described.contains("created on 2026-01-01 "), "{described}");
        assert!(
            described.contains(" UTC, owned by you (\"tester@example.com\")"),
            "{described}"
        );
        assert!(described.ends_with(", empty"), "{described}");
        // Control characters in a Drive name never reach the terminal.
        assert!(!described.contains('\u{1b}'), "{described}");

        for name in ["a", "b", "c"] {
            fake.insert(&created.id, name, None, b"x");
        }
        assert_eq!(
            drive.count_items(&created.id).unwrap(),
            ItemCount {
                items: 3,
                more: false
            }
        );
        assert!(
            drive
                .describe_folder(&found)
                .ends_with(", 3 items at its top level")
        );
        let binned = fake.insert(&created.id, "binned", None, b"x");
        fake.trash_foreign(&binned, true);
        assert_eq!(drive.count_items(&created.id).unwrap().items, 3);
        fake.set_page_size(2);
        assert_eq!(
            drive.count_items(&created.id).unwrap(),
            ItemCount {
                items: 2,
                more: true
            }
        );
        assert!(
            drive
                .describe_folder(&found)
                .ends_with(", more than 2 items at its top level")
        );

        // A folder without owner or creation time still gets a line, and a
        // failed count does not hide the folder.
        let bare = DriveFile {
            created_time: Some("yesterday".to_string()),
            owners: Vec::new(),
            ..found.clone()
        };
        fake.set_offline(true);
        let described = drive.describe_folder(&bare);
        fake.set_offline(false);
        assert!(
            described.contains("created at \"yesterday\""),
            "{described}"
        );
        assert!(described.contains("owner not reported"), "{described}");
        assert!(described.contains("item count unavailable"), "{described}");
    }

    #[test]
    fn ambiguous_create_reconciles_the_committed_file_once() {
        let fake = FakeDrive::start();
        let drive = fake.client();
        let id = drive.generate_ids(1).unwrap().remove(0);
        fake.fault(Op::Multipart, Fault::CommitThenDrop);
        let created = drive
            .create_small(ROOT_ID, "a.bin", &id, b"payload", &BTreeMap::new())
            .unwrap();
        assert_eq!(created.id, id);
        assert_eq!(fake.files().len(), 1);
        assert_eq!(fake.count(Op::Multipart), 2);
        assert_eq!(fake.count(Op::Get), 1);
        let other = drive.create_small(ROOT_ID, "a.bin", &id, b"different", &BTreeMap::new());
        assert!(matches!(other, Err(RemoteError::Conflict(_))));
    }

    #[test]
    fn a_hidden_my_drive_still_resolves_paths_and_reconciles_creates() {
        let fake = FakeDrive::start();
        fake.hide_my_drive_root(true);
        let drive = fake.client();
        assert!(matches!(drive.get(MY_DRIVE), Err(RemoteError::NotFound(_))));
        let root = drive.folder(MY_DRIVE).unwrap();
        assert_eq!((root.id.as_str(), root.is_folder()), (MY_DRIVE, true));
        // Only the alias is answered locally; other ids stay real lookups.
        assert!(matches!(
            drive.folder(ROOT_REAL_ID),
            Err(RemoteError::NotFound(_))
        ));
        assert!(matches!(
            drive.folder("missing"),
            Err(RemoteError::NotFound(_))
        ));

        let nested = drive
            .resolve_folder_path(MY_DRIVE, "tests/enc", true)
            .unwrap();
        let found = drive
            .resolve_folder_path(MY_DRIVE, "/tests/enc/", false)
            .unwrap();
        assert_eq!(found.id, nested.id);

        // An uncertain create in My Drive reconciles to the committed folder.
        let creates = fake.count(Op::CreateFolder);
        fake.fault(Op::CreateFolder, Fault::CommitThenDrop);
        let (created, fresh) = drive
            .find_or_create_marked_folder(STORE_MARKER, "ZeroTrust Drive")
            .unwrap();
        assert!(fresh);
        assert_eq!(fake.file(&created.id).unwrap().parents, [ROOT_REAL_ID]);
        assert_eq!(fake.count(Op::CreateFolder), creates + 2);

        // The same id committed elsewhere is still a conflict, not My Drive.
        let id = drive.generate_ids(1).unwrap().remove(0);
        drive.create_folder(&nested.id, "x", &id).unwrap();
        assert!(matches!(
            drive.create_folder(MY_DRIVE, "x", &id),
            Err(RemoteError::Conflict(_))
        ));
    }

    #[test]
    fn throttling_and_server_errors_are_retried_but_quota_is_not() {
        let fake = FakeDrive::start();
        let drive = fake.client();
        fake.fault(Op::List, Fault::Status(429, "rateLimitExceeded"));
        fake.fault(Op::List, Fault::Status(403, "userRateLimitExceeded"));
        fake.fault(Op::List, Fault::Status(503, "backendError"));
        fake.fault(Op::List, Fault::Drop);
        assert!(drive.list(ROOT_ID, false).unwrap().is_empty());
        assert_eq!(fake.count(Op::List), 5);
        fake.set_quota(Some(4));
        let id = drive.generate_ids(1).unwrap().remove(0);
        let result = drive.create_small(ROOT_ID, "big", &id, b"12345", &BTreeMap::new());
        assert!(matches!(result, Err(RemoteError::Quota(_))), "{result:?}");
        assert_eq!(fake.count(Op::Multipart), 1);
        fake.fault(Op::Get, Fault::Status(403, "insufficientPermissions"));
        assert!(matches!(drive.get(ROOT_ID), Err(RemoteError::Protocol(_))));
        assert!(matches!(
            drive.get("missing"),
            Err(RemoteError::NotFound(_))
        ));
    }

    #[test]
    fn retries_stop_after_the_attempt_budget() {
        let fake = FakeDrive::start();
        let drive = fake.client();
        for _ in 0..FakeDrive::fast_policy().attempts {
            fake.fault(Op::List, Fault::Status(500, "backendError"));
        }
        assert!(matches!(
            drive.list(ROOT_ID, false),
            Err(RemoteError::Network(_))
        ));
        assert_eq!(fake.pending_faults(), 0);
    }

    #[test]
    fn a_revoked_token_is_refreshed_once() {
        let fake = FakeDrive::start();
        let drive = fake.client();
        drive.list(ROOT_ID, false).unwrap();
        fake.revoke_tokens();
        drive.list(ROOT_ID, false).unwrap();
        assert_eq!(fake.count(Op::List), 3);
    }

    #[test]
    fn listing_follows_every_page() {
        let fake = FakeDrive::start();
        for index in 0..5 {
            fake.insert(ROOT_ID, &format!("f{index}"), None, b"x");
        }
        fake.set_page_size(2);
        let drive = fake.client();
        assert_eq!(drive.list(ROOT_ID, false).unwrap().len(), 5);
        assert_eq!(fake.count(Op::List), 3);
    }

    #[test]
    fn resumable_upload_survives_partial_and_lost_chunks() {
        let fake = FakeDrive::start();
        let drive = fake.client().with_upload_sizes(1024, 256 << 10);
        let bytes = pattern((1 << 20) + 17);
        let (_dir, path) = temp_file(&bytes);
        fake.fault(Op::Chunk, Fault::PartialChunk(1000));
        fake.fault(Op::Chunk, Fault::Drop);
        fake.fault(Op::Chunk, Fault::CommitThenDrop);
        fake.fault(Op::Chunk, Fault::Status(503, "backendError"));
        let mut checkpoint = UploadCheckpoint {
            file_id: drive.generate_ids(1).unwrap().remove(0),
            session_uri: None,
        };
        let mut persisted = Vec::new();
        let created = drive
            .upload_file(
                ROOT_ID,
                "big.zpk",
                &path,
                &mut checkpoint,
                &mut |checkpoint| {
                    persisted.push(checkpoint.clone());
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(created.size(), Some(bytes.len() as u64));
        assert_eq!(fake.file(&checkpoint.file_id).unwrap().content, bytes);
        assert_eq!(persisted.len(), 1);
        assert!(persisted[0].session_uri.is_some());
        assert_eq!(fake.count(Op::StartSession), 1);
        assert_eq!(fake.pending_faults(), 0);
    }

    #[test]
    fn a_persisted_session_resumes_after_the_process_gave_up() {
        let fake = FakeDrive::start();
        let drive = fake.client().with_upload_sizes(1024, 256 << 10);
        let bytes = pattern(3 * (256 << 10) + 5);
        let (_dir, path) = temp_file(&bytes);
        let mut checkpoint = UploadCheckpoint {
            file_id: drive.generate_ids(1).unwrap().remove(0),
            session_uri: None,
        };
        // Let one chunk land, then fail every attempt of the second.
        fake.fault(Op::Chunk, Fault::PartialChunk(usize::MAX));
        for _ in 0..FakeDrive::fast_policy().attempts {
            fake.fault(Op::Chunk, Fault::Drop);
        }
        let first = drive.upload_file(ROOT_ID, "big.zpk", &path, &mut checkpoint, &mut |_| Ok(()));
        assert!(matches!(first, Err(RemoteError::Network(_))), "{first:?}");
        assert!(fake.file(&checkpoint.file_id).is_none());
        let saved = checkpoint.clone();
        let mut resumed = saved.clone();
        let restarted = fake.client().with_upload_sizes(1024, 256 << 10);
        restarted
            .upload_file(ROOT_ID, "big.zpk", &path, &mut resumed, &mut |_| Ok(()))
            .unwrap();
        assert_eq!(resumed, saved);
        assert_eq!(fake.count(Op::StartSession), 1);
        assert_eq!(fake.file(&checkpoint.file_id).unwrap().content, bytes);
    }

    #[test]
    fn an_expired_session_restarts_under_the_same_id() {
        let fake = FakeDrive::start();
        let drive = fake.client().with_upload_sizes(1024, 256 << 10);
        let bytes = pattern((256 << 10) * 2 + 1);
        let (_dir, path) = temp_file(&bytes);
        fake.fault(Op::Chunk, Fault::PartialChunk(usize::MAX));
        fake.fault(Op::Chunk, Fault::ExpireSession);
        let mut checkpoint = UploadCheckpoint {
            file_id: drive.generate_ids(1).unwrap().remove(0),
            session_uri: None,
        };
        drive
            .upload_file(ROOT_ID, "big.zpk", &path, &mut checkpoint, &mut |_| Ok(()))
            .unwrap();
        assert_eq!(fake.count(Op::StartSession), 2);
        assert_eq!(fake.file(&checkpoint.file_id).unwrap().content, bytes);
        // A completed id is reconciled, not uploaded again.
        let mut again = UploadCheckpoint {
            file_id: checkpoint.file_id.clone(),
            session_uri: None,
        };
        drive
            .upload_file(ROOT_ID, "big.zpk", &path, &mut again, &mut |_| Ok(()))
            .unwrap();
        assert_eq!(fake.count(Op::StartSession), 3);
        assert_eq!(fake.files().len(), 1);
    }

    #[test]
    fn a_cross_origin_session_location_is_refused() {
        let fake = FakeDrive::start();
        fake.use_foreign_session_location(true);
        let drive = fake.client().with_upload_sizes(1024, 256 << 10);
        let (_dir, path) = temp_file(&pattern(4096));
        let mut checkpoint = UploadCheckpoint {
            file_id: drive.generate_ids(1).unwrap().remove(0),
            session_uri: None,
        };
        let result = drive.upload_file(ROOT_ID, "x", &path, &mut checkpoint, &mut |_| Ok(()));
        assert!(
            matches!(result, Err(RemoteError::Protocol(_))),
            "{result:?}"
        );
        assert!(checkpoint.session_uri.is_none());
    }

    #[test]
    fn missing_checksums_in_a_create_response_are_fetched() {
        let fake = FakeDrive::start();
        fake.omit_checksums_on_create(true);
        let drive = fake.client();
        let id = drive.generate_ids(1).unwrap().remove(0);
        let created = drive
            .create_small(ROOT_ID, "a", &id, b"abc", &BTreeMap::new())
            .unwrap();
        assert_eq!(created.size(), Some(3));
        assert_eq!(fake.count(Op::Get), 1);
    }

    #[test]
    fn downloads_resume_truncated_bodies_and_reject_corruption() {
        let fake = FakeDrive::start();
        let bytes = pattern(300_000);
        let id = fake.insert(ROOT_ID, "pack", None, &bytes);
        let drive = fake.client();
        let file = drive.get(&id).unwrap();
        let dir = crate::remote::TestDir::new("download");
        let dest = dir.path().join("pack.partial");
        fake.fault(Op::Media, Fault::TruncateBody(1000));
        fake.fault(Op::Media, Fault::Drop);
        drive.download_to(&file, &dest).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), bytes);
        assert_eq!(fake.count(Op::Media), 3);
        std::fs::remove_file(&dest).unwrap();
        fake.fault(Op::Media, Fault::CorruptBody);
        assert!(matches!(
            drive.download_to(&file, &dest),
            Err(RemoteError::Integrity(_))
        ));
        assert!(!dest.exists());
        fake.fault(Op::Media, Fault::TruncateBody(10));
        assert_eq!(drive.read_range(&id, 5, 100).unwrap(), bytes[5..105]);
    }

    #[test]
    fn an_item_drive_refuses_is_denied_and_never_retried() {
        let fake = FakeDrive::start();
        let id = fake.insert(ROOT_ID, "theirs", None, b"theirs");
        let drive = fake.client();
        fake.set_capabilities(&id, false, false, false);
        let file = drive.get(&id).unwrap();
        assert!(!file.can_edit() && !file.can_trash() && !file.can_download());
        let dir = crate::remote::TestDir::new("denied");
        let result = drive.download_to(&file, &dir.path().join("theirs"));
        assert!(matches!(result, Err(RemoteError::Denied(_))), "{result:?}");
        assert!(matches!(drive.trash(&id), Err(RemoteError::Denied(_))));
        assert_eq!((fake.count(Op::Media), fake.count(Op::Patch)), (1, 1));
        // Items that report nothing allow everything.
        let mine = drive
            .get(&fake.insert(ROOT_ID, "mine", None, b"mine"))
            .unwrap();
        let bare = DriveFile {
            capabilities: None,
            ..mine
        };
        assert!(bare.can_edit() && bare.can_trash() && bare.can_download());
    }

    /// `/dev/full` answers every write with ENOSPC.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_full_disk_fails_a_download_locally_at_once() {
        let fake = FakeDrive::start();
        let id = fake.insert(ROOT_ID, "pack", None, &pattern(4096));
        let drive = fake.client();
        let file = drive.get(&id).unwrap();
        let result = drive.download_to(&file, Path::new("/dev/full"));
        assert!(matches!(result, Err(RemoteError::Local(_))), "{result:?}");
        assert_eq!(fake.count(Op::Media), 1, "a full disk is not retried");
    }

    #[test]
    fn folder_paths_resolve_create_and_refuse_ambiguity() {
        let fake = FakeDrive::start();
        let drive = fake.client();
        let created = drive.resolve_folder_path(ROOT_ID, "a/b/c", true).unwrap();
        let found = drive
            .resolve_folder_path(ROOT_ID, "/a//b/c/", false)
            .unwrap();
        assert_eq!(created.id, found.id);
        assert!(matches!(
            drive.resolve_folder_path(ROOT_ID, "a/x", false),
            Err(RemoteError::NotFound(_))
        ));
        let a = drive.resolve_folder_path(ROOT_ID, "a", false).unwrap();
        fake.insert(&a.id, "b", Some(FOLDER_MIME), b"");
        assert!(matches!(
            drive.resolve_folder_path(ROOT_ID, "a/b", false),
            Err(RemoteError::Conflict(_))
        ));
        assert!(drive.resolve_folder_path(ROOT_ID, "a/../b", true).is_err());
        let folder_id = drive.generate_ids(1).unwrap().remove(0);
        fake.fault(Op::CreateFolder, Fault::CommitThenDrop);
        drive.create_folder(ROOT_ID, "solo", &folder_id).unwrap();
        assert_eq!(
            fake.children(ROOT_ID)
                .iter()
                .filter(|file| file.name == "solo")
                .count(),
            1
        );
    }

    #[test]
    fn app_properties_are_updated_in_place() {
        let fake = FakeDrive::start();
        let id = fake.insert(ROOT_ID, "lease", None, b"{}");
        let drive = fake.client();
        let props = BTreeMap::from([("heartbeat".to_string(), "42".to_string())]);
        let updated = drive.set_app_properties(&id, &props).unwrap();
        assert_eq!(updated.app_properties, props);
    }

    #[test]
    fn content_updates_keep_the_id_and_verify_the_stored_bytes() {
        let fake = FakeDrive::start();
        let drive = fake.client().with_upload_sizes(1024, 256 << 10);
        let (dir, path) = temp_file(b"first");
        let created = drive.create_file(ROOT_ID, "doc.txt", None, &path).unwrap();
        assert_eq!(fake.file(&created.id).unwrap().content, b"first");
        std::fs::write(&path, b"second version").unwrap();
        let updated = drive.update_content(&created.id, &path).unwrap();
        assert_eq!(updated.id, created.id);
        assert_eq!(updated.size(), Some(14));
        let stored = fake.file(&created.id).unwrap();
        assert_eq!(stored.content, b"second version");
        assert_eq!((stored.name.as_str(), stored.version), ("doc.txt", 2));
        assert_eq!(fake.count(Op::UpdateMedia), 1);

        let large = pattern((1 << 20) + 5);
        std::fs::write(&path, &large).unwrap();
        fake.fault(Op::Chunk, Fault::PartialChunk(700));
        fake.fault(Op::Chunk, Fault::Drop);
        fake.fault(Op::Chunk, Fault::ExpireSession);
        let updated = drive.update_content(&created.id, &path).unwrap();
        assert_eq!(updated.size(), Some(large.len() as u64));
        assert_eq!(fake.file(&created.id).unwrap().content, large);
        assert_eq!(fake.count(Op::UpdateSession), 2);
        assert_eq!(fake.files().len(), 1);
        assert!(matches!(
            drive.update_content("missing-id", &path),
            Err(RemoteError::NotFound(_))
        ));
        std::os::unix::fs::symlink(&path, dir.path().join("link")).unwrap();
        assert!(
            drive
                .update_content(&created.id, &dir.path().join("link"))
                .is_err()
        );
        assert_eq!(fake.file(&created.id).unwrap().content, large);
    }

    #[test]
    fn creates_under_a_pregenerated_id_are_idempotent() {
        let fake = FakeDrive::start();
        let drive = fake.client().with_upload_sizes(1024, 256 << 10);
        let (_dir, path) = temp_file(b"payload");
        let id = drive.generate_ids(1).unwrap().remove(0);
        fake.fault(Op::Multipart, Fault::CommitThenDrop);
        let created = drive
            .create_file(ROOT_ID, "a.txt", Some(&id), &path)
            .unwrap();
        assert_eq!(created.id, id);
        let again = drive
            .create_file(ROOT_ID, "a.txt", Some(&id), &path)
            .unwrap();
        assert_eq!(again.id, id);
        assert_eq!(fake.files().len(), 1);

        let large = pattern((1 << 20) + 9);
        std::fs::write(&path, &large).unwrap();
        let id = drive.generate_ids(1).unwrap().remove(0);
        fake.fault(Op::Chunk, Fault::CommitThenDrop);
        let created = drive
            .create_file(ROOT_ID, "b.bin", Some(&id), &path)
            .unwrap();
        assert_eq!(fake.file(&created.id).unwrap().content, large);
        let again = drive
            .create_file(ROOT_ID, "b.bin", Some(&id), &path)
            .unwrap();
        assert_eq!(again.id, id);
        std::fs::write(&path, b"other").unwrap();
        assert!(matches!(
            drive.create_file(ROOT_ID, "b.bin", Some(&id), &path),
            Err(RemoteError::Conflict(_))
        ));
        assert_eq!(fake.files().len(), 2);
    }

    #[test]
    fn a_source_changed_mid_upload_never_completes_the_upload() {
        let fake = FakeDrive::start();
        let drive = fake.client().with_upload_sizes(1024, 256 << 10);
        let (_dir, path) = temp_file(b"old");
        let created = drive
            .create_file(ROOT_ID, "moving.bin", None, &path)
            .unwrap();
        let first = pattern(1 << 20);
        std::fs::write(&path, &first).unwrap();
        fake.hold(crate::remote::fake::Hold {
            op: Op::Chunk,
            suffix: "moving.bin",
            skip: 1,
            commit: false,
        });
        let result = std::thread::scope(|scope| {
            let upload = scope.spawn(|| drive.update_content(&created.id, &path));
            let deadline = Instant::now() + Duration::from_secs(20);
            while fake.held() == 0 && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
            assert_eq!(fake.held(), 1);
            let mut changed = first.clone();
            changed[(1 << 20) - 1] ^= 0xff;
            std::thread::sleep(Duration::from_millis(20));
            std::fs::write(&path, &changed).unwrap();
            fake.release_held();
            upload.join().unwrap()
        });
        assert!(
            matches!(&result, Err(RemoteError::Local(message)) if message.contains("changed while uploading")),
            "{result:?}"
        );
        assert_eq!(fake.file(&created.id).unwrap().content, b"old");
    }

    #[test]
    fn metadata_updates_rename_and_move_but_never_into_a_descendant() {
        let fake = FakeDrive::start();
        let drive = fake.client();
        let a = fake.insert(ROOT_ID, "a", Some(FOLDER_MIME), b"");
        let b = fake.insert(&a, "b", Some(FOLDER_MIME), b"");
        let file = fake.insert(&a, "f.txt", None, b"x");
        let moved = drive
            .update_metadata(&file, Some("g.txt"), Some(&b), Some(&a))
            .unwrap();
        assert_eq!(moved.name, "g.txt");
        assert_eq!(moved.parents, vec![b.clone()]);
        let renamed = drive
            .update_metadata(&file, Some("h.txt"), None, None)
            .unwrap();
        assert_eq!(
            (renamed.name.as_str(), renamed.parents.clone()),
            ("h.txt", vec![b.clone()])
        );
        assert!(
            drive
                .update_metadata(&a, None, Some(&b), Some(ROOT_ID))
                .is_err()
        );
        assert!(drive.update_metadata(&file, Some(""), None, None).is_err());
        assert_eq!(
            fake.file(&a).unwrap().parents,
            vec![ROOT_REAL_ID.to_string()]
        );
    }

    #[test]
    fn the_changes_feed_pages_through_every_change_once_per_file() {
        let fake = FakeDrive::start();
        let drive = fake.client();
        let start = drive.changes_start_token().unwrap();
        let folder = fake.insert(ROOT_ID, "dir", Some(FOLDER_MIME), b"");
        let kept = fake.insert(&folder, "kept.txt", None, b"1");
        fake.update_foreign(&kept, b"22");
        fake.rename_foreign(&kept, "renamed.txt");
        let binned = fake.insert(&folder, "binned.txt", None, b"3");
        let (_dir, path) = temp_file(b"4");
        let doomed = drive
            .create_file(&folder, "doomed.txt", None, &path)
            .unwrap();
        drive.trash(&binned).unwrap();
        fake.delete_foreign(&doomed.id);
        fake.set_page_size(2);
        let mut token = start;
        let mut changes = Vec::new();
        let next_start = loop {
            let page = drive.changes_page(&token).unwrap();
            assert!(page.changes.len() <= 2);
            changes.extend(page.changes);
            match (page.next_page_token, page.new_start_page_token) {
                (Some(next), None) => token = next,
                (None, Some(start)) => break start,
                other => panic!("bad continuation {other:?}"),
            }
        };
        let ids: Vec<&str> = changes
            .iter()
            .map(|change| change.file_id.as_str())
            .collect();
        assert_eq!(
            ids,
            vec![
                folder.as_str(),
                kept.as_str(),
                binned.as_str(),
                doomed.id.as_str()
            ]
        );
        let kept_change = changes[1].file.as_ref().unwrap();
        assert_eq!(kept_change.name, "renamed.txt");
        assert_eq!(kept_change.size(), Some(2));
        assert_eq!(kept_change.version.as_deref(), Some("3"));
        assert!(kept_change.modified_time.is_some());
        assert!(changes[2].file.as_ref().unwrap().trashed);
        assert!(changes[3].removed && changes[3].file.is_none());
        let names: Vec<String> = drive
            .list(&folder, false)
            .unwrap()
            .into_iter()
            .map(|file| file.name)
            .collect();
        assert_eq!(names, vec!["renamed.txt".to_string()]);
        let idle = drive.changes_page(&next_start).unwrap();
        assert!(idle.changes.is_empty());
        assert_eq!(idle.new_start_page_token, Some(next_start));
        assert!(drive.changes_page("").is_err());
        assert!(drive.changes_page("not a token").is_err());
    }

    #[test]
    fn every_operation_label_has_its_telemetry_class() {
        let source = include_str!("gdrive.rs");
        let code = &source[..source.find("\nmod tests {").expect("test module")];
        let expected = [
            ("read account", RequestClass::About),
            ("read file metadata", RequestClass::Get),
            ("list folder", RequestClass::List),
            ("find marked folders", RequestClass::List),
            ("generate file ids", RequestClass::Other),
            ("create folder", RequestClass::Create),
            ("upload file", RequestClass::Upload),
            ("start resumable upload", RequestClass::Upload),
            ("query resumable upload", RequestClass::Upload),
            ("upload chunk", RequestClass::Upload),
            ("download file", RequestClass::Download),
            ("update file properties", RequestClass::Update),
            ("update file content", RequestClass::Upload),
            ("update file metadata", RequestClass::Update),
            ("read changes start token", RequestClass::Changes),
            ("list changes", RequestClass::Changes),
            ("move to the bin", RequestClass::Trash),
            ("delete file permanently", RequestClass::Trash),
        ];
        for (label, class) in expected {
            assert!(
                code.contains(&format!("\"{label}\"")),
                "{label:?} is no longer an operation label"
            );
            assert_eq!(request_class(label), class, "{label:?}");
        }
    }

    #[test]
    fn full_jitter_stays_within_the_capped_ceiling() {
        let policy = RetryPolicy::PRODUCTION;
        for attempt in 0..20 {
            assert!(policy.delay(attempt) <= policy.cap);
        }
        assert!(policy.delay(0) <= policy.base);
    }

    #[test]
    fn a_bounded_policy_keeps_the_pacing_and_never_widens_the_budget() {
        let policy = RetryPolicy::PRODUCTION.bounded(3, Duration::from_secs(4));
        assert_eq!(policy.attempts, 3);
        assert_eq!(policy.cap, Duration::from_secs(4));
        assert_eq!(policy.base, RetryPolicy::PRODUCTION.base);
        assert_eq!(
            policy.write_interval,
            RetryPolicy::PRODUCTION.write_interval
        );
        let tighter = policy.bounded(10, Duration::from_secs(64));
        assert_eq!(tighter.attempts, 3);
        assert_eq!(tighter.cap, Duration::from_secs(4));
    }

    #[test]
    fn operation_deadline_bounds_stalled_request_regardless_of_attempt_budget() {
        let fake = FakeDrive::start();
        fake.set_delay(Some(Duration::from_secs(5)));
        let mut policy = FakeDrive::fast_policy();
        policy.attempts = 10;
        let mut drive = GoogleDrive::with_endpoint(fake.base_url(), fake.tokens(), policy);
        drive.set_deadline(Some(Instant::now() + Duration::from_millis(350)));

        let started = Instant::now();
        let result = drive.list(ROOT_ID, false);
        let elapsed = started.elapsed();
        assert!(matches!(result, Err(RemoteError::Network(_))), "{result:?}");
        assert!(
            elapsed < Duration::from_secs(2),
            "stalled request took {elapsed:?}"
        );
        assert_eq!(fake.count(Op::List), 1);

        // Clearing the deadline and delay restores normal requests.
        fake.set_delay(None);
        drive.set_deadline(None);
        assert!(drive.list(ROOT_ID, false).unwrap().is_empty());
    }

    #[test]
    fn operation_deadline_caps_retries_and_spans_multiple_calls() {
        let fake = FakeDrive::start();
        fake.set_delay(Some(Duration::from_millis(120)));
        let mut policy = FakeDrive::fast_policy();
        policy.attempts = 10;
        for _ in 0..policy.attempts {
            fake.fault(Op::List, Fault::Status(503, "backendError"));
        }
        let mut drive = GoogleDrive::with_endpoint(fake.base_url(), fake.tokens(), policy);
        drive.set_deadline(Some(Instant::now() + Duration::from_millis(350)));

        let started = Instant::now();
        let result = drive.list(ROOT_ID, false);
        let elapsed = started.elapsed();
        assert!(matches!(result, Err(RemoteError::Network(_))), "{result:?}");
        assert!(elapsed < Duration::from_secs(2), "took {elapsed:?}");
        let attempts_used = fake.count(Op::List);
        assert!(
            attempts_used > 0 && attempts_used < policy.attempts as usize,
            "expected deadline to stop retries before attempt budget, got {attempts_used}"
        );

        // A follow-up call under the same expired deadline fails at once with no HTTP traffic.
        let follow_up_start = Instant::now();
        let second = drive.get(ROOT_ID);
        assert!(matches!(second, Err(RemoteError::Network(_))), "{second:?}");
        assert!(follow_up_start.elapsed() < Duration::from_millis(100));
        assert_eq!(fake.count(Op::Get), 0);
    }

    #[test]
    fn operation_deadline_bounds_download_body_and_resumable_upload() {
        let fake = FakeDrive::start();
        let bytes = pattern(4096);
        let id = fake.insert(ROOT_ID, "slow.zpk", None, &bytes);
        let mut drive = fake.client().with_upload_sizes(1024, 256 << 10);
        let file = drive.get(&id).unwrap();

        // Stalled response body during download_to.
        let dir = crate::remote::TestDir::new("deadline-download");
        let dest = dir.path().join("slow.zpk");
        fake.fault(Op::Media, Fault::DelayBody(Duration::from_secs(5)));
        drive.set_deadline(Some(Instant::now() + Duration::from_millis(350)));
        let started = Instant::now();
        let download = drive.download_to(&file, &dest);
        assert!(
            matches!(download, Err(RemoteError::Network(_))),
            "{download:?}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "download_to took {:?}",
            started.elapsed()
        );

        // Stalled chunk during send_session.
        drive.set_deadline(None);
        let upload_bytes = pattern((256 << 10) + 17);
        let (_dir, source) = temp_file(&upload_bytes);
        let mut checkpoint = UploadCheckpoint {
            file_id: drive.generate_ids(1).unwrap().remove(0),
            session_uri: None,
        };
        fake.fault(Op::Chunk, Fault::Delay(Duration::from_secs(5)));
        drive.set_deadline(Some(Instant::now() + Duration::from_millis(350)));
        let started = Instant::now();
        let upload =
            drive.upload_file(ROOT_ID, "up.zpk", &source, &mut checkpoint, &mut |_| Ok(()));
        assert!(matches!(upload, Err(RemoteError::Network(_))), "{upload:?}");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "upload_file took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn resumable_create_and_update_validate_checkpoint_stamp_md5_and_origin() {
        let fake = FakeDrive::start();
        let drive = fake.client().with_upload_sizes(1024, 256 << 10);
        let bytes = pattern(1 << 20);
        let (_dir, path) = temp_file(&bytes);
        let id = drive.generate_ids(1).unwrap().remove(0);

        // Let chunk 0 land, then exhaust retries on chunk 1 so the checkpoint persists.
        fake.fault(Op::Chunk, Fault::PartialChunk(usize::MAX));
        for _ in 0..FakeDrive::fast_policy().attempts {
            fake.fault(Op::Chunk, Fault::Drop);
        }
        let mut saved: Option<SessionCheckpoint> = None;
        let first = drive.create_file_resumable(
            ROOT_ID,
            "resumed.bin",
            Some(&id),
            &path,
            None,
            &mut |checkpoint| {
                saved = Some(checkpoint.clone());
                Ok(())
            },
        );
        assert!(matches!(first, Err(RemoteError::Network(_))), "{first:?}");
        let saved = saved.expect("checkpoint persisted before first chunk");
        assert!(saved.session_uri.is_some());
        assert_eq!(fake.count(Op::StartSession), 1);

        // Same stamp + inode, different md5 => stale checkpoint is discarded.
        let mut wrong_md5 = saved.clone();
        wrong_md5.md5 = "0".repeat(32);
        let mut events = Vec::new();
        let created = drive
            .create_file_resumable(
                ROOT_ID,
                "resumed.bin",
                Some(&id),
                &path,
                Some(wrong_md5),
                &mut |checkpoint| {
                    events.push(checkpoint.session_uri.clone());
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(created.id, id);
        assert_eq!(fake.count(Op::StartSession), 2);
        assert_eq!(events.len(), 2, "cleared stale then persisted fresh");
        assert!(events[0].is_none());
        assert!(events[1].is_some());

        // Foreign-origin session_uri on update is discarded instead of called.
        let v2 = pattern((1 << 20) + 3);
        std::fs::write(&path, &v2).unwrap();
        let (_, stamp, md5) = open_source(&path).unwrap();
        let foreign = SessionCheckpoint {
            file_id: id.clone(),
            session_uri: Some("http://203.0.113.9/upload/drive/v3/files?upload_id=evil".into()),
            size: stamp.size,
            mtime_ns: stamp.mtime_ns(),
            inode: stamp.inode,
            md5: super::super::hex(&md5),
        };
        let mut update_events = Vec::new();
        let updated = drive
            .update_content_resumable(&id, &path, Some(foreign), &mut |checkpoint| {
                update_events.push(checkpoint.session_uri.clone());
                Ok(())
            })
            .unwrap();
        assert_eq!(updated.id, id);
        assert_eq!(fake.count(Op::UpdateSession), 1);
        assert_eq!(fake.file(&id).unwrap().content, v2);
        assert_eq!(update_events.len(), 2);
        assert!(update_events[0].is_none());
        assert!(update_events[1].is_some());
    }

    #[test]
    fn tls_provider_offers_x25519_mlkem768_and_agent_config_builds() {
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        assert!(
            provider
                .kx_groups
                .iter()
                .any(|group| group.name() == rustls::NamedGroup::X25519MLKEM768),
            "default aws-lc-rs provider should offer X25519MLKEM768"
        );
        assert_eq!(
            provider.kx_groups.first().map(|group| group.name()),
            Some(rustls::NamedGroup::X25519MLKEM768),
            "prefer-post-quantum should place X25519MLKEM768 first"
        );
        let _agent = http_agent_config().build().new_agent();
        let _deadline_agent = http_agent_with_deadline(Arc::new(Mutex::new(None)));
    }

    struct RecordingListener {
        addr: std::net::SocketAddr,
        hits: Arc<std::sync::atomic::AtomicUsize>,
        stop: Arc<std::sync::atomic::AtomicBool>,
        handle: Option<std::thread::JoinHandle<()>>,
    }

    impl RecordingListener {
        fn start() -> Self {
            let listener =
                std::net::TcpListener::bind("127.0.0.1:0").expect("bind recording listener");
            let addr = listener.local_addr().expect("recording listener addr");
            let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let (thread_hits, thread_stop) = (Arc::clone(&hits), Arc::clone(&stop));
            let handle = std::thread::spawn(move || {
                for stream in listener.incoming() {
                    if thread_stop.load(std::sync::atomic::Ordering::SeqCst) {
                        break;
                    }
                    let Ok(stream) = stream else { continue };
                    thread_hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let _ = stream.shutdown(std::net::Shutdown::Both);
                }
            });
            Self {
                addr,
                hits,
                stop,
                handle: Some(handle),
            }
        }

        fn url(&self) -> String {
            format!("http://{}", self.addr)
        }

        fn hits(&self) -> usize {
            self.hits.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl Drop for RecordingListener {
        fn drop(&mut self) {
            self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
            let _ = std::net::TcpStream::connect(self.addr);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    type ChunkInterceptor = Arc<dyn Fn(&str, &str, Option<&str>) -> Option<Vec<u8>> + Send + Sync>;

    struct ChunkInterceptProxy {
        addr: std::net::SocketAddr,
        stop: Arc<std::sync::atomic::AtomicBool>,
        handle: Option<std::thread::JoinHandle<()>>,
    }

    impl ChunkInterceptProxy {
        fn start(upstream_url: &str, intercept: ChunkInterceptor) -> Self {
            let upstream = upstream_url
                .strip_prefix("http://")
                .expect("http upstream")
                .to_string();
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind proxy");
            let addr = listener.local_addr().expect("proxy addr");
            let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let thread_stop = Arc::clone(&stop);
            let handle = std::thread::spawn(move || {
                for stream in listener.incoming() {
                    if thread_stop.load(std::sync::atomic::Ordering::SeqCst) {
                        break;
                    }
                    let Ok(stream) = stream else { continue };
                    let upstream = upstream.clone();
                    let intercept = Arc::clone(&intercept);
                    std::thread::spawn(move || {
                        Self::serve(stream, &upstream, &intercept);
                    });
                }
            });
            Self {
                addr,
                stop,
                handle: Some(handle),
            }
        }

        fn url(&self) -> String {
            format!("http://{}", self.addr)
        }

        fn serve(
            mut client: std::net::TcpStream,
            upstream_addr: &str,
            intercept: &ChunkInterceptor,
        ) {
            use std::io::BufRead;

            let _ = client.set_read_timeout(Some(Duration::from_secs(30)));
            let Ok(cloned) = client.try_clone() else {
                return;
            };
            let mut reader = std::io::BufReader::new(cloned);
            let mut raw_head = Vec::new();
            let mut request_line = String::new();
            if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
                return;
            }
            raw_head.extend_from_slice(request_line.as_bytes());
            let mut parts = request_line.split_whitespace();
            let method = parts.next().unwrap_or_default().to_string();
            let target = parts.next().unwrap_or_default().to_string();
            let mut content_length = 0usize;
            let mut content_range = None;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                raw_head.extend_from_slice(line.as_bytes());
                if line == "\r\n" || line == "\n" {
                    break;
                }
                if let Some((name, value)) = line.split_once(':') {
                    let name = name.trim();
                    let value = value.trim();
                    if name.eq_ignore_ascii_case("content-length") {
                        content_length = value.parse().unwrap_or(0);
                    } else if name.eq_ignore_ascii_case("content-range") {
                        content_range = Some(value.to_string());
                    }
                }
            }
            let mut body = vec![0u8; content_length];
            if content_length > 0 && reader.read_exact(&mut body).is_err() {
                return;
            }
            if let Some(reply) = intercept(&method, &target, content_range.as_deref()) {
                let _ = client.write_all(&reply);
                let _ = client.flush();
                return;
            }
            let Ok(mut upstream) = std::net::TcpStream::connect(upstream_addr) else {
                return;
            };
            let _ = upstream.set_read_timeout(Some(Duration::from_secs(30)));
            if upstream.write_all(&raw_head).is_err()
                || upstream.write_all(&body).is_err()
                || upstream.flush().is_err()
            {
                return;
            }
            let _ = std::io::copy(&mut upstream, &mut client);
            let _ = client.flush();
        }
    }

    impl Drop for ChunkInterceptProxy {
        fn drop(&mut self) {
            self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
            let _ = std::net::TcpStream::connect(self.addr);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    fn retry_after_429_response(seconds: u64) -> Vec<u8> {
        let body = r#"{"error":{"code":429,"message":"rate limit","errors":[{"reason":"rateLimitExceeded","message":"rate limit"}]}}"#;
        format!(
            "HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json; charset=UTF-8\r\nRetry-After: {seconds}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    #[test]
    fn upload_file_discards_foreign_origin_and_http_mismatch_sessions() {
        let fake = FakeDrive::start();
        let foreign = RecordingListener::start();
        let drive = fake.client().with_upload_sizes(1024, 256 << 10);
        let bytes = pattern((256 << 10) + 17);
        let (_dir, path) = temp_file(&bytes);

        // Foreign-origin session_uri on GoogleDrive::upload_file is cleared,
        // never contacted, replaced with a fresh same-origin session, and completed.
        let mut checkpoint = UploadCheckpoint {
            file_id: drive.generate_ids(1).unwrap().remove(0),
            session_uri: Some(format!(
                "{}/upload/drive/v3/files?uploadType=resumable&upload_id=evil",
                foreign.url()
            )),
        };
        let mut persisted = Vec::new();
        let created = drive
            .upload_file(
                ROOT_ID,
                "foreign.zpk",
                &path,
                &mut checkpoint,
                &mut |checkpoint| {
                    persisted.push(checkpoint.session_uri.clone());
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(created.id, checkpoint.file_id);
        assert_eq!(foreign.hits(), 0, "foreign listener must receive zero hits");
        assert_eq!(persisted.len(), 2, "cleared foreign then persisted fresh");
        assert!(persisted[0].is_none());
        assert!(
            persisted[1]
                .as_deref()
                .is_some_and(|uri| uri.starts_with(fake.base_url())),
            "expected same-origin session, got {:?}",
            persisted[1]
        );
        assert_eq!(checkpoint.session_uri, persisted[1]);
        assert_eq!(fake.count(Op::StartSession), 1);
        assert_eq!(fake.file(&checkpoint.file_id).unwrap().content, bytes);

        // RemoteProvider::upload_file does not misclassify a discarded foreign
        // session_uri as resumed (so it skips the post-resume metadata Get).
        let mut provider_checkpoint = UploadCheckpoint {
            file_id: drive.generate_ids(1).unwrap().remove(0),
            session_uri: Some(format!(
                "{}/upload/drive/v3/files?uploadType=resumable&upload_id=evil2",
                foreign.url()
            )),
        };
        let mut provider_persisted = Vec::new();
        let uploaded = RemoteProvider::upload_file(
            &drive,
            ROOT_ID,
            "foreign-provider.zpk",
            &path,
            &mut provider_checkpoint,
            &mut |checkpoint| {
                provider_persisted.push(checkpoint.session_uri.clone());
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(uploaded.id, provider_checkpoint.file_id);
        assert_eq!(foreign.hits(), 0);
        assert_eq!(
            fake.count(Op::Get),
            0,
            "discarded foreign session must not be treated as resumed"
        );
        assert_eq!(provider_persisted.len(), 2);
        assert!(provider_persisted[0].is_none());
        assert!(
            provider_persisted[1]
                .as_deref()
                .is_some_and(|uri| uri.starts_with(fake.base_url()))
        );
        assert_eq!(
            fake.file(&provider_checkpoint.file_id).unwrap().content,
            bytes
        );

        // An https:// GoogleDrive rejects plaintext http:// both via same_origin
        // on persisted checkpoints and via https_only defense-in-depth on its agent.
        let tls_fake = FakeDrive::start();
        let tls_server = crate::remote::tls_tests::TlsServer::start(
            crate::remote::tls_tests::Supports::PostQuantum,
            Some(tls_fake.base_url()),
        );
        tls_fake.set_front(tls_server.url());
        let policy = TlsPolicy::required().trusting(tls_server.root());
        let raw_https = GoogleDrive::with_endpoint(
            &tls_server.url(),
            tls_fake.tokens(),
            FakeDrive::fast_policy(),
        );
        assert!(matches!(
            raw_https.agent.get(&foreign.url()).call(),
            Err(ureq::Error::RequireHttpsOnly(_))
        ));
        let https_drive = tls_server
            .drive(&tls_fake, &policy)
            .with_upload_sizes(1024, 256 << 10);
        assert!(matches!(
            https_drive.agent.get(&foreign.url()).call(),
            Err(ureq::Error::RequireHttpsOnly(_))
        ));
        assert_eq!(foreign.hits(), 0);

        let downgrade_uri = format!(
            "{}/upload/drive/v3/files?uploadType=resumable&upload_id=downgrade",
            tls_server.url().replacen("https://", "http://", 1)
        );
        let mut tls_checkpoint = UploadCheckpoint {
            file_id: https_drive.generate_ids(1).unwrap().remove(0),
            session_uri: Some(downgrade_uri),
        };
        let mut tls_persisted = Vec::new();
        let tls_created = https_drive
            .upload_file(
                ROOT_ID,
                "https-only.zpk",
                &path,
                &mut tls_checkpoint,
                &mut |checkpoint| {
                    tls_persisted.push(checkpoint.session_uri.clone());
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(tls_created.id, tls_checkpoint.file_id);
        assert_eq!(tls_persisted.len(), 2);
        assert!(tls_persisted[0].is_none());
        assert!(
            tls_persisted[1]
                .as_deref()
                .is_some_and(|uri| uri.starts_with(&tls_server.url())),
            "expected https same-origin session, got {:?}",
            tls_persisted[1]
        );
        assert_eq!(tls_fake.count(Op::StartSession), 1);
        assert_eq!(
            tls_fake.file(&tls_checkpoint.file_id).unwrap().content,
            bytes
        );
        assert_eq!(foreign.hits(), 0);
    }

    #[test]
    fn resumable_upload_refreshes_revoked_tokens_across_multiple_chunks() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let fake = Arc::new(FakeDrive::start());
        let revoked_chunk0 = Arc::new(AtomicBool::new(false));
        let revoked_chunk1 = Arc::new(AtomicBool::new(false));
        let revocations = Arc::new(AtomicUsize::new(0));
        let proxy = {
            let fake_for_proxy = Arc::clone(&fake);
            let revoked_chunk0 = Arc::clone(&revoked_chunk0);
            let revoked_chunk1 = Arc::clone(&revoked_chunk1);
            let revocations = Arc::clone(&revocations);
            ChunkInterceptProxy::start(
                fake.base_url(),
                Arc::new(move |method, _target, content_range| {
                    if method == "PUT"
                        && let Some(range) = content_range
                        && ((range.starts_with("bytes 0-")
                            && !revoked_chunk0.swap(true, Ordering::SeqCst))
                            || (range.starts_with("bytes 262144-")
                                && !revoked_chunk1.swap(true, Ordering::SeqCst)))
                    {
                        fake_for_proxy.revoke_tokens();
                        revocations.fetch_add(1, Ordering::SeqCst);
                    }
                    None
                }),
            )
        };
        fake.set_front(proxy.url());
        let drive =
            GoogleDrive::with_endpoint(&proxy.url(), fake.tokens(), FakeDrive::fast_policy())
                .with_upload_sizes(1024, 256 << 10);
        let bytes = pattern(2 * (256 << 10) + 17);
        let (_dir, path) = temp_file(&bytes);
        let mut checkpoint = UploadCheckpoint {
            file_id: drive.generate_ids(1).unwrap().remove(0),
            session_uri: None,
        };
        let created = drive
            .upload_file(
                ROOT_ID,
                "multi-auth.zpk",
                &path,
                &mut checkpoint,
                &mut |_| Ok(()),
            )
            .unwrap();
        assert_eq!(created.size(), Some(bytes.len() as u64));
        assert_eq!(fake.file(&checkpoint.file_id).unwrap().content, bytes);
        assert_eq!(revocations.load(Ordering::SeqCst), 2);
        assert_eq!(fake.count(Op::Chunk), 5);
        assert_eq!(fake.count(Op::QuerySession), 3);
    }

    #[test]
    fn resumable_upload_chunk_401_refreshes_once_even_with_single_attempt_policy() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let fake = Arc::new(FakeDrive::start());
        let revoked_once = Arc::new(AtomicBool::new(false));
        let proxy = {
            let fake_for_proxy = Arc::clone(&fake);
            let revoked_once = Arc::clone(&revoked_once);
            ChunkInterceptProxy::start(
                fake.base_url(),
                Arc::new(move |method, _target, content_range| {
                    if method == "PUT"
                        && content_range.is_some_and(|range| range.starts_with("bytes 0-"))
                        && !revoked_once.swap(true, Ordering::SeqCst)
                    {
                        fake_for_proxy.revoke_tokens();
                    }
                    None
                }),
            )
        };
        fake.set_front(proxy.url());
        let policy = RetryPolicy {
            base: Duration::from_secs(10),
            cap: Duration::from_secs(10),
            attempts: 1,
            min_interval: Duration::ZERO,
            burst: 1,
            write_interval: Duration::ZERO,
        };
        let drive = GoogleDrive::with_endpoint(&proxy.url(), fake.tokens(), policy)
            .with_upload_sizes(1024, 256 << 10);
        let bytes = pattern((256 << 10) + 17);
        let (_dir, path) = temp_file(&bytes);
        let mut checkpoint = UploadCheckpoint {
            file_id: drive.generate_ids(1).unwrap().remove(0),
            session_uri: None,
        };
        let started = Instant::now();
        let created = drive
            .upload_file(
                ROOT_ID,
                "single-attempt-auth.zpk",
                &path,
                &mut checkpoint,
                &mut |_| Ok(()),
            )
            .unwrap();
        let elapsed = started.elapsed();
        assert_eq!(created.size(), Some(bytes.len() as u64));
        assert_eq!(fake.file(&checkpoint.file_id).unwrap().content, bytes);
        assert!(revoked_once.load(Ordering::SeqCst));
        assert!(
            elapsed < Duration::from_secs(2),
            "401 refresh must not sleep retry backoff, took {elapsed:?}"
        );
        assert_eq!(fake.count(Op::Chunk), 3);
        assert_eq!(fake.count(Op::QuerySession), 2);

        // Two consecutive 401s on the same chunk still fail with RemoteError::Auth.
        fake.fault(Op::Chunk, Fault::Status(401, "authError"));
        fake.fault(Op::Chunk, Fault::Status(401, "authError"));
        let mut second = UploadCheckpoint {
            file_id: drive.generate_ids(1).unwrap().remove(0),
            session_uri: None,
        };
        let rejected =
            drive.upload_file(ROOT_ID, "double-401.zpk", &path, &mut second, &mut |_| {
                Ok(())
            });
        assert!(
            matches!(rejected, Err(RemoteError::Auth(_))),
            "{rejected:?}"
        );
    }

    #[test]
    fn resumable_upload_chunk_429_honors_bounded_retry_after() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let bytes = pattern((256 << 10) + 17);
        let (_dir, path) = temp_file(&bytes);

        // Large Retry-After overrides tiny policy.base and is bounded by policy.cap.
        let fake = FakeDrive::start();
        let throttled = Arc::new(AtomicBool::new(false));
        let proxy = {
            let throttled = Arc::clone(&throttled);
            ChunkInterceptProxy::start(
                fake.base_url(),
                Arc::new(move |method, _target, content_range| {
                    if method == "PUT"
                        && content_range.is_some_and(|range| range.starts_with("bytes 0-"))
                        && !throttled.swap(true, Ordering::SeqCst)
                    {
                        return Some(retry_after_429_response(60));
                    }
                    None
                }),
            )
        };
        fake.set_front(proxy.url());
        let capped_policy = RetryPolicy {
            base: Duration::from_millis(1),
            cap: Duration::from_millis(250),
            attempts: 3,
            min_interval: Duration::ZERO,
            burst: 1,
            write_interval: Duration::ZERO,
        };
        let drive = GoogleDrive::with_endpoint(&proxy.url(), fake.tokens(), capped_policy)
            .with_upload_sizes(1024, 256 << 10);
        let mut checkpoint = UploadCheckpoint {
            file_id: drive.generate_ids(1).unwrap().remove(0),
            session_uri: None,
        };
        let started = Instant::now();
        let created = drive
            .upload_file(
                ROOT_ID,
                "retry-after-capped.zpk",
                &path,
                &mut checkpoint,
                &mut |_| Ok(()),
            )
            .unwrap();
        let elapsed = started.elapsed();
        assert_eq!(created.size(), Some(bytes.len() as u64));
        assert_eq!(fake.file(&checkpoint.file_id).unwrap().content, bytes);
        assert!(throttled.load(Ordering::SeqCst));
        assert!(
            elapsed >= Duration::from_millis(200),
            "expected Retry-After delay capped at 250ms, elapsed {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "expected Retry-After to be capped at 250ms rather than 60s, elapsed {elapsed:?}"
        );
        assert_eq!(fake.count(Op::QuerySession), 2);

        // Retry-After below policy.cap sleeps the server delay without jumping to cap.
        let fake2 = FakeDrive::start();
        let throttled2 = Arc::new(AtomicBool::new(false));
        let proxy2 = {
            let throttled2 = Arc::clone(&throttled2);
            ChunkInterceptProxy::start(
                fake2.base_url(),
                Arc::new(move |method, _target, content_range| {
                    if method == "PUT"
                        && content_range.is_some_and(|range| range.starts_with("bytes 0-"))
                        && !throttled2.swap(true, Ordering::SeqCst)
                    {
                        return Some(retry_after_429_response(1));
                    }
                    None
                }),
            )
        };
        fake2.set_front(proxy2.url());
        let uncapped_policy = RetryPolicy {
            base: Duration::from_millis(1),
            cap: Duration::from_secs(5),
            attempts: 3,
            min_interval: Duration::ZERO,
            burst: 1,
            write_interval: Duration::ZERO,
        };
        let drive2 = GoogleDrive::with_endpoint(&proxy2.url(), fake2.tokens(), uncapped_policy)
            .with_upload_sizes(1024, 256 << 10);
        let mut checkpoint2 = UploadCheckpoint {
            file_id: drive2.generate_ids(1).unwrap().remove(0),
            session_uri: None,
        };
        let started = Instant::now();
        let created2 = drive2
            .upload_file(
                ROOT_ID,
                "retry-after-1s.zpk",
                &path,
                &mut checkpoint2,
                &mut |_| Ok(()),
            )
            .unwrap();
        let elapsed = started.elapsed();
        assert_eq!(created2.size(), Some(bytes.len() as u64));
        assert_eq!(fake2.file(&checkpoint2.file_id).unwrap().content, bytes);
        assert!(throttled2.load(Ordering::SeqCst));
        assert!(
            elapsed >= Duration::from_millis(900),
            "expected 1s Retry-After delay, elapsed {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_secs(3),
            "expected 1s Retry-After rather than 5s cap, elapsed {elapsed:?}"
        );
        assert_eq!(fake2.count(Op::QuerySession), 2);
    }
}
