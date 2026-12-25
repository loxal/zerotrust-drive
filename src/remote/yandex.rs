// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! Yandex Disk REST API v1 client for append-only encrypted store replication.
//!
//! Uses `https://cloud-api.yandex.net/v1/disk` (never WebDAV) over the shared
//! `aws-lc-rs` hybrid-PQC `ureq` TLS stack from [`super::gdrive`]. Immutable
//! packs and root records upload with `overwrite=false`, mapping HTTP 409
//! conflicts on differing content cleanly to [`RemoteError::Conflict`] while
//! reconciling identical content idempotently after ambiguous failures.
//! Because Yandex Disk upload `PUT`s may answer `202 Accepted` before the
//! object is moved into Disk, every upload confirms the resource's size and
//! MD5 via `GET /v1/disk/resources` before returning.

use std::collections::{BTreeMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde::de::DeserializeOwned;
use ureq::http::Response;
use ureq::{Body, SendBody};

use super::format::valid_yandex_path;
use super::gdrive::{
    AccountInfo, Pacer, TokenSource, header, http_agent_with_deadline,
    http_agent_with_deadline_for, request_class, retry_after, token_status,
};
use super::provider::{
    ProviderCapabilities, RemoteFile, RemoteProvider, RetryPolicy, UploadCheckpoint,
};
use super::tls::{self, TlsPolicy};
use super::{RemoteError, form_encode, md5_bytes, md5_open, read_private_file, unhex};
use crate::telemetry::{self, RequestClass};

pub(crate) const YANDEX_API: &str = "https://cloud-api.yandex.net";
pub(crate) const YANDEX_AUTH_URL: &str = "https://oauth.yandex.com/authorize";
pub(crate) const YANDEX_TOKEN_URL: &str = "https://oauth.yandex.com/token";
pub(crate) const YANDEX_DISK_ROOT: &str = "disk:/";
pub(crate) const YANDEX_APP_ROOT: &str = "app:/";

/// Listings started before a folder that keeps changing is an error.
const LIST_ATTEMPTS: u32 = 4;
const DEFAULT_PAGE_LIMIT: usize = 1000;
const MAX_JSON_RESPONSE: u64 = 32 << 20;
const MAX_ERROR_BODY: u64 = 64 << 10;
const MAX_CLIENT_FILE: u64 = 64 << 10;
const MAX_TOKEN_RESPONSE: u64 = 64 << 10;
const MAX_SECRET_LEN: usize = 4096;
const MAX_REDIRECTS: usize = 5;
const MAX_ASYNC_POLLS: u32 = 30;
const TOKEN_TTL_FALLBACK: Duration = Duration::from_secs(3600);

fn is_token_text(text: &str) -> bool {
    !text.is_empty() && text.len() <= MAX_SECRET_LEN && text.bytes().all(|b| b.is_ascii_graphic())
}

fn sanitize(text: &str) -> String {
    text.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        .take(80)
        .collect()
}

fn origin(url: &str) -> Option<&str> {
    let (scheme, rest) = url.split_once("://")?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    if end == 0 {
        return None;
    }
    Some(&url[..scheme.len() + 3 + end])
}

/// Validates and canonicalizes a Yandex Disk resource path.
pub(crate) fn canonicalize_path(path: &str) -> Result<String, RemoteError> {
    let trimmed = if path == YANDEX_DISK_ROOT || path == YANDEX_APP_ROOT {
        path
    } else {
        path.trim_end_matches('/')
    };
    if valid_yandex_path(trimmed) {
        Ok(trimmed.to_string())
    } else {
        Err(RemoteError::Protocol(format!(
            "invalid Yandex Disk path {path:?}"
        )))
    }
}

/// Normalizes a user-supplied folder path into a canonical `disk:/...` or
/// `app:/...` Yandex Disk path.
pub(crate) fn normalize_folder_path(raw: &str, app_folder: bool) -> Result<String, RemoteError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(RemoteError::Local(
            "Yandex Disk folder path must not be empty".to_string(),
        ));
    }
    let path = if let Some(rest) = trimmed.strip_prefix(YANDEX_DISK_ROOT) {
        if app_folder {
            return Err(RemoteError::Local(
                "cannot combine --app-folder with a disk:/ path; use an app:/ or relative path"
                    .to_string(),
            ));
        }
        let rest = rest.trim_matches('/');
        if rest.is_empty() {
            YANDEX_DISK_ROOT.to_string()
        } else {
            format!("{YANDEX_DISK_ROOT}{rest}")
        }
    } else if let Some(rest) = trimmed.strip_prefix(YANDEX_APP_ROOT) {
        let rest = rest.trim_matches('/');
        if rest.is_empty() {
            YANDEX_APP_ROOT.to_string()
        } else {
            format!("{YANDEX_APP_ROOT}{rest}")
        }
    } else {
        let root = if app_folder {
            YANDEX_APP_ROOT
        } else {
            YANDEX_DISK_ROOT
        };
        let rest = trimmed.trim_matches('/');
        if rest.is_empty() {
            root.to_string()
        } else {
            format!("{root}{rest}")
        }
    };
    canonicalize_path(&path).map_err(|_| {
        RemoteError::Local(format!(
            "invalid Yandex Disk folder path {raw:?}: use a relative path or disk:/... / app:/... without '.' or '..' segments"
        ))
    })
}

/// Joins a direct child `name` onto a canonical Yandex Disk folder `parent`.
pub(crate) fn join_path(parent: &str, name: &str) -> Result<String, RemoteError> {
    let parent = canonicalize_path(parent)?;
    if name.is_empty()
        || name.len() > 255
        || name == "."
        || name == ".."
        || name.contains(['/', '\\'])
        || name.chars().any(char::is_control)
    {
        return Err(RemoteError::Protocol(format!(
            "invalid Yandex Disk child name {name:?}"
        )));
    }
    let joined = if parent == YANDEX_DISK_ROOT || parent == YANDEX_APP_ROOT {
        format!("{parent}{name}")
    } else {
        format!("{parent}/{name}")
    };
    canonicalize_path(&joined)
}

fn parent_of(path: &str) -> Option<String> {
    if path == YANDEX_DISK_ROOT || path == YANDEX_APP_ROOT {
        return None;
    }
    let (prefix, rest) = if let Some(rest) = path.strip_prefix(YANDEX_DISK_ROOT) {
        (YANDEX_DISK_ROOT, rest)
    } else {
        let rest = path.strip_prefix(YANDEX_APP_ROOT)?;
        (YANDEX_APP_ROOT, rest)
    };
    match rest.rsplit_once('/') {
        Some((parent, _)) => Some(format!("{prefix}{parent}")),
        None => Some(prefix.to_string()),
    }
}

/// Direct OAuth access token source for Yandex Disk. Never exposes the token
/// in `Debug` output, logs, or error messages.
pub(crate) struct StaticTokenSource {
    token: String,
}

impl StaticTokenSource {
    pub(crate) fn new(token: String) -> Result<Self, RemoteError> {
        if !is_token_text(&token) {
            return Err(RemoteError::Auth(
                "Yandex Disk OAuth token is empty or malformed".to_string(),
            ));
        }
        Ok(Self { token })
    }
}

impl std::fmt::Debug for StaticTokenSource {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("StaticTokenSource { token: <redacted> }")
    }
}

impl TokenSource for StaticTokenSource {
    fn fetch(&self, _agent: &ureq::Agent) -> Result<(String, Duration), RemoteError> {
        Ok((self.token.clone(), TOKEN_TTL_FALLBACK))
    }
}

/// A Yandex OAuth application client (`client_id` and `client_secret`) loaded
/// from a private JSON file.
#[derive(Clone)]
pub(crate) struct YandexOAuthClient {
    pub(crate) id: String,
    secret: String,
}

impl std::fmt::Debug for YandexOAuthClient {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("YandexOAuthClient")
            .field("id", &self.id)
            .field("secret", &"<redacted>")
            .finish()
    }
}

impl YandexOAuthClient {
    pub(crate) fn from_parts(id: &str, secret: &str) -> Result<Self, RemoteError> {
        if id.len() > 256 || !is_token_text(id) {
            return Err(RemoteError::Local(
                "the Yandex OAuth client_id is malformed".to_string(),
            ));
        }
        if secret.len() > 256 || !is_token_text(secret) {
            return Err(RemoteError::Local(
                "the Yandex OAuth client_secret is malformed".to_string(),
            ));
        }
        Ok(Self {
            id: id.to_string(),
            secret: secret.to_string(),
        })
    }

    pub(crate) fn load(path: &Path) -> Result<Self, RemoteError> {
        let context = |detail: String| {
            RemoteError::Local(format!(
                "Yandex OAuth client file {}: {detail}",
                path.display()
            ))
        };
        let bytes = read_private_file(path, MAX_CLIENT_FILE)
            .map_err(|error| match error {
                RemoteError::Local(detail) => {
                    RemoteError::Local(format!("Yandex OAuth client file {detail}"))
                }
                other => other,
            })?
            .ok_or_else(|| {
                context(
                    "does not exist; create a JSON file with client_id and client_secret and mode 0600"
                        .to_string(),
                )
            })?;
        Self::parse(&bytes).map_err(|error| match error {
            RemoteError::Local(detail) => context(detail),
            other => other,
        })
    }

    /// Parses either `{"client_id": "...", "client_secret": "..."}` or a nested
    /// `{"installed": {"client_id": "...", "client_secret": "..."}}` JSON file.
    pub(crate) fn parse(bytes: &[u8]) -> Result<Self, RemoteError> {
        #[derive(Deserialize)]
        struct Raw {
            client_id: Option<String>,
            client_secret: Option<String>,
            installed: Option<Nested>,
        }
        #[derive(Deserialize)]
        struct Nested {
            client_id: String,
            client_secret: String,
        }
        let parsed: Raw = serde_json::from_slice(bytes).map_err(|_| {
            RemoteError::Local(
                "not a Yandex OAuth client JSON file (expected client_id and client_secret)"
                    .to_string(),
            )
        })?;
        if let (Some(id), Some(secret)) = (parsed.client_id, parsed.client_secret) {
            return Self::from_parts(&id, &secret);
        }
        if let Some(installed) = parsed.installed {
            return Self::from_parts(&installed.client_id, &installed.client_secret);
        }
        Err(RemoteError::Local(
            "Yandex OAuth client JSON must define client_id and client_secret".to_string(),
        ))
    }

    /// Exchanges an authorization code at `token_url` for a refresh token (or
    /// access token if Yandex omits a refresh token). Returns `(token, is_refresh)`.
    pub(crate) fn exchange_code(
        &self,
        agent: &ureq::Agent,
        token_url: &str,
        code: &str,
        redirect_uri: &str,
    ) -> Result<(String, bool), RemoteError> {
        let form = [
            ("grant_type", "authorization_code"),
            ("code", code),
            ("client_id", self.id.as_str()),
            ("client_secret", self.secret.as_str()),
            ("redirect_uri", redirect_uri),
        ];
        let response = yandex_token_request(agent, token_url, &form, "Yandex OAuth code exchange")?;
        if let Some(refresh) = response.refresh_token
            && is_token_text(&refresh)
        {
            return Ok((refresh, true));
        }
        Ok((response.access_token, false))
    }
}

/// Refreshes Yandex OAuth access tokens using a sealed refresh token and a
/// user-provided Yandex OAuth client.
pub(crate) struct YandexRefreshTokenSource {
    client: YandexOAuthClient,
    refresh_token: String,
    token_url: String,
}

impl YandexRefreshTokenSource {
    pub(crate) fn new(client: YandexOAuthClient, refresh_token: String, token_url: &str) -> Self {
        Self {
            client,
            refresh_token,
            token_url: token_url.to_string(),
        }
    }
}

impl std::fmt::Debug for YandexRefreshTokenSource {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("YandexRefreshTokenSource")
            .field("client", &self.client)
            .field("refresh_token", &"<redacted>")
            .finish()
    }
}

impl TokenSource for YandexRefreshTokenSource {
    fn fetch(&self, agent: &ureq::Agent) -> Result<(String, Duration), RemoteError> {
        let form = [
            ("grant_type", "refresh_token"),
            ("refresh_token", self.refresh_token.as_str()),
            ("client_id", self.client.id.as_str()),
            ("client_secret", self.client.secret.as_str()),
        ];
        let token = yandex_token_request(agent, &self.token_url, &form, "Yandex token refresh")?;
        let ttl = token
            .expires_in
            .map(Duration::from_secs)
            .unwrap_or(TOKEN_TTL_FALLBACK);
        Ok((token.access_token, ttl))
    }
}

#[derive(Deserialize)]
struct YandexTokenResponse {
    access_token: String,
    #[serde(default)]
    expires_in: Option<u64>,
    #[serde(default)]
    refresh_token: Option<String>,
}

#[derive(Deserialize)]
struct YandexOAuthError {
    #[serde(default)]
    error: String,
}

fn encode_form(params: &[(&str, &str)]) -> String {
    params
        .iter()
        .map(|(key, value)| format!("{}={}", form_encode(key), form_encode(value)))
        .collect::<Vec<_>>()
        .join("&")
}

fn yandex_token_request(
    agent: &ureq::Agent,
    url: &str,
    form: &[(&str, &str)],
    what: &str,
) -> Result<YandexTokenResponse, RemoteError> {
    let body = encode_form(form);
    let mut response = agent
        .post(url)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("Accept", "application/json")
        .send(body.as_bytes())
        .map_err(|error| {
            tls::refused(&error).unwrap_or_else(|| RemoteError::Network(format!("{what}: {error}")))
        })?;
    let status = response.status().as_u16();
    let bytes = response
        .body_mut()
        .with_config()
        .limit(MAX_TOKEN_RESPONSE)
        .read_to_vec()
        .map_err(|error| {
            RemoteError::Network(format!("{what}: reading the response failed: {error}"))
        })?;
    if status == 200 {
        let token: YandexTokenResponse = serde_json::from_slice(&bytes).map_err(|_| {
            RemoteError::Protocol(format!(
                "{what}: the token response is not the expected JSON"
            ))
        })?;
        if !is_token_text(&token.access_token) {
            return Err(RemoteError::Protocol(format!(
                "{what}: the response carries no usable access token"
            )));
        }
        return Ok(token);
    }
    let code = serde_json::from_slice::<YandexOAuthError>(&bytes)
        .map(|err| sanitize(&err.error))
        .unwrap_or_default();
    let rejected = matches!(
        code.as_str(),
        "invalid_grant"
            | "invalid_client"
            | "unauthorized_client"
            | "access_denied"
            | "invalid_scope"
            | "authorization_pending"
            | "bad_verification_code"
    );
    Err(match status {
        400 | 401 | 403 if rejected => RemoteError::Auth(format!(
            "{what} was rejected ({code}); run `zdrive remote auth --provider yandex` again"
        )),
        408 | 429 | 500..=599 => RemoteError::Network(format!("{what}: HTTP {status}")),
        _ => RemoteError::Protocol(format!("{what}: HTTP {status} {code}")),
    })
}

/// Runs the Yandex OAuth authorization code flow (loopback or paste-back) and
/// returns `(sealed_token, is_refresh_token)`.
pub(crate) fn authorize_oauth(
    agent: &ureq::Agent,
    client: &YandexOAuthClient,
    auth_url: &str,
    token_url: &str,
    scope: &str,
    consent: super::oauth::Consent<'_>,
    notice: &mut dyn Write,
) -> Result<(String, bool), RemoteError> {
    let mut state_bytes = [0u8; 16];
    crate::crypto::fill_random(&mut state_bytes);
    let state = super::hex(&state_bytes);
    let (code, redirect_uri) = super::oauth::acquire_authorization_code(
        |redirect_uri| {
            let params = [
                ("response_type", "code"),
                ("client_id", client.id.as_str()),
                ("redirect_uri", redirect_uri),
                ("state", state.as_str()),
                ("scope", scope),
                ("force_confirm", "yes"),
            ];
            format!("{auth_url}?{}", encode_form(&params))
        },
        &state,
        consent,
        notice,
    )?;
    client.exchange_code(agent, token_url, &code, &redirect_uri)
}

#[derive(Deserialize)]
struct DiskInfo {
    #[serde(default)]
    total_space: Option<u64>,
    #[serde(default)]
    used_space: Option<u64>,
    #[serde(default)]
    user: Option<DiskUser>,
}

#[derive(Deserialize)]
struct DiskUser {
    #[serde(default)]
    login: String,
    #[serde(default)]
    display_name: String,
    #[serde(default)]
    uid: String,
}

#[derive(Deserialize)]
struct Resource {
    name: String,
    path: String,
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    size: Option<u64>,
    #[serde(default)]
    md5: Option<String>,
    #[serde(default, rename = "_embedded")]
    embedded: Option<ResourceList>,
}

#[derive(Deserialize)]
struct ResourceList {
    #[serde(default)]
    items: Vec<Resource>,
    #[serde(default)]
    total: Option<usize>,
}

#[derive(Deserialize)]
struct LinkResponse {
    href: String,
    #[serde(default)]
    method: Option<String>,
    #[serde(default)]
    templated: bool,
}

#[derive(Deserialize)]
struct OperationStatus {
    status: String,
}

#[derive(Deserialize)]
struct YandexErrorEnvelope {
    #[serde(default)]
    error: String,
    #[serde(default)]
    message: String,
    #[serde(default)]
    description: String,
}

impl Resource {
    fn into_remote_file(self) -> Result<RemoteFile, RemoteError> {
        let id = canonicalize_path(&self.path)?;
        let is_folder = match self.kind.as_str() {
            "dir" => true,
            "file" => false,
            other => {
                return Err(RemoteError::Protocol(format!(
                    "unexpected Yandex Disk resource type {other:?}"
                )));
            }
        };
        let md5 = self
            .md5
            .as_deref()
            .and_then(|value| unhex::<16>(&value.to_ascii_lowercase()));
        let parents = parent_of(&id).into_iter().collect();
        Ok(RemoteFile {
            id,
            name: self.name,
            is_folder,
            size: if is_folder { None } else { self.size },
            md5: if is_folder { None } else { md5 },
            parents,
            trashed: false,
            properties: BTreeMap::new(),
        })
    }
}

enum Outcome {
    Done(Response<Body>),
    Retry(String, Option<Duration>, &'static str),
    Unauthorized(String),
    Conflict { detail: String, code: String },
    Fail(RemoteError),
}

enum Step<T> {
    Done(T),
    Retry(String),
    Fail(RemoteError),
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
    if (200..300).contains(&status) {
        return Outcome::Done(response);
    }
    let after = retry_after(&response);
    let body = response
        .body_mut()
        .with_config()
        .limit(MAX_ERROR_BODY)
        .read_to_vec()
        .unwrap_or_default();
    let (code, message) = match serde_json::from_slice::<YandexErrorEnvelope>(&body) {
        Ok(envelope) => {
            let msg = if !envelope.message.is_empty() {
                envelope.message
            } else {
                envelope.description
            };
            (sanitize(&envelope.error), sanitize_message(&msg))
        }
        Err(_) => (String::new(), String::new()),
    };
    let detail = match (code.is_empty(), message.is_empty()) {
        (true, true) => format!("{op}: HTTP {status}"),
        (false, true) => format!("{op}: HTTP {status} ({code})"),
        (true, false) => format!("{op}: HTTP {status}: {message}"),
        (false, false) => format!("{op}: HTTP {status} ({code}): {message}"),
    };
    match status {
        401 => Outcome::Unauthorized(detail),
        403 if matches!(
            code.as_str(),
            "DiskNotEnoughSpaceError" | "DiskUploadTrafficLimitExceededError"
        ) =>
        {
            Outcome::Fail(RemoteError::Quota(detail))
        }
        403 => Outcome::Fail(RemoteError::Denied(detail)),
        404 | 410 => Outcome::Fail(RemoteError::NotFound(detail)),
        409 | 412 => Outcome::Conflict { detail, code },
        413 | 507 => Outcome::Fail(RemoteError::Quota(detail)),
        408 => Outcome::Retry(detail, after, "timeout"),
        423 => Outcome::Retry(detail, after, "locked"),
        429 => Outcome::Retry(detail, after, "rate_limit"),
        500 | 502 | 503 | 504 => Outcome::Retry(detail, after, "server"),
        _ => Outcome::Fail(RemoteError::Protocol(detail)),
    }
}

fn sanitize_message(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_control())
        .take(200)
        .collect::<String>()
        .trim()
        .to_string()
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

/// Size, modification time and inode of an open local source file, checked
/// before and after upload reads so concurrent mutations are refused.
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
    let (md5, total) = md5_open(&mut file)?;
    stamp.unchanged(&file, local)?;
    if total != stamp.size {
        return Err(RemoteError::Local(format!(
            "{} changed while uploading",
            local.display()
        )));
    }
    Ok((file, stamp, md5))
}

/// An ignored Range replaces the file. Only the exact requested suffix
/// may be appended to bytes from a previous response.
fn download_offset(response: &Response<Body>, have: u64, size: u64) -> Result<u64, RemoteError> {
    match response.status().as_u16() {
        200 => Ok(0),
        206 if have > 0 && have < size => {
            let expected = format!("bytes {have}-{}/{size}", size - 1);
            let mut ranges = response.headers().get_all("content-range").iter();
            if ranges
                .next()
                .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(expected.as_bytes()))
                && ranges.next().is_none()
            {
                Ok(have)
            } else {
                Err(RemoteError::Protocol(format!(
                    "download file: expected Content-Range {expected}"
                )))
            }
        }
        status => Err(RemoteError::Protocol(format!(
            "download file: unexpected HTTP {status} at offset {have}"
        ))),
    }
}

/// Yandex Disk REST API v1 client.
pub(crate) struct YandexDisk {
    agent: ureq::Agent,
    api_base: String,
    tokens: Box<dyn TokenSource>,
    cached: Mutex<Option<(String, Instant)>>,
    policy: RetryPolicy,
    deadline: Arc<Mutex<Option<Instant>>>,
    pacer: Pacer,
    page_limit: usize,
    trace: bool,
}

impl YandexDisk {
    pub(crate) fn new(tokens: Box<dyn TokenSource>, tls: &TlsPolicy) -> Self {
        Self::with_endpoint(YANDEX_API, tokens, RetryPolicy::PRODUCTION).with_tls(tls)
    }

    /// Replaces the default, which requires the post-quantum key exchange.
    pub(crate) fn with_tls(mut self, tls: &TlsPolicy) -> Self {
        self.agent = http_agent_with_deadline_for(Arc::clone(&self.deadline), tls);
        self
    }

    pub(crate) fn with_endpoint(
        api_base: &str,
        tokens: Box<dyn TokenSource>,
        policy: RetryPolicy,
    ) -> Self {
        let deadline = Arc::new(Mutex::new(None));
        Self {
            agent: http_agent_with_deadline(Arc::clone(&deadline)),
            api_base: api_base.trim_end_matches('/').to_string(),
            tokens,
            cached: Mutex::new(None),
            policy,
            deadline,
            pacer: Pacer::new(),
            page_limit: DEFAULT_PAGE_LIMIT,
            trace: std::env::var_os("ZDRIVE_TRACE_HTTP").is_some_and(|value| value == "1"),
        }
    }

    /// Reads a folder page by page, or `None` when it changed in between.
    ///
    /// Pages are addressed by offset, so a removal moves later entries onto
    /// pages already read. Each page therefore repeats the last entry of the
    /// one before: while that entry keeps its place in the name order,
    /// nothing moved past it.
    fn list_pages(&self, path: &str) -> Result<Option<Vec<RemoteFile>>, RemoteError> {
        let mut items: Vec<RemoteFile> = Vec::new();
        let mut seen = HashSet::new();
        loop {
            let url = self.url(&format!(
                "/v1/disk/resources?path={}&sort=name&limit={}&offset={}",
                form_encode(path),
                self.page_limit,
                items.len().saturating_sub(1)
            ));
            let page: Resource = self.send_api(
                "list folder",
                false,
                |auth| {
                    self.agent
                        .get(&url)
                        .header("Authorization", auth)
                        .header("Accept", "application/json")
                        .call()
                },
                |response| parse_json("list folder", response),
            )?;
            if page.kind != "dir" {
                return Err(RemoteError::Protocol(format!(
                    "Yandex Disk resource {} is not a folder",
                    page.name
                )));
            }
            let Some(embedded) = page.embedded else {
                return Ok(items.is_empty().then_some(items));
            };
            let mut entries = embedded
                .items
                .into_iter()
                .map(Resource::into_remote_file)
                .collect::<Result<Vec<_>, _>>()?
                .into_iter();
            if let Some(last) = items.last()
                && entries.next().is_none_or(|repeated| repeated.id != last.id)
            {
                return Ok(None);
            }
            let before = items.len();
            for file in entries {
                if !seen.insert(file.id.clone()) {
                    return Ok(None);
                }
                items.push(file);
            }
            let ended = items.len() == before;
            match embedded.total {
                Some(total) if items.len() == total => return Ok(Some(items)),
                Some(total) if ended || items.len() > total => return Ok(None),
                None if ended => return Ok(Some(items)),
                _ => {}
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn with_page_limit(mut self, limit: usize) -> Self {
        assert!(limit > 1, "pages overlap by one entry");
        self.page_limit = limit;
        self
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.api_base)
    }

    fn deadline_exceeded(&self) -> bool {
        self.deadline().is_some_and(|limit| Instant::now() >= limit)
    }

    fn check_download_deadline(&self) -> Result<(), RemoteError> {
        if self.deadline_exceeded() {
            return Err(RemoteError::Network(
                "download file: operation deadline exceeded".to_string(),
            ));
        }
        Ok(())
    }

    fn verify_download(
        &self,
        out: &mut File,
        md5: [u8; 16],
        size: u64,
    ) -> Result<bool, RemoteError> {
        let actual = super::md5_open_checked(out, || self.check_download_deadline())?;
        if actual != (md5, size) {
            return Ok(false);
        }
        out.sync_all()?;
        self.check_download_deadline()?;
        Ok(true)
    }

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

    fn auth_header(&self) -> Result<String, RemoteError> {
        let mut cached = self
            .cached
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if let Some((token, expires)) = cached.as_ref()
            && *expires > Instant::now() + Duration::from_secs(60)
        {
            return Ok(format!("OAuth {token}"));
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
        if !is_token_text(&token) {
            return Err(RemoteError::Auth(
                "Yandex token source returned an invalid token".to_string(),
            ));
        }
        *cached = Some((token.clone(), Instant::now() + lifetime));
        Ok(format!("OAuth {token}"))
    }

    fn invalidate_token(&self) {
        *self
            .cached
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = None;
    }

    fn validate_ticket_url(&self, href: &str, op: &str) -> Result<(), RemoteError> {
        if href.is_empty() || href.chars().any(char::is_control) {
            return Err(RemoteError::Protocol(format!(
                "{op}: provider returned an invalid transfer URL"
            )));
        }
        let requires_https = self.api_base.starts_with("https://");
        let valid_scheme = if requires_https {
            href.starts_with("https://")
        } else {
            href.starts_with("https://") || href.starts_with("http://")
        };
        if !valid_scheme || origin(href).is_none() {
            return Err(RemoteError::Protocol(format!(
                "{op}: provider returned a transfer URL with an unsupported scheme"
            )));
        }
        Ok(())
    }

    fn validate_operation_url(&self, href: &str, op: &str) -> Result<(), RemoteError> {
        self.validate_ticket_url(href, op)?;
        if origin(href) != origin(&self.api_base) {
            return Err(RemoteError::Protocol(format!(
                "{op}: operation URL points to an unexpected origin"
            )));
        }
        Ok(())
    }

    fn trace_line(&self, op: &str, status: Option<u16>, elapsed: Duration, note: &str) {
        if !self.trace {
            return;
        }
        let code = status.map_or_else(|| "err".to_string(), |s| s.to_string());
        if note.is_empty() {
            eprintln!(
                "zdrive-http yandex op={op} status={code} ms={}",
                elapsed.as_millis()
            );
        } else {
            eprintln!(
                "zdrive-http yandex op={op} status={code} ms={} note={note}",
                elapsed.as_millis()
            );
        }
    }

    /// Runs one authenticated API request with pacing, 401 refresh-once,
    /// exponential backoff with jitter, Retry-After, and shared deadline.
    fn send_api<T>(
        &self,
        op: &str,
        write: bool,
        mut make: impl FnMut(&str) -> Result<Response<Body>, ureq::Error>,
        mut consume: impl FnMut(Response<Body>) -> Step<T>,
    ) -> Result<T, RemoteError> {
        let class = request_class(op);
        let mut refreshed = false;
        let mut last = None;
        for attempt in 0..self.policy.attempts {
            if !self.pacer.wait(&self.policy, write, self.deadline()) {
                return Err(RemoteError::Network(format!(
                    "{op}: operation deadline exceeded"
                )));
            }
            let auth = self.auth_header()?;
            let started = Instant::now();
            let result = make(&auth);
            let elapsed = started.elapsed();
            let status = result.as_ref().ok().map(|resp| resp.status().as_u16());
            telemetry::remote_request(class, status, elapsed, attempt + 1);
            match classify(op, result) {
                Outcome::Done(response) => {
                    self.trace_line(op, status, elapsed, "");
                    match consume(response) {
                        Step::Done(value) => return Ok(value),
                        Step::Fail(error) => return Err(error),
                        Step::Retry(detail) => {
                            last = Some(detail);
                            if attempt + 1 < self.policy.attempts {
                                let delay = self.policy.delay(attempt);
                                if !self.sleep_before_retry(class, "body", delay) {
                                    return Err(RemoteError::Network(format!(
                                        "{op}: operation deadline exceeded"
                                    )));
                                }
                            }
                        }
                    }
                }
                Outcome::Unauthorized(detail) => {
                    self.trace_line(op, status, elapsed, "unauthorized");
                    if refreshed {
                        return Err(RemoteError::Auth(detail));
                    }
                    refreshed = true;
                    self.invalidate_token();
                    // Re-attempt immediately with fresh token.
                    if attempt + 1 >= self.policy.attempts {
                        return Err(RemoteError::Auth(detail));
                    }
                }
                Outcome::Conflict { detail, .. } => {
                    self.trace_line(op, status, elapsed, "conflict");
                    return Err(RemoteError::Conflict(detail));
                }
                Outcome::Fail(error) => {
                    self.trace_line(op, status, elapsed, "fail");
                    return Err(error);
                }
                Outcome::Retry(detail, after, reason) => {
                    self.trace_line(op, status, elapsed, reason);
                    last = Some(detail);
                    if attempt + 1 < self.policy.attempts {
                        let delay = after
                            .map(|server| server.min(self.policy.cap))
                            .unwrap_or_else(|| self.policy.delay(attempt));
                        if !self.sleep_before_retry(class, reason, delay) {
                            return Err(RemoteError::Network(format!(
                                "{op}: operation deadline exceeded"
                            )));
                        }
                    }
                }
            }
        }
        Err(RemoteError::Network(
            last.unwrap_or_else(|| format!("{op}: retries exhausted")),
        ))
    }

    /// Account identity and storage usage from `GET /v1/disk`.
    pub(crate) fn about(&self) -> Result<AccountInfo, RemoteError> {
        let url = self.url("/v1/disk");
        let info: DiskInfo = self.send_api(
            "account info",
            false,
            |auth| {
                self.agent
                    .get(&url)
                    .header("Authorization", auth)
                    .header("Accept", "application/json")
                    .call()
            },
            |response| parse_json("account info", response),
        )?;
        let email = info
            .user
            .map(|user| {
                if !user.login.is_empty() {
                    user.login
                } else if !user.display_name.is_empty() {
                    user.display_name
                } else if !user.uid.is_empty() {
                    format!("uid:{}", user.uid)
                } else {
                    "yandex-disk".to_string()
                }
            })
            .unwrap_or_else(|| "yandex-disk".to_string());
        Ok(AccountInfo {
            email,
            limit: info.total_space,
            usage: info.used_space,
        })
    }

    /// Ensures `target` folder exists on Yandex Disk, creating any missing
    /// intermediate folders from `disk:/` or `app:/` downward.
    pub(crate) fn resolve_folder_path(&self, target: &str) -> Result<RemoteFile, RemoteError> {
        let target = canonicalize_path(target)?;
        if target == YANDEX_DISK_ROOT || target == YANDEX_APP_ROOT {
            let root = self.get(&target)?;
            if !root.is_folder() {
                return Err(RemoteError::Protocol(format!("{target} is not a folder")));
            }
            return Ok(root);
        }
        let (prefix, rest) = if let Some(rest) = target.strip_prefix(YANDEX_DISK_ROOT) {
            (YANDEX_DISK_ROOT, rest)
        } else if let Some(rest) = target.strip_prefix(YANDEX_APP_ROOT) {
            (YANDEX_APP_ROOT, rest)
        } else {
            return Err(RemoteError::Protocol(format!(
                "invalid Yandex Disk path {target:?}"
            )));
        };
        let mut current = prefix.to_string();
        let mut last = None;
        for segment in rest.split('/') {
            let created = self.create_folder(&current, segment, "")?;
            current = created.id.clone();
            last = Some(created);
        }
        last.ok_or_else(|| RemoteError::Protocol(format!("empty folder path {target:?}")))
    }

    fn request_upload_ticket(&self, path: &str) -> Result<UploadTicketOutcome, RemoteError> {
        let url = self.url(&format!(
            "/v1/disk/resources/upload?path={}&overwrite=false",
            form_encode(path)
        ));
        let class = RequestClass::Upload;
        let mut refreshed = false;
        let mut last = None;
        for attempt in 0..self.policy.attempts {
            if !self.pacer.wait(&self.policy, true, self.deadline()) {
                return Err(RemoteError::Network(
                    "upload ticket: operation deadline exceeded".to_string(),
                ));
            }
            let auth = self.auth_header()?;
            let started = Instant::now();
            let result = self
                .agent
                .get(&url)
                .header("Authorization", &auth)
                .header("Accept", "application/json")
                .call();
            let elapsed = started.elapsed();
            let status = result.as_ref().ok().map(|resp| resp.status().as_u16());
            telemetry::remote_request(class, status, elapsed, attempt + 1);
            match classify("upload ticket", result) {
                Outcome::Done(response) => {
                    match parse_json::<LinkResponse>("upload ticket", response) {
                        Step::Done(link) => {
                            if link.templated {
                                return Err(RemoteError::Protocol(
                                    "upload ticket returned a templated href".to_string(),
                                ));
                            }
                            if let Some(method) = &link.method
                                && !method.eq_ignore_ascii_case("PUT")
                            {
                                return Err(RemoteError::Protocol(format!(
                                    "upload ticket asked for unexpected method {method:?}"
                                )));
                            }
                            self.validate_ticket_url(&link.href, "upload ticket")?;
                            return Ok(UploadTicketOutcome::Ticket(link.href));
                        }
                        Step::Fail(error) => return Err(error),
                        Step::Retry(detail) => {
                            last = Some(detail);
                            if attempt + 1 < self.policy.attempts {
                                let delay = self.policy.delay(attempt);
                                if !self.sleep_before_retry(class, "body", delay) {
                                    return Err(RemoteError::Network(
                                        "upload ticket: operation deadline exceeded".to_string(),
                                    ));
                                }
                            }
                        }
                    }
                }
                Outcome::Unauthorized(detail) => {
                    if refreshed || attempt + 1 >= self.policy.attempts {
                        return Err(RemoteError::Auth(detail));
                    }
                    refreshed = true;
                    self.invalidate_token();
                }
                Outcome::Conflict { detail, code } => {
                    if code == "DiskPathDoesntExistsError" {
                        return Err(RemoteError::NotFound(detail));
                    }
                    return Ok(UploadTicketOutcome::Conflict(detail));
                }
                Outcome::Fail(error) => return Err(error),
                Outcome::Retry(detail, after, reason) => {
                    last = Some(detail);
                    if attempt + 1 < self.policy.attempts {
                        let delay = after
                            .map(|server| server.min(self.policy.cap))
                            .unwrap_or_else(|| self.policy.delay(attempt));
                        if !self.sleep_before_retry(class, reason, delay) {
                            return Err(RemoteError::Network(
                                "upload ticket: operation deadline exceeded".to_string(),
                            ));
                        }
                    }
                }
            }
        }
        Err(RemoteError::Network(last.unwrap_or_else(|| {
            "upload ticket: retries exhausted".to_string()
        })))
    }

    fn request_download_ticket(&self, path: &str) -> Result<String, RemoteError> {
        let url = self.url(&format!(
            "/v1/disk/resources/download?path={}",
            form_encode(path)
        ));
        let link: LinkResponse = self.send_api(
            "download ticket",
            false,
            |auth| {
                self.agent
                    .get(&url)
                    .header("Authorization", auth)
                    .header("Accept", "application/json")
                    .call()
            },
            |response| parse_json("download ticket", response),
        )?;
        if link.templated {
            return Err(RemoteError::Protocol(
                "download ticket returned a templated href".to_string(),
            ));
        }
        if let Some(method) = &link.method
            && !method.eq_ignore_ascii_case("GET")
        {
            return Err(RemoteError::Protocol(format!(
                "download ticket asked for unexpected method {method:?}"
            )));
        }
        self.validate_ticket_url(&link.href, "download ticket")?;
        Ok(link.href)
    }

    /// Confirms an existing resource matches `(expected_len, expected_md5)`;
    /// otherwise maps the 409 conflict to `RemoteError::Conflict`.
    fn reconcile_existing(
        &self,
        path: &str,
        expected_len: u64,
        expected_md5: [u8; 16],
        detail: &str,
    ) -> Result<RemoteFile, RemoteError> {
        match self.get(path) {
            Ok(existing)
                if !existing.is_folder()
                    && existing.size == Some(expected_len)
                    && existing.md5 == Some(expected_md5) =>
            {
                Ok(existing)
            }
            Ok(_) => Err(RemoteError::Conflict(detail.to_string())),
            Err(RemoteError::NotFound(_)) => Err(RemoteError::Conflict(detail.to_string())),
            Err(error) => Err(error),
        }
    }

    /// Confirms that an uploaded file is visible in Yandex Disk with the
    /// expected size and MD5. When `accepted_202` is true, polls with bounded
    /// backoff while Yandex moves the uploaded bytes into Disk.
    fn confirm_uploaded(
        &self,
        path: &str,
        expected_len: u64,
        expected_md5: [u8; 16],
        accepted_202: bool,
    ) -> Result<RemoteFile, RemoteError> {
        let polls = if accepted_202 {
            self.policy.attempts.max(MAX_ASYNC_POLLS)
        } else {
            1
        };
        for poll in 0..polls {
            match self.get(path) {
                Ok(file) => {
                    if file.is_folder() {
                        return Err(RemoteError::Conflict(format!(
                            "upload target {path} is a folder"
                        )));
                    }
                    if file.size != Some(expected_len) || file.md5 != Some(expected_md5) {
                        if accepted_202 && poll + 1 < polls {
                            let delay = self.policy.delay(poll.min(6));
                            if !self.sleep_before_retry(RequestClass::Upload, "pending", delay) {
                                return Err(RemoteError::Network(
                                    "confirm upload: operation deadline exceeded".to_string(),
                                ));
                            }
                            continue;
                        }
                        return Err(RemoteError::Integrity(format!(
                            "uploaded file {} failed size/md5 confirmation",
                            file.name
                        )));
                    }
                    return Ok(file);
                }
                Err(RemoteError::NotFound(_)) if accepted_202 && poll + 1 < polls => {
                    let delay = self.policy.delay(poll.min(6));
                    if !self.sleep_before_retry(RequestClass::Upload, "pending", delay) {
                        return Err(RemoteError::Network(
                            "confirm upload: operation deadline exceeded".to_string(),
                        ));
                    }
                }
                Err(error) => return Err(error),
            }
        }
        Err(RemoteError::Network(
            "uploaded file did not materialize in Yandex Disk before retry budget expired"
                .to_string(),
        ))
    }

    fn upload_with_body<F>(
        &self,
        parent: &str,
        name: &str,
        expected_len: u64,
        expected_md5: [u8; 16],
        mut send_put: F,
    ) -> Result<RemoteFile, RemoteError>
    where
        F: FnMut(&str) -> Result<Result<Response<Body>, ureq::Error>, RemoteError>,
    {
        let path = join_path(parent, name)?;
        let class = RequestClass::Upload;
        let mut last = None;
        for attempt in 0..self.policy.attempts {
            let href = match self.request_upload_ticket(&path)? {
                UploadTicketOutcome::Ticket(href) => href,
                UploadTicketOutcome::Conflict(detail) => {
                    return self.reconcile_existing(&path, expected_len, expected_md5, &detail);
                }
            };
            if self.deadline_exceeded() {
                return Err(RemoteError::Network(
                    "upload file: operation deadline exceeded".to_string(),
                ));
            }
            let started = Instant::now();
            let result = send_put(&href)?;
            let elapsed = started.elapsed();
            let status = result.as_ref().ok().map(|resp| resp.status().as_u16());
            telemetry::remote_request(class, status, elapsed, attempt + 1);
            match classify("upload file", result) {
                Outcome::Done(response) => {
                    let code = response.status().as_u16();
                    self.trace_line("upload file", status, elapsed, "");
                    return self.confirm_uploaded(&path, expected_len, expected_md5, code == 202);
                }
                Outcome::Conflict { detail, .. } => {
                    self.trace_line("upload file", status, elapsed, "conflict");
                    return self.reconcile_existing(&path, expected_len, expected_md5, &detail);
                }
                Outcome::Unauthorized(detail) => {
                    self.trace_line("upload file", status, elapsed, "unauthorized");
                    return Err(RemoteError::Auth(detail));
                }
                Outcome::Fail(error) => {
                    self.trace_line("upload file", status, elapsed, "fail");
                    return Err(error);
                }
                Outcome::Retry(detail, after, reason) => {
                    self.trace_line("upload file", status, elapsed, reason);
                    last = Some(detail);
                    if attempt + 1 < self.policy.attempts {
                        let delay = after
                            .map(|server| server.min(self.policy.cap))
                            .unwrap_or_else(|| self.policy.delay(attempt));
                        if !self.sleep_before_retry(class, reason, delay) {
                            return Err(RemoteError::Network(
                                "upload file: operation deadline exceeded".to_string(),
                            ));
                        }
                    }
                }
            }
        }
        Err(RemoteError::Network(last.unwrap_or_else(|| {
            "upload file: retries exhausted".to_string()
        })))
    }

    /// Follows up to `MAX_REDIRECTS` redirects on a pre-signed download URL
    /// without ever attaching an `Authorization` header.
    fn get_download_response(
        &self,
        initial_href: &str,
        range_header: Option<&str>,
    ) -> Result<Result<Response<Body>, ureq::Error>, RemoteError> {
        let mut current = initial_href.to_string();
        for hop in 0..=MAX_REDIRECTS {
            let mut request = self.agent.get(&current);
            if let Some(range) = range_header {
                request = request.header("Range", range);
            }
            let response = match request.call() {
                Ok(response) => response,
                Err(error) => return Ok(Err(error)),
            };
            let status = response.status().as_u16();
            if matches!(status, 301 | 302 | 303 | 307 | 308) {
                if hop == MAX_REDIRECTS {
                    return Err(RemoteError::Protocol(
                        "download redirect limit exceeded".to_string(),
                    ));
                }
                let Some(location) = header(&response, "location") else {
                    return Err(RemoteError::Protocol(format!(
                        "download redirect HTTP {status} lacked a Location header"
                    )));
                };
                self.validate_ticket_url(location, "download redirect")?;
                current = location.to_string();
                continue;
            }
            return Ok(Ok(response));
        }
        Err(RemoteError::Protocol(
            "download redirect limit exceeded".to_string(),
        ))
    }

    fn poll_operation(&self, href: &str) -> Result<(), RemoteError> {
        self.validate_operation_url(href, "delete operation")?;
        let polls = self.policy.attempts.max(MAX_ASYNC_POLLS);
        for poll in 0..polls {
            let status: OperationStatus = self.send_api(
                "delete operation",
                false,
                |auth| {
                    self.agent
                        .get(href)
                        .header("Authorization", auth)
                        .header("Accept", "application/json")
                        .call()
                },
                |response| parse_json("delete operation", response),
            )?;
            match status.status.as_str() {
                "success" => return Ok(()),
                "in-progress" => {
                    if poll + 1 < polls {
                        let delay = self.policy.delay(poll.min(6));
                        if !self.sleep_before_retry(RequestClass::Trash, "pending", delay) {
                            return Err(RemoteError::Network(
                                "delete operation: operation deadline exceeded".to_string(),
                            ));
                        }
                    }
                }
                other => {
                    return Err(RemoteError::Protocol(format!(
                        "Yandex Disk delete operation ended with status {}",
                        sanitize(other)
                    )));
                }
            }
        }
        Err(RemoteError::Network(
            "Yandex Disk delete operation did not finish before retry budget expired".to_string(),
        ))
    }
}

enum UploadTicketOutcome {
    Ticket(String),
    Conflict(String),
}

impl RemoteProvider for YandexDisk {
    fn display_name(&self) -> &'static str {
        "Yandex Disk"
    }

    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            reserved_ids: false,
            resumable_uploads: false,
            list_md5: true,
            properties: false,
            soft_delete: false,
        }
    }

    fn get(&self, id: &str) -> Result<RemoteFile, RemoteError> {
        let path = canonicalize_path(id)?;
        let url = self.url(&format!(
            "/v1/disk/resources?path={}&limit=0",
            form_encode(&path)
        ));
        let resource: Resource = self.send_api(
            "get metadata",
            false,
            |auth| {
                self.agent
                    .get(&url)
                    .header("Authorization", auth)
                    .header("Accept", "application/json")
                    .call()
            },
            |response| parse_json("get metadata", response),
        )?;
        resource.into_remote_file()
    }

    fn list(&self, parent: &str) -> Result<Vec<RemoteFile>, RemoteError> {
        let path = canonicalize_path(parent)?;
        for attempt in 1..=LIST_ATTEMPTS {
            if let Some(items) = self.list_pages(&path)? {
                return Ok(items);
            }
            if attempt < LIST_ATTEMPTS
                && !self.sleep_before_retry(
                    RequestClass::List,
                    "list changed",
                    self.policy.delay(attempt),
                )
            {
                return Err(RemoteError::Network(
                    "list folder: operation deadline exceeded".to_string(),
                ));
            }
        }
        Err(RemoteError::Network(format!(
            "the Yandex Disk folder {path} kept changing while it was listed; retry shortly"
        )))
    }

    fn created_id(&self, parent: &str, name: &str, _reserved: &str) -> Result<String, RemoteError> {
        join_path(parent, name)
    }

    fn create_folder(
        &self,
        parent: &str,
        name: &str,
        _id: &str,
    ) -> Result<RemoteFile, RemoteError> {
        let path = join_path(parent, name)?;
        let url = self.url(&format!("/v1/disk/resources?path={}", form_encode(&path)));
        let class = RequestClass::Create;
        let mut refreshed = false;
        let mut last = None;
        for attempt in 0..self.policy.attempts {
            if !self.pacer.wait(&self.policy, true, self.deadline()) {
                return Err(RemoteError::Network(
                    "create folder: operation deadline exceeded".to_string(),
                ));
            }
            let auth = self.auth_header()?;
            let started = Instant::now();
            let result = self
                .agent
                .put(&url)
                .header("Authorization", &auth)
                .header("Accept", "application/json")
                .send_empty();
            let elapsed = started.elapsed();
            let status = result.as_ref().ok().map(|resp| resp.status().as_u16());
            telemetry::remote_request(class, status, elapsed, attempt + 1);
            match classify("create folder", result) {
                Outcome::Done(_) => {
                    self.trace_line("create folder", status, elapsed, "");
                    let folder = self.get(&path)?;
                    if !folder.is_folder() {
                        return Err(RemoteError::Conflict(format!(
                            "{path} exists and is not a folder"
                        )));
                    }
                    return Ok(folder);
                }
                Outcome::Unauthorized(detail) => {
                    if refreshed || attempt + 1 >= self.policy.attempts {
                        return Err(RemoteError::Auth(detail));
                    }
                    refreshed = true;
                    self.invalidate_token();
                }
                Outcome::Conflict { detail, code } => {
                    if code == "DiskPathDoesntExistsError" {
                        return Err(RemoteError::NotFound(detail));
                    }
                    let existing = self.get(&path)?;
                    if existing.is_folder() {
                        return Ok(existing);
                    }
                    return Err(RemoteError::Conflict(detail));
                }
                Outcome::Fail(error) => return Err(error),
                Outcome::Retry(detail, after, reason) => {
                    last = Some(detail);
                    if attempt + 1 < self.policy.attempts {
                        let delay = after
                            .map(|server| server.min(self.policy.cap))
                            .unwrap_or_else(|| self.policy.delay(attempt));
                        if !self.sleep_before_retry(class, reason, delay) {
                            return Err(RemoteError::Network(
                                "create folder: operation deadline exceeded".to_string(),
                            ));
                        }
                    }
                }
            }
        }
        Err(RemoteError::Network(last.unwrap_or_else(|| {
            "create folder: retries exhausted".to_string()
        })))
    }

    fn upload_small(
        &self,
        parent: &str,
        name: &str,
        _id: &str,
        bytes: &[u8],
        _props: &BTreeMap<String, String>,
    ) -> Result<RemoteFile, RemoteError> {
        let md5 = md5_bytes(bytes);
        let len = bytes.len() as u64;
        self.upload_with_body(parent, name, len, md5, |href| {
            Ok(self
                .agent
                .put(href)
                .header("Content-Type", "application/octet-stream")
                .send(bytes))
        })
    }

    fn upload_file(
        &self,
        parent: &str,
        name: &str,
        source: &Path,
        _checkpoint: &mut UploadCheckpoint,
        _persist: &mut dyn FnMut(&UploadCheckpoint) -> std::io::Result<()>,
    ) -> Result<RemoteFile, RemoteError> {
        let (mut file, stamp, md5) = open_source(source)?;
        let len = stamp.size;
        self.upload_with_body(parent, name, len, md5, |href| {
            stamp.unchanged(&file, source)?;
            file.seek(SeekFrom::Start(0))?;
            let response = self
                .agent
                .put(href)
                .header("Content-Type", "application/octet-stream")
                .header("Content-Length", &len.to_string())
                .send(SendBody::from_reader(&mut file));
            stamp.unchanged(&file, source)?;
            Ok(response)
        })
    }

    fn download_range(&self, id: &str, offset: u64, len: u64) -> Result<Vec<u8>, RemoteError> {
        let path = canonicalize_path(id)?;
        if len == 0 {
            return Ok(Vec::new());
        }
        let end = offset
            .checked_add(len - 1)
            .ok_or_else(|| RemoteError::Protocol("download range overflow".to_string()))?;
        let range = format!("bytes={offset}-{end}");
        let class = RequestClass::Download;
        let mut last = None;
        for attempt in 0..self.policy.attempts {
            let href = self.request_download_ticket(&path)?;
            if !self.pacer.wait(&self.policy, false, self.deadline()) {
                return Err(RemoteError::Network(
                    "download range: operation deadline exceeded".to_string(),
                ));
            }
            let started = Instant::now();
            let result = self.get_download_response(&href, Some(&range))?;
            let elapsed = started.elapsed();
            let status = result.as_ref().ok().map(|resp| resp.status().as_u16());
            telemetry::remote_request(class, status, elapsed, attempt + 1);
            match classify("download range", result) {
                Outcome::Done(mut response) => {
                    let status_code = response.status().as_u16();
                    if status_code != 206 && !(status_code == 200 && offset == 0) {
                        return Err(RemoteError::Protocol(format!(
                            "download range: unexpected HTTP {status_code}"
                        )));
                    }
                    if status_code == 206
                        && let Some(content_range) = header(&response, "content-range")
                    {
                        let expected_prefix = format!("bytes {offset}-{end}/");
                        if !content_range.starts_with(&expected_prefix) {
                            return Err(RemoteError::Protocol(format!(
                                "download range: unexpected Content-Range {content_range:?}"
                            )));
                        }
                    }
                    let bytes = match response
                        .body_mut()
                        .with_config()
                        .limit(len + 1)
                        .read_to_vec()
                    {
                        Ok(bytes) => bytes,
                        Err(ureq::Error::Timeout(ureq::Timeout::Global)) => {
                            return Err(RemoteError::Network(
                                "download range: operation deadline exceeded".to_string(),
                            ));
                        }
                        Err(error) => {
                            last = Some(format!("download range: read body: {error}"));
                            if attempt + 1 < self.policy.attempts {
                                let delay = self.policy.delay(attempt);
                                if !self.sleep_before_retry(class, "body", delay) {
                                    return Err(RemoteError::Network(
                                        "download range: operation deadline exceeded".to_string(),
                                    ));
                                }
                            }
                            continue;
                        }
                    };
                    if bytes.len() as u64 == len {
                        return Ok(bytes);
                    }
                    if (bytes.len() as u64) > len {
                        return Err(RemoteError::Protocol(
                            "download range returned more bytes than requested".to_string(),
                        ));
                    }
                    last = Some(format!(
                        "download range truncated: got {} of {len} bytes",
                        bytes.len()
                    ));
                    if attempt + 1 < self.policy.attempts {
                        let delay = self.policy.delay(attempt);
                        if !self.sleep_before_retry(class, "truncated", delay) {
                            return Err(RemoteError::Network(
                                "download range: operation deadline exceeded".to_string(),
                            ));
                        }
                    }
                }
                Outcome::Unauthorized(detail) => return Err(RemoteError::Auth(detail)),
                Outcome::Conflict { detail, .. } => return Err(RemoteError::Conflict(detail)),
                Outcome::Fail(error) => return Err(error),
                Outcome::Retry(detail, after, reason) => {
                    last = Some(detail);
                    if attempt + 1 < self.policy.attempts {
                        let delay = after
                            .map(|server| server.min(self.policy.cap))
                            .unwrap_or_else(|| self.policy.delay(attempt));
                        if !self.sleep_before_retry(class, reason, delay) {
                            return Err(RemoteError::Network(
                                "download range: operation deadline exceeded".to_string(),
                            ));
                        }
                    }
                }
            }
        }
        Err(RemoteError::Network(last.unwrap_or_else(|| {
            "download range: retries exhausted".to_string()
        })))
    }

    fn download_bytes(&self, file: &RemoteFile, max_len: u64) -> Result<Vec<u8>, RemoteError> {
        let path = canonicalize_path(&file.id)?;
        if file.size.is_some_and(|size| size > max_len) {
            return Err(RemoteError::Integrity(format!(
                "{} exceeds {max_len} bytes",
                file.name
            )));
        }
        let class = RequestClass::Download;
        let mut last = None;
        for attempt in 0..self.policy.attempts {
            let href = self.request_download_ticket(&path)?;
            if !self.pacer.wait(&self.policy, false, self.deadline()) {
                return Err(RemoteError::Network(
                    "download bytes: operation deadline exceeded".to_string(),
                ));
            }
            let started = Instant::now();
            let result = self.get_download_response(&href, None)?;
            let elapsed = started.elapsed();
            let status = result.as_ref().ok().map(|resp| resp.status().as_u16());
            telemetry::remote_request(class, status, elapsed, attempt + 1);
            match classify("download bytes", result) {
                Outcome::Done(mut response) => {
                    let bytes = match response
                        .body_mut()
                        .with_config()
                        .limit(max_len + 1)
                        .read_to_vec()
                    {
                        Ok(bytes) => bytes,
                        Err(ureq::Error::Timeout(ureq::Timeout::Global)) => {
                            return Err(RemoteError::Network(
                                "download bytes: operation deadline exceeded".to_string(),
                            ));
                        }
                        Err(error) => {
                            last = Some(format!("download bytes: read body: {error}"));
                            if attempt + 1 < self.policy.attempts {
                                let delay = self.policy.delay(attempt);
                                if !self.sleep_before_retry(class, "body", delay) {
                                    return Err(RemoteError::Network(
                                        "download bytes: operation deadline exceeded".to_string(),
                                    ));
                                }
                            }
                            continue;
                        }
                    };
                    if bytes.len() as u64 > max_len {
                        return Err(RemoteError::Integrity(format!(
                            "{} exceeds {max_len} bytes",
                            file.name
                        )));
                    }
                    if file.size.is_some_and(|size| size != bytes.len() as u64) {
                        last = Some(format!(
                            "download bytes truncated for {}: got {} of {} bytes",
                            file.name,
                            bytes.len(),
                            file.size.unwrap_or(0)
                        ));
                        if attempt + 1 < self.policy.attempts {
                            let delay = self.policy.delay(attempt);
                            if !self.sleep_before_retry(class, "truncated", delay) {
                                return Err(RemoteError::Network(
                                    "download bytes: operation deadline exceeded".to_string(),
                                ));
                            }
                            continue;
                        }
                        return Err(RemoteError::Integrity(format!(
                            "{} size mismatch",
                            file.name
                        )));
                    }
                    if file
                        .md5
                        .is_some_and(|expected| expected != md5_bytes(&bytes))
                    {
                        return Err(RemoteError::Integrity(format!(
                            "{} md5 mismatch",
                            file.name
                        )));
                    }
                    return Ok(bytes);
                }
                Outcome::Unauthorized(detail) => return Err(RemoteError::Auth(detail)),
                Outcome::Conflict { detail, .. } => return Err(RemoteError::Conflict(detail)),
                Outcome::Fail(error) => return Err(error),
                Outcome::Retry(detail, after, reason) => {
                    last = Some(detail);
                    if attempt + 1 < self.policy.attempts {
                        let delay = after
                            .map(|server| server.min(self.policy.cap))
                            .unwrap_or_else(|| self.policy.delay(attempt));
                        if !self.sleep_before_retry(class, reason, delay) {
                            return Err(RemoteError::Network(
                                "download bytes: operation deadline exceeded".to_string(),
                            ));
                        }
                    }
                }
            }
        }
        Err(RemoteError::Network(last.unwrap_or_else(|| {
            "download bytes: retries exhausted".to_string()
        })))
    }

    fn download_to(&self, file: &RemoteFile, dest: &Path) -> Result<(), RemoteError> {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

        let path = canonicalize_path(&file.id)?;
        let (Some(size), Some(md5)) = (file.size, file.md5) else {
            return Err(RemoteError::Protocol(format!(
                "{} lacks a size or md5 for download",
                file.name
            )));
        };
        self.check_download_deadline()?;
        let class = RequestClass::Download;
        let mut out = OpenOptions::new()
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .read(true)
            .write(true)
            .open(dest)?;
        let meta = out.metadata()?;
        if !meta.is_file() || meta.nlink() != 1 || meta.uid() != super::current_uid() {
            return Err(RemoteError::Local(format!(
                "{} is not a regular, unshared download file",
                dest.display()
            )));
        }
        let mut written = meta.len();
        let mut restarted = false;
        if written >= size {
            if written == size && self.verify_download(&mut out, md5, size)? {
                return Ok(());
            }
            out.set_len(0)?;
            written = 0;
            restarted = true;
        }
        let mut last = None;
        for attempt in 0..self.policy.attempts {
            let href = self.request_download_ticket(&path)?;
            if !self.pacer.wait(&self.policy, false, self.deadline()) {
                return Err(RemoteError::Network(
                    "download file: operation deadline exceeded".to_string(),
                ));
            }
            let range = (written > 0).then(|| format!("bytes={written}-"));
            let started = Instant::now();
            let result = self.get_download_response(&href, range.as_deref())?;
            let elapsed = started.elapsed();
            let status = result.as_ref().ok().map(|resp| resp.status().as_u16());
            telemetry::remote_request(class, status, elapsed, attempt + 1);
            let (reason, delay) = match classify("download file", result) {
                Outcome::Done(mut response) => {
                    let start = download_offset(&response, written, size)?;
                    if start != written {
                        out.set_len(start)?;
                        written = start;
                    }
                    out.seek(SeekFrom::Start(start))?;
                    let mut reader = response
                        .body_mut()
                        .as_reader()
                        .take((size - start).saturating_add(1));
                    let mut buffer = vec![0u8; 256 << 10];
                    let mut stream_err = None;
                    loop {
                        match reader.read(&mut buffer) {
                            Ok(0) => break,
                            Ok(read) if read as u64 > size - written => {
                                out.set_len(start)?;
                                return Err(RemoteError::Integrity(format!(
                                    "{} exceeds its declared size of {size} bytes",
                                    file.name
                                )));
                            }
                            Ok(read) => {
                                out.write_all(&buffer[..read])?;
                                written += read as u64;
                            }
                            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {
                                continue;
                            }
                            Err(error) => {
                                stream_err = Some(error);
                                break;
                            }
                        }
                    }
                    if let Some(error) = stream_err {
                        if written == size {
                            // No clean EOF: do not issue an unsatisfiable Range at EOF.
                            out.set_len(start)?;
                            written = start;
                        }
                        self.check_download_deadline()?;
                        last = Some(format!("download file: read stream: {error}"));
                        ("body", self.policy.delay(attempt))
                    } else if written < size {
                        if attempt + 1 == self.policy.attempts {
                            return Err(RemoteError::Integrity(format!(
                                "{} size mismatch: got {written} of {size} bytes",
                                file.name
                            )));
                        }
                        ("truncated", self.policy.delay(attempt))
                    } else if self.verify_download(&mut out, md5, size)? {
                        return Ok(());
                    } else {
                        out.set_len(0)?;
                        if start == 0 || restarted || attempt + 1 == self.policy.attempts {
                            return Err(RemoteError::Integrity(format!(
                                "{} md5 mismatch",
                                file.name
                            )));
                        }
                        written = 0;
                        restarted = true;
                        ("checksum", self.policy.delay(attempt))
                    }
                }
                Outcome::Unauthorized(detail) => return Err(RemoteError::Auth(detail)),
                Outcome::Conflict { detail, .. } => return Err(RemoteError::Conflict(detail)),
                Outcome::Fail(error) => return Err(error),
                Outcome::Retry(detail, after, reason) => {
                    last = Some(detail);
                    let delay = after
                        .map(|server| server.min(self.policy.cap))
                        .unwrap_or_else(|| self.policy.delay(attempt));
                    (reason, delay)
                }
            };
            if attempt + 1 < self.policy.attempts && !self.sleep_before_retry(class, reason, delay)
            {
                return Err(RemoteError::Network(
                    "download file: operation deadline exceeded".to_string(),
                ));
            }
        }
        Err(RemoteError::Network(last.unwrap_or_else(|| {
            "download file: retries exhausted".to_string()
        })))
    }

    fn delete(&self, id: &str) -> Result<(), RemoteError> {
        let path = canonicalize_path(id)?;
        let url = self.url(&format!(
            "/v1/disk/resources?path={}&permanently=true",
            form_encode(&path)
        ));
        let pending_href: Option<String> = self.send_api(
            "bin delete",
            true,
            |auth| {
                self.agent
                    .delete(&url)
                    .header("Authorization", auth)
                    .header("Accept", "application/json")
                    .call()
            },
            |response| {
                if response.status().as_u16() == 202 {
                    match parse_json::<LinkResponse>("bin delete", response) {
                        Step::Done(link) => Step::Done(Some(link.href)),
                        Step::Retry(detail) => Step::Retry(detail),
                        Step::Fail(error) => Step::Fail(error),
                    }
                } else {
                    Step::Done(None)
                }
            },
        )?;
        if let Some(href) = pending_href {
            self.poll_operation(&href)?;
        }
        Ok(())
    }

    fn retry_policy(&self) -> RetryPolicy {
        self.policy
    }

    fn set_retry_policy(&mut self, policy: RetryPolicy) {
        self.policy = policy;
    }

    fn deadline(&self) -> Option<Instant> {
        *self
            .deadline
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    fn set_deadline(&mut self, deadline: Option<Instant>) {
        *self
            .deadline
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = deadline;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::remote::TestDir;
    use crate::remote::yandex_fake::{FakeYandexDisk, YANDEX_OAUTH_TOKEN, YandexFault, YandexOp};

    #[test]
    fn path_validation_and_normalization_refuse_traversal_and_bad_prefixes() {
        assert_eq!(
            normalize_folder_path("ZeroTrust Drive", false).unwrap(),
            "disk:/ZeroTrust Drive"
        );
        assert_eq!(
            normalize_folder_path("/Backups/Vault/", false).unwrap(),
            "disk:/Backups/Vault"
        );
        assert_eq!(
            normalize_folder_path("ZeroTrust Drive", true).unwrap(),
            "app:/ZeroTrust Drive"
        );
        assert_eq!(
            normalize_folder_path("app:/Vault", true).unwrap(),
            "app:/Vault"
        );
        assert!(normalize_folder_path("disk:/Vault", true).is_err());
        assert!(normalize_folder_path("disk:/a/../b", false).is_err());
        assert!(normalize_folder_path("disk:/a//b", false).is_err());
        assert!(normalize_folder_path("", false).is_err());

        assert_eq!(
            join_path("disk:/", "ZeroTrust Drive").unwrap(),
            "disk:/ZeroTrust Drive"
        );
        assert_eq!(
            join_path("disk:/ZeroTrust Drive", "packs").unwrap(),
            "disk:/ZeroTrust Drive/packs"
        );
        assert!(join_path("disk:/ZeroTrust Drive", "../escape").is_err());
        assert!(join_path("disk:/ZeroTrust Drive", "a/b").is_err());
    }

    #[test]
    fn token_sources_and_client_never_leak_secrets_in_debug_or_errors() {
        let token = "y0_AgAAAA_super_secret_yandex_token";
        let source = StaticTokenSource::new(token.to_string()).unwrap();
        assert!(!format!("{source:?}").contains(token));

        let client = YandexOAuthClient::from_parts("client123", "secret456").unwrap();
        let debug = format!("{client:?}");
        assert!(debug.contains("client123"));
        assert!(!debug.contains("secret456"));

        let refresh = YandexRefreshTokenSource::new(
            client,
            "refresh_super_secret".to_string(),
            "https://oauth.yandex.com/token",
        );
        let refresh_debug = format!("{refresh:?}");
        assert!(!refresh_debug.contains("refresh_super_secret"));
        assert!(!refresh_debug.contains("secret456"));

        let fake = FakeYandexDisk::start();
        let bad = YandexDisk::with_endpoint(
            fake.base_url(),
            Box::new(StaticTokenSource::new("y0_bad_secret_token".to_string()).unwrap()),
            fake.fast_policy(),
        );
        let err = bad.about().unwrap_err().to_string();
        assert!(!err.contains("y0_bad_secret_token"), "{err}");
    }

    #[test]
    fn yandex_oauth_client_parses_flat_and_nested_json_privately() {
        let flat =
            YandexOAuthClient::parse(br#"{"client_id":"id-1","client_secret":"sec-1"}"#).unwrap();
        assert_eq!(flat.id, "id-1");
        let nested = YandexOAuthClient::parse(
            br#"{"installed":{"client_id":"id-2","client_secret":"sec-2"}}"#,
        )
        .unwrap();
        assert_eq!(nested.id, "id-2");
        assert!(YandexOAuthClient::parse(br#"{"client_id":"only"}"#).is_err());

        let fake = FakeYandexDisk::start();
        let agent = super::super::gdrive::http_agent();
        let refresh = YandexRefreshTokenSource::new(
            flat,
            "yandex-refresh-token".to_string(),
            &fake.token_url(),
        );
        let (access, ttl) = refresh.fetch(&agent).unwrap();
        assert_eq!(access, YANDEX_OAUTH_TOKEN);
        assert!(ttl.as_secs() >= 60);
    }

    #[test]
    fn yandex_operations_cover_folders_pagination_conflicts_202_ranges_redirects_and_delete() {
        let fake = FakeYandexDisk::start();
        let root = "disk:/ZeroTrust Drive";
        let client = fake.client().with_page_limit(2);

        // Create nested folders and verify idempotency.
        let folder = client.resolve_folder_path(root).unwrap();
        assert!(folder.is_folder());
        assert_eq!(folder.id, root);
        let again = client
            .create_folder("disk:/", "ZeroTrust Drive", "")
            .unwrap();
        assert_eq!(again.id, root);

        // Verify Authorization: OAuth header is sent on API calls.
        assert!(fake.saw_oauth_header(YANDEX_OAUTH_TOKEN));

        // Upload several files to trigger multi-page listing (page_limit = 2).
        for idx in 0..5 {
            let body = format!("payload-{idx}-0123456789abcdef");
            let uploaded = client
                .upload_small(
                    root,
                    &format!("item-{idx}.bin"),
                    "",
                    body.as_bytes(),
                    &BTreeMap::new(),
                )
                .unwrap();
            assert_eq!(uploaded.id, format!("{root}/item-{idx}.bin"));
            assert_eq!(uploaded.size(), Some(body.len() as u64));
            assert_eq!(uploaded.md5(), Some(md5_bytes(body.as_bytes())));
        }
        assert!(
            !fake.transfer_received_auth(),
            "pre-signed URLs must never receive OAuth header"
        );
        let listed = client.list(root).unwrap();
        assert_eq!(listed.len(), 5);
        assert!(fake.count(YandexOp::List) >= 3);

        // overwrite=false conflict: different bytes -> Conflict; identical bytes -> Ok.
        let conflict = client
            .upload_small(root, "item-0.bin", "", b"different-bytes", &BTreeMap::new())
            .unwrap_err();
        assert!(matches!(conflict, RemoteError::Conflict(_)), "{conflict}");
        let identical = client
            .upload_small(
                root,
                "item-0.bin",
                "",
                b"payload-0-0123456789abcdef",
                &BTreeMap::new(),
            )
            .unwrap();
        assert_eq!(identical.id, format!("{root}/item-0.bin"));

        // 202 Accepted async materialization on PUT waits until resource metadata confirms size+md5.
        fake.inject(YandexOp::UploadPut, YandexFault::Accept202Delayed(2));
        let async_file = client
            .upload_small(
                root,
                "delayed.bin",
                "",
                b"async-pack-bytes",
                &BTreeMap::new(),
            )
            .unwrap();
        assert_eq!(async_file.md5(), Some(md5_bytes(b"async-pack-bytes")));

        // Range read + redirect handling without leaking Authorization header.
        fake.enable_download_redirect(true);
        let slice = client.download_range(&async_file.id, 6, 4).unwrap();
        assert_eq!(slice, b"pack");
        assert!(!fake.transfer_received_auth());

        // download_to with transient truncation resumes via Range and verifies MD5.
        fake.inject(YandexOp::DownloadGet, YandexFault::TruncateBody(5));
        let scratch = TestDir::new("yandex-dl");
        let dest = scratch.path().join("delayed.bin");
        client.download_to(&async_file, &dest).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), b"async-pack-bytes");

        // Corrupt download is rejected with Integrity error.
        fake.inject(YandexOp::DownloadGet, YandexFault::CorruptBody);
        let corrupt = client.download_bytes(&async_file, 1024).unwrap_err();
        assert!(matches!(corrupt, RemoteError::Integrity(_)), "{corrupt}");

        // Delete (immediate 204 and async 202 operation polling) + NotFound on second delete.
        client.delete(&async_file.id).unwrap();
        assert!(matches!(
            client.delete(&async_file.id),
            Err(RemoteError::NotFound(_))
        ));

        fake.enable_async_delete(2);
        client.delete(&format!("{root}/item-4.bin")).unwrap();
        assert_eq!(client.list(root).unwrap().len(), 4);
    }

    #[test]
    #[ignore = "benchmark; run with --ignored --nocapture"]
    fn bench_yandex_pack_restart() {
        let fake = FakeYandexDisk::start();
        let client = fake.client();
        let bytes = crate::remote::sync::tests::content(73, 8 << 20);
        let id = "disk:/bench.zpk";
        fake.put_raw(id, &bytes);
        let file = client.get(id).unwrap();
        let dir = TestDir::new("yandex-bench");
        let dest = dir.path().join("pack");
        for percent in [0, 50, 90, 100] {
            let prefix = bytes.len() * percent / 100;
            std::fs::write(&dest, &bytes[..prefix]).unwrap();
            let started = Instant::now();
            client.download_to(&file, &dest).unwrap();
            let elapsed = started.elapsed();
            assert_eq!(std::fs::read(&dest).unwrap(), bytes);
            let transfers = fake.take_downloads(id);
            let sent = transfers.iter().map(|(_, len)| len).sum::<usize>();
            eprintln!(
                "prefix={prefix} gets={} bytes={sent} elapsed_us={}",
                transfers.len(),
                elapsed.as_micros()
            );
        }
    }

    #[test]
    fn yandex_pack_restart_resumes_after_exhaustion_and_rechecks_complete_files() {
        let fake = FakeYandexDisk::start();
        let mut client = fake.client();
        let id = "disk:/restart.zpk";
        let bytes = b"0123456789";
        fake.put_raw(id, bytes);
        let file = client.get(id).unwrap();
        let dir = TestDir::new("yandex-restart");
        let dest = dir.path().join("pack");
        client.set_retry_policy(RetryPolicy {
            attempts: 1,
            ..fake.fast_policy()
        });
        fake.inject(YandexOp::DownloadGet, YandexFault::TruncateBody(4));
        assert!(client.download_to(&file, &dest).is_err());
        assert_eq!(std::fs::read(&dest).unwrap(), &bytes[..4]);
        let client = fake.client();
        fake.enable_download_redirect(true);
        client.download_to(&file, &dest).unwrap();
        client.download_to(&file, &dest).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), bytes);
        assert_eq!(
            fake.take_downloads(id),
            [(None, 4), (Some("bytes=4-".into()), 6)]
        );
        assert!(!fake.transfer_received_auth());
        for stale in [&b"XXXXXXXXXX"[..], b"too many bytes", b""] {
            std::fs::write(&dest, stale).unwrap();
            client.download_to(&file, &dest).unwrap();
            assert_eq!(std::fs::read(&dest).unwrap(), bytes);
            assert_eq!(fake.take_downloads(id), [(None, 10)]);
        }
    }

    #[test]
    fn yandex_pack_restart_validates_ranges_and_limits_writes() {
        let fake = FakeYandexDisk::start();
        let client = fake.client();
        let id = "disk:/range.zpk";
        let bytes = b"0123456789";
        fake.put_raw(id, bytes);
        let file = client.get(id).unwrap();
        let dir = TestDir::new("yandex-range");
        let dest = dir.path().join("pack");
        std::fs::write(&dest, &bytes[..4]).unwrap();
        for range in [
            None,
            Some("bad"),
            Some("bytes 3-8/10"),
            Some("bytes 4-8/10"),
            Some("bytes 4-9/11"),
        ] {
            fake.inject(YandexOp::DownloadGet, YandexFault::ContentRange(range));
            let result = client.download_to(&file, &dest);
            assert!(
                matches!(result, Err(RemoteError::Protocol(_))),
                "{result:?}"
            );
            assert_eq!(std::fs::read(&dest).unwrap(), &bytes[..4]);
        }
        fake.inject(YandexOp::DownloadGet, YandexFault::IgnoreRange);
        client.download_to(&file, &dest).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), bytes);
        for prefix in [0, 4] {
            std::fs::write(&dest, &bytes[..prefix]).unwrap();
            fake.inject(YandexOp::DownloadGet, YandexFault::ExtraByte);
            let result = client.download_to(&file, &dest);
            assert!(
                matches!(result, Err(RemoteError::Integrity(_))),
                "{result:?}"
            );
            assert!(dest.metadata().unwrap().len() < bytes.len() as u64);
        }
    }

    #[test]
    fn yandex_pack_restart_refuses_links_and_missing_metadata_before_writing() {
        let fake = FakeYandexDisk::start();
        let client = fake.client();
        let id = "disk:/links.zpk";
        fake.put_raw(id, b"0123456789");
        let mut file = client.get(id).unwrap();
        let dir = TestDir::new("yandex-links");
        let original = dir.path().join("original");
        let dest = dir.path().join("pack");
        std::fs::write(&original, b"keep").unwrap();
        std::os::unix::fs::symlink(&original, &dest).unwrap();
        assert!(matches!(
            client.download_to(&file, &dest),
            Err(RemoteError::Local(_))
        ));
        std::fs::remove_file(&dest).unwrap();
        std::fs::hard_link(&original, &dest).unwrap();
        assert!(matches!(
            client.download_to(&file, &dest),
            Err(RemoteError::Local(_))
        ));
        std::fs::remove_file(&dest).unwrap();
        file.md5 = None;
        assert!(matches!(
            client.download_to(&file, &original),
            Err(RemoteError::Protocol(_))
        ));
        assert_eq!(std::fs::read(&original).unwrap(), b"keep");
        assert_eq!(fake.count(YandexOp::DownloadTicket), 0);
    }

    #[test]
    fn yandex_pack_restart_retries_a_stale_prefix_only_once_within_budget() {
        let fake = FakeYandexDisk::start();
        let mut client = fake.client();
        let id = "disk:/stale.zpk";
        let bytes = b"0123456789";
        fake.put_raw(id, bytes);
        let file = client.get(id).unwrap();
        let dir = TestDir::new("yandex-stale");
        let dest = dir.path().join("pack");
        std::fs::write(&dest, b"old").unwrap();
        client.download_to(&file, &dest).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), bytes);
        assert_eq!(
            fake.take_downloads(id),
            [(Some("bytes=3-".into()), 7), (None, 10)]
        );
        for attempts in [6, 1] {
            std::fs::write(&dest, b"old").unwrap();
            client.set_retry_policy(RetryPolicy {
                attempts,
                ..fake.fast_policy()
            });
            for _ in 0..attempts.min(2) {
                fake.inject(YandexOp::DownloadGet, YandexFault::CorruptBody);
            }
            let result = client.download_to(&file, &dest);
            assert!(
                matches!(result, Err(RemoteError::Integrity(_))),
                "{result:?}"
            );
            assert_eq!(fake.take_downloads(id).len(), attempts.min(2) as usize);
            assert_eq!(dest.metadata().unwrap().len(), 0);
        }
        std::fs::write(&dest, b"old").unwrap();
        client.set_deadline(Some(Instant::now()));
        assert!(matches!(
            client.download_to(&file, &dest),
            Err(RemoteError::Network(_))
        ));
        assert!(fake.take_downloads(id).is_empty());
        assert_eq!(std::fs::read(&dest).unwrap(), b"old");
        std::fs::write(&dest, bytes).unwrap();
        assert!(matches!(
            client.download_to(&file, &dest),
            Err(RemoteError::Network(_))
        ));
        assert_eq!(std::fs::read(&dest).unwrap(), bytes);
    }

    #[test]
    fn yandex_retries_429_5xx_commit_then_drop_and_honors_deadline() {
        let fake = FakeYandexDisk::start();
        let root = "disk:/ZeroTrust Drive";
        let mut client = fake.client();
        client.resolve_folder_path(root).unwrap();

        // 429 with Retry-After + 503 on upload ticket and CommitThenDrop on PUT all recover.
        fake.inject(
            YandexOp::UploadTicket,
            YandexFault::Status(429, "TooManyRequests", Some(0)),
        );
        fake.inject(
            YandexOp::UploadTicket,
            YandexFault::Status(503, "ServiceUnavailable", None),
        );
        fake.inject(YandexOp::UploadPut, YandexFault::CommitThenDrop);
        let uploaded = client
            .upload_small(
                root,
                "resilient.bin",
                "",
                b"immutable-payload",
                &BTreeMap::new(),
            )
            .unwrap();
        assert_eq!(uploaded.md5(), Some(md5_bytes(b"immutable-payload")));

        // Shared wall-clock deadline aborts retries promptly.
        fake.inject(
            YandexOp::List,
            YandexFault::Delay(Duration::from_millis(120)),
        );
        client.set_deadline(Some(Instant::now() + Duration::from_millis(30)));
        let err = client.list(root).unwrap_err();
        assert!(matches!(err, RemoteError::Network(_)), "{err}");
    }
}
