// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! In-process fake of the Yandex Disk REST v1 API and Yandex OAuth token
//! endpoint for hermetic tests. Plain HTTP on 127.0.0.1, one thread per
//! connection, `Connection: close` on every response.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use serde_json::{Value, json};

use super::provider::RetryPolicy;
use super::yandex::{StaticTokenSource, YANDEX_APP_ROOT, YANDEX_DISK_ROOT, YandexDisk};
use super::{form_pairs, hex, md5_bytes};

pub(crate) const YANDEX_OAUTH_TOKEN: &str = "y0_fake_yandex_oauth_token";
pub(crate) const YANDEX_REFRESH_TOKEN: &str = "yandex-refresh-token";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum YandexOp {
    About,
    Get,
    List,
    CreateFolder,
    UploadTicket,
    UploadPut,
    DownloadTicket,
    DownloadGet,
    Delete,
    Operation,
    Token,
}

#[derive(Clone, Debug)]
#[allow(dead_code)]
pub(crate) enum YandexFault {
    Status(u16, &'static str, Option<u64>),
    Drop,
    CommitThenDrop,
    TruncateBody(usize),
    CorruptBody,
    IgnoreRange,
    ContentRange(Option<&'static str>),
    ExtraByte,
    /// Accept upload PUT with HTTP 202 and withhold the resource from `GET`
    /// for this many checks before materializing it.
    Accept202Delayed(usize),
    Delay(Duration),
}

/// One page request, as seen by a hook set with
/// [`FakeYandexDisk::on_list_page`].
pub(crate) struct ListPage {
    pub(crate) path: String,
    pub(crate) offset: usize,
    /// Names in the folder before the page is answered.
    pub(crate) names: Vec<String>,
}

/// What such a hook changes before that page is answered.
#[derive(Clone, Debug)]
pub(crate) enum ListEdit {
    Put(String, Vec<u8>),
    Remove(String),
    /// Answer with no items, but still with the folder's `total`.
    EmptyPage,
    OmitEmbedded,
    OmitTotal,
}

type ListHook = Box<dyn FnMut(&ListPage) -> Vec<ListEdit> + Send>;

#[derive(Clone, Debug)]
struct Item {
    path: String,
    name: String,
    is_folder: bool,
    content: Vec<u8>,
    /// Remaining `GET` calls that should answer 404 to simulate 202 async move.
    pending_gets: usize,
}

struct UploadTicket {
    path: String,
    overwrite: bool,
}

struct DownloadTicket {
    path: String,
}

struct AsyncOp {
    remaining_polls: usize,
}

struct State {
    items: BTreeMap<String, Item>,
    upload_tickets: HashMap<String, UploadTicket>,
    download_tickets: HashMap<String, DownloadTicket>,
    operations: HashMap<String, AsyncOp>,
    faults: VecDeque<(YandexOp, YandexFault)>,
    counts: HashMap<YandexOp, usize>,
    downloads: Vec<(String, Option<String>, usize)>,
    corrupt_pack: Option<String>,
    next_ticket: u64,
    oauth_headers: Vec<String>,
    transfer_received_auth: bool,
    redirect_downloads: bool,
    async_delete_polls: usize,
    list_hook: Option<ListHook>,
}

impl Default for State {
    fn default() -> Self {
        let mut items = BTreeMap::new();
        for root in [YANDEX_DISK_ROOT, YANDEX_APP_ROOT] {
            items.insert(
                root.to_string(),
                Item {
                    path: root.to_string(),
                    name: root.trim_end_matches('/').to_string(),
                    is_folder: true,
                    content: Vec::new(),
                    pending_gets: 0,
                },
            );
        }
        Self {
            items,
            upload_tickets: HashMap::new(),
            download_tickets: HashMap::new(),
            operations: HashMap::new(),
            faults: VecDeque::new(),
            counts: HashMap::new(),
            downloads: Vec::new(),
            corrupt_pack: None,
            next_ticket: 1,
            oauth_headers: Vec::new(),
            transfer_received_auth: false,
            redirect_downloads: false,
            async_delete_polls: 0,
            list_hook: None,
        }
    }
}

impl State {
    fn take_fault(&mut self, op: YandexOp) -> Option<YandexFault> {
        let pos = self.faults.iter().position(|(target, _)| *target == op)?;
        self.faults.remove(pos).map(|(_, fault)| fault)
    }

    fn count(&mut self, op: YandexOp) {
        *self.counts.entry(op).or_insert(0) += 1;
    }

    fn next_id(&mut self, prefix: &str) -> String {
        let id = format!("{prefix}-{}", self.next_ticket);
        self.next_ticket += 1;
        id
    }

    fn put_file(&mut self, path: &str, bytes: &[u8]) {
        let name = path.rsplit('/').next().unwrap_or(path).to_string();
        self.items.insert(
            path.to_string(),
            Item {
                path: path.to_string(),
                name,
                is_folder: false,
                content: bytes.to_vec(),
                pending_gets: 0,
            },
        );
    }
}

pub(crate) struct FakeYandexDisk {
    base_url: String,
    state: Arc<Mutex<State>>,
    stop: Arc<AtomicBool>,
    listener_addr: std::net::SocketAddr,
}

impl FakeYandexDisk {
    pub(crate) fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind fake Yandex Disk");
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");
        let state = Arc::new(Mutex::new(State::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let server_state = Arc::clone(&state);
        let server_stop = Arc::clone(&stop);
        let server_base = base_url.clone();
        std::thread::Builder::new()
            .name("fake-yandex-disk".to_string())
            .spawn(move || {
                for incoming in listener.incoming() {
                    if server_stop.load(Ordering::Relaxed) {
                        break;
                    }
                    let Ok(stream) = incoming else {
                        break;
                    };
                    let state = Arc::clone(&server_state);
                    let base = server_base.clone();
                    std::thread::spawn(move || handle(stream, state, &base));
                }
            })
            .unwrap();
        Self {
            base_url,
            state,
            stop,
            listener_addr: addr,
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    pub(crate) fn base_url(&self) -> &str {
        &self.base_url
    }

    pub(crate) fn token_url(&self) -> String {
        format!("{}/oauth/token", self.base_url)
    }

    pub(crate) fn fast_policy(&self) -> RetryPolicy {
        RetryPolicy {
            base: Duration::from_millis(5),
            cap: Duration::from_millis(25),
            attempts: 6,
            min_interval: Duration::ZERO,
            burst: 8,
            write_interval: Duration::ZERO,
        }
    }

    pub(crate) fn client(&self) -> YandexDisk {
        YandexDisk::with_endpoint(
            &self.base_url,
            Box::new(StaticTokenSource::new(YANDEX_OAUTH_TOKEN.to_string()).unwrap()),
            self.fast_policy(),
        )
    }

    pub(crate) fn inject(&self, op: YandexOp, fault: YandexFault) {
        self.lock().faults.push_back((op, fault));
    }

    pub(crate) fn count(&self, op: YandexOp) -> usize {
        self.lock().counts.get(&op).copied().unwrap_or(0)
    }

    pub(crate) fn take_downloads(&self, path: &str) -> Vec<(Option<String>, usize)> {
        self.lock()
            .downloads
            .extract_if(.., |(id, _, _)| id == path)
            .map(|(_, range, len)| (range, len))
            .collect()
    }

    pub(crate) fn saw_oauth_header(&self, token: &str) -> bool {
        let expected = format!("OAuth {token}");
        self.lock()
            .oauth_headers
            .iter()
            .any(|header| header == &expected)
    }

    pub(crate) fn transfer_received_auth(&self) -> bool {
        self.lock().transfer_received_auth
    }

    pub(crate) fn enable_download_redirect(&self, enabled: bool) {
        self.lock().redirect_downloads = enabled;
    }

    pub(crate) fn enable_async_delete(&self, polls: usize) {
        self.lock().async_delete_polls = polls;
    }

    /// Inserts or overwrites a raw file directly in the fake server store
    /// (for testing forks, corruption, or external peers).
    pub(crate) fn put_raw(&self, path: &str, bytes: &[u8]) {
        self.lock().put_file(path, bytes);
    }

    /// Runs `hook` before every listing page, so a folder can change between
    /// the pages of one listing.
    pub(crate) fn on_list_page(
        &self,
        hook: impl FnMut(&ListPage) -> Vec<ListEdit> + Send + 'static,
    ) {
        self.lock().list_hook = Some(Box::new(hook));
    }

    pub(crate) fn child_names(&self, parent: &str) -> Vec<String> {
        let state = self.lock();
        let mut names: Vec<String> = direct_children(&state.items, parent)
            .into_iter()
            .map(|item| item.name.clone())
            .collect();
        names.sort();
        names
    }
}

impl Drop for FakeYandexDisk {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect(self.listener_addr);
    }
}

struct Request {
    method: String,
    path: String,
    query: BTreeMap<String, String>,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

fn read_request(stream: &mut TcpStream) -> Option<Request> {
    let mut reader = BufReader::new(stream.try_clone().ok()?);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).ok()? == 0 {
        return None;
    }
    let mut parts = request_line.trim_end_matches(['\r', '\n']).split(' ');
    let method = parts.next()?.to_string();
    let target = parts.next()?;
    let (raw_path, raw_query) = target.split_once('?').unwrap_or((target, ""));
    let query = form_pairs(raw_query)?;
    let mut headers = HashMap::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).ok()? == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, value)) = trimmed.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
        }
    }
    let body = if headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        read_chunked(&mut reader)?
    } else if let Some(len) = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
    {
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf).ok()?;
        buf
    } else {
        Vec::new()
    };
    Some(Request {
        method,
        path: raw_path.to_string(),
        query,
        headers,
        body,
    })
}

fn read_chunked(reader: &mut BufReader<TcpStream>) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let mut size_line = String::new();
        if reader.read_line(&mut size_line).ok()? == 0 {
            return None;
        }
        let size_str = size_line.trim().split(';').next().unwrap_or("");
        let size = usize::from_str_radix(size_str, 16).ok()?;
        if size == 0 {
            let mut end = String::new();
            let _ = reader.read_line(&mut end);
            break;
        }
        let mut chunk = vec![0u8; size];
        reader.read_exact(&mut chunk).ok()?;
        out.extend_from_slice(&chunk);
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf).ok()?;
    }
    Some(out)
}

fn send(stream: &mut TcpStream, status: u16, extra_headers: &[(&str, String)], body: &[u8]) {
    let reason = match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        206 => "Partial Content",
        302 => "Found",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        416 => "Range Not Satisfiable",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        507 => "Insufficient Storage",
        _ => "Error",
    };
    let mut head = format!("HTTP/1.1 {status} {reason}\r\nConnection: close\r\n");
    for (k, v) in extra_headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    if status != 204 {
        head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes());
    if status != 204 {
        let _ = stream.write_all(body);
    }
    let _ = stream.flush();
    let _ = stream.shutdown(Shutdown::Write);
}

fn send_json(stream: &mut TcpStream, status: u16, value: &Value) {
    let body = serde_json::to_vec(value).unwrap();
    send(
        stream,
        status,
        &[("Content-Type", "application/json".to_string())],
        &body,
    );
}

fn send_error(stream: &mut TcpStream, status: u16, error: &str, retry_after: Option<u64>) {
    let body = serde_json::to_vec(&json!({
        "error": error,
        "message": format!("fake yandex error: {error}"),
        "description": error,
    }))
    .unwrap();
    let mut headers = vec![("Content-Type", "application/json".to_string())];
    if let Some(secs) = retry_after {
        headers.push(("Retry-After", secs.to_string()));
    }
    send(stream, status, &headers, &body);
}

fn parent_path(path: &str) -> Option<String> {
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

fn direct_children<'a>(items: &'a BTreeMap<String, Item>, parent: &str) -> Vec<&'a Item> {
    items
        .values()
        .filter(|item| item.pending_gets == 0 && parent_path(&item.path).as_deref() == Some(parent))
        .collect()
}

fn edit_list_page(state: &mut State, path: &str, offset: usize) -> Vec<ListEdit> {
    let Some(mut hook) = state.list_hook.take() else {
        return Vec::new();
    };
    let names = direct_children(&state.items, path)
        .into_iter()
        .map(|item| item.name.clone())
        .collect();
    let edits = hook(&ListPage {
        path: path.to_string(),
        offset,
        names,
    });
    state.list_hook = Some(hook);
    for edit in &edits {
        match edit {
            ListEdit::Put(path, bytes) => state.put_file(path, bytes),
            ListEdit::Remove(path) => {
                state.items.remove(path);
            }
            ListEdit::EmptyPage | ListEdit::OmitEmbedded | ListEdit::OmitTotal => {}
        }
    }
    edits
}

fn item_json(item: &Item) -> Value {
    if item.is_folder {
        json!({
            "name": item.name,
            "path": item.path,
            "type": "dir",
        })
    } else {
        json!({
            "name": item.name,
            "path": item.path,
            "type": "file",
            "size": item.content.len() as u64,
            "md5": hex(&md5_bytes(&item.content)),
        })
    }
}

fn check_auth(req: &Request, state: &mut State) -> bool {
    let Some(header) = req.headers.get("authorization") else {
        return false;
    };
    state.oauth_headers.push(header.clone());
    header == &format!("OAuth {YANDEX_OAUTH_TOKEN}")
}

fn apply_pre_fault(stream: &mut TcpStream, fault: Option<YandexFault>) -> Option<YandexFault> {
    match fault? {
        YandexFault::Status(code, err, after) => {
            send_error(stream, code, err, after);
            None
        }
        YandexFault::Drop => {
            let _ = stream.shutdown(Shutdown::Both);
            None
        }
        YandexFault::Delay(duration) => {
            std::thread::sleep(duration);
            None
        }
        other => Some(other),
    }
}

fn handle(mut stream: TcpStream, state: Arc<Mutex<State>>, base_url: &str) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let Some(req) = read_request(&mut stream) else {
        return;
    };

    // OAuth token endpoint (no OAuth header required).
    if req.method == "POST" && req.path == "/oauth/token" {
        let fault = {
            let mut guard = state.lock().unwrap();
            guard.count(YandexOp::Token);
            guard.take_fault(YandexOp::Token)
        };
        if let Some(YandexFault::Status(code, err, after)) = fault {
            send_error(&mut stream, code, err, after);
            return;
        }
        let body = String::from_utf8_lossy(&req.body);
        let form = form_pairs(&body).unwrap_or_default();
        let ok = match form.get("grant_type").map(String::as_str) {
            Some("refresh_token") => {
                form.get("refresh_token").map(String::as_str) == Some(YANDEX_REFRESH_TOKEN)
            }
            Some("authorization_code") => form.contains_key("code"),
            _ => false,
        };
        if ok {
            send_json(
                &mut stream,
                200,
                &json!({
                    "access_token": YANDEX_OAUTH_TOKEN,
                    "expires_in": 3600,
                    "refresh_token": YANDEX_REFRESH_TOKEN,
                    "token_type": "bearer",
                }),
            );
        } else {
            send_json(&mut stream, 400, &json!({ "error": "invalid_grant" }));
        }
        return;
    }

    // Pre-signed upload URL (must NEVER receive Authorization header).
    if req.method == "PUT" && req.path.starts_with("/upload/") {
        let ticket_id = &req.path["/upload/".len()..];
        let (fault, ticket) = {
            let mut guard = state.lock().unwrap();
            guard.count(YandexOp::UploadPut);
            if req.headers.contains_key("authorization") {
                guard.transfer_received_auth = true;
            }
            let fault = guard.take_fault(YandexOp::UploadPut);
            let ticket = guard.upload_tickets.remove(ticket_id);
            (fault, ticket)
        };
        let remaining_fault = match fault {
            Some(YandexFault::Status(code, err, after)) => {
                send_error(&mut stream, code, err, after);
                return;
            }
            Some(YandexFault::Drop) => {
                let _ = stream.shutdown(Shutdown::Both);
                return;
            }
            Some(YandexFault::Delay(d)) => {
                std::thread::sleep(d);
                None
            }
            other => other,
        };
        let Some(ticket) = ticket else {
            send_error(&mut stream, 404, "UploadTicketNotFound", None);
            return;
        };
        let mut guard = state.lock().unwrap();
        if !ticket.overwrite && guard.items.contains_key(&ticket.path) {
            send_error(&mut stream, 409, "DiskResourceAlreadyExistsError", None);
            return;
        }
        let name = ticket
            .path
            .rsplit('/')
            .next()
            .unwrap_or(&ticket.path)
            .to_string();
        let pending_gets = match remaining_fault {
            Some(YandexFault::Accept202Delayed(n)) => n,
            _ => 0,
        };
        guard.items.insert(
            ticket.path.clone(),
            Item {
                path: ticket.path,
                name,
                is_folder: false,
                content: req.body,
                pending_gets,
            },
        );
        drop(guard);
        match remaining_fault {
            Some(YandexFault::CommitThenDrop) => {
                let _ = stream.shutdown(Shutdown::Both);
            }
            Some(YandexFault::Accept202Delayed(_)) => {
                send(&mut stream, 202, &[], b"");
            }
            _ => {
                send(&mut stream, 201, &[], b"");
            }
        }
        return;
    }

    // Pre-signed download URL (and redirect target /storage/).
    if req.method == "GET"
        && (req.path.starts_with("/download/") || req.path.starts_with("/storage/"))
    {
        let is_redirect_stage = req.path.starts_with("/download/");
        let ticket_id = if is_redirect_stage {
            &req.path["/download/".len()..]
        } else {
            &req.path["/storage/".len()..]
        };
        let (should_redirect, fault, item) = {
            let mut guard = state.lock().unwrap();
            if req.headers.contains_key("authorization") {
                guard.transfer_received_auth = true;
            }
            if is_redirect_stage && guard.redirect_downloads {
                (true, None, None)
            } else {
                guard.count(YandexOp::DownloadGet);
                let fault = guard.take_fault(YandexOp::DownloadGet);
                let item = guard
                    .download_tickets
                    .get(ticket_id)
                    .and_then(|ticket| guard.items.get(&ticket.path).cloned());
                (false, fault, item)
            }
        };
        if should_redirect {
            send(
                &mut stream,
                302,
                &[("Location", format!("{base_url}/storage/{ticket_id}"))],
                b"",
            );
            return;
        }
        let remaining_fault = match fault {
            Some(YandexFault::Status(code, err, after)) => {
                send_error(&mut stream, code, err, after);
                return;
            }
            Some(YandexFault::Drop) => {
                let _ = stream.shutdown(Shutdown::Both);
                return;
            }
            Some(YandexFault::Delay(d)) => {
                std::thread::sleep(d);
                None
            }
            other => other,
        };
        let Some(item) = item else {
            send_error(&mut stream, 404, "DiskNotFoundError", None);
            return;
        };
        let mut data = item.content;
        let total = data.len();
        let range = req.headers.get("range");
        let (status, mut headers, mut slice) = if let Some(range) = range
            && !matches!(remaining_fault, Some(YandexFault::IgnoreRange))
        {
            let Some(spec) = range.strip_prefix("bytes=") else {
                send_error(&mut stream, 416, "InvalidRange", None);
                return;
            };
            let Some((start_s, end_s)) = spec.split_once('-') else {
                send_error(&mut stream, 416, "InvalidRange", None);
                return;
            };
            let Ok(start) = start_s.parse::<usize>() else {
                send_error(&mut stream, 416, "InvalidRange", None);
                return;
            };
            let end = if end_s.is_empty() {
                total.saturating_sub(1)
            } else {
                match end_s.parse::<usize>() {
                    Ok(end) => end.min(total.saturating_sub(1)),
                    Err(_) => {
                        send_error(&mut stream, 416, "InvalidRange", None);
                        return;
                    }
                }
            };
            if start >= total || start > end {
                send_error(&mut stream, 416, "RangeNotSatisfiable", None);
                return;
            }
            let slice = data[start..=end].to_vec();
            (
                206,
                vec![("Content-Range", format!("bytes {start}-{end}/{total}"))],
                slice,
            )
        } else {
            (200, Vec::new(), std::mem::take(&mut data))
        };
        if let Some(YandexFault::ContentRange(value)) = remaining_fault {
            headers.clear();
            if let Some(value) = value {
                headers.push(("Content-Range", value.to_owned()));
            }
        }
        if matches!(remaining_fault, Some(YandexFault::ExtraByte)) {
            slice.push(42);
        }
        let served = match remaining_fault {
            Some(YandexFault::TruncateBody(keep)) => keep.min(slice.len()),
            _ => slice.len(),
        };
        {
            let mut guard = state.lock().unwrap();
            if ((guard.corrupt_pack.as_ref() == Some(&item.path)
                && range.is_none_or(|value| value.ends_with('-')))
                || matches!(remaining_fault, Some(YandexFault::CorruptBody)))
                && let Some(last) = slice.last_mut()
            {
                *last ^= 1;
            }
            guard.downloads.push((item.path, range.cloned(), served));
        }
        match remaining_fault {
            Some(YandexFault::TruncateBody(keep)) => {
                let advertised = slice.len();
                let mut head = format!(
                    "HTTP/1.1 {status} OK\r\nConnection: close\r\nContent-Length: {advertised}\r\n"
                );
                for (k, v) in headers {
                    head.push_str(&format!("{k}: {v}\r\n"));
                }
                head.push_str("\r\n");
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(&slice[..keep.min(slice.len())]);
                let _ = stream.flush();
                let _ = stream.shutdown(Shutdown::Both);
            }
            _ => send(&mut stream, status, &headers, &slice),
        }
        return;
    }

    // All /v1/disk endpoints require Authorization: OAuth <token>.
    {
        let mut guard = state.lock().unwrap();
        if !check_auth(&req, &mut guard) {
            send_error(&mut stream, 401, "UnauthorizedError", None);
            return;
        }
    }

    // GET /v1/disk
    if req.method == "GET" && req.path == "/v1/disk" {
        let fault = {
            let mut guard = state.lock().unwrap();
            guard.count(YandexOp::About);
            guard.take_fault(YandexOp::About)
        };
        if let Some(YandexFault::Status(code, err, after)) = fault {
            send_error(&mut stream, code, err, after);
            return;
        }
        let used: u64 = state
            .lock()
            .unwrap()
            .items
            .values()
            .map(|item| item.content.len() as u64)
            .sum();
        send_json(
            &mut stream,
            200,
            &json!({
                "total_space": 10_737_418_240u64,
                "used_space": used,
                "user": {
                    "login": "tester-yandex",
                    "display_name": "Tester Yandex",
                    "uid": "12345678",
                }
            }),
        );
        return;
    }

    // GET /v1/disk/operations/<id>
    if req.method == "GET" && req.path.starts_with("/v1/disk/operations/") {
        let op_id = &req.path["/v1/disk/operations/".len()..];
        let mut guard = state.lock().unwrap();
        guard.count(YandexOp::Operation);
        let Some(op) = guard.operations.get_mut(op_id) else {
            send_error(&mut stream, 404, "DiskNotFoundError", None);
            return;
        };
        let status = if op.remaining_polls > 0 {
            op.remaining_polls -= 1;
            "in-progress"
        } else {
            "success"
        };
        send_json(&mut stream, 200, &json!({ "status": status }));
        return;
    }

    // GET /v1/disk/resources/upload
    if req.method == "GET" && req.path == "/v1/disk/resources/upload" {
        let fault = {
            let mut guard = state.lock().unwrap();
            guard.count(YandexOp::UploadTicket);
            guard.take_fault(YandexOp::UploadTicket)
        };
        if fault.is_some() && apply_pre_fault(&mut stream, fault).is_none() {
            return;
        }
        let Some(path) = req.query.get("path").cloned() else {
            send_error(&mut stream, 400, "FieldValidationError", None);
            return;
        };
        let overwrite = req.query.get("overwrite").is_some_and(|v| v == "true");
        let mut guard = state.lock().unwrap();
        let Some(parent) = parent_path(&path) else {
            send_error(&mut stream, 400, "FieldValidationError", None);
            return;
        };
        if !guard.items.get(&parent).is_some_and(|item| item.is_folder) {
            send_error(&mut stream, 409, "DiskPathDoesntExistsError", None);
            return;
        }
        if !overwrite && guard.items.contains_key(&path) {
            send_error(&mut stream, 409, "DiskResourceAlreadyExistsError", None);
            return;
        }
        let id = guard.next_id("up");
        guard
            .upload_tickets
            .insert(id.clone(), UploadTicket { path, overwrite });
        send_json(
            &mut stream,
            200,
            &json!({
                "href": format!("{base_url}/upload/{id}"),
                "method": "PUT",
                "templated": false,
            }),
        );
        return;
    }

    // GET /v1/disk/resources/download
    if req.method == "GET" && req.path == "/v1/disk/resources/download" {
        let fault = {
            let mut guard = state.lock().unwrap();
            guard.count(YandexOp::DownloadTicket);
            guard.take_fault(YandexOp::DownloadTicket)
        };
        if fault.is_some() && apply_pre_fault(&mut stream, fault).is_none() {
            return;
        }
        let Some(path) = req.query.get("path").cloned() else {
            send_error(&mut stream, 400, "FieldValidationError", None);
            return;
        };
        let mut guard = state.lock().unwrap();
        if !guard
            .items
            .get(&path)
            .is_some_and(|item| !item.is_folder && item.pending_gets == 0)
        {
            send_error(&mut stream, 404, "DiskNotFoundError", None);
            return;
        }
        let id = guard.next_id("dl");
        guard
            .download_tickets
            .insert(id.clone(), DownloadTicket { path });
        send_json(
            &mut stream,
            200,
            &json!({
                "href": format!("{base_url}/download/{id}"),
                "method": "GET",
                "templated": false,
            }),
        );
        return;
    }

    // PUT /v1/disk/resources (create folder)
    if req.method == "PUT" && req.path == "/v1/disk/resources" {
        let fault = {
            let mut guard = state.lock().unwrap();
            guard.count(YandexOp::CreateFolder);
            guard.take_fault(YandexOp::CreateFolder)
        };
        if fault.is_some() && apply_pre_fault(&mut stream, fault).is_none() {
            return;
        }
        let Some(path) = req.query.get("path").cloned() else {
            send_error(&mut stream, 400, "FieldValidationError", None);
            return;
        };
        let mut guard = state.lock().unwrap();
        if guard.items.contains_key(&path) {
            send_error(
                &mut stream,
                409,
                "DiskPathPointsToExistentDirectoryError",
                None,
            );
            return;
        }
        let Some(parent) = parent_path(&path) else {
            send_error(
                &mut stream,
                409,
                "DiskPathPointsToExistentDirectoryError",
                None,
            );
            return;
        };
        if !guard.items.get(&parent).is_some_and(|item| item.is_folder) {
            send_error(&mut stream, 409, "DiskPathDoesntExistsError", None);
            return;
        }
        let name = path.rsplit('/').next().unwrap_or(&path).to_string();
        guard.items.insert(
            path.clone(),
            Item {
                path: path.clone(),
                name,
                is_folder: true,
                content: Vec::new(),
                pending_gets: 0,
            },
        );
        send_json(
            &mut stream,
            201,
            &json!({
                "href": format!("{base_url}/v1/disk/resources?path={}", super::form_encode(&path)),
                "method": "GET",
                "templated": false,
            }),
        );
        return;
    }

    // DELETE /v1/disk/resources
    if req.method == "DELETE" && req.path == "/v1/disk/resources" {
        let fault = {
            let mut guard = state.lock().unwrap();
            guard.count(YandexOp::Delete);
            guard.take_fault(YandexOp::Delete)
        };
        if fault.is_some() && apply_pre_fault(&mut stream, fault).is_none() {
            return;
        }
        let Some(path) = req.query.get("path").cloned() else {
            send_error(&mut stream, 400, "FieldValidationError", None);
            return;
        };
        let mut guard = state.lock().unwrap();
        if guard.items.remove(&path).is_none() {
            send_error(&mut stream, 404, "DiskNotFoundError", None);
            return;
        }
        let async_polls = guard.async_delete_polls;
        if async_polls > 0 {
            let op_id = guard.next_id("op");
            guard.operations.insert(
                op_id.clone(),
                AsyncOp {
                    remaining_polls: async_polls,
                },
            );
            send_json(
                &mut stream,
                202,
                &json!({
                    "href": format!("{base_url}/v1/disk/operations/{op_id}"),
                    "method": "GET",
                    "templated": false,
                }),
            );
        } else {
            send(&mut stream, 204, &[], b"");
        }
        return;
    }

    // GET /v1/disk/resources (metadata or paginated listing)
    if req.method == "GET" && req.path == "/v1/disk/resources" {
        let limit: usize = req
            .query
            .get("limit")
            .and_then(|v| v.parse().ok())
            .unwrap_or(20);
        let offset: usize = req
            .query
            .get("offset")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let op = if limit == 0 {
            YandexOp::Get
        } else {
            YandexOp::List
        };
        let fault = {
            let mut guard = state.lock().unwrap();
            guard.count(op);
            guard.take_fault(op)
        };
        if fault.is_some() && apply_pre_fault(&mut stream, fault).is_none() {
            return;
        }
        let Some(path) = req.query.get("path").cloned() else {
            send_error(&mut stream, 400, "FieldValidationError", None);
            return;
        };
        let mut guard = state.lock().unwrap();
        let edits = if op == YandexOp::List {
            edit_list_page(&mut guard, &path, offset)
        } else {
            Vec::new()
        };
        let Some(item) = guard.items.get_mut(&path) else {
            send_error(&mut stream, 404, "DiskNotFoundError", None);
            return;
        };
        if item.pending_gets > 0 {
            item.pending_gets -= 1;
            send_error(&mut stream, 404, "DiskNotFoundError", None);
            return;
        }
        let mut response = item_json(item);
        if item.is_folder && limit > 0 {
            let mut children = direct_children(&guard.items, &path);
            // Without a sort the order is unspecified, here different on
            // every other request.
            let sorted = req.query.get("sort").map(String::as_str) == Some("name");
            if !sorted && guard.counts.get(&YandexOp::List).copied().unwrap_or(0) % 2 == 1 {
                children.reverse();
            }
            let total = children.len();
            let page: Vec<Value> = children
                .into_iter()
                .skip(offset)
                .take(limit)
                .map(item_json)
                .collect();
            let mut embedded = json!({
                "items": page,
                "limit": limit,
                "offset": offset,
                "total": total,
            });
            for edit in &edits {
                match edit {
                    ListEdit::EmptyPage => embedded["items"] = json!([]),
                    ListEdit::OmitTotal => {
                        embedded.as_object_mut().unwrap().remove("total");
                    }
                    ListEdit::Put(..) | ListEdit::Remove(_) | ListEdit::OmitEmbedded => {}
                }
            }
            let omitted = edits
                .iter()
                .any(|edit| matches!(edit, ListEdit::OmitEmbedded));
            if !omitted {
                response["_embedded"] = embedded;
            }
        }
        send_json(&mut stream, 200, &response);
        return;
    }

    send_error(&mut stream, 404, "EndpointNotFound", None);
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::remote::cli::{Action, StoreKind};
    use crate::remote::config::{
        ClientKind, Issuer, Paths, RemoteConfig, RemoteMode, RemoteName, RemoteProviderKind,
        SCOPE_YANDEX_APP_FOLDER, SCOPE_YANDEX_DISK, SealedToken, test_kdf,
    };
    use crate::remote::format::root_record_name;
    use crate::remote::lease;
    use crate::remote::provider::RemoteProvider;
    use crate::remote::state::RemoteState;
    use crate::remote::sync::tests::{PASSPHRASE, Store, content, quiet};
    use crate::remote::sync::{self, PullOutcome, Relation, Remote};
    use crate::remote::{RemoteError, TestDir, md5_bytes};

    #[test]
    fn yandex_full_verify_fetches_fresh_bytes_and_preserves_pull_progress() {
        let fake = FakeYandexDisk::start();
        let folder = "disk:/verify";
        let client = fake.client();
        client.resolve_folder_path(folder).unwrap();
        let remote = Remote {
            provider: &client,
            folder_id: folder,
            log: &quiet,
        };
        let origin = Store::origin("verify-yandex");
        sync::push(&remote, &origin.local(), &mut origin.state(folder)).unwrap();
        let pack = client
            .list(&format!("{folder}/packs"))
            .unwrap()
            .pop()
            .unwrap();
        let bytes = client.download_bytes(&pack, pack.size.unwrap()).unwrap();
        sync::tests::check_fresh_verification(
            &remote,
            &origin,
            &pack.id,
            &bytes,
            || {
                fake.take_downloads(&pack.id)
                    .into_iter()
                    .map(|(_, len)| len)
                    .collect()
            },
            || fake.lock().corrupt_pack = Some(pack.id.clone()),
        );
    }

    const LISTED: &str = "disk:/listed";

    /// A folder with `item-0` to `item-4`, listed two entries at a time.
    fn paged_folder() -> (FakeYandexDisk, YandexDisk) {
        let fake = FakeYandexDisk::start();
        let client = fake.client().with_page_limit(2);
        client.resolve_folder_path(LISTED).unwrap();
        for idx in 0..5 {
            fake.put_raw(&format!("{LISTED}/item-{idx}"), b"item");
        }
        (fake, client)
    }

    fn listed_names(client: &YandexDisk) -> Result<Vec<String>, RemoteError> {
        Ok(client
            .list(LISTED)?
            .into_iter()
            .map(|file| file.name)
            .collect())
    }

    #[test]
    fn yandex_listing_is_complete_when_the_folder_changes_between_pages() {
        let put = |name: &str| ListEdit::Put(format!("{LISTED}/{name}"), b"new".to_vec());
        let remove = |name: &str| ListEdit::Remove(format!("{LISTED}/{name}"));
        for edits in [
            vec![remove("item-0")],
            vec![remove("item-0"), remove("item-1")],
            vec![put("a-new")],
            vec![remove("item-0"), put("item-1b")],
            vec![remove("item-1"), put("a-new")],
            vec![remove("item-4")],
            vec![put("z-new")],
        ] {
            let (fake, client) = paged_folder();
            let mut pending = Some(edits.clone());
            fake.on_list_page(move |page| {
                if page.offset == 0 {
                    return Vec::new();
                }
                pending.take().unwrap_or_default()
            });
            let names = listed_names(&client).unwrap();
            let mut unique = names.clone();
            unique.sort();
            unique.dedup();
            assert_eq!(unique.len(), names.len(), "{edits:?}: {names:?}");
            for kept in (0..5).map(|idx| format!("item-{idx}")) {
                let path = format!("{LISTED}/{kept}");
                let removed = edits
                    .iter()
                    .any(|edit| matches!(edit, ListEdit::Remove(gone) if *gone == path));
                assert!(removed || names.contains(&kept), "{edits:?}: {names:?}");
            }
        }
    }

    #[test]
    fn yandex_listing_never_ends_before_the_reported_total() {
        for answer in [ListEdit::EmptyPage, ListEdit::OmitEmbedded] {
            let (fake, client) = paged_folder();
            let mut pending = Some(answer.clone());
            fake.on_list_page(move |page| {
                if page.offset == 0 {
                    return Vec::new();
                }
                pending.take().into_iter().collect()
            });
            assert_eq!(listed_names(&client).unwrap().len(), 5, "{answer:?}");

            fake.on_list_page(move |page| {
                if page.offset == 0 {
                    return Vec::new();
                }
                vec![answer.clone()]
            });
            let error = listed_names(&client).unwrap_err();
            assert!(error.to_string().contains("kept changing"), "{error}");
        }
    }

    #[test]
    fn yandex_listing_without_a_total_reads_to_the_end() {
        for files in [0, 1, 2, 3, 4, 5] {
            let (fake, client) = paged_folder();
            for idx in files..5 {
                client.delete(&format!("{LISTED}/item-{idx}")).unwrap();
            }
            fake.on_list_page(|_| vec![ListEdit::OmitTotal]);
            assert_eq!(listed_names(&client).unwrap().len(), files);
        }
        // A short page is not the end when more follows.
        let (fake, client) = paged_folder();
        let mut pages = 0;
        fake.on_list_page(move |page| {
            pages += 1;
            if pages == 2 {
                return vec![
                    ListEdit::OmitTotal,
                    ListEdit::Remove(format!("{LISTED}/{}", page.names[0])),
                ];
            }
            vec![ListEdit::OmitTotal]
        });
        assert_eq!(listed_names(&client).unwrap().len(), 4);
    }

    #[test]
    fn yandex_listing_of_a_folder_that_never_settles_fails() {
        let (fake, client) = paged_folder();
        let mut turn = 0;
        fake.on_list_page(move |page| {
            if page.offset == 0 {
                return Vec::new();
            }
            turn += 1;
            vec![ListEdit::Put(
                format!("{LISTED}/a-{:04}", 9999 - turn),
                b"new".to_vec(),
            )]
        });
        let before = fake.count(YandexOp::List);
        let error = listed_names(&client).unwrap_err();
        assert!(error.to_string().contains("kept changing"), "{error}");
        assert!(fake.count(YandexOp::List) - before <= 10);
    }

    #[test]
    fn yandex_listing_of_one_page_costs_one_request() {
        let fake = FakeYandexDisk::start();
        let client = fake.client();
        client.resolve_folder_path(LISTED).unwrap();
        for files in [0, 5] {
            for idx in 0..files {
                fake.put_raw(&format!("{LISTED}/item-{idx}"), b"item");
            }
            let before = fake.count(YandexOp::List);
            assert_eq!(listed_names(&client).unwrap().len(), files);
            assert_eq!(fake.count(YandexOp::List) - before, 1);
        }
    }

    /// Runs a first push while another computer writes its marker and
    /// `_kdf.json` over ours before we list the folder.
    fn push_with_rival_setup(
        rival_kdf: &[u8],
        rival_version: Option<&str>,
        label: &str,
    ) -> (Result<(), RemoteError>, usize) {
        let fake = FakeYandexDisk::start();
        let folder = "disk:/ZeroTrust Drive";
        let client = fake.client();
        client.resolve_folder_path(folder).unwrap();
        let remote = Remote {
            provider: &client,
            folder_id: folder,
            log: &quiet,
        };
        let origin = Store::origin(label);
        let mut marker = crate::remote::format::Marker::new(
            &format!("{folder}/packs"),
            &format!("{folder}/roots"),
            &format!("{folder}/leases"),
            &format!("{folder}/_kdf.json"),
            &crate::remote::md5_bytes(rival_kdf),
        );
        if let Some(version) = rival_version {
            marker.created_by = version.to_string();
        }
        let marker = marker.encode();
        let rival_kdf = rival_kdf.to_vec();
        fake.on_list_page(move |page| {
            let set_up = ["zdrive-remote.json", "_kdf.json"]
                .iter()
                .all(|name| page.names.iter().any(|listed| listed == name));
            if page.path != folder || !set_up {
                return Vec::new();
            }
            vec![
                ListEdit::Put(format!("{folder}/zdrive-remote.json"), marker.clone()),
                ListEdit::Put(format!("{folder}/_kdf.json"), rival_kdf.clone()),
            ]
        });
        let result = sync::push(&remote, &origin.local(), &mut origin.state(folder)).map(|_| ());
        (result, fake.child_names(&format!("{folder}/packs")).len())
    }

    #[test]
    fn yandex_first_setup_stops_when_another_store_was_created_at_once() {
        let mut kdf = test_kdf();
        kdf.salt[0] ^= 1;
        let rival = Store::create("yandex-race-rival", kdf, &[]).kdf_bytes;
        let (result, packs) = push_with_rival_setup(&rival, None, "yandex-race-other");
        assert!(
            matches!(result, Err(RemoteError::Diverged(_))),
            "{result:?}"
        );
        assert_eq!(packs, 0);

        let same = Store::origin("yandex-race-kdf").kdf_bytes;
        for version in [None, Some("zerotrust-drive 0.26.0")] {
            let (result, packs) = push_with_rival_setup(&same, version, "yandex-race-same");
            assert!(result.is_ok(), "{version:?}: {result:?}");
            assert!(packs > 0);
        }
    }

    #[test]
    fn yandex_lease_whose_creation_was_interrupted_is_renewed() {
        let fake = FakeYandexDisk::start();
        let folder = "disk:/ZeroTrust Drive";
        let leases = format!("{folder}/leases");
        let client = fake.client();
        client.resolve_folder_path(&leases).unwrap();
        let origin = Store::origin("yandex-lease-interrupted");
        let mut state = origin.state(folder);
        lease::acquire(&client, &leases, &mut state, 5_000).unwrap();
        // The process ended before it recorded that the upload succeeded.
        let saved = state.record.lease.as_mut().unwrap();
        saved.created = false;
        saved.file_id = client.reserve_ids(1).unwrap().remove(0);
        let own = state.record.lease.as_ref();
        assert_eq!(
            lease::fresh_peers(&client, &leases, own, 5_030).unwrap(),
            []
        );

        lease::acquire(&client, &leases, &mut state, 5_060).unwrap();
        let peers = lease::fresh_peers(&client, &leases, None, 5_060).unwrap();
        assert_eq!(peers.iter().map(|peer| peer.age).collect::<Vec<_>>(), [0]);
        lease::release(&client, state.record.lease.as_ref().unwrap(), 5_070).unwrap();
        assert!(fake.child_names(&leases).is_empty());
    }

    #[test]
    fn yandex_disk_end_to_end_push_bootstrap_pull_verify_fork_and_leases() {
        let fake = FakeYandexDisk::start();
        let folder = "disk:/ZeroTrust Drive";
        let client = fake.client().with_page_limit(2);
        client.resolve_folder_path(folder).unwrap();

        let remote = Remote {
            provider: &client,
            folder_id: folder,
            log: &quiet,
        };

        // 1. Initial push from origin store.
        let mut origin = Store::origin("yandex-e2e-origin");
        let pushed = sync::push(&remote, &origin.local(), &mut origin.state(folder)).unwrap();
        assert!(!pushed.up_to_date);
        assert_eq!(pushed.number, origin.head.number);
        assert!(fake.saw_oauth_header(YANDEX_OAUTH_TOKEN));
        assert!(!fake.transfer_received_auth());

        // 2. Bootstrap a fresh replica from Yandex Disk.
        let replica_dir = TestDir::new("yandex-e2e-replica");
        let replica_base = replica_dir.path().join("store");
        std::fs::create_dir(&replica_base).unwrap();
        let kdf = sync::remote_kdf(&remote).unwrap();
        let mut replica_state =
            RemoteState::open(&replica_dir.path().join("state"), folder).unwrap();
        let bootstrapped = sync::bootstrap(
            &remote,
            &replica_base,
            "yandex-replica",
            &origin.key,
            &kdf,
            &mut replica_state,
        )
        .unwrap();
        assert_eq!(bootstrapped.outcome, PullOutcome::Bootstrapped);
        drop(replica_state);
        let mut replica = Store::open(replica_dir, origin.key);
        assert_eq!(replica.contents(), origin.contents());

        // 3. Second edit + push, then status + pull + verify --full on replica.
        let packs = format!("{folder}/packs");
        let before = fake.child_names(&packs);
        origin.write("second.bin", content(17, 48 * 1024));
        let second = sync::push(&remote, &origin.local(), &mut origin.state(folder)).unwrap();
        assert_eq!(second.number, origin.head.number);

        let st = sync::status(&remote, &replica.local(), &mut replica.state(folder)).unwrap();
        assert_eq!(st.relation, Relation::RemoteAhead);

        // A bad suffix followed by a bad full copy must not advance the replica.
        let name = fake
            .child_names(&packs)
            .into_iter()
            .find(|n| !before.contains(n))
            .unwrap();
        let id = format!("{packs}/{name}");
        let root = replica.base.join(crate::store::ROOT_FILE);
        let previous = std::fs::read(&root).unwrap();
        let incoming = replica.state(folder).incoming_dir();
        let path = sync::incoming_pack_path(&incoming, &id);
        std::fs::write(&path, &fake.lock().items[&id].content[..32]).unwrap();
        fake.lock().corrupt_pack = Some(id.clone());
        let failed = sync::pull(&remote, &replica.local(), &mut replica.state(folder));
        assert!(
            matches!(failed, Err(RemoteError::Integrity(_))),
            "{failed:?}"
        );
        assert_eq!(std::fs::read(&root).unwrap(), previous);
        assert_eq!(path.metadata().unwrap().len(), 0);
        fake.lock().corrupt_pack = None;
        let pulled = sync::pull(&remote, &replica.local(), &mut replica.state(folder)).unwrap();
        assert_eq!(pulled.outcome, PullOutcome::Advanced);
        replica.reload();
        assert_eq!(replica.contents(), origin.contents());

        let verified =
            sync::verify(&remote, &replica.local(), &replica.state(folder), true).unwrap();
        assert!(verified.problems.is_empty(), "{:?}", verified.problems);

        // 4. Non-property lease lifecycle (acquire, peer detection, heartbeat, permanent delete).
        let leases_dir = format!("{folder}/leases");
        let mut s1 = origin.state(folder);
        let s2 = replica.state(folder);
        lease::acquire(&client, &leases_dir, &mut s1, 5_000).unwrap();
        assert_eq!(fake.child_names(&leases_dir).len(), 1);
        let peers =
            lease::fresh_peers(&client, &leases_dir, s2.record.lease.as_ref(), 5_020).unwrap();
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].age, 20);
        let l1 = s1.record.lease.clone().unwrap();
        lease::heartbeat(&client, &l1, 5_100).unwrap();
        lease::release(&client, &l1, 5_120).unwrap();
        assert!(fake.child_names(&leases_dir).is_empty());
        assert!(
            lease::fresh_peers(&client, &leases_dir, s2.record.lease.as_ref(), 5_125)
                .unwrap()
                .is_empty()
        );
        // Make sure s2 was still valid and untouched, then release state locks before step 5.
        assert!(s2.record.lease.is_none());
        drop(s1);
        drop(s2);

        // 5. Fork detection via listing: inject a rival valid root at the same generation number.
        replica.write("fork-a.txt", content(33, 1024));
        let rival_root = std::fs::read(replica.base.join(crate::store::ROOT_FILE)).unwrap();
        let rival_name = root_record_name(replica.head.number, &md5_bytes(&rival_root));
        // Push origin's distinct edit at the same generation number first.
        origin.write("fork-b.txt", content(44, 1024));
        sync::push(&remote, &origin.local(), &mut origin.state(folder)).unwrap();
        // Inject replica's competing root record at the same generation number.
        fake.put_raw(&format!("{folder}/roots/{rival_name}"), &rival_root);
        let forked = sync::status(&remote, &origin.local(), &mut origin.state(folder)).unwrap();
        assert_eq!(forked.relation, Relation::Forked);
        let refused = sync::push(&remote, &origin.local(), &mut origin.state(folder)).unwrap_err();
        assert!(matches!(refused, RemoteError::Diverged(_)), "{refused}");
    }

    #[test]
    fn yandex_disk_cli_execute_conflict_and_verify_work_over_http() {
        let fake = FakeYandexDisk::start();
        let folder = "app:/ZeroTrust Drive";
        let client = fake.client();
        client.resolve_folder_path(folder).unwrap();

        let store = Store::origin("yandex-cli-origin");
        let state_root = TestDir::new("yandex-cli-state");
        let state_dir = state_root.path().join("state");

        // Run through remote::cli::execute for push, status, and verify --full.
        let remote = Remote {
            provider: &client,
            folder_id: folder,
            log: &quiet,
        };
        let pushed = crate::remote::cli::execute(
            Action::Push,
            StoreKind::Ready,
            &remote,
            &store.base,
            "yandex-store",
            PASSPHRASE,
            &state_dir,
        )
        .unwrap();
        assert!(pushed.healthy);
        assert!(pushed.lines[0].starts_with("pushed generation"));

        let status = crate::remote::cli::execute(
            Action::Status,
            StoreKind::Ready,
            &remote,
            &store.base,
            "yandex-store",
            PASSPHRASE,
            &state_dir,
        )
        .unwrap();
        assert!(status.healthy);
        assert!(status.lines.contains(&"state: in sync".to_string()));

        let verified = crate::remote::cli::execute(
            Action::Verify { full: true },
            StoreKind::Ready,
            &remote,
            &store.base,
            "yandex-store",
            PASSPHRASE,
            &state_dir,
        )
        .unwrap();
        assert!(verified.healthy, "{verified:?}");

        // Verify overwrite=false conflict on an existing file path maps to RemoteError::Conflict.
        let conflict = client
            .upload_small(
                folder,
                crate::remote::format::KDF_NAME,
                "",
                b"tampered-kdf",
                &BTreeMap::new(),
            )
            .unwrap_err();
        assert!(matches!(conflict, RemoteError::Conflict(_)), "{conflict}");
    }

    #[test]
    fn yandex_remote_config_round_trips_and_backward_compat_defaults_to_google() {
        let dir = TestDir::new("yandex-config");
        let paths = Paths {
            config: dir.path().join("config"),
            state: dir.path().join("state"),
            data: dir.path().join("data"),
        };
        let name = RemoteName::parse("yandex").unwrap();
        let token =
            SealedToken::seal(&name, "strong-passphrase", YANDEX_OAUTH_TOKEN, test_kdf()).unwrap();
        let config = RemoteConfig::yandex_encrypted(
            &name,
            "tester-yandex",
            "disk:/ZeroTrust Drive",
            "disk:/ZeroTrust Drive",
            &Issuer::yandex_token(false),
            token.clone(),
        );
        config.save(&paths).unwrap();
        let loaded = RemoteConfig::load(&paths, &name).unwrap();
        assert_eq!(loaded.provider, RemoteProviderKind::YandexDisk);
        assert_eq!(loaded.client, ClientKind::OAuthToken);
        assert_eq!(loaded.scope, SCOPE_YANDEX_DISK);
        assert_eq!(loaded.mode, RemoteMode::Encrypted);
        assert_eq!(
            loaded
                .refresh_token(&paths, &name, Some("strong-passphrase"))
                .unwrap(),
            YANDEX_OAUTH_TOKEN
        );

        // App-folder BYO OAuth client config also round-trips cleanly.
        let app_name = RemoteName::parse("yandex-app").unwrap();
        let app_token = SealedToken::seal(
            &app_name,
            "strong-passphrase",
            YANDEX_REFRESH_TOKEN,
            test_kdf(),
        )
        .unwrap();
        let app_config = RemoteConfig::yandex_encrypted(
            &app_name,
            "tester-yandex",
            "app:/Vault",
            "app:/Vault",
            &Issuer::yandex_byo(std::path::Path::new("/abs/yandex-client.json"), true),
            app_token,
        );
        app_config.save(&paths).unwrap();
        let loaded_app = RemoteConfig::load(&paths, &app_name).unwrap();
        assert_eq!(loaded_app.provider, RemoteProviderKind::YandexDisk);
        assert_eq!(loaded_app.client, ClientKind::Byo);
        assert_eq!(loaded_app.scope, SCOPE_YANDEX_APP_FOLDER);

        // Legacy Google Drive JSON omitting "provider" defaults to GoogleDrive.
        let legacy_name = RemoteName::parse("legacy-gd").unwrap();
        let legacy_token =
            SealedToken::seal(&legacy_name, "strong-passphrase", "1//legacy", test_kdf()).unwrap();
        let without_provider = json!({
            "format": crate::remote::config::CONFIG_FORMAT,
            "version": 1,
            "name": "legacy-gd",
            "account": "tester@example.com",
            "folder_id": "0AbCdEfGhIjKlMnOp",
            "folder_hint": "My Drive/ZeroTrust Drive",
            "client_file": "/abs/google-oauth-client.json",
            "token": serde_json::to_value(&legacy_token).unwrap(),
        });
        let raw_path = paths.remote_config(&legacy_name);
        crate::remote::write_private_file(
            &raw_path,
            &serde_json::to_vec_pretty(&without_provider).unwrap(),
        )
        .unwrap();
        let loaded_legacy = RemoteConfig::load(&paths, &legacy_name).unwrap();
        assert_eq!(loaded_legacy.provider, RemoteProviderKind::GoogleDrive);

        // Invalid Yandex configs fail closed.
        let mut bad_plain = loaded.clone();
        bad_plain.mode = RemoteMode::Plain;
        bad_plain.token = None;
        assert!(bad_plain.save(&paths).is_err());

        let mut bad_path = loaded.clone();
        bad_path.folder_id = "0AbCdEfGhIjKlMnOp".to_string();
        assert!(bad_path.save(&paths).is_err());

        let mut bad_client = loaded;
        bad_client.client = ClientKind::BundledDesktop;
        assert!(bad_client.save(&paths).is_err());
    }
}
