// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! Event-driven local filesystem watcher for plain and mirror sync.
//!
//! - On Linux, uses `inotify_init1(IN_NONBLOCK | IN_CLOEXEC)` and recursive
//!   directory watches (`inotify_add_watch`), adding watches on newly created
//!   subdirectories and falling back to full scans on `IN_Q_OVERFLOW`,
//!   `IN_UNMOUNT`, root invalidation, or watch-limit `ENOSPC`.
//! - On macOS, uses CoreServices `FSEventStream` over a private serial
//!   dispatch queue (`src/macos_fsevents.c`), triggering a full scan on
//!   `MustScanSubDirs` / `UserDropped` / `KernelDropped` / `RootChanged` /
//!   mount changes and draining the queue cleanly on drop.
//! - On other platforms, returns an initialization error so the caller
//!   degrades cleanly to periodic full scanning.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

#[cfg(any(target_os = "macos", target_os = "linux", test))]
use super::local;

/// Default trailing-edge debounce for coalescing bursts of local writes.
pub(super) const DEFAULT_DEBOUNCE: Duration = Duration::from_millis(200);
/// Upper bound on burst coalescing so continuous writes cannot starve sync.
const MAX_DEBOUNCE: Duration = Duration::from_secs(1);
/// Polling slice for checking `stop()` while waiting on the condvar.
const STOP_POLL: Duration = Duration::from_millis(50);

/// Outcome of waiting for local filesystem activity, timeout, or stop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum WatchEvent {
    /// Stop callback returned true.
    Stopped,
    /// Timeout elapsed without local filesystem events.
    Timeout,
    /// One or more non-ignored local filesystem changes occurred.
    Changed,
    /// The OS watcher overflowed, dropped events, saw root/mount changes, or
    /// hit a watch limit; the caller must run a full local scan.
    RescanRequired,
}

#[derive(Default)]
struct Pending {
    changed: bool,
    rescan: bool,
    last_event: Option<Instant>,
}

struct SharedState {
    pending: Mutex<Pending>,
    wake: Condvar,
    degraded: AtomicBool,
}

impl SharedState {
    fn new() -> Self {
        Self {
            pending: Mutex::new(Pending::default()),
            wake: Condvar::new(),
            degraded: AtomicBool::new(false),
        }
    }

    #[cfg(any(target_os = "macos", target_os = "linux", test))]
    fn record_change(&self) {
        let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        pending.changed = true;
        pending.last_event = Some(Instant::now());
        self.wake.notify_all();
    }

    #[cfg(any(target_os = "macos", target_os = "linux", test))]
    fn record_rescan(&self) {
        let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        pending.rescan = true;
        pending.last_event = Some(Instant::now());
        self.wake.notify_all();
    }

    #[cfg(any(target_os = "linux", test))]
    fn mark_degraded(&self) {
        self.degraded.store(true, Ordering::Release);
        self.record_rescan();
    }

    fn is_degraded(&self) -> bool {
        self.degraded.load(Ordering::Acquire)
    }

    fn has_pending(&self) -> bool {
        let pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        pending.changed || pending.rescan
    }

    fn take_pending(&self) -> Option<WatchEvent> {
        let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        let event = if pending.rescan {
            Some(WatchEvent::RescanRequired)
        } else if pending.changed {
            Some(WatchEvent::Changed)
        } else {
            None
        };
        pending.changed = false;
        pending.rescan = false;
        pending.last_event = None;
        event
    }

    fn wait(&self, timeout: Duration, debounce: Duration, stop: &dyn Fn() -> bool) -> WatchEvent {
        let outer_deadline = Instant::now() + timeout;
        let max_burst = MAX_DEBOUNCE.max(debounce);
        let mut first_event_at: Option<Instant> = None;

        let mut guard = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if stop() {
                return WatchEvent::Stopped;
            }
            let now = Instant::now();
            if guard.changed || guard.rescan {
                let first = *first_event_at.get_or_insert(now);
                let last = guard.last_event.unwrap_or(now);
                let quiet_until = last + debounce;
                let burst_until = first + max_burst;
                let emit_at = quiet_until.min(burst_until).min(outer_deadline);
                if now >= emit_at {
                    let event = if guard.rescan {
                        WatchEvent::RescanRequired
                    } else {
                        WatchEvent::Changed
                    };
                    guard.changed = false;
                    guard.rescan = false;
                    guard.last_event = None;
                    return event;
                }
                let slice = (emit_at - now).min(STOP_POLL);
                let (next_guard, _) = self
                    .wake
                    .wait_timeout(guard, slice)
                    .unwrap_or_else(|e| e.into_inner());
                guard = next_guard;
            } else {
                if now >= outer_deadline {
                    return WatchEvent::Timeout;
                }
                let slice = (outer_deadline - now).min(STOP_POLL);
                let (next_guard, _) = self
                    .wake
                    .wait_timeout(guard, slice)
                    .unwrap_or_else(|e| e.into_inner());
                guard = next_guard;
            }
        }
    }
}

/// Active OS filesystem watcher for one synced local folder.
pub(super) struct LocalWatcher {
    shared: Arc<SharedState>,
    _backend: Backend,
}

impl LocalWatcher {
    /// Starts watching `root` recursively, ignoring `excluded` subtrees and
    /// zdrive's ignored file names. Returns `Err` when the OS watcher cannot
    /// be initialized so the caller can fall back to periodic full scans.
    pub(super) fn start(root: &Path, excluded: &[PathBuf]) -> Result<Self, String> {
        let canonical_root = std::fs::canonicalize(root)
            .map_err(|error| format!("cannot resolve {}: {error}", root.display()))?;
        let meta = std::fs::symlink_metadata(&canonical_root)
            .map_err(|error| format!("cannot stat {}: {error}", canonical_root.display()))?;
        if !meta.is_dir() {
            return Err(format!("{} is not a directory", canonical_root.display()));
        }
        let canonical_excluded = canonicalize_excluded(root, &canonical_root, excluded);
        let shared = Arc::new(SharedState::new());
        let backend = Backend::start(canonical_root, canonical_excluded, Arc::clone(&shared))?;
        Ok(Self {
            shared,
            _backend: backend,
        })
    }

    /// Whether the watcher hit an unrecoverable degradation (such as hitting
    /// the Linux inotify watch limit or losing the root watch).
    pub(super) fn is_degraded(&self) -> bool {
        self.shared.is_degraded()
    }

    /// Whether any unconsumed local change or rescan signal is queued.
    pub(super) fn has_pending(&self) -> bool {
        self.shared.has_pending()
    }

    /// Consumes and returns any queued event without blocking.
    ///
    /// Call right *before* starting a full local scan so changes arriving
    /// during or after the scan remain queued for the next cycle.
    pub(super) fn take_pending(&self) -> Option<WatchEvent> {
        self.shared.take_pending()
    }

    /// Waits up to `timeout` for `stop()`, a debounced local filesystem event,
    /// or timeout expiration.
    pub(super) fn wait(
        &self,
        timeout: Duration,
        debounce: Duration,
        stop: &dyn Fn() -> bool,
    ) -> WatchEvent {
        self.shared.wait(timeout, debounce, stop)
    }

    /// Test helper: returns a handle that can inject synthetic overflow or
    /// degradation events while `LocalWatcher` is owned by `watch_loop`.
    #[cfg(test)]
    pub(super) fn control(&self) -> WatchControl {
        WatchControl(Arc::clone(&self.shared))
    }

    /// Test helper: injects a synthetic overflow / rescan-required event.
    #[cfg(test)]
    pub(super) fn inject_rescan(&self) {
        self.shared.record_rescan();
    }

    /// Test helper: marks the watcher degraded (e.g. simulated ENOSPC).
    #[cfg(test)]
    pub(super) fn inject_degraded(&self) {
        self.shared.mark_degraded();
    }
}

#[cfg(test)]
#[derive(Clone)]
pub(super) struct WatchControl(Arc<SharedState>);

#[cfg(test)]
impl WatchControl {
    pub(super) fn inject_rescan(&self) {
        self.0.record_rescan();
    }

    pub(super) fn inject_degraded(&self) {
        self.0.mark_degraded();
    }
}

fn canonicalize_excluded(
    raw_root: &Path,
    canonical_root: &Path,
    excluded: &[PathBuf],
) -> Vec<PathBuf> {
    excluded
        .iter()
        .map(|path| {
            std::fs::canonicalize(path).unwrap_or_else(|_| {
                path.strip_prefix(raw_root)
                    .map(|rel| canonical_root.join(rel))
                    .unwrap_or_else(|_| path.clone())
            })
        })
        .collect()
}

/// Whether an event path inside `canonical_root` belongs to an excluded
/// directory or carries an ignored name (`.zdrive-*`, `.DS_Store`, etc.).
#[cfg(any(target_os = "macos", test))]
fn should_ignore_path(canonical_root: &Path, excluded: &[PathBuf], event_path: &Path) -> bool {
    use std::path::Component;

    if excluded.iter().any(|dir| event_path.starts_with(dir)) {
        return true;
    }
    let Ok(rel) = event_path.strip_prefix(canonical_root) else {
        return false;
    };
    for component in rel.components() {
        if let Component::Normal(name) = component
            && name.to_str().is_some_and(local::ignored)
        {
            return true;
        }
    }
    false
}

/// Event flags from macOS CoreServices `FSEvents.h`.
#[cfg(any(target_os = "macos", test))]
const FSEVENT_RESCAN_FLAGS: u32 = 0x0000_0001 // MustScanSubDirs
    | 0x0000_0002 // UserDropped
    | 0x0000_0004 // KernelDropped
    | 0x0000_0008 // EventIdsWrapped
    | 0x0000_0020 // RootChanged
    | 0x0000_0040 // Mount
    | 0x0000_0080; // Unmount
#[cfg(any(target_os = "macos", test))]
const FSEVENT_HISTORY_DONE: u32 = 0x0000_0010;
#[cfg(any(target_os = "macos", test))]
const FSEVENT_META_ONLY_MASK: u32 = 0x0000_2000 // ItemFinderInfoMod
    | 0x0000_8000; // ItemXattrMod
#[cfg(any(target_os = "macos", test))]
const FSEVENT_CHANGE_MASK: u32 = 0x0000_0100 // ItemCreated
    | 0x0000_0200 // ItemRemoved
    | 0x0000_0400 // ItemInodeMetaMod
    | 0x0000_0800 // ItemRenamed
    | 0x0000_1000 // ItemModified
    | 0x0000_4000 // ItemChangeOwner
    | 0x0040_0000; // ItemCloned

/// Classifies one macOS FSEvents item into an action or `None` when ignored.
#[cfg(any(target_os = "macos", test))]
fn classify_fsevent(
    canonical_root: &Path,
    excluded: &[PathBuf],
    event_path: &Path,
    flags: u32,
) -> Option<WatchEvent> {
    if (flags & FSEVENT_RESCAN_FLAGS) != 0 {
        return Some(WatchEvent::RescanRequired);
    }
    if flags == FSEVENT_HISTORY_DONE {
        return None;
    }
    if (flags & FSEVENT_META_ONLY_MASK) != 0 && (flags & FSEVENT_CHANGE_MASK) == 0 {
        return None;
    }
    if should_ignore_path(canonical_root, excluded, event_path) {
        return None;
    }
    Some(WatchEvent::Changed)
}

#[cfg(any(target_os = "linux", test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InotifyAction {
    Ignore,
    Overflow,
    RootInvalidated,
    WatchRemoved,
    NewSubdir,
    Changed,
}

/// Classifies one Linux inotify event mask and optional entry name.
#[cfg(any(target_os = "linux", test))]
fn classify_inotify_event(mask: u32, name: Option<&[u8]>, is_root: bool) -> InotifyAction {
    const IN_Q_OVERFLOW: u32 = 0x0000_4000;
    const IN_UNMOUNT: u32 = 0x0000_2000;
    const IN_IGNORED: u32 = 0x0000_8000;
    const IN_DELETE_SELF: u32 = 0x0000_0400;
    const IN_MOVE_SELF: u32 = 0x0000_0800;
    const IN_ISDIR: u32 = 0x4000_0000;
    const IN_CREATE: u32 = 0x0000_0100;
    const IN_MOVED_TO: u32 = 0x0000_0080;

    if (mask & (IN_Q_OVERFLOW | IN_UNMOUNT)) != 0 {
        return InotifyAction::Overflow;
    }
    if (mask & IN_IGNORED) != 0 {
        return if is_root {
            InotifyAction::RootInvalidated
        } else {
            InotifyAction::WatchRemoved
        };
    }
    if is_root && (mask & (IN_DELETE_SELF | IN_MOVE_SELF)) != 0 {
        return InotifyAction::RootInvalidated;
    }
    if let Some(bytes) = name
        && std::str::from_utf8(bytes).is_ok_and(local::ignored)
    {
        return InotifyAction::Ignore;
    }
    if (mask & IN_ISDIR) != 0 && (mask & (IN_CREATE | IN_MOVED_TO)) != 0 {
        return InotifyAction::NewSubdir;
    }
    InotifyAction::Changed
}

#[cfg(target_os = "macos")]
mod macos {
    use std::ffi::{CStr, CString, OsStr, c_char, c_void};
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    use super::{SharedState, WatchEvent, classify_fsevent};

    /// Short FSEvents coalescing latency; Rust applies the user-facing debounce.
    const FSEVENTS_LATENCY_SECS: f64 = 0.05;

    #[repr(C)]
    struct ZtdFseventsWatcher {
        _private: [u8; 0],
    }

    type FseventsCb = unsafe extern "C" fn(*mut c_void, *const c_char, u32);

    unsafe extern "C" {
        fn ztd_fsevents_start(
            root_path: *const c_char,
            latency_secs: f64,
            callback: FseventsCb,
            context: *mut c_void,
            error_buf: *mut c_char,
            error_cap: usize,
        ) -> *mut ZtdFseventsWatcher;

        fn ztd_fsevents_stop(watcher: *mut ZtdFseventsWatcher);
    }

    struct CallbackContext {
        root: PathBuf,
        excluded: Vec<PathBuf>,
        shared: Arc<SharedState>,
    }

    unsafe extern "C" fn on_fsevent(context: *mut c_void, path: *const c_char, flags: u32) {
        if context.is_null() {
            return;
        }
        // SAFETY: `context` was boxed by `Backend::start` and remains valid
        // until `ztd_fsevents_stop` drains the serial dispatch queue.
        let ctx = unsafe { &*(context.cast::<CallbackContext>()) };
        let event_path = if path.is_null() {
            Path::new("")
        } else {
            // SAFETY: `ztd_fsevents_trampoline` passes a valid NUL-terminated
            // string for the duration of the callback.
            let bytes = unsafe { CStr::from_ptr(path) }.to_bytes();
            Path::new(OsStr::from_bytes(bytes))
        };
        match classify_fsevent(&ctx.root, &ctx.excluded, event_path, flags) {
            Some(WatchEvent::RescanRequired) => ctx.shared.record_rescan(),
            Some(WatchEvent::Changed) => ctx.shared.record_change(),
            Some(WatchEvent::Stopped | WatchEvent::Timeout) | None => {}
        }
    }

    pub(super) struct Backend {
        raw: *mut ZtdFseventsWatcher,
        context: *mut CallbackContext,
    }

    // SAFETY: `raw` is only mutated on creation and `Drop`, and `ztd_fsevents_stop`
    // is thread-safe and drains the dispatch queue before freeing `context`.
    unsafe impl Send for Backend {}
    unsafe impl Sync for Backend {}

    impl Backend {
        pub(super) fn start(
            root: PathBuf,
            excluded: Vec<PathBuf>,
            shared: Arc<SharedState>,
        ) -> Result<Self, String> {
            let root_c = CString::new(root.as_os_str().as_bytes())
                .map_err(|_| "watched path contains NUL byte".to_string())?;
            let context = Box::into_raw(Box::new(CallbackContext {
                root,
                excluded,
                shared,
            }));
            let mut err_buf = [0 as c_char; 256];
            // SAFETY: `root_c` is NUL-terminated, `context` is valid for the
            // lifetime of the stream, and `err_buf` has capacity 256.
            let raw = unsafe {
                ztd_fsevents_start(
                    root_c.as_ptr(),
                    FSEVENTS_LATENCY_SECS,
                    on_fsevent,
                    context.cast(),
                    err_buf.as_mut_ptr(),
                    err_buf.len(),
                )
            };
            if raw.is_null() {
                // SAFETY: `ztd_fsevents_start` failed before starting any
                // callbacks, so reclaiming `context` here is exclusive.
                unsafe {
                    drop(Box::from_raw(context));
                }
                // SAFETY: `ztd_fsevents_start` always NUL-terminates `err_buf`.
                let message = unsafe { CStr::from_ptr(err_buf.as_ptr()) }
                    .to_string_lossy()
                    .into_owned();
                return Err(if message.is_empty() {
                    "FSEventStream failed to start".to_string()
                } else {
                    message
                });
            }
            Ok(Self { raw, context })
        }
    }

    impl Drop for Backend {
        fn drop(&mut self) {
            // SAFETY: stops and invalidates the stream, then synchronously
            // drains the serial dispatch queue so no callback can run after
            // this returns.
            unsafe {
                ztd_fsevents_stop(self.raw);
                drop(Box::from_raw(self.context));
            }
        }
    }
}

#[cfg(target_os = "macos")]
use macos::Backend;

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::HashMap;
    use std::ffi::{CString, OsStr};
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::thread::{self, JoinHandle};

    use super::{InotifyAction, SharedState, classify_inotify_event};
    use crate::plain::local;

    const WATCH_MASK: u32 = libc::IN_CREATE
        | libc::IN_DELETE
        | libc::IN_DELETE_SELF
        | libc::IN_MODIFY
        | libc::IN_CLOSE_WRITE
        | libc::IN_MOVED_FROM
        | libc::IN_MOVED_TO
        | libc::IN_MOVE_SELF
        | libc::IN_ATTRIB
        | libc::IN_ONLYDIR
        | libc::IN_DONT_FOLLOW;

    const EVENT_HEADER_SIZE: usize = std::mem::size_of::<libc::inotify_event>();

    struct WatchTree {
        inotify_fd: OwnedFd,
        root: PathBuf,
        root_dev: u64,
        root_wd: libc::c_int,
        excluded: Vec<PathBuf>,
        wd_to_path: HashMap<libc::c_int, PathBuf>,
    }

    enum AddError {
        Limit(io::Error),
        Other(String),
    }

    impl WatchTree {
        fn new(root: PathBuf, excluded: Vec<PathBuf>) -> Result<Self, String> {
            let root_dev = std::fs::symlink_metadata(&root)
                .map_err(|error| format!("cannot stat {}: {error}", root.display()))?
                .dev();
            // SAFETY: valid inotify_init1 flags; returns -1 on error.
            let raw_fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
            if raw_fd < 0 {
                return Err(format!(
                    "inotify_init1 failed: {}",
                    io::Error::last_os_error()
                ));
            }
            // SAFETY: `raw_fd` is a newly created owned file descriptor.
            let inotify_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
            let mut tree = Self {
                inotify_fd,
                root: root.clone(),
                root_dev,
                root_wd: -1,
                excluded,
                wd_to_path: HashMap::new(),
            };
            tree.root_wd = tree.add_watch(&root).map_err(|err| match err {
                AddError::Limit(io_err) => {
                    format!(
                        "inotify watch limit reached on {}: {io_err}",
                        root.display()
                    )
                }
                AddError::Other(msg) => msg,
            })?;
            tree.wd_to_path.insert(tree.root_wd, root.clone());
            let mut initial_children = Vec::new();
            tree.push_child_dirs(&root, &mut initial_children);
            tree.add_stack(initial_children)
                .map_err(|io_err| format!("inotify watch limit reached: {io_err}"))?;
            Ok(tree)
        }

        fn add_watch(&self, dir: &Path) -> Result<libc::c_int, AddError> {
            let c_path = CString::new(dir.as_os_str().as_bytes())
                .map_err(|_| AddError::Other("directory path contains NUL byte".to_string()))?;
            // SAFETY: `inotify_fd` is valid and `c_path` is NUL-terminated.
            let wd = unsafe {
                libc::inotify_add_watch(self.inotify_fd.as_raw_fd(), c_path.as_ptr(), WATCH_MASK)
            };
            if wd >= 0 {
                return Ok(wd);
            }
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::ENOSPC | libc::EMFILE | libc::ENOMEM) => Err(AddError::Limit(err)),
                _ => Err(AddError::Other(format!(
                    "inotify_add_watch {}: {err}",
                    dir.display()
                ))),
            }
        }

        fn is_excluded(&self, path: &Path) -> bool {
            self.excluded.iter().any(|dir| path.starts_with(dir))
        }

        /// Watches `start_dir` and all non-ignored, non-excluded descendant
        /// directories on the same device without following symlinks.
        /// Returns `Err(io::Error)` only when hitting the kernel watch limit.
        fn add_tree(&mut self, start_dir: &Path) -> Result<(), io::Error> {
            self.add_stack(vec![start_dir.to_path_buf()])
        }

        fn add_stack(&mut self, mut stack: Vec<PathBuf>) -> Result<(), io::Error> {
            while let Some(dir) = stack.pop() {
                if self.is_excluded(&dir) {
                    continue;
                }
                let Ok(meta) = std::fs::symlink_metadata(&dir) else {
                    continue;
                };
                if !meta.is_dir() || meta.dev() != self.root_dev {
                    continue;
                }
                match self.add_watch(&dir) {
                    Ok(wd) => {
                        self.wd_to_path.insert(wd, dir.clone());
                    }
                    Err(AddError::Limit(err)) => return Err(err),
                    Err(AddError::Other(_)) => continue,
                }
                self.push_child_dirs(&dir, &mut stack);
            }
            Ok(())
        }

        fn push_child_dirs(&self, dir: &Path, stack: &mut Vec<PathBuf>) {
            let Ok(entries) = std::fs::read_dir(dir) else {
                return;
            };
            for entry in entries.flatten() {
                let raw = entry.file_name();
                if let Ok(name) = std::str::from_utf8(raw.as_bytes())
                    && local::ignored(name)
                {
                    continue;
                }
                let child = dir.join(&raw);
                if self.is_excluded(&child) {
                    continue;
                }
                if let Ok(meta) = std::fs::symlink_metadata(&child)
                    && meta.is_dir()
                    && meta.dev() == self.root_dev
                {
                    stack.push(child);
                }
            }
        }

        fn drain_events(&mut self, shared: &SharedState) -> bool {
            let mut buf = [0u8; 16 * 1024];
            let mut overflowed = false;
            loop {
                // SAFETY: `inotify_fd` is valid and non-blocking; `buf` is
                // writable for `buf.len()` bytes.
                let read = unsafe {
                    libc::read(
                        self.inotify_fd.as_raw_fd(),
                        buf.as_mut_ptr().cast(),
                        buf.len(),
                    )
                };
                if read < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::WouldBlock {
                        break;
                    }
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    shared.mark_degraded();
                    return false;
                }
                if read == 0 {
                    break;
                }
                let bytes = &buf[..read as usize];
                let mut offset = 0usize;
                while offset + EVENT_HEADER_SIZE <= bytes.len() {
                    // SAFETY: bounds checked above; `read_unaligned` handles
                    // any alignment of the byte slice.
                    let header = unsafe {
                        std::ptr::read_unaligned(
                            bytes.as_ptr().add(offset).cast::<libc::inotify_event>(),
                        )
                    };
                    let name_len = header.len as usize;
                    let next = offset
                        .saturating_add(EVENT_HEADER_SIZE)
                        .saturating_add(name_len);
                    if next > bytes.len() {
                        shared.record_rescan();
                        break;
                    }
                    let name = if name_len > 0 {
                        let raw_name = &bytes[offset + EVENT_HEADER_SIZE..next];
                        let nul = raw_name
                            .iter()
                            .position(|&byte| byte == 0)
                            .unwrap_or(raw_name.len());
                        let trimmed = &raw_name[..nul];
                        (!trimmed.is_empty()).then_some(trimmed)
                    } else {
                        None
                    };
                    offset = next;

                    let is_root = header.wd == self.root_wd;
                    match classify_inotify_event(header.mask, name, is_root) {
                        InotifyAction::Ignore => {}
                        InotifyAction::Overflow => {
                            overflowed = true;
                            shared.record_rescan();
                        }
                        InotifyAction::RootInvalidated => {
                            self.wd_to_path.remove(&header.wd);
                            shared.mark_degraded();
                        }
                        InotifyAction::WatchRemoved => {
                            self.wd_to_path.remove(&header.wd);
                        }
                        InotifyAction::NewSubdir => {
                            if let (Some(parent), Some(raw_name)) =
                                (self.wd_to_path.get(&header.wd).cloned(), name)
                            {
                                let child = parent.join(OsStr::from_bytes(raw_name));
                                if !self.is_excluded(&child) {
                                    if self.add_tree(&child).is_err() {
                                        shared.mark_degraded();
                                    } else {
                                        shared.record_change();
                                    }
                                }
                            } else {
                                shared.record_rescan();
                            }
                        }
                        InotifyAction::Changed => {
                            let excluded = match (self.wd_to_path.get(&header.wd), name) {
                                (Some(parent), Some(raw_name)) => {
                                    self.is_excluded(&parent.join(OsStr::from_bytes(raw_name)))
                                }
                                (Some(parent), None) => self.is_excluded(parent),
                                (None, _) => false,
                            };
                            if !excluded {
                                shared.record_change();
                            }
                        }
                    }
                }
            }
            if overflowed {
                let root = self.root.clone();
                if self.add_tree(&root).is_err() {
                    shared.mark_degraded();
                }
            }
            true
        }
    }

    pub(super) struct Backend {
        wake_fd: OwnedFd,
        thread: Option<JoinHandle<()>>,
    }

    impl Backend {
        pub(super) fn start(
            root: PathBuf,
            excluded: Vec<PathBuf>,
            shared: Arc<SharedState>,
        ) -> Result<Self, String> {
            let mut tree = WatchTree::new(root, excluded)?;
            // SAFETY: valid eventfd flags; returns -1 on error.
            let raw_wake = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
            if raw_wake < 0 {
                return Err(format!("eventfd failed: {}", io::Error::last_os_error()));
            }
            // SAFETY: `raw_wake` is a newly created owned file descriptor.
            let wake_fd = unsafe { OwnedFd::from_raw_fd(raw_wake) };
            let wake_raw: RawFd = wake_fd.as_raw_fd();
            let thread = thread::Builder::new()
                .name("zdrive-inotify".to_string())
                .spawn(move || run_loop(&mut tree, wake_raw, &shared))
                .map_err(|error| format!("cannot start inotify thread: {error}"))?;
            Ok(Self {
                wake_fd,
                thread: Some(thread),
            })
        }
    }

    fn run_loop(tree: &mut WatchTree, wake_raw: RawFd, shared: &SharedState) {
        let mut fds = [
            libc::pollfd {
                fd: tree.inotify_fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: wake_raw,
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        loop {
            fds[0].revents = 0;
            fds[1].revents = 0;
            // SAFETY: `fds` points to 2 valid `pollfd` entries.
            let rc = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, -1) };
            if rc < 0 {
                if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                shared.mark_degraded();
                break;
            }
            if (fds[1].revents & libc::POLLIN) != 0 {
                break;
            }
            if (fds[0].revents & (libc::POLLIN | libc::POLLERR | libc::POLLHUP)) != 0
                && !tree.drain_events(shared)
            {
                break;
            }
        }
    }

    impl Drop for Backend {
        fn drop(&mut self) {
            let one: u64 = 1;
            // SAFETY: `wake_fd` is a valid eventfd and `one` is an 8-byte value.
            let _ = unsafe {
                libc::write(
                    self.wake_fd.as_raw_fd(),
                    std::ptr::from_ref(&one).cast(),
                    std::mem::size_of::<u64>(),
                )
            };
            if let Some(handle) = self.thread.take() {
                let _ = handle.join();
            }
        }
    }
}

#[cfg(target_os = "linux")]
use linux::Backend;

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
mod fallback {
    use std::path::PathBuf;
    use std::sync::Arc;

    use super::SharedState;

    pub(super) struct Backend;

    impl Backend {
        pub(super) fn start(
            _root: PathBuf,
            _excluded: Vec<PathBuf>,
            _shared: Arc<SharedState>,
        ) -> Result<Self, String> {
            Err("local filesystem watching is not supported on this platform".to_string())
        }
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
use fallback::Backend;

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::{Duration, Instant};

    use super::*;
    use crate::remote::TestDir;

    #[test]
    fn fsevent_classification_handles_rescan_ignored_and_meta_flags() {
        let root = Path::new("/tmp/sync");
        let excluded = vec![PathBuf::from("/tmp/sync/trash")];

        // Overflow / dropped / root-change flags always require full rescan,
        // even on an ignored or excluded path.
        for flag in [
            0x0000_0001, // MustScanSubDirs
            0x0000_0002, // UserDropped
            0x0000_0004, // KernelDropped
            0x0000_0008, // EventIdsWrapped
            0x0000_0020, // RootChanged
            0x0000_0040, // Mount
            0x0000_0080, // Unmount
        ] {
            assert_eq!(
                classify_fsevent(
                    root,
                    &excluded,
                    Path::new("/tmp/sync/.zdrive-tmp-1.1"),
                    flag
                ),
                Some(WatchEvent::RescanRequired),
                "flag {flag:#x} must trigger RescanRequired"
            );
        }

        // Ignored names and excluded subtrees do not wake sync.
        assert_eq!(
            classify_fsevent(
                root,
                &excluded,
                Path::new("/tmp/sync/.zdrive-root-id"),
                0x100
            ),
            None
        );
        assert_eq!(
            classify_fsevent(root, &excluded, Path::new("/tmp/sync/sub/.DS_Store"), 0x100),
            None
        );
        assert_eq!(
            classify_fsevent(root, &excluded, Path::new("/tmp/sync/trash/old.txt"), 0x100),
            None
        );
        // HistoryDone and pure xattr/FinderInfo changes are ignored.
        assert_eq!(
            classify_fsevent(root, &excluded, Path::new("/tmp/sync/doc.txt"), 0x10),
            None
        );
        assert_eq!(
            classify_fsevent(root, &excluded, Path::new("/tmp/sync/doc.txt"), 0xA000),
            None
        );
        // Ordinary content/structure changes wake sync.
        assert_eq!(
            classify_fsevent(root, &excluded, Path::new("/tmp/sync/doc.txt"), 0x1100),
            Some(WatchEvent::Changed)
        );
        // Directory-level coalesced event (flags == 0) wakes sync.
        assert_eq!(
            classify_fsevent(root, &excluded, root, 0),
            Some(WatchEvent::Changed)
        );
    }

    #[test]
    fn inotify_classification_handles_overflow_ignored_and_new_subdirs() {
        assert_eq!(
            classify_inotify_event(0x0000_4000, None, false),
            InotifyAction::Overflow
        );
        assert_eq!(
            classify_inotify_event(0x0000_2000, None, false),
            InotifyAction::Overflow
        );
        assert_eq!(
            classify_inotify_event(0x0000_8000, None, true),
            InotifyAction::RootInvalidated
        );
        assert_eq!(
            classify_inotify_event(0x0000_8000, None, false),
            InotifyAction::WatchRemoved
        );
        assert_eq!(
            classify_inotify_event(0x0000_0400, None, true),
            InotifyAction::RootInvalidated
        );
        assert_eq!(
            classify_inotify_event(0x0000_0100, Some(b".zdrive-tmp-1.2"), false),
            InotifyAction::Ignore
        );
        assert_eq!(
            classify_inotify_event(0x4000_0100, Some(b"nested"), false),
            InotifyAction::NewSubdir
        );
        assert_eq!(
            classify_inotify_event(0x0000_0008, Some(b"notes.txt"), false),
            InotifyAction::Changed
        );
    }

    #[test]
    fn shared_state_debounces_bursts_and_honors_stop() {
        let shared = Arc::new(SharedState::new());
        let writer = Arc::clone(&shared);
        let producer = thread::spawn(move || {
            for _ in 0..4 {
                writer.record_change();
                thread::sleep(Duration::from_millis(20));
            }
        });
        let started = Instant::now();
        let event = shared.wait(Duration::from_secs(5), Duration::from_millis(80), &|| false);
        producer.join().unwrap();
        assert_eq!(event, WatchEvent::Changed);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "debounced event should return promptly, took {:?}",
            started.elapsed()
        );
        assert!(!shared.has_pending());

        // Stop interrupts wait promptly.
        let stop = Arc::new(AtomicBool::new(false));
        let stop_trigger = Arc::clone(&stop);
        let stopper = thread::spawn(move || {
            thread::sleep(Duration::from_millis(40));
            stop_trigger.store(true, Ordering::SeqCst);
        });
        let started = Instant::now();
        let event = shared.wait(Duration::from_secs(10), Duration::from_millis(50), &|| {
            stop.load(Ordering::SeqCst)
        });
        stopper.join().unwrap();
        assert_eq!(event, WatchEvent::Stopped);
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn watcher_start_fails_cleanly_on_missing_or_non_directory_path() {
        let dir = TestDir::new("watch-invalid");
        let missing = dir.path().join("does-not-exist");
        assert!(LocalWatcher::start(&missing, &[]).is_err());

        let file = dir.path().join("regular.txt");
        std::fs::write(&file, b"x").unwrap();
        let err = LocalWatcher::start(&file, &[]).err().unwrap();
        assert!(err.contains("not a directory"), "{err}");
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn watcher_wakes_promptly_on_create_modify_delete_and_drops_cleanly() {
        let dir = TestDir::new("watch-live");
        let nested = dir.path().join("sub");
        std::fs::create_dir_all(&nested).unwrap();

        let watcher = LocalWatcher::start(dir.path(), &[]).expect("start watcher");
        // Settle any trailing FSEvents notification from TestDir/mkdir above.
        thread::sleep(Duration::from_millis(150));
        let _ = watcher.take_pending();

        // 1. Create a file inside a nested directory.
        let file = nested.join("hello.txt");
        let started = Instant::now();
        std::fs::write(&file, b"v1").unwrap();
        let event = watcher.wait(Duration::from_secs(5), Duration::from_millis(50), &|| false);
        assert!(
            matches!(event, WatchEvent::Changed | WatchEvent::RescanRequired),
            "create should wake watcher, got {event:?}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "create wake took {:?}",
            started.elapsed()
        );
        thread::sleep(Duration::from_millis(100));
        let _ = watcher.take_pending();

        // 2. Modify the file.
        let started = Instant::now();
        std::fs::write(&file, b"v2-updated").unwrap();
        let event = watcher.wait(Duration::from_secs(5), Duration::from_millis(50), &|| false);
        assert!(
            matches!(event, WatchEvent::Changed | WatchEvent::RescanRequired),
            "modify should wake watcher, got {event:?}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "modify wake took {:?}",
            started.elapsed()
        );
        thread::sleep(Duration::from_millis(100));
        let _ = watcher.take_pending();

        // 3. Delete the file.
        let started = Instant::now();
        std::fs::remove_file(&file).unwrap();
        let event = watcher.wait(Duration::from_secs(5), Duration::from_millis(50), &|| false);
        assert!(
            matches!(event, WatchEvent::Changed | WatchEvent::RescanRequired),
            "delete should wake watcher, got {event:?}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "delete wake took {:?}",
            started.elapsed()
        );

        // 4. Ignored names (.zdrive-*) do not wake the watcher.
        thread::sleep(Duration::from_millis(100));
        let _ = watcher.take_pending();
        std::fs::write(dir.path().join(".zdrive-tmp-99.1"), b"ignored").unwrap();
        let event = watcher.wait(
            Duration::from_millis(300),
            Duration::from_millis(50),
            &|| false,
        );
        assert_eq!(event, WatchEvent::Timeout, "ignored file must not wake");

        // 5. Dropping the watcher exits cleanly and promptly without hanging.
        let drop_started = Instant::now();
        drop(watcher);
        assert!(
            drop_started.elapsed() < Duration::from_secs(2),
            "drop took {:?}",
            drop_started.elapsed()
        );
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn watcher_overflow_and_degraded_modes_signal_rescan() {
        let dir = TestDir::new("watch-overflow");
        let watcher = LocalWatcher::start(dir.path(), &[]).expect("start watcher");
        thread::sleep(Duration::from_millis(100));
        let _ = watcher.take_pending();

        watcher.inject_rescan();
        assert_eq!(
            watcher.wait(Duration::from_secs(2), Duration::from_millis(20), &|| false),
            WatchEvent::RescanRequired
        );
        assert!(!watcher.is_degraded());

        watcher.inject_degraded();
        assert!(watcher.is_degraded());
        assert_eq!(
            watcher.wait(Duration::from_secs(2), Duration::from_millis(20), &|| false),
            WatchEvent::RescanRequired
        );
    }
}
