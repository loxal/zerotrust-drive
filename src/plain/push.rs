// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! Phase B of a cycle: pushing local changes to Drive.
//!
//! A remote step is taken only after re-reading the remote item, so a
//! change made on Drive after this cycle's changes were read is never
//! overwritten or deleted: the item is retried next cycle, whose phase A
//! sees that change first.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, mpsc};
use std::time::Duration;

use super::engine::{ALL_GONE_MIN, Cycle, Fatal, ends_cycle, exceeds_mass_deletion};
use super::local::{self, Kind, Scan, Stat, split_rel, within};
use super::state::{Entry, PlainSession};
use crate::remote::RemoteError;
use crate::remote::gdrive::{DriveFile, GoogleDrive, SessionCheckpoint};
use crate::remote::hex;

/// Ids reserved per `generateIds` request (Drive's maximum).
const ID_BATCH: usize = 1000;
/// How often the upload coordinator checks `Cycle::stopped` while waiting
/// for workers in flight.
const STOP_POLL: Duration = Duration::from_millis(25);
/// Drive items inspected below a folder before binning it in one step.
const SUBTREE_CHECK_LIMIT: usize = 10_000;

/// What became of a local deletion on Drive.
enum Trashed {
    Done,
    /// Not now: changed on Drive, refused, or not checkable; retried.
    Refused,
    /// A folder whose Drive copy holds items zdrive does not sync: its
    /// synced contents are binned one by one and the folder stays.
    Partial,
}

/// An independent file upload queued during the structural pass, before
/// missing reserved ids are filled in for creates.
enum QueuedUpload {
    Create {
        rel: String,
        name: String,
        parent_id: String,
        stat: Stat,
    },
    Update(UpdateJob),
}

struct CreateJob {
    rel: String,
    name: String,
    parent_id: String,
    id: String,
    stat: Stat,
    resumed: Option<SessionCheckpoint>,
}

struct UpdateJob {
    rel: String,
    entry: Entry,
    stat: Stat,
    resumed: Option<SessionCheckpoint>,
}

enum UploadJob {
    Create(CreateJob),
    Update(UpdateJob),
}

enum CheckpointError {
    /// Persisting the state file failed; coordinator already recorded `Fatal`.
    Save,
    /// Coordinator is stopping or draining after an earlier `Fatal`.
    Cancelled,
}

enum UploadEvent {
    /// Worker needs a resumable session checkpoint durably saved on the
    /// coordinator thread before sending chunks (or after clearing a stale
    /// or expired session).
    Checkpoint {
        rel: String,
        update: bool,
        checkpoint: SessionCheckpoint,
        reply: mpsc::SyncSender<Result<(), CheckpointError>>,
    },
    Finished(Box<UploadOutcome>),
}

enum UploadOutcome {
    Cancelled,
    SaveFailed,
    Unstable,
    ReadError {
        rel: String,
        error: String,
    },
    ContentUnchanged {
        rel: String,
        stat: Stat,
    },
    RemoteGone {
        rel: String,
    },
    GetFailed {
        rel: String,
        id: String,
        error: RemoteError,
    },
    RemoteChanged {
        rel: String,
        id: String,
    },
    ReadOnly {
        rel: String,
        id: String,
        version: Option<String>,
    },
    Updated {
        rel: String,
        stat: Stat,
        local_md5: String,
        remote: DriveFile,
        result: Result<DriveFile, RemoteError>,
    },
    Created {
        rel: String,
        name: String,
        parent_id: String,
        id: String,
        stat: Stat,
        result: Result<DriveFile, RemoteError>,
        /// Metadata read by the worker when `result` is `Err(Conflict)`.
        adopted: Option<Result<DriveFile, RemoteError>>,
    },
}

fn md5_hex(file: &DriveFile) -> Option<String> {
    file.md5().map(|md5| hex(&md5))
}

impl Cycle<'_> {
    pub(super) fn push(&mut self, scan: &Scan) -> Result<(), Fatal> {
        let same_kind = |entry: &Entry, stat: &Stat| entry.dir == (stat.kind == Kind::Dir);
        // Indexed items no longer found locally. Nothing below an
        // unreadable folder counts as gone.
        let mut missing: BTreeSet<String> = self
            .state
            .entries()
            .iter()
            .filter(|(rel, entry)| {
                scan.readable(rel)
                    && !scan
                        .items
                        .get(rel.as_str())
                        .is_some_and(|stat| same_kind(entry, stat))
            })
            .map(|(rel, _)| rel.clone())
            .collect();
        let by_inode: HashMap<u64, String> = missing
            .iter()
            .filter_map(|rel| {
                let entry = self.state.entry(rel)?;
                (entry.inode != 0).then(|| (entry.inode, rel.clone()))
            })
            .collect();
        let renamed_from = |state: &super::state::State, stat: &Stat| -> Option<String> {
            let old = by_inode.get(&stat.inode)?;
            state
                .entry(old)
                .is_some_and(|entry| entry.same_item(stat))
                .then(|| old.clone())
        };
        // Phase A has adopted any create of an earlier cycle that reached
        // Drive, so ids reserved for paths that are gone are free to drop.
        let stale: Vec<String> = self
            .state
            .pending
            .keys()
            .filter(|rel| {
                !scan.items.contains_key(rel.as_str())
                    || self
                        .state
                        .entry(rel)
                        .is_some_and(|entry| same_kind(entry, &scan.items[rel.as_str()]))
            })
            .cloned()
            .collect();
        for rel in stale {
            self.state.pending.remove(&rel);
            self.state.sessions.remove(&rel);
        }
        // Drop resumable sessions whose local file is gone, changed, already
        // synced, or no longer bound to the same Drive id.
        let stale_sessions: Vec<String> = self
            .state
            .sessions
            .iter()
            .filter(|(rel, session)| {
                let Some(stat) = scan.items.get(rel.as_str()) else {
                    return true;
                };
                if stat.kind != Kind::File
                    || stat.size != session.size
                    || stat.mtime_ns != session.mtime_ns
                    || stat.inode != session.inode
                {
                    return true;
                }
                if session.update {
                    match self.state.entry(rel) {
                        Some(entry) if !entry.dir && entry.id == session.id => {
                            entry.unchanged(stat)
                                || entry.md5.as_deref() == Some(session.md5.as_str())
                        }
                        _ => true,
                    }
                } else {
                    self.state.entry(rel).is_some()
                        || self.state.pending.get(rel.as_str()).map(String::as_str)
                            != Some(session.id.as_str())
                }
            })
            .map(|(rel, _)| rel.clone())
            .collect();
        for rel in stale_sessions {
            self.state.sessions.remove(&rel);
        }
        // Reserve ids before creating anything, and record them, so an
        // interrupted create is recognised instead of repeated.
        let fresh: Vec<String> = scan
            .items
            .iter()
            .filter(|(rel, stat)| {
                !self
                    .state
                    .entry(rel)
                    .is_some_and(|entry| same_kind(entry, stat))
                    && !self.state.pending.contains_key(rel.as_str())
                    && renamed_from(self.state, stat).is_none()
            })
            .map(|(rel, _)| rel.clone())
            .collect();
        for chunk in fresh.chunks(ID_BATCH) {
            match self.drive.generate_ids(chunk.len()) {
                Ok(ids) => {
                    for (rel, id) in chunk.iter().zip(ids) {
                        self.state.pending.insert(rel.clone(), id);
                    }
                }
                Err(error) => {
                    self.fail("reserve Drive ids", error)?;
                    break;
                }
            }
        }
        if !fresh.is_empty() {
            self.save()?;
        }
        // Structural pass (parents sort before their contents): create
        // folders and apply moves sequentially so every parent id exists
        // before child uploads start, collect independent file uploads to
        // run concurrently, and defer kind replacements until after the
        // deletion guards evaluate the complete missing set.
        let mut blocked: Vec<String> = Vec::new();
        let mut queued: Vec<QueuedUpload> = Vec::new();
        let mut kind_replaced: Vec<(String, Stat)> = Vec::new();
        for (rel, stat) in &scan.items {
            if blocked.iter().any(|top| within(rel, top)) {
                continue;
            }
            if let Some(entry) = self.state.entry(rel).cloned() {
                if same_kind(&entry, stat) {
                    if entry.dir {
                        if let Some(entry) = self.state.entry_mut(rel) {
                            entry.inode = stat.inode;
                        }
                    } else if !entry.unchanged(stat) {
                        self.queue_update(rel, entry, *stat, &mut queued);
                    }
                    continue;
                }
                // A file became a folder or the other way round: defer
                // trashing the Drive item and materializing its replacement
                // until hold_deletions checks the full missing set.
                kind_replaced.push((rel.clone(), *stat));
                blocked.push(rel.clone());
                continue;
            }
            let (parent_rel, name) = split_rel(rel);
            let Some(parent_id) = self.state.dir_id(parent_rel) else {
                blocked.push(rel.clone());
                continue;
            };
            if let Some(old) = renamed_from(self.state, stat)
                && missing.contains(&old)
                && self.push_move(&old, rel, &parent_id, name, stat, &mut missing)?
            {
                continue;
            }
            if stat.kind == Kind::Dir {
                if !self.create_folder(rel, name, &parent_id, stat)? {
                    blocked.push(rel.clone());
                }
            } else if stat.recent(self.options.stable_age) {
                self.report.skipped_unstable += 1;
            } else {
                queued.push(QueuedUpload::Create {
                    rel: rel.clone(),
                    name: name.to_string(),
                    parent_id,
                    stat: *stat,
                });
            }
        }
        let jobs = self.prepare_uploads(queued)?;
        self.push_uploads(jobs)?;
        if self.hold_deletions(&missing) {
            return Ok(());
        }
        let mut refused: Vec<String> = Vec::new();
        let mut partial: Vec<String> = Vec::new();
        let mut replacement_uploads: Vec<QueuedUpload> = Vec::new();
        for (rel, stat) in kind_replaced {
            let Some(entry) = self.state.entry(&rel).cloned() else {
                continue;
            };
            missing.remove(&rel);
            match self.trash_remote(&rel, &entry)? {
                Trashed::Done => {
                    missing.retain(|path| !within(path, &rel));
                }
                Trashed::Refused => {
                    refused.push(rel);
                    continue;
                }
                Trashed::Partial => {
                    self.report.errors.push(format!(
                        "{rel}: its Drive folder holds items zdrive does not sync, so it is not replaced on Drive"
                    ));
                    refused.push(rel);
                    continue;
                }
            }
            let (parent_rel, name) = split_rel(&rel);
            let Some(parent_id) = self.state.dir_id(parent_rel) else {
                continue;
            };
            if let Some(old) = renamed_from(self.state, &stat)
                && missing.contains(&old)
                && self.push_move(&old, &rel, &parent_id, name, &stat, &mut missing)?
            {
                if stat.kind == Kind::Dir {
                    self.push_replacement_descendants(
                        scan,
                        &rel,
                        &renamed_from,
                        &mut missing,
                        &mut replacement_uploads,
                    )?;
                }
                continue;
            }
            if stat.kind == Kind::Dir {
                if self.create_folder(&rel, name, &parent_id, &stat)? {
                    self.push_replacement_descendants(
                        scan,
                        &rel,
                        &renamed_from,
                        &mut missing,
                        &mut replacement_uploads,
                    )?;
                }
            } else if stat.recent(self.options.stable_age) {
                self.report.skipped_unstable += 1;
            } else {
                let name = name.to_string();
                replacement_uploads.push(QueuedUpload::Create {
                    rel,
                    name,
                    parent_id,
                    stat,
                });
            }
        }
        if !replacement_uploads.is_empty() {
            let jobs = self.prepare_uploads(replacement_uploads)?;
            self.push_uploads(jobs)?;
        }
        for rel in missing {
            if refused.iter().any(|top| within(&rel, top)) {
                continue;
            }
            let Some(entry) = self.state.entry(&rel).cloned() else {
                continue;
            };
            if !matches!(local::lstat(&self.root.join(&rel)), Ok(None)) {
                continue;
            }
            match self.trash_remote(&rel, &entry)? {
                Trashed::Done => {}
                Trashed::Refused => refused.push(rel),
                Trashed::Partial => partial.push(rel),
            }
        }
        // Deepest first: a kept folder is forgotten once nothing synced is
        // left below it; Drive keeps it with what zdrive does not sync.
        for rel in partial.iter().rev() {
            if self.state.below(rel).is_empty() {
                self.state.remove(rel);
                self.report.kept_folders += 1;
            }
        }
        Ok(())
    }

    /// Creates folders, applies moves, and queues uploads for descendants of a
    /// `file -> dir` kind replacement after its Drive folder is in place.
    fn push_replacement_descendants(
        &mut self,
        scan: &Scan,
        root_rel: &str,
        renamed_from: &impl Fn(&super::state::State, &Stat) -> Option<String>,
        missing: &mut BTreeSet<String>,
        queued: &mut Vec<QueuedUpload>,
    ) -> Result<(), Fatal> {
        let start = format!("{root_rel}/");
        let end = format!("{root_rel}0");
        let mut blocked: Vec<String> = Vec::new();
        for (rel, stat) in scan.items.range(start..end) {
            if blocked.iter().any(|top| within(rel, top)) {
                continue;
            }
            if let Some(entry) = self.state.entry(rel).cloned() {
                if entry.dir == (stat.kind == Kind::Dir) {
                    if entry.dir {
                        if let Some(entry) = self.state.entry_mut(rel) {
                            entry.inode = stat.inode;
                        }
                    } else if !entry.unchanged(stat) {
                        self.queue_update(rel, entry, *stat, queued);
                    }
                } else {
                    // Defer any nested kind replacement (only possible if an
                    // existing indexed folder was moved onto `root_rel`) to
                    // the next cycle so deletion guards evaluate it cleanly.
                    blocked.push(rel.clone());
                }
                continue;
            }
            let (parent_rel, name) = split_rel(rel);
            let Some(parent_id) = self.state.dir_id(parent_rel) else {
                blocked.push(rel.clone());
                continue;
            };
            if let Some(old) = renamed_from(self.state, stat)
                && missing.contains(&old)
                && self.push_move(&old, rel, &parent_id, name, stat, missing)?
            {
                continue;
            }
            if stat.kind == Kind::Dir {
                if !self.create_folder(rel, name, &parent_id, stat)? {
                    blocked.push(rel.clone());
                }
            } else if stat.recent(self.options.stable_age) {
                self.report.skipped_unstable += 1;
            } else {
                queued.push(QueuedUpload::Create {
                    rel: rel.clone(),
                    name: name.to_string(),
                    parent_id,
                    stat: *stat,
                });
            }
        }
        Ok(())
    }

    /// Whether to hold this cycle's Drive deletions for review: more than
    /// [`super::engine::MASS_DELETION`] items that are also more than a tenth
    /// of the index, at least 90% (including all) of [`ALL_GONE_MIN`] or more
    /// items, or any number while the local folder may not be the one that
    /// was synced. An emptied, replaced or unmounted folder must not empty
    /// Drive.
    fn hold_deletions(&mut self, missing: &BTreeSet<String>) -> bool {
        let count = missing.len() as u64;
        if count == 0 {
            return false;
        }
        let total = self.state.len() as u64;
        let reason = if let Some(unbound) = &self.unbound {
            format!("the local folder may not be the one that was synced: {unbound}")
        } else if total >= ALL_GONE_MIN && count == total {
            "every synced item is missing, as when the folder was emptied, replaced or is an unmounted mount point".to_string()
        } else if exceeds_mass_deletion(count, total) {
            format!("{count} of {total} synced items are missing at once")
        } else {
            return false;
        };
        if self
            .options
            .allow_deletions
            .is_some_and(|allowed| count <= allowed)
        {
            return false;
        }
        self.report.held_deletions = count;
        self.report.held_reason = Some(reason);
        true
    }

    /// Queues a content update for the indexed file at `rel`, skipping
    /// parked or unstable files.
    fn queue_update(
        &mut self,
        rel: &str,
        entry: Entry,
        stat: Stat,
        queued: &mut Vec<QueuedUpload>,
    ) {
        if self.parked(&entry.id) {
            return;
        }
        if stat.recent(self.options.stable_age) {
            self.report.skipped_unstable += 1;
            return;
        }
        let resumed = match self.state.sessions.get(rel) {
            Some(session)
                if session.update
                    && session.id == entry.id
                    && session.size == stat.size
                    && session.mtime_ns == stat.mtime_ns
                    && session.inode == stat.inode =>
            {
                Some(session.to_checkpoint())
            }
            Some(_) => {
                self.state.sessions.remove(rel);
                None
            }
            None => None,
        };
        queued.push(QueuedUpload::Update(UpdateJob {
            rel: rel.to_string(),
            entry,
            stat,
            resumed,
        }));
    }

    /// Ensures every queued file create has a pre-reserved Drive id persisted
    /// in `state.pending` before any upload starts, and resolves resumable
    /// checkpoints.
    fn prepare_uploads(&mut self, queued: Vec<QueuedUpload>) -> Result<Vec<UploadJob>, Fatal> {
        let missing_ids: Vec<String> = queued
            .iter()
            .filter_map(|item| match item {
                QueuedUpload::Create { rel, .. }
                    if !self.state.pending.contains_key(rel.as_str()) =>
                {
                    Some(rel.clone())
                }
                _ => None,
            })
            .collect();
        let mut reserved = false;
        for chunk in missing_ids.chunks(ID_BATCH) {
            match self.drive.generate_ids(chunk.len()) {
                Ok(ids) => {
                    for (rel, id) in chunk.iter().zip(ids) {
                        self.state.pending.insert(rel.clone(), id);
                        reserved = true;
                    }
                }
                Err(error) => {
                    self.fail("reserve Drive ids", error)?;
                    break;
                }
            }
        }
        if reserved {
            self.save()?;
        }
        let mut jobs = Vec::with_capacity(queued.len());
        for item in queued {
            match item {
                QueuedUpload::Update(job) => jobs.push(UploadJob::Update(job)),
                QueuedUpload::Create {
                    rel,
                    name,
                    parent_id,
                    stat,
                } => {
                    let Some(id) = self.state.pending.get(&rel).cloned() else {
                        continue;
                    };
                    let resumed = match self.state.sessions.get(&rel) {
                        Some(session)
                            if !session.update
                                && session.id == id
                                && session.size == stat.size
                                && session.mtime_ns == stat.mtime_ns
                                && session.inode == stat.inode =>
                        {
                            Some(session.to_checkpoint())
                        }
                        Some(_) => {
                            self.state.sessions.remove(&rel);
                            None
                        }
                        None => None,
                    };
                    jobs.push(UploadJob::Create(CreateJob {
                        rel,
                        name,
                        parent_id,
                        id,
                        stat,
                        resumed,
                    }));
                }
            }
        }
        Ok(jobs)
    }

    /// Runs independent file uploads concurrently up to the configured worker
    /// bound, keeping all `State` updates, resumable session checkpoints,
    /// progress reporting and stop checks serialized on this thread.
    fn push_uploads(&mut self, jobs: Vec<UploadJob>) -> Result<(), Fatal> {
        if jobs.is_empty() {
            return Ok(());
        }
        if self.stopped() {
            return Err(Fatal::Stopped);
        }
        let drive = self.drive;
        let root = self.root;
        let workers = self.options.effective_upload_workers().min(jobs.len());
        if workers <= 1 {
            let cancel = AtomicBool::new(false);
            for job in jobs {
                let mut checkpoint_fatal = None;
                let outcome =
                    run_upload_job(drive, root, job, &cancel, &mut |rel, update, checkpoint| {
                        match self.apply_checkpoint(rel, update, checkpoint) {
                            Ok(()) => Ok(()),
                            Err(err) => {
                                checkpoint_fatal = Some(err);
                                Err(CheckpointError::Save)
                            }
                        }
                    });
                if let Some(err) = checkpoint_fatal {
                    return Err(err);
                }
                self.apply_upload_outcome(outcome, true)?;
            }
            return Ok(());
        }

        let queue = Mutex::new(VecDeque::from(jobs));
        let cancel = AtomicBool::new(false);
        let (event_tx, event_rx) = mpsc::channel::<UploadEvent>();
        let mut fatal: Option<Fatal> = None;

        std::thread::scope(|scope| {
            for _ in 0..workers {
                let queue = &queue;
                let cancel = &cancel;
                let event_tx = event_tx.clone();
                scope.spawn(move || {
                    loop {
                        if cancel.load(Ordering::SeqCst) {
                            break;
                        }
                        let job = queue
                            .lock()
                            .unwrap_or_else(|poison| poison.into_inner())
                            .pop_front();
                        let Some(job) = job else { break };
                        let outcome = run_upload_job(
                            drive,
                            root,
                            job,
                            cancel,
                            &mut |rel, update, checkpoint| {
                                let (reply_tx, reply_rx) = mpsc::sync_channel(1);
                                if event_tx
                                    .send(UploadEvent::Checkpoint {
                                        rel: rel.to_string(),
                                        update,
                                        checkpoint: checkpoint.clone(),
                                        reply: reply_tx,
                                    })
                                    .is_err()
                                {
                                    return Err(CheckpointError::Cancelled);
                                }
                                reply_rx.recv().unwrap_or(Err(CheckpointError::Cancelled))
                            },
                        );
                        if event_tx
                            .send(UploadEvent::Finished(Box::new(outcome)))
                            .is_err()
                        {
                            break;
                        }
                    }
                });
            }
            drop(event_tx);

            loop {
                match event_rx.recv_timeout(STOP_POLL) {
                    Ok(UploadEvent::Checkpoint {
                        rel,
                        update,
                        checkpoint,
                        reply,
                    }) => {
                        let response = if fatal.is_some() {
                            if checkpoint.session_uri.is_none() {
                                self.state.sessions.remove(&rel);
                            }
                            Err(CheckpointError::Cancelled)
                        } else {
                            match self.apply_checkpoint(&rel, update, &checkpoint) {
                                Ok(()) => Ok(()),
                                Err(err) => {
                                    fatal = Some(err);
                                    cancel.store(true, Ordering::SeqCst);
                                    Err(CheckpointError::Save)
                                }
                            }
                        };
                        let _ = reply.send(response);
                    }
                    Ok(UploadEvent::Finished(outcome)) => {
                        let should_tick = fatal.is_none();
                        if let Err(err) = self.apply_upload_outcome(*outcome, should_tick)
                            && fatal.is_none()
                        {
                            fatal = Some(err);
                            cancel.store(true, Ordering::SeqCst);
                        }
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        if fatal.is_none() && self.stopped() {
                            fatal = Some(Fatal::Stopped);
                            cancel.store(true, Ordering::SeqCst);
                        }
                    }
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                }
            }
        });

        if let Some(err) = fatal {
            return Err(err);
        }
        Ok(())
    }

    /// Persists or removes the resumable upload session for `rel` in `state`.
    fn apply_checkpoint(
        &mut self,
        rel: &str,
        update: bool,
        checkpoint: &SessionCheckpoint,
    ) -> Result<(), Fatal> {
        match &checkpoint.session_uri {
            Some(uri) => {
                self.state.sessions.insert(
                    rel.to_string(),
                    PlainSession {
                        id: checkpoint.file_id.clone(),
                        session_uri: uri.clone(),
                        size: checkpoint.size,
                        mtime_ns: checkpoint.mtime_ns,
                        inode: checkpoint.inode,
                        md5: checkpoint.md5.clone(),
                        update,
                    },
                );
            }
            None => {
                self.state.sessions.remove(rel);
            }
        }
        self.save()
    }

    /// Applies one upload worker's outcome to `self.state` and `self.report`.
    /// When `should_tick` is false (draining after a fatal error or stop),
    /// completed uploads are still recorded so no work is lost.
    fn apply_upload_outcome(
        &mut self,
        outcome: UploadOutcome,
        should_tick: bool,
    ) -> Result<(), Fatal> {
        let mut tick = false;
        match outcome {
            UploadOutcome::Cancelled | UploadOutcome::SaveFailed => {}
            UploadOutcome::Unstable => {
                self.report.skipped_unstable += 1;
            }
            UploadOutcome::ReadError { rel, error } => {
                self.report
                    .errors
                    .push(format!("cannot read {rel}: {error}"));
            }
            UploadOutcome::ContentUnchanged { rel, stat } => {
                self.state.sessions.remove(&rel);
                if let Some(entry) = self.state.entry_mut(&rel) {
                    entry.set_stat(&stat);
                }
                tick = true;
            }
            UploadOutcome::RemoteGone { rel } => {
                // Deleted on Drive for good; uploaded as new next cycle.
                self.state.remove(&rel);
                self.state.sessions.remove(&rel);
            }
            UploadOutcome::GetFailed { rel, id, error } => {
                self.fail_item(&format!("read the Drive copy of {rel}"), &id, error)?;
            }
            UploadOutcome::RemoteChanged { rel, id } => {
                // Changed on Drive too: next cycle's phase A keeps both.
                self.state.sessions.remove(&rel);
                self.retry.insert(id);
            }
            UploadOutcome::ReadOnly { rel, id, version } => {
                self.state.sessions.remove(&rel);
                self.report.errors.push(format!(
                    "{rel} changed here, but this account may not change it on Drive; the edit stays on this computer"
                ));
                self.park(&id, version.as_ref());
            }
            UploadOutcome::Updated {
                rel,
                stat,
                local_md5,
                remote,
                result,
            } => {
                match result {
                    Ok(updated) => {
                        self.state.sessions.remove(&rel);
                        if let Some(indexed) = self.state.entry_mut(&rel) {
                            indexed.md5 = md5_hex(&updated).or(Some(local_md5));
                            indexed.set_stat(&stat);
                            indexed.version = updated.version.clone();
                            indexed.modified = updated.modified_time.clone();
                        }
                        self.report.uploaded += 1;
                        self.report.upload_bytes += updated.size().unwrap_or(stat.size);
                    }
                    Err(RemoteError::Local(message)) => {
                        self.state.sessions.remove(&rel);
                        if local::lstat(&self.root.join(&rel)).ok().flatten().as_ref()
                            != Some(&stat)
                        {
                            self.report.skipped_unstable += 1;
                        } else {
                            self.report.errors.push(format!("upload {rel}: {message}"));
                        }
                    }
                    Err(error) => {
                        if !ends_cycle(&error) {
                            self.state.sessions.remove(&rel);
                        }
                        self.fail_on(&format!("upload {rel}"), &remote, error)?;
                    }
                }
                tick = true;
            }
            UploadOutcome::Created {
                rel,
                name,
                parent_id,
                id,
                stat,
                result,
                adopted,
            } => {
                match result {
                    Ok(created) => {
                        self.state.pending.remove(&rel);
                        self.state.sessions.remove(&rel);
                        let mut entry = Entry {
                            id,
                            md5: md5_hex(&created),
                            version: created.version.clone(),
                            modified: created.modified_time.clone(),
                            ..Entry::default()
                        };
                        entry.set_stat(&stat);
                        self.state.insert(&rel, entry);
                        self.report.uploaded += 1;
                        self.report.upload_bytes += created.size().unwrap_or(stat.size);
                    }
                    Err(RemoteError::Conflict(message)) => {
                        self.state.sessions.remove(&rel);
                        let existing = adopted.expect("conflict fetches existing Drive metadata");
                        self.apply_adopted(&rel, &name, &parent_id, &id, &message, existing)?;
                    }
                    Err(RemoteError::Local(message)) => {
                        self.state.sessions.remove(&rel);
                        if local::lstat(&self.root.join(&rel)).ok().flatten().as_ref()
                            != Some(&stat)
                        {
                            self.report.skipped_unstable += 1;
                        } else {
                            self.report.errors.push(format!("upload {rel}: {message}"));
                        }
                    }
                    Err(error) => {
                        if !ends_cycle(&error) {
                            self.state.sessions.remove(&rel);
                        }
                        self.fail(&format!("upload {rel}"), error)?;
                    }
                }
                tick = true;
            }
        }
        if tick && should_tick {
            self.tick()?;
        }
        Ok(())
    }

    /// The indexed item at `old` was renamed or moved locally to `rel`.
    /// False when its Drive copy is gone, so it is created as new instead.
    fn push_move(
        &mut self,
        old: &str,
        rel: &str,
        parent_id: &str,
        name: &str,
        stat: &Stat,
        missing: &mut BTreeSet<String>,
    ) -> Result<bool, Fatal> {
        let Some(entry) = self.state.entry(old).cloned() else {
            return Ok(false);
        };
        let forget = |missing: &mut BTreeSet<String>| missing.retain(|path| !within(path, old));
        let remote = match self.drive.get(&entry.id) {
            Ok(remote) if !remote.trashed => remote,
            Ok(_) | Err(RemoteError::NotFound(_)) => {
                self.state.remove_tree(old);
                forget(missing);
                return Ok(false);
            }
            Err(error) => {
                forget(missing);
                self.fail_item(&format!("read the Drive copy of {old}"), &entry.id, error)?;
                return Ok(true);
            }
        };
        let current = remote.parents.first().map(String::as_str);
        let add = (current != Some(parent_id)).then_some(parent_id);
        let remove = if add.is_some() { current } else { None };
        // Moved without a new local name: the Drive name stays, even where
        // a mirror keeps the item under another local name.
        let (_, old_name) = split_rel(old);
        let drive_name = if old_name == name {
            entry.drive_name(name).to_string()
        } else {
            name.to_string()
        };
        let new_name = (remote.name != drive_name).then_some(drive_name.as_str());
        if (add.is_some() || new_name.is_some())
            && let Err(error) = self.drive.update_metadata(&entry.id, new_name, add, remove)
        {
            forget(missing);
            self.fail_on(&format!("move {old} to {rel} on Drive"), &remote, error)?;
            return Ok(true);
        }
        self.state.sessions.remove(old);
        self.state.sessions.remove(rel);
        self.state.rename_tree(old, rel);
        if let Some(moved) = self.state.entry_mut(rel) {
            moved.inode = stat.inode;
            moved.remote_name = (drive_name != name).then_some(drive_name);
        }
        forget(missing);
        self.report.moved += 1;
        self.tick()?;
        Ok(true)
    }

    /// Creates the unindexed local folder `rel` on Drive under its reserved
    /// id. False when the folder could not be created, so its contents wait.
    fn create_folder(
        &mut self,
        rel: &str,
        name: &str,
        parent_id: &str,
        stat: &Stat,
    ) -> Result<bool, Fatal> {
        let id = match self.state.pending.get(rel).cloned() {
            Some(id) => id,
            None => match self.drive.generate_ids(1) {
                Ok(ids) => {
                    let Some(id) = ids.into_iter().next() else {
                        return Ok(false);
                    };
                    self.state.pending.insert(rel.to_string(), id.clone());
                    self.save()?;
                    id
                }
                Err(error) => {
                    self.fail("reserve a Drive id", error)?;
                    return Ok(false);
                }
            },
        };
        match self.drive.create_folder(parent_id, name, &id) {
            Ok(created) => {
                self.state.pending.remove(rel);
                self.state.insert(
                    rel,
                    Entry {
                        id,
                        dir: true,
                        inode: stat.inode,
                        version: created.version,
                        modified: created.modified_time,
                        ..Entry::default()
                    },
                );
                self.report.folders_created += 1;
            }
            Err(RemoteError::Conflict(message)) => {
                // The reserved id names something else on Drive.
                self.state.pending.remove(rel);
                self.report
                    .errors
                    .push(format!("create the folder {rel}: {message}"));
                return Ok(false);
            }
            Err(error) => {
                self.fail(&format!("create the folder {rel}"), error)?;
                return Ok(false);
            }
        }
        self.tick()?;
        Ok(true)
    }

    /// The reserved id already exists on Drive with other content: an
    /// earlier create that completed before the file changed. It is
    /// adopted with an unknown local stat, so the next cycle compares and
    /// uploads the current content; anything else releases the id.
    fn apply_adopted(
        &mut self,
        rel: &str,
        name: &str,
        parent_id: &str,
        id: &str,
        message: &str,
        existing: Result<DriveFile, RemoteError>,
    ) -> Result<(), Fatal> {
        match existing {
            Ok(existing)
                if !existing.trashed
                    && existing.name == name
                    && existing.parents.iter().any(|parent| parent == parent_id) =>
            {
                self.state.pending.remove(rel);
                self.state.sessions.remove(rel);
                self.state.insert(
                    rel,
                    Entry {
                        id: id.to_string(),
                        md5: md5_hex(&existing),
                        size: existing.size().unwrap_or(0),
                        version: existing.version.clone(),
                        modified: existing.modified_time.clone(),
                        ..Entry::default()
                    },
                );
                Ok(())
            }
            Ok(_) | Err(RemoteError::NotFound(_)) => {
                self.state.pending.remove(rel);
                self.state.sessions.remove(rel);
                self.report.errors.push(format!("upload {rel}: {message}"));
                Ok(())
            }
            Err(error) => self.fail(&format!("read the Drive copy of {rel}"), error),
        }
    }

    /// Moves the Drive copy of the item indexed at `rel`, which is gone
    /// locally, to the Drive bin. False (retried next cycle) when Drive
    /// changed it since: an edit or move there wins over the deletion.
    fn trash_remote(&mut self, rel: &str, entry: &Entry) -> Result<Trashed, Fatal> {
        if self.parked(&entry.id) {
            return Ok(Trashed::Refused);
        }
        let remote = match self.drive.get(&entry.id) {
            Ok(remote) => remote,
            Err(RemoteError::NotFound(_)) => {
                self.state.remove_tree(rel);
                return Ok(Trashed::Done);
            }
            Err(error) => {
                self.fail_item(&format!("read the Drive copy of {rel}"), &entry.id, error)?;
                return Ok(Trashed::Refused);
            }
        };
        if remote.trashed {
            self.state.remove_tree(rel);
            return Ok(Trashed::Done);
        }
        let (parent_rel, name) = split_rel(rel);
        let same_place = remote.name == entry.drive_name(name)
            && remote.parents.first().map(String::as_str)
                == self.state.dir_id(parent_rel).as_deref();
        if !same_place || (!entry.dir && md5_hex(&remote) != entry.md5) {
            self.retry.insert(entry.id.clone());
            return Ok(Trashed::Refused);
        }
        if !remote.can_trash() {
            self.report.errors.push(format!(
                "{rel} was deleted here, but this account may not move it to the Drive bin; remove it in Drive"
            ));
            self.park(&entry.id, remote.version.as_ref());
            return Ok(Trashed::Refused);
        }
        if entry.dir {
            match self.synced_below(&entry.id, rel)? {
                Some(true) => {}
                Some(false) => return Ok(Trashed::Partial),
                None => return Ok(Trashed::Refused),
            }
        }
        match self.drive.trash(&entry.id) {
            Ok(_) | Err(RemoteError::NotFound(_)) => {
                self.state.sessions.remove(rel);
                self.state.remove_tree(rel);
                self.report.remote_trashed += 1;
                self.tick()?;
                Ok(Trashed::Done)
            }
            Err(error) => {
                self.fail_on(&format!("move {rel} to the Drive bin"), &remote, error)?;
                Ok(Trashed::Refused)
            }
        }
    }

    /// Whether everything below the Drive folder `id`, indexed at `rel`, is
    /// synced and unchanged, so that binning the folder bins nothing else:
    /// no Google Docs, shortcuts, unsynced names or items added on Drive
    /// meanwhile. `None` when it cannot be checked now.
    fn synced_below(&mut self, id: &str, rel: &str) -> Result<Option<bool>, Fatal> {
        let mut queue = vec![id.to_string()];
        let mut seen = 0usize;
        while let Some(folder) = queue.pop() {
            let children = match self.drive.list(&folder, false) {
                Ok(children) => children,
                Err(error) => {
                    self.fail_item(&format!("list the Drive folder {rel}"), id, error)?;
                    return Ok(None);
                }
            };
            for child in children {
                seen += 1;
                let synced = seen <= SUBTREE_CHECK_LIMIT
                    && self.state.path_of(&child.id).is_some_and(|path| {
                        within(path, rel)
                            && self.state.entry(path).is_some_and(|entry| {
                                entry.dir == child.is_folder()
                                    && (entry.dir || md5_hex(&child) == entry.md5)
                            })
                    });
                if !synced {
                    return Ok(Some(false));
                }
                if child.is_folder() {
                    queue.push(child.id);
                }
            }
        }
        Ok(Some(true))
    }
}

/// Executes one file create or content update against Drive on a worker
/// thread, routing resumable session checkpoints through `persist`.
fn run_upload_job(
    drive: &GoogleDrive,
    root: &Path,
    job: UploadJob,
    cancel: &AtomicBool,
    persist: &mut dyn FnMut(&str, bool, &SessionCheckpoint) -> Result<(), CheckpointError>,
) -> UploadOutcome {
    match job {
        UploadJob::Update(job) => run_update_job(drive, root, job, cancel, persist),
        UploadJob::Create(job) => run_create_job(drive, root, job, cancel, persist),
    }
}

fn run_update_job(
    drive: &GoogleDrive,
    root: &Path,
    job: UpdateJob,
    cancel: &AtomicBool,
    persist: &mut dyn FnMut(&str, bool, &SessionCheckpoint) -> Result<(), CheckpointError>,
) -> UploadOutcome {
    let path = root.join(&job.rel);
    let local_md5 = match md5_stable(&path, &job.stat) {
        Ok(Some(md5)) => md5,
        Ok(None) => return UploadOutcome::Unstable,
        Err(error) => {
            return UploadOutcome::ReadError {
                rel: job.rel,
                error: error.to_string(),
            };
        }
    };
    if Some(&local_md5) == job.entry.md5.as_ref() {
        return UploadOutcome::ContentUnchanged {
            rel: job.rel,
            stat: job.stat,
        };
    }
    if cancel.load(Ordering::SeqCst) {
        return UploadOutcome::Cancelled;
    }
    let remote = match drive.get(&job.entry.id) {
        Ok(remote) => remote,
        Err(RemoteError::NotFound(_)) => return UploadOutcome::RemoteGone { rel: job.rel },
        Err(error) => {
            return UploadOutcome::GetFailed {
                rel: job.rel,
                id: job.entry.id,
                error,
            };
        }
    };
    if remote.trashed || md5_hex(&remote) != job.entry.md5 {
        return UploadOutcome::RemoteChanged {
            rel: job.rel,
            id: job.entry.id,
        };
    }
    if !remote.can_edit() {
        return UploadOutcome::ReadOnly {
            rel: job.rel,
            id: job.entry.id,
            version: remote.version,
        };
    }
    if cancel.load(Ordering::SeqCst) {
        return UploadOutcome::Cancelled;
    }
    let mut checkpoint_error: Option<CheckpointError> = None;
    let rel = &job.rel;
    let mut forward = |checkpoint: &SessionCheckpoint| match persist(rel, true, checkpoint) {
        Ok(()) => Ok(()),
        Err(err) => {
            checkpoint_error = Some(err);
            Err(std::io::Error::other("upload checkpoint interrupted"))
        }
    };
    let result = drive.update_content_resumable(&job.entry.id, &path, job.resumed, &mut forward);
    match checkpoint_error {
        Some(CheckpointError::Save) => return UploadOutcome::SaveFailed,
        Some(CheckpointError::Cancelled) => return UploadOutcome::Cancelled,
        None => {}
    }
    UploadOutcome::Updated {
        rel: job.rel,
        stat: job.stat,
        local_md5,
        remote,
        result,
    }
}

fn run_create_job(
    drive: &GoogleDrive,
    root: &Path,
    job: CreateJob,
    cancel: &AtomicBool,
    persist: &mut dyn FnMut(&str, bool, &SessionCheckpoint) -> Result<(), CheckpointError>,
) -> UploadOutcome {
    if cancel.load(Ordering::SeqCst) {
        return UploadOutcome::Cancelled;
    }
    let path = root.join(&job.rel);
    let mut checkpoint_error: Option<CheckpointError> = None;
    let rel = &job.rel;
    let mut forward = |checkpoint: &SessionCheckpoint| match persist(rel, false, checkpoint) {
        Ok(()) => Ok(()),
        Err(err) => {
            checkpoint_error = Some(err);
            Err(std::io::Error::other("upload checkpoint interrupted"))
        }
    };
    let result = drive.create_file_resumable(
        &job.parent_id,
        &job.name,
        Some(&job.id),
        &path,
        job.resumed,
        &mut forward,
    );
    match checkpoint_error {
        Some(CheckpointError::Save) => return UploadOutcome::SaveFailed,
        Some(CheckpointError::Cancelled) => return UploadOutcome::Cancelled,
        None => {}
    }
    let adopted = if matches!(result, Err(RemoteError::Conflict(_))) {
        Some(drive.get(&job.id))
    } else {
        None
    };
    UploadOutcome::Created {
        rel: job.rel,
        name: job.name,
        parent_id: job.parent_id,
        id: job.id,
        stat: job.stat,
        result,
        adopted,
    }
}

/// The hex md5 of a file, provided it did not change while it was read.
fn md5_stable(path: &std::path::Path, before: &Stat) -> std::io::Result<Option<String>> {
    let (md5, _) = crate::remote::md5_file(path)?;
    Ok((local::lstat(path)?.as_ref() == Some(before)).then(|| hex(&md5)))
}
