// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! Reads all data of a mounted drive slowly, once a month. A mount checks
//! everything but the contents of files, so without this, damage would show
//! only when somebody opens the file.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime};

use crate::fs::FsInner;
use crate::store::check::{Affected, DataCheck, affected};
use crate::store::{SaveId, Store};
use crate::telemetry::{self, Field, Level};

/// How the check stays out of the way.
#[derive(Clone, Copy, Debug)]
struct Pace {
    /// Lets the programs that start with the drive go first.
    start_after: Duration,
    /// How often to look whether the next check is due.
    look_every: Duration,
    bytes_per_second: f64,
}

const PACE: Pace = Pace {
    start_after: Duration::from_secs(60),
    look_every: Duration::from_secs(60 * 60),
    bytes_per_second: 16.0 * 1024.0 * 1024.0,
};

/// Seconds since 1970.
pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

#[derive(Debug, Default)]
struct Stop {
    stopped: Mutex<bool>,
    wake: Condvar,
}

impl Stop {
    /// Returns `false` as soon as the check has to stop.
    fn wait(&self, time: Duration) -> bool {
        let stopped = self.stopped.lock().unwrap_or_else(PoisonError::into_inner);
        let (stopped, _) = self
            .wake
            .wait_timeout_while(stopped, time, |stopped| !*stopped)
            .unwrap_or_else(PoisonError::into_inner);
        !*stopped
    }
}

/// Stops the check when dropped. The next mount continues it.
pub(crate) struct BackgroundCheck {
    stop: Arc<Stop>,
    thread: Option<JoinHandle<()>>,
}

impl Drop for BackgroundCheck {
    fn drop(&mut self) {
        *self
            .stop
            .stopped
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = true;
        self.stop.wake.notify_all();
        if let Some(thread) = self.thread.take() {
            // A panic was reported by its hook, and the data is fine.
            let _ = thread.join();
        }
    }
}

/// Starts checking the drive that is mounted from `inner`. `store` is its path
/// for messages.
pub(crate) fn start(inner: Arc<FsInner>, state_dir: PathBuf, store: PathBuf) -> BackgroundCheck {
    start_with(inner, state_dir, store, PACE)
}

fn start_with(
    inner: Arc<FsInner>,
    state_dir: PathBuf,
    store: PathBuf,
    pace: Pace,
) -> BackgroundCheck {
    let stop = Arc::new(Stop::default());
    let thread = {
        let stop = Arc::clone(&stop);
        std::thread::Builder::new()
            .name("data-check".to_string())
            .spawn(move || {
                if let Err(error) = check_repeatedly(&inner, &state_dir, &store, pace, &stop) {
                    warn(&format!("stopped looking for damaged data: {error}"));
                }
            })
            .inspect_err(|error| warn(&format!("cannot look for damaged data: {error}")))
            .ok()
    };
    BackgroundCheck { stop, thread }
}

fn warn(message: &str) {
    eprintln!("zerotrust-drive: warning: {message}");
}

fn mounted_head(inner: &FsInner) -> Option<SaveId> {
    inner
        .saved
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .as_ref()
        .map(|saved| saved.save)
}

fn record_fallback(check: &mut DataCheck, inner: &FsInner, problem: String) -> bool {
    if check.damaged().is_empty()
        && let Some(head) = mounted_head(inner)
    {
        return check.record_damage(&head, Vec::new(), problem).is_ok();
    }
    false
}

fn check_repeatedly(
    inner: &FsInner,
    state_dir: &Path,
    store: &Path,
    pace: Pace,
    stop: &Stop,
) -> std::io::Result<()> {
    let mut reported = Vec::new();
    let mut wait = pace.start_after;
    while stop.wait(wait) {
        wait = pace.look_every;
        let mut check = DataCheck::open(state_dir, &inner.key.store_id, &inner.base_path)?;
        if check.is_due(now()) {
            // Use a fresh uncached Store so warm caches in `inner.saves()`
            // cannot mask on-disk metadata corruption.
            let fresh = match Store::open(&inner.base_path, &inner.key) {
                Ok(fresh) => fresh,
                Err(error) => {
                    let problem = error.to_string();
                    record_fallback(&mut check, inner, problem.clone());
                    unmountable(store, &problem);
                    return Ok(());
                }
            };
            // This also finds damage in the parts that only a mount reads.
            let used = match fresh.load() {
                Ok(state) => state.map_or_else(Vec::new, |state| state.usage.saves()),
                Err(error) => {
                    let problem = error.to_string();
                    let fallback_head = mounted_head(inner);
                    let recorded_fallback = record_fallback(&mut check, inner, problem.clone());
                    // Alert immediately while the drive is still mounted rather
                    // than waiting hours for a paced scan of all saves.
                    unmountable(store, &problem);
                    if let Ok(listing) = fresh.saves().list() {
                        check.start_over();
                        let _ = check.run(fresh.saves(), &listing.saves, now, &mut |bytes| {
                            stop.wait(Duration::from_secs_f64(
                                bytes as f64 / pace.bytes_per_second,
                            ))
                        });
                    }
                    if check.damaged().is_empty()
                        && let Some(head) = fallback_head
                    {
                        if recorded_fallback {
                            let _ = check.restore_damage(&head, Vec::new(), problem);
                        } else {
                            let _ = check.record_damage(&head, Vec::new(), problem);
                        }
                    }
                    return Ok(());
                }
            };
            check.run(fresh.saves(), &used, now, &mut |bytes| {
                stop.wait(Duration::from_secs_f64(
                    bytes as f64 / pace.bytes_per_second,
                ))
            })?;
        }
        if check.damaged() != reported {
            reported = check.damaged().to_vec();
            let fresh = match Store::open(&inner.base_path, &inner.key) {
                Ok(fresh) => fresh,
                Err(error) => {
                    let problem = error.to_string();
                    record_fallback(&mut check, inner, problem.clone());
                    unmountable(store, &problem);
                    return Ok(());
                }
            };
            let state = match fresh.load() {
                Ok(Some(state)) => state,
                Ok(None) => continue,
                Err(error) => {
                    let problem = error.to_string();
                    record_fallback(&mut check, inner, problem.clone());
                    unmountable(store, &problem);
                    return Ok(());
                }
            };
            match affected(fresh.saves(), &state, &reported) {
                Ok(affected) => report(store, &affected),
                Err(error) => {
                    let problem = error.to_string();
                    record_fallback(&mut check, inner, problem.clone());
                    unmountable(store, &problem);
                    return Ok(());
                }
            }
        }
    }
    Ok(())
}

fn unmountable(store: &Path, problem: &str) {
    telemetry::event(
        Level::Standard,
        "store.damaged",
        &[("mounts", Field::Bool(false))],
    );
    eprintln!(
        "zerotrust-drive: ERROR: {} is damaged and will not mount again: {problem}. Copy your files out of the mounted drive now",
        store.display()
    );
}

fn report(store: &Path, affected: &Affected) {
    if affected.index {
        unmountable(store, "the list of files cannot be read any more");
        return;
    }
    if affected.files.is_empty() {
        return;
    }
    telemetry::event(
        Level::Standard,
        "store.damaged",
        &[
            ("mounts", Field::Bool(true)),
            ("files", Field::U64(affected.files.len() as u64)),
        ],
    );
    eprintln!(
        "zerotrust-drive: ERROR: {} of your files in {} cannot be read completely any more. `zdrive verify` lists them",
        affected.files.len(),
        store.display()
    );
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;
    use crate::fs::ZeroTrustFs;
    use crate::remote::TestDir;

    const FAST: Pace = Pace {
        start_after: Duration::ZERO,
        look_every: Duration::from_millis(5),
        bytes_per_second: f64::INFINITY,
    };

    fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
        let started = Instant::now();
        while !done() {
            assert!(started.elapsed() < Duration::from_secs(30), "{what}");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn record(dir: &TestDir, zfs: &ZeroTrustFs) -> DataCheck {
        DataCheck::open(
            &dir.path().join("state"),
            &zfs.inner.key.store_id,
            &zfs.inner.base_path,
        )
        .unwrap()
    }

    fn mount(dir: &TestDir) -> ZeroTrustFs {
        let state = dir.path().join("state");
        ZeroTrustFs::open("passphrase", dir.path().join("store"), &state, false)
    }

    fn start_check(dir: &TestDir, zfs: &ZeroTrustFs, pace: Pace) -> BackgroundCheck {
        start_with(
            Arc::clone(&zfs.inner),
            dir.path().join("state"),
            zfs.inner.base_path.clone(),
            pace,
        )
    }

    #[test]
    fn damaged_data_is_recorded_while_the_drive_stays_usable() {
        let dir = TestDir::new("background-check");
        let zfs = mount(&dir);
        let bad = zfs.add_test_file("bad", &[7; 100_000]);
        let saves = dir.path().join("store/_zdrive-v4/saves");
        let newest = std::fs::read_dir(&saves)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .max()
            .unwrap();
        let good = zfs.add_test_file("good", &[8; 100_000]);
        let mut bytes = std::fs::read(&newest).unwrap();
        bytes[1_000] ^= 1;
        std::fs::write(&newest, bytes).unwrap();

        let check = start_check(&dir, &zfs, FAST);
        wait_until("the check ends", || {
            record(&dir, &zfs).health().checked_at.is_some()
        });
        drop(check);
        let record = record(&dir, &zfs);
        let damaged: Vec<_> = record
            .damaged()
            .iter()
            .map(|damaged| &damaged.save)
            .collect();
        assert_eq!(damaged, [newest.file_name().unwrap().to_str().unwrap()]);
        assert!(!record.is_due(now()));
        assert!(zfs.read_inode_range(bad, 0, 10).is_err());
        assert_eq!(zfs.read_inode_range(good, 0, 10).unwrap(), [8; 10]);
        zfs.add_test_file("later", b"still writable");
    }

    #[test]
    fn an_unmount_does_not_wait_for_the_check() {
        let dir = TestDir::new("background-check-stop");
        let zfs = mount(&dir);
        zfs.add_test_file("file", &[7; 100_000]);
        let slow = Pace {
            bytes_per_second: 1.0,
            ..FAST
        };
        let check = start_check(&dir, &zfs, slow);
        std::thread::sleep(Duration::from_millis(50));
        let started = Instant::now();
        drop(check);
        assert!(started.elapsed() < Duration::from_secs(10));
        assert_eq!(record(&dir, &zfs).health().checked_at, None);
        assert!(record(&dir, &zfs).is_due(now()));
    }

    fn run_check_until_exit(zfs: &ZeroTrustFs, state_dir: &Path) -> std::io::Result<()> {
        let stop = Arc::new(Stop::default());
        let inner = Arc::clone(&zfs.inner);
        let state = state_dir.to_path_buf();
        let store = zfs.inner.base_path.clone();
        let stop_thread = Arc::clone(&stop);
        let handle = std::thread::spawn(move || {
            check_repeatedly(&inner, &state, &store, FAST, &stop_thread)
        });
        let started = Instant::now();
        while !handle.is_finished() {
            if started.elapsed() >= Duration::from_secs(10) {
                *stop.stopped.lock().unwrap() = true;
                stop.wake.notify_all();
                let _ = handle.join();
                panic!("check_repeatedly did not exit after unmountable damage");
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        handle.join().unwrap()
    }

    fn save_paths(dir: &TestDir) -> Vec<PathBuf> {
        let saves = dir.path().join("store/_zdrive-v4/saves");
        let mut paths: Vec<_> = std::fs::read_dir(&saves)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        paths.sort();
        paths
    }

    #[test]
    fn corrupted_index_or_record_page_is_recorded_despite_warm_caches() {
        let dir = TestDir::new("background-check-corrupt-record");
        let zfs = mount(&dir);
        zfs.add_test_file("file", &[7; 100_000]);
        // Warm `inner.saves()` page/tree caches so only an uncached reload sees disk corruption.
        assert!(zfs.inner.store.load().unwrap().is_some());

        let head = save_paths(&dir).pop().unwrap();
        let mut bytes = std::fs::read(&head).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        std::fs::write(&head, bytes).unwrap();

        run_check_until_exit(&zfs, &dir.path().join("state")).unwrap();

        let rec = record(&dir, &zfs);
        assert_eq!(rec.damaged().len(), 1);
        assert_eq!(
            rec.damaged()[0].save,
            head.file_name().unwrap().to_str().unwrap()
        );
        assert!(!rec.damaged()[0].pages.is_empty());
    }

    #[test]
    fn deleted_needed_save_is_recorded_and_completes_as_unmountable() {
        let dir = TestDir::new("background-check-deleted-save");
        let zfs = mount(&dir);
        zfs.add_test_file("first", &[7; 100_000]);
        let first = save_paths(&dir).pop().unwrap();
        zfs.add_test_file("second", &[8; 100_000]);
        let head = save_paths(&dir).pop().unwrap();
        assert_ne!(first, head);
        std::fs::remove_file(&first).unwrap();

        run_check_until_exit(&zfs, &dir.path().join("state")).unwrap();

        let rec = record(&dir, &zfs);
        assert_eq!(rec.damaged().len(), 1);
        assert_eq!(
            rec.damaged()[0].save,
            head.file_name().unwrap().to_str().unwrap()
        );
        assert!(rec.damaged()[0].pages.is_empty());
        assert!(
            rec.damaged()[0].problem.contains("missing"),
            "{:?}",
            rec.damaged()[0]
        );
    }

    #[test]
    fn post_scan_reload_failure_reports_unmountable_without_returning_err() {
        let dir = TestDir::new("background-check-post-scan-err");
        let zfs = mount(&dir);
        zfs.add_test_file("first", &[7; 100_000]);
        let first = save_paths(&dir).pop().unwrap();
        zfs.add_test_file("second", &[8; 100_000]);
        let head = save_paths(&dir).pop().unwrap();
        assert_ne!(first, head);
        assert!(zfs.inner.store.load().unwrap().is_some());

        // Flip a data byte in `first` and finish a DataCheck so `is_due(now())` is false
        // while `check.damaged()` is non-empty, exercising the `check.damaged() != reported` path.
        let mut first_bytes = std::fs::read(&first).unwrap();
        first_bytes[1_000] ^= 1;
        std::fs::write(&first, first_bytes).unwrap();
        let mut rec = record(&dir, &zfs);
        let used = zfs.inner.store.load().unwrap().unwrap().usage.saves();
        assert!(
            rec.run(zfs.inner.saves(), &used, now, &mut |_| true)
                .unwrap()
        );
        assert!(!rec.is_due(now()));
        assert_eq!(rec.damaged().len(), 1);

        // Now corrupt the head save's record page while `inner.saves()` still has it cached.
        let mut head_bytes = std::fs::read(&head).unwrap();
        *head_bytes.last_mut().unwrap() ^= 1;
        std::fs::write(&head, head_bytes).unwrap();

        run_check_until_exit(&zfs, &dir.path().join("state")).unwrap();
    }

    #[test]
    fn unmountable_damage_is_recorded_immediately_without_waiting_for_slow_scan() {
        let dir = TestDir::new("background-check-slow-unmountable");
        let zfs = mount(&dir);
        zfs.add_test_file("first", &[7; 100_000]);
        zfs.add_test_file("second", &[8; 100_000]);
        assert!(zfs.inner.store.load().unwrap().is_some());

        let head = save_paths(&dir).pop().unwrap();
        let mut bytes = std::fs::read(&head).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        std::fs::write(&head, bytes).unwrap();

        let slow = Pace {
            bytes_per_second: 1.0,
            ..FAST
        };
        let check = start_check(&dir, &zfs, slow);
        let started = Instant::now();
        while record(&dir, &zfs).damaged().is_empty() {
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "unmountable damage was not persisted promptly under slow scan pace"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        let stop_started = Instant::now();
        drop(check);
        assert!(
            stop_started.elapsed() < Duration::from_secs(5),
            "unmount waited on slow post-failure scan"
        );
        let rec = record(&dir, &zfs);
        assert_eq!(rec.damaged().len(), 1);
        assert_eq!(
            rec.damaged()[0].save,
            head.file_name().unwrap().to_str().unwrap()
        );
    }
}
