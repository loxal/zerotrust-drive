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
            // This also finds damage in the parts that only a mount reads.
            let used = match inner.store.load() {
                Ok(state) => state.map_or_else(Vec::new, |state| state.usage.saves()),
                Err(error) => {
                    unmountable(store, &error.to_string());
                    return Ok(());
                }
            };
            check.run(inner.saves(), &used, now, &mut |bytes| {
                stop.wait(Duration::from_secs_f64(
                    bytes as f64 / pace.bytes_per_second,
                ))
            })?;
        }
        if check.damaged() != reported {
            reported = check.damaged().to_vec();
            let Some(state) = inner.store.load()? else {
                continue;
            };
            let affected = affected(inner.saves(), &state, &reported)?;
            report(store, &affected);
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
}
