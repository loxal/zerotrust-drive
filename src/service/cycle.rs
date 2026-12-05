// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! Durable summary of the last plain-sync watch cycle of one service instance.
//!
//! Written atomically next to the refusal record under
//! `$XDG_STATE_HOME/zerotrust-drive/services/<name>.cycle.json`, and only when
//! the reported state changes, so `zdrive service status` and `zdrive doctor`
//! can surface held mass deletions and repeated cycle failures on both macOS
//! and Linux without depending on systemd's `sd_notify` status line.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::plain::CycleReport;
use crate::remote::config::Paths;

/// Bound for reading a cycle record; a real one is a few hundred bytes.
const MAX_RECORD_BYTES: u64 = 64 * 1024;

/// Consecutive fatal cycle failures before `service status` and `doctor`
/// report the service as failing.
pub(crate) const FAILURE_ADVICE_THRESHOLD: u32 = 3;

fn is_zero(value: &u64) -> bool {
    *value == 0
}

/// Summary of the last completed or failed plain-sync watch cycle.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct CycleRecord {
    /// Unix seconds when this state was first recorded.
    pub(crate) at: u64,
    /// Whether the last cycle finished without a fatal cycle error.
    pub(crate) ok: bool,
    /// Missing items whose deletion on Drive was held back.
    #[serde(default)]
    pub(crate) held_deletions: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) held_reason: Option<String>,
    /// Remote-removed items whose move to the local trash was held back.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub(crate) held_local_removals: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) held_local_reason: Option<String>,
    /// Per-item errors in the last finished cycle (count only, no file names).
    #[serde(default)]
    pub(crate) item_errors: u64,
    /// Consecutive fatal cycle failures (0 after any finished cycle).
    #[serde(default)]
    pub(crate) consecutive_failures: u32,
    /// Last fatal cycle error message (sanitized to one line, bounded).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) last_error: Option<String>,
    /// Command prefix (`zdrive sync --remote R --dir D`) to release held
    /// deletions after review.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) rerun: Option<String>,
}

impl CycleRecord {
    /// Whether `other` reports the same cycle state (ignoring timestamp `at`).
    pub(crate) fn same_state(&self, other: &Self) -> bool {
        self.ok == other.ok
            && self.held_deletions == other.held_deletions
            && self.held_reason == other.held_reason
            && self.held_local_removals == other.held_local_removals
            && self.held_local_reason == other.held_local_reason
            && self.item_errors == other.item_errors
            && self.consecutive_failures == other.consecutive_failures
            && self.last_error == other.last_error
            && self.rerun == other.rerun
    }

    pub(crate) fn any_held(&self) -> bool {
        self.held_deletions > 0 || self.held_local_removals > 0
    }

    /// Advice line when Drive deletions are held back for review.
    pub(crate) fn held_advice(&self) -> Option<String> {
        if self.held_deletions == 0 {
            return None;
        }
        let rerun = self
            .rerun
            .as_deref()
            .unwrap_or("zdrive sync --remote NAME --dir DIR");
        Some(crate::plain::cli::held_warning_parts(
            self.held_deletions,
            self.held_reason.as_deref(),
            rerun,
        ))
    }

    /// Advice line when remote-driven local removals are held back for review.
    pub(crate) fn held_local_advice(&self) -> Option<String> {
        if self.held_local_removals == 0 {
            return None;
        }
        let rerun = self
            .rerun
            .as_deref()
            .unwrap_or("zdrive sync --remote NAME --dir DIR");
        Some(crate::plain::cli::held_local_warning_parts(
            self.held_local_removals,
            self.held_local_reason.as_deref(),
            rerun,
        ))
    }

    /// Advice line when cycles have failed repeatedly.
    pub(crate) fn failure_advice(&self) -> Option<String> {
        if self.ok || self.consecutive_failures < FAILURE_ADVICE_THRESHOLD {
            return None;
        }
        let since = crate::refusal::utc_text(self.at);
        Some(match &self.last_error {
            Some(error) => format!(
                "last {} sync cycles failed since {since}: {}",
                self.consecutive_failures,
                one_line(error)
            ),
            None => format!(
                "last {} sync cycles failed since {since}",
                self.consecutive_failures
            ),
        })
    }
}

fn one_line(text: &str) -> String {
    text.chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .take(200)
        .collect()
}

fn dir(paths: &Paths) -> PathBuf {
    paths.state.join("services")
}

pub(crate) fn path(paths: &Paths, name: &str) -> PathBuf {
    dir(paths).join(format!("{name}.cycle.json"))
}

pub(crate) fn write(paths: &Paths, name: &str, record: &CycleRecord) -> Result<(), String> {
    for dir in [paths.state.clone(), dir(paths)] {
        crate::remote::ensure_private_dir(&dir).map_err(|error| error.to_string())?;
    }
    let bytes = serde_json::to_vec_pretty(record).map_err(|error| error.to_string())?;
    crate::remote::write_private_file(&path(paths, name), &bytes).map_err(|error| error.to_string())
}

/// The last cycle record of `name`, if any.
pub(crate) fn read(paths: &Paths, name: &str) -> Result<Option<CycleRecord>, String> {
    let path = path(paths, name);
    let Some(bytes) = crate::remote::read_private_file(&path, MAX_RECORD_BYTES)
        .map_err(|error| error.to_string())?
    else {
        return Ok(None);
    };
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|error| format!("{}: {error}", path.display()))
}

/// Removes the cycle record of `name`; `Ok(true)` when one existed.
pub(crate) fn clear(paths: &Paths, name: &str) -> Result<bool, String> {
    remove(&path(paths, name))
}

fn remove(path: &Path) -> Result<bool, String> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(format!("remove {}: {error}", path.display())),
    }
}

/// Persists `<state>/services/<name>.cycle.json` after each watch cycle,
/// skipping writes when the reported state is unchanged.
pub(crate) struct CycleRecorder {
    paths: Paths,
    name: String,
    rerun: String,
    last: Option<CycleRecord>,
    consecutive_failures: u32,
}

impl CycleRecorder {
    pub(crate) fn new(paths: Paths, name: String, rerun: String) -> Self {
        let existing = read(&paths, &name).ok().flatten();
        let consecutive_failures = existing
            .as_ref()
            .map_or(0, |record| record.consecutive_failures);
        Self {
            paths,
            name,
            rerun,
            last: existing,
            consecutive_failures,
        }
    }

    #[cfg(test)]
    pub(crate) fn path(&self) -> PathBuf {
        path(&self.paths, &self.name)
    }

    /// Updates the record from one watch cycle outcome. Returns `Ok(true)` if
    /// the file was written, `Ok(false)` if the state was unchanged.
    pub(crate) fn record(&mut self, result: &Result<CycleReport, String>) -> Result<bool, String> {
        let next = match result {
            Ok(report) => {
                self.consecutive_failures = 0;
                CycleRecord {
                    at: crate::remote::lease::unix_now(),
                    ok: true,
                    held_deletions: report.held_deletions,
                    held_reason: report.held_reason.clone(),
                    held_local_removals: report.held_local_removals,
                    held_local_reason: report.held_local_reason.clone(),
                    item_errors: report.errors.len() as u64,
                    consecutive_failures: 0,
                    last_error: None,
                    rerun: report.any_held().then(|| self.rerun.clone()),
                }
            }
            Err(message) => {
                self.consecutive_failures = self.consecutive_failures.saturating_add(1);
                let (held_deletions, held_reason, held_local_removals, held_local_reason, rerun) =
                    self.last.as_ref().map_or_else(
                        || (0, None, 0, None, None),
                        |previous| {
                            (
                                previous.held_deletions,
                                previous.held_reason.clone(),
                                previous.held_local_removals,
                                previous.held_local_reason.clone(),
                                previous.rerun.clone(),
                            )
                        },
                    );
                CycleRecord {
                    at: crate::remote::lease::unix_now(),
                    ok: false,
                    held_deletions,
                    held_reason,
                    held_local_removals,
                    held_local_reason,
                    item_errors: 0,
                    consecutive_failures: self.consecutive_failures,
                    last_error: Some(one_line(message)),
                    rerun,
                }
            }
        };
        if self
            .last
            .as_ref()
            .is_some_and(|previous| previous.same_state(&next))
        {
            return Ok(false);
        }
        write(&self.paths, &self.name, &next)?;
        self.last = Some(next);
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::remote::TestDir;

    fn paths(dir: &TestDir) -> Paths {
        Paths {
            config: dir.path().join("config"),
            state: dir.path().join("state"),
            data: dir.path().join("data"),
        }
    }

    #[test]
    fn cycle_recorder_writes_only_when_state_changes_and_tracks_failures() {
        let dir = TestDir::new("service-cycle-record");
        let paths = paths(&dir);
        assert_eq!(read(&paths, "photos").unwrap(), None);

        let mut recorder = CycleRecorder::new(
            paths.clone(),
            "photos".to_string(),
            "zdrive sync --remote photos --dir /abs/photos".to_string(),
        );
        let held_report = CycleReport {
            held_deletions: 12,
            held_reason: Some("every synced item is missing".to_string()),
            ..CycleReport::default()
        };
        assert!(recorder.record(&Ok(held_report.clone())).unwrap());
        let first = read(&paths, "photos").unwrap().unwrap();
        assert_eq!(first.held_deletions, 12);
        assert!(first.ok);
        assert_eq!(first.consecutive_failures, 0);
        assert!(
            first
                .held_advice()
                .unwrap()
                .contains("zdrive sync --remote photos --dir /abs/photos --allow-deletions 12")
        );
        assert_eq!(first.failure_advice(), None);

        // Identical cycle does not rewrite.
        assert!(!recorder.record(&Ok(held_report)).unwrap());

        // Three consecutive failures cross the threshold while keeping prior held info.
        for expected in 1..=3u32 {
            assert!(
                recorder
                    .record(&Err("read the Drive folder: offline".to_string()))
                    .unwrap()
            );
            let current = read(&paths, "photos").unwrap().unwrap();
            assert!(!current.ok);
            assert_eq!(current.consecutive_failures, expected);
            assert_eq!(current.held_deletions, 12);
            if expected < FAILURE_ADVICE_THRESHOLD {
                assert_eq!(current.failure_advice(), None);
            } else {
                let advice = current.failure_advice().unwrap();
                assert!(advice.contains("last 3 sync cycles failed"), "{advice}");
                assert!(advice.contains("offline"), "{advice}");
            }
        }

        // A clean cycle clears both held deletions and failure count.
        assert!(recorder.record(&Ok(CycleReport::default())).unwrap());
        let clean = read(&paths, "photos").unwrap().unwrap();
        assert!(clean.ok);
        assert_eq!(clean.held_deletions, 0);
        assert_eq!(clean.held_local_removals, 0);
        assert_eq!(clean.consecutive_failures, 0);
        assert_eq!(clean.held_advice(), None);
        assert_eq!(clean.held_local_advice(), None);
        assert_eq!(clean.failure_advice(), None);

        // Held local removals are recorded, deduplicated, and cleared cleanly.
        let held_local_report = CycleReport {
            held_local_removals: 60,
            held_local_reason: Some(
                "60 of 100 synced items were removed on Drive at once".to_string(),
            ),
            ..CycleReport::default()
        };
        assert!(recorder.record(&Ok(held_local_report.clone())).unwrap());
        assert!(!recorder.record(&Ok(held_local_report)).unwrap());
        let local_rec = read(&paths, "photos").unwrap().unwrap();
        assert_eq!(local_rec.held_deletions, 0);
        assert_eq!(local_rec.held_local_removals, 60);
        assert_eq!(local_rec.held_advice(), None);
        assert!(
            local_rec
                .held_local_advice()
                .unwrap()
                .contains("zdrive sync --remote photos --dir /abs/photos --allow-deletions 60")
        );

        assert!(clear(&paths, "photos").unwrap());
        assert_eq!(read(&paths, "photos").unwrap(), None);
    }
}
