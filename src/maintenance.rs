// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! Commands for an encrypted store that need no mount: `zdrive verify` and
//! `zdrive --compact`.

use std::collections::HashSet;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use clap::Args;

use crate::crypto::{StoreKey, UnlockError, load_key_file};
use crate::prompt::{self, PassphraseSource, SecretReader, TerminalReader};
use crate::remote::config::Paths;
use crate::store::check::{DamagedSave, DataCheck, affected};
use crate::store::{Note, Plan, SaveId, State, Store, compact as compact_store};
use crate::telemetry::human_bytes;

const PROGRESS_EVERY: Duration = Duration::from_millis(500);

#[derive(Args, Debug)]
pub(crate) struct VerifyArgs {
    /// Local encrypted store [default:
    /// ~/.local/share/zerotrust-drive/store]
    #[arg(long, value_name = "DIR")]
    encrypted_dir: Option<PathBuf>,

    /// Private file (mode 0600) holding the passphrase
    #[arg(long, value_name = "FILE")]
    passphrase_file: Option<PathBuf>,
}

pub(crate) fn run_verify(args: VerifyArgs) -> i32 {
    match verify_command(args) {
        Ok(report) => {
            let intact = report.damaged.is_empty();
            for line in report.lines() {
                if intact {
                    println!("{line}");
                } else {
                    eprintln!("{line}");
                }
            }
            i32::from(!intact)
        }
        Err(message) => {
            eprintln!("zerotrust-drive: error: {message}");
            1
        }
    }
}

/// Takes no lock: checking a large drive must not keep it from being mounted,
/// and save files never change.
fn verify_command(args: VerifyArgs) -> Result<Verified, String> {
    let paths = Paths::from_env().map_err(|error| error.to_string())?;
    let base = match &args.encrypted_dir {
        Some(path) => crate::expand_home_from_env(path)?,
        None => paths.default_store(),
    };
    let base = std::fs::canonicalize(&base).map_err(|error| {
        format!(
            "cannot open the encrypted storage directory {}: {error}",
            base.display()
        )
    })?;
    crate::upgrade::ensure_current_store(&base, &base.display().to_string())?;
    let passphrase_file = crate::passphrase_path(args.passphrase_file.as_deref())?;
    let mut terminal = TerminalReader::open();
    let (passphrase, source) = prompt::resolve_current(
        prompt::stored_passphrase(passphrase_file.as_deref())?,
        terminal
            .as_mut()
            .map(|terminal| terminal as &mut dyn SecretReader),
        false,
        false,
        crate::DEMO_PASSPHRASE,
    )?;
    if source == PassphraseSource::Default {
        return Err(
            "checking a drive needs its passphrase: set ZEROTRUST_PASSPHRASE, pass --passphrase-file, or run from a terminal to be prompted"
                .to_string(),
        );
    }
    verify(&base, &paths.state, &passphrase, &mut Progress::new())
}

/// What [`verify`] found.
#[derive(Debug, PartialEq, Eq)]
struct Verified {
    base: PathBuf,
    /// Save files that were read, and their size.
    checked: usize,
    bytes: u64,
    damaged: Vec<DamagedSave>,
    /// Files of the user that cannot be read completely.
    files: Vec<String>,
    /// The drive will not mount again.
    index: bool,
}

impl Verified {
    fn lines(&self) -> Vec<String> {
        let checked = format!(
            "{} encrypted files with {}",
            self.checked,
            human_bytes(self.bytes)
        );
        if self.damaged.is_empty() {
            return vec![format!("{} is intact: {checked}", self.base.display())];
        }
        let mut lines = vec![format!(
            "{} is damaged: {} of {checked}",
            self.base.display(),
            self.damaged.len()
        )];
        for damaged in &self.damaged {
            let saves = self.base.join("_zdrive-v4").join("saves");
            let path = saves.join(&damaged.save);
            lines.push(format!("  {}: {}", path.display(), damaged.problem));
        }
        if self.index {
            lines.push(
                "The list of files is affected, so the drive will not mount. Restore the damaged encrypted files from a backup or with `zdrive remote pull` into a new directory."
                    .to_string(),
            );
        }
        if !self.files.is_empty() {
            lines.push("These files of yours cannot be read completely:".to_string());
            lines.extend(self.files.iter().map(|file| format!("  {file}")));
            lines.push(
                "Restore the damaged encrypted files, or write or delete the files above. All other files are fine."
                    .to_string(),
            );
        }
        if !self.index && self.files.is_empty() {
            lines.push(
                "No current file is affected. `zdrive --compact` sets the damaged data aside."
                    .to_string(),
            );
        }
        lines
    }
}

fn unlock(base: &Path, passphrase: &str) -> Result<StoreKey, String> {
    let stored = load_key_file(base)
        .map_err(|error| format!("invalid KDF metadata: {error}"))?
        .ok_or_else(|| format!("{} holds no encrypted drive", base.display()))?;
    stored.file.unlock(passphrase).map_err(|error| match error {
        UnlockError::WrongPassphrase => {
            format!("wrong passphrase: it does not open {}", base.display())
        }
        UnlockError::Failed(error) => format!("cannot derive encryption key: {error}"),
    })
}

fn cannot_open(base: &Path) -> impl Fn(io::Error) -> String {
    let base = base.display().to_string();
    move |error| format!("cannot open {base}: {error}")
}

/// Reads and decrypts all data that the drive in `base` needs.
fn verify(
    base: &Path,
    state_dir: &Path,
    passphrase: &str,
    progress: &mut Progress,
) -> Result<Verified, String> {
    let result = verify_with(base, state_dir, passphrase, &mut |total, added| {
        progress.total = total;
        progress.add(added);
    });
    progress.clear();
    result
}

fn verify_with(
    base: &Path,
    state_dir: &Path,
    passphrase: &str,
    on_progress: &mut dyn FnMut(u64, usize),
) -> Result<Verified, String> {
    let key = unlock(base, passphrase)?;
    let note = Note::open(state_dir, &key.store_id, base);
    let (store, state) = Store::inspect(base, &key, &note, false).map_err(cannot_open(base))?;
    let mut verified = Verified {
        base: base.to_path_buf(),
        checked: 0,
        bytes: 0,
        damaged: Vec::new(),
        files: Vec::new(),
        index: false,
    };
    let Some(state) = state else {
        return Ok(verified);
    };
    let used = state.usage.saves();
    verified.checked = used.len();
    for save in &used {
        // A file that cannot be read is reported below.
        verified.bytes += store.saves().plain_len(save).unwrap_or(0);
    }
    let total = verified.bytes;
    let cannot_record =
        |error: io::Error| format!("cannot record the result of the check: {error}");
    let mut check = DataCheck::open(state_dir, &key.store_id, base).map_err(cannot_record)?;
    check.start_over();
    check
        .run(
            store.saves(),
            &used,
            crate::background_check::now,
            &mut |bytes| {
                on_progress(total, bytes);
                true
            },
        )
        .map_err(cannot_record)?;
    if check.damaged().is_empty() {
        return Ok(verified);
    }
    let state = still_current(base, &key, state)?;
    check.retain_used(&state.usage).map_err(cannot_record)?;
    verified.damaged = check.damaged().to_vec();
    if verified.damaged.is_empty() {
        return Ok(verified);
    }
    let affected = affected(store.saves(), &state, &verified.damaged).map_err(cannot_open(base))?;
    verified.files = affected.files;
    verified.index = affected.index;
    Ok(verified)
}

/// A mounted drive may have replaced damaged files during a long check. If the
/// newest state is damaged itself, `state` is all there is.
fn still_current(base: &Path, key: &StoreKey, state: State) -> Result<State, String> {
    let store = Store::open(base, key).map_err(cannot_open(base))?;
    Ok(store.load().ok().flatten().unwrap_or(state))
}

/// Shows how far a check is, if somebody watches.
struct Progress {
    shown: bool,
    total: u64,
    done: u64,
    last: Instant,
}

impl Progress {
    fn new() -> Self {
        Self {
            shown: io::stderr().is_terminal(),
            total: 0,
            done: 0,
            last: Instant::now(),
        }
    }

    fn add(&mut self, bytes: usize) {
        self.done = (self.done + bytes as u64).min(self.total);
        if self.shown && self.last.elapsed() >= PROGRESS_EVERY {
            self.last = Instant::now();
            let _ = write!(
                io::stderr(),
                "\r\x1b[Kchecked {} of {}",
                human_bytes(self.done),
                human_bytes(self.total)
            );
        }
    }

    fn clear(&self) {
        if self.shown {
            let _ = write!(io::stderr(), "\r\x1b[K");
        }
    }
}

/// `zdrive --compact`. The caller holds the lock of the store. `base` is where
/// it is reached, and `display` is its path for messages. Returns what to tell
/// the user.
pub(crate) fn compact(
    base: &Path,
    display: &Path,
    state_dir: &Path,
    passphrase: &str,
    accept_older_state: bool,
    dry_run: bool,
) -> Result<Vec<String>, String> {
    let key = unlock(base, passphrase)?;
    let note = Note::open(state_dir, &key.store_id, base);
    let (store, state) = if dry_run {
        Store::inspect(base, &key, &note, accept_older_state)
    } else {
        Store::open_checked(base, &key, &note, accept_older_state)
    }
    .map_err(cannot_open(display))?;
    let Some(state) = state else {
        return Ok(vec!["nothing to do: the drive is empty".to_string()]);
    };
    let mut check = DataCheck::open(state_dir, &key.store_id, base).ok();
    let damaged: HashSet<SaveId> = check
        .as_ref()
        .into_iter()
        .flat_map(|check| check.damaged())
        .filter_map(|damaged| SaveId::parse(&damaged.save))
        .collect();
    let plan = Plan::with_damaged(&store, &state, &damaged).map_err(cannot_open(display))?;
    if plan.files == 0 {
        return Ok(vec![
            "nothing to do: no encrypted file is mostly unused".to_string(),
        ]);
    }
    let files = format!(
        "{} encrypted files with {} that the drive needs little or nothing of",
        plan.files,
        human_bytes(plan.bytes)
    );
    if dry_run {
        return Ok(vec![
            format!("found {files}"),
            format!(
                "a compaction copies {} and sets the files aside. Nothing was changed",
                human_bytes(plan.copied)
            ),
        ]);
    }
    let copied = plan.copied;
    let compacted = compact_store(&store, state, &plan, &note).map_err(|failure| {
        format!(
            "the compaction stopped: {}. No data was lost; run it again",
            failure.error
        )
    })?;
    if let Some(check) = &mut check {
        let _ = check.retain_used(&compacted.usage);
    }
    Ok(vec![
        format!("copied {} and set aside {files}", human_bytes(copied)),
        format!(
            "they are in {}. Delete that folder to free the space once `zdrive verify` finds the drive intact",
            display.join("_zdrive-v4").join("quarantine").display()
        ),
    ])
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use crate::remote::TestDir;
    use crate::store::testing::{TEST_PASSPHRASE, TestStore, pattern, test_key, write_key_file};

    const PASSPHRASE: &str = TEST_PASSPHRASE;

    fn quiet() -> Progress {
        Progress {
            shown: false,
            ..Progress::new()
        }
    }

    fn check(store: &TestStore, state: &Path) -> Verified {
        verify(&store.base(), state, PASSPHRASE, &mut quiet()).unwrap()
    }

    fn flip(path: &Path, at: usize) {
        let mut bytes = fs::read(path).unwrap();
        bytes[at] ^= 1;
        fs::write(path, bytes).unwrap();
    }

    fn quarantined(store: &TestStore) -> usize {
        fs::read_dir(store.root().join("quarantine")).map_or(0, |dir| dir.count())
    }

    #[test]
    fn verify_names_the_files_that_damaged_data_belongs_to() {
        let mut store = TestStore::new("verify-names");
        write_key_file(&store.base(), &test_key());
        let state = TestDir::new("verify-names-state");
        store.add_file("good.bin", &pattern(300_000, 1));
        let good = store.head();
        store.add_file("bad.bin", &pattern(300_000, 2));
        let bad = store.head();
        assert_ne!(good, bad);
        let verified = check(&store, state.path());
        assert_eq!((verified.damaged.len(), verified.index), (0, false));
        assert!(verified.checked >= 2 && verified.bytes > 600_000);
        assert!(verified.lines()[0].contains("is intact"), "{verified:?}");

        flip(&store.save_path(&bad), 100_000);
        let verified = check(&store, state.path());
        assert_eq!(verified.files, ["bad.bin"]);
        assert_eq!(verified.damaged.len(), 1);
        assert_eq!(verified.damaged[0].save, bad.file_name());
        assert!(!verified.index);
        let text = verified.lines().join("\n");
        assert!(text.contains("is damaged: 1 of"), "{text}");
        assert!(
            text.contains(&bad.file_name()) && text.contains("bad.bin"),
            "{text}"
        );
        assert!(!text.contains("good.bin"), "{text}");

        // Repaired data is not reported from the last run.
        flip(&store.save_path(&bad), 100_000);
        assert!(check(&store, state.path()).damaged.is_empty());
    }

    #[test]
    fn verify_changes_nothing_and_refuses_wrong_passphrases_and_missing_drives() {
        let mut store = TestStore::new("verify-refusals");
        write_key_file(&store.base(), &test_key());
        let state = TestDir::new("verify-refusals-state");
        store.add_file("a", b"text that is longer than an inline file");
        let before = store.save_files();
        let error = verify(&store.base(), state.path(), "wrong", &mut quiet()).unwrap_err();
        assert!(error.contains("wrong passphrase"), "{error}");
        check(&store, state.path());
        assert_eq!(store.save_files(), before);

        let empty = TestDir::new("verify-refusals-empty");
        let error = verify(empty.path(), state.path(), PASSPHRASE, &mut quiet()).unwrap_err();
        assert!(error.contains("holds no encrypted drive"), "{error}");
    }

    #[test]
    fn verify_and_compact_refuse_a_store_that_lost_its_newest_save() {
        let mut store = TestStore::new("maintenance-rollback");
        write_key_file(&store.base(), &test_key());
        let state = TestDir::new("maintenance-rollback-state");
        store.add_file("a", &pattern(1_000, 1));
        store.add_file("b", &pattern(1_000, 2));
        let run = |accept| {
            compact(
                &store.base(),
                &store.base(),
                state.path(),
                PASSPHRASE,
                accept,
                false,
            )
        };
        run(false).unwrap();
        fs::remove_file(store.save_path(&store.head())).unwrap();

        let error = verify(&store.base(), state.path(), PASSPHRASE, &mut quiet()).unwrap_err();
        assert!(error.contains("already seen save"), "{error}");
        let error = run(false).unwrap_err();
        assert!(error.contains("--accept-older-state"), "{error}");
        run(true).unwrap();
        // The older state is the newest one now.
        verify(&store.base(), state.path(), PASSPHRASE, &mut quiet()).unwrap();
    }

    #[test]
    fn a_dry_run_reports_what_a_compaction_then_does() {
        let mut store = TestStore::new("compact-command");
        write_key_file(&store.base(), &test_key());
        let state = TestDir::new("compact-command-state");
        let inode = store.add_file("a", &pattern(400_000, 1));
        store.add_file("b", &pattern(50_000, 2));
        store.replace(inode, &pattern(400_000, 3));
        let files = store.files();
        let base = store.base();
        let run = |dry_run| {
            compact(&base, &base, state.path(), PASSPHRASE, false, dry_run)
                .unwrap()
                .join("\n")
        };
        let before = store.save_files();
        let text = run(true);
        assert!(text.contains("Nothing was changed"), "{text}");
        assert_eq!((store.save_files(), quarantined(&store)), (before, 0));

        let text = run(false);
        assert!(text.contains("set aside"), "{text}");
        assert!(quarantined(&store) > 0);
        store.mount().unwrap();
        assert_eq!(store.files(), files);
        assert!(run(false).contains("nothing to do"));
        assert!(check(&store, state.path()).damaged.is_empty());
    }

    #[test]
    fn compact_remediates_dead_damage_in_mostly_live_and_head_saves() {
        use std::collections::BTreeMap;

        use crate::sealed::{PAGE_LEN, SEALED_PAGE_LEN};
        use crate::store::content::{ChunkUpdate, FileContent, write_chunks};
        use crate::store::testing::file_entry;

        // Part 1: 75%-live save (3 MiB live + 1 MiB dead) with a bit flip in the dead region.
        let mut store = TestStore::new("compact-damaged-75pct");
        write_key_file(&store.base(), &test_key());
        let state = TestDir::new("compact-damaged-75pct-state");

        let dead_len = 1024 * 1024;
        let live_len = 3 * 1024 * 1024;
        let dead = store
            .index
            .create(file_entry("dead.bin", &FileContent::Zeros, dead_len as u64));
        let live = store
            .index
            .create(file_entry("live.bin", &FileContent::Zeros, live_len as u64));
        let dead_bytes = pattern(dead_len, 1);
        let live_bytes = pattern(live_len, 2);
        let mut saved = None;
        let mut writer = store.store.begin(None).unwrap();
        let mut contents = BTreeMap::new();
        for (inode, bytes) in [(dead, dead_bytes.as_slice()), (live, live_bytes.as_slice())] {
            let content = write_chunks(
                &mut writer,
                &FileContent::Zeros,
                0,
                bytes.len() as u64,
                None,
                [ChunkUpdate { chunk: 0, bytes }],
            )
            .unwrap();
            contents.insert(inode, content);
        }
        store
            .store
            .commit(writer, &mut saved, &store.index, &contents)
            .unwrap();
        store.index.committed(contents);
        let damaged_save = saved.unwrap().save;
        store.note.write(&damaged_save);
        store.mount().unwrap();

        // Remove `dead.bin` in save 2 so save 1 is ~75% live.
        store.index.remove(dead);
        store.save();
        let expected_files = store.files();

        // Flip a byte inside page 2 (dead 1 MiB region; `live.bin` starts at page 16).
        flip(&store.save_path(&damaged_save), 2 * SEALED_PAGE_LEN + 100);

        let verified = check(&store, state.path());
        assert_eq!(verified.damaged.len(), 1);
        assert_eq!(verified.damaged[0].save, damaged_save.file_name());
        assert!(!verified.index);
        assert!(verified.files.is_empty());
        let text = verified.lines().join("\n");
        assert!(text.contains("zdrive --compact"), "{text}");

        let base = store.base();
        let out = compact(&base, &base, state.path(), PASSPHRASE, false, false)
            .unwrap()
            .join("\n");
        assert!(out.contains("set aside"), "{out}");
        assert!(
            store
                .root()
                .join("quarantine")
                .join(damaged_save.file_name())
                .exists()
        );
        let check_after_compact =
            DataCheck::open(state.path(), &test_key().store_id, &base).unwrap();
        assert!(check_after_compact.damaged().is_empty());

        let verified = check(&store, state.path());
        assert!(verified.damaged.is_empty());
        assert!(verified.lines()[0].contains("is intact"));
        assert_eq!(i32::from(!verified.damaged.is_empty()), 0);
        let check_after_verify =
            DataCheck::open(state.path(), &test_key().store_id, &base).unwrap();
        assert!(check_after_verify.damaged().is_empty());
        store.mount().unwrap();
        assert_eq!(store.files(), expected_files);

        // Part 2: head save with dead-region damage (e.g. unreferenced bytes from an orphan).
        let mut head_store = TestStore::new("compact-damaged-head");
        write_key_file(&head_store.base(), &test_key());
        let head_state = TestDir::new("compact-damaged-head-state");

        let keep_bytes = pattern(4 * PAGE_LEN, 3);
        let keep = head_store.index.create(file_entry(
            "keep.bin",
            &FileContent::Zeros,
            keep_bytes.len() as u64,
        ));
        let mut saved = None;
        let mut writer = head_store.store.begin(None).unwrap();
        // Unreferenced bytes at pages 0..4, followed by `keep.bin` at pages 4..8.
        writer.append(&pattern(4 * PAGE_LEN, 99)).unwrap();
        let content = write_chunks(
            &mut writer,
            &FileContent::Zeros,
            0,
            keep_bytes.len() as u64,
            None,
            [ChunkUpdate {
                chunk: 0,
                bytes: &keep_bytes,
            }],
        )
        .unwrap();
        let mut contents = BTreeMap::new();
        contents.insert(keep, content);
        head_store
            .store
            .commit(writer, &mut saved, &head_store.index, &contents)
            .unwrap();
        head_store.index.committed(contents);
        let head_save = saved.unwrap().save;
        head_store.note.write(&head_save);
        head_store.mount().unwrap();
        let expected_head_files = head_store.files();

        // Flip a byte inside page 1 (dead region of the head save).
        flip(&head_store.save_path(&head_save), SEALED_PAGE_LEN + 100);

        let verified = check(&head_store, head_state.path());
        assert_eq!(verified.damaged.len(), 1);
        assert_eq!(verified.damaged[0].save, head_save.file_name());
        assert!(!verified.index);
        assert!(verified.files.is_empty());
        let text = verified.lines().join("\n");
        assert!(text.contains("zdrive --compact"), "{text}");

        let head_base = head_store.base();
        let out = compact(
            &head_base,
            &head_base,
            head_state.path(),
            PASSPHRASE,
            false,
            false,
        )
        .unwrap()
        .join("\n");
        assert!(out.contains("set aside"), "{out}");
        assert_eq!(quarantined(&head_store), 1);
        let check_after_compact =
            DataCheck::open(head_state.path(), &test_key().store_id, &head_base).unwrap();
        assert!(check_after_compact.damaged().is_empty());

        let verified = check(&head_store, head_state.path());
        assert!(verified.damaged.is_empty());
        assert!(verified.lines()[0].contains("is intact"));
        assert_eq!(i32::from(!verified.damaged.is_empty()), 0);
        head_store.mount().unwrap();
        assert_eq!(head_store.files(), expected_head_files);
    }

    #[test]
    fn verify_prunes_data_check_when_damaged_save_is_replaced_concurrently() {
        let mut store = TestStore::new("verify-concurrent-prune");
        write_key_file(&store.base(), &test_key());
        let state = TestDir::new("verify-concurrent-prune-state");

        let bad = store.add_file("bad.bin", &pattern(300_000, 1));
        let bad_save = store.head();
        store.add_file("good.bin", &pattern(300_000, 2));
        flip(&store.save_path(&bad_save), 100_000);

        let base = store.base();
        let mut replaced = false;
        let verified = verify_with(&base, state.path(), PASSPHRASE, &mut |_, _| {
            if !replaced {
                replaced = true;
                // Simulate a concurrent mount replacing `bad.bin` while `verify` scans.
                store.replace(bad, &pattern(300_000, 9));
            }
        })
        .unwrap();
        assert!(replaced);
        assert!(verified.damaged.is_empty());
        assert!(verified.files.is_empty());
        assert!(!verified.index);
        let persisted = DataCheck::open(state.path(), &test_key().store_id, &base).unwrap();
        assert!(persisted.damaged().is_empty());
    }
}
