#!/usr/bin/env -S cargo +nightly-2026-10-08 -Zscript
---cargo
[package]
name = "upgrade-settings"
version = "1.0.0"
edition = "2024"
publish = false

[dependencies]
libc = "=0.2.192"
serde_json = "=1.0.157"
---
// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! Upgrades the zerotrust-drive files of version 1 in your home directory to
//! version 2, the only one that zerotrust-drive 0.28.0 and later read:
//!
//! - the settings of a remote, `~/.config/zerotrust-drive/remotes/NAME.json`
//! - the index of a plain sync, `~/.local/state/zerotrust-drive/plain/NAME.json`
//!
//!   cargo +nightly-2026-10-08 -Zscript upgrade-settings.rs -- [--dry-run]
//!   cargo +nightly-2026-10-08 -Zscript test --manifest-path upgrade-settings.rs
//!
//! Version 2 only adds fields, and each of them may be absent. So only the
//! version number changes. zerotrust-drive 0.19.0 to 0.27.0 read version 2
//! too, so going back to one of them needs no backup. Each file is replaced in
//! one atomic step, and the script can be stopped at any time and run again.

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use serde_json::{Map, Value};

type Result<T, E = String> = std::result::Result<T, E>;

const USAGE: &str = "\
Upgrades the settings of zerotrust-drive remotes and the indexes of plain syncs
from version 1 to version 2.

Usage: upgrade-settings.rs [--dry-run]

  --dry-run  Check all files, but write nothing.

Stop zerotrust-drive first. The files are found through HOME, XDG_CONFIG_HOME
and XDG_STATE_HOME, as zerotrust-drive finds them.";

fn main() -> ExitCode {
    let mut arguments = std::env::args_os().skip(1).peekable();
    // `cargo -Zscript FILE -- ARGUMENTS` hands over the `--` as well.
    arguments.next_if(|argument| argument == "--");
    let mut dry_run = false;
    for argument in arguments {
        match argument.to_str() {
            Some("--help" | "-h") => {
                println!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            Some("--dry-run") => dry_run = true,
            _ => {
                eprintln!("upgrade-settings: unknown argument {argument:?}\n\n{USAGE}");
                return ExitCode::from(2);
            }
        }
    }
    let result = Folders::find(|name| std::env::var_os(name))
        .and_then(|folders| upgrade_all(&folders, dry_run));
    match result {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error) => {
            eprintln!("upgrade-settings: {error}");
            ExitCode::FAILURE
        }
    }
}

struct Folders {
    remotes: PathBuf,
    plain: PathBuf,
}

impl Folders {
    fn find(variable: impl Fn(&str) -> Option<OsString>) -> Result<Self> {
        let absolute = |name: &str| {
            variable(name)
                .map(PathBuf::from)
                .filter(|path| path.is_absolute())
        };
        let folder = |name: &str, default: &str| {
            absolute(name)
                .or_else(|| absolute("HOME").map(|home| home.join(default)))
                .map(|path| path.join("zerotrust-drive"))
                .ok_or("HOME is not set to an absolute path")
        };
        Ok(Self {
            remotes: folder("XDG_CONFIG_HOME", ".config")?.join("remotes"),
            plain: folder("XDG_STATE_HOME", ".local/state")?.join("plain"),
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Remote,
    PlainIndex,
}

impl Kind {
    fn format(self) -> &'static str {
        match self {
            Self::Remote => "zerotrust-drive-remote-config",
            Self::PlainIndex => "zerotrust-drive-plain-state",
        }
    }

    fn limit(self) -> u64 {
        match self {
            Self::Remote => 64 << 10,
            Self::PlainIndex => 1 << 30,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Current,
    Upgraded,
}

/// Returns false if a file could not be upgraded. The others still are.
fn upgrade_all(folders: &Folders, dry_run: bool) -> Result<bool> {
    let mut files = Vec::new();
    for (directory, kind) in [
        (&folders.remotes, Kind::Remote),
        (&folders.plain, Kind::PlainIndex),
    ] {
        files.extend(json_files(directory)?.into_iter().map(|path| (path, kind)));
    }
    if files.is_empty() {
        println!(
            "No settings found in {} and no indexes in {}. Nothing to do.",
            folders.remotes.display(),
            folders.plain.display()
        );
        return Ok(true);
    }
    let mut failed = 0;
    for (path, kind) in files {
        match upgrade(&path, kind, dry_run) {
            Ok(Outcome::Current) => println!("{}: already version 2", path.display()),
            Ok(Outcome::Upgraded) if dry_run => {
                println!("{}: version 1, can be upgraded", path.display());
            }
            Ok(Outcome::Upgraded) => println!("{}: upgraded to version 2", path.display()),
            Err(error) => {
                eprintln!("{}: NOT upgraded: {error}", path.display());
                failed += 1;
            }
        }
    }
    if failed > 0 {
        eprintln!("{failed} file(s) not upgraded; they are unchanged.");
    }
    Ok(failed == 0)
}

/// The `NAME.json` files of a directory. Temporary files start with a dot.
fn json_files(directory: &Path) -> Result<Vec<PathBuf>> {
    let entries = match fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(format!("{}: {error}", directory.display())),
    };
    let mut files = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|error| format!("{}: {error}", directory.display()))?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.ends_with(".json") && !name.starts_with('.') {
            files.push(entry.path());
        }
    }
    files.sort();
    Ok(files)
}

fn upgrade(path: &Path, kind: Kind, dry_run: bool) -> Result<Outcome> {
    let _lock = match kind {
        Kind::Remote => None,
        Kind::PlainIndex => Some(lock(path)?),
    };
    let mut fields: Map<String, Value> = serde_json::from_slice(&read(path, kind.limit())?)
        .map_err(|error| format!("it is damaged: {error}"))?;
    if fields.get("format").and_then(Value::as_str) != Some(kind.format()) {
        return Err(format!("it is not a {} file", kind.format()));
    }
    match fields.get("version").and_then(Value::as_u64) {
        Some(1) => {}
        Some(2) => return Ok(Outcome::Current),
        version => return Err(format!("it has the unknown version {version:?}")),
    }
    if kind == Kind::Remote {
        check_remote(&fields)?;
    }
    fields.insert("version".into(), 2.into());
    let bytes = match kind {
        Kind::Remote => serde_json::to_vec_pretty(&fields),
        Kind::PlainIndex => serde_json::to_vec(&fields),
    };
    let bytes = bytes.map_err(|error| error.to_string())?;
    if !dry_run {
        replace(path, &bytes).map_err(|error| error.to_string())?;
    }
    Ok(Outcome::Upgraded)
}

/// Version 1 means an encrypted Google Drive remote with your own OAuth
/// client and full access. The absent fields of version 2 mean the same.
fn check_remote(fields: &Map<String, Value>) -> Result<()> {
    let provider = fields.get("provider").and_then(Value::as_str);
    if !matches!(provider, None | Some("google-drive")) {
        return Err("version 1 cannot describe this provider".into());
    }
    for field in ["client", "scope", "mode", "mirror"] {
        if fields.contains_key(field) {
            return Err(format!("version 1 cannot have the field {field:?}"));
        }
    }
    for field in ["name", "account", "folder_id", "client_file", "token"] {
        if fields.get(field).is_none_or(Value::is_null) {
            return Err(format!("the field {field:?} is missing"));
        }
    }
    Ok(())
}

/// Takes the lock that a plain sync holds while it runs.
fn lock(index: &Path) -> Result<File> {
    let mut path = index.as_os_str().to_os_string();
    path.push(".lock");
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)
        .map_err(|error| format!("{}: {error}", path.display()))?;
    // SAFETY: the descriptor belongs to `file`, which is open.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let error = io::Error::last_os_error();
        return Err(if error.kind() == io::ErrorKind::WouldBlock {
            "zerotrust-drive is syncing this remote. Stop it and run this again".into()
        } else {
            format!("{}: {error}", path.display())
        });
    }
    Ok(file)
}

fn read(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|error| error.to_string())?;
    let metadata = file.metadata().map_err(|error| error.to_string())?;
    // SAFETY: `geteuid` has no preconditions.
    if !metadata.is_file() || metadata.uid() != unsafe { libc::geteuid() } {
        return Err("it is not a regular file of the current user".into());
    }
    if metadata.mode() & 0o077 != 0 {
        return Err(format!(
            "other users can access it. Run: chmod 600 '{}'",
            path.display()
        ));
    }
    if metadata.len() > limit {
        return Err(format!("it is larger than {limit} bytes"));
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|error| error.to_string())?;
    Ok(bytes)
}

fn replace(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let directory = path.parent().unwrap_or(Path::new("/"));
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let temporary = directory.join(format!(".{name}.{}.tmp", std::process::id()));
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&temporary, path)?;
        File::open(directory)?.sync_all()
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct Home(PathBuf, Folders);

    impl Home {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let home = std::env::temp_dir().join(format!(
                "upgrade-settings-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            let folders = Folders::find(|name| (name == "HOME").then(|| home.clone().into()));
            let folders = folders.unwrap();
            fs::create_dir_all(&folders.remotes).unwrap();
            fs::create_dir_all(&folders.plain).unwrap();
            Self(home, folders)
        }

        fn put(&self, directory: &Path, name: &str, value: &Value) -> PathBuf {
            let path = directory.join(name);
            fs::write(&path, value.to_string()).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            path
        }
    }

    impl Drop for Home {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn json(path: &Path) -> Value {
        serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
    }

    fn remote() -> Value {
        serde_json::json!({
            "format": "zerotrust-drive-remote-config",
            "version": 1,
            "name": "gdrive",
            "provider": "google-drive",
            "account": "person@example.com",
            "folder_id": "1AbCdEfGhIjKlMnOp",
            "folder_hint": "My Drive/zdrive",
            "client_file": "/home/person/client.json",
            "token": {"kdf": {"m_cost": 65536}, "sealed": "00ff"},
        })
    }

    fn index() -> Value {
        serde_json::json!({
            "format": "zerotrust-drive-plain-state",
            "version": 1,
            "local_dir": "/home/person/files",
            "local_inode": u64::MAX,
            "entries": {"a/b.txt": {"id": "x", "size": 9_007_199_254_740_993u64, "mtime_ns": -1}},
        })
    }

    #[test]
    fn only_the_version_changes() {
        let home = Home::new();
        let settings = home.put(&home.1.remotes, "gdrive.json", &remote());
        let state = home.put(&home.1.plain, "files.json", &index());
        let before = (fs::read(&settings).unwrap(), fs::read(&state).unwrap());
        fs::write(home.1.remotes.join("plain.token"), "secret").unwrap();

        assert!(upgrade_all(&home.1, true).unwrap());
        assert_eq!(
            before,
            (fs::read(&settings).unwrap(), fs::read(&state).unwrap())
        );
        for _ in 0..2 {
            assert!(upgrade_all(&home.1, false).unwrap());
            for (path, old) in [(&settings, remote()), (&state, index())] {
                let mut expected = old;
                expected["version"] = 2.into();
                assert_eq!(json(path), expected);
                assert_eq!(fs::metadata(path).unwrap().mode() & 0o777, 0o600);
            }
        }
        let left: Vec<_> = fs::read_dir(&home.1.remotes).unwrap().collect();
        assert_eq!(left.len(), 2, "no temporary file stays");
    }

    #[test]
    fn a_doubtful_file_stays_as_it_is_and_the_others_are_upgraded() {
        let home = Home::new();
        let changed = |field: &str, value: Value| {
            let mut settings = remote();
            settings[field] = value;
            settings
        };
        let doubtful = [
            changed("version", 3.into()),
            changed("format", "something else".into()),
            changed("mode", "plain".into()),
            changed("provider", "yandex-disk".into()),
            changed("token", Value::Null),
            "text".into(),
        ];
        for (number, value) in doubtful.iter().enumerate() {
            home.put(&home.1.remotes, &format!("doubtful-{number}.json"), value);
        }
        let shared = home.put(&home.1.remotes, "shared.json", &remote());
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o644)).unwrap();
        let link = home.1.remotes.join("link.json");
        std::os::unix::fs::symlink(&shared, &link).unwrap();
        let good = home.put(&home.1.remotes, "good.json", &remote());

        assert!(!upgrade_all(&home.1, false).unwrap());
        for (number, value) in doubtful.iter().enumerate() {
            let path = home.1.remotes.join(format!("doubtful-{number}.json"));
            assert_eq!(json(&path), *value);
        }
        assert_eq!(json(&shared), remote());
        assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
        assert_eq!(json(&good)["version"], 2);
    }

    #[test]
    fn a_running_sync_keeps_its_index() {
        let home = Home::new();
        let state = home.put(&home.1.plain, "files.json", &index());
        let running = lock(&state).unwrap();
        assert!(!upgrade_all(&home.1, false).unwrap());
        assert_eq!(json(&state), index());
        drop(running);
        assert!(upgrade_all(&home.1, false).unwrap());
        assert_eq!(json(&state)["version"], 2);
    }

    #[test]
    fn folders_follow_the_environment() {
        let find = |values: &'static [(&str, &str)]| {
            Folders::find(move |name| {
                let value = values.iter().find(|value| value.0 == name);
                value.map(|value| value.1.into())
            })
        };
        let found = find(&[
            ("HOME", "/home/p"),
            ("XDG_CONFIG_HOME", "/c"),
            ("XDG_STATE_HOME", "relative"),
        ])
        .unwrap();
        assert_eq!(found.remotes, Path::new("/c/zerotrust-drive/remotes"));
        assert_eq!(
            found.plain,
            Path::new("/home/p/.local/state/zerotrust-drive/plain")
        );
        assert!(find(&[("HOME", "relative")]).is_err());
    }
}
