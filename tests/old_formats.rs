// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! Data of older versions: every command refuses it, changes nothing and
//! prints the commands that upgrade it. Runs the shipped binary against
//! copies of the committed format fixtures; needs no FUSE.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const FORMATS: [&str; 4] = ["v0", "v1", "v2", "v3"];

fn passphrase_of(format: &str) -> &'static str {
    match format {
        "v0" => "old stores passphrase",
        _ => "format-fixture-passphrase",
    }
}

struct Sandbox {
    root: PathBuf,
    format: &'static str,
}

impl Sandbox {
    /// A home whose default store is a copy of the fixture.
    fn new(label: &str, format: &'static str) -> Self {
        // A space, because the printed commands must quote the path.
        let root = std::env::temp_dir().join(format!(
            "zdrive old formats {label} {format} {}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let root = fs::canonicalize(root).unwrap();
        let sandbox = Self { root, format };
        for dir in ["home", "config", "config/remotes", "state/plain", "data"] {
            fs::create_dir_all(sandbox.xdg(dir)).unwrap();
        }
        for dir in ["config", "config/remotes", "state", "state/plain", "data"] {
            fs::set_permissions(sandbox.xdg(dir), fs::Permissions::from_mode(0o700)).unwrap();
        }
        copy_tree(
            &Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/format")
                .join(format),
            &sandbox.store(),
        );
        sandbox
    }

    fn xdg(&self, path: &str) -> PathBuf {
        let (kind, rest) = path.split_once('/').unwrap_or((path, ""));
        match kind {
            "home" => self.root.join(path),
            _ => self.root.join(kind).join("zerotrust-drive").join(rest),
        }
    }

    fn store(&self) -> PathBuf {
        self.xdg("data/store")
    }

    fn zdrive(&self, args: &[&str]) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_zerotrust-drive"));
        command
            .current_dir(&self.root)
            .args(args)
            .env("HOME", self.xdg("home"))
            .env("XDG_CONFIG_HOME", self.root.join("config"))
            .env("XDG_STATE_HOME", self.root.join("state"))
            .env("XDG_DATA_HOME", self.root.join("data"))
            .env("ZEROTRUST_PASSPHRASE", passphrase_of(self.format))
            .env("ZEROTRUST_NEW_PASSPHRASE", "another fixture passphrase")
            .env("ZDRIVE_TELEMETRY", "standard")
            .env_remove("NOTIFY_SOCKET")
            .env_remove("CREDENTIALS_DIRECTORY");
        command.output().unwrap()
    }

    fn write_settings(&self, path: &str, settings: &serde_json::Value) -> PathBuf {
        let path = self.xdg(path);
        fs::write(&path, serde_json::to_vec_pretty(settings).unwrap()).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        path
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn copy_tree(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).unwrap();
        }
    }
}

/// Every path below `dir` with its bytes; directories have none.
fn snapshot(dir: &Path) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
    let mut found = BTreeMap::new();
    let mut open = vec![dir.to_path_buf()];
    while let Some(next) = open.pop() {
        for entry in fs::read_dir(&next).unwrap() {
            let path = entry.unwrap().path();
            let bytes = if path.is_dir() {
                open.push(path.clone());
                None
            } else {
                Some(fs::read(&path).unwrap())
            };
            found.insert(path, bytes);
        }
    }
    found
}

fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

#[test]
fn every_command_refuses_an_old_store_and_prints_its_upgrade() {
    for format in FORMATS {
        let sandbox = Sandbox::new("commands", format);
        let store = sandbox.store();
        let store = store.to_str().unwrap();
        let before = snapshot(&sandbox.store());
        let mount = sandbox.root.join("mnt");
        let mount = mount.to_str().unwrap();
        let version = &format[1..];
        for args in [
            &["--decrypted-dir", mount][..],
            &["--encrypted-dir", store, "--decrypted-dir", mount],
            &["verify"],
            &["--compact", "--confirm-sync-paused"],
            &["change-passphrase"],
            &["setup", "--yes", "--store", store],
            &["doctor"],
        ] {
            let output = sandbox.zdrive(args);
            let said = text(&output);
            assert_eq!(output.status.code(), Some(1), "{format} {args:?}: {said}");
            for expected in [
                format!("{store} uses the old store format {version}"),
                format!("upgrade-store.rs -- '{store}'\n"),
            ] {
                assert!(said.contains(&expected), "{format} {args:?}: {said}");
            }
            assert_eq!(snapshot(&sandbox.store()), before, "{format} {args:?}");
        }
        assert!(!Path::new(mount).join("hello.txt").exists());
        // Setup stopped before it signed in or saved anything.
        assert!(snapshot(&sandbox.xdg("config/remotes")).is_empty());
    }
}

#[test]
fn a_service_of_an_old_store_stops_instead_of_starting_again() {
    for format in FORMATS {
        let sandbox = Sandbox::new("service", format);
        let before = snapshot(&sandbox.store());
        let mount = sandbox.root.join("mnt");
        let output = sandbox.zdrive(&[
            "--decrypted-dir",
            mount.to_str().unwrap(),
            "--telemetry-instance",
            "home",
            "--service",
        ]);
        let said = text(&output);
        // launchd restarts only a failed exit; systemd skips exit status 78.
        let expected = if cfg!(target_os = "macos") { 0 } else { 78 };
        assert_eq!(output.status.code(), Some(expected), "{format}: {said}");
        assert!(said.contains("refused (store)"), "{format}: {said}");
        assert!(said.contains("upgrade-store.rs"), "{format}: {said}");
        let record = fs::read_to_string(sandbox.xdg("state/services/home.refusal.json")).unwrap();
        assert!(record.contains("\"class\": \"store\""), "{record}");
        assert!(record.contains("upgrade-store.rs"), "{record}");
        assert_eq!(snapshot(&sandbox.store()), before, "{format}");
    }
}

/// Settings and an index as zdrive 0.17 and 0.18 wrote them.
fn old_settings(sandbox: &Sandbox) -> Vec<PathBuf> {
    vec![
        sandbox.write_settings(
            "config/remotes/gdrive.json",
            &serde_json::json!({
                "format": "zerotrust-drive-remote-config",
                "version": 1,
                "name": "gdrive",
                "provider": "google-drive",
                "account": "tester@example.com",
                "folder_id": "1x04nI2XZuRe1Y_wgIpMBi6mBRe1QOFvm",
                "folder_hint": "My Drive/zerotrust-drive-test",
                "client_file": "/abs/client.json",
                "token": {
                    "kdf": {
                        "format_version": 1,
                        "algorithm": "argon2id",
                        "salt": [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
                        "m_cost": 65536, "t_cost": 3, "p_cost": 1
                    },
                    "ciphertext": "00"
                }
            }),
        ),
        sandbox.write_settings(
            "config/remotes/photos.json",
            &serde_json::json!({
                "format": "zerotrust-drive-remote-config",
                "version": 2,
                "name": "photos",
                "provider": "google-drive",
                "client": "bundled-desktop",
                "scope": "https://www.googleapis.com/auth/drive.file",
                "mode": "plain",
                "account": "tester@example.com",
                "folder_id": "0AbCdEfGhIjKlMnOp",
                "folder_hint": "My Drive/ZeroTrust Drive (plain)"
            }),
        ),
        sandbox.write_settings(
            "state/plain/photos.json",
            &serde_json::json!({
                "format": "zerotrust-drive-plain-state",
                "version": 1,
                "local_dir": "/abs/photos",
                "local_inode": 42,
                "folder_id": "0AbCdEfGhIjKlMnOp",
                "start_page_token": null,
                "entries": {}
            }),
        ),
    ]
}

#[test]
fn old_settings_are_refused_with_the_commands_that_upgrade_them() {
    let sandbox = Sandbox::new("settings", "v4");
    let store = sandbox.store();
    let store = store.to_str().unwrap();
    let written = old_settings(&sandbox);
    let before: Vec<Vec<u8>> = written.iter().map(|path| fs::read(path).unwrap()).collect();
    for args in [
        &[
            "remote",
            "push",
            "--remote",
            "gdrive",
            "--encrypted-dir",
            store,
        ][..],
        &["remote", "auth", "--remote", "gdrive"],
        &["--remote", "gdrive", "--decrypted-dir", "mnt"],
        &["doctor"],
    ] {
        let output = sandbox.zdrive(args);
        let said = text(&output);
        assert_eq!(output.status.code(), Some(1), "{args:?}: {said}");
        let refused = format!("{} has the old version 1", written[0].display());
        assert!(said.contains(&refused), "{args:?}: {said}");
        assert!(said.contains("upgrade-settings.rs"), "{args:?}: {said}");
    }
    let said = text(&sandbox.zdrive(&["doctor"]));
    let refused = format!("{} has the old version 1", written[2].display());
    assert!(said.contains(&refused), "{said}");
    for (path, before) in written.iter().zip(&before) {
        assert_eq!(&fs::read(path).unwrap(), before, "{}", path.display());
    }
}

/// The commands between the blank lines of a refusal, with the release
/// downloads replaced by the files of this checkout.
fn printed_commands(said: &str) -> String {
    let start = said.find("cd \"$(mktemp -d)\"").expect("commands");
    let commands = said[start..].split("\n\n").next().unwrap();
    let release = format!(
        "https://github.com/loxal/zerotrust-drive/releases/download/v{}/",
        env!("CARGO_PKG_VERSION")
    );
    assert_eq!(commands.matches(&release).count(), 2, "{commands}");
    commands.replace(
        &release,
        &format!("file://{}/upgrade/", env!("CARGO_MANIFEST_DIR")),
    )
}

fn paste(sandbox: &Sandbox, commands: &str) {
    let shell = std::env::var("ZDRIVE_TEST_SHELL").unwrap_or_else(|_| "sh".into());
    let output = Command::new(shell)
        .arg("-c")
        .arg(commands)
        .env("ZEROTRUST_PASSPHRASE", passphrase_of(sandbox.format))
        .env("XDG_CONFIG_HOME", sandbox.root.join("config"))
        .env("XDG_STATE_HOME", sandbox.root.join("state"))
        .output()
        .unwrap();
    assert!(output.status.success(), "{commands}\n{}", text(&output));
}

/// Needs rustup and, unless they are cached, the scripts' dependencies.
/// `ZDRIVE_TEST_SHELL` selects another shell than `sh`.
#[test]
#[ignore = "installs a Rust nightly and builds the upgrade scripts"]
fn the_printed_commands_upgrade_what_was_refused() {
    for format in FORMATS {
        let sandbox = Sandbox::new("paste", format);
        paste(
            &sandbox,
            &printed_commands(&text(&sandbox.zdrive(&["verify"]))),
        );
        let opened = sandbox.zdrive(&["verify"]);
        assert!(opened.status.success(), "{format}: {}", text(&opened));
        let backup = sandbox.xdg(&format!("data/store.{format}-backup"));
        assert!(backup.is_dir(), "{format}");
    }
    let sandbox = Sandbox::new("paste-settings", "v4");
    let written = old_settings(&sandbox);
    let refused = text(&sandbox.zdrive(&["--remote", "gdrive", "--decrypted-dir", "mnt"]));
    paste(&sandbox, &printed_commands(&refused));
    for path in &written {
        let now: serde_json::Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        assert_eq!(now["version"], 2, "{}", path.display());
    }
    let said = text(&sandbox.zdrive(&["doctor"]));
    assert!(!said.contains("old version 1"), "{said}");
}
