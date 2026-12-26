// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! `zdrive change-passphrase` with the shipped binary and a copy of the
//! committed v4 format fixture. Needs no FUSE.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const OLD: &str = "format-fixture-passphrase";
const NEW: &str = "another fixture passphrase";

struct Sandbox(PathBuf);

impl Sandbox {
    fn new(label: &str, format: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "zdrive-change-passphrase-{label}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        copy_tree(
            &Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/format")
                .join(format),
            &root.join("store"),
        );
        Self(root)
    }

    fn zdrive(&self, current: Option<&str>, new: Option<&str>, args: &[&str]) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_zerotrust-drive"));
        command
            .current_dir(&self.0)
            .args(args)
            .env("HOME", self.0.join("home"))
            .env("XDG_CONFIG_HOME", self.0.join("config"))
            .env("XDG_STATE_HOME", self.0.join("state"))
            .env("XDG_DATA_HOME", self.0.join("data"))
            .env("ZDRIVE_TELEMETRY", "off")
            .env_remove("ZEROTRUST_PASSPHRASE")
            .env_remove("ZEROTRUST_NEW_PASSPHRASE")
            .env_remove("CREDENTIALS_DIRECTORY")
            .env_remove("NOTIFY_SOCKET");
        if let Some(current) = current {
            command.env("ZEROTRUST_PASSPHRASE", current);
        }
        if let Some(new) = new {
            command.env("ZEROTRUST_NEW_PASSPHRASE", new);
        }
        command.output().unwrap()
    }

    fn change(&self, current: Option<&str>, new: Option<&str>, more: &[&str]) -> Output {
        let mut args = vec!["change-passphrase", "--encrypted-dir", "store"];
        args.extend(more);
        self.zdrive(current, new, &args)
    }

    fn opens_with(&self, passphrase: &str) -> bool {
        self.zdrive(
            Some(passphrase),
            None,
            &["verify", "--encrypted-dir", "store"],
        )
        .status
        .success()
    }

    fn key_file(&self) -> Vec<u8> {
        fs::read(self.0.join("store/_kdf.json")).unwrap()
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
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

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn the_new_passphrase_opens_the_store_and_the_old_one_no_longer_does() {
    let sandbox = Sandbox::new("roundtrip", "v4");
    assert!(sandbox.opens_with(OLD));
    let changed = sandbox.change(Some(OLD), Some(NEW), &[]);
    assert!(changed.status.success(), "{changed:?}");
    let said = String::from_utf8_lossy(&changed.stdout);
    assert!(said.contains("changed the passphrase of"), "{said}");
    assert!(!said.contains(NEW) && !said.contains(OLD), "{said}");
    assert!(sandbox.opens_with(NEW));
    assert!(!sandbox.opens_with(OLD));

    // The same command again finds the work done.
    assert!(sandbox.change(Some(OLD), Some(NEW), &[]).status.success());
    assert!(sandbox.opens_with(NEW));
}

#[test]
fn a_relative_passphrase_file_is_found_from_the_callers_directory() {
    let sandbox = Sandbox::new("relative", "v4");
    let file = sandbox.0.join("secret");
    fs::write(&file, OLD).unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    let changed = sandbox.change(None, Some(NEW), &["--passphrase-file", "secret"]);
    assert!(changed.status.success(), "{changed:?}");
    assert!(sandbox.opens_with(NEW));
}

#[test]
fn a_wrong_or_missing_passphrase_changes_nothing() {
    let sandbox = Sandbox::new("wrong", "v4");
    let before = sandbox.key_file();
    let wrong = sandbox.change(Some("not the passphrase"), Some(NEW), &[]);
    assert_eq!(wrong.status.code(), Some(1), "{wrong:?}");
    assert!(stderr(&wrong).contains("wrong passphrase"), "{wrong:?}");
    assert_eq!(sandbox.key_file(), before);
    assert!(sandbox.opens_with(OLD));
}

#[test]
fn an_older_store_is_sent_to_its_upgrade_script() {
    for format in ["v0", "v1", "v2", "v3"] {
        let sandbox = Sandbox::new(format, format);
        let refused = sandbox.change(Some(OLD), Some(NEW), &[]);
        assert_eq!(refused.status.code(), Some(1), "{refused:?}");
        assert!(stderr(&refused).contains("upgrade-store.rs"), "{refused:?}");
    }
}
