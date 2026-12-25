// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! A passphrase on the command line is visible to every local user, so zdrive
//! has no option for one. Whoever types one anyway - versions before 0.26 had
//! `--passphrase` and `--new-passphrase` - must get exit code 2 before any
//! telemetry or store is created, and must not see the value repeated: error
//! output often ends up in a service log.

use std::path::Path;
use std::process::{Command, Output};

fn run_zdrive(args: &[&str], home: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_zerotrust-drive"))
        .args(args)
        .env_remove("ZEROTRUST_PASSPHRASE")
        .env_remove("ZEROTRUST_NEW_PASSPHRASE")
        .env_remove("CREDENTIALS_DIRECTORY")
        .env_remove("NOTIFY_SOCKET")
        .env("XDG_STATE_HOME", home.join("state"))
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("XDG_DATA_HOME", home.join("data"))
        .output()
        .unwrap()
}

#[test]
fn a_passphrase_argument_is_rejected_without_repeating_it_or_touching_state() {
    let home = std::env::temp_dir().join(format!("zdrive-passphrase-flag-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(&home).unwrap();

    let secret = "zdrive-passphrase-sentinel-7391";
    let store = ["--encrypted-dir", "/tmp/unused-zdrive-store"];
    let mut commands: Vec<Vec<&str>> = vec![
        vec![],
        vec!["--remote", "gd"],
        vec![
            "--telemetry",
            "full",
            "--telemetry-instance",
            "home",
            "--service",
        ],
        vec!["remote", "auth", "--remote", "gd"],
        vec!["remote", "gc", "--remote", "gd"],
        vec!["setup"],
        vec!["change-passphrase"],
    ];
    for action in ["push", "pull", "status", "verify"] {
        let mut command = vec!["remote", action, "--remote", "gd"];
        command.extend(store);
        commands.push(command);
    }
    for command in &commands {
        for flag in ["--passphrase", "--new-passphrase"] {
            for value in [secret.to_string(), format!("-{secret}")] {
                let joined = format!("{flag}={value}");
                for tail in [vec![flag, value.as_str()], vec![joined.as_str()]] {
                    let mut args = command.clone();
                    args.extend(tail);
                    let output = run_zdrive(&args, &home);
                    assert_eq!(output.status.code(), Some(2), "{args:?}: {output:?}");
                    assert!(output.stdout.is_empty(), "{args:?}: {output:?}");
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    assert!(stderr.contains(flag), "{args:?}: {stderr}");
                    assert!(!stderr.contains(secret), "secret repeated: {stderr}");
                }
            }
        }
    }
    assert!(
        std::fs::read_dir(&home).unwrap().next().is_none(),
        "a rejected command line must not create any state"
    );
    std::fs::remove_dir_all(&home).unwrap();
}
