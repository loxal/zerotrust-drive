// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! CLI-level refusal tests for the retired `--passphrase` and `--new-passphrase` flags.
//!
//! Both flags stay parseable so legacy invocations receive exit code 2 and a clear
//! error naming the safe replacements instead of clap's generic unknown-argument
//! error, while never echoing the passed secret value or writing telemetry.

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

fn run_zdrive(args: &[&str], state_home: Option<&std::path::Path>) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_zerotrust-drive"));
    command
        .args(args)
        .env_remove("ZEROTRUST_PASSPHRASE")
        .env_remove("ZEROTRUST_NEW_PASSPHRASE")
        .env_remove("CREDENTIALS_DIRECTORY")
        .env_remove("NOTIFY_SOCKET");
    if let Some(state_home) = state_home {
        command
            .env("XDG_STATE_HOME", state_home)
            .env("XDG_CONFIG_HOME", state_home.join("config"))
            .env("XDG_DATA_HOME", state_home.join("data"));
    }
    command.output().unwrap()
}

fn assert_refused_passphrase_output(output: &Output, secrets: &[&str]) {
    assert_eq!(output.status.code(), Some(2), "unexpected exit: {output:?}");
    assert!(
        output.stdout.is_empty(),
        "unexpected stdout: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("ZEROTRUST_PASSPHRASE"), "{stderr}");
    assert!(
        stderr.contains("$CREDENTIALS_DIRECTORY/zdrive-passphrase"),
        "{stderr}"
    );
    assert!(stderr.contains("--passphrase-file"), "{stderr}");
    assert!(stderr.contains("prompt"), "{stderr}");
    assert!(!stderr.contains("unexpected argument"), "{stderr}");
    for secret in secrets {
        assert!(
            !stderr.contains(secret),
            "secret leaked in stderr: {stderr}"
        );
    }
}

#[test]
fn passphrase_flag_is_refused_with_exit_2_and_zero_secret_echo() {
    let secret = "zdrive-passphrase-sentinel-alpha-7391";
    let output = run_zdrive(&["--passphrase", secret], None);
    assert_refused_passphrase_output(&output, &[secret]);

    let equals = format!("--passphrase={secret}");
    let output = run_zdrive(&[&equals], None);
    assert_refused_passphrase_output(&output, &[secret]);

    let hyphen_secret = "-hyphen-secret-sentinel-8421";
    let output = run_zdrive(&["--passphrase", hyphen_secret], None);
    assert_refused_passphrase_output(&output, &[hyphen_secret, "hyphen-secret-sentinel"]);
}

#[test]
fn new_passphrase_flag_is_refused_with_exit_2_and_zero_secret_echo() {
    let secret = "zdrive-new-passphrase-sentinel-beta-5104";
    for args in [
        vec!["--new-passphrase", secret],
        vec!["--rekey", "--new-passphrase", secret],
        vec!["--remote", "gd", "--new-passphrase", secret],
    ] {
        let output = run_zdrive(&args, None);
        assert_eq!(output.status.code(), Some(2), "{args:?}: {output:?}");
        assert!(output.stdout.is_empty());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("--new-passphrase"), "{stderr}");
        assert!(stderr.contains("--rekey"), "{stderr}");
        assert!(stderr.contains("ZEROTRUST_NEW_PASSPHRASE"), "{stderr}");
        assert!(stderr.contains("prompt"), "{stderr}");
        assert!(!stderr.contains("unexpected argument"), "{stderr}");
        assert!(
            !stderr.contains(secret),
            "secret leaked in stderr: {stderr}"
        );
    }

    let hyphen_secret = "-hyphen-new-secret-sentinel-9137";
    let output = run_zdrive(&["--new-passphrase", hyphen_secret], None);
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains(hyphen_secret), "{stderr}");
    assert!(!stderr.contains("hyphen-new-secret-sentinel"), "{stderr}");
}

#[test]
fn both_passphrase_flags_are_refused_together_without_echo() {
    let current = "current-sentinel-112233";
    let next = "next-sentinel-445566";
    let output = run_zdrive(&["--passphrase", current, "--new-passphrase", next], None);
    assert_refused_passphrase_output(&output, &[current, next]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--rekey"), "{stderr}");
    assert!(stderr.contains("ZEROTRUST_NEW_PASSPHRASE"), "{stderr}");
}

#[test]
fn remote_subcommands_refuse_passphrase_flag_with_exit_2_and_zero_echo() {
    let secret = "remote-passphrase-sentinel-gamma-6208";
    for args in [
        vec!["remote", "auth", "--remote", "gd", "--passphrase", secret],
        vec![
            "remote",
            "auth",
            "--remote",
            "gd",
            "--mirror",
            "--passphrase",
            secret,
        ],
        vec![
            "remote",
            "push",
            "--remote",
            "gd",
            "--encrypted-dir",
            "/tmp/unused-zdrive-store",
            "--passphrase",
            secret,
        ],
        vec![
            "remote",
            "pull",
            "--remote",
            "gd",
            "--encrypted-dir",
            "/tmp/unused-zdrive-store",
            "--passphrase",
            secret,
        ],
        vec![
            "remote",
            "status",
            "--remote",
            "gd",
            "--encrypted-dir",
            "/tmp/unused-zdrive-store",
            "--passphrase",
            secret,
        ],
        vec![
            "remote",
            "verify",
            "--remote",
            "gd",
            "--encrypted-dir",
            "/tmp/unused-zdrive-store",
            "--passphrase",
            secret,
        ],
        vec!["remote", "gc", "--remote", "gd", "--passphrase", secret],
    ] {
        let output = run_zdrive(&args, None);
        assert_refused_passphrase_output(&output, &[secret]);
    }

    for args in [
        vec![
            "--passphrase",
            secret,
            "remote",
            "status",
            "--remote",
            "gd",
            "--encrypted-dir",
            "/tmp/unused-zdrive-store",
        ],
        vec![
            "--new-passphrase",
            secret,
            "remote",
            "status",
            "--remote",
            "gd",
            "--encrypted-dir",
            "/tmp/unused-zdrive-store",
        ],
    ] {
        let output = run_zdrive(&args, None);
        assert_eq!(output.status.code(), Some(2), "{args:?}: {output:?}");
        assert!(output.stdout.is_empty());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!stderr.contains(secret), "secret leaked: {stderr}");
    }
}

#[test]
fn passphrase_flag_refusal_runs_before_telemetry_or_service_state() {
    let state_home: PathBuf = std::env::temp_dir().join(format!(
        "zdrive-passphrase-refusal-state-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&state_home);
    fs::create_dir_all(&state_home).unwrap();

    let secret = "no-telemetry-leak-sentinel-9012";
    let output = run_zdrive(
        &[
            "--telemetry",
            "full",
            "--telemetry-instance",
            "home",
            "--service",
            "--passphrase",
            secret,
        ],
        Some(&state_home),
    );
    assert_refused_passphrase_output(&output, &[secret]);
    assert!(
        !state_home.join("zerotrust-drive").exists(),
        "refusal should exit before creating telemetry or refusal state"
    );

    let _ = fs::remove_dir_all(&state_home);
}

#[test]
fn help_hides_retired_passphrase_flags_and_keeps_passphrase_file() {
    for args in [
        &["--help"][..],
        &["remote", "auth", "--help"][..],
        &["remote", "push", "--help"][..],
        &["remote", "gc", "--help"][..],
    ] {
        let output = run_zdrive(args, None);
        assert!(output.status.success(), "{args:?}: {output:?}");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("--passphrase-file"), "{args:?}: {stdout}");
        assert!(!stdout.contains("--passphrase <"), "{args:?}: {stdout}");
        assert!(!stdout.contains("--new-passphrase"), "{args:?}: {stdout}");
    }
}
