// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

use clap::Parser;

use super::*;
use crate::remote::TestDir;
use crate::remote::keys::KeyStatus;
use crate::remote::sync::tests::{Env, PASSPHRASE, Store, content, only_pack};
use crate::remote::tls_tests::{Supports, TlsServer, test_paths};

fn parse(arguments: &[&str]) -> Result<crate::Cli, clap::Error> {
    crate::Cli::try_parse_from(std::iter::once("zerotrust-drive").chain(arguments.iter().copied()))
}

fn remote_command(arguments: &[&str]) -> RemoteCommand {
    match parse(arguments) {
        Ok(cli) => match cli.command {
            Some(crate::Command::Remote(command)) => command,
            Some(_) => panic!("{arguments:?} parsed as another command"),
            None => panic!("{arguments:?} parsed without a command"),
        },
        Err(error) => panic!("{arguments:?}: {error}"),
    }
}

/// Runs one command the way `store_command` does after its lock and
/// credential steps.
fn run_command(
    env: &Env,
    action: Action,
    base: &Path,
    state: &Path,
) -> Result<Summary, RemoteError> {
    let kind = inspect_store(base, "store").map_err(RemoteError::Local)?;
    admit(action, kind, &RemoteName::parse("test").unwrap(), "store")?;
    execute(
        action,
        kind,
        &env.remote(),
        base,
        "store",
        PASSPHRASE,
        state,
    )
}

#[test]
fn remote_commands_parse_and_leave_the_mount_default_alone() {
    match remote_command(&["remote", "push", "--remote", "gd", "--encrypted-dir", "/s"]) {
        RemoteCommand::Push(args) => {
            assert_eq!(args.remote, "gd");
            assert_eq!(args.encrypted_dir, Path::new("/s"));
        }
        other => panic!("{other:?}"),
    }
    match remote_command(&[
        "remote",
        "verify",
        "--remote",
        "gd",
        "--encrypted-dir",
        "/s",
        "--full",
    ]) {
        RemoteCommand::Verify(args) => assert!(args.full),
        other => panic!("{other:?}"),
    }
    match remote_command(&[
        "remote",
        "auth",
        "--remote",
        "gd",
        "--folder-id",
        "abc",
        "--folder-path",
        "a/b",
        "--no-browser",
    ]) {
        RemoteCommand::Auth(args) => {
            assert_eq!(args.folder_id.as_deref(), Some("abc"));
            assert_eq!(args.folder_path.as_deref(), Some("a/b"));
            assert!(args.no_browser);
        }
        other => panic!("{other:?}"),
    }
    let mount = parse(&["--encrypted-dir", "/e", "--decrypted-dir", "/m"]).unwrap();
    assert!(mount.command.is_none());
    assert_eq!(mount.encrypted_dir.as_deref(), Some(Path::new("/e")));

    // Mount flags never silently combine with a remote command, and a
    // store command never falls back to the default encrypted directory.
    assert!(
        parse(&[
            "--rekey",
            "remote",
            "push",
            "--remote",
            "gd",
            "--encrypted-dir",
            "/s"
        ])
        .is_err()
    );
    assert!(parse(&["remote", "push", "--remote", "gd"]).is_err());
    assert!(parse(&["remote", "pull", "--encrypted-dir", "/s"]).is_err());
}

#[test]
fn push_bootstrap_pull_status_and_verify_run_through_execute() {
    let env = Env::new();
    let mut origin = Store::origin("cli-origin");
    let origin_state = origin.dir.path().join("cli-state");
    let pushed = run_command(&env, Action::Push, &origin.base, &origin_state).unwrap();
    assert!(pushed.healthy);
    assert!(
        pushed.lines[0].starts_with("pushed generation"),
        "{pushed:?}"
    );

    let dir = TestDir::new("cli-replica");
    let base = dir.path().join("store");
    std::fs::create_dir_all(&base).unwrap();
    let replica_state = dir.path().join("cli-state");
    assert_eq!(inspect_store(&base, "replica").unwrap(), StoreKind::Absent);
    let cloned = run_command(&env, Action::Pull, &base, &replica_state).unwrap();
    assert!(
        cloned.lines[0].starts_with("new replica at generation"),
        "{cloned:?}"
    );
    assert_eq!(inspect_store(&base, "replica").unwrap(), StoreKind::Ready);
    let status = run_command(&env, Action::Status, &base, &replica_state).unwrap();
    assert!(status.healthy);
    assert!(
        status.lines.contains(&"state: in sync".to_string()),
        "{status:?}"
    );

    origin.write("later.txt", content(9, 5_000));
    run_command(&env, Action::Push, &origin.base, &origin_state).unwrap();
    let behind = run_command(&env, Action::Status, &base, &replica_state).unwrap();
    assert!(
        behind
            .lines
            .contains(&"state: remote is ahead; pull".to_string()),
        "{behind:?}"
    );
    let pulled = run_command(&env, Action::Pull, &base, &replica_state).unwrap();
    assert!(
        pulled.lines[0].starts_with("pulled generation"),
        "{pulled:?}"
    );
    let again = run_command(&env, Action::Push, &base, &replica_state).unwrap();
    assert!(again.lines[0].starts_with("up to date"), "{again:?}");

    let verified = run_command(&env, Action::Verify { full: true }, &base, &replica_state).unwrap();
    assert!(verified.healthy, "{verified:?}");
    let replica = Store::open(dir, &origin.key);
    assert_eq!(replica.contents(), origin.contents());
}

#[test]
fn a_wrong_passphrase_is_named_and_touches_no_sync_state() {
    let env = Env::new();
    let origin = Store::origin("cli-wrong");
    let state = origin.dir.path().join("cli-state");
    let kind = inspect_store(&origin.base, "store").unwrap();
    let error = execute(
        Action::Push,
        kind,
        &env.remote(),
        &origin.base,
        "store",
        "not the passphrase",
        &state,
    )
    .unwrap_err();
    assert!(
        matches!(&error, RemoteError::Auth(message) if message.contains("wrong passphrase")),
        "{error}"
    );
    assert!(!state.exists());
    assert!(
        env.fake
            .files()
            .iter()
            .all(|file| file.name == "zdrive-test")
    );
}

#[test]
fn only_pull_may_enter_an_unfinished_or_missing_store() {
    let name = RemoteName::parse("gd").unwrap();
    let dir = TestDir::new("cli-kinds");
    let base = dir.path();
    std::fs::write(base.join(sync::PULL_PENDING_FILE), b"").unwrap();
    assert_eq!(
        inspect_store(base, "d").unwrap(),
        StoreKind::PendingBootstrap
    );
    for action in [Action::Push, Action::Status, Action::Verify { full: false }] {
        let error = admit(action, StoreKind::PendingBootstrap, &name, "d").unwrap_err();
        assert!(
            error.to_string().contains("remote pull --remote gd"),
            "{error}"
        );
        assert!(admit(action, StoreKind::Absent, &name, "d").is_err());
    }
    admit(Action::Pull, StoreKind::PendingBootstrap, &name, "d").unwrap();
    admit(Action::Pull, StoreKind::Absent, &name, "d").unwrap();

    std::fs::remove_file(base.join(sync::PULL_PENDING_FILE)).unwrap();
    std::fs::write(base.join("_index.age"), b"v1").unwrap();
    let error = inspect_store(base, "d").unwrap_err();
    assert!(error.contains("old store format 0"), "{error}");
    std::fs::write(base.join("_kdf.json"), br#"{"format_version":1}"#).unwrap();
    let error = inspect_store(base, "d").unwrap_err();
    assert!(error.contains("old store format 1"), "{error}");
}

#[test]
fn an_interrupted_first_pull_resumes_through_execute() {
    let env = Env::new();
    let origin = Store::origin("cli-resume-origin");
    let origin_state = origin.dir.path().join("cli-state");
    run_command(&env, Action::Push, &origin.base, &origin_state).unwrap();
    let pack = only_pack(&env);
    let mut damaged = pack.content.clone();
    damaged[100] ^= 0xff;
    env.fake.overwrite(&pack.id, &damaged);

    let dir = TestDir::new("cli-resume");
    let base = dir.path().join("store");
    std::fs::create_dir_all(&base).unwrap();
    let state = dir.path().join("cli-state");
    assert!(run_command(&env, Action::Pull, &base, &state).is_err());
    assert_eq!(
        inspect_store(&base, "replica").unwrap(),
        StoreKind::PendingBootstrap
    );
    assert!(run_command(&env, Action::Push, &base, &state).is_err());

    env.fake.overwrite(&pack.id, &pack.content);
    let resumed = run_command(&env, Action::Pull, &base, &state).unwrap();
    assert!(resumed.lines[0].starts_with("new replica"), "{resumed:?}");
    let replica = Store::open(dir, &origin.key);
    assert_eq!(replica.contents(), origin.contents());
}

#[test]
fn summaries_flag_states_that_need_the_operator() {
    let status = |relation| StatusReport {
        local: 3,
        remote: Some(4),
        relation,
        packs: 2,
        pack_bytes: 3 << 20,
        damaged: 1,
        damaged_roots: 1,
        queued: 0,
        synced: None,
        key: KeyStatus::Agreed,
    };
    for relation in [
        Relation::Diverged,
        Relation::Forked,
        Relation::DifferentStore,
    ] {
        assert!(!status_summary(&status(relation), "/store").healthy);
    }
    let ahead = status_summary(&status(Relation::RemoteAhead), "/store");
    assert!(ahead.healthy);
    assert!(
        ahead
            .lines
            .contains(&"remote packs: 2 (3.0 MiB)".to_string()),
        "{ahead:?}"
    );
    assert!(
        ahead
            .lines
            .iter()
            .any(|line| line.starts_with("damaged packs: 1"))
    );
    assert!(
        ahead
            .lines
            .iter()
            .any(|line| line.starts_with("damaged root records: 1")),
        "{ahead:?}"
    );

    let clean = VerifyReport::default();
    assert!(verify_summary(&clean).healthy);
    let broken = VerifyReport {
        problems: vec!["pack x is damaged".to_string()],
        ..VerifyReport::default()
    };
    let summary = verify_summary(&broken);
    assert!(!summary.healthy);
    assert!(
        summary
            .lines
            .contains(&"problem: pack x is damaged".to_string())
    );
    assert_eq!(size(5 << 30), "5.00 GiB");
    assert_eq!(size(512), "512 bytes");
    assert_eq!(folder_hint("My Drive", "/a/b/"), "My Drive/a/b");
    assert_eq!(folder_hint("g.drive", ""), "g.drive");
}

fn choice<'a>() -> ClientChoice<'a> {
    ClientChoice {
        client_file: None,
        existing: None,
        device_code: false,
        no_browser: false,
        headless: false,
        bundled: (true, true),
        default_client_file: None,
        full_scope: false,
    }
}

#[test]
fn client_choice_keeps_own_clients_and_prefers_the_device_flow_without_a_browser() {
    let desktop = Issuer::bundled(ClientKind::BundledDesktop);
    let device = Issuer::bundled(ClientKind::BundledDevice);
    let own = PathBuf::from("/c/client.json");

    assert_eq!(
        choose_client(choice()).unwrap(),
        (desktop.clone(), Flow::Browser)
    );
    assert_eq!(
        choose_client(ClientChoice {
            no_browser: true,
            ..choice()
        })
        .unwrap(),
        (desktop.clone(), Flow::Paste)
    );
    assert_eq!(
        choose_client(ClientChoice {
            headless: true,
            ..choice()
        })
        .unwrap(),
        (device.clone(), Flow::Device)
    );
    assert_eq!(
        choose_client(ClientChoice {
            device_code: true,
            ..choice()
        })
        .unwrap(),
        (device, Flow::Device)
    );

    // An explicit or already configured own client wins over bundled ones.
    assert_eq!(
        choose_client(ClientChoice {
            client_file: Some(own.clone()),
            headless: true,
            ..choice()
        })
        .unwrap(),
        (Issuer::byo(&own), Flow::Browser)
    );
    let configured = Issuer::byo(&own);
    assert_eq!(
        choose_client(ClientChoice {
            existing: Some(&configured),
            no_browser: true,
            ..choice()
        })
        .unwrap(),
        (Issuer::byo(&own), Flow::Paste)
    );
    let error = choose_client(ClientChoice {
        existing: Some(&configured),
        device_code: true,
        ..choice()
    })
    .unwrap_err();
    assert!(error.contains("--device-code"), "{error}");

    // A configured bundled remote follows the current host's flow.
    let bundled_remote = Issuer::bundled(ClientKind::BundledDesktop);
    assert_eq!(
        choose_client(ClientChoice {
            existing: Some(&bundled_remote),
            headless: true,
            ..choice()
        })
        .unwrap()
        .1,
        Flow::Device
    );
}

#[test]
fn client_choice_without_bundled_clients_falls_back_or_names_the_fix() {
    let desktop_only = ClientChoice {
        bundled: (true, false),
        ..choice()
    };
    assert_eq!(
        choose_client(ClientChoice {
            headless: true,
            ..desktop_only
        })
        .unwrap(),
        (Issuer::bundled(ClientKind::BundledDesktop), Flow::Paste)
    );
    let error = choose_client(ClientChoice {
        device_code: true,
        bundled: (true, false),
        ..choice()
    })
    .unwrap_err();
    assert!(error.contains("--client-file"), "{error}");

    let source_build = ClientChoice {
        bundled: (false, false),
        ..choice()
    };
    let own = PathBuf::from("/c/own.json");
    assert_eq!(
        choose_client(ClientChoice {
            default_client_file: Some(own.clone()),
            ..source_build
        })
        .unwrap(),
        (Issuer::byo(&own), Flow::Browser)
    );
    let error = choose_client(ClientChoice {
        bundled: (false, false),
        ..choice()
    })
    .unwrap_err();
    assert!(error.contains("--client-file"), "{error}");
}

#[test]
fn a_mirror_signs_in_with_full_access_and_never_through_the_device_flow() {
    let full = Issuer::bundled_full();
    let mirror = || ClientChoice {
        full_scope: true,
        ..choice()
    };
    assert_eq!(
        choose_client(mirror()).unwrap(),
        (full.clone(), Flow::Browser)
    );
    // Over SSH or without a display the redirect is pasted back.
    assert_eq!(
        choose_client(ClientChoice {
            headless: true,
            ..mirror()
        })
        .unwrap(),
        (full.clone(), Flow::Paste)
    );
    assert_eq!(
        choose_client(ClientChoice {
            no_browser: true,
            ..mirror()
        })
        .unwrap(),
        (full.clone(), Flow::Paste)
    );
    // Re-authorizing a mirror keeps full access.
    assert_eq!(
        choose_client(ClientChoice {
            existing: Some(&full),
            ..mirror()
        })
        .unwrap(),
        (full.clone(), Flow::Browser)
    );
    let error = choose_client(ClientChoice {
        device_code: true,
        ..mirror()
    })
    .unwrap_err();
    assert!(error.contains("device sign-in cannot grant"), "{error}");
    // An own client keeps working; without any client the fix is named.
    let own = PathBuf::from("/c/client.json");
    assert_eq!(
        choose_client(ClientChoice {
            client_file: Some(own.clone()),
            ..mirror()
        })
        .unwrap(),
        (Issuer::byo(&own), Flow::Browser)
    );
    let error = choose_client(ClientChoice {
        bundled: (false, true),
        ..mirror()
    })
    .unwrap_err();
    assert!(error.contains("--client-file"), "{error}");
    let parsed = parse(&[
        "remote",
        "auth",
        "--remote",
        "m",
        "--mirror",
        "--device-code",
    ]);
    assert!(parsed.is_err(), "--mirror conflicts with --device-code");
}

#[test]
fn a_mirror_binds_my_drive_by_its_real_id() {
    use crate::remote::fake::{FakeDrive, ROOT_REAL_ID};

    let fake = FakeDrive::start();
    let drive = fake.client();
    let (root, hint) = choose_folder(
        &drive,
        RemoteMode::Plain,
        FolderChoice::MyDrive,
        false,
        &mut || panic!("a mirror joins no folder"),
    )
    .unwrap();
    assert_eq!(
        (root.id.as_str(), hint.as_str()),
        (ROOT_REAL_ID, "My Drive")
    );
    // Under drive.file My Drive stays hidden: the grant was too narrow.
    fake.hide_my_drive_root(true);
    let error = choose_folder(
        &drive,
        RemoteMode::Plain,
        FolderChoice::MyDrive,
        false,
        &mut || Ok(()),
    )
    .unwrap_err();
    assert!(
        error.contains("did not grant access to all of your Drive"),
        "{error}"
    );
}

#[test]
fn a_folder_of_an_older_version_is_never_ignored_silently() {
    use crate::remote::fake::{FakeDrive, ROOT_ID};
    use crate::remote::gdrive::{MARKER_KEY, OLD_STORE_MARKER, STORE_MARKER};

    let fake = FakeDrive::start();
    let drive = fake.client();
    let choose = |name: &str, chosen| {
        let choice = FolderChoice::Marked {
            name: name.to_string(),
            chosen,
        };
        choose_folder(&drive, RemoteMode::Encrypted, choice, true, &mut || Ok(()))
    };
    let marker = |value: &str| {
        std::collections::BTreeMap::from([(MARKER_KEY.to_string(), value.to_string())])
    };
    let old = drive
        .create_folder_with(
            ROOT_ID,
            "ZeroTrust Drive",
            &drive.generate_ids(1).unwrap().remove(0),
            &marker(OLD_STORE_MARKER),
        )
        .unwrap()
        .id;

    let before = fake.files().len();
    let error = choose("ZeroTrust Drive", false).unwrap_err();
    assert!(
        error.contains(&old) && error.contains("--folder-name"),
        "{error}"
    );
    assert_eq!(fake.files().len(), before);

    // A chosen name starts a new drive, and is found again without asking.
    let (new, _) = choose("Second drive", true).unwrap();
    assert_ne!(new.id, old);
    assert_eq!(new.app_properties, marker(STORE_MARKER));
    let (again, _) = choose("ZeroTrust Drive", false).unwrap();
    assert_eq!(again.id, new.id);
    assert_eq!(
        fake.file(&old).unwrap().app_properties,
        marker(OLD_STORE_MARKER)
    );
}

#[test]
fn plain_remotes_always_end_in_a_marked_folder() {
    use crate::remote::fake::{FakeDrive, ROOT_ID};
    use crate::remote::gdrive::{FOLDER_MIME, MARKER_KEY, PLAIN_MARKER};

    let fake = FakeDrive::start();
    let drive = fake.client();
    let marker = |id: &str| {
        fake.file(id)
            .expect("folder exists")
            .app_properties
            .get(MARKER_KEY)
            .cloned()
    };
    let default = || FolderChoice::Marked {
        chosen: false,
        name: "ZeroTrust Drive (plain)".to_string(),
    };
    let path = |parent: &str, path: &str| FolderChoice::Path {
        parent: parent.to_string(),
        path: path.to_string(),
    };

    // The default folder is created marked in My Drive and joined again.
    let (first, hint) =
        choose_folder(&drive, RemoteMode::Plain, default(), true, &mut || Ok(())).unwrap();
    assert_eq!(hint, "ZeroTrust Drive (plain)");
    assert_eq!(marker(&first.id).as_deref(), Some(PLAIN_MARKER));
    let (again, _) =
        choose_folder(&drive, RemoteMode::Plain, default(), true, &mut || Ok(())).unwrap();
    assert_eq!(again.id, first.id);

    // An explicit path creates and marks exactly its last component, even
    // directly in My Drive, and is joined again by the same path.
    let (nested, _) = choose_folder(
        &drive,
        RemoteMode::Plain,
        path(ROOT_ID, "/Work/Sync/"),
        false,
        &mut || Ok(()),
    )
    .unwrap();
    assert_eq!(nested.name, "Sync");
    assert_eq!(marker(&nested.id).as_deref(), Some(PLAIN_MARKER));
    let work = fake.file(&nested.parents[0]).unwrap();
    assert_eq!(work.name, "Work");
    assert!(work.app_properties.is_empty(), "{work:?}");
    let (rejoined, _) = choose_folder(
        &drive,
        RemoteMode::Plain,
        path(ROOT_ID, "Work/Sync"),
        false,
        &mut || Ok(()),
    )
    .unwrap();
    assert_eq!(rejoined.id, nested.id);
    let (top, _) = choose_folder(
        &drive,
        RemoteMode::Plain,
        path(ROOT_ID, "Top"),
        false,
        &mut || Ok(()),
    )
    .unwrap();
    assert_eq!(top.name, "Top");
    assert_ne!(top.id, first.id);
    assert_eq!(marker(&top.id).as_deref(), Some(PLAIN_MARKER));

    // A configured remote re-authorizes onto its own marked folder.
    let (same, _) = choose_folder(
        &drive,
        RemoteMode::Plain,
        path(&first.id, ""),
        false,
        &mut || Ok(()),
    )
    .unwrap();
    assert_eq!(same.id, first.id);

    // A folder zdrive did not mark is never adopted, by path or by id, and
    // stays unmarked.
    let foreign = fake.insert(ROOT_ID, "Mine", Some(FOLDER_MIME), b"");
    let error = choose_folder(
        &drive,
        RemoteMode::Plain,
        path(ROOT_ID, "Mine"),
        false,
        &mut || Ok(()),
    )
    .unwrap_err();
    assert!(error.contains(&foreign), "{error}");
    let error = choose_folder(
        &drive,
        RemoteMode::Plain,
        path(&foreign, ""),
        false,
        &mut || Ok(()),
    )
    .unwrap_err();
    assert!(error.contains("not marked for plain sync"), "{error}");
    assert!(error.contains("--folder-path"), "{error}");
    assert_eq!(marker(&foreign), None);

    // Encrypted path folders stay unmarked, as before.
    let (vault, _) = choose_folder(
        &drive,
        RemoteMode::Encrypted,
        path(ROOT_ID, "Vault"),
        false,
        &mut || Ok(()),
    )
    .unwrap();
    assert_eq!(marker(&vault.id), None);
}

#[test]
fn a_found_plain_folder_is_joined_only_after_confirmation() {
    use crate::remote::fake::FakeDrive;

    let fake = FakeDrive::start();
    let drive = fake.client();
    let marked = || FolderChoice::Marked {
        chosen: false,
        name: "ZeroTrust Drive".to_string(),
    };
    let mut asked = 0;
    let never = &mut || -> Result<(), String> { panic!("nothing to confirm") };

    // Creating a folder, and joining an encrypted one, asks nothing: the
    // passphrase proves an encrypted join.
    let (plain, _) = choose_folder(&drive, RemoteMode::Plain, marked(), true, never).unwrap();
    let (vault, _) = choose_folder(&drive, RemoteMode::Encrypted, marked(), true, never).unwrap();
    let (again, _) = choose_folder(&drive, RemoteMode::Encrypted, marked(), true, never).unwrap();
    assert_eq!(again.id, vault.id);

    // Joining the plain folder zdrive found asks once; a refusal wins.
    let error = choose_folder(&drive, RemoteMode::Plain, marked(), true, &mut || {
        asked += 1;
        Err(DECLINED_JOIN.to_string())
    })
    .unwrap_err();
    assert_eq!(error, DECLINED_JOIN);
    assert_eq!(asked, 1);
    let (joined, _) = choose_folder(&drive, RemoteMode::Plain, marked(), true, &mut || {
        asked += 1;
        Ok(())
    })
    .unwrap();
    assert_eq!((joined.id.as_str(), asked), (plain.id.as_str(), 2));

    // A folder the user names, or the one a remote already uses, is joined
    // without asking.
    let by_id = FolderChoice::Path {
        parent: plain.id.clone(),
        path: String::new(),
    };
    assert_eq!(
        choose_folder(&drive, RemoteMode::Plain, by_id, true, never)
            .unwrap()
            .0
            .id,
        plain.id
    );
}

#[test]
fn bundled_folder_paths_work_although_drive_file_hides_my_drive() {
    use crate::remote::fake::{FakeDrive, ROOT_REAL_ID};
    use crate::remote::gdrive::MY_DRIVE;

    let fake = FakeDrive::start();
    fake.hide_my_drive_root(true);
    let drive = fake.client();
    let path = |parent: &str, path: &str| FolderChoice::Path {
        parent: parent.to_string(),
        path: path.to_string(),
    };
    let choose = |mode, parent: &str, folder: &str| {
        choose_folder(&drive, mode, path(parent, folder), true, &mut || Ok(()))
    };

    let (vault, hint) = choose(RemoteMode::Encrypted, MY_DRIVE, "zdrive-tests/enc").unwrap();
    assert_eq!(hint, "My Drive/zdrive-tests/enc");
    let (nested, _) = choose(RemoteMode::Plain, MY_DRIVE, "zdrive-tests/plain").unwrap();
    let (top, _) = choose(RemoteMode::Plain, MY_DRIVE, "Top").unwrap();
    assert_eq!(fake.file(&top.id).unwrap().parents, [ROOT_REAL_ID]);

    // A second machine joins every folder instead of creating a duplicate,
    // although Drive reports My Drive's real id, not the alias, as parent.
    assert_eq!(
        choose(RemoteMode::Encrypted, MY_DRIVE, "zdrive-tests/enc")
            .unwrap()
            .0
            .id,
        vault.id
    );
    assert_eq!(
        choose(RemoteMode::Plain, MY_DRIVE, "zdrive-tests/plain")
            .unwrap()
            .0
            .id,
        nested.id
    );
    assert_eq!(
        choose(RemoteMode::Plain, MY_DRIVE, "Top").unwrap().0.id,
        top.id
    );
    let mut names: Vec<String> = fake
        .children(MY_DRIVE)
        .into_iter()
        .map(|f| f.name)
        .collect();
    names.sort();
    assert_eq!(names, ["Top", "zdrive-tests"]);

    // A folder id the bundled client cannot see keeps its guidance.
    let error = choose(RemoteMode::Encrypted, "invisible", "").unwrap_err();
    assert!(
        error.contains("bundled sign-in sees only folders zdrive created"),
        "{error}"
    );
}

#[test]
fn yandex_remote_auth_flags_parse_and_accept_provider_aliases() {
    match remote_command(&[
        "remote",
        "auth",
        "--remote",
        "yd",
        "--provider",
        "yandex",
        "--token-file",
        "/tmp/yd.token",
        "--app-folder",
        "--folder-path",
        "Vault",
    ]) {
        RemoteCommand::Auth(args) => {
            assert_eq!(args.remote, "yd");
            assert_eq!(args.provider, Some(ProviderArg::Yandex));
            assert_eq!(args.token_file.as_deref(), Some(Path::new("/tmp/yd.token")));
            assert!(args.app_folder);
            assert_eq!(args.folder_path.as_deref(), Some("Vault"));
        }
        other => panic!("{other:?}"),
    }
    match remote_command(&[
        "remote",
        "auth",
        "--remote",
        "yd2",
        "--provider",
        "yandex-disk",
        "--client-file",
        "/tmp/yandex-oauth.json",
    ]) {
        RemoteCommand::Auth(args) => {
            assert_eq!(args.provider, Some(ProviderArg::Yandex));
            assert_eq!(
                args.client_file.as_deref(),
                Some(Path::new("/tmp/yandex-oauth.json"))
            );
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn remote_gc_cli_flags_validation_and_passphrase_refusal() {
    // Parses flags including the --prune-before-checkpoint alias.
    match remote_command(&[
        "remote",
        "gc",
        "--remote",
        "gd",
        "--apply",
        "--confirm-no-active-writers",
        "--prune-before-checkpoint",
        "--repack",
        "--repack-min-dead-percent",
        "75",
        "--repack-max-bytes",
        "1048576",
        "--permanent",
        "--include-damaged-packs",
    ]) {
        RemoteCommand::Gc(args) => {
            assert_eq!(args.remote, "gd");
            assert!(args.encrypted_dir.is_none());
            assert!(args.apply);
            assert!(args.confirm_no_active_writers);
            assert!(args.prune_pre_checkpoint);
            assert!(args.repack);
            assert_eq!(args.repack_min_dead_percent, 75);
            assert_eq!(args.repack_max_bytes, 1_048_576);
            assert!(args.permanent);
            assert!(args.include_damaged_packs);
            assert!(args.options().validate().is_ok());
        }
        other => panic!("{other:?}"),
    }

    // --apply without --confirm-no-active-writers is refused.
    let RemoteCommand::Gc(no_confirm) =
        remote_command(&["remote", "gc", "--remote", "gd", "--apply"])
    else {
        panic!("expected Gc");
    };
    let err = no_confirm.options().validate().unwrap_err();
    assert!(err.contains("--confirm-no-active-writers"), "{err}");

    // --permanent without --apply is refused.
    let RemoteCommand::Gc(perm_only) =
        remote_command(&["remote", "gc", "--remote", "gd", "--permanent"])
    else {
        panic!("expected Gc");
    };
    let err = perm_only.options().validate().unwrap_err();
    assert!(err.contains("--apply"), "{err}");
}

#[test]
fn remote_gc_cli_runs_with_and_without_encrypted_dir_and_refuses_plain_remote() {
    let env = Env::new();
    let origin = Store::origin("cli-gc-origin");
    let origin_state = origin.dir.path().join("cli-gc-state");
    run_command(&env, Action::Push, &origin.base, &origin_state).unwrap();

    // Dry-run WITHOUT --encrypted-dir (pure remote metadata walk).
    let remote_dir = origin.dir.path();
    let preview_no_local = execute_gc(
        "test",
        &env.remote(),
        None,
        remote_dir,
        PASSPHRASE,
        GcOptions::default(),
    )
    .unwrap();
    assert!(preview_no_local.healthy, "{preview_no_local:?}");
    assert!(
        preview_no_local
            .lines
            .iter()
            .any(|l| l.contains("dry-run preview")),
        "{preview_no_local:?}"
    );

    // Dry-run WITH --encrypted-dir (uses local store hint + replica state).
    let preview_with_local = execute_gc(
        "test",
        &env.remote(),
        Some((&origin.base, "store", &origin_state)),
        remote_dir,
        PASSPHRASE,
        GcOptions::default(),
    )
    .unwrap();
    assert!(preview_with_local.healthy, "{preview_with_local:?}");

    // Plain remote is refused cleanly.
    let plain_root = TestDir::new("cli-gc-plain-env");
    let paths = Paths {
        config: plain_root.path().join("config"),
        state: plain_root.path().join("state"),
        data: plain_root.path().join("data"),
    };
    let plain_name = RemoteName::parse("plain-gd").unwrap();
    let plain_cfg = RemoteConfig::plain(
        &plain_name,
        "tester@example.com",
        "plain_folder_id",
        "My Drive/Plain",
        &Issuer::bundled(ClientKind::BundledDesktop),
    );
    plain_cfg.save(&paths).unwrap();
    assert_eq!(plain_cfg.mode, RemoteMode::Plain);
}

fn saved_plain_remote(paths: &Paths, name: &RemoteName) -> RemoteConfig {
    let config = RemoteConfig::plain(
        name,
        "tester@example.com",
        "plain_folder_id",
        "My Drive/Plain",
        &Issuer::bundled(ClientKind::BundledDesktop),
    );
    config.save(paths).unwrap();
    config
}

#[test]
fn the_classical_tls_flag_parses_with_and_without_a_value() {
    for (flag, expected) in [
        (None, None),
        (Some("--allow-classical-tls"), Some(true)),
        (Some("--allow-classical-tls=true"), Some(true)),
        (Some("--allow-classical-tls=false"), Some(false)),
    ] {
        let with = |arguments: &[&'static str]| [arguments, flag.as_slice()].concat();
        match remote_command(&with(&["remote", "tls", "--remote", "ya"])) {
            RemoteCommand::Tls(args) => assert_eq!(args.tls.allow_classical_tls, expected),
            other => panic!("{other:?}"),
        }
        match remote_command(&with(&["remote", "auth", "--remote", "ya"])) {
            RemoteCommand::Auth(args) => assert_eq!(args.tls.allow_classical_tls, expected),
            other => panic!("{other:?}"),
        }
        parse(&with(&["setup"])).unwrap();
    }
    // A separate word is not the value, so the flag cannot swallow one.
    let separate = [
        "remote",
        "tls",
        "--remote",
        "ya",
        "--allow-classical-tls",
        "false",
    ];
    assert!(parse(&separate).is_err());
}

#[test]
fn the_tls_setting_changes_without_a_sign_in() {
    let dir = TestDir::new("cli-tls");
    let paths = test_paths(&dir);
    let name = RemoteName::parse("ya").unwrap();
    assert!(apply_tls(&paths, &name, None).is_err());
    saved_plain_remote(&paths, &name);
    config::save_plain_token(&paths, &name, "1//refresh").unwrap();
    crate::service::definition::Definition {
        name: "ya-service".to_string(),
        instance: crate::service::definition::Instance::Plain {
            remote: "ya".to_string(),
            local_dir: dir.path().join("photos"),
        },
        final_push_wait_secs: crate::service::definition::DEFAULT_FINAL_PUSH_WAIT_SECS,
    }
    .save(&paths)
    .unwrap();
    let record = paths.remote_tls(&name);
    let recorded =
        r#"{"connections":[{"host":"h.example","group":"X25519","version":"TLS 1.2","at":0}]}"#;
    let record_one = || crate::remote::write_private_file(&record, recorded.as_bytes()).unwrap();
    crate::remote::ensure_private_dir(record.parent().unwrap()).unwrap();
    record_one();

    let required =
        "remote ya: TLS key exchange: post-quantum required (X25519MLKEM768 over TLS 1.3)";
    let negotiated = "last negotiated: X25519 over TLS 1.2 with h.example (1970-01-01 00:00 UTC)";
    let restart = [
        "a running drive or sync keeps the old setting until it restarts",
        "restart service ya-service: zdrive service install --name ya-service",
    ];
    for unchanged in [None, Some(false)] {
        assert_eq!(
            apply_tls(&paths, &name, unchanged).unwrap(),
            [required, negotiated]
        );
    }

    let on = apply_tls(&paths, &name, Some(true)).unwrap();
    assert_eq!(
        on[0],
        "remote ya: TLS key exchange: post-quantum preferred, classical allowed (--allow-classical-tls)"
    );
    assert_eq!(on[1], CLASSICAL_RISK);
    assert_eq!(on[2..], restart);
    assert!(!record.exists(), "the record belongs to the old setting");
    assert!(
        RemoteConfig::load(&paths, &name)
            .unwrap()
            .allow_classical_tls
    );

    record_one();
    let off = apply_tls(&paths, &name, Some(false)).unwrap();
    assert_eq!(off, [&[required][..], &restart].concat());
    let config = RemoteConfig::load(&paths, &name).unwrap();
    assert!(!config.allow_classical_tls);
    assert_eq!(
        config.refresh_token(&paths, &name, None).unwrap(),
        "1//refresh"
    );
}

#[test]
fn a_sign_in_takes_the_flag_first_and_the_saved_setting_second() {
    let dir = TestDir::new("cli-tls-sign-in");
    let paths = test_paths(&dir);
    let mut existing = saved_plain_remote(&paths, &RemoteName::parse("ya").unwrap());
    let flag = |allow_classical_tls| TlsFlag {
        allow_classical_tls,
    };
    let server = TlsServer::start(Supports::ClassicalGroups, None);
    let url = server.url();
    let policy = |flag, existing: Option<&RemoteConfig>| {
        sign_in_policy(flag, existing, &[&url]).map(|policy| policy.allow_classical())
    };

    // The first sign-in, before any settings exist.
    let refused = policy(flag(None), None).unwrap_err();
    assert!(
        refused.starts_with("127.0.0.1 refused the post-quantum key exchange")
            && refused.ends_with("--allow-classical-tls`"),
        "{refused}"
    );
    assert_eq!(policy(flag(Some(true)), None), Ok(true));
    assert!(policy(flag(None), Some(&existing)).is_err());
    assert_eq!(
        server.connections(),
        2,
        "an opted-out sign-in needs no check"
    );

    existing.allow_classical_tls = true;
    assert_eq!(policy(flag(None), Some(&existing)), Ok(true));
    assert!(policy(flag(Some(false)), Some(&existing)).is_err());
}

#[test]
fn the_refusal_repeats_the_sign_in_command_with_the_flag() {
    let command = |words: &[&str]| sign_in_with_opt_out(words.iter().map(std::ffi::OsString::from));
    assert_eq!(
        command(&[
            "/opt/bin/zdrive",
            "remote",
            "auth",
            "--remote",
            "ya",
            "--allow-classical-tls=false",
            "--folder-name",
            "My Disk",
        ]),
        "zdrive remote auth --remote ya --folder-name 'My Disk' --allow-classical-tls"
    );
}
