// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! `zdrive change-passphrase` and the key records that carry its result to the
//! other computers of a store, on both simulated providers.

use std::path::PathBuf;

use super::config::{self, ClientKind, Issuer, Paths, RemoteConfig, RemoteName, SealedToken};
use super::format::MARKER_NAME;
use super::gc::GcOptions;
use super::gc::tests::{GcEnv, KeyFault, both_backends};
use super::keys::KeyStatus;
use super::provider::RemoteFile;
use super::state::RemoteState;
use super::sync::tests::{PASSPHRASE, Store, content};
use super::sync::{self, PullOutcome, Relation};
use super::{RemoteError, TestDir};
use crate::change_passphrase;
use crate::crypto::KeyFile;
use crate::service::testing::FakeRunner;
use crate::store::testing::cheap_kdf;

const NEW: &str = "a passphrase from computer A";
const OTHER: &str = "a passphrase from computer B";

const SIGN_IN: &str = "1//saved-sign-in";

fn remote_name() -> RemoteName {
    RemoteName::parse("gd").unwrap()
}

/// One computer: a replica of the store with this computer's own settings and
/// sync state, at the places the commands use.
struct Computer {
    store: Store,
    paths: Paths,
    canonical: PathBuf,
}

impl Computer {
    fn with_store(store: Store, passphrase: &str) -> Self {
        let root = std::fs::canonicalize(store.dir.path()).unwrap();
        let paths = Paths {
            config: root.join("config"),
            state: root.join("sync-state"),
            data: root.join("data"),
        };
        let name = remote_name();
        RemoteConfig::encrypted(
            &name,
            "someone@example.com",
            "0AbCdEfGhIjKlMnOp",
            "My Drive/ZeroTrust Drive",
            &Issuer::bundled(ClientKind::BundledDesktop),
            SealedToken::seal(&name, passphrase, SIGN_IN, config::test_kdf()).unwrap(),
        )
        .save(&paths)
        .unwrap();
        Self {
            canonical: root.join("store"),
            paths,
            store,
        }
    }

    fn first(label: &str) -> Self {
        Self::with_store(Store::origin(label), PASSPHRASE)
    }

    /// Downloads the store with `passphrase`, as a new computer does.
    fn joining(env: &GcEnv, label: &str, passphrase: &str) -> Result<Self, RemoteError> {
        let dir = TestDir::new(label);
        let base = dir.path().join("store");
        std::fs::create_dir(&base).unwrap();
        let found = sync::remote_key(&env.remote())?;
        let key = KeyFile::parse(&found.bytes)
            .unwrap()
            .unlock(passphrase)
            .map_err(|error| RemoteError::Auth(error.to_string()))?;
        let mut state = RemoteState::open(&dir.path().join("first"), &env.folder).unwrap();
        let report = sync::bootstrap(&env.remote(), &base, label, &key, &found, &mut state)?;
        assert_eq!(report.outcome, PullOutcome::Bootstrapped);
        let record = state.record.clone();
        drop(state);
        let computer = Self::with_store(Store::open(dir, &key), passphrase);
        let mut state = computer.state(env);
        state.record = record;
        state.save().unwrap();
        drop(state);
        Ok(computer)
    }

    fn state(&self, env: &GcEnv) -> RemoteState {
        let dir = self.paths.replica_state(&remote_name(), &self.canonical);
        RemoteState::open(&dir, &env.folder).unwrap()
    }

    fn push(&self, env: &GcEnv) -> Result<KeyStatus, RemoteError> {
        let mut state = self.state(env);
        sync::push(&env.remote(), &self.store.local(), &mut state).map(|report| report.key)
    }

    fn pull(&mut self, env: &GcEnv) -> Result<KeyStatus, RemoteError> {
        let mut state = self.state(env);
        let report = sync::pull(&env.remote(), &self.store.local(), &mut state)?;
        self.store.reload();
        Ok(report.key)
    }

    fn status(&self, env: &GcEnv) -> (Relation, KeyStatus) {
        let mut state = self.state(env);
        let report = sync::status(&env.remote(), &self.store.local(), &mut state).unwrap();
        (report.relation, report.key)
    }

    fn change(&mut self, current: &str, new: &str) -> Result<String, String> {
        let store = change_passphrase::Store::open(&self.canonical, &self.canonical, &self.paths)?;
        let report = store.change(current, new, &cheap_kdf, &FakeRunner::succeeding())?;
        assert!(report.problems.is_empty(), "{report:?}");
        self.store.kdf_bytes = self.key_file();
        let name = remote_name();
        let sign_in = RemoteConfig::load(&self.paths, &name).unwrap().token;
        assert_eq!(sign_in.unwrap().unseal(&name, new).unwrap(), SIGN_IN);
        Ok(report.lines.join("\n"))
    }

    fn key_file(&self) -> Vec<u8> {
        std::fs::read(self.canonical.join("_kdf.json")).unwrap()
    }

    fn opens_with(&self, passphrase: &str) -> bool {
        KeyFile::parse(&self.key_file())
            .unwrap()
            .unlock(passphrase)
            .is_ok_and(|key| key == self.store.key)
    }
}

fn key_records(env: &GcEnv) -> Vec<RemoteFile> {
    env.provider
        .list(&env.folder)
        .unwrap()
        .into_iter()
        .filter(|file| file.name.starts_with("key-"))
        .collect()
}

/// The only key record, which must hold exactly `bytes`.
fn assert_only_record(env: &GcEnv, number: u64, bytes: &[u8]) {
    let records = key_records(env);
    let names: Vec<_> = records.iter().map(|file| &file.name).collect();
    assert_eq!(records.len(), 1, "{names:?}");
    assert!(names[0].contains(&format!("-{number:010}-")), "{names:?}");
    assert_eq!(
        env.provider.download_bytes(&records[0], 1 << 16).unwrap(),
        bytes
    );
}

#[test]
fn a_new_passphrase_reaches_the_other_computer_only_when_asked_for() {
    both_backends(|env, label| {
        let mut a = Computer::first(&format!("key-a-{label}"));
        assert_eq!(a.push(&env).unwrap(), KeyStatus::Agreed);
        assert_only_record(&env, 1, &a.key_file());
        let mut b = Computer::joining(&env, &format!("key-b-{label}"), PASSPHRASE).unwrap();
        assert_eq!(b.key_file(), a.key_file());

        let said = a.change(PASSPHRASE, NEW).unwrap();
        assert!(
            said.contains("the next sync publishes the change"),
            "{said}"
        );
        assert!(a.opens_with(NEW) && !a.opens_with(PASSPHRASE));
        assert_eq!(a.status(&env), (Relation::Equal, KeyStatus::Unpublished));
        assert_eq!(b.status(&env), (Relation::Equal, KeyStatus::Agreed));
        // Nothing but the passphrase changed, and that is enough to publish.
        assert_eq!(a.push(&env).unwrap(), KeyStatus::Agreed);
        assert_only_record(&env, 2, &a.key_file());

        // B is told, keeps syncing both ways, and neither switches by itself
        // nor puts its older key file back.
        let before = b.key_file();
        assert_eq!(b.status(&env).1, KeyStatus::ChangedElsewhere);
        b.store.write("from-b.txt", content(3, 2_000));
        assert_eq!(b.push(&env).unwrap(), KeyStatus::ChangedElsewhere);
        assert_eq!(b.pull(&env).unwrap(), KeyStatus::ChangedElsewhere);
        assert_eq!(b.key_file(), before);
        assert_only_record(&env, 2, &a.key_file());
        assert_eq!(a.pull(&env).unwrap(), KeyStatus::Agreed);
        assert_eq!(a.store.contents(), b.store.contents());

        // Only the passphrase set on A is accepted on B.
        let refused = b.change(PASSPHRASE, OTHER).unwrap_err();
        assert!(refused.contains("changed on another computer"), "{refused}");
        let refused = b.change("not the passphrase", NEW).unwrap_err();
        assert!(refused.contains("wrong passphrase"), "{refused}");
        assert_eq!(b.key_file(), before);
        let said = b.change(PASSPHRASE, NEW).unwrap();
        assert!(said.contains("set on the other computer"), "{said}");
        assert_eq!(b.key_file(), a.key_file());
        assert_eq!(b.push(&env).unwrap(), KeyStatus::Agreed);
        assert_only_record(&env, 2, &a.key_file());

        let wrong = Computer::joining(&env, &format!("key-c-{label}"), PASSPHRASE);
        assert!(matches!(wrong, Err(RemoteError::Auth(_))));
        let c = Computer::joining(&env, &format!("key-d-{label}"), NEW).unwrap();
        assert_eq!(c.store.contents(), a.store.contents());
    });
}

#[test]
fn both_computers_changing_at_once_settle_on_one_passphrase() {
    // Whether B's push sees the record A just published, or publishes one
    // with the same number because the listing lags.
    for lagging in [false, true] {
        both_backends(|env, label| {
            let label = format!("{label}-{lagging}");
            let mut a = Computer::first(&format!("race-a-{label}"));
            a.push(&env).unwrap();
            let mut b = Computer::joining(&env, &format!("race-b-{label}"), PASSPHRASE).unwrap();
            a.change(PASSPHRASE, NEW).unwrap();
            b.change(PASSPHRASE, OTHER).unwrap();
            assert_eq!(a.push(&env).unwrap(), KeyStatus::Agreed);
            if lagging {
                env.unlisted.hide(&key_records(&env));
                assert_eq!(b.push(&env).unwrap(), KeyStatus::Agreed);
                env.unlisted.clear();
            }

            // Everyone names the same winner; the other one takes it over.
            let statuses = [a.status(&env).1, b.status(&env).1];
            let (winner, loser, theirs, ours) = match statuses {
                [KeyStatus::Agreed, KeyStatus::ChangedElsewhere] => (&mut a, &mut b, NEW, OTHER),
                [KeyStatus::ChangedElsewhere, KeyStatus::Agreed] => (&mut b, &mut a, OTHER, NEW),
                other => panic!("{other:?}"),
            };
            assert_eq!(loser.push(&env).unwrap(), KeyStatus::ChangedElsewhere);
            loser.change(ours, theirs).unwrap();
            for computer in [&*winner, &*loser, &*winner] {
                assert_eq!(computer.push(&env).unwrap(), KeyStatus::Agreed);
            }
            assert_only_record(&env, 2, &winner.key_file());
            assert_eq!(loser.key_file(), winner.key_file());
            Computer::joining(&env, &format!("race-c-{label}"), theirs).unwrap();
        });
    }
}

#[test]
fn a_second_change_replaces_the_first_everywhere() {
    both_backends(|env, label| {
        let mut a = Computer::first(&format!("twice-a-{label}"));
        a.push(&env).unwrap();
        let mut b = Computer::joining(&env, &format!("twice-b-{label}"), PASSPHRASE).unwrap();
        a.change(PASSPHRASE, NEW).unwrap();
        a.push(&env).unwrap();
        assert_eq!(b.pull(&env).unwrap(), KeyStatus::ChangedElsewhere);
        a.change(NEW, OTHER).unwrap();
        a.push(&env).unwrap();
        assert_only_record(&env, 3, &a.key_file());

        // B kept the first one, which it may still take over; the next sync
        // brings the second.
        b.change(PASSPHRASE, NEW).unwrap();
        assert_eq!(b.push(&env).unwrap(), KeyStatus::ChangedElsewhere);
        b.change(NEW, OTHER).unwrap();
        assert_eq!(b.push(&env).unwrap(), KeyStatus::Agreed);
        assert_only_record(&env, 3, &a.key_file());
        assert_eq!(b.key_file(), a.key_file());
    });
}

#[test]
fn a_change_made_right_after_taking_one_over_is_published() {
    const THIRD: &str = "a passphrase chosen after that";
    both_backends(|env, label| {
        let mut a = Computer::first(&format!("chain-a-{label}"));
        a.push(&env).unwrap();
        let mut b = Computer::joining(&env, &format!("chain-b-{label}"), PASSPHRASE).unwrap();
        a.change(PASSPHRASE, NEW).unwrap();
        a.push(&env).unwrap();
        assert_eq!(b.pull(&env).unwrap(), KeyStatus::ChangedElsewhere);

        // No sync tells B in between that it agrees with A.
        b.change(PASSPHRASE, NEW).unwrap();
        b.change(NEW, OTHER).unwrap();
        b.change(OTHER, THIRD).unwrap();
        assert!(b.opens_with(THIRD) && !b.opens_with(NEW));
        assert_eq!(b.status(&env).1, KeyStatus::Unpublished);
        assert_eq!(b.push(&env).unwrap(), KeyStatus::Agreed);
        assert_only_record(&env, 3, &b.key_file());

        assert_eq!(a.push(&env).unwrap(), KeyStatus::ChangedElsewhere);
        a.change(NEW, THIRD).unwrap();
        assert_eq!(a.push(&env).unwrap(), KeyStatus::Agreed);
        assert_eq!(a.key_file(), b.key_file());
    });
}

/// `zdrive remote remove` and a new sign-in start with an empty sync state.
#[test]
fn a_new_sign_in_still_publishes_an_earlier_passphrase_change() {
    both_backends(|env, label| {
        let mut a = Computer::first(&format!("fresh-a-{label}"));
        a.push(&env).unwrap();
        a.change(PASSPHRASE, NEW).unwrap();
        std::fs::remove_dir_all(a.paths.replica_state(&remote_name(), &a.canonical)).unwrap();
        assert_eq!(a.push(&env).unwrap(), KeyStatus::Agreed);
        assert_only_record(&env, 2, &a.key_file());
    });
}

#[test]
fn a_damaged_key_record_is_replaced_by_the_next_push() {
    both_backends(|env, label| {
        let a = Computer::first(&format!("damaged-key-a-{label}"));
        a.push(&env).unwrap();
        env.overwrite(&key_records(&env)[0], b"damaged");
        assert!(Computer::joining(&env, &format!("damaged-key-b-{label}"), PASSPHRASE).is_err());
        assert_eq!(a.push(&env).unwrap(), KeyStatus::Agreed);
        assert!(
            key_records(&env)
                .iter()
                .any(|file| file.name.contains("-0000000002-"))
        );
        Computer::joining(&env, &format!("damaged-key-c-{label}"), PASSPHRASE).unwrap();
    });
}

#[test]
fn an_interrupted_key_publication_is_finished_by_the_next_push() {
    for fault in [
        KeyFault::RefuseUpload,
        KeyFault::LoseUploadReply,
        KeyFault::RefuseDelete,
    ] {
        both_backends(|env, label| {
            let label = format!("{label}-{fault:?}");
            let mut a = Computer::first(&format!("cut-a-{label}"));
            a.push(&env).unwrap();
            let mut b = Computer::joining(&env, &format!("cut-b-{label}"), PASSPHRASE).unwrap();
            a.change(PASSPHRASE, NEW).unwrap();
            *env.key_fault.lock().unwrap() = Some(fault);
            let cut = a.push(&env);
            // A record is always there to download with one of the two.
            assert!(!key_records(&env).is_empty());
            let passphrase = if fault == KeyFault::RefuseUpload {
                assert!(cut.is_err());
                PASSPHRASE
            } else {
                NEW
            };
            Computer::joining(&env, &format!("cut-c-{label}"), passphrase).unwrap();
            // The other computer never takes the interruption for a change of
            // its own.
            b.pull(&env).unwrap();
            assert!(b.opens_with(PASSPHRASE));

            *env.key_fault.lock().unwrap() = None;
            assert_eq!(a.push(&env).unwrap(), KeyStatus::Agreed);
            assert_only_record(&env, 2, &a.key_file());
            assert_eq!(b.pull(&env).unwrap(), KeyStatus::ChangedElsewhere);
            b.change(PASSPHRASE, NEW).unwrap();
            assert_eq!(b.push(&env).unwrap(), KeyStatus::Agreed);
        });
    }
}

#[test]
fn a_lagging_listing_never_brings_the_old_passphrase_back() {
    both_backends(|env, label| {
        let mut a = Computer::first(&format!("lag-a-{label}"));
        a.push(&env).unwrap();
        let mut b = Computer::joining(&env, &format!("lag-b-{label}"), PASSPHRASE).unwrap();
        a.change(PASSPHRASE, NEW).unwrap();
        a.push(&env).unwrap();
        b.pull(&env).unwrap();

        env.unlisted.hide(&key_records(&env));
        assert_eq!(a.push(&env).unwrap(), KeyStatus::Agreed);
        assert_eq!(a.status(&env).1, KeyStatus::Agreed);
        assert_eq!(b.push(&env).unwrap(), KeyStatus::ChangedElsewhere);
        assert!(Computer::joining(&env, &format!("lag-c-{label}"), NEW).is_err());
        env.unlisted.clear();
        assert_only_record(&env, 2, &a.key_file());
        Computer::joining(&env, &format!("lag-d-{label}"), NEW).unwrap();
    });
}

#[test]
fn a_first_pull_interrupted_by_the_change_resumes_with_the_new_passphrase() {
    both_backends(|env, label| {
        let mut a = Computer::first(&format!("resume-a-{label}"));
        a.push(&env).unwrap();
        let pack = env.list_packs().remove(0);
        let content = env
            .provider
            .download_bytes(&pack, pack.size.unwrap())
            .unwrap();
        env.overwrite(&pack, &content[..content.len() - 1]);

        let dir = TestDir::new(&format!("resume-b-{label}"));
        let base = dir.path().join("store");
        std::fs::create_dir(&base).unwrap();
        let pull = |passphrase: &str| {
            let found = sync::remote_key(&env.remote())?;
            let key = KeyFile::parse(&found.bytes)
                .unwrap()
                .unlock(passphrase)
                .map_err(|error| RemoteError::Auth(error.to_string()))?;
            let mut state = RemoteState::open(&dir.path().join("first"), &env.folder).unwrap();
            sync::bootstrap(&env.remote(), &base, "b", &key, &found, &mut state)?;
            Ok(key)
        };
        pull(PASSPHRASE).unwrap_err();
        assert!(sync::bootstrap_pending(&base).unwrap());

        a.change(PASSPHRASE, NEW).unwrap();
        a.push(&env).unwrap();
        env.overwrite(&pack, &content);
        assert!(matches!(pull(PASSPHRASE), Err(RemoteError::Auth(_))));
        assert!(sync::bootstrap_pending(&base).unwrap());
        let key = pull(NEW).unwrap();
        assert!(!sync::bootstrap_pending(&base).unwrap());
        assert_eq!(std::fs::read(base.join("_kdf.json")).unwrap(), a.key_file());
        assert_eq!(Store::open(dir, &key).contents(), a.store.contents());
    });
}

#[test]
fn garbage_collection_works_across_a_passphrase_change() {
    both_backends(|env, label| {
        let mut a = Computer::first(&format!("key-gc-a-{label}"));
        a.push(&env).unwrap();
        let mut b = Computer::joining(&env, &format!("key-gc-b-{label}"), PASSPHRASE).unwrap();
        a.change(PASSPHRASE, NEW).unwrap();
        a.push(&env).unwrap();
        // B still uses the old passphrase and cleans up the shared folder.
        let options = GcOptions {
            apply: true,
            confirm_no_active_writers: true,
            ..GcOptions::default()
        };
        super::gc::run(
            &env.remote(),
            &b.store.key,
            &b.paths.remote_state(&remote_name()),
            None,
            Some(&mut b.state(&env)),
            options,
        )
        .unwrap();
        assert_only_record(&env, 2, &a.key_file());
        a.store.write("later.txt", content(4, 2_000));
        assert_eq!(a.push(&env).unwrap(), KeyStatus::Agreed);
        assert_eq!(b.pull(&env).unwrap(), KeyStatus::ChangedElsewhere);
        assert_eq!(b.store.contents(), a.store.contents());
    });
}

#[test]
fn an_older_remote_is_refused_without_a_change() {
    both_backends(|env, label| {
        let a = Computer::first(&format!("old-remote-{label}"));
        let marker = format!(
            r#"{{"format":"zerotrust-drive-remote","remote_format_version":1,"store_format_version":2,"packs_folder_id":"p","roots_folder_id":"r","leases_folder_id":"l","kdf_sha256":"{}"}}"#,
            "0".repeat(64)
        );
        let id = env.provider.reserve_ids(1).unwrap().remove(0);
        let marker_id = env
            .provider
            .created_id(&env.folder, MARKER_NAME, &id)
            .unwrap();
        env.provider
            .upload_small(
                &env.folder,
                MARKER_NAME,
                &marker_id,
                marker.as_bytes(),
                &Default::default(),
            )
            .unwrap();
        let snapshot = || -> Vec<(String, Vec<u8>)> {
            let mut files: Vec<_> = env
                .provider
                .list(&env.folder)
                .unwrap()
                .iter()
                .map(|file| {
                    let bytes = env.provider.download_bytes(file, 1 << 16).unwrap();
                    (file.name.clone(), bytes)
                })
                .collect();
            files.sort();
            files
        };
        let before = snapshot();
        // State of version 0.27 for the same remote and store.
        let old_state = a
            .paths
            .remote_state(&remote_name())
            .join("0011223344556677");
        std::fs::create_dir_all(&old_state).unwrap();
        std::fs::write(old_state.join("state.json"), b"{\"version\":1}").unwrap();

        for refused in [
            a.push(&env).map(|_| ()),
            Computer::joining(&env, &format!("old-remote-new-{label}"), PASSPHRASE).map(|_| ()),
        ] {
            let Err(RemoteError::Format(message)) = refused else {
                panic!("{refused:?}");
            };
            assert!(message.contains("zdrive remote auth"), "{message}");
        }
        assert_eq!(snapshot(), before);
        assert_eq!(
            std::fs::read(old_state.join("state.json")).unwrap(),
            b"{\"version\":1}"
        );
    });
}
