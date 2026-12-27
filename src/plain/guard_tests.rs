// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! The guards that keep a plain sync from emptying Drive, parked items and
//! a stop during a long cycle, against the in-process fake Drive.

use std::cell::RefCell;
use std::time::Duration;

use super::engine::watch_with_grace;
use super::tests::{Env, Replica, assert_converged, assert_quiet, tree};
use super::{CycleReport, local, state, sync_once};
use crate::refusal::Class;
use crate::remote::fake::{Fault, Op, ROOT_ID};
use crate::remote::gdrive::FOLDER_MIME;

/// `count` synced top-level files `fNNN.txt`.
fn synced_files(env: &Env, replica: &Replica, count: usize) {
    for n in 0..count {
        replica.write(&format!("f{n:03}.txt"), format!("file {n}").as_bytes());
    }
    replica.sync(&env.drive);
}

fn remove(replica: &Replica, range: std::ops::Range<usize>) {
    for n in range {
        std::fs::remove_file(replica.path(&format!("f{n:03}.txt"))).expect("remove a file");
    }
}

/// One cycle with `--allow-deletions allowed`.
fn sync_allowing(env: &Env, replica: &Replica, allowed: u64) -> CycleReport {
    let mut options = replica.options.clone();
    options.allow_deletions = Some(allowed);
    sync_once(&env.drive, &options).expect("sync")
}

fn reason(report: &CycleReport) -> &str {
    report.held_reason.as_deref().unwrap_or_default()
}

fn local_reason(report: &CycleReport) -> &str {
    report.held_local_reason.as_deref().unwrap_or_default()
}

#[test]
fn an_emptied_local_folder_bins_nothing_until_allowed() {
    let env = Env::new();
    let replica = env.replica("emptied");
    synced_files(&env, &replica, 12);
    let before = env.remote();
    remove(&replica, 0..12);

    let read_state = || -> serde_json::Value {
        serde_json::from_slice(&std::fs::read(&replica.options.state_file).expect("read the state"))
            .expect("json")
    };

    let report = replica.sync(&env.drive);
    assert_eq!((report.held_deletions, report.remote_trashed), (12, 0));
    assert!(
        reason(&report).contains("every synced item is missing"),
        "{report:?}"
    );
    assert_eq!(env.remote(), before);
    let held_state = read_state();
    assert_eq!(held_state["held"]["count"], 12);
    assert!(
        held_state["held"]["reason"]
            .as_str()
            .unwrap()
            .contains("every synced item is missing")
    );
    let since = held_state["held"]["since"].as_i64().unwrap();
    assert!(since > 0);
    // Held on every cycle, never applied by itself, and `since` stays the same.
    assert_eq!(replica.sync(&env.drive).held_deletions, 12);
    assert_eq!(env.fake.count(Op::Patch), 0);
    let second_state = read_state();
    assert_eq!(second_state["held"]["count"], 12);
    assert_eq!(second_state["held"]["since"].as_i64(), Some(since));

    // Fewer than the missing items are not a review of them.
    assert_eq!(sync_allowing(&env, &replica, 11).held_deletions, 12);
    let report = sync_allowing(&env, &replica, 12);
    assert_eq!((report.held_deletions, report.remote_trashed), (0, 12));
    assert_eq!(env.remote(), tree(&[]));
    assert!(
        read_state().get("held").is_none(),
        "held is cleared once deletions are applied"
    );
    assert_converged(&env.fake, &env.drive, &replica);
}

#[test]
fn a_near_total_deletion_in_a_small_index_is_held_until_allowed() {
    let env = Env::new();
    let replica = env.replica("near-total");
    synced_files(&env, &replica, 50);
    remove(&replica, 0..49);

    let report = replica.sync(&env.drive);
    assert_eq!((report.held_deletions, report.remote_trashed), (49, 0));
    assert!(reason(&report).contains("49 of 50"), "{report:?}");
    assert_eq!(env.remote().len(), 50);

    let report = sync_allowing(&env, &replica, 49);
    assert_eq!((report.held_deletions, report.remote_trashed), (0, 49));
    assert_eq!(env.remote().len(), 1);
    assert_converged(&env.fake, &env.drive, &replica);

    // Boundary at ALL_GONE_MIN (10): 8 of 10 (80%) proceeds, 9 of 10 (90%) holds.
    let env_small = Env::new();
    let small = env_small.replica("small-boundary");
    synced_files(&env_small, &small, 10);
    remove(&small, 0..8);
    let report = small.sync(&env_small.drive);
    assert_eq!((report.held_deletions, report.remote_trashed), (0, 8));

    let env_ninety = Env::new();
    let ninety = env_ninety.replica("ninety-boundary");
    synced_files(&env_ninety, &ninety, 10);
    remove(&ninety, 0..9);
    let report = ninety.sync(&env_ninety.drive);
    assert_eq!((report.held_deletions, report.remote_trashed), (9, 0));
    assert!(reason(&report).contains("9 of 10"), "{report:?}");
}

#[test]
fn held_state_survives_aborted_cycles() {
    let env = Env::new();
    let replica = env.replica("held-aborted");
    synced_files(&env, &replica, 10);
    remove(&replica, 0..10);

    let report = replica.sync(&env.drive);
    assert_eq!(report.held_deletions, 10);
    let state_file = &replica.options.state_file;
    let read_state = || -> serde_json::Value {
        serde_json::from_slice(&std::fs::read(state_file).expect("read")).expect("json")
    };
    let before = read_state();
    assert_eq!(before["held"]["count"], 10);

    // An aborted cycle leaves the previously recorded `held` field intact
    // (two 401s exhaust the single token-refresh retry and abort the cycle).
    for _ in 0..2 {
        env.fake.fault(
            Op::Changes,
            crate::remote::fake::Fault::Status(401, "authError"),
        );
    }
    assert!(replica.try_sync(&env.drive).is_err());
    assert_eq!(read_state()["held"], before["held"]);

    let report = sync_allowing(&env, &replica, 10);
    assert_eq!((report.held_deletions, report.remote_trashed), (0, 10));
    assert!(read_state().get("held").is_none());
}

#[test]
fn a_watch_cycle_records_held_deletions_once_without_rewriting_identical_cycles() {
    use std::cell::Cell;
    use std::os::unix::fs::MetadataExt;

    let env = Env::new();
    let replica = env.replica("watch-held");
    synced_files(&env, &replica, 12);
    remove(&replica, 0..12);

    let paths = crate::remote::config::Paths {
        config: replica.options.state_file.parent().unwrap().join("config"),
        state: replica.options.state_file.parent().unwrap().join("state"),
        data: replica.options.state_file.parent().unwrap().join("data"),
    };
    let rerun = crate::plain::cli::rerun_command("emptied", replica.root());
    let mut recorder =
        crate::service::cycle::CycleRecorder::new(paths.clone(), "emptied".to_string(), rerun);
    let cycle_file = recorder.path();

    let cycles = Cell::new(0u32);
    let writes = Cell::new(0u32);
    let first_ino = Cell::new(0u64);
    watch_with_grace(
        &env.drive,
        &replica.options,
        Duration::from_millis(10),
        Duration::from_secs(5),
        &|| cycles.get() >= 1,
        &mut |result| {
            let wrote = recorder.record(result).expect("record cycle");
            if wrote {
                writes.set(writes.get() + 1);
            }
            cycles.set(cycles.get() + 1);
            if cycles.get() == 1 {
                first_ino.set(std::fs::metadata(&cycle_file).expect("stat").ino());
            }
        },
    )
    .expect("watch");

    // Loop runs cycle 1, then stop() triggers the final cycle (cycle 2).
    assert_eq!(cycles.get(), 2, "expected two identical watch cycles");
    assert_eq!(writes.get(), 1, "identical second cycle must not rewrite");
    assert_eq!(
        std::fs::metadata(&cycle_file).expect("stat").ino(),
        first_ino.get(),
        "atomic rename would have replaced the inode"
    );
    let stored = crate::service::cycle::read(&paths, "emptied")
        .unwrap()
        .expect("cycle record written");
    assert!(stored.ok);
    assert_eq!(stored.held_deletions, 12);
    assert!(
        stored
            .held_reason
            .as_deref()
            .unwrap_or_default()
            .contains("every synced item is missing")
    );
    assert!(
        stored
            .held_advice()
            .unwrap()
            .contains("--remote emptied --dir")
    );
}

#[test]
fn a_mass_deletion_is_held_but_a_few_deletions_are_not() {
    let env = Env::new();
    let replica = env.replica("mass");
    synced_files(&env, &replica, 100);
    remove(&replica, 0..5);
    let report = replica.sync(&env.drive);
    assert_eq!((report.held_deletions, report.remote_trashed), (0, 5));

    remove(&replica, 5..65);
    let report = replica.sync(&env.drive);
    assert_eq!((report.held_deletions, report.remote_trashed), (60, 0));
    assert!(
        reason(&report).contains("60 of 95 synced items are missing at once"),
        "{report:?}"
    );
    assert_eq!(env.remote().len(), 95);
}

#[test]
fn a_big_folder_may_go_when_it_is_a_small_part_of_the_index() {
    let env = Env::new();
    let replica = env.replica("big-folder");
    for n in 0..60 {
        replica.write(&format!("big/b{n:02}.txt"), b"big");
    }
    synced_files(&env, &replica, 600);
    // 61 synced items (the folder counts with its contents) of 661.
    std::fs::remove_dir_all(replica.path("big")).expect("remove the folder");
    let report = replica.sync(&env.drive);
    assert_eq!((report.held_deletions, report.remote_trashed), (0, 1));
    assert_eq!(env.remote().len(), 600);
}

#[test]
fn a_folder_without_its_root_id_holds_every_deletion() {
    let env = Env::new();
    let replica = env.replica("root-id");
    synced_files(&env, &replica, 3);
    let marker = replica.path(local::ROOT_ID_FILE);
    let first = std::fs::read_to_string(&marker).expect("the root id is written");

    // Nothing is missing, so a lost root id is simply written again.
    std::fs::remove_file(&marker).expect("remove the root id");
    assert_quiet(&replica.sync(&env.drive));
    let second = std::fs::read_to_string(&marker).expect("written again");
    assert_ne!(second, first);

    // With an item missing the folder may be another one: nothing is binned.
    std::fs::remove_file(&marker).expect("remove the root id");
    remove(&replica, 0..1);
    let report = replica.sync(&env.drive);
    assert_eq!((report.held_deletions, report.remote_trashed), (1, 0));
    assert!(
        reason(&report).contains("it has no .zdrive-root-id"),
        "{report:?}"
    );
    assert!(!marker.exists());
    std::fs::write(&marker, "someone else\n").expect("a foreign root id");
    let report = replica.sync(&env.drive);
    assert!(
        reason(&report).contains("belongs to another sync"),
        "{report:?}"
    );
    assert_eq!(env.remote().len(), 3);

    // A reviewed run binds the folder again and applies the deletion.
    let report = sync_allowing(&env, &replica, 1);
    assert_eq!(report.remote_trashed, 1);
    let bound = std::fs::read_to_string(&marker).expect("bound again");
    assert_ne!(bound.trim(), "someone else");
    assert_converged(&env.fake, &env.drive, &replica);
}

#[test]
fn an_index_of_another_version_is_refused_until_the_operator_acts() {
    let env = Env::new();
    let replica = env.replica("version");
    synced_files(&env, &replica, 2);
    let state_file = &replica.options.state_file;
    let mut index: serde_json::Value =
        serde_json::from_slice(&std::fs::read(state_file).expect("read")).expect("json");
    for (version, says) in [(1, "upgrade-settings.rs"), (3, "upgrade zdrive")] {
        index["version"] = version.into();
        let bytes = serde_json::to_vec(&index).expect("encode");
        std::fs::write(state_file, &bytes).expect("write");
        let error = replica.try_sync(&env.drive).unwrap_err();
        assert!(error.contains(says), "{error}");
        // Classed, so a service stops instead of starting again and again.
        let failure = state::open(&replica.options).expect_err("refused");
        assert_eq!(failure.class, Some(Class::Store));
        assert_eq!(std::fs::read(state_file).expect("read"), bytes);
    }
}

#[test]
fn an_upgraded_index_binds_its_folder_only_while_nothing_is_missing() {
    // As upgrade-settings.rs leaves an index of 0.18: without a root id.
    let env = Env::new();
    for missing in [false, true] {
        let replica = env.replica(if missing { "unbound" } else { "bound" });
        synced_files(&env, &replica, 2);
        let state_file = &replica.options.state_file;
        let mut index: serde_json::Value =
            serde_json::from_slice(&std::fs::read(state_file).expect("read")).expect("json");
        index.as_object_mut().expect("object").remove("root_id");
        std::fs::write(state_file, serde_json::to_vec(&index).expect("encode")).expect("write");
        std::fs::remove_file(replica.path(local::ROOT_ID_FILE)).expect("remove the root id");
        if missing {
            remove(&replica, 0..1);
        }
        let report = replica.sync(&env.drive);
        let held = u64::from(missing);
        assert_eq!((report.held_deletions, report.remote_trashed), (held, 0));
        let bound = local::read_root_id(replica.root()).expect("read the root id");
        assert_eq!(bound.is_some(), !missing);
        if missing {
            assert_eq!(sync_allowing(&env, &replica, 1).remote_trashed, 1);
        }
    }
}

#[test]
fn a_drive_folder_holding_unsynced_items_is_kept() {
    let env = Env::new();
    let replica = env.replica("kept");
    replica.write("docs/a.txt", b"a");
    replica.write("docs/sub/b.txt", b"b");
    replica.sync(&env.drive);
    let docs = env.id("docs");
    let sub = env.id("docs/sub");
    env.fake.insert(
        &docs,
        "Notes",
        Some("application/vnd.google-apps.document"),
        b"",
    );
    assert_eq!(replica.sync(&env.drive).skipped_special, 1);

    std::fs::remove_dir_all(replica.path("docs")).expect("remove the folder");
    let report = replica.sync(&env.drive);
    // a.txt one by one, docs/sub in one step; docs stays for its document.
    assert_eq!((report.remote_trashed, report.kept_folders), (2, 1));
    let files = env.fake.files();
    let live = |id: &str| files.iter().any(|file| file.id == id && !file.trashed);
    assert!(live(&docs));
    assert!(!live(&sub));
    let left: Vec<String> = env
        .fake
        .children(&docs)
        .into_iter()
        .filter(|child| !child.trashed)
        .map(|child| child.name)
        .collect();
    assert_eq!(left, ["Notes"]);
    assert_quiet(&replica.sync(&env.drive));
    assert!(!replica.path("docs").exists());
}

#[test]
fn a_download_drive_refuses_is_parked_until_a_new_version() {
    let env = Env::new();
    let replica = env.replica("parked-download");
    let locked = env.remote_file("", "locked.txt", b"no download");
    env.fake.set_capabilities(&locked, true, true, false);
    let report = replica.try_sync(&env.drive).expect("sync");
    assert_eq!(report.parked, 1);
    assert!(
        report
            .errors
            .iter()
            .any(|error| error.contains("locked.txt is not downloaded")),
        "{report:?}"
    );
    // Parked: later cycles neither ask Drive again nor report it.
    assert_eq!(replica.sync(&env.drive).parked, 0);
    assert_eq!(env.fake.count(Op::Media), 0);

    env.fake.set_capabilities(&locked, true, true, true);
    env.fake.update_foreign(&locked, b"now allowed");
    let report = replica.sync(&env.drive);
    assert_eq!(report.downloaded, 1);
    assert_eq!(replica.read("locked.txt"), b"now allowed");
}

#[test]
fn an_edit_or_deletion_drive_refuses_is_parked() {
    let env = Env::new();
    let replica = env.replica("parked-push");
    replica.write("theirs.txt", b"v1");
    replica.write("gone.txt", b"gone");
    replica.sync(&env.drive);
    let theirs = env.id("theirs.txt");
    let gone = env.id("gone.txt");
    env.fake.set_capabilities(&theirs, false, true, true);
    env.fake.set_capabilities(&gone, true, false, true);
    let patches = env.fake.count(Op::Patch);

    replica.write("theirs.txt", b"v2 here");
    std::fs::remove_file(replica.path("gone.txt")).expect("remove a file");
    let report = replica.try_sync(&env.drive).expect("sync");
    assert_eq!((report.parked, report.errors.len()), (2, 2), "{report:?}");
    let uploads = env.fake.count(Op::UpdateMedia) + env.fake.count(Op::UpdateSession);
    assert_eq!(uploads, 0);
    assert_eq!(env.fake.count(Op::Patch), patches);
    let report = replica.sync(&env.drive);
    assert_eq!(report.parked, 0);
    let files = env.fake.files();
    let file = |id: &str| files.iter().find(|file| file.id == id).expect("on Drive");
    assert_eq!(file(&theirs).content, b"v1");
    assert!(!file(&gone).trashed);
}

#[test]
fn a_stop_ends_a_long_cycle_after_its_grace_and_keeps_the_work() {
    let env = Env::new();
    let replica = env.replica("stop");
    for n in 0..30 {
        env.remote_file("", &format!("r{n:02}.txt"), b"remote");
    }
    let results: RefCell<Vec<Result<CycleReport, String>>> = RefCell::new(Vec::new());
    watch_with_grace(
        &env.drive,
        &replica.options,
        Duration::from_millis(10),
        Duration::ZERO,
        &|| true,
        &mut |result| results.borrow_mut().push(result.clone()),
    )
    .expect("watch");
    let results = results.into_inner();
    assert_eq!(results.len(), 1, "no final cycle after an overdue stop");
    let error = results[0].as_ref().unwrap_err();
    assert!(
        error.contains("stopped before the cycle finished"),
        "{error}"
    );
    assert_eq!(replica.tree().len(), 1, "the first download is kept");

    replica.sync(&env.drive);
    assert_eq!(replica.tree().len(), 30);
    assert_converged(&env.fake, &env.drive, &replica);
}

#[test]
fn a_remote_mass_deletion_holds_local_removals_until_allowed_and_surfaces_in_doctor() {
    use crate::remote::config::{ClientKind, Issuer, Paths, RemoteConfig, RemoteName};

    let env = Env::new();
    let mut replica = env.replica("remote-mass");
    let base = replica
        .options
        .state_file
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let paths = Paths {
        config: base.join("config/zerotrust-drive"),
        state: base.join("state/zerotrust-drive"),
        data: base.join("data/zerotrust-drive"),
    };
    let remote_name = RemoteName::parse("photos").unwrap();
    RemoteConfig::plain(
        &remote_name,
        "owner@example.com",
        &env.folder,
        "My Drive/Plain",
        &Issuer::bundled(ClientKind::BundledDesktop),
    )
    .save(&paths)
    .unwrap();
    crate::remote::write_private_file(&paths.remote_token(&remote_name), b"refresh-token").unwrap();
    replica.options.state_file = crate::plain::cli::state_file(&paths, &remote_name);

    synced_files(&env, &replica, 100);
    // A small remote deletion (5 of 100) proceeds directly to the local trash.
    for n in 0..5 {
        let id = env.id(&format!("f{n:03}.txt"));
        env.fake.delete_foreign(&id);
    }
    let report = replica.sync(&env.drive);
    assert_eq!((report.held_local_removals, report.local_trashed), (0, 5));
    assert_eq!(replica.tree().len(), 95);
    assert_eq!(replica.trash().len(), 5);

    // Deleting 60 of the remaining 95 files on Drive triggers the pull guard.
    let mut deleted_ids = Vec::new();
    for n in 5..65 {
        let id = env.id(&format!("f{n:03}.txt"));
        env.fake.delete_foreign(&id);
        deleted_ids.push(id);
    }

    let read_state = || -> serde_json::Value {
        serde_json::from_slice(&std::fs::read(&replica.options.state_file).expect("read the state"))
            .expect("json")
    };

    let report = replica.sync(&env.drive);
    assert_eq!(
        (
            report.held_local_removals,
            report.local_trashed,
            report.held_deletions
        ),
        (60, 0, 0),
        "{report:?}"
    );
    assert!(
        local_reason(&report).contains("60 of 95 synced items were removed on Drive at once"),
        "{report:?}"
    );
    assert_eq!(replica.tree().len(), 95, "all local files must remain");
    assert_eq!(replica.trash().len(), 5, "no held file moved to trash");

    let held_state = read_state();
    assert_eq!(held_state["held"]["count"], 0);
    assert_eq!(held_state["held"]["local_removals"], 60);
    assert!(
        held_state["held"]["local_reason"]
            .as_str()
            .unwrap()
            .contains("60 of 95 synced items were removed on Drive at once")
    );
    let since = held_state["held"]["since"].as_i64().unwrap();
    assert!(since > 0);
    let retry: Vec<String> = held_state["retry"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    for id in &deleted_ids {
        assert!(retry.contains(id), "missing held id {id} from state.retry");
    }

    // Visible in `zdrive doctor` text, JSON, and advice note.
    let (doc_text, doc_json) = crate::doctor::plain_report_for_tests(&paths);
    assert!(
        doc_text.contains("60 local removal(s) held since "),
        "{doc_text}"
    );
    assert!(
        doc_text.contains("removed on Drive were NOT moved to the local trash")
            && doc_text.contains("--allow-deletions 60"),
        "{doc_text}"
    );
    assert_eq!(doc_json["remotes"][0]["held_local_removals"], 60);
    assert!(doc_json["remotes"][0].get("held_deletions").is_none());

    // Held on every subsequent cycle until allowed, preserving `since`.
    let again = replica.sync(&env.drive);
    assert_eq!((again.held_local_removals, again.local_trashed), (60, 0));
    assert_eq!(replica.tree().len(), 95);
    assert_eq!(read_state()["held"]["since"].as_i64(), Some(since));

    // Fewer than the held count does not release them.
    let too_low = sync_allowing(&env, &replica, 59);
    assert_eq!(
        (too_low.held_local_removals, too_low.local_trashed),
        (60, 0)
    );
    assert_eq!(replica.tree().len(), 95);

    // Passing `--allow-deletions 60` applies them to the local trash and clears `held`.
    let released = sync_allowing(&env, &replica, 60);
    assert_eq!(
        (released.held_local_removals, released.local_trashed),
        (0, 60)
    );
    assert_eq!(replica.tree().len(), 35);
    assert_eq!(replica.trash().len(), 65);
    let after_state = read_state();
    assert!(
        after_state.get("held").is_none(),
        "held is cleared once local removals are applied"
    );
    assert!(after_state["retry"].as_array().unwrap().is_empty());

    let (doc_text_after, doc_json_after) = crate::doctor::plain_report_for_tests(&paths);
    assert!(!doc_text_after.contains("local removal(s) held"));
    assert!(
        doc_json_after["remotes"][0]
            .get("held_local_removals")
            .is_none()
    );
    assert_converged(&env.fake, &env.drive, &replica);
}

#[test]
fn a_remote_folder_moved_outside_holds_its_subtree_and_clears_if_restored() {
    let env = Env::new();
    let replica = env.replica("remote-folder-move");
    for n in 0..60 {
        replica.write(&format!("shared/s{n:02}.txt"), format!("s{n}").as_bytes());
    }
    synced_files(&env, &replica, 10);
    let shared_id = env.id("shared");

    // Moving `shared` out of the synced folder on Drive emits a single change
    // for the folder, which would otherwise trash all 60 local files inside it.
    env.fake.move_foreign(&shared_id, ROOT_ID);
    let report = replica.sync(&env.drive);
    assert_eq!((report.held_local_removals, report.local_trashed), (61, 0));
    assert!(
        local_reason(&report).contains("61 of 71 synced items were removed on Drive at once"),
        "{report:?}"
    );
    assert_eq!(replica.tree().len(), 71);
    assert!(replica.trash().is_empty());

    // Still held on the next cycle without `--allow-deletions`.
    assert_eq!(replica.sync(&env.drive).held_local_removals, 61);

    // Moving the folder back clears the hold automatically without trashing anything.
    env.fake.move_foreign(&shared_id, &env.folder);
    let restored = replica.sync(&env.drive);
    assert_eq!(
        (restored.held_local_removals, restored.local_trashed),
        (0, 0)
    );
    assert_eq!(replica.tree().len(), 71);
    assert!(replica.trash().is_empty());
    assert_converged(&env.fake, &env.drive, &replica);

    // Trashing the folder on Drive holds again, then `--allow-deletions 61` applies it.
    env.fake.trash_foreign(&shared_id, true);
    let held = replica.sync(&env.drive);
    assert_eq!((held.held_local_removals, held.local_trashed), (61, 0));
    let applied = sync_allowing(&env, &replica, 61);
    assert_eq!(
        (applied.held_local_removals, applied.local_trashed),
        (0, 61)
    );
    assert!(!replica.path("shared").exists());
    assert_eq!(replica.trash().len(), 60);
    assert_converged(&env.fake, &env.drive, &replica);
}

#[test]
fn an_expired_token_empty_relisting_and_small_index_ratio_hold_local_removals() {
    let env = Env::new();
    let replica = env.replica("expired-relist");
    synced_files(&env, &replica, 12);

    // Emptying Drive + refusing the saved changes token forces a full
    // relisting that returns empty, turning every indexed item into a removal.
    for n in 0..12 {
        let id = env.id(&format!("f{n:03}.txt"));
        env.fake.delete_foreign(&id);
    }
    env.fake.fault(Op::Changes, Fault::Status(410, "invalid"));

    let report = replica.try_sync(&env.drive).expect("sync");
    assert!(
        report
            .errors
            .iter()
            .any(|error| error.contains("listing the whole folder again")),
        "{report:?}"
    );
    assert_eq!((report.held_local_removals, report.local_trashed), (12, 0));
    assert!(
        local_reason(&report).contains("every synced item is gone on Drive"),
        "{report:?}"
    );
    assert_eq!(replica.tree().len(), 12);
    assert!(replica.trash().is_empty());

    let state_json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&replica.options.state_file).unwrap()).unwrap();
    assert_eq!(state_json["held"]["local_removals"], 12);

    // Next cycle retries the queued ids over a valid changes token and keeps holding.
    let next = replica.sync(&env.drive);
    assert_eq!((next.held_local_removals, next.local_trashed), (12, 0));
    assert_eq!(replica.tree().len(), 12);

    // Allowing 12 moves all 12 files to the local trash and clears `held`.
    let applied = sync_allowing(&env, &replica, 12);
    assert_eq!(
        (applied.held_local_removals, applied.local_trashed),
        (0, 12)
    );
    assert_eq!(replica.tree(), tree(&[]));
    assert_eq!(replica.trash().len(), 12);
    assert_converged(&env.fake, &env.drive, &replica);

    // Boundary at ALL_GONE_MIN (10): 8 of 10 (80%) proceeds, 9 of 10 (90%) holds.
    let env_small = Env::new();
    let small = env_small.replica("remote-small-boundary");
    synced_files(&env_small, &small, 10);
    for n in 0..8 {
        let id = env_small.id(&format!("f{n:03}.txt"));
        env_small.fake.delete_foreign(&id);
    }
    let report = small.sync(&env_small.drive);
    assert_eq!((report.held_local_removals, report.local_trashed), (0, 8));

    let env_ninety = Env::new();
    let ninety = env_ninety.replica("remote-ninety-boundary");
    synced_files(&env_ninety, &ninety, 10);
    for n in 0..9 {
        let id = env_ninety.id(&format!("f{n:03}.txt"));
        env_ninety.fake.delete_foreign(&id);
    }
    let report = ninety.sync(&env_ninety.drive);
    assert_eq!((report.held_local_removals, report.local_trashed), (9, 0));
    assert!(local_reason(&report).contains("9 of 10"), "{report:?}");

    // A big remote folder that is under 10% of the index proceeds unheld.
    let env_big = Env::new();
    let big = env_big.replica("remote-big-folder");
    for n in 0..60 {
        big.write(&format!("big/b{n:02}.txt"), b"big");
    }
    synced_files(&env_big, &big, 600);
    let big_id = env_big.id("big");
    env_big.fake.trash_foreign(&big_id, true);
    let report = big.sync(&env_big.drive);
    assert_eq!((report.held_local_removals, report.local_trashed), (0, 61));
    assert_eq!(big.tree().len(), 600);
}

#[test]
fn mirror_excluded_store_and_ignored_removals_are_never_held() {
    let env = Env::mirror();
    let fake = &env.fake;
    for n in 0..5 {
        fake.insert(ROOT_ID, &format!("keep{n}.txt"), None, b"keep");
    }
    let later = fake.insert(ROOT_ID, "Later", Some(FOLDER_MIME), b"");
    for n in 0..60 {
        fake.insert(&later, &format!("f{n:02}.zpk"), None, b"blob");
    }
    let replica = env.mirror_replica("mirror-excl");
    replica.sync(&env.drive);
    assert_eq!(replica.tree().len(), 66);

    // Turning `Later` into an encrypted store excludes 61 of 66 items (> 50
    // and > 90%), yet must never trigger the mass-removal hold.
    fake.insert(&later, "zdrive-remote.json", None, b"{}");
    let report = replica.sync(&env.drive);
    assert_eq!((report.held_local_removals, report.local_trashed), (0, 61));
    assert!(!replica.path("Later").exists());
    assert_eq!(replica.tree().len(), 5);
    assert_eq!(replica.trash().len(), 60);
    let state_json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&replica.options.state_file).unwrap()).unwrap();
    assert!(state_json.get("held").is_none());
    assert_quiet(&replica.sync(&env.drive));

    // Same exclusion during an expired-token full relisting must not hold either.
    let later_full = fake.insert(ROOT_ID, "LaterFull", Some(FOLDER_MIME), b"");
    for n in 0..60 {
        fake.insert(&later_full, &format!("g{n:02}.zpk"), None, b"blob");
    }
    replica.sync(&env.drive);
    assert_eq!(replica.tree().len(), 66);
    fake.insert(&later_full, "zdrive-remote.json", None, b"{}");
    fake.fault(Op::Changes, Fault::Status(410, "invalid"));
    let report = replica.try_sync(&env.drive).expect("sync");
    assert_eq!((report.held_local_removals, report.local_trashed), (0, 61));
    assert!(!replica.path("LaterFull").exists());
    assert_eq!(replica.tree().len(), 5);
    let state_json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&replica.options.state_file).unwrap()).unwrap();
    assert!(state_json.get("held").is_none());

    // Plain sync: renaming a large folder on Drive to an ignored name during a
    // full relisting is also an ignored-item removal, not a mass remote deletion.
    let plain_env = Env::new();
    let plain = plain_env.replica("ignored-folder-relist");
    for n in 0..60 {
        plain.write(&format!("docs/d{n:02}.txt"), b"doc");
    }
    synced_files(&plain_env, &plain, 5);
    let docs_id = plain_env.id("docs");
    plain_env.fake.rename_foreign(&docs_id, ".DS_Store");
    plain_env
        .fake
        .fault(Op::Changes, Fault::Status(410, "invalid"));
    let report = plain.try_sync(&plain_env.drive).expect("sync");
    assert_eq!((report.held_local_removals, report.local_trashed), (0, 61));
    assert!(!plain.path("docs").exists());
    assert_eq!(plain.tree().len(), 5);
}

#[test]
fn kind_replacement_of_large_folder_is_held_by_mass_deletion_guard() {
    let env = Env::new();
    let replica = env.replica("kind-replace-mass");
    for n in 0..60 {
        replica.write(
            &format!("photos/p{n:02}.jpg"),
            format!("photo-{n}").as_bytes(),
        );
    }
    // Keep 10 unrelated files so the hold exercises the mass-deletion guard
    // (61 of 71 synced items), not only the all-gone check.
    synced_files(&env, &replica, 10);
    let photos_id = env.id("photos");
    let photo_ids: Vec<String> = (0..60)
        .map(|n| env.id(&format!("photos/p{n:02}.jpg")))
        .collect();
    let before = env.remote();

    std::fs::remove_dir_all(replica.path("photos")).expect("remove photos folder");
    replica.write("photos", b"replacement file");

    let report = replica.sync(&env.drive);
    assert_eq!(
        (
            report.held_deletions,
            report.remote_trashed,
            report.uploaded
        ),
        (61, 0, 0),
        "{report:?}"
    );
    assert!(
        reason(&report).contains("61 of 71 synced items are missing at once"),
        "{report:?}"
    );
    assert_eq!(env.remote(), before);
    let files = env.fake.files();
    assert!(
        files
            .iter()
            .any(|file| file.id == photos_id && !file.trashed),
        "photos folder must remain untrashed on Drive"
    );
    for id in &photo_ids {
        assert!(
            files.iter().any(|file| file.id == *id && !file.trashed),
            "photo {id} must remain untrashed on Drive"
        );
    }

    // Fewer than 61 still holds everything.
    let too_low = sync_allowing(&env, &replica, 60);
    assert_eq!((too_low.held_deletions, too_low.remote_trashed), (61, 0));
    assert_eq!(env.remote(), before);

    // Allowing 61 bins the old folder on Drive and uploads the replacement file.
    let allowed = sync_allowing(&env, &replica, 61);
    assert_eq!(
        (
            allowed.held_deletions,
            allowed.remote_trashed,
            allowed.uploaded
        ),
        (0, 1, 1),
        "{allowed:?}"
    );
    let files_after = env.fake.files();
    assert!(
        files_after
            .iter()
            .any(|file| file.id == photos_id && file.trashed),
        "old photos folder must be trashed on Drive"
    );
    assert_eq!(
        env.remote().get("photos").and_then(|v| v.as_deref()),
        Some(&b"replacement file"[..])
    );
    assert_converged(&env.fake, &env.drive, &replica);
}

#[test]
fn kind_replacement_is_held_while_root_id_is_missing() {
    // Replacing a synced file with a folder while .zdrive-root-id is missing.
    let env = Env::new();
    let replica = env.replica("kind-replace-unbound-file");
    synced_files(&env, &replica, 3);
    let file_id = env.id("f000.txt");
    let marker = replica.path(local::ROOT_ID_FILE);
    std::fs::remove_file(&marker).expect("remove .zdrive-root-id");
    std::fs::remove_file(replica.path("f000.txt")).expect("remove file");
    replica.write("f000.txt/child.txt", b"child");

    let held = replica.sync(&env.drive);
    assert_eq!(
        (
            held.held_deletions,
            held.remote_trashed,
            held.folders_created,
            held.uploaded
        ),
        (1, 0, 0, 0),
        "{held:?}"
    );
    assert!(
        reason(&held).contains("it has no .zdrive-root-id"),
        "{held:?}"
    );
    assert!(!marker.exists());
    assert!(
        env.fake
            .files()
            .iter()
            .any(|file| file.id == file_id && !file.trashed && file.content == b"file 0")
    );

    let applied = sync_allowing(&env, &replica, 1);
    assert_eq!(
        (
            applied.held_deletions,
            applied.remote_trashed,
            applied.folders_created,
            applied.uploaded
        ),
        (0, 1, 1, 1),
        "{applied:?}"
    );
    assert!(
        env.fake
            .files()
            .iter()
            .any(|file| file.id == file_id && file.trashed)
    );
    assert!(marker.exists());
    assert_converged(&env.fake, &env.drive, &replica);

    // Replacing a synced folder (with a child) with a file while .zdrive-root-id is missing.
    let env_dir = Env::new();
    let rep_dir = env_dir.replica("kind-replace-unbound-dir");
    rep_dir.write("dir/a.txt", b"a");
    rep_dir.write("keep.txt", b"keep");
    rep_dir.sync(&env_dir.drive);
    let dir_id = env_dir.id("dir");
    let child_id = env_dir.id("dir/a.txt");
    std::fs::remove_file(rep_dir.path(local::ROOT_ID_FILE)).expect("remove .zdrive-root-id");
    std::fs::remove_dir_all(rep_dir.path("dir")).expect("remove dir");
    rep_dir.write("dir", b"now a file");

    let held = rep_dir.sync(&env_dir.drive);
    assert_eq!(
        (held.held_deletions, held.remote_trashed, held.uploaded),
        (2, 0, 0),
        "{held:?}"
    );
    assert!(
        reason(&held).contains("it has no .zdrive-root-id"),
        "{held:?}"
    );
    let files = env_dir.fake.files();
    assert!(files.iter().any(|f| f.id == dir_id && !f.trashed));
    assert!(files.iter().any(|f| f.id == child_id && !f.trashed));

    let applied = sync_allowing(&env_dir, &rep_dir, 2);
    assert_eq!(
        (
            applied.held_deletions,
            applied.remote_trashed,
            applied.uploaded
        ),
        (0, 1, 1),
        "{applied:?}"
    );
    assert!(
        env_dir
            .fake
            .files()
            .iter()
            .any(|f| f.id == dir_id && f.trashed)
    );
    assert_converged(&env_dir.fake, &env_dir.drive, &rep_dir);

    // Replacing an empty synced folder with a file while .zdrive-root-id is missing.
    let env_empty = Env::new();
    let rep_empty = env_empty.replica("kind-replace-unbound-empty");
    std::fs::create_dir(rep_empty.path("empty")).expect("create empty dir");
    rep_empty.write("keep.txt", b"keep");
    rep_empty.sync(&env_empty.drive);
    let empty_id = env_empty.id("empty");
    std::fs::remove_file(rep_empty.path(local::ROOT_ID_FILE)).expect("remove .zdrive-root-id");
    std::fs::remove_dir(rep_empty.path("empty")).expect("remove empty dir");
    rep_empty.write("empty", b"file");

    let held = rep_empty.sync(&env_empty.drive);
    assert_eq!(
        (held.held_deletions, held.remote_trashed, held.uploaded),
        (1, 0, 0),
        "{held:?}"
    );
    assert!(
        reason(&held).contains("it has no .zdrive-root-id"),
        "{held:?}"
    );
    assert!(
        env_empty
            .fake
            .files()
            .iter()
            .any(|f| f.id == empty_id && !f.trashed)
    );

    let applied = sync_allowing(&env_empty, &rep_empty, 1);
    assert_eq!(
        (
            applied.held_deletions,
            applied.remote_trashed,
            applied.uploaded
        ),
        (0, 1, 1),
        "{applied:?}"
    );
    assert_converged(&env_empty.fake, &env_empty.drive, &rep_empty);
}

#[test]
fn small_kind_replacements_succeed_in_one_cycle_without_stale_missing_entries() {
    let env = Env::new();
    let replica = env.replica("kind-replace-small");
    // 12 indexed items under `dir/` (dir + 9 files + sub + sub/b.txt), plus
    // `item` (1) and 6 untouched files = 19 total. Replacing `dir/` and `item`
    // removes 13 of 19 (< 90% and <= 50), so it must proceed unheld; without
    // pruning stale descendants from `missing`, the 11 children of `dir/` would
    // match the post-replacement index size (11) and falsely trigger a hold.
    for n in 0..9 {
        replica.write(&format!("dir/a{n:02}.txt"), format!("a-{n}").as_bytes());
    }
    replica.write("dir/sub/b.txt", b"b");
    replica.write("item", b"old file");
    synced_files(&env, &replica, 6);
    let dir_id = env.id("dir");
    let item_id = env.id("item");

    // Both dir -> file and file -> dir/child in one cycle, well below guard limits.
    std::fs::remove_dir_all(replica.path("dir")).expect("remove dir");
    replica.write("dir", b"now a file");
    std::fs::remove_file(replica.path("item")).expect("remove file");
    replica.write("item/child.txt", b"child");
    replica.write("item/nested/deep.txt", b"deep");

    let report = replica.sync(&env.drive);
    assert_eq!(
        (
            report.held_deletions,
            report.remote_trashed,
            report.folders_created,
            report.uploaded
        ),
        (0, 2, 2, 3),
        "{report:?}"
    );
    assert!(report.held_reason.is_none(), "{report:?}");
    let files = env.fake.files();
    assert!(files.iter().any(|f| f.id == dir_id && f.trashed));
    assert!(files.iter().any(|f| f.id == item_id && f.trashed));
    assert_converged(&env.fake, &env.drive, &replica);

    // Partial folder (contains an unsynced Google Doc) is not replaced.
    let env_partial = Env::new();
    let rep_partial = env_partial.replica("kind-replace-partial");
    rep_partial.write("mixed/a.txt", b"a");
    synced_files(&env_partial, &rep_partial, 5);
    let mixed_id = env_partial.id("mixed");
    env_partial.fake.insert(
        &mixed_id,
        "Notes",
        Some("application/vnd.google-apps.document"),
        b"",
    );
    assert_eq!(rep_partial.sync(&env_partial.drive).skipped_special, 1);

    std::fs::remove_dir_all(rep_partial.path("mixed")).expect("remove mixed");
    rep_partial.write("mixed", b"cannot replace");
    let report = rep_partial.try_sync(&env_partial.drive).expect("sync");
    assert_eq!(
        (
            report.held_deletions,
            report.remote_trashed,
            report.uploaded
        ),
        (0, 0, 0),
        "{report:?}"
    );
    assert!(
        report.errors.iter().any(|e| {
            e.contains(
                "mixed: its Drive folder holds items zdrive does not sync, so it is not replaced on Drive",
            )
        }),
        "{report:?}"
    );
    assert!(
        env_partial
            .fake
            .files()
            .iter()
            .any(|f| f.id == mixed_id && !f.trashed)
    );

    // Refused folder (cannot be trashed) skips replacement and leaves children untrashed.
    let env_refused = Env::new();
    let rep_refused = env_refused.replica("kind-replace-refused");
    rep_refused.write("locked/a.txt", b"a");
    synced_files(&env_refused, &rep_refused, 5);
    let locked_id = env_refused.id("locked");
    let locked_child_id = env_refused.id("locked/a.txt");
    env_refused
        .fake
        .set_capabilities(&locked_id, true, false, true);

    std::fs::remove_dir_all(rep_refused.path("locked")).expect("remove locked");
    rep_refused.write("locked", b"refused");
    let report = rep_refused.try_sync(&env_refused.drive).expect("sync");
    assert_eq!(
        (
            report.held_deletions,
            report.remote_trashed,
            report.uploaded,
            report.parked
        ),
        (0, 0, 0, 1),
        "{report:?}"
    );
    let files = env_refused.fake.files();
    assert!(files.iter().any(|f| f.id == locked_id && !f.trashed));
    assert!(files.iter().any(|f| f.id == locked_child_id && !f.trashed));
}
