// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

use std::sync::atomic::Ordering;

use super::*;
use crate::fs::ZeroTrustFs;
use crate::remote::TestDir;
use crate::remote::fake::{FakeDrive, Fault, Op};
use crate::remote::gdrive::{GoogleDrive, TokenSource};
use crate::remote::sync::tests::{Env, PASSPHRASE, Store, content, newest};
use crate::remote::tls::{TlsPolicy, opt_out_command};
use crate::remote::tls_tests::{Supports, TlsServer, refusal_text};

const FAST: Timing = Timing {
    watch: Duration::from_millis(40),
    first_retry: Duration::from_millis(10),
    max_retry: Duration::from_millis(80),
    max_final_retry: Duration::from_millis(40),
    heartbeat: Duration::from_millis(80),
};
const LIMIT: Duration = Duration::from_secs(60);
/// `a.txt`, the first file of [`Store::origin`].
const EDITED: u64 = 2;

fn name() -> RemoteName {
    RemoteName::parse("test").unwrap()
}

fn mount(store: &Store) -> ZeroTrustFs {
    let mut ztfs = ZeroTrustFs::new(PASSPHRASE, store.base.clone());
    ztfs.stop_debounce_thread_for_test();
    ztfs
}

fn prepared_with(env: &Env, store: &Store, drive: GoogleDrive) -> Prepared {
    let state = store.state(&env.folder);
    let read_only = foreign_lease(&drive, &state, &name());
    Prepared {
        name: name(),
        display: "test-store".to_string(),
        provider: Box::new(drive),
        folder_id: env.folder.clone(),
        state,
        passphrase: PASSPHRASE.to_string(),
        read_only,
    }
}

fn prepared(env: &Env, store: &Store) -> Prepared {
    prepared_with(env, store, env.fake.client())
}

/// Rewrites `a.txt` the way a mounted write and fsync do.
fn edit(ztfs: &ZeroTrustFs, bytes: &[u8]) {
    ztfs.open_inode(EDITED).unwrap();
    ztfs.write_inode_content(EDITED, 0, bytes).unwrap();
    ztfs.fsync_inode(EDITED).unwrap();
    ztfs.release_inode(EDITED).unwrap();
}

fn local_number(store: &Store) -> u64 {
    newest(store).number
}

fn remote_has(env: &Env, number: u64) -> bool {
    let prefix = format!("{number:020}-");
    env.fake
        .files()
        .iter()
        .any(|file| file.name.starts_with(&prefix) && file.name.ends_with(".zr"))
}

fn lease_states(env: &Env) -> Vec<String> {
    env.fake
        .files()
        .into_iter()
        .filter_map(|file| file.app_properties.get("state").cloned())
        .collect()
}

fn wait_until(what: &str, mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + LIMIT;
    while !condition() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn blocked(ztfs: &ZeroTrustFs) -> bool {
    ztfs.inner.read_only.load(Ordering::SeqCst)
}

#[test]
fn uploads_each_commit_and_the_final_generation_and_releases_the_lease() {
    let env = Env::new();
    let store = Store::origin("mount-upload");
    let ztfs = mount(&store);
    let mut replicator = prepared(&env, &store)
        .start_with(ztfs.inner.clone(), FAST)
        .unwrap();
    let first = local_number(&store);
    wait_until("the initial upload", || remote_has(&env, first));
    wait_until("the lease", || lease_states(&env) == ["active"]);

    edit(&ztfs, &content(9, 200));
    let second = local_number(&store);
    assert!(second > first);
    wait_until("the commit upload", || remote_has(&env, second));

    // Unmounted right after a commit: the final push carries it.
    let last_bytes = content(10, 500);
    edit(&ztfs, &last_bytes);
    let last = local_number(&store);
    let outcome = replicator.finish(LIMIT);
    assert_eq!(outcome, Outcome::Synced(last));
    assert_eq!(replicator.report(&outcome), 0);
    assert_eq!(lease_states(&env), ["released"]);
    assert!(!blocked(&ztfs));
    drop(ztfs);

    let mut expected = store.contents();
    expected.insert("a.txt".to_string(), last_bytes);
    assert_eq!(env.clone_store("mount-upload-clone").contents(), expected);
}

#[test]
fn a_burst_of_commits_becomes_one_push() {
    let shared = Shared::default();
    let later = Instant::now() + Duration::from_secs(3600);
    let mut plan = Plan {
        pending: false,
        retry_at: None,
        delay: FAST.first_retry,
        failing: false,
        next_watch: later,
        next_beat: later,
        synced: Some(1),
    };
    for _ in 0..3 {
        shared.mark_dirty();
    }
    assert!(matches!(next_event(&shared, &mut plan), Event::Push));
    plan.pending = false;
    shared.lock().stop = true;
    assert!(matches!(next_event(&shared, &mut plan), Event::Stop));

    // A failed push waits for its retry even when new commits arrive.
    let shared = Shared::default();
    plan.pending = true;
    plan.retry_at = Some(later);
    shared.mark_dirty();
    shared.lock().stop = true;
    assert!(matches!(next_event(&shared, &mut plan), Event::Stop));
}

#[test]
fn an_outage_delays_uploads_without_blocking_writes() {
    let env = Env::new();
    let store = Store::origin("mount-offline");
    env.push(&store).unwrap();
    let ztfs = mount(&store);
    let prepared = prepared(&env, &store);
    env.fake.set_offline(true);
    let mut replicator = prepared.start_with(ztfs.inner.clone(), FAST).unwrap();

    edit(&ztfs, &content(9, 200));
    let number = local_number(&store);
    std::thread::sleep(FAST.max_retry * 2);
    assert!(!remote_has(&env, number));
    assert!(!blocked(&ztfs));

    env.fake.set_offline(false);
    wait_until("the upload after the outage", || remote_has(&env, number));
    assert_eq!(replicator.finish(LIMIT), Outcome::Synced(number));
}

#[test]
fn an_offline_unmount_without_new_generations_is_synced() {
    let env = Env::new();
    let store = Store::origin("mount-offline-clean");
    let number = env.push(&store).unwrap().number;
    let ztfs = mount(&store);
    let prepared = prepared(&env, &store);
    env.fake.set_offline(true);
    let mut replicator = prepared.start_with(ztfs.inner.clone(), FAST).unwrap();
    assert_eq!(replicator.finish(LIMIT), Outcome::Synced(number));
}

#[test]
fn an_unfinished_final_upload_exits_unsynced() {
    let env = Env::new();
    let store = Store::origin("mount-unfinished");
    env.push(&store).unwrap();
    let ztfs = mount(&store);
    let prepared = prepared(&env, &store);
    env.fake.set_offline(true);
    let mut replicator = prepared.start_with(ztfs.inner.clone(), FAST).unwrap();
    edit(&ztfs, &content(9, 200));

    let outcome = replicator.finish(Duration::from_millis(300));
    assert!(
        matches!(&outcome, Outcome::Unfinished(reason) if reason.contains("within")),
        "{outcome:?}"
    );
    assert_eq!(replicator.report(&outcome), EXIT_UNSYNCED);
}

#[test]
fn a_signal_leaves_the_final_upload_for_later() {
    let env = Env::new();
    let store = Store::origin("mount-signal");
    env.push(&store).unwrap();
    let ztfs = mount(&store);
    let prepared = prepared(&env, &store);
    env.fake.set_offline(true);
    let mut replicator = prepared.start_with(ztfs.inner.clone(), FAST).unwrap();
    edit(&ztfs, &content(9, 200));
    let shared = Arc::clone(&replicator.shared);
    let signal = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(100));
        shared.abandon();
    });
    let outcome = replicator.finish(LIMIT);
    signal.join().unwrap();
    assert!(matches!(outcome, Outcome::Unfinished(_)), "{outcome:?}");
}

#[test]
fn a_foreign_root_seen_while_idle_blocks_writes_until_remount() {
    let env = Env::new();
    let store = Store::origin("mount-watch");
    env.push(&store).unwrap();
    let ztfs = mount(&store);
    let mut replicator = prepared(&env, &store)
        .start_with(ztfs.inner.clone(), FAST)
        .unwrap();
    wait_until("the lease", || lease_states(&env) == ["active"]);

    let mut other = env.clone_store("mount-watch-other");
    other.write("b.txt", content(5, 50));
    env.push(&other).unwrap();
    wait_until("the write block", || blocked(&ztfs));

    let outcome = replicator.finish(LIMIT);
    assert!(
        matches!(&outcome, Outcome::Blocked(reason) if reason.contains("mount again to fast-forward")),
        "{outcome:?}"
    );
    assert_eq!(replicator.report(&outcome), EXIT_UNSYNCED);
}

#[test]
fn a_diverged_remote_blocks_writes_and_names_the_way_out() {
    let env = Env::new();
    let store = Store::origin("mount-diverged");
    env.push(&store).unwrap();
    let mut other = env.clone_store("mount-diverged-other");
    other.write("b.txt", content(5, 50));
    env.push(&other).unwrap();

    // The same generation number with different contents.
    let ztfs = mount(&store);
    edit(&ztfs, &content(9, 200));
    assert_eq!(local_number(&store), other.head.number);
    let mut replicator = prepared(&env, &store)
        .start_with(ztfs.inner.clone(), FAST)
        .unwrap();
    let outcome = replicator.finish(LIMIT);
    assert!(
        matches!(&outcome, Outcome::Blocked(reason) if reason.contains("move test-store aside")),
        "{outcome:?}"
    );
    assert!(blocked(&ztfs));
    assert_eq!(
        env.clone_store("mount-diverged-check").contents(),
        other.contents()
    );
}

struct RevokedGrant;

impl TokenSource for RevokedGrant {
    fn fetch(&self, _agent: &ureq::Agent) -> Result<(String, Duration), RemoteError> {
        Err(RemoteError::Auth(
            "Google refused the refresh token (invalid_grant)".to_string(),
        ))
    }
}

#[test]
fn a_revoked_grant_stops_sync_but_not_local_writes() {
    let env = Env::new();
    let store = Store::origin("mount-revoked");
    env.push(&store).unwrap();
    let ztfs = mount(&store);
    let revoked = GoogleDrive::with_endpoint(
        env.fake.base_url(),
        Box::new(RevokedGrant),
        FakeDrive::fast_policy(),
    );
    let mut replicator = prepared_with(&env, &store, revoked)
        .start_with(ztfs.inner.clone(), FAST)
        .unwrap();
    edit(&ztfs, &content(9, 200));
    let outcome = replicator.finish(LIMIT);
    assert!(
        matches!(&outcome, Outcome::Failed(reason) if reason.contains("invalid_grant")),
        "{outcome:?}"
    );
    assert!(!blocked(&ztfs));
    assert_eq!(replicator.report(&outcome), EXIT_UNSYNCED);
}

#[test]
fn only_a_fresh_lease_of_another_replica_mounts_read_only() {
    let env = Env::new();
    let store = Store::origin("mount-lease");
    env.push(&store).unwrap();
    let leases = store
        .state(&env.folder)
        .record
        .layout
        .clone()
        .unwrap()
        .leases;
    let now = lease::unix_now();
    // Our own lease, a stale one and a released one never block.
    lease::acquire(&env.drive, &leases, &mut store.state(&env.folder), now).unwrap();
    let stale = env.clone_store("mount-lease-stale");
    lease::acquire(
        &env.drive,
        &leases,
        &mut stale.state(&env.folder),
        now - lease::FRESH.as_secs() - 1,
    )
    .unwrap();
    let released = env.clone_store("mount-lease-released");
    {
        let mut state = released.state(&env.folder);
        lease::acquire(&env.drive, &leases, &mut state, now).unwrap();
        lease::release(&env.drive, state.record.lease.as_ref().unwrap(), now).unwrap();
    }
    assert_eq!(prepared(&env, &store).read_only, None);

    let active = env.clone_store("mount-lease-active");
    lease::acquire(&env.drive, &leases, &mut active.state(&env.folder), now).unwrap();
    let prepared = prepared(&env, &store);
    assert!(
        prepared
            .read_only
            .as_deref()
            .is_some_and(|reason| reason.contains("read-only")),
        "{:?}",
        prepared.read_only
    );
    let ztfs = mount(&store);
    let mut replicator = prepared.start_with(ztfs.inner.clone(), FAST).unwrap();
    assert!(blocked(&ztfs));
    assert_eq!(replicator.finish(LIMIT), Outcome::ReadOnly);
    assert_eq!(replicator.report(&Outcome::ReadOnly), 0);
}

#[test]
fn a_denied_folder_retries_while_mounted_and_halts_final_push_immediately() {
    let env = Env::new();
    let store = Store::origin("mount-denied");
    env.push(&store).unwrap();
    let ztfs = mount(&store);
    let mut replicator = prepared(&env, &store)
        .start_with(ztfs.inner.clone(), FAST)
        .unwrap();
    wait_until("the lease", || lease_states(&env) == ["active"]);

    // While mounted, a view-only folder keeps retrying without blocking writes
    // and recovers if permissions are restored during the session.
    env.fake.set_capabilities(&env.folder, false, false, true);
    edit(&ztfs, &content(9, 200));
    let recovered = local_number(&store);
    std::thread::sleep(FAST.max_retry * 2);
    assert!(!remote_has(&env, recovered));
    assert!(!blocked(&ztfs));

    env.fake.set_capabilities(&env.folder, true, true, true);
    wait_until("recovery after permissions return", || {
        remote_has(&env, recovered)
    });

    // If the folder is still view-only on unmount, finish() halts immediately
    // with Outcome::Failed instead of waiting for LIMIT.
    env.fake.set_capabilities(&env.folder, false, false, true);
    edit(&ztfs, &content(10, 250));
    let unpushed = local_number(&store);
    assert!(unpushed > recovered);
    let started = Instant::now();
    let outcome = replicator.finish(LIMIT);
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(5),
        "finish() stalled for {elapsed:?} on permanent Denied"
    );
    assert!(
        matches!(
            &outcome,
            Outcome::Failed(reason)
                if reason.contains("remote access denied")
                    && reason.contains("sharing permissions")
        ),
        "{outcome:?}"
    );
    assert!(!blocked(&ztfs));
    assert_eq!(replicator.report(&outcome), EXIT_UNSYNCED);
}

#[test]
fn a_non_retryable_permission_error_halts_final_push_immediately() {
    let env = Env::new();
    let store = Store::origin("mount-protocol-denied");
    env.push(&store).unwrap();
    let ztfs = mount(&store);
    let mut replicator = prepared(&env, &store)
        .start_with(ztfs.inner.clone(), FAST)
        .unwrap();
    wait_until("the lease", || lease_states(&env) == ["active"]);

    // Narrow OAuth scope (403 insufficientPermissions) maps to Protocol;
    // finish() must halt on the first attempt rather than retrying for FINAL_WAIT.
    for _ in 0..20 {
        env.fake
            .fault(Op::Multipart, Fault::Status(403, "insufficientPermissions"));
    }
    edit(&ztfs, &content(11, 200));
    let started = Instant::now();
    let outcome = replicator.finish(LIMIT);
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(5),
        "finish() stalled for {elapsed:?} on insufficientPermissions"
    );
    assert!(matches!(&outcome, Outcome::Failed(_)), "{outcome:?}");
    assert!(
        env.fake.pending_faults() >= 15,
        "finish() retried non-retryable permission error; pending={}",
        env.fake.pending_faults()
    );
    assert_eq!(replicator.report(&outcome), EXIT_UNSYNCED);
}

#[test]
fn startup_catch_up_goes_offline_within_shared_deadline() {
    let env = Env::new();
    let store = Store::origin("mount-startup-deadline");
    let base_gen = env.push(&store).unwrap().number;
    let mut other = env.clone_store("mount-startup-deadline-other");
    other.write("b.txt", content(5, 50));
    env.push(&other).unwrap();

    // Case 1: a stalled remote goes offline within the short catch-up deadline.
    let state_root = TestDir::new("mount-startup-stalled-state");
    let state_dir = state_root.path().join("state");
    env.fake.set_delay(Some(Duration::from_secs(5)));
    let started = Instant::now();
    let prepared = prepare_with(
        Startup {
            name: name(),
            folder_id: env.folder.clone(),
            folder_hint: "ZeroTrust Drive",
            kind: StoreKind::Ready,
            base: &store.base,
            display: "test-store".to_string(),
            passphrase: PASSPHRASE.to_string(),
            state_dir: &state_dir,
            state_root: state_root.path(),
            accept_older_state: false,
            startup_deadline: Duration::from_millis(350),
        },
        env.fake.client(),
        || Ok(()),
    )
    .expect("stalled catch-up must mount offline");
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(2),
        "stalled catch-up took {elapsed:?}"
    );
    assert_eq!(local_number(&store), base_gen);
    assert_eq!(prepared.read_only, None);
    assert!(prepared.provider.deadline().is_none());
    assert_eq!(prepared.provider.retry_policy().attempts, PUSH_ATTEMPTS);

    // Case 2: multiple individually-fast stages share one cumulative deadline.
    let state_root = TestDir::new("mount-startup-multistage-state");
    let state_dir = state_root.path().join("state");
    env.fake.set_delay(Some(Duration::from_millis(160)));
    let started = Instant::now();
    let prepared = prepare_with(
        Startup {
            name: name(),
            folder_id: env.folder.clone(),
            folder_hint: "ZeroTrust Drive",
            kind: StoreKind::Ready,
            base: &store.base,
            display: "test-store".to_string(),
            passphrase: PASSPHRASE.to_string(),
            state_dir: &state_dir,
            state_root: state_root.path(),
            accept_older_state: false,
            startup_deadline: Duration::from_millis(350),
        },
        env.fake.client(),
        || Ok(()),
    )
    .expect("multi-stage slow catch-up must mount offline at shared deadline");
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(2),
        "multi-stage catch-up took {elapsed:?}"
    );
    assert_eq!(local_number(&store), base_gen);
    assert!(prepared.provider.deadline().is_none());
    env.fake.set_delay(None);
}

/// Only a folder that was never pushed to may count as empty: a mount that takes
/// an incomplete remote for one would go on from an older save.
#[test]
fn a_remote_that_lost_a_pack_is_not_taken_for_an_empty_one() {
    let env = Env::new();
    let store = Store::origin("mount-lost-pack");
    drop(prepared(&env, &store));
    env.push(&store).unwrap();
    let mut other = env.clone_store("mount-lost-pack-other");
    let packs: Vec<String> = env.named(".zpk").into_iter().map(|file| file.id).collect();
    other.write("b.bin", content(5, 1000));
    env.push(&other).unwrap();
    let new = env.named(".zpk").into_iter().map(|file| file.id);
    let new: Vec<String> = new.filter(|id| !packs.contains(id)).collect();
    assert_eq!(new.len(), 1);
    env.fake.remove(&new[0]);

    let state_root = TestDir::new("mount-lost-pack-state");
    let result = prepare_with(
        Startup {
            name: name(),
            folder_id: env.folder.clone(),
            folder_hint: "ZeroTrust Drive",
            kind: StoreKind::Ready,
            base: &store.base,
            display: "test-store".to_string(),
            passphrase: PASSPHRASE.to_string(),
            state_dir: &state_root.path().join("state"),
            state_root: state_root.path(),
            accept_older_state: false,
            startup_deadline: LIMIT,
        },
        env.fake.client(),
        || Ok(()),
    );
    let error = result.err().unwrap().to_string();
    assert!(error.contains("is in no intact pack"), "{error}");
}

#[test]
fn a_store_that_lost_its_newest_save_gets_it_back_only_on_request() {
    let env = Env::new();
    let mut store = Store::origin("mount-lost-save");
    let state_root = TestDir::new("mount-lost-save-state");
    let state_dir = state_root.path().join("state");
    let start = |store: &Store, accept_older_state| {
        prepare_with(
            Startup {
                name: name(),
                folder_id: env.folder.clone(),
                folder_hint: "ZeroTrust Drive",
                kind: StoreKind::Ready,
                base: &store.base,
                display: "test-store".to_string(),
                passphrase: PASSPHRASE.to_string(),
                state_dir: &state_dir,
                state_root: state_root.path(),
                accept_older_state,
                startup_deadline: LIMIT,
            },
            env.fake.client(),
            || Ok(()),
        )
    };
    env.push(&store).unwrap();
    let mut other = env.clone_store("mount-lost-save-other");
    other.write("b.txt", content(5, 1000));
    env.push(&other).unwrap();
    // The download is noted as seen, so its loss is noticed.
    drop(start(&store, false).unwrap());
    store.reload();
    assert_eq!(store.contents(), other.contents());
    std::fs::remove_file(store.save_path(&newest(&store))).unwrap();

    let error = start(&store, false).err().unwrap().to_string();
    assert!(error.contains("--accept-older-state"), "{error}");
    drop(start(&store, true).unwrap());
    store.reload();
    assert_eq!(store.contents(), other.contents());
    drop(start(&store, false).unwrap());
}

#[test]
fn bootstrap_uses_production_retry_policy_instead_of_startup_cap() {
    let env = Env::new();
    let origin = Store::origin("mount-bootstrap-origin");
    env.push(&origin).unwrap();

    // Queue more transient 503s than STARTUP_ATTEMPTS (3), plus a media delay
    // longer than the short startup_deadline: bootstrap must keep its full
    // retry policy and must not be cut off by the catch-up deadline.
    for _ in 0..=STARTUP_ATTEMPTS {
        env.fake.fault(Op::List, Fault::Status(503, "backendError"));
    }
    env.fake
        .fault(Op::Media, Fault::Delay(Duration::from_millis(120)));

    let replica_dir = TestDir::new("mount-bootstrap-replica");
    let base = replica_dir.path().join("store");
    std::fs::create_dir(&base).unwrap();
    let state_root = TestDir::new("mount-bootstrap-state");
    let state_dir = state_root.path().join("state");
    let prepared = prepare_with(
        Startup {
            name: name(),
            folder_id: env.folder.clone(),
            folder_hint: "ZeroTrust Drive",
            kind: StoreKind::Absent,
            base: &base,
            display: "bootstrap-store".to_string(),
            passphrase: PASSPHRASE.to_string(),
            state_dir: &state_dir,
            state_root: state_root.path(),
            accept_older_state: false,
            startup_deadline: Duration::from_millis(40),
        },
        env.fake.client(),
        || Ok(()),
    )
    .expect("bootstrap must survive transient bursts under full retry policy");
    assert_eq!(env.fake.pending_faults(), 0);
    assert!(prepared.provider.deadline().is_none());
    assert_eq!(prepared.provider.retry_policy().attempts, PUSH_ATTEMPTS);
    assert_eq!(
        Store::open(replica_dir, &origin.key).contents(),
        origin.contents()
    );
}

#[test]
fn mount_replicates_commits_and_releases_lease_through_non_drive_provider() {
    use crate::remote::provider::tests::MemoryPathProvider;

    let (provider, folder) = MemoryPathProvider::new(true, false);
    let store = Store::origin("mount-mem-provider");
    let state_root = TestDir::new("mount-mem-state");
    let state_dir = state_root.path().join("state");

    let prepared = prepare_with(
        Startup {
            name: name(),
            folder_id: folder.clone(),
            folder_hint: "Memory Remote",
            kind: StoreKind::Ready,
            base: &store.base,
            display: "mem-store".to_string(),
            passphrase: PASSPHRASE.to_string(),
            state_dir: &state_dir,
            state_root: state_root.path(),
            accept_older_state: false,
            startup_deadline: Duration::from_secs(5),
        },
        provider.clone(),
        || Ok(()),
    )
    .expect("prepare_with must work with any RemoteProvider");
    assert_eq!(prepared.read_only, None);

    let ztfs = mount(&store);
    let mut replicator = prepared.start_with(ztfs.inner.clone(), FAST).unwrap();
    edit(&ztfs, &content(21, 512));
    let expected_gen = local_number(&store);
    let outcome = replicator.finish(LIMIT);
    assert_eq!(outcome, Outcome::Synced(expected_gen));

    // Verify lease was created and deleted on release, and remote holds the final generation.
    let leases_folder = provider
        .list(&folder)
        .unwrap()
        .into_iter()
        .find(|item| item.name == "leases")
        .unwrap()
        .id;
    assert!(provider.child_names(&leases_folder).is_empty());
    let roots_folder = provider
        .list(&folder)
        .unwrap()
        .into_iter()
        .find(|item| item.name == "roots")
        .unwrap()
        .id;
    let prefix = format!("{expected_gen:020}-");
    assert!(
        provider
            .child_names(&roots_folder)
            .iter()
            .any(|name| name.starts_with(&prefix) && name.ends_with(".zr"))
    );
}

#[test]
fn mount_replicates_commits_and_releases_lease_against_yandex_disk_http() {
    use crate::remote::yandex_fake::FakeYandexDisk;

    let fake = FakeYandexDisk::start();
    let folder = "disk:/MountYandex";
    let setup = fake.client();
    setup.resolve_folder_path(folder).unwrap();

    let store = Store::origin("mount-yandex-http");
    let state_root = TestDir::new("mount-yandex-state");
    let state_dir = state_root.path().join("state");

    let prepared = prepare_with(
        Startup {
            name: name(),
            folder_id: folder.to_string(),
            folder_hint: folder,
            kind: StoreKind::Ready,
            base: &store.base,
            display: "yandex-store".to_string(),
            passphrase: PASSPHRASE.to_string(),
            state_dir: &state_dir,
            state_root: state_root.path(),
            accept_older_state: false,
            startup_deadline: Duration::from_secs(5),
        },
        fake.client(),
        || Ok(()),
    )
    .expect("prepare_with must work against YandexDisk over HTTP");
    assert_eq!(prepared.read_only, None);

    let ztfs = mount(&store);
    let mut replicator = prepared.start_with(ztfs.inner.clone(), FAST).unwrap();
    edit(&ztfs, &content(41, 2048));
    let expected_gen = local_number(&store);
    let outcome = replicator.finish(LIMIT);
    assert_eq!(outcome, Outcome::Synced(expected_gen));

    assert!(fake.child_names(&format!("{folder}/leases")).is_empty());
    let prefix = format!("{expected_gen:020}-");
    assert!(
        fake.child_names(&format!("{folder}/roots"))
            .iter()
            .any(|name| name.starts_with(&prefix) && name.ends_with(".zr"))
    );
}

/// Real Google Drive pacing: a commit reaches the server within seconds,
/// so these bounds only keep a slow run from hanging.
const LIVE: Timing = Timing {
    watch: Duration::from_secs(3),
    first_retry: Duration::from_secs(1),
    max_retry: Duration::from_secs(10),
    max_final_retry: Duration::from_secs(5),
    heartbeat: Duration::from_secs(5),
};

#[test]
#[ignore = "requires ZDRIVE_RUN_GDRIVE_TESTS=1 and a remote configured by `zdrive remote auth`"]
fn live_mount_replicates_each_commit_and_releases_its_lease() {
    use crate::remote::cli::Action;
    use crate::remote::cli::live::{Live, empty_replica};

    let live = Live::start("mount");
    let store = Store::origin("live-mount");
    let ztfs = mount(&store);
    let state = store.state(&live.folder);
    let read_only = foreign_lease(&live.drive, &state, &name());
    assert_eq!(read_only, None);
    let prepared = Prepared {
        name: name(),
        display: "test-store".to_string(),
        provider: Box::new(live.client()),
        folder_id: live.folder.clone(),
        state,
        passphrase: PASSPHRASE.to_string(),
        read_only,
    };
    let root_visible = |number: u64| {
        let prefix = format!("{number:020}-");
        live.files()
            .iter()
            .any(|file| file.name.starts_with(&prefix) && file.name.ends_with(".zr"))
    };
    let lease_states = || {
        live.files()
            .into_iter()
            .filter_map(|file| file.app_properties.get("state").cloned())
            .collect::<Vec<_>>()
    };

    let started = Instant::now();
    let mut replicator = prepared.start_with(ztfs.inner.clone(), LIVE).unwrap();
    let first = local_number(&store);
    wait_until("the initial upload", || root_visible(first));
    eprintln!("initial store visible after {:.2?}", started.elapsed());
    wait_until("the lease", || lease_states() == ["active"]);

    edit(&ztfs, &content(9, 200));
    let second = local_number(&store);
    let committed = Instant::now();
    wait_until("the commit upload", || root_visible(second));
    eprintln!("commit visible after {:.2?}", committed.elapsed());

    let last_bytes = content(10, 500);
    edit(&ztfs, &last_bytes);
    let last = local_number(&store);
    let unmounted = Instant::now();
    let outcome = replicator.finish(LIMIT);
    eprintln!("final upload took {:.2?}", unmounted.elapsed());
    assert_eq!(outcome, Outcome::Synced(last));
    assert_eq!(lease_states(), ["released"]);
    let mut expected = store.contents();
    expected.insert("a.txt".to_string(), last_bytes);
    drop(ztfs);

    let (dir, base, pull_state) = empty_replica("live-mount-replica");
    assert!(live.run(Action::Pull, &base, &pull_state).unwrap().healthy);
    assert_eq!(Store::open(dir, &store.key).contents(), expected);
}

#[test]
fn mounted_replicator_retries_automatically_after_gc_epoch_conflict() {
    let env = Env::new();
    let store = Store::origin("mount-gc-epoch");
    env.push(&store).unwrap();
    let ztfs = mount(&store);
    let mut worker = Worker::new(
        RemoteName::parse("test").unwrap(),
        store.base.display().to_string(),
        Box::new(env.fake.client()),
        env.folder.clone(),
        store.state(&env.folder),
        ztfs.inner.clone(),
        FAST,
    );

    // Advance local generation so sync::watch sees Relation::LocalAhead.
    edit(&ztfs, &content(42, 256));
    let conflict = RemoteError::Conflict(
        "remote GC advanced the epoch from 0 to 1 during this push; retry push".to_string(),
    );
    // Worker::classify MUST return Step::Retry instead of blocking the mount read-only!
    assert!(matches!(worker.classify(conflict, false), Step::Retry(_)));
    assert!(!blocked(&ztfs));
}

/// A server without the hybrid group in front of the fake Drive, and a client
/// that requires it.
fn refusing(env: &Env) -> (TlsServer, GoogleDrive) {
    let server = TlsServer::start(Supports::ClassicalGroups, Some(env.fake.base_url()));
    let policy = TlsPolicy::new(false, opt_out_command("test")).trusting(server.root());
    let drive = server.drive(&env.fake, &policy);
    (server, drive)
}

#[test]
fn a_refused_key_exchange_ends_the_start_instead_of_mounting_offline() {
    let env = Env::new();
    let store = Store::origin("mount-tls-start");
    env.push(&store).unwrap();
    let state_root = TestDir::new("mount-tls-start-state");
    let (server, drive) = refusing(&env);
    let failure = prepare_with(
        Startup {
            name: name(),
            folder_id: env.folder.clone(),
            folder_hint: "ZeroTrust Drive",
            kind: StoreKind::Ready,
            base: &store.base,
            display: "test-store".to_string(),
            passphrase: PASSPHRASE.to_string(),
            state_dir: &state_root.path().join("state"),
            state_root: state_root.path(),
            accept_older_state: false,
            startup_deadline: LIMIT,
        },
        drive,
        || Ok(()),
    )
    .err()
    .expect("the start must fail");
    assert_eq!(failure.class, Some(refusal::Class::PostQuantum));
    assert!(
        failure
            .message
            .contains(&refusal_text("HandshakeFailure", "test")),
        "{}",
        failure.message
    );
    assert_eq!(server.connections(), 1);
}

#[test]
fn a_refused_key_exchange_stops_the_sync_of_a_mounted_drive_but_not_its_writes() {
    let env = Env::new();
    let store = Store::origin("mount-tls-running");
    env.push(&store).unwrap();
    let ztfs = mount(&store);
    let (server, drive) = refusing(&env);
    let mut replicator = prepared_with(&env, &store, drive)
        .start_with(ztfs.inner.clone(), FAST)
        .unwrap();
    wait_until("the end of the replicator", || {
        replicator.thread.as_ref().unwrap().is_finished()
    });
    let connections = server.connections();

    // Neither a new commit nor the unmount tries again.
    edit(&ztfs, &content(9, 200));
    std::thread::sleep(FAST.max_retry * 4);
    edit(&ztfs, &content(10, 200));
    assert!(!blocked(&ztfs));
    assert_eq!(
        replicator.finish(LIMIT),
        Outcome::Failed(refusal_text("HandshakeFailure", "test"))
    );
    assert_eq!(server.connections(), connections);
}
