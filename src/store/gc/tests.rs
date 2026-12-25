// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

use super::*;
use crate::crypto::{KeyFile, encrypt_bytes, load_key_file, replace_key_file};
use crate::fault::{DurabilityEvent, FaultInjectionGuard};
use crate::store::testing::{
    TEST_PASSPHRASE as PASSPHRASE, cheap_kdf, commit_index, index_with_file, index_with_files,
    load, prepare_store, test_key, with_objects, write_file_range,
};
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_ID: AtomicU64 = AtomicU64::new(0);

fn test_directory(label: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "zerotrust-drive-gc-{label}-{}-{}",
        std::process::id(),
        TEST_ID.fetch_add(1, Ordering::Relaxed)
    ))
}

fn create_store(label: &str) -> (PathBuf, StoreKey, FileIndex) {
    let directory = test_directory(label);
    let key = test_key();
    prepare_store(&directory, &key);
    let index = index_with_file("live.txt");
    commit_index(&directory, &key, &index, None).unwrap();
    (directory, key, index)
}

fn scan_store(directory: &Path, key: &StoreKey) -> std::io::Result<Scan> {
    with_objects(directory, key, scan)
}

fn add_orphan(directory: &Path, key: &StoreKey, bytes: &[u8]) -> ObjectRef {
    with_objects(directory, key, |objects| {
        objects.write(ObjectKind::Data, bytes, ObjectDurability::Immediate)
    })
    .unwrap()
}

/// Two data chunks and the tree node that names them.
fn add_orphan_graph(directory: &Path, key: &StoreKey) -> [ObjectRef; 3] {
    let zeros = FileContent::Zeros;
    let (content, size) = write_file_range(directory, key, &zeros, 0, 0, &[7; 300]).unwrap();
    let second = CHUNK_SIZE as u64;
    let (content, _) = write_file_range(directory, key, &content, size, second, &[8; 300]).unwrap();
    let (level, tree) = content.object().unwrap();
    let ciphertext = fs::read(object_path(directory, &tree)).unwrap();
    let children = decode_children(key, tree, NodeKind::Tree { level }, &ciphertext).unwrap();
    let [(first, NodeKind::Data), (second, NodeKind::Data)] = children[..] else {
        panic!("unexpected children: {children:?}");
    };
    [first, second, tree]
}

fn persist_plan_with_partial_graph(
    directory: &Path,
    key: &StoreKey,
) -> (GcPlan, OperationPaths, [ObjectRef; 3]) {
    let graph = add_orphan_graph(directory, key);
    let scan = scan_store(directory, key).unwrap();
    assert_eq!(scan.plan.core.candidates.len(), graph.len());
    persist_gc_plan(directory, key, &scan.plan).unwrap();
    let paths = operation_paths(directory, &scan.plan.plan_id).unwrap();
    let name = object_name(&graph[0].id);
    fs::rename(paths.objects.join(&name), paths.quarantine.join(&name)).unwrap();
    File::open(&paths.quarantine).unwrap().sync_all().unwrap();
    File::open(&paths.objects).unwrap().sync_all().unwrap();
    (scan.plan, paths, graph)
}

fn write_test_object(
    directory: &Path,
    key: &StoreKey,
    kind: ObjectKind,
    id: [u8; 16],
    plaintext: &[u8],
) -> ObjectRef {
    let ciphertext = encrypt_bytes(&key.data_key, plaintext, &kind.aad(&id)).unwrap();
    let reference = ObjectRef {
        id,
        digest: digest_bytes(&ciphertext),
    };
    fs::write(object_path(directory, &reference), ciphertext).unwrap();
    reference
}

fn gc_plan_ciphertext(key: &StoreKey, plan: &GcPlan) -> Vec<u8> {
    encrypt_bytes(
        &key.data_key,
        &wire::to_bytes(plan),
        &plan_aad(&plan.plan_id),
    )
    .unwrap()
}

fn copy_directory(source: &Path, destination: &Path) {
    fs::create_dir_all(destination).unwrap();
    for entry in fs::read_dir(source).unwrap() {
        let entry = entry.unwrap();
        let target = destination.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_directory(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).unwrap();
        }
    }
}

fn tree_snapshot(root: &Path) -> Vec<(String, Vec<u8>)> {
    fn visit(base: &Path, path: &Path, output: &mut Vec<(String, Vec<u8>)>) {
        let mut entries: Vec<_> = fs::read_dir(path)
            .unwrap()
            .map(|entry| entry.unwrap())
            .collect();
        entries.sort_by_key(|entry| entry.file_name());
        for entry in entries {
            if entry.file_type().unwrap().is_dir() {
                visit(base, &entry.path(), output);
            } else {
                output.push((
                    entry
                        .path()
                        .strip_prefix(base)
                        .unwrap()
                        .to_string_lossy()
                        .into_owned(),
                    fs::read(entry.path()).unwrap(),
                ));
            }
        }
    }
    let mut output = Vec::new();
    visit(root, root, &mut output);
    output
}

#[test]
fn preview_is_mutation_free() {
    let (directory, key, _) = create_store("preview");
    let orphan = add_orphan(&directory, &key, b"orphan");
    let before = tree_snapshot(&directory);

    let first = gc_preview(&directory, PASSPHRASE).unwrap();
    let second = gc_preview(&directory, PASSPHRASE).unwrap();
    assert_eq!(first.plan_id, second.plan_id);
    assert_eq!(first.candidate_objects, 1);
    assert_eq!(first.candidate_names, vec![object_name(&orphan.id)]);
    assert_eq!(tree_snapshot(&directory), before);
    assert!(!namespace_directory(&directory).join(GC_DIRECTORY).exists());

    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn quarantine_and_restore_preserve_the_authenticated_root() {
    let (restore_dir, key, index) = create_store("restore");
    let orphan = add_orphan(&restore_dir, &key, b"restore-orphan");
    let root_before = fs::read(restore_dir.join(ROOT_FILE)).unwrap();
    let id = gc_preview(&restore_dir, PASSPHRASE).unwrap().plan_id;
    gc_quarantine(&restore_dir, PASSPHRASE, &id).unwrap();
    let paths = operation_paths(&restore_dir, &id).unwrap();
    assert!(!paths.objects.join(object_name(&orphan.id)).exists());
    assert!(paths.quarantine.join(object_name(&orphan.id)).exists());
    assert_eq!(load(&restore_dir, &key).unwrap().0, index);
    assert_eq!(gc_restore(&restore_dir, PASSPHRASE, &id).unwrap(), 1);
    assert!(paths.objects.join(object_name(&orphan.id)).exists());
    assert!(!paths.quarantine.join(object_name(&orphan.id)).exists());
    assert_eq!(fs::read(restore_dir.join(ROOT_FILE)).unwrap(), root_before);

    fs::remove_dir_all(restore_dir).unwrap();
}

#[test]
fn untrusted_evidence_and_hardlinked_objects_fail_closed() {
    let (directory, key, _) = create_store("fail-closed");
    let orphan = add_orphan(&directory, &key, b"evidence");
    let evidence = namespace_directory(&directory)
        .join(EVIDENCE_DIRECTORY)
        .join("provider-conflict.untrusted");
    fs::write(&evidence, b"preserve").unwrap();
    assert!(scan_store(&directory, &key).is_err());
    assert!(object_path(&directory, &orphan).exists());
    fs::remove_file(evidence).unwrap();

    let hardlink = directory.join("orphan-hardlink.keep");
    fs::hard_link(object_path(&directory, &orphan), &hardlink).unwrap();
    assert!(scan_store(&directory, &key).is_err());
    assert!(hardlink.exists());
    assert!(object_path(&directory, &orphan).exists());

    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn stale_preview_refuses_quarantine_without_creating_gc_state() {
    let (directory, key, _) = create_store("stale-preview");
    let orphan = add_orphan(&directory, &key, b"stale-orphan");
    let stale_id = gc_preview(&directory, PASSPHRASE).unwrap().plan_id;

    let (_, old_state) = load(&directory, &key).unwrap();
    let changed_index = index_with_file("changed.txt");
    commit_index(&directory, &key, &changed_index, Some(&old_state)).unwrap();
    let root_before_attempt = fs::read(directory.join(ROOT_FILE)).unwrap();
    let object_before_attempt = fs::read(object_path(&directory, &orphan)).unwrap();

    let error = gc_quarantine(&directory, PASSPHRASE, &stale_id).unwrap_err();
    assert!(error.contains("preview is stale"));
    assert_eq!(
        fs::read(directory.join(ROOT_FILE)).unwrap(),
        root_before_attempt
    );
    assert_eq!(
        fs::read(object_path(&directory, &orphan)).unwrap(),
        object_before_attempt
    );
    assert!(!namespace_directory(&directory).join(GC_DIRECTORY).exists());

    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn partial_orphan_graph_quarantine_and_pre_marker_restore_resume() {
    let (quarantine_directory, key, index) = create_store("partial-graph-quarantine");
    let (plan, paths, graph) = persist_plan_with_partial_graph(&quarantine_directory, &key);

    gc_quarantine(&quarantine_directory, PASSPHRASE, &plan.plan_id).unwrap();
    for reference in graph {
        let name = object_name(&reference.id);
        assert!(!paths.objects.join(&name).exists());
        assert!(paths.quarantine.join(&name).exists());
    }
    assert!(read_marker(&paths, &key, &plan.plan_id, "quarantine").unwrap());
    assert_eq!(load(&quarantine_directory, &key).unwrap().0, index);

    let (restore_directory, restore_key, _) = create_store("partial-graph-restore");
    let (restore_plan, restore_paths, restore_graph) =
        persist_plan_with_partial_graph(&restore_directory, &restore_key);
    assert!(
        !read_marker(
            &restore_paths,
            &restore_key,
            &restore_plan.plan_id,
            "quarantine"
        )
        .unwrap()
    );

    let (_, previous) = load(&restore_directory, &restore_key).unwrap();
    let changed_index = index_with_file("root-changed-after-preview.txt");
    commit_index(
        &restore_directory,
        &restore_key,
        &changed_index,
        Some(&previous),
    )
    .unwrap();
    gc_restore(&restore_directory, PASSPHRASE, &restore_plan.plan_id).unwrap();
    for reference in restore_graph {
        let name = object_name(&reference.id);
        assert!(restore_paths.objects.join(&name).exists());
        assert!(!restore_paths.quarantine.join(&name).exists());
    }
    assert!(
        read_marker(
            &restore_paths,
            &restore_key,
            &restore_plan.plan_id,
            "restore"
        )
        .unwrap()
    );
    assert_eq!(
        load(&restore_directory, &restore_key).unwrap().0,
        changed_index
    );

    fs::remove_dir_all(quarantine_directory).unwrap();
    fs::remove_dir_all(restore_directory).unwrap();
}

#[test]
fn restore_fails_closed_for_both_or_missing_candidate_names() {
    let (both_directory, key, _) = create_store("restore-both");
    let orphan = add_orphan(&both_directory, &key, b"preserve both");
    let plan = scan_store(&both_directory, &key).unwrap().plan;
    persist_gc_plan(&both_directory, &key, &plan).unwrap();
    let paths = operation_paths(&both_directory, &plan.plan_id).unwrap();
    let name = object_name(&orphan.id);
    fs::copy(paths.objects.join(&name), paths.quarantine.join(&name)).unwrap();
    let error = gc_restore(&both_directory, PASSPHRASE, &plan.plan_id).unwrap_err();
    assert!(error.contains("ambiguous state") || error.contains("exists in source"));
    assert!(paths.objects.join(&name).exists());
    assert!(paths.quarantine.join(&name).exists());

    let (missing_directory, missing_key, _) = create_store("restore-missing");
    let missing = add_orphan(
        &missing_directory,
        &missing_key,
        b"preserve missing evidence",
    );
    let missing_plan = scan_store(&missing_directory, &missing_key).unwrap().plan;
    persist_gc_plan(&missing_directory, &missing_key, &missing_plan).unwrap();
    let missing_paths = operation_paths(&missing_directory, &missing_plan.plan_id).unwrap();
    fs::remove_file(missing_paths.objects.join(object_name(&missing.id))).unwrap();
    let error = gc_restore(&missing_directory, PASSPHRASE, &missing_plan.plan_id).unwrap_err();
    assert!(error.contains("ambiguous state") || error.contains("missing"));
    assert!(
        !missing_paths
            .operation
            .join(GC_RESTORE_COMPLETE_FILE)
            .exists()
    );

    fs::remove_dir_all(both_directory).unwrap();
    fs::remove_dir_all(missing_directory).unwrap();
}

#[test]
fn active_and_conflicted_gc_names_block_while_completed_records_anchor_new_plans() {
    let (directory, key, _) = create_store("operation-audit");
    add_orphan(&directory, &key, b"operation audit orphan");
    let first_plan = scan_store(&directory, &key).unwrap().plan;
    persist_gc_plan(&directory, &key, &first_plan).unwrap();
    let active_error = gc_preview(&directory, PASSPHRASE).unwrap_err();
    assert!(active_error.contains("incomplete"), "{active_error}");

    gc_restore(&directory, PASSPHRASE, &first_plan.plan_id).unwrap();
    let second = gc_preview(&directory, PASSPHRASE).unwrap();
    assert_ne!(second.plan_id, first_plan.plan_id);
    let namespace = namespace_directory(&directory);

    for conflict_name in ["objects 2", "gc 2"] {
        let conflict = namespace.join(conflict_name);
        fs::create_dir(&conflict).unwrap();
        let error = gc_preview(&directory, PASSPHRASE).unwrap_err();
        assert!(error.contains("unexpected entry"), "{error}");
        assert!(conflict.exists());
        fs::remove_dir(&conflict).unwrap();
    }

    let paths = operation_paths(&directory, &first_plan.plan_id).unwrap();
    let sibling = paths.operation.join("plan 2.age");
    fs::write(&sibling, b"provider conflict").unwrap();
    let error = gc_preview(&directory, PASSPHRASE).unwrap_err();
    assert!(error.contains("unexpected entry"), "{error}");
    assert_eq!(fs::read(&sibling).unwrap(), b"provider conflict");
    fs::remove_file(&sibling).unwrap();

    let extra = paths.quarantine.join("provider-extra.z3");
    fs::write(&extra, b"provider conflict").unwrap();
    let error = gc_preview(&directory, PASSPHRASE).unwrap_err();
    assert!(error.contains("unexpected entry"), "{error}");
    assert_eq!(fs::read(&extra).unwrap(), b"provider conflict");
    fs::remove_file(&extra).unwrap();

    let invalid_operation = paths.gc_root.join("provider operation conflict");
    fs::create_dir(&invalid_operation).unwrap();
    let error = gc_preview(&directory, PASSPHRASE).unwrap_err();
    assert!(error.contains("unexpected entry"), "{error}");
    assert!(invalid_operation.exists());
    fs::remove_dir(&invalid_operation).unwrap();

    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn partial_staged_plan_is_preserved_ignored_and_resume_uses_a_fresh_stage() {
    let (directory, key, _) = create_store("partial-staged-plan");
    add_orphan(&directory, &key, b"partial staged plan orphan");
    let preview = gc_preview(&directory, PASSPHRASE).unwrap();
    let id = preview.plan_id;
    let paths = operation_paths(&directory, &id).unwrap();
    ensure_operation_directories(&paths).unwrap();
    let partial_name = control_stage_name(GcControlKind::Plan, &[0x41; 16]);
    let partial_path = paths.operation.join(&partial_name);
    fs::write(&partial_path, b"partial ciphertext").unwrap();

    gc_quarantine(&directory, PASSPHRASE, &id).unwrap();
    assert_eq!(fs::read(&partial_path).unwrap(), b"partial ciphertext");
    assert!(paths.operation.join(GC_PLAN_FILE).exists());
    assert!(read_marker(&paths, &key, &id, "quarantine").unwrap());
    let partial_marker_name = control_stage_name(GcControlKind::Restore, &[0x46; 16]);
    let partial_marker_path = paths.operation.join(&partial_marker_name);
    fs::write(&partial_marker_path, b"partial marker ciphertext").unwrap();
    gc_restore(&directory, PASSPHRASE, &id).unwrap();
    assert_eq!(
        fs::read(&partial_marker_path).unwrap(),
        b"partial marker ciphertext"
    );

    let anchored = gc_preview(&directory, PASSPHRASE).unwrap();
    fs::write(&partial_path, b"changed retained stage evidence").unwrap();
    let changed = gc_preview(&directory, PASSPHRASE).unwrap();
    assert_ne!(anchored.plan_id, changed.plan_id);
    assert_eq!(
        fs::read(&partial_path).unwrap(),
        b"changed retained stage evidence"
    );

    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn staged_control_inventory_rejects_conflicts_links_types_and_oversize() {
    let (directory, key, _) = create_store("staged-control-audit");
    add_orphan(&directory, &key, b"staged control audit orphan");
    let plan = scan_store(&directory, &key).unwrap().plan;
    persist_gc_plan(&directory, &key, &plan).unwrap();
    gc_restore(&directory, PASSPHRASE, &plan.plan_id).unwrap();
    let paths = operation_paths(&directory, &plan.plan_id).unwrap();

    let malformed = paths.operation.join(format!(
        "{} 2",
        control_stage_name(GcControlKind::Plan, &[0x42; 16])
    ));
    fs::write(&malformed, b"provider conflict").unwrap();
    let error = gc_preview(&directory, PASSPHRASE).unwrap_err();
    assert!(error.contains("unexpected entry"), "{error}");
    assert_eq!(fs::read(&malformed).unwrap(), b"provider conflict");
    fs::remove_file(&malformed).unwrap();

    let directory_stage = paths
        .operation
        .join(control_stage_name(GcControlKind::Restore, &[0x43; 16]));
    fs::create_dir(&directory_stage).unwrap();
    let error = gc_preview(&directory, PASSPHRASE).unwrap_err();
    assert!(error.contains("not a bounded real regular file"), "{error}");
    assert!(directory_stage.exists());
    fs::remove_dir(&directory_stage).unwrap();

    let linked_stage = paths
        .operation
        .join(control_stage_name(GcControlKind::Quarantine, &[0x44; 16]));
    fs::write(&linked_stage, b"linked stage evidence").unwrap();
    let second_link = directory.join("retained-stage-hardlink.keep");
    fs::hard_link(&linked_stage, &second_link).unwrap();
    let error = gc_preview(&directory, PASSPHRASE).unwrap_err();
    assert!(error.contains("links; preserving every name"), "{error}");
    assert!(linked_stage.exists());
    assert!(second_link.exists());
    fs::remove_file(&second_link).unwrap();
    fs::remove_file(&linked_stage).unwrap();

    let oversized_stage = paths
        .operation
        .join(control_stage_name(GcControlKind::Plan, &[0x45; 16]));
    let oversized = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&oversized_stage)
        .unwrap();
    oversized.set_len(MAX_GC_PLAN_CIPHERTEXT + 1).unwrap();
    drop(oversized);
    let error = gc_preview(&directory, PASSPHRASE).unwrap_err();
    assert!(error.contains("not a bounded real regular file"), "{error}");
    assert_eq!(
        fs::symlink_metadata(&oversized_stage).unwrap().len(),
        MAX_GC_PLAN_CIPHERTEXT + 1
    );

    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn staged_control_eexist_preserves_fresh_evidence_and_authenticates_final() {
    let (directory, key, _) = create_store("staged-eexist");
    add_orphan(&directory, &key, b"staged EEXIST orphan");
    let plan = scan_store(&directory, &key).unwrap().plan;
    let paths = operation_paths(&directory, &plan.plan_id).unwrap();
    ensure_operation_directories(&paths).unwrap();
    let operation_directory = open_real_directory(&paths.operation).unwrap();
    let ciphertext = gc_plan_ciphertext(&key, &plan);

    let raced_stage =
        create_staged_control(&operation_directory, GcControlKind::Plan, &ciphertext).unwrap();
    let raced_stage_name = raced_stage.name.clone();
    let winning_stage =
        create_staged_control(&operation_directory, GcControlKind::Plan, &ciphertext).unwrap();
    let winning = publish_staged_control(
        &operation_directory,
        winning_stage,
        GcControlKind::Plan.final_name(),
    )
    .unwrap();
    let (_, winning_file) = open_authenticated_plan(&operation_directory, &key, &plan.plan_id)
        .unwrap()
        .unwrap();
    finish_control_publication(
        &operation_directory,
        &paths.operation,
        &winning_file,
        winning,
        "test winning plan",
    )
    .unwrap();

    let raced = publish_staged_control(
        &operation_directory,
        raced_stage,
        GcControlKind::Plan.final_name(),
    )
    .unwrap();
    assert_eq!(raced, ControlPublication::Existing);
    let (authenticated, raced_file) =
        open_authenticated_plan(&operation_directory, &key, &plan.plan_id)
            .unwrap()
            .unwrap();
    assert_eq!(authenticated, plan);
    finish_control_publication(
        &operation_directory,
        &paths.operation,
        &raced_file,
        raced,
        "test raced plan",
    )
    .unwrap();
    assert!(paths.operation.join(&raced_stage_name).exists());

    let invalid_directory = test_directory("staged-eexist-invalid");
    copy_directory(&directory, &invalid_directory);
    let invalid_paths = operation_paths(&invalid_directory, &plan.plan_id).unwrap();
    fs::remove_file(invalid_paths.operation.join(GC_PLAN_FILE)).unwrap();
    let invalid_operation = open_real_directory(&invalid_paths.operation).unwrap();
    let retained =
        create_staged_control(&invalid_operation, GcControlKind::Plan, &ciphertext).unwrap();
    let retained_name = retained.name.clone();
    fs::write(invalid_paths.operation.join(GC_PLAN_FILE), b"raced garbage").unwrap();
    let outcome = publish_staged_control(
        &invalid_operation,
        retained,
        GcControlKind::Plan.final_name(),
    )
    .unwrap();
    assert_eq!(outcome, ControlPublication::Existing);
    let error = open_authenticated_plan(&invalid_operation, &key, &plan.plan_id).unwrap_err();
    assert!(error.to_string().contains("authenticate GC plan"));
    assert!(invalid_paths.operation.join(retained_name).exists());
    assert_eq!(
        fs::read(invalid_paths.operation.join(GC_PLAN_FILE)).unwrap(),
        b"raced garbage"
    );

    fs::remove_dir_all(directory).unwrap();
    fs::remove_dir_all(invalid_directory).unwrap();
}

#[test]
fn relocated_stores_accept_active_and_completed_plans() {
    let (completed_source, key, _) = create_store("relocate-completed-source");
    add_orphan(&completed_source, &key, b"completed relocation orphan");
    let completed_id = gc_preview(&completed_source, PASSPHRASE).unwrap().plan_id;
    gc_quarantine(&completed_source, PASSPHRASE, &completed_id).unwrap();
    gc_restore(&completed_source, PASSPHRASE, &completed_id).unwrap();
    let completed_copy = test_directory("relocate-completed-copy");
    copy_directory(&completed_source, &completed_copy);
    gc_preview(&completed_copy, PASSPHRASE).unwrap();

    let (active_source, active_key, _) = create_store("relocate-active-source");
    add_orphan(&active_source, &active_key, b"active relocation orphan");
    let active_id = gc_preview(&active_source, PASSPHRASE).unwrap().plan_id;
    gc_quarantine(&active_source, PASSPHRASE, &active_id).unwrap();
    let active_copy = test_directory("relocate-active-copy");
    copy_directory(&active_source, &active_copy);
    gc_restore(&active_copy, PASSPHRASE, &active_id).unwrap();

    fs::remove_dir_all(completed_source).unwrap();
    fs::remove_dir_all(completed_copy).unwrap();
    fs::remove_dir_all(active_source).unwrap();
    fs::remove_dir_all(active_copy).unwrap();
}

#[test]
fn shared_scan_budget_fails_before_unbounded_directory_inventory_growth() {
    let (directory, key, _) = create_store("shared-scan-budget");
    add_orphan(&directory, &key, b"shared scan budget orphan");
    let plan = scan_store(&directory, &key).unwrap().plan;
    persist_gc_plan(&directory, &key, &plan).unwrap();

    let mut staging_budget = GcScanBudget::with_limit(0);
    let mut anchors = Vec::new();
    let mut generations = Vec::new();
    let error = scan_staging_roots(
        &directory,
        &key,
        &mut staging_budget,
        &mut anchors,
        &mut generations,
    )
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("shared fail-closed GC scan limit")
    );
    assert!(anchors.is_empty());
    assert!(generations.is_empty());

    let mut operation_budget = GcScanBudget::with_limit(0);
    let error = audit_gc_operations_with_budget(
        &directory,
        &key,
        Some(&plan.plan_id),
        &mut operation_budget,
    )
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("shared fail-closed GC scan limit")
    );

    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn shared_scan_budget_combines_object_and_evidence_entries() {
    let (directory, key, _) = create_store("combined-object-evidence-budget");
    let namespace = namespace_directory(&directory);
    let evidence = namespace.join(EVIDENCE_DIRECTORY);
    let retained = evidence.join("provider-added-evidence.keep");
    fs::write(&retained, b"retained conflict evidence").unwrap();
    let already_consumed = fs::read_dir(&namespace).unwrap().count()
        + fs::read_dir(namespace.join(OBJECTS_DIRECTORY))
            .unwrap()
            .count();
    let mut budget = GcScanBudget::with_limit(already_consumed);
    let (_, inventory) = inventory_objects(&directory, &mut budget).unwrap();
    assert!(!inventory.is_empty());

    let mut anchors = Vec::new();
    let mut generations = Vec::new();
    let error = scan_evidence_roots(
        &directory,
        &key,
        &mut budget,
        &mut anchors,
        &mut generations,
    )
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("shared fail-closed GC scan limit"),
        "{error}"
    );
    assert!(anchors.is_empty());
    assert!(generations.is_empty());
    assert_eq!(fs::read(&retained).unwrap(), b"retained conflict evidence");

    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn a_passphrase_change_does_not_invalidate_a_plan() {
    const NEW_PASSPHRASE: &str = "store-test-passphrase-2";
    let (directory, key, _) = create_store("passphrase-change");
    let orphan = add_orphan(&directory, &key, b"orphan");
    let id = gc_preview(&directory, PASSPHRASE).unwrap().plan_id;

    let relocked = KeyFile::lock(NEW_PASSPHRASE, &key, cheap_kdf()).unwrap();
    let current = load_key_file(&directory).unwrap().unwrap();
    replace_key_file(&directory, &current.bytes, &relocked.to_bytes().unwrap()).unwrap();
    let before = tree_snapshot(&directory);
    let error = gc_quarantine(&directory, PASSPHRASE, &id).unwrap_err();
    assert!(error.contains("wrong passphrase"), "{error}");
    assert_eq!(tree_snapshot(&directory), before);

    gc_quarantine(&directory, NEW_PASSPHRASE, &id).unwrap();
    let paths = operation_paths(&directory, &id).unwrap();
    assert!(paths.quarantine.join(object_name(&orphan.id)).exists());
    assert_eq!(gc_restore(&directory, NEW_PASSPHRASE, &id).unwrap(), 1);

    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn unknown_operation_entries_fail_closed_and_stay_untouched() {
    let (directory, _, _, id) = quarantined_store("unknown-operation-entries");
    let paths = operation_paths(&directory, &id).unwrap();

    for name in [
        "purge-tombstones",
        "purge.intent.age",
        "gc-stage-purge-intent-00000000000000000000000000000001.pending",
    ] {
        let artifact = paths.operation.join(name);
        fs::write(&artifact, b"unknown evidence").unwrap();
        let before = tree_snapshot(&directory);
        for error in [
            gc_preview(&directory, PASSPHRASE).unwrap_err(),
            gc_quarantine(&directory, PASSPHRASE, &id).unwrap_err(),
            gc_restore(&directory, PASSPHRASE, &id).unwrap_err(),
        ] {
            assert!(
                error.contains(name) && error.contains("unexpected entry"),
                "{error}"
            );
            assert_eq!(tree_snapshot(&directory), before);
        }
        fs::remove_file(&artifact).unwrap();
    }
    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn a_long_generation_history_scans_iteratively() {
    const GENERATIONS: u64 = 1_100;
    let (directory, key, _) = create_store("long-generation-history");
    let (_, state) = load(&directory, &key).unwrap();
    let first = with_objects(&directory, &key, |objects| {
        objects.read_generation(state.generation)
    })
    .unwrap();
    let mut previous = state.generation;
    for number in 2..=GENERATIONS {
        let generation = Generation {
            link: GenerationLink {
                number,
                previous: Some(previous),
                origin: Some(state.generation),
                ..first.link.clone()
            },
            ..first.clone()
        };
        let mut id = [0u8; 16];
        id[0] = 0xe1;
        id[8..].copy_from_slice(&number.to_be_bytes());
        previous = write_test_object(
            &directory,
            &key,
            ObjectKind::Generation,
            id,
            &wire::to_bytes(&generation),
        );
    }
    let (root, _) = prepare_root(&key, previous).unwrap();
    fs::write(directory.join(ROOT_FILE), root).unwrap();

    let scan = scan_store(&directory, &key).unwrap();
    assert!(scan.reachable_objects > GENERATIONS as usize);

    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn a_plan_above_the_size_limit_is_refused() {
    let (directory, key, _) = create_store("plan-size");
    let mut plan = scan_store(&directory, &key).unwrap().plan;
    ensure_plan_fits(&plan).unwrap();
    let candidate = ObjectIdentity {
        reference: ObjectRef {
            id: [1; 16],
            digest: [2; 32],
        },
        ciphertext_len: 3,
    };
    plan.core.candidates = vec![candidate; MAX_GC_PLAN_CIPHERTEXT as usize / 56];
    let error = ensure_plan_fits(&plan).unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::EFBIG));

    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn quarantine_resumes_after_every_durability_checkpoint() {
    let (trace, key, _) = create_store("fault-trace");
    add_orphan(&trace, &key, b"checkpoint-orphan");
    let trace_id = gc_preview(&trace, PASSPHRASE).unwrap().plan_id;
    let recorder = FaultInjectionGuard::record();
    gc_quarantine(&trace, PASSPHRASE, &trace_id).unwrap();
    let events = recorder.events();
    drop(recorder);
    assert!(events.contains(&DurabilityEvent::Write));
    assert!(events.contains(&DurabilityEvent::FileSync));
    assert!(events.contains(&DurabilityEvent::Rename));
    assert!(events.contains(&DurabilityEvent::DirectorySync));
    assert!(events.contains(&DurabilityEvent::Cleanup));
    fs::remove_dir_all(trace).unwrap();

    for checkpoint in 1..=events.len() {
        let (directory, key, index) = create_store(&format!("fault-{checkpoint}"));
        add_orphan(&directory, &key, b"checkpoint-orphan");
        let root_before = fs::read(directory.join(ROOT_FILE)).unwrap();
        let id = gc_preview(&directory, PASSPHRASE).unwrap().plan_id;
        let injector = FaultInjectionGuard::fail_at(checkpoint);
        let result = gc_quarantine(&directory, PASSPHRASE, &id);
        drop(injector);
        assert!(result.is_err(), "checkpoint {checkpoint} was not injected");
        gc_quarantine(&directory, PASSPHRASE, &id).unwrap();
        assert_eq!(load(&directory, &key).unwrap().0, index);
        assert_eq!(fs::read(directory.join(ROOT_FILE)).unwrap(), root_before);
        let paths = operation_paths(&directory, &id).unwrap();
        assert!(read_marker(&paths, &key, &id, "quarantine").unwrap());
        fs::remove_dir_all(directory).unwrap();
    }
}

fn quarantined_store(label: &str) -> (PathBuf, StoreKey, FileIndex, String) {
    let (directory, key, index) = create_store(label);
    add_orphan(&directory, &key, b"operation-checkpoint-orphan");
    let id = gc_preview(&directory, PASSPHRASE).unwrap().plan_id;
    gc_quarantine(&directory, PASSPHRASE, &id).unwrap();
    (directory, key, index, id)
}

/// The documented way to free the space of quarantined objects.
#[test]
fn a_finished_quarantine_may_be_deleted_by_hand() {
    let (directory, key, index, first) = quarantined_store("delete-quarantine");
    fs::remove_dir_all(
        namespace_directory(&directory)
            .join(GC_DIRECTORY)
            .join(&first),
    )
    .unwrap();

    let (loaded, state) = load(&directory, &key).unwrap();
    assert_eq!(loaded, index);
    commit_index(&directory, &key, &index_with_file("later"), Some(&state)).unwrap();
    let orphan = add_orphan(&directory, &key, b"found after the deletion");
    let second = gc_preview(&directory, PASSPHRASE).unwrap();
    assert_eq!(second.candidate_objects, 1);
    gc_quarantine(&directory, PASSPHRASE, &second.plan_id).unwrap();
    assert!(!object_path(&directory, &orphan).exists());
    load(&directory, &key).unwrap();

    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn restore_resumes_after_every_durability_checkpoint() {
    let (restore_trace, _, _, restore_trace_id) = quarantined_store("restore-trace");
    let recorder = FaultInjectionGuard::record();
    gc_restore(&restore_trace, PASSPHRASE, &restore_trace_id).unwrap();
    let restore_events = recorder.events();
    drop(recorder);
    fs::remove_dir_all(restore_trace).unwrap();

    for checkpoint in 1..=restore_events.len() {
        let (directory, key, index, id) = quarantined_store(&format!("restore-fault-{checkpoint}"));
        let root_before = fs::read(directory.join(ROOT_FILE)).unwrap();
        let injector = FaultInjectionGuard::fail_at(checkpoint);
        let result = gc_restore(&directory, PASSPHRASE, &id);
        drop(injector);
        assert!(
            result.is_err(),
            "restore checkpoint {checkpoint} was not injected"
        );
        gc_restore(&directory, PASSPHRASE, &id).unwrap();
        assert_eq!(load(&directory, &key).unwrap().0, index);
        assert_eq!(fs::read(directory.join(ROOT_FILE)).unwrap(), root_before);
        let paths = operation_paths(&directory, &id).unwrap();
        assert!(read_marker(&paths, &key, &id, "restore").unwrap());
        fs::remove_dir_all(directory).unwrap();
    }
}

#[test]
fn torn_and_zero_length_orphans_are_preserved_unidentified_and_never_quarantined() {
    let (directory, key, index) = create_store("torn-orphans");
    let baseline = gc_preview(&directory, PASSPHRASE).unwrap();
    assert_eq!(baseline.candidate_objects, 0);
    assert_eq!(baseline.preserved_unidentified_objects, 0);

    let valid_orphan = add_orphan(&directory, &key, b"valid authenticatable orphan");
    let objects_dir = namespace_directory(&directory).join(OBJECTS_DIRECTORY);

    let zero_id = [0x11; 16];
    let zero_name = object_name(&zero_id);
    let zero_path = objects_dir.join(&zero_name);
    fs::write(&zero_path, b"").unwrap();

    let short_id = [0x22; 16];
    let short_name = object_name(&short_id);
    let short_bytes = b"truncated-header".to_vec();
    let short_path = objects_dir.join(&short_name);
    fs::write(&short_path, &short_bytes).unwrap();

    let torn_id = [0x33; 16];
    let torn_name = object_name(&torn_id);
    let valid_ct = encrypt_bytes(
        &key.data_key,
        b"payload that was truncated mid-write before fsync",
        &ObjectKind::Data.aad(&torn_id),
    )
    .unwrap();
    let torn_bytes = valid_ct[..valid_ct.len() - 8].to_vec();
    let torn_path = objects_dir.join(&torn_name);
    fs::write(&torn_path, &torn_bytes).unwrap();

    let mut expected_preserved = vec![zero_name.clone(), short_name.clone(), torn_name.clone()];
    expected_preserved.sort();
    let expected_preserved_bytes = (short_bytes.len() + torn_bytes.len()) as u64;

    let before = tree_snapshot(&directory);
    let preview = gc_preview(&directory, PASSPHRASE).unwrap();
    assert_eq!(preview.reachable_objects, baseline.reachable_objects);
    assert_eq!(preview.candidate_objects, 1);
    assert_eq!(preview.candidate_names, vec![object_name(&valid_orphan.id)]);
    assert_eq!(preview.preserved_unidentified_objects, 3);
    assert_eq!(
        preview.preserved_unidentified_bytes,
        expected_preserved_bytes
    );
    assert_eq!(preview.preserved_unidentified_names, expected_preserved);
    assert_eq!(tree_snapshot(&directory), before);

    let plan_id = preview.plan_id;
    let quarantined = gc_quarantine(&directory, PASSPHRASE, &plan_id).unwrap();
    assert_eq!(quarantined.reachable_objects, baseline.reachable_objects);
    assert_eq!(quarantined.candidate_objects, 1);
    assert_eq!(quarantined.preserved_unidentified_objects, 3);
    assert_eq!(quarantined.preserved_unidentified_names, expected_preserved);

    let paths = operation_paths(&directory, &plan_id).unwrap();
    assert!(!paths.objects.join(object_name(&valid_orphan.id)).exists());
    assert!(
        paths
            .quarantine
            .join(object_name(&valid_orphan.id))
            .exists()
    );
    for (path, expected_bytes) in [
        (&zero_path, &b""[..]),
        (&short_path, short_bytes.as_slice()),
        (&torn_path, torn_bytes.as_slice()),
    ] {
        assert_eq!(fs::read(path).unwrap(), expected_bytes);
        assert!(!paths.quarantine.join(path.file_name().unwrap()).exists());
    }
    assert_eq!(load(&directory, &key).unwrap().0, index);

    assert_eq!(gc_restore(&directory, PASSPHRASE, &plan_id).unwrap(), 1);
    assert!(paths.objects.join(object_name(&valid_orphan.id)).exists());
    assert_eq!(fs::read(&zero_path).unwrap(), b"");
    assert_eq!(fs::read(&short_path).unwrap(), short_bytes);
    assert_eq!(fs::read(&torn_path).unwrap(), torn_bytes);
    fs::remove_dir_all(directory).unwrap();

    // With only torn/unidentified orphans in a store, preview succeeds and
    // quarantine refuses to touch them.
    let (only_torn_dir, only_torn_key, _) = create_store("torn-orphans-only");
    let only_baseline = gc_preview(&only_torn_dir, PASSPHRASE).unwrap();
    let only_objects = namespace_directory(&only_torn_dir).join(OBJECTS_DIRECTORY);
    let only_zero = only_objects.join(&zero_name);
    let only_short = only_objects.join(&short_name);
    let only_torn_file = only_objects.join(&torn_name);
    fs::write(&only_zero, b"").unwrap();
    fs::write(&only_short, &short_bytes).unwrap();
    fs::write(&only_torn_file, &torn_bytes).unwrap();
    let _ = only_torn_key;

    let only_torn = gc_preview(&only_torn_dir, PASSPHRASE).unwrap();
    assert_eq!(only_torn.reachable_objects, only_baseline.reachable_objects);
    assert_eq!(only_torn.candidate_objects, 0);
    assert!(only_torn.candidate_names.is_empty());
    assert_eq!(only_torn.preserved_unidentified_objects, 3);
    assert_eq!(only_torn.preserved_unidentified_names, expected_preserved);

    let only_torn_plan = only_torn.plan_id;
    let error = gc_quarantine(&only_torn_dir, PASSPHRASE, &only_torn_plan).unwrap_err();
    assert!(error.contains("no orphan candidates"), "{error}");
    assert_eq!(fs::read(&only_zero).unwrap(), b"");
    assert_eq!(fs::read(&only_short).unwrap(), short_bytes);
    assert_eq!(fs::read(&only_torn_file).unwrap(), torn_bytes);
    assert!(
        !namespace_directory(&only_torn_dir)
            .join(GC_DIRECTORY)
            .exists()
    );

    fs::remove_dir_all(only_torn_dir).unwrap();
}

#[test]
fn identify_orphan_propagates_io_errors_and_digest_changes() {
    let (directory, key, _) = create_store("identify-orphan-io");
    let orphan = add_orphan(&directory, &key, b"orphan for io error check");
    let mut budget = GcScanBudget::production();
    let (_, inventory) = inventory_objects(&directory, &mut budget).unwrap();
    let identity = inventory.get(&orphan.id).unwrap().clone();
    let pin = NamespacePin::capture(&directory).unwrap();
    let walker = GraphWalker::new(Objects {
        base_path: &directory,
        key: &key,
        pin: &pin,
    });
    let path = object_path(&directory, &orphan);

    // Missing file after inventory must propagate NotFound, not return Ok(None).
    let original = fs::read(&path).unwrap();
    fs::remove_file(&path).unwrap();
    let not_found = walker.identify_orphan(&identity).unwrap_err();
    assert_eq!(not_found.kind(), std::io::ErrorKind::NotFound);

    // A symlink at the object path triggers O_NOFOLLOW ELOOP, not Ok(None).
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&directory, &path).unwrap();
        let symlink_err = walker.identify_orphan(&identity).unwrap_err();
        assert_ne!(symlink_err.kind(), std::io::ErrorKind::InvalidData);
        fs::remove_file(&path).unwrap();
    }

    // Different bytes after inventory must fail as a digest change, not Ok(None).
    fs::write(&path, b"mutated after inventory").unwrap();
    let changed_err = walker.identify_orphan(&identity).unwrap_err();
    assert_eq!(changed_err.kind(), std::io::ErrorKind::InvalidData);
    assert!(
        changed_err
            .to_string()
            .contains("changed while being scanned"),
        "{changed_err}"
    );

    // Restoring original bytes allows identification to succeed again.
    fs::write(&path, &original).unwrap();
    assert_eq!(
        walker.identify_orphan(&identity).unwrap(),
        Some(NodeKind::Data)
    );

    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn gc_plan_carries_a_consistent_inventory_summary() {
    let (directory, key, _) = create_store("gc-plan-summary");
    add_orphan(&directory, &key, b"kat orphan payload");

    let scan = scan_store(&directory, &key).unwrap();
    assert_eq!(scan.plan.core.format_version, FORMAT_VERSION);
    let summary = &scan.plan.core.inventory_summary;
    assert_eq!(summary.total_candidate_objects, 1);
    assert_eq!(
        summary.protected_object_count
            + summary.total_candidate_objects
            + summary.preserved_unidentified_count,
        summary.inventory_object_count
    );
    // Deterministic plan_id is invariant to re-serialization.
    assert_eq!(plan_id(&scan.plan.core), scan.plan.plan_id);

    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn origin_checkpoint_compaction_reclaims_prior_generations_and_honors_keep_generations() {
    let (directory, key, _) = create_store("c7-compact-and-gc");
    let (_, mut state) = load(&directory, &key).unwrap();
    let mut gen_refs = vec![state.generation];
    for i in 2..=10u64 {
        let data = format!("generation-{i}-content-{}", "x".repeat(300));
        let (content, size) =
            write_file_range(&directory, &key, &FileContent::Zeros, 0, 0, data.as_bytes()).unwrap();
        let idx = index_with_files(&[("evolving.bin", &content, size)]);
        let next = commit_index(&directory, &key, &idx, Some(&state)).unwrap();
        gen_refs.push(next.generation);
        state = next;
    }

    // Compact with keep_generations: 3 -> retains gens 8, 9, 10; gens 2..=7 become candidates.
    let report_keep = ledger::compact(
        &directory,
        PASSPHRASE,
        ledger::CompactOptions {
            keep_generations: 3,
            evidence_only: false,
            allow_behind_remote: false,
        },
    )
    .unwrap();
    assert!(report_keep.checkpoint_created);
    assert_eq!(report_keep.head_generation, 11);
    assert_eq!(report_keep.retained_prior_window, Some((8, 10)));

    let preview_keep = gc_preview(&directory, PASSPHRASE).unwrap();
    for g in &gen_refs[1..7] {
        assert!(
            preview_keep.candidate_names.contains(&object_name(&g.id)),
            "generation {} should be a candidate with keep_generations=3",
            object_name(&g.id)
        );
    }
    // Every later generation names the first one, so its record stays too.
    for g in gen_refs[..1].iter().chain(&gen_refs[7..10]) {
        assert!(
            !preview_keep.candidate_names.contains(&object_name(&g.id)),
            "retained generation {} must stay protected with keep_generations=3",
            object_name(&g.id)
        );
    }

    // Now clear retention window via compact(keep_generations: 0) -> no new checkpoint, gens 1..=10 all candidates!
    let report_clear = ledger::compact(
        &directory,
        PASSPHRASE,
        ledger::CompactOptions {
            keep_generations: 0,
            evidence_only: false,
            allow_behind_remote: false,
        },
    )
    .unwrap();
    assert!(!report_clear.checkpoint_created);
    assert_eq!(report_clear.head_generation, 11);
    assert_eq!(report_clear.retained_prior_window, None);

    let preview_all = gc_preview(&directory, PASSPHRASE).unwrap();
    for g in &gen_refs {
        assert!(
            preview_all.candidate_names.contains(&object_name(&g.id)),
            "generation {} must become candidate after keep_generations=0",
            object_name(&g.id)
        );
    }
    let plan_id = preview_all.plan_id.clone();
    gc_quarantine(&directory, PASSPHRASE, &plan_id).unwrap();

    // Remount recovery + full live file scrub MUST succeed WITHOUT generations 1..=10!
    for g in &gen_refs {
        assert!(!object_path(&directory, g).exists());
    }
    let mut validation = Validation::default();
    assert!(
        !with_objects(&directory, &key, |objects| super::super::recover(
            objects,
            &mut validation
        ))
        .unwrap()
    );
    let (loaded_idx, loaded_state) = load(&directory, &key).unwrap();
    assert_eq!(loaded_state.number(), 11);
    with_objects(&directory, &key, |objects| {
        validate_files(objects, &loaded_idx, &mut validation)
    })
    .unwrap();

    // Restore brings all prior generations back cleanly.
    gc_restore(&directory, PASSPHRASE, &plan_id).unwrap();
    for g in &gen_refs {
        assert!(object_path(&directory, g).exists());
    }

    // Repeated compaction (commit gen 12, then compact -> gen 13 seq=2) preserves genesis_origin == G_1!
    let idx12 = index_with_file("after-seq1.txt");
    let s12 = commit_index(&directory, &key, &idx12, Some(&loaded_state)).unwrap();
    assert_eq!(s12.number(), 12);
    let report_seq2 = ledger::compact(
        &directory,
        PASSPHRASE,
        ledger::CompactOptions {
            keep_generations: 0,
            evidence_only: false,
            allow_behind_remote: false,
        },
    )
    .unwrap();
    assert!(report_seq2.checkpoint_created);
    assert_eq!(report_seq2.head_generation, 13);
    let (_, head13) = load(&directory, &key).unwrap();
    let ckpt2 = head13
        .link
        .checkpoint
        .expect("gen 13 must carry seq=2 checkpoint");
    assert_eq!(ckpt2.sequence, 2);
    assert_eq!(ckpt2.genesis_origin, gen_refs[0]);
    assert_eq!(ckpt2.prior_origin, loaded_state.generation);
    assert_eq!(ckpt2.prior_origin_number, 11);

    fs::remove_dir_all(directory).unwrap();
}

/// Generation 1 is what `create_store` commits. Every later one changes a file
/// that has two chunks and a tree node.
fn commit_history(directory: &Path, key: &StoreKey, last: u64) -> Vec<CommitState> {
    let mut states = vec![load(directory, key).unwrap().1];
    for number in 2..=last {
        let zeros = FileContent::Zeros;
        let bytes = [number as u8; 300];
        let (content, size) = write_file_range(directory, key, &zeros, 0, 0, &bytes).unwrap();
        let second = CHUNK_SIZE as u64;
        let (content, size) =
            write_file_range(directory, key, &content, size, second, &bytes).unwrap();
        let index = index_with_files(&[("history.bin", &content, size)]);
        states.push(commit_index(directory, key, &index, states.last()).unwrap());
    }
    states
}

fn compact_keeping(directory: &Path, keep_generations: u64) -> ledger::CompactReport {
    let options = ledger::CompactOptions {
        keep_generations,
        evidence_only: false,
        allow_behind_remote: false,
    };
    ledger::compact(directory, PASSPHRASE, options).unwrap()
}

/// Quarantines one plan and frees its space the documented way.
fn collect_once(directory: &Path) -> GcPreview {
    let plan = gc_preview(directory, PASSPHRASE).unwrap();
    gc_quarantine(directory, PASSPHRASE, &plan.plan_id).unwrap();
    let paths = operation_paths(directory, &plan.plan_id).unwrap();
    fs::remove_dir_all(paths.operation).unwrap();
    plan
}

/// Whatever garbage collection removed, the store must still open, commit and
/// fold its evidence.
fn assert_store_works(directory: &Path, key: &StoreKey) {
    crate::store::testing::recover(directory, key).unwrap();
    let (_, state) = load(directory, key).unwrap();
    commit_index(directory, key, &index_with_file("later"), Some(&state)).unwrap();
    let options = ledger::CompactOptions {
        keep_generations: 0,
        evidence_only: true,
        allow_behind_remote: false,
    };
    let folded = ledger::compact(directory, PASSPHRASE, options).unwrap();
    assert!(folded.folded_transactions > 0);
    crate::store::testing::recover(directory, key).unwrap();
}

#[test]
fn every_batch_of_a_long_history_leaves_a_store_that_can_go_on() {
    let (directory, key, _) = create_store("connected-batches");
    let history = commit_history(&directory, &key, 9);
    compact_keeping(&directory, 0);
    let _cap = gc_plan_candidate_limit_override::Guard::set(5);

    let mut left = gc_preview(&directory, PASSPHRASE)
        .unwrap()
        .total_candidate_objects;
    assert!(left > 4 * 5, "the history must not fit into a few batches");
    while left > 0 {
        let plan = collect_once(&directory);
        assert_eq!(plan.total_candidate_objects, left);
        left -= plan.candidate_objects as u64;
        // The commit in here replaces an index page and a generation record,
        // but both are still named by the history that is left alone.
        let trial = test_directory("connected-batches-trial");
        copy_directory(&directory, &trial);
        assert_store_works(&trial, &key);
        fs::remove_dir_all(trial).unwrap();
    }
    for old in &history[..history.len() - 1] {
        assert!(!object_path(&directory, &old.generation).exists());
    }

    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn garbage_collection_keeps_a_retention_window_usable() {
    let (directory, key, _) = create_store("window-collection");
    let history = commit_history(&directory, &key, 8);
    let report = compact_keeping(&directory, 3);
    assert_eq!(report.retained_prior_window, Some((6, 8)));

    assert!(collect_once(&directory).candidate_objects > 0);
    let exists = |state: &CommitState| object_path(&directory, &state.generation).exists();
    let kept: Vec<u64> = history
        .iter()
        .filter(|state| exists(state))
        .map(CommitState::number)
        .collect();
    assert_eq!(kept, [1, 6, 7, 8]);

    assert_store_works(&directory, &key);
    let next = gc_preview(&directory, PASSPHRASE).unwrap();
    assert_eq!(next.total_candidate_objects, 0);

    // The next compaction gives up the old window with the first record.
    compact_keeping(&directory, 0);
    collect_once(&directory);
    assert!(!history.iter().any(exists));
    assert_store_works(&directory, &key);

    fs::remove_dir_all(directory).unwrap();
}

fn require_window(directory: &Path, key: &StoreKey, head: &CommitState, floor: &CommitState) {
    let window = ledger::RetainedPriorWindow {
        head_generation: head.generation,
        head_number: head.number(),
        floor_generation: floor.generation,
        floor_number: floor.number(),
    };
    with_objects(directory, key, |objects| {
        require_complete_window(objects, &window)
    })
    .unwrap();
}

/// A remote may still need the window, so garbage collection must know it even
/// if the compaction stopped halfway and nobody ran it again.
#[test]
fn an_interrupted_compaction_keeps_the_generations_it_was_asked_to_keep() {
    let (base, key, _) = create_store("interrupted-compaction");
    commit_history(&base, &key, 4);
    assert_eq!(
        compact_keeping(&base, 2).retained_prior_window,
        Some((3, 4))
    );
    let mut states = vec![load(&base, &key).unwrap().1];
    for name in ["six", "seven", "eight"] {
        let index = index_with_file(name);
        states.push(commit_index(&base, &key, &index, states.last()).unwrap());
    }

    for keep_generations in [0, 3] {
        let options = ledger::CompactOptions {
            keep_generations,
            evidence_only: false,
            allow_behind_remote: false,
        };
        let probe = test_directory("interrupted-compaction-probe");
        copy_directory(&base, &probe);
        let recorder = FaultInjectionGuard::record();
        ledger::compact(&probe, PASSPHRASE, options).unwrap();
        let checkpoints = recorder.checkpoints();
        drop(recorder);
        fs::remove_dir_all(probe).unwrap();

        let renames = checkpoints.iter().enumerate().filter(|(_, checkpoint)| {
            checkpoint.event == DurabilityEvent::Rename
                && checkpoint.context != "archive folded evidence file"
        });
        for (position, checkpoint) in renames {
            let trial = test_directory("interrupted-compaction-trial");
            copy_directory(&base, &trial);
            let guard = FaultInjectionGuard::fail_at(position + 1);
            ledger::compact(&trial, PASSPHRASE, options).unwrap_err();
            drop(guard);

            assert_store_works(&trial, &key);
            while gc_preview(&trial, PASSPHRASE)
                .unwrap_or_else(|error| panic!("{keep_generations}, {checkpoint:?}: {error}"))
                .candidate_objects
                > 0
            {
                collect_once(&trial);
            }
            if keep_generations == 3 {
                require_window(&trial, &key, &states[3], &states[1]);
            }
            fs::remove_dir_all(trial).unwrap();
        }
    }
    fs::remove_dir_all(base).unwrap();
}

#[test]
fn a_window_grows_only_while_its_generations_are_complete() {
    let (directory, key, _) = create_store("growing-window");
    commit_history(&directory, &key, 4);
    assert_eq!(
        compact_keeping(&directory, 2).retained_prior_window,
        Some((3, 4))
    );
    let untouched = test_directory("growing-window-untouched");
    copy_directory(&directory, &untouched);
    assert_eq!(
        compact_keeping(&untouched, 3).retained_prior_window,
        Some((2, 4))
    );
    // Damage is no reason to give up history.
    let (_, current) = load(&untouched, &key).unwrap();
    let kept = current.link.checkpoint.unwrap().prior_head;
    fs::write(object_path(&untouched, &kept), b"damaged").unwrap();
    let options = ledger::CompactOptions {
        keep_generations: 3,
        evidence_only: false,
        allow_behind_remote: false,
    };
    let error = ledger::compact(&untouched, PASSPHRASE, options).unwrap_err();
    assert!(!error.contains("--keep-generations"), "{error}");
    fs::remove_dir_all(untouched).unwrap();

    assert!(collect_once(&directory).candidate_objects > 0);
    for keep_generations in [3, 4] {
        let options = ledger::CompactOptions {
            keep_generations,
            evidence_only: false,
            allow_behind_remote: false,
        };
        let error = ledger::compact(&directory, PASSPHRASE, options).unwrap_err();
        assert!(error.contains("a smaller --keep-generations"), "{error}");
    }

    let next = gc_preview(&directory, PASSPHRASE).unwrap();
    assert_eq!(next.total_candidate_objects, 0);
    assert_eq!(
        compact_keeping(&directory, 2).retained_prior_window,
        Some((3, 4))
    );
    assert_store_works(&directory, &key);
    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn a_restored_plan_does_not_block_plans_that_move_its_objects_again() {
    let (directory, key, _, first) = quarantined_store("restored-again");
    assert_eq!(gc_restore(&directory, PASSPHRASE, &first).unwrap(), 1);

    let second = gc_preview(&directory, PASSPHRASE).unwrap();
    assert_ne!(second.plan_id, first);
    gc_quarantine(&directory, PASSPHRASE, &second.plan_id).unwrap();
    let empty = gc_preview(&directory, PASSPHRASE).unwrap();
    assert_eq!(empty.total_candidate_objects, 0);
    assert_eq!(
        gc_restore(&directory, PASSPHRASE, &second.plan_id).unwrap(),
        1
    );

    // Even when the objects are gone for good, the first plan is history.
    collect_once(&directory);
    let empty = gc_preview(&directory, PASSPHRASE).unwrap();
    assert_eq!(empty.total_candidate_objects, 0);
    assert_store_works(&directory, &key);

    // A restored plan with something in its quarantine is still refused.
    let quarantine = operation_paths(&directory, &first).unwrap().quarantine;
    fs::write(quarantine.join(object_name(&[3; 16])), b"unexpected").unwrap();
    gc_preview(&directory, PASSPHRASE).unwrap_err();

    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn streaming_gc_scan_plan_id_is_invariant_to_chunk_size() {
    let (directory, key, _) = create_store("streaming-chunk-invariant");
    for i in 0..32u8 {
        add_orphan(&directory, &key, &[i; 64]);
    }

    let wide_plan_id = {
        let _chunk = gc_scan_chunk_override::Guard::set(10_000);
        scan_store(&directory, &key).unwrap().plan.plan_id
    };
    let narrow_scan = {
        let _chunk = gc_scan_chunk_override::Guard::set(4);
        scan_store(&directory, &key).unwrap()
    };
    assert_eq!(
        narrow_scan.plan.plan_id, wide_plan_id,
        "streaming GC plan_id must be 100% invariant to chunk size"
    );
    assert_eq!(narrow_scan.plan.core.candidates.len(), 32);

    // Quarantine and restore under chunk = 4 must both succeed cleanly.
    {
        let _chunk = gc_scan_chunk_override::Guard::set(4);
        let q = gc_quarantine(&directory, PASSPHRASE, &wide_plan_id).unwrap();
        assert_eq!(q.candidate_objects, 32);
        let restored = gc_restore(&directory, PASSPHRASE, &wide_plan_id).unwrap();
        assert_eq!(restored, 32);
    }

    // Mid-quarantine tamper of a live object under chunk = 4 must fail closed.
    {
        let _chunk = gc_scan_chunk_override::Guard::set(4);
        let fresh_id = gc_preview(&directory, PASSPHRASE).unwrap().plan_id;
        let fresh_plan = scan_store(&directory, &key).unwrap().plan;
        persist_gc_plan(&directory, &key, &fresh_plan).unwrap();
        let (_, current) = load(&directory, &key).unwrap();
        let live_path = object_path(&directory, &current.generation);
        let orig = fs::read(&live_path).unwrap();
        let mut tampered = orig.clone();
        tampered[0] ^= 0xff;
        fs::write(&live_path, &tampered).unwrap();
        assert!(gc_quarantine(&directory, PASSPHRASE, &fresh_id).is_err());
        fs::write(&live_path, &orig).unwrap();
    }

    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn bounded_gc_plan_batches_orphans_across_multiple_quarantines_and_restores() {
    let (directory, key, _) = create_store("bounded-batches");
    let mut orphans = Vec::new();
    for i in 0..8u8 {
        orphans.push(add_orphan(&directory, &key, &[0x50 + i; 48]));
    }

    let _cap = gc_plan_candidate_limit_override::Guard::set(3);

    // Batch 1: 3 of 8.
    let p1 = gc_preview(&directory, PASSPHRASE).unwrap();
    assert_eq!(p1.candidate_objects, 3);
    assert_eq!(p1.total_candidate_objects, 8);
    assert!(p1.has_more_candidates);
    let id1 = p1.plan_id;
    gc_quarantine(&directory, PASSPHRASE, &id1).unwrap();

    // Batch 2: 3 of 5.
    let p2 = gc_preview(&directory, PASSPHRASE).unwrap();
    assert_eq!(p2.candidate_objects, 3);
    assert_eq!(p2.total_candidate_objects, 5);
    assert!(p2.has_more_candidates);
    let id2 = p2.plan_id;
    gc_quarantine(&directory, PASSPHRASE, &id2).unwrap();

    // Batch 3: 2 of 2.
    let p3 = gc_preview(&directory, PASSPHRASE).unwrap();
    assert_eq!(p3.candidate_objects, 2);
    assert_eq!(p3.total_candidate_objects, 2);
    assert!(!p3.has_more_candidates);
    let id3 = p3.plan_id;
    gc_quarantine(&directory, PASSPHRASE, &id3).unwrap();

    // After all 3 batches: 0 candidates remaining.
    let p4 = gc_preview(&directory, PASSPHRASE).unwrap();
    assert_eq!(p4.candidate_objects, 0);
    assert_eq!(p4.total_candidate_objects, 0);
    assert!(!p4.has_more_candidates);

    // Restore all three batches in reverse order cleanly.
    assert_eq!(gc_restore(&directory, PASSPHRASE, &id3).unwrap(), 2);
    assert_eq!(gc_restore(&directory, PASSPHRASE, &id2).unwrap(), 3);
    assert_eq!(gc_restore(&directory, PASSPHRASE, &id1).unwrap(), 3);
    for orphan in &orphans {
        assert!(object_path(&directory, orphan).exists());
    }

    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn streaming_gc_bucket_ranges_cover_full_keyspace_without_gaps() {
    let empty = [0usize; 256];
    let empty_ranges = build_bucket_ranges(&empty, 4);
    assert_eq!(empty_ranges, vec![(0, u128::MAX, 0)]);

    // Leading zero prefix bytes must still be included in the first bucket
    // so an object appearing between Pass 0 and Pass 1 cannot be skipped.
    let mut hist = [0usize; 256];
    hist[0x20] = 3;
    hist[0x80] = 3;
    let ranges = build_bucket_ranges(&hist, 4);
    assert_eq!(ranges.len(), 2);
    assert_eq!(ranges[0].0, 0);
    assert_eq!(ranges[0].1 + 1, ranges[1].0);
    assert_eq!(ranges[1].1, u128::MAX);

    // Verify for_each_object_streaming still sees an object in prefix 0x00
    // even when Pass 0 histogram reported 0 for prefix 0x00.
    let (directory, key, _) = create_store("streaming-leading-zero-coverage");
    let objects_dir = namespace_directory(&directory).join(OBJECTS_DIRECTORY);
    let low_id = [0x00u8; 16];
    let low_name = object_name(&low_id);
    let ct = encrypt_bytes(&key.data_key, b"low-prefix", &ObjectKind::Data.aad(&low_id)).unwrap();
    fs::write(objects_dir.join(&low_name), ct).unwrap();

    let mut seen = HashSet::new();
    for_each_object_streaming(&objects_dir, None, &hist, 4, |id, _| {
        seen.insert(id.reference.id);
        Ok(())
    })
    .unwrap();
    assert!(
        seen.contains(&low_id),
        "streaming scan must cover prefix 0x00 even when Pass 0 histogram was 0 there"
    );

    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn gc_preview_refuses_ledger_tip_from_different_lineage() {
    // Two independent stores sharing the same KDF params and passphrase
    // (same key and KDF fingerprint) but different random lineage_ids.
    let (store_a, _, _) = create_store("gc-ledger-lineage-a");
    let (store_b, _, _) = create_store("gc-ledger-lineage-b");
    ledger::compact(
        &store_a,
        PASSPHRASE,
        ledger::CompactOptions {
            keep_generations: 0,
            evidence_only: true,
            allow_behind_remote: false,
        },
    )
    .unwrap();

    // Transplant store A's authenticated ledger into store B.
    fn copy_dir_recursive(src: &Path, dst: &Path) {
        fs::create_dir_all(dst).unwrap();
        for entry in fs::read_dir(src).unwrap() {
            let entry = entry.unwrap();
            let from = entry.path();
            let to = dst.join(entry.file_name());
            if entry.file_type().unwrap().is_dir() {
                copy_dir_recursive(&from, &to);
            } else {
                fs::copy(&from, &to).unwrap();
            }
        }
    }
    let ledger_a = namespace_directory(&store_a).join(ledger::LEDGER_DIRECTORY);
    let ledger_b = namespace_directory(&store_b).join(ledger::LEDGER_DIRECTORY);
    copy_dir_recursive(&ledger_a, &ledger_b);

    let err = gc_preview(&store_b, PASSPHRASE).unwrap_err();
    assert!(
        err.contains("lineage disagrees"),
        "expected lineage mismatch refusal, got: {err}"
    );

    fs::remove_dir_all(store_a).unwrap();
    fs::remove_dir_all(store_b).unwrap();
}
