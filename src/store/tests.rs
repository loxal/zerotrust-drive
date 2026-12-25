// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

use super::testing::{
    commit_index, index_with_file, index_with_files, load, prepare_store, recover, test_key,
    write_file_range,
};
use super::*;
use crate::fault::{DurabilityEvent, FaultInjectionGuard};
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_ID: AtomicU64 = AtomicU64::new(0);

fn test_directory(label: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "zerotrust-drive-store-{label}-{}-{}",
        std::process::id(),
        TEST_ID.fetch_add(1, Ordering::Relaxed)
    ))
}

#[cfg(unix)]
#[test]
fn descriptor_directory_scan_filters_dot_entries_without_allocating_names() {
    let directory = test_directory("descriptor-directory-names");
    fs::create_dir_all(&directory).unwrap();
    fs::write(directory.join("provider-conflict"), b"evidence").unwrap();
    fs::write(directory.join("ordinary"), b"entry").unwrap();

    let descriptor = File::open(&directory).unwrap();
    let mut names = Vec::new();
    for_each_directory_entry_name(&descriptor, |name| {
        names.push(name.to_os_string());
        Ok(())
    })
    .unwrap();

    names.sort();
    assert_eq!(
        names,
        vec![
            OsString::from("ordinary"),
            OsString::from("provider-conflict")
        ]
    );
    fs::remove_dir_all(directory).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn descriptor_directory_scan_preserves_non_utf8_provider_names() {
    let directory = test_directory("descriptor-directory-non-utf8");
    fs::create_dir_all(&directory).unwrap();
    let non_utf8 = OsString::from_vec(b"provider-\xff-conflict".to_vec());
    fs::write(directory.join(&non_utf8), b"evidence").unwrap();

    let descriptor = File::open(&directory).unwrap();
    let mut names = Vec::new();
    for_each_directory_entry_name(&descriptor, |name| {
        names.push(name.to_os_string());
        Ok(())
    })
    .unwrap();

    assert_eq!(names, vec![non_utf8]);
    fs::remove_dir_all(directory).unwrap();
}

/// The `from_hex` contract, written independently of the slice-chunking
/// API: exactly `2 * N` bytes, each pair decoded high-nibble-first from
/// lowercase hex digits only.
fn reference_from_hex<const N: usize>(value: &str) -> Option<[u8; N]> {
    if value.len() != N * 2 {
        return None;
    }
    let digit = |byte: u8| {
        b"0123456789abcdef"
            .iter()
            .position(|&candidate| candidate == byte)
            .map(|position| position as u8)
    };
    let bytes = value.as_bytes();
    let mut result = [0u8; N];
    for (index, slot) in result.iter_mut().enumerate() {
        *slot = (digit(bytes[2 * index])? << 4) | digit(bytes[2 * index + 1])?;
    }
    Some(result)
}

#[test]
fn from_hex_matches_reference_decoder_including_odd_length_input() {
    // Every two-character ASCII input, valid or not.
    for high in 0u8..0x80 {
        for low in 0u8..0x80 {
            let value = String::from_utf8(vec![high, low]).unwrap();
            assert_eq!(
                from_hex::<1>(&value),
                reference_from_hex::<1>(&value),
                "input {value:?}"
            );
        }
    }

    // Odd lengths can never satisfy the exact `2 * N` length check, so
    // no trailing half-pair is ever decoded or silently dropped.
    let id = [0x5au8; 16];
    let id_hex = to_hex(&id);
    for length in 0..=(id_hex.len() + 3) {
        let value = "a".repeat(length);
        assert_eq!(from_hex::<16>(&value), reference_from_hex::<16>(&value));
        if length % 2 == 1 {
            assert_eq!(from_hex::<16>(&value), None, "odd length {length}");
        }
    }
    for odd in ["a", "abc", "0", "00f"] {
        assert_eq!(from_hex::<1>(odd), None, "input {odd:?}");
        assert_eq!(from_hex::<2>(odd), None, "input {odd:?}");
    }
    assert_eq!(from_hex::<16>(&id_hex[..31]), None);
    assert_eq!(from_hex::<16>(&format!("{id_hex}0")), None);

    // Known values, round trips, and rejected spellings.
    assert_eq!(from_hex::<4>("00ff7a10"), Some([0x00, 0xff, 0x7a, 0x10]));
    assert_eq!(from_hex::<0>(""), Some([]));
    assert_eq!(from_hex::<16>(&id_hex), Some(id));
    let digest: [u8; 32] = std::array::from_fn(|index| index as u8 * 7);
    assert_eq!(from_hex::<32>(&to_hex(&digest)), Some(digest));
    for rejected in ["00FF7A10", "00ff7a1g", "+0ff7a10", " 0ff7a10"] {
        assert_eq!(from_hex::<4>(rejected), None, "input {rejected:?}");
        assert_eq!(from_hex::<4>(rejected), reference_from_hex::<4>(rejected));
    }
    // A two-byte UTF-8 scalar has the right byte length but no hex digits.
    assert_eq!(from_hex::<1>("\u{e9}"), None);
    assert_eq!(from_hex::<1>("\u{e9}"), reference_from_hex::<1>("\u{e9}"));
}

#[test]
fn manifest_validation_requires_its_own_staging_names() {
    let key = test_key();
    let transaction_id = [0xabu8; 16];
    let transaction_hex = to_hex(&transaction_id);
    let reference = ObjectRef {
        id: [1; 16],
        digest: [2; 32],
    };
    let root = ciphertext_bytes_fingerprint(&[3; 40]).unwrap();
    let mut manifest = WriteManifest {
        format_version: FORMAT_VERSION,
        transaction_id,
        store_id: key.store_id,
        old_root: None,
        new_root: root,
        previous_generation: None,
        origin_generation: None,
        new_generation: reference,
        generation_number: 1,
        lineage_id: [4; 16],
        root_ready_name: format!("{ROOT_READY_PREFIX}{transaction_hex}.ready"),
        manifest_ready_name: format!("{MANIFEST_READY_PREFIX}{transaction_hex}.ready"),
        checkpoint_origin: None,
    };
    validate_manifest(&key, &manifest).unwrap();

    manifest.manifest_ready_name = format!("{ROOT_READY_PREFIX}{transaction_hex}.ready");
    assert!(validate_manifest(&key, &manifest).is_err());
}

#[cfg(unix)]
#[test]
fn pinned_object_publication_uses_exact_store_root_path() {
    let directory = test_directory("store-root");
    fs::create_dir_all(directory.join(OBJECT_DIRECTORY)).unwrap();
    ensure_layout(&directory).unwrap();
    let pin = NamespacePin::capture(&directory).unwrap();
    let key = test_key();

    let recorder = FaultInjectionGuard::record();
    let reference = objects_of(&directory, &key, &pin)
        .write(
            ObjectKind::Data,
            b"bounded exact-path payload",
            ObjectDurability::Immediate,
        )
        .unwrap();
    let checkpoints = recorder.checkpoints();
    drop(recorder);

    let operations = pin.store_root.exact_one_operations();
    assert_eq!(operations.len(), 1);
    assert_eq!(
        operations[0],
        crate::storage::ExactStoreOperation {
            path: fs::canonicalize(directory.join(OBJECT_DIRECTORY).join(OBJECTS_DIRECTORY))
                .unwrap()
                .join(object_name(&reference.id)),
            is_directory: false,
            intent: AccessIntent::Write,
        }
    );
    assert_eq!(
        objects_of(&directory, &key, &pin)
            .read(ObjectKind::Data, &reference)
            .unwrap(),
        b"bounded exact-path payload"
    );
    let object_path = object_path(&directory, &reference);
    let original_ciphertext = fs::read(&object_path).unwrap();
    let recorder = FaultInjectionGuard::record();
    assert!(
        !pin.write_object_file(
            &directory,
            &object_name(&reference.id),
            b"must not replace immutable ciphertext",
            ObjectDurability::Immediate,
            "publish immutable object",
        )
        .unwrap()
    );
    assert!(
        recorder.checkpoints().is_empty(),
        "an EEXIST collision must not claim a durability boundary"
    );
    drop(recorder);
    assert_eq!(fs::read(&object_path).unwrap(), original_ciphertext);
    let collision_operations = pin.store_root.exact_one_operations();
    assert_eq!(collision_operations.len(), 2);
    assert_eq!(collision_operations[1], collision_operations[0]);

    assert_eq!(checkpoints.len(), 3);
    assert_eq!(checkpoints[0].event, DurabilityEvent::Write);
    assert_eq!(checkpoints[1].event, DurabilityEvent::FileSync);
    assert_eq!(checkpoints[2].event, DurabilityEvent::DirectorySync);
    assert!(
        checkpoints
            .iter()
            .all(|checkpoint| { checkpoint.context == "publish immutable object" })
    );

    fs::remove_dir_all(directory).unwrap();
}

#[cfg(unix)]
#[test]
fn deferred_objects_become_durable_at_one_objects_barrier() {
    let directory = test_directory("deferred-object-barrier");
    fs::create_dir_all(&directory).unwrap();
    ensure_layout(&directory).unwrap();
    let pin = NamespacePin::capture(&directory).unwrap();
    let objects = namespace_directory(&directory).join(OBJECTS_DIRECTORY);

    let recorder = FaultInjectionGuard::record();
    for (id, bytes) in [(1u8, b"first deferred"), (2, b"other deferred")] {
        assert!(
            pin.write_object_file(
                &directory,
                &object_name(&[id; 16]),
                bytes,
                ObjectDurability::Deferred,
                "deferred install",
            )
            .unwrap()
        );
    }
    pin.sync_objects(&directory, "deferred barrier").unwrap();
    let observed: Vec<_> = recorder
        .checkpoints()
        .into_iter()
        .map(|checkpoint| (checkpoint.event, checkpoint.context))
        .collect();
    drop(recorder);

    let install = |event| (event, "deferred install".to_string());
    assert_eq!(
        observed,
        vec![
            install(DurabilityEvent::Write),
            install(DurabilityEvent::FileSync),
            install(DurabilityEvent::Write),
            install(DurabilityEvent::FileSync),
            (
                DurabilityEvent::DirectorySync,
                "deferred barrier".to_string()
            ),
        ],
        "a deferred install leaves the directory sync to the one barrier"
    );
    assert_eq!(
        fs::read(objects.join(object_name(&[1; 16]))).unwrap(),
        b"first deferred"
    );
    fs::remove_dir_all(directory).unwrap();
}

#[cfg(unix)]
#[test]
fn only_a_damaged_bounded_regular_object_file_is_removed_after_keeping_its_bytes() {
    let directory = test_directory("remove-damaged-object");
    fs::create_dir_all(&directory).unwrap();
    ensure_layout(&directory).unwrap();
    let pin = NamespacePin::capture(&directory).unwrap();
    let objects = namespace_directory(&directory).join(OBJECTS_DIRECTORY);
    let intact = b"authenticated replicated ciphertext".to_vec();
    let digest = digest_bytes(&intact);
    let name = object_name(&[9; 16]);
    let path = objects.join(&name);
    assert!(
        pin.write_object_file(
            &directory,
            &name,
            &intact,
            ObjectDurability::Deferred,
            "install",
        )
        .unwrap()
    );
    let mut kept: Vec<Vec<u8>> = Vec::new();
    let remove = |name: &str, max_len: u64, kept: &mut Vec<Vec<u8>>| {
        pin.remove_damaged_object_file(
            &directory,
            name,
            &digest,
            max_len,
            &mut |bytes| {
                kept.push(bytes.to_vec());
                Ok(())
            },
            "remove damaged",
        )
    };

    let recorder = FaultInjectionGuard::record();
    assert!(!remove(&name, 1 << 20, &mut kept).unwrap());
    assert!(recorder.checkpoints().is_empty(), "an intact object stays");
    assert_eq!(fs::read(&path).unwrap(), intact);
    assert!(kept.is_empty());

    let torn = fs::OpenOptions::new().write(true).open(&path).unwrap();
    torn.set_len(7).unwrap();
    drop(torn);
    assert!(remove(&name, 1 << 20, &mut kept).unwrap());
    assert_eq!(recorder.events(), vec![DurabilityEvent::Cleanup]);
    drop(recorder);
    assert!(!path.exists());
    assert_eq!(kept, vec![intact[..7].to_vec()]);

    fs::write(&path, vec![0u8; intact.len()]).unwrap();
    let error = pin
        .remove_damaged_object_file(
            &directory,
            &name,
            &digest,
            1 << 20,
            &mut |_| Err(std::io::Error::other("evidence store is full")),
            "remove damaged",
        )
        .unwrap_err();
    assert!(error.to_string().contains("evidence store is full"));
    assert!(path.exists(), "nothing is removed without its evidence");

    let error = remove(&name, 3, &mut kept).unwrap_err();
    assert!(error.to_string().contains("preserving it"), "{error}");
    assert!(path.exists(), "an oversize file is refused, not removed");

    let link = object_name(&[10; 16]);
    std::os::unix::fs::symlink(&path, objects.join(&link)).unwrap();
    remove(&link, 1 << 20, &mut kept).unwrap_err();
    assert!(
        fs::symlink_metadata(objects.join(&link))
            .unwrap()
            .file_type()
            .is_symlink()
    );

    let nested = object_name(&[11; 16]);
    fs::create_dir(objects.join(&nested)).unwrap();
    let error = remove(&nested, 1 << 20, &mut kept).unwrap_err();
    assert!(error.to_string().contains("preserving it"), "{error}");
    assert!(objects.join(&nested).is_dir());
    assert_eq!(kept.len(), 1, "a refused entry is never handed over");
    fs::remove_dir_all(directory).unwrap();
}

#[cfg(unix)]
#[test]
fn pinned_object_read_reports_corruption_at_the_captured_exact_path() {
    let directory = test_directory("pinned-corrupt-object-path");
    fs::create_dir_all(&directory).unwrap();
    ensure_layout(&directory).unwrap();
    let pin = NamespacePin::capture(&directory).unwrap();
    let key = test_key();
    let reference = objects_of(&directory, &key, &pin)
        .write(
            ObjectKind::Data,
            b"authenticated content",
            ObjectDurability::Immediate,
        )
        .unwrap();
    let exact_path = pin.objects_path.join(object_name(&reference.id));
    fs::write(&exact_path, b"provider corruption").unwrap();

    let error = objects_of(&directory, &key, &pin)
        .read(ObjectKind::Data, &reference)
        .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    assert!(
        error
            .to_string()
            .contains(&exact_path.display().to_string()),
        "diagnostic did not retain the captured exact path: {error}"
    );

    drop(pin);
    fs::remove_dir_all(directory).unwrap();
}

fn objects_of<'a>(base_path: &'a Path, key: &'a StoreKey, pin: &'a NamespacePin) -> Objects<'a> {
    Objects {
        base_path,
        key,
        pin,
    }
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

fn replace_selected_namespace(directory: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let canonical = namespace_directory(directory);
    let displaced = directory.join("provider-displaced-namespace-evidence");
    let replacement = directory.join("provider-replacement-evidence");
    fs::rename(&canonical, &displaced).unwrap();
    fs::create_dir(&canonical).unwrap();
    fs::create_dir(canonical.join(OBJECTS_DIRECTORY)).unwrap();
    fs::create_dir(canonical.join(EVIDENCE_DIRECTORY)).unwrap();
    (canonical, displaced, replacement)
}

fn restore_displaced_namespace(paths: &(PathBuf, PathBuf, PathBuf)) {
    fs::rename(&paths.0, &paths.2).unwrap();
    fs::rename(&paths.1, &paths.0).unwrap();
}

fn replace_evidence_directory(directory: &Path) -> (PathBuf, PathBuf) {
    let namespace = namespace_directory(directory);
    let canonical = namespace.join(EVIDENCE_DIRECTORY);
    let displaced = namespace.join("provider-displaced-evidence");
    fs::rename(&canonical, &displaced).unwrap();
    fs::create_dir(&canonical).unwrap();
    fs::write(canonical.join("provider-sentinel.keep"), b"preserve").unwrap();
    (canonical, displaced)
}

fn replace_objects_directory(directory: &Path) -> (PathBuf, PathBuf) {
    let namespace = namespace_directory(directory);
    let canonical = namespace.join(OBJECTS_DIRECTORY);
    let displaced = namespace.join("provider-displaced-objects");
    fs::rename(&canonical, &displaced).unwrap();
    fs::create_dir(&canonical).unwrap();
    fs::write(canonical.join("provider-sentinel.keep"), b"preserve").unwrap();
    (canonical, displaced)
}

#[test]
fn pinned_object_publication_rejects_a_replaced_final_name_without_retrying() {
    let directory = test_directory("pinned-object-name-race");
    fs::create_dir_all(&directory).unwrap();
    ensure_layout(&directory).unwrap();
    let pin = NamespacePin::capture(&directory).unwrap();
    let objects = directory.join(OBJECT_DIRECTORY).join(OBJECTS_DIRECTORY);
    let action_objects = objects.clone();
    let hook =
        namespace_test_hook::Guard::arm("before pinned object name verification", move || {
            let created = fs::read_dir(&action_objects)
                .unwrap()
                .next()
                .unwrap()
                .unwrap()
                .path();
            fs::rename(&created, action_objects.join("provider-displaced.keep")).unwrap();
            fs::write(&created, b"provider replacement").unwrap();
        });
    let error = objects_of(&directory, &test_key(), &pin)
        .write(
            ObjectKind::Data,
            b"authenticated local bytes",
            ObjectDurability::Immediate,
        )
        .unwrap_err();
    drop(hook);
    assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
    assert_eq!(
        fs::read(objects.join("provider-displaced.keep"))
            .unwrap()
            .len(),
        CIPHERTEXT_OVERHEAD as usize + b"authenticated local bytes".len()
    );
    assert!(fs::read_dir(&objects).unwrap().count() >= 2);
    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn pinned_root_load_rejects_replaced_generation_object_namespace() {
    let directory = test_directory("pinned-root-load-object-race");
    fs::create_dir_all(&directory).unwrap();
    let key = test_key();
    let index = index_with_file("generation.txt");
    commit_index(&directory, &key, &index, None).unwrap();
    let pin = NamespacePin::capture(&directory).unwrap();
    let action_directory = directory.clone();
    let hook = namespace_test_hook::Guard::arm("before pinned object read", move || {
        replace_objects_directory(&action_directory);
    });
    let error = super::load(objects_of(&directory, &key, &pin)).unwrap_err();
    drop(hook);
    assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
    let namespace = directory.join(OBJECT_DIRECTORY);
    assert!(
        fs::read_dir(namespace.join("provider-displaced-objects"))
            .unwrap()
            .count()
            >= 2
    );
    assert_eq!(
        fs::read(
            namespace
                .join(OBJECTS_DIRECTORY)
                .join("provider-sentinel.keep")
        )
        .unwrap(),
        b"preserve"
    );
    drop(pin);
    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn pinned_existing_exchange_probe_never_recreates_missing_layout() {
    let directory = test_directory("pinned-probe-missing-layout");
    fs::create_dir_all(&directory).unwrap();
    ensure_layout(&directory).unwrap();
    let pin = NamespacePin::capture(&directory).unwrap();
    let evidence = directory.join(OBJECT_DIRECTORY).join(EVIDENCE_DIRECTORY);
    fs::remove_dir(&evidence).unwrap();
    let error = probe_atomic_exchange_with_pin(&directory, &pin).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
    assert!(
        !evidence.exists(),
        "existing-store probe recreated missing evidence"
    );
    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn pinned_evidence_audit_detects_directory_replacement_without_scanning_it() {
    let directory = test_directory("pinned-evidence-audit-race");
    fs::create_dir_all(&directory).unwrap();
    ensure_layout(&directory).unwrap();
    let pin = NamespacePin::capture(&directory).unwrap();
    let action_directory = directory.clone();
    let hook = namespace_test_hook::Guard::arm("before pinned evidence inventory", move || {
        replace_evidence_directory(&action_directory);
    });
    let error = audit_manifest_evidence(
        objects_of(&directory, &test_key(), &pin),
        &mut Validation::default(),
    )
    .unwrap_err();
    drop(hook);
    assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
    assert_eq!(
        fs::read(
            directory
                .join(OBJECT_DIRECTORY)
                .join(EVIDENCE_DIRECTORY)
                .join("provider-sentinel.keep")
        )
        .unwrap(),
        b"preserve"
    );
    drop(pin);
    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn pinned_known_evidence_uses_retained_directory_and_fails_closed_on_replacement() {
    let directory = test_directory("pinned-known-evidence-race");
    fs::create_dir_all(&directory).unwrap();
    ensure_layout(&directory).unwrap();
    let stage = directory.join("transaction.ready");
    fs::write(&stage, b"authenticated evidence").unwrap();
    let pin = NamespacePin::capture(&directory).unwrap();
    let action_directory = directory.clone();
    let hook = namespace_test_hook::Guard::arm("before pinned evidence rename", move || {
        replace_evidence_directory(&action_directory);
    });
    let error = retain_known_file(
        &directory,
        &stage,
        b"authenticated evidence",
        "normal-00112233445566778899aabbccddeeff-root",
        "test pinned evidence retention",
        &pin,
    )
    .unwrap_err();
    drop(hook);
    assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
    let namespace = directory.join(OBJECT_DIRECTORY);
    assert_eq!(
        fs::read(
            namespace
                .join("provider-displaced-evidence")
                .join("normal-00112233445566778899aabbccddeeff-root.retained")
        )
        .unwrap(),
        b"authenticated evidence"
    );
    assert_eq!(
        fs::read(
            namespace
                .join(EVIDENCE_DIRECTORY)
                .join("provider-sentinel.keep")
        )
        .unwrap(),
        b"preserve"
    );
    drop(pin);
    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn pinned_manifest_evidence_link_cannot_be_diverted() {
    let directory = test_directory("pinned-manifest-evidence-race");
    fs::create_dir_all(&directory).unwrap();
    ensure_layout(&directory).unwrap();
    let manifest = directory.join(WRITE_MANIFEST);
    fs::write(&manifest, b"authenticated manifest").unwrap();
    let pin = NamespacePin::capture(&directory).unwrap();
    let action_directory = directory.clone();
    let hook = namespace_test_hook::Guard::arm("before pinned manifest evidence link", move || {
        replace_evidence_directory(&action_directory);
    });
    let error = retain_manifest_last(
        &directory,
        &manifest,
        b"authenticated manifest",
        "normal-00112233445566778899aabbccddeeff-manifest",
        &pin,
    )
    .unwrap_err();
    drop(hook);
    assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
    let namespace = directory.join(OBJECT_DIRECTORY);
    assert_eq!(
        fs::read(
            namespace
                .join("provider-displaced-evidence")
                .join("normal-00112233445566778899aabbccddeeff-manifest.durable")
        )
        .unwrap(),
        b"authenticated manifest"
    );
    assert_eq!(
        fs::read(
            namespace
                .join(EVIDENCE_DIRECTORY)
                .join("provider-sentinel.keep")
        )
        .unwrap(),
        b"preserve"
    );
    assert_eq!(fs::read(&manifest).unwrap(), b"authenticated manifest");
    drop(pin);
    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn pinned_evidence_collision_and_missing_source_preserve_every_name() {
    let directory = test_directory("pinned-evidence-collision");
    fs::create_dir_all(&directory).unwrap();
    ensure_layout(&directory).unwrap();
    let pin = NamespacePin::capture(&directory).unwrap();
    let stage = directory.join("transaction.ready");
    fs::write(&stage, b"authenticated evidence").unwrap();
    let evidence = directory.join(OBJECT_DIRECTORY).join(EVIDENCE_DIRECTORY);
    let target = evidence.join("normal-00112233445566778899aabbccddeeff-root.retained");
    let action_target = target.clone();
    let hook = namespace_test_hook::Guard::arm("before pinned evidence rename", move || {
        fs::write(&action_target, b"provider conflict").unwrap();
    });
    let error = retain_known_file(
        &directory,
        &stage,
        b"authenticated evidence",
        "normal-00112233445566778899aabbccddeeff-root",
        "test pinned evidence collision",
        &pin,
    )
    .unwrap_err();
    drop(hook);
    assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
    assert_eq!(fs::read(&stage).unwrap(), b"authenticated evidence");
    assert_eq!(fs::read(&target).unwrap(), b"provider conflict");

    let missing = directory.join("missing.ready");
    assert!(
        retain_known_file(
            &directory,
            &missing,
            b"missing evidence",
            "normal-ffeeddccbbaa99887766554433221100-root",
            "test missing known evidence",
            &pin
        )
        .is_err()
    );
    drop(pin);
    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn pinned_commit_refuses_namespace_replacement_before_root_publication() {
    let directory = test_directory("pinned-commit-namespace-race");
    fs::create_dir_all(&directory).unwrap();
    let key = test_key();
    let (content, size) =
        write_file_range(&directory, &key, &FileContent::Zeros, 0, 0, b"old content").unwrap();
    let mut old_index = index_with_file("old.txt");
    let entry = old_index.get_mut(2).unwrap();
    entry.content = content;
    entry.size = size;
    let old_state = commit_index(&directory, &key, &old_index, None).unwrap();
    let old_root = fs::read(directory.join(ROOT_FILE)).unwrap();

    let mut new_index = old_index.clone();
    new_index.rename(2, 1, "new.txt");
    let pin = NamespacePin::capture(&directory).unwrap();
    let action_directory = directory.clone();
    let hook = namespace_test_hook::Guard::arm("before root publication", move || {
        replace_selected_namespace(&action_directory);
    });
    let failure = commit(
        objects_of(&directory, &key, &pin),
        &new_index,
        &BTreeMap::new(),
        Some(&old_state),
    )
    .unwrap_err();
    drop(hook);
    assert_eq!(failure.error.kind(), std::io::ErrorKind::AlreadyExists);
    assert!(failure.recovery_required);
    assert_eq!(fs::read(directory.join(ROOT_FILE)).unwrap(), old_root);
    assert!(directory.join(WRITE_MANIFEST).exists());

    let paths = (
        directory.join(OBJECT_DIRECTORY),
        directory.join("provider-displaced-namespace-evidence"),
        directory.join("provider-replacement-evidence"),
    );
    drop(pin);
    restore_displaced_namespace(&paths);
    recover(&directory, &key).unwrap();
    assert_eq!(load(&directory, &key).unwrap().0, new_index);
    assert!(
        paths.2.is_dir(),
        "provider replacement evidence was discarded"
    );
    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn key_file_missing_before_the_write_intent_allows_another_try() {
    for (replacement, latches) in [(None, false), (Some(&b"damaged"[..]), true)] {
        let directory = test_directory("commit-key-file-race");
        fs::create_dir_all(&directory).unwrap();
        let key = test_key();
        let old_state = commit_index(&directory, &key, &index_with_file("old.txt"), None).unwrap();
        let new_index = index_with_file("new.txt");
        let key_path = directory.join("_kdf.json");
        let key_file = fs::read(&key_path).unwrap();
        let pin = NamespacePin::capture(&directory).unwrap();
        let hooked_path = key_path.clone();
        let hook = namespace_test_hook::Guard::arm("after generation preparation", move || {
            fs::remove_file(&hooked_path).unwrap();
            if let Some(bytes) = replacement {
                fs::write(&hooked_path, bytes).unwrap();
            }
        });
        let commit_new = || {
            commit(
                objects_of(&directory, &key, &pin),
                &new_index,
                &BTreeMap::new(),
                Some(&old_state),
            )
        };
        let failure = commit_new().unwrap_err();
        drop(hook);
        assert_eq!(failure.recovery_required, latches, "{}", failure.error);
        assert_eq!(
            failure.error.kind() == std::io::ErrorKind::InvalidData,
            latches
        );
        assert!(!directory.join(WRITE_MANIFEST).exists());

        fs::write(&key_path, key_file).unwrap();
        commit_new().unwrap();
        assert_eq!(load(&directory, &key).unwrap().0, new_index);
        drop(pin);
        fs::remove_dir_all(directory).unwrap();
    }
}

#[test]
fn pinned_commit_latches_replacement_at_manifest_last_boundary() {
    let directory = test_directory("pinned-commit-manifest-last-race");
    fs::create_dir_all(&directory).unwrap();
    let key = test_key();
    let old_index = index_with_file("old.txt");
    let old_state = commit_index(&directory, &key, &old_index, None).unwrap();
    let old_root = fs::read(directory.join(ROOT_FILE)).unwrap();
    let new_index = index_with_file("new.txt");
    let pin = NamespacePin::capture(&directory).unwrap();
    let action_directory = directory.clone();
    let hook = namespace_test_hook::Guard::arm("after manifest completion", move || {
        replace_selected_namespace(&action_directory);
    });
    let failure = commit(
        objects_of(&directory, &key, &pin),
        &new_index,
        &BTreeMap::new(),
        Some(&old_state),
    )
    .unwrap_err();
    drop(hook);
    assert_eq!(failure.error.kind(), std::io::ErrorKind::AlreadyExists);
    assert!(failure.recovery_required);
    assert!(failure.own_intent_may_be_durable);
    assert_ne!(fs::read(directory.join(ROOT_FILE)).unwrap(), old_root);

    let paths = (
        directory.join(OBJECT_DIRECTORY),
        directory.join("provider-displaced-namespace-evidence"),
        directory.join("provider-replacement-evidence"),
    );
    drop(pin);
    restore_displaced_namespace(&paths);
    assert_eq!(load(&directory, &key).unwrap().0, new_index);
    assert!(!recover(&directory, &key).unwrap());
    assert!(
        paths.2.is_dir(),
        "provider replacement evidence was discarded"
    );
    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn pinned_recovery_refuses_namespace_replacement_before_root_publication() {
    let directory = test_directory("pinned-recovery-namespace-race");
    fs::create_dir_all(&directory).unwrap();
    let key = test_key();
    let old_index = index_with_file("old.txt");
    let old_state = commit_index(&directory, &key, &old_index, None).unwrap();
    let old_root = fs::read(directory.join(ROOT_FILE)).unwrap();
    let new_index = index_with_file("new.txt");

    let trace = test_directory("pinned-recovery-trace");
    copy_directory(&directory, &trace);
    let recorder = FaultInjectionGuard::record();
    let (_, trace_state) = load(&trace, &key).unwrap();
    commit_index(&trace, &key, &new_index, Some(&trace_state)).unwrap();
    let manifest_publish = recorder
        .events()
        .iter()
        .position(|event| *event == DurabilityEvent::Rename)
        .unwrap()
        + 1;
    drop(recorder);
    fs::remove_dir_all(trace).unwrap();

    let injector = FaultInjectionGuard::fail_at(manifest_publish);
    assert!(commit_index(&directory, &key, &new_index, Some(&old_state)).is_err());
    drop(injector);
    assert!(directory.join(WRITE_MANIFEST).exists());

    let pin = NamespacePin::capture(&directory).unwrap();
    let action_directory = directory.clone();
    let hook = namespace_test_hook::Guard::arm("before recovery root publication", move || {
        replace_selected_namespace(&action_directory);
    });
    let error = super::recover(
        objects_of(&directory, &key, &pin),
        &mut Validation::default(),
    )
    .unwrap_err();
    drop(hook);
    assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
    assert_eq!(fs::read(directory.join(ROOT_FILE)).unwrap(), old_root);

    let paths = (
        directory.join(OBJECT_DIRECTORY),
        directory.join("provider-displaced-namespace-evidence"),
        directory.join("provider-replacement-evidence"),
    );
    drop(pin);
    restore_displaced_namespace(&paths);
    recover(&directory, &key).unwrap();
    assert_eq!(load(&directory, &key).unwrap().0, new_index);
    assert!(
        paths.2.is_dir(),
        "provider replacement evidence was discarded"
    );
    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn every_commit_checkpoint_recovers_to_exact_old_or_new_generation() {
    let baseline = test_directory("crash-baseline");
    fs::create_dir_all(&baseline).unwrap();
    let key = test_key();
    let old_index = index_with_file("old.txt");
    let old_state = commit_index(&baseline, &key, &old_index, None).unwrap();
    let old_root_bytes = fs::read(baseline.join(ROOT_FILE)).unwrap();
    let new_index = index_with_file("new.txt");

    let successful = test_directory("crash-success");
    copy_directory(&baseline, &successful);
    let (_, successful_old) = load(&successful, &key).unwrap();
    let recorder = FaultInjectionGuard::record();
    commit_index(&successful, &key, &new_index, Some(&successful_old)).unwrap();
    let events = recorder.events();
    drop(recorder);
    assert!(events.contains(&DurabilityEvent::Write));
    assert!(events.contains(&DurabilityEvent::FileSync));
    assert!(events.contains(&DurabilityEvent::Rename));
    assert!(events.contains(&DurabilityEvent::DirectorySync));
    assert!(events.contains(&DurabilityEvent::Cleanup));
    fs::remove_dir_all(successful).unwrap();

    for checkpoint in 1..=events.len() {
        let crashed = test_directory(&format!("commit-crash-{checkpoint}"));
        copy_directory(&baseline, &crashed);
        fs::write(crashed.join("conflict-evidence.keep"), b"preserve me").unwrap();
        let (_, state) = load(&crashed, &key).unwrap();
        let injector = FaultInjectionGuard::fail_at(checkpoint);
        let result = commit_index(&crashed, &key, &new_index, Some(&state));
        drop(injector);
        assert!(result.is_err(), "checkpoint {checkpoint} was not exercised");

        recover(&crashed, &key).unwrap();
        let (visible, visible_state) = load(&crashed, &key).unwrap();
        assert!(
            visible == old_index || visible == new_index,
            "checkpoint {checkpoint} exposed a mixed/unknown generation"
        );
        if visible == old_index {
            assert_eq!(
                fs::read(crashed.join(ROOT_FILE)).unwrap(),
                old_root_bytes,
                "checkpoint {checkpoint} changed the exact old root bytes"
            );
        } else {
            assert_eq!(visible_state.number(), old_state.number() + 1);
            assert_eq!(visible_state.link.previous, Some(old_state.generation));
            assert_eq!(visible_state.link.origin, Some(old_state.generation));
            assert_eq!(visible_state.link.lineage_id, old_state.link.lineage_id);
        }
        assert_eq!(
            fs::read(crashed.join("conflict-evidence.keep")).unwrap(),
            b"preserve me"
        );
        fs::remove_dir_all(crashed).unwrap();
    }

    assert_eq!(old_state.number(), 1);
    fs::remove_dir_all(baseline).unwrap();
}

#[test]
fn pre_intent_staging_orphans_are_preserved_without_blocking_retry() {
    let baseline = test_directory("pre-intent-orphan-baseline");
    fs::create_dir_all(&baseline).unwrap();
    let key = test_key();
    let old_index = index_with_file("old.txt");
    let old_state = commit_index(&baseline, &key, &old_index, None).unwrap();
    let new_index = index_with_file("new.txt");

    let trace = test_directory("pre-intent-orphan-trace");
    copy_directory(&baseline, &trace);
    let (_, trace_state) = load(&trace, &key).unwrap();
    let recorder = FaultInjectionGuard::record();
    commit_index(&trace, &key, &new_index, Some(&trace_state)).unwrap();
    let manifest_publish = recorder
        .events()
        .iter()
        .position(|event| *event == DurabilityEvent::Rename)
        .unwrap()
        + 1;
    drop(recorder);
    fs::remove_dir_all(trace).unwrap();

    let injector = FaultInjectionGuard::fail_at(manifest_publish - 1);
    assert!(commit_index(&baseline, &key, &new_index, Some(&old_state)).is_err());
    drop(injector);
    assert!(!baseline.join(WRITE_MANIFEST).exists());
    let orphans: Vec<_> = fs::read_dir(&baseline)
        .unwrap()
        .map(|entry| entry.unwrap())
        .filter(|entry| {
            entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.starts_with("_z3-") && name.ends_with(".ready"))
        })
        .map(|entry| (entry.file_name(), fs::read(entry.path()).unwrap()))
        .collect();
    assert!(orphans.len() >= 2, "root and manifest staging must survive");

    assert!(!recover(&baseline, &key).unwrap());
    commit_index(&baseline, &key, &new_index, Some(&old_state)).unwrap();
    assert_eq!(load(&baseline, &key).unwrap().0, new_index);
    for (name, bytes) in orphans {
        assert_eq!(
            fs::read(baseline.join(name)).unwrap(),
            bytes,
            "pre-intent staging evidence must not be deleted or replaced"
        );
    }

    fs::remove_dir_all(baseline).unwrap();
}

#[test]
fn recovery_is_fault_injected_and_idempotent_without_discarding_evidence() {
    let baseline = test_directory("recovery-baseline");
    fs::create_dir_all(&baseline).unwrap();
    let key = test_key();
    let old_index = index_with_file("old.txt");
    let old_state = commit_index(&baseline, &key, &old_index, None).unwrap();
    let new_index = index_with_file("new.txt");

    // The first namespace event is authenticated manifest publication.
    // Fail immediately afterward to leave a durable roll-forward intent
    // while the old root remains canonical.
    let trace_dir = test_directory("recovery-trace");
    copy_directory(&baseline, &trace_dir);
    let recorder = FaultInjectionGuard::record();
    commit_index(&trace_dir, &key, &new_index, Some(&old_state)).unwrap();
    let commit_events = recorder.events();
    drop(recorder);
    fs::remove_dir_all(trace_dir).unwrap();
    let manifest_publish = commit_events
        .iter()
        .position(|event| *event == DurabilityEvent::Rename)
        .unwrap()
        + 1;

    let pending = test_directory("recovery-pending");
    copy_directory(&baseline, &pending);
    let injector = FaultInjectionGuard::fail_at(manifest_publish);
    assert!(commit_index(&pending, &key, &new_index, Some(&old_state)).is_err());
    drop(injector);
    assert!(pending.join(WRITE_MANIFEST).exists());
    assert_eq!(
        load(&pending, &key).unwrap().0.get(2).unwrap().name,
        "old.txt"
    );

    let recovery_trace = test_directory("recovery-count");
    copy_directory(&pending, &recovery_trace);
    let recorder = FaultInjectionGuard::record();
    recover(&recovery_trace, &key).unwrap();
    let recovery_events = recorder.events();
    drop(recorder);
    assert!(recovery_events.contains(&DurabilityEvent::Recovery));
    fs::remove_dir_all(recovery_trace).unwrap();

    for checkpoint in 1..=recovery_events.len() {
        let crashed = test_directory(&format!("recovery-crash-{checkpoint}"));
        copy_directory(&pending, &crashed);
        fs::write(crashed.join("provider-conflict.keep"), b"evidence").unwrap();
        let injector = FaultInjectionGuard::fail_at(checkpoint);
        let result = recover(&crashed, &key);
        drop(injector);
        assert!(
            result.is_err(),
            "recovery checkpoint {checkpoint} was not hit"
        );
        recover(&crashed, &key).unwrap();
        assert!(!recover(&crashed, &key).unwrap());
        assert_eq!(load(&crashed, &key).unwrap().0, new_index);
        assert_eq!(
            fs::read(crashed.join("provider-conflict.keep")).unwrap(),
            b"evidence"
        );
        fs::remove_dir_all(crashed).unwrap();
    }

    fs::remove_dir_all(pending).unwrap();
    fs::remove_dir_all(baseline).unwrap();
}

#[test]
fn recovery_refuses_a_provider_root_sibling_without_discarding_it() {
    let baseline = test_directory("provider-sibling-baseline");
    fs::create_dir_all(&baseline).unwrap();
    let key = test_key();
    let old_index = index_with_file("old.txt");
    let old_state = commit_index(&baseline, &key, &old_index, None).unwrap();
    let new_index = index_with_file("new.txt");

    let trace = test_directory("provider-sibling-trace");
    copy_directory(&baseline, &trace);
    let recorder = FaultInjectionGuard::record();
    commit_index(&trace, &key, &new_index, Some(&old_state)).unwrap();
    let manifest_publish = recorder
        .events()
        .iter()
        .position(|event| *event == DurabilityEvent::Rename)
        .unwrap()
        + 1;
    drop(recorder);
    fs::remove_dir_all(trace).unwrap();

    let injector = FaultInjectionGuard::fail_at(manifest_publish);
    assert!(commit_index(&baseline, &key, &new_index, Some(&old_state)).is_err());
    drop(injector);
    let sibling = baseline.join("_root (conflicted copy).age");
    fs::write(&sibling, b"provider evidence").unwrap();

    let error = recover(&baseline, &key).unwrap_err();
    assert!(error.to_string().contains("cloud-conflict"), "{error}");
    assert_eq!(load(&baseline, &key).unwrap().0, old_index);
    assert_eq!(fs::read(&sibling).unwrap(), b"provider evidence");
    assert!(baseline.join(WRITE_MANIFEST).exists());

    fs::remove_dir_all(baseline).unwrap();
}

#[test]
fn recovery_keeps_old_root_until_every_new_object_is_materialized() {
    let directory = test_directory("partial-new-generation");
    fs::create_dir_all(&directory).unwrap();
    let key = test_key();
    let old_index = index_with_file("old.txt");
    let old_state = commit_index(&directory, &key, &old_index, None).unwrap();
    let old_root = fs::read(directory.join(ROOT_FILE)).unwrap();

    let mut new_index = index_with_file("new.txt");
    let (content, size) =
        write_file_range(&directory, &key, &FileContent::Zeros, 0, 0, &[0x5a; 300]).unwrap();
    let (_, data) = content.object().unwrap();
    let entry = new_index.get_mut(2).unwrap();
    entry.content = content;
    entry.size = size;

    let trace = test_directory("partial-new-generation-trace");
    copy_directory(&directory, &trace);
    let recorder = FaultInjectionGuard::record();
    let (_, trace_state) = load(&trace, &key).unwrap();
    commit_index(&trace, &key, &new_index, Some(&trace_state)).unwrap();
    let manifest_publish = recorder
        .events()
        .iter()
        .position(|event| *event == DurabilityEvent::Rename)
        .unwrap()
        + 1;
    drop(recorder);
    fs::remove_dir_all(trace).unwrap();

    let injector = FaultInjectionGuard::fail_at(manifest_publish);
    assert!(commit_index(&directory, &key, &new_index, Some(&old_state)).is_err());
    drop(injector);
    assert!(directory.join(WRITE_MANIFEST).exists());
    fs::remove_file(object_path(&directory, &data)).unwrap();

    let error = recover(&directory, &key).unwrap_err();
    assert!(
        error.to_string().contains("not completely materialized"),
        "{error}"
    );
    assert_eq!(
        fs::read(directory.join(ROOT_FILE)).unwrap(),
        old_root,
        "recovery must not publish an incomplete new generation"
    );
    assert!(directory.join(WRITE_MANIFEST).exists());

    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn remount_audits_manifest_evidence_moved_by_a_provider_race() {
    let directory = test_directory("manifest-evidence-audit");
    fs::create_dir_all(&directory).unwrap();
    let key = test_key();
    commit_index(&directory, &key, &index_with_file("committed.txt"), None).unwrap();

    let evidence = directory.join(OBJECT_DIRECTORY).join(EVIDENCE_DIRECTORY);
    let retained = fs::read_dir(&evidence)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| {
                    name.starts_with("normal-") && name.ends_with("-manifest.retained")
                })
        })
        .expect("successful commit must retain its canonical manifest");
    fs::remove_file(&retained).unwrap();
    fs::write(&retained, b"provider replacement evidence").unwrap();

    let error = recover(&directory, &key).unwrap_err();
    assert!(error.to_string().contains("is not authentic"), "{error}");
    assert_eq!(
        fs::read(&retained).unwrap(),
        b"provider replacement evidence",
        "foreign conflict evidence must remain available for reconciliation"
    );

    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn completed_update_manifest_requires_exact_displaced_root_evidence() {
    let directory = test_directory("completed-manifest-root-evidence");
    fs::create_dir_all(&directory).unwrap();
    let key = test_key();
    let old_state = commit_index(&directory, &key, &index_with_file("old.txt"), None).unwrap();
    commit_index(
        &directory,
        &key,
        &index_with_file("new.txt"),
        Some(&old_state),
    )
    .unwrap();
    let visible_root = fs::read(directory.join(ROOT_FILE)).unwrap();
    let evidence = directory.join(OBJECT_DIRECTORY).join(EVIDENCE_DIRECTORY);
    let retained_root = fs::read_dir(&evidence)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("normal-") && name.ends_with("-root.retained"))
        })
        .expect("completed update must retain its displaced root");
    fs::remove_file(&retained_root).unwrap();
    File::open(&evidence).unwrap().sync_all().unwrap();

    let error = recover(&directory, &key).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("no readable displaced-root evidence"),
        "{error}"
    );
    assert_eq!(
        fs::read(directory.join(ROOT_FILE)).unwrap(),
        visible_root,
        "evidence audit must not alter the visible root"
    );
    assert!(!retained_root.exists());

    fs::remove_dir_all(directory).unwrap();
}

fn assert_history_misses(error: &std::io::Error, generation: &CommitState) {
    let name = object_name(&generation.generation.id);
    assert_eq!(
        error.to_string(),
        format!(
            "the history of the current state is not complete: immutable object {name} is missing"
        )
    );
}

#[test]
fn completed_update_manifest_requires_complete_displaced_generation() {
    let directory = test_directory("completed-manifest-old-generation");
    fs::create_dir_all(&directory).unwrap();
    let key = test_key();
    let old_state = commit_index(&directory, &key, &index_with_file("old.txt"), None).unwrap();
    let new_index = index_with_file("new.txt");
    commit_index(&directory, &key, &new_index, Some(&old_state)).unwrap();
    let evidence = directory.join(OBJECT_DIRECTORY).join(EVIDENCE_DIRECTORY);
    let update_transaction = fs::read_dir(&evidence)
        .unwrap()
        .filter_map(Result::ok)
        .find_map(|entry| {
            let name = entry.file_name();
            let name = name.to_str()?;
            if !name.ends_with("-manifest.durable") {
                return None;
            }
            let manifest = decode_manifest(&key, fs::read(entry.path()).ok()?).ok()?;
            (manifest.generation_number == 2)
                .then(|| format!("normal-{}", to_hex(&manifest.transaction_id)))
        })
        .expect("the update must retain a durable manifest anchor");
    for entry in fs::read_dir(&evidence).unwrap() {
        let entry = entry.unwrap();
        if !entry
            .file_name()
            .to_string_lossy()
            .starts_with(&update_transaction)
        {
            fs::remove_file(entry.path()).unwrap();
        }
    }
    File::open(&evidence).unwrap().sync_all().unwrap();
    let old_generation = object_path(&directory, &old_state.generation);
    fs::remove_file(&old_generation).unwrap();
    File::open(old_generation.parent().unwrap())
        .unwrap()
        .sync_all()
        .unwrap();
    assert_eq!(
        load(&directory, &key).unwrap().0,
        new_index,
        "the current head alone does not dereference its previous generation"
    );

    let error = recover(&directory, &key).unwrap_err();
    assert_history_misses(&error, &old_state);
    assert!(!old_generation.exists());

    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn completed_update_manifest_requires_complete_displaced_ancestry() {
    let directory = test_directory("completed-manifest-old-ancestry");
    fs::create_dir_all(&directory).unwrap();
    let key = test_key();
    let first = commit_index(&directory, &key, &index_with_file("first.txt"), None).unwrap();
    let second = commit_index(
        &directory,
        &key,
        &index_with_file("second.txt"),
        Some(&first),
    )
    .unwrap();
    let current_index = index_with_file("third.txt");
    commit_index(&directory, &key, &current_index, Some(&second)).unwrap();

    let evidence = directory.join(OBJECT_DIRECTORY).join(EVIDENCE_DIRECTORY);
    let latest_transaction = fs::read_dir(&evidence)
        .unwrap()
        .filter_map(Result::ok)
        .find_map(|entry| {
            let name = entry.file_name();
            let name = name.to_str()?;
            if !name.ends_with("-manifest.durable") {
                return None;
            }
            let manifest = decode_manifest(&key, fs::read(entry.path()).ok()?).ok()?;
            (manifest.generation_number == 3)
                .then(|| format!("normal-{}", to_hex(&manifest.transaction_id)))
        })
        .expect("the third commit must retain a durable manifest anchor");
    for entry in fs::read_dir(&evidence).unwrap() {
        let entry = entry.unwrap();
        if !entry
            .file_name()
            .to_string_lossy()
            .starts_with(&latest_transaction)
        {
            fs::remove_file(entry.path()).unwrap();
        }
    }
    File::open(&evidence).unwrap().sync_all().unwrap();

    let first_generation = object_path(&directory, &first.generation);
    fs::remove_file(&first_generation).unwrap();
    File::open(first_generation.parent().unwrap())
        .unwrap()
        .sync_all()
        .unwrap();
    assert_eq!(
        load(&directory, &key).unwrap().0,
        current_index,
        "the current and immediate previous generation do not dereference older ancestry"
    );

    let error = recover(&directory, &key).unwrap_err();
    assert_history_misses(&error, &first);
    assert!(
        !first_generation.exists(),
        "the failed audit must not fabricate missing ancestry"
    );

    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn retained_manifest_ready_requires_complete_new_generation_lineage() {
    let directory = test_directory("manifest-ready-new-lineage");
    fs::create_dir_all(&directory).unwrap();
    let key = test_key();
    let old_index = index_with_file("old.txt");
    let old_state = commit_index(&directory, &key, &old_index, None).unwrap();
    let new_index = index_with_file("unpublished.txt");

    let trace = test_directory("manifest-ready-new-lineage-trace");
    copy_directory(&directory, &trace);
    let (_, trace_state) = load(&trace, &key).unwrap();
    let recorder = FaultInjectionGuard::record();
    commit_index(&trace, &key, &new_index, Some(&trace_state)).unwrap();
    let manifest_publish = recorder
        .events()
        .iter()
        .position(|event| *event == DurabilityEvent::Rename)
        .unwrap()
        + 1;
    drop(recorder);
    fs::remove_dir_all(trace).unwrap();

    let injector = FaultInjectionGuard::fail_at(manifest_publish - 1);
    assert!(commit_index(&directory, &key, &new_index, Some(&old_state)).is_err());
    drop(injector);
    assert!(!directory.join(WRITE_MANIFEST).exists());
    let manifest_ready = fs::read_dir(&directory)
        .unwrap()
        .map(|entry| entry.unwrap())
        .find(|entry| {
            entry.file_name().to_str().is_some_and(|name| {
                name.starts_with(MANIFEST_READY_PREFIX) && name.ends_with(".ready")
            })
        })
        .expect("the failed pre-intent commit must retain its manifest-ready file");
    let manifest_ciphertext = fs::read(manifest_ready.path()).unwrap();
    let manifest = decode_manifest(&key, manifest_ciphertext).unwrap();
    let evidence = directory.join(OBJECT_DIRECTORY).join(EVIDENCE_DIRECTORY);
    let retained_name = format!(
        "normal-{}-manifest-ready.retained",
        to_hex(&manifest.transaction_id)
    );
    fs::rename(manifest_ready.path(), evidence.join(retained_name)).unwrap();
    File::open(&evidence).unwrap().sync_all().unwrap();
    File::open(&directory).unwrap().sync_all().unwrap();

    let missing_generation = object_path(&directory, &manifest.new_generation);
    fs::remove_file(&missing_generation).unwrap();
    File::open(missing_generation.parent().unwrap())
        .unwrap()
        .sync_all()
        .unwrap();
    assert_eq!(
        load(&directory, &key).unwrap().0,
        old_index,
        "the unpublished branch must not change the canonical root"
    );

    let error = recover(&directory, &key).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("complete authenticated new-generation lineage"),
        "{error}"
    );
    assert!(
        !missing_generation.exists(),
        "the failed audit must not fabricate discarded conflict evidence"
    );

    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn pending_manifest_fails_first_recovery_when_displaced_lineage_is_missing() {
    let directory = test_directory("pending-manifest-missing-old-lineage");
    fs::create_dir_all(&directory).unwrap();
    let key = test_key();
    let old_index = index_with_file("old.txt");
    let old_state = commit_index(&directory, &key, &old_index, None).unwrap();
    let new_index = index_with_file("new.txt");

    let trace = test_directory("pending-manifest-missing-old-lineage-trace");
    copy_directory(&directory, &trace);
    let (_, trace_state) = load(&trace, &key).unwrap();
    let recorder = FaultInjectionGuard::record();
    commit_index(&trace, &key, &new_index, Some(&trace_state)).unwrap();
    let root_evidence_durable = recorder
        .checkpoints()
        .iter()
        .rposition(|checkpoint| {
            checkpoint.context == "retain displaced authenticated root evidence"
        })
        .expect("the update must durably retain its displaced root")
        + 1;
    drop(recorder);
    fs::remove_dir_all(trace).unwrap();

    let injector = FaultInjectionGuard::fail_at(root_evidence_durable);
    assert!(commit_index(&directory, &key, &new_index, Some(&old_state)).is_err());
    drop(injector);
    let (manifest, _) = read_manifest(&directory, &key)
        .unwrap()
        .expect("the interrupted commit must retain canonical write intent");
    let transaction_hex = to_hex(&manifest.transaction_id);
    let retained_root_name = format!("normal-{transaction_hex}-root.retained");
    let evidence = directory.join(OBJECT_DIRECTORY).join(EVIDENCE_DIRECTORY);
    for entry in fs::read_dir(&evidence).unwrap() {
        let entry = entry.unwrap();
        if entry.file_name() != OsStr::new(&retained_root_name) {
            fs::remove_file(entry.path()).unwrap();
        }
    }
    File::open(&evidence).unwrap().sync_all().unwrap();
    assert!(evidence.join(&retained_root_name).exists());

    let missing_generation = object_path(&directory, &old_state.generation);
    fs::remove_file(&missing_generation).unwrap();
    File::open(missing_generation.parent().unwrap())
        .unwrap()
        .sync_all()
        .unwrap();
    let visible_root = fs::read(directory.join(ROOT_FILE)).unwrap();
    assert_eq!(
        load(&directory, &key).unwrap().0,
        new_index,
        "the current snapshot alone does not dereference its displaced ancestry"
    );

    let error = recover(&directory, &key).unwrap_err();
    assert_history_misses(&error, &old_state);
    assert_eq!(
        fs::read(directory.join(ROOT_FILE)).unwrap(),
        visible_root,
        "the first failed recovery must not mutate the visible new root"
    );
    assert!(directory.join(WRITE_MANIFEST).exists());
    assert!(evidence.join(retained_root_name).exists());

    fs::remove_dir_all(directory).unwrap();
}

#[cfg(unix)]
#[test]
fn failed_pinned_object_write_unlinks_partial_file_after_identity_check() {
    let directory = test_directory("failed-pinned-object-write-cleanup");
    fs::create_dir_all(&directory).unwrap();
    ensure_layout(&directory).unwrap();
    let key = test_key();
    let pin = NamespacePin::capture(&directory).unwrap();
    let objects = namespace_directory(&directory).join(OBJECTS_DIRECTORY);
    let list_objects = || -> std::collections::BTreeSet<String> {
        fs::read_dir(&objects)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect()
    };
    let before = list_objects();

    let injector = FaultInjectionGuard::fail_at_matching(
        crate::fault::DurabilityCheckpoint::new(DurabilityEvent::Write, "publish immutable object"),
        1,
    );
    let error = objects_of(&directory, &key, &pin)
        .write(
            ObjectKind::Data,
            b"partial payload that fails at write checkpoint",
            ObjectDurability::Immediate,
        )
        .unwrap_err();
    drop(injector);
    assert!(fault::is_injected_crash(&error), "{error}");
    assert_eq!(
        list_objects(),
        before,
        "a failed O_EXCL immediate object write must unlink its own partial file"
    );

    let deferred_name = object_name(&[0x5a; 16]);
    let injector = FaultInjectionGuard::fail_at_matching(
        crate::fault::DurabilityCheckpoint::new(DurabilityEvent::Write, "deferred write fault"),
        1,
    );
    let error = pin
        .write_object_file(
            &directory,
            &deferred_name,
            b"deferred partial payload",
            ObjectDurability::Deferred,
            "deferred write fault",
        )
        .unwrap_err();
    drop(injector);
    assert!(fault::is_injected_crash(&error), "{error}");
    assert!(
        !objects.join(&deferred_name).exists(),
        "a failed O_EXCL deferred object write must unlink its own partial file"
    );

    // If the entry's (dev, ino) no longer matches, cleanup must preserve it.
    let preserved_name = object_name(&[0x6b; 16]);
    let preserved_path = objects.join(&preserved_name);
    fs::write(&preserved_path, b"replacement bytes").unwrap();
    let preserved_meta = fs::metadata(&preserved_path).unwrap();
    let objects_dir = File::open(&objects).unwrap();
    unlink_partial_exclusive_file_at(
        &objects_dir,
        OsStr::new(&preserved_name),
        (preserved_meta.dev(), preserved_meta.ino().wrapping_add(1)),
    );
    assert_eq!(fs::read(&preserved_path).unwrap(), b"replacement bytes");

    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn manifest_readback_classifier_is_three_state() {
    let expected = b"authenticated-manifest-ciphertext";
    assert!(manifest_readback_indicates_own_intent(
        &Ok(expected.to_vec()),
        expected,
    ));
    assert!(!manifest_readback_indicates_own_intent(
        &Ok(b"different-manifest-ciphertext".to_vec()),
        expected,
    ));
    assert!(!manifest_readback_indicates_own_intent(
        &Err(std::io::Error::new(std::io::ErrorKind::NotFound, "missing")),
        expected,
    ));
    assert!(!manifest_readback_indicates_own_intent(
        &Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "not a bounded regular file"
        )),
        expected,
    ));
    for transient in [
        std::io::Error::new(std::io::ErrorKind::PermissionDenied, "EACCES"),
        std::io::Error::new(std::io::ErrorKind::Interrupted, "EINTR"),
        std::io::Error::new(std::io::ErrorKind::OutOfMemory, "ENOMEM"),
        std::io::Error::from_raw_os_error(libc::EIO),
        std::io::Error::other("transient provider readback failure"),
    ] {
        assert!(
            manifest_readback_indicates_own_intent(&Err(transient), expected),
            "unknown read-back errors must stay conservative (own_intent_may_be_durable = true)"
        );
    }
}

#[cfg(unix)]
#[test]
fn manifest_publish_failure_readback_sets_own_intent_may_be_durable_conservatively() {
    enum ReadbackCase {
        NonNotFoundError,
        Missing,
        DifferentBytes,
        MatchingBytes,
    }

    for (label, case, expected_flag) in [
        ("non-notfound-err", ReadbackCase::NonNotFoundError, true),
        ("missing", ReadbackCase::Missing, false),
        ("different-bytes", ReadbackCase::DifferentBytes, false),
        ("matching-bytes", ReadbackCase::MatchingBytes, true),
    ] {
        let directory = test_directory(&format!("manifest-readback-{label}"));
        fs::create_dir_all(&directory).unwrap();
        let key = test_key();
        let old_index = index_with_file("old.txt");
        let old_state = commit_index(&directory, &key, &old_index, None).unwrap();
        let new_index = index_with_file("new.txt");
        let pin = NamespacePin::capture(&directory).unwrap();

        let injector = FaultInjectionGuard::fail_at_matching(
            crate::fault::DurabilityCheckpoint::new(
                DurabilityEvent::Rename,
                "publish authenticated manifest",
            ),
            1,
        );
        let hook_dir = directory.clone();
        let hook = namespace_test_hook::Guard::arm(
            "before manifest publish failure readback",
            move || {
                let manifest_path = hook_dir.join(WRITE_MANIFEST);
                match case {
                    ReadbackCase::NonNotFoundError => {
                        let backup = hook_dir.join("manifest-backup.keep");
                        fs::rename(&manifest_path, &backup).unwrap();
                        // O_NOFOLLOW on a symlink returns ELOOP (non-NotFound, non-InvalidData)
                        // regardless of process UID.
                        std::os::unix::fs::symlink(&backup, &manifest_path).unwrap();
                    }
                    ReadbackCase::Missing => {
                        fs::remove_file(&manifest_path).unwrap();
                    }
                    ReadbackCase::DifferentBytes => {
                        fs::write(&manifest_path, b"rival-manifest-ciphertext").unwrap();
                    }
                    ReadbackCase::MatchingBytes => {}
                }
            },
        );

        let failure = commit(
            objects_of(&directory, &key, &pin),
            &new_index,
            &BTreeMap::new(),
            Some(&old_state),
        )
        .unwrap_err();
        drop(hook);
        drop(injector);

        assert!(failure.recovery_required, "{label}");
        assert_eq!(
            failure.own_intent_may_be_durable, expected_flag,
            "case {label} produced wrong own_intent_may_be_durable"
        );

        drop(pin);
        fs::remove_dir_all(directory).unwrap();
    }
}

#[test]
fn audit_manifest_evidence_refuses_evidence_exceeding_cap_with_efbig() {
    let directory = test_directory("evidence-entry-cap-efbig");
    fs::create_dir_all(&directory).unwrap();
    let key = test_key();

    let state0 = commit_index(&directory, &key, &index_with_file("g0.txt"), None).unwrap();
    let state1 = commit_index(&directory, &key, &index_with_file("g1.txt"), Some(&state0)).unwrap();
    let state2 = commit_index(&directory, &key, &index_with_file("g2.txt"), Some(&state1)).unwrap();

    let evidence_dir = namespace_directory(&directory).join(EVIDENCE_DIRECTORY);
    let count_at_cap = fs::read_dir(&evidence_dir).unwrap().count();
    assert!(
        count_at_cap >= 6,
        "two update commits should retain at least 6 evidence entries, found {count_at_cap}"
    );

    let pin = NamespacePin::capture(&directory).unwrap();
    {
        let _cap = evidence_entry_limit_override::Guard::set(count_at_cap);
        audit_manifest_evidence(
            objects_of(&directory, &key, &pin),
            &mut Validation::default(),
        )
        .unwrap();
        assert!(
            !super::recover(
                objects_of(&directory, &key, &pin),
                &mut Validation::default()
            )
            .unwrap()
        );
    }

    let _state3 =
        commit_index(&directory, &key, &index_with_file("g3.txt"), Some(&state2)).unwrap();
    let count_over_cap = fs::read_dir(&evidence_dir).unwrap().count();
    assert!(count_over_cap > count_at_cap);

    {
        let _cap = evidence_entry_limit_override::Guard::set(count_at_cap);
        let audit_err = audit_manifest_evidence(
            objects_of(&directory, &key, &pin),
            &mut Validation::default(),
        )
        .unwrap_err();
        assert_eq!(audit_err.raw_os_error(), Some(libc::EFBIG));
        let recover_err = super::recover(
            objects_of(&directory, &key, &pin),
            &mut Validation::default(),
        )
        .unwrap_err();
        assert_eq!(recover_err.raw_os_error(), Some(libc::EFBIG));
    }

    // Restoring the default cap permits audit and recovery again.
    audit_manifest_evidence(
        objects_of(&directory, &key, &pin),
        &mut Validation::default(),
    )
    .unwrap();
    assert!(
        !super::recover(
            objects_of(&directory, &key, &pin),
            &mut Validation::default()
        )
        .unwrap()
    );

    drop(pin);
    fs::remove_dir_all(directory).unwrap();
}

/// Everything a mount checks: retained evidence with its generations, then
/// the files of the current generation.
fn check_like_a_mount(
    objects: Objects<'_>,
    validation: &mut Validation,
) -> std::io::Result<(bool, FileIndex, CommitState)> {
    let recovered = super::recover(objects, validation)?;
    let (index, state) = super::load(objects)?;
    validate_files(objects, &index, validation)?;
    Ok((recovered, index, state))
}

struct History {
    directory: PathBuf,
    key: StoreKey,
    big: (FileContent, u64),
    state: CommitState,
}

/// Commits `generations` versions of `small.txt` beside an unchanged
/// `big.bin` with one data chunk at each of `chunks`.
fn commit_history(label: &str, chunks: &[u64], generations: u8) -> History {
    let directory = test_directory(label);
    let key = test_key();
    prepare_store(&directory, &key);
    let mut big = (FileContent::Zeros, 0);
    for &chunk in chunks {
        let bytes = [chunk as u8 | 1; 300];
        let offset = chunk * CHUNK_SIZE as u64;
        big = write_file_range(&directory, &key, &big.0, big.1, offset, &bytes).unwrap();
    }
    let mut state = None;
    for generation in 1..=generations {
        let index = index_with_small_file(&directory, &key, &big, generation);
        state = Some(commit_index(&directory, &key, &index, state.as_ref()).unwrap());
    }
    History {
        directory,
        key,
        big,
        state: state.unwrap(),
    }
}

fn index_with_small_file(
    directory: &Path,
    key: &StoreKey,
    big: &(FileContent, u64),
    marker: u8,
) -> FileIndex {
    let (small, size) =
        write_file_range(directory, key, &FileContent::Zeros, 0, 0, &[marker; 300]).unwrap();
    index_with_files(&[("big.bin", &big.0, big.1), ("small.txt", &small, size)])
}

#[test]
fn mount_audit_and_recovery_read_each_object_once_across_generations() {
    // Four chunks below two tree nodes and their parent.
    let History {
        directory,
        key,
        big,
        state,
    } = commit_history("audit-recovery-memoize", &[0, 1, 2, 256], 5);

    // Generation 6 replaces chunk 256 and shares everything else.
    let big = write_file_range(
        &directory,
        &key,
        &big.0,
        big.1,
        256 * CHUNK_SIZE as u64,
        &[b'Z'; 300],
    )
    .unwrap();
    let index_6 = index_with_small_file(&directory, &key, &big, 6);
    let state_6 = commit_index(&directory, &key, &index_6, Some(&state)).unwrap();

    let pin = NamespacePin::capture(&directory).unwrap();
    let objects = objects_of(&directory, &key, &pin);
    let reads = ObjectReadCounterGuard::start();
    let mut validation = Validation::default();
    let (recovered, index, _) = check_like_a_mount(objects, &mut validation).unwrap();
    assert!(!recovered);
    assert_eq!(index, index_6);
    assert_eq!(reads.snapshot().data, 4 + 1 + 6);
    assert_eq!(reads.snapshot().tree, 3 + 2);

    // An interrupted generation 7: intent published, root still the old one.
    let index_7 = index_with_small_file(&directory, &key, &big, 7);
    let injector = FaultInjectionGuard::fail_at_matching(
        crate::fault::DurabilityCheckpoint::new(
            DurabilityEvent::Rename,
            "publish authenticated manifest",
        ),
        1,
    );
    let error = commit_index(&directory, &key, &index_7, Some(&state_6)).unwrap_err();
    drop(injector);
    assert!(fault::is_injected_crash(&error), "{error}");
    assert!(directory.join(WRITE_MANIFEST).exists());

    reads.reset();
    let mut validation = Validation::default();
    authenticate_recovery_intent_before_probe(objects, &mut validation).unwrap();
    let (recovered, index, state_7) = check_like_a_mount(objects, &mut validation).unwrap();
    assert!(recovered);
    assert_eq!(state_7.number(), 7);
    assert_eq!(index, index_7);
    assert_eq!(reads.snapshot().data, 4 + 1 + 7);
    assert_eq!(reads.snapshot().tree, 3 + 2);

    drop(pin);
    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn a_full_validation_cache_only_costs_repeated_reads() {
    let History { directory, key, .. } = commit_history("cache-cap-fallback", &[0, 1, 2], 6);
    let pin = NamespacePin::capture(&directory).unwrap();
    let objects = objects_of(&directory, &key, &pin);
    let reads = ObjectReadCounterGuard::start();
    let data_reads = |max_entries: usize| {
        reads.reset();
        let mut validation = Validation {
            contents: ValidatedObjectCache::with_max_entries(max_entries),
            ..Validation::default()
        };
        check_like_a_mount(objects, &mut validation).unwrap();
        assert!(validation.contents.len() <= max_entries);
        reads.snapshot().data
    };

    let complete = data_reads(1000);
    assert_eq!(complete, 3 + 6, "every chunk of every generation once");
    let bounded = data_reads(2);
    let none = data_reads(0);
    assert!(
        complete < bounded && bounded < none,
        "{complete} < {bounded} < {none}"
    );

    drop(pin);
    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn damage_in_an_older_generation_stops_recovery() {
    let directory = test_directory("historical-damage");
    let key = test_key();
    prepare_store(&directory, &key);
    let (old, old_size) =
        write_file_range(&directory, &key, &FileContent::Zeros, 0, 0, &[b'h'; 300]).unwrap();
    let old_index = index_with_files(&[("old.txt", &old, old_size)]);
    let state = commit_index(&directory, &key, &old_index, None).unwrap();
    commit_index(&directory, &key, &index_with_file("new.txt"), Some(&state)).unwrap();

    let (_, chunk) = old.object().unwrap();
    let path = object_path(&directory, &chunk);
    let mut damaged = fs::read(&path).unwrap();
    damaged[0] ^= 0xff;
    fs::write(&path, damaged).unwrap();

    let error = recover(&directory, &key).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData, "{error}");
    fs::remove_dir_all(directory).unwrap();
}
