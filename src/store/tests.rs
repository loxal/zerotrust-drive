// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

use super::*;
use crate::crypto::{FORMAT_VERSION as KDF_FORMAT_VERSION, KdfParams, SALT_LEN, derive_key};
use crate::fault::{DurabilityEvent, FaultInjectionGuard};
use crate::fs::{DirChild, InodeEntry, InodeKind};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_ID: AtomicU64 = AtomicU64::new(0);

fn test_directory(label: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "zerotrust-drive-v2-{label}-{}-{}",
        std::process::id(),
        TEST_ID.fetch_add(1, Ordering::Relaxed)
    ))
}

fn test_key() -> [u8; 32] {
    derive_key(
        "v2-test-passphrase",
        &KdfParams {
            format_version: KDF_FORMAT_VERSION,
            algorithm: "argon2id".to_string(),
            salt: vec![7; SALT_LEN],
            m_cost: 8,
            t_cost: 1,
            p_cost: 1,
        },
    )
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

fn kdf_fingerprint() -> RecoveryFingerprint {
    RecoveryFingerprint::Exact {
        bytes: b"authenticated-test-kdf".to_vec(),
    }
}

#[test]
fn manifest_validation_requires_its_own_staging_names() {
    let transaction_id = [0xabu8; 16];
    let transaction_hex = to_hex(&transaction_id);
    let reference = ObjectRef {
        id: [1; 16],
        digest: [2; 32],
    };
    let root = ciphertext_bytes_fingerprint(&[3; 40]).unwrap();
    let mut manifest = WriteManifest {
        manifest_version: MANIFEST_VERSION,
        transaction_id,
        kdf_fingerprint: kdf_fingerprint(),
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
    validate_manifest(&manifest).unwrap();

    manifest.manifest_ready_name = format!("{ROOT_READY_PREFIX}{transaction_hex}.ready");
    assert!(validate_manifest(&manifest).is_err());
}

#[cfg(unix)]
#[test]
fn pinned_object_publication_uses_exact_store_root_path_with_checkpoint_parity() {
    let directory = test_directory("store-root");
    fs::create_dir_all(directory.join(OBJECT_DIRECTORY)).unwrap();
    ensure_layout(&directory).unwrap();
    let pin = NamespacePin::capture(&directory).unwrap();
    let key = test_key();

    let recorder = FaultInjectionGuard::record();
    let reference = write_object_with_pin(
        &directory,
        &key,
        ObjectKind::Data,
        b"bounded exact-path payload",
        Some(&pin),
    )
    .unwrap();
    let store_root_checkpoints = recorder.checkpoints();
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
        read_object_with_pin(&directory, &key, ObjectKind::Data, &reference, Some(&pin),).unwrap(),
        b"bounded exact-path payload"
    );
    let object_path = object_path(&directory, &reference).unwrap();
    let original_ciphertext = fs::read(&object_path).unwrap();
    let recorder = FaultInjectionGuard::record();
    assert!(
        !pin.write_object_file(
            &directory,
            &object_name(&reference.id),
            b"must not replace immutable ciphertext",
            ObjectDurability::Immediate,
            "publish immutable v2 object",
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

    let comparison = test_directory("direct-helper");
    fs::create_dir_all(comparison.join(OBJECT_DIRECTORY)).unwrap();
    ensure_layout(&comparison).unwrap();
    let recorder = FaultInjectionGuard::record();
    write_object(
        &comparison,
        &key,
        ObjectKind::Data,
        b"bounded exact-path payload",
    )
    .unwrap();
    let direct_helper_checkpoints = recorder.checkpoints();
    drop(recorder);

    assert_eq!(
        store_root_checkpoints, direct_helper_checkpoints,
        "StoreRoot must not add, remove, reorder, or relabel an immutable-object durability checkpoint"
    );
    assert_eq!(store_root_checkpoints.len(), 3);
    assert_eq!(store_root_checkpoints[0].event, DurabilityEvent::Write);
    assert_eq!(store_root_checkpoints[1].event, DurabilityEvent::FileSync);
    assert_eq!(
        store_root_checkpoints[2].event,
        DurabilityEvent::DirectorySync
    );
    assert!(
        store_root_checkpoints
            .iter()
            .all(|checkpoint| { checkpoint.context == "publish immutable v2 object" })
    );

    fs::remove_dir_all(comparison).unwrap();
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
    let reference = write_object_with_pin(
        &directory,
        &key,
        ObjectKind::Data,
        b"authenticated content",
        Some(&pin),
    )
    .unwrap();
    let exact_path = pin.objects_path.join(object_name(&reference.id));
    fs::write(&exact_path, b"provider corruption").unwrap();

    let error = read_object_with_pin(&directory, &key, ObjectKind::Data, &reference, Some(&pin))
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

fn index_with_file(name: &str) -> DiskIndex {
    let root = InodeEntry {
        name: String::new(),
        kind: InodeKind::Directory,
        disk_filename: String::new(),
        size: 0,
        perm: 0o755,
        uid: 501,
        gid: 20,
        atime_secs: 1,
        mtime_secs: 1,
        ctime_secs: 1,
        nlink: 2,
        parent: 1,
    };
    let file = InodeEntry {
        name: name.to_string(),
        kind: InodeKind::File,
        disk_filename: String::new(),
        size: 0,
        perm: 0o600,
        uid: 501,
        gid: 20,
        atime_secs: 1,
        mtime_secs: 1,
        ctime_secs: 1,
        nlink: 1,
        parent: 1,
    };
    let mut index = DiskIndex {
        next_inode: 3,
        next_file_id: 1,
        inodes: HashMap::from([(1, root), (2, file)]),
        children: HashMap::from([(
            1,
            vec![DirChild {
                name: name.to_string(),
                inode: 2,
            }],
        )]),
        child_names: HashMap::new(),
    };
    index.rebuild_child_names();
    index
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

fn commit_index(
    directory: &Path,
    key: &[u8; 32],
    index: &DiskIndex,
    previous: Option<&CommitState>,
) -> std::io::Result<CommitState> {
    let kdf_path = directory.join("_kdf.json");
    if !kdf_path.exists() {
        fs::write(&kdf_path, b"authenticated-test-kdf")?;
    }
    let json = serde_json::to_vec(index).unwrap();
    commit(directory, key, &json, previous, &kdf_fingerprint())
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
        namespace_test_hook::Guard::arm("before pinned v2 object name verification", move || {
            let created = fs::read_dir(&action_objects)
                .unwrap()
                .next()
                .unwrap()
                .unwrap()
                .path();
            fs::rename(&created, action_objects.join("provider-displaced.keep")).unwrap();
            fs::write(&created, b"provider replacement").unwrap();
        });
    let error = write_object_with_pin(
        &directory,
        &test_key(),
        ObjectKind::Data,
        b"authenticated local bytes",
        Some(&pin),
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
    let hook = namespace_test_hook::Guard::arm("before pinned v2 object read", move || {
        replace_objects_directory(&action_directory);
    });
    let error = load_with_pin(&directory, &key, &pin).unwrap_err();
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
    let hook = namespace_test_hook::Guard::arm("before pinned v2 evidence inventory", move || {
        replace_evidence_directory(&action_directory);
    });
    let error = audit_manifest_evidence(
        &directory,
        &test_key(),
        Some(&pin),
        &mut ValidatedObjectCache::new(),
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
    let hook = namespace_test_hook::Guard::arm("before pinned v2 evidence rename", move || {
        replace_evidence_directory(&action_directory);
    });
    let error = retain_known_file_with_pin(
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
    let hook =
        namespace_test_hook::Guard::arm("before pinned v2 manifest evidence link", move || {
            replace_evidence_directory(&action_directory);
        });
    let error = retain_manifest_last_with_pin(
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
    let hook = namespace_test_hook::Guard::arm("before pinned v2 evidence rename", move || {
        fs::write(&action_target, b"provider conflict").unwrap();
    });
    let error = retain_known_file_with_pin(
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
        retain_known_file_with_pin(
            &directory,
            &missing,
            b"missing evidence",
            "normal-ffeeddccbbaa99887766554433221100-root",
            "test missing known evidence",
            &pin,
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
    let (file_root, size) = write_file_range(&directory, &key, "", 0, 0, b"old content").unwrap();
    let mut old_index = index_with_file("old.txt");
    old_index.inodes.get_mut(&2).unwrap().disk_filename = file_root;
    old_index.inodes.get_mut(&2).unwrap().size = size;
    let old_state = commit_index(&directory, &key, &old_index, None).unwrap();
    let old_root = fs::read(directory.join(ROOT_FILE)).unwrap();

    let mut new_index = old_index.clone();
    new_index.inodes.get_mut(&2).unwrap().name = "new.txt".to_string();
    new_index.children.get_mut(&1).unwrap()[0].name = "new.txt".to_string();
    let json = serde_json::to_vec(&new_index).unwrap();
    let pin = NamespacePin::capture(&directory).unwrap();
    let action_directory = directory.clone();
    let hook = namespace_test_hook::Guard::arm("before v2 root publication", move || {
        replace_selected_namespace(&action_directory);
    });
    let failure = commit_with_phase_pinned(
        &directory,
        &key,
        &json,
        Some(&old_state),
        &kdf_fingerprint(),
        &pin,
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
    recover(&directory, &key, &kdf_fingerprint()).unwrap();
    assert_eq!(load(&directory, &key).unwrap().0, new_index);
    assert!(
        paths.2.is_dir(),
        "provider replacement evidence was discarded"
    );
    fs::remove_dir_all(directory).unwrap();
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
    let json = serde_json::to_vec(&new_index).unwrap();
    let pin = NamespacePin::capture(&directory).unwrap();
    let action_directory = directory.clone();
    let hook = namespace_test_hook::Guard::arm("after v2 manifest completion", move || {
        replace_selected_namespace(&action_directory);
    });
    let failure = commit_with_phase_pinned(
        &directory,
        &key,
        &json,
        Some(&old_state),
        &kdf_fingerprint(),
        &pin,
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
    assert!(!recover(&directory, &key, &kdf_fingerprint()).unwrap());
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
    let hook = namespace_test_hook::Guard::arm("before v2 recovery root publication", move || {
        replace_selected_namespace(&action_directory);
    });
    let error = recover_with_namespace_pin(
        &directory,
        &key,
        &kdf_fingerprint(),
        &pin,
        &mut ValidatedObjectCache::new(),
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
    recover(&directory, &key, &kdf_fingerprint()).unwrap();
    assert_eq!(load(&directory, &key).unwrap().0, new_index);
    assert!(
        paths.2.is_dir(),
        "provider replacement evidence was discarded"
    );
    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn chunk_tree_random_io_and_truncate_are_file_size_independent() {
    let directory = test_directory("chunk-tree");
    fs::create_dir_all(&directory).unwrap();
    let key = test_key();

    let (low_root, low_size) = write_file_range(&directory, &key, "", 0, 0, b"head").unwrap();
    let far_sparse_size = CHUNK_SIZE as u64 * TREE_FANOUT + 4;
    let low_root = truncate_file(&directory, &key, &low_root, low_size, far_sparse_size).unwrap();
    assert_eq!(
        read_file_range(
            &directory,
            &key,
            &low_root,
            far_sparse_size,
            CHUNK_SIZE as u64 * TREE_FANOUT,
            4,
        )
        .unwrap(),
        b"\0\0\0\0",
        "sparse growth must not alias chunk zero at the next radix span"
    );
    assert_eq!(
        read_file_range(&directory, &key, &low_root, far_sparse_size, 0, 4).unwrap(),
        b"head"
    );

    let chunk_200 = CHUNK_SIZE as u64 * 200;
    let (short_tree, short_size) =
        write_file_range(&directory, &key, "", 0, chunk_200, b"survives").unwrap();
    let grown_size = CHUNK_SIZE as u64 * 301 + 1;
    let short_tree = truncate_file(&directory, &key, &short_tree, short_size, grown_size).unwrap();
    let shrunk_size = CHUNK_SIZE as u64 * 260 + 1;
    let short_tree = truncate_file(&directory, &key, &short_tree, grown_size, shrunk_size).unwrap();
    assert_eq!(
        read_file_range(&directory, &key, &short_tree, shrunk_size, chunk_200, 8,).unwrap(),
        b"survives",
        "shrinking above a short radix tree must not wrap the EOF digit and prune live chunks"
    );

    let zero_offset = CHUNK_SIZE as u64 * TREE_FANOUT;
    let (zero_root, zero_size) =
        write_file_range(&directory, &key, "", 0, zero_offset, b"\0\0\0\0").unwrap();
    validate_reachable_file(&directory, &key, &zero_root, zero_size).unwrap();
    assert_eq!(
        read_file_range(&directory, &key, &zero_root, zero_size, zero_offset, 4).unwrap(),
        b"\0\0\0\0"
    );
    let (populated_root, populated_size) =
        write_file_range(&directory, &key, "", 0, zero_offset, b"data").unwrap();
    let (cleared_root, cleared_size) = write_file_range(
        &directory,
        &key,
        &populated_root,
        populated_size,
        zero_offset,
        b"\0\0\0\0",
    )
    .unwrap();
    validate_reachable_file(&directory, &key, &cleared_root, cleared_size).unwrap();
    assert_eq!(
        read_file_range(
            &directory,
            &key,
            &cleared_root,
            cleared_size,
            zero_offset,
            4,
        )
        .unwrap(),
        b"\0\0\0\0"
    );

    let far_offset = CHUNK_SIZE as u64 * 3 + 17;
    let (root, size) = write_file_range(&directory, &key, "", 0, far_offset, b"tail").unwrap();
    assert_eq!(size, far_offset + 4);
    assert_eq!(
        read_file_range(&directory, &key, &root, size, far_offset - 3, 7).unwrap(),
        b"\0\0\0tail"
    );

    let (root, size) = write_file_range(
        &directory,
        &key,
        &root,
        size,
        CHUNK_SIZE as u64 - 2,
        b"abcdef",
    )
    .unwrap();
    let object_count = fs::read_dir(directory.join(OBJECT_DIRECTORY).join(OBJECTS_DIRECTORY))
        .unwrap()
        .count();
    let (same_root, same_size) = write_file_range(
        &directory,
        &key,
        &root,
        size,
        CHUNK_SIZE as u64 - 2,
        b"abcdef",
    )
    .unwrap();
    assert_eq!((same_root, same_size), (root.clone(), size));
    assert_eq!(
        fs::read_dir(directory.join(OBJECT_DIRECTORY).join(OBJECTS_DIRECTORY),)
            .unwrap()
            .count(),
        object_count,
        "an identical write must not create immutable cloud objects"
    );
    assert_eq!(
        read_file_range(&directory, &key, &root, size, CHUNK_SIZE as u64 - 4, 10,).unwrap(),
        b"\0\0abcdef\0\0"
    );

    let shrunk_size = CHUNK_SIZE as u64 + 1;
    let root = truncate_file(&directory, &key, &root, size, shrunk_size).unwrap();
    let grown_size = far_offset + 4;
    let root = truncate_file(&directory, &key, &root, shrunk_size, grown_size).unwrap();
    assert_eq!(
        read_file_range(&directory, &key, &root, grown_size, far_offset, 4).unwrap(),
        b"\0\0\0\0"
    );
    validate_reachable_file(&directory, &key, &root, grown_size).unwrap();

    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn cached_read_fills_a_complete_request_across_chunk_boundaries() {
    let directory = test_directory("cached-cross-chunk-read");
    fs::create_dir_all(&directory).unwrap();
    let key = test_key();

    let first = vec![0x5a; CHUNK_SIZE];
    let tail = vec![0xa5; 8 * 1024];
    let (root, size) = write_file_range(&directory, &key, "", 0, 0, &first).unwrap();
    let (root, size) =
        write_file_range(&directory, &key, &root, size, CHUNK_SIZE as u64, &tail).unwrap();

    let requested = CHUNK_SIZE + tail.len();
    let data = read_file_range(&directory, &key, &root, size, 0, requested).unwrap();
    assert_eq!(data.len(), requested);
    assert_eq!(&data[..CHUNK_SIZE], first.as_slice());
    assert_eq!(&data[CHUNK_SIZE..], tail.as_slice());

    let oversized = MAX_FUSE_READ_SIZE + 1;
    let sparse_root = truncate_file(&directory, &key, &root, size, oversized as u64).unwrap();
    let error = read_file_range(
        &directory,
        &key,
        &sparse_root,
        oversized as u64,
        0,
        oversized,
    )
    .unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::EFBIG));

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

        recover(&crashed, &key, &kdf_fingerprint()).unwrap();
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
            assert_eq!(visible_state.number, old_state.number + 1);
            assert_eq!(visible_state.parent, Some(old_state.generation));
            assert_eq!(visible_state.origin, Some(old_state.generation));
            assert_eq!(visible_state.lineage_id, old_state.lineage_id);
        }
        assert_eq!(
            fs::read(crashed.join("conflict-evidence.keep")).unwrap(),
            b"preserve me"
        );
        fs::remove_dir_all(crashed).unwrap();
    }

    assert_eq!(old_state.number, 1);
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
                .is_some_and(|name| name.starts_with("_z2-") && name.ends_with(".ready"))
        })
        .map(|entry| (entry.file_name(), fs::read(entry.path()).unwrap()))
        .collect();
    assert!(orphans.len() >= 2, "root and manifest staging must survive");

    assert!(!recover(&baseline, &key, &kdf_fingerprint()).unwrap());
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
    assert_eq!(load(&pending, &key).unwrap().0.inodes[&2].name, "old.txt");

    let recovery_trace = test_directory("recovery-count");
    copy_directory(&pending, &recovery_trace);
    let recorder = FaultInjectionGuard::record();
    recover(&recovery_trace, &key, &kdf_fingerprint()).unwrap();
    let recovery_events = recorder.events();
    drop(recorder);
    assert!(recovery_events.contains(&DurabilityEvent::Recovery));
    fs::remove_dir_all(recovery_trace).unwrap();

    for checkpoint in 1..=recovery_events.len() {
        let crashed = test_directory(&format!("recovery-crash-{checkpoint}"));
        copy_directory(&pending, &crashed);
        fs::write(crashed.join("provider-conflict.keep"), b"evidence").unwrap();
        let injector = FaultInjectionGuard::fail_at(checkpoint);
        let result = recover(&crashed, &key, &kdf_fingerprint());
        drop(injector);
        assert!(
            result.is_err(),
            "recovery checkpoint {checkpoint} was not hit"
        );
        recover(&crashed, &key, &kdf_fingerprint()).unwrap();
        assert!(!recover(&crashed, &key, &kdf_fingerprint()).unwrap());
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

    let error = recover(&baseline, &key, &kdf_fingerprint()).unwrap_err();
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
    let (file_root, size) =
        write_file_range(&directory, &key, "", 0, 0, b"must arrive first").unwrap();
    let root = load_file_root(&directory, &key, &file_root, size).unwrap();
    let data = get_chunk_ref(&directory, &key, root.tree, root.height, 0, None)
        .unwrap()
        .unwrap();
    let entry = new_index.inodes.get_mut(&2).unwrap();
    entry.disk_filename = file_root;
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
    fs::remove_file(object_path(&directory, &data).unwrap()).unwrap();

    let error = recover(&directory, &key, &kdf_fingerprint()).unwrap_err();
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

    let error = recover(&directory, &key, &kdf_fingerprint()).unwrap_err();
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

    let error = recover(&directory, &key, &kdf_fingerprint()).unwrap_err();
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
            let manifest = decode_manifest_ciphertext(&key, fs::read(entry.path()).ok()?).ok()?;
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
    let old_generation = object_path(&directory, &old_state.generation).unwrap();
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

    let error = recover(&directory, &key, &kdf_fingerprint()).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("cannot load its authenticated generation"),
        "{error}"
    );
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
            let manifest = decode_manifest_ciphertext(&key, fs::read(entry.path()).ok()?).ok()?;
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

    let first_generation = object_path(&directory, &first.generation).unwrap();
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

    let error = recover(&directory, &key, &kdf_fingerprint()).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("complete authenticated generation lineage"),
        "{error}"
    );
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
    let manifest = decode_manifest_ciphertext(&key, manifest_ciphertext).unwrap();
    let evidence = directory.join(OBJECT_DIRECTORY).join(EVIDENCE_DIRECTORY);
    let retained_name = format!(
        "normal-{}-manifest-ready.retained",
        to_hex(&manifest.transaction_id)
    );
    fs::rename(manifest_ready.path(), evidence.join(retained_name)).unwrap();
    File::open(&evidence).unwrap().sync_all().unwrap();
    File::open(&directory).unwrap().sync_all().unwrap();

    let missing_generation = object_path(&directory, &manifest.new_generation).unwrap();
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

    let error = recover(&directory, &key, &kdf_fingerprint()).unwrap_err();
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
            checkpoint.context == "retain displaced authenticated v2 root evidence"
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

    let missing_generation = object_path(&directory, &old_state.generation).unwrap();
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

    let error = recover(&directory, &key, &kdf_fingerprint()).unwrap_err();
    assert!(
        error.to_string().contains(
            "pending v2 write intent does not retain its complete authenticated old-generation lineage"
        ),
        "{error}"
    );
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
        crate::fault::DurabilityCheckpoint::new(
            DurabilityEvent::Write,
            "publish immutable v2 object",
        ),
        1,
    );
    let error = write_object_with_pin(
        &directory,
        &key,
        ObjectKind::Data,
        b"partial payload that fails at write checkpoint",
        Some(&pin),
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
        let json = serde_json::to_vec(&new_index).unwrap();
        let pin = NamespacePin::capture(&directory).unwrap();

        let injector = FaultInjectionGuard::fail_at_matching(
            crate::fault::DurabilityCheckpoint::new(
                DurabilityEvent::Rename,
                "publish authenticated v2 manifest",
            ),
            1,
        );
        let hook_dir = directory.clone();
        let hook = namespace_test_hook::Guard::arm(
            "before v2 manifest publish failure readback",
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

        let failure = commit_with_phase_pinned(
            &directory,
            &key,
            &json,
            Some(&old_state),
            &kdf_fingerprint(),
            &pin,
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
    let kdf = kdf_fingerprint();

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
            &directory,
            &key,
            Some(&pin),
            &mut ValidatedObjectCache::new(),
        )
        .unwrap();
        assert!(
            !recover_with_namespace_pin(
                &directory,
                &key,
                &kdf,
                &pin,
                &mut ValidatedObjectCache::new(),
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
            &directory,
            &key,
            Some(&pin),
            &mut ValidatedObjectCache::new(),
        )
        .unwrap_err();
        assert_eq!(audit_err.raw_os_error(), Some(libc::EFBIG));
        let recover_err = recover_with_namespace_pin(
            &directory,
            &key,
            &kdf,
            &pin,
            &mut ValidatedObjectCache::new(),
        )
        .unwrap_err();
        assert_eq!(recover_err.raw_os_error(), Some(libc::EFBIG));
    }

    // Restoring the default cap permits audit and recovery again.
    audit_manifest_evidence(
        &directory,
        &key,
        Some(&pin),
        &mut ValidatedObjectCache::new(),
    )
    .unwrap();
    assert!(
        !recover_with_namespace_pin(
            &directory,
            &key,
            &kdf,
            &pin,
            &mut ValidatedObjectCache::new(),
        )
        .unwrap()
    );

    drop(pin);
    fs::remove_dir_all(directory).unwrap();
}

fn index_with_files(files: &[(&str, &str, u64)]) -> DiskIndex {
    let root = InodeEntry {
        name: String::new(),
        kind: InodeKind::Directory,
        disk_filename: String::new(),
        size: 0,
        perm: 0o755,
        uid: 501,
        gid: 20,
        atime_secs: 1,
        mtime_secs: 1,
        ctime_secs: 1,
        nlink: 2,
        parent: 1,
    };
    let mut inodes = HashMap::from([(1u64, root)]);
    let mut children = Vec::with_capacity(files.len());
    for (idx, (name, disk_filename, size)) in files.iter().enumerate() {
        let inode = (idx as u64) + 2;
        inodes.insert(
            inode,
            InodeEntry {
                name: (*name).to_string(),
                kind: InodeKind::File,
                disk_filename: (*disk_filename).to_string(),
                size: *size,
                perm: 0o600,
                uid: 501,
                gid: 20,
                atime_secs: 1,
                mtime_secs: 1,
                ctime_secs: 1,
                nlink: 1,
                parent: 1,
            },
        );
        children.push(DirChild {
            name: (*name).to_string(),
            inode,
        });
    }
    let mut index = DiskIndex {
        next_inode: (files.len() as u64) + 2,
        next_file_id: 1,
        inodes,
        children: HashMap::from([(1u64, children)]),
        child_names: HashMap::new(),
    };
    index.rebuild_child_names();
    index
}

#[test]
fn mount_audit_and_recovery_memoize_authenticated_objects_across_generations() {
    let directory = test_directory("audit-recovery-memoize");
    fs::create_dir_all(&directory).unwrap();
    ensure_layout(&directory).unwrap();
    let key = test_key();
    let kdf = kdf_fingerprint();

    // Build a multi-chunk, height-1 file `big.bin` with 4 chunks across
    // two height-0 subtrees (chunks 0, 1, 2 in subtree 0; chunk 256 in
    // subtree 1 -> 4 data chunks, 3 tree nodes, 1 file root).
    let mut big_root = String::new();
    let mut big_size = 0u64;
    for (chunk_idx, marker) in [(0u64, b'A'), (1, b'B'), (2, b'C'), (256, b'D')] {
        let payload = vec![marker; 64];
        (big_root, big_size) = write_file_range(
            &directory,
            &key,
            &big_root,
            big_size,
            chunk_idx * CHUNK_SIZE as u64,
            &payload,
        )
        .unwrap();
    }

    // Commit 5 generations that each touch only `small.txt` while `big.bin`
    // remains completely unchanged.
    let mut state: Option<CommitState> = None;
    for gen_num in 1..=5u8 {
        let (small_root, small_size) =
            write_file_range(&directory, &key, "", 0, 0, &[gen_num; 32]).unwrap();
        let index = index_with_files(&[
            ("big.bin", &big_root, big_size),
            ("small.txt", &small_root, small_size),
        ]);
        state = Some(commit_index(&directory, &key, &index, state.as_ref()).unwrap());
    }

    // Generation 6 updates only chunk 256 of `big.bin` (reusing subtree 0
    // and chunks 0, 1, 2) plus a fresh `small.txt`.
    let (big_root, big_size) = write_file_range(
        &directory,
        &key,
        &big_root,
        big_size,
        256 * CHUNK_SIZE as u64,
        &[b'Z'; 64],
    )
    .unwrap();
    let (small_root_6, small_size_6) =
        write_file_range(&directory, &key, "", 0, 0, &[6u8; 32]).unwrap();
    let index_6 = index_with_files(&[
        ("big.bin", &big_root, big_size),
        ("small.txt", &small_root_6, small_size_6),
    ]);
    let state_6 = commit_index(&directory, &key, &index_6, state.as_ref()).unwrap();

    // Unique objects across generations 1..=6:
    // - Data: 4 (initial big.bin) + 1 (chunk 256 update) + 6 (small.txt) = 11
    // - Tree: 3 (initial big.bin) + 2 (updated root + subtree 1) + 6 (small.txt) = 11
    // - FileRoot: 2 (big.bin) + 6 (small.txt) = 8
    let pin = NamespacePin::capture(&directory).unwrap();
    let counter = ObjectReadCounterGuard::start();
    let mut cache = ValidatedObjectCache::new();
    assert!(!recover_with_namespace_pin(&directory, &key, &kdf, &pin, &mut cache).unwrap());
    let (loaded_index, _loaded_state) = load_with_pin(&directory, &key, &pin).unwrap();
    validate_reachable_files_with_pin(&directory, &key, &loaded_index, &pin, &mut cache).unwrap();
    let counts = counter.snapshot();
    assert_eq!(
        counts.data, 11,
        "data chunks should be read once per unique chunk across all 6 generations and mount"
    );
    assert_eq!(
        counts.tree, 11,
        "tree nodes should be read once per unique tree node"
    );
    assert_eq!(
        counts.file_root, 8,
        "file roots should be read once per unique (ref, size)"
    );

    // Now create a pending generation 7 (manifest published, root not yet
    // switched) and run the full mount recovery pass:
    // authenticate_recovery_intent_before_probe -> recover_with_namespace_pin
    // -> load_with_pin -> validate_reachable_files_with_pin.
    let (small_root_7, small_size_7) =
        write_file_range(&directory, &key, "", 0, 0, &[7u8; 32]).unwrap();
    let index_7 = index_with_files(&[
        ("big.bin", &big_root, big_size),
        ("small.txt", &small_root_7, small_size_7),
    ]);
    let injector = FaultInjectionGuard::fail_at_matching(
        crate::fault::DurabilityCheckpoint::new(
            DurabilityEvent::Rename,
            "publish authenticated v2 manifest",
        ),
        1,
    );
    let commit_err = commit_index(&directory, &key, &index_7, Some(&state_6)).unwrap_err();
    drop(injector);
    assert!(fault::is_injected_crash(&commit_err), "{commit_err}");
    assert!(directory.join(WRITE_MANIFEST).exists());

    counter.reset();
    let mut recovery_cache = ValidatedObjectCache::new();
    authenticate_recovery_intent_before_probe(&directory, &key, &kdf, &pin, &mut recovery_cache)
        .unwrap();
    assert!(recover_with_namespace_pin(&directory, &key, &kdf, &pin, &mut recovery_cache).unwrap());
    let (recovered_index, recovered_state) = load_with_pin(&directory, &key, &pin).unwrap();
    validate_reachable_files_with_pin(
        &directory,
        &key,
        &recovered_index,
        &pin,
        &mut recovery_cache,
    )
    .unwrap();
    assert_eq!(recovered_state.number, 7);
    assert_eq!(recovered_index, index_7);

    let recovery_counts = counter.snapshot();
    assert_eq!(
        recovery_counts.data, 12,
        "pending-manifest recovery + mount must read each unique data chunk once (11 prior + 1 new)"
    );
    assert_eq!(recovery_counts.tree, 12);
    assert_eq!(recovery_counts.file_root, 9);

    drop(pin);
    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn validated_object_cache_respects_entry_cap_and_falls_back_to_revalidation() {
    let directory = test_directory("cache-cap-fallback");
    fs::create_dir_all(&directory).unwrap();
    ensure_layout(&directory).unwrap();
    let key = test_key();
    let kdf = kdf_fingerprint();

    // 3-chunk unchanged file + 1-chunk small file updated across 6 generations.
    // Unique data chunks = 3 + 6 = 9.
    let mut big_root = String::new();
    let mut big_size = 0u64;
    for (chunk_idx, marker) in [(0u64, b'1'), (1, b'2'), (2, b'3')] {
        (big_root, big_size) = write_file_range(
            &directory,
            &key,
            &big_root,
            big_size,
            chunk_idx * CHUNK_SIZE as u64,
            &[marker; 64],
        )
        .unwrap();
    }
    let mut state: Option<CommitState> = None;
    for gen_num in 1..=6u8 {
        let (small_root, small_size) =
            write_file_range(&directory, &key, "", 0, 0, &[gen_num; 32]).unwrap();
        let index = index_with_files(&[
            ("big.bin", &big_root, big_size),
            ("small.txt", &small_root, small_size),
        ]);
        state = Some(commit_index(&directory, &key, &index, state.as_ref()).unwrap());
    }

    let pin = NamespacePin::capture(&directory).unwrap();
    let counter = ObjectReadCounterGuard::start();

    // Default cache: each unique chunk read once (9 total).
    let mut default_cache = ValidatedObjectCache::new();
    assert!(!recover_with_namespace_pin(&directory, &key, &kdf, &pin, &mut default_cache).unwrap());
    let (index, _) = load_with_pin(&directory, &key, &pin).unwrap();
    validate_reachable_files_with_pin(&directory, &key, &index, &pin, &mut default_cache).unwrap();
    let cached_counts = counter.snapshot();
    assert_eq!(cached_counts.data, 9);

    // Zero-entry cap: falls back to full uncached revalidation across all
    // 6 generations plus mount validation (7 * 3 for big.bin + 6 + 1 for small.txt >= 28).
    counter.reset();
    let mut zero_cache = ValidatedObjectCache::with_max_entries(0);
    assert!(!recover_with_namespace_pin(&directory, &key, &kdf, &pin, &mut zero_cache).unwrap());
    validate_reachable_files_with_pin(&directory, &key, &index, &pin, &mut zero_cache).unwrap();
    let uncached_counts = counter.snapshot();
    assert_eq!(zero_cache.len(), 0);
    assert_eq!(
        uncached_counts.data,
        7 * 3 + 7,
        "zero-cap cache should fall back to validating every generation and mount without memoizing"
    );

    // Bounded small cap (5 entries): stays strictly bounded regardless of
    // HashMap iteration order and falls back cleanly for uncached entries.
    counter.reset();
    let mut tiny_cache = ValidatedObjectCache::with_max_entries(5);
    assert!(!recover_with_namespace_pin(&directory, &key, &kdf, &pin, &mut tiny_cache).unwrap());
    validate_reachable_files_with_pin(&directory, &key, &index, &pin, &mut tiny_cache).unwrap();
    let tiny_counts = counter.snapshot();
    assert!(tiny_cache.len() <= 5);
    assert!(
        tiny_counts.data > cached_counts.data && tiny_counts.data < uncached_counts.data,
        "tiny cache ({}) should sit strictly between full memoization ({}) and uncached ({})",
        tiny_counts.data,
        cached_counts.data,
        uncached_counts.data
    );

    drop(pin);
    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn validated_object_cache_keeps_size_tail_and_historical_tamper_fail_closed() {
    let directory = test_directory("cache-fail-closed");
    fs::create_dir_all(&directory).unwrap();
    ensure_layout(&directory).unwrap();
    let key = test_key();
    let kdf = kdf_fingerprint();

    // Create a 2-chunk file: chunk 0 = 100 bytes, chunk 1 (tail) = 80 bytes.
    let (root_a, size_a) = write_file_range(&directory, &key, "", 0, 0, &[b'X'; 100]).unwrap();
    let (root_a, size_a) = write_file_range(
        &directory,
        &key,
        &root_a,
        size_a,
        CHUNK_SIZE as u64,
        &[b'Y'; 80],
    )
    .unwrap();
    assert_eq!(size_a, CHUNK_SIZE as u64 + 80);

    let pin = NamespacePin::capture(&directory).unwrap();
    let mut cache = ValidatedObjectCache::new();
    validate_reachable_file_with_pin_cached(&directory, &key, &root_a, size_a, &pin, &mut cache)
        .unwrap();

    // 1. Reusing the same FileRoot ref with a different size must fail closed.
    assert!(
        validate_reachable_file_with_pin_cached(
            &directory,
            &key,
            &root_a,
            size_a - 1,
            &pin,
            &mut cache,
        )
        .is_err()
    );
    assert!(
        validate_reachable_file_with_pin_cached(
            &directory,
            &key,
            &root_a,
            size_a + 1,
            &pin,
            &mut cache,
        )
        .is_err()
    );

    // Load root_a's tree and chunk 0 ref so we can craft edge-case file roots
    // reusing already-cached tree and data chunk refs.
    let parsed_root_a =
        load_file_root_with_pin(&directory, &key, &root_a, size_a, Some(&pin)).unwrap();
    let tree_a_ref = parsed_root_a.tree.unwrap();
    let tree_a = read_tree_with_pin(&directory, &key, &tree_a_ref, 0, Some(&pin)).unwrap();
    let chunk_0_ref = tree_a.slots[0].child;

    // 2. Reusing cached chunk 0 (len=100) as a tail chunk with tail_len=50
    //    must still be rejected as oversized.
    let single_chunk_tree = write_tree_with_pin(
        &directory,
        &key,
        &TreeNode {
            format_version: FORMAT_VERSION,
            height: 0,
            slots: vec![TreeSlot {
                slot: 0,
                child: chunk_0_ref,
            }],
        },
        Some(&pin),
    )
    .unwrap();
    let oversized_tail_root = write_file_root_with_pin(
        &directory,
        &key,
        &FileRoot {
            format_version: FORMAT_VERSION,
            size: 50,
            height: 0,
            tree: Some(single_chunk_tree),
        },
        Some(&pin),
    )
    .unwrap();
    let err = validate_reachable_file_with_pin_cached(
        &directory,
        &key,
        &oversized_tail_root,
        50,
        &pin,
        &mut cache,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("noncanonical or oversized"),
        "unexpected error: {err}"
    );

    // 3. Reusing cached tree_a (slots 0 and 1, rightmost len=80) in a file
    //    with size=100 (last_chunk=0 < 1) must fail closed as beyond EOF.
    let beyond_eof_root = write_file_root_with_pin(
        &directory,
        &key,
        &FileRoot {
            format_version: FORMAT_VERSION,
            size: 100,
            height: 0,
            tree: Some(tree_a_ref),
        },
        Some(&pin),
    )
    .unwrap();
    let err = validate_reachable_file_with_pin_cached(
        &directory,
        &key,
        &beyond_eof_root,
        100,
        &pin,
        &mut cache,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("beyond EOF"),
        "unexpected error: {err}"
    );

    // 4. Reusing cached tree_a with size=CHUNK_SIZE+40 (last_chunk=1,
    //    tail_len=40 < rightmost_chunk_len=80) must fail closed as oversized.
    let shrunk_tail_size = CHUNK_SIZE as u64 + 40;
    let shrunk_tail_root = write_file_root_with_pin(
        &directory,
        &key,
        &FileRoot {
            format_version: FORMAT_VERSION,
            size: shrunk_tail_size,
            height: 0,
            tree: Some(tree_a_ref),
        },
        Some(&pin),
    )
    .unwrap();
    let err = validate_reachable_file_with_pin_cached(
        &directory,
        &key,
        &shrunk_tail_root,
        shrunk_tail_size,
        &pin,
        &mut cache,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("noncanonical or oversized"),
        "unexpected error: {err}"
    );

    // 5. Tampering with a data chunk referenced only by an older generation
    //    must still fail audit/recovery closed.
    let (hist_root, hist_size) =
        write_file_range(&directory, &key, "", 0, 0, b"historical-only-data").unwrap();
    let hist_parsed =
        load_file_root_with_pin(&directory, &key, &hist_root, hist_size, Some(&pin)).unwrap();
    let hist_tree =
        read_tree_with_pin(&directory, &key, &hist_parsed.tree.unwrap(), 0, Some(&pin)).unwrap();
    let hist_chunk_ref = hist_tree.slots[0].child;

    let g1_index = index_with_files(&[("hist.txt", &hist_root, hist_size)]);
    let g1_state = commit_index(&directory, &key, &g1_index, None).unwrap();
    let g2_index = index_with_files(&[("a.bin", &root_a, size_a)]);
    let _g2_state = commit_index(&directory, &key, &g2_index, Some(&g1_state)).unwrap();

    let hist_chunk_path = object_path(&directory, &hist_chunk_ref).unwrap();
    let mut tampered = fs::read(&hist_chunk_path).unwrap();
    tampered[0] ^= 0xff;
    fs::write(&hist_chunk_path, tampered).unwrap();

    let err = recover_with_namespace_pin(
        &directory,
        &key,
        &kdf,
        &pin,
        &mut ValidatedObjectCache::new(),
    )
    .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);

    drop(pin);
    fs::remove_dir_all(directory).unwrap();
}

#[cfg(unix)]
#[test]
fn batched_deferred_16_chunk_write_and_barrier_counts_match_batch() {
    let directory = test_directory("batched-deferred-16-chunks");
    fs::create_dir_all(&directory).unwrap();
    ensure_layout(&directory).unwrap();
    let key = test_key();
    let pin = NamespacePin::capture(&directory).unwrap();
    let objects_dir = namespace_directory(&directory).join(OBJECTS_DIRECTORY);
    let count_objects = || fs::read_dir(&objects_dir).unwrap().count();

    // 1. Initial 16-chunk write (height 0): 16 data + 1 tree + 1 file root = 18 objects,
    //    18 deferred FileSyncs, and 1 DirectorySync barrier.
    let initial_chunks: Vec<Vec<u8>> = (0..16u8).map(|i| vec![i + 1; 64]).collect();
    let logical_size = 15 * CHUNK_SIZE as u64 + 64;
    let before_objects = count_objects();
    let reads = ObjectReadCounterGuard::start();
    let writes = ObjectWriteCounterGuard::start();
    let recorder = FaultInjectionGuard::record();

    let (root_v1, size_v1) = write_file_chunks_with_pin(
        &directory,
        &key,
        "",
        0,
        logical_size,
        None,
        initial_chunks
            .iter()
            .enumerate()
            .map(|(idx, bytes)| DirtyChunkUpdate {
                chunk_index: idx as u64,
                bytes: bytes.as_slice(),
                base_canonical_digest: Some(canonical_chunk_digest(&[])),
            }),
        ObjectDurability::Deferred,
        Some(&pin),
    )
    .unwrap();
    let before_barrier_events = recorder.events();
    pin.sync_pending_objects(&directory, "batched deferred barrier")
        .unwrap();
    // Calling sync_pending_objects a second time with no new deferred writes is a no-op.
    pin.sync_pending_objects(&directory, "batched deferred barrier")
        .unwrap();
    let all_events = recorder.events();
    let write_counts = writes.snapshot();
    let read_counts = reads.snapshot();
    drop(recorder);

    assert_eq!(size_v1, logical_size);
    assert_eq!(write_counts.data, 16);
    assert_eq!(write_counts.tree, 1);
    assert_eq!(write_counts.file_root, 1);
    assert_eq!(write_counts.total(), 18);
    assert_eq!(count_objects() - before_objects, 18);
    assert_eq!(read_counts, ObjectReadCounts::default());
    assert_eq!(
        before_barrier_events
            .iter()
            .filter(|&&e| e == DurabilityEvent::FileSync)
            .count(),
        18
    );
    assert_eq!(
        before_barrier_events
            .iter()
            .filter(|&&e| e == DurabilityEvent::DirectorySync)
            .count(),
        0
    );
    assert_eq!(
        all_events
            .iter()
            .filter(|&&e| e == DurabilityEvent::FileSync)
            .count(),
        18
    );
    assert_eq!(
        all_events
            .iter()
            .filter(|&&e| e == DurabilityEvent::DirectorySync)
            .count(),
        1
    );
    validate_reachable_file_with_pin(&directory, &key, &root_v1, size_v1, &pin).unwrap();
    for (idx, expected) in initial_chunks.iter().enumerate() {
        let offset = idx as u64 * CHUNK_SIZE as u64;
        assert_eq!(
            read_file_range(&directory, &key, &root_v1, size_v1, offset, 64).unwrap(),
            *expected
        );
    }

    // 2. Overwrite all 16 chunks of the existing file: loads file root once and tree once,
    //    never re-reads base data chunks, writes 18 deferred objects and 1 barrier.
    let updated_chunks: Vec<Vec<u8>> = (0..16u8).map(|i| vec![i + 100; 64]).collect();
    let before_objects = count_objects();
    reads.reset();
    writes.reset();
    let recorder = FaultInjectionGuard::record();

    let (root, size) = write_file_chunks_with_pin(
        &directory,
        &key,
        &root_v1,
        size_v1,
        logical_size,
        None,
        updated_chunks
            .iter()
            .enumerate()
            .map(|(idx, bytes)| DirtyChunkUpdate {
                chunk_index: idx as u64,
                bytes: bytes.as_slice(),
                base_canonical_digest: Some(canonical_chunk_digest(&initial_chunks[idx])),
            }),
        ObjectDurability::Deferred,
        Some(&pin),
    )
    .unwrap();
    pin.sync_pending_objects(&directory, "batched deferred barrier")
        .unwrap();
    let update_events = recorder.events();
    let update_writes = writes.snapshot();
    let update_reads = reads.snapshot();
    drop(recorder);

    assert_eq!(size, logical_size);
    assert_ne!(root, root_v1);
    assert_eq!(update_writes.data, 16);
    assert_eq!(update_writes.tree, 1);
    assert_eq!(update_writes.file_root, 1);
    assert_eq!(update_writes.total(), 18);
    assert_eq!(count_objects() - before_objects, 18);
    assert_eq!(update_reads.data, 0);
    assert_eq!(update_reads.tree, 1);
    assert_eq!(update_reads.file_root, 1);
    assert_eq!(
        update_events
            .iter()
            .filter(|&&e| e == DurabilityEvent::FileSync)
            .count(),
        18
    );
    assert_eq!(
        update_events
            .iter()
            .filter(|&&e| e == DurabilityEvent::DirectorySync)
            .count(),
        1
    );
    validate_reachable_file_with_pin(&directory, &key, &root, size, &pin).unwrap();
    for (idx, expected) in updated_chunks.iter().enumerate() {
        let offset = idx as u64 * CHUNK_SIZE as u64;
        assert_eq!(
            read_file_range(&directory, &key, &root, size, offset, 64).unwrap(),
            *expected
        );
    }

    // 3. Identical rewrite of all 16 chunks is a complete no-op: 0 reads, 0 writes, 0 syncs.
    let before_objects = count_objects();
    reads.reset();
    writes.reset();
    let recorder = FaultInjectionGuard::record();

    let (root_noop, size_noop) = write_file_chunks_with_pin(
        &directory,
        &key,
        &root,
        size,
        logical_size,
        None,
        updated_chunks
            .iter()
            .enumerate()
            .map(|(idx, bytes)| DirtyChunkUpdate {
                chunk_index: idx as u64,
                bytes: bytes.as_slice(),
                base_canonical_digest: Some(canonical_chunk_digest(bytes)),
            }),
        ObjectDurability::Deferred,
        Some(&pin),
    )
    .unwrap();
    pin.sync_pending_objects(&directory, "batched deferred barrier")
        .unwrap();
    assert_eq!((root_noop, size_noop), (root, size));
    assert_eq!(writes.snapshot().total(), 0);
    assert_eq!(reads.snapshot(), ObjectReadCounts::default());
    assert_eq!(count_objects(), before_objects);
    assert!(recorder.checkpoints().is_empty());

    drop(recorder);
    drop(writes);
    drop(reads);
    drop(pin);
    fs::remove_dir_all(directory).unwrap();
}

#[cfg(unix)]
#[test]
fn batched_write_handles_multi_height_growth_shrink_and_zero_clearing() {
    let directory = test_directory("batched-edge-cases");
    fs::create_dir_all(&directory).unwrap();
    ensure_layout(&directory).unwrap();
    let key = test_key();
    let pin = NamespacePin::capture(&directory).unwrap();

    // 1. Multi-height creation in one batch (chunks 0, 1, 256, 257 => height 1):
    //    4 data + 2 leaf trees + 1 root tree + 1 file root = 8 objects.
    let logical_size = 257 * CHUNK_SIZE as u64 + 10;
    let writes = ObjectWriteCounterGuard::start();
    let (root1, size1) = write_file_chunks_with_pin(
        &directory,
        &key,
        "",
        0,
        logical_size,
        None,
        [
            DirtyChunkUpdate {
                chunk_index: 0,
                bytes: b"chunk-0000",
                base_canonical_digest: Some(canonical_chunk_digest(&[])),
            },
            DirtyChunkUpdate {
                chunk_index: 1,
                bytes: b"chunk-0001",
                base_canonical_digest: Some(canonical_chunk_digest(&[])),
            },
            DirtyChunkUpdate {
                chunk_index: 256,
                bytes: b"chunk-0256",
                base_canonical_digest: Some(canonical_chunk_digest(&[])),
            },
            DirtyChunkUpdate {
                chunk_index: 257,
                bytes: b"chunk-0257",
                base_canonical_digest: Some(canonical_chunk_digest(&[])),
            },
        ],
        ObjectDurability::Deferred,
        Some(&pin),
    )
    .unwrap();
    pin.sync_pending_objects(&directory, "barrier").unwrap();
    assert_eq!(writes.snapshot().data, 4);
    assert_eq!(writes.snapshot().tree, 3);
    assert_eq!(writes.snapshot().file_root, 1);
    assert_eq!(size1, logical_size);
    validate_reachable_file_with_pin(&directory, &key, &root1, size1, &pin).unwrap();

    // 2. Simultaneous shrink (`discard_from = 5`) and write at chunk 300:
    //    chunk 0 tail is truncated to 5 bytes, chunks 1/256/257 are pruned,
    //    and chunk 300 gets new bytes.
    let size2_target = 300 * CHUNK_SIZE as u64 + 4;
    let (root2, size2) = write_file_chunks_with_pin(
        &directory,
        &key,
        &root1,
        size1,
        size2_target,
        Some(5),
        [DirtyChunkUpdate {
            chunk_index: 300,
            bytes: b"far!",
            base_canonical_digest: None,
        }],
        ObjectDurability::Deferred,
        Some(&pin),
    )
    .unwrap();
    pin.sync_pending_objects(&directory, "barrier").unwrap();
    assert_eq!(size2, size2_target);
    validate_reachable_file_with_pin(&directory, &key, &root2, size2, &pin).unwrap();
    assert_eq!(
        read_file_range(&directory, &key, &root2, size2, 0, 10).unwrap(),
        b"chunk\0\0\0\0\0"
    );
    assert_eq!(
        read_file_range(&directory, &key, &root2, size2, CHUNK_SIZE as u64, 10).unwrap(),
        vec![0u8; 10]
    );
    assert_eq!(
        read_file_range(&directory, &key, &root2, size2, 256 * CHUNK_SIZE as u64, 10).unwrap(),
        vec![0u8; 10]
    );
    assert_eq!(
        read_file_range(&directory, &key, &root2, size2, 300 * CHUNK_SIZE as u64, 4).unwrap(),
        b"far!"
    );

    // 3. Clearing all populated chunks with zeroes drops the tree and resets height to 0.
    let (root3, size3) = write_file_chunks_with_pin(
        &directory,
        &key,
        &root2,
        size2,
        size2,
        None,
        [
            DirtyChunkUpdate {
                chunk_index: 0,
                bytes: &[0u8; 5],
                base_canonical_digest: None,
            },
            DirtyChunkUpdate {
                chunk_index: 300,
                bytes: &[0u8; 4],
                base_canonical_digest: None,
            },
        ],
        ObjectDurability::Deferred,
        Some(&pin),
    )
    .unwrap();
    pin.sync_pending_objects(&directory, "barrier").unwrap();
    validate_reachable_file_with_pin(&directory, &key, &root3, size3, &pin).unwrap();
    let parsed3 = load_file_root_with_pin(&directory, &key, &root3, size3, Some(&pin)).unwrap();
    assert_eq!(parsed3.tree, None);
    assert_eq!(parsed3.height, 0);

    // 4. Clearing a far chunk (300, whose low digit is 44) on a height-0 tree
    //    must not alias or disturb populated chunk 44.
    let size4_init = 44 * CHUNK_SIZE as u64 + 4;
    let (root4, size4) = write_file_chunks_with_pin(
        &directory,
        &key,
        "",
        0,
        size4_init,
        None,
        [DirtyChunkUpdate {
            chunk_index: 44,
            bytes: b"keep",
            base_canonical_digest: None,
        }],
        ObjectDurability::Deferred,
        Some(&pin),
    )
    .unwrap();
    let size4_grown = 300 * CHUNK_SIZE as u64 + 8;
    let (root4b, size4b) = write_file_chunks_with_pin(
        &directory,
        &key,
        &root4,
        size4,
        size4_grown,
        None,
        [DirtyChunkUpdate {
            chunk_index: 300,
            bytes: &[0u8; 8],
            base_canonical_digest: None,
        }],
        ObjectDurability::Deferred,
        Some(&pin),
    )
    .unwrap();
    pin.sync_pending_objects(&directory, "barrier").unwrap();
    validate_reachable_file_with_pin(&directory, &key, &root4b, size4b, &pin).unwrap();
    assert_eq!(
        read_file_range(&directory, &key, &root4b, size4b, 44 * CHUNK_SIZE as u64, 4).unwrap(),
        b"keep"
    );

    // 5. Truncate to zero from non-empty clears the tree; 0 -> 0 is a no-op.
    let (root_zero, size_zero) = write_file_chunks_with_pin(
        &directory,
        &key,
        &root4b,
        size4b,
        0,
        Some(0),
        [],
        ObjectDurability::Deferred,
        Some(&pin),
    )
    .unwrap();
    assert_eq!(size_zero, 0);
    pin.sync_pending_objects(&directory, "barrier").unwrap();
    validate_reachable_file_with_pin(&directory, &key, &root_zero, 0, &pin).unwrap();

    writes.reset();
    let (root_zero_noop, size_zero_noop) = write_file_chunks_with_pin(
        &directory,
        &key,
        &root_zero,
        0,
        0,
        Some(0),
        [],
        ObjectDurability::Deferred,
        Some(&pin),
    )
    .unwrap();
    assert_eq!((root_zero_noop, size_zero_noop), (root_zero, 0));
    assert_eq!(writes.snapshot().total(), 0);

    drop(writes);
    drop(pin);
    fs::remove_dir_all(directory).unwrap();
}

#[cfg(unix)]
#[test]
fn read_cache_absorbs_sequential_small_slice_reads_of_4mib_chunk() {
    let directory = test_directory("read-cache-4mib-sequential");
    fs::create_dir_all(&directory).unwrap();
    ensure_layout(&directory).unwrap();
    let key = test_key();
    let pin = NamespacePin::capture(&directory).unwrap();

    let payload: Vec<u8> = (0..CHUNK_SIZE)
        .map(|i| ((i.wrapping_mul(131) ^ (i >> 8)) & 0xff) as u8)
        .collect();
    let (root, size) =
        write_file_range_with_pin(&directory, &key, "", 0, 0, &payload, Some(&pin)).unwrap();
    assert_eq!(size, CHUNK_SIZE as u64);

    let slice_len = 128 * 1024;
    let slices = CHUNK_SIZE / slice_len;
    assert_eq!(slices, 32);

    // Baseline without cache: 4 x 128 KiB reads amplify into 4 reads each
    // of the data chunk, tree node, and file root (O(reads) amplification).
    let uncached_guard = ObjectReadCounterGuard::start();
    for step in 0..4usize {
        let offset = (step * slice_len) as u64;
        let part = read_file_range_with_pin_and_cache(
            &directory,
            &key,
            &root,
            size,
            offset,
            slice_len,
            Some(&pin),
            None,
        )
        .unwrap();
        assert_eq!(part, payload[step * slice_len..(step + 1) * slice_len]);
    }
    let uncached_counts = uncached_guard.snapshot();
    assert_eq!(uncached_counts.data, 4);
    assert_eq!(uncached_counts.tree, 4);
    assert_eq!(uncached_counts.file_root, 4);

    // With ReadCache: the same 32 x 128 KiB reads read each immutable
    // object from disk and authenticate it exactly once.
    let cache = ReadCache::new();
    uncached_guard.reset();
    let mut cached_out = Vec::with_capacity(CHUNK_SIZE);
    for step in 0..slices {
        let offset = (step * slice_len) as u64;
        let part = read_file_range_with_pin_and_cache(
            &directory,
            &key,
            &root,
            size,
            offset,
            slice_len,
            Some(&pin),
            Some(&cache),
        )
        .unwrap();
        cached_out.extend_from_slice(&part);
    }
    let cached_counts = uncached_guard.snapshot();
    assert_eq!(cached_out, payload);
    assert_eq!(cached_counts.data, 1);
    assert_eq!(cached_counts.tree, 1);
    assert_eq!(cached_counts.file_root, 1);
    assert_eq!(cache.counts(), (1, 1, 1));

    // 1024 x 4 KiB reads over the already-cached 4 MiB chunk incur zero
    // additional object reads.
    uncached_guard.reset();
    let mut small_out = Vec::with_capacity(CHUNK_SIZE);
    let page = 4 * 1024;
    for step in 0..(CHUNK_SIZE / page) {
        let offset = (step * page) as u64;
        let part = read_file_range_with_pin_and_cache(
            &directory,
            &key,
            &root,
            size,
            offset,
            page,
            Some(&pin),
            Some(&cache),
        )
        .unwrap();
        small_out.extend_from_slice(&part);
    }
    let small_counts = uncached_guard.snapshot();
    assert_eq!(small_out, payload);
    assert_eq!(small_counts.data, 0);
    assert_eq!(small_counts.tree, 0);
    assert_eq!(small_counts.file_root, 0);

    drop(uncached_guard);
    drop(pin);
    fs::remove_dir_all(directory).unwrap();
}

#[cfg(unix)]
#[test]
fn read_cache_evicts_lru_entries_within_bounded_capacity() {
    let directory = test_directory("read-cache-lru-eviction");
    fs::create_dir_all(&directory).unwrap();
    ensure_layout(&directory).unwrap();
    let key = test_key();
    let pin = NamespacePin::capture(&directory).unwrap();

    // Populate 6 distinct data chunks in one file (exceeds default 4-chunk cap).
    let mut root = String::new();
    let mut size = 0u64;
    for chunk in 0..6u64 {
        let marker = [b'A' + chunk as u8; 64];
        let offset = chunk * CHUNK_SIZE as u64;
        (root, size) =
            write_file_range_with_pin(&directory, &key, &root, size, offset, &marker, Some(&pin))
                .unwrap();
    }

    let cache = ReadCache::new();
    let reads = ObjectReadCounterGuard::start();
    let read_chunk = |chunk: u64| {
        read_file_range_with_pin_and_cache(
            &directory,
            &key,
            &root,
            size,
            chunk * CHUNK_SIZE as u64,
            64,
            Some(&pin),
            Some(&cache),
        )
        .unwrap()
    };

    // Fill all 4 data-chunk slots with chunks 0..4.
    for chunk in 0..4u64 {
        assert_eq!(read_chunk(chunk), vec![b'A' + chunk as u8; 64]);
    }
    assert_eq!(cache.counts(), (4, 1, 1));
    assert_eq!(reads.snapshot().data, 4);
    assert_eq!(reads.snapshot().tree, 1);
    assert_eq!(reads.snapshot().file_root, 1);

    // Promote chunk 0 to MRU so chunk 1 is LRU.
    assert_eq!(read_chunk(0), vec![b'A'; 64]);
    assert_eq!(reads.snapshot().data, 4);

    // Reading chunk 4 evicts chunk 1 while keeping chunk 0 warm.
    assert_eq!(read_chunk(4), vec![b'E'; 64]);
    assert_eq!(cache.counts().0, READ_CACHE_DATA_CHUNKS);
    assert_eq!(reads.snapshot().data, 5);

    assert_eq!(read_chunk(0), vec![b'A'; 64]);
    assert_eq!(reads.snapshot().data, 5);

    // Chunk 1 was evicted, so reading it goes back to disk.
    assert_eq!(read_chunk(1), vec![b'B'; 64]);
    assert_eq!(reads.snapshot().data, 6);
    assert_eq!(cache.counts().0, READ_CACHE_DATA_CHUNKS);

    // Verify tight custom capacities bound tree and file-root caches too.
    let tiny = ReadCache::with_capacities(1, 1, 1);
    let (root_a, size_a) =
        write_file_range_with_pin(&directory, &key, "", 0, 0, b"alpha", Some(&pin)).unwrap();
    let (root_b, size_b) =
        write_file_range_with_pin(&directory, &key, "", 0, 0, b"beta!", Some(&pin)).unwrap();
    assert_eq!(
        read_file_range_with_pin_and_cache(
            &directory,
            &key,
            &root_a,
            size_a,
            0,
            5,
            Some(&pin),
            Some(&tiny),
        )
        .unwrap(),
        b"alpha"
    );
    assert_eq!(tiny.counts(), (1, 1, 1));
    assert_eq!(
        read_file_range_with_pin_and_cache(
            &directory,
            &key,
            &root_b,
            size_b,
            0,
            5,
            Some(&pin),
            Some(&tiny),
        )
        .unwrap(),
        b"beta!"
    );
    assert_eq!(tiny.counts(), (1, 1, 1));

    drop(reads);
    drop(pin);
    fs::remove_dir_all(directory).unwrap();
}

#[cfg(unix)]
#[test]
fn read_cache_never_caches_tampered_or_inconsistent_objects() {
    let directory = test_directory("read-cache-tamper-fail-closed");
    fs::create_dir_all(&directory).unwrap();
    ensure_layout(&directory).unwrap();
    let key = test_key();
    let pin = NamespacePin::capture(&directory).unwrap();

    let (root_encoded, size) = write_file_range_with_pin(
        &directory,
        &key,
        "",
        0,
        0,
        b"authenticated-v2-payload",
        Some(&pin),
    )
    .unwrap();
    let root_ref = decode_file_root(&root_encoded).unwrap();
    let parsed_root =
        load_file_root_with_pin(&directory, &key, &root_encoded, size, Some(&pin)).unwrap();
    let tree_ref = parsed_root.tree.unwrap();
    let data_ref = get_chunk_ref(&directory, &key, Some(tree_ref), 0, 0, Some(&pin))
        .unwrap()
        .unwrap();

    let objects_dir = namespace_directory(&directory).join(OBJECTS_DIRECTORY);

    // 1. Tampered data chunk fails digest verification and is never cached.
    let data_path = objects_dir.join(object_name(&data_ref.id));
    let original_data = fs::read(&data_path).unwrap();
    let mut tampered_data = original_data.clone();
    tampered_data[0] ^= 0xff;
    fs::write(&data_path, &tampered_data).unwrap();

    let cache = ReadCache::new();
    let err = read_file_range_with_pin_and_cache(
        &directory,
        &key,
        &root_encoded,
        size,
        0,
        24,
        Some(&pin),
        Some(&cache),
    )
    .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    // FileRoot and TreeNode were valid, but the tampered data chunk was NOT cached.
    assert_eq!(cache.counts().0, 0);
    // Repeated read must still fail closed.
    assert_eq!(
        read_file_range_with_pin_and_cache(
            &directory,
            &key,
            &root_encoded,
            size,
            0,
            24,
            Some(&pin),
            Some(&cache),
        )
        .unwrap_err()
        .kind(),
        std::io::ErrorKind::InvalidData
    );
    fs::write(&data_path, &original_data).unwrap();

    // 2. Wrong key fails AEAD authentication and leaves fresh cache empty.
    let wrong_key = [0x99u8; 32];
    let wrong_key_cache = ReadCache::new();
    assert_eq!(
        read_file_range_with_pin_and_cache(
            &directory,
            &wrong_key,
            &root_encoded,
            size,
            0,
            24,
            Some(&pin),
            Some(&wrong_key_cache),
        )
        .unwrap_err()
        .kind(),
        std::io::ErrorKind::InvalidData
    );
    assert_eq!(wrong_key_cache.counts(), (0, 0, 0));

    // 3. Tampered tree node fails closed and is not cached.
    let tree_path = objects_dir.join(object_name(&tree_ref.id));
    let original_tree = fs::read(&tree_path).unwrap();
    let mut tampered_tree = original_tree.clone();
    tampered_tree[0] ^= 0xff;
    fs::write(&tree_path, &tampered_tree).unwrap();
    let tree_cache = ReadCache::new();
    assert_eq!(
        read_file_range_with_pin_and_cache(
            &directory,
            &key,
            &root_encoded,
            size,
            0,
            24,
            Some(&pin),
            Some(&tree_cache),
        )
        .unwrap_err()
        .kind(),
        std::io::ErrorKind::InvalidData
    );
    assert_eq!(tree_cache.counts().1, 0);
    fs::write(&tree_path, &original_tree).unwrap();

    // 4. Tampered file root fails closed and is not cached.
    let root_path = objects_dir.join(object_name(&root_ref.id));
    let original_root = fs::read(&root_path).unwrap();
    let mut tampered_root = original_root.clone();
    tampered_root[0] ^= 0xff;
    fs::write(&root_path, &tampered_root).unwrap();
    let root_cache = ReadCache::new();
    assert_eq!(
        read_file_range_with_pin_and_cache(
            &directory,
            &key,
            &root_encoded,
            size,
            0,
            24,
            Some(&pin),
            Some(&root_cache),
        )
        .unwrap_err()
        .kind(),
        std::io::ErrorKind::InvalidData
    );
    assert_eq!(root_cache.counts(), (0, 0, 0));
    fs::write(&root_path, &original_root).unwrap();

    // 5. After caching a valid FileRoot, a caller supplying an inconsistent
    //    file_size must still fail closed on cache hit.
    let valid_cache = ReadCache::new();
    assert_eq!(
        read_file_range_with_pin_and_cache(
            &directory,
            &key,
            &root_encoded,
            size,
            0,
            24,
            Some(&pin),
            Some(&valid_cache),
        )
        .unwrap(),
        b"authenticated-v2-payload"
    );
    assert_eq!(valid_cache.counts(), (1, 1, 1));
    assert_eq!(
        read_file_range_with_pin_and_cache(
            &directory,
            &key,
            &root_encoded,
            size + 1,
            0,
            24,
            Some(&pin),
            Some(&valid_cache),
        )
        .unwrap_err()
        .kind(),
        std::io::ErrorKind::InvalidData
    );

    drop(pin);
    fs::remove_dir_all(directory).unwrap();
}

#[cfg(unix)]
#[test]
#[ignore = "micro-benchmark for C4 sequential 256 MiB read throughput (run with --release -- --ignored --nocapture)"]
fn bench_sequential_read_256mib() {
    let directory = test_directory("bench-c4-256mib");
    fs::create_dir_all(&directory).unwrap();
    ensure_layout(&directory).unwrap();
    let key = test_key();
    let pin = NamespacePin::capture(&directory).unwrap();

    const CHUNKS: usize = 64; // 64 x 4 MiB = 256 MiB
    let chunk_payload = vec![0x5au8; CHUNK_SIZE];
    let mut updates = Vec::with_capacity(CHUNKS);
    for idx in 0..CHUNKS {
        updates.push(DirtyChunkUpdate {
            chunk_index: idx as u64,
            bytes: &chunk_payload,
            base_canonical_digest: None,
        });
    }
    let total_size = (CHUNKS * CHUNK_SIZE) as u64;
    let (root, size) = write_file_chunks_with_pin(
        &directory,
        &key,
        "",
        0,
        total_size,
        None,
        updates,
        ObjectDurability::Deferred,
        Some(&pin),
    )
    .unwrap();
    pin.sync_pending_objects(&directory, "bench barrier")
        .unwrap();
    assert_eq!(size, total_size);

    let step = 128 * 1024usize;
    let steps = (total_size as usize) / step;

    let started_uncached = std::time::Instant::now();
    let mut checksum_uncached = 0u64;
    for i in 0..steps {
        let slice = read_file_range_with_pin_and_cache(
            &directory,
            &key,
            &root,
            size,
            (i * step) as u64,
            step,
            Some(&pin),
            None,
        )
        .unwrap();
        checksum_uncached = checksum_uncached.wrapping_add(slice[0] as u64);
    }
    let uncached_ms = started_uncached.elapsed().as_secs_f64() * 1000.0;

    let cache = ReadCache::new();
    let started_cached = std::time::Instant::now();
    let mut checksum_cached = 0u64;
    for i in 0..steps {
        let slice = read_file_range_with_pin_and_cache(
            &directory,
            &key,
            &root,
            size,
            (i * step) as u64,
            step,
            Some(&pin),
            Some(&cache),
        )
        .unwrap();
        checksum_cached = checksum_cached.wrapping_add(slice[0] as u64);
    }
    let cached_ms = started_cached.elapsed().as_secs_f64() * 1000.0;

    assert_eq!(checksum_uncached, checksum_cached);
    eprintln!(
        "bench_sequential_read_256mib (128 KiB steps): uncached={uncached_ms:.1} ms, cached={cached_ms:.1} ms, speedup={:.2}x",
        uncached_ms / cached_ms.max(0.001)
    );

    drop(pin);
    fs::remove_dir_all(directory).unwrap();
}
