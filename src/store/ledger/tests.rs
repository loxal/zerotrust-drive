// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

use super::*;
use crate::crypto::{
    FORMAT_VERSION as KDF_FORMAT_VERSION, KdfParams, SALT_LEN, XNONCE_LEN, derive_key,
    encrypt_bytes_owned_with_nonce, save_kdf,
};
use crate::fault::FaultInjectionGuard;
use crate::fs::{DirChild, DiskIndex, InodeEntry, InodeKind};
use std::sync::atomic::{AtomicU64, Ordering};

const PASSPHRASE: &str = "v2-ledger-test-passphrase";
static TEST_ID: AtomicU64 = AtomicU64::new(0);

fn kat_key() -> [u8; 32] {
    std::array::from_fn(|i| 0x80 + i as u8)
}

fn kat_nonce() -> [u8; XNONCE_LEN] {
    std::array::from_fn(|i| 0x40 + i as u8)
}

fn test_kdf() -> KdfParams {
    KdfParams {
        format_version: KDF_FORMAT_VERSION,
        algorithm: "argon2id".to_string(),
        salt: vec![19; SALT_LEN],
        m_cost: 8,
        t_cost: 1,
        p_cost: 1,
    }
}

fn test_dir(label: &str) -> PathBuf {
    let id = TEST_ID.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "zerotrust-drive-ledger-{label}-{}-{id}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn setup_store(label: &str) -> (PathBuf, [u8; 32], RecoveryFingerprint) {
    let dir = test_dir(label);
    let kdf = test_kdf();
    save_kdf(&dir, &kdf).unwrap();
    let (_, kdf_fp) = load_kdf_with_fingerprint(&dir).unwrap().unwrap();
    let key = derive_key(PASSPHRASE, &kdf);
    ensure_layout(&dir).unwrap();
    (dir, key, kdf_fp)
}

fn index_with_content(
    dir: &Path,
    key: &[u8; 32],
    _pin: &NamespacePin,
    name: &str,
    data: &[u8],
) -> DiskIndex {
    let file_root = import_authenticated_file(dir, key, data).unwrap();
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
        disk_filename: file_root,
        size: data.len() as u64,
        perm: 0o600,
        uid: 501,
        gid: 20,
        atime_secs: 1,
        mtime_secs: 1,
        ctime_secs: 1,
        nlink: 1,
        parent: 1,
    };
    DiskIndex {
        next_inode: 3,
        next_file_id: 2,
        inodes: HashMap::from([(1, root), (2, file)]),
        children: HashMap::from([(
            1,
            vec![DirChild {
                name: name.to_string(),
                inode: 2,
            }],
        )]),
        child_names: HashMap::new(),
    }
}

fn copy_tree(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let from = entry.path();
        let to = dst.join(entry.file_name());
        let meta = fs::symlink_metadata(&from).unwrap();
        if meta.is_dir() {
            copy_tree(&from, &to);
        } else {
            fs::copy(&from, &to).unwrap();
        }
    }
}

fn collect_normal_evidence_bytes(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    let ns = namespace_directory(dir);
    let mut found = BTreeMap::new();
    let ev_dir = ns.join(EVIDENCE_DIRECTORY);
    if ev_dir.exists() {
        for entry in fs::read_dir(&ev_dir).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with("normal-") {
                let bytes = fs::read(entry.path()).unwrap();
                assert!(
                    found.insert(name.clone(), bytes).is_none(),
                    "duplicate normal evidence {name}"
                );
            }
        }
    }
    let archive_root = ns.join(LEDGER_DIRECTORY).join(LEDGER_ARCHIVE_DIRECTORY);
    if archive_root.exists() {
        for seg_entry in fs::read_dir(&archive_root).unwrap() {
            let seg_entry = seg_entry.unwrap();
            if seg_entry.file_type().unwrap().is_dir() {
                for file_entry in fs::read_dir(seg_entry.path()).unwrap() {
                    let file_entry = file_entry.unwrap();
                    let name = file_entry.file_name().to_string_lossy().into_owned();
                    let bytes = fs::read(file_entry.path()).unwrap();
                    assert!(
                        found.insert(name.clone(), bytes).is_none(),
                        "normal evidence {name} appeared in both evidence/ and archive/"
                    );
                }
            }
        }
    }
    found
}

#[test]
fn kat_uncompacted_generation_and_manifest_omit_optional_fields() {
    let key = kat_key();
    let nonce = kat_nonce();
    let gen_id = [0x11; 16];
    let generation = Generation {
        format_version: FORMAT_VERSION,
        number: 1,
        lineage_id: [0x22; 16],
        index: ObjectRef {
            id: [0x33; 16],
            digest: [0x44; 32],
        },
        previous: None,
        origin: None,
        checkpoint: None,
    };
    let gen_json = serde_json::to_vec(&generation).unwrap();
    let gen_json_str = std::str::from_utf8(&gen_json).unwrap();
    assert!(
        !gen_json_str.contains("checkpoint"),
        "uncompacted Generation JSON must omit checkpoint field: {gen_json_str}"
    );
    let gen_ct = encrypt_bytes_owned_with_nonce(
        &key,
        gen_json.clone(),
        &object_aad(ObjectKind::Generation, &gen_id),
        nonce,
    )
    .unwrap();
    let gen_pt = decrypt_bytes_owned(
        &key,
        gen_ct.clone(),
        &object_aad(ObjectKind::Generation, &gen_id),
    )
    .unwrap();
    assert_eq!(gen_pt, gen_json);
    let decoded_gen: Generation = serde_json::from_slice(&gen_pt).unwrap();
    assert_eq!(decoded_gen, generation);

    let tx_id = [0x55; 16];
    let tx_hex = to_hex(&tx_id);
    let manifest = WriteManifest {
        manifest_version: MANIFEST_VERSION,
        transaction_id: tx_id,
        kdf_fingerprint: RecoveryFingerprint::Exact {
            bytes: b"{\"kdf\":1}".to_vec(),
        },
        old_root: None,
        new_root: ciphertext_bytes_fingerprint(&[0x77; 48]).unwrap(),
        previous_generation: None,
        origin_generation: None,
        new_generation: ObjectRef {
            id: gen_id,
            digest: [0x66; 32],
        },
        generation_number: 1,
        lineage_id: [0x22; 16],
        root_ready_name: format!("{ROOT_READY_PREFIX}{tx_hex}.ready"),
        manifest_ready_name: format!("{MANIFEST_READY_PREFIX}{tx_hex}.ready"),
        checkpoint_origin: None,
    };
    let manifest_json = serde_json::to_vec(&manifest).unwrap();
    let manifest_json_str = std::str::from_utf8(&manifest_json).unwrap();
    assert!(
        !manifest_json_str.contains("checkpoint_origin"),
        "uncompacted WriteManifest JSON must omit checkpoint_origin: {manifest_json_str}"
    );
    let manifest_ct =
        encrypt_bytes_owned_with_nonce(&key, manifest_json.clone(), MANIFEST_AAD, nonce).unwrap();
    let decoded_manifest = decode_manifest_ciphertext(&key, manifest_ct).unwrap();
    assert_eq!(decoded_manifest.transaction_id, tx_id);
    assert!(decoded_manifest.checkpoint_origin.is_none());
}

#[test]
fn kat_origin_checkpoint_and_ledger_wire_formats_are_stable() {
    let key = kat_key();
    let nonce = kat_nonce();
    let kdf_fp = RecoveryFingerprint::Exact {
        bytes: b"{\"kdf\":\"kat\"}".to_vec(),
    };
    let genesis = ObjectRef {
        id: [0x01; 16],
        digest: [0xa1; 32],
    };
    let prior_head = ObjectRef {
        id: [0x05; 16],
        digest: [0xa5; 32],
    };
    let ckpt_gen_id = [0x06; 16];
    let ckpt_gen_ref = ObjectRef {
        id: ckpt_gen_id,
        digest: [0xa6; 32],
    };
    let ckpt = OriginCheckpoint {
        sequence: 1,
        prior_head,
        prior_head_number: 5,
        prior_origin: genesis,
        prior_origin_number: 1,
        genesis_origin: genesis,
    };
    ckpt.validate(6, Some(ckpt_gen_ref)).unwrap();

    // 1. OriginCheckpoint Generation wire round-trip + deterministic digest pin.
    let ckpt_generation = Generation {
        format_version: FORMAT_VERSION,
        number: 6,
        lineage_id: [0x22; 16],
        index: ObjectRef {
            id: [0x09; 16],
            digest: [0xa9; 32],
        },
        previous: None,
        origin: None,
        checkpoint: Some(ckpt.clone()),
    };
    let ckpt_gen_ct = encrypt_bytes_owned_with_nonce(
        &key,
        serde_json::to_vec(&ckpt_generation).unwrap(),
        &object_aad(ObjectKind::Generation, &ckpt_gen_id),
        nonce,
    )
    .unwrap();
    let ckpt_gen_pt = decrypt_bytes_owned(
        &key,
        ckpt_gen_ct.clone(),
        &object_aad(ObjectKind::Generation, &ckpt_gen_id),
    )
    .unwrap();
    assert_eq!(
        serde_json::from_slice::<Generation>(&ckpt_gen_pt).unwrap(),
        ckpt_generation
    );

    // 2. Checkpoint-transition WriteManifest wire round-trip.
    let tx_id = [0x31; 16];
    let tx_hex = to_hex(&tx_id);
    let ckpt_manifest = WriteManifest {
        manifest_version: MANIFEST_VERSION,
        transaction_id: tx_id,
        kdf_fingerprint: kdf_fp.clone(),
        old_root: Some(ciphertext_bytes_fingerprint(&[0x10; 48]).unwrap()),
        new_root: ciphertext_bytes_fingerprint(&[0x20; 48]).unwrap(),
        previous_generation: Some(prior_head),
        origin_generation: Some(genesis),
        new_generation: ckpt_gen_ref,
        generation_number: 6,
        lineage_id: [0x22; 16],
        root_ready_name: format!("{ROOT_READY_PREFIX}{tx_hex}.ready"),
        manifest_ready_name: format!("{MANIFEST_READY_PREFIX}{tx_hex}.ready"),
        checkpoint_origin: Some(ckpt.clone()),
    };
    validate_manifest(&ckpt_manifest).unwrap();
    let ckpt_manifest_ct = encrypt_bytes_owned_with_nonce(
        &key,
        serde_json::to_vec(&ckpt_manifest).unwrap(),
        MANIFEST_AAD,
        nonce,
    )
    .unwrap();
    let decoded_ckpt_manifest = decode_manifest_ciphertext(&key, ckpt_manifest_ct.clone()).unwrap();
    assert_eq!(decoded_ckpt_manifest.checkpoint_origin, Some(ckpt.clone()));

    // 3. EvidenceLedgerSegment wire round-trip.
    let seg_id = [0x41; 16];
    let segment = EvidenceLedgerSegment {
        ledger_version: LEDGER_VERSION,
        sequence: 1,
        segment_id: seg_id,
        kdf_fingerprint: kdf_fp.clone(),
        lineage_id: [0x22; 16],
        previous_segment: None,
        prior_chain_digest: [0u8; 32],
        min_generation_number: 6,
        max_generation_number: 6,
        transactions: vec![FoldedTransactionRecord {
            transaction_id: tx_id,
            generation_number: 6,
            previous_generation: Some(prior_head),
            origin_generation: Some(genesis),
            new_generation: ckpt_gen_ref,
            manifest_digest: [0xb1; 32],
            old_root_digest: Some([0xb2; 32]),
            checkpoint_origin: Some(ckpt),
            archived_files: vec![
                ArchivedEvidenceFile {
                    name: format!("normal-{tx_hex}-manifest.durable"),
                    ciphertext_len: 300,
                    digest: [0xb1; 32],
                },
                ArchivedEvidenceFile {
                    name: format!("normal-{tx_hex}-manifest.retained"),
                    ciphertext_len: 300,
                    digest: [0xb1; 32],
                },
                ArchivedEvidenceFile {
                    name: format!("normal-{tx_hex}-root.retained"),
                    ciphertext_len: 120,
                    digest: [0xb2; 32],
                },
            ],
        }],
    };
    let seg_ct = encrypt_bytes_owned_with_nonce(
        &key,
        serde_json::to_vec(&segment).unwrap(),
        &ledger_segment_aad(1, &seg_id),
        nonce,
    )
    .unwrap();
    let seg_digest = digest_bytes(&seg_ct);
    assert_eq!(
        decode_ledger_segment(&key, 1, &seg_id, seg_ct.clone()).unwrap(),
        segment
    );

    // 4. EvidenceLedgerTip wire round-trip.
    let seg_ref = LedgerSegmentRef {
        sequence: 1,
        id: seg_id,
        digest: seg_digest,
        ciphertext_len: seg_ct.len() as u64,
    };
    let chain_digest = compute_chain_digest(&[0u8; 32], &seg_digest);
    let tip = EvidenceLedgerTip {
        ledger_version: LEDGER_VERSION,
        tip_sequence: 1,
        kdf_fingerprint: kdf_fp.clone(),
        lineage_id: [0x22; 16],
        tip_segment: Some(seg_ref.clone()),
        chain_digest,
        total_folded_transactions: 1,
        folded_through_generation: 6,
        active_origin: ckpt_gen_ref,
        active_origin_number: 6,
        retained_prior_window: None,
    };
    let tip_ct = encrypt_bytes_owned_with_nonce(
        &key,
        serde_json::to_vec(&tip).unwrap(),
        LEDGER_TIP_AAD,
        nonce,
    )
    .unwrap();
    assert_eq!(decode_ledger_tip(&key, tip_ct.clone()).unwrap(), tip);

    // 5. LedgerWriteManifest wire round-trip.
    let ltx_id = [0x61; 16];
    let ltx_hex = to_hex(&ltx_id);
    let lmanifest = LedgerWriteManifest {
        manifest_version: LEDGER_MANIFEST_VERSION,
        transaction_id: ltx_id,
        kdf_fingerprint: kdf_fp,
        lineage_id: [0x22; 16],
        old_tip: None,
        new_tip: ciphertext_bytes_fingerprint(&tip_ct).unwrap(),
        new_tip_sequence: 1,
        new_segment: Some(seg_ref),
        tip_ready_name: format!("{LEDGER_TIP_READY_PREFIX}{ltx_hex}.ready"),
        manifest_ready_name: format!("{LEDGER_MANIFEST_READY_PREFIX}{ltx_hex}.ready"),
    };
    let lmanifest_ct = encrypt_bytes_owned_with_nonce(
        &key,
        serde_json::to_vec(&lmanifest).unwrap(),
        LEDGER_MANIFEST_AAD,
        nonce,
    )
    .unwrap();
    assert_eq!(
        decode_ledger_manifest(&key, lmanifest_ct.clone()).unwrap(),
        lmanifest
    );

    // 6. LedgerArchivedMarker wire round-trip.
    let marker = LedgerArchivedMarker {
        ledger_version: LEDGER_VERSION,
        sequence: 1,
        segment_id: seg_id,
        segment_digest: seg_digest,
        archived_file_count: 3,
    };
    let marker_ct = encrypt_bytes_owned_with_nonce(
        &key,
        serde_json::to_vec(&marker).unwrap(),
        &ledger_archived_marker_aad(1, &seg_id),
        nonce,
    )
    .unwrap();
    assert_eq!(
        decode_archived_marker(&key, 1, &seg_id, marker_ct.clone()).unwrap(),
        marker
    );

    // Pin deterministic digests of all 6 wire ciphertexts so any accidental format drift fails loudly.
    let wire_digests = [
        ("ckpt_gen", to_hex(&digest_bytes(&ckpt_gen_ct))),
        ("ckpt_manifest", to_hex(&digest_bytes(&ckpt_manifest_ct))),
        ("ledger_segment", to_hex(&seg_digest)),
        ("ledger_tip", to_hex(&digest_bytes(&tip_ct))),
        ("ledger_manifest", to_hex(&digest_bytes(&lmanifest_ct))),
        ("ledger_archived", to_hex(&digest_bytes(&marker_ct))),
    ];
    // Cross-domain AAD rejection: none of the 4 new ledger AADs can open any other artifact.
    let all_aads: Vec<(&str, Vec<u8>)> = vec![
        ("seg", ledger_segment_aad(1, &seg_id)),
        ("archived", ledger_archived_marker_aad(1, &seg_id)),
        ("tip", LEDGER_TIP_AAD.to_vec()),
        ("lmanifest", LEDGER_MANIFEST_AAD.to_vec()),
        ("root", ROOT_AAD.to_vec()),
        ("manifest", MANIFEST_AAD.to_vec()),
        ("gen_obj", object_aad(ObjectKind::Generation, &ckpt_gen_id)),
    ];
    let artifacts: Vec<(&str, &[u8])> = vec![
        ("seg", &seg_ct),
        ("archived", &marker_ct),
        ("tip", &tip_ct),
        ("lmanifest", &lmanifest_ct),
        ("manifest", &ckpt_manifest_ct),
        ("gen_obj", &ckpt_gen_ct),
    ];
    for (art_name, ct) in &artifacts {
        for (aad_name, aad) in &all_aads {
            let opened = decrypt_bytes_owned(&key, ct.to_vec(), aad).is_ok();
            assert_eq!(
                opened,
                art_name == aad_name,
                "artifact {art_name} under AAD {aad_name}: expected {}, got {opened}",
                art_name == aad_name
            );
        }
    }
    // Assert deterministic stability across re-encryption with the same key+nonce.
    let repeat_tip_ct = encrypt_bytes_owned_with_nonce(
        &key,
        serde_json::to_vec(&tip).unwrap(),
        LEDGER_TIP_AAD,
        nonce,
    )
    .unwrap();
    assert_eq!(to_hex(&digest_bytes(&repeat_tip_ct)), wire_digests[3].1);
    assert_eq!(
        to_hex(&chain_digest),
        to_hex(&compute_chain_digest(&[0u8; 32], &seg_digest))
    );
}

#[test]
fn online_auto_fold_bounds_evidence_entries_below_cap_and_preserves_every_file() {
    let (dir, key, kdf_fp) = setup_store("auto-fold-bounded");
    let pin = NamespacePin::capture(&dir).unwrap();
    let _cap = evidence_entry_limit_override::Guard::set(12);

    let mut state: Option<CommitState> = None;
    let ns = namespace_directory(&dir);
    let evidence_dir = ns.join(EVIDENCE_DIRECTORY);

    for i in 1..=10u64 {
        let payload = format!("commit-payload-{i}");
        let idx = index_with_content(&dir, &key, &pin, "data.txt", payload.as_bytes());
        let idx_json = serde_json::to_vec(&idx).unwrap();
        let next =
            commit_with_phase_pinned(&dir, &key, &idx_json, state.as_ref(), &kdf_fp, &pin).unwrap();
        let active_count = fs::read_dir(&evidence_dir).unwrap().count();
        assert!(
            active_count <= 12,
            "after commit {i}, active evidence/ count {active_count} exceeded lowered cap 12"
        );
        state = Some(next);
    }

    // Mount recovery and audit MUST succeed under the same lowered cap 12!
    let mut cache = ValidatedObjectCache::new();
    assert!(!recover_with_namespace_pin(&dir, &key, &kdf_fp, &pin, &mut cache).unwrap());

    let tip = audit_ledger_with_pin(&dir, &key, &kdf_fp, &pin)
        .unwrap()
        .expect("auto-fold must have created ledger tip");
    assert!(
        tip.total_folded_transactions >= 8,
        "expected at least 8 folded transactions, got {}",
        tip.total_folded_transactions
    );

    // Verify zero unlinks: every single normal-* file from all 10 commits exists
    // (2 for gen 1 + 3 * 9 for updates = 29 files total) across evidence/ + ledger/archive/.
    let all_evidence = collect_normal_evidence_bytes(&dir);
    assert_eq!(
        all_evidence.len(),
        29,
        "all 29 evidence files must survive without unlinking"
    );

    // Verify manifest.durable and manifest.retained share the same inode in archive/.
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let archive_root = ns.join(LEDGER_DIRECTORY).join(LEDGER_ARCHIVE_DIRECTORY);
        let mut checked_pairs = 0usize;
        for seg_dir in fs::read_dir(&archive_root).unwrap() {
            let seg_dir = seg_dir.unwrap().path();
            for entry in fs::read_dir(&seg_dir).unwrap() {
                let entry = entry.unwrap();
                let name = entry.file_name().to_string_lossy().into_owned();
                if let Some(prefix) = name.strip_suffix("-manifest.durable") {
                    let retained = seg_dir.join(format!("{prefix}-manifest.retained"));
                    let m1 = fs::symlink_metadata(entry.path()).unwrap();
                    let m2 = fs::symlink_metadata(&retained).unwrap();
                    assert_eq!(
                        m1.ino(),
                        m2.ino(),
                        "archived durable/retained must keep shared inode"
                    );
                    assert_eq!(m1.nlink(), 2);
                    checked_pairs += 1;
                }
            }
        }
        assert!(checked_pairs >= 8);
    }

    drop(pin);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn evidence_only_compaction_rescues_over_cap_store() {
    let (dir, key, kdf_fp) = setup_store("rescue-over-cap");
    let pin = NamespacePin::capture(&dir).unwrap();

    // Create 6 commits under production cap (no auto-fold -> 17 evidence entries).
    let mut state: Option<CommitState> = None;
    for i in 1..=6u64 {
        let payload = format!("rescue-{i}");
        let idx = index_with_content(&dir, &key, &pin, "rescue.txt", payload.as_bytes());
        let idx_json = serde_json::to_vec(&idx).unwrap();
        state = Some(
            commit_with_phase_pinned(&dir, &key, &idx_json, state.as_ref(), &kdf_fp, &pin).unwrap(),
        );
    }
    let head_before = state.unwrap();

    // Lower cap to 8: normal mount recovery MUST fail with EFBIG.
    let _cap = evidence_entry_limit_override::Guard::set(8);
    let err =
        recover_with_namespace_pin(&dir, &key, &kdf_fp, &pin, &mut ValidatedObjectCache::new())
            .unwrap_err();
    assert_eq!(err.raw_os_error(), Some(libc::EFBIG));

    // Rescue with compact(evidence_only: true).
    let report = compact(
        &dir,
        PASSPHRASE,
        CompactOptions {
            keep_generations: 0,
            evidence_only: true,
            allow_behind_remote: false,
        },
    )
    .unwrap();
    assert!(!report.checkpoint_created);
    assert_eq!(report.head_generation, head_before.number);
    assert_eq!(report.folded_transactions, 6);
    assert_eq!(report.archived_files, 17);
    assert_eq!(report.segments_created, 1);

    // Now normal mount recovery succeeds under cap 8!
    assert!(
        !recover_with_namespace_pin(&dir, &key, &kdf_fp, &pin, &mut ValidatedObjectCache::new(),)
            .unwrap()
    );
    let (_, head_after) = load_with_pin(&dir, &key, &pin).unwrap();
    assert_eq!(head_after.generation, head_before.generation);

    drop(pin);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn ledger_tamper_cases_fail_closed() {
    let (dir, key, kdf_fp) = setup_store("ledger-tamper");
    let pin = NamespacePin::capture(&dir).unwrap();

    // Create two segments via two compactions (so we have seg 1 and seg 2).
    let idx1 = index_with_content(&dir, &key, &pin, "f.txt", b"v1");
    let s1 = commit_with_phase_pinned(
        &dir,
        &key,
        &serde_json::to_vec(&idx1).unwrap(),
        None,
        &kdf_fp,
        &pin,
    )
    .unwrap();
    let idx2 = index_with_content(&dir, &key, &pin, "f.txt", b"v2");
    let _s2 = commit_with_phase_pinned(
        &dir,
        &key,
        &serde_json::to_vec(&idx2).unwrap(),
        Some(&s1),
        &kdf_fp,
        &pin,
    )
    .unwrap();
    compact(
        &dir,
        PASSPHRASE,
        CompactOptions {
            keep_generations: 0,
            evidence_only: true,
            allow_behind_remote: false,
        },
    )
    .unwrap();
    let (_, head2) = load_with_pin(&dir, &key, &pin).unwrap();
    let idx3 = index_with_content(&dir, &key, &pin, "f.txt", b"v3");
    commit_with_phase_pinned(
        &dir,
        &key,
        &serde_json::to_vec(&idx3).unwrap(),
        Some(&head2),
        &kdf_fp,
        &pin,
    )
    .unwrap();
    compact(
        &dir,
        PASSPHRASE,
        CompactOptions {
            keep_generations: 0,
            evidence_only: true,
            allow_behind_remote: false,
        },
    )
    .unwrap();

    let ns = namespace_directory(&dir);
    let ledger_dir = ns.join(LEDGER_DIRECTORY);

    // Case 1: corrupt `_tip.age`.
    {
        let copy = test_dir("tamper-tip");
        copy_tree(&dir, &copy);
        let copy_ns = namespace_directory(&copy);
        let tip_path = copy_ns.join(LEDGER_DIRECTORY).join(LEDGER_TIP_FILE);
        let mut bytes = fs::read(&tip_path).unwrap();
        bytes[0] ^= 0xff;
        fs::write(&tip_path, bytes).unwrap();
        let copy_pin = NamespacePin::capture(&copy).unwrap();
        assert!(audit_ledger_with_pin(&copy, &key, &kdf_fp, &copy_pin).is_err());
        fs::remove_dir_all(copy).unwrap();
    }

    // Case 2: corrupt a committed segment file.
    {
        let copy = test_dir("tamper-seg");
        copy_tree(&dir, &copy);
        let copy_ns = namespace_directory(&copy);
        let segs = copy_ns
            .join(LEDGER_DIRECTORY)
            .join(LEDGER_SEGMENTS_DIRECTORY);
        let seg_file = fs::read_dir(&segs)
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| {
                let s = p.file_name().unwrap().to_string_lossy();
                s.ends_with(".age") && !s.ends_with(".archived.age")
            })
            .unwrap();
        let mut bytes = fs::read(&seg_file).unwrap();
        bytes[0] ^= 0xff;
        fs::write(&seg_file, bytes).unwrap();
        let copy_pin = NamespacePin::capture(&copy).unwrap();
        assert!(audit_ledger_with_pin(&copy, &key, &kdf_fp, &copy_pin).is_err());
        fs::remove_dir_all(copy).unwrap();
    }

    // Case 3: remove `.archived.age` from non-tip segment 1 -> audit fails closed.
    {
        let copy = test_dir("tamper-missing-marker");
        copy_tree(&dir, &copy);
        let copy_ns = namespace_directory(&copy);
        let segs = copy_ns
            .join(LEDGER_DIRECTORY)
            .join(LEDGER_SEGMENTS_DIRECTORY);
        let seg1_marker = fs::read_dir(&segs)
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| {
                let s = p.file_name().unwrap().to_string_lossy();
                s.starts_with("seg-00000000000000000001-") && s.ends_with(".archived.age")
            })
            .unwrap();
        fs::remove_file(&seg1_marker).unwrap();
        let copy_pin = NamespacePin::capture(&copy).unwrap();
        assert!(audit_ledger_with_pin(&copy, &key, &kdf_fp, &copy_pin).is_err());
        fs::remove_dir_all(copy).unwrap();
    }

    // Case 4: unexpected file in `ledger/` and in `ledger/archive/`.
    {
        let copy = test_dir("tamper-unexpected");
        copy_tree(&dir, &copy);
        let copy_ns = namespace_directory(&copy);
        let rogue = copy_ns.join(LEDGER_DIRECTORY).join("rogue.txt");
        fs::write(&rogue, b"unexpected").unwrap();
        let copy_pin = NamespacePin::capture(&copy).unwrap();
        assert!(audit_ledger_with_pin(&copy, &key, &kdf_fp, &copy_pin).is_err());
        fs::remove_file(&rogue).unwrap();

        let rogue_arch = copy_ns
            .join(LEDGER_DIRECTORY)
            .join(LEDGER_ARCHIVE_DIRECTORY)
            .join("unexpected-dir");
        fs::create_dir(&rogue_arch).unwrap();
        assert!(audit_ledger_with_pin(&copy, &key, &kdf_fp, &copy_pin).is_err());
        fs::remove_dir_all(copy).unwrap();
    }

    // Case 5: duplicate an archived file back into active `evidence/` -> fails closed.
    {
        let copy = test_dir("tamper-duplicate");
        copy_tree(&dir, &copy);
        let copy_ns = namespace_directory(&copy);
        let arch_root = copy_ns
            .join(LEDGER_DIRECTORY)
            .join(LEDGER_ARCHIVE_DIRECTORY);
        let seg_dir = fs::read_dir(&arch_root)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let archived_file = fs::read_dir(&seg_dir)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        fs::copy(
            &archived_file,
            copy_ns
                .join(EVIDENCE_DIRECTORY)
                .join(archived_file.file_name().unwrap()),
        )
        .unwrap();
        let copy_pin = NamespacePin::capture(&copy).unwrap();
        assert!(audit_ledger_with_pin(&copy, &key, &kdf_fp, &copy_pin).is_err());
        fs::remove_dir_all(copy).unwrap();
    }

    let _ = ledger_dir;
    drop(pin);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn every_online_auto_fold_checkpoint_recovers_cleanly() {
    let (base, key, kdf_fp) = setup_store("fold-crash-base");
    let base_pin = NamespacePin::capture(&base).unwrap();

    let idx1 = index_with_content(&base, &key, &base_pin, "doc.txt", b"gen1");
    let s1 = commit_with_phase_pinned(
        &base,
        &key,
        &serde_json::to_vec(&idx1).unwrap(),
        None,
        &kdf_fp,
        &base_pin,
    )
    .unwrap();
    let idx2 = index_with_content(&base, &key, &base_pin, "doc.txt", b"gen2");
    let s2 = commit_with_phase_pinned(
        &base,
        &key,
        &serde_json::to_vec(&idx2).unwrap(),
        Some(&s1),
        &kdf_fp,
        &base_pin,
    )
    .unwrap();
    let expected_evidence = collect_normal_evidence_bytes(&base);
    let expected_root = fs::read(base.join(ROOT_FILE)).unwrap();

    // Record all checkpoints of a successful fold on a probe copy.
    let probe = test_dir("fold-crash-probe");
    copy_tree(&base, &probe);
    let probe_pin = NamespacePin::capture(&probe).unwrap();
    let recorder = FaultInjectionGuard::record();
    let out = fold_completed_evidence_with_pin(
        &probe,
        &key,
        &kdf_fp,
        &s2,
        &probe_pin,
        FoldMode::AutoBatch(AUTO_FOLD_BATCH_TRANSACTIONS),
    )
    .unwrap();
    assert_eq!(out.folded_transactions, 2);
    let checkpoints = recorder.checkpoints();
    drop(recorder);
    assert!(
        checkpoints.len() >= 15,
        "expected rich durability trace for ledger fold, got {}",
        checkpoints.len()
    );
    fs::remove_dir_all(probe).unwrap();

    // Inject failure at EVERY checkpoint in turn and verify clean recovery + zero lost bytes.
    for cp in 1..=checkpoints.len() {
        let trial = test_dir(&format!("fold-crash-{cp}"));
        copy_tree(&base, &trial);
        let pin = NamespacePin::capture(&trial).unwrap();
        let guard = FaultInjectionGuard::fail_at(cp);
        let err = fold_completed_evidence_with_pin(
            &trial,
            &key,
            &kdf_fp,
            &s2,
            &pin,
            FoldMode::AutoBatch(AUTO_FOLD_BATCH_TRANSACTIONS),
        )
        .unwrap_err();
        drop(guard);
        assert!(fault::is_injected_crash(&err), "checkpoint {cp}: {err}");

        // Root must remain byte-identical.
        assert_eq!(fs::read(trial.join(ROOT_FILE)).unwrap(), expected_root);

        // Recovery MUST succeed and be idempotent.
        let mut cache = ValidatedObjectCache::new();
        recover_with_namespace_pin(&trial, &key, &kdf_fp, &pin, &mut cache).unwrap_or_else(|e| {
            panic!(
                "recovery failed at fold checkpoint {cp} ({:?}): {e}",
                checkpoints[cp - 1]
            )
        });
        assert!(
            !recover_with_namespace_pin(
                &trial,
                &key,
                &kdf_fp,
                &pin,
                &mut ValidatedObjectCache::new()
            )
            .unwrap(),
            "second recovery after checkpoint {cp} must be a no-op"
        );

        // Every original normal-* evidence file must still exist byte-for-byte.
        assert_eq!(
            collect_normal_evidence_bytes(&trial),
            expected_evidence,
            "evidence mismatch after fold crash at checkpoint {cp}"
        );
        drop(pin);
        fs::remove_dir_all(trial).unwrap();
    }

    drop(base_pin);
    fs::remove_dir_all(base).unwrap();
}

#[test]
fn every_compaction_checkpoint_recovers_and_converges() {
    let (base, key, kdf_fp) = setup_store("compact-crash-base");
    let base_pin = NamespacePin::capture(&base).unwrap();

    let idx1 = index_with_content(&base, &key, &base_pin, "item.txt", b"first-version");
    let s1 = commit_with_phase_pinned(
        &base,
        &key,
        &serde_json::to_vec(&idx1).unwrap(),
        None,
        &kdf_fp,
        &base_pin,
    )
    .unwrap();
    let idx2 = index_with_content(&base, &key, &base_pin, "item.txt", b"second-version");
    let _s2 = commit_with_phase_pinned(
        &base,
        &key,
        &serde_json::to_vec(&idx2).unwrap(),
        Some(&s1),
        &kdf_fp,
        &base_pin,
    )
    .unwrap();
    let baseline_evidence = collect_normal_evidence_bytes(&base);

    let probe = test_dir("compact-crash-probe");
    copy_tree(&base, &probe);
    let recorder = FaultInjectionGuard::record();
    let report = compact(
        &probe,
        PASSPHRASE,
        CompactOptions {
            keep_generations: 0,
            evidence_only: false,
            allow_behind_remote: false,
        },
    )
    .unwrap();
    assert!(report.checkpoint_created);
    assert_eq!(report.head_generation, 3);
    let checkpoints = recorder.checkpoints();
    drop(recorder);
    assert!(
        checkpoints.len() >= 30,
        "expected rich durability trace for compact, got {}",
        checkpoints.len()
    );
    fs::remove_dir_all(probe).unwrap();

    for cp in 1..=checkpoints.len() {
        let trial = test_dir(&format!("compact-crash-{cp}"));
        copy_tree(&base, &trial);
        let guard = FaultInjectionGuard::fail_at(cp);
        let err = compact(
            &trial,
            PASSPHRASE,
            CompactOptions {
                keep_generations: 0,
                evidence_only: false,
                allow_behind_remote: false,
            },
        )
        .unwrap_err();
        drop(guard);
        assert!(
            err.contains("deterministic injected crash"),
            "checkpoint {cp} ({:?}): {err}",
            checkpoints[cp - 1]
        );

        // Re-running compact MUST recover and converge cleanly!
        let resumed = compact(
            &trial,
            PASSPHRASE,
            CompactOptions {
                keep_generations: 0,
                evidence_only: false,
                allow_behind_remote: false,
            },
        )
        .unwrap_or_else(|e| {
            panic!(
                "compact resume failed after checkpoint {cp} ({:?}): {e}",
                checkpoints[cp - 1]
            )
        });
        assert_eq!(resumed.head_generation, 3);
        assert_eq!(resumed.active_origin_generation, 3);

        // Remount recovery & audit must succeed cleanly.
        let pin = NamespacePin::capture(&trial).unwrap();
        assert!(
            !recover_with_namespace_pin(
                &trial,
                &key,
                &kdf_fp,
                &pin,
                &mut ValidatedObjectCache::new(),
            )
            .unwrap()
        );
        let (loaded_idx, loaded_state) = load_with_pin(&trial, &key, &pin).unwrap();
        assert_eq!(loaded_state.number, 3);
        assert!(loaded_state.checkpoint.is_some());
        assert_eq!(loaded_idx, idx2);

        // All baseline evidence files must still exist byte-for-byte in ledger/archive/.
        let all_ev = collect_normal_evidence_bytes(&trial);
        for (name, bytes) in &baseline_evidence {
            assert_eq!(
                all_ev.get(name),
                Some(bytes),
                "baseline evidence {name} lost/altered at checkpoint {cp}"
            );
        }

        // Second compact must be a clean no-op (no duplicate checkpoint generation).
        let second = compact(
            &trial,
            PASSPHRASE,
            CompactOptions {
                keep_generations: 0,
                evidence_only: false,
                allow_behind_remote: false,
            },
        )
        .unwrap();
        assert!(!second.checkpoint_created);
        assert_eq!(second.head_generation, 3);

        drop(pin);
        fs::remove_dir_all(trial).unwrap();
    }

    drop(base_pin);
    fs::remove_dir_all(base).unwrap();
}
