// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

use super::*;
use crate::crypto::{XNONCE_LEN, encrypt_bytes_owned_with_nonce};
use crate::fault::FaultInjectionGuard;
use crate::store::testing::{
    TEST_PASSPHRASE as PASSPHRASE, commit_index, index_with_files, load, prepare_store, recover,
    test_key, with_objects, write_file_range,
};
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_ID: AtomicU64 = AtomicU64::new(0);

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

fn setup_store(label: &str) -> (PathBuf, StoreKey) {
    let dir = test_dir(label);
    let key = test_key();
    prepare_store(&dir, &key);
    (dir, key)
}

fn index_with_content(dir: &Path, key: &StoreKey, name: &str, data: &[u8]) -> FileIndex {
    let (content, size) = write_file_range(dir, key, &FileContent::Zeros, 0, 0, data).unwrap();
    index_with_files(&[(name, &content, size)])
}

fn audit(dir: &Path, key: &StoreKey) -> std::io::Result<Option<EvidenceLedgerTip>> {
    with_objects(dir, key, audit_ledger)
}

fn fold_batch(dir: &Path, key: &StoreKey, current: &CommitState) -> std::io::Result<FoldOutcome> {
    with_objects(dir, key, |objects| {
        fold_completed_evidence(
            objects,
            current,
            FoldMode::AutoBatch(AUTO_FOLD_BATCH_TRANSACTIONS),
        )
    })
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

/// The exact bytes of every record of the store that is not a tree node or an
/// index page. A change here is a change of the store format.
#[test]
fn record_encodings_are_stable() {
    let store_id = test_key().store_id;
    let lineage_id = [0x22; 16];
    let object = |tag: u8| ObjectRef {
        id: [tag; 16],
        digest: [0xa0 | tag; 32],
    };
    let checkpoint = OriginCheckpoint {
        sequence: 1,
        prior_head: object(5),
        prior_head_number: 5,
        prior_origin: object(1),
        prior_origin_number: 1,
        genesis_origin: object(1),
    };
    checkpoint.validate(6, Some(object(6))).unwrap();
    let index = IndexRoot {
        next_inode: 3,
        levels: 0,
        slots: vec![content::Slot {
            slot: 0,
            child: object(9),
        }],
    };
    let first = Generation {
        format_version: FORMAT_VERSION,
        store_id,
        link: GenerationLink {
            number: 1,
            lineage_id,
            previous: None,
            origin: None,
            checkpoint: None,
        },
        index: index.clone(),
    };
    let compacted = Generation {
        link: GenerationLink {
            number: 6,
            checkpoint: Some(checkpoint.clone()),
            ..first.link.clone()
        },
        ..first.clone()
    };

    let transaction_id = [0x31; 16];
    let hex = to_hex(&transaction_id);
    let fingerprint = |byte: u8| ciphertext_bytes_fingerprint(&[byte; 48]).unwrap();
    let manifest = WriteManifest {
        format_version: FORMAT_VERSION,
        transaction_id,
        store_id,
        old_root: Some(fingerprint(0x10)),
        new_root: fingerprint(0x20),
        previous_generation: Some(object(5)),
        origin_generation: Some(object(1)),
        new_generation: object(6),
        generation_number: 6,
        lineage_id,
        root_ready_name: format!("{ROOT_READY_PREFIX}{hex}.ready"),
        manifest_ready_name: format!("{MANIFEST_READY_PREFIX}{hex}.ready"),
        checkpoint_origin: Some(checkpoint.clone()),
    };

    let segment_id = [0x41; 16];
    let archived = |suffix: &str, tag: u8| ArchivedEvidenceFile {
        name: format!("normal-{hex}-{suffix}"),
        ciphertext_len: 300,
        digest: [tag; 32],
    };
    let segment = EvidenceLedgerSegment {
        format_version: FORMAT_VERSION,
        sequence: 1,
        segment_id,
        store_id,
        lineage_id,
        previous_segment: None,
        prior_chain_digest: [0; 32],
        min_generation_number: 6,
        max_generation_number: 6,
        transactions: vec![FoldedTransactionRecord {
            transaction_id,
            generation_number: 6,
            previous_generation: Some(object(5)),
            origin_generation: Some(object(1)),
            new_generation: object(6),
            manifest_digest: [0xb1; 32],
            old_root_digest: Some([0xb2; 32]),
            checkpoint_origin: Some(checkpoint),
            archived_files: vec![
                archived("manifest.durable", 0xb1),
                archived("manifest.retained", 0xb1),
                archived("root.retained", 0xb2),
            ],
        }],
    };
    let segment_ref = LedgerSegmentRef {
        sequence: 1,
        id: segment_id,
        digest: [0x51; 32],
        ciphertext_len: 1234,
    };
    let tip = EvidenceLedgerTip {
        format_version: FORMAT_VERSION,
        tip_sequence: 1,
        store_id,
        lineage_id,
        tip_segment: Some(segment_ref.clone()),
        chain_digest: compute_chain_digest(&[0; 32], &segment_ref.digest),
        total_folded_transactions: 1,
        folded_through_generation: 6,
        active_origin: object(6),
        active_origin_number: 6,
        retained_prior_window: None,
    };
    let ledger_manifest = LedgerWriteManifest {
        format_version: FORMAT_VERSION,
        transaction_id,
        store_id,
        lineage_id,
        old_tip: None,
        new_tip: fingerprint(0x30),
        new_tip_sequence: 1,
        new_segment: Some(segment_ref),
        tip_ready_name: format!("{LEDGER_TIP_READY_PREFIX}{hex}.ready"),
        manifest_ready_name: format!("{LEDGER_MANIFEST_READY_PREFIX}{hex}.ready"),
    };
    let marker = LedgerArchivedMarker {
        format_version: FORMAT_VERSION,
        sequence: 1,
        segment_id,
        segment_digest: [0x51; 32],
        archived_file_count: 3,
    };

    let key = test_key();
    let nonce: [u8; XNONCE_LEN] = std::array::from_fn(|i| 0x40 + i as u8);
    let seal = |plaintext: &[u8], aad: &[u8]| {
        encrypt_bytes_owned_with_nonce(&key.data_key, plaintext.to_vec(), aad, nonce).unwrap()
    };
    let generation_id = [6; 16];
    let records = [
        (
            "root",
            wire::to_bytes(&RootPointer {
                format_version: FORMAT_VERSION,
                generation: object(6),
            }),
            ROOT_AAD.to_vec(),
            "260cbaa3d51ac4ee682a4956a075e248238da520a310685a22cc9c460d8cd60d",
        ),
        (
            "generation",
            wire::to_bytes(&first),
            ObjectKind::Generation.aad(&generation_id),
            "70bd51a245891385205374f2ee43ee07c5ce5bb439832acedff7d779103420bc",
        ),
        (
            "compacted generation",
            wire::to_bytes(&compacted),
            ObjectKind::Generation.aad(&[7; 16]),
            "be71c99e5713993bbf3428c2f86b6aad3a7c476c12d6365b87f3800a956bf6b6",
        ),
        (
            "manifest",
            wire::to_bytes(&manifest),
            MANIFEST_AAD.to_vec(),
            "6c22c55e995c6ba09131bea8259f5b9198e9cc8248d255941e387f6f41a4bb63",
        ),
        (
            "segment",
            wire::to_bytes(&segment),
            ledger_segment_aad(1, &segment_id),
            "d5cf2703746104eb54c19ff179d0a9f297635c867f079c8b2fe6ee943da0952c",
        ),
        (
            "tip",
            wire::to_bytes(&tip),
            LEDGER_TIP_AAD.to_vec(),
            "53cf0e253d9c059937098c2844c34ee6a806598e618c3e09567398c77889264c",
        ),
        (
            "ledger manifest",
            wire::to_bytes(&ledger_manifest),
            LEDGER_MANIFEST_AAD.to_vec(),
            "8fe2d51e98162c6446ee34e1cee690ea25f63f93849d58e5aa964b660e457d06",
        ),
        (
            "archived marker",
            wire::to_bytes(&marker),
            ledger_archived_marker_aad(1, &segment_id),
            "8294e956cf104ac0d5c231dec42326c477a2ca8e79beb007057b405422ad2b5f",
        ),
    ];
    let digests: Vec<_> = records
        .iter()
        .map(|(name, plaintext, aad, _)| (*name, to_hex(&digest_bytes(&seal(plaintext, aad)))))
        .collect();
    let expected: Vec<_> = records
        .iter()
        .map(|(name, _, _, digest)| (*name, (*digest).to_owned()))
        .collect();
    assert_eq!(digests, expected);

    // No record can pass for another one.
    for (name, plaintext, aad, _) in &records {
        for (other, _, other_aad, _) in &records {
            let opened = decrypt_bytes_owned(&key.data_key, seal(plaintext, aad), other_aad);
            assert_eq!(opened.is_ok(), name == other, "{name} opened as {other}");
        }
    }

    // The readers accept these exact records.
    let sealed = |index: usize| seal(&records[index].1, &records[index].2);
    assert_eq!(decode_root(&key, sealed(0)).unwrap(), object(6));
    assert_eq!(
        wire::from_bytes::<Generation>(&records[1].1).unwrap(),
        first
    );
    assert_eq!(
        wire::from_bytes::<Generation>(&records[2].1).unwrap(),
        compacted
    );
    assert_eq!(decode_manifest(&key, sealed(3)).unwrap(), manifest);
    validate_manifest(&key, &manifest).unwrap();
    assert_eq!(
        decode_ledger_segment(&key, 1, &segment_id, sealed(4)).unwrap(),
        segment
    );
    assert_eq!(decode_ledger_tip(&key, sealed(5)).unwrap(), tip);
    assert_eq!(
        decode_ledger_manifest(&key, sealed(6)).unwrap(),
        ledger_manifest
    );
    assert_eq!(
        decode_archived_marker(&key, 1, &segment_id, sealed(7)).unwrap(),
        marker
    );
}

#[test]
fn online_auto_fold_bounds_evidence_entries_below_cap_and_preserves_every_file() {
    let (dir, key) = setup_store("auto-fold-bounded");
    let _cap = evidence_entry_limit_override::Guard::set(12);

    let mut state: Option<CommitState> = None;
    let ns = namespace_directory(&dir);
    let evidence_dir = ns.join(EVIDENCE_DIRECTORY);

    for i in 1..=10u64 {
        let payload = format!("commit-payload-{i}");
        let idx = index_with_content(&dir, &key, "data.txt", payload.as_bytes());
        let next = commit_index(&dir, &key, &idx, state.as_ref()).unwrap();
        let active_count = fs::read_dir(&evidence_dir).unwrap().count();
        assert!(
            active_count <= 12,
            "after commit {i}, active evidence/ count {active_count} exceeded lowered cap 12"
        );
        state = Some(next);
    }

    // Mount recovery and audit MUST succeed under the same lowered cap 12!
    assert!(!recover(&dir, &key).unwrap());

    let tip = audit(&dir, &key)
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

    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn evidence_only_compaction_rescues_over_cap_store() {
    let (dir, key) = setup_store("rescue-over-cap");

    // Create 6 commits under production cap (no auto-fold -> 17 evidence entries).
    let mut state: Option<CommitState> = None;
    for i in 1..=6u64 {
        let payload = format!("rescue-{i}");
        let idx = index_with_content(&dir, &key, "rescue.txt", payload.as_bytes());
        state = Some(commit_index(&dir, &key, &idx, state.as_ref()).unwrap());
    }
    let head_before = state.unwrap();

    // Lower cap to 8: normal mount recovery MUST fail with EFBIG.
    let _cap = evidence_entry_limit_override::Guard::set(8);
    let err = recover(&dir, &key).unwrap_err();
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
    assert_eq!(report.head_generation, head_before.number());
    assert_eq!(report.folded_transactions, 6);
    assert_eq!(report.archived_files, 17);
    assert_eq!(report.segments_created, 1);

    // Now normal mount recovery succeeds under cap 8!
    assert!(!recover(&dir, &key).unwrap());
    let (_, head_after) = load(&dir, &key).unwrap();
    assert_eq!(head_after.generation, head_before.generation);

    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn ledger_tamper_cases_fail_closed() {
    let (dir, key) = setup_store("ledger-tamper");

    // Create two segments via two compactions (so we have seg 1 and seg 2).
    let idx1 = index_with_content(&dir, &key, "f.txt", b"v1");
    let s1 = commit_index(&dir, &key, &idx1, None).unwrap();
    let idx2 = index_with_content(&dir, &key, "f.txt", b"v2");
    let _s2 = commit_index(&dir, &key, &idx2, Some(&s1)).unwrap();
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
    let (_, head2) = load(&dir, &key).unwrap();
    let idx3 = index_with_content(&dir, &key, "f.txt", b"v3");
    commit_index(&dir, &key, &idx3, Some(&head2)).unwrap();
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

    // Case 1: corrupt `_tip.age`.
    {
        let copy = test_dir("tamper-tip");
        copy_tree(&dir, &copy);
        let copy_ns = namespace_directory(&copy);
        let tip_path = copy_ns.join(LEDGER_DIRECTORY).join(LEDGER_TIP_FILE);
        let mut bytes = fs::read(&tip_path).unwrap();
        bytes[0] ^= 0xff;
        fs::write(&tip_path, bytes).unwrap();
        assert!(audit(&copy, &key).is_err());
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
        assert!(audit(&copy, &key).is_err());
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
        assert!(audit(&copy, &key).is_err());
        fs::remove_dir_all(copy).unwrap();
    }

    // Case 4: unexpected file in `ledger/` and in `ledger/archive/`.
    {
        let copy = test_dir("tamper-unexpected");
        copy_tree(&dir, &copy);
        let copy_ns = namespace_directory(&copy);
        let rogue = copy_ns.join(LEDGER_DIRECTORY).join("rogue.txt");
        fs::write(&rogue, b"unexpected").unwrap();
        assert!(audit(&copy, &key).is_err());
        fs::remove_file(&rogue).unwrap();

        let rogue_arch = copy_ns
            .join(LEDGER_DIRECTORY)
            .join(LEDGER_ARCHIVE_DIRECTORY)
            .join("unexpected-dir");
        fs::create_dir(&rogue_arch).unwrap();
        assert!(audit(&copy, &key).is_err());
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
        assert!(audit(&copy, &key).is_err());
        fs::remove_dir_all(copy).unwrap();
    }

    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn every_online_auto_fold_checkpoint_recovers_cleanly() {
    let (base, key) = setup_store("fold-crash-base");

    let idx1 = index_with_content(&base, &key, "doc.txt", b"gen1");
    let s1 = commit_index(&base, &key, &idx1, None).unwrap();
    let idx2 = index_with_content(&base, &key, "doc.txt", b"gen2");
    let s2 = commit_index(&base, &key, &idx2, Some(&s1)).unwrap();
    let expected_evidence = collect_normal_evidence_bytes(&base);
    let expected_root = fs::read(base.join(ROOT_FILE)).unwrap();

    // Record all checkpoints of a successful fold on a probe copy.
    let probe = test_dir("fold-crash-probe");
    copy_tree(&base, &probe);
    let recorder = FaultInjectionGuard::record();
    let out = fold_batch(&probe, &key, &s2).unwrap();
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
        let guard = FaultInjectionGuard::fail_at(cp);
        let err = fold_batch(&trial, &key, &s2).unwrap_err();
        drop(guard);
        assert!(fault::is_injected_crash(&err), "checkpoint {cp}: {err}");

        // Root must remain byte-identical.
        assert_eq!(fs::read(trial.join(ROOT_FILE)).unwrap(), expected_root);

        // Recovery MUST succeed and be idempotent.
        recover(&trial, &key).unwrap_or_else(|e| {
            panic!(
                "recovery failed at fold checkpoint {cp} ({:?}): {e}",
                checkpoints[cp - 1]
            )
        });
        assert!(
            !recover(&trial, &key).unwrap(),
            "second recovery after checkpoint {cp} must be a no-op"
        );

        // Every original normal-* evidence file must still exist byte-for-byte.
        assert_eq!(
            collect_normal_evidence_bytes(&trial),
            expected_evidence,
            "evidence mismatch after fold crash at checkpoint {cp}"
        );
        fs::remove_dir_all(trial).unwrap();
    }

    fs::remove_dir_all(base).unwrap();
}

#[test]
fn every_compaction_checkpoint_recovers_and_converges() {
    let (base, key) = setup_store("compact-crash-base");

    let idx1 = index_with_content(&base, &key, "item.txt", &[1; 300]);
    let s1 = commit_index(&base, &key, &idx1, None).unwrap();
    let idx2 = index_with_content(&base, &key, "item.txt", &[2; 300]);
    let _s2 = commit_index(&base, &key, &idx2, Some(&s1)).unwrap();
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
        assert!(!recover(&trial, &key).unwrap());
        let (loaded_idx, loaded_state) = load(&trial, &key).unwrap();
        assert_eq!(loaded_state.number(), 3);
        assert!(loaded_state.link.checkpoint.is_some());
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

        fs::remove_dir_all(trial).unwrap();
    }

    fs::remove_dir_all(base).unwrap();
}

/// A power cut can leave any part of a file that was not synced yet.
#[test]
fn half_written_files_of_an_interrupted_fold_do_not_stop_the_store() {
    let (dir, key) = setup_store("fold-torn");
    let index = index_with_content(&dir, &key, "doc.txt", b"gen1");
    let first = commit_index(&dir, &key, &index, None).unwrap();
    assert_eq!(
        fold_batch(&dir, &key, &first).unwrap().folded_transactions,
        1
    );
    let index = index_with_content(&dir, &key, "doc.txt", b"gen2");
    let second = commit_index(&dir, &key, &index, Some(&first)).unwrap();

    let namespace = namespace_directory(&dir);
    let ledger = namespace.join(LEDGER_DIRECTORY);
    let evidence = namespace.join(EVIDENCE_DIRECTORY);
    let nonce = "ab".repeat(16);
    let stem = segment_stem(2, &[0xab; 16]);
    let torn = [
        ledger.join(format!("{LEDGER_TIP_READY_PREFIX}{nonce}.ready")),
        ledger.join(format!("{LEDGER_MANIFEST_READY_PREFIX}{nonce}.ready")),
        ledger.join(format!("_z3-ledger-archived-{stem}-{nonce}.ready")),
        ledger
            .join(LEDGER_SEGMENTS_DIRECTORY)
            .join(format!("{stem}.age")),
        evidence.join(format!("exchange-probe-{nonce}-a")),
        evidence.join(format!("exchange-probe-{nonce}-b")),
    ];
    for (path, bytes) in torn
        .iter()
        .zip([&b"torn"[..], b"", b"torn", b"torn", b"fi", b""])
    {
        fs::write(path, bytes).unwrap();
    }

    recover(&dir, &key).unwrap();
    gc::gc_preview(&dir, PASSPHRASE).unwrap();
    assert_eq!(
        fold_batch(&dir, &key, &second).unwrap().folded_transactions,
        1
    );
    recover(&dir, &key).unwrap();
    assert!(torn.iter().all(|path| path.exists()));

    let unknown = ledger.join(format!("{LEDGER_TIP_READY_PREFIX}{nonce}.ready 2"));
    fs::write(&unknown, b"torn").unwrap();
    recover(&dir, &key).unwrap_err();

    fs::remove_dir_all(dir).unwrap();
}

/// A fold empties `evidence/`, but the history must still be complete.
#[test]
fn a_missing_older_generation_is_reported_without_any_evidence_left() {
    let (dir, key) = setup_store("missing-history");
    let mut states: Vec<CommitState> = Vec::new();
    for bytes in [b"gen1", b"gen2", b"gen3"] {
        let index = index_with_content(&dir, &key, "doc.txt", bytes);
        states.push(commit_index(&dir, &key, &index, states.last()).unwrap());
    }
    fold_batch(&dir, &key, &states[2]).unwrap();
    let evidence = namespace_directory(&dir).join(EVIDENCE_DIRECTORY);
    assert_eq!(fs::read_dir(&evidence).unwrap().count(), 0);
    recover(&dir, &key).unwrap();

    fs::remove_file(object_path(&dir, &states[0].generation)).unwrap();
    let error = recover(&dir, &key).unwrap_err();
    assert!(
        error
            .to_string()
            .contains(&object_name(&states[0].generation.id)),
        "{error}"
    );

    fs::remove_dir_all(dir).unwrap();
}

/// The window ends at the compaction before, so a remote that stopped even
/// earlier needs a push first, however many generations are asked for.
#[test]
fn a_second_compaction_refuses_to_strand_a_remote() {
    use crate::remote::state::{SyncedHead, TrackedHead};

    let (dir, key) = setup_store("stranded-remote");
    let mut state = None;
    let mut commit_next = |bytes: &[u8]| {
        let index = index_with_content(&dir, &key, "doc.txt", bytes);
        let next = commit_index(&dir, &key, &index, state.as_ref()).unwrap();
        state = Some(next.clone());
        next
    };
    for bytes in [b"gen1", b"gen2", b"gen3"] {
        commit_next(bytes);
    }
    let options = CompactOptions {
        keep_generations: 2,
        evidence_only: false,
        allow_behind_remote: false,
    };
    assert_eq!(
        compact(&dir, PASSPHRASE, options).unwrap().head_generation,
        4
    );
    let index = index_with_content(&dir, &key, "doc.txt", b"gen5");
    let head = commit_index(&dir, &key, &index, Some(&load(&dir, &key).unwrap().1)).unwrap();
    assert_eq!(head.number(), 5);

    let remote_at = |number| {
        [TrackedHead {
            remote: "origin".to_string(),
            synced: SyncedHead {
                number,
                generation: "00".repeat(48),
                record: "record".to_string(),
                record_md5: None,
                encrypted_dir: dir.to_string_lossy().into_owned(),
                unix_seconds: 1,
            },
            unconfirmed_push: false,
        }]
    };
    let checkpoint = |remotes: &[TrackedHead]| {
        with_objects(&dir, &key, |objects| {
            ensure_checkpoint(objects, head.clone(), 100, remotes)
        })
    };
    check_behind_remotes(5, 100, &remote_at(3)).unwrap();
    let root = fs::read(dir.join(ROOT_FILE)).unwrap();
    let error = checkpoint(&remote_at(3)).unwrap_err().to_string();
    assert!(error.contains("zdrive remote push origin"), "{error}");
    assert_eq!(fs::read(dir.join(ROOT_FILE)).unwrap(), root);

    let (_, created, window) = checkpoint(&remote_at(4)).unwrap();
    assert!(created);
    assert_eq!(window.unwrap().floor_number, 4);

    fs::remove_dir_all(dir).unwrap();
}
