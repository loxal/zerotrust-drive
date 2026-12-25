// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! Authenticated replica-local evidence ledger (C1) and offline v2 origin-checkpoint
//! compaction (C7).
//!
//! Completed per-transaction `normal-<tx>-*` evidence in `<ns>/evidence/` is folded
//! into hash-chained, AEAD-authenticated segments under `<ns>/ledger/segments/` and
//! moved non-destructively via descriptor-relative atomic `renameat_noreplace` into
//! `<ns>/ledger/archive/seg-<seq:020>-<id>/`. No evidence file is ever unlinked.
//!
//! Offline `--compact-v2` optionally publishes a portable `OriginCheckpoint`
//! generation (`previous: None`, `origin: None`, `checkpoint: Some(...)`) reusing the
//! current index object, then folds all completed evidence transactions into the
//! ledger. An optional replica-local `retained_prior_window` stored in `_tip.age`
//! protects a bounded tail of pre-checkpoint generations during offline GC.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::path::{Path, PathBuf};

use blake2::{Blake2s256, Digest};
use serde::{Deserialize, Serialize};

use super::*;
use crate::crypto::{
    RecoveryFingerprint, V1_CIPHERTEXT_OVERHEAD, ciphertext_bytes_fingerprint, decrypt_bytes_owned,
    encrypt_bytes, load_kdf_with_fingerprint, try_derive_key,
};
use crate::fault::{self, DurabilityEvent};
use crate::fs::backing_entry_exists;

pub(crate) const LEDGER_DIRECTORY: &str = "ledger";
const LEDGER_SEGMENTS_DIRECTORY: &str = "segments";
const LEDGER_ARCHIVE_DIRECTORY: &str = "archive";
const LEDGER_EVIDENCE_DIRECTORY: &str = "evidence";
const LEDGER_TIP_FILE: &str = "_tip.age";
pub(super) const LEDGER_MANIFEST_FILE: &str = "_ledger.manifest";
const LEDGER_TIP_READY_PREFIX: &str = "_z2-ledger-tip-";
const LEDGER_MANIFEST_READY_PREFIX: &str = "_z2-ledger-manifest-";
const LEDGER_VERSION: u32 = 1;
const LEDGER_MANIFEST_VERSION: u32 = 1;
const MAX_LEDGER_SEGMENT_CIPHERTEXT: u64 = 16 * 1024 * 1024;
const MAX_LEDGER_TIP_CIPHERTEXT: u64 = MAX_METADATA_OBJECT + V1_CIPHERTEXT_OVERHEAD;
const MAX_LEDGER_MANIFEST_CIPHERTEXT: u64 = MAX_MANIFEST_CIPHERTEXT;
const MAX_LEDGER_ARCHIVED_MARKER_CIPHERTEXT: u64 = MAX_METADATA_OBJECT + V1_CIPHERTEXT_OVERHEAD;
const MAX_LEDGER_SEGMENT_TRANSACTIONS: usize = 16_384;
const EVIDENCE_AUTO_FOLD_THRESHOLD: usize = 4_096;
pub(super) const AUTO_FOLD_BATCH_TRANSACTIONS: usize = 1_500;

const LEDGER_SEGMENT_AAD_PREFIX: &[u8] = b"zerotrust-drive\0v2\0evidence-ledger-segment\0";
const LEDGER_ARCHIVED_AAD_PREFIX: &[u8] = b"zerotrust-drive\0v2\0evidence-ledger-archived\0";
const LEDGER_TIP_AAD: &[u8] = b"zerotrust-drive\0v2\0evidence-ledger-tip\0";
const LEDGER_MANIFEST_AAD: &[u8] = b"zerotrust-drive\0v2\0evidence-ledger-manifest\0";
const LEDGER_CHAIN_PREFIX: &[u8] = b"zerotrust-drive\0v2\0ledger-chain\0";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LedgerSegmentRef {
    pub(crate) sequence: u64,
    pub(crate) id: [u8; 16],
    /// BLAKE2s-256 of the complete segment ciphertext file.
    pub(crate) digest: [u8; 32],
    pub(crate) ciphertext_len: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ArchivedEvidenceFile {
    /// Exact original filename in `<ns>/evidence/` (e.g. `normal-<tx>-manifest.durable`).
    pub(crate) name: String,
    pub(crate) ciphertext_len: u64,
    /// BLAKE2s-256 of the exact file bytes.
    pub(crate) digest: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FoldedTransactionRecord {
    pub(crate) transaction_id: [u8; 16],
    pub(crate) generation_number: u64,
    pub(crate) previous_generation: Option<ObjectRef>,
    pub(crate) origin_generation: Option<ObjectRef>,
    pub(crate) new_generation: ObjectRef,
    /// BLAKE2s-256 of exact manifest ciphertext (durable == retained).
    pub(crate) manifest_digest: [u8; 32],
    /// BLAKE2s-256 of exact displaced root ciphertext (Some for updates, None for gen 1).
    pub(crate) old_root_digest: Option<[u8; 32]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) checkpoint_origin: Option<OriginCheckpoint>,
    /// Canonical order sorted by `name`. Covers `.durable`, `.retained`, `-root.retained`,
    /// `-manifest-ready.retained`, and any numbered `.retained-N` copies for this transaction.
    pub(crate) archived_files: Vec<ArchivedEvidenceFile>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EvidenceLedgerSegment {
    pub(crate) ledger_version: u32,
    pub(crate) sequence: u64,
    pub(crate) segment_id: [u8; 16],
    pub(crate) kdf_fingerprint: RecoveryFingerprint,
    pub(crate) lineage_id: [u8; 16],
    pub(crate) previous_segment: Option<LedgerSegmentRef>,
    /// Cumulative chain digest of all prior segments (`[0u8; 32]` when `sequence == 1`).
    pub(crate) prior_chain_digest: [u8; 32],
    pub(crate) min_generation_number: u64,
    pub(crate) max_generation_number: u64,
    /// Non-empty, sorted strictly by `(generation_number, transaction_id)`.
    pub(crate) transactions: Vec<FoldedTransactionRecord>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RetainedPriorWindow {
    /// Head of the retained prior range (the `prior_head` of the active origin checkpoint).
    pub(crate) head_generation: ObjectRef,
    pub(crate) head_number: u64,
    /// Lowest generation protected by local GC (`1 <= floor_number <= head_number`).
    pub(crate) floor_generation: ObjectRef,
    pub(crate) floor_number: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EvidenceLedgerTip {
    pub(crate) ledger_version: u32,
    pub(crate) tip_sequence: u64,
    pub(crate) kdf_fingerprint: RecoveryFingerprint,
    pub(crate) lineage_id: [u8; 16],
    pub(crate) tip_segment: Option<LedgerSegmentRef>,
    /// Cumulative chain digest including `tip_segment` (`[0u8; 32]` if `tip_segment` is None).
    pub(crate) chain_digest: [u8; 32],
    pub(crate) total_folded_transactions: u64,
    pub(crate) folded_through_generation: u64,
    /// Active lineage origin when this tip was recorded (`G_1` or `G_ckpt`).
    pub(crate) active_origin: ObjectRef,
    pub(crate) active_origin_number: u64,
    /// Optional replica-local retention floor (from `--compact-v2 --keep-generations N`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) retained_prior_window: Option<RetainedPriorWindow>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LedgerWriteManifest {
    pub(crate) manifest_version: u32,
    pub(crate) transaction_id: [u8; 16],
    pub(crate) kdf_fingerprint: RecoveryFingerprint,
    pub(crate) lineage_id: [u8; 16],
    pub(crate) old_tip: Option<RecoveryFingerprint>,
    pub(crate) new_tip: RecoveryFingerprint,
    pub(crate) new_tip_sequence: u64,
    pub(crate) new_segment: Option<LedgerSegmentRef>,
    pub(crate) tip_ready_name: String,
    pub(crate) manifest_ready_name: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LedgerArchivedMarker {
    pub(crate) ledger_version: u32,
    pub(crate) sequence: u64,
    pub(crate) segment_id: [u8; 16],
    pub(crate) segment_digest: [u8; 32],
    pub(crate) archived_file_count: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct CompactOptions {
    pub(crate) keep_generations: u64,
    pub(crate) evidence_only: bool,
    pub(crate) allow_behind_remote: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CompactReport {
    pub(crate) checkpoint_created: bool,
    pub(crate) head_generation: u64,
    pub(crate) active_origin_generation: u64,
    pub(crate) folded_transactions: u64,
    pub(crate) archived_files: u64,
    pub(crate) segments_created: u64,
    pub(crate) retained_prior_window: Option<(u64, u64)>,
}

#[derive(Clone, Debug)]
pub(super) enum FoldMode {
    /// Online auto-fold: fold up to `usize` completed transactions and preserve any
    /// existing `retained_prior_window`.
    AutoBatch(usize),
    /// Offline compaction: fold all eligible transactions in bounded segments and
    /// optionally set (`Some(window)`) or preserve (`None`) `retained_prior_window`.
    All {
        retained_prior_window: Option<Option<RetainedPriorWindow>>,
    },
}

#[derive(Clone, Copy, Debug, Default)]
pub(super) struct FoldOutcome {
    pub(super) folded_transactions: u64,
    pub(super) archived_files: u64,
    pub(super) segments_created: u64,
    pub(super) remaining_evidence_entries: usize,
}

pub(super) fn evidence_fold_threshold() -> usize {
    let cap = max_evidence_entries();
    EVIDENCE_AUTO_FOLD_THRESHOLD.min(cap.saturating_sub(4).max(3))
}

pub(super) fn ledger_segment_aad(sequence: u64, segment_id: &[u8; 16]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(LEDGER_SEGMENT_AAD_PREFIX.len() + 8 + 16);
    aad.extend_from_slice(LEDGER_SEGMENT_AAD_PREFIX);
    aad.extend_from_slice(&sequence.to_le_bytes());
    aad.extend_from_slice(segment_id);
    aad
}

pub(super) fn ledger_archived_marker_aad(sequence: u64, segment_id: &[u8; 16]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(LEDGER_ARCHIVED_AAD_PREFIX.len() + 8 + 16);
    aad.extend_from_slice(LEDGER_ARCHIVED_AAD_PREFIX);
    aad.extend_from_slice(&sequence.to_le_bytes());
    aad.extend_from_slice(segment_id);
    aad
}

pub(super) fn compute_chain_digest(
    prior_chain_digest: &[u8; 32],
    segment_ciphertext_digest: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = Blake2s256::new();
    hasher.update(LEDGER_CHAIN_PREFIX);
    hasher.update(prior_chain_digest);
    hasher.update(segment_ciphertext_digest);
    hasher.finalize().into()
}

fn segment_stem(sequence: u64, id: &[u8; 16]) -> String {
    format!("seg-{sequence:020}-{}", to_hex(id))
}

fn segment_file_name(sequence: u64, id: &[u8; 16]) -> String {
    format!("{}.age", segment_stem(sequence, id))
}

fn archived_marker_name(sequence: u64, id: &[u8; 16]) -> String {
    format!("{}.archived.age", segment_stem(sequence, id))
}

fn parse_segment_stem(stem: &str) -> Option<(u64, [u8; 16])> {
    let rest = stem.strip_prefix("seg-")?;
    if rest.len() != 20 + 1 + 32 {
        return None;
    }
    let seq_str = &rest[..20];
    if !seq_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if rest.as_bytes()[20] != b'-' {
        return None;
    }
    let sequence = seq_str.parse::<u64>().ok()?;
    if sequence == 0 || format!("{sequence:020}") != seq_str {
        return None;
    }
    let id = from_hex::<16>(&rest[21..])?;
    Some((sequence, id))
}

fn parse_ledger_ready_name(name: &str, prefix: &str) -> Option<[u8; 16]> {
    name.strip_prefix(prefix)
        .and_then(|rest| rest.strip_suffix(".ready"))
        .and_then(from_hex::<16>)
}

fn numbered_retained(value: &str) -> bool {
    value.strip_prefix("retained-").is_some_and(|number| {
        !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit())
    })
}

fn parse_ledger_evidence_name(name: &str) -> Option<([u8; 16], &'static str, &str)> {
    let rest = name.strip_prefix("ledger-")?;
    let tx_hex = rest.get(..32)?;
    let tx_id = from_hex::<16>(tx_hex)?;
    let suffix = rest.get(32..)?;
    if let Some(ext) = suffix.strip_prefix("-manifest.")
        && (ext == "durable" || ext == "retained" || numbered_retained(ext))
    {
        return Some((tx_id, "manifest", ext));
    }
    if let Some(ext) = suffix.strip_prefix("-manifest-ready.")
        && (ext == "retained" || numbered_retained(ext))
    {
        return Some((tx_id, "manifest-ready", ext));
    }
    if let Some(ext) = suffix.strip_prefix("-tip.")
        && (ext == "retained" || numbered_retained(ext))
    {
        return Some((tx_id, "tip", ext));
    }
    None
}

struct PinnedLedgerDir {
    ledger_path: PathBuf,
    segments_path: PathBuf,
    archive_path: PathBuf,
    evidence_path: PathBuf,
    ledger: File,
    segments: File,
    archive: File,
    evidence: File,
    #[cfg(unix)]
    ledger_identity: (u64, u64),
    #[cfg(unix)]
    segments_identity: (u64, u64),
    #[cfg(unix)]
    archive_identity: (u64, u64),
    #[cfg(unix)]
    evidence_identity: (u64, u64),
}

impl PinnedLedgerDir {
    fn capture(base_path: &Path, namespace_pin: &V2NamespacePin) -> std::io::Result<Self> {
        #[cfg(not(unix))]
        {
            let _ = (base_path, namespace_pin);
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "pinned v2 ledger descriptors require Unix openat semantics",
            ));
        }
        #[cfg(unix)]
        {
            namespace_pin.verify(base_path)?;
            let ledger_path = namespace_pin.namespace_path.join(LEDGER_DIRECTORY);
            let segments_path = ledger_path.join(LEDGER_SEGMENTS_DIRECTORY);
            let archive_path = ledger_path.join(LEDGER_ARCHIVE_DIRECTORY);
            let evidence_path = ledger_path.join(LEDGER_EVIDENCE_DIRECTORY);
            let ledger = open_directory_nofollow(&ledger_path)?;
            let segments = open_directory_nofollow(&segments_path)?;
            let archive = open_directory_nofollow(&archive_path)?;
            let evidence = open_directory_nofollow(&evidence_path)?;
            let ledger_identity = directory_identity(&ledger, &ledger_path)?;
            let segments_identity = directory_identity(&segments, &segments_path)?;
            let archive_identity = directory_identity(&archive, &archive_path)?;
            let evidence_identity = directory_identity(&evidence, &evidence_path)?;
            let pin = Self {
                ledger_path,
                segments_path,
                archive_path,
                evidence_path,
                ledger,
                segments,
                archive,
                evidence,
                ledger_identity,
                segments_identity,
                archive_identity,
                evidence_identity,
            };
            pin.verify(base_path, namespace_pin)?;
            Ok(pin)
        }
    }

    fn verify(&self, base_path: &Path, namespace_pin: &V2NamespacePin) -> std::io::Result<()> {
        namespace_pin.verify(base_path)?;
        #[cfg(unix)]
        {
            verify_pinned_directory(
                &self.ledger,
                &self.ledger_path,
                self.ledger_identity,
                "v2 ledger directory",
            )?;
            verify_pinned_directory(
                &self.segments,
                &self.segments_path,
                self.segments_identity,
                "v2 ledger segments directory",
            )?;
            verify_pinned_directory(
                &self.archive,
                &self.archive_path,
                self.archive_identity,
                "v2 ledger archive directory",
            )?;
            verify_pinned_directory(
                &self.evidence,
                &self.evidence_path,
                self.evidence_identity,
                "v2 ledger evidence directory",
            )?;
        }
        Ok(())
    }
}

fn ensure_ledger_layout(
    base_path: &Path,
    namespace_pin: &V2NamespacePin,
) -> std::io::Result<PinnedLedgerDir> {
    namespace_pin.verify(base_path)?;
    let ledger_path = namespace_pin.namespace_path.join(LEDGER_DIRECTORY);
    ensure_directory(&ledger_path, &namespace_pin.namespace_path)?;
    ensure_directory(&ledger_path.join(LEDGER_SEGMENTS_DIRECTORY), &ledger_path)?;
    ensure_directory(&ledger_path.join(LEDGER_ARCHIVE_DIRECTORY), &ledger_path)?;
    ensure_directory(&ledger_path.join(LEDGER_EVIDENCE_DIRECTORY), &ledger_path)?;
    PinnedLedgerDir::capture(base_path, namespace_pin)
}

pub(super) fn ledger_exists(
    base_path: &Path,
    namespace_pin: Option<&V2NamespacePin>,
) -> std::io::Result<bool> {
    let ns_path = match namespace_pin {
        Some(pin) => {
            pin.verify(base_path)?;
            pin.namespace_path.clone()
        }
        None => selected_object_directory(base_path)?,
    };
    backing_entry_exists(&ns_path.join(LEDGER_DIRECTORY))
}

fn decode_ledger_tip(key: &[u8; 32], ciphertext: Vec<u8>) -> std::io::Result<EvidenceLedgerTip> {
    if ciphertext.len() as u64 > MAX_LEDGER_TIP_CIPHERTEXT {
        return Err(io_invalid("v2 evidence ledger tip exceeds its size bound"));
    }
    let plaintext = decrypt_bytes_owned(key, ciphertext, LEDGER_TIP_AAD)
        .map_err(|e| io_invalid(format!("authenticate v2 evidence ledger tip: {e}")))?;
    let tip: EvidenceLedgerTip = serde_json::from_slice(&plaintext)
        .map_err(|e| io_invalid(format!("parse authenticated v2 evidence ledger tip: {e}")))?;
    validate_ledger_tip(&tip)?;
    Ok(tip)
}

fn validate_ledger_tip(tip: &EvidenceLedgerTip) -> std::io::Result<()> {
    if tip.ledger_version != LEDGER_VERSION
        || !tip.kdf_fingerprint.is_exact()
        || tip.active_origin_number == 0
    {
        return Err(io_invalid(
            "authenticated v2 evidence ledger tip is malformed",
        ));
    }
    match &tip.tip_segment {
        None => {
            if tip.chain_digest != [0u8; 32]
                || tip.total_folded_transactions != 0
                || tip.folded_through_generation != 0
            {
                return Err(io_invalid(
                    "authenticated v2 evidence ledger tip without segment has non-zero totals",
                ));
            }
        }
        Some(seg) => {
            if seg.sequence == 0
                || tip.tip_sequence < seg.sequence
                || seg.ciphertext_len == 0
                || seg.ciphertext_len > MAX_LEDGER_SEGMENT_CIPHERTEXT
                || tip.total_folded_transactions == 0
                || tip.folded_through_generation == 0
            {
                return Err(io_invalid(
                    "authenticated v2 evidence ledger tip segment metadata is invalid",
                ));
            }
        }
    }
    if let Some(window) = &tip.retained_prior_window
        && (window.floor_number == 0
            || window.floor_number > window.head_number
            || (window.floor_number == window.head_number
                && window.floor_generation != window.head_generation))
    {
        return Err(io_invalid(
            "authenticated v2 evidence ledger retained_prior_window is invalid",
        ));
    }
    Ok(())
}

fn decode_ledger_manifest(
    key: &[u8; 32],
    ciphertext: Vec<u8>,
) -> std::io::Result<LedgerWriteManifest> {
    if ciphertext.len() as u64 > MAX_LEDGER_MANIFEST_CIPHERTEXT {
        return Err(io_invalid(
            "v2 evidence ledger manifest exceeds its size bound",
        ));
    }
    let plaintext = decrypt_bytes_owned(key, ciphertext, LEDGER_MANIFEST_AAD)
        .map_err(|e| io_invalid(format!("authenticate v2 evidence ledger manifest: {e}")))?;
    let manifest: LedgerWriteManifest = serde_json::from_slice(&plaintext).map_err(|e| {
        io_invalid(format!(
            "parse authenticated v2 evidence ledger manifest: {e}"
        ))
    })?;
    validate_ledger_manifest(&manifest)?;
    Ok(manifest)
}

fn validate_ledger_manifest(manifest: &LedgerWriteManifest) -> std::io::Result<()> {
    let tx_hex = to_hex(&manifest.transaction_id);
    let expected_tip_ready = format!("{LEDGER_TIP_READY_PREFIX}{tx_hex}.ready");
    let expected_manifest_ready = format!("{LEDGER_MANIFEST_READY_PREFIX}{tx_hex}.ready");
    if manifest.manifest_version != LEDGER_MANIFEST_VERSION
        || !manifest.kdf_fingerprint.is_exact()
        || manifest.new_tip_sequence == 0
        || ((manifest.new_tip_sequence == 1) != manifest.old_tip.is_none())
        || manifest
            .old_tip
            .as_ref()
            .is_some_and(|fp| !fp.has_full_content_identity())
        || !manifest.new_tip.has_full_content_identity()
        || manifest.tip_ready_name != expected_tip_ready
        || manifest.manifest_ready_name != expected_manifest_ready
    {
        return Err(io_invalid(
            "authenticated v2 evidence ledger manifest is malformed",
        ));
    }
    if let Some(seg) = &manifest.new_segment
        && (seg.sequence == 0
            || seg.sequence > manifest.new_tip_sequence
            || seg.ciphertext_len == 0
            || seg.ciphertext_len > MAX_LEDGER_SEGMENT_CIPHERTEXT)
    {
        return Err(io_invalid(
            "authenticated v2 evidence ledger manifest segment ref is invalid",
        ));
    }
    Ok(())
}

fn decode_ledger_segment(
    key: &[u8; 32],
    sequence: u64,
    segment_id: &[u8; 16],
    ciphertext: Vec<u8>,
) -> std::io::Result<EvidenceLedgerSegment> {
    if ciphertext.len() as u64 > MAX_LEDGER_SEGMENT_CIPHERTEXT {
        return Err(io_invalid(
            "v2 evidence ledger segment exceeds its size bound",
        ));
    }
    let aad = ledger_segment_aad(sequence, segment_id);
    let plaintext = decrypt_bytes_owned(key, ciphertext, &aad)
        .map_err(|e| io_invalid(format!("authenticate v2 evidence ledger segment: {e}")))?;
    let segment: EvidenceLedgerSegment = serde_json::from_slice(&plaintext).map_err(|e| {
        io_invalid(format!(
            "parse authenticated v2 evidence ledger segment: {e}"
        ))
    })?;
    validate_ledger_segment(&segment, sequence, segment_id)?;
    Ok(segment)
}

fn validate_ledger_segment(
    segment: &EvidenceLedgerSegment,
    expected_sequence: u64,
    expected_id: &[u8; 16],
) -> std::io::Result<()> {
    if segment.ledger_version != LEDGER_VERSION
        || segment.sequence != expected_sequence
        || segment.sequence == 0
        || &segment.segment_id != expected_id
        || !segment.kdf_fingerprint.is_exact()
        || segment.transactions.is_empty()
        || segment.min_generation_number == 0
        || segment.min_generation_number > segment.max_generation_number
    {
        return Err(io_invalid(
            "authenticated v2 evidence ledger segment is malformed",
        ));
    }
    if segment.sequence == 1 {
        if segment.previous_segment.is_some() || segment.prior_chain_digest != [0u8; 32] {
            return Err(io_invalid(
                "first v2 evidence ledger segment must not have a predecessor",
            ));
        }
    } else {
        let Some(prev) = &segment.previous_segment else {
            return Err(io_invalid(
                "non-initial v2 evidence ledger segment is missing its predecessor",
            ));
        };
        if prev.sequence.checked_add(1) != Some(segment.sequence) {
            return Err(io_invalid(
                "v2 evidence ledger segment predecessor sequence is not contiguous",
            ));
        }
    }
    let mut prior_key: Option<(u64, [u8; 16])> = None;
    let mut min_gen = u64::MAX;
    let mut max_gen = 0u64;
    for tx in &segment.transactions {
        if tx.generation_number == 0 || tx.archived_files.is_empty() {
            return Err(io_invalid(
                "v2 evidence ledger segment contains a malformed transaction record",
            ));
        }
        let key = (tx.generation_number, tx.transaction_id);
        if prior_key.is_some_and(|prev| prev >= key) {
            return Err(io_invalid(
                "v2 evidence ledger segment transactions are not in strict canonical order",
            ));
        }
        prior_key = Some(key);
        min_gen = min_gen.min(tx.generation_number);
        max_gen = max_gen.max(tx.generation_number);
        let mut prior_name: Option<&str> = None;
        for file in &tx.archived_files {
            if prior_name.is_some_and(|prev| prev >= file.name.as_str()) {
                return Err(io_invalid(
                    "v2 evidence ledger archived file list is not strictly sorted",
                ));
            }
            prior_name = Some(file.name.as_str());
        }
    }
    if min_gen != segment.min_generation_number || max_gen != segment.max_generation_number {
        return Err(io_invalid(
            "v2 evidence ledger segment generation bounds disagree with its records",
        ));
    }
    Ok(())
}

fn decode_archived_marker(
    key: &[u8; 32],
    sequence: u64,
    segment_id: &[u8; 16],
    ciphertext: Vec<u8>,
) -> std::io::Result<LedgerArchivedMarker> {
    if ciphertext.len() as u64 > MAX_LEDGER_ARCHIVED_MARKER_CIPHERTEXT {
        return Err(io_invalid(
            "v2 evidence ledger archived marker exceeds its size bound",
        ));
    }
    let aad = ledger_archived_marker_aad(sequence, segment_id);
    let plaintext = decrypt_bytes_owned(key, ciphertext, &aad).map_err(|e| {
        io_invalid(format!(
            "authenticate v2 evidence ledger archived marker: {e}"
        ))
    })?;
    let marker: LedgerArchivedMarker = serde_json::from_slice(&plaintext).map_err(|e| {
        io_invalid(format!(
            "parse authenticated v2 evidence ledger archived marker: {e}"
        ))
    })?;
    if marker.ledger_version != LEDGER_VERSION
        || marker.sequence != sequence
        || &marker.segment_id != segment_id
        || marker.archived_file_count == 0
    {
        return Err(io_invalid(
            "authenticated v2 evidence ledger archived marker is malformed",
        ));
    }
    Ok(marker)
}

fn read_tip_if_present(
    ledger: &PinnedLedgerDir,
    key: &[u8; 32],
) -> std::io::Result<Option<(EvidenceLedgerTip, RecoveryFingerprint)>> {
    let name = OsStr::new(LEDGER_TIP_FILE);
    if !entry_exists_at(&ledger.ledger, name)? {
        return Ok(None);
    }
    let bytes = read_bounded_regular_at(&ledger.ledger, name, MAX_LEDGER_TIP_CIPHERTEXT)?;
    let fp = ciphertext_bytes_fingerprint(&bytes).map_err(std::io::Error::other)?;
    let tip = decode_ledger_tip(key, bytes)?;
    Ok(Some((tip, fp)))
}

fn tip_fingerprint_in(ledger: &PinnedLedgerDir) -> std::io::Result<Option<RecoveryFingerprint>> {
    let name = OsStr::new(LEDGER_TIP_FILE);
    if !entry_exists_at(&ledger.ledger, name)? {
        return Ok(None);
    }
    let bytes = read_bounded_regular_at(&ledger.ledger, name, MAX_LEDGER_TIP_CIPHERTEXT)?;
    ciphertext_bytes_fingerprint(&bytes)
        .map(Some)
        .map_err(std::io::Error::other)
}

fn retain_ledger_file(
    base_path: &Path,
    namespace_pin: &V2NamespacePin,
    ledger: &PinnedLedgerDir,
    source_name: &OsStr,
    expected: &[u8],
    evidence_stem: &str,
    context: &str,
) -> std::io::Result<()> {
    ledger.verify(base_path, namespace_pin)?;
    let retained = OsString::from(format!("{evidence_stem}.retained"));
    match read_bounded_regular_at(&ledger.ledger, source_name, expected.len() as u64) {
        Ok(actual) if actual == expected => {}
        Ok(_) => {
            return Err(io_invalid(format!(
                "refusing to retain changed v2 ledger artifact {source_name:?}"
            )));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if entry_exists_at(&ledger.evidence, &retained)? {
                let actual =
                    read_bounded_regular_at(&ledger.evidence, &retained, expected.len() as u64)?;
                if actual != expected {
                    return Err(io_invalid(format!(
                        "retained v2 ledger artifact {retained:?} differs from expected bytes"
                    )));
                }
                ledger.evidence.sync_all()?;
                fault::checkpoint(DurabilityEvent::DirectorySync, context)?;
                ledger.ledger.sync_all()?;
                fault::checkpoint(DurabilityEvent::DirectorySync, context)?;
                return ledger.verify(base_path, namespace_pin);
            }
            return Err(namespace_changed(format!(
                "v2 ledger artifact {source_name:?} disappeared before retention"
            )));
        }
        Err(error) => return Err(error),
    }

    let target = if !entry_exists_at(&ledger.evidence, &retained)? {
        retained
    } else {
        let actual = read_bounded_regular_at(&ledger.evidence, &retained, expected.len() as u64)?;
        if actual != expected {
            return Err(io_invalid(format!(
                "retained v2 ledger artifact {retained:?} differs from expected bytes"
            )));
        }
        let mut duplicate = None;
        for number in 1..=1024u16 {
            let candidate = OsString::from(format!("{evidence_stem}.retained-{number}"));
            if entry_exists_at(&ledger.evidence, &candidate)? {
                let existing =
                    read_bounded_regular_at(&ledger.evidence, &candidate, expected.len() as u64)?;
                if existing != expected {
                    return Err(io_invalid(format!(
                        "retained v2 ledger artifact {candidate:?} differs from expected bytes"
                    )));
                }
            } else {
                duplicate = Some(candidate);
                break;
            }
        }
        duplicate.ok_or_else(|| io_invalid("too many replayed v2 ledger evidence names"))?
    };

    renameat_noreplace(&ledger.ledger, source_name, &ledger.evidence, &target)?;
    fault::checkpoint(DurabilityEvent::Rename, context)?;
    fault::checkpoint(DurabilityEvent::Cleanup, context)?;
    ledger.evidence.sync_all()?;
    fault::checkpoint(DurabilityEvent::DirectorySync, context)?;
    ledger.ledger.sync_all()?;
    fault::checkpoint(DurabilityEvent::DirectorySync, context)?;
    let verified = read_bounded_regular_at(&ledger.evidence, &target, expected.len() as u64)?;
    if verified != expected {
        return Err(io_invalid(format!(
            "retained v2 ledger artifact {target:?} changed immediately after move"
        )));
    }
    ledger.verify(base_path, namespace_pin)
}

fn retain_ledger_manifest_last(
    base_path: &Path,
    namespace_pin: &V2NamespacePin,
    ledger: &PinnedLedgerDir,
    expected: &[u8],
    evidence_stem: &str,
) -> std::io::Result<()> {
    ledger.verify(base_path, namespace_pin)?;
    let source_name = OsStr::new(LEDGER_MANIFEST_FILE);
    let durable = OsString::from(format!("{evidence_stem}.durable"));
    let source_bytes = read_bounded_regular_at(&ledger.ledger, source_name, expected.len() as u64)?;
    if source_bytes != expected {
        return Err(io_invalid(
            "refusing to retain changed v2 ledger manifest as durable evidence",
        ));
    }
    if entry_exists_at(&ledger.evidence, &durable)? {
        let actual = read_bounded_regular_at(&ledger.evidence, &durable, expected.len() as u64)?;
        if actual != expected {
            return Err(io_invalid(
                "durable v2 ledger manifest evidence differs from expected bytes",
            ));
        }
    } else {
        match linkat_noreplace(&ledger.ledger, source_name, &ledger.evidence, &durable) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                let actual =
                    read_bounded_regular_at(&ledger.evidence, &durable, expected.len() as u64)?;
                if actual != expected {
                    return Err(io_invalid(
                        "durable v2 ledger manifest evidence differs from expected bytes",
                    ));
                }
            }
            Err(error) => return Err(error),
        }
        fault::checkpoint(
            DurabilityEvent::Write,
            "create durable v2 ledger manifest evidence link",
        )?;
    }
    #[cfg(unix)]
    {
        let durable_file = openat_nofollow(&ledger.evidence, &durable, libc::O_RDONLY, 0)?;
        durable_file.sync_all()?;
    }
    fault::checkpoint(
        DurabilityEvent::FileSync,
        "persist durable v2 ledger manifest evidence",
    )?;
    ledger.evidence.sync_all()?;
    fault::checkpoint(
        DurabilityEvent::DirectorySync,
        "persist durable v2 ledger manifest evidence name",
    )?;
    retain_ledger_file(
        base_path,
        namespace_pin,
        ledger,
        source_name,
        expected,
        evidence_stem,
        "retain committed v2 ledger manifest last",
    )
}

fn publish_ledger_tip_file(
    ledger: &PinnedLedgerDir,
    tip_ready_path: &Path,
    manifest: &LedgerWriteManifest,
) -> std::io::Result<bool> {
    let tip_path = ledger.ledger_path.join(LEDGER_TIP_FILE);
    if tip_fingerprint_in(ledger)? != manifest.old_tip
        || fingerprint_file(tip_ready_path, MAX_LEDGER_TIP_CIPHERTEXT)? != manifest.new_tip
    {
        return Err(io_invalid(
            "v2 ledger tip or staged tip changed before publication",
        ));
    }
    if manifest.old_tip.is_some() {
        rename_exchange(tip_ready_path, &tip_path)?;
        fault::checkpoint(
            DurabilityEvent::Rename,
            "atomically exchange authenticated v2 ledger tip",
        )?;
        ledger.ledger.sync_all()?;
        fault::checkpoint(
            DurabilityEvent::DirectorySync,
            "persist authenticated v2 ledger tip",
        )?;
        Ok(true)
    } else {
        let retained_ready = match rename_noreplace(tip_ready_path, &tip_path) {
            Ok(()) => {
                fault::checkpoint(
                    DurabilityEvent::Rename,
                    "publish initial authenticated v2 ledger tip",
                )?;
                false
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Err(e),
            Err(rename_err) => match fs::hard_link(tip_ready_path, &tip_path) {
                Ok(()) => {
                    fault::checkpoint(
                        DurabilityEvent::Rename,
                        "publish initial authenticated v2 ledger tip",
                    )?;
                    true
                }
                Err(link_err) => {
                    return Err(std::io::Error::other(format!(
                        "cannot publish initial v2 ledger tip without replacement (rename: {rename_err}; link: {link_err})"
                    )));
                }
            },
        };
        ledger.ledger.sync_all()?;
        fault::checkpoint(
            DurabilityEvent::DirectorySync,
            "persist initial authenticated v2 ledger tip",
        )?;
        Ok(retained_ready)
    }
}

fn write_exclusive_ledger_file(
    dir_fd: &File,
    dir_path: &Path,
    name: &str,
    bytes: &[u8],
    write_context: &str,
    sync_context: &str,
    dir_sync_context: &str,
) -> std::io::Result<()> {
    let path = dir_path.join(name);
    write_new_file(&path, bytes, write_context)?;
    // `write_new_file` already did Write + FileSync + DirectorySync on parent;
    // verify exact readback through the pinned directory descriptor.
    let readback = read_bounded_regular_at(dir_fd, OsStr::new(name), bytes.len() as u64)?;
    if readback != bytes {
        return Err(io_invalid(format!(
            "newly written v2 ledger file {name:?} changed immediately after write"
        )));
    }
    let _ = (sync_context, dir_sync_context);
    Ok(())
}

/// Executes steps 12-13 of the ledger archive protocol idempotently for a
/// committed segment: moves every listed `normal-<tx>-*` file from
/// `<ns>/evidence/` into `<ns>/ledger/archive/seg-<seq>-<id>/` via
/// `renameat_noreplace` (verifying exact length and digest, never unlinking),
/// fsyncs the archive directory then `<ns>/evidence/`, and publishes the
/// authenticated `.archived.age` marker.
fn archive_segment_files_and_mark(
    base_path: &Path,
    key: &[u8; 32],
    namespace_pin: &V2NamespacePin,
    ledger: &PinnedLedgerDir,
    segment_ref: &LedgerSegmentRef,
    segment: &EvidenceLedgerSegment,
) -> std::io::Result<u64> {
    ledger.verify(base_path, namespace_pin)?;
    let stem = segment_stem(segment_ref.sequence, &segment_ref.id);
    let marker_name = archived_marker_name(segment_ref.sequence, &segment_ref.id);
    if entry_exists_at(&ledger.segments, OsStr::new(&marker_name))? {
        // Already archived; authenticate the marker and return.
        let bytes = read_bounded_regular_at(
            &ledger.segments,
            OsStr::new(&marker_name),
            MAX_LEDGER_ARCHIVED_MARKER_CIPHERTEXT,
        )?;
        let marker = decode_archived_marker(key, segment_ref.sequence, &segment_ref.id, bytes)?;
        let expected_count: u64 = segment
            .transactions
            .iter()
            .map(|tx| tx.archived_files.len() as u64)
            .sum();
        if marker.segment_digest != segment_ref.digest
            || marker.archived_file_count != expected_count
        {
            return Err(io_invalid(
                "existing v2 evidence ledger archived marker disagrees with its segment",
            ));
        }
        return Ok(expected_count);
    }

    let archive_seg_path = ledger.archive_path.join(&stem);
    ensure_directory(&archive_seg_path, &ledger.archive_path)?;
    #[cfg(unix)]
    let archive_seg_fd = open_directory_nofollow(&archive_seg_path)?;
    #[cfg(unix)]
    let archive_seg_id = directory_identity(&archive_seg_fd, &archive_seg_path)?;

    let mut total_files = 0u64;
    for tx in &segment.transactions {
        for file in &tx.archived_files {
            ledger.verify(base_path, namespace_pin)?;
            #[cfg(unix)]
            verify_pinned_directory(
                &archive_seg_fd,
                &archive_seg_path,
                archive_seg_id,
                "v2 ledger archive segment directory",
            )?;
            let os_name = OsStr::new(&file.name);
            let in_evidence = entry_exists_at(&namespace_pin.evidence, os_name)?;
            #[cfg(unix)]
            let in_archive = entry_exists_at(&archive_seg_fd, os_name)?;
            #[cfg(not(unix))]
            let in_archive = backing_entry_exists(&archive_seg_path.join(&file.name))?;

            let max_len = file.ciphertext_len.max(MAX_MANIFEST_CIPHERTEXT);
            match (in_evidence, in_archive) {
                (true, false) => {
                    let bytes = read_bounded_regular_at(&namespace_pin.evidence, os_name, max_len)?;
                    if bytes.len() as u64 != file.ciphertext_len
                        || digest_bytes(&bytes) != file.digest
                    {
                        return Err(io_invalid(format!(
                            "v2 evidence file {:?} changed before ledger archive move",
                            file.name
                        )));
                    }
                    #[cfg(unix)]
                    renameat_noreplace(&namespace_pin.evidence, os_name, &archive_seg_fd, os_name)?;
                    fault::checkpoint(DurabilityEvent::Rename, "archive folded v2 evidence file")?;
                }
                (false, true) => {
                    #[cfg(unix)]
                    let bytes = read_bounded_regular_at(&archive_seg_fd, os_name, max_len)?;
                    #[cfg(not(unix))]
                    let bytes = read_bounded_regular(&archive_seg_path.join(&file.name), max_len)?;
                    if bytes.len() as u64 != file.ciphertext_len
                        || digest_bytes(&bytes) != file.digest
                    {
                        return Err(io_invalid(format!(
                            "archived v2 evidence file {:?} differs from authenticated ledger segment",
                            file.name
                        )));
                    }
                }
                (true, true) => {
                    return Err(io_invalid(format!(
                        "folded v2 evidence file {:?} exists in both evidence and ledger archive; preserving both",
                        file.name
                    )));
                }
                (false, false) => {
                    return Err(io_invalid(format!(
                        "folded v2 evidence file {:?} is missing from both evidence and ledger archive",
                        file.name
                    )));
                }
            }
            total_files = total_files
                .checked_add(1)
                .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EOVERFLOW))?;
        }
    }

    #[cfg(unix)]
    archive_seg_fd.sync_all()?;
    fault::checkpoint(
        DurabilityEvent::DirectorySync,
        "persist archived v2 evidence files",
    )?;
    namespace_pin.evidence.sync_all()?;
    fault::checkpoint(
        DurabilityEvent::DirectorySync,
        "persist v2 evidence directory after archive",
    )?;

    let marker = LedgerArchivedMarker {
        ledger_version: LEDGER_VERSION,
        sequence: segment_ref.sequence,
        segment_id: segment_ref.id,
        segment_digest: segment_ref.digest,
        archived_file_count: total_files,
    };
    let marker_json = serde_json::to_vec(&marker)
        .map_err(|e| io_invalid(format!("serialize v2 ledger archived marker: {e}")))?;
    let aad = ledger_archived_marker_aad(segment_ref.sequence, &segment_ref.id);
    let marker_ciphertext =
        encrypt_bytes(key, &marker_json, &aad).map_err(std::io::Error::other)?;
    if marker_ciphertext.len() as u64 > MAX_LEDGER_ARCHIVED_MARKER_CIPHERTEXT {
        return Err(std::io::Error::from_raw_os_error(libc::EFBIG));
    }

    let mut stage_nonce = [0u8; 16];
    crate::crypto::fill_random(&mut stage_nonce);
    let stage_name = format!(
        "_z2-ledger-archived-{}-{}.ready",
        stem,
        to_hex(&stage_nonce)
    );
    let stage_path = ledger.ledger_path.join(&stage_name);
    write_new_file(
        &stage_path,
        &marker_ciphertext,
        "stage v2 evidence ledger archived marker",
    )?;
    renameat_noreplace(
        &ledger.ledger,
        OsStr::new(&stage_name),
        &ledger.segments,
        OsStr::new(&marker_name),
    )?;
    fault::checkpoint(
        DurabilityEvent::Rename,
        "publish v2 evidence ledger archived marker",
    )?;
    ledger.segments.sync_all()?;
    fault::checkpoint(
        DurabilityEvent::DirectorySync,
        "persist v2 evidence ledger archived marker",
    )?;
    ledger.ledger.sync_all()?;
    fault::checkpoint(
        DurabilityEvent::DirectorySync,
        "persist v2 ledger directory after archived marker",
    )?;
    ledger.verify(base_path, namespace_pin)?;
    Ok(total_files)
}

/// Publishes a new `EvidenceLedgerTip` (optionally with a newly written segment)
/// through the crash-safe `_ledger.manifest` + atomic exchange / no-replace +
/// manifest-last evidence retention protocol.
#[allow(clippy::too_many_arguments)]
fn publish_ledger_tip_update(
    base_path: &Path,
    key: &[u8; 32],
    kdf_fingerprint: &RecoveryFingerprint,
    namespace_pin: &V2NamespacePin,
    ledger: &PinnedLedgerDir,
    old_tip_fp: Option<RecoveryFingerprint>,
    new_tip: &EvidenceLedgerTip,
    new_segment: Option<&LedgerSegmentRef>,
) -> std::io::Result<RecoveryFingerprint> {
    validate_ledger_tip(new_tip)?;
    let tip_json = serde_json::to_vec(new_tip)
        .map_err(|e| io_invalid(format!("serialize v2 evidence ledger tip: {e}")))?;
    let tip_ciphertext =
        encrypt_bytes(key, &tip_json, LEDGER_TIP_AAD).map_err(std::io::Error::other)?;
    if tip_ciphertext.len() as u64 > MAX_LEDGER_TIP_CIPHERTEXT {
        return Err(std::io::Error::from_raw_os_error(libc::EFBIG));
    }
    let new_tip_fp =
        ciphertext_bytes_fingerprint(&tip_ciphertext).map_err(std::io::Error::other)?;

    let mut tx_id = [0u8; 16];
    crate::crypto::fill_random(&mut tx_id);
    let tx_hex = to_hex(&tx_id);
    let tip_ready_name = format!("{LEDGER_TIP_READY_PREFIX}{tx_hex}.ready");
    let manifest_ready_name = format!("{LEDGER_MANIFEST_READY_PREFIX}{tx_hex}.ready");
    let tip_ready_path = ledger.ledger_path.join(&tip_ready_name);
    let manifest_ready_path = ledger.ledger_path.join(&manifest_ready_name);
    let manifest_path = ledger.ledger_path.join(LEDGER_MANIFEST_FILE);

    write_new_file(
        &tip_ready_path,
        &tip_ciphertext,
        "stage authenticated v2 ledger tip",
    )?;

    let manifest = LedgerWriteManifest {
        manifest_version: LEDGER_MANIFEST_VERSION,
        transaction_id: tx_id,
        kdf_fingerprint: kdf_fingerprint.clone(),
        lineage_id: new_tip.lineage_id,
        old_tip: old_tip_fp.clone(),
        new_tip: new_tip_fp.clone(),
        new_tip_sequence: new_tip.tip_sequence,
        new_segment: new_segment.cloned(),
        tip_ready_name: tip_ready_name.clone(),
        manifest_ready_name: manifest_ready_name.clone(),
    };
    validate_ledger_manifest(&manifest)?;
    let manifest_json = serde_json::to_vec(&manifest)
        .map_err(|e| io_invalid(format!("serialize v2 ledger manifest: {e}")))?;
    let manifest_ciphertext =
        encrypt_bytes(key, &manifest_json, LEDGER_MANIFEST_AAD).map_err(std::io::Error::other)?;
    if manifest_ciphertext.len() as u64 > MAX_LEDGER_MANIFEST_CIPHERTEXT {
        return Err(std::io::Error::from_raw_os_error(libc::EFBIG));
    }
    write_new_file(
        &manifest_ready_path,
        &manifest_ciphertext,
        "stage authenticated v2 ledger manifest",
    )?;

    // Re-verify identities and current tip before publishing intent.
    ledger.verify(base_path, namespace_pin)?;
    if exact_fingerprint(&base_path.join("_kdf.json"))
        .map_err(|e| io_invalid(format!("revalidate KDF before v2 ledger intent: {e}")))?
        != *kdf_fingerprint
    {
        return Err(io_invalid(
            "KDF metadata changed before v2 ledger manifest publication",
        ));
    }
    if tip_fingerprint_in(ledger)? != old_tip_fp {
        return Err(io_invalid(
            "v2 ledger tip changed before ledger manifest publication",
        ));
    }

    // Step 8: publish `_ledger.manifest` via no-replace + fsync `ledger/`.
    let retained_manifest_ready = match rename_noreplace(&manifest_ready_path, &manifest_path) {
        Ok(()) => {
            fault::checkpoint(
                DurabilityEvent::Rename,
                "publish authenticated v2 ledger manifest",
            )?;
            false
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Err(e),
        Err(rename_err) => match fs::hard_link(&manifest_ready_path, &manifest_path) {
            Ok(()) => {
                fault::checkpoint(
                    DurabilityEvent::Rename,
                    "publish authenticated v2 ledger manifest",
                )?;
                true
            }
            Err(link_err) => {
                return Err(std::io::Error::other(format!(
                    "cannot publish v2 ledger manifest without replacement (rename: {rename_err}; link: {link_err})"
                )));
            }
        },
    };
    ledger.ledger.sync_all()?;
    fault::checkpoint(
        DurabilityEvent::DirectorySync,
        "persist authenticated v2 ledger manifest",
    )?;
    let evidence_prefix = format!("ledger-{tx_hex}");
    if retained_manifest_ready {
        retain_ledger_file(
            base_path,
            namespace_pin,
            ledger,
            OsStr::new(&manifest_ready_name),
            &manifest_ciphertext,
            &format!("{evidence_prefix}-manifest-ready"),
            "retain published v2 ledger manifest staging evidence",
        )?;
    }

    // Step 9: publish `_tip.age`.
    ledger.verify(base_path, namespace_pin)?;
    let retained_tip_ready = publish_ledger_tip_file(ledger, &tip_ready_path, &manifest)?;

    // Step 10: retain displaced old tip (if update or hard-link fallback).
    if retained_tip_ready {
        let expected_tip = manifest.old_tip.as_ref().unwrap_or(&manifest.new_tip);
        let displaced = read_bounded_regular_at(
            &ledger.ledger,
            OsStr::new(&tip_ready_name),
            MAX_LEDGER_TIP_CIPHERTEXT,
        )?;
        if ciphertext_bytes_fingerprint(&displaced).map_err(std::io::Error::other)? != *expected_tip
        {
            return Err(io_invalid(
                "displaced v2 ledger tip changed before retention",
            ));
        }
        retain_ledger_file(
            base_path,
            namespace_pin,
            ledger,
            OsStr::new(&tip_ready_name),
            &displaced,
            &format!("{evidence_prefix}-tip"),
            "retain displaced authenticated v2 ledger tip evidence",
        )?;
    }

    // Step 11: retain `_ledger.manifest` last.
    if tip_fingerprint_in(ledger)?.as_ref() != Some(&new_tip_fp) {
        return Err(io_invalid(
            "canonical v2 ledger tip changed before manifest-last completion",
        ));
    }
    retain_ledger_manifest_last(
        base_path,
        namespace_pin,
        ledger,
        &manifest_ciphertext,
        &format!("{evidence_prefix}-manifest"),
    )?;
    Ok(new_tip_fp)
}

/// Collects the set of committed generations currently reachable in local
/// `<ns>/objects/` starting from `current.generation`, walking across local
/// `OriginCheckpoint.prior_head` pointers so pre-checkpoint transactions still
/// sitting in `<ns>/evidence/` can be folded during `--compact-v2`.
fn collect_local_committed_generations(
    base_path: &Path,
    key: &[u8; 32],
    current: &CommitState,
    namespace_pin: &V2NamespacePin,
) -> std::io::Result<HashSet<ObjectRef>> {
    let mut committed = HashSet::new();
    let mut reference = current.generation;
    let mut expected_number = current.number;
    loop {
        if !committed.insert(reference) {
            return Err(io_invalid("v2 committed generation chain contains a cycle"));
        }
        let record =
            read_generation_record_with_pin(base_path, key, reference, Some(namespace_pin))?;
        if record.number != expected_number || record.lineage_id != current.lineage_id {
            return Err(io_invalid(
                "v2 committed generation chain has inconsistent lineage metadata",
            ));
        }
        if let Some(prev) = record.previous {
            expected_number = record
                .number
                .checked_sub(1)
                .ok_or_else(|| io_invalid("v2 generation number underflow"))?;
            reference = prev;
        } else if let Some(ckpt) = record.checkpoint {
            if !namespace_pin.object_exists(&ckpt.prior_head)? {
                break;
            }
            expected_number = ckpt.prior_head_number;
            reference = ckpt.prior_head;
        } else {
            break;
        }
    }
    Ok(committed)
}

/// Scans `<ns>/evidence/` without cap enforcement and extracts all completed,
/// authenticated `normal-<tx>-*` transactions whose `new_generation` belongs to
/// `committed_generations` and `generation_number <= current.number`.
/// Fails closed if any entry in `<ns>/evidence/` is non-UTF-8, untrusted,
/// unexpected (other than recognized `migration-*`), or malformed.
fn collect_foldable_transactions(
    base_path: &Path,
    key: &[u8; 32],
    kdf_fingerprint: &RecoveryFingerprint,
    current: &CommitState,
    namespace_pin: &V2NamespacePin,
) -> std::io::Result<(Vec<FoldedTransactionRecord>, usize)> {
    let mut grouped: BTreeMap<[u8; 16], Vec<String>> = BTreeMap::new();
    let mut total_entries = 0usize;

    namespace_pin.for_each_evidence_entry_unbounded(base_path, |raw_name| {
        total_entries = total_entries.saturating_add(1);
        let Some(name) = raw_name.to_str() else {
            return Err(io_invalid(
                "v2 evidence directory contains a non-UTF-8 entry",
            ));
        };
        if name.contains(".untrusted") || name.contains("-untrusted") {
            return Err(io_invalid(format!(
                "v2 evidence directory contains untrusted artifact {name:?}; refusing to fold"
            )));
        }
        if name.starts_with("migration-") {
            return Ok(());
        }
        if let Some(rest) = name.strip_prefix("exchange-probe-")
            && let Some(hex_part) = rest.strip_suffix("-a").or_else(|| rest.strip_suffix("-b"))
            && from_hex::<16>(hex_part).is_some()
        {
            let bytes = namespace_pin.read_evidence_file(raw_name, 6)?;
            if bytes == b"first" || bytes == b"second" {
                return Ok(());
            }
        }
        let Some(rest) = name.strip_prefix("normal-") else {
            return Err(io_invalid(format!(
                "v2 evidence directory contains unexpected entry {name:?}; refusing to fold"
            )));
        };
        let tx_hex = rest
            .get(..32)
            .ok_or_else(|| io_invalid("v2 evidence has a truncated transaction name"))?;
        let tx_id = from_hex::<16>(tx_hex)
            .ok_or_else(|| io_invalid("v2 manifest evidence has an invalid transaction name"))?;
        let suffix = rest
            .get(32..)
            .ok_or_else(|| io_invalid("v2 evidence has an invalid transaction name"))?;
        let valid = suffix
            .strip_prefix("-manifest.")
            .is_some_and(|v| v == "durable" || v == "retained" || numbered_retained(v))
            || suffix
                .strip_prefix("-manifest-ready.")
                .is_some_and(|v| v == "retained" || numbered_retained(v))
            || suffix
                .strip_prefix("-root.")
                .is_some_and(|v| v == "retained" || numbered_retained(v));
        if !valid {
            return Err(io_invalid(format!(
                "v2 evidence directory contains unexpected or conflicted transaction entry {name:?}"
            )));
        }
        grouped.entry(tx_id).or_default().push(name.to_string());
        Ok(())
    })?;

    if grouped.is_empty() {
        return Ok((Vec::new(), total_entries));
    }

    let committed = collect_local_committed_generations(base_path, key, current, namespace_pin)?;
    let mut records = Vec::new();

    for (tx_id, mut names) in grouped {
        names.sort();
        let tx_hex = to_hex(&tx_id);
        let durable_name = format!("normal-{tx_hex}-manifest.durable");
        let retained_name = format!("normal-{tx_hex}-manifest.retained");
        if !names.iter().any(|n| n == &durable_name) || !names.iter().any(|n| n == &retained_name) {
            return Err(io_invalid(format!(
                "v2 evidence transaction {tx_hex} is missing its durable or retained manifest pair"
            )));
        }
        let durable_bytes =
            namespace_pin.read_evidence_file(OsStr::new(&durable_name), MAX_MANIFEST_CIPHERTEXT)?;
        let manifest_digest = digest_bytes(&durable_bytes);
        let manifest = decode_manifest_ciphertext(key, durable_bytes.clone())?;
        if manifest.transaction_id != tx_id
            || &manifest.kdf_fingerprint != kdf_fingerprint
            || manifest.lineage_id != current.lineage_id
        {
            return Err(io_invalid(format!(
                "v2 evidence transaction {tx_hex} has mismatched transaction, KDF, or lineage binding"
            )));
        }

        let mut archived_files = Vec::with_capacity(names.len());
        let mut old_root_digest = None;
        let expected_primary_root = format!("normal-{tx_hex}-root.retained");
        let mut saw_primary_root = false;

        for name in names {
            let suffix = &name["normal-".len() + 32..];
            if suffix.starts_with("-manifest.") {
                let bytes = if name == durable_name {
                    durable_bytes.clone()
                } else {
                    let b = namespace_pin
                        .read_evidence_file(OsStr::new(&name), MAX_MANIFEST_CIPHERTEXT)?;
                    if b != durable_bytes {
                        return Err(io_invalid(format!(
                            "retained v2 manifest evidence {name:?} differs from its durable anchor"
                        )));
                    }
                    b
                };
                archived_files.push(ArchivedEvidenceFile {
                    name,
                    ciphertext_len: bytes.len() as u64,
                    digest: manifest_digest,
                });
            } else if suffix.starts_with("-manifest-ready.") {
                let bytes =
                    namespace_pin.read_evidence_file(OsStr::new(&name), MAX_MANIFEST_CIPHERTEXT)?;
                let ready_manifest = decode_manifest_ciphertext(key, bytes.clone())?;
                if ready_manifest.transaction_id != tx_id {
                    return Err(io_invalid(format!(
                        "retained v2 manifest-ready evidence {name:?} is bound to a different transaction"
                    )));
                }
                let digest = digest_bytes(&bytes);
                archived_files.push(ArchivedEvidenceFile {
                    name,
                    ciphertext_len: bytes.len() as u64,
                    digest,
                });
            } else if suffix.starts_with("-root.") {
                let bytes =
                    namespace_pin.read_evidence_file(OsStr::new(&name), MAX_ROOT_CIPHERTEXT)?;
                let fp = ciphertext_bytes_fingerprint(&bytes).map_err(std::io::Error::other)?;
                let expected_fp = manifest.old_root.as_ref().unwrap_or(&manifest.new_root);
                if &fp != expected_fp {
                    return Err(io_invalid(format!(
                        "displaced-root evidence {name:?} differs from its authenticated manifest root"
                    )));
                }
                let digest = digest_bytes(&bytes);
                if name == expected_primary_root {
                    saw_primary_root = true;
                    if manifest.old_root.is_some() {
                        old_root_digest = Some(digest);
                    }
                }
                archived_files.push(ArchivedEvidenceFile {
                    name,
                    ciphertext_len: bytes.len() as u64,
                    digest,
                });
            }
        }

        if manifest.old_root.is_some() && !saw_primary_root {
            return Err(io_invalid(format!(
                "completed v2 update transaction {tx_hex} is missing its displaced root evidence"
            )));
        }

        // Only fold transactions on the committed lineage at or below current head.
        if manifest.generation_number <= current.number
            && committed.contains(&manifest.new_generation)
        {
            records.push(FoldedTransactionRecord {
                transaction_id: tx_id,
                generation_number: manifest.generation_number,
                previous_generation: manifest.previous_generation,
                origin_generation: manifest.origin_generation,
                new_generation: manifest.new_generation,
                manifest_digest,
                old_root_digest,
                checkpoint_origin: manifest.checkpoint_origin,
                archived_files,
            });
        }
    }

    records.sort_by_key(|r| (r.generation_number, r.transaction_id));
    Ok((records, total_entries))
}

fn active_origin_info(
    base_path: &Path,
    key: &[u8; 32],
    current: &CommitState,
    namespace_pin: &V2NamespacePin,
) -> std::io::Result<(ObjectRef, u64)> {
    let origin_ref = current.origin.unwrap_or(current.generation);
    if origin_ref == current.generation {
        return Ok((origin_ref, current.number));
    }
    let record = read_generation_record_with_pin(base_path, key, origin_ref, Some(namespace_pin))?;
    Ok((origin_ref, record.number))
}

/// Folds completed `normal-<tx>-*` evidence from `<ns>/evidence/` into one or
/// more hash-chained, AEAD-authenticated ledger segments under `<ns>/ledger/`,
/// moves the folded files into `<ns>/ledger/archive/seg-*/` without unlinking,
/// and updates `_tip.age`.
pub(super) fn fold_completed_evidence_with_pin(
    base_path: &Path,
    key: &[u8; 32],
    kdf_fingerprint: &RecoveryFingerprint,
    current: &CommitState,
    namespace_pin: &V2NamespacePin,
    mode: FoldMode,
) -> std::io::Result<FoldOutcome> {
    namespace_pin.verify(base_path)?;
    if backing_entry_exists(&base_path.join(WRITE_MANIFEST))? {
        return Err(io_invalid(
            "cannot fold v2 evidence while _write.manifest is pending",
        ));
    }
    if ledger_exists(base_path, Some(namespace_pin))? {
        let ledger_path = namespace_pin.namespace_path.join(LEDGER_DIRECTORY);
        if backing_entry_exists(&ledger_path.join(LEDGER_MANIFEST_FILE))? {
            return Err(io_invalid(
                "cannot fold v2 evidence while _ledger.manifest is pending recovery",
            ));
        }
    }

    let (all_records, total_evidence_entries) =
        collect_foldable_transactions(base_path, key, kdf_fingerprint, current, namespace_pin)?;

    let (selected, retained_window_override, max_chunk_tx) = match mode {
        FoldMode::AutoBatch(limit) => {
            let take = all_records.len().min(limit);
            (all_records[..take].to_vec(), None, limit.max(1))
        }
        FoldMode::All {
            retained_prior_window,
        } => (
            all_records,
            retained_prior_window,
            MAX_LEDGER_SEGMENT_TRANSACTIONS,
        ),
    };

    let (active_origin, active_origin_number) =
        active_origin_info(base_path, key, current, namespace_pin)?;

    if selected.is_empty() {
        // Check if we still need a tip-only update to change retained_prior_window
        // or active_origin.
        let need_tip_update = match &retained_window_override {
            None => false,
            Some(desired_window) => {
                if !ledger_exists(base_path, Some(namespace_pin))? {
                    desired_window.is_some()
                } else {
                    let ledger = ensure_ledger_layout(base_path, namespace_pin)?;
                    match read_tip_if_present(&ledger, key)? {
                        None => desired_window.is_some(),
                        Some((tip, _)) => {
                            tip.retained_prior_window != *desired_window
                                || tip.active_origin != active_origin
                                || tip.active_origin_number != active_origin_number
                        }
                    }
                }
            }
        };
        if !need_tip_update {
            return Ok(FoldOutcome {
                folded_transactions: 0,
                archived_files: 0,
                segments_created: 0,
                remaining_evidence_entries: total_evidence_entries,
            });
        }
        let ledger = ensure_ledger_layout(base_path, namespace_pin)?;
        let existing = read_tip_if_present(&ledger, key)?;
        let (old_tip_fp, new_tip) = match existing {
            Some((old_tip, old_fp)) => {
                if old_tip.kdf_fingerprint != *kdf_fingerprint
                    || old_tip.lineage_id != current.lineage_id
                {
                    return Err(io_invalid(
                        "existing v2 ledger tip belongs to a different store or lineage",
                    ));
                }
                let tip_sequence = old_tip
                    .tip_sequence
                    .checked_add(1)
                    .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EOVERFLOW))?;
                (
                    Some(old_fp),
                    EvidenceLedgerTip {
                        ledger_version: LEDGER_VERSION,
                        tip_sequence,
                        kdf_fingerprint: kdf_fingerprint.clone(),
                        lineage_id: current.lineage_id,
                        tip_segment: old_tip.tip_segment,
                        chain_digest: old_tip.chain_digest,
                        total_folded_transactions: old_tip.total_folded_transactions,
                        folded_through_generation: old_tip.folded_through_generation,
                        active_origin,
                        active_origin_number,
                        retained_prior_window: retained_window_override.flatten(),
                    },
                )
            }
            None => (
                None,
                EvidenceLedgerTip {
                    ledger_version: LEDGER_VERSION,
                    tip_sequence: 1,
                    kdf_fingerprint: kdf_fingerprint.clone(),
                    lineage_id: current.lineage_id,
                    tip_segment: None,
                    chain_digest: [0u8; 32],
                    total_folded_transactions: 0,
                    folded_through_generation: 0,
                    active_origin,
                    active_origin_number,
                    retained_prior_window: retained_window_override.flatten(),
                },
            ),
        };
        publish_ledger_tip_update(
            base_path,
            key,
            kdf_fingerprint,
            namespace_pin,
            &ledger,
            old_tip_fp,
            &new_tip,
            None,
        )?;
        return Ok(FoldOutcome {
            folded_transactions: 0,
            archived_files: 0,
            segments_created: 0,
            remaining_evidence_entries: total_evidence_entries,
        });
    }

    let ledger = ensure_ledger_layout(base_path, namespace_pin)?;
    let mut current_tip = read_tip_if_present(&ledger, key)?;
    if let Some((tip, _)) = &current_tip {
        if tip.kdf_fingerprint != *kdf_fingerprint || tip.lineage_id != current.lineage_id {
            return Err(io_invalid(
                "existing v2 ledger tip belongs to a different store or lineage",
            ));
        }
        // Refuse to append another segment if the tip segment was not completely archived.
        if let Some(tip_seg) = &tip.tip_segment {
            let marker = archived_marker_name(tip_seg.sequence, &tip_seg.id);
            if !entry_exists_at(&ledger.segments, OsStr::new(&marker))? {
                return Err(io_invalid(
                    "previous v2 evidence ledger segment is not yet marked archived; recover first",
                ));
            }
        }
    }

    let mut outcome = FoldOutcome {
        folded_transactions: 0,
        archived_files: 0,
        segments_created: 0,
        remaining_evidence_entries: total_evidence_entries,
    };

    let mut offset = 0usize;
    while offset < selected.len() {
        let mut chunk_len = (selected.len() - offset).min(max_chunk_tx);
        let (
            seg_seq,
            prev_seg_ref,
            prior_chain_digest,
            prev_tip_seq,
            prev_total_tx,
            prev_max_gen,
            prev_window,
            old_tip_fp,
        ) = match &current_tip {
            Some((tip, fp)) => (
                tip.tip_segment.as_ref().map_or(1, |s| s.sequence + 1),
                tip.tip_segment.clone(),
                tip.chain_digest,
                tip.tip_sequence,
                tip.total_folded_transactions,
                tip.folded_through_generation,
                tip.retained_prior_window.clone(),
                Some(fp.clone()),
            ),
            None => (1, None, [0u8; 32], 0, 0, 0, None, None),
        };

        let mut segment_id = [0u8; 16];
        crate::crypto::fill_random(&mut segment_id);

        // Fit chunk within MAX_LEDGER_SEGMENT_CIPHERTEXT (halving if needed).
        let (segment, segment_ciphertext) = loop {
            let slice = selected[offset..offset + chunk_len].to_vec();
            let min_gen = slice.first().expect("non-empty chunk").generation_number;
            let max_gen = slice.last().expect("non-empty chunk").generation_number;
            let seg = EvidenceLedgerSegment {
                ledger_version: LEDGER_VERSION,
                sequence: seg_seq,
                segment_id,
                kdf_fingerprint: kdf_fingerprint.clone(),
                lineage_id: current.lineage_id,
                previous_segment: prev_seg_ref.clone(),
                prior_chain_digest,
                min_generation_number: min_gen,
                max_generation_number: max_gen,
                transactions: slice,
            };
            let plaintext = serde_json::to_vec(&seg)
                .map_err(|e| io_invalid(format!("serialize v2 ledger segment: {e}")))?;
            let max_plain = MAX_LEDGER_SEGMENT_CIPHERTEXT - V1_CIPHERTEXT_OVERHEAD;
            if plaintext.len() as u64 <= max_plain {
                let aad = ledger_segment_aad(seg_seq, &segment_id);
                let ciphertext =
                    encrypt_bytes(key, &plaintext, &aad).map_err(std::io::Error::other)?;
                break (seg, ciphertext);
            }
            if chunk_len <= 1 {
                return Err(std::io::Error::from_raw_os_error(libc::EFBIG));
            }
            chunk_len /= 2;
        };

        let seg_digest = digest_bytes(&segment_ciphertext);
        let seg_ref = LedgerSegmentRef {
            sequence: seg_seq,
            id: segment_id,
            digest: seg_digest,
            ciphertext_len: segment_ciphertext.len() as u64,
        };
        let new_chain_digest = compute_chain_digest(&prior_chain_digest, &seg_digest);

        // Step 2: pre-create archive directory for this segment.
        let stem = segment_stem(seg_seq, &segment_id);
        ensure_directory(&ledger.archive_path.join(&stem), &ledger.archive_path)?;

        // Step 4: write & verify segment ciphertext file.
        let seg_name = segment_file_name(seg_seq, &segment_id);
        write_exclusive_ledger_file(
            &ledger.segments,
            &ledger.segments_path,
            &seg_name,
            &segment_ciphertext,
            "persist v2 evidence ledger segment",
            "persist v2 evidence ledger segment",
            "persist v2 evidence ledger segment name",
        )?;

        let retained_prior_window = match &retained_window_override {
            Some(override_val) => override_val.clone(),
            None => prev_window,
        };
        let new_tip = EvidenceLedgerTip {
            ledger_version: LEDGER_VERSION,
            tip_sequence: prev_tip_seq
                .checked_add(1)
                .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EOVERFLOW))?,
            kdf_fingerprint: kdf_fingerprint.clone(),
            lineage_id: current.lineage_id,
            tip_segment: Some(seg_ref.clone()),
            chain_digest: new_chain_digest,
            total_folded_transactions: prev_total_tx
                .checked_add(segment.transactions.len() as u64)
                .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EOVERFLOW))?,
            folded_through_generation: prev_max_gen.max(segment.max_generation_number),
            active_origin,
            active_origin_number,
            retained_prior_window,
        };

        // Steps 5-11: crash-safe ledger manifest & tip switch.
        let new_tip_fp = publish_ledger_tip_update(
            base_path,
            key,
            kdf_fingerprint,
            namespace_pin,
            &ledger,
            old_tip_fp,
            &new_tip,
            Some(&seg_ref),
        )?;

        // Steps 12-13: move folded evidence files to archive & publish archived marker.
        let moved_files = archive_segment_files_and_mark(
            base_path,
            key,
            namespace_pin,
            &ledger,
            &seg_ref,
            &segment,
        )?;

        outcome.folded_transactions += segment.transactions.len() as u64;
        outcome.archived_files += moved_files;
        outcome.segments_created += 1;
        outcome.remaining_evidence_entries = outcome
            .remaining_evidence_entries
            .saturating_sub(moved_files as usize);
        current_tip = Some((new_tip, new_tip_fp));
        offset += chunk_len;
    }

    namespace_pin.set_evidence_entry_count(outcome.remaining_evidence_entries);
    Ok(outcome)
}

/// Recovers any interrupted ledger tip update (`_ledger.manifest`) or
/// interrupted archive move (committed `tip_segment` missing `.archived.age`).
/// Returns `Ok(true)` if any recovery work was performed.
pub(super) fn recover_ledger_with_pin(
    base_path: &Path,
    key: &[u8; 32],
    kdf_fingerprint: &RecoveryFingerprint,
    namespace_pin: &V2NamespacePin,
) -> std::io::Result<bool> {
    if !ledger_exists(base_path, Some(namespace_pin))? {
        return Ok(false);
    }
    let ledger_path = namespace_pin.namespace_path.join(LEDGER_DIRECTORY);
    let manifest_path = ledger_path.join(LEDGER_MANIFEST_FILE);
    let tip_path = ledger_path.join(LEDGER_TIP_FILE);
    let manifest_exists = backing_entry_exists(&manifest_path)?;
    let tip_exists = backing_entry_exists(&tip_path)?;
    if !manifest_exists && !tip_exists {
        // Interrupted before first `_ledger.manifest` publication; nothing to roll forward.
        return Ok(false);
    }

    let ledger = PinnedLedgerDir::capture(base_path, namespace_pin)?;
    let mut recovered = false;

    if manifest_exists {
        let manifest_bytes = read_bounded_regular_at(
            &ledger.ledger,
            OsStr::new(LEDGER_MANIFEST_FILE),
            MAX_LEDGER_MANIFEST_CIPHERTEXT,
        )?;
        let manifest = decode_ledger_manifest(key, manifest_bytes.clone())?;
        fault::checkpoint(
            DurabilityEvent::Recovery,
            "authenticate v2 ledger write intent",
        )?;
        if &manifest.kdf_fingerprint != kdf_fingerprint {
            return Err(io_invalid(
                "KDF metadata differs from authenticated v2 ledger manifest",
            ));
        }

        // If manifest names a new segment, authenticate it before proceeding.
        if let Some(seg_ref) = &manifest.new_segment {
            let seg_name = segment_file_name(seg_ref.sequence, &seg_ref.id);
            let seg_bytes = read_bounded_regular_at(
                &ledger.segments,
                OsStr::new(&seg_name),
                MAX_LEDGER_SEGMENT_CIPHERTEXT,
            )?;
            if seg_bytes.len() as u64 != seg_ref.ciphertext_len
                || digest_bytes(&seg_bytes) != seg_ref.digest
            {
                return Err(io_invalid(
                    "staged v2 ledger segment disagrees with authenticated ledger manifest",
                ));
            }
            let seg = decode_ledger_segment(key, seg_ref.sequence, &seg_ref.id, seg_bytes)?;
            if seg.kdf_fingerprint != *kdf_fingerprint || seg.lineage_id != manifest.lineage_id {
                return Err(io_invalid(
                    "staged v2 ledger segment KDF or lineage disagrees with ledger manifest",
                ));
            }
        }

        let tx_hex = to_hex(&manifest.transaction_id);
        let evidence_prefix = format!("ledger-{tx_hex}");
        let tip_ready_path = ledger.ledger_path.join(&manifest.tip_ready_name);
        let current_tip = tip_fingerprint_in(&ledger)?;

        let retained_tip_ready = if current_tip == manifest.old_tip {
            let ready_bytes = read_bounded_regular_at(
                &ledger.ledger,
                OsStr::new(&manifest.tip_ready_name),
                MAX_LEDGER_TIP_CIPHERTEXT,
            )?;
            let ready_fp =
                ciphertext_bytes_fingerprint(&ready_bytes).map_err(std::io::Error::other)?;
            if ready_fp != manifest.new_tip {
                return Err(io_invalid(
                    "staged v2 ledger tip differs from authenticated ledger manifest",
                ));
            }
            let ready_tip = decode_ledger_tip(key, ready_bytes)?;
            if ready_tip.tip_sequence != manifest.new_tip_sequence
                || ready_tip.kdf_fingerprint != *kdf_fingerprint
                || ready_tip.lineage_id != manifest.lineage_id
                || (manifest.new_segment.is_some() && ready_tip.tip_segment != manifest.new_segment)
            {
                return Err(io_invalid(
                    "staged v2 ledger tip metadata differs from authenticated ledger manifest",
                ));
            }
            publish_ledger_tip_file(&ledger, &tip_ready_path, &manifest)?
        } else if current_tip.as_ref() == Some(&manifest.new_tip) {
            let present = entry_exists_at(&ledger.ledger, OsStr::new(&manifest.tip_ready_name))?;
            if present {
                let expected = manifest.old_tip.as_ref().unwrap_or(&manifest.new_tip);
                let actual = fingerprint_file(&tip_ready_path, MAX_LEDGER_TIP_CIPHERTEXT)?;
                if &actual != expected {
                    return Err(io_invalid(
                        "displaced v2 ledger tip staging file differs from authenticated manifest",
                    ));
                }
            } else if let Some(expected_old) = &manifest.old_tip {
                let retained = OsString::from(format!("{evidence_prefix}-tip.retained"));
                let bytes = read_bounded_regular_at(
                    &ledger.evidence,
                    &retained,
                    MAX_LEDGER_TIP_CIPHERTEXT,
                )?;
                let actual = ciphertext_bytes_fingerprint(&bytes).map_err(std::io::Error::other)?;
                if &actual != expected_old {
                    return Err(io_invalid(
                        "retained displaced v2 ledger tip differs from authenticated manifest",
                    ));
                }
            }
            present
        } else {
            return Err(io_invalid(
                "canonical v2 ledger tip is neither the authenticated old nor new tip",
            ));
        };

        if retained_tip_ready {
            let expected = manifest.old_tip.as_ref().unwrap_or(&manifest.new_tip);
            let displaced = read_bounded_regular_at(
                &ledger.ledger,
                OsStr::new(&manifest.tip_ready_name),
                MAX_LEDGER_TIP_CIPHERTEXT,
            )?;
            if ciphertext_bytes_fingerprint(&displaced).map_err(std::io::Error::other)? != *expected
            {
                return Err(io_invalid(
                    "displaced v2 ledger tip changed before recovery retention",
                ));
            }
            retain_ledger_file(
                base_path,
                namespace_pin,
                &ledger,
                OsStr::new(&manifest.tip_ready_name),
                &displaced,
                &format!("{evidence_prefix}-tip"),
                "retain recovered displaced v2 ledger tip evidence",
            )?;
        }

        if entry_exists_at(&ledger.ledger, OsStr::new(&manifest.manifest_ready_name))? {
            retain_ledger_file(
                base_path,
                namespace_pin,
                &ledger,
                OsStr::new(&manifest.manifest_ready_name),
                &manifest_bytes,
                &format!("{evidence_prefix}-manifest-ready"),
                "retain recovered duplicate v2 ledger manifest staging evidence",
            )?;
        }

        if tip_fingerprint_in(&ledger)?.as_ref() != Some(&manifest.new_tip) {
            return Err(io_invalid(
                "canonical v2 ledger tip changed before recovery manifest-last completion",
            ));
        }
        retain_ledger_manifest_last(
            base_path,
            namespace_pin,
            &ledger,
            &manifest_bytes,
            &format!("{evidence_prefix}-manifest"),
        )?;
        recovered = true;
    }

    // Check whether the committed tip segment still needs archive completion.
    if let Some((tip, _)) = read_tip_if_present(&ledger, key)?
        && let Some(tip_seg) = &tip.tip_segment
    {
        let marker_name = archived_marker_name(tip_seg.sequence, &tip_seg.id);
        if !entry_exists_at(&ledger.segments, OsStr::new(&marker_name))? {
            let seg_name = segment_file_name(tip_seg.sequence, &tip_seg.id);
            let seg_bytes = read_bounded_regular_at(
                &ledger.segments,
                OsStr::new(&seg_name),
                MAX_LEDGER_SEGMENT_CIPHERTEXT,
            )?;
            if seg_bytes.len() as u64 != tip_seg.ciphertext_len
                || digest_bytes(&seg_bytes) != tip_seg.digest
            {
                return Err(io_invalid(
                    "committed v2 ledger tip segment disagrees with tip digest during recovery",
                ));
            }
            let seg = decode_ledger_segment(key, tip_seg.sequence, &tip_seg.id, seg_bytes)?;
            archive_segment_files_and_mark(base_path, key, namespace_pin, &ledger, tip_seg, &seg)?;
            recovered = true;
        }
    }

    Ok(recovered)
}

/// Audits the complete `<ns>/ledger/` directory on mount/recovery in O(1) RAM
/// (streaming segment walk from tip down to sequence 1). Verifies:
/// - No unexpected or non-UTF-8 entries in `ledger/`, `segments/`, `evidence/`, `archive/`.
/// - All `ledger/evidence/ledger-*` manifests authenticate and match their `.durable` anchor.
/// - `_tip.age` and every chained segment verify AEAD tags, `prior_chain_digest` hash chain,
///   KDF/lineage binding, and `.archived.age` markers.
/// - No archived evidence file is duplicated back into active `<ns>/evidence/`.
pub(super) fn audit_ledger_with_pin(
    base_path: &Path,
    key: &[u8; 32],
    kdf_fingerprint: &RecoveryFingerprint,
    namespace_pin: &V2NamespacePin,
) -> std::io::Result<Option<EvidenceLedgerTip>> {
    if !ledger_exists(base_path, Some(namespace_pin))? {
        return Ok(None);
    }
    let mut budget = None;
    let (tip, _) = audit_ledger_inner(
        base_path,
        key,
        kdf_fingerprint,
        Some(namespace_pin),
        &mut budget,
        false,
    )?;
    Ok(tip)
}

/// Read-only ledger audit for offline GC: refuses pending `_ledger.manifest` or
/// missing `.archived.age`, charges the shared GC scan budget on metadata entries,
/// validates every archive directory name against recognized segments without
/// pinning archived evidence files as live generation roots, and returns the
/// authenticated tip (if present) plus all ledger file anchors.
pub(super) fn audit_ledger_for_gc(
    base_path: &Path,
    key: &[u8; 32],
    kdf_fingerprint: &RecoveryFingerprint,
    budget: &mut crate::v2_migrate::GcScanBudget,
) -> std::io::Result<(Option<EvidenceLedgerTip>, Vec<gc::FileIdentity>)> {
    let ns_path = selected_object_directory(base_path)?;
    if !backing_entry_exists(&ns_path.join(LEDGER_DIRECTORY))? {
        return Ok((None, Vec::new()));
    }
    let mut budget_opt = Some(budget);
    audit_ledger_inner(base_path, key, kdf_fingerprint, None, &mut budget_opt, true)
}

fn audit_ledger_inner(
    base_path: &Path,
    key: &[u8; 32],
    kdf_fingerprint: &RecoveryFingerprint,
    namespace_pin: Option<&V2NamespacePin>,
    budget: &mut Option<&mut crate::v2_migrate::GcScanBudget>,
    collect_anchors: bool,
) -> std::io::Result<(Option<EvidenceLedgerTip>, Vec<gc::FileIdentity>)> {
    let ns_path = match namespace_pin {
        Some(pin) => {
            pin.verify(base_path)?;
            pin.namespace_path.clone()
        }
        None => selected_object_directory(base_path)?,
    };
    let ledger_path = ns_path.join(LEDGER_DIRECTORY);
    let ledger_meta = fs::symlink_metadata(&ledger_path)?;
    if !ledger_meta.file_type().is_dir() || ledger_meta.file_type().is_symlink() {
        return Err(io_invalid("v2 ledger path is not a real directory"));
    }

    let charge = |budget: &mut Option<&mut crate::v2_migrate::GcScanBudget>,
                  ctx: &str|
     -> std::io::Result<()> {
        if let Some(b) = budget.as_deref_mut() {
            b.charge(ctx).map_err(io_invalid)?;
        }
        Ok(())
    };

    // Collect active evidence filenames (bounded in steady state) to detect any
    // file duplicated in both `<ns>/evidence/` and `<ns>/ledger/archive/`.
    let mut active_evidence_names = HashSet::new();
    let evidence_dir = ns_path.join(EVIDENCE_DIRECTORY);
    if backing_entry_exists(&evidence_dir)? {
        for entry in fs::read_dir(&evidence_dir)? {
            let entry = entry?;
            if let Some(name) = entry.file_name().to_str() {
                active_evidence_names.insert(name.to_string());
            }
        }
    }

    let mut anchors = Vec::new();
    let mut has_segments_dir = false;
    let mut has_archive_dir = false;
    let mut has_evidence_dir = false;
    let mut tip: Option<EvidenceLedgerTip> = None;

    // 1. Audit top-level `ledger/` directory.
    let mut top_entries = Vec::new();
    for entry in fs::read_dir(&ledger_path)? {
        let entry = entry?;
        charge(budget, "v2 ledger directory inventory")?;
        top_entries.push(entry);
    }
    top_entries.sort_by_key(|e| e.file_name());
    for entry in top_entries {
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            return Err(io_invalid("v2 ledger directory contains a non-UTF-8 entry"));
        };
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            return Err(io_invalid(format!(
                "v2 ledger entry {name:?} is a symlink; preserving it"
            )));
        }
        match name.as_str() {
            LEDGER_SEGMENTS_DIRECTORY => {
                if !meta.file_type().is_dir() {
                    return Err(io_invalid("v2 ledger segments path is not a directory"));
                }
                has_segments_dir = true;
            }
            LEDGER_ARCHIVE_DIRECTORY => {
                if !meta.file_type().is_dir() {
                    return Err(io_invalid("v2 ledger archive path is not a directory"));
                }
                has_archive_dir = true;
            }
            LEDGER_EVIDENCE_DIRECTORY => {
                if !meta.file_type().is_dir() {
                    return Err(io_invalid("v2 ledger evidence path is not a directory"));
                }
                has_evidence_dir = true;
            }
            LEDGER_MANIFEST_FILE => {
                return Err(io_invalid(
                    "v2 evidence ledger manifest is pending; recover before continuing",
                ));
            }
            LEDGER_TIP_FILE => {
                let (id, bytes) = gc::file_identity(base_path, &path, MAX_LEDGER_TIP_CIPHERTEXT)?;
                let decoded = decode_ledger_tip(key, bytes)?;
                if &decoded.kdf_fingerprint != kdf_fingerprint {
                    return Err(io_invalid(
                        "v2 evidence ledger tip KDF fingerprint differs from current store",
                    ));
                }
                if collect_anchors {
                    anchors.push(id);
                }
                tip = Some(decoded);
            }
            _ => {
                if parse_ledger_ready_name(&name, LEDGER_TIP_READY_PREFIX).is_some() {
                    let (id, bytes) =
                        gc::file_identity(base_path, &path, MAX_LEDGER_TIP_CIPHERTEXT)?;
                    let staged = decode_ledger_tip(key, bytes)?;
                    if &staged.kdf_fingerprint != kdf_fingerprint {
                        return Err(io_invalid(
                            "staged v2 ledger tip KDF fingerprint differs from current store",
                        ));
                    }
                    if collect_anchors {
                        anchors.push(id);
                    }
                } else if parse_ledger_ready_name(&name, LEDGER_MANIFEST_READY_PREFIX).is_some() {
                    let (id, bytes) =
                        gc::file_identity(base_path, &path, MAX_LEDGER_MANIFEST_CIPHERTEXT)?;
                    let staged = decode_ledger_manifest(key, bytes)?;
                    if &staged.kdf_fingerprint != kdf_fingerprint {
                        return Err(io_invalid(
                            "staged v2 ledger manifest KDF fingerprint differs from current store",
                        ));
                    }
                    if collect_anchors {
                        anchors.push(id);
                    }
                } else if let Some(rest) = name.strip_prefix("_z2-ledger-archived-")
                    && let Some(inner) = rest.strip_suffix(".ready")
                    && let Some((stem_part, nonce_part)) = inner.rsplit_once('-')
                    && let Some((seq, seg_id)) = parse_segment_stem(stem_part)
                    && from_hex::<16>(nonce_part).is_some()
                {
                    let (id, bytes) =
                        gc::file_identity(base_path, &path, MAX_LEDGER_ARCHIVED_MARKER_CIPHERTEXT)?;
                    decode_archived_marker(key, seq, &seg_id, bytes)?;
                    if collect_anchors {
                        anchors.push(id);
                    }
                } else {
                    return Err(io_invalid(format!(
                        "v2 ledger directory contains unexpected entry {name:?}; preserving it"
                    )));
                }
            }
        }
    }

    if tip.is_some() && (!has_segments_dir || !has_archive_dir || !has_evidence_dir) {
        return Err(io_invalid(
            "v2 ledger tip exists without required segments/archive/evidence directories",
        ));
    }

    // 2. Audit `ledger/segments/` directory and walk committed chain in streaming O(1) RAM.
    let mut committed_stems: HashSet<String> = HashSet::new();
    let mut all_segment_stems: HashSet<String> = HashSet::new();
    let mut marker_stems: HashSet<String> = HashSet::new();
    let mut segment_files_by_stem: HashMap<String, (u64, [u8; 16], PathBuf)> = HashMap::new();

    if has_segments_dir {
        let segments_dir = ledger_path.join(LEDGER_SEGMENTS_DIRECTORY);
        let mut seg_entries = Vec::new();
        for entry in fs::read_dir(&segments_dir)? {
            let entry = entry?;
            charge(budget, "v2 ledger segments inventory")?;
            seg_entries.push(entry);
        }
        seg_entries.sort_by_key(|e| e.file_name());
        for entry in seg_entries {
            let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                return Err(io_invalid(
                    "v2 ledger segments directory contains a non-UTF-8 entry",
                ));
            };
            let path = entry.path();
            if let Some(stem) = name.strip_suffix(".archived.age") {
                let Some((_seq, _id)) = parse_segment_stem(stem) else {
                    return Err(io_invalid(format!(
                        "v2 ledger segments directory contains malformed marker name {name:?}"
                    )));
                };
                marker_stems.insert(stem.to_string());
                if collect_anchors {
                    let (id, _) =
                        gc::file_identity(base_path, &path, MAX_LEDGER_ARCHIVED_MARKER_CIPHERTEXT)?;
                    anchors.push(id);
                }
            } else if let Some(stem) = name.strip_suffix(".age") {
                let Some((seq, seg_id)) = parse_segment_stem(stem) else {
                    return Err(io_invalid(format!(
                        "v2 ledger segments directory contains malformed segment name {name:?}"
                    )));
                };
                all_segment_stems.insert(stem.to_string());
                segment_files_by_stem.insert(stem.to_string(), (seq, seg_id, path.clone()));
                if collect_anchors {
                    let (id, _) =
                        gc::file_identity(base_path, &path, MAX_LEDGER_SEGMENT_CIPHERTEXT)?;
                    anchors.push(id);
                }
            } else {
                return Err(io_invalid(format!(
                    "v2 ledger segments directory contains unexpected entry {name:?}; preserving it"
                )));
            }
        }
    }

    // Walk committed segment chain backwards from `tip.tip_segment` to `sequence == 1`.
    if let Some(tip_val) = &tip {
        let mut cursor = tip_val.tip_segment.clone();
        let mut expected_chain_digest = tip_val.chain_digest;
        let mut total_tx = 0u64;
        let mut max_gen = 0u64;

        while let Some(seg_ref) = cursor {
            let stem = segment_stem(seg_ref.sequence, &seg_ref.id);
            if !committed_stems.insert(stem.clone()) {
                return Err(io_invalid(
                    "v2 evidence ledger segment chain contains a cycle",
                ));
            }
            let Some((_, _, seg_path)) = segment_files_by_stem.get(&stem) else {
                return Err(io_invalid(format!(
                    "committed v2 ledger segment {stem}.age is missing"
                )));
            };
            let seg_bytes = read_bounded_regular(seg_path, MAX_LEDGER_SEGMENT_CIPHERTEXT)?;
            if seg_bytes.len() as u64 != seg_ref.ciphertext_len
                || digest_bytes(&seg_bytes) != seg_ref.digest
            {
                return Err(io_invalid(format!(
                    "committed v2 ledger segment {stem}.age disagrees with its authenticated digest"
                )));
            }
            let segment = decode_ledger_segment(key, seg_ref.sequence, &seg_ref.id, seg_bytes)?;
            if segment.kdf_fingerprint != *kdf_fingerprint
                || segment.lineage_id != tip_val.lineage_id
            {
                return Err(io_invalid(format!(
                    "committed v2 ledger segment {stem}.age has mismatched KDF or lineage"
                )));
            }
            let recomputed_chain =
                compute_chain_digest(&segment.prior_chain_digest, &seg_ref.digest);
            if recomputed_chain != expected_chain_digest {
                return Err(io_invalid(format!(
                    "v2 evidence ledger hash chain mismatch at segment {stem}"
                )));
            }

            // Require and authenticate `.archived.age` marker for every committed segment.
            let marker_path = ledger_path
                .join(LEDGER_SEGMENTS_DIRECTORY)
                .join(archived_marker_name(seg_ref.sequence, &seg_ref.id));
            if !backing_entry_exists(&marker_path)? {
                return Err(io_invalid(format!(
                    "committed v2 ledger segment {stem} is missing its archived marker"
                )));
            }
            let marker_bytes =
                read_bounded_regular(&marker_path, MAX_LEDGER_ARCHIVED_MARKER_CIPHERTEXT)?;
            let marker = decode_archived_marker(key, seg_ref.sequence, &seg_ref.id, marker_bytes)?;
            let expected_file_count: u64 = segment
                .transactions
                .iter()
                .map(|tx| tx.archived_files.len() as u64)
                .sum();
            if marker.segment_digest != seg_ref.digest
                || marker.archived_file_count != expected_file_count
            {
                return Err(io_invalid(format!(
                    "v2 ledger archived marker for {stem} disagrees with its segment"
                )));
            }

            // Check no archived file from this committed segment is duplicated in active evidence/.
            if !active_evidence_names.is_empty() {
                for tx in &segment.transactions {
                    for file in &tx.archived_files {
                        if active_evidence_names.contains(&file.name) {
                            return Err(io_invalid(format!(
                                "archived v2 evidence file {:?} also exists in active evidence/; preserving both",
                                file.name
                            )));
                        }
                    }
                }
            }

            // Verify corresponding archive directory exists and is a real directory.
            let archive_seg_path = ledger_path.join(LEDGER_ARCHIVE_DIRECTORY).join(&stem);
            let archive_meta = fs::symlink_metadata(&archive_seg_path).map_err(|e| {
                io_invalid(format!(
                    "archived evidence directory for v2 ledger segment {stem} is missing: {e}"
                ))
            })?;
            if !archive_meta.file_type().is_dir() || archive_meta.file_type().is_symlink() {
                return Err(io_invalid(format!(
                    "v2 ledger archive entry {stem} is not a real directory"
                )));
            }

            total_tx = total_tx
                .checked_add(segment.transactions.len() as u64)
                .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EOVERFLOW))?;
            max_gen = max_gen.max(segment.max_generation_number);
            expected_chain_digest = segment.prior_chain_digest;
            cursor = segment.previous_segment;
        }

        if expected_chain_digest != [0u8; 32] {
            return Err(io_invalid(
                "v2 evidence ledger hash chain did not terminate at zero genesis digest",
            ));
        }
        if total_tx != tip_val.total_folded_transactions
            || max_gen != tip_val.folded_through_generation
        {
            return Err(io_invalid(
                "v2 evidence ledger tip totals disagree with its authenticated segment chain",
            ));
        }
    }

    // Any marker without a committed segment fails closed.
    for stem in &marker_stems {
        if !committed_stems.contains(stem) {
            return Err(io_invalid(format!(
                "v2 ledger archived marker {stem}.archived.age has no committed segment"
            )));
        }
    }

    // Any unreferenced segment (pre-intent crash leftover) must still authenticate cleanly.
    for (stem, (seq, seg_id, seg_path)) in &segment_files_by_stem {
        if committed_stems.contains(stem) {
            continue;
        }
        let seg_bytes = read_bounded_regular(seg_path, MAX_LEDGER_SEGMENT_CIPHERTEXT)?;
        let seg = decode_ledger_segment(key, *seq, seg_id, seg_bytes)?;
        if &seg.kdf_fingerprint != kdf_fingerprint {
            return Err(io_invalid(format!(
                "unreferenced v2 ledger segment {stem}.age has mismatched KDF fingerprint"
            )));
        }
        if let Some(tip_val) = &tip
            && seg.lineage_id != tip_val.lineage_id
        {
            return Err(io_invalid(format!(
                "unreferenced v2 ledger segment {stem}.age belongs to a different lineage"
            )));
        }
    }

    // 3. Audit `ledger/archive/` directory names.
    if has_archive_dir {
        let archive_dir = ledger_path.join(LEDGER_ARCHIVE_DIRECTORY);
        for entry in fs::read_dir(&archive_dir)? {
            let entry = entry?;
            charge(budget, "v2 ledger archive directory inventory")?;
            let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                return Err(io_invalid(
                    "v2 ledger archive directory contains a non-UTF-8 entry",
                ));
            };
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)?;
            if !meta.file_type().is_dir() || meta.file_type().is_symlink() {
                return Err(io_invalid(format!(
                    "v2 ledger archive contains unexpected non-directory entry {name:?}; preserving it"
                )));
            }
            if parse_segment_stem(&name).is_none() {
                return Err(io_invalid(format!(
                    "v2 ledger archive contains unexpected directory {name:?}; preserving it"
                )));
            }
            if !committed_stems.contains(&name) {
                // Pre-intent crash leftover archive directory MUST be empty.
                if fs::read_dir(&path)?.next().is_some() {
                    return Err(io_invalid(format!(
                        "uncommitted v2 ledger archive directory {name:?} is non-empty; preserving it"
                    )));
                }
            }
        }
    }

    // 4. Audit `ledger/evidence/` directory.
    if has_evidence_dir {
        let ledger_evidence_dir = ledger_path.join(LEDGER_EVIDENCE_DIRECTORY);
        let mut ev_entries = Vec::new();
        for entry in fs::read_dir(&ledger_evidence_dir)? {
            let entry = entry?;
            charge(budget, "v2 ledger evidence inventory")?;
            ev_entries.push(entry);
        }
        ev_entries.sort_by_key(|e| e.file_name());
        for entry in ev_entries {
            let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                return Err(io_invalid(
                    "v2 ledger evidence directory contains a non-UTF-8 entry",
                ));
            };
            let Some((tx_id, kind, ext)) = parse_ledger_evidence_name(&name) else {
                return Err(io_invalid(format!(
                    "v2 ledger evidence directory contains unexpected entry {name:?}; preserving it"
                )));
            };
            let path = entry.path();
            match kind {
                "tip" => {
                    let (id, bytes) =
                        gc::file_identity(base_path, &path, MAX_LEDGER_TIP_CIPHERTEXT)?;
                    let retained_tip = decode_ledger_tip(key, bytes)?;
                    if &retained_tip.kdf_fingerprint != kdf_fingerprint {
                        return Err(io_invalid(format!(
                            "retained v2 ledger tip {name:?} has mismatched KDF fingerprint"
                        )));
                    }
                    if collect_anchors {
                        anchors.push(id);
                    }
                }
                "manifest-ready" => {
                    let (id, bytes) =
                        gc::file_identity(base_path, &path, MAX_LEDGER_MANIFEST_CIPHERTEXT)?;
                    let manifest = decode_ledger_manifest(key, bytes)?;
                    if manifest.transaction_id != tx_id
                        || &manifest.kdf_fingerprint != kdf_fingerprint
                    {
                        return Err(io_invalid(format!(
                            "retained v2 ledger manifest-ready {name:?} has mismatched binding"
                        )));
                    }
                    if collect_anchors {
                        anchors.push(id);
                    }
                }
                "manifest" => {
                    let (id, bytes) =
                        gc::file_identity(base_path, &path, MAX_LEDGER_MANIFEST_CIPHERTEXT)?;
                    let manifest = decode_ledger_manifest(key, bytes.clone())?;
                    if manifest.transaction_id != tx_id
                        || &manifest.kdf_fingerprint != kdf_fingerprint
                    {
                        return Err(io_invalid(format!(
                            "retained v2 ledger manifest {name:?} has mismatched binding"
                        )));
                    }
                    if ext != "durable" {
                        let tx_hex = to_hex(&tx_id);
                        let durable =
                            ledger_evidence_dir.join(format!("ledger-{tx_hex}-manifest.durable"));
                        let durable_bytes =
                            read_bounded_regular(&durable, MAX_LEDGER_MANIFEST_CIPHERTEXT)
                                .map_err(|e| {
                                    io_invalid(format!(
                                        "retained v2 ledger manifest {name:?} has no readable durable anchor: {e}"
                                    ))
                                })?;
                        if bytes != durable_bytes {
                            return Err(io_invalid(format!(
                                "retained v2 ledger manifest {name:?} differs from its durable anchor"
                            )));
                        }
                    }
                    if collect_anchors {
                        anchors.push(id);
                    }
                }
                _ => unreachable!("parse_ledger_evidence_name only returns known kinds"),
            }
        }
    }

    Ok((tip, anchors))
}

pub(crate) fn check_behind_remotes(
    current_number: u64,
    keep_generations: u64,
    synced_remotes: &[crate::remote::state::TrackedHead],
) -> Result<(), String> {
    for head in synced_remotes {
        let (remote_name, synced) = (&head.remote, &head.synced);
        if head.unconfirmed_push {
            return Err(format!(
                "the last push to remote '{remote_name}' was not confirmed and may need older generations to repair it; run 'zdrive remote push {remote_name}' first (or pass --allow-behind-remote)"
            ));
        }
        if synced.number < current_number {
            let needed_keep = current_number - synced.number + 1;
            if keep_generations < needed_keep {
                return Err(format!(
                    "remote '{remote_name}' was last synced at generation {} (local head is {}); run 'zdrive remote push {remote_name}' first, or pass --keep-generations {needed_keep} (or --allow-behind-remote)",
                    synced.number, current_number
                ));
            }
        }
    }
    Ok(())
}

fn walk_retention_floor(
    base_path: &Path,
    key: &[u8; 32],
    head_ref: ObjectRef,
    head_number: u64,
    origin_number: u64,
    keep_generations: u64,
    namespace_pin: &V2NamespacePin,
) -> std::io::Result<RetainedPriorWindow> {
    let steps = keep_generations
        .saturating_sub(1)
        .min(head_number.saturating_sub(origin_number));
    let mut current_ref = head_ref;
    let mut current_number = head_number;
    for _ in 0..steps {
        let record =
            read_generation_record_with_pin(base_path, key, current_ref, Some(namespace_pin))?;
        let Some(prev) = record.previous else {
            break;
        };
        current_ref = prev;
        current_number = record
            .number
            .checked_sub(1)
            .ok_or_else(|| io_invalid("v2 generation number underflow during retention walk"))?;
    }
    // Verify the final floor generation record is readable and authentic.
    let floor_record =
        read_generation_record_with_pin(base_path, key, current_ref, Some(namespace_pin))?;
    if floor_record.number != current_number {
        return Err(io_invalid(
            "v2 retention floor generation number does not match lineage chain",
        ));
    }
    Ok(RetainedPriorWindow {
        head_generation: head_ref,
        head_number,
        floor_generation: current_ref,
        floor_number: current_number,
    })
}

/// Offline v2 compaction (`--compact-v2`):
/// 1. Recovers any interrupted ledger or normal-write transaction (with unbounded
///    evidence scan so stores exceeding `MAX_EVIDENCE_ENTRIES` can be rescued).
/// 2. Verifies no active unrestored GC quarantine exists and checks locally
///    tracked remote sync state unless `--evidence-only` or `--allow-behind-remote`.
/// 3. Phase 1 (unless `--evidence-only`): publishes an authenticated
///    `OriginCheckpoint` generation reusing the current index object (skipped if
///    head is already an origin checkpoint).
/// 4. Phase 2: folds all completed `normal-<tx>-*` evidence into the hash-chained
///    authenticated evidence ledger and moves retired files into
///    `<ns>/ledger/archive/seg-*/` without unlinking.
pub(crate) fn compact_v2(
    base_path: &Path,
    passphrase: &str,
    options: CompactOptions,
) -> Result<CompactReport, String> {
    if !platform_supports_atomic_exchange() {
        return Err(
            "v2 compaction requires atomic exchange rename support available on macOS or Linux"
                .to_string(),
        );
    }
    if options.evidence_only && options.keep_generations > 0 {
        return Err("--evidence-only cannot be combined with --keep-generations".to_string());
    }
    crate::fs::ensure_no_index_siblings(base_path).map_err(|e| e.to_string())?;
    crate::fs::ensure_unambiguous_format_heads(base_path).map_err(|e| e.to_string())?;
    if !backing_entry_exists(&base_path.join(ROOT_FILE))
        .map_err(|e| format!("inspect v2 root: {e}"))?
    {
        return Err("v2 compaction requires an existing v2 store (_root.age)".to_string());
    }
    let (kdf, kdf_fingerprint) = load_kdf_with_fingerprint(base_path)?
        .ok_or_else(|| "v2 compaction requires Argon2id KDF metadata".to_string())?;
    let key = try_derive_key(passphrase, &kdf)?;

    let pin = V2NamespacePin::capture(base_path).map_err(|e| e.to_string())?;
    probe_atomic_exchange_with_pin(base_path, &pin).map_err(|e| e.to_string())?;

    // Check no active unrestored GC quarantine exists before mutating lineage or ledger.
    gc::ensure_no_active_gc_for_compaction(base_path, &key).map_err(|e| e.to_string())?;

    // Recover any interrupted ledger or normal-write transaction using unbounded
    // evidence scan so an over-cap store can be rescued by `--compact-v2`.
    let mut validated_objects = ValidatedObjectCache::new();
    recover_with_optional_pin_inner(
        base_path,
        &key,
        &kdf_fingerprint,
        Some(&pin),
        &mut validated_objects,
        false,
    )
    .map_err(|e| e.to_string())?;

    let (_, mut current) = load_with_pin(base_path, &key, &pin).map_err(|e| e.to_string())?;

    if backing_entry_exists(&base_path.join("_index.age"))
        .map_err(|e| format!("inspect v1 index: {e}"))?
    {
        let valid = crate::v2_migrate::validate_completed_migration_evidence_with_pin(
            base_path,
            &key,
            &kdf_fingerprint,
            &current,
            &pin,
        )?;
        if !valid {
            return Err(
                "simultaneous v1 and v2 heads lack authenticated completed-migration evidence"
                    .to_string(),
            );
        }
    }

    // Remote-safety preflight (pure local read of XDG state; zero network calls).
    if !options.evidence_only && !options.allow_behind_remote {
        let canonical = fs::canonicalize(base_path)
            .map_err(|e| format!("canonicalize store path for remote preflight: {e}"))?;
        let synced_remotes = crate::remote::state::synced_heads_for_store(&canonical)?;
        check_behind_remotes(current.number, options.keep_generations, &synced_remotes)?;
    }

    // Phase 1: Origin-checkpoint generation publication (skipped if `--evidence-only`
    // or if head is already an origin checkpoint).
    let mut checkpoint_created = false;
    let retained_prior_window_override: Option<Option<RetainedPriorWindow>> = if options
        .evidence_only
    {
        None
    } else {
        let current_record =
            read_generation_record_with_pin(base_path, &key, current.generation, Some(&pin))
                .map_err(|e| e.to_string())?;
        if let Some(existing_ckpt) = current_record.checkpoint {
            // Head is already an OriginCheckpoint; do not emit a redundant checkpoint.
            let window = if options.keep_generations == 0 {
                None
            } else {
                if !pin
                    .object_exists(&existing_ckpt.prior_head)
                    .map_err(|e| e.to_string())?
                {
                    return Err(format!(
                        "cannot retain {} prior generations: prior head generation {} is no longer present in local objects",
                        options.keep_generations, existing_ckpt.prior_head_number
                    ));
                }
                Some(
                    walk_retention_floor(
                        base_path,
                        &key,
                        existing_ckpt.prior_head,
                        existing_ckpt.prior_head_number,
                        existing_ckpt.prior_origin_number,
                        options.keep_generations,
                        &pin,
                    )
                    .map_err(|e| e.to_string())?,
                )
            };
            Some(window)
        } else {
            let active_origin_ref = current.origin.unwrap_or(current.generation);
            let active_origin_record =
                read_generation_record_with_pin(base_path, &key, active_origin_ref, Some(&pin))
                    .map_err(|e| e.to_string())?;
            let (genesis_origin, next_seq) = match active_origin_record.checkpoint {
                Some(prev_ckpt) => (
                    prev_ckpt.genesis_origin,
                    prev_ckpt
                        .sequence
                        .checked_add(1)
                        .ok_or_else(|| "origin checkpoint sequence overflow".to_string())?,
                ),
                None => (active_origin_ref, 1),
            };
            let window = if options.keep_generations == 0 {
                None
            } else {
                Some(
                    walk_retention_floor(
                        base_path,
                        &key,
                        current.generation,
                        current.number,
                        active_origin_record.number,
                        options.keep_generations,
                        &pin,
                    )
                    .map_err(|e| e.to_string())?,
                )
            };
            let next_number = current
                .number
                .checked_add(1)
                .ok_or_else(|| "v2 generation number overflow".to_string())?;
            let ckpt = OriginCheckpoint {
                sequence: next_seq,
                prior_head: current.generation,
                prior_head_number: current.number,
                prior_origin: active_origin_ref,
                prior_origin_number: active_origin_record.number,
                genesis_origin,
            };
            ckpt.validate(next_number, None)
                .map_err(|e| e.to_string())?;
            let new_generation = Generation {
                format_version: FORMAT_VERSION,
                number: next_number,
                lineage_id: current.lineage_id,
                index: current_record.index,
                previous: None,
                origin: None,
                checkpoint: Some(ckpt.clone()),
            };
            let new_gen_ref = write_object_with_pin(
                base_path,
                &key,
                ObjectKind::Generation,
                &serialize_metadata(&new_generation, "origin checkpoint generation")
                    .map_err(|e| e.to_string())?,
                Some(&pin),
            )
            .map_err(|e| e.to_string())?;
            let mut recovery_required = false;
            let mut own_intent_may_be_durable = false;
            current = publish_prepared_generation(
                base_path,
                &key,
                Some(&current),
                &kdf_fingerprint,
                new_gen_ref,
                next_number,
                current.lineage_id,
                Some(ckpt),
                false,
                Some(&pin),
                &mut recovery_required,
                &mut own_intent_may_be_durable,
            )
            .map_err(|e| e.to_string())?;
            checkpoint_created = true;
            Some(window)
        }
    };

    // Phase 2: Fold all completed evidence transactions and persist the ledger tip.
    let fold = fold_completed_evidence_with_pin(
        base_path,
        &key,
        &kdf_fingerprint,
        &current,
        &pin,
        FoldMode::All {
            retained_prior_window: retained_prior_window_override,
        },
    )
    .map_err(|e| e.to_string())?;

    // Final verification: authenticate the resulting ledger tip and chain.
    let final_tip = audit_ledger_with_pin(base_path, &key, &kdf_fingerprint, &pin)
        .map_err(|e| e.to_string())?;
    let (_, active_origin_generation) =
        active_origin_info(base_path, &key, &current, &pin).map_err(|e| e.to_string())?;

    Ok(CompactReport {
        checkpoint_created,
        head_generation: current.number,
        active_origin_generation,
        folded_transactions: fold.folded_transactions,
        archived_files: fold.archived_files,
        segments_created: fold.segments_created,
        retained_prior_window: final_tip
            .and_then(|t| t.retained_prior_window)
            .map(|w| (w.floor_number, w.head_number)),
    })
}

#[cfg(test)]
mod tests {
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
        _pin: &V2NamespacePin,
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
        let ns = selected_object_directory(dir).unwrap();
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
            encrypt_bytes_owned_with_nonce(&key, manifest_json.clone(), MANIFEST_AAD, nonce)
                .unwrap();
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
        let decoded_ckpt_manifest =
            decode_manifest_ciphertext(&key, ckpt_manifest_ct.clone()).unwrap();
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
        let pin = V2NamespacePin::capture(&dir).unwrap();
        let _cap = evidence_entry_limit_override::Guard::set(12);

        let mut state: Option<CommitState> = None;
        let ns = selected_object_directory(&dir).unwrap();
        let evidence_dir = ns.join(EVIDENCE_DIRECTORY);

        for i in 1..=10u64 {
            let payload = format!("commit-payload-{i}");
            let idx = index_with_content(&dir, &key, &pin, "data.txt", payload.as_bytes());
            let idx_json = serde_json::to_vec(&idx).unwrap();
            let next =
                commit_with_phase_pinned(&dir, &key, &idx_json, state.as_ref(), &kdf_fp, &pin)
                    .unwrap();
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
    fn compact_v2_evidence_only_rescues_over_cap_store() {
        let (dir, key, kdf_fp) = setup_store("rescue-over-cap");
        let pin = V2NamespacePin::capture(&dir).unwrap();

        // Create 6 commits under production cap (no auto-fold -> 17 evidence entries).
        let mut state: Option<CommitState> = None;
        for i in 1..=6u64 {
            let payload = format!("rescue-{i}");
            let idx = index_with_content(&dir, &key, &pin, "rescue.txt", payload.as_bytes());
            let idx_json = serde_json::to_vec(&idx).unwrap();
            state = Some(
                commit_with_phase_pinned(&dir, &key, &idx_json, state.as_ref(), &kdf_fp, &pin)
                    .unwrap(),
            );
        }
        let head_before = state.unwrap();

        // Lower cap to 8: normal mount recovery MUST fail with EFBIG.
        let _cap = evidence_entry_limit_override::Guard::set(8);
        let err =
            recover_with_namespace_pin(&dir, &key, &kdf_fp, &pin, &mut ValidatedObjectCache::new())
                .unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EFBIG));

        // Rescue with compact_v2(evidence_only: true).
        let report = compact_v2(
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
            !recover_with_namespace_pin(
                &dir,
                &key,
                &kdf_fp,
                &pin,
                &mut ValidatedObjectCache::new(),
            )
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
        let pin = V2NamespacePin::capture(&dir).unwrap();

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
        compact_v2(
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
        compact_v2(
            &dir,
            PASSPHRASE,
            CompactOptions {
                keep_generations: 0,
                evidence_only: true,
                allow_behind_remote: false,
            },
        )
        .unwrap();

        let ns = selected_object_directory(&dir).unwrap();
        let ledger_dir = ns.join(LEDGER_DIRECTORY);

        // Case 1: corrupt `_tip.age`.
        {
            let copy = test_dir("tamper-tip");
            copy_tree(&dir, &copy);
            let copy_ns = selected_object_directory(&copy).unwrap();
            let tip_path = copy_ns.join(LEDGER_DIRECTORY).join(LEDGER_TIP_FILE);
            let mut bytes = fs::read(&tip_path).unwrap();
            bytes[0] ^= 0xff;
            fs::write(&tip_path, bytes).unwrap();
            let copy_pin = V2NamespacePin::capture(&copy).unwrap();
            assert!(audit_ledger_with_pin(&copy, &key, &kdf_fp, &copy_pin).is_err());
            fs::remove_dir_all(copy).unwrap();
        }

        // Case 2: corrupt a committed segment file.
        {
            let copy = test_dir("tamper-seg");
            copy_tree(&dir, &copy);
            let copy_ns = selected_object_directory(&copy).unwrap();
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
            let copy_pin = V2NamespacePin::capture(&copy).unwrap();
            assert!(audit_ledger_with_pin(&copy, &key, &kdf_fp, &copy_pin).is_err());
            fs::remove_dir_all(copy).unwrap();
        }

        // Case 3: remove `.archived.age` from non-tip segment 1 -> audit fails closed.
        {
            let copy = test_dir("tamper-missing-marker");
            copy_tree(&dir, &copy);
            let copy_ns = selected_object_directory(&copy).unwrap();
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
            let copy_pin = V2NamespacePin::capture(&copy).unwrap();
            assert!(audit_ledger_with_pin(&copy, &key, &kdf_fp, &copy_pin).is_err());
            fs::remove_dir_all(copy).unwrap();
        }

        // Case 4: unexpected file in `ledger/` and in `ledger/archive/`.
        {
            let copy = test_dir("tamper-unexpected");
            copy_tree(&dir, &copy);
            let copy_ns = selected_object_directory(&copy).unwrap();
            let rogue = copy_ns.join(LEDGER_DIRECTORY).join("rogue.txt");
            fs::write(&rogue, b"unexpected").unwrap();
            let copy_pin = V2NamespacePin::capture(&copy).unwrap();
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
            let copy_ns = selected_object_directory(&copy).unwrap();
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
            let copy_pin = V2NamespacePin::capture(&copy).unwrap();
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
        let base_pin = V2NamespacePin::capture(&base).unwrap();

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
        let probe_pin = V2NamespacePin::capture(&probe).unwrap();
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
            let pin = V2NamespacePin::capture(&trial).unwrap();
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
            recover_with_namespace_pin(&trial, &key, &kdf_fp, &pin, &mut cache).unwrap_or_else(
                |e| {
                    panic!(
                        "recovery failed at fold checkpoint {cp} ({:?}): {e}",
                        checkpoints[cp - 1]
                    )
                },
            );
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
    fn every_compact_v2_checkpoint_recovers_and_converges() {
        let (base, key, kdf_fp) = setup_store("compact-crash-base");
        let base_pin = V2NamespacePin::capture(&base).unwrap();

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
        let report = compact_v2(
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
            "expected rich durability trace for compact_v2, got {}",
            checkpoints.len()
        );
        fs::remove_dir_all(probe).unwrap();

        for cp in 1..=checkpoints.len() {
            let trial = test_dir(&format!("compact-crash-{cp}"));
            copy_tree(&base, &trial);
            let guard = FaultInjectionGuard::fail_at(cp);
            let err = compact_v2(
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

            // Re-running compact_v2 MUST recover and converge cleanly!
            let resumed = compact_v2(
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
                    "compact_v2 resume failed after checkpoint {cp} ({:?}): {e}",
                    checkpoints[cp - 1]
                )
            });
            assert_eq!(resumed.head_generation, 3);
            assert_eq!(resumed.active_origin_generation, 3);

            // Remount recovery & audit must succeed cleanly.
            let pin = V2NamespacePin::capture(&trial).unwrap();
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

            // Second compact_v2 must be a clean no-op (no duplicate checkpoint generation).
            let second = compact_v2(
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
}
