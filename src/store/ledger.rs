// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! Authenticated replica-local evidence ledger and offline origin-checkpoint
//! compaction.
//!
//! Completed per-transaction `normal-<tx>-*` evidence in `<ns>/evidence/` is folded
//! into hash-chained, AEAD-authenticated segments under `<ns>/ledger/segments/` and
//! moved non-destructively via descriptor-relative atomic `renameat_noreplace` into
//! `<ns>/ledger/archive/seg-<seq:020>-<id>/`. No evidence file is ever unlinked.
//!
//! Offline `--compact` optionally publishes a portable `OriginCheckpoint`
//! generation (`previous: None`, `origin: None`, `checkpoint: Some(...)`) reusing the
//! current index pages, then folds all completed evidence transactions into the
//! ledger. An optional replica-local `retained_prior_window` stored in `_tip.age`
//! protects a bounded tail of pre-checkpoint generations during offline GC.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::path::{Path, PathBuf};

use blake2::{Blake2s256, Digest};

use super::*;
use crate::crypto::load_key_file;
use crate::fault::{self, DurabilityEvent};
use crate::fs::backing_entry_exists;

pub(crate) const LEDGER_DIRECTORY: &str = "ledger";
const LEDGER_SEGMENTS_DIRECTORY: &str = "segments";
const LEDGER_ARCHIVE_DIRECTORY: &str = "archive";
const LEDGER_EVIDENCE_DIRECTORY: &str = "evidence";
const LEDGER_TIP_FILE: &str = "_tip.age";
pub(super) const LEDGER_MANIFEST_FILE: &str = "_ledger.manifest";
const LEDGER_TIP_READY_PREFIX: &str = "_z3-ledger-tip-";
const LEDGER_MANIFEST_READY_PREFIX: &str = "_z3-ledger-manifest-";
const MAX_LEDGER_SEGMENT_CIPHERTEXT: u64 = 16 * 1024 * 1024;
const MAX_LEDGER_TIP_CIPHERTEXT: u64 = MAX_METADATA_OBJECT + CIPHERTEXT_OVERHEAD;
const MAX_LEDGER_MANIFEST_CIPHERTEXT: u64 = MAX_MANIFEST_CIPHERTEXT;
const MAX_LEDGER_ARCHIVED_MARKER_CIPHERTEXT: u64 = MAX_METADATA_OBJECT + CIPHERTEXT_OVERHEAD;
const MAX_LEDGER_SEGMENT_TRANSACTIONS: usize = 16_384;
const EVIDENCE_AUTO_FOLD_THRESHOLD: usize = 4_096;
pub(super) const AUTO_FOLD_BATCH_TRANSACTIONS: usize = 1_500;

const LEDGER_SEGMENT_AAD_PREFIX: &[u8] = b"zerotrust-drive\0v3\0evidence-ledger-segment\0";
const LEDGER_ARCHIVED_AAD_PREFIX: &[u8] = b"zerotrust-drive\0v3\0evidence-ledger-archived\0";
const LEDGER_TIP_AAD: &[u8] = b"zerotrust-drive\0v3\0evidence-ledger-tip\0";
const LEDGER_MANIFEST_AAD: &[u8] = b"zerotrust-drive\0v3\0evidence-ledger-manifest\0";
const LEDGER_CHAIN_PREFIX: &[u8] = b"zerotrust-drive\0v3\0ledger-chain\0";

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LedgerSegmentRef {
    pub(crate) sequence: u64,
    pub(crate) id: [u8; 16],
    /// BLAKE2s-256 of the complete segment ciphertext file.
    pub(crate) digest: [u8; 32],
    pub(crate) ciphertext_len: u64,
}
wire_struct!(LedgerSegmentRef {
    sequence: u64,
    id: [u8; 16],
    digest: [u8; 32],
    ciphertext_len: u64,
});

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ArchivedEvidenceFile {
    /// Exact original filename in `<ns>/evidence/` (e.g. `normal-<tx>-manifest.durable`).
    pub(crate) name: String,
    pub(crate) ciphertext_len: u64,
    /// BLAKE2s-256 of the exact file bytes.
    pub(crate) digest: [u8; 32],
}
wire_struct!(ArchivedEvidenceFile {
    name: String,
    ciphertext_len: u64,
    digest: [u8; 32],
});

#[derive(Clone, Debug, PartialEq, Eq)]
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
    pub(crate) checkpoint_origin: Option<OriginCheckpoint>,
    /// Canonical order sorted by `name`. Covers `.durable`, `.retained`, `-root.retained`,
    /// `-manifest-ready.retained`, and any numbered `.retained-N` copies for this transaction.
    pub(crate) archived_files: Vec<ArchivedEvidenceFile>,
}
wire_struct!(FoldedTransactionRecord {
    transaction_id: [u8; 16],
    generation_number: u64,
    previous_generation: Option<ObjectRef>,
    origin_generation: Option<ObjectRef>,
    new_generation: ObjectRef,
    manifest_digest: [u8; 32],
    old_root_digest: Option<[u8; 32]>,
    checkpoint_origin: Option<OriginCheckpoint>,
    archived_files: Vec<ArchivedEvidenceFile>,
});

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct EvidenceLedgerSegment {
    pub(crate) format_version: u32,
    pub(crate) sequence: u64,
    pub(crate) segment_id: [u8; 16],
    pub(crate) store_id: [u8; 16],
    pub(crate) lineage_id: [u8; 16],
    pub(crate) previous_segment: Option<LedgerSegmentRef>,
    /// Cumulative chain digest of all prior segments (`[0u8; 32]` when `sequence == 1`).
    pub(crate) prior_chain_digest: [u8; 32],
    pub(crate) min_generation_number: u64,
    pub(crate) max_generation_number: u64,
    /// Non-empty, sorted strictly by `(generation_number, transaction_id)`.
    pub(crate) transactions: Vec<FoldedTransactionRecord>,
}
wire_struct!(EvidenceLedgerSegment {
    format_version: u32,
    sequence: u64,
    segment_id: [u8; 16],
    store_id: [u8; 16],
    lineage_id: [u8; 16],
    previous_segment: Option<LedgerSegmentRef>,
    prior_chain_digest: [u8; 32],
    min_generation_number: u64,
    max_generation_number: u64,
    transactions: Vec<FoldedTransactionRecord>,
});

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RetainedPriorWindow {
    /// Head of the retained prior range (the `prior_head` of the active origin checkpoint).
    pub(crate) head_generation: ObjectRef,
    pub(crate) head_number: u64,
    /// Lowest generation protected by local GC (`1 <= floor_number <= head_number`).
    pub(crate) floor_generation: ObjectRef,
    pub(crate) floor_number: u64,
}
wire_struct!(RetainedPriorWindow {
    head_generation: ObjectRef,
    head_number: u64,
    floor_generation: ObjectRef,
    floor_number: u64,
});

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct EvidenceLedgerTip {
    pub(crate) format_version: u32,
    pub(crate) tip_sequence: u64,
    pub(crate) store_id: [u8; 16],
    pub(crate) lineage_id: [u8; 16],
    pub(crate) tip_segment: Option<LedgerSegmentRef>,
    /// Cumulative chain digest including `tip_segment` (`[0u8; 32]` if `tip_segment` is None).
    pub(crate) chain_digest: [u8; 32],
    pub(crate) total_folded_transactions: u64,
    pub(crate) folded_through_generation: u64,
    /// Active lineage origin when this tip was recorded (`G_1` or `G_ckpt`).
    pub(crate) active_origin: ObjectRef,
    pub(crate) active_origin_number: u64,
    /// Optional replica-local retention floor (from `--compact --keep-generations N`).
    pub(crate) retained_prior_window: Option<RetainedPriorWindow>,
}
wire_struct!(EvidenceLedgerTip {
    format_version: u32,
    tip_sequence: u64,
    store_id: [u8; 16],
    lineage_id: [u8; 16],
    tip_segment: Option<LedgerSegmentRef>,
    chain_digest: [u8; 32],
    total_folded_transactions: u64,
    folded_through_generation: u64,
    active_origin: ObjectRef,
    active_origin_number: u64,
    retained_prior_window: Option<RetainedPriorWindow>,
});

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LedgerWriteManifest {
    pub(crate) format_version: u32,
    pub(crate) transaction_id: [u8; 16],
    pub(crate) store_id: [u8; 16],
    pub(crate) lineage_id: [u8; 16],
    pub(crate) old_tip: Option<RecoveryFingerprint>,
    pub(crate) new_tip: RecoveryFingerprint,
    pub(crate) new_tip_sequence: u64,
    pub(crate) new_segment: Option<LedgerSegmentRef>,
    pub(crate) tip_ready_name: String,
    pub(crate) manifest_ready_name: String,
}
wire_struct!(LedgerWriteManifest {
    format_version: u32,
    transaction_id: [u8; 16],
    store_id: [u8; 16],
    lineage_id: [u8; 16],
    old_tip: Option<RecoveryFingerprint>,
    new_tip: RecoveryFingerprint,
    new_tip_sequence: u64,
    new_segment: Option<LedgerSegmentRef>,
    tip_ready_name: String,
    manifest_ready_name: String,
});

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LedgerArchivedMarker {
    pub(crate) format_version: u32,
    pub(crate) sequence: u64,
    pub(crate) segment_id: [u8; 16],
    pub(crate) segment_digest: [u8; 32],
    pub(crate) archived_file_count: u64,
}
wire_struct!(LedgerArchivedMarker {
    format_version: u32,
    sequence: u64,
    segment_id: [u8; 16],
    segment_digest: [u8; 32],
    archived_file_count: u64,
});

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
    fn capture(base_path: &Path, namespace_pin: &NamespacePin) -> std::io::Result<Self> {
        #[cfg(not(unix))]
        {
            let _ = (base_path, namespace_pin);
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "pinned ledger descriptors require Unix openat semantics",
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

    fn verify(&self, base_path: &Path, namespace_pin: &NamespacePin) -> std::io::Result<()> {
        namespace_pin.verify(base_path)?;
        #[cfg(unix)]
        {
            verify_pinned_directory(
                &self.ledger,
                &self.ledger_path,
                self.ledger_identity,
                "ledger directory",
            )?;
            verify_pinned_directory(
                &self.segments,
                &self.segments_path,
                self.segments_identity,
                "ledger segments directory",
            )?;
            verify_pinned_directory(
                &self.archive,
                &self.archive_path,
                self.archive_identity,
                "ledger archive directory",
            )?;
            verify_pinned_directory(
                &self.evidence,
                &self.evidence_path,
                self.evidence_identity,
                "ledger evidence directory",
            )?;
        }
        Ok(())
    }
}

fn ensure_ledger_layout(
    base_path: &Path,
    namespace_pin: &NamespacePin,
) -> std::io::Result<PinnedLedgerDir> {
    namespace_pin.verify(base_path)?;
    let ledger_path = namespace_pin.namespace_path.join(LEDGER_DIRECTORY);
    ensure_directory(&ledger_path, &namespace_pin.namespace_path)?;
    ensure_directory(&ledger_path.join(LEDGER_SEGMENTS_DIRECTORY), &ledger_path)?;
    ensure_directory(&ledger_path.join(LEDGER_ARCHIVE_DIRECTORY), &ledger_path)?;
    ensure_directory(&ledger_path.join(LEDGER_EVIDENCE_DIRECTORY), &ledger_path)?;
    PinnedLedgerDir::capture(base_path, namespace_pin)
}

pub(super) fn ledger_exists(pin: &NamespacePin) -> std::io::Result<bool> {
    backing_entry_exists(&pin.namespace_path.join(LEDGER_DIRECTORY))
}

fn decode_ledger_tip(key: &StoreKey, ciphertext: Vec<u8>) -> std::io::Result<EvidenceLedgerTip> {
    if ciphertext.len() as u64 > MAX_LEDGER_TIP_CIPHERTEXT {
        return Err(io_invalid("evidence ledger tip exceeds its size bound"));
    }
    let tip: EvidenceLedgerTip =
        open_record(key, ciphertext, LEDGER_TIP_AAD, "evidence ledger tip")?;
    validate_ledger_tip(&tip)?;
    check_ledger_store(key, &tip.store_id, "evidence ledger tip")?;
    Ok(tip)
}

/// A record of another store never opens here, so this only catches a mixup in
/// the program itself.
fn check_ledger_store(key: &StoreKey, store_id: &[u8; 16], what: &str) -> std::io::Result<()> {
    if *store_id != key.store_id {
        return Err(io_invalid(format!("{what} belongs to a different store")));
    }
    Ok(())
}

fn validate_ledger_tip(tip: &EvidenceLedgerTip) -> std::io::Result<()> {
    if tip.format_version != FORMAT_VERSION || tip.active_origin_number == 0 {
        return Err(io_invalid("authenticated evidence ledger tip is malformed"));
    }
    match &tip.tip_segment {
        None => {
            if tip.chain_digest != [0u8; 32]
                || tip.total_folded_transactions != 0
                || tip.folded_through_generation != 0
            {
                return Err(io_invalid(
                    "authenticated evidence ledger tip without segment has non-zero totals",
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
                    "authenticated evidence ledger tip segment metadata is invalid",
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
            "authenticated evidence ledger retained_prior_window is invalid",
        ));
    }
    Ok(())
}

fn decode_ledger_manifest(
    key: &StoreKey,
    ciphertext: Vec<u8>,
) -> std::io::Result<LedgerWriteManifest> {
    if ciphertext.len() as u64 > MAX_LEDGER_MANIFEST_CIPHERTEXT {
        return Err(io_invalid(
            "evidence ledger manifest exceeds its size bound",
        ));
    }
    let manifest: LedgerWriteManifest = open_record(
        key,
        ciphertext,
        LEDGER_MANIFEST_AAD,
        "evidence ledger manifest",
    )?;
    validate_ledger_manifest(&manifest)?;
    check_ledger_store(key, &manifest.store_id, "evidence ledger manifest")?;
    Ok(manifest)
}

fn validate_ledger_manifest(manifest: &LedgerWriteManifest) -> std::io::Result<()> {
    let tx_hex = to_hex(&manifest.transaction_id);
    let expected_tip_ready = format!("{LEDGER_TIP_READY_PREFIX}{tx_hex}.ready");
    let expected_manifest_ready = format!("{LEDGER_MANIFEST_READY_PREFIX}{tx_hex}.ready");
    if manifest.format_version != FORMAT_VERSION
        || manifest.new_tip_sequence == 0
        || ((manifest.new_tip_sequence == 1) != manifest.old_tip.is_none())
        || manifest.tip_ready_name != expected_tip_ready
        || manifest.manifest_ready_name != expected_manifest_ready
    {
        return Err(io_invalid(
            "authenticated evidence ledger manifest is malformed",
        ));
    }
    if let Some(seg) = &manifest.new_segment
        && (seg.sequence == 0
            || seg.sequence > manifest.new_tip_sequence
            || seg.ciphertext_len == 0
            || seg.ciphertext_len > MAX_LEDGER_SEGMENT_CIPHERTEXT)
    {
        return Err(io_invalid(
            "authenticated evidence ledger manifest segment ref is invalid",
        ));
    }
    Ok(())
}

fn decode_ledger_segment(
    key: &StoreKey,
    sequence: u64,
    segment_id: &[u8; 16],
    ciphertext: Vec<u8>,
) -> std::io::Result<EvidenceLedgerSegment> {
    if ciphertext.len() as u64 > MAX_LEDGER_SEGMENT_CIPHERTEXT {
        return Err(io_invalid("evidence ledger segment exceeds its size bound"));
    }
    let segment: EvidenceLedgerSegment = open_record(
        key,
        ciphertext,
        &ledger_segment_aad(sequence, segment_id),
        "evidence ledger segment",
    )?;
    validate_ledger_segment(&segment, sequence, segment_id)?;
    check_ledger_store(key, &segment.store_id, "evidence ledger segment")?;
    Ok(segment)
}

fn validate_ledger_segment(
    segment: &EvidenceLedgerSegment,
    expected_sequence: u64,
    expected_id: &[u8; 16],
) -> std::io::Result<()> {
    if segment.format_version != FORMAT_VERSION
        || segment.sequence != expected_sequence
        || segment.sequence == 0
        || &segment.segment_id != expected_id
        || segment.transactions.is_empty()
        || segment.min_generation_number == 0
        || segment.min_generation_number > segment.max_generation_number
    {
        return Err(io_invalid(
            "authenticated evidence ledger segment is malformed",
        ));
    }
    if segment.sequence == 1 {
        if segment.previous_segment.is_some() || segment.prior_chain_digest != [0u8; 32] {
            return Err(io_invalid(
                "first evidence ledger segment must not have a predecessor",
            ));
        }
    } else {
        let Some(prev) = &segment.previous_segment else {
            return Err(io_invalid(
                "non-initial evidence ledger segment is missing its predecessor",
            ));
        };
        if prev.sequence.checked_add(1) != Some(segment.sequence) {
            return Err(io_invalid(
                "evidence ledger segment predecessor sequence is not contiguous",
            ));
        }
    }
    let mut prior_key: Option<(u64, [u8; 16])> = None;
    let mut min_gen = u64::MAX;
    let mut max_gen = 0u64;
    for tx in &segment.transactions {
        if tx.generation_number == 0 || tx.archived_files.is_empty() {
            return Err(io_invalid(
                "evidence ledger segment contains a malformed transaction record",
            ));
        }
        let key = (tx.generation_number, tx.transaction_id);
        if prior_key.is_some_and(|prev| prev >= key) {
            return Err(io_invalid(
                "evidence ledger segment transactions are not in strict canonical order",
            ));
        }
        prior_key = Some(key);
        min_gen = min_gen.min(tx.generation_number);
        max_gen = max_gen.max(tx.generation_number);
        let mut prior_name: Option<&str> = None;
        for file in &tx.archived_files {
            if prior_name.is_some_and(|prev| prev >= file.name.as_str()) {
                return Err(io_invalid(
                    "evidence ledger archived file list is not strictly sorted",
                ));
            }
            prior_name = Some(file.name.as_str());
        }
    }
    if min_gen != segment.min_generation_number || max_gen != segment.max_generation_number {
        return Err(io_invalid(
            "evidence ledger segment generation bounds disagree with its records",
        ));
    }
    Ok(())
}

fn decode_archived_marker(
    key: &StoreKey,
    sequence: u64,
    segment_id: &[u8; 16],
    ciphertext: Vec<u8>,
) -> std::io::Result<LedgerArchivedMarker> {
    if ciphertext.len() as u64 > MAX_LEDGER_ARCHIVED_MARKER_CIPHERTEXT {
        return Err(io_invalid(
            "evidence ledger archived marker exceeds its size bound",
        ));
    }
    let marker: LedgerArchivedMarker = open_record(
        key,
        ciphertext,
        &ledger_archived_marker_aad(sequence, segment_id),
        "evidence ledger archived marker",
    )?;
    if marker.format_version != FORMAT_VERSION
        || marker.sequence != sequence
        || &marker.segment_id != segment_id
        || marker.archived_file_count == 0
    {
        return Err(io_invalid(
            "authenticated evidence ledger archived marker is malformed",
        ));
    }
    Ok(marker)
}

fn read_tip_if_present(
    ledger: &PinnedLedgerDir,
    key: &StoreKey,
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
    namespace_pin: &NamespacePin,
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
                "refusing to retain changed ledger artifact {source_name:?}"
            )));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if entry_exists_at(&ledger.evidence, &retained)? {
                let actual =
                    read_bounded_regular_at(&ledger.evidence, &retained, expected.len() as u64)?;
                if actual != expected {
                    return Err(io_invalid(format!(
                        "retained ledger artifact {retained:?} differs from expected bytes"
                    )));
                }
                ledger.evidence.sync_all()?;
                fault::checkpoint(DurabilityEvent::DirectorySync, context)?;
                ledger.ledger.sync_all()?;
                fault::checkpoint(DurabilityEvent::DirectorySync, context)?;
                return ledger.verify(base_path, namespace_pin);
            }
            return Err(namespace_changed(format!(
                "ledger artifact {source_name:?} disappeared before retention"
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
                "retained ledger artifact {retained:?} differs from expected bytes"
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
                        "retained ledger artifact {candidate:?} differs from expected bytes"
                    )));
                }
            } else {
                duplicate = Some(candidate);
                break;
            }
        }
        duplicate.ok_or_else(|| io_invalid("too many replayed ledger evidence names"))?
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
            "retained ledger artifact {target:?} changed immediately after move"
        )));
    }
    ledger.verify(base_path, namespace_pin)
}

fn retain_ledger_manifest_last(
    base_path: &Path,
    namespace_pin: &NamespacePin,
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
            "refusing to retain changed ledger manifest as durable evidence",
        ));
    }
    if entry_exists_at(&ledger.evidence, &durable)? {
        let actual = read_bounded_regular_at(&ledger.evidence, &durable, expected.len() as u64)?;
        if actual != expected {
            return Err(io_invalid(
                "durable ledger manifest evidence differs from expected bytes",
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
                        "durable ledger manifest evidence differs from expected bytes",
                    ));
                }
            }
            Err(error) => return Err(error),
        }
        fault::checkpoint(
            DurabilityEvent::Write,
            "create durable ledger manifest evidence link",
        )?;
    }
    #[cfg(unix)]
    {
        let durable_file = openat_nofollow(&ledger.evidence, &durable, libc::O_RDONLY, 0)?;
        durable_file.sync_all()?;
    }
    fault::checkpoint(
        DurabilityEvent::FileSync,
        "persist durable ledger manifest evidence",
    )?;
    ledger.evidence.sync_all()?;
    fault::checkpoint(
        DurabilityEvent::DirectorySync,
        "persist durable ledger manifest evidence name",
    )?;
    retain_ledger_file(
        base_path,
        namespace_pin,
        ledger,
        source_name,
        expected,
        evidence_stem,
        "retain committed ledger manifest last",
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
            "ledger tip or staged tip changed before publication",
        ));
    }
    if manifest.old_tip.is_some() {
        rename_exchange(tip_ready_path, &tip_path)?;
        fault::checkpoint(
            DurabilityEvent::Rename,
            "atomically exchange authenticated ledger tip",
        )?;
        ledger.ledger.sync_all()?;
        fault::checkpoint(
            DurabilityEvent::DirectorySync,
            "persist authenticated ledger tip",
        )?;
        Ok(true)
    } else {
        let retained_ready = match rename_noreplace(tip_ready_path, &tip_path) {
            Ok(()) => {
                fault::checkpoint(
                    DurabilityEvent::Rename,
                    "publish initial authenticated ledger tip",
                )?;
                false
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Err(e),
            Err(rename_err) => match fs::hard_link(tip_ready_path, &tip_path) {
                Ok(()) => {
                    fault::checkpoint(
                        DurabilityEvent::Rename,
                        "publish initial authenticated ledger tip",
                    )?;
                    true
                }
                Err(link_err) => {
                    return Err(std::io::Error::other(format!(
                        "cannot publish initial ledger tip without replacement (rename: {rename_err}; link: {link_err})"
                    )));
                }
            },
        };
        ledger.ledger.sync_all()?;
        fault::checkpoint(
            DurabilityEvent::DirectorySync,
            "persist initial authenticated ledger tip",
        )?;
        Ok(retained_ready)
    }
}

fn write_exclusive_ledger_file(
    dir_fd: &File,
    dir_path: &Path,
    name: &str,
    bytes: &[u8],
    context: &str,
) -> std::io::Result<()> {
    let path = dir_path.join(name);
    write_new_file(&path, bytes, context)?;
    // `write_new_file` already did Write + FileSync + DirectorySync on parent;
    // verify exact readback through the pinned directory descriptor.
    let readback = read_bounded_regular_at(dir_fd, OsStr::new(name), bytes.len() as u64)?;
    if readback != bytes {
        return Err(io_invalid(format!(
            "newly written ledger file {name:?} changed immediately after write"
        )));
    }
    Ok(())
}

/// Executes steps 12-13 of the ledger archive protocol idempotently for a
/// committed segment: moves every listed `normal-<tx>-*` file from
/// `<ns>/evidence/` into `<ns>/ledger/archive/seg-<seq>-<id>/` via
/// `renameat_noreplace` (verifying exact length and digest, never unlinking),
/// fsyncs the archive directory then `<ns>/evidence/`, and publishes the
/// authenticated `.archived.age` marker.
fn archive_segment_files_and_mark(
    objects: Objects,
    ledger: &PinnedLedgerDir,
    segment_ref: &LedgerSegmentRef,
    segment: &EvidenceLedgerSegment,
) -> std::io::Result<u64> {
    let Objects {
        base_path,
        key,
        pin: namespace_pin,
    } = objects;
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
                "existing evidence ledger archived marker disagrees with its segment",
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
                "ledger archive segment directory",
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
                            "evidence file {:?} changed before ledger archive move",
                            file.name
                        )));
                    }
                    #[cfg(unix)]
                    renameat_noreplace(&namespace_pin.evidence, os_name, &archive_seg_fd, os_name)?;
                    fault::checkpoint(DurabilityEvent::Rename, "archive folded evidence file")?;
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
                            "archived evidence file {:?} differs from authenticated ledger segment",
                            file.name
                        )));
                    }
                }
                (true, true) => {
                    return Err(io_invalid(format!(
                        "folded evidence file {:?} exists in both evidence and ledger archive; preserving both",
                        file.name
                    )));
                }
                (false, false) => {
                    return Err(io_invalid(format!(
                        "folded evidence file {:?} is missing from both evidence and ledger archive",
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
        "persist archived evidence files",
    )?;
    namespace_pin.evidence.sync_all()?;
    fault::checkpoint(
        DurabilityEvent::DirectorySync,
        "persist evidence directory after archive",
    )?;

    let marker = LedgerArchivedMarker {
        format_version: FORMAT_VERSION,
        sequence: segment_ref.sequence,
        segment_id: segment_ref.id,
        segment_digest: segment_ref.digest,
        archived_file_count: total_files,
    };
    let aad = ledger_archived_marker_aad(segment_ref.sequence, &segment_ref.id);
    let (marker_ciphertext, _) = seal_record(key, &marker, &aad)?;
    if marker_ciphertext.len() as u64 > MAX_LEDGER_ARCHIVED_MARKER_CIPHERTEXT {
        return Err(std::io::Error::from_raw_os_error(libc::EFBIG));
    }

    let mut stage_nonce = [0u8; 16];
    crate::crypto::fill_random(&mut stage_nonce);
    let stage_name = format!(
        "_z3-ledger-archived-{}-{}.ready",
        stem,
        to_hex(&stage_nonce)
    );
    let stage_path = ledger.ledger_path.join(&stage_name);
    write_new_file(
        &stage_path,
        &marker_ciphertext,
        "stage evidence ledger archived marker",
    )?;
    renameat_noreplace(
        &ledger.ledger,
        OsStr::new(&stage_name),
        &ledger.segments,
        OsStr::new(&marker_name),
    )?;
    fault::checkpoint(
        DurabilityEvent::Rename,
        "publish evidence ledger archived marker",
    )?;
    ledger.segments.sync_all()?;
    fault::checkpoint(
        DurabilityEvent::DirectorySync,
        "persist evidence ledger archived marker",
    )?;
    ledger.ledger.sync_all()?;
    fault::checkpoint(
        DurabilityEvent::DirectorySync,
        "persist ledger directory after archived marker",
    )?;
    ledger.verify(base_path, namespace_pin)?;
    Ok(total_files)
}

/// Publishes a new `EvidenceLedgerTip` (optionally with a newly written segment)
/// through the crash-safe `_ledger.manifest` + atomic exchange / no-replace +
/// manifest-last evidence retention protocol.
fn publish_ledger_tip_update(
    objects: Objects,
    ledger: &PinnedLedgerDir,
    old_tip_fp: Option<RecoveryFingerprint>,
    new_tip: &EvidenceLedgerTip,
    new_segment: Option<&LedgerSegmentRef>,
) -> std::io::Result<RecoveryFingerprint> {
    let Objects {
        base_path,
        key,
        pin: namespace_pin,
    } = objects;
    validate_ledger_tip(new_tip)?;
    let (tip_ciphertext, new_tip_fp) = seal_record(key, new_tip, LEDGER_TIP_AAD)?;
    if tip_ciphertext.len() as u64 > MAX_LEDGER_TIP_CIPHERTEXT {
        return Err(std::io::Error::from_raw_os_error(libc::EFBIG));
    }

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
        "stage authenticated ledger tip",
    )?;

    let manifest = LedgerWriteManifest {
        format_version: FORMAT_VERSION,
        transaction_id: tx_id,
        store_id: key.store_id,
        lineage_id: new_tip.lineage_id,
        old_tip: old_tip_fp.clone(),
        new_tip: new_tip_fp.clone(),
        new_tip_sequence: new_tip.tip_sequence,
        new_segment: new_segment.cloned(),
        tip_ready_name: tip_ready_name.clone(),
        manifest_ready_name: manifest_ready_name.clone(),
    };
    validate_ledger_manifest(&manifest)?;
    let (manifest_ciphertext, _) = seal_record(key, &manifest, LEDGER_MANIFEST_AAD)?;
    if manifest_ciphertext.len() as u64 > MAX_LEDGER_MANIFEST_CIPHERTEXT {
        return Err(std::io::Error::from_raw_os_error(libc::EFBIG));
    }
    write_new_file(
        &manifest_ready_path,
        &manifest_ciphertext,
        "stage authenticated ledger manifest",
    )?;

    // Re-verify identities and current tip before publishing intent.
    ledger.verify(base_path, namespace_pin)?;
    check_store_identity(base_path, key)?;
    if tip_fingerprint_in(ledger)? != old_tip_fp {
        return Err(io_invalid(
            "ledger tip changed before ledger manifest publication",
        ));
    }

    // Step 8: publish `_ledger.manifest` via no-replace + fsync `ledger/`.
    let retained_manifest_ready = match rename_noreplace(&manifest_ready_path, &manifest_path) {
        Ok(()) => {
            fault::checkpoint(
                DurabilityEvent::Rename,
                "publish authenticated ledger manifest",
            )?;
            false
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Err(e),
        Err(rename_err) => match fs::hard_link(&manifest_ready_path, &manifest_path) {
            Ok(()) => {
                fault::checkpoint(
                    DurabilityEvent::Rename,
                    "publish authenticated ledger manifest",
                )?;
                true
            }
            Err(link_err) => {
                return Err(std::io::Error::other(format!(
                    "cannot publish ledger manifest without replacement (rename: {rename_err}; link: {link_err})"
                )));
            }
        },
    };
    ledger.ledger.sync_all()?;
    fault::checkpoint(
        DurabilityEvent::DirectorySync,
        "persist authenticated ledger manifest",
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
            "retain published ledger manifest staging evidence",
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
            return Err(io_invalid("displaced ledger tip changed before retention"));
        }
        retain_ledger_file(
            base_path,
            namespace_pin,
            ledger,
            OsStr::new(&tip_ready_name),
            &displaced,
            &format!("{evidence_prefix}-tip"),
            "retain displaced authenticated ledger tip evidence",
        )?;
    }

    // Step 11: retain `_ledger.manifest` last.
    if tip_fingerprint_in(ledger)?.as_ref() != Some(&new_tip_fp) {
        return Err(io_invalid(
            "canonical ledger tip changed before manifest-last completion",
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
/// sitting in `<ns>/evidence/` can be folded during `--compact`.
fn collect_local_committed_generations(
    objects: Objects,
    current: &CommitState,
) -> std::io::Result<HashSet<ObjectRef>> {
    let mut committed = HashSet::new();
    let mut history = LocalHistory::new(objects, current.generation, current.link.clone());
    loop {
        if !committed.insert(history.reference) {
            return Err(io_invalid("committed generation chain contains a cycle"));
        }
        if !history.step_back()? {
            return Ok(committed);
        }
    }
}

/// Walks from one generation to the ones before it, also past checkpoints, as
/// far as this store still has them.
struct LocalHistory<'a> {
    objects: Objects<'a>,
    reference: ObjectRef,
    link: GenerationLink,
    /// Nothing before a checkpoint is needed, so garbage collection may have
    /// removed any of it. After a checkpoint every generation must be there.
    past_checkpoint: bool,
}

impl<'a> LocalHistory<'a> {
    fn new(objects: Objects<'a>, reference: ObjectRef, link: GenerationLink) -> Self {
        Self {
            objects,
            reference,
            link,
            past_checkpoint: false,
        }
    }

    /// Goes to the generation before this one; `false` if there is none left.
    fn step_back(&mut self) -> std::io::Result<bool> {
        let (reference, number) = match (&self.link.previous, &self.link.checkpoint) {
            (Some(previous), _) => (*previous, self.link.number.checked_sub(1)),
            (None, Some(checkpoint)) => {
                self.past_checkpoint = true;
                (checkpoint.prior_head, Some(checkpoint.prior_head_number))
            }
            (None, None) => return Ok(false),
        };
        if self.past_checkpoint && !self.objects.pin.object_exists(&reference)? {
            return Ok(false);
        }
        let link = self.objects.read_generation(reference)?.link;
        if Some(link.number) != number || link.lineage_id != self.link.lineage_id {
            return Err(io_invalid(
                "committed generation chain has inconsistent lineage metadata",
            ));
        }
        self.reference = reference;
        self.link = link;
        Ok(true)
    }
}

/// Scans `<ns>/evidence/` without cap enforcement and extracts all completed,
/// authenticated `normal-<tx>-*` transactions whose `new_generation` belongs to
/// `committed_generations` and whose number is not newer than `current`.
/// Fails closed if any entry in `<ns>/evidence/` is non-UTF-8, untrusted,
/// unexpected, or malformed.
fn collect_foldable_transactions(
    objects: Objects,
    current: &CommitState,
) -> std::io::Result<(Vec<FoldedTransactionRecord>, usize)> {
    let Objects {
        base_path,
        key,
        pin: namespace_pin,
    } = objects;
    let mut grouped: BTreeMap<[u8; 16], Vec<String>> = BTreeMap::new();
    let mut total_entries = 0usize;

    namespace_pin.for_each_evidence_entry_unbounded(base_path, |raw_name| {
        total_entries = total_entries.saturating_add(1);
        let Some(name) = raw_name.to_str() else {
            return Err(io_invalid("evidence directory contains a non-UTF-8 entry"));
        };
        if name.contains(".untrusted") || name.contains("-untrusted") {
            return Err(io_invalid(format!(
                "evidence directory contains untrusted artifact {name:?}; refusing to fold"
            )));
        }
        if is_exchange_probe_name(name) {
            return Ok(());
        }
        let Some(rest) = name.strip_prefix("normal-") else {
            return Err(io_invalid(format!(
                "evidence directory contains unexpected entry {name:?}; refusing to fold"
            )));
        };
        let tx_hex = rest
            .get(..32)
            .ok_or_else(|| io_invalid("evidence has a truncated transaction name"))?;
        let tx_id = from_hex::<16>(tx_hex)
            .ok_or_else(|| io_invalid("manifest evidence has an invalid transaction name"))?;
        let suffix = rest
            .get(32..)
            .ok_or_else(|| io_invalid("evidence has an invalid transaction name"))?;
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
                "evidence directory contains unexpected or conflicted transaction entry {name:?}"
            )));
        }
        grouped.entry(tx_id).or_default().push(name.to_string());
        Ok(())
    })?;

    if grouped.is_empty() {
        return Ok((Vec::new(), total_entries));
    }

    let committed = collect_local_committed_generations(objects, current)?;
    let mut records = Vec::new();

    for (tx_id, mut names) in grouped {
        names.sort();
        let tx_hex = to_hex(&tx_id);
        let durable_name = format!("normal-{tx_hex}-manifest.durable");
        let retained_name = format!("normal-{tx_hex}-manifest.retained");
        if !names.iter().any(|n| n == &durable_name) || !names.iter().any(|n| n == &retained_name) {
            return Err(io_invalid(format!(
                "evidence transaction {tx_hex} is missing its durable or retained manifest pair"
            )));
        }
        let durable_bytes =
            namespace_pin.read_evidence_file(OsStr::new(&durable_name), MAX_MANIFEST_CIPHERTEXT)?;
        let manifest_digest = digest_bytes(&durable_bytes);
        let manifest = decode_manifest(key, durable_bytes.clone())?;
        if manifest.transaction_id != tx_id || manifest.lineage_id != current.link.lineage_id {
            return Err(io_invalid(format!(
                "evidence transaction {tx_hex} has mismatched transaction or lineage binding"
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
                            "retained manifest evidence {name:?} differs from its durable anchor"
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
                let ready_manifest = decode_manifest(key, bytes.clone())?;
                if ready_manifest.transaction_id != tx_id {
                    return Err(io_invalid(format!(
                        "retained manifest-ready evidence {name:?} is bound to a different transaction"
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
                "completed update transaction {tx_hex} is missing its displaced root evidence"
            )));
        }

        // Only fold transactions on the committed lineage at or below current head.
        if manifest.generation_number <= current.number()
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
    objects: Objects,
    current: &CommitState,
) -> std::io::Result<(ObjectRef, u64)> {
    let origin = current.link.origin_or(current.generation);
    if origin == current.generation {
        return Ok((origin, current.number()));
    }
    Ok((origin, objects.read_generation(origin)?.link.number))
}

/// Folds completed `normal-<tx>-*` evidence from `<ns>/evidence/` into one or
/// more hash-chained, AEAD-authenticated ledger segments under `<ns>/ledger/`,
/// moves the folded files into `<ns>/ledger/archive/seg-*/` without unlinking,
/// and updates `_tip.age`.
pub(super) fn fold_completed_evidence(
    objects: Objects,
    current: &CommitState,
    mode: FoldMode,
) -> std::io::Result<FoldOutcome> {
    let Objects {
        base_path,
        key,
        pin: namespace_pin,
    } = objects;
    namespace_pin.verify(base_path)?;
    if backing_entry_exists(&base_path.join(WRITE_MANIFEST))? {
        return Err(io_invalid(
            "cannot fold evidence while _write.manifest is pending",
        ));
    }
    if ledger_exists(namespace_pin)? {
        let ledger_path = namespace_pin.namespace_path.join(LEDGER_DIRECTORY);
        if backing_entry_exists(&ledger_path.join(LEDGER_MANIFEST_FILE))? {
            return Err(io_invalid(
                "cannot fold evidence while _ledger.manifest is pending recovery",
            ));
        }
    }

    let (all_records, total_evidence_entries) = collect_foldable_transactions(objects, current)?;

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

    let (active_origin, active_origin_number) = active_origin_info(objects, current)?;

    if selected.is_empty() {
        // Check if we still need a tip-only update to change retained_prior_window
        // or active_origin.
        let need_tip_update = match &retained_window_override {
            None => false,
            Some(desired_window) => {
                if !ledger_exists(namespace_pin)? {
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
                if old_tip.lineage_id != current.link.lineage_id {
                    return Err(io_invalid(
                        "existing ledger tip belongs to a different lineage",
                    ));
                }
                let tip_sequence = old_tip
                    .tip_sequence
                    .checked_add(1)
                    .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EOVERFLOW))?;
                (
                    Some(old_fp),
                    EvidenceLedgerTip {
                        format_version: FORMAT_VERSION,
                        tip_sequence,
                        store_id: key.store_id,
                        lineage_id: current.link.lineage_id,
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
                    format_version: FORMAT_VERSION,
                    tip_sequence: 1,
                    store_id: key.store_id,
                    lineage_id: current.link.lineage_id,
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
        publish_ledger_tip_update(objects, &ledger, old_tip_fp, &new_tip, None)?;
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
        if tip.lineage_id != current.link.lineage_id {
            return Err(io_invalid(
                "existing ledger tip belongs to a different lineage",
            ));
        }
        // Refuse to append another segment if the tip segment was not completely archived.
        if let Some(tip_seg) = &tip.tip_segment {
            let marker = archived_marker_name(tip_seg.sequence, &tip_seg.id);
            if !entry_exists_at(&ledger.segments, OsStr::new(&marker))? {
                return Err(io_invalid(
                    "previous evidence ledger segment is not yet marked archived; recover first",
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
                format_version: FORMAT_VERSION,
                sequence: seg_seq,
                segment_id,
                store_id: key.store_id,
                lineage_id: current.link.lineage_id,
                previous_segment: prev_seg_ref.clone(),
                prior_chain_digest,
                min_generation_number: min_gen,
                max_generation_number: max_gen,
                transactions: slice,
            };
            let aad = ledger_segment_aad(seg_seq, &segment_id);
            let (ciphertext, _) = seal_record(key, &seg, &aad)?;
            if ciphertext.len() as u64 <= MAX_LEDGER_SEGMENT_CIPHERTEXT {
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
            "persist evidence ledger segment",
        )?;

        let retained_prior_window = match &retained_window_override {
            Some(override_val) => override_val.clone(),
            None => prev_window,
        };
        let new_tip = EvidenceLedgerTip {
            format_version: FORMAT_VERSION,
            tip_sequence: prev_tip_seq
                .checked_add(1)
                .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EOVERFLOW))?,
            store_id: key.store_id,
            lineage_id: current.link.lineage_id,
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
        let new_tip_fp =
            publish_ledger_tip_update(objects, &ledger, old_tip_fp, &new_tip, Some(&seg_ref))?;

        // Steps 12-13: move folded evidence files to archive & publish archived marker.
        let moved_files = archive_segment_files_and_mark(objects, &ledger, &seg_ref, &segment)?;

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
pub(super) fn recover_ledger(objects: Objects) -> std::io::Result<bool> {
    let Objects {
        base_path,
        key,
        pin: namespace_pin,
    } = objects;
    if !ledger_exists(namespace_pin)? {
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
            "authenticate ledger write intent",
        )?;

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
                    "staged ledger segment disagrees with authenticated ledger manifest",
                ));
            }
            let seg = decode_ledger_segment(key, seg_ref.sequence, &seg_ref.id, seg_bytes)?;
            if seg.lineage_id != manifest.lineage_id {
                return Err(io_invalid(
                    "staged ledger segment lineage disagrees with ledger manifest",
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
                    "staged ledger tip differs from authenticated ledger manifest",
                ));
            }
            let ready_tip = decode_ledger_tip(key, ready_bytes)?;
            if ready_tip.tip_sequence != manifest.new_tip_sequence
                || ready_tip.lineage_id != manifest.lineage_id
                || (manifest.new_segment.is_some() && ready_tip.tip_segment != manifest.new_segment)
            {
                return Err(io_invalid(
                    "staged ledger tip metadata differs from authenticated ledger manifest",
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
                        "displaced ledger tip staging file differs from authenticated manifest",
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
                        "retained displaced ledger tip differs from authenticated manifest",
                    ));
                }
            }
            present
        } else {
            return Err(io_invalid(
                "canonical ledger tip is neither the authenticated old nor new tip",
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
                    "displaced ledger tip changed before recovery retention",
                ));
            }
            retain_ledger_file(
                base_path,
                namespace_pin,
                &ledger,
                OsStr::new(&manifest.tip_ready_name),
                &displaced,
                &format!("{evidence_prefix}-tip"),
                "retain recovered displaced ledger tip evidence",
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
                "retain recovered duplicate ledger manifest staging evidence",
            )?;
        }

        if tip_fingerprint_in(&ledger)?.as_ref() != Some(&manifest.new_tip) {
            return Err(io_invalid(
                "canonical ledger tip changed before recovery manifest-last completion",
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
                    "committed ledger tip segment disagrees with tip digest during recovery",
                ));
            }
            let seg = decode_ledger_segment(key, tip_seg.sequence, &tip_seg.id, seg_bytes)?;
            archive_segment_files_and_mark(objects, &ledger, tip_seg, &seg)?;
            recovered = true;
        }
    }

    Ok(recovered)
}

pub(super) fn audit_ledger(objects: Objects) -> std::io::Result<Option<EvidenceLedgerTip>> {
    if !ledger_exists(objects.pin)? {
        return Ok(None);
    }
    let (tip, _) = audit_ledger_inner(objects, &mut None, false)?;
    Ok(tip)
}

pub(super) fn audit_ledger_for_gc(
    objects: Objects,
    budget: &mut gc::GcScanBudget,
) -> std::io::Result<(Option<EvidenceLedgerTip>, Vec<gc::FileIdentity>)> {
    if !ledger_exists(objects.pin)? {
        return Ok((None, Vec::new()));
    }
    audit_ledger_inner(objects, &mut Some(budget), true)
}

/// The size limit of a file that a fold stages in `ledger/`, or `None` for a
/// name that no fold writes.
fn staged_file_limit(name: &str) -> Option<u64> {
    if parse_ledger_ready_name(name, LEDGER_TIP_READY_PREFIX).is_some() {
        return Some(MAX_LEDGER_TIP_CIPHERTEXT);
    }
    if parse_ledger_ready_name(name, LEDGER_MANIFEST_READY_PREFIX).is_some() {
        return Some(MAX_LEDGER_MANIFEST_CIPHERTEXT);
    }
    let (stem, nonce) = name
        .strip_prefix("_z3-ledger-archived-")?
        .strip_suffix(".ready")?
        .rsplit_once('-')?;
    (parse_segment_stem(stem).is_some() && from_hex::<16>(nonce).is_some())
        .then_some(MAX_LEDGER_ARCHIVED_MARKER_CIPHERTEXT)
}

fn audit_ledger_inner(
    objects: Objects,
    budget: &mut Option<&mut gc::GcScanBudget>,
    collect_anchors: bool,
) -> std::io::Result<(Option<EvidenceLedgerTip>, Vec<gc::FileIdentity>)> {
    let Objects {
        base_path,
        key,
        pin,
    } = objects;
    pin.verify(base_path)?;
    let ns_path = &pin.namespace_path;
    let ledger_path = ns_path.join(LEDGER_DIRECTORY);
    let ledger_meta = fs::symlink_metadata(&ledger_path)?;
    if !ledger_meta.file_type().is_dir() || ledger_meta.file_type().is_symlink() {
        return Err(io_invalid("ledger path is not a real directory"));
    }

    let charge = |budget: &mut Option<&mut gc::GcScanBudget>, ctx: &str| -> std::io::Result<()> {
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
        charge(budget, "ledger directory inventory")?;
        top_entries.push(entry);
    }
    top_entries.sort_by_key(|e| e.file_name());
    for entry in top_entries {
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            return Err(io_invalid("ledger directory contains a non-UTF-8 entry"));
        };
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            return Err(io_invalid(format!(
                "ledger entry {name:?} is a symlink; preserving it"
            )));
        }
        match name.as_str() {
            LEDGER_SEGMENTS_DIRECTORY => {
                if !meta.file_type().is_dir() {
                    return Err(io_invalid("ledger segments path is not a directory"));
                }
                has_segments_dir = true;
            }
            LEDGER_ARCHIVE_DIRECTORY => {
                if !meta.file_type().is_dir() {
                    return Err(io_invalid("ledger archive path is not a directory"));
                }
                has_archive_dir = true;
            }
            LEDGER_EVIDENCE_DIRECTORY => {
                if !meta.file_type().is_dir() {
                    return Err(io_invalid("ledger evidence path is not a directory"));
                }
                has_evidence_dir = true;
            }
            LEDGER_MANIFEST_FILE => {
                return Err(io_invalid(
                    "evidence ledger manifest is pending; recover before continuing",
                ));
            }
            LEDGER_TIP_FILE => {
                let (id, bytes) = gc::file_identity(base_path, &path, MAX_LEDGER_TIP_CIPHERTEXT)?;
                let decoded = decode_ledger_tip(key, bytes)?;
                if collect_anchors {
                    anchors.push(id);
                }
                tip = Some(decoded);
            }
            _ => {
                let Some(max_len) = staged_file_limit(&name) else {
                    return Err(io_invalid(format!(
                        "ledger directory contains unexpected entry {name:?}; preserving it"
                    )));
                };
                // Without a ledger manifest nothing refers to a staged file.
                // It may be half written, so its content is not checked.
                let (id, _) = gc::file_identity(base_path, &path, max_len)?;
                if collect_anchors {
                    anchors.push(id);
                }
            }
        }
    }

    if tip.is_some() && (!has_segments_dir || !has_archive_dir || !has_evidence_dir) {
        return Err(io_invalid(
            "ledger tip exists without required segments/archive/evidence directories",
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
            charge(budget, "ledger segments inventory")?;
            seg_entries.push(entry);
        }
        seg_entries.sort_by_key(|e| e.file_name());
        for entry in seg_entries {
            let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                return Err(io_invalid(
                    "ledger segments directory contains a non-UTF-8 entry",
                ));
            };
            let path = entry.path();
            if let Some(stem) = name.strip_suffix(".archived.age") {
                let Some((_seq, _id)) = parse_segment_stem(stem) else {
                    return Err(io_invalid(format!(
                        "ledger segments directory contains malformed marker name {name:?}"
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
                        "ledger segments directory contains malformed segment name {name:?}"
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
                    "ledger segments directory contains unexpected entry {name:?}; preserving it"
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
                return Err(io_invalid("evidence ledger segment chain contains a cycle"));
            }
            let Some((_, _, seg_path)) = segment_files_by_stem.get(&stem) else {
                return Err(io_invalid(format!(
                    "committed ledger segment {stem}.age is missing"
                )));
            };
            let seg_bytes = read_bounded_regular(seg_path, MAX_LEDGER_SEGMENT_CIPHERTEXT)?;
            if seg_bytes.len() as u64 != seg_ref.ciphertext_len
                || digest_bytes(&seg_bytes) != seg_ref.digest
            {
                return Err(io_invalid(format!(
                    "committed ledger segment {stem}.age disagrees with its authenticated digest"
                )));
            }
            let segment = decode_ledger_segment(key, seg_ref.sequence, &seg_ref.id, seg_bytes)?;
            if segment.lineage_id != tip_val.lineage_id {
                return Err(io_invalid(format!(
                    "committed ledger segment {stem}.age belongs to a different lineage"
                )));
            }
            let recomputed_chain =
                compute_chain_digest(&segment.prior_chain_digest, &seg_ref.digest);
            if recomputed_chain != expected_chain_digest {
                return Err(io_invalid(format!(
                    "evidence ledger hash chain mismatch at segment {stem}"
                )));
            }

            // Require and authenticate `.archived.age` marker for every committed segment.
            let marker_path = ledger_path
                .join(LEDGER_SEGMENTS_DIRECTORY)
                .join(archived_marker_name(seg_ref.sequence, &seg_ref.id));
            if !backing_entry_exists(&marker_path)? {
                return Err(io_invalid(format!(
                    "committed ledger segment {stem} is missing its archived marker"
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
                    "ledger archived marker for {stem} disagrees with its segment"
                )));
            }

            // Check no archived file from this committed segment is duplicated in active evidence/.
            if !active_evidence_names.is_empty() {
                for tx in &segment.transactions {
                    for file in &tx.archived_files {
                        if active_evidence_names.contains(&file.name) {
                            return Err(io_invalid(format!(
                                "archived evidence file {:?} also exists in active evidence/; preserving both",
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
                    "archived evidence directory for ledger segment {stem} is missing: {e}"
                ))
            })?;
            if !archive_meta.file_type().is_dir() || archive_meta.file_type().is_symlink() {
                return Err(io_invalid(format!(
                    "ledger archive entry {stem} is not a real directory"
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
                "evidence ledger hash chain did not terminate at zero genesis digest",
            ));
        }
        if total_tx != tip_val.total_folded_transactions
            || max_gen != tip_val.folded_through_generation
        {
            return Err(io_invalid(
                "evidence ledger tip totals disagree with its authenticated segment chain",
            ));
        }
    }

    // Any marker without a committed segment fails closed.
    for stem in &marker_stems {
        if !committed_stems.contains(stem) {
            return Err(io_invalid(format!(
                "ledger archived marker {stem}.archived.age has no committed segment"
            )));
        }
    }

    // A segment that the chain does not name was written by an interrupted
    // fold. It may be incomplete and proves nothing, so it is left alone. If
    // files had already moved to its archive, the check below refuses.

    // 3. Audit `ledger/archive/` directory names.
    if has_archive_dir {
        let archive_dir = ledger_path.join(LEDGER_ARCHIVE_DIRECTORY);
        for entry in fs::read_dir(&archive_dir)? {
            let entry = entry?;
            charge(budget, "ledger archive directory inventory")?;
            let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                return Err(io_invalid(
                    "ledger archive directory contains a non-UTF-8 entry",
                ));
            };
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)?;
            if !meta.file_type().is_dir() || meta.file_type().is_symlink() {
                return Err(io_invalid(format!(
                    "ledger archive contains unexpected non-directory entry {name:?}; preserving it"
                )));
            }
            if parse_segment_stem(&name).is_none() {
                return Err(io_invalid(format!(
                    "ledger archive contains unexpected directory {name:?}; preserving it"
                )));
            }
            if !committed_stems.contains(&name) {
                // Pre-intent crash leftover archive directory MUST be empty.
                if fs::read_dir(&path)?.next().is_some() {
                    return Err(io_invalid(format!(
                        "uncommitted ledger archive directory {name:?} is non-empty; preserving it"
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
            charge(budget, "ledger evidence inventory")?;
            ev_entries.push(entry);
        }
        ev_entries.sort_by_key(|e| e.file_name());
        for entry in ev_entries {
            let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                return Err(io_invalid(
                    "ledger evidence directory contains a non-UTF-8 entry",
                ));
            };
            let Some((tx_id, kind, ext)) = parse_ledger_evidence_name(&name) else {
                return Err(io_invalid(format!(
                    "ledger evidence directory contains unexpected entry {name:?}; preserving it"
                )));
            };
            let path = entry.path();
            match kind {
                "tip" => {
                    let (id, bytes) =
                        gc::file_identity(base_path, &path, MAX_LEDGER_TIP_CIPHERTEXT)?;
                    decode_ledger_tip(key, bytes)?;
                    if collect_anchors {
                        anchors.push(id);
                    }
                }
                "manifest-ready" => {
                    let (id, bytes) =
                        gc::file_identity(base_path, &path, MAX_LEDGER_MANIFEST_CIPHERTEXT)?;
                    let manifest = decode_ledger_manifest(key, bytes)?;
                    if manifest.transaction_id != tx_id {
                        return Err(io_invalid(format!(
                            "retained ledger manifest-ready {name:?} has mismatched binding"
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
                    if manifest.transaction_id != tx_id {
                        return Err(io_invalid(format!(
                            "retained ledger manifest {name:?} has mismatched binding"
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
                                        "retained ledger manifest {name:?} has no readable durable anchor: {e}"
                                    ))
                                })?;
                        if bytes != durable_bytes {
                            return Err(io_invalid(format!(
                                "retained ledger manifest {name:?} differs from its durable anchor"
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

/// Refuses a window that starts above the generation a remote stopped at.
/// `check_behind_remotes` only counts generations, but the window also ends at
/// the compaction before.
fn check_window_covers_remotes(
    current_number: u64,
    window: &RetainedPriorWindow,
    synced_remotes: &[crate::remote::state::TrackedHead],
) -> std::io::Result<()> {
    for head in synced_remotes {
        let (remote_name, synced) = (&head.remote, head.synced.number);
        if synced < current_number && synced < window.floor_number {
            return Err(io_invalid(format!(
                "remote '{remote_name}' was last synced at generation {synced}, but after an earlier compaction this one can only keep generations from {} on; run 'zdrive remote push {remote_name}' first (or pass --allow-behind-remote)",
                window.floor_number
            )));
        }
    }
    Ok(())
}

fn walk_retention_floor(
    objects: Objects,
    head_ref: ObjectRef,
    head_number: u64,
    origin_number: u64,
    keep_generations: u64,
) -> std::io::Result<RetainedPriorWindow> {
    let steps = keep_generations
        .saturating_sub(1)
        .min(head_number.saturating_sub(origin_number));
    let mut current_ref = head_ref;
    let mut current_number = head_number;
    for _ in 0..steps {
        let record = objects.read_generation(current_ref)?.link;
        let Some(prev) = record.previous else {
            break;
        };
        current_ref = prev;
        current_number = record
            .number
            .checked_sub(1)
            .ok_or_else(|| io_invalid("generation number underflow during retention walk"))?;
    }
    // Verify the final floor generation record is readable and authentic.
    if objects.read_generation(current_ref)?.link.number != current_number {
        return Err(io_invalid(
            "retention floor generation number does not match lineage chain",
        ));
    }
    Ok(RetainedPriorWindow {
        head_generation: head_ref,
        head_number,
        floor_generation: current_ref,
        floor_number: current_number,
    })
}

/// Makes `current` an origin checkpoint unless it is one already, and returns
/// which of the generations before it stay available. Changes nothing if those
/// would not be enough for the next push to one of `synced_remotes`.
fn ensure_checkpoint(
    objects: Objects,
    current: CommitState,
    keep_generations: u64,
    synced_remotes: &[crate::remote::state::TrackedHead],
) -> std::io::Result<(CommitState, bool, Option<RetainedPriorWindow>)> {
    let existing = current.link.checkpoint.clone();
    let created = existing.is_none();
    let checkpoint = match existing {
        Some(checkpoint) => checkpoint,
        None => next_checkpoint(objects, &current)?,
    };
    let window = if keep_generations == 0 {
        None
    } else {
        if !objects.pin.object_exists(&checkpoint.prior_head)? {
            return Err(io_invalid(format!(
                "cannot retain {keep_generations} prior generations: prior head generation {} is no longer present in local objects",
                checkpoint.prior_head_number
            )));
        }
        let window = walk_retention_floor(
            objects,
            checkpoint.prior_head,
            checkpoint.prior_head_number,
            checkpoint.prior_origin_number,
            keep_generations,
        )?;
        check_window_covers_remotes(current.number(), &window, synced_remotes)?;
        Some(window)
    };
    if !created {
        return Ok((current, false, window));
    }
    let link = GenerationLink {
        number: current
            .number()
            .checked_add(1)
            .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EOVERFLOW))?,
        lineage_id: current.link.lineage_id,
        previous: None,
        origin: None,
        checkpoint: Some(checkpoint),
    };
    let index = objects.read_generation(current.generation)?.index;
    let reference = write_generation_record(objects, link.clone(), index)?;
    objects.pin.sync_pending_objects(
        objects.base_path,
        "sync origin checkpoint before publication",
    )?;
    let next = publish_prepared_generation(
        objects,
        Some(&current),
        PreparedGeneration {
            reference,
            link,
            pages: current.pages.clone(),
        },
        false,
        &mut IntentState::default(),
    )?;
    Ok((next, true, window))
}

/// Offline compaction (`--compact`):
/// 1. Recovers any interrupted ledger or normal-write transaction (with unbounded
///    evidence scan so stores exceeding `MAX_EVIDENCE_ENTRIES` can be rescued).
/// 2. Verifies no active unrestored GC quarantine exists and checks locally
///    tracked remote sync state unless `--evidence-only` or `--allow-behind-remote`.
/// 3. Phase 1 (unless `--evidence-only`): publishes an authenticated
///    `OriginCheckpoint` generation reusing the current index pages (skipped if
///    head is already an origin checkpoint).
/// 4. Phase 2: folds all completed `normal-<tx>-*` evidence into the hash-chained
///    authenticated evidence ledger and moves retired files into
///    `<ns>/ledger/archive/seg-*/` without unlinking.
pub(crate) fn compact(
    base_path: &Path,
    passphrase: &str,
    options: CompactOptions,
) -> Result<CompactReport, String> {
    if !platform_supports_atomic_exchange() {
        return Err(
            "compaction requires atomic exchange rename support available on macOS or Linux"
                .to_string(),
        );
    }
    if options.evidence_only && options.keep_generations > 0 {
        return Err("--evidence-only cannot be combined with --keep-generations".to_string());
    }
    crate::fs::ensure_no_head_siblings(base_path).map_err(|e| e.to_string())?;
    if !backing_entry_exists(&base_path.join(ROOT_FILE))
        .map_err(|e| format!("inspect root: {e}"))?
    {
        return Err("compaction requires an existing store (_root.age)".to_string());
    }
    let stored = load_key_file(base_path)?
        .ok_or_else(|| "compaction requires the store's _kdf.json".to_string())?;
    let key = stored
        .file
        .unlock(passphrase)
        .map_err(|error| error.to_string())?;

    let pin = NamespacePin::capture(base_path).map_err(|e| e.to_string())?;
    probe_atomic_exchange_with_pin(base_path, &pin).map_err(|e| e.to_string())?;
    let objects = Objects {
        base_path,
        key: &key,
        pin: &pin,
    };

    // Check no active unrestored GC quarantine exists before mutating lineage or ledger.
    gc::ensure_no_active_gc_for_compaction(objects).map_err(|e| e.to_string())?;

    // Recover any interrupted ledger or normal-write transaction using unbounded
    // evidence scan so an over-cap store can be rescued by `--compact`.
    recover_with_evidence_limit(objects, &mut Validation::default(), false)
        .map_err(|e| e.to_string())?;

    let (_, current) = load(objects).map_err(|e| e.to_string())?;

    // Remote-safety preflight (pure local read of XDG state; zero network calls).
    let synced_remotes = if options.evidence_only || options.allow_behind_remote {
        Vec::new()
    } else {
        let canonical = fs::canonicalize(base_path)
            .map_err(|e| format!("canonicalize store path for remote preflight: {e}"))?;
        crate::remote::state::synced_heads_for_store(&canonical)?
    };
    check_behind_remotes(current.number(), options.keep_generations, &synced_remotes)?;

    let (current, checkpoint_created, retained_prior_window) = if options.evidence_only {
        (current, false, None)
    } else {
        let (current, created, window) =
            ensure_checkpoint(objects, current, options.keep_generations, &synced_remotes)
                .map_err(|e| e.to_string())?;
        (current, created, Some(window))
    };

    // Phase 2: Fold all completed evidence transactions and persist the ledger tip.
    let fold = fold_completed_evidence(
        objects,
        &current,
        FoldMode::All {
            retained_prior_window,
        },
    )
    .map_err(|e| e.to_string())?;

    // Final verification: authenticate the resulting ledger tip and chain.
    let final_tip = audit_ledger(objects).map_err(|e| e.to_string())?;
    let (_, active_origin_generation) =
        active_origin_info(objects, &current).map_err(|e| e.to_string())?;

    Ok(CompactReport {
        checkpoint_created,
        head_generation: current.number(),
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
mod tests;
