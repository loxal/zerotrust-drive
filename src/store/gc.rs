// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! Evidence-aware, offline garbage collection for immutable objects.
//!
//! The collector never mutates the authenticated root or an immutable object.
//! A read-only preview authenticates every strong root and the complete object
//! graph first. An explicitly confirmed operation can then move only proven
//! unreachable objects into a plan-bound quarantine, and restore can return
//! them. The collector never deletes an object: current platforms provide no
//! race-free exclusive-mutation primitive for a physical reclaim.

use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::fd::{AsRawFd, FromRawFd};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

use super::graph::{NodeKind, index_pages};
use super::*;
use crate::crypto::load_key_file;
use crate::fs::backing_entry_exists;

const GC_DIRECTORY: &str = "gc";
const GC_QUARANTINE_DIRECTORY: &str = "quarantine";
const GC_PLAN_FILE: &str = "plan.age";
const GC_QUARANTINE_COMPLETE_FILE: &str = "quarantine.complete.age";
const GC_RESTORE_COMPLETE_FILE: &str = "restore.complete.age";
const GC_STAGE_PREFIX: &str = "gc-stage-";
const GC_STAGE_SUFFIX: &str = ".pending";
const GC_PLAN_AAD_PREFIX: &[u8] = b"zerotrust-drive\0v3\0gc-plan\0";
const GC_MARKER_AAD_PREFIX: &[u8] = b"zerotrust-drive\0v3\0gc-marker\0";
const GC_INVENTORY_DIGEST_PREFIX: &[u8] = b"zerotrust-drive\0v3\0gc-inventory\0";
const GC_PROTECTED_DIGEST_PREFIX: &[u8] = b"zerotrust-drive\0v3\0gc-protected\0";
const GC_UNIDENTIFIED_DIGEST_PREFIX: &[u8] = b"zerotrust-drive\0v3\0gc-unidentified\0";
const MAX_GC_PLAN_CIPHERTEXT: u64 = 64 * 1024 * 1024;
/// Maximum objects held in RAM per prefix-bucketed streaming pass.
const GC_SCAN_CHUNK_OBJECTS: usize = 65_536;
/// Maximum orphan candidates placed in one bounded GC plan so ciphertext stays well under 64 MiB.
const MAX_GC_PLAN_CANDIDATES: usize = 50_000;
/// Maximum unidentified object records embedded verbatim in one plan (remainder still covered by digest).
const MAX_GC_PLAN_UNIDENTIFIED_LISTED: usize = 50_000;
/// Maximum control and evidence entries one scan may enumerate.
const MAX_GC_SCAN_ENTRIES: usize = 250_000;

pub(super) struct GcScanBudget {
    consumed: usize,
    maximum: usize,
    enforce_objects: bool,
}

impl GcScanBudget {
    pub(super) fn production() -> Self {
        Self {
            consumed: 0,
            maximum: MAX_GC_SCAN_ENTRIES,
            enforce_objects: false,
        }
    }

    #[cfg(test)]
    pub(super) fn with_limit(maximum: usize) -> Self {
        Self {
            consumed: 0,
            maximum,
            enforce_objects: true,
        }
    }

    pub(super) fn charge(&mut self, context: &str) -> Result<(), String> {
        if self.consumed >= self.maximum {
            return Err(format!(
                "{context} exceeds the shared fail-closed GC scan limit of {} entries",
                self.maximum
            ));
        }
        self.consumed += 1;
        Ok(())
    }

    pub(super) fn charge_object(&mut self, context: &str) -> Result<(), String> {
        if !self.enforce_objects {
            return Ok(());
        }
        self.charge(context)
    }
}

#[cfg(test)]
mod gc_scan_chunk_override {
    use std::cell::Cell;

    thread_local! {
        static LIMIT: Cell<Option<usize>> = const { Cell::new(None) };
    }

    pub(super) struct Guard {
        previous: Option<usize>,
    }

    impl Guard {
        pub(super) fn set(limit: usize) -> Self {
            let previous = LIMIT.with(|cell| cell.replace(Some(limit)));
            Self { previous }
        }
    }

    impl Drop for Guard {
        fn drop(&mut self) {
            LIMIT.with(|cell| cell.set(self.previous));
        }
    }

    pub(super) fn current() -> Option<usize> {
        LIMIT.with(Cell::get)
    }
}

#[cfg(test)]
mod gc_plan_candidate_limit_override {
    use std::cell::Cell;

    thread_local! {
        static LIMIT: Cell<Option<usize>> = const { Cell::new(None) };
    }

    pub(super) struct Guard {
        previous: Option<usize>,
    }

    impl Guard {
        pub(super) fn set(limit: usize) -> Self {
            let previous = LIMIT.with(|cell| cell.replace(Some(limit)));
            Self { previous }
        }
    }

    impl Drop for Guard {
        fn drop(&mut self) {
            LIMIT.with(|cell| cell.set(self.previous));
        }
    }

    pub(super) fn current() -> Option<usize> {
        LIMIT.with(Cell::get)
    }
}

fn gc_scan_chunk_objects() -> usize {
    #[cfg(test)]
    if let Some(limit) = gc_scan_chunk_override::current() {
        return limit.max(1);
    }
    GC_SCAN_CHUNK_OBJECTS
}

fn gc_plan_candidate_limit() -> usize {
    #[cfg(test)]
    if let Some(limit) = gc_plan_candidate_limit_override::current() {
        return limit.max(1);
    }
    MAX_GC_PLAN_CANDIDATES
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GcControlKind {
    Plan,
    Quarantine,
    Restore,
}

impl GcControlKind {
    const ALL: [Self; 3] = [Self::Plan, Self::Quarantine, Self::Restore];

    fn token(self) -> &'static str {
        match self {
            Self::Plan => "plan",
            Self::Quarantine => "quarantine",
            Self::Restore => "restore",
        }
    }

    fn final_name(self) -> &'static str {
        match self {
            Self::Plan => GC_PLAN_FILE,
            Self::Quarantine => GC_QUARANTINE_COMPLETE_FILE,
            Self::Restore => GC_RESTORE_COMPLETE_FILE,
        }
    }

    fn maximum_ciphertext_len(self) -> u64 {
        match self {
            Self::Plan => MAX_GC_PLAN_CIPHERTEXT,
            Self::Quarantine | Self::Restore => MAX_METADATA_OBJECT + CIPHERTEXT_OVERHEAD,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct FileIdentity {
    pub(super) relative_path: String,
    pub(super) ciphertext_len: u64,
    pub(super) digest: [u8; 32],
}

wire_struct!(FileIdentity {
    relative_path: String,
    ciphertext_len: u64,
    digest: [u8; 32],
});

#[derive(Clone, Debug, PartialEq, Eq)]
struct ObjectIdentity {
    reference: ObjectRef,
    ciphertext_len: u64,
}

wire_struct!(ObjectIdentity {
    reference: ObjectRef,
    ciphertext_len: u64,
});

#[derive(Clone, Debug, PartialEq, Eq)]
struct InventoryDigestSummary {
    inventory_object_count: u64,
    inventory_digest: [u8; 32],
    protected_object_count: u64,
    protected_digest: [u8; 32],
    total_candidate_objects: u64,
    total_candidate_bytes: u64,
    preserved_unidentified_count: u64,
    preserved_unidentified_bytes: u64,
    preserved_unidentified_digest: [u8; 32],
}

wire_struct!(InventoryDigestSummary {
    inventory_object_count: u64,
    inventory_digest: [u8; 32],
    protected_object_count: u64,
    protected_digest: [u8; 32],
    total_candidate_objects: u64,
    total_candidate_bytes: u64,
    preserved_unidentified_count: u64,
    preserved_unidentified_bytes: u64,
    preserved_unidentified_digest: [u8; 32],
});

#[derive(Clone, Debug, PartialEq, Eq)]
struct GcPlanCore {
    format_version: u32,
    object_namespace: String,
    store_id: [u8; 16],
    anchors: Vec<FileIdentity>,
    /// Exact batch of candidates moved by this plan (up to `MAX_GC_PLAN_CANDIDATES`).
    candidates: Vec<ObjectIdentity>,
    preserved_unidentified: Vec<ObjectIdentity>,
    inventory_summary: InventoryDigestSummary,
}

wire_struct!(GcPlanCore {
    format_version: u32,
    object_namespace: String,
    store_id: [u8; 16],
    anchors: Vec<FileIdentity>,
    candidates: Vec<ObjectIdentity>,
    preserved_unidentified: Vec<ObjectIdentity>,
    inventory_summary: InventoryDigestSummary,
});

#[derive(Clone, Debug, PartialEq, Eq)]
struct GcPlan {
    plan_id: String,
    core: GcPlanCore,
}

wire_struct!(GcPlan {
    plan_id: String,
    core: GcPlanCore,
});

#[derive(Clone, Debug, PartialEq, Eq)]
struct GcMarker {
    format_version: u32,
    plan_id: String,
    operation: String,
}

wire_struct!(GcMarker {
    format_version: u32,
    plan_id: String,
    operation: String,
});

#[derive(Clone, Debug)]
pub(crate) struct GcPreview {
    pub(crate) plan_id: String,
    pub(crate) reachable_objects: usize,
    pub(crate) candidate_objects: usize,
    pub(crate) candidate_bytes: u64,
    pub(crate) total_candidate_objects: u64,
    pub(crate) total_candidate_bytes: u64,
    pub(crate) has_more_candidates: bool,
    pub(crate) candidate_names: Vec<String>,
    pub(crate) preserved_unidentified_objects: usize,
    pub(crate) preserved_unidentified_bytes: u64,
    pub(crate) preserved_unidentified_names: Vec<String>,
}

#[derive(Debug)]
struct Scan {
    plan: GcPlan,
    reachable_objects: usize,
}

struct LiveWalk {
    object_namespace: String,
    objects_dir: PathBuf,
    histogram: [usize; 256],
    anchors: Vec<FileIdentity>,
    expectations: HashMap<[u8; 16], (NodeKind, [u8; 32])>,
    protected: HashSet<[u8; 16]>,
    given_up: Option<GivenUpHistory>,
}

/// The generations that the newest compaction cut off.
#[derive(Clone, Copy)]
struct GivenUpHistory {
    lineage_id: [u8; 16],
    last_number: u64,
}

type BatchOrder = (u8, Reverse<u64>, [u8; 16]);

struct GraphWalker<'a> {
    objects: Objects<'a>,
    expectations: HashMap<[u8; 16], (NodeKind, [u8; 32])>,
    protected: HashSet<[u8; 16]>,
    validated_orphans: HashSet<[u8; 16]>,
    given_up: Option<GivenUpHistory>,
}

/// A referenced object that is not there, unlike one that is damaged or cannot
/// be read.
#[derive(Debug)]
struct MissingObject(String);

impl std::fmt::Display for MissingObject {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "authenticated graph references missing object {}",
            self.0
        )
    }
}

impl std::error::Error for MissingObject {}

pub(super) fn is_missing_object(error: &std::io::Error) -> bool {
    error.kind() == std::io::ErrorKind::NotFound
        || error
            .get_ref()
            .is_some_and(|inner| inner.is::<MissingObject>())
}

fn verify_object_file_regular(path: &Path) -> std::io::Result<()> {
    let metadata = fs::symlink_metadata(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                MissingObject(
                    path.file_name()
                        .and_then(|name| name.to_str())
                        .unwrap_or("<unknown>")
                        .to_owned(),
                ),
            )
        } else {
            error
        }
    })?;
    if !metadata.file_type().is_file() || metadata.file_type().is_symlink() {
        return Err(io_invalid(format!(
            "object {} is not a real regular file; preserving it",
            path.display()
        )));
    }
    #[cfg(unix)]
    if metadata.nlink() != 1 {
        return Err(io_invalid(format!(
            "object {} has {} hard links; preserving all possible conflict evidence",
            path.display(),
            metadata.nlink()
        )));
    }
    Ok(())
}

impl<'a> GraphWalker<'a> {
    fn new(objects: Objects<'a>) -> Self {
        Self {
            objects,
            expectations: HashMap::new(),
            protected: HashSet::new(),
            validated_orphans: HashSet::new(),
            given_up: None,
        }
    }

    fn expect(&mut self, reference: ObjectRef, expected: NodeKind) -> std::io::Result<()> {
        if let Some((prior_kind, prior_digest)) = self.expectations.get(&reference.id) {
            if *prior_kind != expected || *prior_digest != reference.digest {
                return Err(io_invalid(format!(
                    "object {} is referenced with conflicting kind, position, or digest expectations",
                    object_name(&reference.id)
                )));
            }
            return Ok(());
        }
        verify_object_file_regular(&object_path(self.objects.base_path, &reference))?;
        self.expectations
            .insert(reference.id, (expected, reference.digest));
        Ok(())
    }

    fn is_missing(&self, reference: &ObjectRef) -> std::io::Result<bool> {
        backing_entry_exists(&object_path(self.objects.base_path, reference)).map(|exists| !exists)
    }

    fn walk_live(&mut self, reference: ObjectRef, expected: NodeKind) -> std::io::Result<()> {
        self.walk(reference, expected, true)
    }

    fn walk_orphan(&mut self, reference: ObjectRef, expected: NodeKind) -> std::io::Result<()> {
        self.walk(reference, expected, false)
    }

    /// Levels only ever go down, so this cannot recurse deeply or in circles.
    fn walk(
        &mut self,
        reference: ObjectRef,
        expected: NodeKind,
        protect: bool,
    ) -> std::io::Result<()> {
        if expected == NodeKind::Generation {
            return self.walk_generation_chain_until(reference, protect, None);
        }
        self.expect(reference, expected)?;
        if self.protected.contains(&reference.id)
            || (!protect && self.validated_orphans.contains(&reference.id))
        {
            return Ok(());
        }
        let plaintext = self.objects.read(expected.object_kind(), &reference)?;
        for (child, kind) in expected.children(self.objects.key, reference, &plaintext)? {
            self.walk(child, kind, protect)?;
        }
        if protect {
            self.protected.insert(reference.id);
        } else {
            self.validated_orphans.insert(reference.id);
        }
        Ok(())
    }

    fn walk_generation_chain_until(
        &mut self,
        first: ObjectRef,
        protect: bool,
        stop_at: Option<(ObjectRef, u64)>,
    ) -> std::io::Result<()> {
        let mut current = first;
        let mut chain = Vec::new();
        let mut local = HashSet::new();
        let mut origins = HashSet::new();
        let mut reached_stop = false;
        loop {
            self.expect(current, NodeKind::Generation)?;
            if stop_at.is_none()
                && (self.protected.contains(&current.id)
                    || (!protect && self.validated_orphans.contains(&current.id)))
            {
                break;
            }
            if !local.insert(current.id) {
                return Err(io_invalid(format!(
                    "authenticated generation history contains a cycle at {}",
                    object_name(&current.id)
                )));
            }
            let generation = self.objects.read_generation(current)?;
            // While a retention window was kept, garbage collection may have
            // removed what was older than the window. What is left still
            // names it.
            let given_up = !protect
                && self.given_up.is_some_and(|history| {
                    generation.link.lineage_id == history.lineage_id
                        && generation.link.number <= history.last_number
                });
            for (page, kind) in index_pages(&generation) {
                if !(given_up && self.is_missing(&page)?) {
                    self.walk(page, kind, protect)?;
                }
            }
            let link = generation.link;

            if let Some(origin) = link.origin
                && !(given_up && self.is_missing(&origin)?)
            {
                self.expect(origin, NodeKind::Generation)?;
                origins.insert(origin.id);
                let origin = self.objects.read_generation(origin)?.link;
                if origin.lineage_id != link.lineage_id || origin.previous.is_some() {
                    return Err(io_invalid(
                        "authenticated generation names an invalid lineage origin",
                    ));
                }
            }

            chain.push(current.id);
            if let Some((floor_ref, floor_number)) = stop_at
                && current == floor_ref
            {
                if link.number != floor_number {
                    return Err(io_invalid(
                        "authenticated retention floor generation number disagrees with ledger tip",
                    ));
                }
                reached_stop = true;
                break;
            }
            let Some(previous) = link.previous else {
                // Terminates cleanly at generation 1 OR an OriginCheckpoint generation.
                break;
            };
            if given_up && self.is_missing(&previous)? {
                break;
            }
            self.expect(previous, NodeKind::Generation)?;
            let parent = self.objects.read_generation(previous)?.link;
            if parent.number.checked_add(1) != Some(link.number)
                || parent.lineage_id != link.lineage_id
                || link.origin != Some(parent.origin_or(previous))
            {
                return Err(io_invalid(
                    "authenticated generation history has inconsistent lineage metadata",
                ));
            }
            current = previous;
        }
        if stop_at.is_some() && !reached_stop {
            return Err(io_invalid(
                "authenticated retention window walk did not reach its declared floor generation",
            ));
        }
        if protect {
            self.protected.extend(chain);
            if reached_stop {
                // The generations in the window name their origin, which can
                // be older than the window. Its record stays, not its files.
                self.protected.extend(origins);
            }
        } else {
            self.validated_orphans.extend(chain);
        }
        Ok(())
    }

    /// Protects the generations between `window` and a newer checkpoint, which
    /// another computer made. A remote that the window was kept for needs them
    /// too. They end where this computer does not have one completely.
    fn protect_since_window(
        &mut self,
        window: &ledger::RetainedPriorWindow,
        checkpoint: &OriginCheckpoint,
    ) -> std::io::Result<()> {
        let mut reference = checkpoint.prior_head;
        for number in (window.head_number + 1..=checkpoint.prior_head_number).rev() {
            match self.walk_generation_chain_until(reference, true, Some((reference, number))) {
                Err(error) if is_missing_object(&error) => break,
                result => result?,
            }
            let link = self.objects.read_generation(reference)?.link;
            let prior_head = link.checkpoint.map(|checkpoint| checkpoint.prior_head);
            let Some(previous) = link.previous.or(prior_head) else {
                break;
            };
            reference = previous;
        }
        Ok(())
    }

    /// Sorts an orphan before everything it refers to: generations from new to
    /// old, then the index and the trees from the top down, then data.
    fn batch_order(
        &self,
        identity: &ObjectIdentity,
        kind: NodeKind,
    ) -> std::io::Result<BatchOrder> {
        let (class, height) = match kind {
            NodeKind::Generation => {
                let generation = self.objects.read_generation(identity.reference)?;
                (0, generation.link.number)
            }
            NodeKind::Index { level, .. } => (1, u64::from(level)),
            NodeKind::Tree { level } => (2, u64::from(level)),
            NodeKind::Data => (3, 0),
        };
        Ok((class, Reverse(height), identity.reference.id))
    }

    fn identify_orphan(&self, identity: &ObjectIdentity) -> std::io::Result<Option<NodeKind>> {
        let path = object_path(self.objects.base_path, &identity.reference);
        let ciphertext = read_bounded_regular(&path, MAX_OBJECT_CIPHERTEXT)?;
        if ciphertext.len() as u64 != identity.ciphertext_len
            || digest_bytes(&ciphertext) != identity.reference.digest
        {
            return Err(io_invalid(format!(
                "immutable object {} changed while being scanned",
                path.display()
            )));
        }
        for kind in [
            ObjectKind::Data,
            ObjectKind::Tree,
            ObjectKind::Index,
            ObjectKind::Generation,
        ] {
            // The kind is part of the encryption, so at most one can open it.
            if let Ok(plaintext) =
                decrypt_object_bytes(self.objects.key, kind, &identity.reference, &ciphertext)
            {
                return NodeKind::of_orphan(kind, &plaintext)
                    .map(Some)
                    .map_err(|error| {
                        io_invalid(format!(
                            "unreachable object {} is malformed; preserving it: {error}",
                            object_name(&identity.reference.id)
                        ))
                    });
            }
        }
        Ok(None)
    }
}

fn checked_relative(base_path: &Path, path: &Path) -> std::io::Result<String> {
    path.strip_prefix(base_path)
        .ok()
        .and_then(Path::to_str)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .ok_or_else(|| io_invalid("GC evidence path is not canonical UTF-8 below the drive"))
}

pub(super) fn file_identity(
    base_path: &Path,
    path: &Path,
    max_len: u64,
) -> std::io::Result<(FileIdentity, Vec<u8>)> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_file() || metadata.file_type().is_symlink() {
        return Err(io_invalid(format!(
            "GC evidence {} is not a real regular file",
            path.display()
        )));
    }
    let bytes = read_bounded_regular(path, max_len)?;
    Ok((
        FileIdentity {
            relative_path: checked_relative(base_path, path)?,
            ciphertext_len: bytes.len() as u64,
            digest: digest_bytes(&bytes),
        },
        bytes,
    ))
}

fn parse_canonical_object_filename(name: &str) -> std::io::Result<[u8; 16]> {
    let id_hex = name.strip_suffix(OBJECT_SUFFIX).ok_or_else(|| {
        io_invalid(format!(
            "objects directory contains unexpected entry {name:?}; preserving it"
        ))
    })?;
    from_hex::<16>(id_hex).ok_or_else(|| {
        io_invalid(format!(
            "objects directory contains noncanonical object name {name:?}; preserving it"
        ))
    })
}

fn read_object_identity_at(path: &Path, id: [u8; 16]) -> std::io::Result<ObjectIdentity> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_file() || metadata.file_type().is_symlink() {
        return Err(io_invalid(format!(
            "object {} is not a real regular file; preserving it",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        if metadata.nlink() != 1 {
            return Err(io_invalid(format!(
                "object {} has {} hard links; preserving all possible conflict evidence",
                path.display(),
                metadata.nlink()
            )));
        }
    }
    let ciphertext = read_bounded_regular(path, MAX_OBJECT_CIPHERTEXT)?;
    Ok(ObjectIdentity {
        reference: ObjectRef {
            id,
            digest: digest_bytes(&ciphertext),
        },
        ciphertext_len: ciphertext.len() as u64,
    })
}

fn update_digest_stream(hasher: &mut Blake2s256, identity: &ObjectIdentity) {
    hasher.update(identity.reference.id);
    hasher.update(identity.reference.digest);
    hasher.update(identity.ciphertext_len.to_le_bytes());
}

fn build_bucket_ranges(histogram: &[usize; 256], chunk_limit: usize) -> Vec<(u128, u128, usize)> {
    let mut ranges = Vec::new();
    let mut start_byte = 0usize;
    let mut current_count = 0usize;
    for (byte, &count) in histogram.iter().enumerate() {
        if count == 0 {
            continue;
        }
        if current_count > 0 && current_count.saturating_add(count) > chunk_limit {
            let lo = (start_byte as u128) << 120;
            let hi = (((byte - 1) as u128) << 120) | ((1u128 << 120) - 1);
            ranges.push((lo, hi, current_count));
            start_byte = byte;
            current_count = count;
        } else {
            current_count = current_count.saturating_add(count);
        }
    }
    let lo = (start_byte as u128) << 120;
    ranges.push((lo, u128::MAX, current_count));
    ranges
}

/// Streams all immutable objects in `objects_dir` (and optionally
/// `quarantine_dir`, rejecting any ID appearing in both) in strictly ascending
/// `[u8; 16]` order while holding at most `chunk_limit` objects in RAM at once.
fn for_each_object_streaming(
    objects_dir: &Path,
    quarantine_dir: Option<&Path>,
    histogram: &[usize; 256],
    chunk_limit: usize,
    mut visit: impl FnMut(ObjectIdentity, bool) -> std::io::Result<()>,
) -> std::io::Result<()> {
    let initial = build_bucket_ranges(histogram, chunk_limit);
    // Push in reverse order so popping from the stack visits strictly ascending ranges.
    let mut stack: Vec<(u128, u128, Option<usize>)> = initial
        .into_iter()
        .rev()
        .map(|(lo, hi, count)| (lo, hi, Some(count)))
        .collect();

    while let Some((lo, hi, est_count)) = stack.pop() {
        if est_count.is_some_and(|c| c > chunk_limit) && lo < hi {
            let mid = lo + (hi - lo) / 2;
            stack.push((mid + 1, hi, None));
            stack.push((lo, mid, None));
            continue;
        }
        let mut bucket: BTreeMap<[u8; 16], (ObjectIdentity, bool)> = BTreeMap::new();
        let mut overflow = false;

        'scan: for (dir, is_quarantine) in std::iter::once((objects_dir, false))
            .chain(quarantine_dir.into_iter().map(|q| (q, true)))
        {
            for entry in fs::read_dir(dir)? {
                let entry = entry?;
                let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                    return Err(io_invalid(
                        "objects directory contains a non-UTF-8 entry; preserving it",
                    ));
                };
                let id = parse_canonical_object_filename(&name)?;
                let value = u128::from_be_bytes(id);
                if value < lo || value > hi {
                    continue;
                }
                if bucket.len() >= chunk_limit && lo < hi {
                    overflow = true;
                    break 'scan;
                }
                let identity = read_object_identity_at(&entry.path(), id)?;
                if let Some((_, existing_is_quarantine)) =
                    bucket.insert(id, (identity, is_quarantine))
                {
                    if existing_is_quarantine != is_quarantine {
                        return Err(io_invalid(format!(
                            "planned GC object {} exists in source and quarantine; preserving both",
                            object_name(&id)
                        )));
                    }
                    return Err(io_invalid("duplicate immutable object identifier"));
                }
            }
        }

        if overflow {
            drop(bucket);
            let mid = lo + (hi - lo) / 2;
            stack.push((mid + 1, hi, None));
            stack.push((lo, mid, None));
            continue;
        }

        for (_id, (identity, is_quarantine)) in bucket {
            visit(identity, is_quarantine)?;
        }
    }
    Ok(())
}

/// Pass 0: validates the namespace directory and streams `<ns>/objects/`
/// names (zero file opens, O(1) RAM) to reject unexpected/non-UTF-8 names,
/// charge `budget.charge_object(...)`, and build a 256-bin prefix histogram.
fn validate_namespace_and_histogram(
    base_path: &Path,
    budget: &mut GcScanBudget,
) -> std::io::Result<(String, PathBuf, [usize; 256])> {
    let namespace = namespace_directory(base_path);
    let namespace_name = namespace
        .file_name()
        .and_then(|value| value.to_str())
        .ok_or_else(|| io_invalid("object namespace has a non-UTF-8 name"))?
        .to_string();
    for directory in [
        &namespace,
        &namespace.join(OBJECTS_DIRECTORY),
        &namespace.join(EVIDENCE_DIRECTORY),
    ] {
        let metadata = fs::symlink_metadata(directory)?;
        if !metadata.file_type().is_dir() || metadata.file_type().is_symlink() {
            return Err(io_invalid(format!(
                "{} is not a real backing directory",
                directory.display()
            )));
        }
    }
    for entry in fs::read_dir(&namespace)? {
        let entry = entry?;
        budget
            .charge("object-namespace inventory")
            .map_err(io_invalid)?;
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            return Err(io_invalid(
                "object namespace contains a non-UTF-8 conflict artifact",
            ));
        };
        if !matches!(
            name.as_str(),
            OBJECTS_DIRECTORY | EVIDENCE_DIRECTORY | GC_DIRECTORY | ledger::LEDGER_DIRECTORY
        ) {
            return Err(io_invalid(format!(
                "object namespace contains unexpected entry {name:?}; preserving it"
            )));
        }
    }

    let objects = namespace.join(OBJECTS_DIRECTORY);
    let mut histogram = [0usize; 256];
    for entry in fs::read_dir(&objects)? {
        let entry = entry?;
        budget
            .charge_object("immutable object inventory")
            .map_err(io_invalid)?;
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            return Err(io_invalid(
                "objects directory contains a non-UTF-8 entry; preserving it",
            ));
        };
        let id = parse_canonical_object_filename(&name)?;
        histogram[id[0] as usize] = histogram[id[0] as usize].saturating_add(1);
    }
    Ok((namespace_name, objects, histogram))
}

#[cfg(test)]
fn inventory_objects(
    base_path: &Path,
    budget: &mut GcScanBudget,
) -> std::io::Result<(String, BTreeMap<[u8; 16], ObjectIdentity>)> {
    let (namespace_name, objects, histogram) = validate_namespace_and_histogram(base_path, budget)?;
    let mut inventory = BTreeMap::new();
    for_each_object_streaming(
        &objects,
        None,
        &histogram,
        gc_scan_chunk_objects(),
        |id, _| {
            inventory.insert(id.reference.id, id);
            Ok(())
        },
    )?;
    Ok((namespace_name, inventory))
}

fn valid_transaction_name(name: &str, prefix: &str, suffix: &str) -> bool {
    name.strip_prefix(prefix)
        .and_then(|value| value.strip_suffix(suffix))
        .and_then(from_hex::<16>)
        .is_some()
}

fn push_manifest_roots(manifest: &WriteManifest, roots: &mut Vec<ObjectRef>) {
    roots.push(manifest.new_generation);
    roots.extend(manifest.previous_generation);
    roots.extend(manifest.origin_generation);
}

fn scan_staging_roots(
    base_path: &Path,
    key: &StoreKey,
    budget: &mut GcScanBudget,
    anchors: &mut Vec<FileIdentity>,
    generation_roots: &mut Vec<ObjectRef>,
) -> std::io::Result<()> {
    for entry in fs::read_dir(base_path)? {
        let entry = entry?;
        budget
            .charge("top-level ready-control inventory")
            .map_err(io_invalid)?;
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            return Err(io_invalid(
                "backing directory contains non-UTF-8 conflict evidence",
            ));
        };
        let root_ready = valid_transaction_name(&name, ROOT_READY_PREFIX, ".ready");
        let manifest_ready = valid_transaction_name(&name, MANIFEST_READY_PREFIX, ".ready");
        if root_ready {
            let (identity, ciphertext) =
                file_identity(base_path, &entry.path(), MAX_ROOT_CIPHERTEXT)?;
            anchors.push(identity);
            generation_roots.push(decode_root(key, ciphertext)?);
        } else if manifest_ready {
            let (identity, ciphertext) =
                file_identity(base_path, &entry.path(), MAX_MANIFEST_CIPHERTEXT)?;
            anchors.push(identity);
            let manifest = decode_manifest(key, ciphertext)?;
            push_manifest_roots(&manifest, generation_roots);
        } else if name.starts_with(ROOT_READY_PREFIX) || name.starts_with(MANIFEST_READY_PREFIX) {
            return Err(io_invalid(format!(
                "unsupported or conflicted staging evidence {name:?}; preserving it"
            )));
        }
    }
    Ok(())
}

fn numbered_suffix(value: &str, prefix: &str) -> bool {
    value.strip_prefix(prefix).is_some_and(|number| {
        !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit())
    })
}

fn evidence_kind(name: &str) -> Option<&'static str> {
    let rest = name.strip_prefix("normal-")?;
    let transaction = rest.get(..32)?;
    from_hex::<16>(transaction)?;
    let suffix = rest.get(32..)?;
    let valid_retained = |value: &str| value == "retained" || numbered_suffix(value, "retained-");
    if suffix
        .strip_prefix("-manifest.")
        .is_some_and(|value| value == "durable" || valid_retained(value))
        || suffix
            .strip_prefix("-manifest-ready.")
            .is_some_and(valid_retained)
    {
        Some("manifest")
    } else if suffix.strip_prefix("-root.").is_some_and(valid_retained) {
        Some("root")
    } else {
        None
    }
}

fn scan_evidence_roots(
    base_path: &Path,
    key: &StoreKey,
    budget: &mut GcScanBudget,
    anchors: &mut Vec<FileIdentity>,
    generation_roots: &mut Vec<ObjectRef>,
) -> std::io::Result<()> {
    let evidence = namespace_directory(base_path).join(EVIDENCE_DIRECTORY);
    for entry in fs::read_dir(&evidence)? {
        let entry = entry?;
        budget
            .charge("normal-write evidence inventory")
            .map_err(io_invalid)?;
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            return Err(io_invalid(
                "evidence directory contains a non-UTF-8 entry; preserving it",
            ));
        };
        if name.contains(".untrusted") || name.contains("-untrusted") {
            return Err(io_invalid(format!(
                "evidence contains untrusted artifact {name:?}; preserving every object"
            )));
        }
        if is_exchange_probe_name(&name) {
            continue;
        }
        let Some(kind) = evidence_kind(&name) else {
            return Err(io_invalid(format!(
                "evidence contains unsupported or conflicted artifact {name:?}; preserving every object"
            )));
        };
        let max_len = if kind == "root" {
            MAX_ROOT_CIPHERTEXT
        } else {
            MAX_MANIFEST_CIPHERTEXT
        };
        let (identity, ciphertext) = file_identity(base_path, &entry.path(), max_len)?;
        anchors.push(identity);
        if kind == "root" {
            generation_roots.push(decode_root(key, ciphertext)?);
        } else {
            let rest = name
                .strip_prefix("normal-")
                .ok_or_else(|| io_invalid("manifest evidence has an invalid name"))?;
            let transaction_hex = rest
                .get(..32)
                .ok_or_else(|| io_invalid("manifest evidence has a truncated name"))?;
            let transaction_id = from_hex::<16>(transaction_hex)
                .ok_or_else(|| io_invalid("manifest evidence has an invalid transaction"))?;
            let manifest = decode_manifest(key, ciphertext.clone())?;
            if manifest.transaction_id != transaction_id {
                return Err(io_invalid(format!(
                    "retained manifest evidence {} is bound to a different transaction",
                    entry.path().display()
                )));
            }
            if let Some(retained) = name
                .strip_prefix(&format!("normal-{transaction_hex}-manifest."))
                .filter(|suffix| *suffix != "durable")
            {
                debug_assert!(retained == "retained" || numbered_suffix(retained, "retained-"));
                let durable = evidence.join(format!("normal-{transaction_hex}-manifest.durable"));
                let durable_ciphertext = read_bounded_regular(&durable, MAX_MANIFEST_CIPHERTEXT)
                    .map_err(|error| {
                        io_invalid(format!(
                            "retained manifest evidence {} has no readable durable anchor: {error}",
                            entry.path().display()
                        ))
                    })?;
                if ciphertext != durable_ciphertext {
                    return Err(io_invalid(format!(
                        "retained manifest evidence {} differs from its durable transaction anchor",
                        entry.path().display()
                    )));
                }
            }
            push_manifest_roots(&manifest, generation_roots);
        }
    }
    Ok(())
}

fn plan_id(core: &GcPlanCore) -> String {
    to_hex(&digest_bytes(&wire::to_bytes(core)))
}

fn ensure_plan_fits(plan: &GcPlan) -> std::io::Result<()> {
    if wire::to_bytes(plan).len() as u64 > MAX_GC_PLAN_CIPHERTEXT - CIPHERTEXT_OVERHEAD {
        return Err(std::io::Error::from_raw_os_error(libc::EFBIG));
    }
    Ok(())
}

fn collect_live_walk(
    objects: Objects<'_>,
    resume_plan_id: Option<&str>,
) -> std::io::Result<LiveWalk> {
    collect_live_walk_with_budget(objects, resume_plan_id, &mut GcScanBudget::production())
}

fn collect_live_walk_with_budget(
    objects: Objects<'_>,
    resume_plan_id: Option<&str>,
    scan_budget: &mut GcScanBudget,
) -> std::io::Result<LiveWalk> {
    let Objects { base_path, key, .. } = objects;
    if backing_entry_exists(&base_path.join(WRITE_MANIFEST))? {
        return Err(io_invalid(
            "an authenticated normal-write manifest is pending; recover it before GC",
        ));
    }
    let (object_namespace, objects_dir, histogram) =
        validate_namespace_and_histogram(base_path, scan_budget)?;
    let (ledger_tip, ledger_anchors) = ledger::audit_ledger_for_gc(objects, scan_budget)?;

    let mut anchors = Vec::new();
    let mut generation_roots = Vec::new();

    anchors.extend(ledger_anchors);

    let root_path = base_path.join(ROOT_FILE);
    let (root_identity, root_ciphertext) =
        file_identity(base_path, &root_path, MAX_ROOT_CIPHERTEXT)?;
    anchors.push(root_identity);
    generation_roots.push(decode_root(key, root_ciphertext)?);
    let (_, current) = load(objects)?;
    scan_staging_roots(
        base_path,
        key,
        scan_budget,
        &mut anchors,
        &mut generation_roots,
    )?;
    scan_evidence_roots(
        base_path,
        key,
        scan_budget,
        &mut anchors,
        &mut generation_roots,
    )?;
    anchors.extend(audit_gc_operations_with_budget(
        base_path,
        key,
        resume_plan_id,
        scan_budget,
    )?);

    anchors.sort_by(|left, right| left.relative_path.cmp(&right.relative_path));
    if anchors
        .windows(2)
        .any(|pair| pair[0].relative_path == pair[1].relative_path)
    {
        return Err(io_invalid("duplicate GC anchor path"));
    }

    let checkpoint = active_origin_checkpoint(objects, &current)?;
    let given_up = checkpoint.as_ref().map(|checkpoint| GivenUpHistory {
        lineage_id: current.link.lineage_id,
        last_number: checkpoint.prior_head_number,
    });

    let mut walker = GraphWalker::new(objects);
    for generation in generation_roots {
        walker.walk_live(generation, NodeKind::Generation)?;
    }
    // The window need not end at the newest checkpoint: a compaction may have
    // stopped before it, and another computer may have compacted since.
    if let Some(tip) = ledger_tip {
        if tip.lineage_id != current.link.lineage_id {
            return Err(io_invalid(
                "evidence ledger tip lineage disagrees with canonical store root",
            ));
        }
        if let Some(window) = tip.retained_prior_window {
            walker.walk_generation_chain_until(
                window.head_generation,
                true,
                Some((window.floor_generation, window.floor_number)),
            )?;
            if let Some(checkpoint) = &checkpoint {
                walker.protect_since_window(&window, checkpoint)?;
            }
        }
    }

    let expectations = std::mem::take(&mut walker.expectations);
    let protected = std::mem::take(&mut walker.protected);
    drop(walker);
    Ok(LiveWalk {
        object_namespace,
        objects_dir,
        histogram,
        anchors,
        expectations,
        protected,
        given_up,
    })
}

/// Fails if anything that a generation in `window` needs is missing.
pub(super) fn require_complete_window(
    objects: Objects<'_>,
    window: &ledger::RetainedPriorWindow,
) -> std::io::Result<()> {
    GraphWalker::new(objects).walk_generation_chain_until(
        window.head_generation,
        true,
        Some((window.floor_generation, window.floor_number)),
    )
}

fn scan_with_context(objects: Objects<'_>, resume_plan_id: Option<&str>) -> std::io::Result<Scan> {
    let LiveWalk {
        object_namespace,
        objects_dir,
        histogram,
        anchors,
        expectations,
        protected,
        given_up,
    } = collect_live_walk(objects, resume_plan_id)?;
    let mut walker = GraphWalker::new(objects);
    walker.expectations = expectations;
    walker.protected = protected;
    walker.given_up = given_up;

    let mut inventory_hasher = Blake2s256::new();
    inventory_hasher.update(GC_INVENTORY_DIGEST_PREFIX);
    let mut protected_hasher = Blake2s256::new();
    protected_hasher.update(GC_PROTECTED_DIGEST_PREFIX);
    let mut unidentified_hasher = Blake2s256::new();
    unidentified_hasher.update(GC_UNIDENTIFIED_DIGEST_PREFIX);

    let mut inventory_object_count = 0u64;
    let mut protected_object_count = 0u64;
    let mut total_candidate_objects = 0u64;
    let mut total_candidate_bytes = 0u64;
    let mut preserved_unidentified_count = 0u64;
    let mut preserved_unidentified_bytes = 0u64;

    let candidate_cap = gc_plan_candidate_limit();
    // A plan that takes an object also takes every orphan that refers to it.
    // The orphans left for the next plan are therefore still complete.
    let mut batch = BTreeMap::new();
    let mut preserved_unidentified = Vec::new();

    for_each_object_streaming(
        &objects_dir,
        None,
        &histogram,
        gc_scan_chunk_objects(),
        |identity, _| {
            update_digest_stream(&mut inventory_hasher, &identity);
            inventory_object_count = inventory_object_count
                .checked_add(1)
                .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EOVERFLOW))?;

            if walker.protected.contains(&identity.reference.id) {
                let expected_digest = walker
                    .expectations
                    .get(&identity.reference.id)
                    .map(|(_, d)| *d)
                    .ok_or_else(|| {
                        io_invalid("protected object is missing its authenticated expectation")
                    })?;
                if expected_digest != identity.reference.digest {
                    return Err(io_invalid(format!(
                        "protected object {} changed during GC scan",
                        object_name(&identity.reference.id)
                    )));
                }
                update_digest_stream(&mut protected_hasher, &identity);
                protected_object_count = protected_object_count
                    .checked_add(1)
                    .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EOVERFLOW))?;
            } else {
                match walker.identify_orphan(&identity)? {
                    Some(expected) => {
                        walker.walk_orphan(identity.reference, expected)?;
                        total_candidate_objects = total_candidate_objects
                            .checked_add(1)
                            .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EOVERFLOW))?;
                        total_candidate_bytes = total_candidate_bytes
                            .checked_add(identity.ciphertext_len)
                            .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EOVERFLOW))?;
                        batch.insert(walker.batch_order(&identity, expected)?, identity);
                        if batch.len() > candidate_cap {
                            batch.pop_last();
                        }
                    }
                    None => {
                        update_digest_stream(&mut unidentified_hasher, &identity);
                        preserved_unidentified_count = preserved_unidentified_count
                            .checked_add(1)
                            .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EOVERFLOW))?;
                        preserved_unidentified_bytes = preserved_unidentified_bytes
                            .checked_add(identity.ciphertext_len)
                            .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EOVERFLOW))?;
                        if preserved_unidentified.len() < MAX_GC_PLAN_UNIDENTIFIED_LISTED {
                            preserved_unidentified.push(identity);
                        }
                    }
                }
            }
            Ok(())
        },
    )?;

    if protected_object_count != walker.protected.len() as u64 {
        return Err(io_invalid(
            "protected object disappeared between graph walk and streaming inventory",
        ));
    }

    let mut candidates: Vec<ObjectIdentity> = batch.into_values().collect();
    candidates.sort_by_key(|candidate| candidate.reference.id);

    let reachable_objects = walker.protected.len();
    drop(walker);

    let summary = InventoryDigestSummary {
        inventory_object_count,
        inventory_digest: inventory_hasher.finalize().into(),
        protected_object_count,
        protected_digest: protected_hasher.finalize().into(),
        total_candidate_objects,
        total_candidate_bytes,
        preserved_unidentified_count,
        preserved_unidentified_bytes,
        preserved_unidentified_digest: unidentified_hasher.finalize().into(),
    };

    let core = GcPlanCore {
        format_version: FORMAT_VERSION,
        object_namespace,
        store_id: objects.key.store_id,
        anchors,
        candidates,
        preserved_unidentified,
        inventory_summary: summary,
    };
    let plan = GcPlan {
        plan_id: plan_id(&core),
        core,
    };
    ensure_plan_fits(&plan)?;
    Ok(Scan {
        plan,
        reachable_objects,
    })
}

fn scan(objects: Objects<'_>) -> std::io::Result<Scan> {
    scan_with_context(objects, None)
}

/// The key and the directories of a store that a command works on.
fn open_store(base_path: &Path, passphrase: &str) -> Result<(StoreKey, NamespacePin), String> {
    let stored = load_key_file(base_path)?
        .ok_or_else(|| "the store has no _kdf.json key file".to_string())?;
    let key = stored
        .file
        .unlock(passphrase)
        .map_err(|error| error.to_string())?;
    let pin = NamespacePin::capture(base_path)
        .map_err(|error| format!("open the store directories: {error}"))?;
    Ok((key, pin))
}

fn scan_for_command(base_path: &Path, passphrase: &str) -> Result<Scan, String> {
    crate::fs::ensure_no_head_siblings(base_path).map_err(|error| error.to_string())?;
    if !backing_entry_exists(&base_path.join(ROOT_FILE))
        .map_err(|error| format!("inspect the store root: {error}"))?
    {
        return Err("no store root exists; there is nothing to clean up".to_string());
    }
    let (key, pin) = open_store(base_path, passphrase)?;
    scan(Objects {
        base_path,
        key: &key,
        pin: &pin,
    })
    .map_err(|error| error.to_string())
}

fn preview_from_plan(plan: GcPlan) -> GcPreview {
    let names = |objects: &[ObjectIdentity]| -> Vec<String> {
        objects
            .iter()
            .map(|object| object_name(&object.reference.id))
            .collect()
    };
    let candidate_names = names(&plan.core.candidates);
    let preserved_unidentified_names = names(&plan.core.preserved_unidentified);
    let summary = plan.core.inventory_summary;
    GcPreview {
        plan_id: plan.plan_id,
        reachable_objects: summary.protected_object_count as usize,
        candidate_objects: candidate_names.len(),
        candidate_bytes: plan
            .core
            .candidates
            .iter()
            .map(|candidate| candidate.ciphertext_len)
            .sum(),
        total_candidate_objects: summary.total_candidate_objects,
        total_candidate_bytes: summary.total_candidate_bytes,
        has_more_candidates: summary.total_candidate_objects > candidate_names.len() as u64,
        candidate_names,
        preserved_unidentified_objects: summary.preserved_unidentified_count as usize,
        preserved_unidentified_bytes: summary.preserved_unidentified_bytes,
        preserved_unidentified_names,
    }
}

fn preview_from_scan(scan: Scan) -> GcPreview {
    let mut preview = preview_from_plan(scan.plan);
    preview.reachable_objects = scan.reachable_objects;
    preview
}

pub(crate) fn gc_preview(base_path: &Path, passphrase: &str) -> Result<GcPreview, String> {
    scan_for_command(base_path, passphrase).map(preview_from_scan)
}

fn validate_plan_id(value: &str) -> std::io::Result<()> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(io_invalid(
            "GC plan ID must be 64 lowercase hexadecimal digits",
        ));
    }
    Ok(())
}

struct OperationPaths {
    objects: PathBuf,
    gc_root: PathBuf,
    operation: PathBuf,
    quarantine: PathBuf,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GcOperationPhase {
    Incomplete,
    Quarantined,
    Restored,
}

fn operation_paths(base_path: &Path, id: &str) -> std::io::Result<OperationPaths> {
    validate_plan_id(id)?;
    let namespace = namespace_directory(base_path);
    let gc_root = namespace.join(GC_DIRECTORY);
    let operation = gc_root.join(id);
    Ok(OperationPaths {
        objects: namespace.join(OBJECTS_DIRECTORY),
        quarantine: operation.join(GC_QUARANTINE_DIRECTORY),
        gc_root,
        operation,
    })
}

fn control_stage_name(kind: GcControlKind, nonce: &[u8; 16]) -> String {
    format!(
        "{GC_STAGE_PREFIX}{}-{}{GC_STAGE_SUFFIX}",
        kind.token(),
        to_hex(nonce)
    )
}

fn parse_control_stage_name(name: &str) -> Option<GcControlKind> {
    for kind in GcControlKind::ALL {
        let prefix = format!("{GC_STAGE_PREFIX}{}-", kind.token());
        let nonce = name
            .strip_prefix(&prefix)
            .and_then(|value| value.strip_suffix(GC_STAGE_SUFFIX));
        if nonce.and_then(from_hex::<16>).is_some() {
            return Some(kind);
        }
    }
    None
}

fn control_stage_identity(
    base_path: &Path,
    path: &Path,
    kind: GcControlKind,
) -> std::io::Result<FileIdentity> {
    let before = fs::symlink_metadata(path)?;
    if !before.file_type().is_file()
        || before.file_type().is_symlink()
        || before.len() > kind.maximum_ciphertext_len()
    {
        return Err(io_invalid(format!(
            "staged GC {} control {} is not a bounded real regular file",
            kind.token(),
            path.display()
        )));
    }
    #[cfg(unix)]
    if before.nlink() != 1 {
        return Err(io_invalid(format!(
            "staged GC {} control {} has {} links; preserving every name",
            kind.token(),
            path.display(),
            before.nlink()
        )));
    }
    let bytes = read_bounded_regular(path, kind.maximum_ciphertext_len())?;
    let after = fs::symlink_metadata(path)?;
    if !after.file_type().is_file() || after.len() != before.len() {
        return Err(io_invalid(format!(
            "staged GC {} control {} changed while being inventoried",
            kind.token(),
            path.display()
        )));
    }
    #[cfg(unix)]
    if after.dev() != before.dev() || after.ino() != before.ino() || after.nlink() != 1 {
        return Err(io_invalid(format!(
            "staged GC {} control {} changed identity while being inventoried",
            kind.token(),
            path.display()
        )));
    }
    Ok(FileIdentity {
        relative_path: checked_relative(base_path, path)?,
        ciphertext_len: bytes.len() as u64,
        digest: digest_bytes(&bytes),
    })
}

fn plan_aad(id: &str) -> Vec<u8> {
    [GC_PLAN_AAD_PREFIX, id.as_bytes()].concat()
}

fn marker_aad(id: &str, operation: &str) -> Vec<u8> {
    [
        GC_MARKER_AAD_PREFIX,
        id.as_bytes(),
        b"\0",
        operation.as_bytes(),
    ]
    .concat()
}

fn validate_plan(key: &StoreKey, plan: &GcPlan, expected_id: &str) -> std::io::Result<()> {
    if plan.core.format_version != FORMAT_VERSION
        || plan.plan_id != expected_id
        || plan_id(&plan.core) != expected_id
    {
        return Err(io_invalid("authenticated GC plan is malformed"));
    }
    if plan.core.store_id != key.store_id {
        return Err(io_invalid("GC plan belongs to a different store"));
    }
    let summary = &plan.core.inventory_summary;
    let total = summary
        .protected_object_count
        .checked_add(summary.total_candidate_objects)
        .and_then(|v| v.checked_add(summary.preserved_unidentified_count));
    if total != Some(summary.inventory_object_count)
        || plan.core.candidates.len() as u64 > summary.total_candidate_objects
        || plan.core.preserved_unidentified.len() as u64 > summary.preserved_unidentified_count
    {
        return Err(io_invalid(
            "GC plan inventory summary counts are inconsistent",
        ));
    }
    let mut prior = None;
    let mut candidates = HashSet::new();
    for candidate in &plan.core.candidates {
        if prior.is_some_and(|id| id >= candidate.reference.id)
            || !candidates.insert(candidate.reference.id)
        {
            return Err(io_invalid("GC candidate inventory is not canonical"));
        }
        prior = Some(candidate.reference.id);
    }
    let mut prior = None;
    let mut preserved = HashSet::new();
    for object in &plan.core.preserved_unidentified {
        if prior.is_some_and(|id| id >= object.reference.id)
            || !preserved.insert(object.reference.id)
            || candidates.contains(&object.reference.id)
        {
            return Err(io_invalid(
                "GC preserved-unidentified inventory is not canonical",
            ));
        }
        prior = Some(object.reference.id);
    }
    Ok(())
}

fn read_gc_plan(base_path: &Path, key: &StoreKey, id: &str) -> std::io::Result<Option<GcPlan>> {
    let paths = operation_paths(base_path, id)?;
    let operation_directory = match open_real_directory(&paths.operation) {
        Ok(directory) => directory,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    verify_open_directory_path(
        &operation_directory,
        &paths.operation,
        "GC operation directory",
    )?;
    let plan = open_authenticated_plan(&operation_directory, key, id)?.map(|(plan, _file)| plan);
    verify_open_directory_path(
        &operation_directory,
        &paths.operation,
        "GC operation directory",
    )?;
    Ok(plan)
}

fn ensure_operation_directories(paths: &OperationPaths) -> std::io::Result<()> {
    let namespace = paths
        .gc_root
        .parent()
        .ok_or_else(|| io_invalid("GC root has no namespace parent"))?;
    ensure_directory(&paths.gc_root, namespace)?;
    ensure_directory(&paths.operation, &paths.gc_root)?;
    ensure_directory(&paths.quarantine, &paths.operation)?;
    for path in [&paths.gc_root, &paths.operation, &paths.quarantine] {
        let metadata = fs::symlink_metadata(path)?;
        if !metadata.file_type().is_dir() || metadata.file_type().is_symlink() {
            return Err(io_invalid(format!(
                "{} is not a real GC directory",
                path.display()
            )));
        }
    }
    sync_directory(namespace, "persist or recover GC root directory")?;
    sync_directory(&paths.gc_root, "persist or recover GC operation directory")?;
    sync_directory(
        &paths.operation,
        "persist or recover GC quarantine directory",
    )?;
    Ok(())
}

fn persist_gc_plan(base_path: &Path, key: &StoreKey, plan: &GcPlan) -> std::io::Result<()> {
    let paths = operation_paths(base_path, &plan.plan_id)?;
    ensure_operation_directories(&paths)?;
    let operation_directory = open_real_directory(&paths.operation)?;
    verify_open_directory_path(
        &operation_directory,
        &paths.operation,
        "GC operation directory",
    )?;
    if let Some((existing, file)) =
        open_authenticated_plan(&operation_directory, key, &plan.plan_id)?
    {
        if existing != *plan {
            return Err(io_invalid(
                "existing authenticated GC plan differs from this preview",
            ));
        }
        sync_open_file(&file, "persist resumed authenticated GC plan")?;
        sync_open_directory(&operation_directory, "persist resumed GC plan name")?;
        verify_open_directory_path(
            &operation_directory,
            &paths.operation,
            "GC operation directory",
        )?;
        fault::checkpoint(DurabilityEvent::Recovery, "resume authenticated GC plan")?;
        return Ok(());
    }
    let (ciphertext, _) = seal_record(key, plan, &plan_aad(&plan.plan_id))?;
    if ciphertext.len() as u64 > MAX_GC_PLAN_CIPHERTEXT {
        return Err(std::io::Error::from_raw_os_error(libc::EFBIG));
    }
    let published = stage_and_publish_control(
        &operation_directory,
        &paths.operation,
        GcControlKind::Plan,
        &ciphertext,
    )?;
    let (existing, file) = open_authenticated_plan(&operation_directory, key, &plan.plan_id)?
        .ok_or_else(|| io_invalid("published GC plan disappeared before authentication"))?;
    if existing != *plan {
        return Err(io_invalid(
            "raced authenticated GC plan differs from this preview",
        ));
    }
    finish_control_publication(
        &operation_directory,
        &paths.operation,
        &file,
        published,
        "GC plan",
    )
}

fn marker_kind(operation: &str) -> std::io::Result<GcControlKind> {
    Ok(match operation {
        "quarantine" => GcControlKind::Quarantine,
        "restore" => GcControlKind::Restore,
        _ => return Err(io_invalid("unsupported GC marker operation")),
    })
}

fn marker_name(operation: &str) -> std::io::Result<&'static str> {
    Ok(marker_kind(operation)?.final_name())
}

fn read_bounded_open_regular(file: &mut File, max_len: u64) -> std::io::Result<Vec<u8>> {
    let before = file.metadata()?;
    if !before.is_file() || before.len() > max_len {
        return Err(io_invalid(format!(
            "opened GC control file is not a bounded regular file ({} bytes; maximum {max_len})",
            before.len()
        )));
    }
    #[cfg(unix)]
    if before.nlink() != 1 {
        return Err(io_invalid(
            "opened GC control file is not a single-link regular file",
        ));
    }
    let capacity = usize::try_from(before.len())
        .map_err(|_| std::io::Error::from_raw_os_error(libc::EFBIG))?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(capacity)
        .map_err(|_| std::io::Error::from_raw_os_error(libc::ENOMEM))?;
    file.take(max_len.saturating_add(1))
        .read_to_end(&mut bytes)?;
    let after = file.metadata()?;
    if bytes.len() as u64 != before.len() || after.len() != before.len() || !after.is_file() {
        return Err(io_invalid(
            "opened GC control file changed while being authenticated",
        ));
    }
    #[cfg(unix)]
    if after.dev() != before.dev() || after.ino() != before.ino() || after.nlink() != 1 {
        return Err(io_invalid(
            "opened GC control file changed identity while being authenticated",
        ));
    }
    Ok(bytes)
}

fn open_authenticated_plan(
    operation_directory: &File,
    key: &StoreKey,
    id: &str,
) -> std::io::Result<Option<(GcPlan, File)>> {
    let mut file = match openat_readonly(operation_directory, GC_PLAN_FILE) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let ciphertext = read_bounded_open_regular(&mut file, MAX_GC_PLAN_CIPHERTEXT)?;
    let plan: GcPlan = open_record(key, ciphertext, &plan_aad(id), "GC plan")?;
    validate_plan(key, &plan, id)?;
    Ok(Some((plan, file)))
}

fn open_authenticated_marker(
    operation_directory: &File,
    key: &StoreKey,
    id: &str,
    operation: &str,
) -> std::io::Result<Option<File>> {
    let mut file = match openat_readonly(operation_directory, marker_name(operation)?) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let ciphertext =
        read_bounded_open_regular(&mut file, MAX_METADATA_OBJECT + CIPHERTEXT_OVERHEAD)?;
    let marker: GcMarker = open_record(
        key,
        ciphertext,
        &marker_aad(id, operation),
        &format!("GC {operation} marker"),
    )?;
    if marker.format_version != FORMAT_VERSION
        || marker.plan_id != id
        || marker.operation != operation
    {
        return Err(io_invalid(format!(
            "authenticated GC {operation} marker is inconsistent"
        )));
    }
    Ok(Some(file))
}

fn read_marker(
    paths: &OperationPaths,
    key: &StoreKey,
    id: &str,
    operation: &str,
) -> std::io::Result<bool> {
    let operation_directory = open_real_directory(&paths.operation)?;
    verify_open_directory_path(
        &operation_directory,
        &paths.operation,
        "GC operation directory",
    )?;
    let exists = open_authenticated_marker(&operation_directory, key, id, operation)?.is_some();
    verify_open_directory_path(
        &operation_directory,
        &paths.operation,
        "GC operation directory",
    )?;
    Ok(exists)
}

fn validate_quarantine_inventory(
    paths: &OperationPaths,
    plan: &GcPlan,
    budget: &mut GcScanBudget,
) -> std::io::Result<()> {
    let metadata = fs::symlink_metadata(&paths.quarantine)?;
    if !metadata.file_type().is_dir() || metadata.file_type().is_symlink() {
        return Err(io_invalid(format!(
            "{} is not a real GC quarantine directory",
            paths.quarantine.display()
        )));
    }
    let expected: HashMap<_, _> = plan
        .core
        .candidates
        .iter()
        .map(|candidate| (object_name(&candidate.reference.id), candidate))
        .collect();
    for entry in fs::read_dir(&paths.quarantine)? {
        let entry = entry?;
        budget
            .charge("GC quarantine inventory")
            .map_err(io_invalid)?;
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            return Err(io_invalid(
                "GC quarantine contains non-UTF-8 conflict evidence",
            ));
        };
        let Some(candidate) = expected.get(&name) else {
            return Err(io_invalid(format!(
                "GC quarantine contains unexpected entry {name:?}; preserving it"
            )));
        };
        verify_object_at(&entry.path(), candidate)?;
    }
    Ok(())
}

fn operation_phase(
    paths: &OperationPaths,
    key: &StoreKey,
    plan: &GcPlan,
    budget: &mut GcScanBudget,
) -> std::io::Result<GcOperationPhase> {
    validate_quarantine_inventory(paths, plan, budget)?;
    let quarantine_complete = read_marker(paths, key, &plan.plan_id, "quarantine")?;
    let restore_complete = read_marker(paths, key, &plan.plan_id, "restore")?;

    if restore_complete {
        // A later plan may have moved the restored objects again.
        if backing_entry_exists(&paths.quarantine)?
            && fs::read_dir(&paths.quarantine)?.next().is_some()
        {
            return Err(io_invalid(format!(
                "GC operation {} was restored, but its quarantine is not empty; preserving every name",
                plan.plan_id
            )));
        }
        return Ok(GcOperationPhase::Restored);
    }

    let mut all_quarantined = true;
    for candidate in &plan.core.candidates {
        let state = candidate_state(paths, candidate)?;
        if state != QuarantineState::Quarantined {
            all_quarantined = false;
        }
        if !matches!(
            state,
            QuarantineState::Source | QuarantineState::Quarantined
        ) {
            return Err(io_invalid(format!(
                "GC operation {} has ambiguous state {:?} for {}; preserving every name",
                plan.plan_id,
                state,
                object_name(&candidate.reference.id)
            )));
        }
    }
    let phase = if quarantine_complete && all_quarantined {
        GcOperationPhase::Quarantined
    } else {
        GcOperationPhase::Incomplete
    };
    Ok(phase)
}

fn audit_gc_operations_with_budget(
    base_path: &Path,
    key: &StoreKey,
    resume_plan_id: Option<&str>,
    budget: &mut GcScanBudget,
) -> std::io::Result<Vec<FileIdentity>> {
    let namespace = namespace_directory(base_path);
    let gc_root = namespace.join(GC_DIRECTORY);
    let metadata = match fs::symlink_metadata(&gc_root) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    if !metadata.file_type().is_dir() || metadata.file_type().is_symlink() {
        return Err(io_invalid(format!(
            "{} is not a real GC operation directory",
            gc_root.display()
        )));
    }

    let mut entries = Vec::new();
    for entry in fs::read_dir(&gc_root)? {
        let entry = entry?;
        budget
            .charge("GC operation inventory")
            .map_err(io_invalid)?;
        entries.push(entry);
    }
    entries.sort_by_key(|entry| entry.file_name());
    let mut anchors = Vec::new();
    for entry in entries {
        let Some(id) = entry.file_name().to_str().map(str::to_string) else {
            return Err(io_invalid(
                "GC operation namespace contains non-UTF-8 conflict evidence",
            ));
        };
        validate_plan_id(&id).map_err(|_| {
            io_invalid(format!(
                "GC operation namespace contains unexpected entry {id:?}; preserving it"
            ))
        })?;
        let operation_metadata = fs::symlink_metadata(entry.path())?;
        if !operation_metadata.file_type().is_dir() || operation_metadata.file_type().is_symlink() {
            return Err(io_invalid(format!(
                "GC operation {id} is not a real directory"
            )));
        }
        let paths = operation_paths(base_path, &id)?;
        let mut child_names = HashSet::new();
        let mut staged_control_anchors = Vec::new();
        for child in fs::read_dir(&paths.operation)? {
            let child = child?;
            budget.charge("GC control inventory").map_err(io_invalid)?;
            let Some(name) = child.file_name().to_str().map(str::to_string) else {
                return Err(io_invalid(format!(
                    "GC operation {id} contains non-UTF-8 conflict evidence"
                )));
            };
            if !child_names.insert(name.clone()) {
                return Err(io_invalid(format!(
                    "GC operation {id} contains unexpected entry {name:?}; preserving it"
                )));
            }
            if matches!(
                name.as_str(),
                GC_PLAN_FILE
                    | GC_QUARANTINE_DIRECTORY
                    | GC_QUARANTINE_COMPLETE_FILE
                    | GC_RESTORE_COMPLETE_FILE
            ) {
                continue;
            }
            let Some(kind) = parse_control_stage_name(&name) else {
                return Err(io_invalid(format!(
                    "GC operation {id} contains unexpected entry {name:?}; preserving it"
                )));
            };
            staged_control_anchors.push(control_stage_identity(base_path, &child.path(), kind)?);
        }

        let plan = read_gc_plan(base_path, key, &id)?;
        let Some(plan) = plan else {
            if resume_plan_id != Some(id.as_str()) {
                return Err(io_invalid(format!(
                    "GC operation {id} has no authenticated plan; resume the exact operation instead of starting another"
                )));
            }
            if child_names.iter().any(|name| {
                name != GC_QUARANTINE_DIRECTORY && parse_control_stage_name(name).is_none()
            }) {
                return Err(io_invalid(format!(
                    "incomplete GC operation {id} contains unauthenticated control artifacts"
                )));
            }
            if child_names.contains(GC_QUARANTINE_DIRECTORY) {
                let metadata = fs::symlink_metadata(&paths.quarantine)?;
                if !metadata.file_type().is_dir()
                    || metadata.file_type().is_symlink()
                    || fs::read_dir(&paths.quarantine)?.next().is_some()
                {
                    return Err(io_invalid(format!(
                        "incomplete GC operation {id} has an ambiguous quarantine"
                    )));
                }
            }
            continue;
        };
        if !child_names.contains(GC_QUARANTINE_DIRECTORY) {
            return Err(io_invalid(format!(
                "authenticated GC operation {id} has no quarantine directory"
            )));
        }
        let phase = operation_phase(&paths, key, &plan, budget)?;
        if phase == GcOperationPhase::Incomplete && resume_plan_id != Some(id.as_str()) {
            return Err(io_invalid(format!(
                "GC operation {id} is incomplete; resume quarantine or restore before starting another preview"
            )));
        }
        if resume_plan_id == Some(id.as_str()) {
            continue;
        }
        anchors.extend(staged_control_anchors);
        let (plan_identity, _) = file_identity(
            base_path,
            &paths.operation.join(GC_PLAN_FILE),
            MAX_GC_PLAN_CIPHERTEXT,
        )?;
        anchors.push(plan_identity);
        for (name, operation) in [
            (GC_QUARANTINE_COMPLETE_FILE, "quarantine"),
            (GC_RESTORE_COMPLETE_FILE, "restore"),
        ] {
            if child_names.contains(name) {
                if !read_marker(&paths, key, &id, operation)? {
                    return Err(io_invalid(format!(
                        "GC operation {id} marker {name} disappeared during audit"
                    )));
                }
                let (identity, _) = file_identity(
                    base_path,
                    &paths.operation.join(name),
                    MAX_METADATA_OBJECT + CIPHERTEXT_OVERHEAD,
                )?;
                anchors.push(identity);
            }
        }
    }
    Ok(anchors)
}

fn audit_gc_operations(
    base_path: &Path,
    key: &StoreKey,
    resume_plan_id: Option<&str>,
) -> std::io::Result<Vec<FileIdentity>> {
    let mut budget = GcScanBudget::production();
    audit_gc_operations_with_budget(base_path, key, resume_plan_id, &mut budget)
}

pub(super) fn ensure_no_active_gc_for_compaction(objects: Objects<'_>) -> std::io::Result<()> {
    audit_gc_operations(objects.base_path, objects.key, None).map(|_| ())
}

fn write_marker(
    paths: &OperationPaths,
    key: &StoreKey,
    id: &str,
    operation: &str,
) -> std::io::Result<()> {
    let operation_directory = open_real_directory(&paths.operation)?;
    verify_open_directory_path(
        &operation_directory,
        &paths.operation,
        "GC operation directory",
    )?;
    if let Some(file) = open_authenticated_marker(&operation_directory, key, id, operation)? {
        sync_open_file(&file, "persist resumed authenticated GC operation marker")?;
        sync_open_directory(
            &operation_directory,
            "persist resumed authenticated GC operation marker name",
        )?;
        verify_open_directory_path(
            &operation_directory,
            &paths.operation,
            "GC operation directory",
        )?;
        fault::checkpoint(
            DurabilityEvent::Recovery,
            "resume authenticated GC completion marker",
        )?;
        return Ok(());
    }
    let marker = GcMarker {
        format_version: FORMAT_VERSION,
        plan_id: id.to_string(),
        operation: operation.to_string(),
    };
    let (ciphertext, _) = seal_record(key, &marker, &marker_aad(id, operation))?;
    let publication = stage_and_publish_control(
        &operation_directory,
        &paths.operation,
        marker_kind(operation)?,
        &ciphertext,
    )?;
    let file = open_authenticated_marker(&operation_directory, key, id, operation)?
        .ok_or_else(|| io_invalid("published GC marker disappeared before authentication"))?;
    finish_control_publication(
        &operation_directory,
        &paths.operation,
        &file,
        publication,
        "GC marker",
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct VerifiedObject {
    #[cfg(unix)]
    device: u64,
    #[cfg(unix)]
    inode: u64,
}

struct OpenedObject {
    file: File,
    verified: VerifiedObject,
}

#[cfg(unix)]
fn open_real_directory(path: &Path) -> std::io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    if !file.metadata()?.is_dir() {
        return Err(io_invalid(format!(
            "{} is not a real GC operation directory",
            path.display()
        )));
    }
    Ok(file)
}

#[cfg(not(unix))]
fn open_real_directory(_path: &Path) -> std::io::Result<File> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "pinned directory operations are unavailable on this platform",
    ))
}

#[cfg(unix)]
fn openat_readonly(directory: &File, name: &str) -> std::io::Result<File> {
    let name = CString::new(name)?;
    let descriptor = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if descriptor < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(unsafe { File::from_raw_fd(descriptor) })
    }
}

#[cfg(not(unix))]
fn openat_readonly(_directory: &File, _name: &str) -> std::io::Result<File> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "directory-relative no-follow reads are unavailable on this platform",
    ))
}

#[cfg(unix)]
fn openat_new_file(directory: &File, name: &str) -> std::io::Result<File> {
    let name = CString::new(name)?;
    let descriptor = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    };
    if descriptor < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(unsafe { File::from_raw_fd(descriptor) })
    }
}

#[cfg(not(unix))]
fn openat_new_file(_directory: &File, _name: &str) -> std::io::Result<File> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "directory-relative exclusive writes are unavailable on this platform",
    ))
}

#[cfg(unix)]
fn verify_open_object(
    mut file: File,
    name: &str,
    identity: &ObjectIdentity,
) -> std::io::Result<OpenedObject> {
    let before = file.metadata()?;
    if !before.is_file()
        || before.len() != identity.ciphertext_len
        || before.nlink() != 1
        || before.len() > MAX_OBJECT_CIPHERTEXT
    {
        return Err(io_invalid(format!(
            "GC object {name:?} is not the exact planned single-link regular file"
        )));
    }
    let capacity = usize::try_from(before.len())
        .map_err(|_| std::io::Error::from_raw_os_error(libc::EFBIG))?;
    let mut ciphertext = Vec::new();
    ciphertext
        .try_reserve_exact(capacity)
        .map_err(|_| std::io::Error::from_raw_os_error(libc::ENOMEM))?;
    file.read_to_end(&mut ciphertext)?;
    if ciphertext.len() as u64 != identity.ciphertext_len
        || digest_bytes(&ciphertext) != identity.reference.digest
    {
        return Err(io_invalid(format!(
            "GC object {name:?} differs from its authenticated plan"
        )));
    }
    let after = file.metadata()?;
    if after.dev() != before.dev()
        || after.ino() != before.ino()
        || after.nlink() != 1
        || after.len() != before.len()
    {
        return Err(io_invalid(format!(
            "GC object {name:?} changed while being authenticated"
        )));
    }
    Ok(OpenedObject {
        file,
        verified: VerifiedObject {
            device: after.dev(),
            inode: after.ino(),
        },
    })
}

#[cfg(unix)]
fn verify_object_in_directory(
    directory: &File,
    name: &str,
    identity: &ObjectIdentity,
) -> std::io::Result<OpenedObject> {
    verify_open_object(openat_readonly(directory, name)?, name, identity)
}

#[cfg(not(unix))]
fn verify_object_in_directory(
    _directory: &File,
    _name: &str,
    _identity: &ObjectIdentity,
) -> std::io::Result<OpenedObject> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "pinned object verification is unavailable on this platform",
    ))
}

#[cfg(target_os = "linux")]
fn renameat_noreplace_names(
    source_directory: &File,
    source_name: &str,
    target_directory: &File,
    target_name: &str,
) -> std::io::Result<()> {
    let source_name = CString::new(source_name)?;
    let target_name = CString::new(target_name)?;
    let result = unsafe {
        libc::renameat2(
            source_directory.as_raw_fd(),
            source_name.as_ptr(),
            target_directory.as_raw_fd(),
            target_name.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn renameat_noreplace_names(
    _source_directory: &File,
    _source_name: &str,
    _target_directory: &File,
    _target_name: &str,
) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "atomic directory-relative no-replace rename is unavailable on this platform",
    ))
}

#[cfg(target_os = "macos")]
fn renameat_noreplace_names(
    source_directory: &File,
    source_name: &str,
    target_directory: &File,
    target_name: &str,
) -> std::io::Result<()> {
    let source_name = CString::new(source_name)?;
    let target_name = CString::new(target_name)?;
    let result = unsafe {
        libc::renameatx_np(
            source_directory.as_raw_fd(),
            source_name.as_ptr(),
            target_directory.as_raw_fd(),
            target_name.as_ptr(),
            libc::RENAME_EXCL,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

fn renameat_noreplace(
    source_directory: &File,
    target_directory: &File,
    name: &str,
) -> std::io::Result<()> {
    renameat_noreplace_names(source_directory, name, target_directory, name)
}

struct StagedControl {
    name: String,
    _file: File,
    verified: VerifiedObject,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ControlPublication {
    Published(VerifiedObject),
    Existing,
}

#[cfg(unix)]
fn verified_control_file(file: &File, expected_len: u64) -> std::io::Result<VerifiedObject> {
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() != expected_len || metadata.nlink() != 1 {
        return Err(io_invalid(
            "staged GC control changed before atomic publication",
        ));
    }
    Ok(VerifiedObject {
        device: metadata.dev(),
        inode: metadata.ino(),
    })
}

#[cfg(not(unix))]
fn verified_control_file(_file: &File, _expected_len: u64) -> std::io::Result<VerifiedObject> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "staged GC control identity checks are unavailable on this platform",
    ))
}

fn create_staged_control(
    operation_directory: &File,
    kind: GcControlKind,
    ciphertext: &[u8],
) -> std::io::Result<StagedControl> {
    if ciphertext.len() as u64 > kind.maximum_ciphertext_len() {
        return Err(std::io::Error::from_raw_os_error(libc::EFBIG));
    }
    let (name, mut file) = loop {
        let mut nonce = [0u8; 16];
        crate::crypto::fill_random(&mut nonce);
        let name = control_stage_name(kind, &nonce);
        match openat_new_file(operation_directory, &name) {
            Ok(file) => break (name, file),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    };
    file.write_all(ciphertext)?;
    fault::checkpoint(
        DurabilityEvent::Write,
        "write fresh staged authenticated GC control",
    )?;
    sync_open_file(&file, "persist fresh staged authenticated GC control")?;
    let verified = verified_control_file(&file, ciphertext.len() as u64)?;
    Ok(StagedControl {
        name,
        _file: file,
        verified,
    })
}

fn publish_staged_control(
    operation_directory: &File,
    staged: StagedControl,
    final_name: &str,
) -> std::io::Result<ControlPublication> {
    match renameat_noreplace_names(
        operation_directory,
        &staged.name,
        operation_directory,
        final_name,
    ) {
        Ok(()) => {
            fault::checkpoint(
                DurabilityEvent::Rename,
                "publish staged authenticated GC control",
            )?;
            sync_open_directory(
                operation_directory,
                "persist authenticated GC control final name",
            )?;
            Ok(ControlPublication::Published(staged.verified))
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            sync_open_directory(
                operation_directory,
                "preserve raced staged GC control evidence",
            )?;
            Ok(ControlPublication::Existing)
        }
        Err(error) => {
            sync_open_directory(
                operation_directory,
                "preserve failed staged GC control evidence",
            )?;
            Err(error)
        }
    }
}

fn stage_and_publish_control(
    operation_directory: &File,
    operation_path: &Path,
    kind: GcControlKind,
    ciphertext: &[u8],
) -> std::io::Result<ControlPublication> {
    verify_open_directory_path(
        operation_directory,
        operation_path,
        "GC operation directory",
    )?;
    let staged = create_staged_control(operation_directory, kind, ciphertext)?;
    let publication = publish_staged_control(operation_directory, staged, kind.final_name())?;
    verify_open_directory_path(
        operation_directory,
        operation_path,
        "GC operation directory",
    )?;
    Ok(publication)
}

fn finish_control_publication(
    operation_directory: &File,
    operation_path: &Path,
    final_file: &File,
    publication: ControlPublication,
    context: &str,
) -> std::io::Result<()> {
    let final_identity = verified_control_file(final_file, final_file.metadata()?.len())?;
    match publication {
        ControlPublication::Published(staged_identity) => {
            if final_identity != staged_identity {
                return Err(io_invalid(format!(
                    "published {context} changed inode at final-name rename; preserving every control file"
                )));
            }
        }
        ControlPublication::Existing => {
            sync_open_file(final_file, "persist raced authenticated GC control")?;
            sync_open_directory(
                operation_directory,
                "persist raced authenticated GC control final name",
            )?;
            fault::checkpoint(
                DurabilityEvent::Recovery,
                "resume raced authenticated GC control publication",
            )?;
        }
    }
    verify_open_directory_path(
        operation_directory,
        operation_path,
        "GC operation directory",
    )
}

fn sync_open_directory(directory: &File, context: &str) -> std::io::Result<()> {
    directory.sync_all()?;
    fault::checkpoint(DurabilityEvent::DirectorySync, context)
}

fn sync_open_file(file: &File, context: &str) -> std::io::Result<()> {
    file.sync_all()?;
    fault::checkpoint(DurabilityEvent::FileSync, context)
}

#[cfg(unix)]
fn verify_open_directory_path(directory: &File, path: &Path, context: &str) -> std::io::Result<()> {
    let opened = directory.metadata()?;
    let current = fs::symlink_metadata(path)?;
    if !opened.is_dir()
        || !current.file_type().is_dir()
        || current.file_type().is_symlink()
        || opened.dev() != current.dev()
        || opened.ino() != current.ino()
    {
        return Err(io_invalid(format!(
            "{context} changed identity while the offline GC operation was running"
        )));
    }
    Ok(())
}

#[cfg(not(unix))]
fn verify_open_directory_path(
    _directory: &File,
    _path: &Path,
    _context: &str,
) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "pinned directory identity checks are unavailable on this platform",
    ))
}

fn candidate_state_in_directories(
    objects_directory: &File,
    quarantine_directory: &File,
    candidate: &ObjectIdentity,
) -> std::io::Result<(QuarantineState, Option<OpenedObject>, Option<OpenedObject>)> {
    let name = object_name(&candidate.reference.id);
    let source = match verify_object_in_directory(objects_directory, &name, candidate) {
        Ok(object) => Some(object),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error),
    };
    let quarantined = match verify_object_in_directory(quarantine_directory, &name, candidate) {
        Ok(object) => Some(object),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error),
    };
    let state = match (source.is_some(), quarantined.is_some()) {
        (true, false) => QuarantineState::Source,
        (false, true) => QuarantineState::Quarantined,
        (false, false) => QuarantineState::Missing,
        (true, true) => QuarantineState::Both,
    };
    Ok((state, source, quarantined))
}

fn require_candidate_state_in_directories(
    objects_directory: &File,
    quarantine_directory: &File,
    candidates: &[ObjectIdentity],
    expected: QuarantineState,
    operation: &str,
) -> std::io::Result<()> {
    for candidate in candidates {
        let name = object_name(&candidate.reference.id);
        let (actual, _, _) =
            candidate_state_in_directories(objects_directory, quarantine_directory, candidate)?;
        if actual != expected {
            return Err(io_invalid(format!(
                "GC candidate {name} is {actual:?}, not {expected:?}, before {operation}; preserving the operation evidence"
            )));
        }
    }
    Ok(())
}

fn verify_object_at(path: &Path, identity: &ObjectIdentity) -> std::io::Result<VerifiedObject> {
    let before = fs::symlink_metadata(path)?;
    if !before.file_type().is_file()
        || before.file_type().is_symlink()
        || before.len() != identity.ciphertext_len
    {
        return Err(io_invalid(format!(
            "GC object {} is not the planned regular file",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if before.nlink() != 1 {
            return Err(io_invalid(format!(
                "GC object {} has {} hard links; preserving every name",
                path.display(),
                before.nlink()
            )));
        }
    }
    let ciphertext = read_bounded_regular(path, identity.ciphertext_len)?;
    if ciphertext.len() as u64 != identity.ciphertext_len
        || digest_bytes(&ciphertext) != identity.reference.digest
    {
        return Err(io_invalid(format!(
            "GC object {} differs from its authenticated plan",
            path.display()
        )));
    }
    let after = fs::symlink_metadata(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if after.dev() != before.dev()
            || after.ino() != before.ino()
            || after.nlink() != 1
            || after.len() != before.len()
        {
            return Err(io_invalid(format!(
                "GC object {} changed identity while being authenticated",
                path.display()
            )));
        }
        Ok(VerifiedObject {
            device: after.dev(),
            inode: after.ino(),
        })
    }
    #[cfg(not(unix))]
    {
        if after.len() != before.len() || !after.file_type().is_file() {
            return Err(io_invalid(format!(
                "GC object {} changed while being authenticated",
                path.display()
            )));
        }
        Ok(VerifiedObject {})
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum QuarantineState {
    Source,
    Quarantined,
    Missing,
    Both,
}

fn candidate_state(
    paths: &OperationPaths,
    candidate: &ObjectIdentity,
) -> std::io::Result<QuarantineState> {
    let name = object_name(&candidate.reference.id);
    let source = paths.objects.join(&name);
    let quarantined = paths.quarantine.join(&name);
    let source_exists = backing_entry_exists(&source)?;
    let quarantined_exists = backing_entry_exists(&quarantined)?;
    if source_exists {
        verify_object_at(&source, candidate)?;
    }
    if quarantined_exists {
        verify_object_at(&quarantined, candidate)?;
    }
    Ok(match (source_exists, quarantined_exists) {
        (true, false) => QuarantineState::Source,
        (false, true) => QuarantineState::Quarantined,
        (false, false) => QuarantineState::Missing,
        (true, true) => QuarantineState::Both,
    })
}

fn revalidate_anchors(objects: Objects<'_>, plan: &GcPlan) -> std::io::Result<()> {
    let base_path = objects.base_path;
    check_store_identity(base_path, objects.key)?;
    if backing_entry_exists(&base_path.join(WRITE_MANIFEST))? {
        return Err(io_invalid(
            "an authenticated normal-write manifest appeared during GC; preserving the operation",
        ));
    }
    let namespace = namespace_directory(base_path);
    let ledger_manifest = namespace
        .join(ledger::LEDGER_DIRECTORY)
        .join(ledger::LEDGER_MANIFEST_FILE);
    if backing_entry_exists(&ledger_manifest)? {
        return Err(io_invalid(
            "an authenticated ledger manifest appeared during GC; preserving the operation",
        ));
    }
    for anchor in &plan.core.anchors {
        let path = base_path.join(&anchor.relative_path);
        let max_len = anchor.ciphertext_len.max(MAX_GC_PLAN_CIPHERTEXT);
        let (actual, _) = file_identity(base_path, &path, max_len).map_err(|error| {
            io_invalid(format!(
                "GC anchor {} changed or disappeared after preview: {error}",
                anchor.relative_path
            ))
        })?;
        if &actual != anchor {
            return Err(io_invalid(
                "GC anchors changed after preview; preserve the quarantine and create no new mutations",
            ));
        }
    }
    Ok(())
}

fn validate_resume_snapshot(objects: Objects<'_>, plan: &GcPlan) -> std::io::Result<()> {
    let base_path = objects.base_path;
    check_store_identity(base_path, objects.key)?;
    let current = collect_live_walk(objects, Some(&plan.plan_id))?;
    if current.object_namespace != plan.core.object_namespace
        || current.anchors != plan.core.anchors
    {
        return Err(io_invalid(
            "GC anchors changed after preview; preserve the quarantine and create no new mutations",
        ));
    }
    let paths = operation_paths(base_path, &plan.plan_id)?;
    let candidate_map: HashMap<[u8; 16], &ObjectIdentity> = plan
        .core
        .candidates
        .iter()
        .map(|candidate| (candidate.reference.id, candidate))
        .collect();

    let mut union_histogram = current.histogram;
    for entry in fs::read_dir(&paths.quarantine)? {
        let entry = entry?;
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            return Err(io_invalid(
                "GC quarantine contains non-UTF-8 conflict evidence",
            ));
        };
        let id = parse_canonical_object_filename(&name)?;
        if !candidate_map.contains_key(&id) {
            return Err(io_invalid(format!(
                "GC quarantine contains unexpected entry {name:?}; preserving it"
            )));
        }
        union_histogram[id[0] as usize] = union_histogram[id[0] as usize].saturating_add(1);
    }

    let summary = &plan.core.inventory_summary;
    let mut inventory_hasher = Blake2s256::new();
    inventory_hasher.update(GC_INVENTORY_DIGEST_PREFIX);
    let mut protected_hasher = Blake2s256::new();
    protected_hasher.update(GC_PROTECTED_DIGEST_PREFIX);
    let mut inventory_count = 0u64;
    let mut protected_count = 0u64;
    let mut seen_candidates = 0usize;

    for_each_object_streaming(
        &current.objects_dir,
        Some(&paths.quarantine),
        &union_histogram,
        gc_scan_chunk_objects(),
        |identity, is_quarantine| {
            update_digest_stream(&mut inventory_hasher, &identity);
            inventory_count = inventory_count
                .checked_add(1)
                .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EOVERFLOW))?;
            if is_quarantine {
                let expected = candidate_map
                    .get(&identity.reference.id)
                    .copied()
                    .ok_or_else(|| io_invalid("GC quarantine contains an unexpected object"))?;
                if expected != &identity {
                    return Err(io_invalid(format!(
                        "quarantined GC object {} differs from authenticated plan",
                        object_name(&identity.reference.id)
                    )));
                }
                if current.protected.contains(&identity.reference.id) {
                    return Err(io_invalid(format!(
                        "quarantined GC object {} became protected after preview",
                        object_name(&identity.reference.id)
                    )));
                }
                seen_candidates += 1;
            } else {
                if let Some(expected) = candidate_map.get(&identity.reference.id) {
                    if *expected != &identity {
                        return Err(io_invalid(format!(
                            "planned GC object {} changed after preview",
                            object_name(&identity.reference.id)
                        )));
                    }
                    seen_candidates += 1;
                }
                if current.protected.contains(&identity.reference.id) {
                    let expected_digest = current
                        .expectations
                        .get(&identity.reference.id)
                        .map(|(_, d)| *d)
                        .ok_or_else(|| {
                            io_invalid("protected object is missing its authenticated expectation")
                        })?;
                    if expected_digest != identity.reference.digest {
                        return Err(io_invalid(format!(
                            "protected object {} changed after GC preview",
                            object_name(&identity.reference.id)
                        )));
                    }
                    update_digest_stream(&mut protected_hasher, &identity);
                    protected_count = protected_count
                        .checked_add(1)
                        .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EOVERFLOW))?;
                }
            }
            Ok(())
        },
    )?;

    if seen_candidates != candidate_map.len() {
        return Err(io_invalid(
            "planned GC object is missing from source and quarantine",
        ));
    }
    let inventory_digest: [u8; 32] = inventory_hasher.finalize().into();
    let protected_digest: [u8; 32] = protected_hasher.finalize().into();
    if inventory_count != summary.inventory_object_count
        || inventory_digest != summary.inventory_digest
        || protected_count != summary.protected_object_count
        || protected_digest != summary.protected_digest
        || protected_count != current.protected.len() as u64
    {
        return Err(io_invalid(
            "object inventory changed after GC preview; refusing stale or provider-raced plan",
        ));
    }
    Ok(())
}

fn sync_directory(path: &Path, context: &str) -> std::io::Result<()> {
    File::open(path)?.sync_all()?;
    fault::checkpoint(DurabilityEvent::DirectorySync, context)
}

fn quarantine_plan(objects: Objects<'_>, plan: &GcPlan) -> std::io::Result<()> {
    let Objects { base_path, key, .. } = objects;
    if plan.core.candidates.is_empty() {
        return Err(io_invalid("GC preview contains no orphan candidates"));
    }
    persist_gc_plan(base_path, key, plan)?;
    let paths = operation_paths(base_path, &plan.plan_id)?;
    if read_marker(&paths, key, &plan.plan_id, "restore")? {
        return Err(io_invalid(
            "GC plan has already been restored; it cannot be quarantined again",
        ));
    }
    validate_resume_snapshot(objects, plan)?;
    let objects_directory = open_real_directory(&paths.objects)?;
    let quarantine_directory = open_real_directory(&paths.quarantine)?;
    for candidate in &plan.core.candidates {
        revalidate_anchors(objects, plan)?;
        verify_open_directory_path(&objects_directory, &paths.objects, "object namespace")?;
        verify_open_directory_path(
            &quarantine_directory,
            &paths.quarantine,
            "GC quarantine directory",
        )?;
        let name = object_name(&candidate.reference.id);
        let (state, source, quarantined) =
            candidate_state_in_directories(&objects_directory, &quarantine_directory, candidate)?;
        match state {
            QuarantineState::Source => {
                let verified = source.ok_or_else(|| {
                    io_invalid(format!(
                        "GC candidate {name} disappeared before quarantine rename"
                    ))
                })?;
                renameat_noreplace(&objects_directory, &quarantine_directory, &name)?;
                fault::checkpoint(
                    DurabilityEvent::Rename,
                    "move unreachable immutable object into quarantine",
                )?;
                fault::checkpoint(
                    DurabilityEvent::Cleanup,
                    "remove unreachable immutable object from live namespace",
                )?;
                let moved = verify_object_in_directory(&quarantine_directory, &name, candidate)?;
                if moved.verified != verified.verified {
                    return Err(io_invalid(format!(
                        "GC candidate {name} changed identity at quarantine rename; preserving the moved bytes"
                    )));
                }
                sync_open_file(&moved.file, "persist complete immutable quarantine object")?;
                sync_open_directory(&quarantine_directory, "persist GC quarantine object")?;
                sync_open_directory(&objects_directory, "persist GC source removal")?;
            }
            QuarantineState::Quarantined => {
                let quarantined = quarantined.ok_or_else(|| {
                    io_invalid(format!(
                        "GC candidate {name} disappeared during quarantine recovery"
                    ))
                })?;
                sync_open_file(
                    &quarantined.file,
                    "persist resumed immutable quarantine object",
                )?;
                sync_open_directory(&quarantine_directory, "recover GC quarantine object")?;
                sync_open_directory(&objects_directory, "recover GC source removal")?;
                fault::checkpoint(
                    DurabilityEvent::Recovery,
                    "resume already quarantined immutable object",
                )?;
            }
            QuarantineState::Missing => {
                return Err(io_invalid(format!(
                    "GC candidate {name} disappeared from source and quarantine"
                )));
            }
            QuarantineState::Both => {
                return Err(io_invalid(format!(
                    "GC candidate {name} exists in source and quarantine; preserving both"
                )));
            }
        }
    }
    validate_resume_snapshot(objects, plan)?;
    verify_open_directory_path(&objects_directory, &paths.objects, "object namespace")?;
    verify_open_directory_path(
        &quarantine_directory,
        &paths.quarantine,
        "GC quarantine directory",
    )?;
    require_candidate_state_in_directories(
        &objects_directory,
        &quarantine_directory,
        &plan.core.candidates,
        QuarantineState::Quarantined,
        "quarantine completion",
    )?;
    write_marker(&paths, key, &plan.plan_id, "quarantine")?;
    audit_gc_operations(base_path, key, Some(&plan.plan_id))?;
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn ensure_gc_mutation_supported() -> Result<(), String> {
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn ensure_gc_mutation_supported() -> Result<(), String> {
    Err(
        "GC mutation requires pinned no-follow directory operations and atomic no-replace rename support available on macOS or Linux"
            .to_string(),
    )
}

pub(crate) fn gc_quarantine(
    base_path: &Path,
    passphrase: &str,
    expected_plan_id: &str,
) -> Result<GcPreview, String> {
    ensure_gc_mutation_supported()?;
    crate::fs::ensure_no_head_siblings(base_path).map_err(|error| error.to_string())?;
    let (key, pin) = open_store(base_path, passphrase)?;
    let objects = Objects {
        base_path,
        key: &key,
        pin: &pin,
    };
    validate_plan_id(expected_plan_id).map_err(|error| error.to_string())?;
    audit_gc_operations(base_path, &key, Some(expected_plan_id))
        .map_err(|error| error.to_string())?;
    let plan =
        match read_gc_plan(base_path, &key, expected_plan_id).map_err(|error| error.to_string())? {
            Some(plan) => plan,
            None => {
                let scan = scan_with_context(objects, Some(expected_plan_id))
                    .map_err(|error| error.to_string())?;
                if scan.plan.plan_id != expected_plan_id {
                    return Err(format!(
                        "GC preview is stale: expected plan {}, current plan is {}",
                        expected_plan_id, scan.plan.plan_id
                    ));
                }
                scan.plan
            }
        };
    quarantine_plan(objects, &plan).map_err(|error| error.to_string())?;
    Ok(preview_from_plan(plan))
}

fn load_existing_operation(
    base_path: &Path,
    passphrase: &str,
    plan_id: &str,
) -> Result<(StoreKey, GcPlan, OperationPaths), String> {
    crate::fs::ensure_no_head_siblings(base_path).map_err(|error| error.to_string())?;
    let (key, _) = open_store(base_path, passphrase)?;
    validate_plan_id(plan_id).map_err(|error| error.to_string())?;
    audit_gc_operations(base_path, &key, Some(plan_id)).map_err(|error| error.to_string())?;
    let plan = read_gc_plan(base_path, &key, plan_id)
        .map_err(|error| error.to_string())?
        .ok_or_else(|| format!("no authenticated GC plan {plan_id} exists"))?;
    let paths = operation_paths(base_path, plan_id).map_err(|error| error.to_string())?;
    Ok((key, plan, paths))
}

pub(crate) fn gc_restore(
    base_path: &Path,
    passphrase: &str,
    plan_id: &str,
) -> Result<usize, String> {
    ensure_gc_mutation_supported()?;
    let (key, plan, paths) = load_existing_operation(base_path, passphrase, plan_id)?;
    let objects_directory =
        open_real_directory(&paths.objects).map_err(|error| error.to_string())?;
    let quarantine_directory =
        open_real_directory(&paths.quarantine).map_err(|error| error.to_string())?;
    for candidate in &plan.core.candidates {
        verify_open_directory_path(&objects_directory, &paths.objects, "object namespace")
            .map_err(|error| error.to_string())?;
        verify_open_directory_path(
            &quarantine_directory,
            &paths.quarantine,
            "GC quarantine directory",
        )
        .map_err(|error| error.to_string())?;
        let name = object_name(&candidate.reference.id);
        let (state, source, quarantined) =
            candidate_state_in_directories(&objects_directory, &quarantine_directory, candidate)
                .map_err(|error| error.to_string())?;
        match state {
            QuarantineState::Quarantined => {
                let verified = quarantined.ok_or_else(|| {
                    format!("GC candidate {name} disappeared before restore rename")
                })?;
                renameat_noreplace(&quarantine_directory, &objects_directory, &name)
                    .map_err(|error| error.to_string())?;
                fault::checkpoint(
                    DurabilityEvent::Rename,
                    "restore immutable object from GC quarantine",
                )
                .map_err(|error| error.to_string())?;
                fault::checkpoint(
                    DurabilityEvent::Cleanup,
                    "remove restored immutable object from GC quarantine namespace",
                )
                .map_err(|error| error.to_string())?;
                let moved = verify_object_in_directory(&objects_directory, &name, candidate)
                    .map_err(|error| error.to_string())?;
                if moved.verified != verified.verified {
                    return Err(format!(
                        "GC candidate {name} changed identity at restore rename; preserving the moved bytes"
                    ));
                }
                sync_open_file(&moved.file, "persist complete restored immutable object")
                    .map_err(|error| error.to_string())?;
                sync_open_directory(&objects_directory, "persist restored immutable object")
                    .map_err(|error| error.to_string())?;
                sync_open_directory(&quarantine_directory, "persist GC quarantine restore")
                    .map_err(|error| error.to_string())?;
            }
            QuarantineState::Source => {
                let source = source.ok_or_else(|| {
                    format!("GC candidate {name} disappeared during restore recovery")
                })?;
                sync_open_file(&source.file, "persist resumed restored immutable object")
                    .map_err(|error| error.to_string())?;
                sync_open_directory(&objects_directory, "recover restored immutable object")
                    .map_err(|error| error.to_string())?;
                sync_open_directory(&quarantine_directory, "recover GC quarantine restore")
                    .map_err(|error| error.to_string())?;
                fault::checkpoint(
                    DurabilityEvent::Recovery,
                    "resume already restored immutable object",
                )
                .map_err(|error| error.to_string())?;
            }
            QuarantineState::Missing => {
                return Err(format!(
                    "GC object {name} is missing from source and quarantine; preserving the operation evidence"
                ));
            }
            QuarantineState::Both => {
                return Err(format!(
                    "GC object {name} exists in source and quarantine; preserving both"
                ));
            }
        }
    }
    write_marker(&paths, &key, plan_id, "restore").map_err(|error| error.to_string())?;
    audit_gc_operations(base_path, &key, Some(plan_id)).map_err(|error| error.to_string())?;
    Ok(plan.core.candidates.len())
}

#[cfg(test)]
mod tests;
