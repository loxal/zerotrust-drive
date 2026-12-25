// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! Evidence-aware, offline garbage collection for immutable v2 objects.
//!
//! The collector never mutates the authenticated root or an immutable object.
//! A read-only preview authenticates every strong root and the complete object
//! graph first. An explicitly confirmed operation can then move only proven
//! unreachable objects into a plan-bound quarantine, and restore can return
//! them. The collector never deletes an object: current platforms provide no
//! race-free exclusive-mutation primitive for a physical reclaim.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::fd::{AsRawFd, FromRawFd};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

use serde::{Deserialize, Serialize};

use super::*;
use crate::crypto::{RecoveryFingerprint, load_kdf_with_fingerprint, try_derive_key};
use crate::fs::{InodeKind, backing_entry_exists, validate_disk_index};

const GC_VERSION: u32 = 2;
const GC_DIRECTORY: &str = "gc";
const GC_QUARANTINE_DIRECTORY: &str = "quarantine";
const GC_PLAN_FILE: &str = "plan.age";
const GC_QUARANTINE_COMPLETE_FILE: &str = "quarantine.complete.age";
const GC_RESTORE_COMPLETE_FILE: &str = "restore.complete.age";
const GC_STAGE_PREFIX: &str = "gc-stage-";
const GC_STAGE_SUFFIX: &str = ".pending";
const GC_PLAN_AAD_PREFIX: &[u8] = b"zerotrust-drive\0v2\0gc-plan\0";
const GC_MARKER_AAD_PREFIX: &[u8] = b"zerotrust-drive\0v2\0gc-marker\0";
const GC_INVENTORY_DIGEST_PREFIX: &[u8] = b"zerotrust-drive\0v2\0gc-inventory\0";
const GC_PROTECTED_DIGEST_PREFIX: &[u8] = b"zerotrust-drive\0v2\0gc-protected\0";
const GC_UNIDENTIFIED_DIGEST_PREFIX: &[u8] = b"zerotrust-drive\0v2\0gc-unidentified\0";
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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct FileIdentity {
    pub(super) relative_path: String,
    pub(super) ciphertext_len: u64,
    pub(super) digest: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ObjectIdentity {
    reference: ObjectRef,
    ciphertext_len: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GcPlanCore {
    format_version: u32,
    object_namespace: String,
    kdf_fingerprint: RecoveryFingerprint,
    anchors: Vec<FileIdentity>,
    /// Exact batch of candidates moved by this plan (up to `MAX_GC_PLAN_CANDIDATES`).
    candidates: Vec<ObjectIdentity>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    preserved_unidentified: Vec<ObjectIdentity>,
    inventory_summary: InventoryDigestSummary,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GcPlan {
    gc_version: u32,
    plan_id: String,
    core: GcPlanCore,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GcMarker {
    gc_version: u32,
    plan_id: String,
    operation: String,
}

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
    expectations: HashMap<[u8; 16], (ExpectedObject, [u8; 32])>,
    protected: HashSet<[u8; 16]>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExpectedObject {
    Data,
    Tree(u8),
    FileRoot(u64),
    Index,
    Generation,
}

struct GraphWalker<'a> {
    base_path: &'a Path,
    key: &'a [u8; 32],
    expectations: HashMap<[u8; 16], (ExpectedObject, [u8; 32])>,
    protected: HashSet<[u8; 16]>,
    validated_orphans: HashSet<[u8; 16]>,
    visiting: HashSet<[u8; 16]>,
}

fn verify_object_file_regular(path: &Path) -> std::io::Result<()> {
    let metadata = fs::symlink_metadata(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            io_invalid(format!(
                "authenticated v2 graph references missing object {}",
                path.file_name()
                    .and_then(|name| name.to_str())
                    .unwrap_or("<unknown>")
            ))
        } else {
            error
        }
    })?;
    if !metadata.file_type().is_file() || metadata.file_type().is_symlink() {
        return Err(io_invalid(format!(
            "v2 object {} is not a real regular file; preserving it",
            path.display()
        )));
    }
    #[cfg(unix)]
    if metadata.nlink() != 1 {
        return Err(io_invalid(format!(
            "v2 object {} has {} hard links; preserving all possible conflict evidence",
            path.display(),
            metadata.nlink()
        )));
    }
    Ok(())
}

impl<'a> GraphWalker<'a> {
    fn new(base_path: &'a Path, key: &'a [u8; 32]) -> Self {
        Self {
            base_path,
            key,
            expectations: HashMap::new(),
            protected: HashSet::new(),
            validated_orphans: HashSet::new(),
            visiting: HashSet::new(),
        }
    }

    fn expect(&mut self, reference: ObjectRef, expected: ExpectedObject) -> std::io::Result<()> {
        if let Some((prior_kind, prior_digest)) = self.expectations.get(&reference.id) {
            if *prior_kind != expected || *prior_digest != reference.digest {
                return Err(io_invalid(format!(
                    "v2 object {} is referenced with conflicting kind, size, or digest expectations",
                    object_name(&reference.id)
                )));
            }
            return Ok(());
        }
        let path = object_path(self.base_path, &reference)?;
        verify_object_file_regular(&path)?;
        self.expectations
            .insert(reference.id, (expected, reference.digest));
        Ok(())
    }

    fn walk_live(&mut self, reference: ObjectRef, expected: ExpectedObject) -> std::io::Result<()> {
        self.walk(reference, expected, true)
    }

    fn walk_orphan(
        &mut self,
        reference: ObjectRef,
        expected: ExpectedObject,
    ) -> std::io::Result<()> {
        self.walk(reference, expected, false)
    }

    fn walk(
        &mut self,
        reference: ObjectRef,
        expected: ExpectedObject,
        protect: bool,
    ) -> std::io::Result<()> {
        if expected == ExpectedObject::Generation {
            return self.walk_generation_chain_until(reference, protect, None);
        }
        self.expect(reference, expected)?;
        if protect && self.protected.contains(&reference.id) {
            return Ok(());
        }
        if !protect
            && (self.protected.contains(&reference.id)
                || self.validated_orphans.contains(&reference.id))
        {
            return Ok(());
        }
        if !self.visiting.insert(reference.id) {
            return Err(io_invalid(format!(
                "authenticated v2 object graph contains a cycle at {}",
                object_name(&reference.id)
            )));
        }
        let result = self.walk_children(reference, expected, protect);
        self.visiting.remove(&reference.id);
        result?;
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
        let mut reached_stop = false;
        loop {
            self.expect(current, ExpectedObject::Generation)?;
            if stop_at.is_none()
                && ((protect && self.protected.contains(&current.id))
                    || (!protect
                        && (self.protected.contains(&current.id)
                            || self.validated_orphans.contains(&current.id))))
            {
                break;
            }
            if !local.insert(current.id) {
                return Err(io_invalid(format!(
                    "authenticated v2 generation history contains a cycle at {}",
                    object_name(&current.id)
                )));
            }
            let generation = read_generation_record(self.base_path, self.key, current)?;
            self.walk(generation.index, ExpectedObject::Index, protect)?;

            if let Some(origin) = generation.origin {
                self.expect(origin, ExpectedObject::Generation)?;
                let origin_record = read_generation_record(self.base_path, self.key, origin)?;
                let valid_origin = origin_record.lineage_id == generation.lineage_id
                    && origin_record.previous.is_none()
                    && origin_record.origin.is_none()
                    && ((origin_record.number == 1 && origin_record.checkpoint.is_none())
                        || (origin_record.number > 1 && origin_record.checkpoint.is_some()));
                if !valid_origin {
                    return Err(io_invalid(
                        "authenticated v2 generation names an invalid lineage origin",
                    ));
                }
            }

            chain.push(current.id);
            if let Some((floor_ref, floor_number)) = stop_at
                && current == floor_ref
            {
                if generation.number != floor_number {
                    return Err(io_invalid(
                        "authenticated v2 retention floor generation number disagrees with ledger tip",
                    ));
                }
                reached_stop = true;
                break;
            }
            let Some(previous) = generation.previous else {
                // Terminates cleanly at generation 1 OR an OriginCheckpoint generation.
                break;
            };
            self.expect(previous, ExpectedObject::Generation)?;
            let previous_record = read_generation_record(self.base_path, self.key, previous)?;
            let expected_origin = previous_record.origin.unwrap_or(previous);
            if previous_record.number.checked_add(1) != Some(generation.number)
                || previous_record.lineage_id != generation.lineage_id
                || generation.origin != Some(expected_origin)
            {
                return Err(io_invalid(
                    "authenticated v2 generation history has inconsistent lineage metadata",
                ));
            }
            current = previous;
        }
        if stop_at.is_some() && !reached_stop {
            return Err(io_invalid(
                "authenticated v2 retention window walk did not reach its declared floor generation",
            ));
        }
        if protect {
            self.protected.extend(chain);
        } else {
            self.validated_orphans.extend(chain);
        }
        Ok(())
    }

    fn walk_children(
        &mut self,
        reference: ObjectRef,
        expected: ExpectedObject,
        protect: bool,
    ) -> std::io::Result<()> {
        match expected {
            ExpectedObject::Data => {
                let bytes = read_object(self.base_path, self.key, ObjectKind::Data, &reference)?;
                if bytes.len() > CHUNK_SIZE {
                    return Err(io_invalid("authenticated v2 data chunk is oversized"));
                }
            }
            ExpectedObject::Tree(height) => {
                let node = read_tree(self.base_path, self.key, &reference, height)?;
                for slot in node.slots {
                    let child = if height == 0 {
                        ExpectedObject::Data
                    } else {
                        ExpectedObject::Tree(height - 1)
                    };
                    self.walk(slot.child, child, protect)?;
                }
            }
            ExpectedObject::FileRoot(expected_size) => {
                let bytes =
                    read_object(self.base_path, self.key, ObjectKind::FileRoot, &reference)?;
                let root: FileRoot = serde_json::from_slice(&bytes).map_err(|error| {
                    io_invalid(format!("parse authenticated v2 file root: {error}"))
                })?;
                if root.format_version != FORMAT_VERSION
                    || root.size != expected_size
                    || root.height > MAX_TREE_HEIGHT
                    || (root.tree.is_none() && root.height != 0)
                {
                    return Err(io_invalid("authenticated v2 file root is inconsistent"));
                }
                if let Some(tree) = root.tree {
                    self.walk(tree, ExpectedObject::Tree(root.height), protect)?;
                }
            }
            ExpectedObject::Index => {
                let bytes = read_object(self.base_path, self.key, ObjectKind::Index, &reference)?;
                let index: DiskIndex = serde_json::from_slice(&bytes).map_err(|error| {
                    io_invalid(format!("parse authenticated v2 index: {error}"))
                })?;
                validate_disk_index(&index).map_err(io_invalid)?;
                for entry in index
                    .inodes
                    .values()
                    .filter(|entry| entry.kind == InodeKind::File)
                {
                    if entry.disk_filename.is_empty() {
                        if entry.size != 0 {
                            return Err(io_invalid(
                                "nonempty v2 index file has no authenticated file root",
                            ));
                        }
                        continue;
                    }
                    let file_root = decode_file_root(&entry.disk_filename).ok_or_else(|| {
                        io_invalid("v2 index contains an invalid file-root reference")
                    })?;
                    self.walk(file_root, ExpectedObject::FileRoot(entry.size), protect)?;
                }
            }
            ExpectedObject::Generation => unreachable!("generation chains are iterative"),
        }
        Ok(())
    }

    fn identify_orphan(
        &self,
        identity: &ObjectIdentity,
    ) -> std::io::Result<Option<ExpectedObject>> {
        let path = object_path(self.base_path, &identity.reference)?;
        let ciphertext = read_bounded_regular(&path, MAX_INDEX_CIPHERTEXT)?;
        if ciphertext.len() as u64 != identity.ciphertext_len
            || digest_bytes(&ciphertext) != identity.reference.digest
        {
            return Err(io_invalid(format!(
                "immutable v2 object {} changed while being scanned",
                path.display()
            )));
        }
        let mut authenticated = Vec::new();
        for kind in [
            ObjectKind::Data,
            ObjectKind::Tree,
            ObjectKind::FileRoot,
            ObjectKind::Index,
            ObjectKind::Generation,
        ] {
            let max_ciphertext = kind
                .max_plaintext_len()
                .checked_add(CIPHERTEXT_OVERHEAD)
                .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EFBIG))?;
            if ciphertext.len() as u64 > max_ciphertext {
                continue;
            }
            if let Ok(bytes) = crate::crypto::decrypt_bytes(
                self.key,
                &ciphertext,
                &object_aad(kind, &identity.reference.id),
            ) && bytes.len() as u64 <= kind.max_plaintext_len()
            {
                authenticated.push((kind, bytes));
            }
        }
        if authenticated.is_empty() {
            return Ok(None);
        }
        if authenticated.len() != 1 {
            return Err(io_invalid(format!(
                "unreachable object {} authenticates as multiple supported v2 object kinds; preserving it",
                object_name(&identity.reference.id)
            )));
        }
        let (kind, bytes) = authenticated.pop().expect("one authenticated kind");
        match kind {
            ObjectKind::Data => Ok(Some(ExpectedObject::Data)),
            ObjectKind::Tree => {
                let tree: TreeNode = serde_json::from_slice(&bytes).map_err(|error| {
                    io_invalid(format!("parse unreachable authenticated v2 tree: {error}"))
                })?;
                if tree.format_version != FORMAT_VERSION || tree.height > MAX_TREE_HEIGHT {
                    return Err(io_invalid(
                        "unreachable authenticated v2 tree has invalid version/height",
                    ));
                }
                Ok(Some(ExpectedObject::Tree(tree.height)))
            }
            ObjectKind::FileRoot => {
                let root: FileRoot = serde_json::from_slice(&bytes).map_err(|error| {
                    io_invalid(format!(
                        "parse unreachable authenticated v2 file root: {error}"
                    ))
                })?;
                if root.format_version != FORMAT_VERSION || root.height > MAX_TREE_HEIGHT {
                    return Err(io_invalid(
                        "unreachable authenticated v2 file root is malformed",
                    ));
                }
                Ok(Some(ExpectedObject::FileRoot(root.size)))
            }
            ObjectKind::Index => Ok(Some(ExpectedObject::Index)),
            ObjectKind::Generation => Ok(Some(ExpectedObject::Generation)),
        }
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
    let id_hex = name.strip_suffix(".z2").ok_or_else(|| {
        io_invalid(format!(
            "v2 objects directory contains unexpected entry {name:?}; preserving it"
        ))
    })?;
    from_hex::<16>(id_hex).ok_or_else(|| {
        io_invalid(format!(
            "v2 objects directory contains noncanonical object name {name:?}; preserving it"
        ))
    })
}

fn read_object_identity_at(path: &Path, id: [u8; 16]) -> std::io::Result<ObjectIdentity> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_file() || metadata.file_type().is_symlink() {
        return Err(io_invalid(format!(
            "v2 object {} is not a real regular file; preserving it",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        if metadata.nlink() != 1 {
            return Err(io_invalid(format!(
                "v2 object {} has {} hard links; preserving all possible conflict evidence",
                path.display(),
                metadata.nlink()
            )));
        }
    }
    let ciphertext = read_bounded_regular(path, MAX_INDEX_CIPHERTEXT)?;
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

/// Streams all immutable `.z2` objects in `objects_dir` (and optionally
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
                        "v2 objects directory contains a non-UTF-8 entry; preserving it",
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
                            "planned v2 GC object {} exists in source and quarantine; preserving both",
                            object_name(&id)
                        )));
                    }
                    return Err(io_invalid("duplicate immutable v2 object identifier"));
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

/// Pass 0: validates the v2 namespace directory and streams `<ns>/objects/`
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
        .ok_or_else(|| io_invalid("v2 object namespace has a non-UTF-8 name"))?
        .to_string();
    for directory in [
        &namespace,
        &namespace.join(OBJECTS_DIRECTORY),
        &namespace.join(EVIDENCE_DIRECTORY),
    ] {
        let metadata = fs::symlink_metadata(directory)?;
        if !metadata.file_type().is_dir() || metadata.file_type().is_symlink() {
            return Err(io_invalid(format!(
                "{} is not a real v2 backing directory",
                directory.display()
            )));
        }
    }
    for entry in fs::read_dir(&namespace)? {
        let entry = entry?;
        budget
            .charge("v2 object-namespace inventory")
            .map_err(io_invalid)?;
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            return Err(io_invalid(
                "v2 object namespace contains a non-UTF-8 conflict artifact",
            ));
        };
        if !matches!(
            name.as_str(),
            OBJECTS_DIRECTORY | EVIDENCE_DIRECTORY | GC_DIRECTORY | ledger::LEDGER_DIRECTORY
        ) {
            return Err(io_invalid(format!(
                "v2 object namespace contains unexpected entry {name:?}; preserving it"
            )));
        }
    }

    let objects = namespace.join(OBJECTS_DIRECTORY);
    let mut histogram = [0usize; 256];
    for entry in fs::read_dir(&objects)? {
        let entry = entry?;
        budget
            .charge_object("immutable v2 object inventory")
            .map_err(io_invalid)?;
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            return Err(io_invalid(
                "v2 objects directory contains a non-UTF-8 entry; preserving it",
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

fn decode_root_bytes(key: &[u8; 32], ciphertext: Vec<u8>) -> std::io::Result<ObjectRef> {
    let plaintext = decrypt_bytes_owned(key, ciphertext, ROOT_AAD).map_err(io_invalid)?;
    let pointer: RootPointer = serde_json::from_slice(&plaintext)
        .map_err(|error| io_invalid(format!("parse authenticated v2 root: {error}")))?;
    if pointer.magic != ROOT_MAGIC || pointer.format_version != FORMAT_VERSION {
        return Err(io_invalid(
            "authenticated v2 GC root has an unsupported format",
        ));
    }
    Ok(pointer.generation)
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
    key: &[u8; 32],
    budget: &mut GcScanBudget,
    anchors: &mut Vec<FileIdentity>,
    generation_roots: &mut Vec<ObjectRef>,
) -> std::io::Result<()> {
    for entry in fs::read_dir(base_path)? {
        let entry = entry?;
        budget
            .charge("top-level v2 ready-control inventory")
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
            generation_roots.push(decode_root_bytes(key, ciphertext)?);
        } else if manifest_ready {
            let (identity, ciphertext) =
                file_identity(base_path, &entry.path(), MAX_MANIFEST_CIPHERTEXT)?;
            anchors.push(identity);
            let manifest = decode_manifest_ciphertext(key, ciphertext)?;
            push_manifest_roots(&manifest, generation_roots);
        } else if name.starts_with(ROOT_READY_PREFIX) || name.starts_with(MANIFEST_READY_PREFIX) {
            return Err(io_invalid(format!(
                "unsupported or conflicted v2 staging evidence {name:?}; preserving it"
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
    key: &[u8; 32],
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
                "v2 evidence directory contains a non-UTF-8 entry; preserving it",
            ));
        };
        if name.contains(".untrusted") || name.contains("-untrusted") {
            return Err(io_invalid(format!(
                "v2 evidence contains untrusted artifact {name:?}; preserving every object"
            )));
        }
        let Some(kind) = evidence_kind(&name) else {
            return Err(io_invalid(format!(
                "v2 evidence contains unsupported or conflicted artifact {name:?}; preserving every object"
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
            generation_roots.push(decode_root_bytes(key, ciphertext)?);
        } else {
            let rest = name
                .strip_prefix("normal-")
                .ok_or_else(|| io_invalid("v2 manifest evidence has an invalid name"))?;
            let transaction_hex = rest
                .get(..32)
                .ok_or_else(|| io_invalid("v2 manifest evidence has a truncated name"))?;
            let transaction_id = from_hex::<16>(transaction_hex)
                .ok_or_else(|| io_invalid("v2 manifest evidence has an invalid transaction"))?;
            let manifest = decode_manifest_ciphertext(key, ciphertext.clone())?;
            if manifest.transaction_id != transaction_id {
                return Err(io_invalid(format!(
                    "retained v2 manifest evidence {} is bound to a different transaction",
                    entry.path().display()
                )));
            }
            if let Some(retained) = name
                .strip_prefix(&format!("normal-{transaction_hex}-manifest."))
                .filter(|suffix| *suffix != "durable")
            {
                debug_assert!(retained == "retained" || numbered_suffix(retained, "retained-"));
                let durable = evidence.join(format!("normal-{transaction_hex}-manifest.durable"));
                let durable_ciphertext =
                    read_bounded_regular(&durable, MAX_MANIFEST_CIPHERTEXT).map_err(|error| {
                        io_invalid(format!(
                            "retained v2 manifest evidence {} has no readable durable anchor: {error}",
                            entry.path().display()
                        ))
                    })?;
                if ciphertext != durable_ciphertext {
                    return Err(io_invalid(format!(
                        "retained v2 manifest evidence {} differs from its durable transaction anchor",
                        entry.path().display()
                    )));
                }
            }
            push_manifest_roots(&manifest, generation_roots);
        }
    }
    Ok(())
}

fn plan_id(core: &GcPlanCore) -> std::io::Result<String> {
    let bytes = serde_json::to_vec(core)
        .map_err(|error| io_invalid(format!("serialize deterministic v2 GC plan: {error}")))?;
    Ok(to_hex(&digest_bytes(&bytes)))
}

struct GcPlanSizeLimiter {
    written: u64,
    maximum: u64,
}

impl std::io::Write for GcPlanSizeLimiter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let total = self
            .written
            .checked_add(bytes.len() as u64)
            .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EFBIG))?;
        if total > self.maximum {
            return Err(std::io::Error::from_raw_os_error(libc::EFBIG));
        }
        self.written = total;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn ensure_plan_fits(plan: &GcPlan) -> std::io::Result<()> {
    let maximum = MAX_GC_PLAN_CIPHERTEXT
        .checked_sub(CIPHERTEXT_OVERHEAD)
        .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EFBIG))?;
    let mut limiter = GcPlanSizeLimiter {
        written: 0,
        maximum,
    };
    serde_json::to_writer(&mut limiter, plan).map_err(|error| {
        if error.is_io() {
            std::io::Error::from_raw_os_error(libc::EFBIG)
        } else {
            io_invalid(format!("serialize bounded v2 GC plan: {error}"))
        }
    })
}

fn collect_live_walk(
    base_path: &Path,
    key: &[u8; 32],
    kdf_fingerprint: &RecoveryFingerprint,
    resume_plan_id: Option<&str>,
) -> std::io::Result<LiveWalk> {
    let mut scan_budget = GcScanBudget::production();
    collect_live_walk_with_budget(
        base_path,
        key,
        kdf_fingerprint,
        resume_plan_id,
        &mut scan_budget,
    )
}

fn collect_live_walk_with_budget(
    base_path: &Path,
    key: &[u8; 32],
    kdf_fingerprint: &RecoveryFingerprint,
    resume_plan_id: Option<&str>,
    scan_budget: &mut GcScanBudget,
) -> std::io::Result<LiveWalk> {
    if backing_entry_exists(&base_path.join(WRITE_MANIFEST))? {
        return Err(io_invalid(
            "an authenticated normal-write manifest is pending; recover it before GC",
        ));
    }
    let (object_namespace, objects_dir, histogram) =
        validate_namespace_and_histogram(base_path, scan_budget)?;
    let (ledger_tip, ledger_anchors) =
        ledger::audit_ledger_for_gc(base_path, key, kdf_fingerprint, scan_budget)?;

    let mut anchors = Vec::new();
    let mut generation_roots = Vec::new();

    anchors.extend(ledger_anchors);

    let root_path = base_path.join(ROOT_FILE);
    let (root_identity, root_ciphertext) =
        file_identity(base_path, &root_path, MAX_ROOT_CIPHERTEXT)?;
    anchors.push(root_identity);
    generation_roots.push(decode_root_bytes(key, root_ciphertext)?);
    let (_, current) = load(base_path, key)?;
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
        return Err(io_invalid("duplicate v2 GC anchor path"));
    }

    let mut walker = GraphWalker::new(base_path, key);
    for generation in generation_roots {
        walker.walk_live(generation, ExpectedObject::Generation)?;
    }
    // Verify ledger tip lineage matches the canonical store root and honor
    // any replica-local retention window from `_tip.age`.
    if let Some(tip) = ledger_tip {
        if tip.lineage_id != current.lineage_id {
            return Err(io_invalid(
                "v2 evidence ledger tip lineage disagrees with canonical store root",
            ));
        }
        if let Some(window) = tip.retained_prior_window {
            let active_ckpt = active_origin_checkpoint(base_path, key, &current)?.ok_or_else(
                || {
                    io_invalid(
                        "v2 ledger retained_prior_window exists without an active origin checkpoint",
                    )
                },
            )?;
            if window.head_generation != active_ckpt.prior_head
                || window.head_number != active_ckpt.prior_head_number
            {
                return Err(io_invalid(
                    "v2 ledger retained_prior_window head disagrees with active origin checkpoint",
                ));
            }
            walker.walk_generation_chain_until(
                window.head_generation,
                true,
                Some((window.floor_generation, window.floor_number)),
            )?;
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
    })
}

fn scan_with_context(
    base_path: &Path,
    key: &[u8; 32],
    kdf_fingerprint: &RecoveryFingerprint,
    resume_plan_id: Option<&str>,
) -> std::io::Result<Scan> {
    let LiveWalk {
        object_namespace,
        objects_dir,
        histogram,
        anchors,
        expectations,
        protected,
    } = collect_live_walk(base_path, key, kdf_fingerprint, resume_plan_id)?;
    let mut walker = GraphWalker::new(base_path, key);
    walker.expectations = expectations;
    walker.protected = protected;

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
    let mut candidates = Vec::new();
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
                        io_invalid("protected v2 object is missing its authenticated expectation")
                    })?;
                if expected_digest != identity.reference.digest {
                    return Err(io_invalid(format!(
                        "protected v2 object {} changed during GC scan",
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
                        if candidates.len() < candidate_cap {
                            candidates.push(identity);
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
            "protected v2 object disappeared between graph walk and streaming inventory",
        ));
    }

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
        kdf_fingerprint: kdf_fingerprint.clone(),
        anchors,
        candidates,
        preserved_unidentified,
        inventory_summary: summary,
    };
    let id = plan_id(&core)?;
    let plan = GcPlan {
        gc_version: GC_VERSION,
        plan_id: id,
        core,
    };
    ensure_plan_fits(&plan)?;
    Ok(Scan {
        plan,
        reachable_objects,
    })
}

fn scan(
    base_path: &Path,
    key: &[u8; 32],
    kdf_fingerprint: &RecoveryFingerprint,
) -> std::io::Result<Scan> {
    scan_with_context(base_path, key, kdf_fingerprint, None)
}

fn load_key(base_path: &Path, passphrase: &str) -> Result<([u8; 32], RecoveryFingerprint), String> {
    let (kdf, fingerprint) = load_kdf_with_fingerprint(base_path)?
        .ok_or_else(|| "v2 GC requires Argon2id KDF metadata".to_string())?;
    let key = try_derive_key(passphrase, &kdf)?;
    Ok((key, fingerprint))
}

fn scan_for_command(base_path: &Path, passphrase: &str) -> Result<Scan, String> {
    crate::fs::ensure_no_head_siblings(base_path).map_err(|error| error.to_string())?;
    if !backing_entry_exists(&base_path.join(ROOT_FILE))
        .map_err(|error| format!("inspect the store root: {error}"))?
    {
        return Err("no store root exists; there is nothing to clean up".to_string());
    }
    let (key, kdf_fingerprint) = load_key(base_path, passphrase)?;
    scan(base_path, &key, &kdf_fingerprint).map_err(|error| error.to_string())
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
            "v2 GC plan ID must be 64 lowercase hexadecimal digits",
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
            "staged v2 GC {} control {} is not a bounded real regular file",
            kind.token(),
            path.display()
        )));
    }
    #[cfg(unix)]
    if before.nlink() != 1 {
        return Err(io_invalid(format!(
            "staged v2 GC {} control {} has {} links; preserving every name",
            kind.token(),
            path.display(),
            before.nlink()
        )));
    }
    let bytes = read_bounded_regular(path, kind.maximum_ciphertext_len())?;
    let after = fs::symlink_metadata(path)?;
    if !after.file_type().is_file() || after.len() != before.len() {
        return Err(io_invalid(format!(
            "staged v2 GC {} control {} changed while being inventoried",
            kind.token(),
            path.display()
        )));
    }
    #[cfg(unix)]
    if after.dev() != before.dev() || after.ino() != before.ino() || after.nlink() != 1 {
        return Err(io_invalid(format!(
            "staged v2 GC {} control {} changed identity while being inventoried",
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
    let mut aad = Vec::with_capacity(GC_PLAN_AAD_PREFIX.len() + id.len());
    aad.extend_from_slice(GC_PLAN_AAD_PREFIX);
    aad.extend_from_slice(id.as_bytes());
    aad
}

fn marker_aad(id: &str, operation: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(GC_MARKER_AAD_PREFIX.len() + id.len() + operation.len() + 1);
    aad.extend_from_slice(GC_MARKER_AAD_PREFIX);
    aad.extend_from_slice(id.as_bytes());
    aad.push(0);
    aad.extend_from_slice(operation.as_bytes());
    aad
}

fn validate_plan(plan: &GcPlan, expected_id: &str) -> std::io::Result<()> {
    if plan.core.format_version != FORMAT_VERSION
        || plan.plan_id != expected_id
        || plan_id(&plan.core)? != expected_id
    {
        return Err(io_invalid("authenticated v2 GC plan is malformed"));
    }
    if plan.gc_version != GC_VERSION {
        return Err(io_invalid(
            "authenticated v2 GC plan has unsupported version",
        ));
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
            "v2 GC plan inventory summary counts are inconsistent",
        ));
    }
    let mut prior = None;
    let mut candidates = HashSet::new();
    for candidate in &plan.core.candidates {
        if prior.is_some_and(|id| id >= candidate.reference.id)
            || !candidates.insert(candidate.reference.id)
        {
            return Err(io_invalid("v2 GC candidate inventory is not canonical"));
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
                "v2 GC preserved-unidentified inventory is not canonical",
            ));
        }
        prior = Some(object.reference.id);
    }
    Ok(())
}

fn read_gc_plan(base_path: &Path, key: &[u8; 32], id: &str) -> std::io::Result<Option<GcPlan>> {
    let paths = operation_paths(base_path, id)?;
    let operation_directory = match open_real_directory(&paths.operation) {
        Ok(directory) => directory,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    verify_open_directory_path(
        &operation_directory,
        &paths.operation,
        "v2 GC operation directory",
    )?;
    let plan = open_authenticated_plan(&operation_directory, key, id)?.map(|(plan, _file)| plan);
    verify_open_directory_path(
        &operation_directory,
        &paths.operation,
        "v2 GC operation directory",
    )?;
    Ok(plan)
}

fn ensure_operation_directories(paths: &OperationPaths) -> std::io::Result<()> {
    let namespace = paths
        .gc_root
        .parent()
        .ok_or_else(|| io_invalid("v2 GC root has no namespace parent"))?;
    ensure_directory(&paths.gc_root, namespace)?;
    ensure_directory(&paths.operation, &paths.gc_root)?;
    ensure_directory(&paths.quarantine, &paths.operation)?;
    for path in [&paths.gc_root, &paths.operation, &paths.quarantine] {
        let metadata = fs::symlink_metadata(path)?;
        if !metadata.file_type().is_dir() || metadata.file_type().is_symlink() {
            return Err(io_invalid(format!(
                "{} is not a real v2 GC directory",
                path.display()
            )));
        }
    }
    sync_directory(namespace, "persist or recover v2 GC root directory")?;
    sync_directory(
        &paths.gc_root,
        "persist or recover v2 GC operation directory",
    )?;
    sync_directory(
        &paths.operation,
        "persist or recover v2 GC quarantine directory",
    )?;
    Ok(())
}

fn persist_gc_plan(base_path: &Path, key: &[u8; 32], plan: &GcPlan) -> std::io::Result<()> {
    let paths = operation_paths(base_path, &plan.plan_id)?;
    ensure_operation_directories(&paths)?;
    let operation_directory = open_real_directory(&paths.operation)?;
    verify_open_directory_path(
        &operation_directory,
        &paths.operation,
        "v2 GC operation directory",
    )?;
    if let Some((existing, file)) =
        open_authenticated_plan(&operation_directory, key, &plan.plan_id)?
    {
        if existing != *plan {
            return Err(io_invalid(
                "existing authenticated v2 GC plan differs from this preview",
            ));
        }
        sync_open_file(&file, "persist resumed authenticated v2 GC plan")?;
        sync_open_directory(&operation_directory, "persist resumed v2 GC plan name")?;
        verify_open_directory_path(
            &operation_directory,
            &paths.operation,
            "v2 GC operation directory",
        )?;
        fault::checkpoint(DurabilityEvent::Recovery, "resume authenticated v2 GC plan")?;
        return Ok(());
    }
    let plaintext = serde_json::to_vec(plan)
        .map_err(|error| io_invalid(format!("serialize authenticated v2 GC plan: {error}")))?;
    let ciphertext =
        encrypt_bytes(key, &plaintext, &plan_aad(&plan.plan_id)).map_err(std::io::Error::other)?;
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
        .ok_or_else(|| io_invalid("published v2 GC plan disappeared before authentication"))?;
    if existing != *plan {
        return Err(io_invalid(
            "raced authenticated v2 GC plan differs from this preview",
        ));
    }
    finish_control_publication(
        &operation_directory,
        &paths.operation,
        &file,
        published,
        "v2 GC plan",
    )
}

fn marker_kind(operation: &str) -> std::io::Result<GcControlKind> {
    Ok(match operation {
        "quarantine" => GcControlKind::Quarantine,
        "restore" => GcControlKind::Restore,
        _ => return Err(io_invalid("unsupported v2 GC marker operation")),
    })
}

fn marker_name(operation: &str) -> std::io::Result<&'static str> {
    Ok(marker_kind(operation)?.final_name())
}

fn read_bounded_open_regular(file: &mut File, max_len: u64) -> std::io::Result<Vec<u8>> {
    let before = file.metadata()?;
    if !before.is_file() || before.len() > max_len {
        return Err(io_invalid(format!(
            "opened v2 GC control file is not a bounded regular file ({} bytes; maximum {max_len})",
            before.len()
        )));
    }
    #[cfg(unix)]
    if before.nlink() != 1 {
        return Err(io_invalid(
            "opened v2 GC control file is not a single-link regular file",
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
            "opened v2 GC control file changed while being authenticated",
        ));
    }
    #[cfg(unix)]
    if after.dev() != before.dev() || after.ino() != before.ino() || after.nlink() != 1 {
        return Err(io_invalid(
            "opened v2 GC control file changed identity while being authenticated",
        ));
    }
    Ok(bytes)
}

fn open_authenticated_plan(
    operation_directory: &File,
    key: &[u8; 32],
    id: &str,
) -> std::io::Result<Option<(GcPlan, File)>> {
    let mut file = match openat_readonly(operation_directory, GC_PLAN_FILE) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let ciphertext = read_bounded_open_regular(&mut file, MAX_GC_PLAN_CIPHERTEXT)?;
    let plaintext = decrypt_bytes_owned(key, ciphertext, &plan_aad(id))
        .map_err(|error| io_invalid(format!("authenticate v2 GC plan: {error}")))?;
    let plan: GcPlan = serde_json::from_slice(&plaintext)
        .map_err(|error| io_invalid(format!("parse authenticated v2 GC plan: {error}")))?;
    validate_plan(&plan, id)?;
    Ok(Some((plan, file)))
}

fn open_authenticated_marker(
    operation_directory: &File,
    key: &[u8; 32],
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
    let plaintext = decrypt_bytes_owned(key, ciphertext, &marker_aad(id, operation))
        .map_err(|error| io_invalid(format!("authenticate v2 GC {operation} marker: {error}")))?;
    let marker: GcMarker = serde_json::from_slice(&plaintext)
        .map_err(|error| io_invalid(format!("parse v2 GC {operation} marker: {error}")))?;
    if marker.gc_version != GC_VERSION || marker.plan_id != id || marker.operation != operation {
        return Err(io_invalid(format!(
            "authenticated v2 GC {operation} marker is inconsistent"
        )));
    }
    Ok(Some(file))
}

fn read_marker(
    paths: &OperationPaths,
    key: &[u8; 32],
    id: &str,
    operation: &str,
) -> std::io::Result<bool> {
    let operation_directory = open_real_directory(&paths.operation)?;
    verify_open_directory_path(
        &operation_directory,
        &paths.operation,
        "v2 GC operation directory",
    )?;
    let exists = open_authenticated_marker(&operation_directory, key, id, operation)?.is_some();
    verify_open_directory_path(
        &operation_directory,
        &paths.operation,
        "v2 GC operation directory",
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
            "{} is not a real v2 GC quarantine directory",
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
            .charge("v2 GC quarantine inventory")
            .map_err(io_invalid)?;
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            return Err(io_invalid(
                "v2 GC quarantine contains non-UTF-8 conflict evidence",
            ));
        };
        let Some(candidate) = expected.get(&name) else {
            return Err(io_invalid(format!(
                "v2 GC quarantine contains unexpected entry {name:?}; preserving it"
            )));
        };
        verify_object_at(&entry.path(), candidate)?;
    }
    Ok(())
}

fn operation_phase(
    paths: &OperationPaths,
    key: &[u8; 32],
    plan: &GcPlan,
    budget: &mut GcScanBudget,
) -> std::io::Result<GcOperationPhase> {
    validate_quarantine_inventory(paths, plan, budget)?;
    let quarantine_complete = read_marker(paths, key, &plan.plan_id, "quarantine")?;
    let restore_complete = read_marker(paths, key, &plan.plan_id, "restore")?;

    let mut all_quarantined = true;
    for candidate in &plan.core.candidates {
        let state = candidate_state(paths, candidate)?;
        if state != QuarantineState::Quarantined {
            all_quarantined = false;
        }
        let valid = if restore_complete {
            state == QuarantineState::Source
        } else {
            matches!(
                state,
                QuarantineState::Source | QuarantineState::Quarantined
            )
        };
        if !valid {
            return Err(io_invalid(format!(
                "v2 GC operation {} has ambiguous state {:?} for {}; preserving every name",
                plan.plan_id,
                state,
                object_name(&candidate.reference.id)
            )));
        }
    }
    let phase = if restore_complete {
        GcOperationPhase::Restored
    } else if quarantine_complete && all_quarantined {
        GcOperationPhase::Quarantined
    } else {
        GcOperationPhase::Incomplete
    };
    Ok(phase)
}

fn audit_gc_operations_with_budget(
    base_path: &Path,
    key: &[u8; 32],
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
            "{} is not a real v2 GC operation directory",
            gc_root.display()
        )));
    }

    let mut entries = Vec::new();
    for entry in fs::read_dir(&gc_root)? {
        let entry = entry?;
        budget
            .charge("v2 GC operation inventory")
            .map_err(io_invalid)?;
        entries.push(entry);
    }
    entries.sort_by_key(|entry| entry.file_name());
    let mut anchors = Vec::new();
    for entry in entries {
        let Some(id) = entry.file_name().to_str().map(str::to_string) else {
            return Err(io_invalid(
                "v2 GC operation namespace contains non-UTF-8 conflict evidence",
            ));
        };
        validate_plan_id(&id).map_err(|_| {
            io_invalid(format!(
                "v2 GC operation namespace contains unexpected entry {id:?}; preserving it"
            ))
        })?;
        let operation_metadata = fs::symlink_metadata(entry.path())?;
        if !operation_metadata.file_type().is_dir() || operation_metadata.file_type().is_symlink() {
            return Err(io_invalid(format!(
                "v2 GC operation {id} is not a real directory"
            )));
        }
        let paths = operation_paths(base_path, &id)?;
        let mut child_names = HashSet::new();
        let mut staged_control_anchors = Vec::new();
        for child in fs::read_dir(&paths.operation)? {
            let child = child?;
            budget
                .charge("v2 GC control inventory")
                .map_err(io_invalid)?;
            let Some(name) = child.file_name().to_str().map(str::to_string) else {
                return Err(io_invalid(format!(
                    "v2 GC operation {id} contains non-UTF-8 conflict evidence"
                )));
            };
            if !child_names.insert(name.clone()) {
                return Err(io_invalid(format!(
                    "v2 GC operation {id} contains unexpected entry {name:?}; preserving it"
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
                    "v2 GC operation {id} contains unexpected entry {name:?}; preserving it"
                )));
            };
            staged_control_anchors.push(control_stage_identity(base_path, &child.path(), kind)?);
        }

        let plan = read_gc_plan(base_path, key, &id)?;
        let Some(plan) = plan else {
            if resume_plan_id != Some(id.as_str()) {
                return Err(io_invalid(format!(
                    "v2 GC operation {id} has no authenticated plan; resume the exact operation instead of starting another"
                )));
            }
            if child_names.iter().any(|name| {
                name != GC_QUARANTINE_DIRECTORY && parse_control_stage_name(name).is_none()
            }) {
                return Err(io_invalid(format!(
                    "incomplete v2 GC operation {id} contains unauthenticated control artifacts"
                )));
            }
            if child_names.contains(GC_QUARANTINE_DIRECTORY) {
                let metadata = fs::symlink_metadata(&paths.quarantine)?;
                if !metadata.file_type().is_dir()
                    || metadata.file_type().is_symlink()
                    || fs::read_dir(&paths.quarantine)?.next().is_some()
                {
                    return Err(io_invalid(format!(
                        "incomplete v2 GC operation {id} has an ambiguous quarantine"
                    )));
                }
            }
            continue;
        };
        if !child_names.contains(GC_QUARANTINE_DIRECTORY) {
            return Err(io_invalid(format!(
                "authenticated v2 GC operation {id} has no quarantine directory"
            )));
        }
        let phase = operation_phase(&paths, key, &plan, budget)?;
        if phase == GcOperationPhase::Incomplete && resume_plan_id != Some(id.as_str()) {
            return Err(io_invalid(format!(
                "v2 GC operation {id} is incomplete; resume quarantine or restore before starting another preview"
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
                        "v2 GC operation {id} marker {name} disappeared during audit"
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
    key: &[u8; 32],
    resume_plan_id: Option<&str>,
) -> std::io::Result<Vec<FileIdentity>> {
    let mut budget = GcScanBudget::production();
    audit_gc_operations_with_budget(base_path, key, resume_plan_id, &mut budget)
}

pub(super) fn ensure_no_active_gc_for_compaction(
    base_path: &Path,
    key: &[u8; 32],
) -> std::io::Result<()> {
    audit_gc_operations(base_path, key, None).map(|_| ())
}

fn write_marker(
    paths: &OperationPaths,
    key: &[u8; 32],
    id: &str,
    operation: &str,
    gc_version: u32,
) -> std::io::Result<()> {
    let operation_directory = open_real_directory(&paths.operation)?;
    verify_open_directory_path(
        &operation_directory,
        &paths.operation,
        "v2 GC operation directory",
    )?;
    if let Some(file) = open_authenticated_marker(&operation_directory, key, id, operation)? {
        sync_open_file(
            &file,
            "persist resumed authenticated v2 GC operation marker",
        )?;
        sync_open_directory(
            &operation_directory,
            "persist resumed authenticated v2 GC operation marker name",
        )?;
        verify_open_directory_path(
            &operation_directory,
            &paths.operation,
            "v2 GC operation directory",
        )?;
        fault::checkpoint(
            DurabilityEvent::Recovery,
            "resume authenticated v2 GC completion marker",
        )?;
        return Ok(());
    }
    let marker = GcMarker {
        gc_version,
        plan_id: id.to_string(),
        operation: operation.to_string(),
    };
    let plaintext = serde_json::to_vec(&marker)
        .map_err(|error| io_invalid(format!("serialize v2 GC {operation} marker: {error}")))?;
    let ciphertext = encrypt_bytes(key, &plaintext, &marker_aad(id, operation))
        .map_err(std::io::Error::other)?;
    let publication = stage_and_publish_control(
        &operation_directory,
        &paths.operation,
        marker_kind(operation)?,
        &ciphertext,
    )?;
    let file = open_authenticated_marker(&operation_directory, key, id, operation)?
        .ok_or_else(|| io_invalid("published v2 GC marker disappeared before authentication"))?;
    finish_control_publication(
        &operation_directory,
        &paths.operation,
        &file,
        publication,
        "v2 GC marker",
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
        || before.len() > MAX_INDEX_CIPHERTEXT
    {
        return Err(io_invalid(format!(
            "v2 GC object {name:?} is not the exact planned single-link regular file"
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
            "v2 GC object {name:?} differs from its authenticated plan"
        )));
    }
    let after = file.metadata()?;
    if after.dev() != before.dev()
        || after.ino() != before.ino()
        || after.nlink() != 1
        || after.len() != before.len()
    {
        return Err(io_invalid(format!(
            "v2 GC object {name:?} changed while being authenticated"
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
            "staged v2 GC control changed before atomic publication",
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
        "write fresh staged authenticated v2 GC control",
    )?;
    sync_open_file(&file, "persist fresh staged authenticated v2 GC control")?;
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
                "publish staged authenticated v2 GC control",
            )?;
            sync_open_directory(
                operation_directory,
                "persist authenticated v2 GC control final name",
            )?;
            Ok(ControlPublication::Published(staged.verified))
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            sync_open_directory(
                operation_directory,
                "preserve raced staged v2 GC control evidence",
            )?;
            Ok(ControlPublication::Existing)
        }
        Err(error) => {
            sync_open_directory(
                operation_directory,
                "preserve failed staged v2 GC control evidence",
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
        "v2 GC operation directory",
    )?;
    let staged = create_staged_control(operation_directory, kind, ciphertext)?;
    let publication = publish_staged_control(operation_directory, staged, kind.final_name())?;
    verify_open_directory_path(
        operation_directory,
        operation_path,
        "v2 GC operation directory",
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
            sync_open_file(final_file, "persist raced authenticated v2 GC control")?;
            sync_open_directory(
                operation_directory,
                "persist raced authenticated v2 GC control final name",
            )?;
            fault::checkpoint(
                DurabilityEvent::Recovery,
                "resume raced authenticated v2 GC control publication",
            )?;
        }
    }
    verify_open_directory_path(
        operation_directory,
        operation_path,
        "v2 GC operation directory",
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
                "v2 GC candidate {name} is {actual:?}, not {expected:?}, before {operation}; preserving the operation evidence"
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
            "v2 GC object {} is not the planned regular file",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if before.nlink() != 1 {
            return Err(io_invalid(format!(
                "v2 GC object {} has {} hard links; preserving every name",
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
            "v2 GC object {} differs from its authenticated plan",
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
                "v2 GC object {} changed identity while being authenticated",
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
                "v2 GC object {} changed while being authenticated",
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

fn revalidate_anchors_and_kdf(base_path: &Path, plan: &GcPlan) -> std::io::Result<()> {
    let (_, current_kdf_fingerprint) = load_kdf_with_fingerprint(base_path)
        .map_err(io_invalid)?
        .ok_or_else(|| io_invalid("KDF metadata disappeared during v2 GC"))?;
    if current_kdf_fingerprint != plan.core.kdf_fingerprint {
        return Err(io_invalid(
            "KDF metadata changed after v2 GC preview; preserving the operation",
        ));
    }
    if backing_entry_exists(&base_path.join(WRITE_MANIFEST))? {
        return Err(io_invalid(
            "an authenticated normal-write manifest appeared during v2 GC; preserving the operation",
        ));
    }
    let namespace = namespace_directory(base_path);
    let ledger_manifest = namespace
        .join(ledger::LEDGER_DIRECTORY)
        .join(ledger::LEDGER_MANIFEST_FILE);
    if backing_entry_exists(&ledger_manifest)? {
        return Err(io_invalid(
            "an authenticated v2 ledger manifest appeared during v2 GC; preserving the operation",
        ));
    }
    for anchor in &plan.core.anchors {
        let path = base_path.join(&anchor.relative_path);
        let max_len = anchor
            .ciphertext_len
            .max(MAX_INDEX_CIPHERTEXT)
            .max(MAX_GC_PLAN_CIPHERTEXT);
        let (actual, _) = file_identity(base_path, &path, max_len).map_err(|error| {
            io_invalid(format!(
                "v2 GC anchor {} changed or disappeared after preview: {error}",
                anchor.relative_path
            ))
        })?;
        if &actual != anchor {
            return Err(io_invalid(
                "v2 GC anchors changed after preview; preserve the quarantine and create no new mutations",
            ));
        }
    }
    Ok(())
}

fn validate_resume_snapshot(
    base_path: &Path,
    key: &[u8; 32],
    plan: &GcPlan,
) -> std::io::Result<()> {
    let (_, current_kdf_fingerprint) = load_kdf_with_fingerprint(base_path)
        .map_err(io_invalid)?
        .ok_or_else(|| io_invalid("KDF metadata disappeared during v2 GC"))?;
    if current_kdf_fingerprint != plan.core.kdf_fingerprint {
        return Err(io_invalid(
            "KDF metadata changed after v2 GC preview; preserving the operation",
        ));
    }
    let current = collect_live_walk(
        base_path,
        key,
        &current_kdf_fingerprint,
        Some(&plan.plan_id),
    )?;
    if current.object_namespace != plan.core.object_namespace
        || current.anchors != plan.core.anchors
    {
        return Err(io_invalid(
            "v2 GC anchors changed after preview; preserve the quarantine and create no new mutations",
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
                "v2 GC quarantine contains non-UTF-8 conflict evidence",
            ));
        };
        let id = parse_canonical_object_filename(&name)?;
        if !candidate_map.contains_key(&id) {
            return Err(io_invalid(format!(
                "v2 GC quarantine contains unexpected entry {name:?}; preserving it"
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
                    .ok_or_else(|| io_invalid("v2 GC quarantine contains an unexpected object"))?;
                if expected != &identity {
                    return Err(io_invalid(format!(
                        "quarantined v2 GC object {} differs from authenticated plan",
                        object_name(&identity.reference.id)
                    )));
                }
                if current.protected.contains(&identity.reference.id) {
                    return Err(io_invalid(format!(
                        "quarantined v2 GC object {} became protected after preview",
                        object_name(&identity.reference.id)
                    )));
                }
                seen_candidates += 1;
            } else {
                if let Some(expected) = candidate_map.get(&identity.reference.id) {
                    if *expected != &identity {
                        return Err(io_invalid(format!(
                            "planned v2 GC object {} changed after preview",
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
                            io_invalid(
                                "protected v2 object is missing its authenticated expectation",
                            )
                        })?;
                    if expected_digest != identity.reference.digest {
                        return Err(io_invalid(format!(
                            "protected v2 object {} changed after GC preview",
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
            "planned v2 GC object is missing from source and quarantine",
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
            "v2 object inventory changed after GC preview; refusing stale or provider-raced plan",
        ));
    }
    Ok(())
}

fn sync_directory(path: &Path, context: &str) -> std::io::Result<()> {
    File::open(path)?.sync_all()?;
    fault::checkpoint(DurabilityEvent::DirectorySync, context)
}

fn quarantine_plan(base_path: &Path, key: &[u8; 32], plan: &GcPlan) -> std::io::Result<()> {
    if plan.core.candidates.is_empty() {
        return Err(io_invalid("v2 GC preview contains no orphan candidates"));
    }
    persist_gc_plan(base_path, key, plan)?;
    let paths = operation_paths(base_path, &plan.plan_id)?;
    if read_marker(&paths, key, &plan.plan_id, "restore")? {
        return Err(io_invalid(
            "v2 GC plan has already been restored; it cannot be quarantined again",
        ));
    }
    validate_resume_snapshot(base_path, key, plan)?;
    let objects_directory = open_real_directory(&paths.objects)?;
    let quarantine_directory = open_real_directory(&paths.quarantine)?;
    for candidate in &plan.core.candidates {
        revalidate_anchors_and_kdf(base_path, plan)?;
        verify_open_directory_path(&objects_directory, &paths.objects, "v2 object namespace")?;
        verify_open_directory_path(
            &quarantine_directory,
            &paths.quarantine,
            "v2 GC quarantine directory",
        )?;
        let name = object_name(&candidate.reference.id);
        let (state, source, quarantined) =
            candidate_state_in_directories(&objects_directory, &quarantine_directory, candidate)?;
        match state {
            QuarantineState::Source => {
                let verified = source.ok_or_else(|| {
                    io_invalid(format!(
                        "v2 GC candidate {name} disappeared before quarantine rename"
                    ))
                })?;
                renameat_noreplace(&objects_directory, &quarantine_directory, &name)?;
                fault::checkpoint(
                    DurabilityEvent::Rename,
                    "move unreachable immutable v2 object into quarantine",
                )?;
                fault::checkpoint(
                    DurabilityEvent::Cleanup,
                    "remove unreachable immutable v2 object from live namespace",
                )?;
                let moved = verify_object_in_directory(&quarantine_directory, &name, candidate)?;
                if moved.verified != verified.verified {
                    return Err(io_invalid(format!(
                        "v2 GC candidate {name} changed identity at quarantine rename; preserving the moved bytes"
                    )));
                }
                sync_open_file(
                    &moved.file,
                    "persist complete immutable v2 quarantine object",
                )?;
                sync_open_directory(&quarantine_directory, "persist v2 GC quarantine object")?;
                sync_open_directory(&objects_directory, "persist v2 GC source removal")?;
            }
            QuarantineState::Quarantined => {
                let quarantined = quarantined.ok_or_else(|| {
                    io_invalid(format!(
                        "v2 GC candidate {name} disappeared during quarantine recovery"
                    ))
                })?;
                sync_open_file(
                    &quarantined.file,
                    "persist resumed immutable v2 quarantine object",
                )?;
                sync_open_directory(&quarantine_directory, "recover v2 GC quarantine object")?;
                sync_open_directory(&objects_directory, "recover v2 GC source removal")?;
                fault::checkpoint(
                    DurabilityEvent::Recovery,
                    "resume already quarantined immutable v2 object",
                )?;
            }
            QuarantineState::Missing => {
                return Err(io_invalid(format!(
                    "v2 GC candidate {name} disappeared from source and quarantine"
                )));
            }
            QuarantineState::Both => {
                return Err(io_invalid(format!(
                    "v2 GC candidate {name} exists in source and quarantine; preserving both"
                )));
            }
        }
    }
    validate_resume_snapshot(base_path, key, plan)?;
    verify_open_directory_path(&objects_directory, &paths.objects, "v2 object namespace")?;
    verify_open_directory_path(
        &quarantine_directory,
        &paths.quarantine,
        "v2 GC quarantine directory",
    )?;
    require_candidate_state_in_directories(
        &objects_directory,
        &quarantine_directory,
        &plan.core.candidates,
        QuarantineState::Quarantined,
        "quarantine completion",
    )?;
    write_marker(&paths, key, &plan.plan_id, "quarantine", plan.gc_version)?;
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
        "v2 GC mutation requires pinned no-follow directory operations and atomic no-replace rename support available on macOS or Linux"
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
    let (key, kdf_fingerprint) = load_key(base_path, passphrase)?;
    validate_plan_id(expected_plan_id).map_err(|error| error.to_string())?;
    audit_gc_operations(base_path, &key, Some(expected_plan_id))
        .map_err(|error| error.to_string())?;
    let plan = match read_gc_plan(base_path, &key, expected_plan_id)
        .map_err(|error| error.to_string())?
    {
        Some(plan) => {
            if plan.core.kdf_fingerprint != kdf_fingerprint {
                return Err(
                        "KDF metadata changed since the authenticated v2 GC plan; preserving the operation"
                            .to_string(),
                    );
            }
            plan
        }
        None => {
            let scan = scan_with_context(base_path, &key, &kdf_fingerprint, Some(expected_plan_id))
                .map_err(|error| error.to_string())?;
            if scan.plan.plan_id != expected_plan_id {
                return Err(format!(
                    "v2 GC preview is stale: expected plan {}, current plan is {}",
                    expected_plan_id, scan.plan.plan_id
                ));
            }
            scan.plan
        }
    };
    quarantine_plan(base_path, &key, &plan).map_err(|error| error.to_string())?;
    Ok(preview_from_plan(plan))
}

fn load_existing_operation(
    base_path: &Path,
    passphrase: &str,
    plan_id: &str,
) -> Result<([u8; 32], RecoveryFingerprint, GcPlan, OperationPaths), String> {
    crate::fs::ensure_no_head_siblings(base_path).map_err(|error| error.to_string())?;
    let (key, kdf_fingerprint) = load_key(base_path, passphrase)?;
    validate_plan_id(plan_id).map_err(|error| error.to_string())?;
    audit_gc_operations(base_path, &key, Some(plan_id)).map_err(|error| error.to_string())?;
    let plan = read_gc_plan(base_path, &key, plan_id)
        .map_err(|error| error.to_string())?
        .ok_or_else(|| format!("no authenticated v2 GC plan {plan_id} exists"))?;
    let paths = operation_paths(base_path, plan_id).map_err(|error| error.to_string())?;
    Ok((key, kdf_fingerprint, plan, paths))
}

pub(crate) fn gc_restore(
    base_path: &Path,
    passphrase: &str,
    plan_id: &str,
) -> Result<usize, String> {
    ensure_gc_mutation_supported()?;
    let (key, _, plan, paths) = load_existing_operation(base_path, passphrase, plan_id)?;
    let objects_directory =
        open_real_directory(&paths.objects).map_err(|error| error.to_string())?;
    let quarantine_directory =
        open_real_directory(&paths.quarantine).map_err(|error| error.to_string())?;
    for candidate in &plan.core.candidates {
        verify_open_directory_path(&objects_directory, &paths.objects, "v2 object namespace")
            .map_err(|error| error.to_string())?;
        verify_open_directory_path(
            &quarantine_directory,
            &paths.quarantine,
            "v2 GC quarantine directory",
        )
        .map_err(|error| error.to_string())?;
        let name = object_name(&candidate.reference.id);
        let (state, source, quarantined) =
            candidate_state_in_directories(&objects_directory, &quarantine_directory, candidate)
                .map_err(|error| error.to_string())?;
        match state {
            QuarantineState::Quarantined => {
                let verified = quarantined.ok_or_else(|| {
                    format!("v2 GC candidate {name} disappeared before restore rename")
                })?;
                renameat_noreplace(&quarantine_directory, &objects_directory, &name)
                    .map_err(|error| error.to_string())?;
                fault::checkpoint(
                    DurabilityEvent::Rename,
                    "restore immutable v2 object from GC quarantine",
                )
                .map_err(|error| error.to_string())?;
                fault::checkpoint(
                    DurabilityEvent::Cleanup,
                    "remove restored immutable v2 object from GC quarantine namespace",
                )
                .map_err(|error| error.to_string())?;
                let moved = verify_object_in_directory(&objects_directory, &name, candidate)
                    .map_err(|error| error.to_string())?;
                if moved.verified != verified.verified {
                    return Err(format!(
                        "v2 GC candidate {name} changed identity at restore rename; preserving the moved bytes"
                    ));
                }
                sync_open_file(&moved.file, "persist complete restored immutable v2 object")
                    .map_err(|error| error.to_string())?;
                sync_open_directory(&objects_directory, "persist restored immutable v2 object")
                    .map_err(|error| error.to_string())?;
                sync_open_directory(&quarantine_directory, "persist v2 GC quarantine restore")
                    .map_err(|error| error.to_string())?;
            }
            QuarantineState::Source => {
                let source = source.ok_or_else(|| {
                    format!("v2 GC candidate {name} disappeared during restore recovery")
                })?;
                sync_open_file(&source.file, "persist resumed restored immutable v2 object")
                    .map_err(|error| error.to_string())?;
                sync_open_directory(&objects_directory, "recover restored immutable v2 object")
                    .map_err(|error| error.to_string())?;
                sync_open_directory(&quarantine_directory, "recover v2 GC quarantine restore")
                    .map_err(|error| error.to_string())?;
                fault::checkpoint(
                    DurabilityEvent::Recovery,
                    "resume already restored immutable v2 object",
                )
                .map_err(|error| error.to_string())?;
            }
            QuarantineState::Missing => {
                return Err(format!(
                    "v2 GC object {name} is missing from source and quarantine; preserving the operation evidence"
                ));
            }
            QuarantineState::Both => {
                return Err(format!(
                    "v2 GC object {name} exists in source and quarantine; preserving both"
                ));
            }
        }
    }
    write_marker(&paths, &key, plan_id, "restore", plan.gc_version)
        .map_err(|error| error.to_string())?;
    audit_gc_operations(base_path, &key, Some(plan_id)).map_err(|error| error.to_string())?;
    Ok(plan.core.candidates.len())
}

#[cfg(test)]
mod tests;
