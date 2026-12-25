// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! Replication primitives for remote mirrors of a store.
//!
//! A remote holds exact copies of immutable objects and `_root.age` records;
//! it never sees plaintext or the key. These helpers walk the authenticated
//! object graph of every generation in a lineage, read and install exact
//! ciphertext checked against its `ObjectRef` digest, and bootstrap a new
//! local replica. Publishing a pulled generation reuses the local crash-safe
//! manifest protocol through `fast_forward`.

use std::collections::HashSet;
use std::path::Path;

use super::*;

/// Upper bound for a root record (`_root.age`) ciphertext.
pub(crate) const MAX_ROOT_RECORD: u64 = MAX_ROOT_CIPHERTEXT;
pub(crate) const KDF_FILE_NAME: &str = "_kdf.json";

impl ObjectRef {
    pub(crate) fn id(&self) -> &[u8; 16] {
        &self.id
    }

    pub(crate) fn digest(&self) -> &[u8; 32] {
        &self.digest
    }

    pub(crate) fn from_parts(id: [u8; 16], digest: [u8; 32]) -> Self {
        Self { id, digest }
    }
}

/// Blake2s-256 of exact ciphertext, the digest an `ObjectRef` commits to.
pub(crate) fn ciphertext_digest(bytes: &[u8]) -> [u8; 32] {
    digest_bytes(bytes)
}

/// Exact `_root.age` bytes, or `None` for a store without a root.
pub(crate) fn read_root_bytes(base_path: &Path) -> std::io::Result<Option<Vec<u8>>> {
    let path = base_path.join(ROOT_FILE);
    if !backing_entry_exists(&path)? {
        return Ok(None);
    }
    read_bounded_regular(&path, MAX_ROOT_CIPHERTEXT).map(Some)
}

/// Checks a generation object that is not in the local store, and returns its
/// place in the lineage and its index pages.
pub(crate) fn decode_generation(
    key: &StoreKey,
    reference: ObjectRef,
    ciphertext: &[u8],
) -> std::io::Result<(GenerationInfo, graph::Children)> {
    let plaintext = decrypt_object_bytes(key, ObjectKind::Generation, &reference, ciphertext)?;
    let generation = parse_generation(key, reference, &plaintext)?;
    let pages = graph::index_pages(&generation);
    Ok((GenerationInfo::new(reference, generation.link), pages))
}

/// The authenticated lineage position of one generation record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GenerationInfo {
    pub(crate) reference: ObjectRef,
    pub(crate) number: u64,
    pub(crate) lineage_id: [u8; 16],
    pub(crate) previous: Option<ObjectRef>,
    pub(crate) origin: ObjectRef,
    pub(crate) checkpoint: Option<OriginCheckpoint>,
}

impl GenerationInfo {
    fn new(reference: ObjectRef, link: GenerationLink) -> Self {
        Self {
            reference,
            number: link.number,
            lineage_id: link.lineage_id,
            previous: link.previous,
            origin: link.origin_or(reference),
            checkpoint: link.checkpoint,
        }
    }
}

/// Where a chain walk must end.
#[derive(Clone, Copy, Debug)]
pub(crate) enum ChainBase {
    /// Walk to generation 1, the lineage origin.
    Origin,
    /// Walk to this exact generation, which must be an ancestor.
    Ancestor { number: u64, reference: ObjectRef },
}

#[derive(Debug)]
pub(crate) enum ChainOutcome {
    /// Generations strictly after the base, ascending, ending at the head.
    Extends(Vec<GenerationInfo>),
    /// The head's lineage does not contain the requested ancestor.
    Diverged,
}

/// Called with each object reference before the walker reads it (and for data
/// chunks, instead of reading them), plus the object's ciphertext size bound.
/// A push records the object; a pull makes it locally present.
pub(crate) type Visit<'v> = dyn FnMut(ObjectRef, u64) -> std::io::Result<()> + 'v;

/// Authenticated walker over the object closure of generations.
pub(crate) struct ClosureWalker<'a> {
    objects: Objects<'a>,
    visited: HashSet<(ObjectRef, NodeKind)>,
}

impl<'a> ClosureWalker<'a> {
    pub(crate) fn new(objects: Objects<'a>) -> Self {
        Self {
            objects,
            visited: HashSet::new(),
        }
    }

    pub(crate) fn generation_info(&self, reference: ObjectRef) -> std::io::Result<GenerationInfo> {
        let generation = self.objects.read_generation(reference)?;
        Ok(GenerationInfo::new(reference, generation.link))
    }

    fn children(&self, reference: ObjectRef, kind: NodeKind) -> std::io::Result<graph::Children> {
        let plaintext = self.objects.read(kind.object_kind(), &reference)?;
        kind.children(self.objects.key, reference, &plaintext)
            .map_err(|error| io_invalid(format!("object {}: {error}", object_name(&reference.id))))
    }

    /// Declares that `generation`'s complete closure already exists on the
    /// side being written to, so what it shares is not walked again.
    pub(crate) fn mark_complete(&mut self, generation: ObjectRef) -> std::io::Result<()> {
        let mut pending = self.children(generation, NodeKind::Generation)?;
        while let Some((reference, kind)) = pending.pop() {
            if self.visited.insert((reference, kind)) && matches!(kind, NodeKind::Index { .. }) {
                pending.extend(self.children(reference, kind)?);
            }
        }
        Ok(())
    }

    /// Walks the `previous` links from `head` down to `base`, visiting each
    /// generation record first, and authenticates the linear lineage.
    pub(crate) fn chain(
        &mut self,
        head: ObjectRef,
        base: ChainBase,
        visit: &mut Visit<'_>,
    ) -> std::io::Result<ChainOutcome> {
        let mut descending = Vec::new();
        let mut reference = head;
        let mut expected: Option<(u64, [u8; 16], ObjectRef)> = None;
        loop {
            if let ChainBase::Ancestor {
                number,
                reference: ancestor,
            } = base
                && let Some((expected_number, lineage_id, origin)) = expected
                && expected_number == number
            {
                if reference != ancestor {
                    return Ok(ChainOutcome::Diverged);
                }
                // The ancestor is already present on the destination side.
                let info = self.generation_info(ancestor)?;
                if info.number != number || info.lineage_id != lineage_id || info.origin != origin {
                    return Err(io_invalid(
                        "replicated generation lineage has an inconsistent parent",
                    ));
                }
                break;
            }
            visit(reference, ObjectKind::Generation.max_ciphertext_len())?;
            let info = self.generation_info(reference)?;
            if let Some((number, lineage_id, origin)) = expected
                && (info.number != number || info.lineage_id != lineage_id || info.origin != origin)
            {
                return Err(io_invalid(
                    "replicated generation lineage has an inconsistent parent",
                ));
            }
            if let ChainBase::Ancestor {
                number,
                reference: ancestor,
            } = base
            {
                if info.number < number {
                    return Ok(ChainOutcome::Diverged);
                }
                if info.number == number {
                    if reference != ancestor {
                        return Ok(ChainOutcome::Diverged);
                    }
                    break;
                }
            }
            descending.push(info.clone());
            match info.previous {
                Some(previous) => {
                    expected = Some((info.number - 1, info.lineage_id, info.origin));
                    reference = previous;
                }
                None => {
                    if let Some(ckpt) = &info.checkpoint {
                        match base {
                            ChainBase::Origin => break,
                            ChainBase::Ancestor {
                                number: target_num,
                                reference: target_ref,
                            } => {
                                if ckpt.prior_head_number == target_num {
                                    if ckpt.prior_head == target_ref {
                                        if object_exists(
                                            self.objects.base_path,
                                            self.objects.pin,
                                            &target_ref,
                                        )? {
                                            let prior = self.generation_info(target_ref)?;
                                            if prior.number != target_num
                                                || prior.lineage_id != info.lineage_id
                                                || prior.origin != ckpt.prior_origin
                                            {
                                                return Err(io_invalid(
                                                    "replicated origin checkpoint has an inconsistent prior head",
                                                ));
                                            }
                                        }
                                        break;
                                    }
                                    return Ok(ChainOutcome::Diverged);
                                } else if ckpt.prior_head_number > target_num {
                                    expected = Some((
                                        ckpt.prior_head_number,
                                        info.lineage_id,
                                        ckpt.prior_origin,
                                    ));
                                    reference = ckpt.prior_head;
                                } else {
                                    return Ok(ChainOutcome::Diverged);
                                }
                            }
                        }
                    } else {
                        if info.number != 1 || info.origin != reference {
                            return Err(io_invalid(
                                "replicated generation lineage does not terminate at its origin",
                            ));
                        }
                        if let ChainBase::Ancestor { .. } = base {
                            return Ok(ChainOutcome::Diverged);
                        }
                        break;
                    }
                }
            }
        }
        descending.reverse();
        Ok(ChainOutcome::Extends(descending))
    }

    /// Visits every object that one generation's files and index consist of
    /// and that is not already known complete.
    pub(crate) fn generation(
        &mut self,
        info: &GenerationInfo,
        visit: &mut Visit<'_>,
    ) -> std::io::Result<()> {
        // Depth first in stored order keeps packs and resumed walks
        // reproducible.
        let mut pending = self.children(info.reference, NodeKind::Generation)?;
        pending.reverse();
        while let Some((reference, kind)) = pending.pop() {
            if !self.visited.insert((reference, kind)) {
                continue;
            }
            visit(reference, kind.object_kind().max_ciphertext_len())?;
            if kind != NodeKind::Data {
                let children = self.children(reference, kind)?;
                pending.extend(children.into_iter().rev());
            }
        }
        Ok(())
    }
}

/// Whether the object file for `reference` exists in the pinned namespace.
pub(crate) fn object_exists(
    base_path: &Path,
    pin: &NamespacePin,
    reference: &ObjectRef,
) -> std::io::Result<bool> {
    pin.verify(base_path)?;
    backing_entry_exists(&pin.objects_path.join(object_name(&reference.id)))
}

/// Ciphertext length of a local object, for planning packs before reading.
pub(crate) fn object_len(
    base_path: &Path,
    pin: &NamespacePin,
    reference: &ObjectRef,
) -> std::io::Result<u64> {
    pin.object_file_len(base_path, &object_name(&reference.id))
}

/// Exact ciphertext of a local object, verified against its digest.
pub(crate) fn read_ciphertext(
    base_path: &Path,
    pin: &NamespacePin,
    reference: &ObjectRef,
    max_len: u64,
) -> std::io::Result<Vec<u8>> {
    let bytes = pin.read_object_file(base_path, &object_name(&reference.id), max_len)?;
    if digest_bytes(&bytes) != reference.digest {
        return Err(io_invalid(format!(
            "local immutable object {} has the wrong complete ciphertext digest",
            object_name(&reference.id)
        )));
    }
    Ok(bytes)
}

/// Durability checkpoint context of [`install_ciphertext`].
pub(crate) const INSTALL_CONTEXT: &str = "install replicated object";
/// Durability checkpoint context of [`sync_installed`].
pub(crate) const SYNC_INSTALLED_CONTEXT: &str = "sync replicated objects";

/// Installs replicated ciphertext under its object name without replacing
/// anything. Returns whether a new file was created; an existing object must
/// already hold the identical digest. A new file is durable only after
/// [`sync_installed`], which callers run before publishing a root that
/// reaches it; until then a crash can leave it torn, which
/// [`remove_damaged_object`] detects.
pub(crate) fn install_ciphertext(
    base_path: &Path,
    pin: &NamespacePin,
    reference: &ObjectRef,
    ciphertext: &[u8],
) -> std::io::Result<bool> {
    if digest_bytes(ciphertext) != reference.digest {
        return Err(io_invalid(format!(
            "replicated object {} does not match its authenticated digest",
            object_name(&reference.id)
        )));
    }
    let name = object_name(&reference.id);
    if pin.write_object_file(
        base_path,
        &name,
        ciphertext,
        ObjectDurability::Deferred,
        INSTALL_CONTEXT,
    )? {
        return Ok(true);
    }
    read_ciphertext(base_path, pin, reference, MAX_OBJECT_CIPHERTEXT).map_err(|error| {
        io_invalid(format!(
            "local object {name} conflicts with its replicated copy; preserving both: {error}"
        ))
    })?;
    Ok(false)
}

/// Makes every object [`install_ciphertext`] wrote durable, including those
/// of an interrupted earlier run that this one found intact.
pub(crate) fn sync_installed(base_path: &Path, pin: &NamespacePin) -> std::io::Result<()> {
    pin.sync_objects(base_path, SYNC_INSTALLED_CONTEXT)
}

/// Removes the local object file of `reference` when its bytes do not match
/// the authenticated digest, after handing them to `keep`. Whether it was
/// removed; an intact object stays.
pub(crate) fn remove_damaged_object(
    base_path: &Path,
    pin: &NamespacePin,
    reference: &ObjectRef,
    keep: &mut dyn FnMut(&[u8]) -> std::io::Result<()>,
) -> std::io::Result<bool> {
    pin.remove_damaged_object_file(
        base_path,
        &object_name(&reference.id),
        &reference.digest,
        MAX_OBJECT_CIPHERTEXT,
        keep,
        "remove damaged replicated object",
    )
}

/// Validates every file of `generation` that `previous`, whose files are
/// already validated, does not have with the same content.
pub(crate) fn validate_generation_delta(
    objects: Objects<'_>,
    previous: Option<ObjectRef>,
    generation: ObjectRef,
) -> std::io::Result<()> {
    let files = |reference| -> std::io::Result<FileIndex> {
        Ok(index::load(objects, &objects.read_generation(reference)?.index)?.0)
    };
    let index = files(generation)?;
    let previous = previous.map(files).transpose()?;
    let mut validation = Validation::default();
    for (inode, entry) in index.iter() {
        let unchanged = previous
            .as_ref()
            .and_then(|index| index.get(inode))
            .is_some_and(|old| old.content == entry.content && old.size == entry.size);
        if !unchanged {
            validate_file(objects, inode, entry, &mut validation)?;
        }
    }
    Ok(())
}

/// Creates (or resumes) a bootstrap staging store holding the exact remote
/// key file and the object namespace. A resumed one of the same store takes
/// the newer key file after a passphrase change on another computer.
pub(crate) fn prepare_bootstrap(staging: &Path, kdf_bytes: &[u8]) -> std::io::Result<()> {
    match fs::create_dir(staging) {
        Ok(()) => {
            #[cfg(unix)]
            fs::set_permissions(staging, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
            if let Some(parent) = staging.parent() {
                File::open(parent)?.sync_all()?;
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    let metadata = fs::symlink_metadata(staging)?;
    if !metadata.file_type().is_dir() {
        return Err(io_invalid(format!(
            "{} is not a real bootstrap directory",
            staging.display()
        )));
    }
    crate::crypto::remove_staged_key_files(staging).map_err(io_invalid)?;
    match crate::crypto::load_key_file(staging).map_err(io_invalid)? {
        None => install_whole(
            staging,
            KDF_FILE_NAME,
            kdf_bytes,
            "install replicated KDF metadata",
        )?,
        Some(current) if current.bytes == kdf_bytes => {}
        Some(current) => {
            let replacement = crate::crypto::KeyFile::parse(kdf_bytes).map_err(io_invalid)?;
            if replacement.store_id != current.file.store_id {
                return Err(io_invalid(format!(
                    "{} belongs to a different store; preserving it",
                    staging.display()
                )));
            }
            crate::crypto::replace_key_file(staging, &current.bytes, kdf_bytes)
                .map_err(std::io::Error::other)?;
        }
    }
    ensure_layout(staging)
}

/// Creates `name` with its complete content in one step, so that an
/// interruption never leaves half of it under that name.
fn install_whole(base: &Path, name: &str, bytes: &[u8], context: &str) -> std::io::Result<()> {
    let staged = base.join(format!(".{name}.first-pull.tmp"));
    match fs::remove_file(&staged) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    write_new_file(&staged, bytes, context)?;
    fs::rename(&staged, base.join(name))?;
    fault::checkpoint(DurabilityEvent::Rename, context)?;
    File::open(base)?.sync_all()?;
    fault::checkpoint(DurabilityEvent::DirectorySync, context)
}

/// Publishes the exact remote root record into a fully installed and
/// validated bootstrap staging store, then reloads it as a mount would.
pub(crate) fn finish_bootstrap(
    objects: Objects<'_>,
    root_bytes: &[u8],
) -> std::io::Result<CommitState> {
    let root_path = objects.base_path.join(ROOT_FILE);
    if backing_entry_exists(&root_path)? {
        if read_bounded_regular(&root_path, MAX_ROOT_CIPHERTEXT)? != root_bytes {
            return Err(io_invalid(
                "bootstrap staging already holds a different root; preserving it",
            ));
        }
    } else {
        install_whole(
            objects.base_path,
            ROOT_FILE,
            root_bytes,
            "publish replicated root",
        )?;
    }
    let (index, state) = load(objects)?;
    validate_files(objects, &index, &mut Validation::default())?;
    Ok(state)
}

/// Current authenticated head of a local store with the exact `_root.age`
/// bytes it came from, after the caller ran recovery. The root is read once,
/// so a commit by a concurrently mounted filesystem cannot pair one
/// generation with another generation's root bytes.
pub(crate) fn local_head(objects: Objects<'_>) -> std::io::Result<(CommitState, Vec<u8>)> {
    let Objects { base_path, pin, .. } = objects;
    pin.verify(base_path)?;
    let root_bytes = read_bounded_backing_file(&base_path.join(ROOT_FILE), MAX_ROOT_CIPHERTEXT)?;
    let (_, state) = load_root(objects, root_bytes.clone())?;
    pin.verify(base_path)?;
    Ok((state, root_bytes))
}
