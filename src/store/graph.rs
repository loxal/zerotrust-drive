// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! Which objects an object refers to. Garbage collection and remotes walk a
//! store with this, one object at a time.

use super::content::TreeNode;
use super::index::{IndexPage, claimed_position};
use super::{
    FileContent, Generation, ObjectKind, ObjectRef, io_invalid, object_name, parse_generation,
};
use crate::crypto::StoreKey;

/// What an object has to be, as the object that refers to it says.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum NodeKind {
    Data,
    Tree { level: u8 },
    Index { level: u8, number: u64 },
    Generation,
}

pub(crate) type Children = Vec<(ObjectRef, NodeKind)>;

impl NodeKind {
    pub(super) fn object_kind(self) -> ObjectKind {
        match self {
            Self::Data => ObjectKind::Data,
            Self::Tree { .. } => ObjectKind::Tree,
            Self::Index { .. } => ObjectKind::Index,
            Self::Generation => ObjectKind::Generation,
        }
    }

    /// The kind an object without a known parent claims to be.
    pub(super) fn of_orphan(kind: ObjectKind, plaintext: &[u8]) -> std::io::Result<Self> {
        Ok(match kind {
            ObjectKind::Data => Self::Data,
            ObjectKind::Tree => Self::Tree {
                level: TreeNode::claimed_level(plaintext)?,
            },
            ObjectKind::Index => {
                let (level, number) = claimed_position(plaintext)?;
                Self::Index { level, number }
            }
            ObjectKind::Generation => Self::Generation,
        })
    }

    /// Checks a decrypted object and returns what it refers to. Of a
    /// generation those are its index pages, not the generations before it.
    pub(super) fn children(
        self,
        key: &StoreKey,
        reference: ObjectRef,
        plaintext: &[u8],
    ) -> std::io::Result<Children> {
        match self {
            Self::Data => Ok(Vec::new()),
            Self::Tree { level } => {
                let node = TreeNode::parse(level, plaintext)?;
                let kind = match level {
                    1 => Self::Data,
                    _ => Self::Tree { level: level - 1 },
                };
                Ok(node
                    .slots
                    .into_iter()
                    .map(|slot| (slot.child, kind))
                    .collect())
            }
            Self::Index { level, number } => match IndexPage::parse(level, number, plaintext)? {
                IndexPage::Leaf(records) => Ok(records
                    .iter()
                    .filter_map(|(_, entry)| content_node(&entry.content))
                    .collect()),
                IndexPage::Branch(pages) => Ok(pages
                    .into_iter()
                    .map(|(number, page)| {
                        let level = level - 1;
                        (page, Self::Index { level, number })
                    })
                    .collect()),
            },
            Self::Generation => {
                let generation = parse_generation(key, reference, plaintext)?;
                Ok(index_pages(&generation))
            }
        }
    }
}

/// The object that holds a file, if it has one.
pub(super) fn content_node(content: &FileContent) -> Option<(ObjectRef, NodeKind)> {
    let (level, reference) = content.object()?;
    let kind = match level {
        0 => NodeKind::Data,
        _ => NodeKind::Tree { level },
    };
    Some((reference, kind))
}

pub(super) fn index_pages(generation: &Generation) -> Children {
    let (level, pages) = generation.index.pages();
    pages
        .map(|(number, page)| (page, NodeKind::Index { level, number }))
        .collect()
}

/// An object as it is stored: checks its digest and encryption, and returns
/// what it refers to.
pub(crate) fn decode_children(
    key: &StoreKey,
    reference: ObjectRef,
    kind: NodeKind,
    ciphertext: &[u8],
) -> std::io::Result<Children> {
    let plaintext = super::decrypt_object_bytes(key, kind.object_kind(), &reference, ciphertext)?;
    kind.children(key, reference, &plaintext)
        .map_err(|error| io_invalid(format!("object {}: {error}", object_name(&reference.id))))
}
