// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! Recognizes stores written in an older format.
//!
//! This module only looks at file names. It reads no old index, opens no old
//! ciphertext and changes nothing: the conversion lives in a separate script.

use std::path::Path;

use crate::fs::backing_entry_exists;
use crate::store;

/// Head of the formats before the root pointer.
const OLD_INDEX_FILE: &str = "_index.age";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OldFormat {
    V0,
    V1,
}

impl std::fmt::Display for OldFormat {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::V0 => "v0",
            Self::V1 => "v1",
        })
    }
}

/// The older format the store at `base` uses, if any.
pub(crate) fn detect(base: &Path) -> std::io::Result<Option<OldFormat>> {
    if backing_entry_exists(&base.join(store::ROOT_FILE))?
        || !backing_entry_exists(&base.join(OLD_INDEX_FILE))?
    {
        return Ok(None);
    }
    Ok(Some(
        if backing_entry_exists(&crate::crypto::kdf_path(base))? {
            OldFormat::V1
        } else {
            OldFormat::V0
        },
    ))
}

/// Refuses a store this version cannot read. Nothing is changed.
pub(crate) fn ensure_current_store(base: &Path, display: &str) -> Result<(), String> {
    match detect(base).map_err(|error| format!("inspect the store format of {display}: {error}"))? {
        None => Ok(()),
        Some(format) => Err(format!(
            "{display} uses store format {format}, which this version cannot read; nothing was changed"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn older_heads_are_recognized_and_left_alone() {
        let base = std::env::temp_dir().join(format!("zdrive-upgrade-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        assert_eq!(detect(&base).unwrap(), None);
        std::fs::write(base.join(OLD_INDEX_FILE), b"index").unwrap();
        assert_eq!(detect(&base).unwrap(), Some(OldFormat::V0));
        std::fs::write(crate::crypto::kdf_path(&base), b"{}").unwrap();
        assert_eq!(detect(&base).unwrap(), Some(OldFormat::V1));
        let error = ensure_current_store(&base, "/store").unwrap_err();
        assert!(error.contains("/store uses store format v1"), "{error}");
        assert_eq!(std::fs::read(base.join(OLD_INDEX_FILE)).unwrap(), b"index");
        std::fs::remove_dir_all(&base).unwrap();
    }
}
