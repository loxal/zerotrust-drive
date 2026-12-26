// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! Recognizes data of older versions and says how to upgrade it.
//!
//! This module only looks at file names and version numbers. It reads no old
//! index, opens no old ciphertext and changes nothing: the scripts in
//! `upgrade/` do the conversion.

use std::collections::BTreeSet;
use std::path::Path;

use crate::fs::backing_entry_exists;
use crate::remote::config::Paths;
use crate::service::definition::{self, Definition, Instance};
use crate::service::shell_word;

/// Head of the formats before the root pointer.
const OLD_INDEX_FILE: &str = "_index.age";
/// Head of the formats 2 and 3.
const OLD_ROOT_FILE: &str = "_root.age";

/// A script of the release this binary belongs to.
struct Script {
    name: &'static str,
    /// SHA-256 of the script and of its lock file.
    source: &'static str,
    lock: &'static str,
}

const UPGRADE_STORE: Script = Script {
    name: "upgrade-store",
    source: "aff030397ebd141b6d8e728135f9b46b938de67bbfe0bce36b001fb4c89db0dd",
    lock: "e4eda625d0a8e8797dff90766169e0a0bae4f05a728ee58cc7769d105ce6f5d2",
};

const UPGRADE_SETTINGS: Script = Script {
    name: "upgrade-settings",
    source: "4ec85eb5e6bd32b171f3f214cdc5b608c016b7bda574b38ab717fb3192381e12",
    lock: "501752aee210aaab7153bb41bf48397fdf55053f1cbc644c64ac2d66e9ef0a9c",
};

impl Script {
    /// Commands for sh, zsh and fish that download the script, check it and
    /// run it.
    fn commands(&self, arguments: &str) -> String {
        const RELEASE: &str = concat!(
            "https://github.com/loxal/zerotrust-drive/releases/download/v",
            env!("CARGO_PKG_VERSION")
        );
        let Self { name, source, lock } = self;
        let check = if cfg!(target_os = "macos") {
            "shasum -a 256 -c -"
        } else {
            "sha256sum -c -"
        };
        format!(
            "cd \"$(mktemp -d)\" &&\n\
             curl -fsSL -o {name}.rs {RELEASE}/{name}.rs &&\n\
             curl -fsSL -o Cargo.lock {RELEASE}/{name}.lock &&\n\
             printf '%s  %s\\n' {source} {name}.rs {lock} Cargo.lock | {check} &&\n\
             rustup toolchain install nightly-2026-10-08 --profile minimal &&\n\
             CARGO_RESOLVER_LOCKFILE_PATH=\"$PWD/Cargo.lock\" cargo +nightly-2026-10-08 -Zscript --locked {name}.rs -- {arguments}"
        )
        .trim_end()
        .to_string()
    }
}

/// What an older version left in a store directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OldStore {
    V0,
    V1,
    V2,
    V3,
    /// A key file without any files, for example of an unfinished first pull.
    Empty,
}

#[derive(serde::Deserialize)]
struct KeyFileVersion {
    format_version: u32,
}

/// The older format that the store at `base` uses, if any. Damage is left to
/// the checks that read the store.
pub(crate) fn detect(base: &Path) -> Result<Option<OldStore>, String> {
    let has = |name: &str| {
        backing_entry_exists(&base.join(name)).map_err(|error| format!("inspect {name}: {error}"))
    };
    let has_old_index = has(OLD_INDEX_FILE)?;
    let Some(key_file) = crate::crypto::read_key_file(base)? else {
        return Ok((has_old_index && !has(OLD_ROOT_FILE)?).then_some(OldStore::V0));
    };
    match serde_json::from_slice(&key_file) {
        Ok(KeyFileVersion { format_version: 1 }) => Ok(Some(if has(OLD_ROOT_FILE)? {
            OldStore::V2
        } else if has_old_index {
            OldStore::V1
        } else {
            OldStore::Empty
        })),
        Ok(KeyFileVersion { format_version: 2 }) => Ok(Some(if has(OLD_ROOT_FILE)? {
            OldStore::V3
        } else {
            OldStore::Empty
        })),
        Ok(KeyFileVersion { format_version })
            if format_version > crate::crypto::KEY_FILE_VERSION =>
        {
            Err(format!(
                "it was made by a newer version of zerotrust-drive (key file version {format_version}); upgrade zdrive"
            ))
        }
        _ => Ok(None),
    }
}

/// Refuses a store this version cannot read. Nothing is changed.
pub(crate) fn ensure_current_store(base: &Path, display: &str) -> Result<(), String> {
    let version = match detect(base).map_err(|error| format!("cannot open {display}: {error}"))? {
        None => return Ok(()),
        Some(OldStore::Empty) => {
            return Err(format!(
                "{display} holds the key file of an older version but no files, for example from an unfinished first pull. Nothing was changed. Use an empty directory instead"
            ));
        }
        Some(OldStore::V0) => 0,
        Some(OldStore::V1) => 1,
        Some(OldStore::V2) => 2,
        Some(OldStore::V3) => 3,
    };
    Err(format!(
        "{display} uses the old store format {version}, which this version cannot read. Nothing was changed.\n\
         To upgrade it, unmount it on every computer, pause any program that syncs this directory, and run these commands. They need Rust (https://rustup.rs). The old store stays beside the new one as a backup.\n\n\
         {}\n\n\
         Put --dry-run before the path to only check the store. README.md, \"Upgrading from an older version\", has the details.",
        UPGRADE_STORE.commands(&shell_word(display))
    ))
}

/// How to upgrade `what`, a settings or index file of version 1.
pub(crate) fn settings_advice(what: &str) -> String {
    format!(
        "{what} has the old version 1, which this version cannot read. Nothing was changed.\n\
         To upgrade it, stop zdrive and run these commands. They need Rust (https://rustup.rs).\n\n\
         {}\n",
        UPGRADE_SETTINGS.commands("")
    )
}

/// Old stores and plain-sync indexes at the places zdrive knows, each with
/// its upgrade commands. Old remote settings are reported when they are read.
pub(crate) fn known_old_data(paths: &Paths) -> Vec<String> {
    let mut stores = BTreeSet::from([paths.default_store()]);
    let mut indexes = BTreeSet::new();
    for name in crate::remote::config::remote_names(paths) {
        stores.insert(paths.data.join(name.as_str()).join("store"));
        indexes.insert(crate::plain::cli::state_file(paths, &name));
    }
    for name in definition::names(paths) {
        if let Ok(Definition {
            instance: Instance::Encrypted { encrypted_dir, .. },
            ..
        }) = Definition::load(paths, &name)
        {
            stores.insert(encrypted_dir);
        }
    }
    let old_stores = stores
        .iter()
        .filter_map(|store| ensure_current_store(store, &store.display().to_string()).err());
    let old_indexes = indexes
        .iter()
        .filter(|index| crate::plain::is_old_index(index))
        .map(|index| settings_advice(&index.display().to_string()));
    old_stores.chain(old_indexes).collect()
}

const MOVE_REMOTE: &str = "\
Move the store to a new folder, from the computer with the newest files:
1. upgrade the local store; mounting it without --remote prints the commands
2. zdrive remote auth --remote NEW --folder-name \"ZeroTrust Drive 2\"   (Yandex: --folder-path instead of --folder-name)
3. zdrive remote push --remote NEW --encrypted-dir DIR
4. zdrive remote verify --remote NEW --encrypted-dir DIR --full
5. on every other computer: steps 2 and then zdrive remote pull --remote NEW --encrypted-dir EMPTY_DIR
Then delete the old folder yourself. README.md, \"Upgrading from an older version\", has the details.";

/// What to do about a remote folder of another format version.
pub(crate) fn remote_advice(found: u32, supported: u32) -> String {
    if found > supported {
        return format!(
            "the remote folder uses the newer remote format {found}, but this version reads format {supported}; upgrade zdrive"
        );
    }
    format!(
        "the remote folder uses the old remote format {found}, which this version cannot read. Nothing was changed. {MOVE_REMOTE}"
    )
}

/// What to do when the account only has the Drive folder `old` of an older
/// version.
pub(crate) fn old_folder_advice(old: &str) -> String {
    format!(
        "your Drive has the encrypted folder {old} of an older version, which this version cannot read. Nothing was changed. {MOVE_REMOTE}\nTo start a new, empty drive instead, pass --folder-name with a new name."
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_stores_of_services_and_remotes_are_found_once() {
        use crate::service::definition::Custody;

        let dir = crate::remote::TestDir::new("upgrade-known");
        let paths = Paths {
            config: dir.path().join("config"),
            state: dir.path().join("state"),
            data: dir.path().join("data"),
        };
        let elsewhere = dir.path().join("elsewhere");
        for store in [&elsewhere, &paths.default_store()] {
            std::fs::create_dir_all(store).unwrap();
            std::fs::write(store.join(OLD_INDEX_FILE), b"index").unwrap();
        }
        for (name, encrypted_dir) in [
            ("first", elsewhere.clone()),
            ("second", elsewhere.clone()),
            ("third", paths.default_store()),
            ("absent", dir.path().join("absent")),
        ] {
            Definition {
                name: name.to_string(),
                instance: Instance::Encrypted {
                    remote: None,
                    encrypted_dir,
                    mount_dir: dir.path().join("mounts").join(name),
                    custody: Custody::File(dir.path().join("secret")),
                },
                final_push_wait_secs: 0,
            }
            .save(&paths)
            .unwrap();
        }
        let found = known_old_data(&paths);
        assert_eq!(found.len(), 2, "{found:?}");
        for store in [&elsewhere, &paths.default_store()] {
            let refused = format!("{} uses the old store format 0", store.display());
            assert!(found.iter().any(|advice| advice.contains(&refused)));
        }
    }

    fn key_file(version: u32) -> String {
        format!("{{\"format_version\": {version}, \"anything\": []}}")
    }

    #[test]
    fn older_stores_are_named_and_left_alone() {
        let dir = crate::remote::TestDir::new("upgrade-detect");
        let base = dir.path();
        let kdf = crate::crypto::kdf_path(base);
        assert_eq!(detect(base).unwrap(), None);
        std::fs::write(base.join(OLD_INDEX_FILE), b"index").unwrap();
        assert_eq!(detect(base).unwrap(), Some(OldStore::V0));
        std::fs::write(&kdf, key_file(1)).unwrap();
        assert_eq!(detect(base).unwrap(), Some(OldStore::V1));
        // A finished upgrade from v1 to v2 left the old index behind.
        std::fs::write(base.join(OLD_ROOT_FILE), b"root").unwrap();
        assert_eq!(detect(base).unwrap(), Some(OldStore::V2));
        let error = ensure_current_store(base, "/my store").unwrap_err();
        assert!(
            error.contains("/my store uses the old store format 2"),
            "{error}"
        );
        assert!(
            error.contains("upgrade-store.rs -- '/my store'\n"),
            "{error}"
        );
        assert_eq!(std::fs::read(base.join(OLD_INDEX_FILE)).unwrap(), b"index");
        assert_eq!(std::fs::read(&kdf).unwrap(), key_file(1).as_bytes());

        std::fs::write(&kdf, key_file(2)).unwrap();
        assert_eq!(detect(base).unwrap(), Some(OldStore::V3));
        std::fs::write(&kdf, key_file(crate::crypto::KEY_FILE_VERSION)).unwrap();
        assert_eq!(detect(base).unwrap(), None);
        std::fs::write(&kdf, key_file(crate::crypto::KEY_FILE_VERSION + 1)).unwrap();
        let error = ensure_current_store(base, "/store").unwrap_err();
        assert!(error.contains("upgrade zdrive"), "{error}");

        std::fs::remove_file(base.join(OLD_INDEX_FILE)).unwrap();
        std::fs::remove_file(base.join(OLD_ROOT_FILE)).unwrap();
        for version in [1, 2] {
            std::fs::write(&kdf, key_file(version)).unwrap();
            let error = ensure_current_store(base, "/store").unwrap_err();
            assert!(error.contains("Use an empty directory"), "{error}");
        }
    }

    /// The printed checksums are those of the files that a release ships.
    #[test]
    fn printed_checksums_match_the_scripts() {
        use sha2::{Digest, Sha256};
        for Script { name, source, lock } in [UPGRADE_STORE, UPGRADE_SETTINGS] {
            for (extension, expected) in [("rs", source), ("lock", lock)] {
                let path = Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("upgrade")
                    .join(format!("{name}.{extension}"));
                let digest = Sha256::digest(std::fs::read(&path).unwrap());
                assert_eq!(crate::remote::hex(&digest), expected, "{}", path.display());
            }
        }
    }
}
