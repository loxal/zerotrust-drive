// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! `zdrive change-passphrase`: locks the data key of a store with another
//! passphrase, then re-encrypts what this computer keeps under the old one: the
//! saved sign-ins of the store's remotes and the passphrase of its services.
//!
//! `_kdf.json` changes first and in one step. Every later step can be repeated,
//! so running the command again with the same two passphrases finishes an
//! interrupted run. File data is never touched.

use std::path::{Path, PathBuf};

use clap::Args;

use crate::crypto::{
    KdfParams, KeyFile, StoredKeyFile, UnlockError, load_key_file, remove_staged_key_files,
    replace_key_file,
};
use crate::prompt::{self, PassphraseSource, SecretReader, TerminalReader};
use crate::remote::RemoteError;
use crate::remote::config::{self, Paths, RemoteConfig, RemoteMode, RemoteName, SealedToken};
use crate::remote::{keys, sync};
use crate::service::custody::store_passphrase;
use crate::service::definition::{self, Custody, Definition, Instance, managed_passphrase_path};
use crate::service::{Runner, SystemRunner, shell_word};
use crate::setup::MIN_NEW_PASSPHRASE_CHARS;

#[derive(Args, Debug)]
pub(crate) struct ChangePassphraseArgs {
    /// Local encrypted store [default:
    /// ~/.local/share/zerotrust-drive/store]
    #[arg(long, value_name = "DIR")]
    encrypted_dir: Option<PathBuf>,

    /// Private file (mode 0600) holding the current passphrase
    #[arg(long, value_name = "FILE")]
    passphrase_file: Option<PathBuf>,
}

pub(crate) fn run(args: ChangePassphraseArgs) -> i32 {
    match command(args) {
        Ok(report) => {
            for line in &report.lines {
                println!("{line}");
            }
            for problem in &report.problems {
                eprintln!("zerotrust-drive: error: {problem}");
            }
            i32::from(!report.problems.is_empty())
        }
        Err(message) => {
            eprintln!("zerotrust-drive: error: {message}");
            1
        }
    }
}

fn command(args: ChangePassphraseArgs) -> Result<Report, String> {
    let paths = Paths::from_env().map_err(|error| error.to_string())?;
    let store_dir = match &args.encrypted_dir {
        Some(path) => crate::expand_home_from_env(path)?,
        None => paths.default_store(),
    };
    let canonical = std::fs::canonicalize(&store_dir).map_err(|error| {
        format!(
            "cannot open the encrypted storage directory {}: {error}",
            store_dir.display()
        )
    })?;
    let passphrase_file = crate::passphrase_path(args.passphrase_file.as_deref())?;
    // The lock a mount holds: a drive in use keeps its passphrase.
    let lock = crate::DriveOperationLock::acquire(&canonical)?;
    lock.anchor_process_working_directory()?;
    let store = Store::open(Path::new("."), &canonical, &paths)?;
    if !store.published.is_empty() {
        eprintln!(
            "zerotrust-drive: the passphrase of this store was changed on another computer; enter that one as the new passphrase"
        );
    }
    let mut terminal = TerminalReader::open();
    let (current, source) = prompt::resolve_current(
        prompt::stored_passphrase(passphrase_file.as_deref())?,
        terminal
            .as_mut()
            .map(|terminal| terminal as &mut dyn SecretReader),
        false,
        false,
        crate::DEMO_PASSPHRASE,
    )?;
    if source == PassphraseSource::Default {
        return Err(
            "changing the passphrase needs the current one: set ZEROTRUST_PASSPHRASE, pass --passphrase-file, or run from a terminal to be prompted"
                .to_string(),
        );
    }
    let new = prompt::resolve_new(
        std::env::var("ZEROTRUST_NEW_PASSPHRASE").ok(),
        terminal
            .as_mut()
            .map(|terminal| terminal as &mut dyn SecretReader),
    )?;
    lock.revalidate()?;
    store.change(&current, &new, &KdfParams::new_random, &SystemRunner)
}

/// What a run did, and what it could not do.
#[derive(Debug, Default)]
pub(crate) struct Report {
    pub(crate) lines: Vec<String>,
    pub(crate) problems: Vec<String>,
}

/// The store whose passphrase changes. The caller holds its operation lock.
pub(crate) struct Store<'a> {
    base: &'a Path,
    canonical: &'a Path,
    paths: &'a Paths,
    key_file: StoredKeyFile,
    /// Key files with a passphrase set on another computer, which the sync
    /// with a remote brought here.
    published: Vec<StoredKeyFile>,
}

impl<'a> Store<'a> {
    pub(crate) fn open(
        base: &'a Path,
        canonical: &'a Path,
        paths: &'a Paths,
    ) -> Result<Self, String> {
        let display = canonical.display().to_string();
        crate::upgrade::ensure_current_store(base, &display)?;
        remove_staged_key_files(base)?;
        if sync::bootstrap_pending(base).map_err(|error| error.to_string())? {
            return Err(format!(
                "an interrupted first pull left {display} incomplete; finish it with `zdrive remote pull --remote NAME --encrypted-dir {}`",
                shell_word(&display)
            ));
        }
        let key_file = load_key_file(base)?.ok_or_else(|| format!("{display} holds no store"))?;
        let mut published: Vec<StoredKeyFile> = Vec::new();
        for name in config::remote_names(paths) {
            let dir = paths.replica_state(&name, canonical);
            let Some(bytes) = keys::foreign_key(&dir).map_err(|error| error.to_string())? else {
                continue;
            };
            let known = bytes == key_file.bytes
                || key_file.replaced(&bytes)
                || published.iter().any(|kept| kept.bytes == bytes);
            let file = KeyFile::parse(&bytes)
                .map_err(|error| format!("the key file kept in {}: {error}", dir.display()))?;
            if !known && file.store_id == key_file.file.store_id {
                published.push(StoredKeyFile { file, bytes });
            }
        }
        Ok(Self {
            base,
            canonical,
            paths,
            key_file,
            published,
        })
    }

    pub(crate) fn change(
        &self,
        current: &str,
        new: &str,
        settings: &dyn Fn() -> KdfParams,
        runner: &dyn Runner,
    ) -> Result<Report, String> {
        let mut report = Report::default();
        report
            .lines
            .push(self.change_key_file(current, new, settings())?);
        let mut synced = false;
        for name in config::remote_names(self.paths) {
            synced |= self.syncs_with(&name);
            self.reseal_sign_in(&name, current, new, settings, &mut report);
        }
        for name in definition::names(self.paths) {
            self.update_service(&name, new, runner, &mut report);
        }
        if synced {
            report.lines.push(
                "the next sync publishes the change; other computers keep their passphrase until you run this command there"
                    .to_string(),
            );
        }
        report.lines.push(
            "someone who has the old passphrase and an old copy of _kdf.json can still open the data; after a leak, copy your files into a new store"
                .to_string(),
        );
        if !report.problems.is_empty() {
            report.problems.push(
                "the store has the new passphrase; to finish the rest, run this command again with the same two passphrases"
                    .to_string(),
            );
        }
        Ok(report)
    }

    /// Replaces `_kdf.json`, unless an earlier run already did.
    fn change_key_file(
        &self,
        current: &str,
        new: &str,
        settings: KdfParams,
    ) -> Result<String, String> {
        let display = self.canonical.display();
        let own = &self.key_file;
        let key = match own.file.unlock(current) {
            Ok(key) => key,
            Err(UnlockError::WrongPassphrase) => {
                return match own.file.unlock(new) {
                    Ok(_) => Ok(format!(
                        "{display} already has the new passphrase; finishing the remaining steps"
                    )),
                    Err(UnlockError::WrongPassphrase) => Err(format!(
                        "wrong passphrase: the current passphrase does not open {display}. Nothing was changed"
                    )),
                    Err(error) => Err(error.to_string()),
                };
            }
            Err(error) => return Err(error.to_string()),
        };
        for published in &self.published {
            match published.file.unlock(new) {
                Ok(theirs) if theirs == key => {
                    replace_key_file(self.base, &own.bytes, &published.bytes)?;
                    return Ok(format!(
                        "{display} now has the passphrase set on the other computer"
                    ));
                }
                Ok(_) => {
                    return Err(format!(
                        "the key file from the other computer does not belong to {display}. Nothing was changed"
                    ));
                }
                Err(UnlockError::WrongPassphrase) => {}
                Err(error) => return Err(error.to_string()),
            }
        }
        if !self.published.is_empty() {
            return Err(format!(
                "the passphrase of {display} was changed on another computer, and the new passphrase you entered is not that one. Enter the one set there; you can change it again afterwards. If it was changed more than once, run `zdrive remote pull` first. Nothing was changed"
            ));
        }
        if new == current {
            return Err("the new passphrase is the current one. Nothing was changed".to_string());
        }
        if crate::insecure_new_store_passphrase(new)
            || new.chars().count() < MIN_NEW_PASSPHRASE_CHARS
        {
            return Err(format!(
                "the new passphrase needs at least {MIN_NEW_PASSPHRASE_CHARS} characters and must not be the built-in demo passphrase. Nothing was changed"
            ));
        }
        let changed = own.relock(new, &key, settings)?;
        replace_key_file(self.base, &own.bytes, &changed.to_bytes()?)?;
        Ok(format!("changed the passphrase of {display}"))
    }

    fn syncs_with(&self, name: &RemoteName) -> bool {
        self.paths.replica_state(name, self.canonical).is_dir()
    }

    /// Encrypts the saved sign-in of a remote again. A remote that only other
    /// stores use is left alone.
    fn reseal_sign_in(
        &self,
        name: &RemoteName,
        current: &str,
        new: &str,
        settings: &dyn Fn() -> KdfParams,
        report: &mut Report,
    ) {
        let ours = self.syncs_with(name);
        if !ours && config::has_replica_state(self.paths, name) {
            return;
        }
        let resealed = RemoteConfig::load(self.paths, name).and_then(|mut config| {
            let Some(sealed) = config
                .token
                .as_ref()
                .filter(|_| config.mode == RemoteMode::Encrypted)
            else {
                return Ok(None);
            };
            match sealed.unseal(name, current) {
                Ok(token) => {
                    config.token = Some(SealedToken::seal(name, new, &token, settings())?);
                    config.save(self.paths)?;
                    Ok(Some(format!("encrypted the sign-in of remote {name} again")))
                }
                Err(RemoteError::Auth(_)) => match sealed.unseal(name, new) {
                    Err(RemoteError::Auth(_)) if ours => Ok(Some(format!(
                        "neither passphrase opens the sign-in of remote {name}; sign in again with `zdrive remote auth --remote {name}`"
                    ))),
                    Ok(_) | Err(RemoteError::Auth(_)) => Ok(None),
                    Err(error) => Err(error),
                },
                Err(error) => Err(error),
            }
        });
        match resealed {
            Ok(line) => report.lines.extend(line),
            Err(error) if ours => report.problems.push(format!("remote {name}: {error}")),
            Err(_) => {}
        }
    }

    /// Gives a service that starts this store the new passphrase.
    fn update_service(&self, name: &str, new: &str, runner: &dyn Runner, report: &mut Report) {
        let def = match Definition::load(self.paths, name) {
            Ok(def) => def,
            Err(error) => {
                report.lines.push(format!(
                    "warning: could not check whether service {name} uses this store: {error}"
                ));
                return;
            }
        };
        let Instance::Encrypted {
            encrypted_dir,
            custody,
            ..
        } = &def.instance
        else {
            return;
        };
        if std::fs::canonicalize(encrypted_dir).ok().as_deref() != Some(self.canonical) {
            return;
        }
        if let Custody::File(path) = custody
            && *path != managed_passphrase_path(self.paths, name)
        {
            report.lines.push(format!(
                "service {name} reads your own file {}; put the new passphrase into it before the service starts again",
                path.display()
            ));
            return;
        }
        match store_passphrase(self.paths, &def, new, runner) {
            Ok(lines) => report.lines.extend(
                lines
                    .into_iter()
                    .map(|line| format!("service {name}: {line}")),
            ),
            Err(error) => report.problems.push(format!("service {name}: {error}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::remote::TestDir;
    use crate::remote::config::{ClientKind, Issuer, test_kdf};
    use crate::service::Platform;
    use crate::service::testing::{FakeRunner, exit, host};
    use crate::store::testing::{
        TEST_PASSPHRASE, cheap_kdf, empty_index, test_key, write_key_file,
    };

    const NEW: &str = "the next passphrase";
    const SIGN_IN: &str = "1//saved-sign-in";

    struct Setup {
        dir: TestDir,
        paths: Paths,
        store: PathBuf,
    }

    impl Setup {
        fn new(label: &str) -> Self {
            let dir = TestDir::new(label);
            let paths = host(&dir, Platform::Linux).paths;
            let store = dir.path().join("store");
            std::fs::create_dir(&store).unwrap();
            let store = std::fs::canonicalize(store).unwrap();
            write_key_file(&store, &test_key());
            crate::store::Store::create_directories(&store).unwrap();
            let saves = crate::store::Store::open(&store, &test_key()).unwrap();
            let writer = saves.begin(None).unwrap();
            let files = std::collections::BTreeMap::new();
            saves
                .commit(writer, &mut None, &empty_index(), &files)
                .unwrap();
            Self { dir, paths, store }
        }

        fn open(&self) -> Result<Store<'_>, String> {
            Store::open(&self.store, &self.store, &self.paths)
        }

        fn change_with(
            &self,
            current: &str,
            new: &str,
            runner: &FakeRunner,
        ) -> Result<Report, String> {
            self.open()?.change(current, new, &cheap_kdf, runner)
        }

        fn change(&self, current: &str, new: &str) -> Result<Report, String> {
            self.change_with(current, new, &FakeRunner::succeeding())
        }

        fn key_file(&self) -> Vec<u8> {
            std::fs::read(self.store.join("_kdf.json")).unwrap()
        }

        fn opens_with(&self, passphrase: &str) -> bool {
            let file = load_key_file(&self.store).unwrap().unwrap().file;
            file.unlock(passphrase).is_ok_and(|key| key == test_key())
        }

        fn remote(&self, name: &str, passphrase: &str) -> RemoteName {
            let name = RemoteName::parse(name).unwrap();
            RemoteConfig::encrypted(
                &name,
                "someone@example.com",
                "0AbCdEfGhIjKlMnOp",
                "My Drive/ZeroTrust Drive",
                &Issuer::bundled(ClientKind::BundledDesktop),
                SealedToken::seal(&name, passphrase, SIGN_IN, test_kdf()).unwrap(),
            )
            .save(&self.paths)
            .unwrap();
            name
        }

        /// Leaves the sync state of the store in `encrypted_dir` behind.
        fn synced(&self, name: &RemoteName, encrypted_dir: &Path) -> PathBuf {
            let state = self.paths.replica_state(name, encrypted_dir);
            std::fs::create_dir_all(&state).unwrap();
            state
        }

        fn sign_in(&self, name: &RemoteName, passphrase: &str) -> Option<String> {
            let config = RemoteConfig::load(&self.paths, name).unwrap();
            config.token.unwrap().unseal(name, passphrase).ok()
        }

        fn service(&self, name: &str, encrypted_dir: &Path, custody: Custody) {
            Definition {
                name: name.to_string(),
                instance: Instance::Encrypted {
                    remote: None,
                    encrypted_dir: encrypted_dir.to_path_buf(),
                    mount_dir: self.dir.path().join(format!("mount-{name}")),
                    custody,
                },
                final_push_wait_secs: 60,
            }
            .save(&self.paths)
            .unwrap();
        }
    }

    #[test]
    fn only_the_key_file_changes_and_the_data_stays_readable() {
        let setup = Setup::new("change-plain");
        let entries = || -> Vec<(PathBuf, Vec<u8>)> {
            let mut files = Vec::new();
            let mut pending = vec![setup.store.clone()];
            while let Some(dir) = pending.pop() {
                for entry in std::fs::read_dir(dir).unwrap() {
                    let path = entry.unwrap().path();
                    if path.is_dir() {
                        pending.push(path);
                    } else if !path.ends_with("_kdf.json") {
                        files.push((path.clone(), std::fs::read(&path).unwrap()));
                    }
                }
            }
            files.sort();
            files
        };
        let before = entries();
        let report = setup.change(TEST_PASSPHRASE, NEW).unwrap();
        assert!(report.problems.is_empty(), "{report:?}");
        assert!(report.lines[0].contains("changed the passphrase of"));
        assert!(
            report
                .lines
                .iter()
                .any(|line| line.contains("old copy of _kdf.json"))
        );
        // Without a remote there is nothing to publish.
        assert!(!report.lines.iter().any(|line| line.contains("next sync")));
        assert!(setup.opens_with(NEW) && !setup.opens_with(TEST_PASSPHRASE));
        assert_eq!(entries(), before);
        let saves = crate::store::Store::open(&setup.store, &test_key()).unwrap();
        assert!(saves.load().unwrap().is_some());
    }

    #[test]
    fn unusable_passphrases_change_nothing() {
        let setup = Setup::new("change-refused");
        let name = setup.remote("gd", TEST_PASSPHRASE);
        let before = setup.key_file();
        for (current, new, says) in [
            ("not the passphrase", NEW, "wrong passphrase"),
            (TEST_PASSPHRASE, TEST_PASSPHRASE, "is the current one"),
            (TEST_PASSPHRASE, "short", "at least 12 characters"),
            (TEST_PASSPHRASE, "", "at least 12 characters"),
            (TEST_PASSPHRASE, crate::DEMO_PASSPHRASE, "demo passphrase"),
        ] {
            let error = setup.change(current, new).unwrap_err();
            assert!(error.contains(says), "{new:?}: {error}");
            assert!(error.contains("Nothing was changed"), "{error}");
        }
        assert_eq!(setup.key_file(), before);
        assert!(setup.sign_in(&name, TEST_PASSPHRASE).is_some());
    }

    #[test]
    fn sign_ins_follow_only_for_remotes_of_this_store() {
        let setup = Setup::new("change-sign-ins");
        let ours = setup.remote("ours", TEST_PASSPHRASE);
        setup.synced(&ours, &setup.store);
        // Signed in by `zdrive setup`, but not synced yet.
        let unused = setup.remote("unused", TEST_PASSPHRASE);
        // Another store with, by chance, the same passphrase.
        let theirs = setup.remote("theirs", TEST_PASSPHRASE);
        setup.synced(&theirs, Path::new("/another/store"));
        let foreign = setup.remote("foreign", "somebody else's passphrase");
        // Sealed with a passphrase nobody entered: the user has to sign in.
        let lost = setup.remote("lost", "a forgotten passphrase");
        setup.synced(&lost, &setup.store);

        let report = setup.change(TEST_PASSPHRASE, NEW).unwrap();
        assert!(report.problems.is_empty(), "{report:?}");
        for name in [&ours, &unused] {
            assert_eq!(setup.sign_in(name, NEW).as_deref(), Some(SIGN_IN), "{name}");
        }
        assert!(setup.sign_in(&theirs, TEST_PASSPHRASE).is_some());
        assert!(
            setup
                .sign_in(&foreign, "somebody else's passphrase")
                .is_some()
        );
        let text = report.lines.join("\n");
        assert!(text.contains("zdrive remote auth --remote lost"), "{text}");
        assert!(
            !text.contains("foreign") && !text.contains("theirs"),
            "{text}"
        );
        assert!(
            text.contains("the next sync publishes the change"),
            "{text}"
        );
    }

    #[test]
    fn a_repeated_run_finishes_an_interrupted_one() {
        let setup = Setup::new("change-again");
        let done = setup.remote("done", NEW);
        let open = setup.remote("open", TEST_PASSPHRASE);
        for name in [&done, &open] {
            setup.synced(name, &setup.store);
        }
        let managed = managed_passphrase_path(&setup.paths, "home");
        setup.service("home", &setup.store, Custody::File(managed.clone()));
        // As after a crash between the key file and the rest.
        let changed = KeyFile::lock(NEW, &test_key(), cheap_kdf()).unwrap();
        let before = setup.key_file();
        replace_key_file(&setup.store, &before, &changed.to_bytes().unwrap()).unwrap();
        let after = setup.key_file();

        let report = setup.change(TEST_PASSPHRASE, NEW).unwrap();
        assert!(report.problems.is_empty(), "{report:?}");
        assert!(report.lines[0].contains("already has the new passphrase"));
        assert_eq!(setup.key_file(), after);
        for name in [&done, &open] {
            assert_eq!(setup.sign_in(name, NEW).as_deref(), Some(SIGN_IN));
        }
        assert_eq!(std::fs::read_to_string(managed).unwrap(), NEW);
        assert!(setup.change("neither one", "nor the other one").is_err());
    }

    #[test]
    fn services_of_this_store_get_the_new_passphrase() {
        let setup = Setup::new("change-services");
        let managed = managed_passphrase_path(&setup.paths, "managed");
        setup.service("managed", &setup.store, Custody::File(managed.clone()));
        let own = setup.dir.path().join("own-secret");
        std::fs::write(&own, "mine").unwrap();
        setup.service("own", &setup.store, Custody::File(own.clone()));
        let other_dir = setup.dir.path().join("other-store");
        std::fs::create_dir(&other_dir).unwrap();
        let other = managed_passphrase_path(&setup.paths, "other");
        crate::remote::write_private_file(&other, b"other").unwrap();
        setup.service("other", &other_dir, Custody::File(other.clone()));

        let report = setup.change(TEST_PASSPHRASE, NEW).unwrap();
        assert!(report.problems.is_empty(), "{report:?}");
        assert_eq!(std::fs::read_to_string(managed).unwrap(), NEW);
        assert_eq!(std::fs::read_to_string(&own).unwrap(), "mine");
        assert_eq!(std::fs::read_to_string(other).unwrap(), "other");
        let text = report.lines.join("\n");
        assert!(text.contains(&own.display().to_string()), "{text}");
        assert!(!text.contains("service other"), "{text}");
        assert!(!text.contains(NEW), "{text}");
    }

    #[test]
    fn a_failing_step_is_reported_and_can_be_repeated() {
        let setup = Setup::new("change-problem");
        setup.service("home", &setup.store, Custody::SystemdCreds);
        let failing = FakeRunner::new(|_, _| exit(1, "", "no host key"));
        let report = setup.change_with(TEST_PASSPHRASE, NEW, &failing).unwrap();
        assert!(setup.opens_with(NEW));
        assert_eq!(report.problems.len(), 2, "{report:?}");
        assert!(
            report.problems[0].starts_with("service home:"),
            "{report:?}"
        );
        assert!(
            report.problems[1].contains("same two passphrases"),
            "{report:?}"
        );

        let working = FakeRunner::new(|argv, _| {
            std::fs::write(argv.rsplit(' ').next().unwrap(), b"sealed")?;
            exit(0, "", "")
        });
        let report = setup.change_with(TEST_PASSPHRASE, NEW, &working).unwrap();
        assert!(report.problems.is_empty(), "{report:?}");
        assert!(
            working
                .argv()
                .iter()
                .any(|argv| argv.contains("systemd-creds"))
        );
        assert_eq!(working.stdin_of(0).as_deref(), Some(NEW.as_bytes()));
    }

    #[test]
    fn stores_that_cannot_change_are_refused() {
        let setup = Setup::new("change-unready");
        std::fs::write(setup.store.join(sync::PULL_PENDING_FILE), b"").unwrap();
        let error = setup.change(TEST_PASSPHRASE, NEW).unwrap_err();
        assert!(error.contains("zdrive remote pull"), "{error}");

        let empty = setup.dir.path().join("empty");
        std::fs::create_dir(&empty).unwrap();
        let error = Store::open(&empty, &empty, &setup.paths).err().unwrap();
        assert!(error.contains("holds no store"), "{error}");

        let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/format/v2");
        let error = Store::open(&fixture, &fixture, &setup.paths).err().unwrap();
        assert!(error.contains("upgrade-store.rs"), "{error}");
    }

    #[test]
    fn a_key_file_of_another_store_is_never_taken_over() {
        let setup = Setup::new("change-foreign-key");
        let name = setup.remote("gd", TEST_PASSPHRASE);
        let state = setup.synced(&name, &setup.store);
        let other = KeyFile::lock(NEW, &crate::crypto::StoreKey::random(), cheap_kdf()).unwrap();
        crate::remote::write_private_file(
            &state.join("remote-key.json"),
            &other.to_bytes().unwrap(),
        )
        .unwrap();
        assert!(setup.open().unwrap().published.is_empty());
        // The same store id with another data key is a forgery.
        let mut forged = test_key();
        forged.data_key = crate::crypto::StoreKey::random().data_key;
        let forged = KeyFile::lock(NEW, &forged, cheap_kdf()).unwrap();
        crate::remote::write_private_file(
            &state.join("remote-key.json"),
            &forged.to_bytes().unwrap(),
        )
        .unwrap();
        let before = setup.key_file();
        let error = setup.change(TEST_PASSPHRASE, NEW).unwrap_err();
        assert!(error.contains("does not belong to"), "{error}");
        assert_eq!(setup.key_file(), before);
    }
}
