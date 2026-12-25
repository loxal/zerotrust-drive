// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

mod change_passphrase;
mod crypto;
mod doctor;
mod fault;
mod fs;
mod macfuse;
#[cfg(all(test, target_os = "macos"))]
mod macos_integration_tests;
mod plain;
mod prompt;
mod refusal;
mod remote;
#[allow(dead_code)]
mod sealed;
mod service;
mod setup;
mod shutdown;
#[allow(dead_code)]
mod storage;
mod store;
#[allow(dead_code)]
mod store4;
mod telemetry;
mod upgrade;

use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::fs::{File, OpenOptions};
#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};

use clap::{Parser, Subcommand};
use fuser::{Config, MountOption};
use refusal::Failure;

const DEMO_PASSPHRASE: &str = "zerotrust-demo-passphrase";

fn insecure_new_store_passphrase(passphrase: &str) -> bool {
    passphrase.is_empty() || passphrase == DEMO_PASSPHRASE
}

#[derive(Parser)]
#[command(
    name = "zerotrust-drive",
    version,
    about = "FUSE-based encrypted overlay filesystem",
    args_conflicts_with_subcommands = true
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,

    /// Directory for the encrypted store (storage backend, auto-managed - do
    /// not modify directly) [default: $XDG_DATA_HOME/zerotrust-drive/store,
    /// that is ~/.local/share/zerotrust-drive/store]
    #[arg(long)]
    encrypted_dir: Option<PathBuf>,

    /// FUSE mount point showing decrypted files
    #[arg(long, default_value = "~/z.drive")]
    decrypted_dir: PathBuf,

    /// Read the passphrase from this private file (owned by you, mode 0600
    /// or stricter), for unattended starts
    #[arg(long, value_name = "FILE")]
    passphrase_file: Option<PathBuf>,

    /// Authenticate and preview unreachable objects without changing the
    /// store. The printed plan ID is required for quarantine.
    #[arg(long, conflicts_with_all = ["gc_quarantine", "gc_restore", "compact"])]
    gc: bool,

    /// Move only the objects from an exact --gc preview into a resumable
    /// quarantine. Requires cloud synchronization to be paused on every device.
    #[arg(
        long,
        value_name = "PLAN_ID",
        conflicts_with_all = ["gc", "gc_restore", "compact"]
    )]
    gc_quarantine: Option<String>,

    /// Additively restore every exact object from a partial or completed GC
    /// quarantine.
    #[arg(
        long,
        value_name = "PLAN_ID",
        conflicts_with_all = ["gc", "gc_quarantine", "compact"]
    )]
    gc_restore: Option<String>,

    /// Offline compaction: publishes an authenticated origin-checkpoint
    /// generation (unless --evidence-only) and folds completed evidence into
    /// the authenticated evidence ledger without unlinking any file.
    #[arg(long, conflicts_with_all = ["gc", "gc_quarantine", "gc_restore", "remote"])]
    compact: bool,

    /// With --compact: retain the last N prior generations in local GC
    /// protection via the replica-local ledger tip (default: 0).
    #[arg(long, value_name = "N", default_value_t = 0, requires = "compact")]
    keep_generations: u64,

    /// With --compact: fold and archive completed evidence into the ledger
    /// without advancing _root.age or creating an origin checkpoint.
    #[arg(long, requires = "compact", conflicts_with = "keep_generations")]
    evidence_only: bool,

    /// With --compact: allow compacting past generations not yet confirmed
    /// pushed to a locally tracked remote.
    #[arg(long, requires = "compact")]
    allow_behind_remote: bool,

    /// Confirm that synchronization is paused on every device for a mutating
    /// GC or compaction operation. Preview never requires this acknowledgement.
    #[arg(long)]
    confirm_sync_paused: bool,

    /// Allow creating a brand-new drive with an empty or built-in demo
    /// passphrase. Refused by default because either is effectively
    /// unencrypted. For tests/demos only.
    #[arg(long)]
    allow_default_passphrase: bool,

    /// Keep the store in sync with this remote while mounted (see `zdrive
    /// remote auth`): catch up before mounting, upload every change, and
    /// upload the final state on unmount. Exits with status 75 when the
    /// remote does not hold the final state; local data is durable either way
    #[arg(
        long,
        value_name = "NAME",
        conflicts_with_all = [
            "gc", "gc_quarantine", "gc_restore", "compact",
            "confirm_sync_paused", "allow_default_passphrase",
        ]
    )]
    remote: Option<String>,

    /// With --remote: how long unmounting waits for the final upload before
    /// it exits with status 75 (the next start uploads the rest)
    #[arg(long, value_name = "SECONDS", requires = "remote")]
    final_push_wait: Option<u64>,

    #[command(flatten)]
    run: RunOptions,
}

/// Options of every long-running drive process: a mount or a plain sync.
#[derive(clap::Args, Clone, Debug, Default)]
pub(crate) struct RunOptions {
    /// Local telemetry for this run: off, standard or full. Overrides
    /// ZDRIVE_TELEMETRY and `zdrive telemetry level`; nothing leaves this
    /// machine [default: standard]
    #[arg(long, value_name = "LEVEL")]
    pub(crate) telemetry: Option<telemetry::Level>,

    /// Keep this drive's telemetry apart from other drives' under this name
    #[arg(long, value_name = "NAME", value_parser = parse_telemetry_instance)]
    pub(crate) telemetry_instance: Option<String>,

    /// Run unattended under launchd or systemd (set by `zdrive service`):
    /// never prompt, and report readiness to the service manager
    #[arg(long)]
    pub(crate) service: bool,
}

fn parse_telemetry_instance(name: &str) -> Result<String, String> {
    telemetry::validate_instance(name).map(|()| name.to_string())
}

/// Starts local telemetry for this process. Telemetry never stops a drive:
/// any problem only disables it, with a note.
pub(crate) fn start_telemetry(options: &RunOptions, mode: &'static str, remote_kind: &'static str) {
    telemetry::install_panic_hook();
    let started = remote::config::Paths::from_env()
        .map_err(|error| error.to_string())
        .and_then(|paths| {
            let today = telemetry::system::utc_day(telemetry::system::now_ms());
            let _ = telemetry::sweep_expired(&paths.state, today);
            let env = std::env::var(telemetry::ENV_VAR).ok();
            let (level, _) =
                telemetry::resolve_level(options.telemetry, env.as_deref(), &paths.config)?;
            let instance = options
                .telemetry_instance
                .clone()
                .unwrap_or_else(|| telemetry::DEFAULT_INSTANCE.to_string());
            telemetry::start(
                telemetry::Start {
                    instance,
                    level,
                    mode,
                    remote_kind,
                    service: options.service,
                },
                &paths.state,
            )
        });
    if let Err(error) = started {
        eprintln!("zerotrust-drive: note: telemetry is off for this run: {error}");
    }
}

/// Arms refusals when this process runs as service instance `--telemetry-instance`.
fn arm_refusals(options: &RunOptions) {
    if options.service
        && let Some(name) = &options.telemetry_instance
    {
        refusal::arm(name);
    }
}

/// Ends telemetry and the process with `code`.
pub(crate) fn exit_process(code: i32) -> ! {
    telemetry::stop(exit_reason(code), code);
    std::process::exit(code);
}

fn exit_reason(code: i32) -> &'static str {
    match code {
        0 => "exit",
        remote::mount::EXIT_UNSYNCED => "unsynced",
        _ => "error",
    }
}

/// Records the end of `main` when it returns or unwinds instead of exiting.
struct TelemetryStop;

impl Drop for TelemetryStop {
    fn drop(&mut self) {
        if std::thread::panicking() {
            telemetry::stop("panic", 101);
        } else {
            telemetry::stop("exit", 0);
        }
    }
}

#[derive(Subcommand)]
enum Command {
    /// Replicate the encrypted store to Google Drive through its API; Google
    /// only receives ciphertext. Mounting stays the default without a command
    #[command(subcommand)]
    Remote(remote::cli::RemoteCommand),
    /// Run drive instances as auto-start services: a macOS LaunchAgent or a
    /// Linux systemd user unit per instance
    #[command(subcommand)]
    Service(service::cli::ServiceCommand),
    /// Inspect, export or delete the local-only telemetry; nothing leaves
    /// this machine
    #[command(subcommand)]
    Telemetry(telemetry::TelemetryCommand),
    /// Check this installation: FUSE, the Google client, remotes, services
    /// and telemetry. Prints no secrets
    Doctor(doctor::DoctorArgs),
    /// Set up a drive in one guided run: sign in to Google, create or join
    /// the Drive folder, sync, and start it automatically. Encrypted unless
    /// --plain
    Setup(setup::SetupArgs),
    /// Change the passphrase of an encrypted store that is not mounted. It
    /// asks for both passphrases; ZEROTRUST_NEW_PASSPHRASE can hold the new one
    ChangePassphrase(change_passphrase::ChangePassphraseArgs),
    /// Sync a local folder with a plain remote's Drive folder: once, or
    /// continuously with --watch. Plain remotes are readable by Google; no
    /// FUSE needed
    Sync(plain::cli::SyncArgs),
}

fn expand_home_path(path: &Path, home: Option<&Path>) -> Result<PathBuf, String> {
    let suffix = match path.strip_prefix(Path::new("~")) {
        Ok(suffix) => suffix,
        Err(_) => return Ok(path.to_path_buf()),
    };
    let home =
        home.ok_or_else(|| format!("cannot expand {} because HOME is not set", path.display()))?;
    Ok(home.join(suffix))
}

fn expand_home_from_env(path: &Path) -> Result<PathBuf, String> {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    expand_home_path(path, home.as_deref())
}

/// The passphrase file as an absolute path. A command resolves it before it
/// makes the encrypted store its working directory.
pub(crate) fn passphrase_path(path: Option<&Path>) -> Result<Option<PathBuf>, String> {
    path.map(|path| {
        std::path::absolute(expand_home_from_env(path)?)
            .map_err(|error| format!("cannot resolve {}: {error}", path.display()))
    })
    .transpose()
}

fn create_and_canonicalize(path: &Path, label: &str) -> Result<PathBuf, String> {
    std::fs::create_dir_all(path)
        .map_err(|e| format!("failed to create {label} {}: {e}", path.display()))?;
    std::fs::canonicalize(path)
        .map_err(|e| format!("failed to canonicalize {label} {}: {e}", path.display()))
}

fn ensure_disjoint_paths(encrypted_dir: &Path, decrypted_dir: &Path) -> Result<(), String> {
    if encrypted_dir == decrypted_dir
        || encrypted_dir.starts_with(decrypted_dir)
        || decrypted_dir.starts_with(encrypted_dir)
    {
        return Err(format!(
            "encrypted storage {} and decrypted mount {} must be separate, non-nested directories",
            encrypted_dir.display(),
            decrypted_dir.display()
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn stable_path_hash(path: &Path) -> u64 {
    // FNV-1a is deliberately implemented here instead of DefaultHasher:
    // its output stays stable across processes and Rust releases.
    let mut hash = 0xcbf29ce484222325u64;
    for byte in path.as_os_str().as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

#[cfg(unix)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct BackingDirectoryIdentity {
    device: u64,
    inode: u64,
}

#[cfg(unix)]
impl BackingDirectoryIdentity {
    fn from_metadata(metadata: &std::fs::Metadata) -> std::io::Result<Self> {
        if !metadata.is_dir() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "encrypted storage path is not a directory",
            ));
        }
        if metadata.ino() == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "encrypted storage filesystem does not expose a stable directory inode",
            ));
        }
        Ok(Self {
            device: metadata.dev(),
            inode: metadata.ino(),
        })
    }
}

#[cfg(unix)]
fn drive_identity_lock_file_name(
    encrypted_dir: &Path,
    identity: Option<BackingDirectoryIdentity>,
) -> String {
    match identity {
        Some(identity) => format!("fs-{:016x}-{:016x}.lock", identity.device, identity.inode),
        // This deterministic path identity is reserved for platforms where a
        // stable filesystem object identity is unavailable. Unix acquisition
        // deliberately fails closed instead of taking this aliasable fallback.
        None => format!("path-{:016x}.lock", stable_path_hash(encrypted_dir)),
    }
}

#[cfg(unix)]
fn open_backing_directory(path: &Path) -> Result<File, String> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|error| {
            format!(
                "failed to pin encrypted storage directory {}: {error}",
                path.display()
            )
        })
}

#[cfg(unix)]
fn ensure_private_lock_dir(path: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true).mode(0o700).create(path)?;

    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.file_type().is_dir() || metadata.file_type().is_symlink() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("{} is not a real directory", path.display()),
        ));
    }
    if metadata.uid() != unsafe { libc::geteuid() } {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("{} is owned by another user", path.display()),
        ));
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
}

#[cfg(unix)]
fn path_is_within_directory_identity(
    path: &Path,
    identity: BackingDirectoryIdentity,
) -> std::io::Result<bool> {
    let mut existing = path;
    while !existing.exists() {
        existing = existing.parent().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("{} has no existing ancestor", path.display()),
            )
        })?;
    }

    let canonical_existing = std::fs::canonicalize(existing)?;
    for ancestor in canonical_existing.ancestors() {
        let metadata = std::fs::metadata(ancestor)?;
        if metadata.is_dir()
            && metadata.dev() == identity.device
            && metadata.ino() == identity.inode
        {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(unix)]
fn drive_lock_directory(
    encrypted_dir: &Path,
    identity: BackingDirectoryIdentity,
) -> Result<PathBuf, String> {
    let uid = unsafe { libc::geteuid() };
    let directory_name = format!("zerotrust-drive-locks-{uid}");
    let mut candidates = vec![
        PathBuf::from("/tmp").join(&directory_name),
        PathBuf::from("/var/tmp").join(&directory_name),
        std::env::temp_dir().join(&directory_name),
    ];
    if let Some(home) = std::env::var_os("HOME") {
        candidates.push(
            PathBuf::from(home)
                .join(".cache")
                .join("zerotrust-drive")
                .join("locks"),
        );
    }

    let mut errors = Vec::new();
    for lock_dir in candidates {
        if lock_dir.starts_with(encrypted_dir) {
            continue;
        }
        match path_is_within_directory_identity(&lock_dir, identity) {
            Ok(true) => {
                errors.push(format!(
                    "{} resolves inside the encrypted storage directory",
                    lock_dir.display()
                ));
                continue;
            }
            Ok(false) => {}
            Err(error) => {
                errors.push(format!(
                    "cannot validate location {}: {error}",
                    lock_dir.display()
                ));
                continue;
            }
        }
        match ensure_private_lock_dir(&lock_dir) {
            Ok(()) => {
                let canonical_lock_dir = match std::fs::canonicalize(&lock_dir) {
                    Ok(path) => path,
                    Err(e) => {
                        errors.push(format!("{}: {e}", lock_dir.display()));
                        continue;
                    }
                };
                if canonical_lock_dir.starts_with(encrypted_dir)
                    || path_is_within_directory_identity(&canonical_lock_dir, identity)
                        .unwrap_or(true)
                {
                    continue;
                }
                return Ok(canonical_lock_dir);
            }
            Err(e) => errors.push(format!("{}: {e}", lock_dir.display())),
        }
    }

    Err(format!(
        "failed to create a local lock directory outside {} ({})",
        encrypted_dir.display(),
        errors.join("; ")
    ))
}

#[cfg(unix)]
fn drive_lock_path_in(
    lock_dir: &Path,
    encrypted_dir: &Path,
    identity: BackingDirectoryIdentity,
) -> PathBuf {
    lock_dir.join(drive_identity_lock_file_name(encrypted_dir, Some(identity)))
}

#[cfg(all(unix, test))]
fn drive_lock_path(
    encrypted_dir: &Path,
    identity: BackingDirectoryIdentity,
) -> Result<PathBuf, String> {
    let lock_dir = drive_lock_directory(encrypted_dir, identity)?;
    Ok(drive_lock_path_in(&lock_dir, encrypted_dir, identity))
}

#[cfg(unix)]
fn acquire_lock_file(lock_path: &Path, encrypted_dir: &Path) -> Result<File, String> {
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(lock_path)
        .map_err(|e| format!("failed to open drive lock {}: {e}", lock_path.display()))?;

    let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if result != 0 {
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::WouldBlock {
            return Err(format!(
                "another zerotrust-drive process is already using {} (local lock {})",
                encrypted_dir.display(),
                lock_path.display()
            ));
        }
        return Err(format!(
            "failed to lock {} for {}: {error}",
            lock_path.display(),
            encrypted_dir.display()
        ));
    }

    Ok(file)
}

#[cfg(unix)]
#[derive(Debug)]
struct DriveOperationLock {
    _identity_lock: File,
    backing_directory: File,
    backing_path: PathBuf,
    identity: BackingDirectoryIdentity,
}

#[cfg(unix)]
impl DriveOperationLock {
    fn acquire(encrypted_dir: &Path) -> Result<Self, String> {
        Self::acquire_in_lock_dir(encrypted_dir, drive_lock_directory)
    }

    fn acquire_in_lock_dir(
        encrypted_dir: &Path,
        resolve_lock_dir: impl FnOnce(&Path, BackingDirectoryIdentity) -> Result<PathBuf, String>,
    ) -> Result<Self, String> {
        let backing_directory = open_backing_directory(encrypted_dir)?;
        let identity = BackingDirectoryIdentity::from_metadata(
            &backing_directory.metadata().map_err(|error| {
                format!(
                    "failed to inspect pinned encrypted storage directory {}: {error}",
                    encrypted_dir.display()
                )
            })?,
        )
        .map_err(|error| {
            format!(
                "cannot derive a safe lock identity for encrypted storage directory {}: {error}",
                encrypted_dir.display()
            )
        })?;
        let lock_dir = resolve_lock_dir(encrypted_dir, identity)?;
        let identity_lock_path = drive_lock_path_in(&lock_dir, encrypted_dir, identity);
        let identity_lock = acquire_lock_file(&identity_lock_path, encrypted_dir)?;
        let operation_lock = Self {
            _identity_lock: identity_lock,
            backing_directory,
            backing_path: encrypted_dir.to_path_buf(),
            identity,
        };
        operation_lock.revalidate()?;
        Ok(operation_lock)
    }

    fn revalidate(&self) -> Result<(), String> {
        let pinned_identity = BackingDirectoryIdentity::from_metadata(
            &self.backing_directory.metadata().map_err(|error| {
                format!(
                    "failed to re-inspect pinned encrypted storage directory {}: {error}",
                    self.backing_path.display()
                )
            })?,
        )
        .map_err(|error| {
            format!(
                "cannot revalidate pinned encrypted storage directory {}: {error}",
                self.backing_path.display()
            )
        })?;
        let current_directory = open_backing_directory(&self.backing_path)?;
        let current_identity = BackingDirectoryIdentity::from_metadata(
            &current_directory.metadata().map_err(|error| {
                format!(
                    "failed to inspect current encrypted storage directory {}: {error}",
                    self.backing_path.display()
                )
            })?,
        )
        .map_err(|error| {
            format!(
                "cannot revalidate current encrypted storage directory {}: {error}",
                self.backing_path.display()
            )
        })?;

        if pinned_identity != self.identity || current_identity != self.identity {
            return Err(format!(
                "encrypted storage directory {} changed identity after lock acquisition; refusing to continue",
                self.backing_path.display()
            ));
        }
        Ok(())
    }

    fn anchor_process_working_directory(&self) -> Result<(), String> {
        self.revalidate()?;
        let result = unsafe { libc::fchdir(self.backing_directory.as_raw_fd()) };
        if result != 0 {
            return Err(format!(
                "failed to anchor backing-store I/O to pinned encrypted storage directory {}: {}",
                self.backing_path.display(),
                std::io::Error::last_os_error()
            ));
        }

        let anchored_directory = open_backing_directory(Path::new("."))?;
        let anchored_identity = BackingDirectoryIdentity::from_metadata(
            &anchored_directory.metadata().map_err(|error| {
                format!(
                    "failed to inspect anchored encrypted storage directory {}: {error}",
                    self.backing_path.display()
                )
            })?,
        )
        .map_err(|error| {
            format!(
                "cannot validate anchored encrypted storage directory {}: {error}",
                self.backing_path.display()
            )
        })?;
        if anchored_identity != self.identity {
            return Err(format!(
                "process working directory did not anchor to encrypted storage directory {}; refusing to continue",
                self.backing_path.display()
            ));
        }

        // Detect replacement of the user-facing path during fchdir. A later
        // replacement cannot redirect operational `.` I/O, but setup still
        // fails closed so the operator sees the namespace change.
        self.revalidate()
    }
}

#[cfg(not(unix))]
struct DriveOperationLock;

#[cfg(not(unix))]
impl DriveOperationLock {
    fn acquire(_encrypted_dir: &Path) -> Result<Self, String> {
        Err("drive-operation locking is supported only on macOS and Linux".to_string())
    }

    fn revalidate(&self) -> Result<(), String> {
        Err("drive-operation locking is supported only on macOS and Linux".to_string())
    }

    fn anchor_process_working_directory(&self) -> Result<(), String> {
        Err("drive-operation locking is supported only on macOS and Linux".to_string())
    }
}

pub(crate) fn exit_with_error(message: impl std::fmt::Display) -> ! {
    eprintln!("zerotrust-drive: error: {message}");
    if let Some(note) = service_status(&message.to_string()) {
        let _ = service::notify::status(&note);
    }
    exit_process(1);
}

/// The service manager's one-line status for an error, bounded so a long
/// message stays one readable line.
fn service_status(message: &str) -> Option<String> {
    std::env::var_os("NOTIFY_SOCKET")?;
    let line: String = message
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(200)
        .collect();
    Some(format!("error: {line}"))
}

fn main() {
    let mut cli = Cli::parse();
    // Before any other thread exists, so every thread inherits the mask.
    shutdown::install().unwrap_or_else(|e| exit_with_error(e));
    match cli.command.take() {
        Some(Command::Remote(command)) => {
            start_telemetry(&RunOptions::default(), "remote", "google-drive");
            exit_process(remote::cli::run(command))
        }
        Some(Command::Service(command)) => std::process::exit(service::cli::run(command)),
        Some(Command::Telemetry(command)) => std::process::exit(telemetry::run(command)),
        Some(Command::Doctor(args)) => std::process::exit(doctor::run(args)),
        Some(Command::Setup(args)) => {
            start_telemetry(&RunOptions::default(), "setup", "google-drive");
            exit_process(setup::run(args))
        }
        Some(Command::ChangePassphrase(args)) => {
            start_telemetry(&RunOptions::default(), "maintenance", "none");
            exit_process(change_passphrase::run(args))
        }
        Some(Command::Sync(args)) => {
            arm_refusals(&args.run);
            start_telemetry(&args.run, "plain", "google-drive");
            exit_process(plain::cli::run(args))
        }
        None => {}
    }
    arm_refusals(&cli.run);
    let gc_mutation_requested = cli.gc_quarantine.is_some() || cli.gc_restore.is_some();
    let gc_requested = cli.gc || gc_mutation_requested;
    let maintenance = gc_requested || cli.compact;
    start_telemetry(
        &cli.run,
        if maintenance { "maintenance" } else { "mount" },
        if cli.remote.is_some() {
            "google-drive"
        } else {
            "none"
        },
    );
    let _telemetry_stop = TelemetryStop;
    if cli.run.service && maintenance {
        exit_with_error("--service runs a drive; compaction and GC need a terminal");
    }
    if cli.run.service {
        shutdown::unattended();
    }
    if cli.confirm_sync_paused && !gc_mutation_requested && !cli.compact {
        exit_with_error(
            "--confirm-sync-paused is accepted only with a mutating GC or --compact operation",
        );
    }
    let expanded_base = match &cli.encrypted_dir {
        Some(path) => expand_home_from_env(path).unwrap_or_else(|e| exit_with_error(e)),
        None => remote::config::Paths::from_env()
            .unwrap_or_else(|e| exit_with_error(e.to_string()))
            .default_store(),
    };
    cli.passphrase_file =
        passphrase_path(cli.passphrase_file.as_deref()).unwrap_or_else(|e| exit_with_error(e));
    let expanded_mountpoint =
        expand_home_from_env(&cli.decrypted_dir).unwrap_or_else(|e| exit_with_error(e));
    if !maintenance {
        // Catch direct nesting before creating either directory. Canonical
        // validation below repeats the check to cover symlinks and `..`.
        ensure_disjoint_paths(&expanded_base, &expanded_mountpoint)
            .unwrap_or_else(|e| refusal::exit(Failure::refused(refusal::Class::MountPoint, e)));
    }
    let display_base_path = if maintenance {
        std::fs::canonicalize(&expanded_base).unwrap_or_else(|error| {
            exit_with_error(format!(
                "failed to open existing encrypted storage directory {} for offline maintenance: {error}",
                expanded_base.display()
            ))
        })
    } else {
        create_and_canonicalize(&expanded_base, "encrypted storage directory")
            .unwrap_or_else(|e| exit_with_error(e))
    };
    let mountpoint = if maintenance {
        expanded_mountpoint
    } else {
        let canonical_mountpoint =
            create_and_canonicalize(&expanded_mountpoint, "decrypted mount directory")
                .unwrap_or_else(|e| exit_with_error(e));
        ensure_disjoint_paths(&display_base_path, &canonical_mountpoint)
            .unwrap_or_else(|e| refusal::exit(Failure::refused(refusal::Class::MountPoint, e)));
        canonical_mountpoint
    };

    // Keep this local advisory lock alive for the full command or mount
    // lifetime. Its stable path is outside the synced encrypted directory,
    // so provider synchronization cannot create a second local lock inode.
    let drive_operation_lock =
        DriveOperationLock::acquire(&display_base_path).unwrap_or_else(|e| exit_with_error(e));
    drive_operation_lock
        .anchor_process_working_directory()
        .unwrap_or_else(|e| exit_with_error(e));

    // All backing-store I/O is relative to the pinned directory now. Renaming
    // or replacing the user-facing absolute path cannot redirect a live mount
    // to a different directory. Keep display_base_path only for diagnostics.
    let base_path = PathBuf::from(".");

    // An older format is named, with the command that upgrades it, before
    // anything reads further or asks for a passphrase.
    upgrade::ensure_current_store(&base_path, &display_base_path.display().to_string())
        .unwrap_or_else(|e| refusal::exit(Failure::refused(refusal::Class::Store, e)));

    // Catch up with the remote before the store is inspected for mounting:
    // this fills an empty directory, finishes an interrupted first pull and
    // fast-forwards an existing replica.
    let mut terminal = if cli.run.service {
        None
    } else {
        prompt::TerminalReader::open()
    };
    if cli.run.service
        && prompt::stored_passphrase(cli.passphrase_file.as_deref())
            .unwrap_or_else(|e| refusal::exit(Failure::refused(refusal::Class::Custody, e)))
            .is_none()
    {
        refusal::exit(Failure::refused(
            refusal::Class::Custody,
            format!(
                "--service never prompts: provide the passphrase through ZEROTRUST_PASSPHRASE, $CREDENTIALS_DIRECTORY/{} or --passphrase-file",
                service::custody::CREDENTIAL_NAME
            ),
        ));
    }
    let prepared_remote = cli.remote.take().map(|remote| {
        remote::mount::prepare(
            &remote,
            &display_base_path,
            &base_path,
            &drive_operation_lock,
            cli.passphrase_file.as_deref(),
            terminal.as_mut(),
        )
        .unwrap_or_else(|failure| refusal::exit(failure))
    });

    // An interrupted first pull leaves objects without a head. Mounting and
    // GC would both take it for a new or broken store.
    if remote::sync::bootstrap_pending(&base_path).unwrap_or_else(|e| exit_with_error(e)) {
        refusal::exit(Failure::refused(
            refusal::Class::Store,
            format!(
                "an interrupted first pull left {} incomplete; finish it with `zdrive remote pull --remote NAME --encrypted-dir {}`",
                display_base_path.display(),
                display_base_path.display()
            ),
        ));
    }

    crypto::remove_staged_key_files(&base_path).unwrap_or_else(|e| exit_with_error(e));

    // Cloud providers can preserve conflicting copies under sibling names
    // such as `_root 2.age`. There is no safe automatic merge for an
    // encrypted head, so detect them before recovery or any other write.
    fs::ensure_no_head_siblings(&base_path).unwrap_or_else(|e| exit_with_error(e));
    fs::ensure_controls_have_kdf(&base_path).unwrap_or_else(|e| exit_with_error(e));

    // Footgun guard: refuse to CREATE a brand-new drive under the
    // built-in demo passphrase — that would store data under a
    // publicly-known key (effectively plaintext). Existing drives are
    // left alone (the operator may legitimately be opening a demo drive,
    // and refusing would lock them out).
    let root_exists = fs::backing_entry_exists(&base_path.join(store::ROOT_FILE))
        .unwrap_or_else(|e| exit_with_error(format!("cannot inspect encrypted root: {e}")));
    let creating_store = !root_exists && !maintenance;
    let passphrase = match &prepared_remote {
        Some(prepared) => prepared.passphrase().to_string(),
        None => {
            prompt::resolve_current(
                prompt::stored_passphrase(cli.passphrase_file.as_deref())
                    .unwrap_or_else(|e| exit_with_error(e)),
                terminal
                    .as_mut()
                    .map(|terminal| terminal as &mut dyn prompt::SecretReader),
                cli.allow_default_passphrase,
                creating_store,
                DEMO_PASSPHRASE,
            )
            .unwrap_or_else(|e| exit_with_error(e))
            .0
        }
    };
    let using_insecure_passphrase = insecure_new_store_passphrase(&passphrase);
    if using_insecure_passphrase && !root_exists && !cli.allow_default_passphrase {
        if refusal::armed() {
            refusal::exit(Failure::refused(
                refusal::Class::Passphrase,
                "refusing to create a new drive with an empty or built-in demo passphrase",
            ));
        }
        eprintln!(
            "zerotrust-drive: error: refusing to create a new drive with an empty or built-in demo passphrase"
        );
        eprintln!(
            "zerotrust-drive: set ZEROTRUST_PASSPHRASE or run from a terminal to be prompted for a real secret,"
        );
        eprintln!("zerotrust-drive: or pass --allow-default-passphrase for a throwaway test drive");
        exit_process(1);
    }

    if gc_requested {
        if gc_mutation_requested && !cli.confirm_sync_paused {
            exit_with_error(
                "mutating GC requires --confirm-sync-paused after pausing synchronization on every device",
            );
        }
        drive_operation_lock
            .revalidate()
            .unwrap_or_else(|e| exit_with_error(e));
        if cli.gc {
            let preview =
                store::gc_preview(&base_path, &passphrase).unwrap_or_else(|e| exit_with_error(e));
            if preview.preserved_unidentified_objects == 0 {
                eprintln!(
                    "zerotrust-drive: GC preview {}: {} reachable objects; {} quarantine candidates ({} ciphertext bytes)",
                    preview.plan_id,
                    preview.reachable_objects,
                    preview.candidate_objects,
                    preview.candidate_bytes
                );
            } else {
                eprintln!(
                    "zerotrust-drive: GC preview {}: {} reachable objects; {} quarantine candidates ({} ciphertext bytes); {} preserved unidentified objects ({} bytes, never quarantined)",
                    preview.plan_id,
                    preview.reachable_objects,
                    preview.candidate_objects,
                    preview.candidate_bytes,
                    preview.preserved_unidentified_objects,
                    preview.preserved_unidentified_bytes
                );
            }
            if preview.has_more_candidates {
                eprintln!(
                    "zerotrust-drive: showing first {} of {} orphan candidates ({} total ciphertext bytes); run quarantine and preview again for the remaining batches",
                    preview.candidate_objects,
                    preview.total_candidate_objects,
                    preview.total_candidate_bytes
                );
            }
            for name in preview.candidate_names.iter().take(100) {
                eprintln!("zerotrust-drive: candidate {name}");
            }
            if preview.candidate_names.len() > 100 {
                eprintln!(
                    "zerotrust-drive: {} additional candidates omitted from display",
                    preview.candidate_names.len() - 100
                );
            }
            for name in preview.preserved_unidentified_names.iter().take(100) {
                eprintln!("zerotrust-drive: preserved unidentified {name}");
            }
            if preview.preserved_unidentified_names.len() > 100 {
                eprintln!(
                    "zerotrust-drive: {} additional preserved unidentified objects omitted from display",
                    preview.preserved_unidentified_names.len() - 100
                );
            }
            eprintln!(
                "zerotrust-drive: preview did not modify the encrypted backing store or persist a GC plan"
            );
            return;
        }
        if let Some(plan_id) = cli.gc_quarantine.as_deref() {
            let report = store::gc_quarantine(&base_path, &passphrase, plan_id)
                .unwrap_or_else(|e| exit_with_error(e));
            eprintln!(
                "zerotrust-drive: quarantined {} exact unreachable objects ({} ciphertext bytes) under authenticated plan {plan_id}; object bytes were moved without being unlinked",
                report.candidate_objects, report.candidate_bytes
            );
            if report.preserved_unidentified_objects > 0 {
                eprintln!(
                    "zerotrust-drive: preserved {} unidentified objects ({} bytes) untouched in place",
                    report.preserved_unidentified_objects, report.preserved_unidentified_bytes
                );
            }
            return;
        }
        if let Some(plan_id) = cli.gc_restore.as_deref() {
            let count = store::gc_restore(&base_path, &passphrase, plan_id)
                .unwrap_or_else(|e| exit_with_error(e));
            eprintln!(
                "zerotrust-drive: restored {count} exact immutable objects from quarantine plan {plan_id}"
            );
            return;
        }
        unreachable!("gc_requested requires one GC action");
    }

    if cli.compact {
        if !cli.confirm_sync_paused {
            exit_with_error(
                "--compact requires --confirm-sync-paused after pausing synchronization on every device",
            );
        }
        drive_operation_lock
            .revalidate()
            .unwrap_or_else(|e| exit_with_error(e));
        let report = store::compact(
            &base_path,
            &passphrase,
            store::CompactOptions {
                keep_generations: cli.keep_generations,
                evidence_only: cli.evidence_only,
                allow_behind_remote: cli.allow_behind_remote,
            },
        )
        .unwrap_or_else(|e| exit_with_error(e));
        let checkpoint_summary = if report.checkpoint_created {
            format!(
                "published origin checkpoint at generation {}",
                report.head_generation
            )
        } else {
            format!(
                "kept head at generation {} (active origin {})",
                report.head_generation, report.active_origin_generation
            )
        };
        let retention_summary = match report.retained_prior_window {
            Some((floor, head)) => format!("; retaining prior generations {floor}..={head} for GC"),
            None => String::new(),
        };
        eprintln!(
            "zerotrust-drive: compaction complete: {checkpoint_summary}; folded {} transactions ({} files moved to ledger archive in {} segments){retention_summary}",
            report.folded_transactions, report.archived_files, report.segments_created
        );
        return;
    }

    eprintln!("zerotrust-drive: mounting at {}", mountpoint.display());
    eprintln!(
        "zerotrust-drive: encrypted storage at {}",
        display_base_path.display()
    );
    if using_insecure_passphrase {
        eprintln!(
            "zerotrust-drive: WARNING: using an empty or built-in demo passphrase - set ZEROTRUST_PASSPHRASE for real security"
        );
    }
    drive_operation_lock
        .revalidate()
        .unwrap_or_else(|e| exit_with_error(e));
    let ztfs = fs::ZeroTrustFs::new(&passphrase, base_path);
    let inner = ztfs.inner.clone();
    // Only now: an old store or a wrong passphrase is reported as such, and
    // maintenance never gets here.
    macfuse::require().unwrap_or_else(|failure| refusal::exit(failure));
    let mut replicator = prepared_remote.map(|prepared| {
        prepared
            .start(inner.clone())
            .unwrap_or_else(|e| exit_with_error(e))
    });
    if shutdown::is_unattended() {
        eprintln!("zerotrust-drive: stopping the service unmounts and flushes");
    } else {
        eprintln!("zerotrust-drive: press Ctrl+C to unmount and flush");
    }

    serve(ztfs, &mountpoint, replicator.is_some())
        .unwrap_or_else(|e| exit_with_error(format!("failed to mount filesystem: {e}")));
    let Some(replicator) = replicator.as_mut() else {
        exit_unless_persisted(&inner);
        return;
    };
    // Upload even after a failed final flush: the remote then holds the
    // last generation that did reach the local disk, and the exit status
    // still reports the failed flush.
    let flushed = inner.persistence_error().is_none();
    if flushed {
        exit_unless_persisted(&inner);
    }
    let final_wait = cli
        .final_push_wait
        .map_or(remote::mount::FINAL_WAIT, std::time::Duration::from_secs);
    let outcome = replicator.finish(final_wait);
    let status = replicator.report(&outcome);
    if !flushed {
        exit_unless_persisted(&inner);
    }
    exit_process(status);
}

const LOCAL_VOLUME_NAME: &str = "ZeroTrust Drive";
const REMOTE_VOLUME_NAME: &str = "ZeroTrust Drive - Google Drive";

/// fuser rejects commas, backslashes, and NUL bytes in `MountOption::CUSTOM`
/// (and non-Linux `FSName`) because mount helpers split on commas and decode escapes.
const fn contains_disallowed_mount_option_char(value: &str) -> bool {
    let bytes = value.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if matches!(bytes[i], b',' | b'\\' | b'\0') {
            return true;
        }
        i += 1;
    }
    false
}

const _: () = assert!(!contains_disallowed_mount_option_char(LOCAL_VOLUME_NAME));
const _: () = assert!(!contains_disallowed_mount_option_char(REMOTE_VOLUME_NAME));

/// Finder name of the mounted volume.
fn volume_name(remote: bool) -> &'static str {
    if remote {
        REMOTE_VOLUME_NAME
    } else {
        LOCAL_VOLUME_NAME
    }
}

fn mount_options(remote: bool) -> Vec<MountOption> {
    let mut options = vec![
        MountOption::RW,
        MountOption::FSName("zerotrust-drive".to_string()),
    ];
    // Only macFUSE knows `volname=`; the Linux kernel refuses unknown options.
    if cfg!(target_os = "macos") {
        options.push(MountOption::CUSTOM(format!(
            "volname={}",
            volume_name(remote)
        )));
    }
    options
}

/// Threads that answer FUSE requests. Whether more of them help is not
/// measured yet.
const FUSE_THREADS: usize = 1;
/// When a mount the system has not started yet is reported as slow.
const START_WARNING: std::time::Duration = std::time::Duration::from_secs(30);
/// How long the system may take to start a mount. fuser waits without a limit
/// for macFUSE's FSKit module, and one that is not enabled may never answer.
const START_LIMIT: std::time::Duration = std::time::Duration::from_secs(120);

/// Mount and serve until the filesystem is unmounted, by a signal or
/// externally. `destroy` has flushed pending state when this returns.
fn serve(filesystem: fs::ZeroTrustFs, mountpoint: &Path, remote: bool) -> std::io::Result<()> {
    let explain = |error| macfuse::explain(error, cfg!(target_os = "macos"));
    let mut config = Config::default();
    config.mount_options = mount_options(remote);
    config.n_threads = Some(FUSE_THREADS);
    let started = std::time::Instant::now();
    let session = start_session(filesystem, mountpoint, config).map_err(explain)?;
    // Until the volume appears there is nothing to unmount.
    shutdown::attaching();
    let session = match session.spawn() {
        Ok(session) => session,
        Err(error) => {
            shutdown::session_ended();
            return Err(explain(error));
        }
    };
    telemetry::event(
        telemetry::Level::Standard,
        "mount.ready",
        &[
            (
                "backend",
                telemetry::Field::Tag(if cfg!(target_os = "macos") {
                    "fskit"
                } else {
                    "kernel"
                }),
            ),
            (
                "ready_ms",
                telemetry::Field::U64(
                    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                ),
            ),
        ],
    );
    // A Type=notify unit stays "activating" until this arrives.
    report_to_service_manager(service::notify::ready());
    report_to_service_manager(service::notify::status(&format!(
        "mounted at {}",
        mountpoint.display()
    )));
    shutdown::mounted(mountpoint);
    let result = session.join();
    shutdown::session_ended();
    report_to_service_manager(service::notify::stopping());
    result
}

/// [`fuser::Session::new`], given up after [`START_LIMIT`]. The caller exits
/// then, which ends the attempt.
fn start_session(
    filesystem: fs::ZeroTrustFs,
    mountpoint: &Path,
    config: Config,
) -> std::io::Result<fuser::Session<fs::ZeroTrustFs>> {
    use std::sync::mpsc::RecvTimeoutError;
    let (sender, receiver) = std::sync::mpsc::channel();
    let path = mountpoint.to_path_buf();
    std::thread::Builder::new()
        .name("zdrive-mount".to_string())
        .spawn(move || {
            let _ = sender.send(fuser::Session::new(filesystem, path, &config));
        })?;
    let mut result = receiver.recv_timeout(START_WARNING);
    if matches!(result, Err(RecvTimeoutError::Timeout)) {
        eprintln!(
            "zerotrust-drive: the mount has not started after {} s{}",
            START_WARNING.as_secs(),
            if cfg!(target_os = "macos") {
                format!("; if macOS asks, {}", macfuse::ENABLE)
            } else {
                String::new()
            }
        );
        result = receiver.recv_timeout(START_LIMIT - START_WARNING);
    }
    result.unwrap_or_else(|error| {
        Err(match error {
            RecvTimeoutError::Timeout => std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("the mount did not start within {} s", START_LIMIT.as_secs()),
            ),
            RecvTimeoutError::Disconnected => std::io::Error::other("the mount thread panicked"),
        })
    })
}

fn report_to_service_manager(sent: std::io::Result<bool>) {
    if let Err(error) = sent {
        eprintln!("zerotrust-drive: warning: cannot notify the service manager: {error}");
    }
}

fn exit_unless_persisted(inner: &fs::FsInner) {
    if let Some(error) = inner.persistence_error() {
        exit_with_error(format!(
            "unmounted, but the encrypted state was not fully persisted: {error}"
        ));
    }
    eprintln!("zerotrust-drive: unmounted; encrypted state flushed");
}

#[cfg(test)]
mod main_tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_DIRECTORY_ID: AtomicU64 = AtomicU64::new(0);

    fn unique_test_directory(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "zerotrust-drive-main-{label}-{}-{}",
            std::process::id(),
            TEST_DIRECTORY_ID.fetch_add(1, Ordering::Relaxed)
        ))
    }

    #[test]
    fn expands_only_home_component_paths() {
        let home = Path::new("/home/tester");
        assert_eq!(expand_home_path(Path::new("~"), Some(home)).unwrap(), home);
        assert_eq!(expand_home_path(Path::new("~/"), Some(home)).unwrap(), home);
        assert_eq!(
            expand_home_path(Path::new("~/drive/data"), Some(home)).unwrap(),
            home.join("drive/data")
        );
        assert_eq!(
            expand_home_path(Path::new("~someone/drive"), Some(home)).unwrap(),
            PathBuf::from("~someone/drive")
        );
        assert_eq!(
            expand_home_path(Path::new("relative/~/drive"), Some(home)).unwrap(),
            PathBuf::from("relative/~/drive")
        );
        assert!(expand_home_path(Path::new("~/drive"), None).is_err());
        assert_eq!(
            expand_home_path(Path::new("relative"), None).unwrap(),
            PathBuf::from("relative")
        );
    }

    #[test]
    fn explicit_demo_and_empty_passphrases_are_insecure_for_new_stores() {
        assert!(insecure_new_store_passphrase(DEMO_PASSPHRASE));
        assert!(insecure_new_store_passphrase(""));
        assert!(!insecure_new_store_passphrase("a-real-secret"));
    }

    #[test]
    fn mount_options_name_the_volume_only_on_macos() {
        for remote in [false, true] {
            let options = mount_options(remote);
            assert_eq!(
                options[..2],
                [
                    MountOption::RW,
                    MountOption::FSName("zerotrust-drive".to_string())
                ]
            );
            let volname = format!("volname={}", volume_name(remote));
            // fuser rejects commas, backslashes, and NULs in CUSTOM mount options.
            assert!(!contains_disallowed_mount_option_char(&volname));
            let expected = cfg!(target_os = "macos").then(|| MountOption::CUSTOM(volname));
            assert_eq!(options.get(2), expected.as_ref());
            assert_eq!(options.len(), 2 + usize::from(expected.is_some()));
        }
        assert_eq!(volume_name(false), "ZeroTrust Drive");
        assert_eq!(volume_name(true), "ZeroTrust Drive - Google Drive");
    }

    #[test]
    fn volume_name_and_mount_options_contain_no_fuser_delimiters() {
        for remote in [false, true] {
            let name = volume_name(remote);
            assert!(!name.is_empty());
            assert!(!contains_disallowed_mount_option_char(name));
            for option in mount_options(remote) {
                if let MountOption::FSName(value)
                | MountOption::Subtype(value)
                | MountOption::CUSTOM(value) = option
                {
                    assert!(
                        !contains_disallowed_mount_option_char(&value),
                        "mount option {value:?} contains a character fuser rejects"
                    );
                }
            }
        }
        assert!(contains_disallowed_mount_option_char("bad,name"));
        assert!(contains_disallowed_mount_option_char(r"bad\name"));
        assert!(contains_disallowed_mount_option_char("bad\0name"));
        assert!(!contains_disallowed_mount_option_char("ZeroTrust Drive"));
    }

    #[test]
    fn canonical_paths_must_not_overlap() {
        let root = unique_test_directory("overlap");
        let encrypted = create_and_canonicalize(&root.join("encrypted"), "test encrypted").unwrap();
        let nested_mount =
            create_and_canonicalize(&root.join("encrypted/mount"), "test nested mount").unwrap();
        let sibling_mount =
            create_and_canonicalize(&root.join("encrypted-copy"), "test sibling mount").unwrap();

        assert!(ensure_disjoint_paths(&encrypted, &encrypted).is_err());
        assert!(ensure_disjoint_paths(&encrypted, &nested_mount).is_err());
        assert!(ensure_disjoint_paths(&nested_mount, &encrypted).is_err());
        assert!(ensure_disjoint_paths(&encrypted, &sibling_mount).is_ok());

        std::fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn filesystem_identity_lock_name_ignores_path_alias_text() {
        let root = unique_test_directory("identity-name");
        let encrypted = create_and_canonicalize(&root, "test encrypted").unwrap();
        let alias = encrypted.join(".");
        let identity = BackingDirectoryIdentity::from_metadata(
            &open_backing_directory(&encrypted)
                .unwrap()
                .metadata()
                .unwrap(),
        )
        .unwrap();
        let alias_identity = BackingDirectoryIdentity::from_metadata(
            &open_backing_directory(&alias).unwrap().metadata().unwrap(),
        )
        .unwrap();

        assert_eq!(identity, alias_identity);
        assert_eq!(
            drive_identity_lock_file_name(&encrypted, Some(identity)),
            drive_identity_lock_file_name(&alias, Some(alias_identity))
        );
        assert!(
            path_is_within_directory_identity(&alias.join("not-created-yet"), identity).unwrap()
        );
        assert!(
            !path_is_within_directory_identity(
                encrypted
                    .parent()
                    .unwrap()
                    .join("identity-name-sibling")
                    .as_path(),
                identity,
            )
            .unwrap()
        );

        std::fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn portable_path_lock_name_is_deterministic_and_path_specific() {
        let first = Path::new("/portable/fallback/one");
        let second = Path::new("/portable/fallback/two");

        assert_eq!(
            drive_identity_lock_file_name(first, None),
            drive_identity_lock_file_name(first, None)
        );
        assert_ne!(
            drive_identity_lock_file_name(first, None),
            drive_identity_lock_file_name(second, None)
        );
        assert!(drive_identity_lock_file_name(first, None).starts_with("path-"));
    }

    #[cfg(unix)]
    #[test]
    fn drive_lock_excludes_alias_then_allows_reacquisition() {
        let root = unique_test_directory("lock");
        let encrypted = create_and_canonicalize(&root, "test encrypted").unwrap();
        let alias = encrypted.join(".");
        let identity = BackingDirectoryIdentity::from_metadata(
            &open_backing_directory(&encrypted)
                .unwrap()
                .metadata()
                .unwrap(),
        )
        .unwrap();
        let identity_lock_path = drive_lock_path(&encrypted, identity).unwrap();
        assert!(!identity_lock_path.starts_with(&encrypted));

        let first = DriveOperationLock::acquire(&encrypted).unwrap();
        let contention = DriveOperationLock::acquire(&alias).unwrap_err();
        assert!(contention.contains("already using"), "{contention}");
        first.revalidate().unwrap();

        drop(first);
        let reacquired = DriveOperationLock::acquire(&encrypted).unwrap();
        drop(reacquired);

        std::fs::remove_file(identity_lock_path).unwrap();
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn drive_lock_acquire_creates_only_identity_lock_file() {
        let root = unique_test_directory("identity-lock-only");
        let encrypted = create_and_canonicalize(&root.join("encrypted"), "test encrypted").unwrap();
        let isolated_lock_dir =
            create_and_canonicalize(&root.join("locks"), "test lock dir").unwrap();
        let identity = BackingDirectoryIdentity::from_metadata(
            &open_backing_directory(&encrypted)
                .unwrap()
                .metadata()
                .unwrap(),
        )
        .unwrap();
        let expected_name = format!("fs-{:016x}-{:016x}.lock", identity.device, identity.inode);

        let isolated_lock = DriveOperationLock::acquire_in_lock_dir(&encrypted, |_, _| {
            Ok(isolated_lock_dir.clone())
        })
        .unwrap();
        let entries: Vec<String> = std::fs::read_dir(&isolated_lock_dir)
            .unwrap()
            .map(|entry| {
                entry
                    .unwrap()
                    .file_name()
                    .into_string()
                    .expect("lock file name is UTF-8")
            })
            .collect();
        assert_eq!(entries, vec![expected_name.clone()]);
        drop(isolated_lock);

        let identity_lock_path = drive_lock_path(&encrypted, identity).unwrap();
        assert_eq!(
            identity_lock_path.file_name().and_then(|n| n.to_str()),
            Some(expected_name.as_str())
        );
        let lock_dir = identity_lock_path.parent().unwrap();
        let portable_fallback_lock_path =
            lock_dir.join(drive_identity_lock_file_name(&encrypted, None));
        assert!(!portable_fallback_lock_path.exists());

        let lock = DriveOperationLock::acquire(&encrypted).unwrap();
        assert!(identity_lock_path.is_file());
        assert!(!portable_fallback_lock_path.exists());
        drop(lock);

        std::fs::remove_file(identity_lock_path).unwrap();
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn drive_lock_revalidation_rejects_replaced_directory() {
        let root = unique_test_directory("lock-replaced");
        let encrypted = create_and_canonicalize(&root.join("encrypted"), "test encrypted").unwrap();
        let displaced = root.join("displaced");
        let identity = BackingDirectoryIdentity::from_metadata(
            &open_backing_directory(&encrypted)
                .unwrap()
                .metadata()
                .unwrap(),
        )
        .unwrap();
        let identity_lock_path = drive_lock_path(&encrypted, identity).unwrap();
        let operation_lock = DriveOperationLock::acquire(&encrypted).unwrap();

        std::fs::rename(&encrypted, &displaced).unwrap();
        std::fs::create_dir(&encrypted).unwrap();
        let error = operation_lock.revalidate().unwrap_err();
        assert!(error.contains("changed identity"), "{error}");

        drop(operation_lock);
        std::fs::remove_file(identity_lock_path).unwrap();
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn anchored_backing_io_does_not_follow_replaced_absolute_path() {
        const CHILD_ROOT_ENV: &str = "ZEROTRUST_DRIVE_TEST_ANCHOR_CHILD_ROOT";
        const TEST_NAME: &str =
            "main_tests::anchored_backing_io_does_not_follow_replaced_absolute_path";

        if let Some(root) = std::env::var_os(CHILD_ROOT_ENV).map(PathBuf::from) {
            let original = root.join("original");
            let replacement = root.join("replacement");
            let displaced = root.join("displaced");
            let operation_lock = DriveOperationLock::acquire(&original).unwrap();
            operation_lock.anchor_process_working_directory().unwrap();

            std::fs::rename(&original, &displaced).unwrap();
            std::fs::rename(&replacement, &original).unwrap();
            std::fs::write("anchored-witness", b"pinned directory").unwrap();
            std::fs::write(
                original.join("replacement-witness"),
                b"replacement directory",
            )
            .unwrap();

            assert!(displaced.join("anchored-witness").is_file());
            assert!(!original.join("anchored-witness").exists());
            assert!(operation_lock.revalidate().is_err());
            return;
        }

        let root = unique_test_directory("anchor-subprocess");
        let original = root.join("original");
        let replacement = root.join("replacement");
        let displaced = root.join("displaced");
        std::fs::create_dir_all(&original).unwrap();
        std::fs::create_dir(&replacement).unwrap();
        let identity = BackingDirectoryIdentity::from_metadata(
            &open_backing_directory(&original)
                .unwrap()
                .metadata()
                .unwrap(),
        )
        .unwrap();
        let identity_lock_path = drive_lock_path(&original, identity).unwrap();

        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("--exact")
            .arg(TEST_NAME)
            .arg("--nocapture")
            .arg("--test-threads=1")
            .env(CHILD_ROOT_ENV, &root)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "anchor child failed\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            std::fs::read(displaced.join("anchored-witness")).unwrap(),
            b"pinned directory"
        );
        assert_eq!(
            std::fs::read(original.join("replacement-witness")).unwrap(),
            b"replacement directory"
        );

        std::fs::remove_file(identity_lock_path).unwrap();
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn mount_flags_parse_passphrase_file_and_final_wait() {
        let cli = Cli::try_parse_from([
            "zdrive",
            "--passphrase-file",
            "~/p",
            "--remote",
            "gd",
            "--final-push-wait",
            "60",
        ])
        .unwrap();
        assert_eq!(cli.passphrase_file.as_deref(), Some(Path::new("~/p")));
        assert_eq!(cli.final_push_wait, Some(60));
        assert!(cli.encrypted_dir.is_none());
        // A final wait only means something with a remote.
        assert!(Cli::try_parse_from(["zdrive", "--final-push-wait", "60"]).is_err());
    }

    #[test]
    fn mount_accepts_every_encrypted_service_command_line() {
        use service::definition::{Custody, Definition, Instance};
        let credentials = Path::new("/run/user/1000/credentials/u.service");
        for (remote, custody) in [
            (Some("home"), Custody::SystemdCreds),
            (Some("home"), Custody::File(PathBuf::from("/abs/pass"))),
            (None, Custody::File(PathBuf::from("/abs/pass"))),
        ] {
            let definition = Definition {
                name: "work".to_string(),
                instance: Instance::Encrypted {
                    remote: remote.map(str::to_string),
                    encrypted_dir: PathBuf::from("/abs/store"),
                    mount_dir: PathBuf::from("/abs/mount"),
                    custody: custody.clone(),
                },
                final_push_wait_secs: 60,
            };
            let args = service::run::exec_args(&definition, Some(credentials));
            let cli = Cli::try_parse_from(
                std::iter::once(std::ffi::OsString::from("zdrive")).chain(args),
            )
            .unwrap_or_else(|error| panic!("{custody:?} {remote:?}: {error}"));
            assert!(cli.command.is_none());
            assert!(cli.run.service);
            assert_eq!(cli.run.telemetry_instance.as_deref(), Some("work"));
            assert_eq!(cli.remote.as_deref(), remote);
            assert_eq!(cli.encrypted_dir.as_deref(), Some(Path::new("/abs/store")));
            assert_eq!(cli.decrypted_dir, PathBuf::from("/abs/mount"));
            assert!(cli.passphrase_file.is_some());
        }
    }

    #[test]
    fn maintenance_flags_parse_and_enforce_conflicts() {
        let parse = |args: &[&str]| Cli::try_parse_from(["zdrive"].iter().chain(args));
        let cli = parse(&[
            "--compact",
            "--keep-generations",
            "5",
            "--allow-behind-remote",
            "--confirm-sync-paused",
        ])
        .unwrap();
        assert!(cli.compact && cli.allow_behind_remote && cli.confirm_sync_paused);
        assert!(!cli.evidence_only);
        assert_eq!(cli.keep_generations, 5);

        let evidence_only = parse(&["--compact", "--evidence-only"]).unwrap();
        assert!(evidence_only.compact && evidence_only.evidence_only);
        assert_eq!(evidence_only.keep_generations, 0);

        for invalid in [
            &["--keep-generations", "3"][..],
            &["--compact", "--evidence-only", "--keep-generations", "2"],
            &["--compact", "--gc"],
            &["--compact", "--remote", "home"],
            &["--gc", "--gc-quarantine", "id"],
            &["--gc-quarantine", "id", "--gc-restore", "id"],
        ] {
            assert!(parse(invalid).is_err(), "{invalid:?}");
        }
    }

    /// Options of released versions that this one no longer has. They must
    /// fail before any store access instead of being read as something else.
    #[test]
    fn removed_options_are_rejected_without_repeating_a_value() {
        let secret = "top-secret-sentinel-987654";
        for args in [
            &["--rekey"][..],
            &["--continue-rekey"],
            &["--migrate-format"],
            &["--migrate-v2"],
            &["--gc-v2"],
            &["--gc-v2-quarantine", secret],
            &["--gc-v2-restore", secret],
            &["--gc-v2-purge", secret],
            &["--compact-v2"],
        ] {
            let error = match Cli::try_parse_from(["zdrive"].iter().chain(args)) {
                Ok(_) => panic!("{args:?} still parses"),
                Err(error) => error.to_string(),
            };
            assert!(error.contains(args[0]), "{error}");
            assert!(!error.contains(secret), "{error}");
        }
    }

    #[test]
    fn plain_service_exec_args_parse_as_a_watching_sync() {
        use service::definition::{Definition, Instance};
        let definition = Definition {
            name: "photos".to_string(),
            instance: Instance::Plain {
                remote: "home".to_string(),
                local_dir: PathBuf::from("/abs/photos"),
            },
            final_push_wait_secs: 60,
        };
        let args = service::run::exec_args(&definition, None);
        let cli =
            Cli::try_parse_from(std::iter::once(std::ffi::OsString::from("zdrive")).chain(args))
                .unwrap_or_else(|error| panic!("{error}"));
        let Some(Command::Sync(sync)) = cli.command else {
            panic!("not a sync command");
        };
        assert_eq!(sync.remote, "home");
        assert_eq!(sync.dir, PathBuf::from("/abs/photos"));
        assert!(sync.watch);
        assert_eq!(sync.interval, plain::cli::DEFAULT_INTERVAL_SECS);
        assert!(sync.run.service);
        assert_eq!(sync.run.telemetry_instance.as_deref(), Some("photos"));
        assert_eq!(sync.run.telemetry, None);
    }

    #[test]
    fn remote_remove_takes_a_name_and_optional_revoke() {
        let parse =
            |args: &[&str]| Cli::try_parse_from(["zdrive", "remote", "remove"].iter().chain(args));
        let cli = parse(&["home", "--revoke", "--yes", "--passphrase-file", "/abs/p"]).unwrap();
        let Some(Command::Remote(remote::cli::RemoteCommand::Remove(args))) = cli.command else {
            panic!("not a remote remove command");
        };
        assert_eq!(args.name, "home");
        assert!(args.revoke && args.yes);
        assert_eq!(args.passphrase_file, Some(PathBuf::from("/abs/p")));
        let Some(Command::Remote(remote::cli::RemoteCommand::Remove(args))) =
            parse(&["home"]).unwrap().command
        else {
            panic!("not a remote remove command");
        };
        assert!(!args.revoke && !args.yes && args.passphrase_file.is_none());
        assert!(parse(&[]).is_err());
    }

    #[test]
    fn sync_interval_requires_watch_and_stays_in_range() {
        let parse = |extra: &[&str]| {
            Cli::try_parse_from(
                ["zdrive", "sync", "--remote", "home", "--dir", "/abs/x"]
                    .iter()
                    .chain(extra),
            )
        };
        assert!(parse(&[]).is_ok());
        assert!(parse(&["--watch", "--interval", "60"]).is_ok());
        assert!(parse(&["--interval", "60"]).is_err());
        assert!(parse(&["--watch", "--interval", "0"]).is_err());
        assert!(parse(&["--watch", "--interval", "86401"]).is_err());
        assert!(parse(&["--watch", "--telemetry", "full"]).is_ok());
    }

    #[test]
    fn telemetry_flags_parse_and_reject_bad_values() {
        let cli = Cli::try_parse_from([
            "zdrive",
            "--telemetry",
            "full",
            "--telemetry-instance",
            "home",
        ])
        .unwrap();
        assert_eq!(cli.run.telemetry, Some(telemetry::Level::Full));
        assert_eq!(cli.run.telemetry_instance.as_deref(), Some("home"));
        assert!(!cli.run.service);
        assert!(Cli::try_parse_from(["zdrive", "--telemetry", "verbose"]).is_err());
        assert!(Cli::try_parse_from(["zdrive", "--telemetry-instance", "../x"]).is_err());
    }
}
