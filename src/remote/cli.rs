// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! `zdrive remote ...`: authorize a Google Drive folder, then replicate the
//! local encrypted store to it and back. Google only receives ciphertext.
//!
//! The shell here resolves paths, takes the drive-operation lock, reads the
//! passphrase and builds the client; [`execute`] runs one command against an
//! injected [`Remote`], so tests drive it against the in-process fake.

use std::path::{Path, PathBuf};

use clap::{Args, Subcommand};

use crate::crypto::{KdfParams, KeyFile, StoreKey, StoredKeyFile, UnlockError, load_key_file};
use crate::prompt::{self, PassphraseSource, SecretReader, TerminalReader};
use crate::store::check::{DataCheck, Health};
use crate::store::{Note, Store};

use super::config::{
    self, ClientKind, Issuer, Paths, RemoteConfig, RemoteMode, RemoteName, RemoteProviderKind,
    SCOPE_DRIVE, SCOPE_YANDEX_APP_FOLDER, SCOPE_YANDEX_DISK, SealedToken,
};
use super::gc::{
    self, DEFAULT_REPACK_MAX_BYTES, DEFAULT_REPACK_MIN_DEAD_PERCENT, GcOptions, GcReport,
};
use super::gdrive::{self, GoogleDrive, http_agent_for};
use super::oauth::{self, Consent, Endpoints, OAuthClient, RefreshTokenSource};
use super::provider::RemoteProvider;
use super::state::RemoteState;
use super::sync::{
    self, LocalStore, PullOutcome, PullReport, PushReport, Relation, Remote, StatusReport,
    VerifyReport,
};
use super::tls::{self, TlsPolicy};
use super::yandex::{
    self, StaticTokenSource, YANDEX_APP_ROOT, YANDEX_AUTH_URL, YANDEX_TOKEN_URL, YandexDisk,
    YandexOAuthClient, YandexRefreshTokenSource,
};
use super::{RemoteError, ensure_private_dir, read_private_file};

#[derive(Subcommand, Debug)]
pub(crate) enum RemoteCommand {
    /// Authorize Google Drive access for a remote and choose its folder
    Auth(AuthArgs),
    /// Upload the newest local save and all encrypted data it needs
    Push(StoreArgs),
    /// Bring the local store up to the newest remote save; an empty directory
    /// becomes a new replica
    Pull(StoreArgs),
    /// Compare the newest local and remote saves without changing either
    Status(StoreArgs),
    /// Audit the remote copy against the local replica
    Verify(VerifyArgs),
    /// Inspect and reclaim unreachable remote packs (dry-run preview by default)
    Gc(GcArgs),
    /// Show or change whether a remote may fall back to a classical key
    /// exchange; needs no sign-in and no passphrase
    Tls(TlsArgs),
    /// Forget a remote on this computer: delete its configuration,
    /// credential and sync state. Local stores, plain folders and
    /// everything on Drive stay
    Remove(super::remove::RemoveArgs),
}

/// Cloud backend selected on the command line for `zdrive remote auth`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub(crate) enum ProviderArg {
    #[value(alias = "google-drive")]
    Google,
    #[value(alias = "yandex-disk")]
    Yandex,
}

impl ProviderArg {
    pub(crate) fn into_kind(self) -> RemoteProviderKind {
        match self {
            Self::Google => RemoteProviderKind::GoogleDrive,
            Self::Yandex => RemoteProviderKind::YandexDisk,
        }
    }
}

/// The key exchange setting of one remote.
#[derive(Args, Clone, Copy, Debug, Default)]
pub(crate) struct TlsFlag {
    /// Allow a classical TLS key exchange with servers that lack the
    /// post-quantum X25519MLKEM768, such as Yandex; without this zdrive
    /// refuses them. X25519MLKEM768 stays the first choice. Someone who
    /// records a classical connection today could decrypt it with a future
    /// quantum computer. Saved for the remote; `=false` turns it off again
    #[arg(
        long,
        value_name = "BOOL",
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true"
    )]
    pub(crate) allow_classical_tls: Option<bool>,
}

#[derive(Args, Debug)]
pub(crate) struct TlsArgs {
    /// Remote name given to `zdrive remote auth`
    #[arg(long)]
    pub(crate) remote: String,

    #[command(flatten)]
    pub(crate) tls: TlsFlag,
}

#[derive(Args, Debug, Default)]
pub(crate) struct AuthArgs {
    /// Remote name: 1-63 lowercase letters, digits, '-' or '_'
    #[arg(long)]
    pub(crate) remote: String,

    /// Cloud storage backend: google (default) or yandex
    #[arg(long, value_enum)]
    pub(crate) provider: Option<ProviderArg>,

    /// Account to sign in with (Google email or Yandex login); zdrive
    /// refuses a sign-in with another account
    #[arg(long, value_name = "ACCOUNT")]
    pub(crate) account: Option<String>,

    /// Store plain, unencrypted files that Google can read. The default
    /// stores only ciphertext (Google Drive only)
    #[arg(long)]
    pub(crate) plain: bool,

    /// Mirror all of My Drive as plain files, as Drive for desktop's
    /// "Mirror files" does: zdrive gets full access to read, change and
    /// delete every file in your Drive. Implies --plain (Google Drive only)
    #[arg(
        long,
        conflicts_with_all = ["folder_name", "folder_id", "folder_path", "device_code", "passphrase_file", "token_file", "app_folder"]
    )]
    pub(crate) mirror: bool,

    /// Name of the folder zdrive creates when none exists yet
    /// [default: "ZeroTrust Drive", or "ZeroTrust Drive (plain)" with --plain]
    #[arg(long, value_name = "NAME")]
    pub(crate) folder_name: Option<String>,

    /// Drive folder that holds the remote, for example a Computers folder
    /// (Google Drive only). Defaults to the folder zdrive created, or to the
    /// folder of an already configured remote
    #[arg(long, value_name = "ID")]
    pub(crate) folder_id: Option<String>,

    /// Slash-separated folder path below --folder-id (Google Drive) or on
    /// Yandex Disk (e.g. "ZeroTrust Drive", "disk:/Vault", or "app:/Vault");
    /// missing folders are created
    #[arg(long, value_name = "PATH")]
    pub(crate) folder_path: Option<String>,

    /// Your own OAuth client JSON file (Google Cloud Desktop client JSON, or
    /// Yandex OAuth JSON with client_id and client_secret)
    #[arg(long, value_name = "FILE")]
    pub(crate) client_file: Option<PathBuf>,

    /// Private file (mode 0600) holding a Yandex Disk OAuth token to seal
    /// under the store passphrase (Yandex Disk only; ZDRIVE_YANDEX_TOKEN or
    /// a terminal prompt also works)
    #[arg(long, value_name = "FILE")]
    pub(crate) token_file: Option<PathBuf>,

    /// Store the Yandex Disk remote inside the application folder (`app:/`)
    /// instead of full Disk (`disk:/`)
    #[arg(long)]
    pub(crate) app_folder: bool,

    /// Sign in by entering a short code on Google's device page from any
    /// phone or computer (the default over SSH and without a display;
    /// Google Drive only)
    #[arg(long, conflicts_with = "no_browser")]
    pub(crate) device_code: bool,

    /// Print the consent address and read the redirected address back
    /// instead of opening a local browser
    #[arg(long)]
    pub(crate) no_browser: bool,

    /// Private file (mode 0600) holding the store passphrase
    #[arg(long, value_name = "FILE")]
    pub(crate) passphrase_file: Option<PathBuf>,

    /// Join an existing plain Drive folder that zdrive found without
    /// asking; required without a terminal
    #[arg(long)]
    pub(crate) yes: bool,

    #[command(flatten)]
    pub(crate) tls: TlsFlag,
}

#[derive(Args, Debug)]
pub(crate) struct StoreArgs {
    /// Remote name given to `zdrive remote auth`
    #[arg(long)]
    pub(crate) remote: String,

    /// Local encrypted store. Keep it outside folders that a desktop sync
    /// client uploads; the API replication replaces that client
    #[arg(long)]
    pub(crate) encrypted_dir: PathBuf,

    /// Private file (mode 0600) holding the store passphrase
    #[arg(long, value_name = "FILE")]
    pub(crate) passphrase_file: Option<PathBuf>,
}

#[derive(Args, Debug)]
pub(crate) struct VerifyArgs {
    #[command(flatten)]
    store: StoreArgs,

    /// Also download every pack and check each object's digest
    #[arg(long)]
    full: bool,
}

#[derive(Args, Debug)]
pub(crate) struct GcArgs {
    /// Remote name given to `zdrive remote auth`
    #[arg(long)]
    pub(crate) remote: String,

    /// Optional local encrypted store (read-only metadata/repack cache)
    #[arg(long)]
    pub(crate) encrypted_dir: Option<PathBuf>,

    /// Execute reclamation after fencing with a new remote epoch (default is
    /// read-only dry-run preview)
    #[arg(long)]
    pub(crate) apply: bool,

    /// Required with `--apply`: confirm no unleased writers or mounts are
    /// actively pushing to this remote
    #[arg(long)]
    pub(crate) confirm_no_active_writers: bool,

    /// Compact partially-live packs above `--repack-min-dead-percent` into new
    /// verified immutable packs before reclaiming the old packs
    #[arg(long)]
    pub(crate) repack: bool,

    /// Minimum dead-byte percentage (1-100) for a partially-live pack to be
    /// selected by `--repack`
    #[arg(long, default_value_t = DEFAULT_REPACK_MIN_DEAD_PERCENT)]
    pub(crate) repack_min_dead_percent: u8,

    /// Maximum live bytes rewritten per `--repack` run (0 = unlimited)
    #[arg(long, default_value_t = DEFAULT_REPACK_MAX_BYTES)]
    pub(crate) repack_max_bytes: u64,

    /// Permanently delete reclaimed remote items instead of moving them to the
    /// provider bin (Google Drive; Yandex Disk deletes are always permanent)
    #[arg(long)]
    pub(crate) permanent: bool,

    /// Also delete damaged packs after proving 100% of reachable objects exist
    /// in intact packs
    #[arg(long)]
    pub(crate) include_damaged_packs: bool,

    /// Private file (mode 0600) holding the store passphrase
    #[arg(long, value_name = "FILE")]
    pub(crate) passphrase_file: Option<PathBuf>,
}

impl GcArgs {
    pub(crate) fn options(&self) -> GcOptions {
        GcOptions {
            apply: self.apply,
            confirm_no_active_writers: self.confirm_no_active_writers,
            repack: self.repack,
            repack_min_dead_percent: self.repack_min_dead_percent,
            repack_max_bytes: self.repack_max_bytes,
            permanent: self.permanent,
            include_damaged_packs: self.include_damaged_packs,
        }
    }
}

/// One store command, after argument parsing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Action {
    Push,
    Pull,
    Status,
    Verify { full: bool },
}

/// What the local directory holds, judged before any key is derived.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StoreKind {
    /// No store head: only a first pull may fill it.
    Absent,
    /// An interrupted first pull: only `pull` may continue it.
    PendingBootstrap,
    /// A store with a head.
    Ready,
}

/// Printed result of one command. `healthy` is false when the command ran
/// but found a state the operator must act on.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Summary {
    pub(crate) lines: Vec<String>,
    pub(crate) healthy: bool,
}

impl Summary {
    fn add_data_check(&mut self, health: &Health) {
        self.lines.push(format!("local data: {}", health.summary()));
        if let Some(problem) = health.problem() {
            self.lines.push(problem);
            self.healthy = false;
        }
    }
}

/// Runs one `zdrive remote` command and returns the process exit status.
pub(crate) fn run(command: RemoteCommand) -> i32 {
    let outcome = match command {
        RemoteCommand::Auth(args) => auth(args).map(|lines| Summary {
            lines,
            healthy: true,
        }),
        RemoteCommand::Push(args) => store_command(args, Action::Push, None),
        RemoteCommand::Pull(args) => store_command(args, Action::Pull, None),
        RemoteCommand::Status(args) => store_command(args, Action::Status, None),
        RemoteCommand::Verify(args) => {
            store_command(args.store, Action::Verify { full: args.full }, None)
        }
        RemoteCommand::Gc(args) => gc_command(args, None),
        RemoteCommand::Tls(args) => tls_command(args).map(|lines| Summary {
            lines,
            healthy: true,
        }),
        RemoteCommand::Remove(args) => super::remove::remove(args).map(|lines| Summary {
            lines,
            healthy: true,
        }),
    };
    match outcome {
        Ok(summary) => {
            for line in &summary.lines {
                println!("{line}");
            }
            if summary.healthy { 0 } else { 1 }
        }
        Err(message) => {
            eprintln!("zerotrust-drive: error: {message}");
            1
        }
    }
}

pub(crate) fn note(message: &str) {
    eprintln!("zerotrust-drive: {message}");
}

/// Reads the store passphrase. Remote commands never fall back to the demo
/// passphrase: a credential sealed under it would be readable by anyone.
pub(crate) fn read_passphrase(
    passphrase_file: Option<&Path>,
    terminal: Option<&mut TerminalReader>,
    confirm: bool,
) -> Result<String, String> {
    let passphrase_file = passphrase_file
        .map(crate::expand_home_from_env)
        .transpose()?;
    let (passphrase, source) = prompt::resolve_current(
        prompt::stored_passphrase(passphrase_file.as_deref())?,
        terminal.map(|terminal| terminal as &mut dyn SecretReader),
        false,
        confirm,
        crate::DEMO_PASSPHRASE,
    )?;
    if source == PassphraseSource::Default {
        return Err(
            "remote commands need the store passphrase: set ZEROTRUST_PASSPHRASE, pass --passphrase-file, or run from a terminal to be prompted"
                .to_string(),
        );
    }
    if crate::insecure_new_store_passphrase(&passphrase) {
        return Err(
            "refusing an empty or built-in demo passphrase: it would leave the store and its remote credential effectively unencrypted"
                .to_string(),
        );
    }
    Ok(passphrase)
}

/// How the user approves access.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Flow {
    /// Loopback redirect to a local browser.
    Browser,
    /// The consent address is printed and the redirected one pasted back.
    Paste,
    /// A short code entered on Google's device page.
    Device,
}

/// What `remote auth` was asked for, before any network access.
#[derive(Debug, Default)]
pub(crate) struct ClientChoice<'a> {
    /// Canonical `--client-file`.
    pub(crate) client_file: Option<PathBuf>,
    /// The issuer of an already configured remote.
    pub(crate) existing: Option<&'a Issuer>,
    pub(crate) device_code: bool,
    pub(crate) no_browser: bool,
    /// No usable local browser (SSH or a Linux host without a display).
    pub(crate) headless: bool,
    /// Bundled (desktop, device) clients in this build.
    pub(crate) bundled: (bool, bool),
    /// The 0.17 default client file, when it exists.
    pub(crate) default_client_file: Option<PathBuf>,
    /// A mirror of My Drive: full Drive access, which Google grants only
    /// through a browser consent, never the device flow.
    pub(crate) full_scope: bool,
}

/// Picks the OAuth client and the consent flow. A configured remote that
/// uses its own client keeps it, because its folder may lie outside what
/// the bundled `drive.file` client can see.
pub(crate) fn choose_client(choice: ClientChoice<'_>) -> Result<(Issuer, Flow), String> {
    let browser = if choice.no_browser {
        Flow::Paste
    } else {
        Flow::Browser
    };
    let byo_file = choice.client_file.or_else(|| {
        choice
            .existing
            .filter(|issuer| issuer.client == ClientKind::Byo)
            .and_then(|issuer| issuer.client_file.clone())
    });
    if choice.full_scope {
        if choice.device_code {
            return Err(
                "a mirror needs full Drive access, which Google's device sign-in cannot grant; sign in through a browser (--no-browser on a host without one)"
                    .to_string(),
            );
        }
        // Without a local browser the redirected address is pasted back.
        let flow = if choice.headless {
            Flow::Paste
        } else {
            browser
        };
        return match (byo_file, choice.bundled.0, choice.default_client_file) {
            (Some(file), _, _) => Ok((Issuer::byo(&file), flow)),
            (None, true, _) => Ok((Issuer::bundled_full(), flow)),
            (None, false, Some(file)) => Ok((Issuer::byo(&file), flow)),
            (None, false, None) => {
                Err(oauth::missing_bundled_client(ClientKind::BundledDesktop).to_string())
            }
        };
    }
    if let Some(file) = byo_file {
        if choice.device_code {
            return Err(
                "--device-code signs in with the bundled client; your own OAuth client signs in through a browser (use --no-browser on a host without one)"
                    .to_string(),
            );
        }
        return Ok((Issuer::byo(&file), browser));
    }
    let (desktop, device) = choice.bundled;
    let wants_device = choice.device_code || (choice.headless && !choice.no_browser);
    if wants_device && device {
        return Ok((Issuer::bundled(ClientKind::BundledDevice), Flow::Device));
    }
    if choice.device_code {
        return Err(oauth::missing_bundled_client(ClientKind::BundledDevice).to_string());
    }
    // Without a device client, a headless host pastes the redirect back.
    let flow = if wants_device { Flow::Paste } else { browser };
    if desktop {
        return Ok((Issuer::bundled(ClientKind::BundledDesktop), flow));
    }
    match choice.default_client_file {
        Some(file) => Ok((Issuer::byo(&file), flow)),
        None => Err(oauth::missing_bundled_client(ClientKind::BundledDesktop).to_string()),
    }
}

/// Where the remote lives in Drive.
enum FolderChoice {
    /// The folder zdrive marked, created on first use; `chosen` when the user
    /// named it.
    Marked { name: String, chosen: bool },
    /// `path` below the folder `parent`.
    Path { parent: String, path: String },
    /// My Drive itself, for a mirror.
    MyDrive,
}

/// What the Drive folder of a freshly authorized encrypted remote holds.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum RemoteStore {
    Present,
    Absent,
    /// The folder could not be inspected.
    Unknown(String),
}

/// One completed authorization.
#[derive(Debug)]
pub(crate) struct Authorized {
    pub(crate) lines: Vec<String>,
    /// `None` for a plain remote.
    pub(crate) store: Option<RemoteStore>,
}

/// Shows the key exchange setting of a configured remote, or changes it.
fn tls_command(args: TlsArgs) -> Result<Vec<String>, String> {
    let paths = Paths::from_env().map_err(|error| error.to_string())?;
    let name = RemoteName::parse(&args.remote).map_err(|error| error.to_string())?;
    apply_tls(&paths, &name, args.tls.allow_classical_tls).map_err(|error| error.to_string())
}

/// Saves `wanted`, if given, in the remote's configuration and describes the
/// result. The credential is neither needed nor touched.
pub(crate) fn apply_tls(
    paths: &Paths,
    name: &RemoteName,
    wanted: Option<bool>,
) -> Result<Vec<String>, RemoteError> {
    let mut config = RemoteConfig::load(paths, name)?;
    let changed = wanted.is_some_and(|wanted| wanted != config.allow_classical_tls);
    if changed {
        config.allow_classical_tls = !config.allow_classical_tls;
        config.save(paths)?;
        tls::forget_recorded(paths, name)?;
    }
    let mut lines = tls::describe(config.allow_classical_tls, &tls::recorded(paths, name));
    lines[0] = format!("remote {name}: {}", lines[0]);
    if changed {
        if config.allow_classical_tls {
            lines.push(CLASSICAL_RISK.to_string());
        }
        lines.push("a running drive or sync keeps the old setting until it restarts".to_string());
        lines.extend(
            super::remove::services_using(paths, name)
                .unwrap_or_default()
                .into_iter()
                .map(|service| {
                    format!("restart service {service}: zdrive service install --name {service}")
                }),
        );
    }
    Ok(lines)
}

const CLASSICAL_RISK: &str = "a connection without X25519MLKEM768 that someone records today could be decrypted by a future quantum computer";

/// The sign-in command this process runs, with the opt-out added.
pub(crate) fn sign_in_with_opt_out(args: impl IntoIterator<Item = std::ffi::OsString>) -> String {
    std::iter::once("zdrive".to_string())
        .chain(
            args.into_iter()
                .skip(1)
                .map(|arg| arg.to_string_lossy().into_owned())
                .filter(|arg| !arg.starts_with("--allow-classical-tls"))
                .map(|arg| crate::service::shell_word(&arg)),
        )
        .chain(std::iter::once("--allow-classical-tls".to_string()))
        .collect::<Vec<_>>()
        .join(" ")
}

/// The policy of one sign-in: the flag, or else what the remote has saved.
/// Without the opt-out, a server among `urls` that lacks the required key
/// exchange ends the sign-in here, before anyone consents or types a secret.
fn sign_in_policy(
    flag: TlsFlag,
    existing: Option<&RemoteConfig>,
    urls: &[&str],
) -> Result<TlsPolicy, String> {
    let allow_classical = flag
        .allow_classical_tls
        .unwrap_or_else(|| existing.is_some_and(|config| config.allow_classical_tls));
    let policy = TlsPolicy::new(allow_classical, sign_in_with_opt_out(std::env::args_os()));
    if !allow_classical {
        tls::preflight(&http_agent_for(&policy), urls).map_err(|error| error.to_string())?;
    }
    Ok(policy)
}

/// Starts the connection record of a remote that was just authorized, and
/// describes its key exchange.
fn sign_in_tls(paths: &Paths, name: &RemoteName, policy: &TlsPolicy) -> Vec<String> {
    let _ = tls::forget_recorded(paths, name);
    policy.record_at(paths, name);
    let mut lines = tls::describe(policy.allow_classical(), &policy.seen());
    if policy.allow_classical() {
        lines.push(CLASSICAL_RISK.to_string());
    }
    lines
}

/// One `remote auth` run.
fn auth(args: AuthArgs) -> Result<Vec<String>, String> {
    let name = args.remote.clone();
    let mirror = args.mirror;
    let mut authorized = authorize(args, None)?;
    match authorized.store {
        None if mirror => authorized.lines.push(format!(
            "mirror My Drive into an empty local folder with `zdrive sync --remote {name} --dir DIR`, or let `zdrive setup --mirror` do it"
        )),
        None => authorized.lines.push(format!(
            "sync a local folder with `zdrive sync --remote {name} --dir DIR`"
        )),
        Some(RemoteStore::Present) => authorized.lines.push(format!(
            "the folder holds a zerotrust-drive store: run `zdrive remote pull --remote {name} --encrypted-dir DIR` with an empty DIR to replicate it"
        )),
        Some(RemoteStore::Absent) => authorized.lines.push(format!(
            "the folder holds no store yet: `zdrive remote push --remote {name} --encrypted-dir DIR` creates it"
        )),
        Some(RemoteStore::Unknown(error)) => authorized
            .lines
            .push(format!("could not inspect the folder yet: {error}")),
    }
    Ok(authorized.lines)
}

/// Signs in, chooses the Drive folder and saves the remote configuration.
pub(crate) fn authorize(
    args: AuthArgs,
    preset_passphrase: Option<String>,
) -> Result<Authorized, String> {
    let paths = Paths::from_env().map_err(|error| error.to_string())?;
    let name = RemoteName::parse(&args.remote).map_err(|error| error.to_string())?;
    let existing = match RemoteConfig::load(&paths, &name) {
        Ok(config) => Some(config),
        Err(RemoteError::NotFound(_)) => None,
        Err(error) => return Err(error.to_string()),
    };
    let provider = match (args.provider, &existing) {
        (Some(requested), Some(config)) if requested.into_kind() != config.provider => {
            return Err(format!(
                "remote {name} uses {}; choose another remote name for {}",
                config.provider.display_name(),
                requested.into_kind().display_name()
            ));
        }
        (Some(requested), _) => requested.into_kind(),
        (None, Some(config)) => config.provider,
        (None, None) => RemoteProviderKind::GoogleDrive,
    };
    if provider == RemoteProviderKind::YandexDisk {
        return authorize_yandex(args, &paths, &name, existing.as_ref(), preset_passphrase);
    }
    if args.token_file.is_some() || args.app_folder {
        return Err(
            "--token-file and --app-folder are Yandex Disk options; pass --provider yandex"
                .to_string(),
        );
    }
    // A mirror stays one when it is authorized again.
    let mirror = args.mirror || existing.as_ref().is_some_and(|config| config.mirror);
    let mode = if args.plain || mirror {
        RemoteMode::Plain
    } else {
        RemoteMode::Encrypted
    };
    if let Some(config) = &existing
        && config.mode == RemoteMode::Plain
        && !config.mirror
        && args.mirror
    {
        return Err(format!(
            "remote {name} syncs one Drive folder; choose another remote name for a mirror of My Drive"
        ));
    }
    if let Some(config) = &existing
        && config.mode != mode
    {
        return Err(match config.mode {
            RemoteMode::Plain => {
                format!("remote {name} is a plain remote; pass --plain to re-authorize it")
            }
            RemoteMode::Encrypted => format!(
                "remote {name} is an encrypted remote; choose another remote name for plain storage"
            ),
        });
    }
    let client_file = args
        .client_file
        .as_deref()
        .map(canonical_client_file)
        .transpose()?;
    let default_client_file = paths.default_client_file();
    let existing_issuer = existing.as_ref().map(RemoteConfig::issuer);
    let (issuer, flow) = choose_client(ClientChoice {
        client_file,
        existing: existing_issuer.as_ref(),
        device_code: args.device_code,
        no_browser: args.no_browser,
        headless: oauth::prefers_device_flow(|name| std::env::var_os(name)),
        bundled: oauth::bundled_available(),
        default_client_file: std::fs::canonicalize(&default_client_file).ok(),
        full_scope: mirror,
    })?;
    let client = oauth::client_for(&issuer).map_err(|error| error.to_string())?;
    let folder_choice = match (args.folder_id, args.folder_path, &existing) {
        _ if mirror => FolderChoice::MyDrive,
        (None, None, Some(config)) => FolderChoice::Path {
            parent: config.folder_id.clone(),
            path: String::new(),
        },
        (None, None, None) => FolderChoice::Marked {
            chosen: args.folder_name.is_some(),
            name: args.folder_name.unwrap_or_else(|| {
                match mode {
                    RemoteMode::Encrypted => "ZeroTrust Drive",
                    RemoteMode::Plain => "ZeroTrust Drive (plain)",
                }
                .to_string()
            }),
        },
        (id, path, _) => FolderChoice::Path {
            parent: id.unwrap_or_else(|| gdrive::MY_DRIVE.to_string()),
            path: path.unwrap_or_default(),
        },
    };
    if let FolderChoice::Marked { name: folder, .. } = &folder_choice
        && (folder.is_empty() || folder.len() > 255 || folder.contains(['/', '\n', '\r']))
    {
        return Err(format!(
            "--folder-name {folder:?} must be 1-255 characters without '/' or line breaks"
        ));
    }

    let policy = sign_in_policy(args.tls, existing.as_ref(), &[oauth::TOKEN_URL])?;
    let mut terminal = TerminalReader::open();
    let passphrase = match mode {
        RemoteMode::Encrypted => Some(match preset_passphrase {
            Some(passphrase) => passphrase,
            None => read_passphrase(args.passphrase_file.as_deref(), terminal.as_mut(), true)?,
        }),
        RemoteMode::Plain if mirror => {
            note(
                "mirror mode: zdrive asks Google for access to all of your Drive and keeps every file of My Drive as an ordinary file on this computer",
            );
            note(
                "Google shows that \"ZeroTrust Drive\" has not been verified yet; choose Advanced, then Go to ZeroTrust Drive",
            );
            None
        }
        RemoteMode::Plain => {
            note("plain mode: files are stored unencrypted, and Google can read every one of them");
            None
        }
    };
    let wanted_account = args
        .account
        .as_deref()
        .map(str::trim)
        .filter(|account| !account.is_empty());
    let login_hint =
        wanted_account.or_else(|| existing.as_ref().map(|config| config.account.as_str()));
    let agent = http_agent_for(&policy);
    let endpoints = Endpoints::google();
    let mut stderr = std::io::stderr();
    let authorization = match flow {
        Flow::Device => oauth::authorize_device(
            &agent,
            &client,
            &endpoints,
            &issuer.scope,
            &mut stderr,
            &std::thread::sleep,
        ),
        Flow::Browser | Flow::Paste => {
            let consent = if flow == Flow::Paste {
                let reader = terminal.as_mut().ok_or(if issuer.scope == SCOPE_DRIVE {
                    "pasting the redirected address needs a terminal; run from one"
                } else {
                    "pasting the redirected address needs a terminal; run from one, or sign in with --device-code"
                })?;
                Consent::Paste(reader)
            } else {
                Consent::Loopback {
                    open: &oauth::open_in_browser,
                    timeout: oauth::CONSENT_TIMEOUT,
                }
            };
            oauth::authorize(
                &agent,
                &client,
                &endpoints,
                &issuer.scope,
                login_hint,
                consent,
                &mut stderr,
            )
        }
    }
    .map_err(|error| error.to_string())?;
    let refresh_token = authorization.refresh_token;
    let drive = GoogleDrive::new(
        Box::new(RefreshTokenSource::new(
            client,
            refresh_token.clone(),
            &endpoints,
        )),
        &policy,
    );
    let account = drive.about().map_err(|error| error.to_string())?;
    if let Some(wanted) = wanted_account
        && !wanted.eq_ignore_ascii_case(&account.email)
    {
        return Err(format!(
            "you signed in as {}, not {wanted}; run the sign-in again and choose {wanted}",
            account.email
        ));
    }
    if let Some(config) = &existing
        && config.account != account.email
    {
        note(&format!(
            "remote {name} was authorized for {} and is now authorized for {}",
            config.account, account.email
        ));
    }
    let yes = args.yes;
    let mut confirm_join = || {
        if yes {
            return Ok(());
        }
        let terminal = terminal.as_mut().ok_or(
            "joining an existing plain Drive folder syncs its files into this computer; confirm on a terminal, or pass --yes",
        )?;
        if crate::prompt::ask_yes_no(
            terminal,
            "join this folder and sync its files with this computer?",
            "nothing was saved",
        )? {
            Ok(())
        } else {
            Err(DECLINED_JOIN.to_string())
        }
    };
    let (folder, hint) = choose_folder(
        &drive,
        mode,
        folder_choice,
        issuer.client.bundled() && issuer.scope != SCOPE_DRIVE,
        &mut confirm_join,
    )?;
    let store = match mode {
        RemoteMode::Plain => None,
        RemoteMode::Encrypted => Some(inspect_folder(&Remote {
            provider: &drive,
            folder_id: &folder.id,
            log: &note,
        })?),
    };
    if let Some(config) = &existing
        && config.folder_id != folder.id
    {
        note(&format!(
            "remote {name} moves from folder {} to {hint}; its local sync state starts over",
            config.folder_hint
        ));
    }
    let mut config = match &passphrase {
        Some(passphrase) => {
            let token =
                SealedToken::seal(&name, passphrase, &refresh_token, KdfParams::new_random())
                    .map_err(|error| error.to_string())?;
            RemoteConfig::encrypted(&name, &account.email, &folder.id, &hint, &issuer, token)
        }
        None => {
            config::save_plain_token(&paths, &name, &refresh_token)
                .map_err(|error| error.to_string())?;
            if mirror {
                RemoteConfig::mirror(&name, &account.email, &folder.id, &issuer)
            } else {
                RemoteConfig::plain(&name, &account.email, &folder.id, &hint, &issuer)
            }
        }
    };
    config.allow_classical_tls = policy.allow_classical();
    config.save(&paths).map_err(|error| error.to_string())?;

    let mut lines = vec![
        format!(
            "remote {name}: authorized for {} ({}, {})",
            account.email,
            if mirror {
                "plain mirror of My Drive"
            } else {
                mode.as_str()
            },
            access_label(&issuer)
        ),
        format!("folder: {hint} (id {})", folder.id),
    ];
    if let (Some(limit), Some(usage)) = (account.limit, account.usage) {
        lines.push(format!("storage: {} used of {}", size(usage), size(limit)));
    }
    lines.extend(sign_in_tls(&paths, &name, &policy));
    Ok(Authorized { lines, store })
}

const DECLINED_JOIN: &str = "not joining that folder; nothing was saved. Move it to the Drive bin to start a new one, or name another with `zdrive remote auth --remote NAME --plain --folder-path PATH`";

/// Resolves the Drive folder of a remote being authorized; a plain remote
/// always ends in a folder carrying the plain sync marker. An existing
/// folder is described before it is joined; a plain one that zdrive found
/// by its marker, rather than by a path the user named, is joined only
/// after `confirm_join` agrees.
fn choose_folder(
    drive: &GoogleDrive,
    mode: RemoteMode,
    choice: FolderChoice,
    bundled: bool,
    confirm_join: &mut dyn FnMut() -> Result<(), String>,
) -> Result<(gdrive::DriveFile, String), String> {
    let (folder, hint) = match choice {
        FolderChoice::MyDrive => {
            // Its real id, which Drive reports as the parent of every item
            // in it; under drive.file it stays hidden, so this also proves
            // that full access was granted. Nothing to describe or mark.
            let root = drive.get(gdrive::MY_DRIVE).map_err(|error| match error {
                RemoteError::NotFound(_) => "Google did not grant access to all of your Drive, which a mirror needs; sign in again and allow it".to_string(),
                error => error.to_string(),
            })?;
            return Ok((root, "My Drive".to_string()));
        }
        FolderChoice::Marked {
            name: folder_name,
            chosen,
        } => {
            let (folder, created) = match mode {
                RemoteMode::Encrypted => {
                    if !chosen {
                        refuse_old_store_folder(drive)?;
                    }
                    drive
                        .find_or_create_marked_folder(gdrive::STORE_MARKER, &folder_name)
                        .map_err(|error| error.to_string())?
                }
                RemoteMode::Plain => plain_folder(crate::plain::find_or_create_folder(
                    drive,
                    gdrive::MY_DRIVE,
                    &folder_name,
                ))?,
            };
            if created {
                note(&format!(
                    "created the Drive folder \"{}\" in My Drive",
                    folder.name
                ));
            } else {
                note(&format!(
                    "joining the existing Drive folder {}",
                    drive.describe_folder(&folder)
                ));
                if mode == RemoteMode::Plain {
                    confirm_join()?;
                }
            }
            let hint = folder.name.clone();
            (folder, hint)
        }
        FolderChoice::Path { parent, path } => {
            let parent_folder = drive.folder(&parent).map_err(|error| match error {
                RemoteError::NotFound(_) if bundled => format!(
                    "Drive folder {parent} is not visible to zdrive: the bundled sign-in sees only folders zdrive created; omit --folder-id, or use your own client with --client-file"
                ),
                error => error.to_string(),
            })?;
            let trimmed = path.trim_matches('/');
            let folder = match mode {
                RemoteMode::Plain if !trimmed.is_empty() => {
                    let (prefix, last) = trimmed.rsplit_once('/').unwrap_or(("", trimmed));
                    let container = drive
                        .resolve_folder_path(&parent, prefix, true)
                        .map_err(|error| error.to_string())?;
                    let (folder, created) = plain_folder(
                        crate::plain::find_or_create_child_folder(drive, &container.id, last),
                    )?;
                    if !created {
                        note(&format!(
                            "joining the existing Drive folder {}",
                            drive.describe_folder(&folder)
                        ));
                    }
                    folder
                }
                _ => drive
                    .resolve_folder_path(&parent, &path, true)
                    .map_err(|error| error.to_string())?,
            };
            if parent_folder.trashed {
                return Err(format!(
                    "the folder {} is in the Drive trash; restore it or choose another",
                    parent_folder.name
                ));
            }
            (folder, folder_hint(&parent_folder.name, &path))
        }
    };
    if folder.trashed {
        return Err(format!(
            "the folder {} is in the Drive trash; restore it or choose another",
            folder.name
        ));
    }
    if mode == RemoteMode::Plain {
        // The sync engine refuses an unmarked folder; never save a remote
        // whose first sync would fail.
        crate::plain::check_marker(&folder).map_err(|error| {
            format!("{error}; pass --folder-path NAME to let zdrive create a plain folder there")
        })?;
    }
    Ok((folder, hint))
}

/// Refuses a Drive account whose only encrypted folder belongs to an older
/// version, instead of starting an empty second drive beside it.
fn refuse_old_store_folder(drive: &GoogleDrive) -> Result<(), String> {
    let marked = |marker| {
        drive
            .find_marked_folders(marker)
            .map_err(|error| error.to_string())
    };
    if !marked(gdrive::STORE_MARKER)?.is_empty() {
        return Ok(());
    }
    for marker in gdrive::OLD_STORE_MARKERS {
        if let Some(old) = marked(marker)?.first() {
            return Err(crate::upgrade::old_folder_advice(
                &drive.describe_folder(old),
            ));
        }
    }
    Ok(())
}

/// What the folder of an encrypted remote holds, asked before the remote is
/// saved: one with a store that this version cannot read is refused.
fn inspect_folder(remote: &Remote<'_>) -> Result<RemoteStore, String> {
    match sync::store_exists(remote) {
        Ok(true) => Ok(RemoteStore::Present),
        Ok(false) => Ok(RemoteStore::Absent),
        Err(error @ RemoteError::Format(_)) => Err(error.to_string()),
        Err(error) => Ok(RemoteStore::Unknown(error.to_string())),
    }
}

/// The plain-marked folder chosen by `lookup`; true when it was created.
fn plain_folder(
    lookup: Result<crate::plain::FolderChoice, String>,
) -> Result<(gdrive::DriveFile, bool), String> {
    Ok(match lookup? {
        crate::plain::FolderChoice::Created(folder) => (folder, true),
        crate::plain::FolderChoice::Existing(folder) => (folder, false),
    })
}

fn canonical_client_file(path: &Path) -> Result<PathBuf, String> {
    let path = crate::expand_home_from_env(path)?;
    std::fs::canonicalize(&path).map_err(|error| {
        format!(
            "cannot open the OAuth client file {}: {error}; download the Desktop client JSON from Google Cloud and save it there with mode 0600",
            path.display()
        )
    })
}

/// What the credential can reach, for status lines.
pub(crate) fn access_label(issuer: &Issuer) -> &'static str {
    match issuer.scope.as_str() {
        SCOPE_DRIVE => "full Drive access",
        SCOPE_YANDEX_DISK => "full Yandex Disk access",
        SCOPE_YANDEX_APP_FOLDER => "Yandex Disk app folder",
        _ => "access to files zdrive creates",
    }
}

fn read_yandex_token(
    token_file: Option<&Path>,
    terminal: Option<&mut TerminalReader>,
) -> Result<String, String> {
    if let Some(path) = token_file {
        let expanded = crate::expand_home_from_env(path)?;
        let bytes = read_private_file(&expanded, 4096 + 2)
            .map_err(|error| error.to_string())?
            .ok_or_else(|| {
                format!(
                    "Yandex OAuth token file {} does not exist",
                    expanded.display()
                )
            })?;
        let text = String::from_utf8(bytes)
            .map_err(|_| format!("{} is not valid UTF-8 text", expanded.display()))?;
        let token = text.trim_end_matches(['\n', '\r']).to_string();
        StaticTokenSource::new(token.clone()).map_err(|error| error.to_string())?;
        return Ok(token);
    }
    if let Ok(token) = std::env::var("ZDRIVE_YANDEX_TOKEN") {
        let trimmed = token.trim().to_string();
        StaticTokenSource::new(trimmed.clone()).map_err(|error| error.to_string())?;
        return Ok(trimmed);
    }
    let Some(terminal) = terminal else {
        return Err(
            "Yandex Disk authorization needs an OAuth token: pass --token-file FILE (mode 0600), set ZDRIVE_YANDEX_TOKEN, pass --client-file FILE, or run from a terminal to be prompted"
                .to_string(),
        );
    };
    let token = terminal
        .read_secret("zerotrust-drive: Yandex Disk OAuth token: ")
        .map_err(|error| format!("cannot read Yandex Disk OAuth token: {error}"))?;
    let trimmed = token.trim().to_string();
    StaticTokenSource::new(trimmed.clone()).map_err(|error| error.to_string())?;
    Ok(trimmed)
}

fn authorize_yandex(
    args: AuthArgs,
    paths: &Paths,
    name: &RemoteName,
    existing: Option<&RemoteConfig>,
    preset_passphrase: Option<String>,
) -> Result<Authorized, String> {
    if args.plain || args.mirror {
        return Err(
            "Yandex Disk remotes support encrypted stores only (--plain and --mirror are Google Drive only)"
                .to_string(),
        );
    }
    if args.device_code {
        return Err(
            "--device-code is Google Drive only; authorize Yandex Disk with --token-file, ZDRIVE_YANDEX_TOKEN, or --client-file"
                .to_string(),
        );
    }
    if args.folder_id.is_some() {
        return Err(
            "Yandex Disk uses paths instead of folder ids; pass --folder-path (e.g. disk:/ZeroTrust Drive or app:/ZeroTrust Drive)"
                .to_string(),
        );
    }
    if args.token_file.is_some() && args.client_file.is_some() {
        return Err(
            "pass either --token-file or --client-file for Yandex Disk, not both".to_string(),
        );
    }

    let client_file = args
        .client_file
        .as_deref()
        .map(canonical_client_file)
        .transpose()?
        .or_else(|| {
            if args.token_file.is_some() {
                None
            } else {
                existing
                    .filter(|config| config.client == ClientKind::Byo)
                    .and_then(|config| config.client_file.clone())
            }
        });

    let app_folder = args.app_folder
        || args
            .folder_path
            .as_deref()
            .is_some_and(|path| path.trim().starts_with(YANDEX_APP_ROOT))
        || (args.folder_path.is_none()
            && args.folder_name.is_none()
            && existing.is_some_and(|config| config.folder_id.starts_with(YANDEX_APP_ROOT)));

    let folder_path = match (args.folder_path, args.folder_name, existing) {
        (Some(path), _, _) => yandex::normalize_folder_path(&path, app_folder),
        (None, Some(folder), _) => {
            if folder.is_empty() || folder.len() > 255 || folder.contains(['/', '\\', '\n', '\r']) {
                return Err(format!(
                    "--folder-name {folder:?} must be 1-255 characters without '/', '\\', or line breaks"
                ));
            }
            yandex::normalize_folder_path(&folder, app_folder)
        }
        (None, None, Some(config)) => yandex::canonicalize_path(&config.folder_id),
        (None, None, None) => yandex::normalize_folder_path("ZeroTrust Drive", app_folder),
    }
    .map_err(|error| error.to_string())?;
    let effective_app_folder = folder_path.starts_with(YANDEX_APP_ROOT);

    let mut hosts = vec![yandex::YANDEX_API];
    if client_file.is_some() {
        hosts.push(YANDEX_TOKEN_URL);
    }
    let policy = sign_in_policy(args.tls, existing, &hosts)?;

    let mut terminal = TerminalReader::open();
    let passphrase = match preset_passphrase {
        Some(passphrase) => passphrase,
        None => read_passphrase(args.passphrase_file.as_deref(), terminal.as_mut(), true)?,
    };

    let wanted_account = args
        .account
        .as_deref()
        .map(str::trim)
        .filter(|account| !account.is_empty());

    let (issuer, secret_token, yandex_client): (Issuer, String, YandexDisk) = if let Some(file) =
        client_file
    {
        let oauth_client = YandexOAuthClient::load(&file).map_err(|error| error.to_string())?;
        let scope = if effective_app_folder {
            SCOPE_YANDEX_APP_FOLDER
        } else {
            SCOPE_YANDEX_DISK
        };
        let agent = http_agent_for(&policy);
        let headless = oauth::prefers_device_flow(|var| std::env::var_os(var));
        let consent = if args.no_browser || headless {
            let reader = terminal.as_mut().ok_or(
                    "pasting the Yandex OAuth redirected address needs a terminal; run from one, or authorize with --token-file",
                )?;
            Consent::Paste(reader)
        } else {
            Consent::Loopback {
                open: &oauth::open_in_browser,
                timeout: oauth::CONSENT_TIMEOUT,
            }
        };
        let mut stderr = std::io::stderr();
        let (token, is_refresh) = yandex::authorize_oauth(
            &agent,
            &oauth_client,
            YANDEX_AUTH_URL,
            YANDEX_TOKEN_URL,
            scope,
            consent,
            &mut stderr,
        )
        .map_err(|error| error.to_string())?;
        if is_refresh {
            let source =
                YandexRefreshTokenSource::new(oauth_client, token.clone(), YANDEX_TOKEN_URL);
            (
                Issuer::yandex_byo(&file, effective_app_folder),
                token,
                YandexDisk::new(Box::new(source), &policy),
            )
        } else {
            let source =
                StaticTokenSource::new(token.clone()).map_err(|error| error.to_string())?;
            (
                Issuer::yandex_token(effective_app_folder),
                token,
                YandexDisk::new(Box::new(source), &policy),
            )
        }
    } else {
        let token = read_yandex_token(args.token_file.as_deref(), terminal.as_mut())?;
        let source = StaticTokenSource::new(token.clone()).map_err(|error| error.to_string())?;
        (
            Issuer::yandex_token(effective_app_folder),
            token,
            YandexDisk::new(Box::new(source), &policy),
        )
    };

    let account = yandex_client.about().map_err(|error| error.to_string())?;
    if let Some(wanted) = wanted_account
        && !wanted.eq_ignore_ascii_case(&account.email)
    {
        return Err(format!(
            "you signed in as {}, not {wanted}; authorize again with {wanted}",
            account.email
        ));
    }
    if let Some(config) = existing
        && config.account != account.email
    {
        note(&format!(
            "remote {name} was authorized for {} and is now authorized for {}",
            config.account, account.email
        ));
    }

    let folder = yandex_client
        .resolve_folder_path(&folder_path)
        .map_err(|error| error.to_string())?;
    let store = inspect_folder(&Remote {
        provider: &yandex_client,
        folder_id: &folder.id,
        log: &note,
    })?;
    if let Some(config) = existing
        && config.folder_id != folder.id
    {
        note(&format!(
            "remote {name} moves from folder {} to {}; its local sync state starts over",
            config.folder_hint, folder.id
        ));
    }

    let sealed = SealedToken::seal(name, &passphrase, &secret_token, KdfParams::new_random())
        .map_err(|error| error.to_string())?;
    let mut config = RemoteConfig::yandex_encrypted(
        name,
        &account.email,
        &folder.id,
        &folder.id,
        &issuer,
        sealed,
    );
    config.allow_classical_tls = policy.allow_classical();
    config.save(paths).map_err(|error| error.to_string())?;

    let mut lines = vec![
        format!(
            "remote {name}: authorized on Yandex Disk for {} (encrypted, {})",
            account.email,
            access_label(&issuer)
        ),
        format!("folder: {}", folder.id),
    ];
    if let (Some(limit), Some(usage)) = (account.limit, account.usage) {
        lines.push(format!("storage: {} used of {}", size(usage), size(limit)));
    }
    lines.extend(sign_in_tls(paths, name, &policy));
    Ok(Authorized {
        lines,
        store: Some(store),
    })
}

fn folder_hint(parent: &str, path: &str) -> String {
    let path = path.trim_matches('/');
    if path.is_empty() {
        parent.to_string()
    } else {
        format!("{parent}/{path}")
    }
}

pub(crate) fn store_command(
    args: StoreArgs,
    action: Action,
    preset_passphrase: Option<String>,
) -> Result<Summary, String> {
    let paths = Paths::from_env().map_err(|error| error.to_string())?;
    let name = RemoteName::parse(&args.remote).map_err(|error| error.to_string())?;
    let expanded = crate::expand_home_from_env(&args.encrypted_dir)?;
    let canonical = if action == Action::Pull {
        crate::create_and_canonicalize(&expanded, "encrypted storage directory")?
    } else {
        std::fs::canonicalize(&expanded).map_err(|error| {
            format!(
                "cannot open the encrypted storage directory {}: {error}",
                expanded.display()
            )
        })?
    };
    let passphrase_file = crate::passphrase_path(args.passphrase_file.as_deref())?;
    // The same lock a mount holds: a mounted store is never replicated
    // underneath its own process.
    let lock = crate::DriveOperationLock::acquire(&canonical)?;
    lock.anchor_process_working_directory()?;
    let base = Path::new(".");
    let display = canonical.display().to_string();
    let kind = inspect_store(base, &display)?;
    admit(action, kind, &name, &display).map_err(|error| error.to_string())?;

    let config = RemoteConfig::load(&paths, &name).map_err(|error| error.to_string())?;
    if config.mode != RemoteMode::Encrypted {
        return Err(format!(
            "remote {name} stores plain files; sync it with `zdrive sync --remote {name} --dir DIR`"
        ));
    }
    let mut terminal = TerminalReader::open();
    let passphrase = match preset_passphrase {
        Some(passphrase) => passphrase,
        None => read_passphrase(passphrase_file.as_deref(), terminal.as_mut(), false)?,
    };
    let policy = config.tls_policy(&paths, &name);
    let provider = open_provider(&paths, &config, &name, Some(&passphrase), &policy)
        .map_err(|error| error.to_string())?;
    let remote = Remote {
        provider: provider.as_ref(),
        folder_id: &config.folder_id,
        log: &note,
    };
    let state_dir = replica_state(&paths, &name, &canonical)?;
    lock.revalidate()?;
    let target = Target {
        kind,
        base,
        display: &display,
        state_root: &paths.state,
        state_dir: &state_dir,
        accept_older_state: false,
    };
    let mut summary =
        execute(action, &remote, &target, &passphrase).map_err(|error| error.to_string())?;
    summary.lines.insert(
        0,
        format!("remote {name}: {} -> {display}", config.folder_hint),
    );
    if action == Action::Status {
        summary
            .lines
            .extend(tls::describe(policy.allow_classical(), &policy.seen()));
    }
    Ok(summary)
}

/// The Drive client of a configured Google Drive remote, with its credential
/// unsealed by the store passphrase (encrypted) or read from its token file
/// (plain).
pub(crate) fn open_drive(
    client: OAuthClient,
    paths: &Paths,
    config: &RemoteConfig,
    name: &RemoteName,
    passphrase: Option<&str>,
    policy: &TlsPolicy,
) -> Result<GoogleDrive, RemoteError> {
    let refresh_token = config.refresh_token(paths, name, passphrase)?;
    Ok(GoogleDrive::new(
        Box::new(RefreshTokenSource::new(
            client,
            refresh_token,
            &Endpoints::google(),
        )),
        policy,
    ))
}

/// Opens the configured encrypted-remote provider (`GoogleDrive` or
/// `YandexDisk`), unsealing its credential with `passphrase`.
pub(crate) fn open_provider(
    paths: &Paths,
    config: &RemoteConfig,
    name: &RemoteName,
    passphrase: Option<&str>,
    policy: &TlsPolicy,
) -> Result<Box<dyn RemoteProvider>, RemoteError> {
    match config.provider {
        RemoteProviderKind::GoogleDrive => {
            let client = oauth::client_for(&config.issuer())?;
            let drive = open_drive(client, paths, config, name, passphrase, policy)?;
            Ok(Box::new(drive))
        }
        RemoteProviderKind::YandexDisk => {
            let token = config.refresh_token(paths, name, passphrase)?;
            let source: Box<dyn gdrive::TokenSource> = match (config.client, &config.client_file) {
                (ClientKind::OAuthToken, None) => Box::new(StaticTokenSource::new(token)?),
                (ClientKind::Byo, Some(file)) => {
                    let client = YandexOAuthClient::load(file)?;
                    Box::new(YandexRefreshTokenSource::new(
                        client,
                        token,
                        YANDEX_TOKEN_URL,
                    ))
                }
                _ => {
                    return Err(RemoteError::Local(format!(
                        "remote {name} has an invalid Yandex Disk credential configuration"
                    )));
                }
            };
            Ok(Box::new(YandexDisk::new(source, policy)))
        }
    }
}

/// The private sync-state directory of one local replica of `name`.
pub(crate) fn replica_state(
    paths: &Paths,
    name: &RemoteName,
    canonical: &Path,
) -> Result<PathBuf, String> {
    for dir in [
        paths.state.clone(),
        paths.state.join("remotes"),
        paths.remote_state(name),
    ] {
        ensure_private_dir(&dir).map_err(|error| error.to_string())?;
    }
    Ok(paths.replica_state(name, canonical))
}

/// Refuses every directory a remote command must not touch, before any
/// passphrase is read. The local guards match those of offline GC. Without
/// the operation lock, it can at worst make a passphrase change that runs at
/// this moment fail without effect.
pub(crate) fn inspect_store(base: &Path, display: &str) -> Result<StoreKind, String> {
    crate::upgrade::ensure_current_store(base, display)?;
    // The guards below would misjudge a first pull that is only half done.
    if sync::bootstrap_pending(base).map_err(|error| error.to_string())? {
        return Ok(StoreKind::PendingBootstrap);
    }
    crate::crypto::remove_staged_key_files(base)?;
    crate::fs::ensure_no_head_siblings(base).map_err(|error| error.to_string())?;
    crate::fs::ensure_controls_have_kdf(base)?;
    let has_saves = crate::store::has_saves(base)
        .map_err(|error| format!("cannot read the saves in {display}: {error}"))?;
    Ok(if has_saves {
        StoreKind::Ready
    } else {
        StoreKind::Absent
    })
}

fn admit(
    action: Action,
    kind: StoreKind,
    name: &RemoteName,
    display: &str,
) -> Result<(), RemoteError> {
    match (action, kind) {
        (Action::Pull, _) | (_, StoreKind::Ready) => Ok(()),
        (_, StoreKind::PendingBootstrap) => Err(RemoteError::Local(format!(
            "an interrupted first pull left {display} incomplete; finish it with `zdrive remote pull --remote {name} --encrypted-dir {display}`"
        ))),
        (_, StoreKind::Absent) => Err(RemoteError::Local(format!(
            "{display} holds no store; mount it once to create one, or pull into an empty directory"
        ))),
    }
}

/// The local directory that a remote command works on.
pub(crate) struct Target<'a> {
    pub(crate) kind: StoreKind,
    /// The anchored directory, and its real path for messages.
    pub(crate) base: &'a Path,
    pub(crate) display: &'a str,
    /// Where zdrive keeps its state, and the part of this replica.
    pub(crate) state_root: &'a Path,
    pub(crate) state_dir: &'a Path,
    pub(crate) accept_older_state: bool,
}

#[cfg(test)]
impl<'a> Target<'a> {
    /// `state` is the state directory of this replica.
    pub(crate) fn for_test(base: &'a Path, state: &'a Path) -> Result<Self, RemoteError> {
        Ok(Self {
            kind: inspect_store(base, "store").map_err(RemoteError::Local)?,
            base,
            display: "store",
            state_root: state.parent().unwrap(),
            state_dir: state,
            accept_older_state: false,
        })
    }
}

/// A local store that its passphrase opened and that passed every check.
struct OpenedStore {
    key: StoreKey,
    /// Exact `_kdf.json` bytes that gave the key.
    kdf_bytes: Vec<u8>,
    store: Store,
    note: Note,
}

impl OpenedStore {
    fn open(target: &Target<'_>, passphrase: &str) -> Result<Self, RemoteError> {
        let Target { base, display, .. } = *target;
        let StoredKeyFile { file, bytes } = load_key_file(base)
            .map_err(RemoteError::Local)?
            .ok_or_else(|| RemoteError::Local(format!("{display} has saves but no _kdf.json")))?;
        let key = file.unlock(passphrase).map_err(|error| match error {
            UnlockError::WrongPassphrase => {
                RemoteError::Auth(format!("wrong passphrase: it does not open {display}"))
            }
            UnlockError::Failed(message) => RemoteError::Local(message),
        })?;
        let note = Note::open(target.state_root, &key.store_id, base);
        let (store, _) = Store::open_checked(base, &key, &note, target.accept_older_state)?;
        Ok(Self {
            key,
            kdf_bytes: bytes,
            store,
            note,
        })
    }

    /// Remembers the newest save after a download changed it.
    fn note_newest(&self) -> Result<(), RemoteError> {
        if let Some(newest) = self.store.saves().list()?.saves.last() {
            self.note.write(newest);
            self.note.sync();
        }
        Ok(())
    }
}

/// The key of a remote store whose key file is `bytes`.
pub(crate) fn unlock_remote(bytes: &[u8], passphrase: &str) -> Result<StoreKey, RemoteError> {
    KeyFile::parse(bytes)
        .map_err(|error| {
            RemoteError::Integrity(format!("the remote _kdf.json is malformed: {error}"))
        })?
        .unlock(passphrase)
        .map_err(|error| match error {
            UnlockError::WrongPassphrase => RemoteError::Auth(
                "wrong passphrase: it does not open the store on the remote".to_string(),
            ),
            UnlockError::Failed(message) => {
                RemoteError::Integrity(format!("the remote _kdf.json is unusable: {message}"))
            }
        })
}

/// Runs one admitted command with the drive-operation lock held.
pub(crate) fn execute(
    action: Action,
    remote: &Remote<'_>,
    target: &Target<'_>,
    passphrase: &str,
) -> Result<Summary, RemoteError> {
    let display = target.display;
    if target.kind != StoreKind::Ready {
        if action != Action::Pull {
            return Err(RemoteError::Local(format!("{display} holds no store")));
        }
        return bootstrap(remote, target, passphrase);
    }
    let opened = OpenedStore::open(target, passphrase)?;
    let local = LocalStore {
        key: &opened.key,
        kdf_bytes: &opened.kdf_bytes,
        store: &opened.store,
        display,
    };
    let mut state = RemoteState::open(target.state_dir, remote.folder_id)?;
    Ok(match action {
        Action::Push => push_summary(&sync::push(remote, &local, &mut state)?, display),
        Action::Pull => {
            let report = sync::pull(remote, &local, &mut state)?;
            if report.outcome == PullOutcome::Advanced {
                opened.note_newest()?;
            }
            pull_summary(&report, display)
        }
        Action::Status => {
            let mut summary = status_summary(&sync::status(remote, &local, &mut state)?, display);
            let check = DataCheck::open(target.state_root, &opened.key.store_id, target.base)?;
            summary.add_data_check(&check.health());
            summary
        }
        Action::Verify { full } => verify_summary(&sync::verify(remote, &local, &state, full)?),
    })
}

/// Fills an empty directory, or finishes an interrupted fill, from the
/// remote head. The remote key material decides the key.
fn bootstrap(
    remote: &Remote<'_>,
    target: &Target<'_>,
    passphrase: &str,
) -> Result<Summary, RemoteError> {
    let Target { base, display, .. } = *target;
    let remote_key = sync::remote_key(remote)?;
    let key = unlock_remote(&remote_key.bytes, passphrase)?;
    let mut state = RemoteState::open(target.state_dir, remote.folder_id)?;
    let report = sync::bootstrap(remote, base, display, &key, &remote_key, &mut state)?;
    Ok(pull_summary(&report, display))
}

pub(crate) fn size(bytes: u64) -> String {
    const MIB: u64 = 1 << 20;
    const GIB: u64 = 1 << 30;
    if bytes >= GIB {
        format!("{:.2} GiB", bytes as f64 / GIB as f64)
    } else if bytes >= MIB {
        format!("{:.1} MiB", bytes as f64 / MIB as f64)
    } else {
        format!("{bytes} bytes")
    }
}

pub(crate) fn transfer(saves: usize, packs: usize, bytes: u64) -> String {
    format!("{saves} save(s) in {packs} pack(s), {}", size(bytes))
}

fn number(save: Option<u64>) -> String {
    save.map_or_else(|| "none".to_string(), |number| number.to_string())
}

pub(crate) fn push_summary(report: &PushReport, display: &str) -> Summary {
    let line = if report.up_to_date {
        format!(
            "up to date: the remote already holds save {}",
            report.number
        )
    } else {
        format!(
            "pushed save {} (remote was at {}): {}",
            report.number,
            number(report.previous),
            transfer(report.saves, report.packs, report.bytes)
        )
    };
    Summary {
        lines: std::iter::once(line)
            .chain(report.key.line(display))
            .collect(),
        healthy: true,
    }
}

pub(crate) fn pull_summary(report: &PullReport, display: &str) -> Summary {
    let moved = format!("{} save(s), {}", report.saves, size(report.bytes));
    let line = match report.outcome {
        PullOutcome::Advanced => format!(
            "pulled save {} (local was at {}): {moved}",
            report.number,
            number(report.previous)
        ),
        PullOutcome::UpToDate => format!("up to date at save {}", report.number),
        PullOutcome::LocalAhead => format!(
            "local save {} is ahead of the remote; a mounted drive uploads it by itself, otherwise `zdrive remote push` does",
            report.number
        ),
        PullOutcome::RemoteEmpty => {
            "the remote holds no save yet; a mounted drive uploads the local store by itself, otherwise `zdrive remote push` does"
                .to_string()
        }
        PullOutcome::Bootstrapped => format!(
            "new replica at save {}: {moved}; it can be mounted now",
            report.number
        ),
    };
    Summary {
        lines: std::iter::once(line)
            .chain(report.key.line(display))
            .collect(),
        healthy: true,
    }
}

pub(crate) fn status_summary(report: &StatusReport, display: &str) -> Summary {
    let (relation, healthy) = match report.relation {
        Relation::NoRemoteStore => ("the remote folder holds no store; push creates it", true),
        Relation::DifferentStore => ("the remote folder holds a different store", false),
        Relation::RemoteEmpty => ("the remote store holds no save yet; push", true),
        Relation::Equal => ("in sync", true),
        Relation::LocalAhead => ("local is ahead; push", true),
        Relation::RemoteAhead => ("remote is ahead; pull", true),
        Relation::Diverged => (
            "DIVERGED: neither newest save builds on the other; nothing is merged automatically",
            false,
        ),
        Relation::Forked => (
            "FORKED: the remote holds two different saves with one number",
            false,
        ),
    };
    let mut lines = vec![
        format!("local save: {}", report.local),
        format!("remote save: {}", number(report.remote)),
        format!("state: {relation}"),
        format!(
            "remote packs: {} ({})",
            report.packs,
            size(report.pack_bytes)
        ),
    ];
    if report.damaged > 0 {
        lines.push(format!(
            "damaged packs: {} (ignored; the next push uploads their saves again)",
            report.damaged
        ));
    }
    if report.damaged_roots > 0 {
        lines.push(format!(
            "damaged root records: {} (ignored; run `zdrive remote verify` to list them)",
            report.damaged_roots
        ));
    }
    if report.queued > 0 {
        lines.push(format!(
            "packs waiting to upload: {} (the next push resumes them)",
            report.queued
        ));
    }
    if let Some(synced) = &report.synced {
        lines.push(format!(
            "last synced save: {} (unix time {})",
            number(synced.number()),
            synced.unix_seconds
        ));
    }
    lines.extend(report.key.line(display));
    Summary { lines, healthy }
}

pub(crate) fn verify_summary(report: &VerifyReport) -> Summary {
    let mut lines = vec![format!(
        "remote save {}: {}",
        number(report.number),
        transfer(report.saves, report.packs, report.bytes)
    )];
    if report.problems.is_empty() {
        lines.push(
            "verified: everything that the newest remote save needs is in an intact pack"
                .to_string(),
        );
    } else {
        lines.extend(
            report
                .problems
                .iter()
                .map(|problem| format!("problem: {problem}")),
        );
    }
    Summary {
        lines,
        healthy: report.problems.is_empty(),
    }
}

pub(crate) fn gc_command(
    args: GcArgs,
    preset_passphrase: Option<String>,
) -> Result<Summary, String> {
    let options = args.options();
    options.validate()?;
    let paths = Paths::from_env().map_err(|error| error.to_string())?;
    let name = RemoteName::parse(&args.remote).map_err(|error| error.to_string())?;
    let config = RemoteConfig::load(&paths, &name).map_err(|error| error.to_string())?;
    if config.mode != RemoteMode::Encrypted {
        return Err(format!(
            "remote {name} stores plain files; `zdrive remote gc` applies to encrypted remotes only"
        ));
    }

    let mut terminal = TerminalReader::open();
    let passphrase = match preset_passphrase {
        Some(passphrase) => passphrase,
        None => read_passphrase(args.passphrase_file.as_deref(), terminal.as_mut(), false)?,
    };
    let policy = config.tls_policy(&paths, &name);
    let provider = open_provider(&paths, &config, &name, Some(&passphrase), &policy)
        .map_err(|error| error.to_string())?;
    let remote = Remote {
        provider: provider.as_ref(),
        folder_id: &config.folder_id,
        log: &note,
    };

    for dir in [
        paths.state.clone(),
        paths.state.join("remotes"),
        paths.remote_state(&name),
    ] {
        ensure_private_dir(&dir).map_err(|error| error.to_string())?;
    }
    let remote_dir = paths.remote_state(&name);

    let mut summary = if let Some(encrypted_dir) = &args.encrypted_dir {
        let expanded = crate::expand_home_from_env(encrypted_dir)?;
        let canonical = std::fs::canonicalize(&expanded).map_err(|error| {
            format!(
                "cannot open the encrypted storage directory {}: {error}",
                expanded.display()
            )
        })?;
        let lock = crate::DriveOperationLock::acquire(&canonical)?;
        lock.anchor_process_working_directory()?;
        let base = Path::new(".");
        let display = canonical.display().to_string();
        let kind = inspect_store(base, &display)?;
        if kind != StoreKind::Ready {
            return Err(format!(
                "{display} is not an initialized store; omit --encrypted-dir or pass a replica"
            ));
        }
        let state_dir = replica_state(&paths, &name, &canonical)?;
        lock.revalidate()?;
        execute_gc(
            name.as_str(),
            &remote,
            Some(&Target {
                kind,
                base,
                display: &display,
                state_root: &paths.state,
                state_dir: &state_dir,
                accept_older_state: false,
            }),
            &remote_dir,
            &passphrase,
            options,
        )
        .map_err(|error| error.to_string())?
    } else {
        execute_gc(
            name.as_str(),
            &remote,
            None,
            &remote_dir,
            &passphrase,
            options,
        )
        .map_err(|error| error.to_string())?
    };

    summary.lines.insert(
        0,
        format!(
            "remote {name}: {} ({})",
            config.folder_hint,
            provider.display_name()
        ),
    );
    Ok(summary)
}

/// Runs `zdrive remote gc` against an injected [`Remote`], with or without a
/// local store hint. Used by `gc_command` and hermetic CLI tests.
pub(crate) fn execute_gc(
    remote_name: &str,
    remote: &Remote<'_>,
    local: Option<&Target<'_>>,
    remote_dir: &Path,
    passphrase: &str,
    options: GcOptions,
) -> Result<Summary, RemoteError> {
    options.validate().map_err(RemoteError::Local)?;
    let report = if let Some(target) = local {
        let opened = OpenedStore::open(target, passphrase)?;
        let state = RemoteState::open(target.state_dir, remote.folder_id)?;
        gc::run(
            remote,
            &opened.key,
            remote_dir,
            Some((&opened.store, &state)),
            options,
        )?
    } else {
        let key = unlock_remote(&sync::remote_key(remote)?.bytes, passphrase)?;
        gc::run(remote, &key, remote_dir, None, options)?
    };
    Ok(gc_summary(remote_name, &report, options))
}

pub(crate) fn gc_summary(remote_name: &str, report: &GcReport, options: GcOptions) -> Summary {
    let mut lines = Vec::new();
    let mode = if report.applied {
        "apply"
    } else {
        "dry-run preview (no remote changes)"
    };
    lines.push(format!(
        "remote gc ({mode}): epoch {}",
        report.observed_epoch
    ));
    lines.push(format!(
        "newest save: {} ({} save file(s) in use)",
        number(report.head_number),
        report.reachable_saves
    ));
    lines.push(format!(
        "packs: {} total ({}), {} fully-live ({}), {} partially-live ({}, {} dead), {} zero-live ({}), {} duplicate ({})",
        report.total_packs,
        size(report.total_pack_bytes),
        report.fully_live_packs,
        size(report.fully_live_bytes),
        report.partially_live_packs,
        size(report.partially_live_bytes),
        size(report.partially_live_dead_bytes),
        report.zero_live_packs,
        size(report.zero_live_bytes),
        report.duplicate_packs,
        size(report.duplicate_bytes),
    ));
    if report.damaged_packs > 0 {
        lines.push(format!(
            "damaged packs: {} ({})",
            report.damaged_packs,
            size(report.damaged_pack_bytes)
        ));
    }
    if report.active_leases > 0 {
        lines.push(format!("active writer leases: {}", report.active_leases));
    }
    if !report.forked_saves.is_empty() {
        let saves: Vec<String> = report.forked_saves.iter().map(u64::to_string).collect();
        lines.push(format!("forked saves: {}", saves.join(", ")));
    }
    if report.reclaimable_roots > 0 {
        lines.push(format!(
            "older root records reclaimable: {}",
            report.reclaimable_roots
        ));
    }
    if options.repack {
        lines.push(format!(
            "repack plan: {} candidate pack(s), copy {} live bytes to reclaim {} dead bytes",
            report.repack_candidate_packs,
            size(report.repack_live_bytes),
            size(report.repack_reclaimed_bytes),
        ));
    }
    for warning in &report.warnings {
        lines.push(format!("warning: {warning}"));
    }
    for blocker in &report.blockers {
        lines.push(format!("blocker: {blocker}"));
    }

    if report.applied {
        if let Some(published) = report.published_epoch {
            let delete_kind = if report.permanent || !report.soft_delete_provider {
                "permanently deleted"
            } else {
                "moved to provider bin"
            };
            if report.repack_uploaded_packs > 0 {
                lines.push(format!(
                    "repacked: uploaded {} verified pack(s) ({})",
                    report.repack_uploaded_packs,
                    size(report.repack_uploaded_bytes)
                ));
            }
            lines.push(format!(
                "applied at epoch {published}: {delete_kind} {} root record(s) and {} pack(s), reclaiming {}",
                report.deleted_roots,
                report.deleted_packs,
                size(report.reclaimed_bytes)
            ));
        } else {
            lines.push("nothing to reclaim; remote epoch unchanged".to_string());
        }
    } else {
        let planned_packs = report.planned_delete_packs(options.include_damaged_packs);
        let planned_bytes = report.planned_reclaim_bytes(options.include_damaged_packs);
        if planned_packs == 0 && report.reclaimable_roots == 0 {
            lines.push("nothing reclaimable under current options".to_string());
        } else if report.healthy {
            let mut cmd = format!(
                "zdrive remote gc --remote {remote_name} --apply --confirm-no-active-writers"
            );
            if options.repack {
                cmd.push_str(" --repack");
            }
            if options.include_damaged_packs {
                cmd.push_str(" --include-damaged-packs");
            }
            lines.push(format!(
                "reclaimable: {} pack(s) ({}) and {} root record(s)",
                planned_packs,
                size(planned_bytes),
                report.reclaimable_roots
            ));
            lines.push(format!("to apply, run: {cmd}"));
        }
    }

    Summary {
        lines,
        healthy: report.healthy,
    }
}

#[cfg(test)]
#[path = "cli_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "live_tests.rs"]
pub(crate) mod live;
