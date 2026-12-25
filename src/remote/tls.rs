// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! The TLS key exchange of every HTTPS connection.
//!
//! zdrive offers only the hybrid group X25519MLKEM768 over TLS 1.3, so that
//! recorded traffic stays closed to a later quantum computer. A remote whose
//! provider cannot do that is opted out with `--allow-classical-tls`: the
//! hybrid group then stays the first choice, and classical groups and TLS 1.2
//! are the fallback.
//!
//! The crypto provider is the only place that restricts the offer. The groups
//! in it are wrapped to report which one produced the shared secret, because
//! ureq does not expose the negotiated group. A reported value therefore says
//! that this process computed the connection's shared secret with that group
//! and that the handshake, including the certificate check, then succeeded.
//! It says nothing about the certificate, whose signature is classical.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use rustls::crypto::{
    ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup,
    aws_lc_rs,
};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::{
    AlertDescription, NamedGroup, PeerIncompatible, PeerMisbehaved, ProtocolVersion,
    SupportedProtocolVersion,
};
use serde::{Deserialize, Serialize};
use ureq::unversioned::resolver::DefaultResolver;
use ureq::unversioned::transport::{ConnectionDetails, Connector, DefaultConnector, Transport};

use super::config::{Paths, RemoteName};
use super::lease::unix_now;
use super::{RemoteError, ensure_private_dir, read_private_file, write_private_file};
use crate::telemetry::{self, Field, Level};

pub(crate) const HYBRID: NamedGroup = NamedGroup::X25519MLKEM768;

/// Hosts kept in a remote's record; Yandex Disk hands out many upload hosts.
const MAX_RECORDED_HOSTS: usize = 16;
const MAX_RECORD_BYTES: u64 = 64 * 1024;
/// An unchanged connection is written again only after this many seconds.
const RECORD_INTERVAL: u64 = 60 * 60;

thread_local! {
    /// The last key exchange this thread completed as a TLS client.
    static COMPLETED: Cell<Option<(NamedGroup, ProtocolVersion)>> = const { Cell::new(None) };
}

/// A key exchange group that reports its use.
#[derive(Debug)]
struct Recording(&'static dyn SupportedKxGroup);

impl SupportedKxGroup for Recording {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, rustls::Error> {
        Ok(Box::new(RecordingExchange(self.0.start()?)))
    }

    fn start_and_complete(
        &self,
        peer_pub_key: &[u8],
    ) -> Result<CompletedKeyExchange, rustls::Error> {
        self.0.start_and_complete(peer_pub_key)
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        self.0.ffdhe_group()
    }

    fn name(&self) -> NamedGroup {
        self.0.name()
    }

    fn fips(&self) -> bool {
        self.0.fips()
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        self.0.usable_for_version(version)
    }
}

struct RecordingExchange(Box<dyn ActiveKeyExchange>);

fn completed(
    secret: Result<SharedSecret, rustls::Error>,
    group: NamedGroup,
    version: ProtocolVersion,
) -> Result<SharedSecret, rustls::Error> {
    if secret.is_ok() {
        COMPLETED.set(Some((group, version)));
    }
    secret
}

impl ActiveKeyExchange for RecordingExchange {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, rustls::Error> {
        let group = self.0.group();
        completed(
            self.0.complete(peer_pub_key),
            group,
            ProtocolVersion::TLSv1_3,
        )
    }

    fn complete_for_tls_version(
        self: Box<Self>,
        peer_pub_key: &[u8],
        tls_version: &SupportedProtocolVersion,
    ) -> Result<SharedSecret, rustls::Error> {
        let group = self.0.group();
        completed(
            self.0.complete_for_tls_version(peer_pub_key, tls_version),
            group,
            tls_version.version,
        )
    }

    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        self.0.hybrid_component()
    }

    // The server chose the classical half of the hybrid offer.
    fn complete_hybrid_component(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> Result<SharedSecret, rustls::Error> {
        let group = self
            .0
            .hybrid_component()
            .map_or(self.0.group(), |(component, _)| component);
        completed(
            self.0.complete_hybrid_component(peer_pub_key),
            group,
            ProtocolVersion::TLSv1_3,
        )
    }

    fn pub_key(&self) -> &[u8] {
        self.0.pub_key()
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        self.0.ffdhe_group()
    }

    fn group(&self) -> NamedGroup {
        self.0.group()
    }
}

/// The default groups of the provider, wrapped, with the hybrid one first.
/// X25519 comes next: its key share is part of the hybrid one, so choosing it
/// costs no extra round trip.
fn recording_groups() -> &'static [&'static dyn SupportedKxGroup] {
    static GROUPS: OnceLock<Vec<&'static dyn SupportedKxGroup>> = OnceLock::new();
    GROUPS.get_or_init(|| {
        let mut groups = aws_lc_rs::DEFAULT_KX_GROUPS.to_vec();
        groups.sort_by_key(|group| match group.name() {
            HYBRID => 0,
            NamedGroup::X25519 => 1,
            _ => 2,
        });
        groups
            .into_iter()
            .map(|group| {
                let group: &'static Recording = Box::leak(Box::new(Recording(group)));
                group as &'static dyn SupportedKxGroup
            })
            .collect()
    })
}

/// What zdrive offers. Without `allow_classical` that is one group and only
/// TLS 1.3 cipher suites, which leaves rustls no way to offer TLS 1.2.
pub(crate) fn crypto_provider(allow_classical: bool) -> CryptoProvider {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = recording_groups().to_vec();
    if !allow_classical {
        provider.kx_groups.retain(|group| group.name() == HYBRID);
        provider
            .cipher_suites
            .retain(|suite| suite.version().version == ProtocolVersion::TLSv1_3);
    }
    provider
}

/// Whether a post-quantum key exchange is `"required"` or `"preferred"`.
pub(crate) fn setting(allow_classical: bool) -> &'static str {
    if allow_classical {
        "preferred"
    } else {
        "required"
    }
}

fn version_name(version: ProtocolVersion) -> &'static str {
    match version {
        ProtocolVersion::TLSv1_2 => "TLS 1.2",
        ProtocolVersion::TLSv1_3 => "TLS 1.3",
        _ => "unknown TLS version",
    }
}

/// The last key exchange with one host.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Connection {
    pub(crate) host: String,
    pub(crate) group: String,
    pub(crate) version: String,
    /// Unix seconds.
    pub(crate) at: u64,
}

/// The setting and the last negotiated connections, for command output. One
/// line per kind of connection, with the time of its latest handshake.
pub(crate) fn describe(allow_classical: bool, connections: &[Connection]) -> Vec<String> {
    let mut kinds: BTreeMap<(&str, &str), (Vec<&str>, u64)> = BTreeMap::new();
    for connection in connections {
        let (hosts, at) = kinds
            .entry((&connection.group, &connection.version))
            .or_default();
        hosts.push(&connection.host);
        *at = connection.at.max(*at);
    }
    let mut lines = vec![format!(
        "TLS key exchange: {}",
        if allow_classical {
            "post-quantum preferred, classical allowed (--allow-classical-tls)"
        } else {
            "post-quantum required (X25519MLKEM768 over TLS 1.3)"
        }
    )];
    lines.extend(kinds.into_iter().map(|((group, version), (hosts, at))| {
        format!(
            "last negotiated: {group} over {version} with {} ({})",
            hosts.join(", "),
            crate::refusal::utc_text(at)
        )
    }));
    lines
}

#[derive(Default, Serialize, Deserialize)]
struct Record {
    connections: Vec<Connection>,
}

/// The recorded connections of a remote, by host; none when there is no
/// readable record.
pub(crate) fn recorded(paths: &Paths, name: &RemoteName) -> Vec<Connection> {
    read_record(&paths.remote_tls(name))
}

fn read_record(path: &Path) -> Vec<Connection> {
    read_private_file(path, MAX_RECORD_BYTES)
        .ok()
        .flatten()
        .and_then(|bytes| serde_json::from_slice::<Record>(&bytes).ok())
        .map(|record| record.connections)
        .unwrap_or_default()
}

/// Deletes the record, whose values belong to the setting they were made with.
pub(crate) fn forget_recorded(paths: &Paths, name: &RemoteName) -> Result<(), RemoteError> {
    match std::fs::remove_file(paths.remote_tls(name)) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error.into()),
        _ => Ok(()),
    }
}

fn write_record(path: &Path, seen: &BTreeMap<String, Connection>) -> Result<(), RemoteError> {
    let mut merged: BTreeMap<String, Connection> = read_record(path)
        .into_iter()
        .map(|connection| (connection.host.clone(), connection))
        .collect();
    merged.extend(seen.clone());
    let mut connections: Vec<Connection> = merged.into_values().collect();
    connections.sort_by_key(|connection| std::cmp::Reverse(connection.at));
    connections.truncate(MAX_RECORDED_HOSTS);
    connections.sort_by(|a, b| a.host.cmp(&b.host));
    if let Some(parent) = path.parent() {
        ensure_private_dir(parent)?;
    }
    let bytes = serde_json::to_vec_pretty(&Record { connections })
        .map_err(|error| RemoteError::Local(error.to_string()))?;
    write_private_file(path, &bytes)
}

/// A server that refused the only key exchange zdrive offered. It travels
/// inside `ureq::Error::Other` until [`refused`] unwraps it.
#[derive(Debug)]
struct Refused(String);

impl std::fmt::Display for Refused {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for Refused {}

/// The permanent failure behind `error`, if the server refused the required
/// key exchange. Every other failure stays the caller's to classify.
pub(crate) fn refused(error: &ureq::Error) -> Option<RemoteError> {
    let ureq::Error::Other(inner) = error else {
        return None;
    };
    inner
        .downcast_ref::<Refused>()
        .map(|refused| RemoteError::PostQuantum(refused.0.clone()))
}

fn rustls_error(error: &ureq::Error) -> Option<&rustls::Error> {
    match error {
        ureq::Error::Rustls(error) => Some(error),
        ureq::Error::Io(error) => error.get_ref()?.downcast_ref(),
        _ => None,
    }
}

/// Whether the peer rejected the offered groups or version. A closed
/// connection is not among them: it looks the same as a network failure.
fn rejects_offer(error: &rustls::Error) -> bool {
    matches!(
        error,
        rustls::Error::AlertReceived(
            AlertDescription::HandshakeFailure
                | AlertDescription::ProtocolVersion
                | AlertDescription::InsufficientSecurity
        ) | rustls::Error::PeerIncompatible(
            PeerIncompatible::ServerDoesNotSupportTls12Or13
                | PeerIncompatible::ServerTlsVersionIsDisabledByOurConfig
                | PeerIncompatible::NoCipherSuitesInCommon
                | PeerIncompatible::NoKxGroupsInCommon
        ) | rustls::Error::PeerMisbehaved(
            PeerMisbehaved::IllegalHelloRetryRequestWithUnofferedNamedGroup
        )
    )
}

/// The key exchange setting of one remote and what its connections used.
#[derive(Clone, Debug)]
pub(crate) struct TlsPolicy(Arc<Shared>);

#[derive(Debug)]
struct Shared {
    allow_classical: bool,
    /// The command that opts this remote out, part of every refusal.
    remedy: String,
    seen: Mutex<BTreeMap<String, Connection>>,
    record: OnceLock<PathBuf>,
    #[cfg(test)]
    root: Option<Vec<u8>>,
}

impl TlsPolicy {
    /// `remedy` is the command that opts the remote out.
    pub(crate) fn new(allow_classical: bool, remedy: String) -> Self {
        Self(Arc::new(Shared {
            allow_classical,
            remedy,
            seen: Mutex::new(BTreeMap::new()),
            record: OnceLock::new(),
            #[cfg(test)]
            root: None,
        }))
    }

    /// The default of an agent that no remote has configured.
    pub(crate) fn required() -> Self {
        Self::new(false, opt_out_command("NAME"))
    }

    /// The policy of a configured remote, which records its connections.
    pub(crate) fn for_remote(paths: &Paths, name: &RemoteName, allow_classical: bool) -> Self {
        let policy = Self::new(allow_classical, opt_out_command(name.as_str()));
        policy.record_at(paths, name);
        policy
    }

    /// Trusts only the certificate `root`, of a local test server.
    #[cfg(test)]
    pub(crate) fn trusting(self, root: &[u8]) -> Self {
        let shared = self.0;
        Self(Arc::new(Shared {
            allow_classical: shared.allow_classical,
            remedy: shared.remedy.clone(),
            seen: Mutex::new(BTreeMap::new()),
            record: shared.record.clone(),
            root: Some(root.to_vec()),
        }))
    }

    pub(crate) fn allow_classical(&self) -> bool {
        self.0.allow_classical
    }

    /// Records this and every later connection for the now configured remote.
    pub(crate) fn record_at(&self, paths: &Paths, name: &RemoteName) {
        let _ = self.0.record.set(paths.remote_tls(name));
        let seen = self.lock_seen();
        if !seen.is_empty() {
            self.persist(&seen);
        }
    }

    /// What this process negotiated, by host.
    pub(crate) fn seen(&self) -> Vec<Connection> {
        self.lock_seen().values().cloned().collect()
    }

    /// An agent with this policy; `config` sets everything but TLS.
    pub(crate) fn agent(
        &self,
        config: ureq::config::ConfigBuilder<ureq::typestate::AgentScope>,
    ) -> ureq::Agent {
        ureq::Agent::with_parts(
            config.tls_config(self.tls_config()).build(),
            PolicyConnector {
                inner: DefaultConnector::default(),
                policy: self.clone(),
            },
            DefaultResolver::default(),
        )
    }

    pub(crate) fn tls_config(&self) -> ureq::tls::TlsConfig {
        let config = ureq::tls::TlsConfig::builder()
            .provider(ureq::tls::TlsProvider::Rustls)
            .unversioned_rustls_crypto_provider(Arc::new(crypto_provider(self.allow_classical())));
        #[cfg(test)]
        let config = match &self.0.root {
            Some(root) => config.root_certs(ureq::tls::RootCerts::new_with_certs(&[
                ureq::tls::Certificate::from_der(root).to_owned(),
            ])),
            None => config,
        };
        config.build()
    }

    fn lock_seen(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Connection>> {
        self.0
            .seen
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    fn observe(&self, host: &str, group: NamedGroup, version: ProtocolVersion) {
        let group_name = group.as_str().unwrap_or("unknown group");
        let connection = Connection {
            host: host.to_string(),
            group: group_name.to_string(),
            version: version_name(version).to_string(),
            at: unix_now(),
        };
        telemetry::counter(
            if group == HYBRID {
                "tls.handshakes_post_quantum"
            } else {
                "tls.handshakes_classical"
            },
            1,
        );
        let mut seen = self.lock_seen();
        let previous = seen.insert(host.to_string(), connection.clone());
        let changed = previous.as_ref().is_none_or(|previous| {
            (&previous.group, &previous.version) != (&connection.group, &connection.version)
        });
        if changed {
            telemetry::event(
                Level::Standard,
                "tls.negotiated",
                &[
                    ("group", Field::Tag(group_name)),
                    ("version", Field::Tag(version_name(version))),
                    ("setting", Field::Tag(setting(self.allow_classical()))),
                ],
            );
        }
        // Keep the time of the last write, so that a busy remote still
        // refreshes its record.
        match previous {
            Some(previous)
                if !changed && connection.at.saturating_sub(previous.at) < RECORD_INTERVAL =>
            {
                seen.insert(host.to_string(), previous);
            }
            _ => self.persist(&seen),
        }
    }

    /// Best effort: a record is for display and must not fail a transfer.
    fn persist(&self, seen: &BTreeMap<String, Connection>) {
        let Some(path) = self.0.record.get() else {
            return;
        };
        if let Err(error) = write_record(path, seen) {
            static WARNED: std::sync::Once = std::sync::Once::new();
            WARNED.call_once(|| {
                super::cli::note(&format!(
                    "warning: the negotiated key exchange could not be recorded: {error}"
                ));
            });
        }
    }

    fn explain(&self, host: &str, error: ureq::Error) -> ureq::Error {
        if self.allow_classical() {
            return error;
        }
        let Some(cause) = rustls_error(&error).filter(|cause| rejects_offer(cause)) else {
            return error;
        };
        telemetry::event(Level::Standard, "tls.refused", &[]);
        ureq::Error::Other(Box::new(Refused(format!(
            "{host} refused the post-quantum key exchange that zdrive requires by default (X25519MLKEM768 over TLS 1.3): {cause}. No request was sent. To allow classical key exchange as a fallback for this remote, run `{}`",
            self.0.remedy
        ))))
    }
}

pub(crate) fn opt_out_command(name: &str) -> String {
    format!("zdrive remote tls --remote {name} --allow-classical-tls")
}

/// ureq's own connector chain (proxy, TCP, TLS) under a [`TlsPolicy`].
#[derive(Debug)]
struct PolicyConnector {
    inner: DefaultConnector,
    policy: TlsPolicy,
}

impl Connector<()> for PolicyConnector {
    type Out = Box<dyn Transport>;

    fn connect(
        &self,
        details: &ConnectionDetails,
        chained: Option<()>,
    ) -> Result<Option<Self::Out>, ureq::Error> {
        let host = details.uri.host().unwrap_or("the server");
        COMPLETED.set(None);
        // The handshake runs on this thread and ends before `connect` returns.
        let connected = self
            .inner
            .connect(details, chained)
            .map_err(|error| self.policy.explain(host, error))?;
        if let Some((group, version)) = COMPLETED.take() {
            self.policy.observe(host, group, version);
        }
        Ok(connected)
    }
}

/// Fails if one of `urls` refuses the required key exchange, before a person
/// is asked to consent or to enter a secret. The requests carry no
/// credential, and any other failure is left to the sign-in itself.
pub(crate) fn preflight(agent: &ureq::Agent, urls: &[&str]) -> Result<(), RemoteError> {
    for url in urls {
        let outcome = agent
            .head(*url)
            .config()
            .timeout_global(Some(std::time::Duration::from_secs(20)))
            .build()
            .call();
        if let Err(error) = outcome
            && let Some(refusal) = refused(&error)
        {
            return Err(refusal);
        }
    }
    Ok(())
}
