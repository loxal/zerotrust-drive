// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! TLS key exchange tests against local rustls servers with a certificate
//! made here. The ignored ones contact the real providers without signing in:
//!
//! ```sh
//! cargo test --release -- --ignored --nocapture real_hosts
//! cargo test --release -- --ignored --nocapture handshake_cost
//! ```

use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert, ServerConfig, ServerConnection};
use rustls::sign::CertifiedKey;
use rustls::version::{TLS12, TLS13};
use rustls::{
    CipherSuite, NamedGroup, ProtocolVersion, SignatureScheme, StreamOwned,
    SupportedProtocolVersion,
};

use super::config::{Paths, RemoteName};
use super::fake::{self, FakeDrive, Op};
use super::gdrive::{GoogleDrive, http_agent_for};
use super::oauth::{self, Endpoints, RefreshTokenSource};
use super::tls::{self, Connection, HYBRID, TlsPolicy};
use super::yandex::{StaticTokenSource, YandexDisk};
use super::{RemoteError, TestDir};

fn der(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let content = parts.concat();
    let mut out = vec![tag];
    match u16::try_from(content.len()).expect("a short element") {
        length @ 0..=0x7f => out.push(length as u8),
        length @ 0x80..=0xff => out.extend([0x81, length as u8]),
        length => {
            out.push(0x82);
            out.extend(length.to_be_bytes());
        }
    }
    out.extend(content);
    out
}

/// A self-signed Ed25519 certificate for 127.0.0.1 and its key.
fn local_certificate() -> CertifiedKey {
    const SEQUENCE: u8 = 0x30;
    let mut pkcs8 = b"\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20".to_vec();
    pkcs8.extend([0x5a; 32]);
    let key = rustls::crypto::aws_lc_rs::sign::any_eddsa_type(&PrivatePkcs8KeyDer::from(pkcs8))
        .expect("an Ed25519 key");
    let ed25519 = der(SEQUENCE, &[b"\x06\x03\x2b\x65\x70"]);
    let common_name = der(
        SEQUENCE,
        &[b"\x06\x03\x55\x04\x03", &der(0x0c, &[b"zdrive test"])],
    );
    let name = der(SEQUENCE, &[&der(0x31, &[&common_name])]);
    let alternative_names = der(
        SEQUENCE,
        &[
            b"\x06\x03\x55\x1d\x11",
            &der(0x04, &[&der(SEQUENCE, &[&der(0x87, &[&[127, 0, 0, 1]])])]),
        ],
    );
    let certificate = der(
        SEQUENCE,
        &[
            &der(0xa0, &[&der(0x02, &[&[2]])]),
            &der(0x02, &[&[1]]),
            &ed25519,
            &name,
            &der(
                SEQUENCE,
                &[
                    &der(0x17, &[b"200101000000Z"]),
                    &der(0x18, &[b"21000101000000Z"]),
                ],
            ),
            &name,
            &key.public_key().expect("a public key"),
            &der(0xa3, &[&der(SEQUENCE, &[&alternative_names])]),
        ],
    );
    let signature = key
        .choose_scheme(&[SignatureScheme::ED25519])
        .expect("an Ed25519 signer")
        .sign(&certificate)
        .expect("a signature");
    let signed = der(
        SEQUENCE,
        &[&certificate, &ed25519, &der(0x03, &[&[0], &signature])],
    );
    CertifiedKey::new(vec![CertificateDer::from(signed)], key)
}

/// What a client offered.
#[derive(Clone, Debug)]
struct Offer {
    groups: Vec<NamedGroup>,
    suites: Vec<CipherSuite>,
}

impl Offer {
    fn tls12(&self) -> bool {
        self.suites.iter().any(|suite| {
            suite
                .as_str()
                .is_some_and(|name| !name.starts_with("TLS13_"))
        })
    }
}

#[derive(Debug)]
struct Seen {
    key: Arc<CertifiedKey>,
    connections: AtomicUsize,
    offers: Mutex<Vec<Offer>>,
    /// Group and version of every completed handshake, as the server saw it.
    negotiated: Mutex<Vec<(NamedGroup, ProtocolVersion)>>,
}

impl ResolvesServerCert for Seen {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.offers.lock().unwrap().push(Offer {
            groups: hello.named_groups().unwrap_or_default().to_vec(),
            suites: hello.cipher_suites().to_vec(),
        });
        Some(Arc::clone(&self.key))
    }
}

/// What a [`TlsServer`] supports.
#[derive(Clone, Copy)]
pub(crate) enum Supports {
    /// X25519MLKEM768 and the classical groups.
    PostQuantum,
    /// Only classical groups, over TLS 1.3 and TLS 1.2.
    ClassicalGroups,
    /// Only P-256, which a client sends no key share for.
    P256,
    /// Only classical groups over TLS 1.2.
    Tls12,
}

/// A TLS server on 127.0.0.1. It relays to a plain HTTP server, or answers
/// every request with an empty 200 response.
pub(crate) struct TlsServer {
    port: u16,
    seen: Arc<Seen>,
    stop: Arc<AtomicBool>,
}

impl TlsServer {
    pub(crate) fn start(supports: Supports, relay_to: Option<&str>) -> Self {
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups.retain(|group| match supports {
            Supports::PostQuantum => true,
            Supports::P256 => group.name() == NamedGroup::secp256r1,
            Supports::ClassicalGroups | Supports::Tls12 => {
                [NamedGroup::X25519, NamedGroup::secp256r1].contains(&group.name())
            }
        });
        let versions: &[&SupportedProtocolVersion] = match supports {
            Supports::Tls12 => &[&TLS12],
            _ => &[&TLS13, &TLS12],
        };
        let seen = Arc::new(Seen {
            key: Arc::new(local_certificate()),
            connections: AtomicUsize::new(0),
            offers: Mutex::default(),
            negotiated: Mutex::default(),
        });
        let config = Arc::new(
            ServerConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(versions)
                .expect("a usable server configuration")
                .with_no_client_auth()
                .with_cert_resolver(Arc::clone(&seen) as Arc<dyn ResolvesServerCert>),
        );
        let upstream = relay_to.map(|url| {
            url.strip_prefix("http://")
                .expect("an http URL")
                .to_string()
        });
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind the TLS server");
        let port = listener.local_addr().expect("local address").port();
        let stop = Arc::new(AtomicBool::new(false));
        let server = Self {
            port,
            seen: Arc::clone(&seen),
            stop: Arc::clone(&stop),
        };
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(stream) = stream else { continue };
                seen.connections.fetch_add(1, Ordering::SeqCst);
                let (config, seen, upstream) =
                    (Arc::clone(&config), Arc::clone(&seen), upstream.clone());
                std::thread::spawn(move || {
                    // A refused or dropped connection is what some tests want.
                    let _ = serve(stream, config, &seen, upstream.as_deref());
                });
            }
        });
        server
    }

    pub(crate) fn url(&self) -> String {
        format!("https://127.0.0.1:{}", self.port)
    }

    pub(crate) fn root(&self) -> &[u8] {
        &self.seen.key.cert[0]
    }

    pub(crate) fn connections(&self) -> usize {
        self.seen.connections.load(Ordering::SeqCst)
    }

    fn offers(&self) -> Vec<Offer> {
        self.seen.offers.lock().unwrap().clone()
    }

    fn negotiated(&self) -> Vec<(NamedGroup, ProtocolVersion)> {
        self.seen.negotiated.lock().unwrap().clone()
    }

    /// A Drive client of `fake` whose requests go through this server.
    pub(crate) fn drive(&self, fake: &FakeDrive, policy: &TlsPolicy) -> GoogleDrive {
        GoogleDrive::with_endpoint(&self.url(), fake.tokens(), FakeDrive::fast_policy())
            .with_tls(policy)
    }
}

impl Drop for TlsServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(("127.0.0.1", self.port));
    }
}

fn serve(
    mut stream: TcpStream,
    config: Arc<ServerConfig>,
    seen: &Seen,
    upstream: Option<&str>,
) -> std::io::Result<()> {
    let mut connection = ServerConnection::new(config).map_err(std::io::Error::other)?;
    while connection.is_handshaking() {
        connection.complete_io(&mut stream)?;
    }
    seen.negotiated.lock().unwrap().push((
        connection
            .negotiated_key_exchange_group()
            .expect("a group")
            .name(),
        connection.protocol_version().expect("a version"),
    ));
    let mut tls = StreamOwned::new(connection, stream);
    let Some(upstream) = upstream else {
        let mut request = Vec::new();
        let mut byte = [0];
        while !request.ends_with(b"\r\n\r\n") && tls.read(&mut byte)? == 1 {
            request.push(byte[0]);
        }
        tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")?;
        tls.conn.send_close_notify();
        return tls.flush();
    };

    let mut plain = TcpStream::connect(upstream)?;
    let pause = Some(Duration::from_millis(2));
    plain.set_read_timeout(pause)?;
    tls.sock.set_read_timeout(pause)?;
    let mut buffer = [0; 16 << 10];
    let waiting = |error: &std::io::Error| {
        matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut)
    };
    loop {
        let decrypted = tls
            .conn
            .process_new_packets()
            .map_or(0, |state| state.plaintext_bytes_to_read());
        let mut sockets = [tls.sock.as_raw_fd(), plain.as_raw_fd()].map(|fd| libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        });
        let limit = if decrypted > 0 { 0 } else { -1 };
        // SAFETY: `sockets` holds two valid entries for the whole call.
        if unsafe { libc::poll(sockets.as_mut_ptr(), 2, limit) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let [from_client, from_upstream] = sockets.map(|socket| socket.revents != 0);
        if decrypted > 0 || from_client {
            match tls.read(&mut buffer) {
                Ok(0) => return Ok(()),
                Ok(count) => plain.write_all(&buffer[..count])?,
                Err(error) if waiting(&error) => {}
                Err(error) => return Err(error),
            }
        }
        if from_upstream {
            match plain.read(&mut buffer) {
                Ok(0) => {
                    tls.conn.send_close_notify();
                    return tls.flush();
                }
                Ok(count) => tls.write_all(&buffer[..count])?,
                Err(error) if waiting(&error) => {}
                Err(error) => return Err(error),
            }
        }
    }
}

pub(crate) fn test_paths(dir: &TestDir) -> Paths {
    Paths {
        config: dir.path().join("config"),
        state: dir.path().join("state"),
        data: dir.path().join("data"),
    }
}

fn name() -> RemoteName {
    RemoteName::parse("gd").unwrap()
}

/// The policy of remote `gd`, trusting `server`.
fn policy(paths: &Paths, server: &TlsServer, allow_classical: bool) -> TlsPolicy {
    TlsPolicy::for_remote(paths, &name(), allow_classical).trusting(server.root())
}

/// The whole message a refusal by `server` shows, for remote `remote`.
pub(crate) fn refusal_text(alert: &str, remote: &str) -> String {
    format!(
        "127.0.0.1 refused the post-quantum key exchange that zdrive requires by default (X25519MLKEM768 over TLS 1.3): received fatal alert: {alert}. No request was sent. To allow classical key exchange as a fallback for this remote, run `zdrive remote tls --remote {remote} --allow-classical-tls`"
    )
}

fn kinds(connections: &[Connection]) -> Vec<(&str, &str)> {
    connections
        .iter()
        .map(|connection| (connection.group.as_str(), connection.version.as_str()))
        .collect()
}

/// Asserts that `result` is the permanent refusal and that `server` was
/// contacted once for it.
fn assert_refused<T: std::fmt::Debug>(
    result: Result<T, RemoteError>,
    server: &TlsServer,
    alert: &str,
) {
    match result {
        Err(RemoteError::PostQuantum(message)) => assert_eq!(message, refusal_text(alert, "gd")),
        other => panic!("not refused: {other:?}"),
    }
    assert_eq!(server.connections(), 1, "a refusal must not be retried");
    assert_eq!(server.negotiated(), []);
}

#[test]
fn a_server_without_the_hybrid_group_is_refused_once_with_the_way_out() {
    let dir = TestDir::new("tls-refused");
    let paths = test_paths(&dir);
    let fake = FakeDrive::start();
    for (supports, alert) in [
        (Supports::ClassicalGroups, "HandshakeFailure"),
        (Supports::P256, "HandshakeFailure"),
        (Supports::Tls12, "ProtocolVersion"),
    ] {
        let server = TlsServer::start(supports, Some(fake.base_url()));
        let policy = policy(&paths, &server, false);
        assert_refused(server.drive(&fake, &policy).about(), &server, alert);
        assert_eq!(policy.seen(), []);

        // The access token refresh of the same remote.
        let server = TlsServer::start(supports, Some(fake.base_url()));
        let tokens = RefreshTokenSource::new(
            oauth::test_client(),
            fake::REFRESH_TOKEN.to_string(),
            &Endpoints {
                token: format!("{}/token", server.url()),
                ..Endpoints::google()
            },
        );
        let drive =
            GoogleDrive::with_endpoint(fake.base_url(), Box::new(tokens), FakeDrive::fast_policy())
                .with_tls(&self::policy(&paths, &server, false));
        assert_refused(drive.about(), &server, alert);

        let server = TlsServer::start(supports, None);
        let disk = YandexDisk::with_endpoint(
            &server.url(),
            Box::new(StaticTokenSource::new("y0_test".to_string()).unwrap()),
            FakeDrive::fast_policy(),
        )
        .with_tls(&self::policy(&paths, &server, false));
        assert_refused(disk.about(), &server, alert);
    }
    assert_eq!(fake.count(Op::About) + fake.count(Op::Token), 0);
    assert_eq!(tls::recorded(&paths, &name()), []);
}

#[test]
fn only_a_refused_key_exchange_is_permanent() {
    // Expected failing control for the connection count above: a certificate
    // nobody trusts is retried like any other failed connection.
    let fake = FakeDrive::start();
    let server = TlsServer::start(Supports::PostQuantum, Some(fake.base_url()));
    let drive = server.drive(&fake, &TlsPolicy::required());
    assert!(matches!(drive.about(), Err(RemoteError::Network(_))));
    assert_eq!(
        server.connections() as u32,
        FakeDrive::fast_policy().attempts
    );
}

#[test]
fn the_default_offers_and_negotiates_only_the_hybrid_group_over_tls_1_3() {
    let dir = TestDir::new("tls-hybrid");
    let paths = test_paths(&dir);
    let fake = FakeDrive::start();
    let server = TlsServer::start(Supports::PostQuantum, Some(fake.base_url()));
    let policy = policy(&paths, &server, false);
    server.drive(&fake, &policy).about().unwrap();

    let offers = server.offers();
    assert_eq!(offers[0].groups, [HYBRID]);
    assert!(!offers[0].tls12(), "{:?}", offers[0].suites);
    // The server's own view agrees with what the client reports.
    assert_eq!(server.negotiated(), [(HYBRID, ProtocolVersion::TLSv1_3)]);
    assert_eq!(kinds(&policy.seen()), [("X25519MLKEM768", "TLS 1.3")]);
    assert_eq!(tls::recorded(&paths, &name()), policy.seen());
}

#[test]
fn the_opt_out_prefers_the_hybrid_group_and_falls_back() {
    let dir = TestDir::new("tls-opt-out");
    let paths = test_paths(&dir);
    let fake = FakeDrive::start();
    for (supports, group, version, reported) in [
        (
            Supports::PostQuantum,
            HYBRID,
            ProtocolVersion::TLSv1_3,
            ("X25519MLKEM768", "TLS 1.3"),
        ),
        (
            Supports::ClassicalGroups,
            NamedGroup::X25519,
            ProtocolVersion::TLSv1_3,
            ("X25519", "TLS 1.3"),
        ),
        (
            Supports::P256,
            NamedGroup::secp256r1,
            ProtocolVersion::TLSv1_3,
            ("secp256r1", "TLS 1.3"),
        ),
        (
            Supports::Tls12,
            NamedGroup::X25519,
            ProtocolVersion::TLSv1_2,
            ("X25519", "TLS 1.2"),
        ),
    ] {
        let server = TlsServer::start(supports, Some(fake.base_url()));
        let policy = policy(&paths, &server, true);
        server.drive(&fake, &policy).about().unwrap();

        let offer = &server.offers()[0];
        assert_eq!(offer.groups[..2], [HYBRID, NamedGroup::X25519]);
        assert!(offer.tls12());
        assert_eq!(server.negotiated(), [(group, version)]);
        assert_eq!(kinds(&policy.seen()), [reported]);
        assert_eq!(kinds(&tls::recorded(&paths, &name())), [reported]);
    }
}

#[test]
fn the_sign_in_check_reports_only_a_refusal() {
    let agent = |remedy: &str| http_agent_for(&TlsPolicy::new(false, remedy.to_string()));
    let classical = TlsServer::start(Supports::ClassicalGroups, None);
    let hybrid = TlsServer::start(Supports::PostQuantum, None);
    let refused = tls::preflight(
        &agent("zdrive remote auth --remote y"),
        &[&hybrid.url(), &classical.url()],
    )
    .unwrap_err()
    .to_string();
    assert!(
        refused.ends_with("run `zdrive remote auth --remote y`"),
        "{refused}"
    );
    // An untrusted certificate or an unreachable server is the sign-in's to
    // report.
    let closed = TcpListener::bind("127.0.0.1:0").unwrap();
    let unreachable = format!("https://{}", closed.local_addr().unwrap());
    drop(closed);
    tls::preflight(&agent(""), &[&hybrid.url(), &unreachable]).unwrap();
}

#[test]
fn the_record_merges_hosts_and_tolerates_damage() {
    let dir = TestDir::new("tls-record");
    let paths = test_paths(&dir);
    let server = TlsServer::start(Supports::PostQuantum, None);
    let request = |host: &str| {
        let policy = policy(&paths, &server, false);
        http_agent_for(&policy)
            .get(format!("https://{host}:{}/", server.port))
            .call()
    };
    let hosts = || -> Vec<String> {
        tls::recorded(&paths, &name())
            .into_iter()
            .map(|connection| connection.host)
            .collect()
    };
    request("127.0.0.1").unwrap();
    // The certificate does not name localhost: the key exchange happened,
    // but the handshake failed, so nothing is reported.
    request("localhost").unwrap_err();
    assert_eq!(hosts(), ["127.0.0.1"]);

    let path = paths.remote_tls(&name());
    let other = std::fs::read_to_string(&path)
        .unwrap()
        .replace("127.0.0.1", "upload.example");
    std::fs::write(&path, other).unwrap();
    request("127.0.0.1").unwrap();
    assert_eq!(hosts(), ["127.0.0.1", "upload.example"]);

    std::fs::write(&path, b"{").unwrap();
    assert_eq!(hosts(), [""; 0]);
    request("127.0.0.1").unwrap();
    assert_eq!(hosts(), ["127.0.0.1"]);
}

const GOOGLE: &str = "www.googleapis.com";
const REAL_HOSTS: [&str; 6] = [
    GOOGLE,
    "oauth2.googleapis.com",
    "cloud-api.yandex.net",
    "oauth.yandex.com",
    "webdav.yandex.ru",
    "downloader.disk.yandex.ru",
];

/// Without credentials: what each provider host negotiates in both modes.
#[test]
#[ignore = "contacts the real provider hosts"]
fn real_hosts() {
    for host in REAL_HOSTS {
        for allow_classical in [false, true] {
            let policy = TlsPolicy::new(allow_classical, "COMMAND".to_string());
            let result = http_agent_for(&policy)
                .head(format!("https://{host}/"))
                .call();
            let seen = policy.seen();
            println!(
                "{host:27} {:9} {}",
                tls::setting(allow_classical),
                match (&result, kinds(&seen).as_slice()) {
                    (Ok(response), [(group, version)]) => format!(
                        "{group} over {version}, HTTP {}",
                        response.status().as_u16()
                    ),
                    (Err(error), _) => match tls::refused(error) {
                        Some(refusal) => format!("refused: {refusal}"),
                        None => format!("failed: {error}"),
                    },
                    other => format!("unexpected: {other:?}"),
                }
            );
            // Whatever a provider supports, the default never goes classical.
            if !allow_classical {
                assert!(
                    kinds(&seen)
                        .iter()
                        .all(|kind| *kind == ("X25519MLKEM768", "TLS 1.3")),
                    "{seen:?}"
                );
            }
        }
    }
}

/// A TCP stream that counts what passes through it.
struct Counted {
    stream: TcpStream,
    sent: usize,
    received: usize,
}

impl Read for Counted {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let count = self.stream.read(buffer)?;
        self.received += count;
        Ok(count)
    }
}

impl Write for Counted {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let count = self.stream.write(bytes)?;
        self.sent += count;
        Ok(count)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.stream.flush()
    }
}

/// CPU time of this thread in microseconds.
fn thread_cpu() -> f64 {
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `time` is a valid, writable timespec for the call.
    let status = unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut time) };
    assert_eq!(status, 0, "{}", std::io::Error::last_os_error());
    time.tv_sec as f64 * 1e6 + time.tv_nsec as f64 / 1e3
}

/// Median, 10th and 90th percentile, mean and standard deviation.
fn spread(mut values: Vec<f64>) -> String {
    values.sort_by(f64::total_cmp);
    let at = |share: f64| values[((values.len() - 1) as f64 * share).round() as usize];
    let count = values.len() as f64;
    let mean = values.iter().sum::<f64>() / count;
    let deviation = (values
        .iter()
        .map(|value| (value - mean).powi(2))
        .sum::<f64>()
        / (count - 1.0))
        .sqrt();
    format!(
        "median {:.1}, p10-p90 {:.1}-{:.1}, mean {mean:.1} +- {deviation:.1}",
        at(0.5),
        at(0.1),
        at(0.9)
    )
}

/// The system's trust anchors, because ureq does not export its bundled ones.
fn system_roots() -> rustls::RootCertStore {
    let file = ["/etc/ssl/cert.pem", "/etc/ssl/certs/ca-certificates.crt"]
        .into_iter()
        .find(|path| std::path::Path::new(path).exists())
        .expect("a system CA bundle");
    let mut roots = rustls::RootCertStore::empty();
    let certificates = CertificateDer::pem_file_iter(file).expect("read the CA bundle");
    let (added, _) = roots.add_parsable_certificates(certificates.flatten());
    assert!(added > 0, "no usable certificate in {file}");
    roots
}

/// Full handshakes with www.googleapis.com, X25519MLKEM768 and X25519 in
/// turn, over TLS 1.3 without resumption. `ZDRIVE_HANDSHAKES` sets how many
/// of each (default 200). Times start before the client makes its key share
/// and end with a verified handshake; TCP connect is outside them.
#[test]
#[ignore = "opens hundreds of connections to www.googleapis.com"]
fn handshake_cost() {
    let rounds: usize = std::env::var("ZDRIVE_HANDSHAKES").map_or(200, |text| {
        text.parse().expect("ZDRIVE_HANDSHAKES is a number")
    });
    let address = (GOOGLE, 443)
        .to_socket_addrs()
        .expect("resolve")
        .next()
        .expect("an address");
    let roots = Arc::new(system_roots());
    let modes = [HYBRID, NamedGroup::X25519].map(|group| {
        let mut provider = tls::crypto_provider(true);
        provider
            .kx_groups
            .retain(|candidate| candidate.name() == group);
        let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&TLS13])
            .expect("a usable client configuration")
            .with_root_certificates(Arc::clone(&roots))
            .with_no_client_auth();
        config.resumption = rustls::client::Resumption::disabled();
        (group, Arc::new(config))
    });
    let handshake = |group: NamedGroup, config: &Arc<rustls::ClientConfig>| -> [f64; 4] {
        let stream = TcpStream::connect(address).expect("connect");
        stream.set_nodelay(true).expect("nodelay");
        let mut stream = Counted {
            stream,
            sent: 0,
            received: 0,
        };
        let (wall, cpu) = (Instant::now(), thread_cpu());
        let mut connection = rustls::ClientConnection::new(
            Arc::clone(config),
            GOOGLE.try_into().expect("a server name"),
        )
        .expect("a client");
        while connection.is_handshaking() {
            connection.complete_io(&mut stream).expect("handshake");
        }
        let (cpu, wall) = (thread_cpu() - cpu, wall.elapsed());
        assert_eq!(
            connection
                .negotiated_key_exchange_group()
                .map(|used| used.name()),
            Some(group)
        );
        [
            stream.sent as f64,
            stream.received as f64,
            wall.as_secs_f64() * 1e3,
            cpu,
        ]
    };
    // Warm up caches and lazily built tables outside the measurement.
    for (group, config) in modes.iter().cycle().take(10) {
        handshake(*group, config);
    }
    let mut samples: [Vec<[f64; 4]>; 2] = Default::default();
    for round in 0..rounds {
        // Swap who goes first, so that neither always follows the other.
        for mode in [round % 2, 1 - round % 2] {
            let (group, config) = &modes[mode];
            samples[mode].push(handshake(*group, config));
        }
    }
    println!("{rounds} handshakes each with {GOOGLE} ({address})");
    let column = |mode: usize, metric: usize| -> Vec<f64> {
        samples[mode].iter().map(|sample| sample[metric]).collect()
    };
    for (metric, label) in ["bytes sent", "bytes received", "wall ms", "CPU us"]
        .into_iter()
        .enumerate()
    {
        for (mode, (group, _)) in modes.iter().enumerate() {
            println!(
                "{label:14} {:14} {}",
                group.as_str().unwrap_or("?"),
                spread(column(mode, metric))
            );
        }
        let difference: Vec<f64> = column(0, metric)
            .into_iter()
            .zip(column(1, metric))
            .map(|(hybrid, classical)| hybrid - classical)
            .collect();
        println!("{label:14} {:14} {}", "paired diff", spread(difference));
    }
}

/// A complete push and first pull through a local TLS server, with
/// X25519MLKEM768 and X25519 in turn. `ZDRIVE_TRANSFERS` sets how many of
/// each (default 20) and `ZDRIVE_TRANSFER_MIB` the amount of data (default 64).
#[test]
#[ignore = "benchmark; run explicitly with --ignored in a release build"]
fn transfer_cost() {
    use super::sync::tests::{Store, quiet};
    use super::sync::{Remote, bootstrap, push, remote_key};

    let setting = |name: &str, default: usize| {
        std::env::var(name).map_or(default, |text| text.parse().expect("a number"))
    };
    let rounds = setting("ZDRIVE_TRANSFERS", 20);
    let mib = setting("ZDRIVE_TRANSFER_MIB", 64);
    let files: Vec<(String, Vec<u8>)> = (0..mib)
        .map(|number| {
            let mut bytes = vec![0; 1 << 20];
            crate::crypto::fill_random(&mut bytes);
            (format!("f{number:04}.bin"), bytes)
        })
        .collect();
    let named: Vec<(&str, Vec<u8>)> = files
        .iter()
        .map(|(name, bytes)| (name.as_str(), bytes.clone()))
        .collect();
    let origin = Store::create("transfer-origin", &named);
    let modes = [
        (Supports::PostQuantum, false, HYBRID),
        (Supports::ClassicalGroups, true, NamedGroup::X25519),
    ];
    let run = |mode: usize| -> [f64; 5] {
        let (supports, allow_classical, group) = modes[mode];
        let fake = FakeDrive::start();
        let folder = fake.insert(
            fake::ROOT_ID,
            "transfer",
            Some(super::gdrive::FOLDER_MIME),
            b"",
        );
        let server = TlsServer::start(supports, Some(fake.base_url()));
        fake.set_front(server.url());
        let dir = TestDir::new("transfer");
        let policy = policy(&test_paths(&dir), &server, allow_classical);
        let drive = server.drive(&fake, &policy);
        let remote = Remote {
            provider: &drive,
            folder_id: &folder,
            log: &quiet,
        };
        let mut state =
            super::state::RemoteState::open(&dir.path().join("origin-state"), &folder).unwrap();
        // The process also runs the server, so its CPU time holds both ends.
        let cpu = || {
            let usage = crate::telemetry::system::usage().expect("resource usage");
            (usage.user_ms + usage.sys_ms) as f64
        };
        let (wall, before) = (Instant::now(), cpu());
        push(&remote, &origin.local(), &mut state).unwrap();
        let pushed = [wall.elapsed().as_secs_f64() * 1e3, cpu() - before];
        let base = dir.path().join("store");
        std::fs::create_dir_all(&base).unwrap();
        let mut state =
            super::state::RemoteState::open(&dir.path().join("state"), &folder).unwrap();
        let (wall, before) = (Instant::now(), cpu());
        let found = remote_key(&remote).unwrap();
        bootstrap(&remote, &base, "replica", &origin.key, &found, &mut state).unwrap();
        let pulled = [wall.elapsed().as_secs_f64() * 1e3, cpu() - before];
        let negotiated = server.negotiated();
        assert!(negotiated.iter().all(|(used, _)| *used == group));
        [
            pushed[0],
            pulled[0],
            pushed[1],
            pulled[1],
            negotiated.len() as f64,
        ]
    };
    let mut samples: [Vec<[f64; 5]>; 2] = Default::default();
    run(0);
    for round in 0..rounds {
        for mode in [round % 2, 1 - round % 2] {
            samples[mode].push(run(mode));
        }
    }
    println!("{rounds} transfers each of {mib} MiB");
    for (metric, label) in [
        "push wall ms",
        "pull wall ms",
        "push CPU ms",
        "pull CPU ms",
        "connections",
    ]
    .into_iter()
    .enumerate()
    {
        let column = |mode: usize| -> Vec<f64> {
            samples[mode].iter().map(|sample| sample[metric]).collect()
        };
        for (mode, (_, _, group)) in modes.iter().enumerate() {
            println!(
                "{label:14} {:14} {}",
                group.as_str().unwrap_or("?"),
                spread(column(mode))
            );
        }
        let difference = column(0)
            .into_iter()
            .zip(column(1))
            .map(|(hybrid, classical)| hybrid - classical)
            .collect();
        println!("{label:14} {:14} {}", "paired diff", spread(difference));
    }
}
