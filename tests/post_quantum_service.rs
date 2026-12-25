// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! The key exchange setting of a remote must reach its background service.
//!
//! Runs the shipped binary the way `zdrive service run` execs it, with every
//! connection sent through a local proxy. The proxy answers each ClientHello
//! the way a server without X25519MLKEM768 does, so nothing here needs a
//! network, a certificate or an account.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustls::server::Acceptor;
use rustls::{CipherSuite, NamedGroup};

const NAME: &str = "photos";
/// Fatal alert `handshake_failure`, as Yandex answered on 2026-12-25.
const HANDSHAKE_FAILURE: &[u8] = &[0x15, 3, 3, 0, 2, 2, 40];
const DEADLINE: Duration = Duration::from_secs(30);

/// What one connection offered.
#[derive(Clone, Debug)]
struct Hello {
    target: String,
    groups: Vec<NamedGroup>,
    tls12: bool,
}

struct RefusingProxy {
    url: String,
    hellos: Arc<Mutex<Vec<Hello>>>,
}

impl RefusingProxy {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let hellos = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&hellos);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let hello = refuse(stream.unwrap());
                seen.lock().unwrap().push(hello);
            }
        });
        Self { url, hellos }
    }

    fn hellos(&self) -> Vec<Hello> {
        self.hellos.lock().unwrap().clone()
    }
}

fn refuse(stream: TcpStream) -> Hello {
    stream.set_read_timeout(Some(DEADLINE)).unwrap();
    let mut reader = BufReader::new(stream);
    let mut request = String::new();
    while !request.ends_with("\r\n\r\n") {
        assert_ne!(reader.read_line(&mut request).unwrap(), 0, "{request}");
    }
    let target = request
        .strip_prefix("CONNECT ")
        .and_then(|rest| rest.split(' ').next())
        .unwrap_or_else(|| panic!("not a CONNECT request: {request}"))
        .to_string();
    reader
        .get_mut()
        .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
        .unwrap();
    let mut acceptor = Acceptor::default();
    let accepted = loop {
        assert_ne!(acceptor.read_tls(&mut reader).unwrap(), 0);
        if let Some(accepted) = acceptor.accept().unwrap() {
            break accepted;
        }
    };
    let hello = accepted.client_hello();
    let hello = Hello {
        target,
        groups: hello.named_groups().unwrap().to_vec(),
        tls12: hello
            .cipher_suites()
            .contains(&CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256),
    };
    reader.get_mut().write_all(HANDSHAKE_FAILURE).unwrap();
    hello
}

struct Sandbox(PathBuf);

impl Sandbox {
    /// A signed-in plain remote with made-up credentials and the settings
    /// file an earlier version wrote.
    fn new() -> Self {
        let root = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("post-quantum-service-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let sandbox = Self(root);
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(sandbox.0.join("config/zerotrust-drive/remotes"))
            .unwrap();
        fs::create_dir(sandbox.0.join("files")).unwrap();
        fs::write(sandbox.0.join("files/a.txt"), b"a").unwrap();
        let client = sandbox.0.join("client.json");
        private(
            &client,
            r#"{"installed":{"client_id":"1-test.apps.googleusercontent.com","client_secret":"not-a-real-secret"}}"#,
        );
        let settings = serde_json::json!({
            "format": "zerotrust-drive-remote-config",
            "version": 2,
            "name": NAME,
            "provider": "google-drive",
            "account": "someone@example.com",
            "folder_id": "folder",
            "folder_hint": "Photos",
            "client_file": client,
            "mode": "plain",
        });
        private(&sandbox.settings(), &settings.to_string());
        private(
            &sandbox.settings().with_extension("token"),
            "not-a-real-token",
        );
        sandbox
    }

    fn settings(&self) -> PathBuf {
        self.0
            .join("config/zerotrust-drive/remotes")
            .join(format!("{NAME}.json"))
    }

    fn zdrive(&self, proxy: &RefusingProxy) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_zerotrust-drive"));
        command
            .env("HOME", self.0.join("home"))
            .env("XDG_CONFIG_HOME", self.0.join("config"))
            .env("XDG_STATE_HOME", self.0.join("state"))
            .env("XDG_DATA_HOME", self.0.join("data"))
            .env("ZDRIVE_TELEMETRY", "standard")
            .env("ALL_PROXY", &proxy.url)
            .env_remove("NO_PROXY")
            .env_remove("no_proxy")
            .env_remove("NOTIFY_SOCKET")
            .env_remove("CREDENTIALS_DIRECTORY")
            .env_remove("ZEROTRUST_PASSPHRASE");
        command
    }

    fn service(&self, proxy: &RefusingProxy) -> Service {
        let child = self
            .zdrive(proxy)
            .args(["sync", "--remote", NAME, "--watch", "--interval", "1"])
            .arg("--dir")
            .arg(self.0.join("files"))
            .args(["--telemetry-instance", NAME, "--service"])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        Service(Some(child))
    }

    fn refusal(&self) -> PathBuf {
        self.0
            .join("state/zerotrust-drive/services")
            .join(format!("{NAME}.refusal.json"))
    }

    fn telemetry(&self) -> String {
        fs::read_dir(self.0.join("state/zerotrust-drive/telemetry").join(NAME))
            .unwrap()
            .map(|entry| fs::read_to_string(entry.unwrap().path()).unwrap())
            .collect()
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn private(path: &Path, text: &str) {
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap()
        .write_all(text.as_bytes())
        .unwrap();
}

/// A running service, killed when a test fails before stopping it.
struct Service(Option<Child>);

impl Service {
    /// The output of a service that must end by itself.
    fn ended(mut self) -> Output {
        let child = self.0.as_mut().unwrap();
        let deadline = Instant::now() + DEADLINE;
        while child.try_wait().unwrap().is_none() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        let ended = child.try_wait().unwrap().is_some();
        let output = self.kill();
        assert!(ended, "the service kept running: {output:?}");
        output
    }

    fn kill(&mut self) -> Output {
        let mut child = self.0.take().unwrap();
        let _ = child.kill();
        child.wait_with_output().unwrap()
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        if self.0.is_some() {
            self.kill();
        }
    }
}

#[test]
fn a_service_stops_on_a_refused_key_exchange_until_the_remote_opts_out() {
    let sandbox = Sandbox::new();
    let proxy = RefusingProxy::start();

    let output = sandbox.service(&proxy).ended();
    let stderr = String::from_utf8_lossy(&output.stderr);
    // launchd restarts only a failed exit; systemd skips exit status 78.
    let expected = if cfg!(target_os = "macos") { 0 } else { 78 };
    assert_eq!(output.status.code(), Some(expected), "{stderr}");
    assert!(stderr.contains("refused (post_quantum)"), "{stderr}");
    let command = format!("`zdrive remote tls --remote {NAME} --allow-classical-tls`");
    let record = fs::read_to_string(sandbox.refusal()).unwrap();
    assert!(record.contains("\"class\": \"post_quantum\""), "{record}");
    assert!(record.contains(&command), "{record}");
    let telemetry = sandbox.telemetry();
    assert!(telemetry.contains("tls.refused"), "{telemetry}");
    assert!(!telemetry.contains("googleapis"), "{telemetry}");

    let hellos = proxy.hellos();
    assert_eq!(hellos.len(), 1, "{hellos:?}");
    assert_eq!(hellos[0].target, "oauth2.googleapis.com:443");
    assert_eq!(hellos[0].groups, [NamedGroup::X25519MLKEM768]);
    assert!(!hellos[0].tls12);

    let changed = sandbox
        .zdrive(&proxy)
        .args(["remote", "tls", "--remote", NAME, "--allow-classical-tls"])
        .output()
        .unwrap();
    assert!(changed.status.success(), "{changed:?}");
    assert_eq!(proxy.hellos().len(), 1);

    // The same start command now falls back, and the refused handshake is a
    // failure like any other: the service keeps running and tries again.
    let mut service = sandbox.service(&proxy);
    let deadline = Instant::now() + DEADLINE;
    while proxy.hellos().len() < 3 {
        assert!(Instant::now() < deadline, "{:?}", proxy.hellos());
        std::thread::sleep(Duration::from_millis(20));
    }
    let running = service.0.as_mut().unwrap().try_wait().unwrap().is_none();
    let output = service.kill();
    assert!(running, "{output:?}");
    for hello in &proxy.hellos()[1..] {
        assert_eq!(hello.groups[0], NamedGroup::X25519MLKEM768, "{hello:?}");
        assert!(hello.groups.contains(&NamedGroup::X25519), "{hello:?}");
        assert!(hello.tls12, "{hello:?}");
    }
}
