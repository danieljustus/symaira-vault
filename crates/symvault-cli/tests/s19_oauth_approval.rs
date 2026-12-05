//! S19 acceptance against the real binaries (design §5.12.3, T-O4/T-O7/T-O11/T-O13).
//!
//! The server is a real `symvault mcp` process on a disposable vault with the
//! test TLS certificate; the approval command is a second `symvault` process.
//! No system sheet is presented: the gate is unavailable in a CI process, which
//! is exactly what T-O4 asserts. The code path after a granted prompt is
//! exercised by the in-crate approval tests (`src/oauth_approval/tests.rs`).
//!
//! The tests that compute a handoff MAC also need the two processes to share
//! one `K_gate`, which only the `test-gate-key` build seam provides
//! (`SYMVAULT_TEST_GATE_KEY`; ADR 0049 row 21). They are compiled only with
//! that feature — a release build has no such read (review S19-C2) — while
//! T-O4 and T-O7 need no key and run in every build.

#![cfg(unix)]
#![allow(unsafe_code)]

use std::{
    fs,
    io::{Read, Write},
    os::fd::{FromRawFd, OwnedFd},
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

#[cfg(feature = "test-gate-key")]
use symvault_core::gate::{FlowId, GateMacKey, OAuthPendingRecord, OsPresence, handoff_mac};

const PASSPHRASE: &str = "s19-oauth-acceptance-passphrase";
const REDIRECT: &str = "http://localhost/callback";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
/// The synthetic `K_gate` the `test-gate-key` build seam hands both processes.
#[cfg(feature = "test-gate-key")]
const GATE_KEY_HEX: &str = "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0";

fn certs_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/port/approval/certs")
}

fn cert_path(name: &str) -> String {
    certs_dir().join(name).to_string_lossy().into_owned()
}

fn base_command(home: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_symvault"));
    command
        .env_clear()
        .current_dir(home)
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("XDG_DATA_HOME", home.join("data"))
        .env("XDG_CACHE_HOME", home.join("cache"))
        .env("CI", "1")
        .env("SYMVAULT_TEST_KEYRING", "memory")
        .env("SYMVAULT_PASSPHRASE", PASSPHRASE)
        .env("SYMVAULT_ALLOW_ENV_PASSPHRASE", "1")
        .env("SYMVAULT_NO_ENV_WARNING", "1")
        .env("PATH", std::env::var_os("PATH").unwrap_or_default());
    // The seam that lets two processes share one `K_gate`; absent from a build
    // without the feature, where the variable is simply ignored (review S19-C2).
    #[cfg(feature = "test-gate-key")]
    command.env("SYMVAULT_TEST_GATE_KEY", GATE_KEY_HEX);
    command
}

struct Vault {
    _temp: tempfile::TempDir,
    root: PathBuf,
    home: PathBuf,
}

impl Vault {
    fn init() -> Self {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = temp.path().join("vault");
        let home = temp.path().join("home");
        fs::create_dir_all(&home).expect("home");
        let vault = Self {
            _temp: temp,
            root,
            home,
        };
        let output = vault.run(&["init", "--auth", "passphrase"]);
        assert!(
            output.status.success(),
            "init failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let path = vault.root.join("config.yaml");
        let mut config: serde_yaml_ng::Value =
            serde_yaml_ng::from_str(&fs::read_to_string(&path).expect("config")).expect("parse");
        let extra: serde_yaml_ng::Value = serde_yaml_ng::from_str(&format!(
            "mcp:\n  tls_cert_file: {}\n  tls_key_file: {}\n",
            cert_path("server.pem"),
            cert_path("server.key")
        ))
        .expect("fragment");
        let target = config.as_mapping_mut().expect("mapping");
        for (key, value) in extra.as_mapping().expect("fragment mapping") {
            target.insert(key.clone(), value.clone());
        }
        fs::write(&path, serde_yaml_ng::to_string(&config).expect("encode")).expect("write config");
        vault
    }

    fn run(&self, args: &[&str]) -> Output {
        base_command(&self.home)
            .arg("--vault")
            .arg(&self.root)
            .args(args)
            .output()
            .expect("run symvault")
    }

    #[cfg(feature = "test-gate-key")]
    fn gate_key() -> GateMacKey {
        let (pairs, _) = GATE_KEY_HEX.as_bytes().as_chunks::<2>();
        let bytes = pairs
            .iter()
            .map(|pair| {
                let high = (pair[0] as char).to_digit(16).expect("hex");
                let low = (pair[1] as char).to_digit(16).expect("hex");
                u8::try_from((high << 4) | low).expect("byte")
            })
            .collect::<Vec<u8>>();
        GateMacKey::new(bytes).expect("gate key")
    }

    fn flow_path(&self, flow_id: &str) -> PathBuf {
        self.root
            .join(".oauth-pending")
            .join(format!("{flow_id}.json"))
    }
}

/// A running `symvault mcp` process, optionally with a pseudo-terminal as its
/// controlling stdin.
struct Server {
    child: Child,
    port: u16,
    pty: Option<(std::fs::File, mpsc::Receiver<Vec<u8>>)>,
    seen: Vec<u8>,
}

impl Server {
    fn start(vault: &Vault, on_pty: bool) -> Self {
        let mut command = base_command(&vault.home);
        command
            .arg("--vault")
            .arg(&vault.root)
            .args(["mcp", "--port", "0"])
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        let mut pty = None;
        if on_pty {
            let mut master_fd = -1;
            let mut slave_fd = -1;
            let mut size = libc::winsize {
                ws_row: 40,
                ws_col: 120,
                ws_xpixel: 0,
                ws_ypixel: 0,
            };
            // SAFETY: the pointers are valid locals and a null name/termios is allowed.
            let rc = unsafe {
                libc::openpty(
                    &mut master_fd,
                    &mut slave_fd,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    &raw mut size,
                )
            };
            assert_eq!(rc, 0, "openpty failed");
            // SAFETY: openpty returned two fresh descriptors we now own.
            let (master, slave) = unsafe {
                (
                    OwnedFd::from_raw_fd(master_fd),
                    OwnedFd::from_raw_fd(slave_fd),
                )
            };
            command
                .stdin(Stdio::from(slave.try_clone().expect("clone slave")))
                .stderr(Stdio::from(slave.try_clone().expect("clone slave")));
            // SAFETY: between fork and exec only async-signal-safe calls run.
            unsafe {
                use std::os::unix::process::CommandExt;
                command.pre_exec(|| {
                    if libc::setsid() < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    if libc::ioctl(0, libc::TIOCSCTTY as _, 0) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
            let child = command.spawn().expect("spawn server");
            drop(slave);
            let master = std::fs::File::from(master);
            let mut reader = master.try_clone().expect("clone master");
            let (sender, receiver) = mpsc::channel();
            thread::spawn(move || {
                let mut buffer = [0_u8; 4096];
                while let Ok(read) = reader.read(&mut buffer) {
                    if read == 0 || sender.send(buffer[..read].to_vec()).is_err() {
                        break;
                    }
                }
            });
            pty = Some((master, receiver));
            return Self::wait(child, pty);
        }
        let child = command.spawn().expect("spawn server");
        Self::wait(child, pty)
    }

    fn wait(child: Child, pty: Option<(std::fs::File, mpsc::Receiver<Vec<u8>>)>) -> Self {
        let mut server = Self {
            child,
            port: 0,
            pty,
            seen: Vec::new(),
        };
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            assert!(
                Instant::now() < deadline,
                "server did not report its port; saw {:?}",
                String::from_utf8_lossy(&server.seen)
            );
            server.pump(Duration::from_millis(50));
            let text = String::from_utf8_lossy(&server.seen).into_owned();
            if let Some(port) = text
                .split("MCP server listening on 127.0.0.1:")
                .nth(1)
                .and_then(|rest| rest.split_whitespace().next())
                .and_then(|port| port.trim().parse::<u16>().ok())
            {
                server.port = port;
                return server;
            }
        }
    }

    fn pump(&mut self, wait: Duration) {
        if let Some((_, output)) = self.pty.as_ref() {
            if let Ok(chunk) = output.recv_timeout(wait) {
                self.seen.extend(chunk);
            }
            self.seen.extend(output.try_iter().flatten());
            return;
        }
        let mut buffer = [0_u8; 4096];
        if let Some(stderr) = self.child.stderr.as_mut()
            && let Ok(read) = stderr.read(&mut buffer)
        {
            self.seen.extend_from_slice(&buffer[..read]);
        }
    }

    fn wait_for(&mut self, needle: &str) {
        let deadline = Instant::now() + Duration::from_secs(60);
        while !String::from_utf8_lossy(&self.seen).contains(needle) {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for {needle:?}; saw {:?}",
                String::from_utf8_lossy(&self.seen)
            );
            self.pump(Duration::from_millis(50));
        }
    }

    fn send_keys(&mut self, keys: &str) {
        let (master, _) = self.pty.as_mut().expect("pty server");
        master.write_all(keys.as_bytes()).expect("write to pty");
        master.flush().expect("flush pty");
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn client() -> reqwest::blocking::Client {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let server = fs::read(certs_dir().join("server.pem")).expect("server certificate");
    reqwest::blocking::Client::builder()
        .tls_backend_rustls()
        .tls_certs_only([reqwest::Certificate::from_pem(&server).expect("pin server")])
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(120))
        .build()
        .expect("client")
}

fn register(http: &reqwest::blocking::Client, port: u16) -> String {
    let response = http
        .post(format!("https://127.0.0.1:{port}/oauth/register"))
        .header("Content-Type", "application/json")
        .body(format!(r#"{{"redirect_uris":["{REDIRECT}"]}}"#))
        .send()
        .expect("register");
    assert_eq!(response.status().as_u16(), 201);
    let body: serde_json::Value =
        serde_json::from_str(&response.text().expect("registration body")).expect("json");
    body["client_id"].as_str().expect("client id").to_owned()
}

/// Runs one browser authorization and returns the flow id on the page.
fn authorize(http: &reqwest::blocking::Client, port: u16, client_id: &str, state: &str) -> String {
    let response = http
        .get(format!(
            "https://127.0.0.1:{port}/mcp/oauth/authorize?response_type=code&client_id={client_id}&redirect_uri={REDIRECT}&state={state}&code_challenge={CHALLENGE}&code_challenge_method=S256"
        ))
        .send()
        .expect("authorize");
    let status = response.status().as_u16();
    let body = response.text().expect("page");
    assert_eq!(status, 200, "{body}");
    body.split("name=\"flow_id\" value=\"")
        .nth(1)
        .expect("flow id in the page")
        .split('"')
        .next()
        .expect("quoted flow id")
        .to_owned()
}

fn poll(http: &reqwest::blocking::Client, port: u16, flow_id: &str) -> reqwest::blocking::Response {
    http.get(format!(
        "https://127.0.0.1:{port}/mcp/oauth/authorize/poll?flow_id={flow_id}"
    ))
    .send()
    .expect("poll")
}

/// The handoff a granted approval posts, computed from the record on disk.
#[cfg(feature = "test-gate-key")]
fn post_approval(vault: &Vault, port: u16, flow_id: &str) -> reqwest::blocking::Response {
    post_approval_as(vault, port, flow_id, OsPresence::TouchId)
}

/// The handoff as a given method claims it: the server must refuse anything the
/// OS dialog cannot produce (S19-C1).
#[cfg(feature = "test-gate-key")]
fn post_approval_as(
    vault: &Vault,
    port: u16,
    flow_id: &str,
    method: OsPresence,
) -> reqwest::blocking::Response {
    let bytes = fs::read(vault.flow_path(flow_id)).expect("record");
    let record = OAuthPendingRecord::from_json(&bytes).expect("record parses");
    let flow = FlowId::parse(flow_id).expect("flow id");
    let verified = record
        .verify(&Vault::gate_key(), record.created_at(), Some(&flow))
        .expect("record verifies");
    let digest = verified.manifest_digest().as_hex();
    let mac = handoff_mac(&Vault::gate_key(), flow_id, &digest, method).expect("mac");
    client()
        .post(format!("https://127.0.0.1:{port}/mcp/oauth/approval"))
        .header("Content-Type", "application/json")
        .body(
            serde_json::json!({
                "flow_id": flow_id,
                "manifest_sha256": digest,
                "method": method.as_str(),
                "mac": mac,
            })
            .to_string(),
        )
        .send()
        .expect("approval post")
}

/// T-O4, T-O11 and T-O13 across a real restart: the flow survives, the separate
/// approval process is refused for availability (exit 5) without consuming it,
/// the MAC handoff approves it, and one redemption yields a token.
#[cfg(feature = "test-gate-key")]
#[test]
fn the_flow_survives_a_restart_and_needs_the_handoff_before_any_code() {
    let vault = Vault::init();
    let http = client();
    let flow_id = {
        let server = Server::start(&vault, false);
        let client_id = register(&http, server.port);
        let flow_id = authorize(&http, server.port, &client_id, "state-1");
        assert_eq!(poll(&http, server.port, &flow_id).status().as_u16(), 202);
        assert!(vault.flow_path(&flow_id).is_file());

        // T-O4: the approval command in a second process cannot present a
        // prompt here, so it exits 5 and leaves the flow alone.
        let output = vault.run(&["mcp", "oauth", "approve", "--flow", &flow_id, "--json"]);
        assert_eq!(
            output.status.code(),
            Some(5),
            "stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let body: serde_json::Value = serde_json::from_slice(&output.stdout).expect("json refusal");
        assert_eq!(body["error"], "approval_unavailable");
        assert_eq!(body["exit_code"], 5);
        assert!(
            vault.flow_path(&flow_id).is_file(),
            "the flow stays pending"
        );
        // The server's own map has no approval, so the poll still waits.
        assert_eq!(poll(&http, server.port, &flow_id).status().as_u16(), 202);
        flow_id
    };

    // T-O11: a genuinely separate process serves the approval after a restart.
    let server = Server::start(&vault, false);
    assert_eq!(poll(&http, server.port, &flow_id).status().as_u16(), 202);
    let approved = post_approval(&vault, server.port, &flow_id);
    assert_eq!(approved.status().as_u16(), 200, "{:?}", approved.text());

    let redirected = poll(&http, server.port, &flow_id);
    assert_eq!(redirected.status().as_u16(), 302);
    let location = redirected
        .headers()
        .get("Location")
        .and_then(|value| value.to_str().ok())
        .expect("redirect location")
        .to_owned();
    assert!(location.starts_with(REDIRECT), "{location}");
    assert!(location.contains("state=state-1"), "{location}");
    let code = location
        .split_once("code=")
        .and_then(|(_, rest)| rest.split('&').next())
        .expect("code")
        .to_owned();
    assert!(!vault.flow_path(&flow_id).exists(), "the flow is consumed");

    // T-O13: the code redeems only with the approved redirect and verifier.
    for body in [
        format!("grant_type=authorization_code&code={code}&code_verifier={VERIFIER}"),
        format!(
            "grant_type=authorization_code&code={code}&code_verifier={VERIFIER}&redirect_uri=http://localhost/other"
        ),
    ] {
        let response = http
            .post(format!("https://127.0.0.1:{}/mcp/oauth/token", server.port))
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(body)
            .send()
            .expect("token");
        assert_eq!(response.status().as_u16(), 400);
    }
    // The failed attempts consumed the code; a second poll is invalid_request.
    assert_eq!(poll(&http, server.port, &flow_id).status().as_u16(), 400);

    // A fresh flow redeems with the exact redirect and the original verifier.
    let client_id = register(&http, server.port);
    let flow_id = authorize(&http, server.port, &client_id, "state-2");
    assert_eq!(
        post_approval(&vault, server.port, &flow_id)
            .status()
            .as_u16(),
        200
    );
    let location = poll(&http, server.port, &flow_id)
        .headers()
        .get("Location")
        .and_then(|value| value.to_str().ok())
        .expect("redirect")
        .to_owned();
    let code = location
        .split_once("code=")
        .and_then(|(_, rest)| rest.split('&').next())
        .expect("code")
        .to_owned();
    let response = http
        .post(format!("https://127.0.0.1:{}/mcp/oauth/token", server.port))
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(format!(
            "grant_type=authorization_code&code={code}&code_verifier={VERIFIER}&redirect_uri={REDIRECT}"
        ))
        .send()
        .expect("token");
    assert_eq!(response.status().as_u16(), 200);
    let body: serde_json::Value =
        serde_json::from_str(&response.text().expect("token body")).expect("json");
    assert!(body["access_token"].as_str().is_some());
    assert!(body["refresh_token"].as_str().is_some());
}

/// S19-C1 at the wire: an approval post that names a method the OS dialog
/// cannot produce (`passphrase_tty`, a gate-off `none`) approves nothing — 403
/// `approval_unavailable`, the flow stays pending, no code exists — and a real
/// OS-dialog handoff still works afterwards.
#[cfg(feature = "test-gate-key")]
#[test]
fn an_approval_post_naming_a_non_os_method_issues_nothing() {
    let vault = Vault::init();
    let http = client();
    let server = Server::start(&vault, false);
    let client_id = register(&http, server.port);
    let flow_id = authorize(&http, server.port, &client_id, "state-1");

    let bytes = fs::read(vault.flow_path(&flow_id)).expect("record");
    let record = OAuthPendingRecord::from_json(&bytes).expect("record");
    let digest = record.manifest().expect("manifest").digest().as_hex();
    // An honestly computed MAC is not enough: the method is inside it, and the
    // server refuses the two methods a grant can never come from.
    let mac = handoff_mac(&Vault::gate_key(), &flow_id, &digest, OsPresence::TouchId).expect("mac");
    for method in ["passphrase_tty", "none"] {
        let response = http
            .post(format!(
                "https://127.0.0.1:{}/mcp/oauth/approval",
                server.port
            ))
            .header("Content-Type", "application/json")
            .body(
                serde_json::json!({
                    "flow_id": flow_id,
                    "manifest_sha256": digest,
                    "method": method,
                    "mac": mac,
                })
                .to_string(),
            )
            .send()
            .expect("approval post");
        assert_eq!(response.status().as_u16(), 403, "{method}");
        let body: serde_json::Value =
            serde_json::from_str(&response.text().expect("body")).expect("json");
        assert_eq!(body["error"], "approval_unavailable", "{method}");
        assert_eq!(
            poll(&http, server.port, &flow_id).status().as_u16(),
            202,
            "{method}: the flow stays pending"
        );
        assert!(vault.flow_path(&flow_id).is_file(), "{method}");
    }

    // The OS-dialog handoff is still the one that approves.
    assert_eq!(
        post_approval(&vault, server.port, &flow_id)
            .status()
            .as_u16(),
        200
    );
    assert_eq!(poll(&http, server.port, &flow_id).status().as_u16(), 302);
}

/// T-O7: answering `y` at the real TTY prompt authorizes nothing — the flow is
/// persisted, no code exists, and no token can be minted.
#[test]
fn a_tty_yes_persists_a_flow_but_authorizes_nothing() {
    let vault = Vault::init();
    let http = client();
    let mut server = Server::start(&vault, true);
    let port = server.port;
    let client_id = register(&http, port);

    // The authorize request blocks on the TTY answer, so it runs in a thread.
    let (sender, receiver) = mpsc::channel();
    let authorize_http = client();
    let authorize_client = client_id.clone();
    let worker = thread::spawn(move || {
        let flow_id = authorize(&authorize_http, port, &authorize_client, "state-pty");
        let _ = sender.send(flow_id);
    });

    server.wait_for("requests full tool access");
    server.send_keys("y\r");
    let flow_id = receiver
        .recv_timeout(Duration::from_secs(60))
        .expect("authorize answered");
    worker.join().expect("authorize thread");

    // The answer opened the browser flow and nothing more.
    assert!(vault.flow_path(&flow_id).is_file(), "the flow is persisted");
    assert_eq!(poll(&http, port, &flow_id).status().as_u16(), 202);
    let response = http
        .post(format!("https://127.0.0.1:{port}/mcp/oauth/token"))
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(format!(
            "grant_type=authorization_code&code={}&code_verifier={VERIFIER}&redirect_uri={REDIRECT}",
            "0".repeat(32)
        ))
        .send()
        .expect("token");
    assert_eq!(response.status().as_u16(), 400, "no code exists to redeem");
    let registry = vault.root.join("mcp-tokens.json");
    if let Ok(bytes) = fs::read(&registry) {
        let registry: serde_json::Value = serde_json::from_slice(&bytes).expect("registry");
        assert_eq!(
            registry["tokens"],
            serde_json::json!({}),
            "no OAuth token was minted"
        );
    }
}
