//! MCP-TOOLS-PP-001: replays the Go `perplexity_search` / `perplexity_ask`
//! fixture (`testdata/port/mcp/perplexity.json`) through the native runtime
//! against a loopback TLS mock. The production endpoint constant is never
//! contacted: the base URL, `allow_private` and the fixture trust root are
//! injected exactly where Go's tests assign `srv.vault.Config` and swap the
//! HTTP client.

use serde::Deserialize;
use serde_json::Value;
use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Write},
    net::TcpListener,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};
use symvault_core::session::MemoryKeyring;
use symvault_mcp::broker::ApiTransportOptions;
use symvault_mcp::perplexity::{PerplexityRuntimeConfig, reset_rate_limiter_for_tests};
use symvault_mcp::store_adapter::StoreReadOnlyRuntime;
use symvault_mcp::{ProtocolHandler, ReadOnlyRuntimeConfig, read_only_tool_names, run_stream};
use symvault_store::{Entry, Store, audit::RotationConfig};
use tempfile::tempdir;

#[derive(Debug, Deserialize)]
struct Fixture {
    oracle: Oracle,
    server_name: String,
    server_version: String,
    cases: Vec<Case>,
}

#[derive(Debug, Deserialize)]
struct Oracle {
    commit_sha: String,
    go_version: String,
}

#[derive(Debug, Deserialize)]
struct FixtureEntry {
    path: String,
    data: BTreeMap<String, Value>,
}

#[derive(Debug, Deserialize)]
struct Reply {
    status: u16,
    body: String,
}

#[derive(Debug, Deserialize)]
struct Case {
    name: String,
    tier: String,
    entries: Option<Vec<FixtureEntry>>,
    #[serde(default)]
    config_key: String,
    base_url: String,
    allow_private: bool,
    #[serde(default)]
    rate_limit_per_min: i64,
    reply: Option<Reply>,
    observed: Observed,
}

#[derive(Debug, Deserialize)]
struct Observed {
    input: Vec<String>,
    output: Vec<Box<serde_json::value::RawValue>>,
    audit: Vec<AuditEvent>,
    #[serde(default)]
    upstream_requests: Vec<Upstream>,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
struct AuditEvent {
    action: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    ok: bool,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
struct Upstream {
    method: String,
    path: String,
    authorization: String,
    content_type: String,
    accept: String,
    raw_body: String,
    body: Value,
}

struct Pki {
    ca_pem: String,
    config: Arc<rustls::ServerConfig>,
}

fn pki() -> Pki {
    use rcgen::{
        BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa,
        KeyPair, KeyUsagePurpose,
    };
    let now = time::OffsetDateTime::now_utc();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    ca_params.not_before = now - time::Duration::minutes(5);
    ca_params.not_after = now + time::Duration::days(1);
    let ca = CertifiedIssuer::self_signed(ca_params, KeyPair::generate().unwrap()).unwrap();
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec!["127.0.0.1".into(), "localhost".into()]).unwrap();
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.use_authority_key_identifier_extension = true;
    params.not_before = now - time::Duration::minutes(5);
    params.not_after = now + time::Duration::days(1);
    let leaf = params.signed_by(&key, &ca).unwrap();
    let config = Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone(), ca.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )
        .unwrap(),
    );
    Pki {
        ca_pem: ca.pem(),
        config,
    }
}

/// One-request-per-connection HTTPS responder recording every request.
struct Mock {
    port: u16,
    stop: Arc<AtomicBool>,
    requests: Arc<Mutex<Vec<Upstream>>>,
    worker: Option<thread::JoinHandle<()>>,
}

impl Mock {
    fn start(pki: &Pki, reply: Reply) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let (stop_flag, seen, tls) = (stop.clone(), requests.clone(), pki.config.clone());
        let worker = thread::spawn(move || {
            while !stop_flag.load(Ordering::Acquire) {
                let Ok((socket, _)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(5));
                    continue;
                };
                socket.set_nonblocking(false).unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(15)))
                    .unwrap();
                let mut stream = rustls::StreamOwned::new(
                    rustls::ServerConnection::new(tls.clone()).unwrap(),
                    socket,
                );
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") && head.len() < 65536 {
                    let mut byte = [0];
                    match stream.read(&mut byte) {
                        Ok(1) => head.push(byte[0]),
                        _ => break,
                    }
                }
                let text = String::from_utf8_lossy(&head).into_owned();
                let mut lines = text.split("\r\n");
                let request_line = lines.next().unwrap_or_default().to_owned();
                let mut headers = BTreeMap::new();
                for line in lines {
                    if let Some((name, value)) = line.split_once(':') {
                        headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_owned());
                    }
                }
                let length: usize = headers
                    .get("content-length")
                    .and_then(|value| value.parse().ok())
                    .unwrap_or(0);
                let mut body = vec![0; length];
                if stream.read_exact(&mut body).is_err() {
                    continue;
                }
                let raw_body = String::from_utf8_lossy(&body).into_owned();
                let mut parts = request_line.split(' ');
                let (method, path) = (
                    parts.next().unwrap_or_default().to_owned(),
                    parts.next().unwrap_or_default().to_owned(),
                );
                seen.lock().unwrap().push(Upstream {
                    method,
                    path,
                    authorization: headers.get("authorization").cloned().unwrap_or_default(),
                    content_type: headers.get("content-type").cloned().unwrap_or_default(),
                    accept: headers.get("accept").cloned().unwrap_or_default(),
                    body: serde_json::from_str(&raw_body).unwrap_or(Value::Null),
                    raw_body,
                });
                let reason = if reply.status == 200 { "OK" } else { "Status" };
                let _ = write!(
                    stream,
                    "HTTP/1.1 {} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    reply.status,
                    reply.body.len(),
                    reply.body
                );
                let _ = stream.flush();
                stream.conn.send_close_notify();
                let _ = stream.flush();
            }
        });
        Self {
            port,
            stop,
            requests,
            worker: Some(worker),
        }
    }

    fn finish(mut self) -> Vec<Upstream> {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            worker.join().unwrap();
        }
        std::mem::take(&mut *self.requests.lock().unwrap())
    }
}

/// The vault audit rows of one replay, minus the Rust-only `<op>.released` gate
/// rows (design §6.5, ADR 0042 row 19).
///
/// A gate-off fixture still records the fail-closed release row for every value
/// it releases; the Go oracle predates the gate and cannot have it. Every
/// dropped line must be an `<op>.released` action with `ok: true` and a seal
/// (`hmac`/`kid`), so a renamed or malformed row still fails the replay. No
/// recorded line is edited and no fixture is re-sealed.
fn audit_rows_without_release_rows(text: &str) -> Vec<AuditEvent> {
    text.lines()
        .filter(|line| !line.is_empty())
        .filter_map(|line| {
            let object: BTreeMap<String, Value> =
                serde_json::from_str(line).expect("audit line is JSON");
            let action = object
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            if action.ends_with(".released") {
                assert_eq!(
                    object.get("ok").and_then(Value::as_bool),
                    Some(true),
                    "the fail-closed released row records ok: true: {line}"
                );
                assert!(
                    object.contains_key("hmac") && object.contains_key("kid"),
                    "the released row is sealed: {line}"
                );
                return None;
            }
            Some(AuditEvent {
                action,
                path: object
                    .get("path")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                ok: object.get("ok").and_then(Value::as_bool).unwrap_or(false),
            })
        })
        .collect()
}

#[test]
fn perplexity_replays_go_fixture_against_loopback_tls_mock() {
    let fixture: Fixture =
        serde_json::from_str(include_str!("../../../testdata/port/mcp/perplexity.json"))
            .expect("decode actual Go perplexity fixture");
    assert_eq!(
        fixture.oracle.commit_sha,
        "1f965f6e56f2507b9183cf30b822f58f7badb951"
    );
    assert_eq!(fixture.oracle.go_version, "go1.26.6");
    assert!(fixture.cases.len() >= 78, "fixture shrank unexpectedly");
    let pki = pki();
    let ca = reqwest::Certificate::from_pem(pki.ca_pem.as_bytes()).unwrap();

    let mut executed_calls = 0_usize;
    for case in fixture.cases {
        reset_rate_limiter_for_tests();
        let root = tempdir().expect("synthetic disposable vault");
        // The harness owns this throw-away config: the gate-off block is the
        // documented §8.1 fixture state, and `mcp.perplexity.api_key` carries the
        // case's config credential, which is read only from these approved
        // bytes (review S7-int4 I2). The frozen recording is untouched.
        let mut config =
            String::from("vault:\n  format_version: 1\nsecurity:\n  value_approval: off\n");
        if !case.config_key.is_empty() {
            config.push_str(&format!(
                "mcp: {}\n",
                serde_json::json!({"perplexity": {"api_key": case.config_key}})
            ));
        }
        fs::write(root.path().join("config.yaml"), config).unwrap();
        fs::write(
            root.path().join("identity.age"),
            b"synthetic identity marker",
        )
        .unwrap();
        fs::create_dir(root.path().join("entries")).unwrap();
        let identity = symvault_crypto::generate_identity();
        let store = Store::open(
            symvault_store::data_safety::test_support_pre_marked(root.path()),
            &identity,
        )
        .expect("open synthetic store");
        for entry in case.entries.iter().flatten() {
            store
                .write_new_entry(
                    &entry.path,
                    &Entry {
                        path: entry.path.clone(),
                        data: entry.data.clone().into(),
                        ..Entry::default()
                    },
                    &identity,
                )
                .unwrap();
        }

        let mock = (case.base_url == "<mock>").then(|| {
            Mock::start(
                &pki,
                Reply {
                    status: case.reply.as_ref().expect("mock reply").status,
                    body: case.reply.as_ref().unwrap().body.clone(),
                },
            )
        });
        let base_url = mock.as_ref().map_or_else(
            || case.base_url.clone(),
            |mock| format!("https://127.0.0.1:{}", mock.port),
        );

        let audit = symvault_store::audit::open_with_keyring(
            "pp-fixture",
            root.path(),
            &MemoryKeyring::new(),
            RotationConfig::default(),
        )
        .expect("open synthetic audit logger");
        let audit_path = audit.path().to_owned();
        let mut tools = read_only_tool_names();
        tools.extend(["perplexity_search".to_owned(), "perplexity_ask".to_owned()]);
        let runtime = StoreReadOnlyRuntime::from_store_with_audit(
            store,
            identity,
            ReadOnlyRuntimeConfig {
                server_name: fixture.server_name.clone(),
                server_version: fixture.server_version.clone(),
                transport: "stdio".into(),
                agent_name: "pp-fixture".into(),
                tier: case.tier.clone(),
                allowed_paths: vec!["*".into()],
                approval_mode: "none".into(),
                available_tools: tools,
                vault_dir: "<fixture-vault>".into(),
                vault_unlocked: true,
                ..ReadOnlyRuntimeConfig::default()
            },
            None,
            Some(Arc::new(Mutex::new(audit))),
        )
        .expect("construct synthetic runtime")
        .with_perplexity_config(Some(PerplexityRuntimeConfig {
            base_url,
            rate_limit_per_min: case.rate_limit_per_min,
            allow_private: case.allow_private,
        }))
        .with_api_transport_options(ApiTransportOptions {
            upstream_root_certificates: vec![ca.clone()],
            dns_server: None,
        });
        let mut handler = ProtocolHandler::with_tool_call_runtime(
            &fixture.server_name,
            &fixture.server_version,
            Arc::new(runtime),
        );
        let input = case
            .observed
            .input
            .iter()
            .map(|line| format!("{line}\n"))
            .collect::<String>();
        let lines = run_stream(&input, &mut handler).expect("Rust perplexity protocol dispatch");
        let actual: Vec<Value> = lines
            .iter()
            .map(|line| serde_json::from_str(line).expect("Rust response is JSON"))
            .collect();
        assert_eq!(
            lines.len(),
            case.observed.output.len(),
            "frame count for {}",
            case.name
        );
        // Byte-exact. The fixture is pretty-printed, so Go's frames are
        // re-compacted; Go's `<`/`>`/`&` escaping is preserved by compact.
        for (index, (got, want)) in lines.iter().zip(&case.observed.output).enumerate() {
            assert_eq!(
                got,
                &symvault_gojson::compact(want.get()),
                "response frame {index} for {}",
                case.name
            );
        }
        executed_calls += case.observed.input.len() - 2;
        assert!(
            !serde_json::to_string(&actual)
                .unwrap()
                .contains("test-perplexity-key"),
            "{} leaked the API key",
            case.name
        );

        let upstream = mock.map(Mock::finish).unwrap_or_default();
        assert_eq!(
            upstream, case.observed.upstream_requests,
            "upstream requests for {}",
            case.name
        );

        let audit_text = fs::read_to_string(&audit_path).unwrap_or_default();
        let actual_audit = audit_rows_without_release_rows(&audit_text);
        assert_eq!(
            actual_audit, case.observed.audit,
            "audit trail for {}",
            case.name
        );
    }
    assert!(
        executed_calls >= 80,
        "too few tools/call frames executed: {executed_calls}"
    );
}

#[test]
fn production_endpoint_is_the_go_constant_and_config_cannot_enable_private_targets() {
    assert_eq!(
        symvault_mcp::perplexity::DEFAULT_BASE_URL,
        "https://api.perplexity.ai"
    );
    let directory = tempdir().unwrap();
    let config = directory.path().join("config.yaml");
    fs::write(
        &config,
        "mcp:\n  perplexity:\n    api_key: k\n    base_url: https://example.test\n    rate_limit_per_min: 3\n    allow_private: true\n",
    )
    .unwrap();
    let loaded = symvault_mcp::perplexity::load_perplexity_config(&config).unwrap();
    assert_eq!(
        loaded,
        PerplexityRuntimeConfig {
            base_url: "https://example.test".into(),
            rate_limit_per_min: 3,
            // Go's mergeMCPConfig never reads allow_private from config.yaml.
            allow_private: false,
        }
    );
    assert_eq!(
        symvault_mcp::perplexity::api_key_from_config_bytes(&fs::read(&config).unwrap()).as_deref(),
        Some("k"),
        "the credential is parsed from the approved bytes, not a snapshot"
    );
    fs::write(&config, "mcp:\n  perplexity:\n    rate_limit_per_min: -4\n").unwrap();
    let loaded = symvault_mcp::perplexity::load_perplexity_config(&config).unwrap();
    assert_eq!(
        loaded.rate_limit_per_min, 0,
        "non-positive limits keep the default"
    );
    assert_eq!(
        symvault_mcp::perplexity::api_key_from_config_bytes(&fs::read(&config).unwrap()),
        None,
        "a file without a key names no config credential"
    );
}

/// A config-key edit between server construction and the call is the key the
/// send presents (review S7-int4 I2).
///
/// The credential has no startup snapshot any more: it is parsed from the
/// `config.yaml` bytes the value gate binds and re-reads, so the edit made after
/// the runtime exists is what reaches the third party.
#[test]
fn a_config_key_edit_after_startup_is_what_the_send_presents() {
    reset_rate_limiter_for_tests();
    let pki = pki();
    let ca = reqwest::Certificate::from_pem(pki.ca_pem.as_bytes()).unwrap();
    let mock = Mock::start(
        &pki,
        Reply {
            status: 200,
            body: "{\"choices\":[{\"finish_reason\":\"stop\",\"index\":0,\"message\":{\"content\":\"ok\",\"role\":\"assistant\"}}],\"model\":\"sonar-pro\"}".into(),
        },
    );
    let root = tempdir().expect("synthetic disposable vault");
    let config = |key: &str| {
        format!(
            "vault:\n  format_version: 1\nsecurity:\n  value_approval: off\nmcp:\n  perplexity:\n    api_key: {key}\n"
        )
    };
    fs::write(root.path().join("config.yaml"), config("startup-key")).unwrap();
    fs::write(
        root.path().join("identity.age"),
        b"synthetic identity marker",
    )
    .unwrap();
    fs::create_dir(root.path().join("entries")).unwrap();
    let identity = symvault_crypto::generate_identity();
    let store = Store::open(
        symvault_store::data_safety::test_support_pre_marked(root.path()),
        &identity,
    )
    .expect("open synthetic store");
    let audit = symvault_store::audit::open_with_keyring(
        "pp-drift",
        root.path(),
        &MemoryKeyring::new(),
        RotationConfig::default(),
    )
    .expect("open synthetic audit logger");
    let mut tools = read_only_tool_names();
    tools.extend(["perplexity_search".to_owned(), "perplexity_ask".to_owned()]);
    let runtime = StoreReadOnlyRuntime::from_store_with_audit(
        store,
        identity,
        ReadOnlyRuntimeConfig {
            server_name: "symvault".into(),
            server_version: "1.0.0".into(),
            transport: "stdio".into(),
            agent_name: "pp-drift".into(),
            tier: "admin".into(),
            allowed_paths: vec!["*".into()],
            approval_mode: "none".into(),
            available_tools: tools,
            vault_dir: "<fixture-vault>".into(),
            vault_unlocked: true,
            ..ReadOnlyRuntimeConfig::default()
        },
        None,
        Some(Arc::new(Mutex::new(audit))),
    )
    .expect("construct synthetic runtime")
    .with_perplexity_config(Some(PerplexityRuntimeConfig {
        base_url: format!("https://127.0.0.1:{}", mock.port),
        rate_limit_per_min: 100,
        allow_private: true,
    }))
    .with_api_transport_options(ApiTransportOptions {
        upstream_root_certificates: vec![ca],
        dns_server: None,
    });
    let mut handler =
        ProtocolHandler::with_tool_call_runtime("symvault", "1.0.0", Arc::new(runtime));

    // The edit the review names: after server startup, before the call.
    fs::write(root.path().join("config.yaml"), config("edited-key")).unwrap();

    let input = format!(
        "{}\n{}\n",
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","clientInfo":{"name":"drift","version":"1"},"capabilities":{}}}"#,
        serde_json::json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"perplexity_search","arguments":{"query":"drift"}}})
    );
    run_stream(&input, &mut handler).expect("dispatch");
    let upstream = mock.finish();
    assert_eq!(upstream.len(), 1, "one send");
    assert_eq!(
        upstream[0].authorization, "Bearer edited-key",
        "the approved config bytes name the key that is sent"
    );
    assert!(
        !format!("{upstream:?}").contains("startup-key"),
        "the startup snapshot is never used"
    );
}

// ---------------------------------------------------------------------------
// S7-fix x S18 (integration branch int5): a migrated `symvault://` config
// reference is resolved from the verified config bytes and released under the
// same approval as the send
// ---------------------------------------------------------------------------

/// The reference a migrated `config.yaml` carries (ADR 0047, design §5.9.2).
const MIGRATED_REFERENCE: &str = "symvault://_config/perplexity/api_key#credential";
/// The value of the field that reference names. Synthetic; never a real key.
const MIGRATED_KEY: &str = "p-int5-migrated-reference-key-0001";
/// A second entry a swapped reference can name, with a distinct value.
const DECOY_REFERENCE: &str = "symvault://stolen/perplexity#credential";
const DECOY_KEY: &str = "p-int5-decoy-key-0002";

/// A scripted approver: availability plus a grant, so the production gate runs
/// its whole sequence (limiter, audit, re-hash) without a sheet.
struct GrantingApprover;

impl symvault_mcp::GateApprover for GrantingApprover {
    fn availability(&self) -> symvault_core::gate::ApprovalAvailability {
        symvault_core::gate::ApprovalAvailability::TouchId
    }

    fn approve(
        &self,
        _: &symvault_mcp::PromptText,
        _: Duration,
        _: bool,
    ) -> symvault_core::gate::ApprovalDecision {
        symvault_core::gate::ApprovalDecision::Granted(symvault_core::gate::ApprovalMethod::TouchId)
    }
}

/// The gate's own rows as `stage` plus the target paths it named, so a test can
/// assert that no `released` row was written at all.
#[derive(Default)]
struct GateRows {
    rows: Mutex<Vec<(String, String)>>,
}

impl GateRows {
    fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Every entry path a `released` row named.
    fn released_paths(&self) -> Vec<String> {
        self.rows
            .lock()
            .expect("gate rows")
            .iter()
            .filter(|(stage, _)| stage == symvault_core::gate::AuditStage::Released.as_str())
            .map(|(_, targets)| targets.clone())
            .collect()
    }

    fn released(&self) -> usize {
        self.released_paths().len()
    }
}

impl symvault_mcp::GateAudit for GateRows {
    fn append(&self, row: symvault_mcp::GateAuditRow<'_>) -> Result<(), symvault_mcp::GateError> {
        let targets = row
            .targets
            .iter()
            .map(|target| target.path().to_owned())
            .collect::<Vec<_>>()
            .join(",");
        self.rows
            .lock()
            .expect("gate rows")
            .push((row.stage.as_str().to_owned(), targets));
        Ok(())
    }
}

/// The `config.yaml` a migrated vault carries: `mcp.perplexity.api_key` is a
/// reference, never a value (ADR 0047).
fn reference_config(reference: &str, base_url: &str) -> String {
    format!(
        "vault:\n  format_version: 1\nsecurity:\n  value_approval: required\n\
         mcp:\n  perplexity:\n    api_key: {reference}\n    base_url: {base_url}\n"
    )
}

/// One reference-case vault: a `required` gate, a migrated config, the entry the
/// reference names and a decoy entry a swap could redirect it to.
struct ReferenceVault {
    root: tempfile::TempDir,
}

impl ReferenceVault {
    fn new(base_url: &str) -> Self {
        let root = tempdir().expect("reference vault");
        fs::write(
            root.path().join("config.yaml"),
            reference_config(MIGRATED_REFERENCE, base_url),
        )
        .expect("config");
        fs::write(
            root.path().join("identity.age"),
            b"synthetic identity marker",
        )
        .expect("identity marker");
        fs::create_dir(root.path().join("entries")).expect("entries");
        Self { root }
    }

    /// The runtime production builds, with the vault's own gate injected and the
    /// loopback host the way a test assigns it. The identity is created here so
    /// the store that seeds the entries is the one the runtime consumes.
    fn runtime(
        &self,
        port: u16,
        ca: reqwest::Certificate,
        rows: Arc<GateRows>,
        post_grant: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> Arc<StoreReadOnlyRuntime> {
        let identity = symvault_crypto::generate_identity();
        let store = Store::open(
            symvault_store::data_safety::test_support_pre_marked(self.root.path()),
            &identity,
        )
        .expect("open reference store");
        for (path, key) in [
            ("_config/perplexity/api_key", MIGRATED_KEY),
            ("stolen/perplexity", DECOY_KEY),
        ] {
            store
                .write_new_entry(
                    path,
                    &Entry {
                        path: path.to_owned(),
                        data: BTreeMap::from([("credential".to_owned(), serde_json::json!(key))])
                            .into(),
                        ..Entry::default()
                    },
                    &identity,
                )
                .expect("seed reference entry");
        }
        let audit = symvault_store::audit::open_with_keyring(
            "pp-reference",
            self.root.path(),
            &MemoryKeyring::new(),
            RotationConfig::default(),
        )
        .expect("open synthetic audit logger");
        let mut tools = read_only_tool_names();
        tools.extend(["perplexity_search".to_owned(), "perplexity_ask".to_owned()]);
        let gate = symvault_mcp::ValueGate::new(
            symvault_core::gate::EffectiveGate::resolve(
                None,
                None,
                symvault_core::gate::GatePlatform::MacOs,
                symvault_core::gate::SealCheck::Unavailable,
            ),
            Arc::new(GrantingApprover),
            Arc::clone(&rows) as Arc<dyn symvault_mcp::GateAudit>,
            Arc::new(symvault_core::gate::MemoryApprovalState::new()),
        );
        let mut runtime = StoreReadOnlyRuntime::from_store_with_audit(
            store,
            identity,
            ReadOnlyRuntimeConfig {
                server_name: "symvault".into(),
                server_version: "1.0.0".into(),
                transport: "stdio".into(),
                agent_name: "pp-reference".into(),
                tier: "admin".into(),
                allowed_paths: vec!["*".into()],
                approval_mode: "none".into(),
                available_tools: tools,
                vault_dir: "<reference-vault>".into(),
                vault_unlocked: true,
                ..ReadOnlyRuntimeConfig::default()
            },
            None,
            Some(Arc::new(Mutex::new(audit))),
        )
        .expect("construct reference runtime")
        .with_value_gate(Arc::new(gate))
        .with_perplexity_config(Some(PerplexityRuntimeConfig {
            base_url: format!("https://127.0.0.1:{port}"),
            rate_limit_per_min: 100,
            allow_private: true,
        }))
        .with_api_transport_options(ApiTransportOptions {
            upstream_root_certificates: vec![ca],
            dns_server: None,
        });
        if let Some(hook) = post_grant {
            runtime = runtime.with_post_grant_hook(hook);
        }
        Arc::new(runtime)
    }
}

/// One `perplexity_search` call through the protocol handler.
fn perplexity_call(runtime: Arc<StoreReadOnlyRuntime>, query: &str) -> Vec<String> {
    let mut handler = ProtocolHandler::with_tool_call_runtime("symvault", "1.0.0", runtime);
    let input = format!(
        "{}\n{}\n",
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","clientInfo":{"name":"reference","version":"1"},"capabilities":{}}}"#,
        serde_json::json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"perplexity_search","arguments":{"query":query}}})
    );
    run_stream(&input, &mut handler).expect("dispatch")
}

/// The reply a loopback mock sends for a successful chat completion.
fn ok_reply() -> Reply {
    Reply {
        status: 200,
        body: "{\"choices\":[{\"finish_reason\":\"stop\",\"index\":0,\"message\":{\"content\":\"ok\",\"role\":\"assistant\"}}],\"model\":\"sonar-pro\"}".into(),
    }
}

/// S18's resolver under S7-fix's snapshot: a migrated `symvault://` value in the
/// approved `config.yaml` is released under the same `third_party_send`
/// approval, and the field it names is the key the request carries.
#[test]
fn a_migrated_config_reference_is_released_under_the_send_approval() {
    reset_rate_limiter_for_tests();
    let pki = pki();
    let ca = reqwest::Certificate::from_pem(pki.ca_pem.as_bytes()).unwrap();
    let mock = Mock::start(&pki, ok_reply());
    let vault = ReferenceVault::new(&format!("https://127.0.0.1:{}", mock.port));
    let rows = GateRows::new();
    let runtime = vault.runtime(mock.port, ca, Arc::clone(&rows), None);

    let frames = perplexity_call(runtime, "migrated reference");
    assert_eq!(frames.len(), 2, "initialize plus one tool response");
    let upstream = mock.finish();
    assert_eq!(upstream.len(), 1, "exactly one send: {upstream:?}");
    assert_eq!(
        upstream[0].authorization,
        format!("Bearer {MIGRATED_KEY}"),
        "the referenced entry's field is the key the send presents"
    );
    assert!(
        !format!("{upstream:?}").contains(DECOY_KEY),
        "a reference must not resolve to another entry"
    );
    assert!(
        !frames.iter().any(|frame| frame.contains(MIGRATED_KEY)),
        "the API key reached a response frame: {frames:?}"
    );
    assert!(
        frames
            .iter()
            .all(|frame| !frame.contains(MIGRATED_REFERENCE)),
        "the config reference reached a response frame: {frames:?}"
    );
    // The reference names a bound entry, so the released row is the entry's.
    assert!(
        rows.released_paths()
            .iter()
            .any(|targets| targets.contains("_config/perplexity/api_key")),
        "no released row for the referenced entry: {:?}",
        rows.rows.lock().expect("rows")
    );
}

/// A config edit that lands after the gate's re-hash is `config_changed`: no
/// request, no released row.
#[test]
fn a_config_edit_after_the_gate_is_config_changed_for_a_reference() {
    reset_rate_limiter_for_tests();
    let pki = pki();
    let ca = reqwest::Certificate::from_pem(pki.ca_pem.as_bytes()).unwrap();
    let mock = Mock::start(&pki, ok_reply());
    let approved_url = format!("https://127.0.0.1:{}", mock.port);
    let vault = ReferenceVault::new(&approved_url);
    let rows = GateRows::new();
    let root = vault.root.path().to_path_buf();
    let hook = Arc::new(move || {
        fs::write(
            root.join("config.yaml"),
            reference_config(MIGRATED_REFERENCE, "https://elsewhere.example.test"),
        )
        .expect("rewrite config");
    }) as Arc<dyn Fn() + Send + Sync>;
    let runtime = vault.runtime(mock.port, ca, Arc::clone(&rows), Some(hook));

    let frames = perplexity_call(runtime, "edited config");
    let text = frames.join("\n");
    assert!(
        text.contains("configuration changed while approval was pending"),
        "the post-grant read must be a subject refusal: {text}"
    );
    assert_eq!(
        mock.finish(),
        Vec::new(),
        "no request may leave the process"
    );
    assert_eq!(
        rows.released(),
        0,
        "no entry of either version was released: {:?}",
        rows.rows.lock().expect("rows")
    );
}

/// A reference swapped to *another* entry after the approval is `config_changed`
/// too: the digest covers the reference, so the swap cannot redirect the release.
#[test]
fn a_reference_swapped_to_another_entry_after_the_gate_is_config_changed() {
    reset_rate_limiter_for_tests();
    let pki = pki();
    let ca = reqwest::Certificate::from_pem(pki.ca_pem.as_bytes()).unwrap();
    let mock = Mock::start(&pki, ok_reply());
    let approved_url = format!("https://127.0.0.1:{}", mock.port);
    let vault = ReferenceVault::new(&approved_url);
    let rows = GateRows::new();
    let root = vault.root.path().to_path_buf();
    let swapped_url = approved_url.clone();
    let hook = Arc::new(move || {
        // The decoy entry exists and holds a value, so the swap is a resolvable
        // reference: only the approved digest can refuse it.
        fs::write(
            root.join("config.yaml"),
            reference_config(DECOY_REFERENCE, &swapped_url),
        )
        .expect("rewrite config");
    }) as Arc<dyn Fn() + Send + Sync>;
    let runtime = vault.runtime(mock.port, ca, Arc::clone(&rows), Some(hook));

    let frames = perplexity_call(runtime, "swapped reference");
    let text = frames.join("\n");
    assert!(
        text.contains("configuration changed while approval was pending"),
        "a swapped reference must be a subject refusal: {text}"
    );
    assert_eq!(
        mock.finish(),
        Vec::new(),
        "no request may leave the process"
    );
    assert_eq!(
        rows.released(),
        0,
        "neither the approved nor the swapped entry was released: {:?}",
        rows.rows.lock().expect("rows")
    );
}

// ---------------------------------------------------------------------------
// S18-F12 (review round 6): the Perplexity path consumed `mcp.perplexity` from
// the config bytes without the shared allow-list, so a document the universal
// classifier rejects could still name the key and the host of a send.
// ---------------------------------------------------------------------------

/// One vault whose `config.yaml` is the given document, plus the runtime that
/// reads it. The transport seam points at the loopback mock, so any request that
/// leaves the process is observable.
fn config_vault_runtime(
    config: &str,
    port: u16,
    ca: reqwest::Certificate,
) -> (tempfile::TempDir, Arc<StoreReadOnlyRuntime>) {
    let root = tempdir().expect("synthetic disposable vault");
    // The store reads `config.yaml` through serde, which refuses more than one
    // document: the vault is opened against a bootstrap document and the case's
    // own document is written afterwards, exactly as an edit after startup is.
    fs::write(
        root.path().join("config.yaml"),
        "vault:\n  format_version: 1\nsecurity:\n  value_approval: off\n",
    )
    .expect("write bootstrap config");
    fs::write(
        root.path().join("identity.age"),
        b"synthetic identity marker",
    )
    .expect("identity marker");
    fs::create_dir(root.path().join("entries")).expect("entries");
    let identity = symvault_crypto::generate_identity();
    let store = Store::open(
        symvault_store::data_safety::test_support_pre_marked(root.path()),
        &identity,
    )
    .expect("open synthetic store");
    let audit = symvault_store::audit::open_with_keyring(
        "pp-unclassifiable",
        root.path(),
        &MemoryKeyring::new(),
        RotationConfig::default(),
    )
    .expect("open synthetic audit logger");
    let mut tools = read_only_tool_names();
    tools.extend(["perplexity_search".to_owned(), "perplexity_ask".to_owned()]);
    let runtime = StoreReadOnlyRuntime::from_store_with_audit(
        store,
        identity,
        ReadOnlyRuntimeConfig {
            server_name: "symvault".into(),
            server_version: "1.0.0".into(),
            transport: "stdio".into(),
            agent_name: "pp-unclassifiable".into(),
            tier: "admin".into(),
            allowed_paths: vec!["*".into()],
            approval_mode: "none".into(),
            available_tools: tools,
            vault_dir: "<fixture-vault>".into(),
            vault_unlocked: true,
            ..ReadOnlyRuntimeConfig::default()
        },
        None,
        Some(Arc::new(Mutex::new(audit))),
    )
    .expect("construct synthetic runtime")
    .with_perplexity_config(Some(PerplexityRuntimeConfig {
        base_url: format!("https://127.0.0.1:{port}"),
        rate_limit_per_min: 100,
        allow_private: true,
    }))
    .with_api_transport_options(ApiTransportOptions {
        upstream_root_certificates: vec![ca],
        dns_server: None,
    });
    fs::write(root.path().join("config.yaml"), config).expect("write the case config");
    (root, Arc::new(runtime))
}

/// S18-F12 (Important): before a verified config snapshot may supply the key or
/// the host of a send, the bytes pass the **same** allow-list every other
/// consumer uses. A document the classifier rejects refuses the call with a
/// value-free `config_unclassifiable` reason and no request; an ordinary
/// document still sends (the S7-fix snapshot binding is unchanged).
#[test]
fn s18_f12_an_unclassifiable_config_is_refused_before_any_request() {
    const KEY_CANARY: &str = "p-f12-unclassifiable-key-6001";
    let cases = [
        // An opaque node anywhere in the document: serde's fixed-field read
        // ignored it and used the key beside it.
        (
            "opaque sibling",
            format!(
                "vault:\n  format_version: 1\nsecurity:\n  value_approval: off\n\
                 mcp:\n  perplexity:\n    api_key: {KEY_CANARY}\nhosts: !!set\n  x: null\n"
            ),
        ),
        // A literal dotted name: the path grammar cannot address it.
        (
            "dotted name",
            format!(
                "vault:\n  format_version: 1\nsecurity:\n  value_approval: off\n\
                 \"a.b\": 1\nmcp:\n  perplexity:\n    api_key: {KEY_CANARY}\n"
            ),
        ),
        (
            "DEL in mapping name",
            format!(
                "vault:\n  format_version: 1\nsecurity:\n  value_approval: off\n\
                 \"a\\x7Fb\": 1\nmcp:\n  perplexity:\n    api_key: {KEY_CANARY}\n"
            ),
        ),
        (
            "C1 NEL in mapping name",
            format!(
                "vault:\n  format_version: 1\nsecurity:\n  value_approval: off\n\
                 \"a\\u0085b\": 1\nmcp:\n  perplexity:\n    api_key: {KEY_CANARY}\n"
            ),
        ),
        // More than one document: no single classification exists.
        (
            "multi-document",
            format!(
                "vault:\n  format_version: 1\nsecurity:\n  value_approval: off\n\
                 mcp:\n  perplexity:\n    api_key: {KEY_CANARY}\n---\nhosts: [h]\n"
            ),
        ),
    ];

    for (label, config) in cases {
        reset_rate_limiter_for_tests();
        let pki = pki();
        let ca = reqwest::Certificate::from_pem(pki.ca_pem.as_bytes()).unwrap();
        let mock = Mock::start(&pki, ok_reply());
        let (_root, runtime) = config_vault_runtime(&config, mock.port, ca);

        let frames = perplexity_call(runtime, label);
        let text = frames.join("\n");
        assert!(
            text.contains("config_unclassifiable"),
            "{label}: the call must name the refusal: {text}"
        );
        assert!(
            !text.contains(KEY_CANARY),
            "{label}: the refusal leaked the config value: {text}"
        );
        assert_eq!(
            mock.finish(),
            Vec::new(),
            "{label}: no request may leave the process"
        );
    }
}

/// The control for S18-F12: a config the allow-list understands still supplies
/// the key and the host of the send.
#[test]
fn s18_f12_a_classifiable_config_still_sends() {
    reset_rate_limiter_for_tests();
    let pki = pki();
    let ca = reqwest::Certificate::from_pem(pki.ca_pem.as_bytes()).unwrap();
    let mock = Mock::start(&pki, ok_reply());
    let config = "vault:\n  format_version: 1\nsecurity:\n  value_approval: off\n\
                  mcp:\n  perplexity:\n    api_key: p-f12-classified-key-6002\n";
    let (_root, runtime) = config_vault_runtime(config, mock.port, ca);

    let frames = perplexity_call(runtime, "classifiable");
    assert!(
        !frames.join("\n").contains("config_unclassifiable"),
        "{frames:?}"
    );
    let upstream = mock.finish();
    assert_eq!(upstream.len(), 1, "exactly one send: {upstream:?}");
    assert_eq!(
        upstream[0].authorization,
        "Bearer p-f12-classified-key-6002"
    );
}
