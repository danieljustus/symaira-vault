//! MCP `set_auth_method` (Go `internal/mcp/server/tools_auth.go`
//! `handleSetAuthMethod`) over fake Touch ID and a fake session/keychain
//! backend. The Go-oracle byte comparison for the states reachable without a
//! real Touch ID prompt lives in `crates/symvault-cli/tests/mcp_set_auth_method_differential.rs`.

use serde_json::{Value, json};
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use symvault_core::config::ValueApproval;
use symvault_core::gate::{
    ApprovalAvailability, ApprovalDecision, ApprovalMethod, EffectiveGate, GateApprover, GateAudit,
    GateAuditRow, GateError, GatePlatform, MemoryApprovalState, PromptText, RefusalClass,
    SealCheck, ValueGate,
};
use symvault_core::platform::{PlatformError, PlatformErrorKind, TouchId};
use symvault_core::session::MemoryKeyring;
use symvault_crypto::generate_identity;
use symvault_mcp::authguard::AuthMethodBackend;
use symvault_mcp::{
    ProtocolHandler, ReadOnlyRuntimeConfig, StoreReadOnlyRuntime, read_only_tool_names, run_stream,
};
use symvault_store::{Store, audit::RotationConfig};
use tempfile::TempDir;
use zeroize::Zeroizing;

struct FakeTouchId {
    available: bool,
    outcome: Result<(), PlatformErrorKind>,
    prompts: AtomicUsize,
    reasons: Mutex<Vec<String>>,
    /// Runs inside `authenticate`, i.e. after the gate granted the manifest and
    /// before `set_auth_method` writes — the window the commit check covers.
    between: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl FakeTouchId {
    fn new(available: bool, outcome: Result<(), PlatformErrorKind>) -> Arc<Self> {
        Arc::new(Self {
            available,
            outcome,
            prompts: AtomicUsize::new(0),
            reasons: Mutex::new(Vec::new()),
            between: None,
        })
    }

    /// A fake whose challenge writes something else first (a concurrent editor).
    fn with_between(available: bool, between: Arc<dyn Fn() + Send + Sync>) -> Arc<Self> {
        Arc::new(Self {
            available,
            outcome: Ok(()),
            prompts: AtomicUsize::new(0),
            reasons: Mutex::new(Vec::new()),
            between: Some(between),
        })
    }
}

impl TouchId for FakeTouchId {
    fn is_available(&self) -> bool {
        self.available
    }
    fn authenticate(&self, reason: &str, _: Duration) -> Result<(), PlatformError> {
        self.prompts.fetch_add(1, Ordering::SeqCst);
        self.reasons.lock().unwrap().push(reason.to_owned());
        if let Some(between) = &self.between {
            between();
        }
        self.outcome.map_err(|kind| PlatformError {
            kind,
            message: "adapter detail must not reach the agent".into(),
        })
    }
}

#[derive(Default)]
struct FakeBackend {
    available: bool,
    session: Option<Vec<u8>>,
    clear_error: Option<String>,
    saved: Mutex<Vec<(String, Vec<u8>)>>,
    cleared: AtomicUsize,
}

impl AuthMethodBackend for FakeBackend {
    fn biometric_available(&self) -> bool {
        self.available
    }
    fn load_session_passphrase(&self, _vault_dir: &str) -> Option<Zeroizing<Vec<u8>>> {
        self.session.clone().map(Zeroizing::new)
    }
    fn save_biometric_passphrase(&self, vault_dir: &Path, passphrase: &[u8]) -> Result<(), String> {
        self.saved.lock().unwrap().push((
            vault_dir.to_string_lossy().into_owned(),
            passphrase.to_vec(),
        ));
        Ok(())
    }
    fn clear_biometric_passphrase(&self, _vault_dir: &Path) -> Result<(), String> {
        self.cleared.fetch_add(1, Ordering::SeqCst);
        self.clear_error.clone().map_or(Ok(()), Err)
    }
}

/// What the fixture installs behind `set_auth_method`.
///
/// `None` is the S4 production default (no approval route in an MCP process);
/// every variant refuses before a Keychain or config write.
#[derive(Clone)]
enum GateSetup {
    /// No gate installed: every `auth_change` is `approval_unavailable`.
    None,
    /// A vault whose config says `value_approval: off`: no prompt.
    Off,
    /// A required vault whose prompt grants, optionally running `between` while
    /// the sheet is open (a concurrent writer).
    Grant(Option<Arc<dyn Fn() + Send + Sync>>),
    /// A required vault whose prompt is denied.
    Deny,
}

impl GateSetup {
    fn gate(&self) -> Option<Arc<ValueGate>> {
        let (policy, approver): (EffectiveGate, Arc<dyn GateApprover>) = match self {
            Self::None => return None,
            Self::Off => (
                EffectiveGate::resolve(
                    Some(ValueApproval::Off),
                    None,
                    GatePlatform::MacOs,
                    SealCheck::Unavailable,
                ),
                Arc::new(ScriptedApprover::default()),
            ),
            Self::Grant(between) => (
                EffectiveGate::resolve(None, None, GatePlatform::MacOs, SealCheck::Unavailable),
                Arc::new(ScriptedApprover {
                    decision: ApprovalDecision::Granted(ApprovalMethod::TouchId),
                    between: between.clone(),
                }),
            ),
            Self::Deny => (
                EffectiveGate::resolve(None, None, GatePlatform::MacOs, SealCheck::Unavailable),
                Arc::new(ScriptedApprover {
                    decision: ApprovalDecision::Refused(RefusalClass::Denied),
                    between: None,
                }),
            ),
        };
        Some(Arc::new(ValueGate::new(
            policy,
            approver,
            Arc::new(GateLog::default()),
            Arc::new(MemoryApprovalState::new()),
        )))
    }
}

/// A scripted approver: never a real sheet.
struct ScriptedApprover {
    decision: ApprovalDecision,
    between: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl Default for ScriptedApprover {
    fn default() -> Self {
        Self {
            decision: ApprovalDecision::Granted(ApprovalMethod::TouchId),
            between: None,
        }
    }
}

impl GateApprover for ScriptedApprover {
    fn availability(&self) -> ApprovalAvailability {
        ApprovalAvailability::TouchId
    }

    fn approve(&self, _: &PromptText, _: Duration, _: bool) -> ApprovalDecision {
        if let Some(between) = &self.between {
            between();
        }
        self.decision
    }
}

/// Accepts every row: the gate's fail-closed behaviour is covered in
/// `symvault-core`.
#[derive(Default)]
struct GateLog {
    rows: Mutex<Vec<String>>,
}

impl GateAudit for GateLog {
    fn append(&self, row: GateAuditRow<'_>) -> Result<(), GateError> {
        self.rows.lock().expect("lock").push(format!(
            "{}:{}",
            row.operation.as_str(),
            row.stage.as_str()
        ));
        Ok(())
    }
}

struct Fixture {
    root: TempDir,
    handler: ProtocolHandler,
    audit: symvault_mcp::SharedAuditLogger,
}

fn fixture(
    can_manage_config: bool,
    touch_id: Option<Arc<FakeTouchId>>,
    backend: Option<Arc<FakeBackend>>,
) -> Fixture {
    fixture_with_gate(can_manage_config, touch_id, backend, GateSetup::None)
}

fn fixture_with_gate(
    can_manage_config: bool,
    touch_id: Option<Arc<FakeTouchId>>,
    backend: Option<Arc<FakeBackend>>,
    gate: GateSetup,
) -> Fixture {
    let root = tempfile::tempdir().expect("synthetic vault");
    // The runtime resolves its default gate from this file when it opens.
    // Linux keeps an absent gate `off` (design D7), so the fixture declares
    // `required` there to match the macOS default every case is written for.
    let default_gate = if cfg!(target_os = "macos") {
        ""
    } else {
        "security:\n  value_approval: required\n"
    };
    fs::write(
        root.path().join("config.yaml"),
        format!("authMethod: passphrase\nuseTouchID: false\n{default_gate}"),
    )
    .unwrap();
    fs::write(
        root.path().join("identity.age"),
        b"fixture identity placeholder",
    )
    .unwrap();
    fs::create_dir(root.path().join("entries")).unwrap();
    let identity = generate_identity();
    let _ = Store::open(
        symvault_store::data_safety::test_support_pre_marked(root.path()),
        &identity,
    )
    .expect("open store");
    let keyring = MemoryKeyring::new();
    let logger = symvault_store::audit::open_with_keyring(
        "fixture",
        root.path(),
        &keyring,
        RotationConfig::default(),
    )
    .expect("audit logger");
    let audit: symvault_mcp::SharedAuditLogger = Arc::new(Mutex::new(logger));
    let mut runtime = StoreReadOnlyRuntime::open_with_audit(
        root.path(),
        identity,
        ReadOnlyRuntimeConfig {
            agent_name: "fixture".into(),
            transport: "stdio".into(),
            approval_mode: "none".into(),
            allowed_paths: vec!["*".into()],
            available_tools: read_only_tool_names(),
            ..ReadOnlyRuntimeConfig::default()
        },
        None,
        Some(audit.clone()),
    )
    .expect("open runtime")
    .with_can_manage_config(can_manage_config);
    if let Some(touch_id) = touch_id {
        runtime = runtime.with_touch_id(touch_id);
    }
    if let Some(backend) = backend {
        runtime = runtime.with_auth_method_backend(backend);
    }
    if let Some(gate) = gate.gate() {
        runtime = runtime.with_value_gate(gate);
    }
    let handler = ProtocolHandler::with_tool_call_runtime("symaira", "1.0.0", Arc::new(runtime));
    Fixture {
        root,
        handler,
        audit,
    }
}

/// Sends `initialize` + the given tool calls and returns the responses after
/// the initialize reply.
fn call(f: &mut Fixture, calls: &[(&str, Value)]) -> Vec<Value> {
    let mut frames = vec![
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
    ];
    for (index, (name, arguments)) in calls.iter().enumerate() {
        frames.push(json!({"jsonrpc":"2.0","id":index + 2,"method":"tools/call","params":{"name":name,"arguments":arguments}}));
    }
    let input = frames
        .iter()
        .map(|frame| format!("{frame}\n"))
        .collect::<String>();
    run_stream(&input, &mut f.handler)
        .expect("stream")
        .iter()
        .skip(1)
        .map(|line| serde_json::from_str(line).expect("JSON response"))
        .collect()
}

fn text_of(response: &Value) -> (&str, bool) {
    (
        response["result"]["content"][0]["text"].as_str().unwrap(),
        response["result"]["isError"].as_bool().unwrap(),
    )
}

fn audit_records(f: &Fixture) -> Vec<(String, String, bool)> {
    let path = f.audit.lock().unwrap().path().to_owned();
    fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .filter(|line| !line.is_empty())
        .map(|line| {
            let value: Value = serde_json::from_str(line).unwrap();
            (
                value["action"].as_str().unwrap_or_default().to_owned(),
                value["path"].as_str().unwrap_or_default().to_owned(),
                value["ok"].as_bool().unwrap_or(false),
            )
        })
        .collect()
}

fn config_text(f: &Fixture) -> String {
    fs::read_to_string(f.root.path().join("config.yaml")).unwrap()
}

#[test]
fn profile_without_can_manage_config_is_denied_with_go_rpc_error() {
    let mut f = fixture(false, None, None);
    let responses = call(
        &mut f,
        &[("set_auth_method", json!({"method": "passphrase"}))],
    );
    assert_eq!(
        responses[0],
        json!({"error":{"message":"agent \"fixture\" cannot manage Symaira Vault configuration","code":-32603},"jsonrpc":"2.0","id":2})
    );
    assert_eq!(
        audit_records(&f),
        [(
            "auth_config_denied".to_owned(),
            "<config>".to_owned(),
            false
        )]
    );
}

#[test]
fn argument_errors_are_tool_errors_with_go_texts() {
    let mut f = fixture(true, None, None);
    let responses = call(
        &mut f,
        &[
            ("set_auth_method", json!({})),
            ("set_auth_method", json!({"method": 7})),
            ("set_auth_method", json!({"method": "Bogus"})),
        ],
    );
    assert_eq!(
        text_of(&responses[0]),
        ("missing string argument \"method\"", true)
    );
    assert_eq!(
        text_of(&responses[1]),
        ("argument \"method\" is not a string", true)
    );
    // Go quotes the caller's original spelling, not the normalized one.
    assert_eq!(
        text_of(&responses[2]),
        (
            "invalid authMethod \"Bogus\" (valid: passphrase, touchid)",
            true
        )
    );
    assert!(audit_records(&f).is_empty());
}

/// C-1: every Touch ID spelling is refused over MCP, whatever the host can do,
/// and nothing is written (design §5.4).
#[test]
fn touchid_is_refused_over_mcp() {
    for method in ["touchid", "touch-id", "BIOMETRIC", "biometrics"] {
        let mut f = fixture(true, None, None);
        let responses = call(&mut f, &[("set_auth_method", json!({"method": method}))]);
        assert_eq!(
            text_of(&responses[0]),
            (
                "Touch ID cannot be enabled over MCP; run 'symvault auth set touchid' in a local terminal",
                true
            ),
            "{method}"
        );
        assert!(config_text(&f).contains("authMethod: passphrase"));
        assert_eq!(
            audit_records(&f),
            [(
                "auth_config_denied".to_owned(),
                "<config>".to_owned(),
                false
            )]
        );
    }

    // A store that says Touch ID is available changes nothing: the refusal is
    // about the channel, not the capability.
    let backend = Arc::new(FakeBackend {
        available: true,
        session: Some(b"hunter2".to_vec()),
        ..FakeBackend::default()
    });
    let mut f = fixture(true, None, Some(backend.clone()));
    let responses = call(&mut f, &[("set_auth_method", json!({"method": "touchid"}))]);
    assert_eq!(
        text_of(&responses[0]),
        (
            "Touch ID cannot be enabled over MCP; run 'symvault auth set touchid' in a local terminal",
            true
        )
    );
    assert!(backend.saved.lock().unwrap().is_empty());
    assert!(config_text(&f).contains("authMethod: passphrase"));
}

/// `auth_change` fails closed: with no approver and no vault, the call refuses
/// before the Keychain item is cleared and before `config.yaml` is written.
#[test]
fn auth_change_without_an_approver_refuses_and_writes_nothing() {
    let backend = Arc::new(FakeBackend::default());
    let mut f = fixture(true, None, Some(backend.clone()));
    fs::write(
        f.root.path().join("config.yaml"),
        "authMethod: touchid\nuseTouchID: true\n",
    )
    .unwrap();
    let responses = call(
        &mut f,
        &[("set_auth_method", json!({"method": "passphrase"}))],
    );
    assert_eq!(
        text_of(&responses[0]),
        (
            "auth change requires approval for this vault (approval_unavailable); run 'symvault auth set' in a local terminal",
            true
        )
    );
    assert_eq!(backend.cleared.load(Ordering::SeqCst), 0);
    assert!(config_text(&f).contains("authMethod: touchid"));
    assert_eq!(
        audit_records(&f),
        [(
            "auth_config_denied".to_owned(),
            "<config>".to_owned(),
            false
        )]
    );
}

/// The same call with a denied prompt: no write, and the denial is charged.
#[test]
fn a_denied_auth_change_refuses_and_writes_nothing() {
    let backend = Arc::new(FakeBackend::default());
    let mut f = fixture_with_gate(true, None, Some(backend.clone()), GateSetup::Deny);
    let responses = call(
        &mut f,
        &[("set_auth_method", json!({"method": "passphrase"}))],
    );
    assert_eq!(
        text_of(&responses[0]),
        (
            "auth change requires approval for this vault (approval_denied); run 'symvault auth set' in a local terminal",
            true
        )
    );
    assert_eq!(backend.cleared.load(Ordering::SeqCst), 0);
    assert!(config_text(&f).contains("authMethod: passphrase"));
}

/// A config edit between the manifest hash and the grant is `config_changed`.
#[test]
fn a_concurrent_config_edit_stops_the_auth_change() {
    let backend = Arc::new(FakeBackend::default());
    // The path is filled in after the fixture exists; the callback runs while the
    // sheet is open, which is exactly the window the manifest has to cover.
    let config_path: Arc<Mutex<Option<std::path::PathBuf>>> = Arc::new(Mutex::new(None));
    let target = Arc::clone(&config_path);
    let between: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
        let path = target.lock().expect("path").clone().expect("path set");
        fs::write(path, "authMethod: passphrase\nagents: {}\n").expect("concurrent write");
    });
    let mut f = fixture_with_gate(
        true,
        None,
        Some(backend.clone()),
        GateSetup::Grant(Some(between)),
    );
    *config_path.lock().expect("path") = Some(f.root.path().join("config.yaml"));
    let responses = call(
        &mut f,
        &[("set_auth_method", json!({"method": "passphrase"}))],
    );
    assert_eq!(
        text_of(&responses[0]),
        (
            "auth change requires approval for this vault (config_changed); run 'symvault auth set' in a local terminal",
            true
        )
    );
    assert_eq!(backend.cleared.load(Ordering::SeqCst), 0);
}

/// An edit *after* the grant — here inside the biometric challenge that runs
/// between `ValueGate::require` and the write — is still refused by the
/// commit-time compare-and-set (review S16-I1, review-s4-int M5).
#[test]
fn a_config_edit_after_the_grant_is_refused_before_the_write() {
    let backend = Arc::new(FakeBackend::default());
    let config_path: Arc<Mutex<Option<std::path::PathBuf>>> = Arc::new(Mutex::new(None));
    let target = Arc::clone(&config_path);
    // The edit lands inside `authenticate`, so it is invisible to the gate's
    // post-prompt re-hash and only the commit check can see it.
    let between: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
        let path = target.lock().expect("path").clone().expect("path set");
        fs::write(
            path,
            "authMethod: touchid\nuseTouchID: true\nagents: {fixture: {}}\n",
        )
        .expect("concurrent write");
    });
    let touch = FakeTouchId::with_between(true, between);
    let mut f = fixture_with_gate(
        true,
        Some(touch),
        Some(backend.clone()),
        GateSetup::Grant(None),
    );
    *config_path.lock().expect("path") = Some(f.root.path().join("config.yaml"));
    let responses = call(
        &mut f,
        &[("set_auth_method", json!({"method": "passphrase"}))],
    );
    assert_eq!(
        text_of(&responses[0]),
        (
            "config.yaml changed while the auth change was pending (config_changed); nothing was written",
            true
        )
    );
    // The concurrent writer's bytes are still there: the tool did not overwrite
    // them with the method it approved.
    let config = config_text(&f);
    assert!(config.contains("authMethod: touchid"), "{config}");
    assert!(config.contains("agents:"), "{config}");
    assert_eq!(backend.cleared.load(Ordering::SeqCst), 0);
    assert_eq!(
        audit_records(&f),
        [(
            "auth_config_changed".to_owned(),
            "<config>".to_owned(),
            false
        )]
    );
}

/// With an approval, the change proceeds exactly as before.
#[test]
fn an_approved_auth_change_rewrites_the_config_and_audits_it() {
    let backend = Arc::new(FakeBackend::default());
    let mut f = fixture_with_gate(true, None, Some(backend.clone()), GateSetup::Grant(None));
    fs::write(
        f.root.path().join("config.yaml"),
        "authMethod: touchid\nuseTouchID: true\n",
    )
    .unwrap();
    let responses = call(
        &mut f,
        &[("set_auth_method", json!({"method": "passphrase"}))],
    );
    assert_eq!(
        text_of(&responses[0]),
        ("Auth method set to passphrase", false)
    );
    assert_eq!(backend.cleared.load(Ordering::SeqCst), 1);
    let config = config_text(&f);
    assert!(config.contains("authMethod: passphrase"), "{config}");
    assert!(config.contains("useTouchID: false"), "{config}");
    assert_eq!(
        audit_records(&f),
        [("auth_config".to_owned(), "<config>".to_owned(), true)]
    );
}

#[test]
fn passphrase_clears_the_item_with_or_without_a_challenger() {
    for touch in [Some(FakeTouchId::new(true, Ok(()))), None] {
        let backend = Arc::new(FakeBackend::default());
        let mut f = fixture_with_gate(true, touch.clone(), Some(backend.clone()), GateSetup::Off);
        fs::write(
            f.root.path().join("config.yaml"),
            "authMethod: touchid\nuseTouchID: true\n",
        )
        .unwrap();
        let responses = call(&mut f, &[("set_auth_method", json!({"method": ""}))]);
        assert_eq!(
            text_of(&responses[0]),
            ("Auth method set to passphrase", false)
        );
        assert_eq!(backend.cleared.load(Ordering::SeqCst), 1);
        let config = config_text(&f);
        assert!(config.contains("authMethod: passphrase"), "{config}");
        if let Some(touch) = touch {
            assert_eq!(
                *touch.reasons.lock().unwrap(),
                ["Change Symaira Vault auth method to passphrase"]
            );
        }
    }
}

#[test]
fn clear_failure_is_a_protocol_error_and_leaves_config_alone() {
    let backend = Arc::new(FakeBackend {
        clear_error: Some("keychain locked".into()),
        ..FakeBackend::default()
    });
    let mut f = fixture_with_gate(true, None, Some(backend), GateSetup::Off);
    let responses = call(
        &mut f,
        &[("set_auth_method", json!({"method": "passphrase"}))],
    );
    assert_eq!(
        responses[0],
        json!({"error":{"message":"clear Touch ID unlock item: keychain locked","code":-32603},"jsonrpc":"2.0","id":2})
    );
    assert!(audit_records(&f).is_empty());
}
