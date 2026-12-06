//! Issue #1649 review finding M1: on a hardened main vault the server keeps no
//! identity, so every tool call that needs one asks the helper once. A call
//! whose ask found no active session must answer the canonical `locked` tool
//! result **without** asking for a value approval: the manifest the planning
//! arms build from entry ciphertext is incomplete under a locked session, and a
//! prompt there would be an approval for a call that can neither read nor run.
//!
//! These cases install the production `ValueGate` with a counting approver, so
//! "never prompted" is asserted as zero `availability` and zero `approve` calls
//! — not inferred from a message. The same runtime is proved to serve its
//! value-free metadata read once the source answers, so the counters are not
//! green because nothing ran.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use serde_json::{Value, json};
use symvault_crypto::Identity;
use symvault_mcp::{
    ApprovalAvailability, ApprovalDecision, ApprovalMethod, EffectiveGate, GateApprover, GateAudit,
    GateAuditRow, GateError, GatePlatform, IdentityError, IdentitySource, LOCKED_TOOL_TEXT,
    MemoryApprovalState, PromptText, ReadOnlyRuntimeConfig, SealCheck, StoreReadOnlyRuntime,
    ToolCallRuntime, ValueGate, VaultIdentity,
};
use symvault_store::{Entry, EntryData, Store};
use tempfile::TempDir;

const AGENT: &str = "identity-agent";

/// A helper session that is never active: every ask is one `locked` answer.
struct LockedSource {
    asks: AtomicUsize,
}

impl LockedSource {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            asks: AtomicUsize::new(0),
        })
    }

    fn asks(&self) -> usize {
        self.asks.load(Ordering::SeqCst)
    }
}

impl IdentitySource for LockedSource {
    fn identity(&self) -> Result<Identity, IdentityError> {
        self.asks.fetch_add(1, Ordering::SeqCst);
        Err(IdentityError::Locked)
    }
}

/// A helper session that answers, so one case proves the runtime still serves.
struct AnsweringSource {
    identity: String,
}

impl IdentitySource for AnsweringSource {
    fn identity(&self) -> Result<Identity, IdentityError> {
        symvault_crypto::parse_identity(&self.identity)
            .map_err(|error| IdentityError::Unavailable(error.to_string()))
    }
}

/// An approver that would prompt: it reports a usable method and grants, while
/// counting every time the gate reaches it.
#[derive(Default)]
struct CountingApprover {
    availability_calls: AtomicUsize,
    approve_calls: AtomicUsize,
}

impl CountingApprover {
    fn availability_calls(&self) -> usize {
        self.availability_calls.load(Ordering::SeqCst)
    }

    fn approve_calls(&self) -> usize {
        self.approve_calls.load(Ordering::SeqCst)
    }
}

impl GateApprover for CountingApprover {
    fn availability(&self) -> ApprovalAvailability {
        self.availability_calls.fetch_add(1, Ordering::SeqCst);
        ApprovalAvailability::TouchId
    }

    fn approve(&self, _: &PromptText, _: Duration, _: bool) -> ApprovalDecision {
        self.approve_calls.fetch_add(1, Ordering::SeqCst);
        ApprovalDecision::Granted(ApprovalMethod::TouchId)
    }
}

/// An audit sink that accepts every row, so the gate's fail-closed `requested`
/// row cannot short-circuit a case.
#[derive(Default)]
struct AcceptingAudit {
    rows: AtomicUsize,
}

impl GateAudit for AcceptingAudit {
    fn append(&self, _: GateAuditRow<'_>) -> Result<(), GateError> {
        self.rows.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

fn gate(approver: Arc<CountingApprover>) -> Arc<ValueGate> {
    Arc::new(ValueGate::new(
        // `None` on macOS is the production default for a vault config without a
        // security section: required.
        EffectiveGate::resolve(None, None, GatePlatform::MacOs, SealCheck::Unavailable),
        approver,
        Arc::new(AcceptingAudit::default()),
        Arc::new(MemoryApprovalState::new()),
    ))
}

/// A vault with the entry every planning arm reads, a pending share grant and
/// the API template, so `run_command`, `execute_api_request` and `approve_share`
/// all reach the point where they would ask for an approval.
fn vault() -> (TempDir, Identity) {
    let root = tempfile::tempdir().expect("temporary vault directory");
    std::fs::write(
        root.path().join("config.yaml"),
        b"vault:\n  format_version: 2\nsecurity:\n  value_approval: required\n",
    )
    .expect("vault config");
    std::fs::write(root.path().join("identity.age"), b"fixture marker").expect("identity marker");
    std::fs::create_dir(root.path().join("entries")).expect("entries directory");
    let identity = symvault_crypto::generate_identity();
    let store = Store::open(
        symvault_store::data_safety::test_support_pre_marked(root.path()),
        &identity,
    )
    .expect("open fixture vault");
    let entry = |path: &str, field: &str| Entry {
        path: path.into(),
        data: EntryData::from([(field.into(), json!("synthetic-1649-value"))]),
        ..Entry::default()
    };
    store
        .write_new_entry("github", &entry("github", "password"), &identity)
        .expect("seed github");
    store
        .write_new_entry(
            "api-fixture",
            &entry("api-fixture", "credential"),
            &identity,
        )
        .expect("seed api credential");
    std::fs::write(
        root.path().join("mcp-shares.json"),
        json!({"version": 1, "grants": [{
            "id": "g-1649-pending",
            "from_agent": "carol",
            "to_agent": AGENT,
            "secret_path": "github",
            "status": "pending",
            "created_at": "2026-01-02T03:04:05Z"
        }]})
        .to_string(),
    )
    .expect("seed share store");
    std::fs::create_dir(root.path().join("templates")).expect("template directory");
    std::fs::write(
        root.path().join("templates/fixture.yaml"),
        "base_url: http://127.0.0.1:9\nauth_type: bearer\nentry_ref: api-fixture\nallowed_endpoints: [/v1/*]\nallowed_methods: [GET]\nallow_private: true\n",
    )
    .expect("seed api template");
    drop(store);
    (root, identity)
}

fn config() -> ReadOnlyRuntimeConfig {
    ReadOnlyRuntimeConfig {
        server_name: "symvault".into(),
        server_version: "1.0.0".into(),
        transport: "stdio".into(),
        agent_name: AGENT.into(),
        tier: "admin".into(),
        approval_mode: "prompt".into(),
        allowed_paths: vec!["*".into()],
        available_tools: [
            "get_entry_metadata",
            "run_command",
            "execute_with_secret",
            "execute_api_request",
            "approve_share",
        ]
        .map(String::from)
        .to_vec(),
        can_run_commands: true,
        ..ReadOnlyRuntimeConfig::default()
    }
}

/// The three adapter-owned gated calls whose manifest planning reads entry
/// ciphertext: a process run with a vault reference, an API request with its
/// credential, and a share approval.
fn gated_calls() -> Vec<(&'static str, Value)> {
    vec![
        (
            "run_command",
            json!({
                "command": ["sh", "-c", "echo ok"],
                "env": {"TOKEN": "op://vault/github/password"}
            }),
        ),
        (
            "execute_with_secret",
            json!({
                "command": ["sh", "-c", "echo ok"],
                "secret_refs": ["op://vault/github/password"]
            }),
        ),
        (
            "execute_api_request",
            json!({"template": "fixture", "endpoint": "/v1/probe", "method": "GET"}),
        ),
        ("approve_share", json!({"grant_id": "g-1649-pending"})),
    ]
}

/// Issue #1649 review M1: a locked session answers `locked` for every
/// adapter-owned gated call and never reaches the approver, while the same
/// runtime still serves once the helper answers.
#[test]
fn a_locked_session_never_reaches_the_approver_of_an_adapter_gated_call() {
    let (root, identity) = vault();
    let source = LockedSource::new();
    let approver = Arc::new(CountingApprover::default());
    let runtime = StoreReadOnlyRuntime::open_with_identity(
        root.path(),
        VaultIdentity::PerCall(Arc::clone(&source) as Arc<dyn IdentitySource>),
        config(),
        None,
        None,
    )
    .expect("per-call runtime")
    .with_value_gate(gate(Arc::clone(&approver)));

    let calls = gated_calls();
    for (tool, arguments) in &calls {
        let result = runtime.call(tool, arguments).expect("dispatch");
        assert!(result.is_error, "{tool} is a locked tool error: {result:?}");
        assert_eq!(
            result.text, LOCKED_TOOL_TEXT,
            "{tool} answers the canonical locked text"
        );
    }
    assert_eq!(
        approver.availability_calls(),
        0,
        "a locked call never asks the gate whether it could prompt"
    );
    assert_eq!(
        approver.approve_calls(),
        0,
        "a locked call never prompts for an approval"
    );
    assert_eq!(
        source.asks(),
        calls.len(),
        "one identity ask per call, and the failure is not cached across calls"
    );

    // The counters above are only meaningful if the same runtime does reach the
    // gate once the identity is available: the value-free metadata read serves,
    // and one gated call now reaches the approver.
    let serving = StoreReadOnlyRuntime::open_with_identity(
        root.path(),
        VaultIdentity::PerCall(Arc::new(AnsweringSource {
            identity: String::from_utf8(
                symvault_crypto::identity_string(&identity)
                    .as_bytes()
                    .to_vec(),
            )
            .expect("fixture identity is UTF-8"),
        }) as Arc<dyn IdentitySource>),
        config(),
        None,
        None,
    )
    .expect("answering runtime")
    .with_value_gate(gate(Arc::clone(&approver)));
    let metadata = serving
        .call("get_entry_metadata", &json!({"path": "github"}))
        .expect("metadata dispatch");
    assert!(!metadata.is_error, "{metadata:?}");
    let approved = serving
        .call("approve_share", &json!({"grant_id": "g-1649-pending"}))
        .expect("share dispatch");
    assert_eq!(
        approver.approve_calls(),
        1,
        "an unlocked session does reach the gate: {approved:?}"
    );
}

/// Issue #1649 review round 2: a `run_command` without any vault reference
/// reads no ciphertext while it is planned, yet its handler still needs the
/// identity. Under a locked session it must answer `locked` before the gate,
/// not prompt for the argv and fail afterwards.
#[test]
fn a_reference_free_run_command_never_prompts_under_a_locked_session() {
    let (root, _identity) = vault();
    let source = LockedSource::new();
    let approver = Arc::new(CountingApprover::default());
    let runtime = StoreReadOnlyRuntime::open_with_identity(
        root.path(),
        VaultIdentity::PerCall(Arc::clone(&source) as Arc<dyn IdentitySource>),
        config(),
        None,
        None,
    )
    .expect("per-call runtime")
    .with_value_gate(gate(Arc::clone(&approver)));

    let result = runtime.call("run_command", &json!({"command": ["sh", "-c", "echo ok"]}));
    assert_eq!(
        approver.availability_calls(),
        0,
        "no gate availability probe"
    );
    assert_eq!(approver.approve_calls(), 0, "no approval prompt");
    let result = result.expect("dispatch");
    assert!(result.is_error, "a locked tool error: {result:?}");
    assert_eq!(result.text, LOCKED_TOOL_TEXT);
    assert_eq!(source.asks(), 1, "exactly one identity ask for the call");
}

/// Refusal classes stay what they were: an `Unavailable` identity failure is not
/// a `locked` answer, so its own text reaches the agent.
#[test]
fn an_unavailable_identity_is_not_mapped_to_locked() {
    struct Unavailable;
    impl IdentitySource for Unavailable {
        fn identity(&self) -> Result<Identity, IdentityError> {
            Err(IdentityError::Unavailable("helper: io error".into()))
        }
    }
    let (root, _identity) = vault();
    let approver = Arc::new(CountingApprover::default());
    let runtime = StoreReadOnlyRuntime::open_with_identity(
        root.path(),
        VaultIdentity::PerCall(Arc::new(Unavailable) as Arc<dyn IdentitySource>),
        config(),
        None,
        None,
    )
    .expect("per-call runtime")
    .with_value_gate(gate(Arc::clone(&approver)));

    let result = runtime
        .call("run_command", &gated_calls()[0].1)
        .expect_err("an unavailable helper is a handler error");
    assert_eq!(result, "helper: io error");
    assert_eq!(
        approver.availability_calls(),
        0,
        "a failed identity ask never reaches the gate"
    );
}

/// Issue #1649 review proposal m5: the same per-call identity contract over the
/// HTTP transport entry point — `http::handle_request` is the function the
/// loopback socket loop calls for every frame, so the envelope, the session
/// and the tool result are the ones an HTTP agent receives.
#[test]
fn the_http_transport_answers_the_same_locked_result() {
    let (root, _identity) = vault();
    let source = LockedSource::new();
    let approver = Arc::new(CountingApprover::default());
    let runtime = StoreReadOnlyRuntime::open_with_identity(
        root.path(),
        VaultIdentity::PerCall(Arc::clone(&source) as Arc<dyn IdentitySource>),
        config(),
        None,
        None,
    )
    .expect("per-call runtime")
    .with_value_gate(gate(Arc::clone(&approver)));
    let mut handler = symvault_mcp::ProtocolHandler::with_tool_call_runtime(
        "symvault",
        "1.0.0",
        Arc::new(runtime),
    );

    let frames = [
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "clientInfo": {"name": "probe", "version": "1.0"},
                "capabilities": {}
            }
        }),
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "run_command",
                "arguments": {
                    "command": ["sh", "-c", "echo ok"],
                    "env": {"TOKEN": "op://vault/github/password"}
                }
            }
        }),
    ];
    let mut last = None;
    for frame in &frames {
        let body = frame.to_string();
        let request = symvault_mcp::http::HttpRequest {
            method: "POST",
            path: "/mcp",
            content_type: "application/json",
            accept: "application/json, text/event-stream",
            protocol_version: "2025-11-25",
            body: &body,
        };
        let response =
            symvault_mcp::http::handle_request(request, &mut handler).expect("HTTP frame");
        assert!(matches!(response.status, 200 | 202), "{}", response.status);
        last = Some(response);
    }
    let response: Value =
        serde_json::from_slice(&last.expect("tools/call answered").body).expect("JSON body");
    assert_eq!(response["result"]["isError"], json!(true), "{response}");
    assert_eq!(
        response["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_default(),
        LOCKED_TOOL_TEXT,
        "the HTTP agent sees the canonical locked text: {response}"
    );
    assert_eq!(
        approver.availability_calls(),
        0,
        "the HTTP transport never reaches the approver under a locked session"
    );
    assert_eq!(
        source.asks(),
        1,
        "one identity ask for the one tool call over HTTP"
    );
}
