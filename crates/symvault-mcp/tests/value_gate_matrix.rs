//! The V1 S7 value-gate matrix (design §9, T-M0–T-M10; addendum r9.1 row (f)
//! owns T-M10). These are the gate-**on** properties the Go corpus cannot
//! pin, because the Go oracle predates the gate: one approval per call, deny
//! leaves no plaintext and no decrypt, the canary is classified only after an
//! approval, the limiter and `approval_busy`, the fail-closed audit sink, the
//! `--allow-locked` refusal, policy ordering and version-token drift.
//!
//! Every approver here is a scripted `GateApprover` double — never a real
//! sheet — and the gate is the production `ValueGate` installed through
//! `StoreReadOnlyRuntime::with_value_gate`, so both dispatch layers share the
//! one instance the production runtime shares (design §5.4).
//!
//! The gate-off behaviours (the Go-recorded handler corpus, the pre-gate
//! refusals kept for `ApprovalMethod::None`) are pinned by the contract
//! files; this matrix only asserts what changes when a person approves.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use symvault_core::gate::{
    ApprovalAvailability, ApprovalDecision, ApprovalMethod, AuditStage, EffectiveGate,
    GatePlatform, MemoryApprovalState, SealCheck,
};
use symvault_core::platform::{Autotype, Clipboard, PlatformError};
use symvault_core::session::MemoryKeyring;
use symvault_mcp::value_gate::LimiterFile;
use symvault_mcp::{
    CommandExecution, CommandExecutor, GateApprover, GateAudit, GateAuditRow, GateError,
    PromptText, ProtocolHandler, ReadOnlyRuntimeConfig, RefusalClass, StoreReadOnlyRuntime,
    ToolCallRuntime, ValueGate, read_only_tool_names, run_stream,
};
use symvault_store::audit::RotationConfig;
use symvault_store::{Entry, EntryData, Store};
use tempfile::TempDir;

const SECRET: &str = "matrix-secret-value";
const HONEY: &str = "canary-honey-value";
const USER: &str = "matrix-user";
const FIXTURE_TOKEN: &str = "fixture-api-token";
const PERPLEXITY_TOKEN: &str = "perplexity-api-token";
const CARD: &str = "4111111111111111";
const TOTP_SEED: &str = "JBSWY3DPEHPK3PXP";
const ALL_CANARIES: [&str; 7] = [
    SECRET,
    HONEY,
    USER,
    FIXTURE_TOKEN,
    PERPLEXITY_TOKEN,
    CARD,
    TOTP_SEED,
];

// ---------------------------------------------------------------------------
// Doubles
// ---------------------------------------------------------------------------

/// A scripted approver: one decision, a call counter, an optional hook that
/// runs while the "sheet" is open (the drift tests mutate the vault there).
struct ScriptedApprover {
    decision: ApprovalDecision,
    calls: AtomicUsize,
    between: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl ScriptedApprover {
    fn granting() -> Arc<Self> {
        Arc::new(Self {
            decision: ApprovalDecision::Granted(ApprovalMethod::TouchId),
            calls: AtomicUsize::new(0),
            between: None,
        })
    }

    fn refusing(class: RefusalClass) -> Arc<Self> {
        Arc::new(Self {
            decision: ApprovalDecision::Refused(class),
            calls: AtomicUsize::new(0),
            between: None,
        })
    }

    fn granting_after(between: Arc<dyn Fn() + Send + Sync>) -> Arc<Self> {
        Arc::new(Self {
            decision: ApprovalDecision::Granted(ApprovalMethod::TouchId),
            calls: AtomicUsize::new(0),
            between: Some(between),
        })
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl GateApprover for ScriptedApprover {
    fn availability(&self) -> ApprovalAvailability {
        ApprovalAvailability::TouchId
    }

    fn approve(&self, _: &PromptText, _: Duration, _: bool) -> ApprovalDecision {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if let Some(between) = &self.between {
            between();
        }
        self.decision
    }
}

/// The approver of a gate that can never present a method (T-M7's
/// fail-closed case, and the matrix counterpart of `UnavailableApprover`).
struct NeverAvailable;

impl GateApprover for NeverAvailable {
    fn availability(&self) -> ApprovalAvailability {
        ApprovalAvailability::Unavailable
    }

    fn approve(&self, _: &PromptText, _: Duration, _: bool) -> ApprovalDecision {
        ApprovalDecision::Refused(RefusalClass::Unavailable)
    }
}

/// An approver that counts its prompts and always denies (limiter tests).
#[derive(Default)]
struct CountingApprover {
    calls: AtomicUsize,
}

impl CountingApprover {
    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl GateApprover for CountingApprover {
    fn availability(&self) -> ApprovalAvailability {
        ApprovalAvailability::TouchId
    }

    fn approve(&self, _: &PromptText, _: Duration, _: bool) -> ApprovalDecision {
        self.calls.fetch_add(1, Ordering::SeqCst);
        ApprovalDecision::Refused(RefusalClass::Denied)
    }
}

/// The gate's audit sink as a double: it records `operation:stage` pairs and
/// can be told to fail from one stage on (the fail-closed tests).
struct RecordingAudit {
    rows: Mutex<Vec<String>>,
    fail_from: Option<AuditStage>,
}

impl RecordingAudit {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            rows: Mutex::new(Vec::new()),
            fail_from: None,
        })
    }

    fn failing_from(stage: AuditStage) -> Arc<Self> {
        Arc::new(Self {
            rows: Mutex::new(Vec::new()),
            fail_from: Some(stage),
        })
    }

    fn count(&self, stage: AuditStage) -> usize {
        self.rows
            .lock()
            .expect("audit rows")
            .iter()
            .filter(|row| row.ends_with(stage.as_str()))
            .count()
    }

    fn rows_text(&self) -> String {
        self.rows.lock().expect("audit rows").join("\n")
    }
}

impl GateAudit for RecordingAudit {
    fn append(&self, row: GateAuditRow<'_>) -> Result<(), GateError> {
        if let Some(from) = self.fail_from
            && row.stage == from
        {
            return Err(GateError::AuditUnavailable);
        }
        self.rows.lock().expect("audit rows").push(format!(
            "{}:{}",
            row.operation.as_str(),
            row.stage.as_str()
        ));
        Ok(())
    }
}

/// A clipboard that records every write and clear, so a denial-time side
/// effect cannot disappear unobserved.
#[derive(Default)]
struct RecordingClipboard {
    calls: Mutex<Vec<String>>,
}

impl RecordingClipboard {
    fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn calls(&self) -> Vec<String> {
        self.calls.lock().expect("clipboard log").clone()
    }
}

impl Clipboard for RecordingClipboard {
    fn set(&self, text: &[u8]) -> Result<(), PlatformError> {
        self.calls
            .lock()
            .expect("clipboard log")
            .push(format!("set:{}", String::from_utf8_lossy(text)));
        Ok(())
    }

    fn clear(&self) -> Result<(), PlatformError> {
        self.calls
            .lock()
            .expect("clipboard log")
            .push("clear".to_owned());
        Ok(())
    }
}

/// An autotype backend that records what it was asked to type.
struct RecordingAutotype {
    typed: Mutex<Vec<String>>,
}

impl RecordingAutotype {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            typed: Mutex::new(Vec::new()),
        })
    }

    /// The denial matrix requires this log to be empty for every gated tool.
    fn typed(&self) -> Vec<String> {
        self.typed.lock().expect("autotype log").clone()
    }
}

impl Autotype for RecordingAutotype {
    fn type_text(&self, text: &str) -> Result<(), PlatformError> {
        self.typed
            .lock()
            .expect("autotype log")
            .push(text.to_owned());
        Ok(())
    }
}

/// A command executor that records the environment it was handed.
#[derive(Default)]
struct RecordingExecutor {
    environments: Mutex<Vec<std::collections::BTreeMap<String, String>>>,
}

impl RecordingExecutor {
    fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn environments(&self) -> Vec<std::collections::BTreeMap<String, String>> {
        self.environments.lock().expect("executor log").clone()
    }
}

impl CommandExecutor for RecordingExecutor {
    fn run(
        &self,
        _: &[String],
        environment: &std::collections::BTreeMap<String, String>,
        _: &std::collections::BTreeMap<String, Vec<u8>>,
        redactions: &[Vec<u8>],
        _: Option<&std::path::Path>,
        _: Duration,
    ) -> Result<CommandExecution, String> {
        // The production executor masks every resolved value; mirror that so
        // the plaintext never reaches the fake child's output.
        let masked = redactions.iter().fold("ok".to_owned(), |text, secret| {
            text.replace(String::from_utf8_lossy(secret).as_ref(), "***")
        });
        self.environments
            .lock()
            .expect("executor log")
            .push(environment.clone());
        Ok(CommandExecution {
            stdout: masked,
            stderr: String::new(),
            exit_code: 0,
            timed_out: false,
            duration: Duration::from_millis(1),
        })
    }
}

// ---------------------------------------------------------------------------
// The vault and the runtime
// ---------------------------------------------------------------------------

struct Matrix {
    root: TempDir,
    audit_path: std::path::PathBuf,
    /// The synthetic audit logger the runtime writes its tool and anomaly
    /// rows to; kept alive so every runtime built over this vault shares it.
    audit: Arc<std::sync::Mutex<symvault_store::audit::Logger>>,
}

/// Seeds one synthetic vault: a normal entry, a canary entry, a TOTP entry, a
/// payment entry, an API credential, a Perplexity credential and a pending
/// share grant, plus the API template. The vault's own config says the gate
/// is `required`; the runtime's gate is injected so the approver is scripted.
/// The identity comes back separately: a runtime consumes it by value, and a
/// drift hook re-parses its own copy from the identity string.
fn vault() -> (Matrix, symvault_crypto::Identity) {
    vault_with_layout(false)
}

fn vault_with_layout(pseudonymized: bool) -> (Matrix, symvault_crypto::Identity) {
    let root = tempfile::tempdir().expect("matrix vault");
    std::fs::write(
        root.path().join("config.yaml"),
        format!("vault:\n  format_version: 2\n  pseudonymize_paths: {pseudonymized}\nsecurity:\n  value_approval: required\nauthMethod: passphrase\n"),
    )
    .expect("vault config");
    std::fs::write(root.path().join("identity.age"), b"matrix identity marker")
        .expect("identity marker");
    std::fs::create_dir(root.path().join("entries")).expect("entries directory");
    let identity = symvault_crypto::generate_identity();
    let store = Store::open(
        symvault_store::data_safety::test_support_pre_marked(root.path()),
        &identity,
    )
    .expect("open matrix vault");
    let entry = |path: &str, fields: &[(&str, Value)], canary: bool| Entry {
        path: path.into(),
        data: EntryData::from(
            fields
                .iter()
                .map(|(name, value)| ((*name).to_owned(), value.clone()))
                .collect::<std::collections::BTreeMap<_, _>>(),
        ),
        canary,
        ..Entry::default()
    };
    store
        .write_new_entry(
            "github",
            &entry(
                "github",
                &[("username", json!(USER)), ("password", json!(SECRET))],
                false,
            ),
            &identity,
        )
        .expect("seed github");
    store
        .write_new_entry(
            "honey/pot",
            &entry("honey/pot", &[("password", json!(HONEY))], true),
            &identity,
        )
        .expect("seed canary");
    store
        .write_new_entry(
            "totp",
            &entry(
                "totp",
                &[(
                    "totp",
                    json!({"secret": TOTP_SEED, "algorithm": "SHA1", "digits": 6, "period": 30}),
                )],
                false,
            ),
            &identity,
        )
        .expect("seed totp");
    let mut payment = entry(
        "payments/visa",
        &[
            ("card_number", json!(CARD)),
            ("expiry_month", json!("12")),
            ("expiry_year", json!("30")),
            ("cvc", json!("123")),
        ],
        false,
    );
    payment.secret_metadata.secret_type = "payment".into();
    store
        .write_new_entry("payments/visa", &payment, &identity)
        .expect("seed payment");
    store
        .write_new_entry(
            "api-fixture",
            &entry(
                "api-fixture",
                &[("credential", json!(FIXTURE_TOKEN))],
                false,
            ),
            &identity,
        )
        .expect("seed api credential");
    store
        .write_new_entry(
            "perplexity",
            &entry(
                "perplexity",
                &[("credential", json!(PERPLEXITY_TOKEN))],
                false,
            ),
            &identity,
        )
        .expect("seed perplexity credential");
    // A pending share grant another agent requested: the runtime's agent is
    // `matrix-agent`, the requester is `carol`.
    std::fs::write(
        root.path().join("mcp-shares.json"),
        json!({"version": 1, "grants": [{
            "id": "g-matrix-pending",
            "from_agent": "carol",
            "to_agent": "matrix-agent",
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
    let keyring = MemoryKeyring::new();
    let logger = symvault_store::audit::open_with_keyring(
        "matrix-agent",
        root.path(),
        &keyring,
        RotationConfig::default(),
    )
    .expect("matrix audit logger");
    let audit_path = logger.path().to_path_buf();
    (
        Matrix {
            root,
            audit_path,
            audit: Arc::new(std::sync::Mutex::new(logger)),
        },
        identity,
    )
}

/// The production gate of one runtime, with the scripted approver installed
/// on both dispatch layers (the same `Arc<ValueGate>` the constructors share).
fn matrix_gate(approver: Arc<dyn GateApprover>, audit: Arc<dyn GateAudit>) -> Arc<ValueGate> {
    Arc::new(ValueGate::new(
        // `None` on `MacOs` is the production default for an absent config:
        // required. The platform is pinned so the matrix is host-independent.
        EffectiveGate::resolve(None, None, GatePlatform::MacOs, SealCheck::Unavailable),
        approver,
        audit,
        Arc::new(MemoryApprovalState::new()),
    ))
}

/// The same gate over the vault's real limiter file (§5.5).
fn file_gate(vault: &std::path::Path, approver: Arc<dyn GateApprover>) -> Arc<ValueGate> {
    Arc::new(ValueGate::new(
        EffectiveGate::resolve(None, None, GatePlatform::MacOs, SealCheck::Unavailable),
        approver,
        RecordingAudit::new(),
        Arc::new(LimiterFile::new(vault)),
    ))
}

fn matrix_config(approval_mode: &str) -> ReadOnlyRuntimeConfig {
    let mut tools = read_only_tool_names();
    tools.extend(
        [
            "prepare_payment",
            "execute_with_secret",
            "execute_api_request",
            "perplexity_search",
            "perplexity_ask",
        ]
        .map(String::from),
    );
    ReadOnlyRuntimeConfig {
        server_name: "symvault".into(),
        server_version: "1.0.0".into(),
        transport: "stdio".into(),
        agent_name: "matrix-agent".into(),
        tier: "admin".into(),
        approval_mode: approval_mode.into(),
        allowed_paths: vec!["*".into()],
        available_tools: tools,
        can_use_clipboard: true,
        can_use_autotype: true,
        can_run_commands: true,
        vault_dir: "<matrix-vault>".into(),
        vault_unlocked: true,
        ..ReadOnlyRuntimeConfig::default()
    }
}

/// Builds a runtime over the seeded vault with the given gate installed. The
/// autotype and executor doubles come back so a test can inspect what the
/// handlers actually did.
fn matrix_runtime_parts(
    matrix: &Matrix,
    identity: symvault_crypto::Identity,
    gate: Arc<ValueGate>,
    approval_mode: &str,
) -> (
    StoreReadOnlyRuntime,
    Arc<RecordingExecutor>,
    Arc<RecordingAutotype>,
    Arc<RecordingClipboard>,
) {
    let executor = RecordingExecutor::new();
    let autotype = RecordingAutotype::new();
    let clipboard = RecordingClipboard::new();
    let runtime = StoreReadOnlyRuntime::open_with_audit(
        matrix.root.path(),
        identity,
        matrix_config(approval_mode),
        None,
        Some(Arc::clone(&matrix.audit)),
    )
    .expect("matrix runtime")
    .with_value_gate(gate)
    .with_clipboard(Arc::clone(&clipboard) as Arc<dyn Clipboard>)
    .with_autotype(Arc::clone(&autotype) as Arc<dyn Autotype>)
    .with_command_executor(Arc::clone(&executor) as Arc<dyn CommandExecutor>);
    (runtime, executor, autotype, clipboard)
}

fn matrix_runtime(
    matrix: &Matrix,
    identity: symvault_crypto::Identity,
    gate: Arc<ValueGate>,
    approval_mode: &str,
) -> (
    StoreReadOnlyRuntime,
    Arc<RecordingExecutor>,
    Arc<RecordingAutotype>,
) {
    let (runtime, executor, autotype, _clipboard) =
        matrix_runtime_parts(matrix, identity, gate, approval_mode);
    (runtime, executor, autotype)
}

/// [`matrix_runtime`] with an agent policy engine installed (T-M8).
fn matrix_runtime_with_policy(
    matrix: &Matrix,
    identity: symvault_crypto::Identity,
    gate: Arc<ValueGate>,
    approval_mode: &str,
    policy: Option<symvault_core::policy::Engine>,
) -> (
    StoreReadOnlyRuntime,
    Arc<RecordingExecutor>,
    Arc<RecordingAutotype>,
) {
    let executor = RecordingExecutor::new();
    let autotype = RecordingAutotype::new();
    let runtime = StoreReadOnlyRuntime::open_with_audit(
        matrix.root.path(),
        identity,
        matrix_config(approval_mode),
        policy,
        Some(Arc::clone(&matrix.audit)),
    )
    .expect("matrix runtime")
    .with_value_gate(gate)
    .with_clipboard(Arc::new(RecordingClipboard::default()))
    .with_autotype(Arc::clone(&autotype) as Arc<dyn Autotype>)
    .with_command_executor(Arc::clone(&executor) as Arc<dyn CommandExecutor>);
    (runtime, executor, autotype)
}

/// Sends `initialize` plus one `tools/call` and returns the call response.
fn call(runtime: &Arc<StoreReadOnlyRuntime>, tool: &str, arguments: Value) -> Value {
    let mut handler = ProtocolHandler::with_tool_call_runtime("symvault", "1.0.0", runtime.clone());
    let input = format!(
        "{}\n{}\n",
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","clientInfo":{"name":"matrix","version":"1.0"},"capabilities":{}}}"#,
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":tool,"arguments":arguments}})
    );
    let out = run_stream(&input, &mut handler).expect("matrix dispatch");
    let last = out.last().expect("tool response");
    serde_json::from_str(last).expect("matrix response JSON")
}

fn text_of(response: &Value) -> String {
    response["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

fn is_error(response: &Value) -> bool {
    response["result"]["isError"].as_bool().unwrap_or(false)
}

/// The bulk value-search arguments of one of the two search tools (#1679).
///
/// `find_entries` compares stored values only in its explicit `values` scope;
/// its default scope matches paths and field names and asks nothing. `search`
/// is a value search on its own.
fn value_search(tool: &str) -> Value {
    if tool == "find_entries" {
        json!({"query": SECRET, "scope": "values"})
    } else {
        json!({"query": SECRET})
    }
}

fn tool_audit_actions(matrix: &Matrix) -> Vec<String> {
    std::fs::read_to_string(&matrix.audit_path)
        .expect("audit log")
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("audit row"))
        .filter_map(|row| row["action"].as_str().map(str::to_owned))
        .collect()
}

// ---------------------------------------------------------------------------
// T-M0 — the catalog mapping is exact and covers both dispatch layers
// ---------------------------------------------------------------------------

#[test]
fn tm0_the_catalog_mapping_is_exact_for_both_dispatch_layers() {
    // The fifteen name-gated tools, from ADR 0044's per-tool table.
    // `find_entries` is deliberately absent: it is gated per call by its
    // `scope` argument (#1679), not by its name.
    let gated = [
        "get_entry_value",
        "fetch",
        "generate_totp",
        "copy_to_clipboard",
        "autotype",
        "secret_unseal",
        "prepare_payment",
        "run_command",
        "execute_with_secret",
        "execute_api_request",
        "perplexity_search",
        "perplexity_ask",
        "search",
        "approve_share",
        "set_auth_method",
    ];
    let (matrix, identity) = vault();
    let (runtime, _executor, _autotype) = matrix_runtime(
        &matrix,
        identity,
        matrix_gate(ScriptedApprover::granting(), RecordingAudit::new()),
        "none",
    );
    let runtime = Arc::new(runtime);
    let mut handler = ProtocolHandler::with_tool_call_runtime("symvault", "1.0.0", runtime.clone());
    let input = format!(
        "{}\n{}\n",
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","clientInfo":{"name":"matrix","version":"1.0"},"capabilities":{}}}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{"include_all_tools":true}}"#
    );
    let out = run_stream(&input, &mut handler).expect("listing");
    let listing: Value = serde_json::from_str(out.last().expect("listing response")).expect("JSON");
    let names: Vec<&str> = listing["result"]["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .filter_map(|tool| tool["name"].as_str())
        .collect();
    // Every catalog name is known to the gate mapping, and exactly the gated
    // set maps to an operation.
    for name in &names {
        let mapped = symvault_mcp::value_operation(name);
        assert_eq!(
            mapped.is_some(),
            gated.contains(name),
            "{name}: the gate mapping and the ADR table disagree"
        );
    }
    // `find_entries` is the one arg-dependent gate: its default scope is the
    // ungated §5.10 metadata read, an explicit value scope is `search_values`.
    assert!(
        names.contains(&"find_entries"),
        "the catalog lists find_entries"
    );
    assert_eq!(
        symvault_mcp::value_operation_for_call("find_entries", &json!({"query": "github"})),
        None,
        "the default scope must stay ungated"
    );
    assert!(
        symvault_mcp::value_operation_for_call(
            "find_entries",
            &json!({"query": "github", "scope": "values"})
        )
        .is_some(),
        "an explicit value scope must ask"
    );
    // The runtime's own catalog (available_tools) covers both dispatch
    // layers (design §5.4, ADR 0044 row 1): the value reads the inner
    // runtime dispatches, and the adapter-only tools the handler lists
    // behind their capability flags. The listing itself filters by the
    // handler's own ToolListConfig (pinned by tool_list_contract), so the
    // mapping is asserted over the union instead of one projection.
    let available: Vec<String> = matrix_config("none").available_tools;
    for name in gated.iter().map(|name| (*name).to_owned()).chain(
        // The arg-gated bulk search is still a runtime catalog member.
        std::iter::once("find_entries".to_owned()),
    ) {
        assert!(
            available.contains(&name),
            "{name} is not in the runtime's catalog"
        );
    }
    for name in names {
        assert!(
            available.contains(&name.to_owned()),
            "{name} listed but not in the runtime's catalog"
        );
    }
    // `has_value` stays absent from every surface (S1, re-asserted).
    assert!(!listing.to_string().contains("has_value"));
}

// ---------------------------------------------------------------------------
// T-M1 — one approval per call, released exactly once, no legacy prompt
// ---------------------------------------------------------------------------

/// One gated call per tool: the approver is asked once, the release is
/// recorded once per value read, no legacy prompt, queue entry or remember
/// cache is touched, and a second identical call asks again (approval is per
/// operation). The bulk operation releases every in-scope entry under one
/// approval; the access grant approves without reading the secret at all.
#[test]
fn tm1_every_gated_tool_prompts_once_per_call_and_never_remembers() {
    struct Case {
        tool: &'static str,
        arguments: Value,
        /// The plaintext this tool may put in its own result: the reveal
        /// tools reveal; the injectors must not.
        reveals: bool,
        /// `released` rows one call writes (§6.5: one per value read).
        releases_per_call: usize,
        /// Whether a second identical call can ask again.
        repeat: bool,
    }
    let cases = [
        Case {
            tool: "get_entry_value",
            arguments: json!({"path": "github"}),
            reveals: true,
            releases_per_call: 1,
            repeat: true,
        },
        Case {
            tool: "fetch",
            arguments: json!({"id": "github"}),
            reveals: true,
            releases_per_call: 1,
            repeat: true,
        },
        Case {
            tool: "generate_totp",
            arguments: json!({"path": "totp", "destination": "return", "return_code": true}),
            reveals: true,
            releases_per_call: 1,
            repeat: true,
        },
        Case {
            tool: "copy_to_clipboard",
            arguments: json!({"path": "github"}),
            reveals: false,
            releases_per_call: 1,
            repeat: true,
        },
        Case {
            tool: "autotype",
            arguments: json!({"path": "github", "field": "password"}),
            reveals: false,
            releases_per_call: 1,
            repeat: true,
        },
        Case {
            tool: "secret_unseal",
            arguments: json!({"handle": "op://github/password"}),
            reveals: true,
            releases_per_call: 1,
            repeat: true,
        },
        Case {
            tool: "find_entries",
            // Explicit value scope: the gated bulk search (#1679). The default
            // scope matches paths and field names and never prompts.
            arguments: json!({"query": "matrix-secret", "scope": "values"}),
            reveals: false,
            // The bulk approval releases every in-scope entry: six seeded.
            releases_per_call: 6,
            repeat: true,
        },
        Case {
            tool: "search",
            arguments: json!({"query": "matrix-secret"}),
            reveals: false,
            releases_per_call: 6,
            repeat: true,
        },
        Case {
            tool: "run_command",
            arguments: json!({"command": ["sh", "-c", "true"], "env": {"GITHUB_PASSWORD": "github.password"}}),
            reveals: false,
            // The dotted reference resolves twice per call: the path check
            // and the value read, both from the approved bytes.
            releases_per_call: 2,
            repeat: true,
        },
        Case {
            tool: "execute_with_secret",
            arguments: json!({"command": ["true"], "secret_refs": ["op://vault/github/password"]}),
            reveals: false,
            releases_per_call: 2,
            repeat: true,
        },
        Case {
            tool: "execute_api_request",
            arguments: json!({"template": "fixture", "endpoint": "/v1/status"}),
            reveals: false,
            releases_per_call: 1,
            repeat: true,
        },
        Case {
            tool: "prepare_payment",
            arguments: json!({"entry_path": "payments/visa", "merchant": "matrix-shop", "amount": "1", "currency": "EUR"}),
            reveals: false,
            releases_per_call: 1,
            repeat: true,
        },
        Case {
            tool: "perplexity_search",
            arguments: json!({"query": "matrix question"}),
            reveals: false,
            releases_per_call: 1,
            repeat: true,
        },
        Case {
            tool: "perplexity_ask",
            arguments: json!({"question": "matrix question"}),
            reveals: false,
            releases_per_call: 1,
            repeat: true,
        },
        Case {
            tool: "approve_share",
            arguments: json!({"grant_id": "g-matrix-pending"}),
            reveals: false,
            // The access grant writes the registry; it reads no value.
            releases_per_call: 0,
            repeat: false,
        },
    ];
    for case in cases {
        let (matrix, identity) = vault();
        let approver = ScriptedApprover::granting();
        // Run the same valid request with no usable approver. The legacy
        // deny profile is intentionally not involved.
        let (denied_matrix, denied_identity) = vault();
        let denied_audit = RecordingAudit::new();
        let (denied, denied_executor, denied_autotype, denied_clipboard) = matrix_runtime_parts(
            &denied_matrix,
            denied_identity,
            matrix_gate(Arc::new(NeverAvailable), denied_audit.clone()),
            "none",
        );
        let denied = Arc::new(denied.with_perplexity_config(Some(
            symvault_mcp::perplexity::PerplexityRuntimeConfig {
                base_url: "http://127.0.0.1:9".into(),
                ..symvault_mcp::perplexity::PerplexityRuntimeConfig::default()
            },
        )));
        let refusal = call(&denied, case.tool, case.arguments.clone());
        assert!(is_error(&refusal), "{}: {refusal}", case.tool);
        assert_eq!(denied_audit.count(AuditStage::Released), 0, "{}", case.tool);
        assert!(denied_executor.environments().is_empty(), "{}", case.tool);
        assert!(
            denied_clipboard.calls().is_empty(),
            "{}: clipboard touched on refusal: {:?}",
            case.tool,
            denied_clipboard.calls()
        );
        assert!(
            denied_autotype.typed().is_empty(),
            "{}: autotype called on refusal: {:?}",
            case.tool,
            denied_autotype.typed()
        );
        let rendered = refusal.to_string();
        let persisted_audit =
            std::fs::read_to_string(&denied_matrix.audit_path).expect("denied tool audit log");
        let gate_audit = denied_audit.rows_text();
        for value in ALL_CANARIES {
            assert!(
                !rendered.contains(value),
                "{}: value leaked on refusal",
                case.tool
            );
            assert!(
                !persisted_audit.contains(value),
                "{}: persisted audit leaked {value}",
                case.tool
            );
            assert!(
                !gate_audit.contains(value),
                "{}: gate audit row leaked {value}",
                case.tool
            );
        }
        let audit = RecordingAudit::new();
        let (runtime, executor, _autotype) = matrix_runtime(
            &matrix,
            identity,
            matrix_gate(
                Arc::clone(&approver) as Arc<dyn GateApprover>,
                Arc::clone(&audit) as Arc<dyn GateAudit>,
            ),
            "none",
        );
        let runtime = runtime.with_perplexity_config(Some(
            symvault_mcp::perplexity::PerplexityRuntimeConfig {
                base_url: "http://127.0.0.1:9".into(),
                ..symvault_mcp::perplexity::PerplexityRuntimeConfig::default()
            },
        ));
        let runtime = Arc::new(runtime);

        let first = call(&runtime, case.tool, case.arguments.clone());
        assert_eq!(
            approver.calls(),
            1,
            "{}: one approval per call, not {}",
            case.tool,
            approver.calls()
        );
        assert_eq!(
            audit.count(AuditStage::Released),
            case.releases_per_call,
            "{}: released rows",
            case.tool
        );
        // No legacy approval path ran: no pre-gate prompt row, no queue
        // entry, no remember cache. Those all write `approval.*` rows to the
        // vault's own audit log; the gate's rows live in the recording sink.
        for row in tool_audit_actions(&matrix) {
            assert!(
                !row.starts_with("approval."),
                "{}: legacy prompt path wrote {row}",
                case.tool
            );
        }
        // The transport-bound tools fail on their dead upstream port after
        // the release; that is the fail-closed outcome, not a gate refusal.
        let text = text_of(&first);
        if case.tool == "execute_api_request" {
            assert!(is_error(&first), "{}: {text}", case.tool);
            assert!(text.contains("request failed"), "{}: {text}", case.tool);
        } else if case.tool == "perplexity_search" || case.tool == "perplexity_ask" {
            assert!(is_error(&first), "{}: {text}", case.tool);
            assert!(text.contains("Perplexity"), "{}: {text}", case.tool);
        } else {
            assert!(!is_error(&first), "{}: {text}", case.tool);
        }
        if !case.reveals {
            assert!(
                !first.to_string().contains(SECRET),
                "{} leaked the value into its result",
                case.tool
            );
        }
        // The injected command tools really resolved the secret.
        if case.tool == "run_command" || case.tool == "execute_with_secret" {
            let environments = executor.environments();
            let injected = environments
                .iter()
                .flat_map(std::collections::BTreeMap::values)
                .any(|value| value.contains(SECRET));
            assert!(injected, "{} did not resolve the reference", case.tool);
        }
        // Approval is per operation: the second call asks again.
        let second = call(&runtime, case.tool, case.arguments);
        if case.repeat {
            assert_eq!(
                approver.calls(),
                2,
                "{}: the second call must prompt again (no remember)",
                case.tool
            );
            assert_eq!(
                audit.count(AuditStage::Released),
                case.releases_per_call * 2,
                "{}: second release recorded",
                case.tool
            );
        } else {
            // The one non-repeatable case: the grant is approved now, so the
            // plan defers and the handler answers `not pending` — with no
            // further prompt.
            assert_eq!(
                approver.calls(),
                1,
                "{}: an approved grant must not prompt again",
                case.tool
            );
            assert!(is_error(&second), "{}: {second}", case.tool);
            assert!(
                text_of(&second).contains("is not pending"),
                "{}: {}",
                case.tool,
                text_of(&second)
            );
        }
    }
    // `set_auth_method` (the sixteenth gated tool) owns its own require site
    // inside the S4 `auth_change` path; its one-prompt, deny and gate-off
    // behaviours are pinned by `tests/authguard_set_auth_method.rs`.
}

/// A denied or cancelled call answers with a tool error, no plaintext and no
/// release, on both dispatch layers and for the bulk operation.
#[test]
fn tm1_a_denied_or_cancelled_call_releases_no_value_on_either_layer() {
    for class in [RefusalClass::Denied, RefusalClass::Cancelled] {
        let (matrix, identity) = vault();
        let approver = ScriptedApprover::refusing(class);
        let audit = RecordingAudit::new();
        let (runtime, _executor, _autotype) = matrix_runtime(
            &matrix,
            identity,
            matrix_gate(
                Arc::clone(&approver) as Arc<dyn GateApprover>,
                Arc::clone(&audit) as Arc<dyn GateAudit>,
            ),
            "none",
        );
        let runtime = Arc::new(runtime);
        // Inner layer.
        let inner = call(&runtime, "get_entry_value", json!({"path": "github"}));
        assert!(is_error(&inner), "{class:?}: {inner}");
        assert!(
            text_of(&inner).contains("refused"),
            "{class:?}: {}",
            text_of(&inner)
        );
        assert!(!inner.to_string().contains(SECRET), "{class:?}");
        assert_eq!(approver.calls(), 1, "{class:?}");
        assert_eq!(audit.count(AuditStage::Released), 0, "{class:?}");
        // Adapter layer.
        let adapter = call(
            &runtime,
            "run_command",
            json!({"command": ["sh", "-c", "true"], "env": {"GITHUB_PASSWORD": "github.password"}}),
        );
        assert!(is_error(&adapter), "{class:?}: {adapter}");
        assert!(!adapter.to_string().contains(SECRET), "{class:?}");
        assert_eq!(audit.count(AuditStage::Released), 0, "{class:?}");
        // Bulk.
        let bulk = call(
            &runtime,
            "find_entries",
            json!({"query": "matrix-secret", "scope": "values"}),
        );
        assert!(is_error(&bulk), "{class:?}: {bulk}");
        assert!(!bulk.to_string().contains(SECRET), "{class:?}");
        assert_eq!(audit.count(AuditStage::Released), 0, "{class:?}");
        // No legacy prompt answered in the gate's place either.
        for row in tool_audit_actions(&matrix) {
            assert!(
                !row.starts_with("approval."),
                "{class:?}: legacy prompt path wrote {row}"
            );
        }
    }
}

/// A `deny` approval profile is a zero-prompt veto for every gated tool
/// (design §5.4 step 3): the approver is never consulted, nothing is
/// released, and no call claims a success it did not earn.
#[test]
fn tm1_a_deny_profile_is_a_zero_prompt_veto_on_every_gated_tool() {
    let tools: &[(&str, Value)] = &[
        ("get_entry_value", json!({"path": "github"})),
        ("fetch", json!({"id": "github"})),
        (
            "generate_totp",
            json!({"path": "totp", "destination": "return", "return_code": true}),
        ),
        ("copy_to_clipboard", json!({"path": "github"})),
        ("autotype", json!({"path": "github", "field": "password"})),
        ("secret_unseal", json!({"handle": "op://github/password"})),
        (
            "find_entries",
            json!({"query": "matrix-secret", "scope": "values"}),
        ),
        ("search", json!({"query": "matrix-secret"})),
        (
            "run_command",
            json!({"command": ["sh", "-c", "true"], "env": {"GITHUB_PASSWORD": "github.password"}}),
        ),
        (
            "execute_with_secret",
            json!({"command": ["true"], "secret_refs": ["op://vault/github/password"]}),
        ),
        (
            "execute_api_request",
            json!({"template": "fixture", "endpoint": "/v1/status"}),
        ),
        (
            "prepare_payment",
            json!({"entry_path": "payments/visa", "merchant": "m", "amount": "1", "currency": "EUR"}),
        ),
        ("perplexity_search", json!({"query": "q"})),
        ("perplexity_ask", json!({"question": "q"})),
        ("approve_share", json!({"grant_id": "g-matrix-pending"})),
    ];
    for (tool, arguments) in tools {
        let (matrix, identity) = vault();
        let approver = ScriptedApprover::granting();
        let audit = RecordingAudit::new();
        let (runtime, _executor, _autotype) = matrix_runtime(
            &matrix,
            identity,
            matrix_gate(
                Arc::clone(&approver) as Arc<dyn GateApprover>,
                Arc::clone(&audit) as Arc<dyn GateAudit>,
            ),
            "deny",
        );
        let runtime = Arc::new(runtime);
        let response = call(&runtime, tool, arguments.clone());
        assert_eq!(
            approver.calls(),
            0,
            "{tool}: a deny profile must never open a prompt"
        );
        assert_eq!(audit.count(AuditStage::Released), 0, "{tool}");
        assert!(
            is_error(&response) || response.get("error").is_some(),
            "{tool}: a deny profile cannot succeed: {response}"
        );
        assert!(
            !response.to_string().contains(SECRET),
            "{tool}: denied call leaked a value"
        );
    }
}

// ---------------------------------------------------------------------------
// T-M2 — the bulk search cannot bypass its gate
// ---------------------------------------------------------------------------

#[test]
fn tm2_find_and_search_cannot_bypass_the_gate() {
    let (matrix, identity) = vault();
    let approver = ScriptedApprover::granting();
    let audit = RecordingAudit::new();
    let (runtime, _executor, _autotype) = matrix_runtime(
        &matrix,
        identity,
        matrix_gate(
            Arc::clone(&approver) as Arc<dyn GateApprover>,
            Arc::clone(&audit) as Arc<dyn GateAudit>,
        ),
        "none",
    );
    let runtime = Arc::new(runtime);
    // A malformed call answers the argument error without a prompt.
    let missing = call(&runtime, "find_entries", json!({"scope": "values"}));
    assert!(is_error(&missing));
    assert_eq!(approver.calls(), 0, "no prompt before argument validation");

    // An unknown scope is an argument error too: no prompt, no value scan.
    let unknown = call(
        &runtime,
        "find_entries",
        json!({"query": "", "scope": "everywhere"}),
    );
    assert!(is_error(&unknown), "{}", text_of(&unknown));
    assert!(
        text_of(&unknown).contains("scope"),
        "the refusal names the argument: {}",
        text_of(&unknown)
    );
    assert_eq!(approver.calls(), 0, "no prompt for a refused scope");

    // A well-formed empty query in the value scope still covers the in-scope
    // set: it asks.
    let empty = call(
        &runtime,
        "find_entries",
        json!({"query": "", "scope": "values"}),
    );
    assert_eq!(approver.calls(), 1, "an empty query is still a value scan");
    assert!(!is_error(&empty), "{}", text_of(&empty));
    assert_eq!(audit.count(AuditStage::Released), 6);

    // A denied scan returns the refusal, never an empty "no matches" success.
    let (denied_matrix, denied_identity) = vault();
    let denier = ScriptedApprover::refusing(RefusalClass::Denied);
    let (denied_runtime, _executor, _autotype) = matrix_runtime(
        &denied_matrix,
        denied_identity,
        matrix_gate(
            Arc::clone(&denier) as Arc<dyn GateApprover>,
            RecordingAudit::new(),
        ),
        "none",
    );
    let denied_runtime = Arc::new(denied_runtime);
    let denied = call(&denied_runtime, "search", json!({"query": "matrix-secret"}));
    assert!(is_error(&denied), "{denied}");
    assert!(text_of(&denied).contains("refused"), "{}", text_of(&denied));
    assert!(!denied.to_string().contains(SECRET));
}

/// #1679: `find_entries` without a scope is the ungated path/field-name search
/// the CLI defaults to (design §6.8). It asks nobody, releases nothing and
/// never matches a stored value; the same query with `scope: "values"` keeps
/// its one approval. That is what stops an MCP caller from spending a Touch ID
/// prompt (and a 60 s wait in `--allow-locked` mode) on every name lookup.
#[test]
fn tm2_find_entries_defaults_to_the_ungated_name_scope() {
    let (matrix, identity) = vault();
    let approver = ScriptedApprover::granting();
    let audit = RecordingAudit::new();
    let (runtime, _executor, _autotype) = matrix_runtime(
        &matrix,
        identity,
        matrix_gate(
            Arc::clone(&approver) as Arc<dyn GateApprover>,
            Arc::clone(&audit) as Arc<dyn GateAudit>,
        ),
        "none",
    );
    let runtime = Arc::new(runtime);

    // A path match, answered from metadata: no prompt, no release row.
    let by_path = call(&runtime, "find_entries", json!({"query": "github"}));
    assert!(!is_error(&by_path), "{}", text_of(&by_path));
    assert!(
        text_of(&by_path).contains("\"github\""),
        "{}",
        text_of(&by_path)
    );
    assert_eq!(approver.calls(), 0, "the name scope never prompts");
    assert_eq!(audit.count(AuditStage::Released), 0, "nothing is released");

    // A field-name match: `card_number` on `payments/visa`, and the stored card
    // number itself is not what matched.
    let by_field = call(&runtime, "find_entries", json!({"query": "card"}));
    assert!(!is_error(&by_field), "{}", text_of(&by_field));
    let field_text = text_of(&by_field);
    assert!(field_text.contains("payments/visa"), "{field_text}");
    assert!(field_text.contains("card_number"), "{field_text}");
    assert!(!field_text.contains(CARD), "{field_text}");
    assert_eq!(approver.calls(), 0, "a name match never prompts");

    // A value-only substring is not found by the default scope at all.
    let by_value = call(&runtime, "find_entries", json!({"query": SECRET}));
    assert!(!is_error(&by_value), "{}", text_of(&by_value));
    assert_eq!(text_of(&by_value), "[]");
    assert!(!by_value.to_string().contains(SECRET));
    assert_eq!(approver.calls(), 0, "an unmatched value scan asks nothing");
    assert_eq!(audit.count(AuditStage::Released), 0);

    // The explicit value scope keeps its one approval and finds the entry by
    // its stored password.
    let values = call(
        &runtime,
        "find_entries",
        json!({"query": SECRET, "scope": "values"}),
    );
    assert!(!is_error(&values), "{}", text_of(&values));
    assert_eq!(approver.calls(), 1, "a value scan asks once");
    assert!(text_of(&values).contains("github"));
    assert_eq!(audit.count(AuditStage::Released), 6);
}

// ---------------------------------------------------------------------------
// T-M3 — the metadata surfaces carry no field values
// ---------------------------------------------------------------------------

#[test]
fn tm3_metadata_surfaces_never_carry_field_values() {
    let (matrix, identity) = vault();
    let (runtime, _executor, _autotype) = matrix_runtime(
        &matrix,
        identity,
        matrix_gate(Arc::new(NeverAvailable), RecordingAudit::new()),
        "none",
    );
    let runtime = Arc::new(runtime);
    for (tool, arguments) in [
        ("get_entry", json!({"path": "github"})),
        ("get_entry_metadata", json!({"path": "github"})),
        ("list_entries", json!({})),
        ("symaira_whoami", json!({})),
    ] {
        let response = call(&runtime, tool, arguments);
        assert!(!is_error(&response), "{tool}: {}", text_of(&response));
        assert!(
            !response.to_string().contains(SECRET),
            "{tool} leaked a field value"
        );
        assert!(
            !response.to_string().contains(USER),
            "{tool} leaked a non-secret field value"
        );
    }
}

// ---------------------------------------------------------------------------
// T-M4 — `set_auth_method` cannot write `security.*`; `touchid` is refused
// ---------------------------------------------------------------------------

#[test]
fn tm4_set_auth_method_cannot_write_security_and_refuses_touchid_without_a_prompt() {
    let (matrix, identity) = vault();
    let approver = ScriptedApprover::granting();
    let (runtime, _executor, _autotype) = matrix_runtime(
        &matrix,
        identity,
        matrix_gate(
            Arc::clone(&approver) as Arc<dyn GateApprover>,
            RecordingAudit::new(),
        ),
        "none",
    );
    let runtime = Arc::new(runtime.with_can_manage_config(true));
    let config_before = std::fs::read_to_string(matrix.root.path().join("config.yaml")).unwrap();

    // Touch ID is refused over MCP before anything — including the gate —
    // is consulted (C-1).
    let touch = call(&runtime, "set_auth_method", json!({"method": "touchid"}));
    assert!(is_error(&touch), "{touch}");
    assert!(
        text_of(&touch).contains("Touch ID cannot be enabled over MCP"),
        "{}",
        text_of(&touch)
    );
    assert_eq!(approver.calls(), 0, "the touchid refusal precedes the gate");

    // There is no argument that could name a `security.*` key: the tool's own
    // vocabulary is `method`, and a granted passphrase change leaves the
    // `security:` block untouched.
    let changed = call(
        &runtime,
        "set_auth_method",
        json!({"method": "passphrase", "key": "security.value_approval"}),
    );
    assert!(!is_error(&changed), "{}", text_of(&changed));
    assert_eq!(approver.calls(), 1);
    let config_after = std::fs::read_to_string(matrix.root.path().join("config.yaml")).unwrap();
    let security_value = |text: &str| {
        text.lines()
            .find(|line| line.contains("value_approval"))
            .and_then(|line| line.split_once(':'))
            .map(|(_, value)| value.trim().to_owned())
    };
    assert_eq!(
        security_value(&config_before),
        security_value(&config_after),
        "security.* moved: {config_after}"
    );
}

// ---------------------------------------------------------------------------
// T-M5 — the tool listing contains no access*/reveal* names
// ---------------------------------------------------------------------------

#[test]
fn tm5_the_tool_listing_contains_no_access_or_reveal_names() {
    let (matrix, identity) = vault();
    let (runtime, _executor, _autotype) = matrix_runtime(
        &matrix,
        identity,
        matrix_gate(ScriptedApprover::granting(), RecordingAudit::new()),
        "none",
    );
    let runtime = Arc::new(runtime);
    let mut handler = ProtocolHandler::with_tool_call_runtime("symvault", "1.0.0", runtime.clone());
    let input = format!(
        "{}\n{}\n",
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","clientInfo":{"name":"matrix","version":"1.0"},"capabilities":{}}}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{"include_all_tools":true}}"#
    );
    let out = run_stream(&input, &mut handler).expect("listing");
    let listing: Value = serde_json::from_str(out.last().expect("listing response")).expect("JSON");
    for tool in listing["result"]["tools"].as_array().expect("tools") {
        let name = tool["name"].as_str().expect("tool name");
        assert!(
            !name.starts_with("access") && !name.starts_with("reveal"),
            "the catalog exposes {name}"
        );
    }
    // The registry hash is derived from this same catalog; its own contract
    // (`tool_registry_hash_contract`) pins the bytes.
}

// ---------------------------------------------------------------------------
// T-M6 — `approve_share` needs the access grant; requesting grants nothing
// ---------------------------------------------------------------------------

#[test]
fn tm6_approve_share_needs_the_access_grant_and_requesting_grants_nothing() {
    // A denied approver leaves the grant pending: no access was granted.
    let (matrix, identity) = vault();
    let denier = ScriptedApprover::refusing(RefusalClass::Denied);
    let (runtime, _executor, _autotype) = matrix_runtime(
        &matrix,
        identity,
        matrix_gate(
            Arc::clone(&denier) as Arc<dyn GateApprover>,
            RecordingAudit::new(),
        ),
        "none",
    );
    let runtime = Arc::new(runtime);
    let denied = call(
        &runtime,
        "approve_share",
        json!({"grant_id": "g-matrix-pending"}),
    );
    assert!(is_error(&denied), "{denied}");
    assert_eq!(denier.calls(), 1);
    let store: Value = serde_json::from_str(
        &std::fs::read_to_string(matrix.root.path().join("mcp-shares.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        store["grants"][0]["status"], "pending",
        "a denied approval must not grant access"
    );

    // A granted approval approves exactly the seeded grant.
    let (grant_matrix, grant_identity) = vault();
    let approver = ScriptedApprover::granting();
    let (grant_runtime, _executor, _autotype) = matrix_runtime(
        &grant_matrix,
        grant_identity,
        matrix_gate(
            Arc::clone(&approver) as Arc<dyn GateApprover>,
            RecordingAudit::new(),
        ),
        "none",
    );
    let grant_runtime = Arc::new(grant_runtime);
    let approved = call(
        &grant_runtime,
        "approve_share",
        json!({"grant_id": "g-matrix-pending"}),
    );
    assert!(!is_error(&approved), "{}", text_of(&approved));
    assert_eq!(approver.calls(), 1);
    let store: Value = serde_json::from_str(
        &std::fs::read_to_string(grant_matrix.root.path().join("mcp-shares.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(store["grants"][0]["status"], "approved");

    // `request_share` alone grants nothing: it creates a pending request,
    // prompts nobody and releases nothing.
    let requests_before = approver.calls();
    let requested = call(
        &grant_runtime,
        "request_share",
        json!({"secret_path": "honey/pot", "to_agent": "carol"}),
    );
    assert!(!is_error(&requested), "{}", text_of(&requested));
    assert_eq!(
        approver.calls(),
        requests_before,
        "request_share is an ungated write; it never prompts"
    );
    let store: Value = serde_json::from_str(
        &std::fs::read_to_string(grant_matrix.root.path().join("mcp-shares.json")).unwrap(),
    )
    .unwrap();
    let pending: Vec<&Value> = store["grants"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|grant| grant["status"] == "pending")
        .collect();
    assert_eq!(pending.len(), 1, "request_share left no pending grant");
}

// ---------------------------------------------------------------------------
// T-M7 — no approval route, no auth mutation
// ---------------------------------------------------------------------------

/// An approval route that is unavailable fails the auth change closed: no
/// Keychain item and no config write. With the gate granted the change
/// proceeds — the gate is the consent — and `security.*` is untouched. (The
/// full `set_auth_method` matrix lives in `tests/authguard_set_auth_method.rs`.)
#[test]
fn tm7_an_unavailable_approval_route_leaves_no_auth_mutation() {
    let (matrix, identity) = vault();
    let (runtime, _executor, _autotype) = matrix_runtime(
        &matrix,
        identity,
        matrix_gate(Arc::new(NeverAvailable), RecordingAudit::new()),
        "none",
    );
    let runtime = Arc::new(runtime.with_can_manage_config(true));
    let config_before = std::fs::read_to_string(matrix.root.path().join("config.yaml")).unwrap();
    let response = call(&runtime, "set_auth_method", json!({"method": "passphrase"}));
    assert!(is_error(&response), "{response}");
    assert!(
        text_of(&response).contains("auth change requires approval"),
        "{}",
        text_of(&response)
    );
    assert_eq!(
        std::fs::read_to_string(matrix.root.path().join("config.yaml")).unwrap(),
        config_before,
        "an unavailable approval wrote the config"
    );

    let (grant_matrix, grant_identity) = vault();
    let approver = ScriptedApprover::granting();
    let (grant_runtime, _executor, _autotype) = matrix_runtime(
        &grant_matrix,
        grant_identity,
        matrix_gate(
            Arc::clone(&approver) as Arc<dyn GateApprover>,
            RecordingAudit::new(),
        ),
        "none",
    );
    let grant_runtime = Arc::new(grant_runtime.with_can_manage_config(true));
    let changed = call(
        &grant_runtime,
        "set_auth_method",
        json!({"method": "passphrase"}),
    );
    assert!(!is_error(&changed), "{}", text_of(&changed));
    assert_eq!(approver.calls(), 1);
    let config = std::fs::read_to_string(grant_matrix.root.path().join("config.yaml")).unwrap();
    assert!(config.contains("value_approval: required"), "{config}");
}

// ---------------------------------------------------------------------------
// T-M8 — policy ordering: suppressed challenge, kept deny, kept challenge
// ---------------------------------------------------------------------------

#[test]
fn tm8_require_biometry_is_suppressed_for_gated_tools_and_kept_for_others() {
    use symvault_core::platform::{PlatformError, PlatformErrorKind, TouchId};
    use symvault_core::policy::{Action, Conditions, Engine, Policy, Rule};

    /// A Touch ID seam that records whether it was consulted.
    struct RecordingTouchId {
        consulted: AtomicBool,
    }
    impl TouchId for RecordingTouchId {
        fn is_available(&self) -> bool {
            true
        }
        fn authenticate(&self, _: &str, _: Duration) -> Result<(), PlatformError> {
            self.consulted.store(true, Ordering::SeqCst);
            Err(PlatformError {
                kind: PlatformErrorKind::Failed,
                message: "never consulted".into(),
            })
        }
    }

    let (matrix, identity) = vault();
    let touch = Arc::new(RecordingTouchId {
        consulted: AtomicBool::new(false),
    });
    let approver = ScriptedApprover::granting();
    // A gated tool with a `require_biometry` rule on its path: the gate's own
    // prompt is the challenge, so the biometric seam is never consulted.
    let biometry_get = Engine::new([Policy {
        version: "1".into(),
        description: "matrix".into(),
        rules: vec![Rule {
            name: "biometry".into(),
            priority: 1,
            conditions: Conditions {
                agent_id: "matrix-agent".into(),
                path: "github".into(),
                action: "get".into(),
                ..Conditions::default()
            },
            action: Action::RequireBiometry,
        }],
    }]);
    let (runtime, _executor, _autotype) = matrix_runtime_with_policy(
        &matrix,
        identity,
        matrix_gate(
            Arc::clone(&approver) as Arc<dyn GateApprover>,
            RecordingAudit::new(),
        ),
        "none",
        Some(biometry_get),
    );
    let runtime = Arc::new(runtime);
    let gated = call(&runtime, "get_entry_value", json!({"path": "github"}));
    assert!(!is_error(&gated), "{gated}");
    assert!(
        !touch.consulted.load(Ordering::SeqCst),
        "the gated call consulted the biometric seam"
    );
    assert_eq!(approver.calls(), 1, "the gate asked once");

    // A non-gated tool keeps its challenge: `get_entry_metadata` with the
    // matching action is challenged and fails closed. (The policy engine
    // evaluates a tool's entry path, so the challenged call must carry one.)
    let (plain_matrix, plain_identity) = vault();
    let plain_touch = Arc::new(RecordingTouchId {
        consulted: AtomicBool::new(false),
    });
    let biometry_list = Engine::new([Policy {
        version: "1".into(),
        description: "matrix".into(),
        rules: vec![Rule {
            name: "biometry-metadata".into(),
            priority: 1,
            conditions: Conditions {
                agent_id: "matrix-agent".into(),
                path: "github".into(),
                action: "get".into(),
                ..Conditions::default()
            },
            action: Action::RequireBiometry,
        }],
    }]);
    let (plain, _executor, _autotype) = matrix_runtime_with_policy(
        &plain_matrix,
        plain_identity,
        matrix_gate(ScriptedApprover::granting(), RecordingAudit::new()),
        "none",
        Some(biometry_list),
    );
    let plain = Arc::new(plain.with_touch_id(plain_touch.clone()));
    let response = call(&plain, "get_entry_metadata", json!({"path": "github"}));
    assert!(
        is_error(&response),
        "the biometry challenge must fail the non-gated call: {response}"
    );
    assert!(
        plain_touch.consulted.load(Ordering::SeqCst),
        "the non-gated tool was not challenged"
    );

    // A policy deny is kept with zero prompts.
    let (deny_matrix, deny_identity) = vault();
    let deny_approver = ScriptedApprover::granting();
    let deny_engine = Engine::new([Policy {
        version: "1".into(),
        description: "matrix deny".into(),
        rules: vec![Rule {
            name: "deny".into(),
            priority: 1,
            conditions: Conditions {
                agent_id: "matrix-agent".into(),
                path: "github".into(),
                action: "get".into(),
                ..Conditions::default()
            },
            action: Action::Deny,
        }],
    }]);
    let (deny_runtime, _executor, _autotype) = matrix_runtime_with_policy(
        &deny_matrix,
        deny_identity,
        matrix_gate(
            Arc::clone(&deny_approver) as Arc<dyn GateApprover>,
            RecordingAudit::new(),
        ),
        "none",
        Some(deny_engine),
    );
    let deny_runtime = Arc::new(deny_runtime);
    let denied = call(&deny_runtime, "get_entry_value", json!({"path": "github"}));
    assert!(is_error(&denied), "{denied}");
    assert!(
        text_of(&denied).starts_with("policy denied tool"),
        "{}",
        text_of(&denied)
    );
    assert_eq!(deny_approver.calls(), 0, "a policy deny never prompts");
}

// ---------------------------------------------------------------------------
// T-M9 — no value-derived keys on the metadata projections
// ---------------------------------------------------------------------------

#[test]
fn tm9_list_and_metadata_projections_have_no_value_derived_keys() {
    let (matrix, identity) = vault();
    let (runtime, _executor, _autotype) = matrix_runtime(
        &matrix,
        identity,
        matrix_gate(ScriptedApprover::granting(), RecordingAudit::new()),
        "none",
    );
    let runtime = Arc::new(runtime);
    let listing = call(&runtime, "list_entries", json!({"include_details": true}));
    let rendered = listing.to_string();
    assert!(!rendered.contains(SECRET), "{rendered}");
    let projection = parse_projection(&listing);
    assert_no_value_derived_keys(&projection, "list_entries");
    let metadata = call(&runtime, "get_entry_metadata", json!({"path": "github"}));
    let rendered_metadata = metadata.to_string();
    assert!(!rendered_metadata.contains(SECRET), "{rendered_metadata}");
    let metadata = parse_projection(&metadata);
    // The field rows are structural: name, kind, revealable — never a value.
    let fields = metadata["fields"].as_array().cloned().unwrap_or_default();
    assert_eq!(fields.len(), 2, "{metadata}");
    for field in &fields {
        let mut keys: Vec<String> = field
            .as_object()
            .map(|map| map.keys().cloned().collect())
            .unwrap_or_default();
        keys.sort();
        assert_eq!(
            keys,
            vec![
                "kind".to_owned(),
                "name".to_owned(),
                "revealable".to_owned()
            ],
            "{metadata}"
        );
    }
    assert_no_value_derived_keys(&metadata, "get_entry_metadata");
}

/// Parses the inner text of a tool response (its content[0].text is itself
/// JSON) into a `Value` for key-level asserts.
fn parse_projection(response: &Value) -> Value {
    let text = response["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_default();
    serde_json::from_str(text).unwrap_or(Value::Null)
}

/// No projection key may be value-derived (design §6.5): a structural view
/// never carries the value, its length or its digest.
fn assert_no_value_derived_keys(value: &Value, surface: &str) {
    match value {
        Value::Object(map) => {
            for key in map.keys() {
                assert!(
                    !matches!(key.as_str(), "value" | "has_value" | "length" | "digest"),
                    "{surface} exposes the value-derived key {key}"
                );
            }
            for inner in map.values() {
                assert_no_value_derived_keys(inner, surface);
            }
        }
        Value::Array(items) => {
            for inner in items {
                assert_no_value_derived_keys(inner, surface);
            }
        }
        _ => {}
    }
}

// ---------------------------------------------------------------------------
// T-M10 — the locked server (`--allow-locked`, addendum r9.1 row (f))
// ---------------------------------------------------------------------------

#[test]
fn tm10_the_locked_server_lists_the_same_tools_and_refuses_every_value_call() {
    // The exact handler `run_locked_stdio` builds: the lean tool set with the
    // secure-input metadata probed, and no tool runtime at all.
    let mut handler = ProtocolHandler::with_tool_list_config(
        "symvault",
        "1.0.0",
        symvault_mcp::ToolListConfig {
            secure_input_available: false,
            request_credential_available: false,
            ..symvault_mcp::ToolListConfig::default()
        },
    );
    let value_tools = [
        "get_entry_value",
        "fetch",
        "generate_totp",
        "copy_to_clipboard",
        "autotype",
        "secret_unseal",
        "prepare_payment",
        "run_command",
        "execute_with_secret",
        "execute_api_request",
        "perplexity_search",
        "perplexity_ask",
        "find_entries",
        "search",
        "approve_share",
        "set_auth_method",
    ];
    let mut input = String::new();
    input.push_str(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","clientInfo":{"name":"matrix","version":"1.0"},"capabilities":{}}}"#);
    input.push('\n');
    input.push_str(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
    input.push('\n');
    input.push_str(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#);
    input.push('\n');
    for (index, tool) in value_tools.iter().enumerate() {
        input.push_str(&format!(
            r#"{{"jsonrpc":"2.0","id":{},"method":"tools/call","params":{{"name":"{tool}","arguments":{{}}}}}}"#,
            index + 3
        ));
        input.push('\n');
    }
    let out = run_stream(&input, &mut handler).expect("locked stream");
    let listing: Value = serde_json::from_str(&out[1]).expect("listing");
    let names: Vec<&str> = listing["result"]["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .filter_map(|tool| tool["name"].as_str())
        .collect();
    // The locked server keeps the lean set's shape — the addendum's shipped
    // names are authoritative (`find_entries`, no `list_entries`).
    for name in &names {
        assert!(
            !name.starts_with("access") && !name.starts_with("reveal"),
            "locked listing exposes {name}"
        );
    }
    assert!(
        names.contains(&"find_entries"),
        "the lean locked set names find_entries"
    );
    assert!(!names.contains(&"list_entries"));
    // Every value tool — listed or not — answers the one locked refusal, with
    // no result content, no plaintext and no prompt (there is no runtime to
    // ask with).
    for (index, tool) in value_tools.iter().enumerate() {
        let response: Value = serde_json::from_str(&out[index + 2]).expect("locked response");
        assert_eq!(response["error"]["code"], -32603, "{tool}: {response}");
        assert_eq!(
            response["error"]["message"], "vault locked: run 'symvault unlock' first",
            "{tool}"
        );
        assert!(response.get("result").is_none(), "{tool}: {response}");
        assert!(!response.to_string().contains(SECRET));
    }
    // Without the flag a locked vault exits before the first frame: the
    // runtime-less refusal is pinned by
    // `tools_call_contract::default_runtime_returns_locked_before_argument_decoding`
    // and the `run_mcp` exit mapping by `docs/mcp-api.md` §Locked server.
}

/// An approved whole-entry `get_entry_value` works end to end through both
/// dispatch layers: the prompt composes with no field (`reveal_entry`), the
/// grant re-verifies the single-entry scope, and the release returns the
/// entry's values. Regression test for the S7 matrix finding that a
/// field-less reveal could never complete a prompt.
#[test]
fn an_approved_whole_entry_reveal_works_end_to_end() {
    let (matrix, identity) = vault();
    let approver = ScriptedApprover::granting();
    let (runtime, _executor, _autotype) = matrix_runtime(
        &matrix,
        identity,
        matrix_gate(
            Arc::clone(&approver) as Arc<dyn GateApprover>,
            RecordingAudit::new(),
        ),
        "none",
    );
    let runtime = Arc::new(runtime);
    let approved = call(&runtime, "get_entry_value", json!({"path": "github"}));
    assert!(!is_error(&approved), "{approved}");
}

// ---------------------------------------------------------------------------
// The S7-specific named behaviours (design §5.4/§5.5/§5.6/§6.5)
// ---------------------------------------------------------------------------

/// The canary is classified only after an approval: a denied call records
/// `canary: unknown` and raises no canary anomaly, and a metadata read of
/// the honey pot never decrypts it (design §5.4 step 7).
#[test]
fn the_canary_is_evaluated_only_after_the_approval() {
    let (matrix, identity) = vault();
    let denier = ScriptedApprover::refusing(RefusalClass::Denied);
    let (runtime, _executor, _autotype) = matrix_runtime(
        &matrix,
        identity,
        matrix_gate(
            Arc::clone(&denier) as Arc<dyn GateApprover>,
            RecordingAudit::new(),
        ),
        "none",
    );
    let runtime = Arc::new(runtime);
    let denied = call(&runtime, "get_entry_value", json!({"path": "honey/pot"}));
    assert!(is_error(&denied), "{denied}");
    assert!(!denied.to_string().contains(HONEY));
    assert!(
        !tool_audit_actions(&matrix)
            .iter()
            .any(|row| row.starts_with("anomaly_canary")),
        "a denied canary access raised the canary anomaly"
    );
    // The ungated metadata read stays silent — no decrypt, no anomaly.
    let metadata = call(&runtime, "get_entry_metadata", json!({"path": "honey/pot"}));
    assert!(!is_error(&metadata), "{metadata}");
    assert!(
        !tool_audit_actions(&matrix)
            .iter()
            .any(|row| row.starts_with("anomaly_canary")),
        "a metadata read decrypted the canary"
    );
    // An approved reveal of the canary raises exactly one critical row.
    let (approved_matrix, approved_identity) = vault();
    let approver = ScriptedApprover::granting();
    let (approved_runtime, _executor, _autotype) = matrix_runtime(
        &approved_matrix,
        approved_identity,
        matrix_gate(
            Arc::clone(&approver) as Arc<dyn GateApprover>,
            RecordingAudit::new(),
        ),
        "none",
    );
    let approved_runtime = Arc::new(approved_runtime);
    let approved = call(
        &approved_runtime,
        "get_entry_value",
        json!({"path": "honey/pot"}),
    );
    assert!(!is_error(&approved), "{approved}");
    let rows: Vec<String> = tool_audit_actions(&approved_matrix)
        .into_iter()
        .filter(|row| row.starts_with("anomaly_canary"))
        .collect();
    assert_eq!(rows.len(), 1, "the approved canary access alerted once");
}

/// A concurrent prompt is `approval_busy`, non-blocking, and the limiter's
/// cooldown and window are enforced against the vault's real
/// `.runtime-access.json` (design §5.5).
#[test]
fn approval_busy_and_the_limiter_bound_the_prompt_rate() {
    let (matrix, identity) = vault();

    // (a) A prompt already in flight answers the second caller
    // `approval_busy`, without blocking it.
    let started = Arc::new(AtomicBool::new(false));
    struct BlockingApprover {
        started: Arc<AtomicBool>,
        unblock: Mutex<std::sync::mpsc::Receiver<()>>,
    }
    impl GateApprover for BlockingApprover {
        fn availability(&self) -> ApprovalAvailability {
            ApprovalAvailability::TouchId
        }
        fn approve(&self, _: &PromptText, _: Duration, _: bool) -> ApprovalDecision {
            self.started.store(true, Ordering::SeqCst);
            // Block until the test lets the first prompt finish.
            let _ = self
                .unblock
                .lock()
                .expect("unblock lock")
                .recv_timeout(Duration::from_secs(30));
            ApprovalDecision::Granted(ApprovalMethod::TouchId)
        }
    }
    let (send, receive) = std::sync::mpsc::channel::<()>();
    let blocking: Arc<dyn GateApprover> = Arc::new(BlockingApprover {
        started: Arc::clone(&started),
        unblock: Mutex::new(receive),
    });
    let runtime = Arc::new(
        StoreReadOnlyRuntime::open_with_audit(
            matrix.root.path(),
            identity,
            matrix_config("none"),
            None,
            None,
        )
        .expect("busy runtime")
        .with_value_gate(file_gate(matrix.root.path(), blocking))
        .with_clipboard(Arc::new(RecordingClipboard::default())),
    );
    let worker_runtime = Arc::clone(&runtime);
    let worker = std::thread::spawn(move || {
        worker_runtime
            .call("get_entry_value", &json!({"path": "github"}))
            .expect("the blocked call finishes")
    });
    while !started.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(5));
    }
    let busy = runtime
        .call("get_entry_value", &json!({"path": "github"}))
        .expect("the busy refusal is a tool result");
    assert!(
        busy.text.contains("approval_busy"),
        "a concurrent prompt must answer approval_busy: {}",
        busy.text
    );
    drop(send);
    let first = worker.join().expect("blocked call");
    assert!(!first.is_error, "{}", first.text);

    // (b) Three consecutive non-approvals start the cooldown: the fourth
    // call is refused without consulting the approver.
    let (fresh, fresh_identity) = vault();
    let counted: Arc<CountingApprover> = Arc::new(CountingApprover::default());
    let limiter_runtime = Arc::new(
        StoreReadOnlyRuntime::open_with_audit(
            fresh.root.path(),
            fresh_identity,
            matrix_config("none"),
            None,
            None,
        )
        .expect("limiter runtime")
        .with_value_gate(file_gate(
            fresh.root.path(),
            Arc::clone(&counted) as Arc<dyn GateApprover>,
        )),
    );
    for _ in 0..3 {
        let refused = limiter_runtime
            .call("get_entry_value", &json!({"path": "github"}))
            .expect("refusal is a tool result");
        assert!(refused.text.contains("refused"), "{}", refused.text);
    }
    assert_eq!(counted.calls(), 3);
    let cooled = limiter_runtime
        .call("get_entry_value", &json!({"path": "github"}))
        .expect("cooldown is a tool result");
    assert!(
        cooled.text.contains("approval_busy"),
        "the cooldown must answer approval_busy: {}",
        cooled.text
    );
    assert_eq!(
        counted.calls(),
        3,
        "the cooldown never consulted the approver"
    );

    // (c) A corrupt state file starts a cooldown (conservative), never an
    // open prompt.
    std::fs::write(fresh.root.path().join(".runtime-access.json"), b"not json").unwrap();
    let corrupt = limiter_runtime
        .call("get_entry_value", &json!({"path": "github"}))
        .expect("corrupt state is a tool result");
    assert!(
        corrupt.text.contains("approval_busy"),
        "corrupt limiter state must cool down: {}",
        corrupt.text
    );
    assert_eq!(counted.calls(), 3);
}

/// The audit sink is fail-closed at `requested`: an append failure stops the
/// call before the prompt and before any plaintext (design §6.5).
#[test]
fn a_failing_audit_sink_stops_the_call_before_any_prompt_or_plaintext() {
    let (matrix, identity) = vault();
    let approver = ScriptedApprover::granting();
    let (runtime, _executor, _autotype) = matrix_runtime(
        &matrix,
        identity,
        matrix_gate(
            Arc::clone(&approver) as Arc<dyn GateApprover>,
            RecordingAudit::failing_from(AuditStage::Requested),
        ),
        "none",
    );
    let runtime = Arc::new(runtime);
    let response = call(&runtime, "get_entry_value", json!({"path": "github"}));
    assert!(is_error(&response), "{response}");
    assert!(
        text_of(&response).contains("audit_unavailable"),
        "{}",
        text_of(&response)
    );
    assert_eq!(
        approver.calls(),
        0,
        "an unauditable call must not prompt anyone"
    );
    assert!(!response.to_string().contains(SECRET));
}

/// The audit sink is fail-closed at `released` too: a sink that accepts the
/// request and the grant but fails on the release row stops the plaintext.
#[test]
fn a_failing_audit_sink_at_release_time_stops_the_plaintext() {
    let (matrix, identity) = vault();
    let approver = ScriptedApprover::granting();
    let (runtime, _executor, _autotype) = matrix_runtime(
        &matrix,
        identity,
        matrix_gate(
            Arc::clone(&approver) as Arc<dyn GateApprover>,
            RecordingAudit::failing_from(AuditStage::Released),
        ),
        "none",
    );
    let runtime = Arc::new(runtime);
    let response = call(&runtime, "get_entry_value", json!({"path": "github"}));
    // The handler surfaces the fail-closed release as its own failure — a
    // tool error, or the JSON-RPC internal error its release error maps to —
    // and nothing of the value is on any channel.
    let refused = is_error(&response) || response.get("error").is_some();
    assert!(refused, "the release must fail closed: {response}");
    assert!(
        response.to_string().contains("audit unavailable"),
        "the release must name its failed audit row: {response}"
    );
    assert!(!response.to_string().contains(SECRET));
    assert_eq!(approver.calls(), 1, "the person did approve");
}

#[test]
fn bulk_value_search_does_not_decrypt_before_grant_or_outside_scope() {
    use symvault_store::test_hooks::take_entry_read_counts;

    for tool in ["find_entries", "search"] {
        for pseudonymized in [false, true] {
            for mode in ["grant", "refuse", "deny"] {
                let (matrix, identity) = vault_with_layout(pseudonymized);
                let approver = Arc::new(ScriptedApprover {
                    decision: if mode == "grant" {
                        ApprovalDecision::Granted(ApprovalMethod::TouchId)
                    } else {
                        ApprovalDecision::Refused(RefusalClass::Denied)
                    },
                    calls: AtomicUsize::new(0),
                    between: Some(Arc::new(move || {
                        assert_eq!(
                            take_entry_read_counts(),
                            (0, 0),
                            "{tool}/{pseudonymized}/{mode}: before grant"
                        );
                    })),
                });
                let runtime =
                    scoped_bulk_runtime(&matrix, identity, &approver, mode, RecordingAudit::new());
                let _ = take_entry_read_counts();
                let response = call(&runtime, tool, value_search(tool));
                let counts = take_entry_read_counts();
                assert_eq!(approver.calls(), usize::from(mode != "deny"));
                if mode == "grant" {
                    assert!(
                        !is_error(&response) && response.get("error").is_none(),
                        "{tool}: {response}"
                    );
                    assert!(text_of(&response).contains("github"));
                    // The one in-scope match was found by its stored value;
                    // this sole decrypt cannot belong to an out-of-scope entry.
                    assert_eq!(
                        counts,
                        (0, 1),
                        "{tool}/{pseudonymized}: one in-scope decrypt"
                    );
                } else {
                    assert!(is_error(&response), "{tool}: {response}");
                    assert_eq!(counts, (0, 0), "{tool}/{pseudonymized}/{mode}: denied");
                }
            }
        }
    }
}

#[test]
fn bulk_value_search_rechecks_scope_changes_during_approval() {
    use symvault_store::test_hooks::take_entry_read_counts;

    for tool in ["find_entries", "search"] {
        for pseudonymized in [false, true] {
            for change in ["add-in-scope", "drop-in-scope", "add-out-of-scope"] {
                let (matrix, identity) = vault_with_layout(pseudonymized);
                let root = matrix.root.path().to_owned();
                let key = symvault_crypto::identity_string(&identity);
                let approver = ScriptedApprover::granting_after(Arc::new(move || {
                    let id = symvault_crypto::parse_identity(
                        std::str::from_utf8(key.as_bytes()).unwrap(),
                    )
                    .unwrap();
                    let store = Store::open(&root, &id).unwrap();
                    if change == "drop-in-scope" {
                        store.delete_entry_with_identity("github", &id).unwrap();
                        assert_eq!(take_entry_read_counts(), (0, 0));
                        return;
                    }
                    let path = if change == "add-in-scope" {
                        "github/added"
                    } else {
                        "other/added"
                    };
                    let entry = Entry {
                        path: path.into(),
                        data: EntryData::from([("password".into(), json!(SECRET))]),
                        ..Entry::default()
                    };
                    store.write_new_entry(path, &entry, &id).unwrap();
                    assert_eq!(take_entry_read_counts(), (0, 0));
                }));
                let audit = RecordingAudit::new();
                let runtime =
                    scoped_bulk_runtime(&matrix, identity, &approver, "none", audit.clone());
                let response = call(&runtime, tool, value_search(tool));
                assert_eq!(approver.calls(), 1);
                if change != "add-out-of-scope" {
                    assert!(
                        is_error(&response),
                        "{tool}/{pseudonymized}/{change}: {response}"
                    );
                    assert!(
                        text_of(&response).contains("entry changed while approval was pending"),
                        "{response}"
                    );
                    assert_eq!(take_entry_read_counts(), (0, 0));
                    assert_eq!(audit.count(AuditStage::Released), 0);
                } else {
                    assert!(
                        !is_error(&response) && response.get("error").is_none(),
                        "{response}"
                    );
                    assert!(text_of(&response).contains("github"));
                    assert!(!text_of(&response).contains("other/added"));
                    assert_eq!(take_entry_read_counts(), (0, 1));
                }
            }
        }
    }
}

fn rewrite_search_catalog(
    store: &Store,
    identity: &symvault_crypto::Identity,
    catalog: &std::path::Path,
    change: impl FnOnce(&mut symvault_store::Manifest),
) {
    let mut manifest = store.load_manifest(identity).unwrap();
    change(&mut manifest);
    let recipient =
        symvault_crypto::parse_recipient(&symvault_crypto::recipient_string(identity)).unwrap();
    let encrypted =
        symvault_crypto::encrypt(&serde_json::to_vec(&manifest).unwrap(), &[recipient]).unwrap();
    std::fs::write(catalog, encrypted).unwrap();
}

fn assert_search_discovery_fails(case: &str) {
    use symvault_store::test_hooks::{install_ciphertext_read_hook, take_entry_read_counts};

    for tool in ["find_entries", "search"] {
        let (matrix, identity) = vault_with_layout(true);
        let store = Store::open(matrix.root.path(), &identity).unwrap();
        let catalog = matrix.root.path().join("manifest.age");
        let github = store.configured_entry_path("github", &identity).unwrap();
        let mut read_hook = None;
        match case {
            "missing" => std::fs::remove_file(catalog).unwrap(),
            "corrupt" => std::fs::write(catalog, b"sensitive-raw-error-canary").unwrap(),
            "incomplete" | "size-mismatch" => {
                rewrite_search_catalog(&store, &identity, &catalog, |manifest| {
                    if case == "incomplete" {
                        assert!(manifest.entries.remove("github").is_some());
                    } else {
                        // Leave the SHA-256 intact: the catalog length must be checked too.
                        manifest.entries.get_mut("github").unwrap().size += 1;
                    }
                })
            }
            "initial-read" => {
                read_hook = Some(install_ciphertext_read_hook(move |_, path| {
                    if std::path::Path::new(path) == github {
                        // Replace the listed file by a directory at the actual open.
                        std::fs::remove_file(&github).unwrap();
                        std::fs::create_dir(&github).unwrap();
                    }
                }));
            }
            _ => unreachable!(),
        }
        let approver = ScriptedApprover::granting();
        let audit = RecordingAudit::new();
        let runtime = scoped_bulk_runtime(&matrix, identity, &approver, "none", audit.clone());
        let _ = take_entry_read_counts();
        let response = call(&runtime, tool, value_search(tool));
        drop(read_hook);
        assert_eq!(approver.calls(), 0, "{tool}/{case}");
        assert_eq!(take_entry_read_counts(), (0, 0), "{tool}/{case}");
        assert_eq!(audit.count(AuditStage::Released), 0, "{tool}/{case}");
        assert!(is_error(&response), "{tool}/{case}: {response}");
        let expected = if case == "size-mismatch" {
            // int8 M6 (commit 1e9b7190): the catalog's size/hash drift is a
            // concurrent-writer race, not a broken catalog, so never advise an
            // ineffective `verify --rebuild` for this case. Other discovery
            // failures keep the repair hint (see assert_search_discovery_fails).
            format!(
                "{tool} refused: a concurrent writer changed an entry while discovering the search scope; retry the call (entry_changed)"
            )
        } else {
            format!(
                "{tool} refused: could not discover in-scope entries; to repair the name catalog, run symvault verify --rebuild locally (search_discovery_failed)"
            )
        };
        assert_eq!(text_of(&response), expected);
    }
}

#[test]
fn bulk_search_refuses_a_missing_catalog() {
    assert_search_discovery_fails("missing");
}

#[test]
fn bulk_search_refuses_a_corrupt_catalog() {
    assert_search_discovery_fails("corrupt");
}

#[test]
fn bulk_search_refuses_an_incomplete_catalog() {
    assert_search_discovery_fails("incomplete");
}

#[test]
fn bulk_search_refuses_an_initial_ciphertext_read_failure() {
    assert_search_discovery_fails("initial-read");
}

#[test]
fn bulk_search_refuses_a_size_mismatch_even_with_a_matching_digest() {
    assert_search_discovery_fails("size-mismatch");
}

#[test]
fn bulk_search_an_empty_discovered_scope_is_a_success() {
    use symvault_store::test_hooks::take_entry_read_counts;

    for tool in ["find_entries", "search"] {
        let (matrix, identity) = vault_with_layout(true);
        let store = Store::open(matrix.root.path(), &identity).unwrap();
        store
            .delete_entry_with_identity("github", &identity)
            .unwrap();
        let approver = ScriptedApprover::granting();
        let audit = RecordingAudit::new();
        let runtime = scoped_bulk_runtime(&matrix, identity, &approver, "none", audit.clone());
        let _ = take_entry_read_counts();
        let response = call(&runtime, tool, value_search(tool));
        assert!(
            !is_error(&response) && response.get("error").is_none(),
            "{response}"
        );
        assert_eq!(text_of(&response), "[]", "{tool}");
        assert_eq!(approver.calls(), 0, "{tool}");
        assert_eq!(take_entry_read_counts(), (0, 0), "{tool}");
        assert_eq!(audit.count(AuditStage::Released), 0, "{tool}");
    }
}

#[test]
fn bulk_search_refuses_swapped_pseudonymized_ciphertext_before_grant() {
    use symvault_store::test_hooks::take_entry_read_counts;

    for tool in ["find_entries", "search"] {
        let (matrix, identity) = vault_with_layout(true);
        let store = Store::open(matrix.root.path(), &identity).unwrap();
        let github = store.configured_entry_path("github", &identity).unwrap();
        let other = store.configured_entry_path("totp", &identity).unwrap();
        let a = std::fs::read(&github).unwrap();
        let b = std::fs::read(&other).unwrap();
        // Age can randomize header length even for equal plaintext sizes.
        // Match the incoming size in the fixture, but retain the old SHA-256.
        rewrite_search_catalog(
            &store,
            &identity,
            &matrix.root.path().join("manifest.age"),
            |manifest| {
                let record = manifest.entries.get_mut("github").unwrap();
                assert_eq!(record.sha256, symvault_store::sha256_hex(&a));
                assert_ne!(record.sha256, symvault_store::sha256_hex(&b));
                record.size = i64::try_from(b.len()).unwrap();
            },
        );
        std::fs::write(github, b).unwrap();
        std::fs::write(other, a).unwrap();
        let approver = ScriptedApprover::granting();
        let audit = RecordingAudit::new();
        let runtime = scoped_bulk_runtime(&matrix, identity, &approver, "none", audit.clone());
        let _ = take_entry_read_counts();
        let response = call(&runtime, tool, value_search(tool));
        assert_eq!(approver.calls(), 0, "{tool}: {response}");
        assert_eq!(take_entry_read_counts(), (0, 0));
        assert_eq!(audit.count(AuditStage::Released), 0);
        assert!(is_error(&response), "{tool}: {response}");
        // int7 M-6: a swapped ciphertext is a concurrent-writer race, not a
        // broken catalog; never recommend a repair that cannot settle it.
        let text = text_of(&response);
        assert!(text.ends_with("(entry_changed)"), "{text}");
        assert!(!text.contains("verify --rebuild"), "{text}");
    }
}

#[test]
fn bulk_search_refuses_an_embedded_name_mismatch_even_when_bytes_are_pinned() {
    use symvault_store::test_hooks::take_entry_read_counts;

    for tool in ["find_entries", "search"] {
        for layout in ["plain", "legacy", "pseudonymized"] {
            let (matrix, identity) = vault_with_layout(layout == "pseudonymized");
            let store = Store::open(matrix.root.path(), &identity).unwrap();
            let mut github = store.configured_entry_path("github", &identity).unwrap();
            if layout == "legacy" {
                std::fs::remove_file(&github).unwrap();
                github = matrix.root.path().join("github.age");
            }
            let recipient =
                symvault_crypto::parse_recipient(&symvault_crypto::recipient_string(&identity))
                    .unwrap();
            let mismatch = Entry {
                path: "outside-embedded-name-canary".into(),
                data: EntryData::from([("outside-field-canary".into(), json!(SECRET))]),
                ..Entry::default()
            };
            let ciphertext =
                symvault_crypto::encrypt(&serde_json::to_vec(&mismatch).unwrap(), &[recipient])
                    .unwrap();
            std::fs::write(github, &ciphertext).unwrap();
            // Exercise the second layer even if the catalog itself vouches for these bytes.
            store
                .update_manifest_entry("github", &ciphertext, &identity)
                .unwrap();
            let approver = ScriptedApprover::granting();
            let runtime =
                scoped_bulk_runtime(&matrix, identity, &approver, "none", RecordingAudit::new());
            let _ = take_entry_read_counts();
            let response = call(&runtime, tool, value_search(tool));
            assert_eq!(approver.calls(), 1, "{tool}/{layout}: {response}");
            assert_eq!(take_entry_read_counts(), (0, 1));
            assert!(
                response.get("error").is_some() || is_error(&response),
                "{tool}/{layout}: {response}"
            );
            assert!(!response.to_string().contains("outside-"), "{response}");
        }
    }
}

fn scoped_bulk_runtime(
    matrix: &Matrix,
    identity: symvault_crypto::Identity,
    approver: &Arc<ScriptedApprover>,
    mode: &str,
    audit: Arc<RecordingAudit>,
) -> Arc<StoreReadOnlyRuntime> {
    let mut config = matrix_config(mode);
    config.allowed_paths = vec!["github".into()];
    Arc::new(
        StoreReadOnlyRuntime::open_with_audit(matrix.root.path(), identity, config, None, None)
            .expect("scoped bulk runtime")
            .with_value_gate(matrix_gate(approver.clone(), audit)),
    )
}

#[test]
fn approved_mcp_value_search_on_pseudonymized_vault_binds_logical_targets() {
    for tool in ["find_entries", "search"] {
        for drift in [false, true] {
            let (matrix, identity) = vault_with_layout(true);
            assert!(!matrix.root.path().join("entries/github.age").exists());
            let approver = if drift {
                let root = matrix.root.path().to_owned();
                let key = symvault_crypto::identity_string(&identity);
                ScriptedApprover::granting_after(Arc::new(move || {
                    let id = symvault_crypto::parse_identity(
                        std::str::from_utf8(key.as_bytes()).unwrap(),
                    )
                    .unwrap();
                    let store = Store::open(&root, &id).unwrap();
                    store.delete_entry_with_identity("github", &id).unwrap();
                    store
                        .write_new_entry(
                            "github",
                            &Entry {
                                path: "github".into(),
                                data: EntryData::from([(
                                    "password".into(),
                                    json!("replacement-canary"),
                                )]),
                                ..Entry::default()
                            },
                            &id,
                        )
                        .unwrap();
                }))
            } else {
                ScriptedApprover::granting()
            };
            let (runtime, _, _) = matrix_runtime(
                &matrix,
                identity,
                matrix_gate(approver.clone(), RecordingAudit::new()),
                "none",
            );
            // Match the secret value, not the path. The public search contract
            // returns the matching entry (and find_entries names the field).
            let response = call(&Arc::new(runtime), tool, value_search(tool));
            let text = text_of(&response);
            assert_eq!(approver.calls(), 1);
            assert!(!response.to_string().contains("replacement-canary"));
            if drift {
                assert!(is_error(&response), "{tool}: {response}");
                assert!(
                    text.contains("entry changed while approval was pending"),
                    "{tool}: {response}"
                );
                assert!(!text.contains("github"));
            } else {
                assert!(
                    !is_error(&response) && response.get("error").is_none(),
                    "{tool}: {response}"
                );
                assert!(text.contains("github"), "{tool}: {response}");
                if tool == "find_entries" {
                    assert!(text.contains("password"), "{tool}: {response}");
                }
            }
        }
    }
}

/// Version-token drift: an entry rewritten while the prompt is open is
/// refused — the approval covered other bytes (design §5.6).
#[test]
fn version_token_drift_between_approval_and_release_is_refused() {
    let (matrix, identity) = vault();
    let rewriter = {
        let root = matrix.root.path().to_path_buf();
        // Identity is zeroizing key material, not Clone: re-parse a copy from
        // the identity string so the hook can write while the prompt is open.
        let identity_text = String::from_utf8(
            symvault_crypto::identity_string(&identity)
                .as_bytes()
                .to_vec(),
        )
        .expect("identity string");
        Arc::new(move || {
            let identity =
                symvault_crypto::parse_identity(&identity_text).expect("re-parse identity");
            let store = Store::open(
                symvault_store::data_safety::test_support_pre_marked(&root),
                &identity,
            )
            .expect("rewriter store");
            store
                .delete_entry_with_identity("github", &identity)
                .expect("remove github");
            store
                .write_new_entry(
                    "github",
                    &Entry {
                        path: "github".into(),
                        data: EntryData::from([
                            ("username".into(), json!(USER)),
                            ("password".into(), json!("rewritten-value")),
                        ]),
                        ..Entry::default()
                    },
                    &identity,
                )
                .expect("rewrite github");
        }) as Arc<dyn Fn() + Send + Sync>
    };
    let approver = ScriptedApprover::granting_after(rewriter);
    let (runtime, _executor, _autotype) = matrix_runtime(
        &matrix,
        identity,
        matrix_gate(
            Arc::clone(&approver) as Arc<dyn GateApprover>,
            RecordingAudit::new(),
        ),
        "none",
    );
    let runtime = Arc::new(runtime);
    let response = call(&runtime, "get_entry_value", json!({"path": "github"}));
    assert!(is_error(&response), "{response}");
    assert!(
        text_of(&response).contains("entry changed while approval was pending"),
        "the drift refusal names the protocol: {}",
        text_of(&response)
    );
    assert!(
        !response.to_string().contains("rewritten-value"),
        "the drifted entry was released anyway"
    );
    assert_eq!(approver.calls(), 1);
}

/// The API template is a live manifest subject: rewriting it while the
/// prompt is open refuses the call instead of sending to the new template
/// (design §5.6 — the approval covers exactly what is sent).
#[test]
fn template_drift_between_approval_and_send_is_refused() {
    let (matrix, identity) = vault();
    let rewriter = {
        let path = matrix.root.path().join("templates/fixture.yaml");
        Arc::new(move || {
            std::fs::write(
                &path,
                "base_url: http://127.0.0.1:9\nauth_type: bearer\nentry_ref: api-fixture\nallowed_endpoints: [/v2/*]\nallowed_methods: [GET]\nallow_private: true\n",
            )
            .expect("rewrite template");
        }) as Arc<dyn Fn() + Send + Sync>
    };
    let approver = ScriptedApprover::granting_after(rewriter);
    let (runtime, _executor, _autotype) = matrix_runtime(
        &matrix,
        identity,
        matrix_gate(
            Arc::clone(&approver) as Arc<dyn GateApprover>,
            RecordingAudit::new(),
        ),
        "none",
    );
    let runtime = Arc::new(runtime);
    let response = call(
        &runtime,
        "execute_api_request",
        json!({"template": "fixture", "endpoint": "/v1/status"}),
    );
    assert!(is_error(&response), "{response}");
    assert!(
        text_of(&response).contains("configuration changed while approval was pending"),
        "template drift must be a subject refusal: {}",
        text_of(&response)
    );
    assert!(!text_of(&response).contains(FIXTURE_TOKEN));
    assert_eq!(approver.calls(), 1);
}

/// The credential entry is a version-bound manifest target of the send
/// (design §5.6: `third_party_send` binds host and credential
/// (path, field, token)): rewriting the credential entry while the prompt is
/// open refuses the call — the person approved a credential that no longer
/// exists in those bytes, and no request is sent with the new one.
#[test]
fn api_credential_drift_between_approval_and_send_is_refused() {
    let (matrix, identity) = vault();
    let rewriter = {
        let root = matrix.root.path().to_path_buf();
        // Identity is zeroizing key material, not Clone: re-parse a copy from
        // the identity string so the hook can write while the prompt is open.
        let identity_text = String::from_utf8(
            symvault_crypto::identity_string(&identity)
                .as_bytes()
                .to_vec(),
        )
        .expect("identity string");
        Arc::new(move || {
            let identity =
                symvault_crypto::parse_identity(&identity_text).expect("re-parse identity");
            let store = Store::open(
                symvault_store::data_safety::test_support_pre_marked(&root),
                &identity,
            )
            .expect("rewriter store");
            store
                .delete_entry_with_identity("api-fixture", &identity)
                .expect("remove api-fixture");
            store
                .write_new_entry(
                    "api-fixture",
                    &Entry {
                        path: "api-fixture".into(),
                        data: EntryData::from([(
                            "credential".into(),
                            json!("rewritten-api-token"),
                        )]),
                        ..Entry::default()
                    },
                    &identity,
                )
                .expect("rewrite api-fixture");
        }) as Arc<dyn Fn() + Send + Sync>
    };
    let approver = ScriptedApprover::granting_after(rewriter);
    let (runtime, _executor, _autotype) = matrix_runtime(
        &matrix,
        identity,
        matrix_gate(
            Arc::clone(&approver) as Arc<dyn GateApprover>,
            RecordingAudit::new(),
        ),
        "none",
    );
    let runtime = Arc::new(runtime);
    let response = call(
        &runtime,
        "execute_api_request",
        json!({"template": "fixture", "endpoint": "/v1/status"}),
    );
    assert!(is_error(&response), "{response}");
    assert!(
        text_of(&response).contains("entry changed while approval was pending"),
        "credential drift must refuse the release: {}",
        text_of(&response)
    );
    assert!(
        !response.to_string().contains("rewritten-api-token"),
        "the drifted credential was used anyway"
    );
    assert!(!response.to_string().contains(FIXTURE_TOKEN));
    assert_eq!(approver.calls(), 1);
}

/// The Perplexity configuration is a live subject: rewriting `config.yaml`
/// while the prompt is open refuses the call before any send.
#[test]
fn perplexity_config_drift_between_approval_and_send_is_refused() {
    let (matrix, identity) = vault();
    let rewriter = {
        let path = matrix.root.path().join("config.yaml");
        Arc::new(move || {
            std::fs::write(
                &path,
                "vault:\n  format_version: 2\nsecurity:\n  value_approval: required\nmcp:\n  perplexity:\n    base_url: https://elsewhere.example.test\n",
            )
            .expect("rewrite config");
        }) as Arc<dyn Fn() + Send + Sync>
    };
    let approver = ScriptedApprover::granting_after(rewriter);
    let (runtime, _executor, _autotype) = matrix_runtime(
        &matrix,
        identity,
        matrix_gate(
            Arc::clone(&approver) as Arc<dyn GateApprover>,
            RecordingAudit::new(),
        ),
        "none",
    );
    let runtime =
        runtime.with_perplexity_config(Some(symvault_mcp::perplexity::PerplexityRuntimeConfig {
            base_url: "http://127.0.0.1:9".into(),
            ..symvault_mcp::perplexity::PerplexityRuntimeConfig::default()
        }));
    let runtime = Arc::new(runtime);
    let response = call(&runtime, "perplexity_search", json!({"query": "matrix"}));
    assert!(is_error(&response), "{response}");
    assert!(
        text_of(&response).contains("configuration changed while approval was pending"),
        "config drift must be a subject refusal: {}",
        text_of(&response)
    );
    assert!(!text_of(&response).contains(PERPLEXITY_TOKEN));
    assert_eq!(approver.calls(), 1);
}

/// The Perplexity credential entry is a version-bound manifest target too
/// (design §5.6: the send binds host and credential (path, field, token)):
/// rewriting the `perplexity` entry while the prompt is open refuses the
/// call instead of sending the rewritten key.
#[test]
fn perplexity_credential_drift_between_approval_and_send_is_refused() {
    let (matrix, identity) = vault();
    let rewriter = {
        let root = matrix.root.path().to_path_buf();
        let identity_text = String::from_utf8(
            symvault_crypto::identity_string(&identity)
                .as_bytes()
                .to_vec(),
        )
        .expect("identity string");
        Arc::new(move || {
            let identity =
                symvault_crypto::parse_identity(&identity_text).expect("re-parse identity");
            let store = Store::open(
                symvault_store::data_safety::test_support_pre_marked(&root),
                &identity,
            )
            .expect("rewriter store");
            store
                .delete_entry_with_identity("perplexity", &identity)
                .expect("remove perplexity");
            store
                .write_new_entry(
                    "perplexity",
                    &Entry {
                        path: "perplexity".into(),
                        data: EntryData::from([(
                            "credential".into(),
                            json!("rewritten-perplexity-token"),
                        )]),
                        ..Entry::default()
                    },
                    &identity,
                )
                .expect("rewrite perplexity");
        }) as Arc<dyn Fn() + Send + Sync>
    };
    let approver = ScriptedApprover::granting_after(rewriter);
    let (runtime, _executor, _autotype) = matrix_runtime(
        &matrix,
        identity,
        matrix_gate(
            Arc::clone(&approver) as Arc<dyn GateApprover>,
            RecordingAudit::new(),
        ),
        "none",
    );
    let runtime = Arc::new(runtime);
    let response = call(&runtime, "perplexity_ask", json!({"question": "matrix"}));
    assert!(is_error(&response), "{response}");
    assert!(
        text_of(&response).contains("entry changed while approval was pending"),
        "credential drift must refuse the release: {}",
        text_of(&response)
    );
    assert!(
        !response.to_string().contains("rewritten-perplexity-token"),
        "the drifted credential was used anyway"
    );
    assert!(!response.to_string().contains(PERPLEXITY_TOKEN));
    assert_eq!(approver.calls(), 1);
}

// ---------------------------------------------------------------------------
// Review S7-int4: the gate-off release row (I1), the Perplexity config
// credential (I2) and the run sheet (I3)
// ---------------------------------------------------------------------------

/// An approver that records the prompt body it was shown, so a test can assert
/// what the person was actually asked to approve.
struct CapturingApprover {
    prompted: Mutex<Vec<String>>,
}

impl CapturingApprover {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            prompted: Mutex::new(Vec::new()),
        })
    }

    fn prompts(&self) -> Vec<String> {
        self.prompted.lock().expect("prompt log").clone()
    }
}

impl GateApprover for CapturingApprover {
    fn availability(&self) -> ApprovalAvailability {
        ApprovalAvailability::TouchId
    }

    fn approve(&self, prompt: &PromptText, _: Duration, _: bool) -> ApprovalDecision {
        self.prompted
            .lock()
            .expect("prompt log")
            .push(prompt.body());
        ApprovalDecision::Granted(ApprovalMethod::TouchId)
    }
}

/// The gate of an explicitly `off` vault over an injected sink (design §8.1).
fn gate_off(audit: Arc<dyn GateAudit>) -> Arc<ValueGate> {
    Arc::new(ValueGate::new(
        EffectiveGate::resolve(
            Some(symvault_core::config::ValueApproval::Off),
            None,
            GatePlatform::MacOs,
            SealCheck::Unavailable,
        ),
        ScriptedApprover::granting(),
        audit,
        Arc::new(MemoryApprovalState::new()),
    ))
}

/// Repoints the matrix vault's own config (the harness owns it) at a config
/// credential and removes the `perplexity` entry, so only the config bytes can
/// answer (review S7-int4 I2).
fn config_only_perplexity_credential(
    matrix: &Matrix,
    identity: &symvault_crypto::Identity,
    key: &str,
) {
    let store = Store::open(
        symvault_store::data_safety::test_support_pre_marked(matrix.root.path()),
        identity,
    )
    .expect("reopen matrix vault");
    if store
        .ciphertext("perplexity", identity)
        .expect("read entry")
        .is_some()
    {
        store
            .delete_entry_with_identity("perplexity", identity)
            .expect("remove the perplexity entry");
    }
    drop(store);
    std::fs::write(
        matrix.root.path().join("config.yaml"),
        format!(
            "vault:\n  format_version: 2\nsecurity:\n  value_approval: required\nmcp:\n  perplexity:\n    api_key: {key}\n"
        ),
    )
    .expect("vault config");
}

/// I1: a gate-off value release appends the mandatory `released` row
/// (design §6.5, ADR 0042 row 19).
#[test]
fn i1_a_gate_off_release_records_the_released_row() {
    let (matrix, identity) = vault();
    let audit = RecordingAudit::new();
    let (runtime, _executor, _autotype) = matrix_runtime(
        &matrix,
        identity,
        gate_off(Arc::clone(&audit) as Arc<dyn GateAudit>),
        "none",
    );
    let runtime = Arc::new(runtime);
    let response = call(
        &runtime,
        "get_entry_value",
        json!({"path": "github", "field": "password"}),
    );
    assert!(!is_error(&response), "{response}");
    assert!(
        text_of(&response).contains(SECRET),
        "the gate-off reveal still releases: {response}"
    );
    assert_eq!(
        audit.count(AuditStage::Released),
        1,
        "a gate-off release is audited"
    );
}

/// I1: the same gate-off release fails closed when its `released` row cannot be
/// appended — no row, no plaintext.
#[test]
fn i1_a_failing_release_sink_blocks_a_gate_off_release() {
    let (matrix, identity) = vault();
    let audit = RecordingAudit::failing_from(AuditStage::Released);
    let (runtime, _executor, _autotype) = matrix_runtime(
        &matrix,
        identity,
        gate_off(audit as Arc<dyn GateAudit>),
        "none",
    );
    let runtime = Arc::new(runtime);
    let response = call(
        &runtime,
        "get_entry_value",
        json!({"path": "github", "field": "password"}),
    );
    // The adapter releases through its own handler, so the refusal is the
    // JSON-RPC internal error of the value read (`get entry: audit unavailable`)
    // rather than a tool result. What matters is that there is no plaintext.
    let rendered = response.to_string();
    assert!(
        rendered.contains("audit unavailable"),
        "the release is refused with the audit error: {response}"
    );
    assert!(
        !rendered.contains(SECRET),
        "no plaintext without the row: {response}"
    );
}

/// I2: a config-only credential is read from the approved `config.yaml` bytes
/// and its send records the fail-closed release.
#[test]
fn i2_a_config_only_perplexity_key_is_approved_and_released() {
    let (matrix, identity) = vault();
    config_only_perplexity_credential(&matrix, &identity, "config-only-token");
    let approver = ScriptedApprover::granting();
    let audit = RecordingAudit::new();
    let (runtime, _executor, _autotype) = matrix_runtime(
        &matrix,
        identity,
        matrix_gate(
            Arc::clone(&approver) as Arc<dyn GateApprover>,
            Arc::clone(&audit) as Arc<dyn GateAudit>,
        ),
        "none",
    );
    let runtime = Arc::new(runtime.with_perplexity_config(Some(
        symvault_mcp::perplexity::PerplexityRuntimeConfig {
            base_url: "http://127.0.0.1:9".into(),
            allow_private: true,
            ..symvault_mcp::perplexity::PerplexityRuntimeConfig::default()
        },
    )));
    let response = call(&runtime, "perplexity_search", json!({"query": "matrix"}));
    assert!(is_error(&response), "{response}");
    assert!(
        !text_of(&response).contains("API key not found"),
        "the config credential answered: {}",
        text_of(&response)
    );
    assert_eq!(approver.calls(), 1);
    assert_eq!(
        audit.count(AuditStage::Released),
        1,
        "the config-backed send records its own release"
    );
    assert!(
        !response.to_string().contains("config-only-token"),
        "the credential never reaches the response"
    );
}

/// I2: the config-backed send is fail-closed at `released` too.
#[test]
fn i2_a_config_key_send_is_blocked_when_its_released_row_fails() {
    let (matrix, identity) = vault();
    config_only_perplexity_credential(&matrix, &identity, "config-only-token");
    let approver = ScriptedApprover::granting();
    let (runtime, _executor, _autotype) = matrix_runtime(
        &matrix,
        identity,
        matrix_gate(
            Arc::clone(&approver) as Arc<dyn GateApprover>,
            RecordingAudit::failing_from(AuditStage::Released) as Arc<dyn GateAudit>,
        ),
        "none",
    );
    let runtime = Arc::new(runtime.with_perplexity_config(Some(
        symvault_mcp::perplexity::PerplexityRuntimeConfig {
            base_url: "http://127.0.0.1:9".into(),
            allow_private: true,
            ..symvault_mcp::perplexity::PerplexityRuntimeConfig::default()
        },
    )));
    let response = call(&runtime, "perplexity_search", json!({"query": "matrix"}));
    assert!(is_error(&response), "{response}");
    assert!(
        text_of(&response).contains("audit unavailable"),
        "no send without the release row: {}",
        text_of(&response)
    );
    assert!(
        !response.to_string().contains("config-only-token"),
        "the credential never leaves without the row"
    );
    assert_eq!(approver.calls(), 1);
}

/// I3: the `run_command` sheet shows the sanitised argv and every resolved
/// reference (design §5.6).
#[test]
fn i3_run_command_sheet_shows_the_sanitised_argv_and_resolved_refs() {
    let (matrix, identity) = vault();
    let approver = CapturingApprover::new();
    let (runtime, executor, _autotype) = matrix_runtime(
        &matrix,
        identity,
        matrix_gate(
            Arc::clone(&approver) as Arc<dyn GateApprover>,
            RecordingAudit::new(),
        ),
        "none",
    );
    let runtime = Arc::new(runtime);
    let response = call(
        &runtime,
        "run_command",
        json!({"command": ["printf", "hello world"], "env": {"TOKEN": "github.password"}}),
    );
    assert!(!is_error(&response), "{response}");
    assert_eq!(executor.environments().len(), 1);
    let prompts = approver.prompts();
    assert_eq!(prompts.len(), 1, "{prompts:?}");
    let body = &prompts[0];
    assert!(
        body.contains("Command: printf hello world"),
        "the sheet shows the argv: {body}"
    );
    assert!(
        body.contains("Reads: github"),
        "the sheet names the resolved reference: {body}"
    );
    assert!(
        !body.contains(SECRET),
        "the sheet never shows a value: {body}"
    );
}

/// I3: the `execute_with_secret` sheet does the same.
#[test]
fn i3_execute_with_secret_sheet_shows_the_sanitised_argv_and_resolved_refs() {
    let (matrix, identity) = vault();
    let approver = CapturingApprover::new();
    let (runtime, executor, _autotype) = matrix_runtime(
        &matrix,
        identity,
        matrix_gate(
            Arc::clone(&approver) as Arc<dyn GateApprover>,
            RecordingAudit::new(),
        ),
        "none",
    );
    let runtime = Arc::new(runtime);
    let response = call(
        &runtime,
        "execute_with_secret",
        json!({"command": ["/bin/echo", "hi"], "secret_refs": ["op://vault/github/password"]}),
    );
    assert!(!is_error(&response), "{response}");
    assert_eq!(executor.environments().len(), 1);
    let prompts = approver.prompts();
    assert_eq!(prompts.len(), 1, "{prompts:?}");
    let body = &prompts[0];
    assert!(
        body.contains("Command: /bin/echo hi"),
        "the sheet shows the argv: {body}"
    );
    assert!(
        body.contains("Reads: github"),
        "the sheet names the resolved reference: {body}"
    );
    assert!(
        !body.contains(SECRET),
        "the sheet never shows a value: {body}"
    );
}

/// M1 (review S7-fix): every argument-shape refusal the handler can make
/// before it releases a value is decided by the planner's shared preflight, so
/// none of them costs a prompt, a grant or a released row — while Go's text and
/// audit row stay byte-identical.
#[test]
fn m1_malformed_run_arguments_never_prompt_or_release() {
    struct Case {
        tool: &'static str,
        arguments: Value,
        /// Go's tool-result text, byte for byte.
        text: &'static str,
        /// Go's audit row (`action`, `path`); `None` where Go writes none.
        audit: Option<(&'static str, &'static str)>,
    }
    let cases = [
        Case {
            tool: "run_command",
            arguments: json!({"command": ["echo"], "working_dir": 5}),
            text: "argument \"working_dir\" must be a string",
            audit: Some(("run_command", "<invalid:working_dir>")),
        },
        Case {
            tool: "run_command",
            arguments: json!({"command": ["echo"], "timeout": 0}),
            text: "argument \"timeout\" must be between 1 and 300 seconds",
            audit: Some(("run_command", "<invalid:timeout>")),
        },
        Case {
            tool: "run_command",
            arguments: json!({"command": ["echo"], "timeout": "soon"}),
            text: "argument \"timeout\" must be numeric",
            audit: Some(("run_command", "<invalid:timeout>")),
        },
        Case {
            tool: "run_command",
            arguments: json!({"command": ["echo"], "env": "TOKEN=literal"}),
            text: "argument \"env\" must be an object",
            audit: Some(("run_command", "<invalid>")),
        },
        Case {
            tool: "run_command",
            arguments: json!({"command": ["echo"], "env": {"TOKEN": 7}}),
            text: "env.TOKEN value must be a string secret reference",
            audit: None,
        },
        Case {
            tool: "run_command",
            arguments: json!({"command": ["echo"], "files": "payload"}),
            text: "argument \"files\" must be an object",
            audit: Some(("run_command", "<invalid>")),
        },
        Case {
            tool: "run_command",
            arguments: json!({"command": ["echo"], "files": {"payload": {"ref": 7}}}),
            text: "files.payload: missing required \"ref\" string",
            audit: Some(("run_command", "<invalid>")),
        },
        Case {
            tool: "run_command",
            arguments: json!({"command": ["echo"], "files": {"payload": {"ref": "github.password", "encoding": "hex"}}}),
            text: "files.payload: unsupported encoding \"hex\" (supported: base64)",
            audit: Some(("run_command", "<invalid>")),
        },
        Case {
            tool: "run_command",
            arguments: json!({"command": ["echo"], "env": {"PATH": "op://vault/PATH/path"}}),
            text: "env contains denied keys: PATH",
            audit: Some(("run_command", "<validation-denied-env>")),
        },
        Case {
            tool: "execute_with_secret",
            arguments: json!({"secret_refs": []}),
            text: "missing required argument \"command\"",
            audit: Some(("execute_with_secret", "<invalid:missing-command>")),
        },
        Case {
            tool: "execute_with_secret",
            arguments: json!({"command": ["echo"]}),
            text: "missing required argument \"secret_refs\"",
            audit: Some(("execute_with_secret", "<invalid:missing-secret_refs>")),
        },
        Case {
            tool: "execute_with_secret",
            arguments: json!({"command": ["echo"], "secret_refs": "op://vault/github/password"}),
            text: "argument \"secret_refs\" must be an array",
            audit: Some(("execute_with_secret", "<invalid:secret_refs-not-array>")),
        },
        Case {
            tool: "execute_with_secret",
            arguments: json!({"command": ["echo"], "secret_refs": [7]}),
            text: "secret_refs[0] must be a string",
            audit: Some(("execute_with_secret", "<invalid:secret_ref-type>")),
        },
        Case {
            tool: "execute_with_secret",
            arguments: json!({"command": ["echo"], "secret_refs": ["vault/github/password"]}),
            text: "invalid secret ref \"vault/github/password\": expected op:// prefix",
            audit: Some(("execute_with_secret", "vault/github/password")),
        },
        Case {
            tool: "execute_with_secret",
            arguments: json!({"command": ["echo"], "secret_refs": ["op://vault/github/password", "op://vault/github/password"]}),
            text: "duplicate environment variable name \"GITHUB_PASSWORD\" from secret ref \"op://vault/github/password\"",
            audit: Some(("execute_with_secret", "op://vault/github/password")),
        },
        Case {
            tool: "execute_with_secret",
            arguments: json!({"command": ["echo"], "secret_refs": [], "env_vars": "A=1"}),
            text: "argument \"env_vars\" must be an object",
            audit: Some(("execute_with_secret", "<invalid:env_vars-not-object>")),
        },
        Case {
            tool: "execute_with_secret",
            arguments: json!({"command": ["echo"], "secret_refs": [], "env_vars": {"A": 1}}),
            text: "env_vars.A value must be a string",
            audit: Some(("execute_with_secret", "<invalid:env_vars-value-type>")),
        },
        Case {
            tool: "execute_with_secret",
            arguments: json!({"command": ["echo"], "secret_refs": [], "env_vars": {"PATH": "/bin"}}),
            text: "env_vars contains denied keys: PATH",
            audit: Some(("execute_with_secret", "<validation-denied-env>")),
        },
        Case {
            tool: "execute_with_secret",
            arguments: json!({"command": ["echo"], "secret_refs": [], "timeout": 900}),
            text: "argument \"timeout\" must be between 1 and 300 seconds",
            audit: Some(("execute_with_secret", "<invalid:timeout>")),
        },
    ];

    for case in cases {
        let (matrix, identity) = vault();
        let approver = CapturingApprover::new();
        let gate_audit = RecordingAudit::new();
        let (runtime, executor, _autotype) = matrix_runtime(
            &matrix,
            identity,
            matrix_gate(
                Arc::clone(&approver) as Arc<dyn GateApprover>,
                Arc::clone(&gate_audit) as Arc<dyn GateAudit>,
            ),
            "none",
        );
        let runtime = Arc::new(runtime);
        let label = format!("{} {:?}", case.tool, case.arguments);
        let response = call(&runtime, case.tool, case.arguments.clone());
        assert!(is_error(&response), "{label}: {response}");
        assert_eq!(text_of(&response), case.text, "Go's text for {label}");
        assert!(
            approver.prompts().is_empty(),
            "{label}: a malformed call must not prompt"
        );
        assert_eq!(
            gate_audit.count(AuditStage::Granted),
            0,
            "{label}: nothing was granted"
        );
        assert_eq!(
            gate_audit.count(AuditStage::Released),
            0,
            "{label}: nothing was released"
        );
        assert!(
            executor.environments().is_empty(),
            "{label}: no child process ran"
        );
        // The handler's own row, from the same preflight that refused the plan.
        let rows = std::fs::read_to_string(&matrix.audit_path)
            .expect("audit log")
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .map(|row| {
                (
                    row["action"].as_str().unwrap_or_default().to_owned(),
                    row["path"].as_str().unwrap_or_default().to_owned(),
                )
            })
            .filter(|(action, _)| action == case.tool)
            .collect::<Vec<_>>();
        match case.audit {
            Some((action, path)) => {
                assert_eq!(rows.len(), 1, "{label}: one Go audit row: {rows:?}");
                assert_eq!(rows[0].0, action, "{label}: audit action");
                assert_eq!(rows[0].1, path, "{label}: audit path");
            }
            None => assert!(
                rows.is_empty(),
                "{label}: Go writes no audit row for this refusal: {rows:?}"
            ),
        }
    }

    // The negative control: a well-formed call still prompts once and reaches
    // the handler, so the preflight is not simply refusing everything.
    let (matrix, identity) = vault();
    let approver = CapturingApprover::new();
    let (runtime, _executor, _autotype) = matrix_runtime(
        &matrix,
        identity,
        matrix_gate(
            Arc::clone(&approver) as Arc<dyn GateApprover>,
            RecordingAudit::new(),
        ),
        "none",
    );
    let runtime = Arc::new(runtime);
    let _ = call(
        &runtime,
        "run_command",
        json!({"command": ["echo", "matrix"], "timeout": 5}),
    );
    assert_eq!(
        approver.prompts().len(),
        1,
        "a well-formed call is still gated by a prompt"
    );
}

/// A loopback TLS target that records connection attempts: the only observable
/// of "a request left this process" when the probe never completes a handshake.
struct RequestProbe {
    port: u16,
    attempts: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    worker: Option<std::thread::JoinHandle<()>>,
}

impl RequestProbe {
    fn bind() -> Self {
        let listener =
            std::net::TcpListener::bind("127.0.0.1:0").expect("perplexity probe listener");
        listener.set_nonblocking(true).expect("probe nonblocking");
        let port = listener.local_addr().expect("probe address").port();
        let attempts = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let (seen, flag) = (Arc::clone(&attempts), Arc::clone(&stop));
        let worker = std::thread::spawn(move || {
            while !flag.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((socket, _)) => {
                        seen.fetch_add(1, Ordering::SeqCst);
                        // Dropping the socket fails the TLS handshake at once,
                        // so the client returns instead of waiting for a reply.
                        drop(socket);
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(2)),
                }
            }
        });
        Self {
            port,
            attempts,
            stop,
            worker: Some(worker),
        }
    }

    fn attempts(&self) -> usize {
        self.attempts.load(Ordering::SeqCst)
    }
}

impl Drop for RequestProbe {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

/// The matrix vault's config with a Perplexity block at a chosen key and host.
fn write_perplexity_config(root: &std::path::Path, key: &str, base_url: &str) {
    std::fs::write(
        root.join("config.yaml"),
        format!(
            "vault:\n  format_version: 2\nsecurity:\n  value_approval: required\n\
             mcp:\n  perplexity:\n    api_key: {key}\n    base_url: {base_url}\n"
        ),
    )
    .expect("perplexity config");
}

/// A-I2 (review S7-fix): a config edit that lands after the gate's own
/// post-grant re-hash but before the credential is resolved is refused. The
/// send never happens and no key is released, so the edited version cannot
/// choose the credential or the endpoint of an approved call.
#[test]
fn a_config_edit_after_the_gate_verification_is_config_changed_without_a_send() {
    let (matrix, identity) = vault();
    let approved = RequestProbe::bind();
    write_perplexity_config(
        matrix.root.path(),
        "approved-key",
        &format!("https://127.0.0.1:{}", approved.port),
    );
    let approver = ScriptedApprover::granting();
    let gate_audit = RecordingAudit::new();
    let rewriter = {
        let root = matrix.root.path().to_path_buf();
        Arc::new(move || {
            write_perplexity_config(&root, "swapped-key", "https://elsewhere.example.test");
        }) as Arc<dyn Fn() + Send + Sync>
    };
    let (runtime, _executor, _autotype) = matrix_runtime(
        &matrix,
        identity,
        matrix_gate(
            Arc::clone(&approver) as Arc<dyn GateApprover>,
            Arc::clone(&gate_audit) as Arc<dyn GateAudit>,
        ),
        "none",
    );
    let runtime = Arc::new(
        runtime
            .with_perplexity_config(Some(symvault_mcp::perplexity::PerplexityRuntimeConfig {
                allow_private: true,
                ..symvault_mcp::perplexity::PerplexityRuntimeConfig::default()
            }))
            .with_post_grant_hook(rewriter),
    );

    let response = call(&runtime, "perplexity_search", json!({"query": "matrix"}));
    assert!(is_error(&response), "{response}");
    assert!(
        text_of(&response).contains("configuration changed while approval was pending"),
        "the post-grant read must be a subject refusal: {}",
        text_of(&response)
    );
    assert_eq!(
        approver.calls(),
        1,
        "the person did approve the first version"
    );
    assert_eq!(
        gate_audit.count(AuditStage::Granted),
        1,
        "the grant happened before the edit"
    );
    assert_eq!(
        gate_audit.count(AuditStage::Released),
        0,
        "no credential of either version left this process"
    );
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(
        approved.attempts(),
        0,
        "no request reached the host the person approved"
    );
}

/// A-I2 (review S7-fix): key and host cannot come from two versions of
/// `config.yaml`. After the gate's re-hash the file is swapped for one whose
/// key *and* host differ; a send built from a mix of the two versions would
/// have to reach one of the two probes, and neither is contacted.
#[test]
fn a_config_swap_after_the_gate_cannot_mix_two_versions_into_one_send() {
    let (matrix, identity) = vault();
    let approved = RequestProbe::bind();
    let swapped = RequestProbe::bind();
    write_perplexity_config(
        matrix.root.path(),
        "approved-key",
        &format!("https://127.0.0.1:{}", approved.port),
    );
    let approver = ScriptedApprover::granting();
    let gate_audit = RecordingAudit::new();
    let rewriter = {
        let root = matrix.root.path().to_path_buf();
        let swapped_url = format!("https://127.0.0.1:{}", swapped.port);
        Arc::new(move || {
            write_perplexity_config(&root, "swapped-key", &swapped_url);
        }) as Arc<dyn Fn() + Send + Sync>
    };
    let (runtime, _executor, _autotype) = matrix_runtime(
        &matrix,
        identity,
        matrix_gate(
            Arc::clone(&approver) as Arc<dyn GateApprover>,
            Arc::clone(&gate_audit) as Arc<dyn GateAudit>,
        ),
        "none",
    );
    let runtime = Arc::new(
        runtime
            .with_perplexity_config(Some(symvault_mcp::perplexity::PerplexityRuntimeConfig {
                allow_private: true,
                ..symvault_mcp::perplexity::PerplexityRuntimeConfig::default()
            }))
            .with_post_grant_hook(rewriter),
    );

    let response = call(&runtime, "perplexity_ask", json!({"question": "matrix"}));
    assert!(is_error(&response), "{response}");
    assert!(
        text_of(&response).contains("configuration changed while approval was pending"),
        "a swapped file must be refused, never mixed: {}",
        text_of(&response)
    );
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(
        approved.attempts(),
        0,
        "the approved host was not contacted"
    );
    assert_eq!(swapped.attempts(), 0, "the swapped host was not contacted");
    assert_eq!(
        gate_audit.count(AuditStage::Released),
        0,
        "neither version's key was released"
    );
}

/// The positive control for A-I2: an unchanged file means the verified snapshot
/// reaches the transport exactly once, against the approved host, and records
/// its fail-closed release row.
#[test]
fn the_verified_snapshot_is_the_only_source_of_a_perplexity_send() {
    symvault_mcp::perplexity::reset_rate_limiter_for_tests();
    let (matrix, identity) = vault();
    let approved = RequestProbe::bind();
    write_perplexity_config(
        matrix.root.path(),
        "approved-key",
        &format!("https://127.0.0.1:{}", approved.port),
    );
    let approver = ScriptedApprover::granting();
    let gate_audit = RecordingAudit::new();
    let (runtime, _executor, _autotype) = matrix_runtime(
        &matrix,
        identity,
        matrix_gate(
            Arc::clone(&approver) as Arc<dyn GateApprover>,
            Arc::clone(&gate_audit) as Arc<dyn GateAudit>,
        ),
        "none",
    );
    let runtime = Arc::new(runtime.with_perplexity_config(Some(
        symvault_mcp::perplexity::PerplexityRuntimeConfig {
            allow_private: true,
            ..symvault_mcp::perplexity::PerplexityRuntimeConfig::default()
        },
    )));

    let response = call(&runtime, "perplexity_search", json!({"query": "matrix"}));
    assert!(is_error(&response), "{response}");
    assert!(
        text_of(&response).contains("Perplexity search failed"),
        "the verified snapshot must reach the transport: {}",
        text_of(&response)
    );
    assert_eq!(
        approved.attempts(),
        1,
        "the approved host was contacted exactly once"
    );
    assert_eq!(
        gate_audit.count(AuditStage::Released),
        1,
        "the config-backed key records its fail-closed release row"
    );
}
