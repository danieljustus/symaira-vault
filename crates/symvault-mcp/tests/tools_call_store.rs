#[path = "support/gate.rs"]
#[allow(unused_imports)]
mod gate;

use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::sync::{Arc, Mutex};
use symvault_core::policy::{Action, Conditions, Engine, Policy, Rule};
use symvault_core::session::MemoryKeyring;
use symvault_crypto::generate_identity;
use symvault_mcp::{
    ProtocolHandler, ReadOnlyRuntimeConfig, ReadOnlyUnavailableTool, StoreReadOnlyRuntime,
    ToolCallRuntime, read_only_tool_names, run_stream,
};
use symvault_store::{Entry, EntryMetadata, SecretMetadata, Store};
use tempfile::tempdir;

#[path = "support/metadata_allowlist.rs"]
mod metadata_allowlist;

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
    source_hash: Option<String>,
}

#[derive(Debug, Deserialize)]
struct Case {
    name: String,
    input: Vec<String>,
    output: Vec<Value>,
}

fn fixture_config() -> ReadOnlyRuntimeConfig {
    let unavailable_tools = vec![
        ReadOnlyUnavailableTool {
            name: "execute_api_request".into(),
            code: "not_available".into(),
            reason: "mcp.Tool is not available in the current environment".into(),
        },
        ReadOnlyUnavailableTool {
            name: "get_entry_value".into(),
            code: "blocked_by_agent".into(),
            reason: "Tool \"get_entry_value\" requires tier \"standard\"".into(),
        },
        ReadOnlyUnavailableTool {
            name: "generate_totp".into(),
            code: "not_available".into(),
            reason: "mcp.Tool is not available in the current environment".into(),
        },
    ];
    let available_tools = [
        "get_auth_status",
        "set_auth_method",
        "symaira_audit_self",
        "autotype",
        "prepare_payment",
        "copy_to_clipboard",
        "delete_entry",
        "execute_with_secret",
        "find_entries",
        "generate_password",
        "get_entry",
        "get_entry_metadata",
        "health",
        "list_entries",
        "perplexity_search",
        "perplexity_ask",
        "request_credential",
        "run_command",
        "sanitize_output",
        "symaira_search",
        "search",
        "fetch",
        "secure_input",
        "set_entry_field",
        "request_share",
        "approve_share",
        "revoke_share",
        "list_shares",
        "generate_template",
        "secret_unseal",
        "symaira_whoami",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    ReadOnlyRuntimeConfig {
        server_name: "Symaira Vault MCP".into(),
        server_version: "1.0.0".into(),
        transport: "stdio".into(),
        agent_name: "fixture".into(),
        approval_mode: "none".into(),
        allowed_paths: vec!["*".into()],
        available_tools,
        unavailable_tools,
        vault_dir: "<fixture-vault>".into(),
        vault_unlocked: true,
        ..ReadOnlyRuntimeConfig::default()
    }
}

fn policy() -> Engine {
    Engine::new([Policy {
        version: "1".into(),
        description: "synthetic MCP read fixture".into(),
        rules: vec![Rule {
            name: "allow fixture reads".into(),
            priority: 10,
            conditions: Conditions {
                agent_id: "fixture".into(),
                path: "*".into(),
                ..Conditions::default()
            },
            action: Action::Allow,
        }],
    }])
}

#[test]
fn fetch_id_uses_get_policy_before_storage() {
    let (root, identity) = write_synthetic_vault();
    let mut available_tools = read_only_tool_names();
    available_tools.push("fetch".into());
    let runtime = StoreReadOnlyRuntime::open_with_audit(
        root.path(),
        identity,
        ReadOnlyRuntimeConfig {
            agent_name: "fixture".into(),
            can_read_values: true,
            allowed_paths: vec!["*".into()],
            available_tools,
            ..ReadOnlyRuntimeConfig::default()
        },
        Some(Engine::new([Policy {
            version: "1".into(),
            description: "deny fetch fixture".into(),
            rules: vec![Rule {
                name: "deny fetch id".into(),
                priority: 10,
                conditions: Conditions {
                    agent_id: "fixture".into(),
                    path: "github".into(),
                    action: "get".into(),
                    ..Conditions::default()
                },
                action: Action::Deny,
            }],
        }])),
        Some(gate::audit_log(root.path(), "fixture")),
    )
    .expect("open fetch policy runtime");

    let error = runtime
        .authorize("fetch", &serde_json::json!({"id": "github"}))
        .expect_err("fetch id must be checked by get policy");
    assert!(error.is_error);
    assert!(error.text.contains("deny fetch id"), "{}", error.text);
    assert!(error.text.contains("policy denied tool \"fetch\""));

    let error = runtime
        .authorize("get_entry_value", &serde_json::json!({"path": "github"}))
        .expect_err("value reads must use the get policy action");
    assert!(error.is_error);
    assert!(error.text.contains("deny fetch id"), "{}", error.text);
    assert!(
        error
            .text
            .contains("policy denied tool \"get_entry_value\"")
    );
}

#[test]
fn configured_rate_limit_matches_go_pre_call_hook() {
    let (root, identity) = write_synthetic_vault();
    let runtime = StoreReadOnlyRuntime::open_with_audit(
        root.path(),
        identity,
        ReadOnlyRuntimeConfig {
            agent_name: "fixture".into(),
            available_tools: read_only_tool_names(),
            ..ReadOnlyRuntimeConfig::default()
        },
        None,
        Some(gate::audit_log(root.path(), "fixture")),
    )
    .expect("open rate-limit fixture runtime");
    runtime.set_rate_limit_per_minute(Some(1));

    runtime
        .authorize("health", &serde_json::json!({}))
        .expect("authorization does not consume the configured window");
    runtime
        .authorize("health", &serde_json::json!({}))
        .expect("repeated authorization does not consume the configured window");
    runtime
        .call("health", &serde_json::json!({}))
        .expect("first dispatched call is within the configured window");
    let error = runtime
        .call("health", &serde_json::json!({}))
        .expect_err("second dispatched call exceeds the configured window");
    assert_eq!(error, "rate limit exceeded: max 1 requests per minute");
}

#[derive(Debug, Deserialize)]
struct RateLimitFixture {
    schema_version: u32,
    oracle: RateLimitOracle,
    server_name: String,
    server_version: String,
    cases: Vec<RateLimitCase>,
}

#[derive(Debug, Deserialize)]
struct RateLimitOracle {
    commit: String,
    commit_sha: String,
    source_files: Vec<String>,
    source_hash: String,
    generator_hash: String,
}

#[derive(Debug, Deserialize)]
struct RateLimitCase {
    name: String,
    input: Vec<String>,
    output: Vec<Value>,
}

#[test]
fn go_generated_rate_limit_fixture_matches_rust_dispatch() {
    let fixture: RateLimitFixture = serde_json::from_str(include_str!(
        "../../../testdata/port/mcp/tools-rate-limit.json"
    ))
    .expect("valid Go-generated rate-limit fixture");
    assert_eq!(fixture.schema_version, 1);
    assert_eq!(fixture.oracle.commit, "d1cd0f97");
    assert_eq!(
        fixture.oracle.commit_sha,
        "d1cd0f97ac550bc3020bc86b0514989f8d28d95c"
    );
    assert_eq!(fixture.oracle.source_files.len(), 177);
    assert_eq!(fixture.oracle.source_hash.len(), 64);
    assert_eq!(fixture.oracle.generator_hash.len(), 64);
    assert_eq!(fixture.cases.len(), 4);

    // The fourth oracle case deliberately records a pinned Go bug: a
    // non-biometric policy error falls through to the handler, so the failed
    // storage call consumes the hook window. Rust keeps its policy denial
    // fail-closed and therefore compares the three valid dispatch-order
    // branches here; the stricter divergence is asserted below.
    for case in fixture
        .cases
        .iter()
        .filter(|case| case.name != "policy_check_error_reaches_handler")
    {
        let (root, identity) = write_synthetic_vault();
        let unavailable_tools = if case.name == "unavailable_before_allowed" {
            vec![ReadOnlyUnavailableTool {
                name: "generate_totp".into(),
                code: "not_available".into(),
                reason: "tool \"generate_totp\" is not available in the current environment".into(),
            }]
        } else {
            Vec::new()
        };
        let runtime = StoreReadOnlyRuntime::open_with_audit(
            root.path(),
            identity,
            ReadOnlyRuntimeConfig {
                server_name: "Symaira Vault MCP".into(),
                server_version: "1.0.0".into(),
                transport: "stdio".into(),
                agent_name: "fixture".into(),
                approval_mode: "none".into(),
                allowed_paths: vec!["*".into()],
                available_tools: read_only_tool_names(),
                unavailable_tools,
                vault_dir: "<fixture-vault>".into(),
                vault_unlocked: true,
                ..ReadOnlyRuntimeConfig::default()
            },
            None,
            Some(gate::audit_log(root.path(), "fixture")),
        )
        .expect("open fixture runtime");
        runtime.set_rate_limit_per_minute(Some(1));
        let mut handler = ProtocolHandler::with_tool_call_runtime(
            &fixture.server_name,
            &fixture.server_version,
            Arc::new(runtime),
        );
        let input = case
            .input
            .iter()
            .map(|line| format!("{line}\n"))
            .collect::<String>();
        let actual: Vec<Value> = run_stream(&input, &mut handler)
            .expect("Rust rate-limit stream dispatch")
            .iter()
            .map(|line| serde_json::from_str(line).expect("Rust emits JSON responses"))
            .collect();
        assert_eq!(actual, case.output, "rate-limit case {}", case.name);
    }
}

#[test]
fn policy_denial_does_not_consume_rate_limit_window() {
    let (root, identity) = write_synthetic_vault();
    let runtime = StoreReadOnlyRuntime::open_with_audit(
        root.path(),
        identity,
        ReadOnlyRuntimeConfig {
            agent_name: "fixture".into(),
            available_tools: read_only_tool_names(),
            ..ReadOnlyRuntimeConfig::default()
        },
        Some(Engine::new([Policy {
            version: "1".into(),
            description: "fixture policy denial".into(),
            rules: vec![Rule {
                name: "deny fixture read".into(),
                priority: 10,
                conditions: Conditions {
                    agent_id: "fixture".into(),
                    path: "github".into(),
                    action: "get".into(),
                    ..Conditions::default()
                },
                action: Action::Deny,
            }],
        }])),
        Some(gate::audit_log(root.path(), "fixture")),
    )
    .expect("open policy fixture runtime");
    runtime.set_rate_limit_per_minute(Some(1));

    let denied = runtime
        .authorize("get_entry_metadata", &serde_json::json!({"path": "github"}))
        .expect_err("policy denial must happen before dispatch");
    assert!(denied.text.contains("policy denied tool"));
    runtime
        .authorize("health", &serde_json::json!({}))
        .expect("policy denial must not consume the pre-call window");
    runtime
        .call("health", &serde_json::json!({}))
        .expect("health remains the first dispatched call");
}

fn write_synthetic_vault() -> (tempfile::TempDir, symvault_crypto::Identity) {
    let root = tempdir().expect("synthetic vault tempdir");
    fs::write(
        root.path().join("config.yaml"),
        "vault:\n  format_version: 1\nsecurity:\n  value_approval: off\n",
    )
    .expect("synthetic vault config");
    fs::write(
        root.path().join("identity.age"),
        b"fixture identity placeholder",
    )
    .expect("synthetic identity marker");
    fs::create_dir(root.path().join("entries")).expect("synthetic entries directory");

    let identity = generate_identity();
    let store = Store::open(
        symvault_store::data_safety::test_support_pre_marked(root.path()),
        &identity,
    )
    .expect("open synthetic vault");
    let mut data = BTreeMap::new();
    data.insert("password".into(), Value::String("testpass123".into()));
    data.insert("username".into(), Value::String("testuser".into()));
    store
        .write_new_entry(
            "github",
            &Entry {
                path: "github".into(),
                data: data.into(),
                metadata: EntryMetadata {
                    created: "2024-01-01T00:00:00Z".into(),
                    ..EntryMetadata::default()
                },
                secret_metadata: SecretMetadata::default(),
                ..Entry::default()
            },
            &identity,
        )
        .expect("write encrypted synthetic entry");
    (root, identity)
}

fn write_get_value_vault() -> (tempfile::TempDir, symvault_crypto::Identity) {
    let root = tempdir().expect("synthetic get-value vault tempdir");
    fs::write(
        root.path().join("config.yaml"),
        "vault:\n  format_version: 1\nsecurity:\n  value_approval: off\n",
    )
    .expect("synthetic vault config");
    fs::write(
        root.path().join("identity.age"),
        b"fixture identity placeholder",
    )
    .expect("synthetic identity marker");
    fs::create_dir(root.path().join("entries")).expect("synthetic entries directory");

    let identity = generate_identity();
    let store = Store::open(
        symvault_store::data_safety::test_support_pre_marked(root.path()),
        &identity,
    )
    .expect("open synthetic get-value vault");
    let mut secret_data = BTreeMap::new();
    secret_data.insert("password".into(), Value::String("testpass123".into()));
    store
        .write_new_entry(
            "secret",
            &Entry {
                path: "secret".into(),
                data: secret_data.into(),
                classification: 3,
                metadata: EntryMetadata {
                    created: "<fixture-time>".into(),
                    updated: "<fixture-time>".into(),
                    version: 1,
                    ..EntryMetadata::default()
                },
                ..Entry::default()
            },
            &identity,
        )
        .expect("write secret entry");

    let mut payment_data = BTreeMap::new();
    payment_data.insert(
        "card_number".into(),
        Value::String("4111111111111111".into()),
    );
    payment_data.insert("cvc".into(), Value::String("123".into()));
    payment_data.insert("note".into(), Value::String("safe-note".into()));
    store
        .write_new_entry(
            "payment",
            &Entry {
                path: "payment".into(),
                data: payment_data.into(),
                secret_metadata: SecretMetadata {
                    secret_type: "payment".into(),
                    ..SecretMetadata::default()
                },
                metadata: EntryMetadata {
                    created: "<fixture-time>".into(),
                    updated: "<fixture-time>".into(),
                    version: 1,
                    ..EntryMetadata::default()
                },
                ..Entry::default()
            },
            &identity,
        )
        .expect("write payment entry");

    let mut quarantine_data = BTreeMap::new();
    quarantine_data.insert("password".into(), Value::String("quarantined".into()));
    store
        .write_new_entry(
            "quarantine/bad",
            &Entry {
                path: "quarantine/bad".into(),
                data: quarantine_data.into(),
                metadata: EntryMetadata {
                    created: "<fixture-time>".into(),
                    updated: "<fixture-time>".into(),
                    version: 1,
                    ..EntryMetadata::default()
                },
                ..Entry::default()
            },
            &identity,
        )
        .expect("write quarantined entry");
    (root, identity)
}

fn normalize_text(text: &str) -> (String, usize) {
    let mut output = String::new();
    let mut remaining = text;
    let mut marker_index = 0;
    while let Some(start) = remaining.find("<!-- DATA_") {
        output.push_str(&remaining[..start]);
        remaining = &remaining[start..];
        let marker = remaining.get(10..26).expect("16-byte marker");
        if !marker.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            output.push_str(remaining);
            return (
                output,
                marker_index + usize::from(marker.starts_with("<MARKER_")),
            );
        }
        let open_end = remaining.find(" -->").expect("opening boundary") + 4;
        let close = format!("<!-- /DATA_{marker} -->");
        let close_start = remaining[open_end..]
            .find(&close)
            .expect("matching closing boundary")
            + open_end;
        marker_index += 1;
        let placeholder = format!("<MARKER_{marker_index}>");
        output.push_str(&remaining[..open_end].replacen(marker, &placeholder, 1));
        output.push_str(&remaining[open_end..close_start]);
        output.push_str(&close.replacen(marker, &placeholder, 1));
        remaining = &remaining[close_start + close.len()..];
    }
    output.push_str(remaining);
    (output, marker_index)
}

fn normalize(value: &mut Value, actual_root: &str) -> usize {
    match value {
        Value::String(text) => {
            if (text.starts_with('{') || text.starts_with('['))
                && let Ok(mut nested) = serde_json::from_str::<Value>(text)
            {
                let count = normalize(&mut nested, actual_root);
                *text = symvault_gojson::to_string(&nested).expect("nested JSON encoding");
                return count;
            }
            let path_count = usize::from(text == actual_root);
            if path_count > 0 {
                *text = "<fixture-vault>".into();
            }
            let (normalized, marker_count) = normalize_text(text);
            *text = normalized;
            marker_count
        }
        Value::Array(items) => items
            .iter_mut()
            .map(|item| normalize(item, actual_root))
            .sum(),
        Value::Object(map) => {
            let count = map
                .values_mut()
                .map(|item| normalize(item, actual_root))
                .sum();
            for key in ["created", "updated"] {
                if let Some(Value::String(value)) = map.get_mut(key) {
                    *value = "<fixture-time>".into();
                }
            }
            count
        }
        _ => 0,
    }
}

/// Adds the explicit `scope: "values"` to every `find_entries` request that
/// carries a string query, so the Go-recorded value-search answer is compared
/// against the request that selects it (#1679). Every other line is untouched.
fn with_explicit_value_scope(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for line in input.lines() {
        let rewritten = serde_json::from_str::<Value>(line)
            .ok()
            .filter(|message| {
                message["method"] == "tools/call"
                    && message["params"]["name"] == "find_entries"
                    && message["params"]["arguments"]["query"].is_string()
                    && message["params"]["arguments"].get("scope").is_none()
            })
            .map(|mut message| {
                message["params"]["arguments"]["scope"] = Value::String("values".into());
                message.to_string()
            });
        out.push_str(rewritten.as_deref().unwrap_or(line));
        out.push('\n');
    }
    out
}

#[test]
fn the_recorded_find_request_gains_the_value_scope_and_nothing_else() {
    let recorded = "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"find_entries\",\"arguments\":{\"query\":\"test\"}}}\n";
    let rewritten = with_explicit_value_scope(recorded);
    let message: Value = serde_json::from_str(rewritten.trim_end()).expect("one JSON line");
    assert_eq!(message["params"]["arguments"]["scope"], "values");
    assert_eq!(message["params"]["arguments"]["query"], "test");
    assert_eq!(rewritten.lines().count(), 1);

    // A null query keeps its argument error, and other tools are untouched.
    for untouched in [
        "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\",\"params\":{\"name\":\"find_entries\",\"arguments\":{\"query\":null}}}",
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"health\"}}",
        "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}",
    ] {
        assert_eq!(
            with_explicit_value_scope(untouched),
            format!("{untouched}\n")
        );
    }
}

#[test]
fn actual_encrypted_store_matches_go_initialized_fixture() {
    let fixture: Fixture = serde_json::from_str(include_str!(
        "../../../testdata/port/mcp/tools-call-initialized.json"
    ))
    .expect("valid Go-generated initialized tools/call fixture");
    assert_eq!(
        fixture.oracle.commit_sha,
        "d1cd0f97ac550bc3020bc86b0514989f8d28d95c"
    );
    assert_eq!(
        fixture.oracle.source_hash.as_deref(),
        Some("0cd184bb0155c46391f31c32bb2a3e9f4c814059acaff4c7f8afddfeb64b689c")
    );
    let case = fixture
        .cases
        .iter()
        .find(|case| case.name == "initialized_read_only_calls")
        .expect("fixture has initialized read-only case");
    let (root, identity) = write_synthetic_vault();
    let runtime = ProtocolHandler::with_store_read_only_runtime_and_audit(
        &fixture.server_name,
        &fixture.server_version,
        root.path(),
        identity,
        fixture_config(),
        Some(policy()),
        None,
        Some(gate::audit_log(root.path(), "fixture")),
    )
    .expect("construct store-backed MCP runtime");
    let input = case
        .input
        .iter()
        .map(|line| format!("{line}\n"))
        .collect::<String>();
    // Deviation from the Go recording, declared for #1679: Go's `find_entries`
    // was always a value search, and this fixture's `{"query":"test"}` answer
    // (`Fields` = the fields whose *values* contain "test") is that search.
    // The Rust tool keeps Go's value search behind the explicit `scope:
    // "values"` argument and defaults to the ungated path/field-name scope the
    // CLI uses (design §6.8). The request therefore carries the scope that
    // selects the recorded behaviour; the recorded answer bytes are compared
    // unchanged. The default scope is asserted by
    // `value_gate_matrix::tm2_find_entries_defaults_to_the_ungated_name_scope`.
    let input = with_explicit_value_scope(&input);
    let mut runtime = runtime;
    let actual = run_stream(&input, &mut runtime)
        .expect("Rust stream dispatch succeeds")
        .iter()
        .map(|line| serde_json::from_str(line).expect("Rust emits JSON responses"))
        .collect::<Vec<Value>>();
    let mut actual = actual;
    let mut expected = case.output.clone();
    let projected: usize = expected.iter_mut().map(metadata_allowlist::apply).sum();
    assert!(
        projected > 0,
        "the recorded fixture no longer carries a gated metadata key; \
         remove the projection instead of re-baselining"
    );
    // The real Go CLI reports the requested path, retaining Windows short
    // names and Unix aliases. Store I/O keeps its separate canonical root.
    let actual_root = root.path().to_path_buf();
    for id in [3, 8] {
        let response = actual
            .iter()
            .find(|response| response["id"] == id)
            .expect("whoami response");
        let metadata: Value = serde_json::from_str(
            response["result"]["content"][0]["text"]
                .as_str()
                .expect("whoami JSON text"),
        )
        .expect("whoami metadata");
        assert_eq!(
            metadata["vault"]["dir"].as_str(),
            Some(actual_root.to_string_lossy().as_ref()),
            "exact reported vault path before fixture normalization"
        );
    }
    let actual_markers = actual
        .iter_mut()
        .map(|value| normalize(value, &actual_root.to_string_lossy()))
        .collect::<Vec<_>>();
    let expected_markers = expected
        .iter_mut()
        .map(|value| normalize(value, "<never-present-root>"))
        .collect::<Vec<_>>();
    assert_eq!(actual_markers, expected_markers, "marker counts");
    assert_eq!(actual, expected);
}

#[test]
fn get_entry_value_seals_redacts_and_blocks_sensitive_paths() {
    let (root, identity) = write_get_value_vault();
    let mut config = fixture_config();
    config.available_tools = read_only_tool_names();
    config
        .unavailable_tools
        .retain(|tool| tool.name != "get_entry_value");
    config.can_read_values = true;
    config.auto_unseal = false;
    let runtime = StoreReadOnlyRuntime::open_with_audit(
        root.path(),
        identity,
        config,
        None,
        Some(gate::audit_log(root.path(), "fixture")),
    )
    .expect("construct sealed get-value runtime");
    runtime
        .authorize("get_entry_value", &serde_json::json!({"path": "secret"}))
        .expect("explicit value capability allows sealed get");
    let sealed = runtime
        .call("get_entry_value", &serde_json::json!({"path": "secret"}))
        .expect("sealed get succeeds");
    assert!(!sealed.is_error);
    assert!(sealed.text.contains("op://secret/password"));
    assert!(!sealed.text.contains("testpass123"));

    let (root, identity) = write_get_value_vault();
    let mut config = fixture_config();
    config.available_tools = read_only_tool_names();
    config
        .unavailable_tools
        .retain(|tool| tool.name != "get_entry_value");
    config.can_read_values = true;
    config.auto_unseal = true;
    config.redact_fields = Some(vec!["note".into()]);
    let runtime = StoreReadOnlyRuntime::open_with_audit(
        root.path(),
        identity,
        config,
        None,
        Some(gate::audit_log(root.path(), "fixture")),
    )
    .expect("construct redaction runtime");
    let redacted = runtime
        .call("get_entry_value", &serde_json::json!({"path": "payment"}))
        .expect("redacted payment get succeeds");
    assert!(!redacted.is_error);
    assert!(redacted.text.contains("[REDACTED]"));
    // Each field value is wrapped in its own randomized `<!-- DATA_<16 hex>
    // label=... -->…<!-- /DATA_<16 hex> -->` boundary. Match the *payload*
    // between the tags, never the whole wrapped string: a document- or
    // field-wide substring check for a short literal such as the CVC "123"
    // fails whenever the nonce itself happens to contain it (~1 run in 150 for
    // "123", since the marker appears twice per value). #1081 narrowed this
    // from the document to the field but left the nonce inside the haystack.
    fn unwrap_data(value: &str) -> &str {
        let Some(open_end) = value.find("-->") else {
            return value;
        };
        let body = &value[open_end + 3..];
        match body.find("<!--") {
            Some(close) => &body[..close],
            None => body,
        }
    }
    let payload: serde_json::Value =
        serde_json::from_str(&redacted.text).expect("redacted get returns JSON text");
    for field in ["card_number", "cvc", "note"] {
        let raw = payload["data"][field]
            .as_str()
            .unwrap_or_else(|| panic!("{field} missing from the redacted payload"));
        let value = unwrap_data(raw);
        assert!(
            value.contains("[REDACTED]"),
            "{field} was not redacted: {value}"
        );
    }
    assert!(
        !unwrap_data(payload["data"]["card_number"].as_str().unwrap_or_default())
            .contains("4111111111111111")
    );
    assert!(!unwrap_data(payload["data"]["cvc"].as_str().unwrap_or_default()).contains("123"));
    assert!(
        !unwrap_data(payload["data"]["note"].as_str().unwrap_or_default()).contains("safe-note")
    );

    let (root, identity) = write_get_value_vault();
    let mut config = fixture_config();
    config.available_tools = read_only_tool_names();
    config
        .unavailable_tools
        .retain(|tool| tool.name != "get_entry_value");
    config.can_read_values = true;
    config.auto_unseal = true;
    config.allowed_paths = vec!["allowed/*".into()];
    let runtime = StoreReadOnlyRuntime::open_with_audit(
        root.path(),
        identity,
        config,
        None,
        Some(gate::audit_log(root.path(), "fixture")),
    )
    .expect("construct scope runtime");
    let scope_error = runtime
        .call("get_entry_value", &serde_json::json!({"path": "secret"}))
        .expect_err("scope denial must precede storage");
    assert!(scope_error.contains("outside allowed scope"));

    let (root, identity) = write_get_value_vault();
    let mut config = fixture_config();
    config.available_tools = read_only_tool_names();
    config
        .unavailable_tools
        .retain(|tool| tool.name != "get_entry_value");
    config.can_read_values = true;
    config.auto_unseal = true;
    let runtime = StoreReadOnlyRuntime::open_with_audit(
        root.path(),
        identity,
        config,
        None,
        Some(gate::audit_log(root.path(), "fixture")),
    )
    .expect("construct quarantine runtime");
    let quarantine = runtime
        .call(
            "get_entry_value",
            &serde_json::json!({"path": "quarantine/bad"}),
        )
        .expect("quarantine denial is a tool result");
    assert!(quarantine.is_error);
    assert!(quarantine.text.contains("quarantine"));
    assert!(!quarantine.text.contains("quarantined"));
}

#[test]
fn authorization_matches_go_path_policy_and_quota_order() {
    let (root, identity) = write_synthetic_vault();
    let mut config = fixture_config();
    config.agent_name = "fixture".into();
    config.allowed_paths = vec!["allowed/*".into()];
    config.max_reads_per_hour = 1;
    config.available_tools = read_only_tool_names();

    // Go's executeTool runs policy only when a non-empty entry path was
    // extracted. A pathless health call therefore remains usable even when a
    // policy is configured, and profile read limits are reported by whoami but
    // are not enforced by the Go MCP server.
    let runtime = StoreReadOnlyRuntime::open_with_audit(
        root.path(),
        identity,
        config,
        Some(Engine::new([Policy {
            version: "1".into(),
            description: "path-specific deny fixture".into(),
            rules: vec![Rule {
                name: "deny github".into(),
                priority: 10,
                conditions: Conditions {
                    agent_id: "fixture".into(),
                    path: "github".into(),
                    ..Conditions::default()
                },
                action: Action::Deny,
            }],
        }])),
        Some(gate::audit_log(root.path(), "fixture")),
    )
    .expect("construct authorization fixture runtime");

    runtime
        .authorize("health", &serde_json::json!({}))
        .expect("pathless health bypasses path policy");
    runtime
        .authorize("health", &serde_json::json!({}))
        .expect("Go MCP read limits do not reject a second health call");

    runtime
        .authorize("get_entry_metadata", &serde_json::json!({"path": "github"}))
        .expect_err("path-specific policy denies metadata before storage");
    runtime
        .authorize("get_entry", &serde_json::json!({"path": "github"}))
        .expect_err("path-specific policy denies get before storage");

    // With policy removed, authorization passes and the handler applies the
    // Go-compatible scope check at the storage boundary.
    let (root, identity) = write_synthetic_vault();
    let mut config = fixture_config();
    config.allowed_paths = vec!["allowed/*".into()];
    config.available_tools = read_only_tool_names();
    let runtime = StoreReadOnlyRuntime::open_with_audit(
        root.path(),
        identity,
        config,
        None,
        Some(gate::audit_log(root.path(), "fixture")),
    )
    .expect("construct scope fixture runtime");
    runtime
        .authorize("get_entry_metadata", &serde_json::json!({"path": "github"}))
        .expect("scope is checked by the metadata handler after authorization");
    let error = runtime
        .call("get_entry_metadata", &serde_json::json!({"path": "github"}))
        .expect_err("metadata outside scope must not reach storage");
    assert!(error.contains("outside allowed scope"));
    let error = runtime
        .call("get_entry", &serde_json::json!({"path": "github"}))
        .expect_err("get outside scope must not reach storage");
    assert!(error.contains("outside allowed scope"));
}

#[test]
fn search_with_an_empty_scope_is_an_access_error_not_an_empty_result() {
    let (root, identity) = write_synthetic_vault();
    let mut config = fixture_config();
    config.allowed_paths = Vec::new();
    config.available_tools = read_only_tool_names();
    let runtime = StoreReadOnlyRuntime::open_with_audit(
        root.path(),
        identity,
        config,
        None,
        Some(gate::audit_log(root.path(), "fixture")),
    )
    .expect("construct empty-scope runtime");
    for (tool, arguments) in [
        ("find_entries", serde_json::json!({"query": "github"})),
        ("search", serde_json::json!({"query": "github"})),
    ] {
        let error = runtime
            .call(tool, &arguments)
            .expect_err("an empty scope must not look like an empty vault");
        assert!(error.contains("no allowed paths"), "{tool}: {error}");
    }
}

#[test]
fn injected_audit_logger_records_go_event_boundaries() {
    let (root, identity) = write_synthetic_vault();
    let keyring = MemoryKeyring::new();
    let logger = symvault_store::audit::open_with_keyring(
        "fixture",
        root.path(),
        &keyring,
        symvault_store::audit::RotationConfig::default(),
    )
    .expect("open synthetic keyring-backed audit logger");
    let log_path = logger.path().to_owned();
    let audit = Arc::new(Mutex::new(logger));
    let mut config = fixture_config();
    config.allowed_paths = vec!["allowed/*".into()];
    config.available_tools = read_only_tool_names();
    config
        .available_tools
        .extend(["search".into(), "fetch".into()]);
    config
        .available_tools
        .retain(|tool| tool != "generate_totp");
    config
        .unavailable_tools
        .retain(|tool| tool.name != "generate_totp");
    let runtime = StoreReadOnlyRuntime::open_with_audit(
        root.path(),
        identity,
        config,
        Some(Engine::new([Policy {
            version: "1".into(),
            description: "audit policy fixture".into(),
            rules: vec![Rule {
                name: "deny github".into(),
                priority: 10,
                conditions: Conditions {
                    agent_id: "fixture".into(),
                    path: "github".into(),
                    ..Conditions::default()
                },
                action: Action::Deny,
            }],
        }])),
        Some(audit),
    )
    .expect("construct audit runtime");

    runtime
        .call("find_entries", &serde_json::json!({"query": "github"}))
        .expect("find call");
    runtime
        .call("search", &serde_json::json!({"query": "github"}))
        .expect("OpenAI search call");
    runtime
        .call("fetch", &serde_json::json!({"id": "github"}))
        .expect("OpenAI fetch call");
    runtime
        .call("get_entry_metadata", &serde_json::json!({"path": "github"}))
        .expect_err("scope denial is returned by metadata handler");
    runtime
        .call("get_entry", &serde_json::json!({"path": "github"}))
        .expect_err("scope denial is returned by get handler");
    runtime
        .authorize("generate_totp", &serde_json::json!({}))
        .expect_err("unsupported tool is denied before storage");
    runtime
        .authorize("get_entry_metadata", &serde_json::json!({"path": "github"}))
        .expect_err("policy denial is returned before storage");

    let events = fs::read_to_string(log_path)
        .expect("read synthetic audit log")
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("audit JSON object"))
        .collect::<Vec<_>>();
    assert!(events.iter().any(|event| {
        event["action"] == "find" && event["path"] == "github" && event["ok"] == true
    }));
    assert!(events.iter().any(|event| {
        event["action"] == "search_openai" && event["path"] == "github" && event["ok"] == true
    }));
    assert!(events.iter().any(|event| {
        event["action"] == "fetch_openai" && event["path"] == "github" && event["ok"] == false
    }));
    assert!(events.iter().any(|event| {
        event["action"] == "get_metadata" && event["path"] == "github" && event["ok"] == false
    }));
    assert!(events.iter().any(|event| {
        event["action"] == "get" && event["path"] == "github" && event["ok"] == false
    }));
    assert!(
        events
            .iter()
            .any(|event| { event["action"] == "tool_denied" && event["ok"] == false })
    );
    assert!(events.iter().any(|event| {
        event["action"] == "policy_denied" && event["path"] == "github" && event["ok"] == false
    }));
}
