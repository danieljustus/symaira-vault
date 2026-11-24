use serde::Deserialize;
use serde_json::Value;
use std::{
    collections::BTreeMap,
    fs,
    sync::Arc,
    thread,
    time::{Duration, Instant},
};
use symvault_core::policy::{Action, Conditions, Engine, Policy, Rule};
use symvault_crypto::{generate_identity, recipient_string};
use symvault_mcp::approval::ApprovalQueue;
use symvault_mcp::{
    ProtocolHandler, ReadOnlyRuntimeConfig, StoreReadOnlyRuntime, ToolCallRuntime,
    read_only_tool_names, run_stream,
};
use symvault_store::{Entry, EntryMetadata, Store};
use tempfile::tempdir;

#[derive(Debug, Deserialize)]
struct Fixture {
    oracle: Oracle,
    server_name: String,
    server_version: String,
    cases: Vec<Case>,
}

#[test]
fn set_entry_policy_uses_set_action_before_storage() {
    let (root, identity, _verifier) = write_synthetic_vault();
    let runtime = StoreReadOnlyRuntime::open(
        root.path(),
        identity,
        ReadOnlyRuntimeConfig {
            agent_name: "fixture".into(),
            can_write: true,
            allowed_paths: vec!["*".into()],
            available_tools: read_only_tool_names(),
            ..ReadOnlyRuntimeConfig::default()
        },
        Some(Engine::new([Policy {
            version: "1".into(),
            description: "deny set fixture".into(),
            rules: vec![Rule {
                name: "deny set".into(),
                priority: 10,
                conditions: Conditions {
                    agent_id: "fixture".into(),
                    path: "github".into(),
                    action: "set".into(),
                    ..Conditions::default()
                },
                action: Action::Deny,
            }],
        }])),
        None,
    )
    .expect("open policy runtime");
    let error = runtime
        .authorize(
            "set_entry_field",
            &serde_json::json!({"path": "github", "field": "username", "value": "alice"}),
        )
        .expect_err("set policy must deny before storage");
    assert!(error.is_error);
    assert!(
        error
            .text
            .contains("policy denied tool \"set_entry_field\"")
    );
}

#[test]
fn prompt_write_waits_on_the_live_queue_before_mutating_store() {
    let (root, identity, verifier) = write_synthetic_vault();
    let queue = Arc::new(ApprovalQueue::default());
    let mut config = runtime_config("set_prompt_queue");
    config.approval_mode = "prompt".into();
    config.can_write = true;
    let runtime = Arc::new(
        StoreReadOnlyRuntime::open(root.path(), identity, config, None, None)
            .expect("open prompt runtime")
            .with_approval_queue(Arc::clone(&queue)),
    );
    let arguments = serde_json::json!({
        "path": "github",
        "field": "username",
        "value": "approved-user"
    });
    runtime
        .authorize("set_entry_field", &arguments)
        .expect("authorize prompt write");
    let caller = Arc::clone(&runtime);
    let call = thread::spawn(move || caller.call("set_entry_field", &arguments));

    // Setup bound, not the behavior under test: generous so load and coverage
    // instrumentation cannot win the race (#1564-#1567).
    let deadline = Instant::now() + Duration::from_secs(30);
    let pending = loop {
        let requests = queue.pending().expect("list pending approvals");
        if let Some(request) = requests.into_iter().next() {
            break request;
        }
        assert!(Instant::now() < deadline, "write did not enqueue approval");
        thread::sleep(Duration::from_millis(5));
    };
    assert_eq!(pending.request.agent_name, "fixture");
    assert_eq!(pending.request.path, "github");
    assert!(pending.request.write);
    assert_eq!(pending.request.reason, "agent write requires approval");

    queue
        .approve(&pending.id, "local-cli")
        .expect("approve queued write");
    let result = call.join().expect("join MCP write").expect("write call");
    assert!(!result.is_error, "approved write failed: {}", result.text);

    let store = Store::open(
        symvault_store::data_safety::test_support_pre_marked(root.path()),
        &verifier,
    )
    .expect("reopen approved vault");
    let entry = store.get("github", &verifier).expect("read approved entry");
    assert_eq!(
        entry
            .data
            .get("username")
            .map(|value| value.expose_secret()),
        Some(&Value::String("approved-user".into()))
    );
}

#[derive(Debug, Deserialize)]
struct Oracle {
    commit: String,
    commit_sha: String,
    source_files: Vec<String>,
    source_hash: String,
}

#[derive(Debug, Deserialize)]
struct Case {
    name: String,
    input: Vec<String>,
    output: Vec<Value>,
    state: Value,
}

fn write_synthetic_vault() -> (
    tempfile::TempDir,
    symvault_crypto::Identity,
    symvault_crypto::Identity,
) {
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
    let verifier = generate_identity();
    fs::write(
        root.path().join("recipients.txt"),
        recipient_string(&verifier),
    )
    .expect("synthetic recipients");
    let store = Store::open(
        symvault_store::data_safety::test_support_pre_marked(root.path()),
        &identity,
    )
    .expect("open synthetic vault");
    let mut data = BTreeMap::new();
    data.insert("password".into(), Value::String("StrongP@ssw0rd123".into()));
    data.insert("username".into(), Value::String("fixture-user".into()));
    data.insert(
        "totp".into(),
        serde_json::json!({
            "algorithm": "SHA1",
            "digits": 6,
            "period": 30,
            "secret": "JBSWY3DPEHPK3PXP"
        }),
    );
    store
        .write_new_entry(
            "github",
            &Entry {
                path: "github".into(),
                data: data.into(),
                metadata: EntryMetadata {
                    created: "2026-01-01T00:00:00Z".into(),
                    updated: "2026-01-01T00:00:00Z".into(),
                    version: 0,
                    ..EntryMetadata::default()
                },
                ..Entry::default()
            },
            &identity,
        )
        .expect("write encrypted synthetic entry");
    (root, identity, verifier)
}

fn runtime_config(case_name: &str) -> ReadOnlyRuntimeConfig {
    ReadOnlyRuntimeConfig {
        server_name: "Symaira Vault MCP".into(),
        server_version: "1.0.0".into(),
        transport: "stdio".into(),
        agent_name: "fixture".into(),
        tier: if case_name == "set_denied_tier" {
            "read-only".into()
        } else {
            String::new()
        },
        approval_mode: if case_name == "set_denied_approval" {
            "deny".into()
        } else {
            "none".into()
        },
        can_write: case_name != "set_denied_write",
        allowed_paths: if case_name == "set_denied_scope" {
            vec!["allowed/*".into()]
        } else {
            vec!["*".into()]
        },
        now_unix: Some(1_735_689_600),
        available_tools: read_only_tool_names(),
        vault_dir: "<fixture-vault>".into(),
        vault_unlocked: true,
        ..ReadOnlyRuntimeConfig::default()
    }
}

#[test]
fn set_entry_matches_source_bound_go_fixture_and_persists() {
    let fixture: Fixture = serde_json::from_str(include_str!(
        "../../../testdata/port/mcp/tools-set-entry.json"
    ))
    .expect("valid Go set_entry fixture");
    assert_eq!(fixture.oracle.commit, "d1cd0f97");
    assert_eq!(
        fixture.oracle.commit_sha,
        "d1cd0f97ac550bc3020bc86b0514989f8d28d95c"
    );
    assert_eq!(fixture.oracle.source_files.len(), 177);
    assert_eq!(
        fixture.oracle.source_hash,
        "0cd184bb0155c46391f31c32bb2a3e9f4c814059acaff4c7f8afddfeb64b689c"
    );

    for case in fixture.cases {
        let (root, identity, verifier) = write_synthetic_vault();
        let mut handler = ProtocolHandler::with_store_read_only_runtime(
            &fixture.server_name,
            &fixture.server_version,
            root.path(),
            identity,
            runtime_config(&case.name),
            None,
            None,
        )
        .expect("open concrete encrypted-store runtime");
        let input = case
            .input
            .iter()
            .map(|line| format!("{line}\n"))
            .collect::<String>();
        let actual = run_stream(&input, &mut handler)
            .expect("Rust set_entry stream dispatch")
            .into_iter()
            .map(|line| serde_json::from_str::<Value>(&line).expect("Rust response JSON"))
            .collect::<Vec<_>>();
        assert_eq!(actual, case.output, "case {}", case.name);

        let store = Store::open(
            symvault_store::data_safety::test_support_pre_marked(root.path()),
            &verifier,
        )
        .expect("reopen synthetic vault");
        let entry = store.get("github", &verifier).expect("read updated entry");
        let history = entry
            .metadata
            .write_history
            .iter()
            .map(|record| serde_json::json!({"field": record.field, "action": record.action}))
            .collect::<Vec<_>>();
        let data: std::collections::BTreeMap<String, Value> = entry
            .data
            .iter()
            .map(|(name, value)| (name.clone(), value.expose_secret().clone()))
            .collect();
        let state = serde_json::json!({
            "data": data,
            "version": entry.metadata.version,
            "write_history": history,
        });
        assert_eq!(state, case.state, "persisted state for {}", case.name);
        match case.name.as_str() {
            "set_existing" => assert_eq!(entry.data["username"], "alice"),
            "set_totp" => assert_eq!(
                entry.data["totp"],
                serde_json::json!({
                    "algorithm": "SHA1",
                    "digits": 6,
                    "period": 30,
                    "secret": "JBSWY3DPEHPK3PXP"
                })
            ),
            "set_totp_partial" => assert_eq!(
                entry.data["totp"],
                serde_json::json!({
                    "algorithm": "SHA1",
                    "digits": 8,
                    "period": 30,
                    "secret": "JBSWY3DPEHPK3PXP"
                })
            ),
            "set_metadata_update" => {
                assert_eq!(entry.data["username"], "metadata-user");
                assert_eq!(entry.metadata.version, 2);
                // Go's existing-entry UpsertEntry assigns PendingWrite to a
                // stale object before MergeEntryWithRecipients rereads it;
                // the persisted update therefore has no history record.
                assert!(entry.metadata.write_history.is_empty());
            }
            "set_password_force_weak" => {
                assert_eq!(entry.data["password"], "short");
                assert!(entry.metadata.tags.iter().any(|tag| tag == "weak-password"));
            }
            _ => assert_eq!(entry.data["username"], "fixture-user"),
        }
    }
}
