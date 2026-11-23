//! T-M9 (MCP half): the ungated metadata allow-list on `list_entries` and
//! `get_entry_metadata` (design §5.10, decision D10).
//!
//! Absence tests check keys, not only values: no `has_value`, no `type`, no
//! `usage_hint`, no `tags`, no per-field `handle`/`usage`, and nothing that a
//! later approval would have to reveal.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use serde_json::Value;
use symvault_mcp::{
    ProtocolHandler, ReadOnlyEntry, ReadOnlyRuntime, ReadOnlyRuntimeConfig, ReadOnlyStore,
    read_only_tool_names, run_stream,
};

#[derive(Clone)]
struct MemoryStore {
    entries: Vec<ReadOnlyEntry>,
}

impl ReadOnlyStore for MemoryStore {
    fn list(&self) -> Result<Vec<ReadOnlyEntry>, String> {
        Ok(self.entries.clone())
    }

    fn get(&self, path: &str) -> Result<Option<ReadOnlyEntry>, String> {
        Ok(self
            .entries
            .iter()
            .find(|entry| entry.path == path)
            .cloned())
    }
}

fn runtime() -> Arc<ReadOnlyRuntime<MemoryStore>> {
    let mut fields = BTreeMap::new();
    fields.insert("username".into(), Value::String("alice".into()));
    fields.insert("password".into(), Value::String("synthetic".into()));
    fields.insert(
        "blob".into(),
        serde_json::json!({"type": "totp", "secret": "JBSWY3DP"}),
    );
    let entry = ReadOnlyEntry {
        path: "alpha".into(),
        fields,
        secret_type: "login".into(),
        usage_hint: "Use for authentication.".into(),
        auto_rotate: true,
        created: "<fixture-time>".into(),
        updated: "<fixture-time>".into(),
        version: 3,
        tags: vec!["tagged".into()],
        attachments: BTreeSet::from(["attachment".to_owned()]),
        ..ReadOnlyEntry::default()
    };
    Arc::new(ReadOnlyRuntime::new(
        MemoryStore {
            entries: vec![entry],
        },
        ReadOnlyRuntimeConfig {
            server_name: "Symaira Vault MCP".into(),
            server_version: "1.0.0".into(),
            transport: "stdio".into(),
            agent_name: "fixture".into(),
            approval_mode: "none".into(),
            available_tools: read_only_tool_names(),
            allowed_paths: vec!["*".into()],
            vault_dir: "<fixture-vault>".into(),
            vault_unlocked: true,
            ..ReadOnlyRuntimeConfig::default()
        },
    ))
}

fn call(tool: &str, arguments: Value) -> Value {
    let runtime = runtime();
    let mut handler = ProtocolHandler::with_tool_call_runtime("fixture", "0.0.0", runtime);
    let input = format!(
        "{}\n{}\n{}\n",
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "clientInfo": {"name": "fixture", "version": "1.0"},
                "capabilities": {}
            }
        }),
        serde_json::json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": tool, "arguments": arguments}
        })
    );
    let responses = run_stream(&input, &mut handler).expect("dispatch");
    let response: Value =
        serde_json::from_str(responses.last().expect("tool response")).expect("response JSON");
    let text = response["result"]["content"][0]["text"]
        .as_str()
        .expect("text content")
        .to_owned();
    serde_json::from_str(&text).expect("tool payload JSON")
}

#[test]
fn list_entries_details_emit_only_the_allow_list() {
    let payload = call("list_entries", serde_json::json!({"include_details": true}));
    let entries = payload.as_array().expect("array");
    assert_eq!(entries.len(), 1);
    let object = entries[0].as_object().expect("object");
    assert_eq!(
        object.keys().cloned().collect::<BTreeSet<_>>(),
        BTreeSet::from([
            "path".to_owned(),
            "auto_rotate".to_owned(),
            "field_count".to_owned()
        ]),
        "{payload}"
    );
    assert_eq!(object["field_count"], 3);
}

#[test]
fn list_entries_without_details_is_an_array_of_paths() {
    let payload = call("list_entries", serde_json::json!({}));
    assert_eq!(payload, serde_json::json!(["alpha"]));
}

#[test]
fn entry_metadata_emits_only_the_allow_list() {
    let payload = call("get_entry_metadata", serde_json::json!({"path": "alpha"}));
    let object = payload.as_object().expect("object");
    assert_eq!(
        object.keys().cloned().collect::<BTreeSet<_>>(),
        BTreeSet::from([
            "path".to_owned(),
            "field_count".to_owned(),
            "fields".to_owned(),
            "meta".to_owned(),
            "auto_rotate".to_owned(),
        ]),
        "{payload}"
    );
    assert_eq!(object["field_count"], 3);
    assert_eq!(object["meta"]["version"], 3);
    let fields = object["fields"].as_array().expect("fields array");
    assert_eq!(fields.len(), 3);
    for field in fields {
        let field = field.as_object().expect("field object");
        assert_eq!(
            field.keys().cloned().collect::<BTreeSet<_>>(),
            BTreeSet::from([
                "name".to_owned(),
                "kind".to_owned(),
                "revealable".to_owned()
            ]),
            "{field:?}"
        );
    }
    let kinds = fields
        .iter()
        .map(|field| {
            (
                field["name"].as_str().expect("name").to_owned(),
                field["kind"].as_str().expect("kind").to_owned(),
                field["revealable"].as_bool().expect("revealable"),
            )
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(
        kinds,
        BTreeSet::from([
            ("password".to_owned(), "string".to_owned(), true),
            ("username".to_owned(), "string".to_owned(), true),
            ("blob".to_owned(), "totp".to_owned(), true),
        ])
    );
    // Names and structure only: no value, no length, no digest, no handle.
    let text = payload.to_string();
    for forbidden in [
        "has_value",
        "usage_hint",
        "\"type\"",
        "tags",
        "handle",
        "op://",
        "synthetic",
        "JBSWY3DP",
    ] {
        assert!(
            !text.contains(forbidden),
            "metadata emitted {forbidden}: {text}"
        );
    }
}

#[test]
fn the_allow_list_constants_cover_every_emitted_key() {
    // Guard against a surface growing a key the allow-list does not name.
    let list = call("list_entries", serde_json::json!({"include_details": true}));
    for key in list[0].as_object().expect("object").keys() {
        assert!(symvault_core::metadata::entry_key_allowed(key), "{key}");
    }
    let metadata = call("get_entry_metadata", serde_json::json!({"path": "alpha"}));
    for key in metadata.as_object().expect("object").keys() {
        if key == "fields" || key == "meta" {
            continue;
        }
        assert!(symvault_core::metadata::entry_key_allowed(key), "{key}");
    }
    for field in metadata["fields"].as_array().expect("fields") {
        for key in field.as_object().expect("field").keys() {
            assert!(symvault_core::metadata::field_key_allowed(key), "{key}");
        }
    }
    for key in metadata["meta"].as_object().expect("meta").keys() {
        assert!(symvault_core::metadata::entry_key_allowed(key), "{key}");
    }
}
