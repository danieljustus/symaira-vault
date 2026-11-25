#[path = "support/temp_root.rs"]
mod test_temp_root;

#[path = "../src/vault_commands.rs"]
mod vault_commands;

use std::{collections::BTreeMap, fs, io::Cursor, sync::Arc, time::Duration};

use symvault_core::gate::{
    ApprovalAvailability, ApprovalDecision, ApprovedCall, EffectiveGate, GateApprover,
    GateOperation, GatePlatform, GateRequest, Manifest, ManifestSource, MemoryApprovalState,
    NoAudit, PromptText, Requester, SealCheck, ValueGate,
};
use symvault_crypto::{SecretBytes, decrypt_identity};
use symvault_store::EntryData;
use symvault_store::{Entry, EntryMetadata, SecretMetadata, Store};

fn temporary_root() -> test_temp_root::TempRoot {
    test_temp_root::TempRoot::missing("symvault-cli-commands-")
}

fn approve_fixture(
    store: &Store,
    identity: &symvault_crypto::Identity,
    path: &str,
) -> ApprovedCall {
    struct Fixture<'a>(&'a Store, &'a symvault_crypto::Identity);
    impl ManifestSource for Fixture<'_> {
        fn ciphertext(&mut self, path: &str) -> Option<Vec<u8>> {
            self.0.ciphertext(path, self.1).unwrap()
        }
        fn subject(&mut self, _: &str) -> Option<Vec<u8>> {
            None
        }
        fn paths(&mut self) -> Vec<String> {
            self.0.list(self.1).unwrap()
        }
    }
    struct NoPrompt;
    impl GateApprover for NoPrompt {
        fn availability(&self) -> ApprovalAvailability {
            ApprovalAvailability::Unavailable
        }
        fn approve(&self, _: &PromptText, _: Duration, _: bool) -> ApprovalDecision {
            panic!("the fixture's off policy must not prompt")
        }
    }
    let operation = GateOperation::RevealEntry;
    let mut manifest = Manifest::new(operation);
    manifest.expect_bytes(path, &store.ciphertext(path, identity).unwrap().unwrap());
    ValueGate::new(
        EffectiveGate::resolve(None, None, GatePlatform::Linux, SealCheck::Unavailable),
        Arc::new(NoPrompt),
        Arc::new(NoAudit),
        Arc::new(MemoryApprovalState::new()),
    )
    .require(GateRequest::new(
        operation,
        &manifest,
        &Requester::HostApplication {
            name: "fixture".into(),
        },
        &mut Fixture(store, identity),
    ))
    .unwrap()
}

#[test]
fn initialize_round_trip_and_read_only_commands() {
    let root = temporary_root();
    fs::create_dir_all(&root).expect("root");
    let passphrase = SecretBytes::new(b"correct horse battery staple");
    let identity = vault_commands::initialize(&root, &passphrase).expect("initialize");

    let encrypted = fs::read(root.join("identity.age")).expect("identity");
    let recovered = decrypt_identity(&encrypted, &passphrase).expect("decrypt identity");
    assert_eq!(
        symvault_crypto::recipient_string(&recovered),
        symvault_crypto::recipient_string(&identity)
    );

    let store = Store::open(
        symvault_store::data_safety::test_support_pre_marked(&root),
        &identity,
    )
    .expect("open");
    let mut data = BTreeMap::new();
    data.insert("password".to_owned(), serde_json::json!("secret"));
    data.insert("username".to_owned(), serde_json::json!("alice"));
    store
        .write_new_entry(
            "work/github",
            &Entry {
                data: data.into(),
                metadata: EntryMetadata {
                    created: "2026-01-01T00:00:00Z".to_owned(),
                    updated: "2026-01-02T03:04:05Z".to_owned(),
                    version: 1,
                    ..EntryMetadata::default()
                },
                secret_metadata: SecretMetadata {
                    secret_type: "login".to_owned(),
                    usage_hint: "credential".to_owned(),
                    ..SecretMetadata::default()
                },
                ..Entry::default()
            },
            &identity,
        )
        .expect("write entry");

    let entries = vault_commands::list(&root, &identity, "work/").expect("list");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].path, "work/github");
    assert_eq!(entries[0].field_count, 2);

    let mut output = Cursor::new(Vec::new());
    vault_commands::write_list(&mut output, &entries, "text", false).expect("text list");
    assert_eq!(output.into_inner(), b"work/github\n");

    let mut output = Cursor::new(Vec::new());
    vault_commands::write_list(&mut output, &entries, "json", false).expect("json list");
    let json: serde_json::Value = serde_json::from_slice(&output.into_inner()).expect("json");
    assert_eq!(json[0]["path"], "work/github");
    assert_eq!(json[0]["field_count"], 2);
    // The ungated allow-list only: no `type`, no `usage_hint`, no `has_value`.
    assert_eq!(
        json[0]
            .as_object()
            .expect("object")
            .keys()
            .cloned()
            .collect::<std::collections::BTreeSet<_>>(),
        ["path", "field_count"]
            .into_iter()
            .map(str::to_owned)
            .collect::<std::collections::BTreeSet<_>>()
    );

    let mut output = Cursor::new(Vec::new());
    vault_commands::write_list(&mut output, &entries, "text", true).expect("quiet list");
    assert!(output.into_inner().is_empty());

    // The release-side read of slice S5: the caller already holds the approval,
    // so `read_target` decrypts one named field (or the whole entry) and nothing
    // else. The ungated `get`/`get_exact`/`exact_field` family is gone
    // (review S5-M4).
    let reader = store.read_session(&identity);
    let approved = approve_fixture(&store, &identity, "work/github");
    let result = vault_commands::read_target(&reader, &approved, "work/github", Some("password"))
        .expect("get");
    let mut output = Cursor::new(Vec::new());
    vault_commands::write_get(&mut output, &result, "text", false).expect("text get");
    assert_eq!(output.into_inner(), b"secret\n");

    let result =
        vault_commands::read_target(&reader, &approved, "work/github", None).expect("get entry");
    let mut output = Cursor::new(Vec::new());
    vault_commands::write_get(&mut output, &result, "json", false).expect("json get");
    let json: serde_json::Value = serde_json::from_slice(&output.into_inner()).expect("json");
    assert_eq!(json["Path"], "work/github");
    assert_eq!(json["Fields"]["username"], "alice");

    assert_eq!(
        vault_commands::read_target(&reader, &approved, "work/github", Some("missing")),
        Err(vault_commands::GetError::NotFound("work/github".to_owned()))
    );
    assert!(matches!(
        vault_commands::read_target(&reader, &approved, "github", None),
        Err(vault_commands::GetError::Other(message)) if message.contains("entry_changed")
    ));
    assert_eq!(
        vault_commands::read_masked_target(&reader, "github", None),
        Err(vault_commands::GetError::NotFound("github".to_owned()))
    );
    assert!(matches!(
        vault_commands::read_masked_target(&reader, "", None),
        Err(vault_commands::GetError::InvalidPath(_))
    ));

    let dotted_path = "work/dotted.name";
    store
        .write_new_entry(
            dotted_path,
            &Entry {
                data: EntryData::from([(String::from("value"), serde_json::json!("dotted"))]),
                ..Entry::default()
            },
            &identity,
        )
        .expect("write dotted entry");
    assert!(matches!(
        vault_commands::read_target(
            &store.read_session(&identity),
            &approve_fixture(&store, &identity, dotted_path),
            dotted_path,
            None
        ),
        Ok(vault_commands::GetResult::Entry { .. })
    ));

    fs::remove_dir_all(root).expect("cleanup");
}

#[test]
fn initialize_rejects_existing_vault_and_empty_passphrase() {
    let root = temporary_root();
    fs::create_dir_all(&root).expect("root");
    assert!(vault_commands::initialize(&root, &SecretBytes::new(b"")).is_err());
    fs::write(root.join("config.yaml"), b"vaultDir: test\n").expect("config");
    assert!(
        vault_commands::initialize(&root, &SecretBytes::new(b"long enough passphrase")).is_err()
    );
    fs::remove_dir_all(root).expect("cleanup");
}

#[test]
fn get_totp_matches_go_fixed_clock_json_and_text_contract() {
    let entry = Entry {
        data: EntryData::from([
            ("password".to_owned(), serde_json::json!("secret")),
            (
                "totp".to_owned(),
                serde_json::json!({
                    "secret": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
                    "digits": 8,
                }),
            ),
        ]),
        metadata: EntryMetadata {
            updated: "2026-01-02T03:04:05Z".to_owned(),
            ..EntryMetadata::default()
        },
        ..Entry::default()
    };
    let result = vault_commands::GetResult::Entry {
        path: "totp-entry".to_owned(),
        entry: Box::new(entry),
    };

    let mut json = Vec::new();
    let mut diagnostics = Vec::new();
    vault_commands::write_get_at(
        &mut json,
        &mut diagnostics,
        &result,
        "json",
        false,
        59,
        true,
    )
    .expect("JSON get");
    assert!(diagnostics.is_empty());
    let json: serde_json::Value = serde_json::from_slice(&json).expect("get JSON");
    assert_eq!(json["TOTP"]["code"], "94287082");
    assert_eq!(json["TOTP"]["period"], 30);
    assert_eq!(json["TOTP"]["remaining"], 1);

    let mut text = Vec::new();
    let mut diagnostics = Vec::new();
    vault_commands::write_get_at(
        &mut text,
        &mut diagnostics,
        &result,
        "text",
        false,
        59,
        true,
    )
    .expect("text get");
    assert!(
        String::from_utf8(text)
            .unwrap()
            .contains("password: secret\n")
    );
    assert_eq!(diagnostics, b"TOTP Code: 94287082 (expires in 1s)\n");
}

#[test]
fn get_totp_invalid_secret_warns_only_in_text_mode() {
    let result = vault_commands::GetResult::Entry {
        path: "bad-totp".to_owned(),
        entry: Box::new(Entry {
            data: EntryData::from([(
                "totp".to_owned(),
                serde_json::json!({"secret": "INVALID!!!SECRET!!!"}),
            )]),
            ..Entry::default()
        }),
    };
    let mut text = Vec::new();
    let mut diagnostics = Vec::new();
    vault_commands::write_get_at(
        &mut text,
        &mut diagnostics,
        &result,
        "text",
        false,
        59,
        true,
    )
    .expect("invalid TOTP still renders entry");
    assert!(
        String::from_utf8(text)
            .unwrap()
            .contains("Path: bad-totp\n")
    );
    assert_eq!(
        diagnostics,
        b"Warning: could not generate TOTP code: invalid TOTP secret\n"
    );

    let mut json = Vec::new();
    let mut diagnostics = Vec::new();
    vault_commands::write_get_at(
        &mut json,
        &mut diagnostics,
        &result,
        "json",
        false,
        59,
        true,
    )
    .expect("invalid TOTP JSON");
    let json: serde_json::Value = serde_json::from_slice(&json).expect("get JSON");
    assert!(json["TOTP"].is_null());
    assert!(diagnostics.is_empty());
}
