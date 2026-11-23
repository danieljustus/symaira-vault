//! `Store::metadata` is the one ungated store read (§5.10, S2b): it returns a
//! value-free `MetadataView` and never a field value.

use std::fs;

use serde_json::json;
use symvault_store::{Entry, EntryData, Store};

fn vault() -> (tempfile::TempDir, symvault_crypto::Identity, Store) {
    let temp = tempfile::tempdir().expect("temp vault");
    fs::create_dir(temp.path().join("entries")).unwrap();
    fs::write(temp.path().join("config.yaml"), b"vault: {}\n").unwrap();
    // Store::open only checks presence; identity decryption is not involved.
    fs::write(temp.path().join("identity.age"), b"presence fixture").unwrap();
    let identity = symvault_crypto::generate_identity();
    let recipient = symvault_crypto::recipient_string(&identity);
    fs::write(temp.path().join("recipients.txt"), format!("{recipient}\n")).unwrap();
    let store = Store::open(
        symvault_store::data_safety::test_support_pre_marked(temp.path()),
        &identity,
    )
    .unwrap();
    (temp, identity, store)
}

#[test]
fn metadata_is_value_free_and_carries_only_allow_listed_keys() {
    let (_temp, identity, store) = vault();
    let entry = Entry {
        path: "work/github".into(),
        data: EntryData::from([
            ("password".to_owned(), json!("hunter2-do-not-print")),
            ("username".to_owned(), json!("alice@example.test")),
            (
                "totp".to_owned(),
                json!({"secret": "JBSWY3DPEHPK3PXP", "issuer": "Bank", "account": "alice"}),
            ),
            ("note".to_owned(), json!({"nested": "hidden-note"})),
        ]),
        ..Entry::default()
    };
    store
        .write_new_entry("work/github", &entry, &identity)
        .unwrap();

    let view = store.metadata("work/github", &identity).unwrap();
    assert_eq!(view.path(), "work/github");
    assert_eq!(view.field_count(), 4);
    assert_eq!(view.version(), 1);
    let kinds: Vec<_> = view
        .fields()
        .iter()
        .map(|field| (field.name(), field.kind().as_str(), field.revealable()))
        .collect();
    assert_eq!(
        kinds,
        [
            ("note", "object", false),
            ("password", "string", true),
            ("totp", "totp", true),
            ("username", "string", true),
        ]
    );

    let projected = view.to_json().to_string();
    for secret in [
        "hunter2-do-not-print",
        "alice@example.test",
        "JBSWY3DPEHPK3PXP",
        "Bank",
        "hidden-note",
    ] {
        assert!(!projected.contains(secret), "metadata leaked {secret}");
    }
    assert!(!projected.contains("has_value"));
}

#[test]
fn metadata_still_reports_not_found_without_releasing_anything() {
    let (_temp, identity, store) = vault();
    assert!(matches!(
        store.metadata("missing", &identity),
        Err(symvault_store::StoreError::EntryNotFound(_))
    ));
}

#[test]
fn the_entry_view_and_the_store_view_agree() {
    let (_temp, identity, store) = vault();
    let entry = Entry {
        path: "agree".into(),
        data: EntryData::from([("token".to_owned(), json!("synthetic-token"))]),
        ..Entry::default()
    };
    store.write_new_entry("agree", &entry, &identity).unwrap();
    let read = store.get("agree", &identity).unwrap();
    assert_eq!(
        read.metadata_view(),
        store.metadata("agree", &identity).unwrap()
    );
    assert_eq!(read.metadata_view().field_count(), 1);
}
