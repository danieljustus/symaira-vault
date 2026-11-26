//! T-M9-ffi: `symvault_list_entries_json` is a JSON array of path strings.
//!
//! The ungated metadata allow-list applies to object projections only (F22,
//! `get_entry`). The FFI listing has no object to project, so the assertion is
//! that every element is a string and no entry object (and therefore no
//! `has_value`, `type` or `usage_hint`) can appear.

#![allow(unsafe_code)]

use std::path::Path;

use symvault_ffi::api;

#[path = "common/mod.rs"]
mod common;

const ENTRY: &str = "{\"username\":\"alice\",\"password\":\"synthetic\"}";

fn vault(root: &Path) -> (String, String) {
    common::isolate_backups();
    let dir = root.join("vault");
    let dir = dir.to_str().expect("utf-8");
    api::init_vault(dir, b"correct horse").expect("init");
    let identity = common::open_identity(&root.join("vault"), b"correct horse");
    api::write_entry_json(dir, "alpha", ENTRY, &identity).expect("write");
    api::write_entry_json(dir, "nested/beta", ENTRY, &identity).expect("write nested");
    (dir.to_owned(), identity)
}

#[test]
fn list_entries_json_is_an_array_of_path_strings() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (dir, identity) = vault(temp.path());
    let listing = api::list_entries_json(&dir, "", &identity).expect("list");
    let value: serde_json::Value = serde_json::from_str(&listing).expect("listing JSON");
    let array = value.as_array().expect("array");
    assert_eq!(array.len(), 2, "{listing}");
    for element in array {
        assert!(
            element.is_string(),
            "an ungated listing element must be a path string: {element}"
        );
    }
    for forbidden in ["has_value", "\"type\"", "usage_hint", "\"fields\""] {
        assert!(
            !listing.contains(forbidden),
            "the FFI listing emitted {forbidden}: {listing}"
        );
    }
}

#[test]
fn mutation_and_manifest_exports_return_no_vault_value() {
    let root = tempfile::tempdir().unwrap();
    let (dir, identity) = vault(root.path());
    std::fs::write(
        root.path().join("vault/config.yaml"),
        "security:\n  value_approval: required\n",
    )
    .unwrap();
    let seed = serde_json::Value::Null;
    let mutation = serde_json::json!({
        "vaultDir": dir, "identity": identity, "entryPath": "nested/beta", "entryJSON": ENTRY,
    });
    let result = common::call("WriteEntryJSON", &mutation, &seed);
    assert!(result.ok && result.string.is_none() && result.bytes.is_none());
    assert!(result.error.is_empty());
    let result = common::call("VerifyManifestIntegrity", &mutation, &seed);
    assert!(
        result.ok && result.flag.is_some() && result.string.is_none() && result.bytes.is_none()
    );
    assert!(result.error.is_empty());
    // Invalid mutation of the populated vault: no value on the error channel.
    let result = common::call("InitVault", &serde_json::json!({"vaultDir": dir}), &seed);
    assert!(!result.ok && result.error.contains("passphrase is empty"));
    assert!(!result.error.contains("synthetic") && !result.error.contains("alice"));
}

#[test]
fn list_entries_json_prefix_filter_is_unchanged() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (dir, identity) = vault(temp.path());
    let listing = api::list_entries_json(&dir, "nested/", &identity).expect("list");
    assert_eq!(listing, "[\"nested/beta\"]");
}
