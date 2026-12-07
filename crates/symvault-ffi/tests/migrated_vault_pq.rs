//! ADR 0005 (#1661): the FFI opens a vault that has been migrated to the
//! hybrid `mlkem768x25519` family.
//!
//! The migration here is built through the same library path the CLI uses —
//! `symvault_crypto::reencrypt` for every entry, `encrypt_identity_argon2id` for
//! the two identity envelopes, `Store::rebuild_manifest` for the manifest — so
//! the assertions exercise the FFI's real readers against a real migrated tree,
//! not a stub. `InitVault` mints a hybrid vault like `init` (ADR 0005); the
//! migrated-from state is built on top of it by rewinding the identity.

#![allow(unsafe_code)]

mod common;

use std::fs;
use std::path::{Path, PathBuf};

use symvault_crypto::{
    Argon2idParams, KeyFamily, SecretBytes, decrypt_identity, encrypt_identity_argon2id,
    encrypt_identity_scrypt, generate_hybrid_identity, identity_string, parse_recipient,
    recipient_string, reencrypt,
};

const PASS: &[u8] = b"a-synthetic-long-passphrase";
const ENTRY: &str = "{\"username\":\"alice\",\"password\":\"synthetic-value\"}";

/// The identity's secret text as UTF-8, the form the FFI API takes.
fn identity_text(identity: &symvault_crypto::Identity) -> String {
    String::from_utf8(identity_string(identity).as_bytes().to_vec())
        .expect("identity text is UTF-8")
}

fn entry_files(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut stack = vec![dir.join("entries")];
    while let Some(next) = stack.pop() {
        let Ok(entries) = fs::read_dir(&next) else {
            continue;
        };
        for entry in entries {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|ext| ext == "age") {
                files.push(path);
            }
        }
    }
    files.sort();
    files
}

/// Re-encrypts `dir` the way `symvault migrate pq` does: every entry to the
/// hybrid recipient, the old key kept as a decrypt-only identity, and the
/// manifest rebuilt under the new primary. Returns the hybrid identity text.
fn migrate(dir: &Path) -> String {
    let secret = SecretBytes::new(PASS);
    let envelope = fs::read(dir.join("identity.age")).expect("identity.age");
    let legacy = decrypt_identity(&envelope, &secret).expect("unwrap the X25519 identity");
    assert_eq!(
        legacy.family(),
        KeyFamily::X25519,
        "fixture starts on X25519"
    );

    let hybrid = generate_hybrid_identity();
    let hybrid_text = String::from_utf8(identity_string(&hybrid).as_bytes().to_vec())
        .expect("hybrid identity is UTF-8");
    let recipient = parse_recipient(&recipient_string(&hybrid)).expect("hybrid recipient");

    let legacy_envelope =
        encrypt_identity_argon2id(&legacy, &secret, Argon2idParams::default()).expect("legacy");
    let hybrid_envelope =
        encrypt_identity_argon2id(&hybrid, &secret, Argon2idParams::default()).expect("hybrid");
    fs::write(dir.join("identity-legacy.age"), legacy_envelope).expect("legacy identity file");
    fs::write(dir.join("identity.age"), hybrid_envelope).expect("identity file");

    let combined = hybrid.with_legacy(legacy);
    for path in entry_files(dir) {
        let raw = fs::read(&path).expect("entry ciphertext");
        let fresh =
            reencrypt(&raw, &combined, std::slice::from_ref(&recipient)).expect("re-encrypt entry");
        fs::write(&path, fresh).expect("write re-encrypted entry");
    }

    let store = symvault_store::Store::open(dir, &combined).expect("open migrated store");
    store
        .rebuild_manifest(&combined)
        .expect("rebuild the manifest");
    hybrid_text
}

#[test]
fn ffi_opens_a_migrated_vault_and_verifies_every_entry() {
    common::isolate_backups();
    let temp = tempfile::tempdir().expect("tempdir");
    let dir = temp.path().join("vault");
    let dir_text = dir.to_str().expect("utf-8 vault path").to_owned();

    symvault_ffi::api::init_vault(&dir_text, PASS).expect("init");
    // ADR 0005 review finding 3: `init_vault` now mints a hybrid vault. Rewind
    // it to a pre-migration one — a classic identity in the legacy scrypt
    // envelope, and classic entries — so the migration path stays what is
    // exercised here.
    let classic = symvault_crypto::generate_identity();
    let x25519_text = identity_text(&classic);
    let sealed = encrypt_identity_scrypt(&classic, &SecretBytes::new(PASS), 0)
        .expect("classic identity envelope");
    fs::write(dir.join("identity.age"), sealed).expect("rewind identity.age");
    assert!(!x25519_text.starts_with("AGE-SECRET-KEY-PQ-1"));
    for path in ["alpha", "nested/beta"] {
        symvault_ffi::api::write_entry_json(&dir_text, path, ENTRY, &x25519_text)
            .expect("write entry");
    }

    let hybrid_text = migrate(&dir);
    assert!(
        hybrid_text.starts_with("AGE-SECRET-KEY-PQ-1"),
        "{hybrid_text}"
    );

    // The FFI validates the hybrid identity and reports its hybrid recipient.
    let public = symvault_ffi::api::identity_public_key(&hybrid_text).expect("public key");
    assert!(public.starts_with("age1pq1"), "{public}");

    // Listing decrypts the regenerated manifest under the hybrid primary.
    let listing = symvault_ffi::api::list_entries_json(&dir_text, "", &hybrid_text)
        .expect("list migrated vault");
    let parsed: serde_json::Value = serde_json::from_str(&listing).expect("listing JSON");
    let mut paths: Vec<String> = parsed
        .as_array()
        .expect("array")
        .iter()
        .map(|value| value.as_str().expect("path string").to_owned())
        .collect();
    paths.sort();
    assert_eq!(paths, vec!["alpha".to_owned(), "nested/beta".to_owned()]);

    // Integrity verification authenticates the manifest and re-reads every entry
    // through the FFI's store path.
    assert!(
        symvault_ffi::api::verify_manifest_integrity(&dir_text, &hybrid_text)
            .expect("verify migrated vault")
    );

    // The pre-migration key alone can no longer verify the current files; the
    // diagnostic walk (agehdr) handles the hybrid family too.
    let stale = symvault_ffi::api::verify_manifest_integrity(&dir_text, &x25519_text);
    assert!(
        stale.is_err(),
        "the X25519 identity still verified: {stale:?}"
    );

    // Every entry file carries the hybrid stanza only.
    for path in entry_files(&dir) {
        let bytes = fs::read(&path).expect("entry");
        let header = String::from_utf8_lossy(&bytes[..bytes.len().min(4096)]).into_owned();
        assert!(
            header.contains("mlkem768x25519"),
            "{} lacks the hybrid stanza",
            path.display()
        );
        assert!(
            !header.contains("-> X25519"),
            "{} still has an X25519 stanza",
            path.display()
        );
    }
}

/// ADR 0005 review finding 3: the C-ABI vault creation is hybrid too, and it
/// keeps the frozen file manifest (`config.yaml`, `identity.age`, `entries/`).
#[test]
fn ffi_init_vault_mints_a_hybrid_vault() {
    common::isolate_backups();
    let temp = tempfile::tempdir().expect("tempdir");
    let dir = temp.path().join("vault");
    let dir_text = dir.to_str().expect("utf-8 vault path").to_owned();

    symvault_ffi::api::init_vault(&dir_text, PASS).expect("init");
    assert!(dir.join("config.yaml").is_file());
    assert!(dir.join("entries").is_dir());
    assert!(
        !dir.join("recipients.txt").exists(),
        "the frozen C-ABI file manifest has no recipients.txt"
    );

    let text = common::open_identity(&dir, PASS);
    assert!(
        text.starts_with("AGE-SECRET-KEY-PQ-1"),
        "InitVault must mint a hybrid identity: {}",
        &text[..text.len().min(32)]
    );
    let public = symvault_ffi::api::identity_public_key(&text).expect("public key");
    assert!(public.starts_with("age1pq1"), "{public}");

    // The hybrid identity opens its own freshly created vault.
    symvault_ffi::api::write_entry_json(&dir_text, "alpha", ENTRY, &text).expect("write entry");
    let listing = symvault_ffi::api::list_entries_json(&dir_text, "", &text).expect("list");
    assert!(listing.contains("alpha"), "{listing}");
}
