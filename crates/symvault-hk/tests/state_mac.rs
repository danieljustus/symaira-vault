//! Issue #1637: `.hk-migration.json` is bound to `K_gate` with an HMAC.
//!
//! The record's `vault_kind` decides whether `config set security.value_approval
//! off` is allowed on release macOS and whether migrate/repair may change the
//! kind, so a hand-edited file must not read as a valid record. These tests pin
//! the seal, the tamper refusal, the legacy (unsealed) behaviour and the vault
//! binding.

use std::fs;

use symvault_core::gate::GateMacKey;
use symvault_hk::{
    MigrationState, StateRecord, VaultKind, read_state, read_state_sealed, write_state,
    write_state_sealed,
};

fn gate_key(byte: u8) -> GateMacKey {
    GateMacKey::new(vec![byte; 32]).expect("a 32-byte key")
}

fn record(kind: VaultKind) -> StateRecord {
    StateRecord {
        vault_kind: kind,
        state: MigrationState::Complete,
        ..StateRecord::default()
    }
}

#[test]
fn a_sealed_record_verifies_and_a_flipped_vault_kind_is_no_valid_record() {
    let dir = tempfile::tempdir().expect("vault");
    let key = gate_key(0x11);
    let mut sealed = record(VaultKind::Agent);
    write_state_sealed(dir.path(), &mut sealed, &key).expect("sealed write");

    let read = read_state(dir.path()).expect("read").expect("record");
    assert_eq!(read.vault_kind, VaultKind::Agent);
    assert!(read.mac.is_some(), "the file carries a tag");
    assert!(read.verify_mac(dir.path(), &key));
    assert_eq!(
        read_state_sealed(dir.path(), &key)
            .expect("sealed read")
            .map(|record| record.vault_kind),
        Some(VaultKind::Agent)
    );

    // Flip the one field that decides the `off` gate, keeping the old tag.
    let path = symvault_hk::state::state_path(dir.path());
    let mut value: serde_json::Value =
        serde_json::from_slice(&fs::read(&path).expect("read file")).expect("json");
    value["vault_kind"] = serde_json::json!("main");
    fs::write(&path, serde_json::to_vec(&value).expect("json")).expect("tamper");

    let tampered = read_state(dir.path()).expect("read").expect("record");
    assert_eq!(tampered.vault_kind, VaultKind::Main);
    assert!(
        !tampered.verify_mac(dir.path(), &key),
        "a flipped vault_kind must not verify"
    );
    assert!(
        read_state_sealed(dir.path(), &key)
            .expect("sealed read")
            .is_none(),
        "a tampered record is no valid record"
    );
}

#[test]
fn a_legacy_record_without_a_mac_is_no_valid_record_until_resealed() {
    let dir = tempfile::tempdir().expect("vault");
    let key = gate_key(0x22);
    let legacy = record(VaultKind::Agent);
    write_state(dir.path(), &legacy).expect("legacy write");
    assert!(
        read_state(dir.path())
            .expect("read")
            .expect("record")
            .mac
            .is_none()
    );
    assert!(
        read_state_sealed(dir.path(), &key)
            .expect("sealed read")
            .is_none(),
        "a record without a MAC counts as no record"
    );

    // The next authenticated write re-seals the same content.
    write_state_sealed(dir.path(), &mut record(VaultKind::Agent), &key).expect("reseal");
    assert_eq!(
        read_state_sealed(dir.path(), &key)
            .expect("sealed read")
            .map(|record| record.vault_kind),
        Some(VaultKind::Agent)
    );
}

#[test]
fn a_sealed_record_does_not_verify_in_another_vault_or_with_another_key() {
    let source = tempfile::tempdir().expect("source vault");
    let other = tempfile::tempdir().expect("other vault");
    let key = gate_key(0x33);
    let mut sealed = record(VaultKind::Agent);
    write_state_sealed(source.path(), &mut sealed, &key).expect("sealed write");
    let bytes = fs::read(symvault_hk::state::state_path(source.path())).expect("read");

    // Same key, different vault directory: the vault id is part of the payload.
    fs::write(symvault_hk::state::state_path(other.path()), &bytes).expect("copy");
    assert!(
        read_state_sealed(other.path(), &key)
            .expect("sealed read")
            .is_none(),
        "a copied record must not authenticate in another vault"
    );
    // Same vault, different key.
    assert!(
        read_state_sealed(source.path(), &gate_key(0x44))
            .expect("sealed read")
            .is_none(),
        "another vault's K_gate must not authenticate this record"
    );
}
