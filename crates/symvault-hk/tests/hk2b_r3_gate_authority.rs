//! I-5: DP authority fails closed. An error or a single missing gate item
//! must never let a hand-edited, unsealed `off` be honoured.

use symvault_hk::{
    Code, FakeKeychain, ItemClass, ItemRef, KeychainBackend, KeychainContext, MigrationState,
    StateRecord, VaultKind, dp_authoritative, write_state,
};

struct FailingExists(FakeKeychain);

impl KeychainBackend for FailingExists {
    fn read(
        &self,
        item: &ItemRef,
        context: KeychainContext,
    ) -> symvault_hk::HkResult<zeroize::Zeroizing<Vec<u8>>> {
        self.0.read(item, context)
    }
    fn write(&self, item: &ItemRef, value: &[u8]) -> symvault_hk::HkResult<()> {
        self.0.write(item, value)
    }
    fn delete(&self, item: &ItemRef) -> symvault_hk::HkResult<()> {
        self.0.delete(item)
    }
    fn exists(&self, _item: &ItemRef) -> symvault_hk::HkResult<bool> {
        Err(symvault_hk::HkError::new(Code::Io))
    }
}

#[test]
fn a_backend_error_is_authoritative_and_fails_closed() {
    let dir = tempfile::tempdir().expect("tempdir");
    assert!(dp_authoritative(
        dir.path(),
        &FailingExists(FakeKeychain::new())
    ));
}

#[test]
fn one_present_item_is_authoritative() {
    let dir = tempfile::tempdir().expect("tempdir");
    let backend = FakeKeychain::new();
    backend
        .write(&ItemRef::new(dir.path(), ItemClass::GateKey), b"key")
        .expect("key only");
    assert!(dp_authoritative(dir.path(), &backend));
}

#[test]
fn a_cutover_record_is_authoritative_without_any_item() {
    let dir = tempfile::tempdir().expect("tempdir");
    let backend = FakeKeychain::new();
    write_state(
        dir.path(),
        &StateRecord {
            vault_kind: VaultKind::Main,
            state: MigrationState::Cutover,
            ..Default::default()
        },
    )
    .expect("state");
    assert!(dp_authoritative(dir.path(), &backend));
}

#[test]
fn a_plain_pre_cutover_vault_is_not_authoritative() {
    let dir = tempfile::tempdir().expect("tempdir");
    let backend = FakeKeychain::new();
    write_state(dir.path(), &StateRecord::default()).expect("state");
    assert!(!dp_authoritative(dir.path(), &backend));
}

#[test]
fn a_dp_counter_write_touches_only_the_counter_item() {
    let dir = tempfile::tempdir().expect("tempdir");
    let backend = FakeKeychain::new();
    symvault_hk::write_dp_gate_counter(dir.path(), &backend, 9).expect("counter");
    assert_eq!(
        symvault_hk::gate_material_from_dp(dir.path(), &backend).1,
        Some(9)
    );
    assert!(
        symvault_hk::gate_material_from_dp(dir.path(), &backend)
            .0
            .is_none()
    );
}

#[test]
fn a_config_gate_is_authoritative() {
    let dir = tempfile::tempdir().expect("tempdir");
    let backend = FakeKeychain::new();
    std::fs::write(
        dir.path().join("config.yaml"),
        "security:\n  value_approval: off\n  gate:\n    counter: 1\n    mac: 00\n",
    )
    .expect("config");
    assert!(dp_authoritative(dir.path(), &backend));
}
