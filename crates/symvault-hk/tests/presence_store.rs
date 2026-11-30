//! HK2 mechanism 1: DP items, presence session and state record (§4.1, §4.2.2, §4.4.2).

#![cfg(debug_assertions)]

use std::{fs, sync::Arc, time::Duration};

use symvault_hk::{
    ACCESS_GROUP, Accessibility, Code, FakeClock, FakeKeychain, Fault, ItemClass, ItemRef,
    KeychainContext, PassphrasePresence, PresenceStore, RotationState, SERVICE, SessionEndEvent,
    SessionTable, StateRecord, vault_id, write_state,
};

#[test]
fn dp_items_have_the_contract_account_and_acl() {
    let dir = tempfile::tempdir().unwrap();
    let id = vault_id(dir.path());
    assert_eq!(id.len(), 16);
    // On macOS TMPDIR commonly resolves through /var -> /private/var. The
    // production `vault_id` canonicalises, so the oracle must do the same.
    let canonical = fs::canonicalize(dir.path()).unwrap();
    assert_eq!(
        id,
        symvault_core::gate::sha256_hex(canonical.to_string_lossy().as_bytes())[..16]
    );
    assert_eq!(ACCESS_GROUP, "M4744F3TAA.com.symaira.symvault");
    assert_eq!(SERVICE, "com.symaira.symvault");
    for (class, account, presence, accessibility) in [
        (
            ItemClass::WrapKey,
            "wrap-key",
            true,
            Accessibility::WhenPasscodeSetThisDeviceOnly,
        ),
        (
            ItemClass::IdentityCache,
            "identity-cache",
            false,
            Accessibility::WhenPasscodeSetThisDeviceOnly,
        ),
        (
            ItemClass::PassphraseSlot(1),
            "passphrase-presence.1",
            true,
            Accessibility::WhenPasscodeSetThisDeviceOnly,
        ),
        (
            ItemClass::PassphraseSlot(2),
            "passphrase-presence.2",
            true,
            Accessibility::WhenPasscodeSetThisDeviceOnly,
        ),
        (
            ItemClass::GateKey,
            "gate-key",
            false,
            Accessibility::AfterFirstUnlockThisDeviceOnly,
        ),
        (
            ItemClass::GateCounter,
            "gate-counter",
            false,
            Accessibility::AfterFirstUnlockThisDeviceOnly,
        ),
        (
            ItemClass::AgentSession,
            "agent-session",
            false,
            Accessibility::AfterFirstUnlockThisDeviceOnly,
        ),
    ] {
        let item = ItemRef::new(dir.path(), class);
        assert_eq!(item.account, format!("{id}|{account}"));
        assert_eq!(item.service, SERVICE);
        assert_eq!(item.presence, presence);
        assert_eq!(item.accessibility, accessibility, "{account}");
    }
    let probe = ItemRef::probe();
    assert_eq!(probe.service, "com.symaira.symvault.probe");
    assert!(!probe.presence);
    assert_eq!(
        probe.accessibility,
        Accessibility::WhenPasscodeSetThisDeviceOnly
    );
}

#[test]
fn wrap_key_identity_cache_roundtrip_needs_one_presence_grant() {
    let dir = tempfile::tempdir().unwrap();
    let backend = FakeKeychain::new();
    let store = PresenceStore::new(&backend);
    store.create_wrap_key(dir.path()).unwrap();
    assert_eq!(store.probe().unwrap(), (), "DP probe writes/reads/deletes");
    let wrapped = backend.writes().iter().any(|a| a.ends_with("|wrap-key"));
    assert!(wrapped);
    let denied = store
        .cached_identity(dir.path(), KeychainContext::none())
        .unwrap_err();
    assert_eq!(denied.code(), Code::Locked); // no cache yet
    store
        .store_identity(
            dir.path(),
            b"AGE-SECRET-IDENTITY",
            KeychainContext::helper_only(),
        )
        .unwrap();
    let identity = store
        .cached_identity(dir.path(), KeychainContext::helper_only())
        .unwrap();
    assert_eq!(identity.as_slice(), b"AGE-SECRET-IDENTITY");
    assert_eq!(
        backend.prompts(),
        1,
        "only begin_unlock prompts; store_identity uses the helper-only context"
    );
    backend.inject(Fault::Probe);
    assert!(store.probe().is_err(), "fail-closed DP probe");
}

#[test]
fn presence_slots_are_read_only_with_a_grant_and_never_exposed_by_api() {
    let dir = tempfile::tempdir().unwrap();
    let backend = FakeKeychain::new();
    let store = PresenceStore::new(&backend);
    store
        .write_slot(dir.path(), 1, b"correct horse battery")
        .unwrap();
    assert!(store.slot_exists(dir.path(), 1).unwrap());
    assert!(!store.slot_exists(dir.path(), 2).unwrap());
    assert_eq!(
        backend.writes().len(),
        1,
        "at most one slot write in rotation"
    );
    assert!(
        !backend
            .reads()
            .iter()
            .any(|a| a.contains("passphrase-presence"))
    );
}

#[test]
fn session_has_eight_hours_no_idle_and_does_not_extend_on_begin_unlock() {
    let clock = Arc::new(FakeClock::new(1_000_000));
    let sessions = SessionTable::new(clock.clone());
    let vault = std::path::Path::new("/private/tmp/hk2-session-vault");
    assert!(sessions.identity(vault).is_err());
    assert_eq!(sessions.status(vault).ttl_s, 8 * 60 * 60);
    assert_eq!(sessions.status(vault).idle_lock, "none");
    assert!(!sessions.begin_unlock(vault, b"identity".to_vec()).unwrap());
    assert_eq!(sessions.status(vault).expires_in_s, 8 * 60 * 60);
    clock.advance(Duration::from_secs(4 * 60 * 60));
    assert!(sessions.status(vault).unlocked, "no idle timeout");
    assert!(sessions.begin_unlock(vault, b"other".to_vec()).unwrap());
    assert_eq!(
        sessions.status(vault).expires_in_s,
        4 * 60 * 60,
        "no extension"
    );
    clock.advance(Duration::from_secs(4 * 60 * 60 + 1));
    assert!(!sessions.status(vault).unlocked, "fixed 8 h expiry");
    assert!(sessions.identity(vault).is_err());
    sessions.begin_unlock(vault, b"identity".to_vec()).unwrap();
    sessions.on_event(SessionEndEvent::ScreenLock);
    assert!(!sessions.status(vault).unlocked);
}

#[test]
fn gate_key_is_loaded_at_unlock_and_zeroised_on_every_lock_event() {
    use zeroize::Zeroizing;
    let clock = Arc::new(FakeClock::new(1_000_000));
    let sessions = SessionTable::new(clock);
    let vault = std::path::Path::new("/private/tmp/hk2-gate-key-vault");
    sessions
        .begin_unlock_with_gate_key(
            vault,
            b"identity".to_vec(),
            Zeroizing::new(b"gate-key-bytes".to_vec()),
        )
        .unwrap();
    assert_eq!(
        sessions
            .gate_key_for(vault)
            .as_ref()
            .map(|value| value.as_slice()),
        Some(b"gate-key-bytes".as_slice())
    );
    sessions.on_event(SessionEndEvent::Sleep);
    assert!(sessions.gate_key_for(vault).is_none());
    sessions
        .begin_unlock_with_gate_key(
            vault,
            b"identity".to_vec(),
            Zeroizing::new(b"second-key".to_vec()),
        )
        .unwrap();
    sessions.on_event(SessionEndEvent::Rotation);
    assert!(sessions.gate_key_for(vault).is_none());
}

#[test]
fn state_record_marker_is_0600_and_schema_two_is_upgraded() {
    let dir = tempfile::tempdir().unwrap();
    let mut record = StateRecord::default();
    record.mark_in_progress("begun", "clock-1".to_owned());
    assert!(record.rotation_in_progress());
    write_state(dir.path(), &record).unwrap();
    let path = dir.path().join(".hk-migration.json");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let back = symvault_hk::read_state(dir.path()).unwrap().unwrap();
    assert_eq!(back.rotation.state, RotationState::InProgress);
    assert_eq!(back.rotation.phase, "begun");
    assert_eq!(back.passphrase_presence, PassphrasePresence::Absent);
    fs::write(
        &path,
        br#"{"schema_version":2,"state":"complete","passphrase_presence":"migrated"}"#,
    )
    .unwrap();
    let upgraded = symvault_hk::read_state(dir.path()).unwrap().unwrap();
    assert_eq!(upgraded.schema_version, 3);
    assert_eq!(upgraded.rotation.state, RotationState::None);
}

#[test]
fn typed_passphrase_without_a_wrap_key_generates_it_and_prompts_zero_times() {
    let dir = tempfile::tempdir().unwrap();
    let backend = FakeKeychain::new();
    let store = symvault_hk::PresenceStore::new(&backend);
    store
        .store_identity(
            dir.path(),
            b"AGE-SECRET-IDENTITY",
            symvault_hk::KeychainContext::granted(),
        )
        .unwrap();
    assert_eq!(
        backend.prompts(),
        0,
        "no wrap key, so no read and no prompt"
    );
    assert!(
        backend
            .writes()
            .iter()
            .any(|account| account.ends_with("|wrap-key"))
    );
    assert_eq!(
        store
            .cached_identity(dir.path(), symvault_hk::KeychainContext::helper_only())
            .unwrap()
            .as_slice(),
        b"AGE-SECRET-IDENTITY"
    );
}

#[test]
fn typed_passphrase_with_an_existing_wrap_key_prompts_exactly_once() {
    let dir = tempfile::tempdir().unwrap();
    let backend = FakeKeychain::new();
    let store = symvault_hk::PresenceStore::new(&backend);
    store.create_wrap_key(dir.path()).unwrap();
    store
        .store_identity(
            dir.path(),
            b"AGE-SECRET-IDENTITY",
            symvault_hk::KeychainContext::helper_only(),
        )
        .unwrap();
    // The wrap-key read inside store_identity is the one prompt of this flow;
    // no subsequent `begin_unlock` prompt is added (I-8).
    assert_eq!(backend.prompts(), 1);
    assert_eq!(
        store
            .cached_identity(dir.path(), symvault_hk::KeychainContext::helper_only())
            .unwrap()
            .as_slice(),
        b"AGE-SECRET-IDENTITY"
    );
}
