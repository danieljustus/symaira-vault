//! Contract tests for `symvault_core::gate` (slice S2).
//!
//! These exercise the modules together the way slices S3/S4 will: hash a
//! manifest over ciphertext, admit and record a prompt, re-hash after the grant,
//! release through the `ApprovedCall` accessors, and print the JSON shapes.
//! Nothing here touches the filesystem, a Keychain item or a real prompt.

use std::collections::BTreeMap;
use std::time::{Duration, UNIX_EPOCH};

use symvault_core::error::ExitCode;
use symvault_core::gate::{
    AccessStatusJson, ApprovalAvailability, ApprovalMethod, ApprovalOutcome, CapabilitiesJson,
    Capability, ErrorJson, FieldAccess, FieldKind, FieldProjectionJson, FieldsJson, GateError,
    GateOperation, HardeningStatus, KeychainStatusJson, LimiterState, Manifest, ManifestSource,
    PassphrasePresence, PromptRequest, RequestId, Requester, RotationState, StateHealth,
    SubjectKind, ValueGateState, VersionToken, WriteReceiptJson, field,
};

const ENTRY: &str = "entries/github.com/daniel.token";
const CIPHERTEXT: &[u8] = b"age-encryption.org/v1\n-> X25519 abc\n-----END";

struct Vault {
    entries: BTreeMap<String, Vec<u8>>,
    subjects: BTreeMap<String, Vec<u8>>,
}

impl Vault {
    fn new() -> Self {
        let mut vault = Self {
            entries: BTreeMap::new(),
            subjects: BTreeMap::new(),
        };
        vault.entries.insert(ENTRY.to_owned(), CIPHERTEXT.to_vec());
        vault
    }
}

impl ManifestSource for Vault {
    fn ciphertext(&mut self, path: &str) -> Option<Vec<u8>> {
        self.entries.get(path).cloned()
    }

    fn subject(&mut self, label: &str) -> Option<Vec<u8>> {
        self.subjects.get(label).cloned()
    }

    fn paths(&mut self) -> Vec<String> {
        self.entries.keys().cloned().collect()
    }
}

fn at(seconds: u64) -> std::time::SystemTime {
    UNIX_EPOCH + Duration::from_secs(seconds)
}

fn manifest_for_reveal(vault: &mut Vault) -> Manifest {
    let bytes = vault.ciphertext(ENTRY).expect("entry present");
    let mut manifest = Manifest::new(GateOperation::Reveal);
    manifest.expect_bytes(ENTRY, &bytes);
    manifest.bind_statement("field", b"password");
    // The manifest hash is taken before the prompt and before any decrypt.
    manifest
}

#[test]
fn the_gated_read_sequence_hashes_prompts_and_rehashes() {
    let now = at(1_700_000_000);
    let mut vault = Vault::new();
    let manifest = manifest_for_reveal(&mut vault);

    // 4. limiter admission, then the prompt is recorded.
    let mut limiter = LimiterState::new();
    assert!(limiter.admit(now).is_allowed());
    limiter.record_prompt(now);

    // 6. the prompt itself.
    let prompt = PromptRequest::new(
        GateOperation::Reveal,
        Requester::AgentProfile {
            name: "hermes".into(),
        },
    )
    .path(ENTRY)
    .field("password")
    .compose()
    .expect("prompt composes");
    assert_eq!(
        prompt.headline(),
        "Symaira Vault \u{2014} reveal password of entries/github.com/daniel.token"
    );

    // 7. re-hash after the grant: unchanged, so the read may continue.
    assert_eq!(manifest.verify(&mut vault), Ok(()));
    limiter.record_outcome(now, ApprovalOutcome::Approved);
    assert_eq!(limiter.consecutive_non_approvals(), 0);

    // 8/9. `ApprovedCall` is checked against the public surface of this crate:
    // it is exported, but neither a struct literal nor a constructor call
    // compiles from here — the two `compile_fail` doctests on the type are the
    // gate, and the in-module tests cover the positive construction path.
    let exported = std::any::type_name::<symvault_core::gate::ApprovedCall>();
    assert!(exported.ends_with("ApprovedCall"), "{exported}");

    // 9. the field check runs on the decrypted snapshot, not on the name.
    assert_eq!(
        field::check(Some(FieldKind::String), FieldAccess::RevealScalar),
        Ok(symvault_core::gate::Releasable::Scalar)
    );
}

#[test]
fn a_racing_write_between_hash_and_release_stops_the_read() {
    let mut vault = Vault::new();
    let manifest = manifest_for_reveal(&mut vault);
    vault
        .entries
        .insert(ENTRY.to_owned(), b"rewritten by another process".to_vec());

    let error = manifest.verify(&mut vault).expect_err("must refuse");
    assert_eq!(error, GateError::EntryChanged);
    assert_eq!(error.exit_status(), 1);
    let envelope = ErrorJson::of(error);
    assert_eq!(envelope.code(), "entry_changed");
    assert_eq!(envelope.exit_code(), 1);
}

#[test]
fn a_deleted_entry_between_hash_and_release_stops_the_read() {
    let mut vault = Vault::new();
    let manifest = manifest_for_reveal(&mut vault);
    vault.entries.clear();
    assert_eq!(manifest.verify(&mut vault), Err(GateError::EntryChanged));
}

#[test]
fn bulk_export_detects_a_new_entry_in_scope() {
    let mut vault = Vault::new();
    let first = vault.ciphertext(ENTRY).expect("entry");
    let mut manifest = Manifest::new(GateOperation::Export);
    manifest.expect_bytes(ENTRY, &first);

    // A second entry appears after the grant.
    vault
        .entries
        .insert("entries/other".to_owned(), b"new".to_vec());
    let error = manifest
        .verify_scope(&mut vault, |source| source.paths())
        .expect_err("set drift");
    assert_eq!(error, GateError::EntryChanged);
}

#[test]
fn a_config_downgrade_binds_the_config_bytes_and_reports_config_changed() {
    let mut vault = Vault::new();
    vault.subjects.insert(
        "config.yaml".to_owned(),
        b"security:\n  value_approval: off\n".to_vec(),
    );

    let mut manifest = Manifest::new(GateOperation::ConfigDowngrade);
    manifest.bind_subject(
        "config.yaml",
        SubjectKind::Config,
        b"security:\n  value_approval: off\n",
    );
    manifest.bind_statement("config-key", b"security.value_approval");
    manifest.bind_statement("config-value", b"off");

    assert_eq!(manifest.verify(&mut vault), Ok(()));
    vault.subjects.insert(
        "config.yaml".to_owned(),
        b"security:\n  value_approval: off\nagents: {}\n".to_vec(),
    );
    let error = manifest.verify(&mut vault).expect_err("changed");
    assert_eq!(error, GateError::ConfigChanged);
    assert_eq!(error.exit_status(), 1);
}

#[test]
fn the_limiter_sequence_matches_the_documented_refusals() {
    let now = at(1_700_000_000);
    let mut limiter = LimiterState::new();
    for index in 0..6 {
        let moment = now + Duration::from_secs(index);
        assert!(limiter.admit(moment).is_allowed());
        limiter.record_prompt(moment);
        limiter.record_outcome(moment, ApprovalOutcome::Approved);
    }
    let refusal = limiter.admit(now + Duration::from_secs(6));
    assert_eq!(refusal.refusal(), Some(GateError::ApprovalBusy));
    let envelope = ErrorJson::of(GateError::ApprovalBusy);
    assert_eq!(envelope.exit_code(), 5);

    // Three non-approvals in a row, then a cooldown that survives a reload.
    let mut state = LimiterState::new();
    for _ in 0..3 {
        state.record_prompt(now);
        state.record_outcome(now, ApprovalOutcome::Timeout);
    }
    let (reloaded, health) = LimiterState::load(&state.to_bytes(), now);
    assert_eq!(health, StateHealth::Clean);
    assert!(!reloaded.admit(now).is_allowed());
}

#[test]
fn the_status_and_fields_documents_carry_no_value() {
    let fields = FieldsJson::new(
        ENTRY,
        VersionToken::from_ciphertext(CIPHERTEXT),
        vec![
            FieldProjectionJson::new("password", Some(FieldKind::String)),
            FieldProjectionJson::new("username", Some(FieldKind::String)),
        ],
    );
    let rendered = fields.to_json();
    assert!(rendered.contains("\"field_count\":2"));
    assert!(rendered.contains("\"name\":\"password\""));
    assert!(!rendered.contains("hunter2"));

    let status = AccessStatusJson::new(
        ValueGateState::Required,
        ApprovalAvailability::from(ApprovalMethod::TouchId),
        "complete",
        CapabilitiesJson::from_capabilities([Capability::Fields, Capability::Reveal]),
        KeychainStatusJson {
            hardening: HardeningStatus::Ok,
            origin: "keychain".into(),
            passphrase_presence: PassphrasePresence::Migrated,
            presence_slots: 1,
            generation: 3,
            rotation: RotationState::None,
            legacy_pending: 0,
        },
    );
    let rendered = status.to_json();
    assert!(rendered.contains("\"value_gate\":\"required\""));
    assert!(rendered.contains("\"idle_lock\":\"none\""));
    assert!(rendered.contains(
        "\"capabilities\":{\"fields\":true,\"reveal\":true,\"copy\":false,\"totp\":false,\"set\":false,\"create\":false}"
    ));
}

#[test]
fn the_write_receipt_reports_the_verified_version_and_request() {
    let receipt = WriteReceiptJson {
        ok: true,
        path: ENTRY.to_owned(),
        field: Some("password".into()),
        version: VersionToken::from_ciphertext(b"new ciphertext"),
        verified: true,
        field_count: 2,
        req_id: RequestId::generate().expect("request id"),
    };
    let rendered = receipt.to_json();
    assert!(rendered.contains("\"verified\":true"));
    assert!(rendered.contains(&format!(
        "\"version\":\"{}\"",
        VersionToken::from_ciphertext(b"new ciphertext").as_hex()
    )));
}

#[test]
fn every_gate_refusal_maps_to_the_frozen_exit_table() {
    let table: [(GateError, u8, &str); 16] = [
        (GateError::EntryChanged, 1, "entry_changed"),
        (GateError::ConfigChanged, 1, "config_changed"),
        (GateError::OAuthFlowChanged, 9, "oauth_flow_changed"),
        (GateError::OAuthFlowInvalid, 9, "oauth_flow_invalid"),
        (GateError::AuditUnavailable, 1, "audit_unavailable"),
        (GateError::ApprovalUnavailable, 5, "approval_unavailable"),
        (GateError::ApprovalBusy, 5, "approval_busy"),
        (GateError::ApprovalDenied, 5, "approval_denied"),
        (GateError::ApprovalTimeout, 5, "approval_timeout"),
        (GateError::PolicyDenied, 5, "policy_denied"),
        (GateError::FieldNotFound, 2, "field_not_found"),
        (GateError::FieldNotScalar, 9, "field_not_scalar"),
        (GateError::FieldNotRevealable, 9, "field_not_revealable"),
        (GateError::InvalidVersionToken, 9, "invalid_version"),
        (GateError::InvalidManifest, 9, "invalid_manifest"),
        (GateError::RandomUnavailable, 1, "random_unavailable"),
    ];
    for (error, status, code) in table {
        assert_eq!(error.reason(), code);
        assert_eq!(error.exit_status(), status, "{code}");
        assert_eq!(error.exit_code().value(), status, "{code}");
        assert_ne!(error.exit_code(), ExitCode::Success);
        let envelope = ErrorJson::of(error);
        assert_eq!(envelope.exit_code(), status);
        assert_eq!(envelope.code(), code);
        assert!(!envelope.message().is_empty());
    }
}

#[test]
fn an_expect_version_argument_round_trips_through_the_manifest() {
    let token = VersionToken::from_ciphertext(CIPHERTEXT);
    let mut manifest = Manifest::new(GateOperation::Copy);
    manifest.expect_version(ENTRY, token);

    let mut vault = Vault::new();
    assert_eq!(manifest.verify(&mut vault), Ok(()));

    // A caller that passed the token of another version is refused before any
    // prompt, because the re-hash disagrees.
    let mut stale = Manifest::new(GateOperation::Copy);
    stale.expect_version(ENTRY, VersionToken::from_ciphertext(b"older bytes"));
    assert_eq!(stale.verify(&mut vault), Err(GateError::EntryChanged));

    // A malformed --expect-version is an input error, not a drift error.
    assert_eq!(
        VersionToken::parse("not-a-token").map_err(|e| e.reason()),
        Err("invalid_version")
    );
}
