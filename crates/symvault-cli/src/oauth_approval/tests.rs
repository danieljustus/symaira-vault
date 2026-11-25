//! Tests for the S19 approval command (design §5.12.3, T-O1–T-O13).
//!
//! Every approval here runs against an injected gate with a scripted approver:
//! no system sheet, no login keychain, no network. The real sheet is exercised
//! only by the `#[ignore]`d attended test in `tests/s19_oauth_attended.rs`.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use symvault_core::config::{ApprovalFallback, ValueApproval};
use symvault_core::gate::{
    ApprovalAvailability, ApprovalDecision, ApprovalMethod, EffectiveGate, FlowId, GateApprover,
    GateError, GateMacKey, GatePlatform, MemoryApprovalState, OAuthPendingRecord, OAuthRequest,
    OsPresence, PromptText, RefusalClass, SealCheck, ValueGate, VerifiedFlow, handoff_mac,
};
use symvault_core::session::{Keyring, MemoryKeyring, SessionError};
use symvault_store::token_registry;
use time::OffsetDateTime;

use super::deps::{ApprovalDeps, HandoffPoster};
use super::{ApprovalError, approve_flow, gate_key_item, gate_mac_key_from};

const NOW: u64 = 1_800_000_000;
const CLIENT_ID: &str = "0123456789abcdef0123456789abcdef";
const REDIRECT: &str = "http://localhost/callback";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

fn now() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(NOW as i64).expect("time")
}

fn key() -> GateMacKey {
    GateMacKey::new(b"gate-key-material-for-tests".to_vec()).expect("key")
}

/// A throwaway vault directory with one registered OAuth client and one sealed
/// pending flow.
struct Flow {
    directory: tempfile::TempDir,
    flow_id: FlowId,
}

impl Flow {
    fn new() -> Self {
        Self::with(|_| {})
    }

    /// `adjust` may mutate the request before it is sealed (a bad redirect, a
    /// scope, a past expiry).
    fn with(adjust: impl FnOnce(&mut Request)) -> Self {
        let directory = tempfile::tempdir().expect("tempdir");
        let mut request = Request {
            client_id: CLIENT_ID.to_owned(),
            redirect_uri: REDIRECT.to_owned(),
            scopes: Vec::new(),
            created_at: NOW,
            expires_at: NOW + 300,
        };
        adjust(&mut request);
        write_clients(directory.path());
        let flow_id = FlowId::parse(&"ab".repeat(32)).expect("flow");
        let sealed = OAuthPendingRecord::seal(
            OAuthRequest::new(
                request.client_id,
                request.redirect_uri,
                request.scopes,
                "default",
                "state-1",
                CHALLENGE,
            )
            .expect("request"),
            flow_id.clone(),
            request.created_at,
            request.expires_at,
            &key(),
        )
        .expect("sealed");
        symvault_mcp::oauth_pending::write_record(directory.path(), &sealed).expect("write");
        Self { directory, flow_id }
    }

    fn root(&self) -> &Path {
        self.directory.path()
    }

    fn path(&self) -> PathBuf {
        symvault_mcp::oauth_pending::record_path(self.root(), &self.flow_id)
    }
}

struct Request {
    client_id: String,
    redirect_uri: String,
    scopes: Vec<String>,
    created_at: u64,
    expires_at: u64,
}

fn write_clients(root: &Path) {
    let clients = serde_json::json!({
        "version": 1,
        "clients": {
            CLIENT_ID: {
                "client_id": CLIENT_ID,
                "redirect_uris": [REDIRECT],
                "created_at": "2027-01-15T08:00:00Z"
            }
        }
    });
    fs::write(
        root.join(token_registry::OAUTH_CLIENTS_FILE),
        serde_json::to_vec(&clients).expect("json"),
    )
    .expect("write registry");
}

/// The approver seam: a scripted answer, optionally running a side effect at
/// "prompt time" (the tamper cases), and counting the prompts.
struct Scripted {
    availability: ApprovalAvailability,
    decision: ApprovalDecision,
    during_prompt: Option<Box<dyn Fn() + Send + Sync>>,
    calls: AtomicUsize,
}

impl Scripted {
    fn new(decision: ApprovalDecision) -> Self {
        Self {
            availability: ApprovalAvailability::TouchId,
            decision,
            during_prompt: None,
            calls: AtomicUsize::new(0),
        }
    }

    fn unavailable() -> Self {
        Self {
            availability: ApprovalAvailability::Unavailable,
            decision: ApprovalDecision::Refused(RefusalClass::Unavailable),
            during_prompt: None,
            calls: AtomicUsize::new(0),
        }
    }

    fn with_side_effect(mut self, side_effect: impl Fn() + Send + Sync + 'static) -> Self {
        self.during_prompt = Some(Box::new(side_effect));
        self
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::Acquire)
    }
}

impl GateApprover for Scripted {
    fn availability(&self) -> ApprovalAvailability {
        self.availability
    }

    fn approve(&self, _: &PromptText, _: Duration, _: bool) -> ApprovalDecision {
        self.calls.fetch_add(1, Ordering::AcqRel);
        if let Some(side_effect) = &self.during_prompt {
            side_effect();
        }
        self.decision
    }
}

/// The poster seam: records what the command handed off, or fails.
#[derive(Default)]
struct Recorder {
    posted: Mutex<Vec<(String, String, OsPresence, String)>>,
    failure: Option<String>,
}

impl HandoffPoster for Recorder {
    fn post(
        &self,
        flow_id: &str,
        manifest_sha256: &str,
        presence: OsPresence,
        mac: &str,
    ) -> Result<(), String> {
        if let Some(failure) = &self.failure {
            return Err(failure.clone());
        }
        self.posted.lock().expect("mutex").push((
            flow_id.to_owned(),
            manifest_sha256.to_owned(),
            presence,
            mac.to_owned(),
        ));
        Ok(())
    }
}

/// The production policy for a grant: `required`, with the password fallback.
fn required_policy() -> EffectiveGate {
    EffectiveGate::resolve(
        Some(ValueApproval::Required),
        Some(ApprovalFallback::DevicePassword),
        GatePlatform::MacOs,
        SealCheck::Unavailable,
    )
}

/// A presence-only approval over a scripted dialog, under `policy`.
fn gate_with_policy(
    vault: &Path,
    approver: Arc<Scripted>,
    policy: EffectiveGate,
) -> crate::value_gate::PresenceApproval {
    let gate = ValueGate::new(
        policy,
        approver,
        Arc::new(crate::value_gate::AuditSink::new(vault)),
        Arc::new(MemoryApprovalState::new()),
    );
    crate::value_gate::PresenceApproval::with_gate(gate)
}

fn approve(
    flow: &Flow,
    approver: Arc<Scripted>,
    poster: &Recorder,
) -> Result<super::ApprovalSummary, ApprovalError> {
    approve_with(flow, approver, poster, required_policy())
}

fn approve_with(
    flow: &Flow,
    approver: Arc<Scripted>,
    poster: &Recorder,
    policy: EffectiveGate,
) -> Result<super::ApprovalSummary, ApprovalError> {
    let gate = gate_with_policy(flow.root(), approver, policy);
    let key = key();
    let deps = ApprovalDeps {
        gate: &gate,
        key: &key,
        poster,
    };
    approve_flow(flow.root(), &flow.flow_id, &deps, now())
}

fn assert_required() {
    assert!(
        crate::is_test_or_ci(),
        "run with CI=1 SYMVAULT_TEST_KEYRING=memory: the audit sink writes a log"
    );
}

/// T-O1: the grant is approved by one prompt, and the handoff carries the digest
/// under the `K_gate` MAC the server verifies.
#[test]
fn the_approval_prompts_once_and_posts_the_approved_digest_under_the_gate_mac() {
    assert_required();
    let flow = Flow::new();
    let approver = Arc::new(Scripted::new(ApprovalDecision::Granted(
        ApprovalMethod::TouchId,
    )));
    let poster = Recorder::default();
    let summary = approve(&flow, Arc::clone(&approver), &poster).expect("approved");

    assert_eq!(approver.calls(), 1, "exactly one prompt per new grant");
    assert_eq!(summary.client_id, CLIENT_ID);
    assert_eq!(summary.agent_name, "default");
    assert_eq!(summary.flow_id, flow.flow_id.as_str());
    assert_eq!(summary.method_name(), "touch_id");
    let posted = poster.posted.lock().unwrap().clone();
    assert_eq!(posted.len(), 1);
    let (flow_id, digest, presence, mac) = &posted[0];
    assert_eq!(flow_id, flow.flow_id.as_str());
    assert_eq!(digest, &summary.manifest_sha256);
    assert_eq!(*presence, OsPresence::TouchId);
    assert_eq!(
        mac,
        &handoff_mac(&key(), flow.flow_id.as_str(), digest, *presence).expect("mac"),
        "the handoff MAC is HMAC-SHA-256(K_gate, \"oauth-approval-v1\" || flow_id || digest || method)"
    );
    // The manifest digest is the record's, not a caller's.
    let bytes =
        symvault_mcp::oauth_pending::read_record_bytes(flow.root(), &flow.flow_id).expect("bytes");
    let record = OAuthPendingRecord::from_json(&bytes).expect("record");
    assert_eq!(
        digest,
        &record.manifest().expect("manifest").digest().as_hex()
    );
    assert!(
        flow.path().exists(),
        "the server still needs the record to issue"
    );
}

/// T-O2/T-O4: a refusal or an unavailable prompt leaves the flow pending and
/// posts nothing.
#[test]
fn a_denied_unavailable_or_timed_out_prompt_keeps_the_flow_pending() {
    assert_required();
    for (approver, expected) in [
        (
            Arc::new(Scripted::new(ApprovalDecision::Refused(
                RefusalClass::Denied,
            ))),
            GateError::ApprovalDenied,
        ),
        (
            Arc::new(Scripted::new(ApprovalDecision::Refused(
                RefusalClass::Timeout,
            ))),
            GateError::ApprovalTimeout,
        ),
        (
            Arc::new(Scripted::unavailable()),
            GateError::ApprovalUnavailable,
        ),
    ] {
        let flow = Flow::new();
        let poster = Recorder::default();
        let error = approve(&flow, Arc::clone(&approver), &poster).expect_err("refused");
        match error {
            ApprovalError::Gate(actual) => assert_eq!(actual, expected),
            other => panic!("unexpected {other:?}"),
        }
        assert!(flow.path().exists(), "the flow stays pending");
        assert!(poster.posted.lock().unwrap().is_empty());
        assert_eq!(expected.exit_status(), 5, "the approval exit class");
    }
}

/// T-O3/T-O12: a record edited while the sheet is up is `oauth_flow_changed`,
/// consumed, and no handoff happens.
#[test]
fn a_record_edited_during_the_prompt_is_consumed_and_never_handed_off() {
    assert_required();
    let flow = Arc::new(Flow::new());
    let path = flow.path();
    let tamper = path.clone();
    let approver = Arc::new(
        Scripted::new(ApprovalDecision::Granted(ApprovalMethod::TouchId)).with_side_effect(
            move || {
                let json = fs::read_to_string(&tamper).expect("read");
                fs::write(&tamper, json.replace(REDIRECT, "http://localhost/other"))
                    .expect("tamper");
            },
        ),
    );
    let poster = Recorder::default();
    let error = approve(&flow, approver, &poster).expect_err("changed");
    match error {
        ApprovalError::Gate(GateError::OAuthFlowChanged) => {}
        other => panic!("unexpected {other:?}"),
    }
    assert!(!path.exists(), "the flow is consumed");
    assert!(poster.posted.lock().unwrap().is_empty());
}

/// T-O3/T-O12 (review S19-M1): the post-prompt check compares the file's raw
/// bytes, so a rewrite that keeps every field — pretty printing, a trailing
/// newline, an equivalent `\u` escape, an upper-cased MAC hex — is still
/// `oauth_flow_changed`, consumed, and never handed off. Under a semantic-only
/// check the first two would have been handed off.
#[test]
fn a_semantically_equivalent_rewrite_during_the_prompt_is_still_oauth_flow_changed() {
    assert_required();
    type Rewrite = fn(&str) -> String;
    let cases: [(&str, Rewrite, bool); 5] = [
        (
            "pretty printed",
            |json| {
                let value: serde_json::Value = serde_json::from_str(json).expect("json");
                serde_json::to_string_pretty(&value).expect("pretty")
            },
            true,
        ),
        ("trailing newline", |json| format!("{json}\n"), true),
        (
            "keys reordered",
            |json| {
                let value: serde_json::Value = serde_json::from_str(json).expect("json");
                serde_json::to_string(&value).expect("compact")
            },
            true,
        ),
        (
            "equivalent unicode escape",
            |json| json.replace("state-1", "state\\u002d1"),
            true,
        ),
        (
            "upper-cased mac hex",
            |json| {
                let mut value: serde_json::Value = serde_json::from_str(json).expect("json");
                let mac = value["request_mac"].as_str().expect("request_mac");
                value["request_mac"] = serde_json::Value::String(mac.to_uppercase());
                serde_json::to_string(&value).expect("compact")
            },
            false,
        ),
    ];
    for (label, rewrite, same_fields) in cases {
        let flow = Arc::new(Flow::new());
        let path = flow.path();
        let tamper = path.clone();
        let approver = Arc::new(
            Scripted::new(ApprovalDecision::Granted(ApprovalMethod::TouchId)).with_side_effect(
                move || {
                    let json = fs::read_to_string(&tamper).expect("read");
                    let rewritten = rewrite(&json);
                    assert_ne!(rewritten, json, "{label}: the case must change the bytes");
                    if same_fields {
                        assert_eq!(
                            serde_json::from_str::<serde_json::Value>(&rewritten).expect("parse"),
                            serde_json::from_str::<serde_json::Value>(&json).expect("parse"),
                            "{label}: ... while keeping every field"
                        );
                    }
                    fs::write(&tamper, rewritten).expect("rewrite");
                },
            ),
        );
        let poster = Recorder::default();
        let error = approve(&flow, approver, &poster).expect_err("changed");
        match error {
            ApprovalError::Gate(GateError::OAuthFlowChanged) => {}
            other => panic!("{label}: unexpected {other:?}"),
        }
        assert!(!path.exists(), "{label}: the flow is consumed");
        assert!(
            poster.posted.lock().unwrap().is_empty(),
            "{label}: nothing is handed off"
        );
    }
}

/// T-O10: a pre-prompt edit of any authenticated field (or an injected key)
/// fails the MAC or the schema, consumes the flow and never prompts.
#[test]
fn a_tampered_record_is_refused_before_any_prompt() {
    assert_required();
    for (from, to) in [
        (CLIENT_ID, "ffffffffffffffffffffffffffffffff"),
        (REDIRECT, "http://localhost/other"),
        ("\"state\":\"state-1\"", "\"state\":\"state-2\""),
        (CHALLENGE, "c3Vic3RpdHV0ZWQtY2hhbGxlbmdl"),
        ("\"request\":{", "\"approved\":true,\"request\":{"),
    ] {
        let flow = Flow::new();
        let json = fs::read_to_string(flow.path()).expect("read");
        let tampered = json.replace(from, to);
        assert_ne!(tampered, json, "the tamper case must change the file");
        fs::write(flow.path(), tampered).expect("write");
        let approver = Arc::new(Scripted::new(ApprovalDecision::Granted(
            ApprovalMethod::TouchId,
        )));
        let poster = Recorder::default();
        let error = approve(&flow, Arc::clone(&approver), &poster).expect_err("tampered");
        match error {
            ApprovalError::Gate(GateError::OAuthFlowInvalid) => {}
            other => panic!("{from} -> {to}: unexpected {other:?}"),
        }
        assert_eq!(approver.calls(), 0, "no prompt for unauthenticated bytes");
        assert!(!flow.path().exists(), "the flow is consumed");
        assert!(poster.posted.lock().unwrap().is_empty());
    }
}

/// A mode other than `0600` is not a record this process wrote.
#[test]
fn a_record_with_a_wide_mode_is_refused() {
    assert_required();
    let flow = Flow::new();
    let mut permissions = fs::metadata(flow.path()).expect("stat").permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut permissions, 0o644);
    fs::set_permissions(flow.path(), permissions).expect("chmod");
    let approver = Arc::new(Scripted::new(ApprovalDecision::Granted(
        ApprovalMethod::TouchId,
    )));
    let poster = Recorder::default();
    let error = approve(&flow, Arc::clone(&approver), &poster).expect_err("mode");
    assert!(matches!(
        error,
        ApprovalError::Gate(GateError::OAuthFlowInvalid)
    ));
    assert_eq!(approver.calls(), 0);
}

/// Step 2 of design §5.12.3: the record cannot ride on the original GET's
/// verdict. A client that has since disappeared, a redirect that is not
/// registered and a scope all refuse before the prompt.
#[test]
fn the_request_is_revalidated_independently_of_the_original_get() {
    assert_required();
    let flow = Flow::new();
    fs::write(
        flow.root().join(token_registry::OAUTH_CLIENTS_FILE),
        b"{\"version\":1,\"clients\":{}}",
    )
    .expect("empty registry");
    let approver = Arc::new(Scripted::new(ApprovalDecision::Granted(
        ApprovalMethod::TouchId,
    )));
    let poster = Recorder::default();
    let error = approve(&flow, Arc::clone(&approver), &poster).expect_err("unknown client");
    match error {
        ApprovalError::Request(reason) => assert_eq!(reason, "invalid_client"),
        other => panic!("unexpected {other:?}"),
    }
    assert_eq!(approver.calls(), 0);
    assert!(!flow.path().exists(), "an unapprovable flow is consumed");

    for (label, flow, expected) in [
        (
            "redirect",
            Flow::with(|request| request.redirect_uri = "http://localhost/other".to_owned()),
            "invalid_redirect_uri",
        ),
        (
            "scope",
            Flow::with(|request| request.scopes = vec!["vault:read".to_owned()]),
            "invalid_scope",
        ),
    ] {
        let approver = Arc::new(Scripted::new(ApprovalDecision::Granted(
            ApprovalMethod::TouchId,
        )));
        let poster = Recorder::default();
        let error = approve(&flow, Arc::clone(&approver), &poster).expect_err(label);
        match error {
            ApprovalError::Request(reason) => assert_eq!(reason, expected, "{label}"),
            other => panic!("{label}: unexpected {other:?}"),
        }
        assert_eq!(approver.calls(), 0, "{label}");
    }
}

/// An expired record is `oauth_flow_invalid` and never prompts.
#[test]
fn an_expired_record_is_refused_and_consumed() {
    assert_required();
    let flow = Flow::with(|request| {
        request.created_at = NOW - 600;
        request.expires_at = NOW - 1;
    });
    let approver = Arc::new(Scripted::new(ApprovalDecision::Granted(
        ApprovalMethod::TouchId,
    )));
    let poster = Recorder::default();
    let error = approve(&flow, Arc::clone(&approver), &poster).expect_err("expired");
    assert!(matches!(
        error,
        ApprovalError::Gate(GateError::OAuthFlowInvalid)
    ));
    assert_eq!(approver.calls(), 0);
    assert!(!flow.path().exists());
}

/// A missing flow id (never issued, already consumed) is `oauth_flow_invalid`
/// and prompts nothing — T-O5 on the command side.
#[test]
fn an_unknown_or_consumed_flow_id_is_invalid() {
    assert_required();
    let flow = Flow::new();
    fs::remove_file(flow.path()).expect("consume");
    let approver = Arc::new(Scripted::new(ApprovalDecision::Granted(
        ApprovalMethod::TouchId,
    )));
    let poster = Recorder::default();
    let error = approve(&flow, Arc::clone(&approver), &poster).expect_err("gone");
    assert!(matches!(
        error,
        ApprovalError::Gate(GateError::OAuthFlowInvalid)
    ));
    assert_eq!(approver.calls(), 0);
    assert_eq!(GateError::OAuthFlowInvalid.exit_status(), 9);
}

/// Two approvers cannot spend one flow: the second is `approval_busy`.
#[test]
fn a_second_approver_is_refused_while_the_lock_is_held() {
    assert_required();
    let flow = Flow::new();
    let held = fs::File::open(flow.path()).expect("open");
    held.try_lock().expect("lock");
    let approver = Arc::new(Scripted::new(ApprovalDecision::Granted(
        ApprovalMethod::TouchId,
    )));
    let poster = Recorder::default();
    let error = approve(&flow, Arc::clone(&approver), &poster).expect_err("busy");
    assert!(matches!(
        error,
        ApprovalError::Gate(GateError::ApprovalBusy)
    ));
    assert_eq!(approver.calls(), 0);
    assert_eq!(GateError::ApprovalBusy.exit_status(), 5);
}

/// A server that refuses the handoff reports a transport error and leaves the
/// flow pending (it can be approved again).
#[test]
fn a_failed_handoff_is_reported_and_keeps_the_flow() {
    assert_required();
    let flow = Flow::new();
    let approver = Arc::new(Scripted::new(ApprovalDecision::Granted(
        ApprovalMethod::TouchId,
    )));
    let poster = Recorder {
        failure: Some("the running server refused the approval: oauth_flow_invalid".to_owned()),
        ..Recorder::default()
    };
    let error = approve(&flow, approver, &poster).expect_err("transport");
    match error {
        ApprovalError::Transport(message) => {
            assert!(message.contains("oauth_flow_invalid"));
            assert_eq!(
                ApprovalError::Transport(message).exit_code().value(),
                1,
                "a handoff failure is a general error, not an approval refusal"
            );
        }
        other => panic!("unexpected {other:?}"),
    }
    assert!(flow.path().exists());
}

/// The device-password fallback is labelled weaker in the output.
#[test]
fn the_summary_labels_the_weaker_method() {
    assert_required();
    let flow = Flow::new();
    let approver = Arc::new(Scripted::new(ApprovalDecision::Granted(
        ApprovalMethod::DevicePassword,
    )));
    let poster = Recorder::default();
    let summary = approve(&flow, approver, &poster).expect("approved");
    assert_eq!(summary.method_name(), "device_password");
}

/// S19-C1: a gate-off vault is not an approved grant.
///
/// The generic gate hands back `ApprovalMethod::None` for `value_approval: off`
/// without prompting; a presence-only approval refuses that capability even
/// when the injected approver "granted" something, and nothing is handed off.
#[test]
fn a_gate_off_vault_never_approves_a_grant() {
    assert_required();
    let flow = Flow::new();
    let approver = Arc::new(Scripted::new(ApprovalDecision::Granted(
        ApprovalMethod::TouchId,
    )));
    let poster = Recorder::default();
    let off = EffectiveGate::resolve(
        Some(ValueApproval::Off),
        None,
        GatePlatform::MacOs,
        SealCheck::Unavailable,
    );
    assert!(!off.requires_approval(), "fixture: the vault's gate is off");
    let error = approve_with(&flow, Arc::clone(&approver), &poster, off)
        .expect_err("a gate-off vault cannot approve a grant");
    match error {
        ApprovalError::Gate(actual) => {
            assert_eq!(actual, GateError::ApprovalUnavailable);
            assert_eq!(actual.reason(), "approval_unavailable");
            assert_eq!(actual.exit_status(), 5);
        }
        other => panic!("unexpected {other:?}"),
    }
    assert_eq!(
        approver.calls(),
        0,
        "the gate-off early return must not even prompt"
    );
    assert!(poster.posted.lock().unwrap().is_empty(), "no handoff");
    assert!(flow.path().exists(), "the flow stays pending");
}

/// S19-C1: the Linux `passphrase_tty` method cannot approve a grant, even on a
/// `required` gate.
#[test]
fn a_passphrase_approval_never_approves_a_grant() {
    assert_required();
    let flow = Flow::new();
    let approver = Arc::new(Scripted::new(ApprovalDecision::Granted(
        ApprovalMethod::PassphraseTty,
    )));
    let poster = Recorder::default();
    let error = approve(&flow, Arc::clone(&approver), &poster).expect_err("passphrase");
    match error {
        ApprovalError::Gate(actual) => {
            assert_eq!(actual, GateError::ApprovalUnavailable);
            assert_eq!(actual.exit_status(), 5);
        }
        other => panic!("unexpected {other:?}"),
    }
    assert_eq!(approver.calls(), 1, "the prompt happened and was refused");
    assert!(poster.posted.lock().unwrap().is_empty(), "no handoff");
    assert!(flow.path().exists(), "the flow stays pending");
}

/// S19-C1: an OS-dialog method is the only accepted answer, and the handoff
/// carries it.
#[test]
fn an_os_dialog_method_issues_the_handoff() {
    assert_required();
    for (decision, expected) in [
        (ApprovalMethod::TouchId, OsPresence::TouchId),
        (ApprovalMethod::DevicePassword, OsPresence::DevicePassword),
    ] {
        let flow = Flow::new();
        let approver = Arc::new(Scripted::new(ApprovalDecision::Granted(decision)));
        let poster = Recorder::default();
        let summary = approve(&flow, Arc::clone(&approver), &poster).expect("approved");
        assert_eq!(summary.method, expected);
        let posted = poster.posted.lock().unwrap().clone();
        assert_eq!(posted.len(), 1);
        assert_eq!(posted[0].2, expected, "the dialog travels in the handoff");
    }
}

/// The gate key is created once, is 32 bytes, and is keyed by the canonical
/// vault path so both processes resolve the same item.
#[test]
fn the_gate_key_is_created_once_and_read_back() {
    let keyring = MemoryKeyring::new();
    let vault = tempfile::tempdir().expect("vault");
    let first = gate_mac_key_from(&keyring, vault.path()).expect("created");
    let second = gate_mac_key_from(&keyring, vault.path()).expect("reused");
    assert_eq!(format!("{first:?}"), "GateMacKey(<hidden>)");
    assert_eq!(format!("{second:?}"), "GateMacKey(<hidden>)");
    let item = gate_key_item(vault.path());
    assert_eq!(
        item,
        gate_key_item(&std::fs::canonicalize(vault.path()).expect("real"))
    );
    assert!(item.ends_with("|gate-key"));
    assert_eq!(keyring.get(&item).expect("stored").len(), 32);
    // A malformed item is refused rather than silently regenerated.
    keyring.set(&item, b"short").expect("overwrite");
    assert!(gate_mac_key_from(&keyring, vault.path()).is_err());
    // A keyring that cannot be read is an error, not a fresh key.
    struct Failing;
    impl symvault_core::session::Keyring for Failing {
        fn get(&self, _: &str) -> Result<Vec<u8>, SessionError> {
            Err(SessionError::Keyring("unavailable".to_owned()))
        }
        fn set(&self, _: &str, _: &[u8]) -> Result<(), SessionError> {
            Err(SessionError::Keyring("unavailable".to_owned()))
        }
        fn delete(&self, _: &str) -> Result<(), SessionError> {
            Err(SessionError::Keyring("unavailable".to_owned()))
        }
    }
    assert!(gate_mac_key_from(&Failing, vault.path()).is_err());
}

/// The prompt line names the client, the agent and the redirect host only.
#[test]
fn the_prompt_line_carries_the_redirect_host_not_the_path() {
    let request = OAuthRequest::new(
        CLIENT_ID,
        "http://localhost:8765/callback?x=1",
        Vec::new(),
        "hermes",
        "state",
        CHALLENGE,
    )
    .expect("request");
    let line = super::prompt_line(&request);
    assert!(line.contains(CLIENT_ID), "{line}");
    assert!(line.contains("hermes"), "{line}");
    assert!(line.contains("redirect: localhost:8765"), "{line}");
    assert!(!line.contains("callback"), "{line}");
    assert!(!line.contains('?'), "{line}");
}

/// The audit rows of one approval name the client, the flow and the scopes,
/// share one `req_id`, and carry nothing that could redeem a code
/// (design §5.12.3, review S19-I6).
#[test]
fn the_audit_rows_name_the_oauth_grant_client_flow_scopes_and_digest() {
    assert_required();
    let flow = Flow::new();
    let approver = Arc::new(Scripted::new(ApprovalDecision::Granted(
        ApprovalMethod::TouchId,
    )));
    let poster = Recorder::default();
    let summary = approve(&flow, approver, &poster).expect("approved");
    assert_oauth_audit_rows(
        &flow,
        &summary.manifest_sha256,
        "approval.oauth_grant.granted",
        None,
    );
}

#[test]
fn the_denied_oauth_audit_row_keeps_the_grant_fields_without_secrets() {
    assert_required();
    let flow = Flow::new();
    let bytes = fs::read(flow.path()).expect("sealed request");
    let digest = OAuthPendingRecord::from_json(&bytes)
        .expect("record")
        .verify(&key(), NOW, Some(&flow.flow_id))
        .expect("verified")
        .manifest_digest()
        .as_hex();
    let approver = Arc::new(Scripted::new(ApprovalDecision::Refused(
        RefusalClass::Denied,
    )));
    let poster = Recorder::default();
    let error = approve(&flow, approver, &poster).expect_err("denied");
    assert!(matches!(
        error,
        ApprovalError::Gate(GateError::ApprovalDenied)
    ));
    assert!(
        poster.posted.lock().expect("posts").is_empty(),
        "denial sent a handoff"
    );
    assert_oauth_audit_rows(
        &flow,
        &digest,
        "approval.oauth_grant.denied",
        Some("approval_denied"),
    );
}

fn assert_oauth_audit_rows(flow: &Flow, digest: &str, outcome: &str, reason: Option<&str>) {
    let log = fs::read_to_string(flow.root().join("audit-symvault.log")).expect("log");

    // Parse every row: a substring check would pass on a row that names the
    // operation but carries none of the required fields.
    let rows: Vec<serde_json::Value> = log
        .lines()
        .map(|line| serde_json::from_str(line).expect("each audit line is JSON"))
        .collect();
    assert_eq!(
        rows.len(),
        2,
        "requested and {outcome}, nothing else: {log}"
    );
    let mut request_ids = Vec::new();
    for (index, row) in rows.iter().enumerate() {
        assert_eq!(
            row["action"],
            ["approval.oauth_grant.requested", outcome][index],
            "row {index}: {row}"
        );
        assert_eq!(
            row.get("reason").and_then(serde_json::Value::as_str),
            [None, reason][index]
        );
        assert_eq!(row["client_id"], CLIENT_ID, "row {index}: {row}");
        assert_eq!(row["flow_id"], flow.flow_id.as_str(), "row {index}: {row}");
        assert_eq!(
            row["scopes"], "full tool access",
            "row {index}: the grant's scope wording, never empty-and-omitted"
        );
        assert_eq!(
            row["manifest_sha256"], digest,
            "row {index}: the digest the sheet showed"
        );
        assert!(
            row.get("path").is_none(),
            "row {index}: an OAuth row names the flow, not a vault path: {row}"
        );
        assert_eq!(row["ok"], index == 1 && reason.is_none());
        let request_id = row["req_id"].as_str().expect("req_id");
        assert!(!request_id.is_empty());
        request_ids.push(request_id);
    }
    assert_eq!(
        request_ids[0], request_ids[1],
        "every row of one operation shares req_id"
    );
    // The digest is contractual; the code, the verifier, the challenge and any
    // token are not.
    for forbidden in [
        CHALLENGE,
        "\"access_token\"",
        "\"refresh_token\"",
        "\"code\"",
        "\"code_verifier\"",
        "\"code_challenge\"",
        "\"client_secret\"",
    ] {
        assert!(
            !log.contains(forbidden),
            "{forbidden} is not in the trail: {log}"
        );
    }
}

/// A flow that verifies but whose manifest cannot be built (impossible without
/// a key change) is not part of the contract; this pins the type the summary
/// reads instead.
#[test]
fn the_summary_digest_is_the_verified_manifest_digest() {
    assert_required();
    let flow = Flow::new();
    let bytes =
        symvault_mcp::oauth_pending::read_record_bytes(flow.root(), &flow.flow_id).expect("bytes");
    let record = OAuthPendingRecord::from_json(&bytes).expect("record");
    let verified: VerifiedFlow = record
        .verify(&key(), NOW, Some(&flow.flow_id))
        .expect("verified");
    let approver = Arc::new(Scripted::new(ApprovalDecision::Granted(
        ApprovalMethod::TouchId,
    )));
    let poster = Recorder::default();
    let summary = approve(&flow, approver, &poster).expect("approved");
    assert_eq!(summary.manifest_sha256, verified.manifest_digest().as_hex());
}
