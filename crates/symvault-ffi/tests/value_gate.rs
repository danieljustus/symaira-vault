//! ABI v2 value read: F22 metadata, F23 one approved value (design §7.5.1–§7.5.3).
//!
//! The rows S6b owns: T-I10 (main thread ⇒ `invalid_thread`, no prompt), T-I11
//! (concurrent calls ⇒ one sheet, the rest `approval_busy`), T-I12 (background
//! mid-prompt ⇒ `approval_denied`, nothing released), T-I13 (an injected
//! deadline expires), plus T-FFI1 (approve / deny / mutation / absent backend /
//! a second call prompts again) and the field-policy refusals.
//!
//! Presence is a seam: no test here shows a system sheet or touches a Keychain.
//! Every approver is scripted, and the host's thread and application state are
//! scripted too — that is what the `approver-test-double` build removes from a
//! release.

#![cfg(feature = "approver-test-double")]
#![allow(unsafe_code)]

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use symvault_core::gate::{ApprovalAvailability, ApprovalMethod, RefusalClass};
use symvault_ffi::abi::{self, SvBuf};
use symvault_ffi::value::testing::{
    DeadlineApprover, Hold, RecordingAudit, ScriptedGateApprover, ScriptedHost, clear_audit,
    install_audit, reset,
};
use symvault_ffi::value::{FFI_APPROVAL_TIMEOUT, read_value_json_with};

#[path = "common/mod.rs"]
mod common;

const ENTRY: &str = "entries/github.token";
const SECRET: &str = "ffi-pw-canary-7f3a91";
const OTHER_FIELD: &str = "ffi-user-canary-2b8c04";
const OTP_CANARY: &str = "KZ5TWY3DPEHPK3";
const NESTED_CANARY: &str = "ffi-nested-canary-4c6a73";
const ALL_CANARIES: [&str; 4] = [SECRET, OTHER_FIELD, OTP_CANARY, NESTED_CANARY];
const ENTRY_JSON: &str = concat!(
    r#"{"data":{"username":"ffi-user-canary-2b8c04","password": "ffi-pw-canary-7f3a91","#,
    r#""otp":{"type":"totp","secret":"KZ5TWY3DPEHPK3"},"nested":{"a":"ffi-nested-canary-4c6a73"}}}"#
);

/// The process-wide single-flight flag, the limiter and the host slot are
/// shared by every test in this binary, so they run one at a time.
static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    let guard = SERIAL
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    reset();
    guard
}

struct Fixture {
    _temp: tempfile::TempDir,
    dir: String,
    identity: String,
    version: String,
}

impl Fixture {
    fn root(&self) -> &Path {
        Path::new(&self.dir)
    }

    fn entry_file(&self) -> PathBuf {
        self.root().join("entries").join(format!("{ENTRY}.age"))
    }
}

fn fixture() -> Fixture {
    common::isolate_backups();
    let temp = tempfile::tempdir().expect("tempdir");
    let dir = temp.path().join("vault");
    let dir_text = dir.to_str().expect("utf-8").to_owned();
    symvault_ffi::api::init_vault(&dir_text, b"correct horse").expect("init");
    let identity = common::open_identity(&dir, b"correct horse");
    symvault_ffi::api::write_entry_json(&dir_text, ENTRY, ENTRY_JSON, &identity).expect("write");
    let metadata =
        symvault_ffi::value::entry_metadata_json(&dir_text, ENTRY, &identity).expect("metadata");
    let document: serde_json::Value = serde_json::from_str(&metadata).expect("metadata JSON");
    let version = document["version"].as_str().expect("version").to_owned();
    Fixture {
        _temp: temp,
        dir: dir_text,
        identity,
        version,
    }
}

fn read(
    host: &ScriptedHost,
    fixture: &Fixture,
    field: &str,
    timeout: Duration,
) -> Result<serde_json::Value, symvault_ffi::value::FfiError> {
    read_value_json_with(
        host,
        &fixture.dir,
        ENTRY,
        field,
        &fixture.version,
        &fixture.identity,
        timeout,
    )
    .map(|document| serde_json::from_str(&document).expect("success JSON"))
}

/// [`read_value_json_at`] against a named entry and a pinned clock.
fn read_at(
    host: &ScriptedHost,
    fixture: &Fixture,
    path: &str,
    field: &str,
    version: &str,
    now_unix: i64,
) -> Result<serde_json::Value, symvault_ffi::value::FfiError> {
    symvault_ffi::value::read_value_json_at(
        host,
        &fixture.dir,
        path,
        field,
        version,
        &fixture.identity,
        symvault_ffi::value::ReadOptions::at(FFI_APPROVAL_TIMEOUT, now_unix),
    )
    .map(|document| serde_json::from_str(&document).expect("success JSON"))
}

// ---------------------------------------------------------------------------
// F22 — ungated metadata (design §5.10, D10)
// ---------------------------------------------------------------------------

#[test]
fn metadata_is_value_free_and_names_the_allow_listed_keys_only() {
    let _serial = serial();
    let fixture = fixture();
    let text = symvault_ffi::value::entry_metadata_json(&fixture.dir, ENTRY, &fixture.identity)
        .expect("metadata");
    let document: serde_json::Value = serde_json::from_str(&text).expect("JSON");
    let object = document.as_object().expect("object");
    let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(keys, ["field_count", "fields", "path", "version"]);
    assert_eq!(document["path"], ENTRY);
    assert_eq!(document["field_count"], 4);
    let version = document["version"].as_str().expect("version");
    assert_eq!(version.len(), 16, "{version}");
    assert!(version.chars().all(|c| c.is_ascii_hexdigit()));

    let fields = document["fields"].as_array().expect("fields");
    let rows: Vec<(&str, &str, bool)> = fields
        .iter()
        .map(|field| {
            let mut keys: Vec<&str> = field
                .as_object()
                .expect("row")
                .keys()
                .map(String::as_str)
                .collect();
            keys.sort_unstable();
            // No value, no length, no digest on a field row.
            assert_eq!(keys, ["kind", "name", "revealable"], "{field}");
            (
                field["name"].as_str().expect("name"),
                field["kind"].as_str().expect("kind"),
                field["revealable"].as_bool().expect("revealable"),
            )
        })
        .collect();
    assert_eq!(
        rows,
        [
            ("nested", "object", false),
            ("otp", "totp", true),
            ("password", "string", true),
            ("username", "string", true),
        ]
    );
    // Nothing that was written into the entry leaks into the projection.
    for forbidden in ALL_CANARIES {
        assert!(
            !text.contains(forbidden),
            "the metadata projection carried {forbidden:?}: {text}"
        );
    }
}

// ---------------------------------------------------------------------------
// T-A20 — F22 takes token and field view from one snapshot (review A2)
// ---------------------------------------------------------------------------

const SECOND_ENTRY: &str = "entries/second.token";
const SECOND_ENTRY_JSON: &str =
    r#"{"data":{"username":"bob","password":"hunter2","nested":{"a":"b"}}}"#;

#[test]
fn metadata_takes_the_token_and_the_field_view_from_one_snapshot() {
    let _serial = serial();
    let fixture = fixture();
    // A second, three-field entry in the same vault: its ciphertext is
    // decryptable with the same identity, so it can stand in for a concurrent
    // writer's replacement.
    symvault_ffi::api::write_entry_json(
        &fixture.dir,
        SECOND_ENTRY,
        SECOND_ENTRY_JSON,
        &fixture.identity,
    )
    .expect("second entry");
    let second_file = fixture
        .root()
        .join("entries")
        .join(format!("{SECOND_ENTRY}.age"));
    let replacement = std::fs::read(&second_file).expect("replacement bytes");
    let entry_file = fixture.entry_file();
    // The hook acts between two reads exactly: a single-read caller never
    // reaches ordinal 2 and keeps the four-field snapshot it hashed.
    let _hook = symvault_store::test_hooks::install_ciphertext_read_hook({
        let entry_file = entry_file.clone();
        move |ordinal, _path| {
            if ordinal == 2 {
                std::fs::write(&entry_file, &replacement).expect("rewrite");
            }
        }
    });
    let text = symvault_ffi::value::entry_metadata_json(&fixture.dir, ENTRY, &fixture.identity)
        .expect("metadata");
    let document: serde_json::Value = serde_json::from_str(&text).expect("JSON");
    let reads = symvault_store::test_hooks::ciphertext_reads();
    assert_eq!(
        reads, 1,
        "F22 must read the entry once, not once per field set"
    );
    assert_eq!(
        document["version"], fixture.version,
        "the token still describes the bytes the projection came from"
    );
    assert_eq!(
        document["field_count"], 4,
        "the field view must come from the bytes the token describes"
    );
    assert_eq!(document["path"], ENTRY);
    assert_eq!(document["fields"].as_array().expect("fields").len(), 4);
}

// ---------------------------------------------------------------------------
// T-FFI1 — approve, deny, mutation, absent backend, a second prompt
// ---------------------------------------------------------------------------

#[test]
fn an_approval_returns_exactly_the_one_approved_field() {
    let _serial = serial();
    let fixture = fixture();
    let approver = ScriptedGateApprover::granting(ApprovalMethod::TouchId, 1);
    let host = ScriptedHost::foreground(approver.clone());
    let document = read(&host, &fixture, "password", FFI_APPROVAL_TIMEOUT).expect("value");
    assert_eq!(approver.calls(), 1);
    let object = document.as_object().expect("object");
    let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(keys, ["approval", "field", "path", "value", "version"]);
    assert_eq!(document["path"], ENTRY);
    assert_eq!(document["field"], "password");
    assert_eq!(document["value"], SECRET);
    assert_eq!(document["version"], fixture.version);
    assert_eq!(document["approval"], "biometry");
    let text = document.to_string();
    for forbidden in [OTHER_FIELD, OTP_CANARY, NESTED_CANARY] {
        assert!(
            !text.contains(forbidden),
            "one approval released {forbidden:?} as well: {text}"
        );
    }
}

#[test]
fn stored_field_canaries_are_not_the_mask() {
    let distinct: std::collections::BTreeSet<&str> = ALL_CANARIES.into_iter().collect();
    assert_eq!(distinct.len(), 4, "every stored field needs its own canary");
    for canary in distinct {
        assert_ne!(canary, "***", "a mask is not a canary: {canary}");
        assert!(ENTRY_JSON.contains(canary), "stored field lost {canary}");
    }
}

#[test]
fn a_denial_writes_no_canary_to_buffer_error_or_audit_channel() {
    let _serial = serial();
    let fixture = fixture();
    // Positive control: the approved path really handles the unique canary.
    let approver = ScriptedGateApprover::granting(ApprovalMethod::TouchId, 1);
    let document = read(
        &ScriptedHost::foreground(approver),
        &fixture,
        "password",
        FFI_APPROVAL_TIMEOUT,
    )
    .expect("approved read");
    assert_eq!(document["value"], SECRET);
    let approved = document.to_string();
    for canary in [OTHER_FIELD, OTP_CANARY, NESTED_CANARY] {
        assert!(!approved.contains(canary), "approved read leaked {canary}");
    }

    let audit = RecordingAudit::new();
    install_audit(Arc::clone(&audit) as Arc<dyn symvault_core::gate::GateAudit>);
    symvault_ffi::value::testing::install(ScriptedHost::foreground(
        ScriptedGateApprover::refusing(RefusalClass::Denied, 1),
    ));
    let mut out = empty();
    let mut err = empty();
    // SAFETY: every pointer/length pair borrows a live slice for the call.
    let status = unsafe {
        abi::symvault_read_value_json(
            fixture.dir.as_ptr(),
            fixture.dir.len(),
            ENTRY.as_ptr(),
            ENTRY.len(),
            b"password".as_ptr(),
            8,
            fixture.version.as_ptr(),
            fixture.version.len(),
            fixture.identity.as_ptr(),
            fixture.identity.len(),
            &mut out,
            &mut err,
        )
    };
    assert_eq!(status, 1);
    assert!(out.ptr.is_null(), "a refusal writes no success document");
    let error = String::from_utf8_lossy(&take(err)).into_owned();
    let rows = audit.rows().join("\n");
    assert!(
        rows.contains("Denied"),
        "the denial must be audited: {rows}"
    );
    for canary in ALL_CANARIES {
        assert!(
            !error.contains(canary),
            "error buffer leaked {canary}: {error}"
        );
        assert!(!rows.contains(canary), "audit row leaked {canary}: {rows}");
    }
    clear_audit();
    symvault_ffi::value::testing::clear();
}

#[test]
fn the_weaker_method_is_labelled_device_password() {
    let _serial = serial();
    let fixture = fixture();
    let approver = ScriptedGateApprover::granting(ApprovalMethod::DevicePassword, 1);
    let host = ScriptedHost::foreground(approver);
    let document = read(&host, &fixture, "password", FFI_APPROVAL_TIMEOUT).expect("value");
    assert_eq!(document["approval"], "device_password");
}

#[test]
fn every_read_prompts_again_and_no_approval_is_reused() {
    let _serial = serial();
    let fixture = fixture();
    let approver = ScriptedGateApprover::granting(ApprovalMethod::TouchId, 2);
    let host = ScriptedHost::foreground(approver.clone());
    read(&host, &fixture, "password", FFI_APPROVAL_TIMEOUT).expect("first");
    read(&host, &fixture, "username", FFI_APPROVAL_TIMEOUT).expect("second");
    assert_eq!(approver.calls(), 2, "a second call must prompt again");
}

#[test]
fn a_denial_releases_nothing() {
    let _serial = serial();
    let fixture = fixture();
    let approver = ScriptedGateApprover::refusing(RefusalClass::Denied, 1);
    let host = ScriptedHost::foreground(approver.clone());
    let error = read(&host, &fixture, "password", FFI_APPROVAL_TIMEOUT).expect_err("denied");
    assert_eq!(error.code().as_str(), "approval_denied");
    let document: serde_json::Value = serde_json::from_str(&error.to_json()).expect("error JSON");
    assert!(document.get("value").is_none());
    let refusal = error.to_json();
    for canary in ALL_CANARIES {
        assert!(
            !refusal.contains(canary),
            "refusal leaked {canary}: {refusal}"
        );
        assert!(!error.reason().contains(canary), "reason leaked {canary}");
    }
    assert_eq!(approver.calls(), 1);
}

#[test]
fn an_absent_backend_is_unavailable_without_a_prompt() {
    let _serial = serial();
    let fixture = fixture();
    let approver = ScriptedGateApprover::new(ApprovalAvailability::Unavailable, vec![]);
    let host = ScriptedHost::foreground(approver.clone());
    let error = read(&host, &fixture, "password", FFI_APPROVAL_TIMEOUT).expect_err("unavailable");
    assert_eq!(error.code().as_str(), "approval_unavailable");
    assert_eq!(approver.calls(), 0, "nothing was shown");
}

#[test]
fn an_entry_rewritten_during_the_prompt_is_never_released() {
    let _serial = serial();
    let fixture = fixture();
    let approver = ScriptedGateApprover::granting(ApprovalMethod::TouchId, 1);
    let host = ScriptedHost::foreground(approver.clone());
    let entry_file = fixture.entry_file();
    let replacement = {
        let other = self::fixture();
        std::fs::read(other.entry_file()).expect("replacement bytes")
    };
    // Another writer replaces the entry while the sheet is open: the post-grant
    // re-hash (design §5.6) sees it and nothing is decrypted.
    approver.set_hook(Arc::new(move || {
        std::fs::write(&entry_file, &replacement).expect("rewrite");
    }));
    let error = read(&host, &fixture, "password", FFI_APPROVAL_TIMEOUT).expect_err("changed");
    assert_eq!(error.code().as_str(), "entry_changed");
}

#[test]
fn a_stale_expect_version_is_entry_changed() {
    let _serial = serial();
    let fixture = fixture();
    let approver = ScriptedGateApprover::granting(ApprovalMethod::TouchId, 1);
    let host = ScriptedHost::foreground(approver.clone());
    let error = read_value_json_with(
        host.as_ref(),
        &fixture.dir,
        ENTRY,
        "password",
        "0000000000000000",
        &fixture.identity,
        FFI_APPROVAL_TIMEOUT,
    )
    .expect_err("stale version");
    assert_eq!(error.code().as_str(), "entry_changed");
    assert_eq!(
        approver.calls(),
        0,
        "a stale token is refused before the sheet"
    );
}

#[test]
fn a_malformed_expect_version_is_invalid_version() {
    let _serial = serial();
    let fixture = fixture();
    let approver = ScriptedGateApprover::granting(ApprovalMethod::TouchId, 1);
    let host = ScriptedHost::foreground(approver.clone());
    let error = read_value_json_with(
        host.as_ref(),
        &fixture.dir,
        ENTRY,
        "password",
        "not-a-token",
        &fixture.identity,
        FFI_APPROVAL_TIMEOUT,
    )
    .expect_err("invalid version");
    assert_eq!(error.code().as_str(), "invalid_version");
    assert_eq!(approver.calls(), 0);
}

#[test]
fn an_invalid_identity_is_refused_before_the_sheet() {
    let _serial = serial();
    let fixture = fixture();
    let approver = ScriptedGateApprover::granting(ApprovalMethod::TouchId, 1);
    let host = ScriptedHost::foreground(approver.clone());
    let error = read_value_json_with(
        host.as_ref(),
        &fixture.dir,
        ENTRY,
        "password",
        &fixture.version,
        "AGE-SECRET-KEY-NOT-A-REAL-ONE",
        FFI_APPROVAL_TIMEOUT,
    )
    .expect_err("invalid identity");
    assert_eq!(error.code().as_str(), "invalid_identity");
    assert_eq!(approver.calls(), 0);
}

// ---------------------------------------------------------------------------
// T-I10 — the thread guard
// ---------------------------------------------------------------------------

#[test]
fn a_main_thread_call_is_invalid_thread_without_a_prompt() {
    let _serial = serial();
    let fixture = fixture();
    let approver = ScriptedGateApprover::granting(ApprovalMethod::TouchId, 1);
    let host = ScriptedHost::foreground(approver.clone());
    host.set_main_thread();
    let error = read(&host, &fixture, "password", FFI_APPROVAL_TIMEOUT).expect_err("main thread");
    assert_eq!(error.code().as_str(), "invalid_thread");
    assert_eq!(approver.calls(), 0, "no sheet on the main thread");
}

// ---------------------------------------------------------------------------
// T-I11 — single flight
// ---------------------------------------------------------------------------

#[test]
fn concurrent_calls_show_one_sheet_and_the_rest_are_busy() {
    let _serial = serial();
    let fixture = fixture();
    let approver = ScriptedGateApprover::granting(ApprovalMethod::TouchId, 1);
    let hold = Hold::new();
    approver.set_hold(hold.clone());
    let host = ScriptedHost::foreground(approver.clone());
    let fixture = Arc::new(fixture);
    let host = host.clone();

    let first = {
        let fixture = Arc::clone(&fixture);
        let host = Arc::clone(&host);
        std::thread::spawn(move || read(&host, &fixture, "password", FFI_APPROVAL_TIMEOUT))
    };
    hold.open();

    // T-I11: 200 calls in total. While the first sheet is open the other 199
    // are `approval_busy` — none queues, none opens a second sheet.
    let mut contenders = Vec::new();
    for _ in 0..199 {
        let fixture = Arc::clone(&fixture);
        let host = Arc::clone(&host);
        contenders.push(std::thread::spawn(move || {
            read(&host, &fixture, "password", FFI_APPROVAL_TIMEOUT)
        }));
    }
    let mut busy = 0;
    for contender in contenders {
        match contender.join().expect("contender") {
            Err(error) => {
                assert_eq!(error.code().as_str(), "approval_busy");
                busy += 1;
            }
            Ok(document) => panic!("a concurrent call released {document}"),
        }
    }
    assert_eq!(busy, 199);
    hold.release();
    let first = first.join().expect("first").expect("granted");
    assert_eq!(first["value"], SECRET);
    assert_eq!(approver.calls(), 1, "exactly one sheet was presented");
}

#[test]
fn the_single_flight_flag_is_released_after_a_refusal() {
    let _serial = serial();
    let fixture = fixture();
    let approver = ScriptedGateApprover::new(
        ApprovalAvailability::TouchId,
        vec![
            symvault_core::gate::ApprovalDecision::Refused(RefusalClass::Denied),
            symvault_core::gate::ApprovalDecision::Granted(ApprovalMethod::TouchId),
        ],
    );
    let host = ScriptedHost::foreground(approver.clone());
    read(&host, &fixture, "password", FFI_APPROVAL_TIMEOUT).expect_err("denied");
    let document = read(&host, &fixture, "password", FFI_APPROVAL_TIMEOUT).expect("granted");
    assert_eq!(document["value"], SECRET);
    assert_eq!(approver.calls(), 2);
}

// ---------------------------------------------------------------------------
// T-I12 — background
// ---------------------------------------------------------------------------

/// A1 (review round 1): the *production* host must reach the platform's
/// observer entry point, not only a scripted host. This runs the real
/// [`symvault_ffi::value::SystemHost`] (`pthread_main_np`, the platform
/// `applicationState`/generation reads, the platform approver) against a real
/// vault, and counts the installation the platform layer observed.
///
/// What it proves here: the call site exists and runs **before** the first
/// application-state read on the path a shipped library takes. What only a
/// device or simulator can prove is that the registered block is delivered and
/// that `invalidate()` dismisses a live sheet (T-I12 on hardware, HK7).
#[test]
fn the_production_host_installs_the_background_observer_before_a_read() {
    let _serial = serial();
    let fixture = fixture();
    let before = symvault_platform::mobile::background_observer_installations();
    let error = read_value_json_with(
        &symvault_ffi::value::SystemHost,
        &fixture.dir,
        ENTRY,
        "password",
        &fixture.version,
        &fixture.identity,
        Duration::from_millis(50),
    )
    .expect_err("this host has no presence backend");
    let after = symvault_platform::mobile::background_observer_installations();
    assert_eq!(
        after,
        before + 1,
        "the production host must reach symvault_platform::mobile::install_background_observer"
    );
    // It got past the thread and state checks and refused in the gate, which is
    // what the missing presence backend on a desktop host produces.
    assert_eq!(error.code().as_str(), "approval_unavailable");
}

#[test]
fn the_ffi_entry_installs_the_observer_before_reading_application_state() {
    let _serial = serial();
    let fixture = fixture();
    let approver = ScriptedGateApprover::granting(ApprovalMethod::TouchId, 1);
    let host = ScriptedHost::foreground(approver);
    read(&host, &fixture, "password", FFI_APPROVAL_TIMEOUT).expect("value");
    assert_eq!(host.observer_installs(), 1);
    let calls = host.calls();
    let observer = calls
        .iter()
        .position(|call| *call == "observer")
        .unwrap_or_else(|| panic!("the observer was never installed: {calls:?}"));
    let state = calls
        .iter()
        .position(|call| *call == "state")
        .unwrap_or_else(|| panic!("no state read: {calls:?}"));
    assert!(
        observer < state,
        "the observer must be installed before the first state read: {calls:?}"
    );
}

#[test]
fn a_background_transition_during_the_prompt_drops_the_grant() {
    let _serial = serial();
    let fixture = fixture();
    let approver = ScriptedGateApprover::granting(ApprovalMethod::TouchId, 1);
    let host = ScriptedHost::foreground(approver.clone());
    let weak = Arc::downgrade(&host);
    approver.set_hook(Arc::new(move || {
        if let Some(host) = weak.upgrade() {
            host.to_background();
        }
    }));
    let started = Instant::now();
    let error = read(&host, &fixture, "password", FFI_APPROVAL_TIMEOUT).expect_err("backgrounded");
    assert_eq!(error.code().as_str(), "approval_denied");
    assert_eq!(error.reason(), "backgrounded");
    // T-I12: the grant is dropped as soon as the transition is observed, not at
    // the deadline.
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "the denial arrived within one second ({:?})",
        started.elapsed()
    );
}

#[test]
fn a_background_app_is_refused_before_any_read() {
    let _serial = serial();
    let fixture = fixture();
    let approver = ScriptedGateApprover::granting(ApprovalMethod::TouchId, 1);
    let host = ScriptedHost::foreground(approver.clone());
    host.to_background();
    let error = read(&host, &fixture, "password", FFI_APPROVAL_TIMEOUT).expect_err("inactive");
    assert_eq!(error.code().as_str(), "approval_unavailable");
    assert_eq!(approver.calls(), 0);
}

// ---------------------------------------------------------------------------
// T-I13 — the deadline
// ---------------------------------------------------------------------------

#[test]
fn the_prompt_deadline_is_a_compiled_sixty_second_constant() {
    assert_eq!(FFI_APPROVAL_TIMEOUT, Duration::from_secs(60));
}

#[test]
fn an_expired_prompt_is_approval_timeout_and_releases_nothing() {
    let _serial = serial();
    let fixture = fixture();
    let approver = Arc::new(DeadlineApprover::default());
    let host = ScriptedHost::foreground(approver.clone());
    let deadline = Duration::from_millis(60);
    let started = Instant::now();
    let error = read(&host, &fixture, "password", deadline).expect_err("timeout");
    assert_eq!(error.code().as_str(), "approval_timeout");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "the call honoured its deadline"
    );
    assert_eq!(approver.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(
        approver.observed.lock().expect("observed").as_slice(),
        [deadline],
        "the gate passed the caller's deadline to the platform layer"
    );
}

// ---------------------------------------------------------------------------
// Field policy, run on the decrypted snapshot after the grant
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// TOTP — one approval per generated code (review A4, design §7.5.2)
// ---------------------------------------------------------------------------

/// The RFC 6238 SHA-1 vector: `"12345678901234567890"` in Base32. At T=59 with
/// six digits the code is `287082` (eight digits: `94287082`).
const RFC_SEED: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
const TOTP_ENTRY: &str = "entries/rfc.totp";

fn totp_entry(fixture: &Fixture) -> String {
    let json = format!(
        r#"{{"data":{{"username":"alice","totp":{{"type":"totp","secret":"{RFC_SEED}","digits":6,"period":30}}}}}}"#
    );
    symvault_ffi::api::write_entry_json(&fixture.dir, TOTP_ENTRY, &json, &fixture.identity)
        .expect("write TOTP entry");
    let text =
        symvault_ffi::value::entry_metadata_json(&fixture.dir, TOTP_ENTRY, &fixture.identity)
            .expect("metadata");
    let document: serde_json::Value = serde_json::from_str(&text).expect("metadata JSON");
    document["version"].as_str().expect("version").to_owned()
}

#[test]
fn a_totp_field_releases_one_rfc_vector_code_and_never_the_seed() {
    let _serial = serial();
    let fixture = fixture();
    let version = totp_entry(&fixture);
    let approver = ScriptedGateApprover::granting(ApprovalMethod::TouchId, 1);
    let host = ScriptedHost::foreground(approver.clone());
    let document = read_at(&host, &fixture, TOTP_ENTRY, "totp", &version, 59).expect("code");
    assert_eq!(approver.calls(), 1, "one approval, then one generated code");
    let object = document.as_object().expect("object");
    let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(keys, ["approval", "field", "path", "value", "version"]);
    assert_eq!(document["value"], "287082");
    assert_eq!(document["field"], "totp");
    assert_eq!(document["approval"], "biometry");
    let text = document.to_string();
    assert!(!text.contains(RFC_SEED), "the seed crossed the ABI: {text}");
    assert!(
        !text.contains("12345678901234567890"),
        "the decoded seed crossed the ABI: {text}"
    );
}

#[test]
fn every_totp_code_costs_its_own_approval() {
    let _serial = serial();
    let fixture = fixture();
    let version = totp_entry(&fixture);
    let approver = ScriptedGateApprover::granting(ApprovalMethod::TouchId, 2);
    let host = ScriptedHost::foreground(approver.clone());
    let first = read_at(&host, &fixture, TOTP_ENTRY, "totp", &version, 59).expect("first code");
    let second = read_at(&host, &fixture, TOTP_ENTRY, "totp", &version, 59).expect("second code");
    assert_eq!(
        approver.calls(),
        2,
        "no approval is reused for a second code"
    );
    assert_eq!(first["value"], "287082");
    assert_eq!(second["value"], "287082");
}

#[test]
fn a_later_period_produces_a_different_code() {
    let _serial = serial();
    let fixture = fixture();
    let version = totp_entry(&fixture);
    let approver = ScriptedGateApprover::granting(ApprovalMethod::TouchId, 1);
    let host = ScriptedHost::foreground(approver);
    // The value is generated from the clock, not stored: the next 30-s period is
    // a different six-digit code for the same field and the same version token.
    let next = read_at(&host, &fixture, TOTP_ENTRY, "totp", &version, 89).expect("next period");
    assert_eq!(next["value"], "359152");
    assert_ne!(next["value"], "287082");
}

#[test]
fn a_denied_totp_prompt_releases_no_code() {
    let _serial = serial();
    let fixture = fixture();
    let version = totp_entry(&fixture);
    let approver = ScriptedGateApprover::refusing(RefusalClass::Denied, 1);
    let host = ScriptedHost::foreground(approver.clone());
    let error = read_at(&host, &fixture, TOTP_ENTRY, "totp", &version, 59).expect_err("denied");
    assert_eq!(error.code().as_str(), "approval_denied");
    assert!(!error.to_json().contains("287082"));
    assert!(!error.to_json().contains(RFC_SEED));
    assert_eq!(approver.calls(), 1);
}

#[test]
fn a_short_seed_still_yields_a_code_and_never_the_seed() {
    let _serial = serial();
    let fixture = fixture();
    // `otp` in the base fixture carries a short, unpadded seed: it decodes, so
    // the release is a generated code — never the stored object.
    let approver = ScriptedGateApprover::granting(ApprovalMethod::TouchId, 1);
    let host = ScriptedHost::foreground(approver.clone());
    let document = read(&host, &fixture, "otp", FFI_APPROVAL_TIMEOUT).expect("code");
    let value = document["value"].as_str().expect("value");
    assert_eq!(value.len(), 6, "{value}");
    assert!(value.chars().all(|c| c.is_ascii_digit()), "{value}");
    assert!(!document.to_string().contains(OTP_CANARY));
    assert_eq!(approver.calls(), 1);
}

#[test]
fn an_object_field_is_not_revealable() {
    let _serial = serial();
    let fixture = fixture();
    let approver = ScriptedGateApprover::granting(ApprovalMethod::TouchId, 1);
    let host = ScriptedHost::foreground(approver);
    let error = read(&host, &fixture, "nested", FFI_APPROVAL_TIMEOUT).expect_err("object");
    assert_eq!(error.code().as_str(), "field_not_revealable");
}

#[test]
fn a_missing_field_is_field_not_found() {
    let _serial = serial();
    let fixture = fixture();
    let approver = ScriptedGateApprover::granting(ApprovalMethod::TouchId, 1);
    let host = ScriptedHost::foreground(approver);
    let error = read(&host, &fixture, "nope", FFI_APPROVAL_TIMEOUT).expect_err("missing");
    assert_eq!(error.code().as_str(), "field_not_found");
}

// ---------------------------------------------------------------------------
// The gate state of an iOS host
// ---------------------------------------------------------------------------

#[test]
fn a_synced_config_off_is_ignored_on_the_ffi_surface() {
    let _serial = serial();
    let fixture = fixture();
    let config = fixture.root().join("config.yaml");
    let mut text = std::fs::read_to_string(&config).expect("config");
    text.push_str("security:\n  value_approval: off\n");
    std::fs::write(&config, text).expect("write config");
    let approver = ScriptedGateApprover::granting(ApprovalMethod::TouchId, 1);
    let host = ScriptedHost::foreground(approver.clone());
    let document = read(&host, &fixture, "password", FFI_APPROVAL_TIMEOUT).expect("still gated");
    assert_eq!(document["value"], SECRET);
    assert_eq!(
        approver.calls(),
        1,
        "design §7.5.5: `off` is ignored on this device"
    );
}

// ---------------------------------------------------------------------------
// The C ABI itself
// ---------------------------------------------------------------------------

fn empty() -> SvBuf {
    SvBuf {
        ptr: std::ptr::null_mut(),
        len: 0,
    }
}

fn take(buf: SvBuf) -> Vec<u8> {
    if buf.ptr.is_null() {
        return Vec::new();
    }
    // SAFETY: the buffer came from the library and is freed exactly once here.
    let data = unsafe { std::slice::from_raw_parts(buf.ptr, buf.len) }.to_vec();
    // SAFETY: as above.
    unsafe { abi::symvault_buf_free(buf) };
    data
}

#[test]
fn the_c_export_returns_the_value_and_reports_a_refusal_as_json() {
    let _serial = serial();
    let fixture = fixture();
    let approver = ScriptedGateApprover::granting(ApprovalMethod::TouchId, 1);
    let host = ScriptedHost::foreground(approver.clone());
    symvault_ffi::value::testing::install(host);

    let mut out = empty();
    let mut err = empty();
    // SAFETY: every pointer/length pair borrows a live slice for the call.
    let status = unsafe {
        abi::symvault_read_value_json(
            fixture.dir.as_ptr(),
            fixture.dir.len(),
            ENTRY.as_ptr(),
            ENTRY.len(),
            b"password".as_ptr(),
            8,
            fixture.version.as_ptr(),
            fixture.version.len(),
            fixture.identity.as_ptr(),
            fixture.identity.len(),
            &mut out,
            &mut err,
        )
    };
    assert_eq!(status, 0, "{}", String::from_utf8_lossy(&take(err)));
    let document: serde_json::Value = serde_json::from_slice(&take(out)).expect("success JSON");
    assert_eq!(document["value"], SECRET);
    assert_eq!(approver.calls(), 1);

    // The same export, one prompt later, with nothing scripted: the refusal is
    // the error document in `*err` and no out buffer.
    let mut out = empty();
    let mut err = empty();
    // SAFETY: as above.
    let status = unsafe {
        abi::symvault_read_value_json(
            fixture.dir.as_ptr(),
            fixture.dir.len(),
            ENTRY.as_ptr(),
            ENTRY.len(),
            b"password".as_ptr(),
            8,
            fixture.version.as_ptr(),
            fixture.version.len(),
            fixture.identity.as_ptr(),
            fixture.identity.len(),
            &mut out,
            &mut err,
        )
    };
    assert_eq!(status, 1);
    assert!(out.ptr.is_null(), "a refusal writes no success document");
    let error: serde_json::Value = serde_json::from_slice(&take(err)).expect("error JSON");
    assert_eq!(error["code"], "approval_unavailable");
    assert!(error.get("value").is_none());
    symvault_ffi::value::testing::clear();
}

#[test]
fn the_metadata_export_needs_no_approval() {
    let _serial = serial();
    let fixture = fixture();
    let mut out = empty();
    let mut err = empty();
    // SAFETY: every pointer/length pair borrows a live slice for the call.
    let status = unsafe {
        abi::symvault_entry_metadata_json(
            fixture.dir.as_ptr(),
            fixture.dir.len(),
            ENTRY.as_ptr(),
            ENTRY.len(),
            fixture.identity.as_ptr(),
            fixture.identity.len(),
            &mut out,
            &mut err,
        )
    };
    assert_eq!(status, 0, "{}", String::from_utf8_lossy(&take(err)));
    let document: serde_json::Value = serde_json::from_slice(&take(out)).expect("metadata JSON");
    assert_eq!(document["field_count"], 4);

    // A wrong identity is the error document, not a Go-prose string.
    let mut out = empty();
    let mut err = empty();
    // SAFETY: as above.
    let status = unsafe {
        abi::symvault_entry_metadata_json(
            fixture.dir.as_ptr(),
            fixture.dir.len(),
            ENTRY.as_ptr(),
            ENTRY.len(),
            b"nope".as_ptr(),
            4,
            &mut out,
            &mut err,
        )
    };
    assert_eq!(status, 1);
    let error: serde_json::Value = serde_json::from_slice(&take(err)).expect("error JSON");
    assert_eq!(error["code"], "invalid_identity");
}
