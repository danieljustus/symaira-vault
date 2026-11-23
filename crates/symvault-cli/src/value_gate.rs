//! CLI wiring for the value gate: the audit sink, the limiter file, the
//! availability predicate and the production approver (design §5.1, §5.3, §5.5,
//! §5.11).
//!
//! Everything here is I/O the pure core must not do:
//!
//! * [`AuditSink`] appends the gate's rows to the vault's audit log and fails
//!   closed — no row, no prompt, no value (design §6.5).
//! * [`LimiterFile`] is `<vault>/.runtime-access.json` (0600) under an exclusive
//!   file lock that is held across the prompt, so a second operation is
//!   `approval_busy` instead of a second sheet (design §5.5).
//! * [`availability`] composes the §5.3 predicate — platform, `Aqua` session,
//!   `CI`/`GITHUB_ACTIONS`/`HEADLESS` unset, LocalAuthentication evaluable — on
//!   top of the platform approver. A missing TTY is never evidence of
//!   unavailability for Touch ID; it matters only for `passphrase_tty`.
//! * [`effective_gate`] resolves the tri-state config for this platform.
//!
//! Slice S4 exposes these seams and the `doctor`/`status` surfaces; the value
//! commands themselves are wired in S5/S7/S8. Nothing here prompts unless a
//! caller runs a gated operation, and no test may reach a real sheet: the
//! approver is the unavailable one in a test/CI process.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use symvault_core::config::Config;
use symvault_core::gate::{
    ApprovalAvailability, ApprovalDecision, ApprovalStateStore, EffectiveGate, GateApprover,
    GateAudit, GateAuditRow, GateError, GatePlatform, LimiterState, PromptText, RefusalClass,
    SealCheck, ValueGate,
};

use crate::session_commands::gui_session_available;

/// The limiter state file name (design §5.5).
pub const LIMITER_FILE: &str = ".runtime-access.json";

/// The audit sink: the vault's `audit-symvault.log`, opened per operation.
///
/// A failure to open or append is [`GateError::AuditUnavailable`] and nothing is
/// released. Only names, codes, the request id and the manifest digest reach the
/// row — never a value, a length or a plaintext digest (design §6.5).
pub struct AuditSink {
    vault: PathBuf,
}

impl AuditSink {
    /// A sink for one vault.
    #[must_use]
    pub fn new(vault: impl Into<PathBuf>) -> Self {
        Self {
            vault: vault.into(),
        }
    }
}

impl GateAudit for AuditSink {
    fn append(&self, row: GateAuditRow<'_>) -> Result<(), GateError> {
        let runtime = crate::runtime_session_manager();
        let keyring = runtime
            .keyring
            .as_deref()
            .ok_or(GateError::AuditUnavailable)?;
        let mut logger = symvault_store::audit::open_with_keyring(
            "symvault",
            &self.vault,
            keyring,
            symvault_store::audit::RotationConfig::default(),
        )
        .map_err(|_| GateError::AuditUnavailable)?;
        let path = row
            .targets
            .first()
            .map(|target| target.path().to_owned())
            .unwrap_or_default();
        let entry = symvault_store::audit::LogEntry {
            timestamp: crate::export_commands::go_timestamp_seconds(),
            agent: String::new(),
            action: row.operation.audit_action(row.stage),
            path,
            field: String::new(),
            request_id: row.request.as_str().to_owned(),
            reason: row.refusal.unwrap_or_default().to_owned(),
            ok: matches!(row.stage, symvault_core::gate::AuditStage::Granted),
            ..symvault_store::audit::LogEntry::default()
        };
        logger
            .append(entry)
            .map_err(|_| GateError::AuditUnavailable)
    }
}

/// `.runtime-access.json` under an exclusive, non-blocking file lock.
///
/// The lock is taken with `try_lock` and released when this value is dropped, so
/// the gate can hold it across the prompt: a concurrent operation gets
/// [`GateError::ApprovalBusy`] without blocking and without a second sheet. The
/// state is written atomically (0600 temp file in the vault, then a rename).
pub struct LimiterFile {
    vault: PathBuf,
}

impl LimiterFile {
    /// A limiter for one vault.
    #[must_use]
    pub fn new(vault: impl Into<PathBuf>) -> Self {
        Self {
            vault: vault.into(),
        }
    }

    fn open(&self) -> Result<File, GateError> {
        let path = self.vault.join(LIMITER_FILE);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(|_| GateError::ApprovalBusy)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
                .map_err(|_| GateError::ApprovalBusy)?;
        }
        file.try_lock().map_err(|_| GateError::ApprovalBusy)?;
        Ok(file)
    }

    fn write_state(&self, file: &mut File, state: &LimiterState) -> Result<(), GateError> {
        let bytes = state.to_bytes();
        file.set_len(0).map_err(|_| GateError::ApprovalBusy)?;
        use std::io::{Seek, SeekFrom};
        file.seek(SeekFrom::Start(0))
            .map_err(|_| GateError::ApprovalBusy)?;
        file.write_all(&bytes)
            .map_err(|_| GateError::ApprovalBusy)?;
        file.sync_all().map_err(|_| GateError::ApprovalBusy)?;
        Ok(())
    }
}

impl ApprovalStateStore for LimiterFile {
    fn with_exclusive(
        &self,
        now: SystemTime,
        body: &mut dyn FnMut(&mut LimiterState) -> Result<(), GateError>,
    ) -> Result<(), GateError> {
        let mut file = self.open()?;
        let mut bytes = Vec::new();
        {
            use std::io::Read;
            file.read_to_end(&mut bytes)
                .map_err(|_| GateError::ApprovalBusy)?;
        }
        let (mut state, _health) = LimiterState::load(&bytes, now);
        let result = body(&mut state);
        // The state is written back even when `body` refused, so a denial still
        // charges the streak (design §5.5).
        self.write_state(&mut file, &state)?;
        result
    }
}

/// An approver that never prompts and reports itself unavailable.
///
/// Used for CI/test processes, for a non-`Aqua` session and for platforms with
/// no LocalAuthentication. It cannot be talked into showing a sheet, which is
/// what keeps the automated suite away from the real system dialog.
#[derive(Debug, Default)]
pub struct UnavailableApprover;

impl GateApprover for UnavailableApprover {
    fn availability(&self) -> ApprovalAvailability {
        ApprovalAvailability::Unavailable
    }

    fn approve(&self, _: &PromptText, _: Duration, _: bool) -> ApprovalDecision {
        ApprovalDecision::Refused(RefusalClass::Unavailable)
    }
}

/// The Linux/headless direct-CLI method: one hidden prompt on `/dev/tty`.
///
/// This is the only method Linux has (design D7). It prompts for the vault
/// passphrase; the value path proves it by decrypting (S8), so a wrong entry is
/// a decrypt failure and not a silent release. Without a controlling terminal
/// the method is unavailable and the gate refuses with `approval_unavailable`
/// before any read.
#[derive(Debug, Default)]
pub struct PassphraseTtyApprover;

impl PassphraseTtyApprover {
    /// Whether a controlling terminal can be opened.
    #[must_use]
    pub fn tty_available() -> bool {
        File::open("/dev/tty").is_ok()
    }
}

impl GateApprover for PassphraseTtyApprover {
    fn availability(&self) -> ApprovalAvailability {
        if Self::tty_available() {
            ApprovalAvailability::PassphraseTty
        } else {
            ApprovalAvailability::Unavailable
        }
    }

    fn approve(&self, prompt: &PromptText, _: Duration, _: bool) -> ApprovalDecision {
        if !Self::tty_available() {
            return ApprovalDecision::Refused(RefusalClass::Unavailable);
        }
        eprintln!("{}", prompt.headline());
        eprintln!("{}", prompt.caller_line());
        // `prompt_password` reads the TTY in raw mode (no echo); the typed value
        // never reaches stdout, stderr or a log.
        let entered = rpassword::prompt_password("Vault passphrase: ").unwrap_or_default();
        if entered.is_empty() {
            return ApprovalDecision::Refused(RefusalClass::Denied);
        }
        ApprovalDecision::Granted(symvault_core::gate::ApprovalMethod::PassphraseTty)
    }
}

/// The §5.3 availability of the gate in this process, with a `doctor` reason.
///
/// The order is the design's: environment predicates first (a test/CI process or
/// a non-`Aqua` session cannot present a prompt at all), then the platform
/// primitive. A controlling TTY is irrelevant for Touch ID and decisive only for
/// `passphrase_tty`.
#[must_use]
pub fn availability() -> (ApprovalAvailability, Option<&'static str>) {
    if crate::is_test_or_ci() {
        return (
            ApprovalAvailability::Unavailable,
            Some("test or CI process"),
        );
    }
    match GatePlatform::current() {
        GatePlatform::MacOs => {
            if !gui_session_available() {
                return (
                    ApprovalAvailability::Unavailable,
                    Some("no Aqua GUI session"),
                );
            }
            let availability = symvault_platform::native_presence_approver().availability();
            if matches!(
                availability,
                ApprovalAvailability::Unavailable | ApprovalAvailability::None
            ) {
                return (
                    ApprovalAvailability::Unavailable,
                    Some("LocalAuthentication reports no usable method"),
                );
            }
            (availability, None)
        }
        GatePlatform::Linux => {
            let approver = PassphraseTtyApprover;
            let availability = GateApprover::availability(&approver);
            if matches!(availability, ApprovalAvailability::Unavailable) {
                return (
                    ApprovalAvailability::Unavailable,
                    Some("passphrase_tty needs a controlling terminal"),
                );
            }
            (availability, None)
        }
        GatePlatform::Other => (
            ApprovalAvailability::Unavailable,
            Some("no approval primitive on this platform"),
        ),
    }
}

/// The production approver for this process.
///
/// A test or CI process, a non-`Aqua` macOS session and every platform without
/// LocalAuthentication get [`UnavailableApprover`], so constructing or using the
/// gate can never raise a system sheet from an automated run.
#[must_use]
pub fn approver() -> Arc<dyn GateApprover> {
    let (availability, _reason) = availability();
    if matches!(availability, ApprovalAvailability::Unavailable) {
        return Arc::new(UnavailableApprover);
    }
    match GatePlatform::current() {
        GatePlatform::MacOs => symvault_platform::native_gate_approver(),
        GatePlatform::Linux => Arc::new(PassphraseTtyApprover),
        GatePlatform::Other => Arc::new(UnavailableApprover),
    }
}

/// The configured gate state of one vault, resolved for this platform.
///
/// A config that does not parse is treated as absent, which is `required` on
/// macOS and `off` on Linux: the fail-closed reading of "invalid ⇒ required"
/// (§5.2). The gate-state MAC does not exist before slice HK4, so the seal
/// verdict is [`SealCheck::Unavailable`] and an explicit `off` is reported as
/// `off (unauthenticated)` by `status` and `doctor` instead of being trusted
/// silently (§4.3).
#[must_use]
pub fn effective_gate(vault: &Path) -> EffectiveGate {
    let config = Config::load(vault.join("config.yaml")).ok();
    let security = config.as_ref().and_then(|config| config.security.as_ref());
    EffectiveGate::resolve(
        security.and_then(|security| security.value_approval()),
        security.and_then(|security| security.approval_fallback()),
        GatePlatform::current(),
        SealCheck::Unavailable,
    )
}

/// Whether the vault holds at least one entry (used for the `off` warning).
#[must_use]
pub fn holds_entries(vault: &Path) -> bool {
    let entries = vault.join("entries");
    let Ok(read) = fs::read_dir(&entries) else {
        return false;
    };
    read.filter_map(Result::ok).any(|entry| {
        entry
            .path()
            .extension()
            .is_some_and(|extension| extension == "age")
            || entry.path().is_dir()
    })
}

/// Whether an environment passphrase is present. Presence only — the value is
/// never read (design §5.11, P-A).
#[must_use]
pub fn passphrase_env_present() -> bool {
    ["SYMVAULT_PASSPHRASE", "OPENPASS_PASSPHRASE"]
        .into_iter()
        .any(|name| std::env::var_os(name).is_some_and(|value| !value.is_empty()))
}

/// Builds the gate for one vault with the production seams.
///
/// Slice S4 lands this seam and the `doctor`/`status` surfaces; the value
/// commands that call it are S5, S7 and S8, so it is unused in this build.
#[must_use]
#[allow(dead_code)] // wired by S5 (CLI values), S7 (MCP) and S8 (`access`)
pub fn build_gate(vault: &Path) -> ValueGate {
    ValueGate::new(
        effective_gate(vault),
        approver(),
        Arc::new(AuditSink::new(vault)),
        Arc::new(LimiterFile::new(vault)),
    )
}

#[cfg(test)]
mod tests {
    use super::{
        AuditSink, LimiterFile, PassphraseTtyApprover, UnavailableApprover, approver, availability,
        effective_gate, holds_entries, passphrase_env_present,
    };
    use std::sync::Arc;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    use symvault_core::gate::{
        ApprovalAvailability, ApprovalDecision, ApprovalStateStore, GateApprover, GateAudit,
        GateAuditRow, GateClock, GateError, GateOperation, LimiterState, Manifest, ManifestSource,
        ManifestTarget, PromptText, RefusalClass, RequestId, ValueGate,
    };

    fn test_vault() -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().expect("temp vault");
        let vault = dir.path().to_path_buf();
        std::fs::create_dir_all(vault.join("entries")).expect("entries");
        (dir, vault)
    }

    #[test]
    fn the_unavailable_approver_never_prompts() {
        let approver = UnavailableApprover;
        assert_eq!(approver.availability(), ApprovalAvailability::Unavailable);
        let prompt = symvault_core::gate::PromptRequest::new(
            GateOperation::Reveal,
            symvault_core::gate::Requester::AgentProfile {
                name: "hermes".into(),
            },
        )
        .path("entries/github.age")
        .field("password")
        .compose()
        .expect("prompt");
        assert_eq!(
            approver.approve(&prompt, Duration::from_secs(1), true),
            ApprovalDecision::Refused(RefusalClass::Unavailable)
        );
    }

    #[test]
    fn the_process_availability_is_unavailable_in_a_test_or_ci_process() {
        // This test process always carries CI=1/SYMVAULT_TEST_KEYRING=memory.
        let (availability, reason) = availability();
        assert_eq!(availability, ApprovalAvailability::Unavailable);
        assert_eq!(reason, Some("test or CI process"));
        assert_eq!(
            approver().availability(),
            ApprovalAvailability::Unavailable,
            "an automated run must never reach a real sheet"
        );
    }

    #[test]
    fn the_passphrase_tty_method_reports_itself_by_the_controlling_terminal() {
        let approver = PassphraseTtyApprover;
        let availability = GateApprover::availability(&approver);
        if PassphraseTtyApprover::tty_available() {
            assert_eq!(availability, ApprovalAvailability::PassphraseTty);
        } else {
            assert_eq!(availability, ApprovalAvailability::Unavailable);
        }
    }

    #[test]
    fn an_absent_config_is_required_here_and_an_explicit_off_is_unauthenticated() {
        let (_dir, vault) = test_vault();
        let gate = effective_gate(&vault);
        assert!(
            gate.requires_approval(),
            "absent config means required on macOS"
        );
        assert!(!gate.is_unauthenticated_off());

        std::fs::write(
            vault.join("config.yaml"),
            "security:\n  value_approval: off\n",
        )
        .expect("config");
        let gate = effective_gate(&vault);
        assert!(!gate.requires_approval());
        assert!(gate.is_unauthenticated_off());

        std::fs::write(
            vault.join("config.yaml"),
            "security:\n  value_approval: required\n",
        )
        .expect("config");
        assert!(effective_gate(&vault).requires_approval());
    }

    #[test]
    fn a_broken_config_resolves_to_the_platform_default() {
        let (_dir, vault) = test_vault();
        std::fs::write(vault.join("config.yaml"), "this: [is: not: yaml\n").expect("config");
        let gate = effective_gate(&vault);
        assert_eq!(gate.state(), symvault_core::gate::ValueGateState::Required);
        assert!(!gate.is_unauthenticated_off(), "no explicit off was read");
    }

    #[test]
    fn holds_entries_follows_the_entry_tree() {
        let (_dir, vault) = test_vault();
        assert!(!holds_entries(&vault));
        std::fs::write(vault.join("entries/github.age"), b"ciphertext").expect("entry");
        assert!(holds_entries(&vault));
    }

    #[test]
    fn passphrase_env_presence_is_reported_without_reading_the_value() {
        // The test process may or may not carry the variable; this asserts the
        // function agrees with a pure presence probe and never prints a value.
        let expected = ["SYMVAULT_PASSPHRASE", "OPENPASS_PASSPHRASE"]
            .into_iter()
            .any(|name| std::env::var_os(name).is_some_and(|value| !value.is_empty()));
        assert_eq!(passphrase_env_present(), expected);
    }

    #[test]
    fn the_limiter_file_is_exclusive_stamps_the_mode_and_keeps_the_state() {
        let (_dir, vault) = test_vault();
        let limiter = LimiterFile::new(&vault);
        let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        limiter
            .with_exclusive(now, &mut |state| {
                assert!(state.admit(now).is_allowed());
                state.record_prompt(now);
                state.record_outcome(now, symvault_core::gate::ApprovalOutcome::Denied);
                Ok(())
            })
            .expect("first transaction");

        let path = vault.join(super::LIMITER_FILE);
        let bytes = std::fs::read(&path).expect("state file");
        let (reloaded, health) = LimiterState::load(&bytes, now);
        assert_eq!(health, symvault_core::gate::StateHealth::Clean);
        assert_eq!(reloaded.consecutive_non_approvals(), 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path)
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "the limiter file is private");
        }
    }

    #[test]
    fn a_held_limiter_lock_is_busy_not_a_second_prompt() {
        let (_dir, vault) = test_vault();
        let first = LimiterFile::new(&vault);
        let second = LimiterFile::new(&vault);
        let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        first
            .with_exclusive(now, &mut |_state| {
                // While the first transaction holds the lock, a second one is
                // refused without blocking.
                let nested = second.with_exclusive(now, &mut |_| Ok(()));
                assert_eq!(nested, Err(GateError::ApprovalBusy));
                Ok(())
            })
            .expect("first transaction");
        // After the release the second limiter works.
        second
            .with_exclusive(now, &mut |_| Ok(()))
            .expect("second transaction");
    }

    #[test]
    fn the_audit_sink_appends_a_value_free_row() {
        assert!(
            crate::is_test_or_ci(),
            "run with CI=1 SYMVAULT_TEST_KEYRING=memory: this test writes an audit log"
        );
        let (_dir, vault) = test_vault();
        let row_targets = Vec::<ManifestTarget>::new();
        let request = RequestId::parse("0123456789abcdef0123456789abcdef").expect("id");
        let sink = AuditSink::new(&vault);
        let manifest = Manifest::new(GateOperation::Reveal).digest();
        sink.append(GateAuditRow {
            operation: GateOperation::Reveal,
            stage: symvault_core::gate::AuditStage::Requested,
            request: &request,
            manifest,
            method: None,
            refusal: None,
            targets: &row_targets,
        })
        .expect("append to the in-memory audit log");

        let log = std::fs::read_to_string(vault.join("audit-symvault.log")).expect("log");
        let row: serde_json::Value =
            serde_json::from_str(log.lines().next().expect("row")).expect("json row");
        assert_eq!(row["action"], "approval.reveal.requested");
        assert_eq!(row["req_id"], "0123456789abcdef0123456789abcdef");
        assert_eq!(row["ok"], false, "a requested row is not a release");
        assert!(row.get("hmac").is_some(), "the row is sealed");
        assert!(!log.contains("password"), "{log}");
    }

    #[test]
    fn the_audit_sink_fails_closed_when_the_log_cannot_be_opened() {
        assert!(
            crate::is_test_or_ci(),
            "run with CI=1 SYMVAULT_TEST_KEYRING=memory: this test touches the audit keyring"
        );
        // A regular file where the vault directory should be makes the audit
        // log unopenable; the sink refuses instead of silently dropping the row.
        let dir = tempfile::tempdir().expect("temp");
        let not_a_vault = dir.path().join("plain-file");
        std::fs::write(&not_a_vault, b"not a directory").expect("file");
        let row_targets = Vec::<ManifestTarget>::new();
        let request = RequestId::parse("0123456789abcdef0123456789abcdef").expect("id");
        let manifest = Manifest::new(GateOperation::Reveal).digest();
        let result = AuditSink::new(&not_a_vault).append(GateAuditRow {
            operation: GateOperation::Reveal,
            stage: symvault_core::gate::AuditStage::Requested,
            request: &request,
            manifest,
            method: None,
            refusal: None,
            targets: &row_targets,
        });
        assert_eq!(result, Err(GateError::AuditUnavailable));
    }

    /// A gate over the real limiter file and a scripted approver, proving the
    /// CLI seams compose with the core sequence.
    struct FixedClock;
    impl GateClock for FixedClock {
        fn now(&self) -> SystemTime {
            UNIX_EPOCH + Duration::from_secs(1_700_000_000)
        }
    }

    struct OneGrant;
    impl GateApprover for OneGrant {
        fn availability(&self) -> ApprovalAvailability {
            ApprovalAvailability::TouchId
        }
        fn approve(&self, _: &PromptText, _: Duration, _: bool) -> ApprovalDecision {
            ApprovalDecision::Granted(symvault_core::gate::ApprovalMethod::TouchId)
        }
    }

    struct RecordingAudit;
    impl GateAudit for RecordingAudit {
        fn append(&self, _: GateAuditRow<'_>) -> Result<(), GateError> {
            Ok(())
        }
    }

    struct Vault {
        entries: std::collections::BTreeMap<String, Vec<u8>>,
    }
    impl ManifestSource for Vault {
        fn ciphertext(&mut self, path: &str) -> Option<Vec<u8>> {
            self.entries.get(path).cloned()
        }
        fn subject(&mut self, _: &str) -> Option<Vec<u8>> {
            None
        }
        fn paths(&mut self) -> Vec<String> {
            self.entries.keys().cloned().collect()
        }
    }

    #[test]
    fn the_cli_seams_drive_a_full_required_approval() {
        let (_dir, vault) = test_vault();
        let gate = ValueGate::new(
            effective_gate(&vault),
            Arc::new(OneGrant),
            Arc::new(RecordingAudit),
            Arc::new(LimiterFile::new(&vault)),
        )
        .with_clock(Arc::new(FixedClock));
        let mut manifest = Manifest::new(GateOperation::Reveal);
        manifest.expect_bytes("entries/github.age", b"ciphertext");
        let requester = symvault_core::gate::Requester::AgentProfile {
            name: "hermes".into(),
        };
        let mut source = Vault {
            entries: [("entries/github.age".to_owned(), b"ciphertext".to_vec())].into(),
        };
        let call = gate
            .require(
                symvault_core::gate::GateRequest::new(
                    GateOperation::Reveal,
                    &manifest,
                    &requester,
                    &mut source,
                )
                .path("entries/github.age")
                .field("password"),
            )
            .expect("grant through the CLI seams");
        assert_eq!(call.method(), symvault_core::gate::ApprovalMethod::TouchId);
        assert!(vault.join(super::LIMITER_FILE).is_file());
    }
}
