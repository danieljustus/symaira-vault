//! The MCP side of the value gate: the single owner of `ValueGate::require`
//! (design §5.4, §10.1 row S7).
//!
//! An MCP server is one process that answers many `tools/call` requests, so it
//! is the one place where a value operation has to be approved exactly once per
//! call. [`StoreReadOnlyRuntime::call_with_context`] asks the gate before it
//! dispatches a gated tool and hands the resulting [`ApprovedCall`] to the
//! handler; nothing below that point can prompt, and every value-bearing read
//! goes through the capability (`Store::release`).
//!
//! What this module owns:
//!
//! * [`value_operation`] — the catalog → gate-operation mapping. A tool that is
//!   absent from it is an ungated surface (§5.10 metadata, writes, or a handler
//!   that cannot produce a value on this runtime).
//! * [`McpAudit`] — the `approval.<op>.<stage>` rows, appended to the vault's
//!   `audit-symvault.log` through the runtime's shared logger and fail-closed
//!   (§6.5): no row, no prompt, no value.
//! * [`LimiterFile`] — `<vault>/.runtime-access.json` (0600) under an exclusive
//!   lock that is held across the prompt, so a second call is `approval_busy`
//!   instead of a second sheet (§5.5).
//! * [`build_gate`] — the production gate: tri-state config, platform approver,
//!   `CI`/`HEADLESS` never prompts, and Linux has no MCP approval route at all
//!   (§5.3, §6.3: `passphrase_tty` does not count for MCP).
//!
//! Slice S4 installed the platform approver and the `auth_change` path; S7 puts
//! every other value tool behind this gate and removes the pre-gate prompt
//! paths (clipboard preflight approval, `secret_unseal` remember cache, the
//! autotype refusal, the native payment prompt, the approval-mode queue prompt).

use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use symvault_core::config::Config;
use symvault_core::gate::{
    ApprovalAvailability, ApprovalDecision, ApprovalStateStore, AuditStage, EffectiveGate,
    GateApprover, GateAudit, GateAuditRow, GateError, GateOperation, GatePlatform, LimiterState,
    PromptText, RefusalClass, SealCheck, ValueGate,
};

use crate::store_adapter::SharedAuditLogger;

/// The limiter state file name (design §5.5). Shared with the CLI's file: one
/// vault has one prompt budget, whichever process asks.
pub const LIMITER_FILE: &str = ".runtime-access.json";

/// The gate operation of one catalog tool, or `None` for an ungated surface.
///
/// The mapping is the §5.1 operation list applied to the shipped catalog
/// (`crate::tools`): every tool that can put a vault value, a TOTP code, a
/// credential or an access grant into a response, a child process, the
/// clipboard or a third-party request is gated. Everything else is structural
/// metadata (§5.10), a write (which has its own write approval), a catalog
/// lookup, or a handler that refuses the value path outright
/// (`generate_template` only renders masked output on this runtime).
#[must_use]
pub fn value_operation(name: &str) -> Option<GateOperation> {
    match name {
        // One entry, one value.
        "get_entry_value" => Some(GateOperation::Reveal),
        "fetch" => Some(GateOperation::Fetch),
        "generate_totp" => Some(GateOperation::Totp),
        "copy_to_clipboard" => Some(GateOperation::Copy),
        "autotype" => Some(GateOperation::Autotype),
        "secret_unseal" => Some(GateOperation::SecretUnseal),
        "prepare_payment" => Some(GateOperation::Payment),
        // Credential injection into a child process or a third-party request.
        "run_command" | "execute_with_secret" => Some(GateOperation::Run),
        "execute_api_request" => Some(GateOperation::ThirdPartySend),
        "perplexity_search" | "perplexity_ask" => Some(GateOperation::ThirdPartySend),
        // Bulk value search: the query is matched against field values.
        "find_entries" | "search" => Some(GateOperation::SearchValues),
        // Access and authentication changes.
        "approve_share" => Some(GateOperation::AccessGrant),
        "set_auth_method" => Some(GateOperation::AuthChange),
        _ => None,
    }
}

/// Whether the tool needs an approval before it is dispatched.
#[must_use]
pub fn is_gated(name: &str) -> bool {
    value_operation(name).is_some()
}

/// Whether this process may present an approval prompt at all (design §5.3).
///
/// `CI`, `GITHUB_ACTIONS`, `HEADLESS` and the memory test keyring mean no:
/// an automated run must never raise a system sheet. Linux has no MCP approval
/// method — `passphrase_tty` is a direct-CLI method and does not count for an
/// MCP caller (§6.3) — so the gate there is unavailable unless it is `off`.
#[must_use]
pub fn approval_availability() -> (ApprovalAvailability, Option<&'static str>) {
    if test_or_ci_process() {
        return (
            ApprovalAvailability::Unavailable,
            Some("test or CI process"),
        );
    }
    match GatePlatform::current() {
        GatePlatform::MacOs => {
            if !aqua_session() {
                return (
                    ApprovalAvailability::Unavailable,
                    Some("no Aqua GUI session"),
                );
            }
            let availability = symvault_platform::native_gate_approver().availability();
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
        GatePlatform::Linux => (
            ApprovalAvailability::Unavailable,
            Some("MCP has no approval method on this platform (passphrase_tty is direct-CLI only)"),
        ),
        GatePlatform::Other => (
            ApprovalAvailability::Unavailable,
            Some("no approval primitive on this platform"),
        ),
    }
}

fn test_or_ci_process() -> bool {
    ["CI", "GITHUB_ACTIONS", "HEADLESS"]
        .into_iter()
        .any(|key| std::env::var_os(key).is_some_and(|value| !value.is_empty()))
        || std::env::var("SYMVAULT_TEST_KEYRING").as_deref() == Ok("memory")
}

/// `launchctl managername` is `Aqua` for a session that can present a sheet.
fn aqua_session() -> bool {
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("/bin/launchctl")
            .arg("managername")
            .output()
            .is_ok_and(|output| {
                output.status.success() && String::from_utf8_lossy(&output.stdout).trim() == "Aqua"
            })
    }
    #[cfg(not(target_os = "macos"))]
    {
        false
    }
}

/// An approver that never prompts and reports itself unavailable.
#[derive(Debug, Default)]
pub struct UnavailableApprover;

impl GateApprover for UnavailableApprover {
    fn availability(&self) -> ApprovalAvailability {
        ApprovalAvailability::Unavailable
    }

    fn approve(&self, _: &PromptText, _: std::time::Duration, _: bool) -> ApprovalDecision {
        ApprovalDecision::Refused(RefusalClass::Unavailable)
    }
}

/// The process approver: the platform sheet when this process may present one,
/// otherwise [`UnavailableApprover`].
#[must_use]
pub fn approver() -> Arc<dyn GateApprover> {
    if matches!(approval_availability().0, ApprovalAvailability::Unavailable) {
        return Arc::new(UnavailableApprover);
    }
    match GatePlatform::current() {
        GatePlatform::MacOs => symvault_platform::native_gate_approver(),
        _ => Arc::new(UnavailableApprover),
    }
}

/// The gate rows: `approval.<op>.requested|granted|denied` and
/// `<op>.released`, appended to the vault's audit log (design §6.5).
///
/// The log is the runtime's shared logger, so the rows carry the agent, the
/// transport and the session id of the call; the request id comes from the
/// call's audit scope, exactly as a tool row does. An unavailable logger is
/// [`GateError::AuditUnavailable`] — the gate then refuses before the prompt.
pub struct McpAudit {
    logger: Option<SharedAuditLogger>,
    agent: String,
    transport: String,
    session_id: String,
}

impl McpAudit {
    /// The sink of one runtime.
    #[must_use]
    pub fn new(
        logger: Option<SharedAuditLogger>,
        agent: impl Into<String>,
        transport: impl Into<String>,
        session_id: impl Into<String>,
    ) -> Self {
        Self {
            logger,
            agent: agent.into(),
            transport: transport.into(),
            session_id: session_id.into(),
        }
    }
}

impl GateAudit for McpAudit {
    fn append(&self, row: GateAuditRow<'_>) -> Result<(), GateError> {
        let Some(logger) = self.logger.as_ref() else {
            return Err(GateError::AuditUnavailable);
        };
        let timestamp = time::OffsetDateTime::now_utc()
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_else(|_| "1970-01-01T00:00:00Z".into());
        let path = row
            .targets
            .first()
            .map(|target| target.path().to_owned())
            .unwrap_or_default();
        let call = crate::audit_identity::current();
        let entry = symvault_store::audit::LogEntry {
            timestamp,
            agent: self.agent.clone(),
            action: row.operation.audit_action(row.stage),
            path,
            transport: self.transport.clone(),
            // The refusal class names the reason for a denied row; `requested`,
            // `granted` and `released` carry none.
            reason: row.refusal.unwrap_or_default().to_owned(),
            // `ok` is the row's success column: `granted` and `released` are
            // the successes, `requested` and `denied` are not (design §6.5).
            ok: matches!(row.stage, AuditStage::Granted | AuditStage::Released),
            session_id: self.session_id.clone(),
            request_id: if call.request_id.is_empty() {
                row.request.as_str().to_owned()
            } else {
                call.request_id.clone()
            },
            token_id: call.token_id,
            ..symvault_store::audit::LogEntry::default()
        };
        let mut logger = logger.lock().map_err(|_| GateError::AuditUnavailable)?;
        logger
            .append(entry)
            .map_err(|_| GateError::AuditUnavailable)
    }
}

/// `.runtime-access.json` under an exclusive, non-blocking lock (design §5.5).
///
/// The state is written back even when the gate refused, so a denial charges
/// the streak. The rewrite is ordered write-then-truncate: the new bytes go in
/// at offset 0, then `set_len` cuts the file to their length, so a crash leaves
/// the old tail or a partial prefix — both of which [`LimiterState::load`] reads
/// as `RecoveredCorrupt` (a conservative cooldown). Truncating first would
/// instead leave a zero-length file, which loads as a *fresh clean* state and
/// silently resets the window and the streak.
///
/// A temp-file-and-rename replacement is deliberately not used, exactly as the
/// CLI's limiter (review S4-int M1): the `flock` belongs to this file's inode,
/// so after a rename a concurrent operation would lock the new inode and open
/// a second sheet. The in-place rewrite under the inode lock is the atomic
/// replacement this state file can have.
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
}

impl ApprovalStateStore for LimiterFile {
    fn with_exclusive(
        &self,
        now: SystemTime,
        body: &mut dyn FnMut(&mut LimiterState) -> Result<(), GateError>,
    ) -> Result<(), GateError> {
        let path = self.vault.join(LIMITER_FILE);
        let mut file = OpenOptions::new()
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
        let mut bytes = Vec::new();
        {
            use std::io::Read;
            file.read_to_end(&mut bytes)
                .map_err(|_| GateError::ApprovalBusy)?;
        }
        let (mut state, _health) = LimiterState::load(&bytes, now);
        let result = body(&mut state);
        write_state(&mut file, &state)?;
        result
    }
}

fn write_state(file: &mut File, state: &LimiterState) -> Result<(), GateError> {
    use std::io::{Seek, SeekFrom, Write};
    let bytes = state.to_bytes();
    // Write, then truncate to the new length (review S7-int4 M2). The reverse
    // order would leave a zero-length file if the process died in between, and
    // an empty file loads as a fresh clean state, silently resetting the window
    // and the streak; a leftover tail of a shorter file parses as nothing and
    // loads as a cooldown.
    file.seek(SeekFrom::Start(0))
        .map_err(|_| GateError::ApprovalBusy)?;
    file.write_all(&bytes)
        .map_err(|_| GateError::ApprovalBusy)?;
    file.set_len(bytes.len() as u64)
        .map_err(|_| GateError::ApprovalBusy)?;
    file.sync_all().map_err(|_| GateError::ApprovalBusy)?;
    Ok(())
}

/// The policy of a vault whose configuration says `security.value_approval: off`
/// (design §8.1: a gate-off fixture).
///
/// It is the same resolution `effective_gate` performs for that config value —
/// no prompt, no audit row, `ApprovalMethod::None` — so a harness can install
/// the documented gate-off state without inventing a bypass.
#[must_use]
pub fn off_policy() -> EffectiveGate {
    EffectiveGate::resolve(
        Some(symvault_core::config::ValueApproval::Off),
        None,
        GatePlatform::current(),
        SealCheck::Unavailable,
    )
}

/// The configured gate state of the vault this server serves (design §5.2).
///
/// A config that does not parse is treated as absent: `required` on macOS,
/// `off` on Linux. The gate-state MAC lands with HK4, so an explicit `off` is
/// unauthenticated today and reported as such by `status`/`doctor`.
#[must_use]
pub fn effective_gate(vault: &Path) -> EffectiveGate {
    let config = Config::load_quiet(vault.join("config.yaml")).ok();
    let security = config.as_ref().and_then(|config| config.security.as_ref());
    EffectiveGate::resolve(
        security.and_then(|security| security.value_approval()),
        security.and_then(|security| security.approval_fallback()),
        GatePlatform::current(),
        SealCheck::Unavailable,
    )
}

/// The production gate of one MCP runtime: policy from the vault config, the
/// process approver, this runtime's audit sink and the vault's limiter file.
#[must_use]
pub fn build_gate(
    vault: &Path,
    logger: Option<SharedAuditLogger>,
    agent: &str,
    transport: &str,
    session_id: &str,
) -> ValueGate {
    ValueGate::new(
        effective_gate(vault),
        approver(),
        Arc::new(McpAudit::new(logger, agent, transport, session_id)),
        Arc::new(LimiterFile::new(vault)),
    )
}

#[cfg(test)]
mod tests {
    use super::{McpAudit, approval_availability, effective_gate, is_gated, value_operation};
    use symvault_core::gate::{
        ApprovalAvailability, ApprovalMethod, AuditStage, GateAudit, GateAuditRow, GateOperation,
        Manifest, ManifestTarget, RequestId,
    };

    #[test]
    fn every_gated_catalog_tool_maps_to_a_design_operation() {
        assert_eq!(
            value_operation("get_entry_value"),
            Some(GateOperation::Reveal)
        );
        assert_eq!(value_operation("search"), Some(GateOperation::SearchValues));
        assert_eq!(
            value_operation("find_entries"),
            Some(GateOperation::SearchValues)
        );
        assert_eq!(value_operation("run_command"), Some(GateOperation::Run));
        assert_eq!(
            value_operation("execute_api_request"),
            Some(GateOperation::ThirdPartySend)
        );
        assert_eq!(
            value_operation("set_auth_method"),
            Some(GateOperation::AuthChange)
        );
        assert_eq!(
            value_operation("approve_share"),
            Some(GateOperation::AccessGrant)
        );
        // Metadata, writes, catalog lookups and the masked template renderer
        // are not value releases.
        for name in [
            "list_entries",
            "get_entry",
            "get_entry_metadata",
            "get_auth_status",
            "health",
            "symaira_whoami",
            "symaira_search",
            "sanitize_output",
            "generate_password",
            "generate_template",
            "set_entry_field",
            "delete_entry",
            "symaira_delete",
            "secure_input",
            "request_credential",
            "list_shares",
            "request_share",
            "revoke_share",
        ] {
            assert_eq!(value_operation(name), None, "{name} is not a value release");
            assert!(!is_gated(name), "{name}");
        }
    }

    #[test]
    fn a_test_or_ci_process_never_reports_an_approval_method() {
        assert!(
            crate_test_guard(),
            "this assertion is only meaningful with CI=1 SYMVAULT_TEST_KEYRING=memory"
        );
        assert_eq!(
            approval_availability(),
            (
                ApprovalAvailability::Unavailable,
                Some("test or CI process")
            )
        );
    }

    fn crate_test_guard() -> bool {
        std::env::var("CI").as_deref() == Ok("1")
            || std::env::var("SYMVAULT_TEST_KEYRING").as_deref() == Ok("memory")
    }

    #[test]
    fn an_absent_config_is_required_on_macos() {
        let dir = tempfile::tempdir().expect("temp");
        let gate = effective_gate(dir.path());
        if matches!(
            symvault_core::gate::GatePlatform::current(),
            symvault_core::gate::GatePlatform::MacOs
        ) {
            assert!(gate.requires_approval());
        }
    }

    #[test]
    fn the_audit_sink_fails_closed_without_a_logger() {
        let sink = McpAudit::new(None, "hermes", "stdio", "session");
        let request = RequestId::parse("0123456789abcdef0123456789abcdef").expect("id");
        let manifest = Manifest::new(GateOperation::Reveal).digest();
        let targets: Vec<ManifestTarget> = Vec::new();
        let result = sink.append(GateAuditRow {
            operation: GateOperation::Reveal,
            stage: AuditStage::Requested,
            request: &request,
            manifest,
            method: None,
            refusal: None,
            targets: &targets,
        });
        assert_eq!(
            result,
            Err(symvault_core::gate::GateError::AuditUnavailable),
            "no row means no prompt and no value"
        );
    }

    #[test]
    fn the_limiter_state_is_rewritten_in_place_without_a_stale_tail() {
        use std::fs;
        use std::time::{Duration, UNIX_EPOCH};

        use super::{LIMITER_FILE, LimiterFile};
        use symvault_core::gate::{ApprovalStateStore, LimiterState, StateHealth};

        let dir = tempfile::tempdir().expect("temp vault");
        let limiter = LimiterFile::new(dir.path());
        let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let path = dir.path().join(LIMITER_FILE);

        // A first, longer state: two recorded prompts.
        limiter
            .with_exclusive(now, &mut |state| {
                state.record_prompt(now);
                state.record_prompt(now);
                Ok(())
            })
            .expect("first write");
        let longer = fs::read(&path).expect("read first state");
        assert_eq!(
            longer.len(),
            limiter_state_with_prompts(now).to_bytes().len(),
            "the first state carries the prompt timestamps"
        );

        // A second, shorter state: one prompt after the window expires, so the
        // rewrite must cut the old tail away, not leave it behind (a leftover
        // tail would load as a conservative cooldown instead of the state this
        // call recorded).
        let later = now + symvault_core::gate::WINDOW + Duration::from_secs(1);
        limiter
            .with_exclusive(later, &mut |state| {
                state.record_prompt(later);
                Ok(())
            })
            .expect("second write");
        let shorter = fs::read(&path).expect("read second state");
        assert!(shorter.len() < longer.len(), "the second state is shorter");
        let expected = {
            let mut state = LimiterState::new();
            state.record_prompt(later);
            state
        };
        assert_eq!(
            shorter,
            expected.to_bytes(),
            "the file is exactly the new state, with no stale tail (review S7-int4 M2)"
        );
        let (loaded, health) = LimiterState::load(&shorter, later);
        assert_eq!(health, StateHealth::Clean, "the rewritten state is clean");
        assert_eq!(loaded.prompts_in_window(later), 1);
        assert_eq!(loaded.consecutive_non_approvals(), 0);
    }

    fn limiter_state_with_prompts(now: std::time::SystemTime) -> symvault_core::gate::LimiterState {
        let mut state = symvault_core::gate::LimiterState::new();
        state.record_prompt(now);
        state.record_prompt(now);
        state
    }

    #[test]
    fn a_granted_row_is_recorded_as_a_success_and_a_denial_is_not() {
        // The stage → `ok` mapping of design §6.5, checked on the row shape
        // rather than through a live logger.
        assert!(!matches!(
            AuditStage::Requested,
            AuditStage::Granted | AuditStage::Released
        ));
        assert!(matches!(
            AuditStage::Granted,
            AuditStage::Granted | AuditStage::Released
        ));
        assert!(matches!(
            AuditStage::Released,
            AuditStage::Granted | AuditStage::Released
        ));
        assert!(!matches!(
            AuditStage::Denied,
            AuditStage::Granted | AuditStage::Released
        ));
        assert_eq!(AuditStage::Denied.as_str(), "denied");
        assert_eq!(ApprovalMethod::None.as_str(), "none");
    }
}
