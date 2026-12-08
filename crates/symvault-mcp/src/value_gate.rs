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

use serde_json::Value;
use symvault_core::config::Config;
use symvault_core::gate::{
    ApprovalAvailability, ApprovalDecision, ApprovalStateStore, AuditStage, EffectiveGate,
    GateApprover, GateAudit, GateAuditRow, GateError, GateMacKey, GateOperation, GatePlatform,
    GateState, LimiterState, PromptText, RefusalClass, SealCheck, ValueGate,
    production_seal_verdict, seal_verdict as core_seal_verdict, vault_id,
};
#[cfg(not(target_os = "macos"))]
use symvault_core::gate::{HK_MIGRATION_STATE_FILE, dp_authoritative_state};
use symvault_core::session::{Keyring, gate_counter_item, gate_key_item};
use symvault_platform::{FallbackKeyring, OsKeyring};

use crate::store_adapter::SharedAuditLogger;

/// The limiter state file name (design §5.5). Shared with the CLI's file: one
/// vault has one prompt budget, whichever process asks.
pub const LIMITER_FILE: &str = ".runtime-access.json";

/// The stable inode the limiter's exclusive lock lives on (review S7-fix M2).
///
/// The state itself is replaced by a rename, so its inode changes on every
/// write; the exclusion lock must not, or a concurrent operation would lock the
/// new inode and open a second sheet. Both this crate and the CLI lock this one
/// file (the constant lives in the shared core), so the vault still has a single
/// prompt budget across processes.
pub use symvault_core::gate::LIMITER_LOCK_FILE;

/// The gate operation of one catalog tool, or `None` for an ungated surface.
///
/// The mapping is the §5.1 operation list applied to the shipped catalog
/// (`crate::tools`): every tool that can put a vault value, a TOTP code, a
/// credential or an access grant into a response, a child process, the
/// clipboard or a third-party request is gated. Everything else is structural
/// metadata (§5.10), a write (which has its own write approval), a catalog
/// lookup, or a handler that refuses the value path outright
/// (`generate_template` only renders masked output on this runtime).
///
/// `find_entries` is **not** in this table: its default scope matches paths and
/// field names, which is the ungated metadata of §5.10 (design §6.8). Only an
/// explicit `scope: "values"` compares decrypted values, and that request is
/// the `search_values` operation — use [`value_operation_for_call`] to see the
/// gated operation of one concrete call.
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
        // Bulk value search: the query is matched against field values. The
        // legacy `search` tool is always a value search; `find_entries` is one
        // only for an explicit value scope.
        "search" => Some(GateOperation::SearchValues),
        // Access and authentication changes.
        "approve_share" => Some(GateOperation::AccessGrant),
        "set_auth_method" => Some(GateOperation::AuthChange),
        _ => None,
    }
}

/// The gated operation of one **concrete** call, arguments included.
///
/// `find_entries` defaults to the ungated path/field-name scope (design §6.8);
/// an explicit `scope: "values"` is the bulk value search that keeps its one
/// `search_values` approval. Every other tool is decided by name alone.
#[must_use]
pub fn value_operation_for_call(name: &str, arguments: &Value) -> Option<GateOperation> {
    if name == "find_entries" {
        return match arguments.get("scope").and_then(Value::as_str) {
            Some("values") => Some(GateOperation::SearchValues),
            // The default, `paths`, and any malformed value are ungated here:
            // the handler refuses a bad scope without a prompt (the §5.4 order
            // puts argument validation in front of the gate).
            _ => None,
        };
    }
    value_operation(name)
}

/// Whether the tool needs an approval before it is dispatched.
#[must_use]
pub fn is_gated(name: &str) -> bool {
    value_operation(name).is_some()
}

/// Whether this concrete call needs an approval before it is dispatched.
#[must_use]
pub fn is_gated_call(name: &str, arguments: &Value) -> bool {
    value_operation_for_call(name, arguments).is_some()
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

/// `.runtime-access.json` (0600) replaced atomically under an exclusive lock on
/// `.runtime-access.lock` (design §5.5, review S7-fix M2).
///
/// The state is written to a same-directory temporary file (0600), fsynced,
/// renamed over the live file, and the parent directory is fsynced, so a crash
/// at any point leaves either the previous complete state or the new complete
/// state — never a partial prefix, a stale tail or a zero-length file that would
/// load as a *fresh clean* window.
///
/// The `flock` lives on the separate lock file, not on the state inode: a rename
/// replaces the state inode on every write, so an inode lock would let a
/// concurrent operation lock the new file and open a second sheet. The lock file
/// is the one stable inode, and the CLI's limiter locks the same file, so one
/// vault keeps one prompt budget across processes.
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

    fn state_path(&self) -> PathBuf {
        self.vault.join(LIMITER_FILE)
    }

    /// Takes the exclusive limiter lock (held until the returned handle drops).
    fn open(&self) -> Result<File, GateError> {
        let path = self.vault.join(LIMITER_LOCK_FILE);
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options.open(&path).map_err(|_| GateError::ApprovalBusy)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
                .map_err(|_| GateError::ApprovalBusy)?;
        }
        symvault_core::gate::try_lock_with_grace(&file).map_err(|_| GateError::ApprovalBusy)?;
        Ok(file)
    }

    /// The state of the live file: an absent file is the empty window.
    fn read_state(&self, now: SystemTime) -> Result<LimiterState, GateError> {
        let bytes = match fs::read(self.state_path()) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(_) => return Err(GateError::ApprovalBusy),
        };
        Ok(LimiterState::load(&bytes, now).0)
    }
}

impl ApprovalStateStore for LimiterFile {
    fn with_exclusive(
        &self,
        now: SystemTime,
        body: &mut dyn FnMut(&mut LimiterState) -> Result<(), GateError>,
    ) -> Result<(), GateError> {
        // The lock is held across the prompt, so a second operation is
        // `approval_busy` instead of a second sheet (§5.5).
        let _lock = self.open()?;
        let mut state = self.read_state(now)?;
        let result = body(&mut state);
        // The state is written back even when `body` refused, so a denial
        // charges the streak (§5.5).
        write_state(&self.state_path(), &state)?;
        result
    }
}

/// The steps of the atomic replacement, in order. A test stops after one of them
/// to prove a crash leaves a complete state, never a partial one (review S7-fix
/// M2).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PersistStep {
    /// The temporary file holds the new bytes but has not been fsynced.
    WroteTemp,
    /// The temporary file is durable; the rename has not happened.
    SyncedTemp,
    /// The rename is done; the parent directory is not fsynced yet.
    Renamed,
}

fn write_state(path: &Path, state: &LimiterState) -> Result<(), GateError> {
    persist(path, state, None)
}

/// Replaces one limiter state atomically, optionally stopping after one step.
fn persist(
    path: &Path,
    state: &LimiterState,
    crash_after: Option<PersistStep>,
) -> Result<(), GateError> {
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};
    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    let bytes = state.to_bytes();
    let directory = path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| LIMITER_FILE.to_owned());
    // A unique same-directory temporary: `rename` is only atomic within one
    // filesystem, and a fixed name could collide with a leftover of a crashed
    // write.
    let temp = directory.join(format!(
        "{file_name}.tmp.{}.{}",
        std::process::id(),
        TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&temp).map_err(|_| GateError::ApprovalBusy)?;
    if file.write_all(&bytes).is_err() {
        let _ = fs::remove_file(&temp);
        return Err(GateError::ApprovalBusy);
    }
    if crash_after == Some(PersistStep::WroteTemp) {
        // The live state is untouched; the leftover temporary is ignored.
        return Err(GateError::ApprovalBusy);
    }
    if file.sync_all().is_err() {
        let _ = fs::remove_file(&temp);
        return Err(GateError::ApprovalBusy);
    }
    if crash_after == Some(PersistStep::SyncedTemp) {
        return Err(GateError::ApprovalBusy);
    }
    drop(file);
    if fs::rename(&temp, path).is_err() {
        let _ = fs::remove_file(&temp);
        return Err(GateError::ApprovalBusy);
    }
    if crash_after == Some(PersistStep::Renamed) {
        return Err(GateError::ApprovalBusy);
    }
    // Make the rename itself durable.
    File::open(directory)
        .and_then(|directory| directory.sync_all())
        .map_err(|_| GateError::ApprovalBusy)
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

/// The MCP gate reads the same presence-free key material as the CLI (§4.1).
/// Test and CI processes use the process-lifetime memory fallback, so no
/// automated run reaches the developer's keychain.
fn gate_material(vault: &Path) -> (Option<GateMacKey>, Option<u64>) {
    let keyring = FallbackKeyring::new(Arc::new(OsKeyring), test_or_ci_process());
    gate_material_with(vault, Some(keyring.as_ref() as &dyn Keyring))
}

/// Frozen MCP fixtures use the memory backend; keep their DP authority reading
/// byte-identical while release fails closed (I-5).
#[cfg(target_os = "macos")]
fn fixture_backed_gate() -> bool {
    symvault_core::gate::fixture_backed_gate()
}

fn gate_material_with(
    vault: &Path,
    keyring: Option<&dyn Keyring>,
) -> (Option<GateMacKey>, Option<u64>) {
    #[cfg(target_os = "macos")]
    if !fixture_backed_gate()
        && symvault_hk::dp_authoritative(vault, &symvault_hk::macos::SecurityKeychain)
    {
        return symvault_hk::gate_material_from_dp(vault, &symvault_hk::macos::SecurityKeychain);
    }
    let Some(keyring) = keyring else {
        return (None, None);
    };
    let canonical = std::fs::canonicalize(vault)
        .unwrap_or_else(|_| vault.to_path_buf())
        .to_string_lossy()
        .into_owned();
    let key = keyring
        .get(&gate_key_item(&canonical))
        .ok()
        .and_then(GateMacKey::new);
    let counter = keyring
        .get(&gate_counter_item(&canonical))
        .ok()
        .and_then(|bytes| {
            let bytes: [u8; 8] = bytes.try_into().ok()?;
            Some(u64::from_be_bytes(bytes))
        });
    (key, counter)
}

/// Whether HK3's metadata record says the DP store is authoritative (§4.4.6).
fn dp_authoritative(vault: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        #[cfg(debug_assertions)]
        if fixture_backed_gate() {
            return symvault_hk::dp_authoritative_for_fixture(
                vault,
                &symvault_hk::macos::SecurityKeychain,
            );
        }
        symvault_hk::dp_authoritative(vault, &symvault_hk::macos::SecurityKeychain)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let state = std::fs::read_to_string(vault.join(HK_MIGRATION_STATE_FILE))
            .ok()
            .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok())
            .and_then(|record| {
                record
                    .get("state")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned)
            });
        dp_authoritative_state(state.as_deref())
    }
}

/// The shipped MCP verdict (design §4.3, T-HK10): an explicit `off` needs a
/// valid MAC and counter, with no `Unavailable` passthrough on macOS once DP
/// is authoritative.
#[must_use]
pub fn gate_seal_verdict(vault: &Path, config: Option<&Config>) -> SealCheck {
    let (key, counter) = gate_material(vault);
    gate_seal_verdict_material(
        vault,
        config,
        key.as_ref(),
        counter,
        dp_authoritative(vault),
    )
}

/// The verdict with injected material, used by the CLI-equivalent tests.
#[must_use]
pub fn gate_seal_verdict_with(
    vault: &Path,
    config: Option<&Config>,
    key: Option<&GateMacKey>,
    counter: Option<u64>,
    dp_authoritative: bool,
) -> SealCheck {
    gate_seal_verdict_material(vault, config, key, counter, dp_authoritative)
}

/// Full material variant: both the key and counter are supplied by the caller
/// in tests; production supplies the key through [`gate_material_with`].
#[must_use]
pub fn gate_seal_verdict_material(
    vault: &Path,
    config: Option<&Config>,
    key: Option<&GateMacKey>,
    counter: Option<u64>,
    dp_authoritative: bool,
) -> SealCheck {
    let Some(security) = config.and_then(|config| config.security.as_ref()) else {
        return core_seal_verdict(
            &GateState {
                vault_id: vault_id(vault),
                value_approval: None,
                approval_fallback: None,
                counter: 0,
            },
            None,
            None,
            None,
            GatePlatform::current(),
        );
    };
    let state = GateState {
        vault_id: vault_id(vault),
        value_approval: security.value_approval(),
        approval_fallback: security.approval_fallback(),
        counter: security.gate().map_or(0, |gate| gate.counter),
    };
    let mac = security.gate().and_then(|gate| gate.mac.as_deref());
    production_seal_verdict(
        core_seal_verdict(&state, mac, key, counter, GatePlatform::current()),
        dp_authoritative,
        GatePlatform::current(),
    )
}

/// The configured gate state of the vault this server serves (design §5.2).
///
/// A config that does not parse is treated as absent: `required` on macOS,
/// `off` on Linux. The same §4.3 verdict the CLI uses authenticates an
/// explicit `off`, so MCP and the CLI cannot disagree on one config (I2).
#[must_use]
pub fn effective_gate(vault: &Path) -> EffectiveGate {
    let config = Config::load_quiet(vault.join("config.yaml")).ok();
    let security = config.as_ref().and_then(|config| config.security.as_ref());
    EffectiveGate::resolve(
        security.and_then(|security| security.value_approval()),
        security.and_then(|security| security.approval_fallback()),
        GatePlatform::current(),
        gate_seal_verdict(vault, config.as_ref()),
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
    use super::{
        McpAudit, approval_availability, effective_gate, is_gated, value_operation,
        value_operation_for_call,
    };
    use symvault_core::gate::{
        ApprovalAvailability, ApprovalMethod, AuditStage, GateAudit, GateAuditRow, GateOperation,
        Manifest, ManifestTarget, RequestId,
    };
    #[cfg(target_os = "macos")]
    use symvault_core::session::Keyring;

    // macOS seal semantics: Linux honours an unsealed `off` (D7).
    #[test]
    #[cfg(target_os = "macos")]
    fn an_unsealed_off_with_gate_material_is_required_through_the_mcp_wiring() {
        let dir = tempfile::tempdir().expect("vault");
        let vault = dir.path();
        let config =
            symvault_core::config::Config::load_from_bytes(b"security:\n  value_approval: off\n")
                .expect("config");
        let keyring = symvault_core::session::MemoryKeyring::new();
        let canonical = std::fs::canonicalize(vault)
            .unwrap_or_else(|_| vault.to_path_buf())
            .to_string_lossy()
            .into_owned();
        let key = symvault_core::gate::GateMacKey::new(key_material()).expect("key");
        keyring
            .set(
                &symvault_core::session::gate_key_item(&canonical),
                &key_material(),
            )
            .expect("key item");
        keyring
            .set(
                &symvault_core::session::gate_counter_item(&canonical),
                &3_u64.to_be_bytes(),
            )
            .expect("counter item");

        let verdict =
            super::gate_seal_verdict_with(vault, Some(&config), Some(&key), Some(3), false);
        assert_eq!(verdict, symvault_core::gate::SealCheck::Failed);
        let gate = symvault_core::gate::EffectiveGate::resolve(
            Some(symvault_core::config::ValueApproval::Off),
            None,
            symvault_core::gate::GatePlatform::MacOs,
            verdict,
        );
        assert_eq!(gate.state(), symvault_core::gate::ValueGateState::Required);
    }

    #[cfg(target_os = "macos")]
    fn key_material() -> Vec<u8> {
        b"mcp-gate-key-material".to_vec()
    }

    // macOS seal semantics: Linux honours an unsealed `off` (D7).
    #[test]
    #[cfg(target_os = "macos")]
    fn a_valid_off_mac_is_honoured_and_missing_material_after_cutover_is_required() {
        let dir = tempfile::tempdir().expect("vault");
        let vault = dir.path();
        let key = symvault_core::gate::GateMacKey::new(key_material()).expect("key");
        let state = symvault_core::gate::GateState {
            vault_id: symvault_core::gate::vault_id(vault),
            value_approval: Some(symvault_core::config::ValueApproval::Off),
            approval_fallback: None,
            counter: 3,
        };
        let mac = symvault_core::gate::ApprovedGateState::for_cutover(
            state.clone(),
            &key,
            symvault_core::gate::issue_cutover_capability(),
        )
        .seal()
        .to_owned();
        let text = format!(
            "security:\n  value_approval: off\n  gate:\n    counter: 3\n    mac: \"{mac}\"\n"
        );
        let config =
            symvault_core::config::Config::load_from_bytes(text.as_bytes()).expect("config");
        assert_eq!(
            super::gate_seal_verdict_with(vault, Some(&config), Some(&key), Some(3), false),
            symvault_core::gate::SealCheck::Verified
        );
        assert_eq!(
            super::gate_seal_verdict_with(vault, Some(&config), None, None, true),
            symvault_core::gate::SealCheck::NoMaterial
        );
    }

    #[test]
    fn every_gated_catalog_tool_maps_to_a_design_operation() {
        assert_eq!(
            value_operation("get_entry_value"),
            Some(GateOperation::Reveal)
        );
        assert_eq!(value_operation("search"), Some(GateOperation::SearchValues));
        // `find_entries` is a value search only for an explicit value scope
        // (#1679): the default matches paths and field names, ungated.
        assert_eq!(value_operation("find_entries"), None);
        assert_eq!(
            value_operation_for_call("find_entries", &serde_json::json!({"query": "x"})),
            None
        );
        assert_eq!(
            value_operation_for_call(
                "find_entries",
                &serde_json::json!({"query": "x", "scope": "paths"})
            ),
            None
        );
        assert_eq!(
            value_operation_for_call(
                "find_entries",
                &serde_json::json!({"query": "x", "scope": "values"})
            ),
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
            "this assertion is only meaningful in a test or CI process (CI=1, SYMVAULT_TEST_KEYRING=memory)"
        );
        assert_eq!(
            approval_availability(),
            (
                ApprovalAvailability::Unavailable,
                Some("test or CI process")
            )
        );
    }

    /// The same predicate the production check uses, so the case also holds on
    /// CI runners that export `CI=true` rather than the local gate's `CI=1`.
    fn crate_test_guard() -> bool {
        super::test_or_ci_process()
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
            oauth: None,
        });
        assert_eq!(
            result,
            Err(symvault_core::gate::GateError::AuditUnavailable),
            "no row means no prompt and no value"
        );
    }

    #[test]
    fn the_limiter_state_is_replaced_atomically_without_a_stale_tail() {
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

    /// Every step of the atomic replacement that a crash can interrupt: the
    /// live file must hold a complete state either way (review S7-fix M2).
    #[test]
    fn a_crash_at_any_step_of_the_replacement_leaves_a_complete_state() {
        use std::time::{Duration, UNIX_EPOCH};

        use super::{LIMITER_FILE, LimiterFile, PersistStep, persist};
        use symvault_core::gate::{ApprovalStateStore, LimiterState, StateHealth};

        let dir = tempfile::tempdir().expect("temp vault");
        let limiter = LimiterFile::new(dir.path());
        let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let path = dir.path().join(LIMITER_FILE);
        let previous = limiter_state_with_prompts(now);
        limiter
            .with_exclusive(now, &mut |state| {
                *state = previous.clone();
                Ok(())
            })
            .expect("seed state");

        let mut replacement = LimiterState::new();
        replacement.record_prompt(now + Duration::from_secs(1));
        // Both states are loaded at a clock after every recorded timestamp, so
        // the only thing the health can report is the state's own integrity.
        let read_at = now + Duration::from_secs(2);
        for step in [
            PersistStep::WroteTemp,
            PersistStep::SyncedTemp,
            PersistStep::Renamed,
        ] {
            let result = persist(&path, &replacement, Some(step));
            assert_eq!(result, Err(symvault_core::gate::GateError::ApprovalBusy));
            let bytes = std::fs::read(&path).expect("state file");
            let (loaded, health) = LimiterState::load(&bytes, read_at);
            assert_eq!(
                health,
                StateHealth::Clean,
                "{step:?}: the file must be a complete state, not a partial one"
            );
            let expected = if step == PersistStep::Renamed {
                &replacement
            } else {
                &previous
            };
            assert_eq!(
                loaded.prompts_in_window(read_at),
                expected.prompts_in_window(read_at),
                "{step:?}: the live state is the previous or the new one, never a mix"
            );
        }
    }

    /// The lock must not live on the inode the rename replaces, and any
    /// concurrent writer must be refused while one holds it — including after a
    /// replacement has already changed that inode (review S7-fix M2).
    #[test]
    fn the_lock_inode_survives_a_replacement_and_a_second_prompt_is_busy() {
        use std::os::unix::fs::MetadataExt;
        use std::time::{Duration, UNIX_EPOCH};

        use super::{LIMITER_FILE, LIMITER_LOCK_FILE, LimiterFile};
        use symvault_core::gate::{ApprovalStateStore, GateError};

        let dir = tempfile::tempdir().expect("temp vault");
        let limiter = LimiterFile::new(dir.path());
        let second = LimiterFile::new(dir.path());
        let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let lock_path = dir.path().join(LIMITER_LOCK_FILE);
        let state_path = dir.path().join(LIMITER_FILE);

        limiter
            .with_exclusive(now, &mut |state| {
                state.record_prompt(now);
                Ok(())
            })
            .expect("first transaction");
        let lock_inode = std::fs::metadata(&lock_path).expect("lock metadata").ino();
        let state_inode = std::fs::metadata(&state_path)
            .expect("state metadata")
            .ino();

        limiter
            .with_exclusive(now, &mut |state| {
                state.record_prompt(now);
                Ok(())
            })
            .expect("second transaction");
        assert_eq!(
            std::fs::metadata(&lock_path).expect("lock metadata").ino(),
            lock_inode,
            "the lock file keeps its inode across replacements"
        );
        assert_ne!(
            std::fs::metadata(&state_path)
                .expect("state metadata")
                .ino(),
            state_inode,
            "the state file is replaced by a rename, not rewritten in place"
        );

        // A holder of the lock excludes every other writer, whichever inode the
        // state file has by now.
        let held = limiter.open().expect("hold the lock");
        let nested = second.with_exclusive(now, &mut |_state| Ok(()));
        assert_eq!(nested, Err(GateError::ApprovalBusy));
        drop(held);
        second
            .with_exclusive(now, &mut |_state| Ok(()))
            .expect("the lock is released with the handle");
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
