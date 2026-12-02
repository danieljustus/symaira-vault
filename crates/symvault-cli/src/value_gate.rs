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

use sha2::{Digest, Sha256};
use symvault_core::config::{ApprovalFallback, Config, ValueApproval as ValueApprovalSetting};
pub use symvault_core::gate::GrantSubject;
use symvault_core::gate::{
    ApprovalAvailability, ApprovalDecision, ApprovalStateStore, ApprovedCall, EffectiveGate,
    GateApprover, GateAudit, GateAuditRow, GateError, GateMacKey, GateOperation, GatePlatform,
    GateRequest, GateState, LimiterState, Manifest, ManifestSource, OAuthRequest, OsPresence,
    PromptText, RefusalClass, SealCheck, SubjectKind, ValueGate, production_seal_verdict,
    seal_verdict as core_seal_verdict, vault_id,
};
use symvault_core::session::Keyring;
use symvault_crypto::Identity;
use symvault_store::Store;
use zeroize::Zeroizing;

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

/// The OAuth columns of one row (design §5.12.3, review S19-I6).
///
/// An `oauth_grant` row names the client, the flow and the scopes, and carries
/// the manifest digest the sheet showed. Every other operation gets the empty
/// entry, so its rows keep the shipped shape — and all of these are value-free:
/// no code, verifier, challenge or token is ever recorded.
fn oauth_columns(row: GateAuditRow<'_>) -> symvault_store::audit::LogEntry {
    let Some(oauth) = row.oauth else {
        return symvault_store::audit::LogEntry::default();
    };
    symvault_store::audit::LogEntry {
        client_id: oauth.client_id.to_owned(),
        flow_id: oauth.flow_id.to_owned(),
        // An empty scope list *is* the shipping grant: the sheet says "full tool
        // access" and the token is minted with `*`. Recording the same words here
        // keeps the column present instead of silently omitted, and no scope name
        // in this implementation ever contains a space.
        scopes: if oauth.scopes.is_empty() {
            "full tool access".to_owned()
        } else {
            oauth.scopes.join(" ")
        },
        manifest_sha256: row.manifest.as_hex(),
        ..symvault_store::audit::LogEntry::default()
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
            // `ok` is the row's success column, not "was approved": §6.5 makes
            // `granted` and `released` the two stages a successful operation
            // records, and `requested`/`denied` the two it does not. The first
            // `released` consumer would otherwise log every successful release as
            // a failure (review-s4-int I1).
            ok: matches!(
                row.stage,
                symvault_core::gate::AuditStage::Granted
                    | symvault_core::gate::AuditStage::Released
            ),
            ..oauth_columns(row)
        };
        logger
            .append(entry)
            .map_err(|_| GateError::AuditUnavailable)
    }
}

/// `.runtime-access.json` (0600) replaced atomically under an exclusive lock on
/// `.runtime-access.lock` (design §5.5, review S7-fix M2).
///
/// The lock is taken with `try_lock` and released when this value is dropped, so
/// the gate can hold it across the prompt: a concurrent operation gets
/// [`GateError::ApprovalBusy`] without blocking and without a second sheet.
///
/// The state is written to a same-directory temporary file (0600), fsynced,
/// renamed over the live file, and the parent directory is fsynced, so a crash
/// at any point leaves either the previous complete state or the new complete
/// state — never a partial prefix, a stale tail or a zero-length file that would
/// load as a *fresh clean* window. Truncating in place could leave a zero-length
/// file, which `LimiterState::load` reads as a fresh clean state.
///
/// The `flock` lives on the separate lock file, not on the state inode: the
/// rename replaces the state inode on every write, so an inode lock would let
/// the next operation lock the new file and open a second sheet. The MCP
/// server's limiter locks the same file
/// ([`symvault_core::gate::LIMITER_LOCK_FILE`]), so one vault keeps one prompt
/// budget across processes.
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
        let path = self.vault.join(symvault_core::gate::LIMITER_LOCK_FILE);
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
        file.try_lock().map_err(|_| GateError::ApprovalBusy)?;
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
        // The state is written back even when `body` refused, so a denial still
        // charges the streak (design §5.5).
        write_state(&self.state_path(), &state)?;
        result
    }
}

/// Replaces one limiter state atomically (design §5.5, review S7-fix M2).
fn write_state(path: &Path, state: &LimiterState) -> Result<(), GateError> {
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
    if file.sync_all().is_err() {
        let _ = fs::remove_file(&temp);
        return Err(GateError::ApprovalBusy);
    }
    drop(file);
    if fs::rename(&temp, path).is_err() {
        let _ = fs::remove_file(&temp);
        return Err(GateError::ApprovalBusy);
    }
    // Make the rename itself durable.
    File::open(directory)
        .and_then(|directory| directory.sync_all())
        .map_err(|_| GateError::ApprovalBusy)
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
///
/// Where the prompt *prose* goes is a per-caller decision ([`PromptChannel`]):
/// the normal CLI keeps it on stderr, the hidden `access` group talks to the
/// terminal only, so its stderr stays empty (ADR 0045 row 2a).
#[derive(Debug)]
struct PassphraseTtyApprover {
    authority: TtyAuthority,
    channel: PromptChannel,
    /// `/dev/tty` in production. A test supplies its own file so the channel can
    /// be exercised on a host that has no terminal to type into.
    terminal: PathBuf,
}

enum TtyTarget<'a> {
    Store(&'a Store, &'a Identity),
    Files(&'a Path),
}

#[derive(Debug)]
enum TtyAuthority {
    // Retain the Store's root handle and only the public key of the active
    // identity; no private identity is retained here.
    Store {
        store: Box<Store>,
        recipient: String,
    },
    // No active identity: pin the envelope beside the selected files before
    // the prompt and require the same ciphertext after reading the answer.
    Files {
        envelope: PathBuf,
    },
}

/// The controlling terminal a `passphrase_tty` prompt asks on (design D7).
const PROMPT_TERMINAL: &str = "/dev/tty";

/// The one line `rpassword` prints on the terminal before it reads the answer.
const PASSPHRASE_PROMPT: &str = "Vault passphrase: ";

/// Which stream carries the prompt *prose*: the headline and the caller line.
///
/// That prose is a conversation with the person at the keyboard, not part of any
/// machine-readable answer. The normal CLI writes it to process stderr, next to
/// the command's other diagnostics. The hidden `access` group promises exactly
/// one JSON document on stdout and an **empty** stderr (§6.6, ADR 0045 row 2),
/// so its prompt goes to `/dev/tty` directly and a refusal leaves no prose
/// behind (review-s7fix-s8 B).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum PromptChannel {
    /// Process stderr — the unchanged CLI behaviour.
    #[default]
    Stderr,
    /// `/dev/tty` only: process stdout and stderr stay clean.
    Tty,
}

impl PassphraseTtyApprover {
    fn new(target: TtyTarget<'_>, channel: PromptChannel) -> Self {
        Self {
            authority: match target {
                TtyTarget::Store(store, identity) => TtyAuthority::Store {
                    store: Box::new(store.clone()),
                    recipient: symvault_crypto::recipient_string(identity),
                },
                TtyTarget::Files(vault) => TtyAuthority::Files {
                    envelope: vault.join("identity.age"),
                },
            },
            channel,
            terminal: PathBuf::from(PROMPT_TERMINAL),
        }
    }

    /// The `access` channel against a caller-supplied terminal file.
    #[cfg(test)]
    fn on_tty_at(mut self, terminal: PathBuf) -> Self {
        self.terminal = terminal;
        self
    }

    /// Whether a controlling terminal can be opened.
    #[must_use]
    pub fn tty_available() -> bool {
        File::open(PROMPT_TERMINAL).is_ok()
    }

    /// The whole conversation on this approver's channel, without the
    /// availability guard.
    ///
    /// Split out of [`GateApprover::approve`] so a child process whose stderr is
    /// a pipe can drive the `/dev/tty` branch — and its fail-closed open.
    fn ask(&self, prompt: &PromptText) -> ApprovalDecision {
        // `prompt_password` reads the controlling terminal in raw mode (no
        // echo) and writes its own `Vault passphrase: ` line there; the typed
        // value never reaches stdout, stderr or a log.
        self.ask_with(prompt, || {
            Zeroizing::new(rpassword::prompt_password(PASSPHRASE_PROMPT).unwrap_or_default())
        })
    }

    /// [`ask`](Self::ask) with the typed answer supplied by the caller.
    ///
    /// The seam exists for the channel test: an unattended host has nothing to
    /// type into, and the real `/dev/tty` read would block the suite.
    #[allow(
        clippy::disallowed_methods,
        reason = "verify a freshly typed passphrase against the selected identity"
    )]
    fn ask_with(
        &self,
        prompt: &PromptText,
        read: impl FnOnce() -> Zeroizing<String>,
    ) -> ApprovalDecision {
        let file_pin = match &self.authority {
            TtyAuthority::Store { .. } => None,
            TtyAuthority::Files { envelope } => {
                read_file_only_envelope(envelope).map(Sha256::digest)
            }
        };
        let verify = |answer: &str| {
            // Authenticate freshly without refreshing a cache or healing an
            // identity. Authenticating some other envelope is not approval.
            let ciphertext = match &self.authority {
                TtyAuthority::Store { store, .. } => store.read_identity_envelope().ok(),
                TtyAuthority::Files { envelope } => file_pin.and_then(|pin| {
                    read_file_only_envelope(envelope).filter(|bytes| Sha256::digest(bytes) == pin)
                }),
            };
            let Some(ciphertext) = ciphertext else {
                return false;
            };
            symvault_crypto::decrypt_identity(
                &ciphertext,
                &symvault_crypto::SecretBytes::new(answer.as_bytes()),
            )
            .is_ok_and(|identity| match &self.authority {
                TtyAuthority::Store { recipient, .. } => {
                    symvault_crypto::recipient_string(&identity) == *recipient
                }
                TtyAuthority::Files { .. } => true,
            })
        };
        match self.channel {
            PromptChannel::Stderr => converse(prompt, &mut std::io::stderr(), read, verify),
            // No prose elsewhere: a prompt that cannot be shown is an
            // unavailable method, not a quiet fallback onto stderr, which the
            // `access` contract does not allow.
            PromptChannel::Tty => match open_prompt_terminal(&self.terminal) {
                Ok(mut terminal) => converse(prompt, &mut terminal, read, verify),
                Err(_) => ApprovalDecision::Refused(RefusalClass::Unavailable),
            },
        }
    }
}

fn read_file_only_envelope(path: &Path) -> Option<Vec<u8>> {
    symvault_sync::safeio::read_bounded(path, symvault_store::MAX_FILE_BYTES)
        .ok()
        .flatten()
}

/// Opens the terminal for a prompt: read and write, no fallback.
///
/// A process without a controlling terminal gets `ENXIO` here and is refused as
/// [`RefusalClass::Unavailable`] before any byte is written and before the
/// passphrase read is attempted — the `access` group must not turn a missing
/// terminal into prose somewhere else (ADR 0045 row 2a).
fn open_prompt_terminal(path: &Path) -> std::io::Result<File> {
    File::options().read(true).write(true).open(path)
}

impl GateApprover for PassphraseTtyApprover {
    fn availability(&self) -> ApprovalAvailability {
        // The availability predicate is the same for both channels: it answers
        // "is there a terminal to ask on". A terminal that can be read but not
        // written is refused at prompt time rather than silently rerouted to
        // stderr, which the `access` contract does not allow.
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
        self.ask(prompt)
    }
}

/// The `passphrase_tty` conversation on an explicit prompt sink.
///
/// Driven without a terminal in tests: the prose goes only to `sink`, and an
/// empty, unreadable, or unverified answer is a denial.
fn converse(
    prompt: &PromptText,
    sink: &mut dyn Write,
    read: impl FnOnce() -> Zeroizing<String>,
    verify: impl FnOnce(&str) -> bool,
) -> ApprovalDecision {
    // One write for both lines: `eprintln!` twice is the same bytes on a
    // terminal, and a sink that cannot take them is a refusal, never a silent
    // release.
    let prose = format!("{}\n{}\n", prompt.headline(), prompt.caller_line());
    if sink
        .write_all(prose.as_bytes())
        .and_then(|()| sink.flush())
        .is_err()
    {
        return ApprovalDecision::Refused(RefusalClass::Unavailable);
    }
    let answer = read();
    if answer.is_empty() || !verify(&answer) {
        return ApprovalDecision::Refused(RefusalClass::Denied);
    }
    ApprovalDecision::Granted(symvault_core::gate::ApprovalMethod::PassphraseTty)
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
            if !PassphraseTtyApprover::tty_available() {
                return (
                    ApprovalAvailability::Unavailable,
                    Some("passphrase_tty needs a controlling terminal"),
                );
            }
            (ApprovalAvailability::PassphraseTty, None)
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
/// On both prompt channels Linux binds the fresh passphrase check to `target`.
/// Only the hidden `access` group asks for [`PromptChannel::Tty`], so on Linux
/// the `passphrase_tty` prose goes to `/dev/tty` instead of process stderr and a
/// refusal leaves exactly one JSON document on stdout with an empty stderr
/// (ADR 0045 row 2a, review-s7fix-s8 B). macOS keeps its native sheet on both
/// channels, and every other platform stays unavailable.
fn approver_for(target: TtyTarget<'_>, channel: PromptChannel) -> Arc<dyn GateApprover> {
    let (availability, _reason) = availability();
    if matches!(availability, ApprovalAvailability::Unavailable) {
        return Arc::new(UnavailableApprover);
    }
    match GatePlatform::current() {
        // The macOS sheet is the same on both channels: `access` reserves
        // nothing on stdout or stderr there either.
        GatePlatform::MacOs => symvault_platform::native_gate_approver(),
        GatePlatform::Linux => Arc::new(PassphraseTtyApprover::new(target, channel)),
        GatePlatform::Other => Arc::new(UnavailableApprover),
    }
}

/// Keyring item names for the request vault. Agent vaults use the two
/// presence-free agent items (§4.5); all other vaults use the main items.
fn gate_item_names(vault: &Path) -> (String, String) {
    let canonical = crate::oauth_approval::canonical_vault_string(vault);
    let agent = symvault_hk::read_state(vault)
        .ok()
        .flatten()
        .is_some_and(|record| record.vault_kind == symvault_hk::VaultKind::Agent);
    let (key, counter) = if agent {
        ("agent-gate-key", "agent-gate-counter")
    } else {
        (
            symvault_core::session::GATE_KEY_ACCOUNT,
            symvault_core::session::GATE_COUNTER_ACCOUNT,
        )
    };
    (
        format!("symvault:{canonical}|{key}"),
        format!("symvault:{canonical}|{counter}"),
    )
}

/// Frozen process fixtures run on a memory keyring; their verdicts stay
/// byte-identical even though release DP authority now fails closed (I-5).
#[cfg(target_os = "macos")]
pub(crate) fn fixture_backed_gate() -> bool {
    symvault_core::gate::fixture_backed_gate()
}

/// Whether gate writes and OAuth MAC keys must use DP custody (I-4).
#[cfg(target_os = "macos")]
pub(crate) fn dp_custody_active(vault: &Path) -> bool {
    !fixture_backed_gate()
        && symvault_hk::dp_authoritative(vault, &symvault_hk::macos::SecurityKeychain)
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn dp_custody_active(_vault: &Path) -> bool {
    false
}

/// Reads the gate key and the authoritative counter without creating either.
///
/// The item names follow S19's canonical-vault convention; HK3's cutover moves
/// the same material to the DP `gate-key`/`gate-counter` items (§4.1). The
/// keyring is explicit so the shipped verdict can be tested with seeded
/// material (design §4.3, T-HK10).
fn gate_material_with(
    vault: &Path,
    keyring: Option<&dyn Keyring>,
) -> (Option<GateMacKey>, Option<u64>) {
    // After HK3 cutover the DP items are the only custody on macOS. The
    // runtime keyring is legacy-only and must not verify or seal (N-5).
    // Frozen process fixtures keep their pinned legacy verdict (see
    // `dp_authoritative` below); a release binary has no fixture path.
    #[cfg(target_os = "macos")]
    if !fixture_backed_gate()
        && symvault_hk::dp_authoritative(vault, &symvault_hk::macos::SecurityKeychain)
    {
        return symvault_hk::gate_material_from_dp(vault, &symvault_hk::macos::SecurityKeychain);
    }
    let Some(keyring) = keyring else {
        return (None, None);
    };
    let (key_item, counter_item) = gate_item_names(vault);
    let key = keyring.get(&key_item).ok().and_then(GateMacKey::new);
    let counter = keyring.get(&counter_item).ok().and_then(|bytes| {
        let bytes: [u8; 8] = bytes.try_into().ok()?;
        Some(u64::from_be_bytes(bytes))
    });
    (key, counter)
}

/// Whether HK3's metadata record says the DP store is authoritative (§4.4.6).
/// A malformed or unreadable record is not evidence of cutover.
fn dp_authoritative(vault: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        #[cfg(debug_assertions)]
        if fixture_backed_gate() {
            if symvault_hk::dp_authoritative_for_fixture(
                vault,
                &symvault_hk::macos::SecurityKeychain,
            ) {
                return true;
            }
            let state = symvault_hk::read_state(vault)
                .ok()
                .flatten()
                .map(|record| record.state.as_str());
            return symvault_core::gate::dp_authoritative_state(state);
        }
        symvault_hk::dp_authoritative(vault, &symvault_hk::macos::SecurityKeychain)
    }
    #[cfg(not(target_os = "macos"))]
    {
        // Linux keeps the pre-HK D7 behaviour; no DP keychain exists there.
        let state = symvault_hk::read_state(vault)
            .ok()
            .flatten()
            .map(|record| record.state.as_str());
        symvault_core::gate::dp_authoritative_state(state)
    }
}

/// Authenticity of one vault's configured gate state (design §4.3).
#[must_use]
pub fn gate_seal_verdict(vault: &Path, config: Option<&Config>) -> SealCheck {
    let runtime = crate::runtime_session_manager();
    gate_seal_verdict_with(
        vault,
        config,
        runtime
            .keyring
            .as_deref()
            .map(|keyring| keyring as &dyn Keyring),
        dp_authoritative(vault),
    )
}

/// The shared shipped verdict; `dp_authoritative` is supplied by the caller so
/// the same code can be tested with an injected keyring and state phase.
#[must_use]
pub fn gate_seal_verdict_with(
    vault: &Path,
    config: Option<&Config>,
    keyring: Option<&dyn Keyring>,
    dp_authoritative: bool,
) -> SealCheck {
    let (key, counter) = gate_material_with(vault, keyring);
    let verdict = gate_seal_verdict_material(vault, config, key.as_ref(), counter);
    production_seal_verdict(verdict, dp_authoritative, GatePlatform::current())
}

/// The pure verdict over already-read material. Also used by the MCP adapter
/// through the same core function (I2).
#[must_use]
pub fn gate_seal_verdict_material(
    vault: &Path,
    config: Option<&Config>,
    key: Option<&GateMacKey>,
    counter: Option<u64>,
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
    core_seal_verdict(&state, mac, key, counter, GatePlatform::current())
}

/// The configured gate state of one vault, resolved for this platform.
///
/// A config that does not parse is treated as absent, which is `required` on
/// macOS and `off` on Linux: the fail-closed reading of "invalid ⇒ required"
/// (§5.2). The explicit `off` is authenticated by the §4.3 MAC: with key
/// material present, a missing, stale or invalid MAC resolves to `required`;
/// with no material at all the S4 label `off (unauthenticated)` stays visible.
#[must_use]
pub fn effective_gate(vault: &Path) -> EffectiveGate {
    // Quiet: Go does not load the config again for the gate, so this read must
    // not repeat a loader warning on stderr.
    let config = Config::load_quiet(vault.join("config.yaml")).ok();
    let security = config.as_ref().and_then(|config| config.security.as_ref());
    EffectiveGate::resolve(
        security.and_then(|security| security.value_approval()),
        security.and_then(|security| security.approval_fallback()),
        GatePlatform::current(),
        gate_seal_verdict(vault, config.as_ref()),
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

/// The gate used by HK3's destructive-approval adapter. It shares the vault's
/// resolved policy, audit sink and limiter with every other CLI gate.
#[cfg(target_os = "macos")]
pub(crate) fn hardening_gate(vault: &Path) -> ValueGate {
    assemble_gate(
        vault,
        approver_for(TtyTarget::Files(vault), PromptChannel::Stderr),
    )
}

/// Builds the ordinary CLI gate with the production seams.
fn build_gate(vault: &Path, target: TtyTarget<'_>) -> ValueGate {
    #[cfg(test)]
    if crate::release_fault_tests::active() {
        return assemble_gate(vault, Arc::new(crate::release_fault_tests::Grant));
    }
    assemble_gate(vault, approver_for(target, PromptChannel::Stderr))
}

/// The one construction shared by every gate path: the vault's resolved state,
/// the approver, the fail-closed audit sink and the limiter file.
fn assemble_gate(vault: &Path, approver: Arc<dyn GateApprover>) -> ValueGate {
    assemble_gate_with(vault, effective_gate(vault), approver)
}

/// [`assemble_gate`] over an explicit policy, for the paths whose policy is not
/// the vault's `security.value_approval` (the OAuth grant, S19-C1).
fn assemble_gate_with(
    vault: &Path,
    policy: EffectiveGate,
    approver: Arc<dyn GateApprover>,
) -> ValueGate {
    ValueGate::new(
        policy,
        approver,
        Arc::new(AuditSink::new(vault)),
        Arc::new(LimiterFile::new(vault)),
    )
}

/// The gate for the hidden `access` group, with an explicit prompt deadline
/// (design §6.1: `--timeout`, default 60 s from the gate).
///
/// Everything else — the resolved gate state, the audit sink, the limiter and
/// the approval order — is the gate `get`/`export` use. Only the Linux
/// `passphrase_tty` prose moves to `/dev/tty`, so a refusal leaves exactly one
/// JSON document on stdout and an empty stderr (ADR 0045 row 2a,
/// review-s7fix-s8 B).
fn build_access_gate(
    vault: &Path,
    store: &Store,
    identity: &Identity,
    timeout: Option<Duration>,
) -> ValueGate {
    let gate = assemble_gate(
        vault,
        approver_for(TtyTarget::Store(store, identity), PromptChannel::Tty),
    );
    match timeout {
        Some(timeout) => gate.with_timeout(timeout),
        None => gate,
    }
}

/// Which entries one approval covers (design §5.6, manifest classes).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum ApprovalScope {
    /// No entry target: the approval binds a file subject or statements only.
    #[default]
    None,
    /// One entry, or one entry revealed whole (`reveal_entry`).
    Single(String),
    /// A fixed set of `run` candidates. Bind absent candidates too: the dotted
    /// precedence rule must not consider a new entry after the grant.
    Candidates(Vec<String>),
    /// Every entry currently in the vault (bulk `export`).
    AllEntries,
}

impl ApprovalScope {
    /// The entry paths this scope names, re-enumerating for `AllEntries` so a
    /// drift between the prompt and the grant is visible (design §5.6).
    fn paths(&self, store: &Store, identity: &Identity) -> Result<Vec<String>, GateError> {
        match self {
            Self::None => Ok(Vec::new()),
            Self::Single(path) => Ok(vec![path.clone()]),
            Self::Candidates(paths) => Ok(paths.clone()),
            Self::AllEntries => store
                .bulk_paths(identity)
                .map_err(|_| GateError::InvalidManifest),
        }
    }
}

/// A file whose exact bytes are shown to the approver and re-read after the
/// grant (`config.yaml`). The label is what the prompt and the manifest name;
/// the path is where the re-read happens.
#[derive(Clone, Debug)]
pub struct ApprovalSubject {
    label: String,
    kind: SubjectKind,
    path: PathBuf,
    bytes: Vec<u8>,
}

/// One approval a command asks for: operation, entry scope, file subjects and
/// the statements that only enter the manifest digest (design §5.6).
#[derive(Clone, Debug)]
pub struct ApprovalRequest {
    operation: GateOperation,
    scope: ApprovalScope,
    subjects: Vec<ApprovalSubject>,
    statements: Vec<(String, Vec<u8>)>,
    path: Option<String>,
    field: Option<String>,
    reason: Option<String>,
    /// Further prompt lines (the sanitised argv and the entries a `run` reads).
    notes: Vec<String>,
}

impl ApprovalRequest {
    /// A request for one operation and no target yet.
    #[must_use]
    pub fn new(operation: GateOperation) -> Self {
        Self {
            operation,
            scope: ApprovalScope::None,
            subjects: Vec::new(),
            statements: Vec::new(),
            path: None,
            field: None,
            reason: None,
            notes: Vec::new(),
        }
    }

    /// An approval over exactly one entry.
    #[must_use]
    pub fn single(operation: GateOperation, path: &str) -> Self {
        Self::new(operation).in_scope(ApprovalScope::Single(path.to_owned()))
    }

    /// An approval over both candidate paths of every `run` reference.
    #[must_use]
    pub fn candidates(operation: GateOperation, paths: Vec<String>) -> Self {
        Self::new(operation).in_scope(ApprovalScope::Candidates(paths))
    }

    /// An approval over every entry in the vault (bulk export).
    #[must_use]
    pub fn all_entries(operation: GateOperation) -> Self {
        Self::new(operation).in_scope(ApprovalScope::AllEntries)
    }

    /// Replaces the entry scope.
    #[must_use]
    pub fn in_scope(mut self, scope: ApprovalScope) -> Self {
        self.scope = scope;
        self
    }

    /// Binds a file whose bytes are re-read after the grant.
    #[must_use]
    pub fn subject(
        mut self,
        label: &str,
        kind: SubjectKind,
        path: impl Into<PathBuf>,
        bytes: Vec<u8>,
    ) -> Self {
        self.subjects.push(ApprovalSubject {
            label: label.to_owned(),
            kind,
            path: path.into(),
            bytes,
        });
        self
    }

    /// Binds content that only enters the manifest digest and is never re-read
    /// (an argv list, a config key and its new value).
    #[must_use]
    pub fn statement(mut self, label: &str, bytes: Vec<u8>) -> Self {
        self.statements.push((label.to_owned(), bytes));
        self
    }

    /// The entry path shown in the prompt.
    #[must_use]
    pub fn path(mut self, path: &str) -> Self {
        self.path = Some(path.to_owned());
        self
    }

    /// The field name shown in the prompt.
    #[must_use]
    pub fn field(mut self, field: &str) -> Self {
        self.field = Some(field.to_owned());
        self
    }

    /// The context line shown under the prompt headline.
    #[must_use]
    pub fn reason(mut self, reason: &str) -> Self {
        self.reason = Some(reason.to_owned());
        self
    }

    /// One further prompt line: the sanitised argv, the resolved references a
    /// `run` will read (design §5.6). Each line is clamped by the prompt on its
    /// own, so a long command cannot truncate the entry list away.
    #[must_use]
    pub fn note(mut self, note: impl Into<String>) -> Self {
        self.notes.push(note.into());
        self
    }

    /// Test-only view of the manifest-only statements (V-M1).
    #[cfg(test)]
    #[must_use]
    pub(crate) fn test_statements(&self) -> &[(String, Vec<u8>)] {
        &self.statements
    }

    /// Test-only view of the human-facing notes (V-M1).
    #[cfg(test)]
    #[must_use]
    pub(crate) fn test_notes(&self) -> &[String] {
        &self.notes
    }
}

/// What a command needs from the gate: one approval, or its refusal.
///
/// Commands take `&dyn ValueApproval` instead of building a [`ValueGate`]
/// themselves, so a test can drive the same code path with an approving or a
/// refusing seam and the production type stays the only one that reaches the
/// audit log, the limiter file and the system prompt.
pub trait ValueApproval {
    /// Asks for the approval and returns the capability the release site needs.
    ///
    /// # Errors
    /// [`GateError`] for a refusal (`approval_unavailable`, `approval_denied`,
    /// `approval_busy`, `approval_timeout`, `entry_changed`, …), mapped to the
    /// design's exit classes by the caller.
    fn authorize(&self, request: &ApprovalRequest) -> Result<ApprovedCall, GateError>;

    /// Appends the fail-closed `released` row and returns its result.
    ///
    /// A release site calls this **after** [`authorize`] and **before** it
    /// produces the plaintext: an error means the audit trail could not record
    /// the release, so the value must not be emitted (design §6.5).
    ///
    /// [`authorize`]: ValueApproval::authorize
    ///
    /// # Errors
    ///
    /// [`GateError::AuditUnavailable`] when the row cannot be appended.
    fn released(&self, call: &ApprovedCall) -> Result<(), GateError>;
}

/// A vault-backed [`ManifestSource`]: the ciphertext of a fixed path set, the
/// bytes of the files the grant binds, and that same path set for a bulk
/// scope re-check (design §5.6).
///
/// The builder classes of `symvault-core::gate::manifests` take the bytes the
/// caller has already read; this type answers the gate's post-grant re-read
/// from the same store the call site will decrypt from.
pub struct VaultSnapshot<'a> {
    store: &'a Store,
    identity: &'a Identity,
    paths: Vec<String>,
    subjects: Vec<(String, PathBuf)>,
}

impl<'a> VaultSnapshot<'a> {
    /// A snapshot of exactly `paths`, which is also what a bulk re-check
    /// enumerates.
    #[must_use]
    pub fn entries(store: &'a Store, identity: &'a Identity, paths: Vec<String>) -> Self {
        Self {
            store,
            identity,
            paths,
            subjects: Vec::new(),
        }
    }

    /// Binds a file the manifest names as a subject (a registry, a template).
    #[must_use]
    pub fn subject(mut self, label: &str, path: impl Into<PathBuf>) -> Self {
        self.subjects.push((label.to_owned(), path.into()));
        self
    }
}

impl ManifestSource for VaultSnapshot<'_> {
    fn ciphertext(&mut self, path: &str) -> Option<Vec<u8>> {
        self.store.ciphertext(path, self.identity).ok().flatten()
    }

    fn subject(&mut self, label: &str) -> Option<Vec<u8>> {
        let (_, path) = self
            .subjects
            .iter()
            .find(|(candidate, _)| candidate == label)?;
        fs::read(path).ok()
    }

    fn paths(&mut self) -> Vec<String> {
        self.paths.clone()
    }
}

/// A [`ManifestSource`] for a grant that binds files only and no vault entries
/// (a token registry, a pairing set): every target lookup is absent, the
/// subjects are re-read from disk, and the bulk scope is exactly `paths`.
#[derive(Debug, Default)]
pub struct FileSnapshot {
    paths: Vec<String>,
    subjects: Vec<(String, PathBuf)>,
}

impl FileSnapshot {
    /// An empty file-only snapshot.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Binds a file the manifest names as a subject.
    #[must_use]
    pub fn subject(mut self, label: &str, path: impl Into<PathBuf>) -> Self {
        self.subjects.push((label.to_owned(), path.into()));
        self
    }
}

impl ManifestSource for FileSnapshot {
    fn ciphertext(&mut self, _: &str) -> Option<Vec<u8>> {
        None
    }

    fn subject(&mut self, label: &str) -> Option<Vec<u8>> {
        let (_, path) = self
            .subjects
            .iter()
            .find(|(candidate, _)| candidate == label)?;
        fs::read(path).ok()
    }

    fn paths(&mut self) -> Vec<String> {
        self.paths.clone()
    }
}

/// The production seam: builds the manifest from ciphertext, then runs
/// `ValueGate::require` (design §5.1).
pub struct VaultApproval<'a> {
    store: &'a Store,
    identity: &'a Identity,
    gate: ValueGate,
}

impl<'a> VaultApproval<'a> {
    /// The gate of `vault` with the production approver, audit sink and limiter.
    #[must_use]
    pub fn new(vault: &Path, store: &'a Store, identity: &'a Identity) -> Self {
        Self {
            store,
            identity,
            gate: build_gate(vault, TtyTarget::Store(store, identity)),
        }
    }

    /// The hidden `access` group's approval: the production gate with an
    /// explicit prompt deadline.
    ///
    /// The approval is the production one — same order, same manifest, same
    /// audit and limiter — over [`build_access_gate`], so on Linux the
    /// `passphrase_tty` prose goes to `/dev/tty` and a refusal leaves exactly
    /// one JSON document on stdout with an empty stderr (ADR 0045 row 2a,
    /// review-s7fix-s8 B). macOS is unchanged: the same native sheet.
    #[must_use]
    pub fn for_access(
        vault: &Path,
        store: &'a Store,
        identity: &'a Identity,
        timeout: Option<Duration>,
    ) -> Self {
        Self {
            store,
            identity,
            gate: build_access_gate(vault, store, identity, timeout),
        }
    }

    /// The same seam over an injected gate. Tests use this with a scripted
    /// approver; application code has no reason to.
    #[cfg(test)]
    #[must_use]
    pub fn with_gate(
        vault: &Path,
        store: &'a Store,
        identity: &'a Identity,
        gate: ValueGate,
    ) -> Self {
        let _ = vault;
        Self {
            store,
            identity,
            gate,
        }
    }

    fn manifest(
        &self,
        request: &ApprovalRequest,
    ) -> Result<(Manifest, VaultSource<'_>), GateError> {
        let mut manifest = Manifest::new(request.operation);
        let paths = request.scope.paths(self.store, self.identity)?;
        for path in &paths {
            // Ciphertext only: nothing is decrypted before the approval.
            let ciphertext = if matches!(request.scope, ApprovalScope::AllEntries) {
                self.store.bulk_ciphertext(path, self.identity)
            } else {
                self.store.ciphertext(path, self.identity)
            };
            match ciphertext {
                Ok(Some(bytes)) => {
                    manifest.expect_bytes(path.as_str(), &bytes);
                }
                Ok(None) | Err(symvault_store::StoreError::InvalidEntryPath(_))
                    if matches!(request.scope, ApprovalScope::Candidates(_)) =>
                {
                    manifest.expect_absent(path.as_str());
                }
                _ => return Err(GateError::EntryChanged),
            }
        }
        for subject in &request.subjects {
            manifest.bind_subject(&subject.label, subject.kind, &subject.bytes);
        }
        for (label, bytes) in &request.statements {
            manifest.bind_statement(label.as_str(), bytes);
        }
        if manifest.is_empty() {
            return Err(GateError::InvalidManifest);
        }
        let source = VaultSource {
            store: Some(self.store),
            identity: Some(self.identity),
            scope: request.scope.clone(),
            subjects: request
                .subjects
                .iter()
                .map(|subject| (subject.label.clone(), subject.path.clone()))
                .collect(),
        };
        Ok((manifest, source))
    }
}

impl ValueApproval for VaultApproval<'_> {
    fn authorize(&self, request: &ApprovalRequest) -> Result<ApprovedCall, GateError> {
        let (manifest, mut source) = self.manifest(request)?;
        let requester = symvault_platform::requester::parent_requester().requester();
        let mut gate_request =
            GateRequest::new(request.operation, &manifest, &requester, &mut source);
        if let Some(path) = request.path.as_deref() {
            gate_request = gate_request.path(path);
        }
        if let Some(field) = request.field.as_deref() {
            gate_request = gate_request.field(field);
        }
        if let Some(reason) = request.reason.as_deref() {
            gate_request = gate_request.reason(reason);
        }
        for note in &request.notes {
            gate_request = gate_request.note(note.as_str());
        }
        self.gate.require(gate_request)
    }

    fn released(&self, call: &ApprovedCall) -> Result<(), GateError> {
        self.gate.release(call)
    }
}

/// Re-reads the manifest targets after the grant: ciphertext from the store,
/// subjects from their files, and the scope's current path set for a bulk
/// drift check (design §5.6).
struct VaultSource<'a> {
    store: Option<&'a Store>,
    identity: Option<&'a Identity>,
    scope: ApprovalScope,
    subjects: Vec<(String, PathBuf)>,
}
impl ManifestSource for VaultSource<'_> {
    fn ciphertext(&mut self, path: &str) -> Option<Vec<u8>> {
        let store = self.store?;
        let identity = self.identity?;
        if matches!(self.scope, ApprovalScope::AllEntries) {
            store.bulk_ciphertext(path, identity).ok().flatten()
        } else {
            store.ciphertext(path, identity).ok().flatten()
        }
    }

    fn subject(&mut self, label: &str) -> Option<Vec<u8>> {
        let (_, path) = self
            .subjects
            .iter()
            .find(|(candidate, _)| candidate == label)?;
        fs::read(path).ok()
    }

    fn paths(&mut self) -> Vec<String> {
        match (self.store, self.identity) {
            (Some(store), Some(identity)) => self.scope.paths(store, identity).unwrap_or_default(),
            _ => Vec::new(),
        }
    }
}

/// An approval over files only: no entry targets (design §5.6 `config_reveal`).
///
/// `config get` may name a config file that is not a vault, so this seam binds
/// the file's bytes as a `Config` subject and re-reads them after the grant.
/// The audit log and the limiter still live in `vault` (the file's directory).
pub struct FileSubjectApproval {
    gate: ValueGate,
}

impl FileSubjectApproval {
    /// The gate of `vault` with the production approver, audit sink and limiter.
    #[must_use]
    pub fn new(vault: &Path) -> Self {
        Self {
            gate: build_gate(vault, TtyTarget::Files(vault)),
        }
    }

    /// A file manifest whose reference is resolved with this store identity.
    pub fn for_store(vault: &Path, store: &Store, identity: &Identity) -> Self {
        Self {
            gate: build_gate(vault, TtyTarget::Store(store, identity)),
        }
    }

    /// The same seam over an injected gate (tests).
    #[cfg(test)]
    #[must_use]
    pub fn with_gate(gate: ValueGate) -> Self {
        Self { gate }
    }

    /// A `config_reveal` whose manifest binds one referenced vault entry as
    /// well as the config bytes (int7 I-2). The gate re-hashes both before the
    /// prompt and the store releases only the bound ciphertext afterwards.
    ///
    /// # Errors
    ///
    /// [`GateError`] for a refusal, exactly as [`Self::authorize`].
    pub fn authorize_reference(
        &self,
        request: &ApprovalRequest,
        store: &Store,
        identity: &Identity,
        entry_path: &str,
    ) -> Result<ApprovedCall, GateError> {
        let mut manifest = Manifest::new(request.operation);
        for subject in &request.subjects {
            manifest.bind_subject(&subject.label, subject.kind, &subject.bytes);
        }
        for (label, bytes) in &request.statements {
            manifest.bind_statement(label.as_str(), bytes);
        }
        match store.ciphertext(entry_path, identity) {
            Ok(Some(bytes)) => {
                manifest.expect_bytes(entry_path, &bytes);
            }
            _ => {
                manifest.expect_absent(entry_path);
            }
        }
        let mut source = VaultSource {
            store: Some(store),
            identity: Some(identity),
            scope: ApprovalScope::Single(entry_path.to_owned()),
            subjects: request
                .subjects
                .iter()
                .map(|subject| (subject.label.clone(), subject.path.clone()))
                .collect(),
        };
        let requester = symvault_platform::requester::parent_requester().requester();
        let mut gate_request =
            GateRequest::new(request.operation, &manifest, &requester, &mut source);
        if let Some(path) = request.path.as_deref() {
            gate_request = gate_request.path(path);
        }
        if let Some(field) = request.field.as_deref() {
            gate_request = gate_request.field(field);
        }
        if let Some(reason) = request.reason.as_deref() {
            gate_request = gate_request.reason(reason);
        }
        for note in &request.notes {
            gate_request = gate_request.note(note);
        }
        self.gate.require(gate_request)
    }
}

impl ValueApproval for FileSubjectApproval {
    fn authorize(&self, request: &ApprovalRequest) -> Result<ApprovedCall, GateError> {
        let mut manifest = Manifest::new(request.operation);
        for subject in &request.subjects {
            manifest.bind_subject(&subject.label, subject.kind, &subject.bytes);
        }
        for (label, bytes) in &request.statements {
            manifest.bind_statement(label.as_str(), bytes);
        }
        if manifest.is_empty() {
            return Err(GateError::InvalidManifest);
        }
        let mut source = VaultSource {
            store: None,
            identity: None,
            scope: ApprovalScope::None,
            subjects: request
                .subjects
                .iter()
                .map(|subject| (subject.label.clone(), subject.path.clone()))
                .collect(),
        };
        let requester = symvault_platform::requester::parent_requester().requester();
        let mut gate_request =
            GateRequest::new(request.operation, &manifest, &requester, &mut source);
        if let Some(path) = request.path.as_deref() {
            gate_request = gate_request.path(path);
        }
        if let Some(field) = request.field.as_deref() {
            gate_request = gate_request.field(field);
        }
        if let Some(reason) = request.reason.as_deref() {
            gate_request = gate_request.reason(reason);
        }
        for note in &request.notes {
            gate_request = gate_request.note(note.as_str());
        }
        self.gate.require(gate_request)
    }

    fn released(&self, call: &ApprovedCall) -> Result<(), GateError> {
        self.gate.release(call)
    }
}

/// The prompt facts a prebuilt-manifest approval shows (design §5.3).
#[derive(Clone, Debug, Default)]
pub struct PromptSpec<'a> {
    path: Option<&'a str>,
    reason: Option<&'a str>,
    notes: Vec<&'a str>,
    /// The OAuth flow the approval is about, for an `oauth_grant` operation.
    oauth: Option<(&'a str, &'a OAuthRequest)>,
}

impl<'a> PromptSpec<'a> {
    /// An empty prompt spec for `operation`-specific facts.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The entry, file or registry the sheet names.
    #[must_use]
    pub fn path(mut self, path: &'a str) -> Self {
        self.path = Some(path);
        self
    }

    /// The context line under the headline.
    #[must_use]
    pub fn reason(mut self, reason: &'a str) -> Self {
        self.reason = Some(reason);
        self
    }

    /// One further sheet line (a token id, a host list).
    #[must_use]
    pub fn note(mut self, note: &'a str) -> Self {
        self.notes.push(note);
        self
    }

    /// The OAuth flow this approval is about, so its audit rows carry the
    /// client, the flow and the scopes (design §5.12.3, review S19-I6).
    #[must_use]
    pub fn oauth(mut self, flow_id: &'a str, request: &'a OAuthRequest) -> Self {
        self.oauth = Some((flow_id, request));
        self
    }
}

/// An approval over a manifest a class builder produced (design §5.6, S16).
///
/// [`VaultApproval`] builds the single-entry manifest itself; the classes with
/// their own shape — `access_grant`, `template_render`, `oauth_grant` — build
/// theirs with `symvault_core::gate::manifests` and hand it here, so every call
/// site of one class goes through the same manifest and the same prompt.
pub struct ManifestApproval {
    gate: ValueGate,
}

impl ManifestApproval {
    /// A manifest whose operation uses this store identity.
    #[must_use]
    pub fn for_store(vault: &Path, store: &Store, identity: &Identity) -> Self {
        Self {
            gate: build_gate(vault, TtyTarget::Store(store, identity)),
        }
    }

    /// A manifest over files/statements with no active store identity.
    pub fn for_files(vault: &Path) -> Self {
        Self {
            gate: build_gate(vault, TtyTarget::Files(vault)),
        }
    }

    /// Replace just the prompt backend, never the grant, release or audit checks.
    #[cfg(test)]
    pub(crate) fn with_approver(vault: &Path, approver: Arc<dyn GateApprover>) -> Self {
        Self {
            gate: assemble_gate(vault, approver),
        }
    }

    /// Asks for the approval the manifest describes.
    ///
    /// # Errors
    ///
    /// [`GateError`] for a refusal, exactly as [`ValueApproval::authorize`].
    pub fn authorize(
        &self,
        manifest: &Manifest,
        source: &mut dyn ManifestSource,
        prompt: &PromptSpec<'_>,
    ) -> Result<ApprovedCall, GateError> {
        require_manifest(&self.gate, manifest, source, prompt)
    }

    /// Appends the fail-closed `released` row.
    ///
    /// # Errors
    ///
    /// [`GateError::AuditUnavailable`] when the row cannot be appended.
    pub fn released(&self, call: &ApprovedCall) -> Result<(), GateError> {
        self.gate.release(call)
    }
}

/// The approval an OAuth grant always requires: the OS sheet, whatever the
/// vault's `security.value_approval` says (design §5.12.2 step 3, D13, S19-C1).
///
/// The generic gate answers a gate-off vault with `ApprovalMethod::None` and
/// lets the Linux `passphrase_tty` method approve a `required` one; neither is
/// a grant approval. This seam closes that in three places at once:
///
/// 1. the policy is resolved `required` with the `device_password` fallback,
///    never the vault's configured state (`new`), so the gate-off early return
///    cannot fire;
/// 2. the approver can only be the macOS OS dialog: Linux, any other platform,
///    a non-`Aqua` session and a test/CI process get [`UnavailableApprover`],
///    which the gate turns into `approval_unavailable` before any read;
/// 3. [`authorize`](Self::authorize) maps the returned capability through
///    [`OsPresence::from_method`] and refuses anything else with
///    `approval_unavailable` — the belt to the construction's braces, and what
///    an injected test gate is checked against.
pub struct PresenceApproval {
    gate: ValueGate,
}

impl PresenceApproval {
    /// The gate of `vault` that only an OS dialog can satisfy.
    #[must_use]
    pub fn new(vault: &Path) -> Self {
        Self {
            gate: assemble_gate_with(vault, presence_only_policy(), presence_approver()),
        }
    }

    /// The same seam over an injected gate (tests drive a scripted dialog).
    #[cfg(test)]
    #[must_use]
    pub fn with_gate(gate: ValueGate) -> Self {
        Self { gate }
    }

    /// Asks for the approval and returns the capability with the dialog that
    /// produced it.
    ///
    /// # Errors
    ///
    /// [`GateError::ApprovalUnavailable`] when no OS dialog can be presented —
    /// or when the gate returned a capability whose method is not one
    /// (`none` from an injected gate-off policy, `passphrase_tty`) — plus the
    /// ordinary [`GateError`] refusals.
    pub fn authorize(
        &self,
        manifest: &Manifest,
        source: &mut dyn ManifestSource,
        prompt: &PromptSpec<'_>,
    ) -> Result<(ApprovedCall, OsPresence), GateError> {
        let call = require_manifest(&self.gate, manifest, source, prompt)?;
        let presence =
            OsPresence::from_method(call.method()).ok_or(GateError::ApprovalUnavailable)?;
        Ok((call, presence))
    }
}

/// The policy an OAuth grant is gated by: always `required`, with the
/// `device_password` fallback (design D2: `userPresence`, then
/// `deviceOwnerAuthentication` labelled weaker). The vault's own
/// `security.value_approval` is deliberately not consulted.
fn presence_only_policy() -> EffectiveGate {
    EffectiveGate::resolve(
        Some(ValueApprovalSetting::Required),
        Some(ApprovalFallback::DevicePassword),
        GatePlatform::current(),
        SealCheck::Unavailable,
    )
}

/// The approver an OAuth grant may use: the macOS OS dialog, or nothing.
///
/// Unlike [`approver_for`], this never hands Linux the `passphrase_tty` method;
/// the grant accepts only the macOS outcome.
fn presence_approver() -> Arc<dyn GateApprover> {
    presence_approver_for(GatePlatform::current(), crate::is_test_or_ci())
}

/// [`presence_approver`] with the platform and the test/CI verdict explicit, so
/// the Linux refusal is a unit-testable property on a macOS host.
fn presence_approver_for(platform: GatePlatform, test_or_ci: bool) -> Arc<dyn GateApprover> {
    if test_or_ci {
        // An automated run must never reach a real sheet, and it has no OS
        // dialog to offer: the grant is refused, not weakened.
        return Arc::new(UnavailableApprover);
    }
    match platform {
        // The sheet needs a session to appear in; LocalAuthentication itself
        // answers `unavailable` for a Mac that has no usable dialog.
        GatePlatform::MacOs => {
            if gui_session_available() {
                symvault_platform::native_gate_approver()
            } else {
                Arc::new(UnavailableApprover)
            }
        }
        GatePlatform::Linux | GatePlatform::Other => Arc::new(UnavailableApprover),
    }
}

/// The one `ValueGate::require` call every manifest-shaped approval makes: the
/// prompt facts, the requester and the manifest, nothing more.
fn require_manifest(
    gate: &ValueGate,
    manifest: &Manifest,
    source: &mut dyn ManifestSource,
    prompt: &PromptSpec<'_>,
) -> Result<ApprovedCall, GateError> {
    if manifest.is_empty() {
        return Err(GateError::InvalidManifest);
    }
    let requester = symvault_platform::requester::parent_requester().requester();
    let mut request = GateRequest::new(manifest.operation(), manifest, &requester, source);
    if let Some(path) = prompt.path {
        request = request.path(path);
    }
    if let Some(reason) = prompt.reason {
        request = request.reason(reason);
    }
    for note in &prompt.notes {
        request = request.note(note);
    }
    if let Some((flow_id, oauth)) = prompt.oauth {
        request = request.oauth(flow_id, oauth);
    }
    gate.require(request)
}

/// One `access_grant` a command asks for (design §5.6).
///
/// The registry is the file the grant writes (its bytes are read before the
/// prompt and re-read after); `entries` is every entry the grant re-encrypts
/// with the ciphertext seen now, and `statements` binds the facts a token or a
/// pairing carries (its id, tool list, TTL).
pub struct GrantRequest<'a> {
    /// Who receives (or loses) access.
    pub subject: GrantSubject<'a>,
    /// The registry file: label, path and current bytes.
    pub registry: Option<(&'a str, &'a Path, Vec<u8>)>,
    /// Every entry the grant re-encrypts.
    pub entries: Vec<(String, Vec<u8>)>,
    /// Facts bound by digest only.
    pub statements: Vec<(&'a str, Vec<u8>)>,
    /// The path the sheet names.
    pub path: Option<&'a str>,
    /// The context line of the sheet.
    pub reason: Option<&'a str>,
}

impl<'a> GrantRequest<'a> {
    /// A grant to `subject` that binds nothing yet.
    #[must_use]
    pub fn new(subject: GrantSubject<'a>) -> Self {
        Self {
            subject,
            registry: None,
            entries: Vec::new(),
            statements: Vec::new(),
            path: None,
            reason: None,
        }
    }

    /// Binds the registry file the grant writes (label, path, current bytes).
    #[must_use]
    pub fn registry(mut self, label: &'a str, path: &'a Path, bytes: Vec<u8>) -> Self {
        self.registry = Some((label, path, bytes));
        self
    }

    /// Binds every entry the grant re-encrypts.
    #[must_use]
    pub fn entries(mut self, entries: Vec<(String, Vec<u8>)>) -> Self {
        self.entries = entries;
        self
    }

    /// Binds one fact by digest only.
    #[must_use]
    pub fn statement(mut self, label: &'a str, bytes: Vec<u8>) -> Self {
        self.statements.push((label, bytes));
        self
    }

    /// The path the sheet names.
    #[must_use]
    pub fn path(mut self, path: &'a str) -> Self {
        self.path = Some(path);
        self
    }

    /// The context line of the sheet.
    #[must_use]
    pub fn reason(mut self, reason: &'a str) -> Self {
        self.reason = Some(reason);
        self
    }
}

/// Asks for one `access_grant` approval and returns the capability the grant
/// site needs (design §5.6, §10.1 S6).
///
/// # Errors
///
/// [`GateError`] for a refusal (`approval_unavailable` before anything is read,
/// `entry_changed` for drift), or [`GateError::InvalidManifest`] for a grant
/// that binds nothing.
pub fn authorize_access_grant(
    vault: &Path,
    store: &Store,
    identity: &Identity,
    request: GrantRequest<'_>,
) -> Result<(ManifestApproval, ApprovedCall), GateError> {
    let GrantRequest {
        subject,
        registry,
        entries,
        statements,
        path,
        reason,
    } = request;
    let referenced: Vec<(&str, &[u8])> = entries
        .iter()
        .map(|(path, bytes)| (path.as_str(), bytes.as_slice()))
        .collect();
    let statement_refs: Vec<(&str, &[u8])> = statements
        .iter()
        .map(|(label, bytes)| (*label, bytes.as_slice()))
        .collect();
    let manifest = symvault_core::gate::access_grant(&symvault_core::gate::AccessGrant {
        subject,
        registry: registry
            .as_ref()
            .map(|(label, _, bytes)| (*label, bytes.as_slice())),
        reencrypted: &referenced,
        statements: &statement_refs,
    })?;
    let paths: Vec<String> = entries.into_iter().map(|(path, _)| path).collect();
    let mut snapshot = VaultSnapshot::entries(store, identity, paths);
    if let Some((label, registry_path, _)) = registry {
        snapshot = snapshot.subject(label, registry_path);
    }
    let mut prompt = PromptSpec::new();
    if let Some(path) = path {
        prompt = prompt.path(path);
    }
    if let Some(reason) = reason {
        prompt = prompt.reason(reason);
    }
    let approval = ManifestApproval::for_store(vault, store, identity);
    let call = approval.authorize(&manifest, &mut snapshot, &prompt)?;
    Ok((approval, call))
}

/// The `(path, ciphertext)` list of every entry in `store` (the bulk drift set
/// of `search_values`, `access_grant` and `template_render`).
///
/// # Errors
///
/// The store's error text when an entry cannot be enumerated or read.
pub fn entry_ciphertexts(
    store: &Store,
    identity: &Identity,
) -> Result<Vec<(String, Vec<u8>)>, String> {
    let paths = store
        .list(identity)
        .map_err(|error| format!("list entries: {error}"))?;
    let mut entries = Vec::with_capacity(paths.len());
    for path in paths {
        let bytes = store
            .ciphertext(&path, identity)
            .map_err(|error| format!("read entry {path}: {error}"))?
            .ok_or_else(|| format!("read entry {path}: no such entry"))?;
        entries.push((path, bytes));
    }
    Ok(entries)
}

/// The refusal sentence for a gate error (design §5.3 for unavailability).
///
/// The path is the vault, never a value, and the unavailability message names
/// the only supported answer for unattended callers.
#[must_use]
pub fn refusal_message(error: GateError, vault: &Path) -> String {
    match error {
        GateError::ApprovalUnavailable => format!(
            "value access on vault \"{}\" needs approval at this Mac (Touch ID or account password). \
             Unattended callers must use a vault with security.value_approval: off — \
             see docs/access-approval.md#agent-vault.",
            vault.display()
        ),
        other => other.to_string(),
    }
}

/// The CLI error for a gate refusal: printed once with the design's exit class
/// (§6.6) and the §5.3 sentence for `approval_unavailable`.
///
/// Commands return this string; every `finish_*` handler maps the embedded
/// status, so a refusal exits 5 (or 1/9 for drift and invalid manifests)
/// instead of the generic 1.
#[must_use]
pub fn gate_failure(vault: &Path, error: GateError) -> String {
    crate::reported(error.exit_status(), &refusal_message(error, vault), None)
}

/// Records the release and refuses when the trail cannot carry it (design §6.5).
///
/// Every CLI release site calls this between the approval and the plaintext: the
/// `released` row is fail-closed exactly like `requested` and `granted`, so a
/// log that cannot be appended stops the command (exit 1, `audit_unavailable`)
/// with nothing on stdout, nothing in the editor, no child and no output file.
///
/// # Errors
///
/// The already-reported refusal string, carrying the §6.6 exit class.
pub fn record_release(
    vault: &Path,
    approval: &dyn ValueApproval,
    call: &ApprovedCall,
) -> Result<(), String> {
    release_row(vault, approval.released(call))
}

/// Records the release of a prebuilt-manifest approval (design §6.5).
///
/// # Errors
///
/// The already-reported refusal string, carrying the §6.6 exit class.
pub fn record_manifest_release(
    vault: &Path,
    approval: &ManifestApproval,
    call: &ApprovedCall,
) -> Result<(), String> {
    release_row(vault, approval.released(call))
}

fn release_row(vault: &Path, released: Result<(), GateError>) -> Result<(), String> {
    released.map_err(|error| gate_failure(vault, error))
}

/// Appends one named, value-free audit row (design §6.5).
///
/// The gate's own rows come from [`AuditSink`]'s `GateAudit` implementation;
/// the rows a command has to write for itself — `broker.injected|drift|refused`
/// — use this, so they are sealed and fail closed the same way. A failure is
/// returned to the caller, which refuses the action (exit 1
/// `audit_unavailable`).
///
/// # Errors
///
/// The already-reported refusal string for an unappendable row.
pub fn record_action(
    vault: &Path,
    action: &str,
    path: &str,
    ok: bool,
    reason: &str,
) -> Result<(), String> {
    let runtime = crate::runtime_session_manager();
    let Some(keyring) = runtime.keyring.as_deref() else {
        return Err(gate_failure(vault, GateError::AuditUnavailable));
    };
    let mut logger = symvault_store::audit::open_with_keyring(
        "symvault",
        vault,
        keyring,
        symvault_store::audit::RotationConfig::default(),
    )
    .map_err(|_| gate_failure(vault, GateError::AuditUnavailable))?;
    let entry = symvault_store::audit::LogEntry {
        timestamp: crate::export_commands::go_timestamp_seconds(),
        agent: String::new(),
        action: action.to_owned(),
        path: path.to_owned(),
        field: String::new(),
        request_id: String::new(),
        reason: reason.to_owned(),
        ok,
        ..symvault_store::audit::LogEntry::default()
    };
    logger
        .append(entry)
        .map_err(|_| gate_failure(vault, GateError::AuditUnavailable))
}

#[cfg(test)]
mod tests {
    use super::{
        ApprovalRequest, AuditSink, FileSubjectApproval, LimiterFile, PassphraseTtyApprover,
        PromptChannel, TtyTarget, UnavailableApprover, ValueApproval, VaultApproval, approver_for,
        availability, effective_gate, gate_material_with, gate_seal_verdict_with, holds_entries,
        passphrase_env_present, presence_approver_for, presence_only_policy, refusal_message,
    };
    use std::sync::Arc;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    use symvault_core::gate::{
        ApprovalAvailability, ApprovalDecision, ApprovalStateStore, EffectiveGate, GateApprover,
        GateAudit, GateAuditRow, GateClock, GateError, GateOperation, GatePlatform, LimiterState,
        Manifest, ManifestSource, ManifestTarget, MemoryApprovalState, NoAudit, PromptText,
        RefusalClass, RequestId, SealCheck, SubjectKind, ValueGate,
    };
    use symvault_core::session::Keyring;
    use symvault_crypto::Identity;
    use symvault_store::Store;
    use zeroize::Zeroizing;

    fn test_vault() -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().expect("temp vault");
        let vault = dir.path().to_path_buf();
        std::fs::create_dir_all(vault.join("entries")).expect("entries");
        (dir, vault)
    }

    fn seeded_keyring(
        vault: &std::path::Path,
        key: &[u8],
        counter: u64,
    ) -> symvault_core::session::MemoryKeyring {
        let keyring = symvault_core::session::MemoryKeyring::new();
        let canonical = crate::oauth_approval::canonical_vault_string(vault);
        keyring
            .set(&crate::oauth_approval::gate_key_item(vault), key)
            .expect("key item");
        keyring
            .set(
                &symvault_core::session::gate_counter_item(&canonical),
                &counter.to_be_bytes(),
            )
            .expect("counter item");
        keyring
    }

    fn gated_config(text: &str) -> symvault_core::config::Config {
        symvault_core::config::Config::load_from_bytes(text.as_bytes()).expect("gated config")
    }

    #[test]
    fn agent_vault_gate_material_uses_the_agent_item_names() {
        let (_dir, vault) = test_vault();
        std::fs::write(
            vault.join(".hk-migration.json"),
            r#"{"schema_version":3,"vault_kind":"agent","state":"complete"}"#,
        )
        .expect("agent state");
        let keyring = symvault_core::session::MemoryKeyring::new();
        let canonical = crate::oauth_approval::canonical_vault_string(&vault);
        keyring
            .set(
                &format!("symvault:{canonical}|agent-gate-key"),
                b"agent-gate-key-material",
            )
            .expect("agent key");
        keyring
            .set(
                &format!("symvault:{canonical}|agent-gate-counter"),
                &13_u64.to_be_bytes(),
            )
            .expect("agent counter");

        let (key, counter) = gate_material_with(&vault, Some(&keyring));
        assert!(key.is_some(), "agent gate key was not read");
        assert_eq!(counter, Some(13));
    }

    #[test]
    #[cfg_attr(
        not(target_os = "macos"),
        ignore = "macOS seal semantics: Linux honours an unsealed off (D7)"
    )]
    fn shipped_verdict_authenticates_off_and_rejects_absent_stale_and_tampered_seals() {
        let (_dir, vault) = test_vault();
        let key =
            symvault_core::gate::GateMacKey::new(b"cli-gate-key-material".to_vec()).expect("key");
        let state = symvault_core::gate::GateState {
            vault_id: symvault_core::gate::vault_id(&vault),
            value_approval: Some(symvault_core::config::ValueApproval::Off),
            approval_fallback: None,
            counter: 7,
        };
        let mac = symvault_core::gate::ApprovedGateState::for_cutover(
            state,
            &key,
            symvault_core::gate::issue_cutover_capability(),
        )
        .seal()
        .to_owned();
        let keyring = seeded_keyring(&vault, b"cli-gate-key-material", 7);
        let keyring_ref = Some(&keyring as &dyn symvault_core::session::Keyring);
        let good = gated_config(&format!(
            "security:\n  value_approval: off\n  gate:\n    counter: 7\n    mac: \"{mac}\"\n"
        ));
        let verdict = gate_seal_verdict_with(&vault, Some(&good), keyring_ref, false);
        assert_eq!(verdict, SealCheck::Verified);
        let gate = EffectiveGate::resolve(
            Some(symvault_core::config::ValueApproval::Off),
            None,
            GatePlatform::MacOs,
            verdict,
        );
        assert_eq!(gate.state(), symvault_core::gate::ValueGateState::Off);
        assert_eq!(symvault_core::gate::status::value_gate_label(gate), "off");

        let no_mac = gated_config("security:\n  value_approval: off\n  gate:\n    counter: 7\n");
        let verdict = gate_seal_verdict_with(&vault, Some(&no_mac), keyring_ref, false);
        assert_eq!(verdict, SealCheck::Failed);
        let stale = gated_config(&format!(
            "security:\n  value_approval: off\n  gate:\n    counter: 6\n    mac: \"{mac}\"\n"
        ));
        assert_eq!(
            gate_seal_verdict_with(&vault, Some(&stale), keyring_ref, false),
            SealCheck::Failed
        );
        let tampered = gated_config(&format!(
            "security:\n  value_approval: off\n  approval_fallback: device_password\n  gate:\n    counter: 7\n    mac: \"{mac}\"\n"
        ));
        assert_eq!(
            gate_seal_verdict_with(&vault, Some(&tampered), keyring_ref, false),
            SealCheck::Failed
        );

        // No material at all: S4's label survives before cutover; after
        // cutover the effective gate fails closed with the same label.
        let verdict = gate_seal_verdict_with(&vault, Some(&no_mac), None, false);
        assert_eq!(verdict, SealCheck::Unavailable);
        let label = EffectiveGate::resolve(
            Some(symvault_core::config::ValueApproval::Off),
            None,
            GatePlatform::MacOs,
            verdict,
        );
        assert_eq!(label.state(), symvault_core::gate::ValueGateState::Off);
        assert_eq!(
            symvault_core::gate::status::value_gate_label(label),
            "off (unauthenticated)"
        );
        let verdict = gate_seal_verdict_with(&vault, Some(&no_mac), None, true);
        assert_eq!(verdict, SealCheck::NoMaterial);
        let rejected = EffectiveGate::resolve(
            Some(symvault_core::config::ValueApproval::Off),
            None,
            GatePlatform::MacOs,
            verdict,
        );
        assert_eq!(
            rejected.state(),
            symvault_core::gate::ValueGateState::Required
        );
        assert_eq!(
            symvault_core::gate::status::value_gate_row(rejected).message,
            "off (unauthenticated)"
        );
    }

    /// S19-C1: the policy an OAuth grant is gated by is `required` with the
    /// password fallback, on every platform and whatever the vault says.
    #[test]
    fn the_presence_only_policy_always_requires_an_os_dialog() {
        let policy = presence_only_policy();
        assert!(
            policy.requires_approval(),
            "never the gate-off early return"
        );
        assert!(
            policy.allows_device_password(),
            "deviceOwnerAuthentication stays the labelled fallback"
        );
        assert_eq!(policy.origin(), symvault_core::gate::GateOrigin::Configured);
    }

    /// S19-C1: Linux (and every platform without LocalAuthentication) has no OS
    /// dialog, so the grant approver is the unavailable one — the Linux
    /// `passphrase_tty` method is never offered. Unit-level: this asserts the
    /// platform decision on a macOS host by passing the platform in.
    #[test]
    fn only_macos_gets_an_os_dialog_approver_for_a_grant() {
        for platform in [GatePlatform::Linux, GatePlatform::Other] {
            let approver = presence_approver_for(platform, false);
            assert_eq!(
                approver.availability(),
                ApprovalAvailability::Unavailable,
                "{platform:?} has no OS dialog"
            );
        }
        // A test/CI process never reaches a sheet, on any platform.
        for platform in [
            GatePlatform::MacOs,
            GatePlatform::Linux,
            GatePlatform::Other,
        ] {
            assert_eq!(
                presence_approver_for(platform, true).availability(),
                ApprovalAvailability::Unavailable,
                "{platform:?} in CI"
            );
        }
        // The refusal the gate produces for the unavailable approver.
        assert_eq!(
            RefusalClass::Unavailable.gate_error(),
            GateError::ApprovalUnavailable
        );
        assert_eq!(
            GateError::ApprovalUnavailable.reason(),
            "approval_unavailable"
        );
        assert_eq!(GateError::ApprovalUnavailable.exit_status(), 5);
    }

    #[test]
    fn the_unavailable_approver_never_prompts() {
        let approver = UnavailableApprover;
        assert_eq!(approver.availability(), ApprovalAvailability::Unavailable);
        let prompt = reveal_prompt();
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
            approver_for(
                TtyTarget::Files(std::path::Path::new("unused-in-ci")),
                PromptChannel::Stderr,
            )
            .availability(),
            ApprovalAvailability::Unavailable,
            "an automated run must never reach a real sheet"
        );
    }

    #[test]
    fn the_passphrase_tty_method_reports_itself_by_the_controlling_terminal() {
        let (_dir, vault) = test_vault();
        let target = TtyTarget::Files(&vault);
        let approver = PassphraseTtyApprover::new(target, PromptChannel::Stderr);
        let availability = GateApprover::availability(&approver);
        if PassphraseTtyApprover::tty_available() {
            assert_eq!(availability, ApprovalAvailability::PassphraseTty);
        } else {
            assert_eq!(availability, ApprovalAvailability::Unavailable);
        }
        // The `access` channel answers the same availability question: it is
        // about a terminal to ask on, not about where the prose goes.
        assert_eq!(
            GateApprover::availability(&PassphraseTtyApprover::new(
                TtyTarget::Files(&vault),
                PromptChannel::Tty,
            )),
            availability
        );
    }

    /// A reveal prompt, as `access reveal` composes one.
    fn reveal_prompt() -> PromptText {
        symvault_core::gate::PromptRequest::new(
            GateOperation::Reveal,
            symvault_core::gate::Requester::AgentProfile {
                name: "hermes".into(),
            },
        )
        .path("entries/github.age")
        .field("password")
        .compose()
        .expect("prompt")
    }

    const TTY_FIXTURE_PASSPHRASE: &str = "s11c-fixture-passphrase";

    fn write_tty_fixture_identity(vault: &std::path::Path) -> Identity {
        use symvault_crypto::{
            Argon2idParams, SecretBytes, encrypt_identity_argon2id, generate_identity,
        };
        let identity = generate_identity();
        let envelope = encrypt_identity_argon2id(
            &identity,
            &SecretBytes::new(TTY_FIXTURE_PASSPHRASE.as_bytes()),
            Argon2idParams::default(),
        )
        .expect("encrypted fixture identity");
        std::fs::write(vault.join("identity.age"), envelope).expect("identity fixture");
        identity
    }

    #[test]
    fn tty_conversation_rejects_wrong_and_empty_passphrases() {
        let (_dir, vault) = test_vault();
        write_tty_fixture_identity(&vault);
        let terminal = vault.join("tty");
        std::fs::write(&terminal, b"").expect("terminal file");
        let approver = PassphraseTtyApprover::new(TtyTarget::Files(&vault), PromptChannel::Tty)
            .on_tty_at(terminal);
        let denied = ApprovalDecision::Refused(RefusalClass::Denied);
        for (answer, expected) in [
            ("", denied),
            ("not-the-fixture-passphrase", denied),
            (
                TTY_FIXTURE_PASSPHRASE,
                ApprovalDecision::Granted(symvault_core::gate::ApprovalMethod::PassphraseTty),
            ),
        ] {
            let result = approver.ask_with(&reveal_prompt(), || Zeroizing::new(answer.to_owned()));
            assert_eq!(result, expected);
        }
        let result = approver.ask_with(&reveal_prompt(), || {
            write_tty_fixture_identity(&vault);
            Zeroizing::new(TTY_FIXTURE_PASSPHRASE.to_owned())
        });
        assert_eq!(
            result, denied,
            "file-only envelope changed during the prompt"
        );
        // Empty input must deny even if the verifier would accept any answer.
        let result = super::converse(
            &reveal_prompt(),
            &mut Vec::new(),
            || Zeroizing::new(String::new()),
            |_| panic!("empty input must not reach the verifier"),
        );
        assert_eq!(result, denied);
    }

    /// Env marker that turns each prompt-channel case into its own child.
    const PROMPT_CHILD: &str = "SYMVAULT_SIMULATED_LINUX_PROMPT";

    /// Runs one case in a fresh test process and returns its output.
    ///
    /// The child filter is the test's own unique name, so libtest selects
    /// exactly one case; its stderr is a pipe, which is what makes "empty
    /// stderr" an assertion about a real stream instead of about this process's
    /// shared fd 2.
    fn prompt_child(filter: &str, mode: &str) -> std::process::Output {
        std::process::Command::new(std::env::current_exe().expect("test binary"))
            .arg(filter)
            .env(PROMPT_CHILD, mode)
            .output()
            .expect("spawn the simulated Linux prompt")
    }

    /// The Linux `passphrase_tty` conversation on the `access` channel: the
    /// prose goes to the terminal, an empty answer is a denial, and the
    /// process's stderr receives nothing (review-s7fix-s8 B, ADR 0045 row 2a).
    ///
    /// Platform-independent on purpose: the terminal file and the typed answer
    /// are injected into the same `ask_with` that `approve` runs, so the open,
    /// the prose bytes and the denial are exercised on a host with no terminal
    /// to type into. The second run is the control — the normal CLI channel must
    /// still produce prose on stderr, so a green result cannot come from
    /// capturing nothing at all.
    #[test]
    fn the_access_prompt_channel_keeps_process_stderr_empty() {
        if let Some(mode) = std::env::var_os(PROMPT_CHILD) {
            let prompt = reveal_prompt();
            let denied = ApprovalDecision::Refused(RefusalClass::Denied);
            if mode == "tty" {
                // Stands in for `/dev/tty`: the prompt prose must land in that
                // file, byte for byte the two `eprintln!` lines it replaces.
                let dir = tempfile::tempdir().expect("temp dir");
                let terminal = dir.path().join("tty");
                std::fs::write(&terminal, b"").expect("terminal file");
                let decision =
                    PassphraseTtyApprover::new(TtyTarget::Files(dir.path()), PromptChannel::Tty)
                        .on_tty_at(terminal.clone())
                        .ask_with(&prompt, || Zeroizing::new(String::new()));
                assert_eq!(decision, denied, "an empty answer is a denial");
                assert_eq!(
                    std::fs::read_to_string(&terminal).expect("prompt prose"),
                    format!("{}\n{}\n", prompt.headline(), prompt.caller_line()),
                    "the access prompt must be written to the terminal, once"
                );
            } else {
                let (_dir, vault) = test_vault();
                let decision =
                    PassphraseTtyApprover::new(TtyTarget::Files(&vault), PromptChannel::Stderr)
                        .ask_with(&prompt, || Zeroizing::new(String::new()));
                assert_eq!(decision, denied, "an empty answer is a denial");
            }
            return;
        }

        let filter = "the_access_prompt_channel_keeps_process_stderr_empty";
        let access = prompt_child(filter, "tty");
        assert!(
            access.status.success(),
            "the simulated access prompt failed: {}",
            String::from_utf8_lossy(&access.stderr)
        );
        assert!(
            access.stderr.is_empty(),
            "the access prompt reached stderr: {:?}",
            String::from_utf8_lossy(&access.stderr)
        );

        let control = prompt_child(filter, "stderr");
        assert!(
            control.status.success(),
            "the control run failed: {}",
            String::from_utf8_lossy(&control.stderr)
        );
        let prose = String::from_utf8_lossy(&control.stderr).into_owned();
        assert!(
            prose.contains("github.age"),
            "the control run must show the normal channel wrote to stderr: {prose:?}"
        );
    }

    /// A terminal-less `access` refusal writes nothing to stderr.
    ///
    /// The child leaves its session, so `open("/dev/tty")` fails with `ENXIO` —
    /// the state `access reveal` has under a service manager or after the
    /// terminal window that started it is gone. The refusal must be the
    /// `approval_unavailable` envelope class with no prose anywhere else: an
    /// empty stderr is part of the contract, not a detail (ADR 0045 row 2a).
    #[test]
    fn a_missing_terminal_refuses_without_a_prompt() {
        if std::env::var_os(PROMPT_CHILD).is_some() {
            // Leave the session: a process that is not a session leader may
            // `setsid`, and the new session has no controlling terminal. No
            // `unsafe` (`#![deny(unsafe_code)]`): `rustix` wraps the call.
            rustix::process::setsid().expect("leave the session");
            // The child's own premise: it really is terminal-less. Without this
            // the case would pass on an attended host while proving nothing.
            assert!(
                super::open_prompt_terminal(std::path::Path::new(super::PROMPT_TERMINAL)).is_err(),
                "the child still has a controlling terminal"
            );
            let (_dir, vault) = test_vault();
            let decision = PassphraseTtyApprover::new(TtyTarget::Files(&vault), PromptChannel::Tty)
                .ask(&reveal_prompt());
            assert_eq!(
                decision,
                ApprovalDecision::Refused(RefusalClass::Unavailable),
                "a missing terminal is an unavailable method, never a grant"
            );
            return;
        }

        let output = prompt_child("a_missing_terminal_refuses_without_a_prompt", "absent");
        assert!(
            output.status.success(),
            "the terminal-less child failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            output.stderr.is_empty(),
            "a refusal without a terminal reached stderr: {:?}",
            String::from_utf8_lossy(&output.stderr)
        );
        // The refusal reaches the caller as this §6.6 envelope: one JSON
        // document, `approval_unavailable`, exit 5 — and, per the case above,
        // an empty stderr.
        assert_eq!(
            RefusalClass::Unavailable.gate_error(),
            GateError::ApprovalUnavailable
        );
        assert_eq!(
            GateError::ApprovalUnavailable.reason(),
            "approval_unavailable"
        );
        assert_eq!(GateError::ApprovalUnavailable.exit_status(), 5);
    }

    #[cfg(target_os = "linux")]
    mod tty_pty_tests;

    #[test]
    #[cfg_attr(
        not(target_os = "macos"),
        ignore = "macOS gate default: an absent config is required there, Linux keeps it off (D7)"
    )]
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
    #[cfg_attr(
        not(target_os = "macos"),
        ignore = "macOS gate default: an absent config is required there, Linux keeps it off (D7)"
    )]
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

    /// S7-fix x S8 (integration branch int5): the hidden `access` group's
    /// approval is the ordinary CLI gate — `build_access_gate` →
    /// `assemble_gate` → `LimiterFile::new(vault)` — so one gated call anywhere
    /// holding `<vault>/.runtime-access.lock` (the constant the MCP limiter
    /// locks too, review S7-fix M2) makes `access reveal` answer
    /// `approval_busy` (exit 5) instead of opening a second sheet.
    ///
    /// The binary-level half of this pair cannot show `approval_busy`: the gate
    /// checks availability (step (2)) before it takes the lock (step (4)), and a
    /// `CI=1` child has no method. That ordering is pinned by
    /// `tests/int5_cross_slice.rs`
    /// (`a_held_limiter_lock_still_refuses_access_with_approval_unavailable`).
    #[test]
    fn the_access_group_shares_the_vault_limiter_lock() {
        let (dir, store, identity) = entry_vault();
        let vault = dir.path();
        let lock = vault.join(symvault_core::gate::LIMITER_LOCK_FILE);
        let held = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock)
            .expect("open the shared lock file");
        held.try_lock().expect("hold the shared lock file");

        let gate = || {
            ValueGate::new(
                EffectiveGate::resolve(None, None, GatePlatform::MacOs, SealCheck::Unavailable),
                Arc::new(OneGrant),
                Arc::new(AuditSink::new(vault)),
                Arc::new(LimiterFile::new(vault)),
            )
        };
        let approval = VaultApproval::with_gate(vault, &store, &identity, gate());
        let request = ApprovalRequest::single(GateOperation::Reveal, "github/login")
            .path("github/login")
            .field("password");
        let error = approval
            .authorize(&request)
            .expect_err("a held limiter lock is not a second sheet");
        assert_eq!(error, GateError::ApprovalBusy);
        assert_eq!(error.reason(), "approval_busy");
        assert_eq!(error.exit_status(), 5);

        drop(held);
        // The same request, the same gate construction: granted once the lock is
        // free, so the refusal above was the shared lock and nothing else.
        let approval = VaultApproval::with_gate(vault, &store, &identity, gate());
        let call = approval
            .authorize(&request)
            .expect("granted once the lock is free");
        assert_eq!(call.operation(), GateOperation::Reveal);
    }

    #[test]
    fn a_shorter_limiter_state_rewrite_leaves_no_stale_tail() {
        let (_dir, vault) = test_vault();
        let limiter = LimiterFile::new(&vault);
        let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let mut long = LimiterState::new();
        for step in 0..4 {
            long.record_prompt(now + Duration::from_secs(step));
        }
        long.record_outcome(now, symvault_core::gate::ApprovalOutcome::Denied);
        let short = LimiterState::new();
        assert!(
            short.to_bytes().len() < long.to_bytes().len(),
            "fixture: the second state must be shorter"
        );

        super::write_state(&limiter.state_path(), &long).expect("long state");
        assert_eq!(
            std::fs::metadata(vault.join(super::LIMITER_FILE))
                .expect("metadata")
                .len(),
            long.to_bytes().len() as u64
        );
        // The replacement is a rename of a complete temporary: the shorter state
        // must not leave the old tail behind, which would load as
        // `RecoveredCorrupt` instead of the state that was written (review-s4-int
        // M1, review S7-fix M2).
        super::write_state(&limiter.state_path(), &short).expect("short state");

        let bytes = std::fs::read(vault.join(super::LIMITER_FILE)).expect("state file");
        assert_eq!(
            bytes.len(),
            short.to_bytes().len(),
            "the old tail is truncated"
        );
        let (reloaded, health) = LimiterState::load(&bytes, now);
        assert_eq!(health, symvault_core::gate::StateHealth::Clean);
        assert_eq!(reloaded.prompts_in_window(now), 0);
    }

    /// The CLI locks the shared lock file (the same one the MCP limiter uses) and
    /// replaces the state instead of rewriting that inode, so the exclusion
    /// survives the replacement (review S7-fix M2).
    #[test]
    fn the_limiter_locks_the_shared_lock_file_across_a_replacement() {
        use std::os::unix::fs::MetadataExt;
        use std::time::{Duration, UNIX_EPOCH};

        let (_dir, vault) = test_vault();
        let limiter = LimiterFile::new(&vault);
        let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let state = vault.join(super::LIMITER_FILE);
        let lock = vault.join(symvault_core::gate::LIMITER_LOCK_FILE);

        limiter
            .with_exclusive(now, &mut |state| {
                state.record_prompt(now);
                Ok(())
            })
            .expect("first transaction");
        assert!(lock.is_file(), "the exclusion lock has its own file");
        let state_inode = std::fs::metadata(&state).expect("state metadata").ino();
        let lock_inode = std::fs::metadata(&lock).expect("lock metadata").ino();

        limiter
            .with_exclusive(now, &mut |state| {
                state.record_prompt(now);
                Ok(())
            })
            .expect("second transaction");
        assert_eq!(
            std::fs::metadata(&lock).expect("lock metadata").ino(),
            lock_inode,
            "the lock file keeps its inode"
        );
        assert_ne!(
            std::fs::metadata(&state).expect("state metadata").ino(),
            state_inode,
            "the state is replaced, not rewritten in place"
        );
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
            oauth: None,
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
    fn the_audit_sink_records_a_granted_release_as_ok() {
        assert!(
            crate::is_test_or_ci(),
            "run with CI=1 SYMVAULT_TEST_KEYRING=memory: this test writes an audit log"
        );
        let (_dir, vault) = test_vault();
        let request = RequestId::parse("0123456789abcdef0123456789abcdef").expect("id");
        let sink = AuditSink::new(&vault);
        let mut manifest = Manifest::new(GateOperation::Reveal);
        manifest.expect_bytes("github/login", b"ciphertext");
        let digest = manifest.digest();
        let targets = manifest.targets();
        for stage in [
            symvault_core::gate::AuditStage::Granted,
            symvault_core::gate::AuditStage::Released,
        ] {
            sink.append(GateAuditRow {
                operation: GateOperation::Reveal,
                stage,
                request: &request,
                manifest: digest,
                method: None,
                refusal: None,
                targets,
                oauth: None,
            })
            .expect("append to the in-memory audit log");
        }

        let log = std::fs::read_to_string(vault.join("audit-symvault.log")).expect("log");
        let rows = log
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).expect("json row"))
            .collect::<Vec<_>>();
        assert_eq!(rows.len(), 2, "{log}");
        // Both stages of a successful operation are successes: the grant and the
        // release that followed it (design §6.5, review-s4-int I1).
        assert_eq!(rows[0]["action"], "approval.reveal.granted");
        assert_eq!(rows[0]["ok"], true, "a granted row is a success");
        assert_eq!(rows[1]["action"], "reveal.released");
        assert_eq!(rows[1]["ok"], true, "a granted release is a success");
        assert_eq!(rows[1]["path"], "github/login");
        assert_eq!(rows[1]["req_id"], "0123456789abcdef0123456789abcdef");
        assert!(rows[1].get("hmac").is_some(), "the row is sealed");
        assert!(
            !log.contains("ciphertext"),
            "no value digest reaches the row"
        );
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
            oauth: None,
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
    fn a_release_that_cannot_be_audited_produces_no_plaintext() {
        assert!(
            crate::is_test_or_ci(),
            "run with CI=1 SYMVAULT_TEST_KEYRING=memory: quarantine the guard pair"
        );
        /// Grants, refuses nothing, and fails only the third fail-closed stage.
        struct ReleasedFails;
        impl GateAudit for ReleasedFails {
            fn append(&self, row: GateAuditRow<'_>) -> Result<(), GateError> {
                if row.stage == symvault_core::gate::AuditStage::Released {
                    Err(GateError::AuditUnavailable)
                } else {
                    Ok(())
                }
            }
        }
        struct OneGrantOff;
        impl GateApprover for OneGrantOff {
            fn availability(&self) -> ApprovalAvailability {
                ApprovalAvailability::TouchId
            }
            fn approve(&self, _: &PromptText, _: Duration, _: bool) -> ApprovalDecision {
                ApprovalDecision::Granted(symvault_core::gate::ApprovalMethod::TouchId)
            }
        }

        let (dir, vault) = test_vault();
        let gate = ValueGate::new(
            symvault_core::gate::EffectiveGate::resolve(
                None,
                None,
                symvault_core::gate::GatePlatform::MacOs,
                symvault_core::gate::SealCheck::Unavailable,
            ),
            Arc::new(OneGrantOff),
            Arc::new(ReleasedFails),
            Arc::new(MemoryApprovalState::new()),
        );
        let approval = super::FileSubjectApproval::with_gate(gate);
        let request = super::ApprovalRequest::new(GateOperation::ConfigReveal).subject(
            "config.yaml",
            symvault_core::gate::SubjectKind::Config,
            vault.join("config.yaml"),
            b"api_key: canary\n".to_vec(),
        );
        std::fs::write(vault.join("config.yaml"), b"api_key: canary\n").expect("config");

        // The release site in miniature: ask, record, then emit. The refused
        // `released` row must stop the emit, exactly as every command does.
        let mut emitted: Vec<&'static str> = Vec::new();
        let result = (|| -> Result<(), String> {
            let call = approval
                .authorize(&request)
                .map_err(|error| super::gate_failure(&vault, error))?;
            super::record_release(&vault, &approval, &call)?;
            emitted.push("S5-Canary-SECRET-4711");
            Ok(())
        })();
        let error = result.expect_err("an unappendable release row is fail-closed");
        assert!(emitted.is_empty(), "a plaintext was produced: {emitted:?}");
        // `reported` already printed the sentence; the returned marker carries the
        // §6.6 `audit_unavailable` exit class (1).
        assert_eq!(error, format!("{}1", crate::REPORTED_PREFIX), "{error}");
        let _ = dir;
    }

    #[test]
    #[cfg_attr(not(target_os = "macos"), ignore = "macOS approval method (Touch ID)")]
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

    // --- S5: the manifest the commands build and the seam they call ---------

    /// A throw-away vault with one entry holding a canary value.
    fn entry_vault() -> (tempfile::TempDir, Store, Identity) {
        let dir = tempfile::tempdir().expect("temp vault");
        std::fs::create_dir_all(dir.path().join("entries")).expect("entries");
        // A gate-off fixture vault (design §8.1).
        std::fs::write(
            dir.path().join("config.yaml"),
            "vault:\n  format_version: 2\nsecurity:\n  value_approval: off\n",
        )
        .expect("config");
        let identity = symvault_crypto::generate_identity();
        let store = Store::open_lenient(
            symvault_store::data_safety::test_support_pre_marked(dir.path()),
            &identity,
        )
        .expect("open vault");
        let mut entry = symvault_store::Entry {
            path: "github/login".to_owned(),
            ..symvault_store::Entry::default()
        };
        entry.data.insert(
            "password".to_owned(),
            serde_json::Value::String("canary-value".to_owned()),
        );
        store
            .write_entry("github/login", &entry, &identity)
            .expect("write entry");
        (dir, store, identity)
    }

    fn off_gate() -> ValueGate {
        ValueGate::new(
            EffectiveGate::resolve(
                Some(symvault_core::config::ValueApproval::Off),
                None,
                GatePlatform::current(),
                SealCheck::Unavailable,
            ),
            Arc::new(UnavailableApprover),
            Arc::new(NoAudit),
            Arc::new(MemoryApprovalState::new()),
        )
    }

    fn required_gate() -> ValueGate {
        ValueGate::new(
            EffectiveGate::resolve(
                Some(symvault_core::config::ValueApproval::Required),
                None,
                GatePlatform::current(),
                SealCheck::Unavailable,
            ),
            Arc::new(UnavailableApprover),
            Arc::new(NoAudit),
            Arc::new(MemoryApprovalState::new()),
        )
    }

    #[test]
    fn a_gate_off_vault_authorizes_the_entry_named_by_the_manifest() {
        let (dir, store, identity) = entry_vault();
        let approval = VaultApproval::with_gate(dir.path(), &store, &identity, off_gate());
        let request = ApprovalRequest::single(GateOperation::Reveal, "github/login")
            .path("github/login")
            .field("password");
        let call = approval.authorize(&request).expect("off gate authorizes");
        assert_eq!(call.operation(), GateOperation::Reveal);
        // The token is the entry's ciphertext, so the release site can prove the
        // snapshot the person approved is the one it decrypts.
        assert!(call.version_of("github/login").is_some());
        assert_eq!(call.method(), symvault_core::gate::ApprovalMethod::None);
    }

    #[test]
    fn a_required_gate_refuses_before_anything_is_decrypted() {
        let (dir, store, identity) = entry_vault();
        let approval = VaultApproval::with_gate(dir.path(), &store, &identity, required_gate());
        let request = ApprovalRequest::single(GateOperation::Reveal, "github/login")
            .path("github/login")
            .field("password");
        let error = approval.authorize(&request).expect_err("no method here");
        assert_eq!(error, GateError::ApprovalUnavailable);
        assert_eq!(error.exit_status(), 5);
        // The §5.3 sentence names the vault and the agent-vault way out, never a
        // value or a field.
        let message = refusal_message(error, dir.path());
        assert!(message.contains("needs approval at this Mac"), "{message}");
        assert!(
            message.contains("security.value_approval: off"),
            "{message}"
        );
        assert!(!message.contains("canary-value"));
    }

    #[test]
    fn a_missing_entry_is_entry_changed_before_a_prompt() {
        let (dir, store, identity) = entry_vault();
        let approval = VaultApproval::with_gate(dir.path(), &store, &identity, off_gate());
        let request = ApprovalRequest::single(GateOperation::Edit, "github/missing");
        let error = approval.authorize(&request).expect_err("no ciphertext");
        assert_eq!(error, GateError::EntryChanged);
        assert_eq!(error.exit_status(), 1);
    }

    #[test]
    fn a_manifest_that_binds_nothing_is_refused() {
        let (dir, store, identity) = entry_vault();
        let approval = VaultApproval::with_gate(dir.path(), &store, &identity, off_gate());
        let request = ApprovalRequest::new(GateOperation::Export);
        assert_eq!(
            approval.authorize(&request).expect_err("empty"),
            GateError::InvalidManifest
        );
    }

    #[test]
    fn a_whole_entry_reveal_is_one_approval_over_one_entry() {
        let (dir, store, identity) = entry_vault();
        let approval = VaultApproval::with_gate(dir.path(), &store, &identity, off_gate());
        // `reveal_entry` is a bulk operation; its scope check must compare the
        // approved set to the same single entry, not to the whole vault.
        let request = ApprovalRequest::single(GateOperation::RevealEntry, "github/login");
        let call = approval.authorize(&request).expect("one entry in scope");
        assert_eq!(call.targets().len(), 1);
        assert_eq!(call.targets()[0].path(), "github/login");
    }

    #[test]
    fn a_config_only_approval_binds_the_file_bytes() {
        let dir = tempfile::tempdir().expect("temp");
        let config = dir.path().join("config.yaml");
        let bytes = b"mcp:\n  perplexity:\n    api_key: canary-key\n".to_vec();
        std::fs::write(&config, &bytes).expect("config");
        let approval = FileSubjectApproval::with_gate(off_gate());
        let request = ApprovalRequest::new(GateOperation::ConfigReveal)
            .subject("config.yaml", SubjectKind::Config, &config, bytes.clone())
            .path("config.yaml");
        let call = approval.authorize(&request).expect("subject-only manifest");
        assert_eq!(call.operation(), GateOperation::ConfigReveal);
        assert!(call.targets().is_empty());
    }
}
