//! Issue #1648 (design r9 §4.2.2, D8): the identity source of a hardened vault.
//!
//! A macOS release build whose state record says `complete` and whose rotation
//! marker is clear obtains **every** identity from the signed helper session:
//! `begin_unlock` is the only prompting operation (exactly one presence sheet
//! per unlock), each CLI invocation asks `identity(vault)`, and `locked` is
//! exit 4 without a prompt. No code path of such a vault writes or reads the
//! legacy login-keychain session items `symvault:<vault>` `session`,
//! `identity` or `wrap-key` (design §9 T-HK12).
//!
//! The session lasts at most eight hours from `begin_unlock`, has no idle
//! timeout and is never extended (D8); `status` and `doctor` report
//! `idle_lock: none`.
//!
//! Pre-migration vaults, non-macOS builds and debug builds keep the shipping
//! Go-compatible path byte-for-byte; a partially migrated vault keeps the
//! existing refusal of the shared product preflight. The branch mirrors
//! [`crate::hardened_rotation::rotation_branch`].

use std::path::Path;
#[cfg(any(test, all(target_os = "macos", debug_assertions)))]
use std::time::Duration;

use symvault_crypto::Identity;
use symvault_hk::{
    Code, HkError, HkResult, MigrationState, Response, RotationState, StateRecord, VaultKind,
    XpcClient, XpcTransport,
};
use zeroize::Zeroizing;

/// Fixed session maximum of a hardened vault (D8): start + 8 h. The helper's
/// own session table uses the same constant, so the two can never drift.
///
/// Only the injected macOS debug seam (`hk_xpc`) and the tests need the local
/// copy; the release path reads the helper's reply and the shared CLI policy
/// lives in `session_commands`, so a release or non-macOS build would
/// otherwise carry a dead constant.
#[cfg(any(test, all(target_os = "macos", debug_assertions)))]
pub(crate) const SESSION_TTL: Duration = symvault_hk::SESSION_TTL;
/// D8: there is no idle timeout, so nothing here expires on inactivity.
#[cfg(any(test, all(target_os = "macos", debug_assertions)))]
pub(crate) const IDLE_LOCK: &str = symvault_hk::IDLE_LOCK;

/// Marker of a hardened refusal carrying its own exit class. The control byte
/// cannot be produced by user text, so a message can never impersonate one.
const REFUSAL_MARKER: &str = "\u{1}hk-refusal:";

/// The stable `locked` text (design §4.2.2): exit 4, no prompt, and the one
/// repair that exists for a hardened vault.
const LOCKED_TEXT: &str =
    "helper session locked: run 'symvault unlock' to approve the unlock with Touch ID";

/// Which component owns the identity of one vault.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SessionSource {
    /// The signed helper session (design §4.2.2).
    Helper,
    /// The shipping Go-compatible passphrase/session-cache path.
    Legacy,
}

/// Pure branch selection. Only a macOS build whose hardening platform is
/// available (a release build with the DP store) and whose record is
/// `complete` without a rotation marker may use the helper. `rotation_branch`
/// makes the same decision for `auth rotate-passphrase`; the two must agree so
/// a rotation never runs without the session it locks.
#[must_use]
pub(crate) fn session_source(
    state: Option<&StateRecord>,
    macos_build: bool,
    helper_platform: bool,
) -> SessionSource {
    if !macos_build || !helper_platform {
        return SessionSource::Legacy;
    }
    match state {
        // The agent vault is headless and presence-free (§4.4.5a): it reads its
        // `agent-*` DP items directly and never contacts the helper.
        Some(record)
            if record.vault_kind == VaultKind::Main
                && record.state == MigrationState::Complete
                && record.rotation.state == RotationState::None =>
        {
            SessionSource::Helper
        }
        // No record, `none` and every partially migrated state keep the
        // shipping path (a partial migration is refused by the shared product
        // preflight before this decision is reached).
        _ => SessionSource::Legacy,
    }
}

/// Whether this build can talk to the helper at all. True for a release macOS
/// binary; a debug build only when the injectable seam is explicitly asked for
/// (decision D: no debug binary launches or contacts the helper).
#[must_use]
pub(crate) fn helper_platform() -> bool {
    crate::hk_xpc::session_available()
}

/// Whether `vault` must obtain its identity through the helper session.
///
/// An unreadable state record refuses instead of falling back to the legacy
/// items (the M-1 rule of `auth rotate-passphrase`): a hardened vault whose
/// record cannot be read is not a pre-migration vault.
pub(crate) fn required(vault: &Path) -> Result<bool, String> {
    if !helper_platform() {
        return Ok(false);
    }
    let state = symvault_hk::read_state(vault).map_err(unreadable_state)?;
    Ok(session_source(state.as_ref(), cfg!(target_os = "macos"), true) == SessionSource::Helper)
}

/// A hardening state record that cannot be parsed refuses instead of guessing
/// (M-1): falling back to either session would be a silent identity change.
pub(crate) fn unreadable_state(error: HkError) -> String {
    refusal(
        error.exit_code(),
        &format!(
            "the hardening state record is unreadable ({}); repair it with 'symvault hardening migrate' (#1648)",
            error.reason()
        ),
    )
}

/// Builds a refusal that carries its exit class through the `String` error
/// channel every CLI handler already uses.
#[must_use]
pub(crate) fn refusal(exit_code: u8, message: &str) -> String {
    format!("{REFUSAL_MARKER}{exit_code}:{message}")
}

/// Splits a refusal back into its exit class and printable message.
#[must_use]
pub(crate) fn split_refusal(error: &str) -> Option<(u8, &str)> {
    let rest = error.strip_prefix(REFUSAL_MARKER)?;
    let (code, message) = rest.split_once(':')?;
    Some((code.parse().ok()?, message))
}

/// Maps one typed helper failure to a refusal. `locked` is exit 4 (§4.2.2);
/// an unavailable wrapper stays `keychain_hardening_unavailable` (exit 5).
///
/// Issue #1654: a registered helper that is not loaded answers nothing and the
/// Mach transport reports `io`. That bare code told an operator nothing, so an
/// `io` from a helper operation now names the helper and the one recovery path.
#[must_use]
pub(crate) fn refusal_for(error: HkError) -> String {
    match error.code() {
        Code::Locked => refusal(4, LOCKED_TEXT),
        Code::KeychainHardeningUnavailable => refusal(5, symvault_hk::KEYCHAIN_HARDENING_MESSAGE),
        Code::Io => refusal(5, HELPER_UNREACHABLE_TEXT),
        other => refusal(other.exit_code(), other.as_str()),
    }
}

/// Issue #1654: the helper is registered (`SMAppService` says `enabled`) but no
/// process answers, which is what the transport reports as `io`.
pub(crate) const HELPER_UNREACHABLE_TEXT: &str = "helper_unavailable: the signed helper is registered but not loaded; run 'symvault helper status', re-register it with 'symvault helper register --confirm', then retry";

/// What `begin_unlock` reported.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct UnlockOutcome {
    /// A session was already active; `begin_unlock` did not extend it.
    pub already_unlocked: bool,
    /// Seconds left before the fixed 8-hour maximum.
    pub expires_in_s: u64,
    /// Always `none` (D8).
    pub idle_lock: String,
}

/// What the protocol's `status` request reported (issue #1648 round 3).
///
/// `status` never prompts and changes nothing; it is the one operation that
/// answers with the live session window, so `unlock --check` reads the seconds
/// left from it instead of taking an identity it does not need. The reply's
/// `idle_lock` is not carried: D8 fixes that policy to `none` for every vault
/// kind, and the JSON document states it from the one constant.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct HelperStatus {
    /// A session is active for this vault right now.
    pub unlocked: bool,
    /// Seconds left of the fixed maximum (`0` when locked).
    pub expires_in_s: u64,
}

/// The helper operations a CLI process may use. Never a passphrase, wrap key,
/// presence-slot content or raw session key (design §4.2.3).
pub(crate) trait HelperSession {
    /// The only prompting operation: exactly one presence sheet.
    fn begin_unlock(&self, vault: &Path) -> HkResult<UnlockOutcome>;
    /// One identity for this invocation, or `locked`.
    fn identity(&self, vault: &Path) -> HkResult<Zeroizing<Vec<u8>>>;
    /// Hands the identity of a typed passphrase unlock to the helper.
    fn store_identity(&self, vault: &Path, identity: &[u8]) -> HkResult<()>;
    /// Ends the session (§4.2.2, `symvault lock`, rotation R1).
    fn lock(&self, vault: &Path) -> HkResult<()>;
    /// Answers the protocol's `status` request: never prompts and changes
    /// nothing. Issues #1641/#1654 use it as the reachability probe that tells
    /// a registered helper from a loaded one; `unlock --check` reads the session
    /// window from the same typed reply. The protocol needs no new operation.
    fn status(&self, vault: &Path) -> HkResult<HelperStatus>;
}

/// The protocol client is the production helper session; a test supplies a
/// recording transport and gets the same client, so the request sequence is
/// observable without XPC.
impl<T: XpcTransport> HelperSession for XpcClient<T> {
    fn begin_unlock(&self, vault: &Path) -> HkResult<UnlockOutcome> {
        match XpcClient::begin_unlock(self, vault)? {
            Response::BeginUnlock {
                already_unlocked,
                expires_in_s,
                idle_lock,
            } => Ok(UnlockOutcome {
                already_unlocked,
                expires_in_s,
                idle_lock,
            }),
            other => Err(unexpected_reply(&other)),
        }
    }

    fn identity(&self, vault: &Path) -> HkResult<Zeroizing<Vec<u8>>> {
        XpcClient::identity(self, vault)
    }

    fn store_identity(&self, vault: &Path, identity: &[u8]) -> HkResult<()> {
        match XpcClient::store_identity(self, vault, identity)? {
            Response::StoreIdentity { stored: true } => Ok(()),
            other => Err(unexpected_reply(&other)),
        }
    }

    fn lock(&self, vault: &Path) -> HkResult<()> {
        match XpcClient::lock(self, vault)? {
            Response::Lock { .. } => Ok(()),
            other => Err(unexpected_reply(&other)),
        }
    }

    fn status(&self, vault: &Path) -> HkResult<HelperStatus> {
        match XpcClient::status(self, vault)? {
            Response::Status {
                unlocked,
                expires_in_s,
                ..
            } => Ok(HelperStatus {
                unlocked,
                expires_in_s,
            }),
            other => Err(unexpected_reply(&other)),
        }
    }
}

fn unexpected_reply(reply: &Response) -> HkError {
    match reply.error_code().and_then(Code::from_reason) {
        Some(code) => HkError::new(code),
        None => HkError::new(Code::UnknownOperation),
    }
}

/// The helper session this process may use, or `None` when hardening does not
/// apply to the build.
pub(crate) fn session() -> Option<Box<dyn HelperSession>> {
    crate::hk_xpc::session()
}

/// Parses the identity the helper returned. Only a canonical age secret key is
/// accepted, and the bytes are zeroised by the caller's `Zeroizing` buffer.
fn parse_identity(bytes: &[u8]) -> Result<Identity, String> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| refusal(9, "the helper returned a non-UTF-8 identity"))?;
    symvault_crypto::parse_identity(text)
        .map_err(|_| refusal(9, "the helper returned an invalid identity"))
}

/// The identity of one CLI invocation (§4.2.2). Never prompts: `locked` is the
/// answer when no session is active. `Ok(None)` means the vault is not
/// hardened and the caller must keep the shipping path.
pub(crate) fn identity(vault: &Path) -> Result<Option<Identity>, String> {
    if !required(vault)? {
        return Ok(None);
    }
    let session = require_session()?;
    identity_with(session.as_ref(), vault).map(Some)
}

/// The hardened identity of this invocation, whichever component owns it: the
/// helper session of a complete main vault (§4.2.2) or the presence-free agent
/// items of a complete agent vault (§4.5). `Ok(None)` keeps the shipping path.
pub(crate) fn identity_any(vault: &Path) -> Result<Option<Identity>, String> {
    if let Some(identity) = identity(vault)? {
        return Ok(Some(identity));
    }
    crate::hardened_agent::identity(vault)
}

/// Whether the state record alone says this vault is hardened: `complete` and
/// no rotation marker, any kind. Independent of the build's platform and of any
/// seam, because it is the predicate for "must never write a legacy
/// login-keychain item" — a debug build that cannot reach the DP store still
/// knows it must not recreate L1-L4.
pub(crate) fn state_hardened(vault: &Path) -> Result<bool, String> {
    // A record that does not parse (an inert `{}` left by a fixture, a damaged
    // file) is not evidence of hardening, and refusing every command over it
    // would break vaults that never hardened. The session paths below still
    // fail closed on an unreadable record, because they must not guess an
    // identity; this predicate only decides whether a legacy write is allowed.
    Ok(match symvault_hk::read_state(vault) {
        Ok(state) => matches!(
            state,
            Some(record)
                if record.state == MigrationState::Complete
                    && record.rotation.state == RotationState::None
        ),
        Err(_) => false,
    })
}

/// The refusal of a `complete` vault on a build that cannot serve it (a debug
/// build without the test seam, or a non-macOS build). Falling back to the
/// legacy session cache would recreate exactly the login-keychain items
/// #1648 removes, so the only answer is an explicit refusal.
pub(crate) fn unsupported_platform_refusal() -> String {
    refusal(
        5,
        "this build cannot serve a hardened vault (#1648): its session lives in the signed helper (main vault) or in the data-protection items (agent vault). Use the signed release build; a test build can enable the debug seam",
    )
}

/// Whether `vault` is hardened at all (main helper session or agent items).
/// Used by the commands that must refuse instead of recreating legacy state.
pub(crate) fn hardened_any(vault: &Path) -> Result<bool, String> {
    if required(vault)? {
        return Ok(true);
    }
    crate::hardened_agent::required(vault)
}

/// Identity through an injected session; the seam every hardened consumer and
/// every test uses.
pub(crate) fn identity_with(session: &dyn HelperSession, vault: &Path) -> Result<Identity, String> {
    let bytes = session.identity(vault).map_err(refusal_for)?;
    parse_identity(bytes.as_slice())
}

/// `begin_unlock` with the design's fallback: when the helper holds neither an
/// identity cache nor a presence slot (§4.2.2, "without an identity cache"),
/// it refuses with `locked`; the CLI then takes the passphrase, verifies it
/// against `identity.age`, hands the identity over with `store_identity` and
/// unlocks again.
pub(crate) fn unlock_with(
    session: &dyn HelperSession,
    vault: &Path,
    typed_passphrase: &mut dyn FnMut() -> Result<Zeroizing<String>, String>,
) -> Result<UnlockOutcome, String> {
    match session.begin_unlock(vault) {
        Ok(outcome) => Ok(outcome),
        Err(error) if error.code() == Code::Locked => {
            let passphrase = typed_passphrase()?;
            let ciphertext = std::fs::read(vault.join("identity.age"))
                .map_err(|error| format!("open vault: read identity: {error}"))?;
            let identity =
                crate::identity_error::open_identity(vault, &ciphertext, passphrase.as_bytes())
                    .map_err(|error| format!("open vault: {error}"))?;
            // Every key, for the same reason the session cache carries them: a
            // migration's decrypt-only key must survive the helper hand-over.
            let text = symvault_crypto::identity_text(&identity);
            session
                .store_identity(vault, text.as_bytes())
                .map_err(refusal_for)?;
            session.begin_unlock(vault).map_err(refusal_for)
        }
        Err(error) => Err(refusal_for(error)),
    }
}

/// The session a hardened command needs, or a typed refusal naming why this
/// build cannot provide one.
pub(crate) fn require_session() -> Result<Box<dyn HelperSession>, String> {
    session().ok_or_else(|| {
        // A debug binary or a non-macOS build has no helper; a release macOS
        // build always has one, so this is only reachable off the release path.
        refusal(5, symvault_hk::KEYCHAIN_HARDENING_MESSAGE)
    })
}

/// Issue #1649: the identity source of an MCP server on a hardened main vault.
///
/// The server holds no identity between tool calls. Every call that needs one
/// asks the helper `identity(vault)`, exactly once, and the answer is parsed
/// here; the wire bytes are zeroized as soon as the parser has copied the key,
/// so nothing outlives the call. `locked` is a typed tool error, never a
/// prompt.
pub(crate) struct HelperIdentitySource {
    vault: std::path::PathBuf,
}

impl HelperIdentitySource {
    pub(crate) fn for_vault(vault: &Path) -> Self {
        Self {
            vault: vault.to_path_buf(),
        }
    }
}

/// The tool-visible text of a refusal: the message without its exit-class
/// marker, because a tool result carries no exit code.
fn visible_text(refusal: String) -> String {
    match split_refusal(&refusal) {
        Some((_, message)) => message.to_owned(),
        None => refusal,
    }
}

/// The tool-visible text of a helper failure.
fn helper_failure_text(error: HkError) -> String {
    visible_text(refusal_for(error))
}

impl symvault_mcp::IdentitySource for HelperIdentitySource {
    fn identity(&self) -> Result<Identity, symvault_mcp::IdentityError> {
        let session = require_session().map_err(symvault_mcp::IdentityError::Unavailable)?;
        match session.identity(&self.vault) {
            Ok(bytes) => parse_identity(bytes.as_slice())
                .map_err(|error| symvault_mcp::IdentityError::Unavailable(visible_text(error))),
            // No active session: the tool call answers `locked` and nothing
            // prompts. The next `symvault unlock` makes the same server work.
            Err(error) if error.code() == Code::Locked => Err(symvault_mcp::IdentityError::Locked),
            Err(error) => Err(symvault_mcp::IdentityError::Unavailable(
                helper_failure_text(error),
            )),
        }
    }
}

/// Issue #1649: the identity of an MCP server on a hardened main vault. The
/// server holds none between calls; the runtime asks the helper per tool call.
pub(crate) fn mcp_identity(vault: &Path) -> symvault_mcp::VaultIdentity {
    symvault_mcp::VaultIdentity::PerCall(std::sync::Arc::new(HelperIdentitySource::for_vault(
        vault,
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use symvault_core::session::{MemoryKeyring, SessionManager};
    use symvault_hk::IdentityCrypto;
    use symvault_hk::protocol::decode_request;
    use symvault_hk::{
        AgeCrypto, FakeClock, FakeKeychain, HelperService, PROTOCOL_VERSION, PresencePrompt,
        ResponseEnvelope, SessionTable, UnavailableGate,
    };

    fn record(state: MigrationState, rotation: RotationState) -> StateRecord {
        let mut record = StateRecord {
            state,
            ..Default::default()
        };
        record.rotation.state = rotation;
        record
    }

    /// The legacy-write guard only trusts a readable `complete` record. Legacy
    /// fixtures write an inert `{}` state file; that must not disable the vault.
    #[test]
    fn an_inert_state_record_does_not_mark_a_vault_as_hardened() {
        let dir = tempfile::TempDir::new().expect("tmp");
        let vault = dir.path();
        assert!(!state_hardened(vault).expect("no record"));
        std::fs::write(vault.join(symvault_hk::STATE_FILE), "{}\n").expect("inert record");
        assert!(
            !state_hardened(vault).expect("inert record"),
            "an inert {{}} record is not a hardened vault"
        );
        symvault_hk::write_state(
            vault,
            &record(MigrationState::Complete, RotationState::None),
        )
        .expect("state");
        assert!(state_hardened(vault).expect("complete record"));
    }

    /// Every vault that is not a completed macOS release keeps the shipping
    /// path, so no debug build and no frozen fixture changes behaviour.
    #[test]
    fn only_a_completed_macos_release_takes_the_helper_session() {
        let complete = record(MigrationState::Complete, RotationState::None);
        assert_eq!(
            session_source(Some(&complete), true, true),
            SessionSource::Helper
        );
        // No DP backend (debug fixture), no macOS build, no record, a fresh
        // record, every partial migration and an open rotation stay legacy.
        assert_eq!(
            session_source(Some(&complete), true, false),
            SessionSource::Legacy
        );
        assert_eq!(
            session_source(Some(&complete), false, false),
            SessionSource::Legacy
        );
        assert_eq!(session_source(None, true, true), SessionSource::Legacy);
        // §4.4.5a: the agent vault stays headless and presence-free.
        let mut agent = record(MigrationState::Complete, RotationState::None);
        agent.vault_kind = VaultKind::Agent;
        assert_eq!(
            session_source(Some(&agent), true, true),
            SessionSource::Legacy,
            "the agent vault never contacts the helper"
        );
        for state in [
            MigrationState::None,
            MigrationState::Prepared,
            MigrationState::Written,
            MigrationState::Verified,
            MigrationState::Cutover,
            MigrationState::NeedsAttention,
        ] {
            assert_eq!(
                session_source(Some(&record(state, RotationState::None)), true, true),
                SessionSource::Legacy,
                "{state:?} must keep the shipping path"
            );
        }
        for rotation in [
            RotationState::InProgress,
            RotationState::Incomplete,
            RotationState::PostcheckFailed,
        ] {
            assert_eq!(
                session_source(
                    Some(&record(MigrationState::Complete, rotation)),
                    true,
                    true
                ),
                SessionSource::Legacy,
                "{rotation:?} must not build a session"
            );
        }
    }

    fn envelope(response: Response) -> String {
        serde_json::to_string(&ResponseEnvelope {
            version: PROTOCOL_VERSION,
            response,
        })
        .expect("encode reply")
    }

    fn begin_unlock_reply(already: bool, expires_in_s: u64) -> String {
        envelope(Response::BeginUnlock {
            already_unlocked: already,
            expires_in_s,
            idle_lock: IDLE_LOCK.to_owned(),
        })
    }

    fn ops_of(requests: &[String]) -> Vec<String> {
        requests
            .iter()
            .map(|json| {
                decode_request(json)
                    .expect("valid request")
                    .request
                    .op()
                    .to_owned()
            })
            .collect()
    }

    /// A vault root with a real `identity.age`, so the postcheck decrypts
    /// production ciphertext rather than a fixture.
    fn vault_with_identity() -> (tempfile::TempDir, Identity) {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        std::fs::create_dir_all(root.join("entries")).expect("entries");
        let identity = symvault_crypto::generate_identity();
        let envelope = symvault_crypto::encrypt(
            symvault_crypto::identity_string(&identity).as_bytes(),
            &[
                symvault_crypto::parse_recipient(&symvault_crypto::recipient_string(&identity))
                    .expect("recipient"),
            ],
        )
        .expect("encrypt identity");
        std::fs::write(root.join("identity.age"), envelope).expect("identity.age");
        std::fs::write(root.join("config.yaml"), "vault: {}\n").expect("config");
        (dir, identity)
    }

    fn session_manager() -> SessionManager {
        SessionManager::with_system_clock(Arc::new(MemoryKeyring::new()))
    }

    /// Issue #1648 point 1: one unlock is exactly one `begin_unlock`, and every
    /// following invocation takes its identity from `identity` — the legacy
    /// session store stays untouched.
    #[test]
    fn a_hardened_unlock_calls_begin_unlock_once_and_never_writes_the_session_store() {
        let (dir, identity) = vault_with_identity();
        let root = dir.path();
        let identity_text = symvault_crypto::identity_string(&identity);
        let hex: String = identity_text
            .as_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let transport = symvault_hk::RecordingTransport::new(vec![
            begin_unlock_reply(false, SESSION_TTL.as_secs()),
            envelope(Response::Identity {
                identity: hex.clone(),
            }),
        ]);
        let client = XpcClient::new(transport.clone());

        let outcome = unlock_with(&client, root, &mut || {
            panic!("a hardened unlock answered by the helper must not ask for a passphrase")
        })
        .expect("unlock");
        assert_eq!(outcome.idle_lock, "none");
        assert_eq!(outcome.expires_in_s, SESSION_TTL.as_secs());
        assert!(!outcome.already_unlocked);

        let from_helper = identity_with(&client, root).expect("identity");
        assert_eq!(
            symvault_crypto::identity_string(&from_helper).as_bytes(),
            identity_text.as_bytes()
        );

        let ops = ops_of(&transport.requests());
        assert_eq!(
            ops,
            vec!["begin_unlock", "identity"],
            "exactly one presence prompt per unlock"
        );

        // No legacy `symvault:<vault>` `session`/`identity` item is written.
        let vault_text = root.to_str().expect("utf-8");
        let manager = session_manager();
        assert!(
            manager.load_passphrase(vault_text).is_err(),
            "a hardened unlock must not store a legacy passphrase session"
        );
        assert!(
            manager.load_identity(vault_text, false).is_err(),
            "a hardened unlock must not store a legacy identity session"
        );
    }

    /// Issue #1654: the transport reports `io` when no helper process answers —
    /// exactly the registered-but-not-loaded case. The refusal must name the
    /// helper and the recovery instead of leaking the bare code.
    #[test]
    fn an_unreachable_helper_refusal_names_the_recovery() {
        let error = refusal_for(HkError::new(Code::Io));
        let (code, message) = split_refusal(&error).expect("typed refusal");
        assert_eq!(code, 5);
        assert!(message.contains("registered but not loaded"), "{message}");
        assert!(message.contains("symvault helper status"), "{message}");
        assert!(
            message.contains("symvault helper register --confirm"),
            "{message}"
        );
    }

    /// Issue #1648 point 1: without an active helper session a command is
    /// `locked` (exit 4) and nothing prompts.
    #[test]
    fn a_command_without_a_helper_session_is_locked_without_a_prompt() {
        let (dir, _identity) = vault_with_identity();
        let locked = envelope(Response::error(Code::Locked));
        let transport = symvault_hk::RecordingTransport::new(vec![locked]);
        let client = XpcClient::new(transport.clone());

        let error = identity_with(&client, dir.path()).expect_err("locked");
        assert_eq!(split_refusal(&error), Some((4, LOCKED_TEXT)));
        assert_eq!(
            ops_of(&transport.requests()),
            vec!["identity"],
            "a locked read must not ask for presence"
        );
    }

    /// Issue #1648 round 3: `status` answers with the typed session window, so
    /// `unlock --check` reads the seconds left from it instead of taking an
    /// identity it does not need. A closed window is `unlocked: false`, not a
    /// `locked` error, because `status` never fails on the session.
    #[test]
    fn a_status_reply_carries_the_typed_session_window() {
        let status_reply = |unlocked: bool, expires_in_s: u64| {
            envelope(Response::Status {
                unlocked,
                expires_in_s,
                idle_lock: IDLE_LOCK.to_owned(),
                ttl_s: SESSION_TTL.as_secs(),
                rotation: "none".to_owned(),
                phase: String::new(),
                generation: 0,
                presence_slots: 0,
                passphrase_presence: "absent".to_owned(),
            })
        };

        let transport = symvault_hk::RecordingTransport::new(vec![status_reply(true, 28_800)]);
        let client = XpcClient::new(transport.clone());
        let status = HelperSession::status(&client, Path::new("/vault")).expect("status");
        assert_eq!(
            status,
            HelperStatus {
                unlocked: true,
                expires_in_s: 28_800,
            }
        );
        assert_eq!(
            ops_of(&transport.requests()),
            vec!["status"],
            "one status request, no identity and no presence prompt"
        );

        let transport = symvault_hk::RecordingTransport::new(vec![status_reply(false, 0)]);
        let client = XpcClient::new(transport.clone());
        let status = HelperSession::status(&client, Path::new("/vault")).expect("status");
        assert_eq!(
            status,
            HelperStatus {
                unlocked: false,
                expires_in_s: 0,
            }
        );
    }

    /// The helper is the production service over an in-process transport, so
    /// the session table and the clock are the real ones.
    #[derive(Clone)]
    struct ServiceTransport {
        service: Arc<HelperService<FakeKeychain, UnavailableGate>>,
        requests: Arc<Mutex<Vec<String>>>,
    }

    impl ServiceTransport {
        fn new(clock: Arc<FakeClock>) -> Self {
            let service = HelperService::new(
                FakeKeychain::new(),
                UnavailableGate,
                Arc::new(AlwaysPrompt) as Arc<dyn PresencePrompt>,
                Arc::new(AgeCrypto::shipping()),
                clock.clone(),
            );
            SessionTable::register(&Arc::new(SessionTable::new(clock)));
            Self {
                service: Arc::new(service),
                requests: Arc::new(Mutex::new(Vec::new())),
            }
        }

        fn ops(&self) -> Vec<String> {
            ops_of(&self.requests.lock().expect("requests"))
        }
    }

    struct AlwaysPrompt;

    impl PresencePrompt for AlwaysPrompt {
        fn grant(&self, _reason: &str) -> bool {
            true
        }
    }

    impl XpcTransport for ServiceTransport {
        fn call(
            &self,
            _service: &str,
            request_json: &str,
            _timeout: Duration,
        ) -> HkResult<Zeroizing<String>> {
            self.requests
                .lock()
                .expect("requests")
                .push(request_json.to_owned());
            let reply = self.service.dispatch(decode_request(request_json)?);
            Ok(Zeroizing::new(
                serde_json::to_string(&reply).map_err(|_| HkError::new(Code::Io))?,
            ))
        }
    }

    /// Issue #1648 / D8: no idle lock. Sixteen idle minutes still answer, a
    /// second unlock returns status without extending the expiry, and the fixed
    /// eight-hour maximum ends the session.
    #[test]
    fn a_hardened_session_never_locks_on_idle_and_ends_at_eight_hours() {
        let (dir, identity) = vault_with_identity();
        let root = dir.path();
        let clock = Arc::new(FakeClock::new(1_700_000_000_000));
        let transport = ServiceTransport::new(clock.clone());
        let client = XpcClient::new(transport.clone());

        // The migration's B4 step writes the identity cache; the client hexes
        // the identity string for the wire, never the caller.
        let identity_text = symvault_crypto::identity_string(&identity);
        client
            .store_identity(root, identity_text.as_bytes())
            .expect("seed identity cache");
        unlock_with(&client, root, &mut || panic!("the cache answers")).expect("unlock");

        clock.advance(Duration::from_secs(16 * 60));
        assert!(
            identity_with(&client, root).is_ok(),
            "an idle session must stay valid (D8: no idle lock)"
        );

        let again = unlock_with(&client, root, &mut || panic!("the cache answers"))
            .expect("status of an active session");
        assert!(again.already_unlocked, "{again:?}");
        assert!(
            again.expires_in_s >= SESSION_TTL.as_secs() - 16 * 60 - 1,
            "a second begin_unlock must not extend the expiry: {again:?}"
        );

        clock.advance(SESSION_TTL);
        let error = identity_with(&client, root).expect_err("8 h must expire");
        assert_eq!(split_refusal(&error).map(|(code, _)| code), Some(4));

        let ops = transport.ops();
        assert_eq!(
            ops.iter()
                .filter(|op| op.as_str() == "begin_unlock")
                .count(),
            2,
            "one unlock plus one status call: {ops:?}"
        );
    }

    /// §4.2.2 fallback: without an identity cache and without a presence slot
    /// the helper cannot build the session; a typed passphrase is verified
    /// against `identity.age` and handed over with `store_identity`.
    #[test]
    fn a_locked_helper_falls_back_to_the_typed_passphrase_once() {
        let (dir, identity) = vault_with_identity();
        let root = dir.path();
        // The identity.age above is encrypted with an age recipient, not a
        // passphrase; re-encrypt it with one so the fallback can verify it.
        let crypto = AgeCrypto::shipping();
        let reencrypted = crypto
            .encrypt(
                symvault_crypto::identity_string(&identity).as_bytes(),
                &Zeroizing::new(b"typed-passphrase-12".to_vec()),
            )
            .expect("encrypt identity");
        std::fs::write(root.join("identity.age"), reencrypted).expect("identity.age");

        let locked = envelope(Response::error(Code::Locked));
        let stored = envelope(Response::StoreIdentity { stored: true });
        let transport = symvault_hk::RecordingTransport::new(vec![
            locked,
            stored,
            begin_unlock_reply(true, SESSION_TTL.as_secs()),
        ]);
        let client = XpcClient::new(transport.clone());
        let prompts = Arc::new(Mutex::new(0usize));
        let counter = prompts.clone();
        let outcome = unlock_with(&client, root, &mut || {
            *counter.lock().expect("prompts") += 1;
            Ok(Zeroizing::new("typed-passphrase-12".to_owned()))
        })
        .expect("fallback unlock");
        assert!(outcome.already_unlocked);
        assert_eq!(*prompts.lock().expect("prompts"), 1);
        assert_eq!(
            ops_of(&transport.requests()),
            vec!["begin_unlock", "store_identity", "begin_unlock"]
        );
    }
}
