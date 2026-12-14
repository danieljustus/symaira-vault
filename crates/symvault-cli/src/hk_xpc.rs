//! Decision D: the CLI's production XPC client selection. A debug binary
//! never launches or contacts the helper; a release macOS binary talks to the
//! Mach service through the typed protocol v1 client in `symvault-hk`.
//!
//! Issue #1648: the same selection now answers whether a helper session is
//! reachable at all, so `hardened_session` can decide between the helper and
//! the shipping path without a second, divergent condition.

use std::path::Path;

use crate::hardened_session::HelperSession;

/// The helper session of this binary, or `None` when no helper can be reached.
///
/// A release macOS binary always returns the Mach-service client. A debug
/// binary returns a double only when a test asked for one through
/// `SYMVAULT_HK2B_SESSION`, and that double never launches, contacts or
/// registers anything (decision D, issue #1646: no new release-side seams).
#[cfg(all(target_os = "macos", not(debug_assertions)))]
pub(crate) fn session() -> Option<Box<dyn HelperSession>> {
    use symvault_hk::{MachTransport, XpcClient};
    Some(Box::new(XpcClient::new(MachTransport)))
}

#[cfg(all(target_os = "macos", debug_assertions))]
pub(crate) fn session() -> Option<Box<dyn HelperSession>> {
    Some(Box::new(SeamSession {
        mode: debug_session_seam()?,
    }))
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn session() -> Option<Box<dyn HelperSession>> {
    None
}

/// Whether a helper session is reachable from this binary. The single source
/// of truth for [`crate::hardened_session::helper_platform`].
#[must_use]
pub(crate) fn session_available() -> bool {
    session().is_some()
}

/// Ends every helper session of `vault` (§4.2.2: `symvault lock`, rotation R1).
/// No build without a reachable helper contacts anything.
///
/// Issue #1690: the helper's answer is returned instead of discarded, so a
/// cached identity cannot outlive `lock` or a rotation without a signal. The
/// caller decides whether that is a warning (rotation) or a failed command
/// (`symvault lock`).
pub(crate) fn lock_sessions(vault: &Path) -> symvault_hk::HkResult<()> {
    lock_sessions_with(session().as_deref(), vault)
}

/// Pure form of [`lock_sessions`], so a test can inject a helper that fails
/// without an environment seam or a live launchd.
fn lock_sessions_with(
    session: Option<&dyn HelperSession>,
    vault: &Path,
) -> symvault_hk::HkResult<()> {
    match session {
        Some(session) => session.lock(vault),
        None => Ok(()),
    }
}

/// The one wording of a failed session end (issue #1690), shared by every
/// caller that cannot fail its own command. `what` names the session holder,
/// for example "the helper session" or "the cached CLI session".
#[must_use]
pub(crate) fn session_end_warning(what: &str, reason: &str) -> String {
    format!(
        "Warning: could not end {what}: {reason}; an identity cached before this point may still be live"
    )
}

/// Prints [`session_end_warning`] to stderr. Used where the caller's interface
/// reports no status (`SessionTerminator`), so silence would be the only
/// alternative signal.
pub(crate) fn warn_session_end_failure(what: &str, reason: &str) {
    use std::io::Write;
    let _ = writeln!(std::io::stderr(), "{}", session_end_warning(what, reason));
}

/// N-I1: bootstrap/repair use the typed probe. A missing class or service maps
/// to `KeychainHardeningUnavailable` and fails closed.
#[cfg(all(target_os = "macos", not(debug_assertions)))]
pub(crate) fn require_helper_registered() -> symvault_hk::HkResult<bool> {
    symvault_hk::require_registered(&symvault_hk::SystemHelperRegistration)
}

#[cfg(all(target_os = "macos", debug_assertions))]
pub(crate) fn helper_registered() -> bool {
    std::env::var("SYMVAULT_HK2B_HELPER").as_deref() == Ok("memory")
}

// Kept so the shared migration input type-checks off macOS, where nothing
// constructs it.
#[cfg(not(target_os = "macos"))]
#[allow(dead_code)]
pub(crate) fn helper_registered() -> bool {
    false
}

/// Values of `SYMVAULT_HK2B_SESSION` a debug build understands. A release
/// build compiles this whole block out.
#[cfg(all(target_os = "macos", debug_assertions))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DebugSessionSeam {
    /// `memory`: `begin_unlock` always grants and `identity` answers from
    /// `identity.age`, decrypted with `SYMVAULT_HK2B_SESSION_PASSPHRASE`.
    Memory,
    /// `locked`: every session request answers `locked`; nothing prompts.
    Locked,
    /// `unreachable`: the helper is registered but not loaded, so no process
    /// answers and every request fails with the transport's `io` (#1654).
    Unreachable,
}

/// Debug-only way to end a seam session without restarting the process
/// (issue #1649): `lock` creates the file this variable names and `identity`
/// answers `locked` while it exists. A real helper ends its session the same
/// way — the copied identity is gone and nothing prompts until the next
/// `begin_unlock`.
#[cfg(all(target_os = "macos", debug_assertions))]
const SESSION_LOCK_VAR: &str = "SYMVAULT_HK2B_SESSION_LOCK";

/// The debug-only session seam (decision D). `None` keeps the shipping path.
#[cfg(all(target_os = "macos", debug_assertions))]
#[must_use]
pub(crate) fn debug_session_seam() -> Option<DebugSessionSeam> {
    match std::env::var("SYMVAULT_HK2B_SESSION").ok()?.as_str() {
        "memory" => Some(DebugSessionSeam::Memory),
        "locked" => Some(DebugSessionSeam::Locked),
        "unreachable" => Some(DebugSessionSeam::Unreachable),
        _ => None,
    }
}

/// Debug-only stand-in for the helper session. It answers with the vault's own
/// `identity.age` (the presence slot is a typed passphrase in the test) and
/// records every operation, so a process test can count presence prompts.
/// It is never compiled into a release binary.
#[cfg(all(target_os = "macos", debug_assertions))]
struct SeamSession {
    mode: DebugSessionSeam,
}

#[cfg(all(target_os = "macos", debug_assertions))]
impl SeamSession {
    fn record(&self, operation: &str, vault: &Path) {
        let Ok(path) = std::env::var("SYMVAULT_HK2B_SESSION_LOG") else {
            return;
        };
        use std::io::Write;
        if let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
        {
            let _ = writeln!(file, "{operation} {}", vault.display());
        }
    }

    /// A registered helper that is not loaded: no process answers, so the real
    /// transport reports `io` and every operation fails closed the same way.
    fn unreachable(&self) -> bool {
        self.mode == DebugSessionSeam::Unreachable
    }

    /// The seam session was ended by a `lock` in this or another process.
    fn session_ended(&self) -> bool {
        std::env::var(SESSION_LOCK_VAR)
            .ok()
            .is_some_and(|path| Path::new(&path).exists())
    }
}

#[cfg(all(target_os = "macos", debug_assertions))]
impl HelperSession for SeamSession {
    fn begin_unlock(
        &self,
        vault: &Path,
    ) -> symvault_hk::HkResult<crate::hardened_session::UnlockOutcome> {
        self.record("begin_unlock", vault);
        if self.unreachable() {
            return Err(symvault_hk::HkError::new(symvault_hk::Code::Io));
        }
        match self.mode {
            DebugSessionSeam::Locked => Err(symvault_hk::HkError::new(symvault_hk::Code::Locked)),
            _ => {
                // A granted presence sheet starts a fresh session: the marker a
                // previous `lock` left is no longer the session's state.
                if let Ok(path) = std::env::var(SESSION_LOCK_VAR) {
                    let _ = std::fs::remove_file(path);
                }
                Ok(crate::hardened_session::UnlockOutcome {
                    already_unlocked: false,
                    expires_in_s: crate::hardened_session::SESSION_TTL.as_secs(),
                    idle_lock: crate::hardened_session::IDLE_LOCK.to_owned(),
                })
            }
        }
    }

    fn identity(&self, vault: &Path) -> symvault_hk::HkResult<zeroize::Zeroizing<Vec<u8>>> {
        self.record("identity", vault);
        if self.unreachable() {
            return Err(symvault_hk::HkError::new(symvault_hk::Code::Io));
        }
        if self.mode == DebugSessionSeam::Locked || self.session_ended() {
            return Err(symvault_hk::HkError::new(symvault_hk::Code::Locked));
        }
        use symvault_hk::IdentityCrypto;
        let passphrase = std::env::var("SYMVAULT_HK2B_SESSION_PASSPHRASE")
            .map_err(|_| symvault_hk::HkError::new(symvault_hk::Code::Locked))?;
        let ciphertext = std::fs::read(vault.join("identity.age"))
            .map_err(|_| symvault_hk::HkError::new(symvault_hk::Code::Io))?;
        let crypto = symvault_hk::AgeCrypto::shipping();
        let identity = crypto.decrypt(
            &ciphertext,
            &zeroize::Zeroizing::new(passphrase.into_bytes()),
        )?;
        Ok(zeroize::Zeroizing::new(identity))
    }

    fn store_identity(&self, vault: &Path, _identity: &[u8]) -> symvault_hk::HkResult<()> {
        self.record("store_identity", vault);
        if self.unreachable() {
            return Err(symvault_hk::HkError::new(symvault_hk::Code::Io));
        }
        if self.mode == DebugSessionSeam::Locked {
            return Err(symvault_hk::HkError::new(symvault_hk::Code::Locked));
        }
        Ok(())
    }

    fn lock(&self, vault: &Path) -> symvault_hk::HkResult<()> {
        self.record("lock", vault);
        if self.unreachable() {
            return Err(symvault_hk::HkError::new(symvault_hk::Code::Io));
        }
        // A real helper drops the copied identity here; the seam records the
        // end of the session so a served process sees it without a restart.
        if let Ok(path) = std::env::var(SESSION_LOCK_VAR) {
            let _ = std::fs::write(path, b"locked\n");
        }
        Ok(())
    }

    fn status(&self, vault: &Path) -> symvault_hk::HkResult<crate::hardened_session::HelperStatus> {
        self.record("status", vault);
        if self.unreachable() {
            return Err(symvault_hk::HkError::new(symvault_hk::Code::Io));
        }
        // The seam knows the two states a real helper reports: a live session
        // (the fixed maximum, never extended) and no session at all. `status`
        // never prompts, so a `locked` seam answers locked instead of failing.
        let locked = self.mode == DebugSessionSeam::Locked || self.session_ended();
        Ok(crate::hardened_session::HelperStatus {
            unlocked: !locked,
            expires_in_s: if locked {
                0
            } else {
                crate::hardened_session::SESSION_TTL.as_secs()
            },
        })
    }
}

/// Pure init decision. The agent vault (§4.4.5a B0) has no helper dependency;
/// every other kind needs a registered helper, not merely a resolvable probe.
/// `Ok(false)` and an `Err` both refuse and name the one explicit repair path.
/// This function never registers anything and never touches launchd itself.
#[cfg(any(test, all(target_os = "macos", not(debug_assertions))))]
pub(crate) const INIT_HELPER_REPAIR: &str =
    "run 'symvault helper register' once from the signed cask and approve it in System Settings";

#[cfg(any(test, all(target_os = "macos", not(debug_assertions))))]
pub(crate) fn check_init_helper_registration(
    probe: &dyn symvault_hk::HelperRegistration,
    kind: symvault_hk::VaultKind,
) -> Result<(), String> {
    if kind == symvault_hk::VaultKind::Agent {
        return Ok(());
    }
    match symvault_hk::require_registered(probe) {
        Ok(true) => Ok(()),
        Ok(false) => Err(format!("helper is not registered; {INIT_HELPER_REPAIR}")),
        Err(error) => Err(format!("{}; {INIT_HELPER_REPAIR}", error.reason())),
    }
}

#[cfg(all(test, debug_assertions))]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use symvault_hk::{
        Code, FakeHelperRegistration, HelperRegistration, HelperStatus, HkError, HkResult,
        VaultKind,
    };

    /// Test-only probe that can fail a lookup and counts every contact; no
    /// launchd, SMAppService or keychain is involved.
    struct CountingProbe {
        status: HelperStatus,
        fails: bool,
        calls: AtomicUsize,
    }

    impl CountingProbe {
        fn failing() -> Self {
            Self {
                status: HelperStatus::NotFound,
                fails: true,
                calls: AtomicUsize::new(0),
            }
        }

        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    impl HelperRegistration for CountingProbe {
        fn status(&self) -> HelperStatus {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.status
        }

        fn try_status(&self) -> HkResult<HelperStatus> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.fails {
                Err(HkError::new(Code::KeychainHardeningUnavailable))
            } else {
                Ok(self.status)
            }
        }
    }

    #[test]
    fn an_enabled_helper_proceeds() {
        let probe = FakeHelperRegistration::new(HelperStatus::Enabled);
        assert_eq!(
            check_init_helper_registration(&probe, VaultKind::Main),
            Ok(())
        );
    }

    #[test]
    fn every_non_enabled_answer_refuses_with_the_repair_text() {
        for status in [
            HelperStatus::NotRegistered,
            HelperStatus::RequiresApproval,
            HelperStatus::NotFound,
        ] {
            let probe = FakeHelperRegistration::new(status);
            let error = check_init_helper_registration(&probe, VaultKind::Main)
                .expect_err("only enabled is registered");
            assert!(error.contains("symvault helper register"), "{error}");
            assert!(error.contains(INIT_HELPER_REPAIR), "{error}");
        }
    }

    #[test]
    fn a_lookup_error_refuses_and_keeps_the_typed_reason() {
        let probe = CountingProbe::failing();
        let error = check_init_helper_registration(&probe, VaultKind::Main)
            .expect_err("a lookup failure must not create a vault");
        assert!(error.contains("keychain_hardening_unavailable"), "{error}");
        assert!(error.contains(INIT_HELPER_REPAIR), "{error}");
        assert_eq!(probe.calls(), 1);
    }

    #[test]
    fn an_agent_vault_proceeds_without_contacting_the_probe() {
        let probe = CountingProbe::failing();
        assert_eq!(
            check_init_helper_registration(&probe, VaultKind::Agent),
            Ok(())
        );
        assert_eq!(probe.calls(), 0);
    }

    /// Decision D: without the explicit test seam this binary reports no
    /// reachable helper, so no code path on a debug build can silently switch
    /// a vault onto the helper.
    #[test]
    fn a_debug_build_without_the_seam_has_no_helper_session() {
        // The test harness runs with the environment it was started with; an
        // inherited seam would defeat the assertion.
        assert!(std::env::var("SYMVAULT_HK2B_SESSION").is_err());
        assert!(!session_available());
        assert!(session().is_none());
        // `lock` stays a no-op instead of contacting launchd.
        lock_sessions(Path::new("/nonexistent-vault")).expect("no helper, nothing to end");
    }

    /// Issue #1690: a helper whose `lock` fails must answer with the failure.
    /// A discarded error would let the CLI report a locked vault whose helper
    /// still holds the copied identity.
    #[test]
    fn a_failing_helper_lock_is_returned() {
        struct FailingLock;
        impl HelperSession for FailingLock {
            fn begin_unlock(
                &self,
                _: &Path,
            ) -> symvault_hk::HkResult<crate::hardened_session::UnlockOutcome> {
                Err(HkError::new(Code::Io))
            }
            fn identity(&self, _: &Path) -> symvault_hk::HkResult<zeroize::Zeroizing<Vec<u8>>> {
                Err(HkError::new(Code::Io))
            }
            fn store_identity(&self, _: &Path, _: &[u8]) -> symvault_hk::HkResult<()> {
                Err(HkError::new(Code::Io))
            }
            fn lock(&self, _: &Path) -> symvault_hk::HkResult<()> {
                Err(HkError::new(Code::Io))
            }
            fn status(
                &self,
                _: &Path,
            ) -> symvault_hk::HkResult<crate::hardened_session::HelperStatus> {
                Err(HkError::new(Code::Io))
            }
        }

        let session = FailingLock;
        let error = lock_sessions_with(Some(&session), Path::new("/vault"))
            .expect_err("a failed helper lock must not read as success");
        assert_eq!(error.code(), Code::Io);
        // A build without a helper keeps the no-op answer.
        assert!(lock_sessions_with(None, Path::new("/vault")).is_ok());
    }
}
