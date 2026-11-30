//! Decision D: the CLI's production XPC client selection. A debug binary
//! never launches or contacts the helper; a release macOS binary talks to the
//! Mach service through the typed protocol v1 client in `symvault-hk`.

use std::path::Path;

#[cfg(all(target_os = "macos", not(debug_assertions)))]
pub(crate) fn lock_sessions(vault: &Path) {
    use symvault_hk::{MachTransport, XpcClient};
    let client = XpcClient::new(MachTransport);
    let _ = client.lock(vault);
}

#[cfg(not(all(target_os = "macos", not(debug_assertions))))]
pub(crate) fn lock_sessions(vault: &Path) {
    let _ = vault;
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

#[cfg(not(target_os = "macos"))]
pub(crate) fn helper_registered() -> bool {
    false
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
}
