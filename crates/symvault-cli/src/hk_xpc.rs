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

/// `helper_registered` comes from SMAppService in a release build. The debug
/// override is an explicit in-process fixture answer, never a registration.
#[cfg(all(target_os = "macos", not(debug_assertions)))]
pub(crate) fn helper_registered() -> bool {
    symvault_hk::system_helper_registered()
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
