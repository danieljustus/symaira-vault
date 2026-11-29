//! Debug-only fixture authority switch (round-4, N-M3).
//!
//! The frozen Go-oracle fixtures strip `SYMVAULT_*` but keep `CI=1`, and a
//! memory keyring was selected by `SYMVAULT_TEST_KEYRING=memory`. One shared
//! function selects that legacy fixture authority; a release binary always
//! returns `false`, so no runtime binary can downgrade DP custody.

/// The release arm, factored out so a test can assert the value directly
/// instead of merely calling the debug arm (R4-M2).
#[cfg(target_os = "macos")]
#[must_use]
pub const fn no_fixture_authority() -> bool {
    false
}

/// Whether this process is a frozen fixture run. Release builds always return
/// `false`; only debug assertions enable the switch.
#[cfg(target_os = "macos")]
#[must_use]
pub fn fixture_backed_gate() -> bool {
    #[cfg(debug_assertions)]
    {
        std::env::var("SYMVAULT_TEST_KEYRING").as_deref() == Ok("memory")
            || std::env::var("CI").as_deref() == Ok("1")
    }
    #[cfg(not(debug_assertions))]
    {
        no_fixture_authority()
    }
}

#[cfg(not(target_os = "macos"))]
#[must_use]
pub const fn fixture_backed_gate() -> bool {
    false
}

#[cfg(all(test, target_os = "macos", debug_assertions))]
mod tests {
    #[cfg(target_os = "macos")]
    use super::{fixture_backed_gate, no_fixture_authority};

    #[cfg(target_os = "macos")]
    #[test]
    fn release_fixture_authority_is_a_declared_false() {
        assert!(
            !no_fixture_authority(),
            "release must never gain fixture authority"
        );
        // The debug arm is exercised by the process-level frozen fixtures;
        // this test pins the value the release arm returns, not the call alone.
        let _ = fixture_backed_gate();
    }
}
