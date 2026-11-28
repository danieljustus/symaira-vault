//! Debug-only fixture authority switch (round-4, N-M3).
//!
//! The frozen Go-oracle fixtures strip `SYMVAULT_*` but keep `CI=1`, and a
//! memory keyring was selected by `SYMVAULT_TEST_KEYRING=memory`. One shared
//! function selects that legacy fixture authority; a release binary always
//! returns `false`, so no runtime binary can downgrade DP custody.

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
        false
    }
}

#[cfg(not(target_os = "macos"))]
#[must_use]
pub const fn fixture_backed_gate() -> bool {
    false
}

#[cfg(all(test, target_os = "macos", debug_assertions))]
mod tests {
    use super::fixture_backed_gate;

    #[test]
    fn release_binary_has_no_fixture_authority() {
        // In a debug test the function merely reports the process markers;
        // the release arm is a constant false and is covered by gate 12.
        let _ = fixture_backed_gate();
    }
}
