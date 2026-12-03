import Foundation

/// Whether the linked SymvaultFFI slice runs the iOS vault path.
///
/// The macOS slice of the release-grade `ffi` staticlib bootstraps and admits the
/// hardened keychain (ADR 0060 round 5, `crates/symvault-ffi/src/vault.rs`). An
/// unsigned `swift test` host has no Data Protection keychain group, so creating a
/// vault is refused with `keychain_hardening_unavailable` and a hand-built pre-HK
/// fixture vault with `hardening_migration_required` (docs/access-approval.md
/// row 22). iOS has no hardened-keychain bootstrap: the vault tests that need it run
/// in the iOS Simulator and on device (ADR 0051). On a macOS host they are reported
/// as skipped, and MobileVaultCoreTests asserts the macOS refusal instead.
let ffiRunsTheIOSVaultPath: Bool = {
    #if os(iOS)
    return true
    #else
    return false
    #endif
}()

let iOSVaultPathOnly =
    "iOS vault path: the macOS release slice refuses vault creation and pre-HK vaults on an unsigned host (ADR 0060 round 5)"
