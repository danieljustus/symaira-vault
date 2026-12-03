import Foundation
import XCTest

@testable import SymvaultFFI

/// docs/access-approval.md row 22 (§4.2.7): a release-grade staticlib in a host
/// without the Data Protection keychain group refuses to create a vault with
/// `keychain_hardening_unavailable` and leaves no vault file behind (ADR 0060
/// round 5, R4-I2 rollback). `make ffi-differential` runs this class alone
/// against the release-grade `ffi` profile with SYMVAULT_FFI_RELEASE_HOST=1;
/// the frozen-fixture replay links the `ffi-replay` profile, whose debug
/// assertions carry the Rust replay's fixture seams, and skips it. The target
/// also exports SYMVAULT_TEST_KEYRING=memory (and CI=1 under port-contract):
/// a release build must ignore both, so this test proves neither downgrades it.
final class ReleaseHostTests: XCTestCase {
    func testInitWithoutTheDataProtectionGroupIsRefusedAndRolledBack() throws {
        guard ProcessInfo.processInfo.environment["SYMVAULT_FFI_RELEASE_HOST"] == "1" else {
            throw XCTSkip("runs only against the release-grade ffi staticlib (make ffi-differential)")
        }
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("symvault-release-host-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let vault = root.appendingPathComponent("vault")

        XCTAssertThrowsError(try SymvaultFFI.initVault(vaultDir: vault.path, passphrase: "correct horse")) { error in
            XCTAssertEqual(error as? SymvaultFFIError, .go("keychain_hardening_unavailable"))
        }
        let left = (try? FileManager.default.contentsOfDirectory(atPath: vault.path)) ?? []
        XCTAssertEqual(left, [], "a refused init must not leave vault files")
    }
}
