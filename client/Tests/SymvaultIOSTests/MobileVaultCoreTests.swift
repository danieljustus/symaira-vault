import SymvaultFFI
import XCTest

@testable import SymvaultIOS

/// Runs `MobileVaultCore` against the real Rust core (`SymvaultFFI`), the
/// code the iOS app ships. Uses a throwaway vault directory per test.
final class MobileVaultCoreTests: XCTestCase {
    private var directory: URL!

    override func setUpWithError() throws {
        directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("MobileVaultCoreTests-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        // The core's backup directory is process-wide state.
        try? SymvaultFFI.setBackupDir("")
        try? FileManager.default.removeItem(at: directory)
    }

    /// Keeps every test's D1 backups inside its own throwaway directory.
    private var backups: URL { directory.appendingPathComponent("backups") }

    private func isExcludedFromBackup(_ url: URL) throws -> Bool {
        try url.resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup ?? false
    }

    /// The host sets the backup directory (created `0700`, excluded from
    /// iCloud backup) before the core opens or writes the vault, and the Rust
    /// gate then really writes its pre-migration backup there.
    func testBackupDirectoryIsExcludedFromBackupAndUsedByTheDataSafetyGate() throws {
        try XCTSkipUnless(ffiRunsTheIOSVaultPath, iOSVaultPathOnly)
        let vault = directory.appendingPathComponent("vault")
        let chosen = backups.appendingPathComponent("nested")
        let core = MobileVaultCore(vaultDirectory: vault, backupDirectory: chosen)
        XCTAssertFalse(FileManager.default.fileExists(atPath: chosen.path))
        try core.initVault(passphrase: "correct horse")

        var isDirectory: ObjCBool = false
        XCTAssertTrue(FileManager.default.fileExists(atPath: chosen.path, isDirectory: &isDirectory))
        XCTAssertTrue(isDirectory.boolValue)
        XCTAssertTrue(try isExcludedFromBackup(chosen))
        let attributes = try FileManager.default.attributesOfItem(atPath: chosen.path)
        XCTAssertEqual((attributes[.posixPermissions] as? NSNumber)?.intValue, 0o700)

        // Turn the vault into one a Go build created (no Rust marker), then
        // let the app's next write go through the directory. The library no
        // longer exports the vault identity (design §7.5.1), so the write uses
        // a fresh identity: it encrypts to the recipient registry.
        let identity = try core.generateIdentity()
        try FileManager.default.removeItem(at: vault.appendingPathComponent(".symvault-rust"))
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: chosen.path), [])
        try SymvaultFFI.withBackupDirectory(chosen.path) {
            try SymvaultFFI.writeEntryJSON(
                vaultDir: vault.path, entryPath: "site/example",
                entryJSON: #"{"data":{"user":"alice"}}"#, identity: identity)
        }

        let archives = try FileManager.default.contentsOfDirectory(atPath: chosen.path)
        XCTAssertEqual(archives.count, 1, "\(archives)")
        XCTAssertTrue(archives[0].hasPrefix("pre-rust-") && archives[0].hasSuffix(".tar.gz"), "\(archives)")
        XCTAssertTrue(
            FileManager.default.fileExists(atPath: vault.appendingPathComponent(".symvault-rust").path))
    }

    /// With no explicit directory the backup goes to Application Support (never
    /// Caches, which the system purges), under the app's own name.
    func testExistingBackupDirectoryIsMadePrivateAndSymlinkIsRefused() throws {
        try FileManager.default.createDirectory(at: backups, withIntermediateDirectories: true)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: backups.path)
        try MobileVaultBackup.prepare(backups)
        let attrs = try FileManager.default.attributesOfItem(atPath: backups.path)
        XCTAssertEqual((attrs[.posixPermissions] as? NSNumber)?.intValue, 0o700)
        let link = directory.appendingPathComponent("link")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: backups)
        XCTAssertThrowsError(try MobileVaultBackup.prepare(link))
    }

    func testDefaultBackupDirectoryIsApplicationSupportNotCaches() throws {
        let url = try MobileVaultBackup.defaultDirectory()
        let support = try FileManager.default.url(
            for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: false)
        XCTAssertEqual(url.deletingLastPathComponent().standardizedFileURL, support.standardizedFileURL)
        XCTAssertEqual(url.lastPathComponent, "symaira-vault-backups")
        XCTAssertFalse(url.path.contains("/Caches/"))
    }

    /// An unusable backup directory stops the call before the core touches the
    /// vault: no half-protected write.
    func testUnusableBackupDirectoryFailsTheCallBeforeTheVaultIsTouched() throws {
        let blocker = directory.appendingPathComponent("not-a-directory")
        try Data("x".utf8).write(to: blocker)
        let vault = directory.appendingPathComponent("vault")
        let core = MobileVaultCore(
            vaultDirectory: vault, backupDirectory: blocker.appendingPathComponent("backups"))
        XCTAssertThrowsError(try core.initVault(passphrase: "correct horse"))
        XCTAssertFalse(FileManager.default.fileExists(atPath: vault.path))
    }

    func testIdentityKeyAndFingerprint() throws {
        let core = MobileVaultCore(vaultDirectory: directory, backupDirectory: backups)
        let identity = try core.generateIdentity()
        XCTAssertTrue(identity.hasPrefix("AGE-SECRET-KEY-1"))
        let pub = try core.publicKey(for: identity)
        XCTAssertTrue(pub.hasPrefix("age1"))
        XCTAssertFalse(core.fingerprint(of: pub).isEmpty)
        XCTAssertEqual(core.fingerprint(of: pub), core.fingerprint(of: pub))
    }

    /// ABI v2 (design §7.5.1) removed the whole-entry read and the identity
    /// export; the app lists paths and writes entries. Field values are read
    /// one per approval through `symvault_read_value_json` in slice S6b.
    func testInitWriteListVerify() throws {
        try XCTSkipUnless(ffiRunsTheIOSVaultPath, iOSVaultPathOnly)
        let vault = directory.appendingPathComponent("vault")
        let core = MobileVaultCore(vaultDirectory: vault, backupDirectory: backups)
        try core.initVault(passphrase: "correct horse")
        let identity = try core.generateIdentity()
        XCTAssertTrue(identity.hasPrefix("AGE-SECRET-KEY-1"))
        let recipient = try core.publicKey(for: identity)
        try Data((recipient + "\n").utf8).write(to: vault.appendingPathComponent("recipients.txt"))

        try SymvaultFFI.writeEntryJSON(
            vaultDir: vault.path, entryPath: "site/example",
            entryJSON: #"{"data":{"user":"alice"}}"#, identity: identity)

        XCTAssertEqual(try core.listEntries(identity: identity), ["site/example"])
        XCTAssertEqual(try core.listEntries(prefix: "other", identity: identity), [])
        XCTAssertTrue(try core.verifyManifest(identity: identity))
    }

    /// Failures keep the surface callers saw from the gomobile `NSError`: a
    /// `.frameworkError` whose text (also `localizedDescription`) is the core's.
    func testErrorsSurfaceAsFrameworkErrorWithCoreText() throws {
        try XCTSkipUnless(ffiRunsTheIOSVaultPath, iOSVaultPathOnly)
        let vault = directory.appendingPathComponent("vault")
        let core = MobileVaultCore(vaultDirectory: vault, backupDirectory: backups)
        try core.initVault(passphrase: "right")

        XCTAssertThrowsError(try core.publicKey(for: "not an identity")) { error in
            guard case MobileVaultCoreError.frameworkError(let text) = error else {
                return XCTFail("expected frameworkError, got \(error)")
            }
            XCTAssertFalse(text.isEmpty)
        }
    }

    /// macOS host: the release slice refuses to create a vault without the DP group
    /// (ADR 0060 round 5, access-approval.md row 22), keeps the `.frameworkError`
    /// surface with the core's text and leaves no vault file behind.
    func testMacOSReleaseSliceRefusesVaultCreationOnAnUnsignedHost() throws {
        try XCTSkipIf(ffiRunsTheIOSVaultPath, "macOS release slice only")
        let vault = directory.appendingPathComponent("vault")
        let core = MobileVaultCore(vaultDirectory: vault, backupDirectory: backups)
        XCTAssertThrowsError(try core.initVault(passphrase: "correct horse")) { error in
            guard case MobileVaultCoreError.frameworkError(let text) = error else {
                return XCTFail("expected frameworkError, got \(error)")
            }
            XCTAssertEqual(text, "keychain_hardening_unavailable")
        }
        let left = (try? FileManager.default.contentsOfDirectory(atPath: vault.path)) ?? []
        XCTAssertEqual(left, [], "a refused init must not leave vault files")
    }
}
