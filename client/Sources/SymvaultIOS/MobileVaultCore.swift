import Foundation
import SymvaultFFI

/// iOS vault core. Talks to the Rust `symvault-ffi` core (`SymvaultFFI`, a
/// narrow C ABI over the former gomobile `pkg/mobilebind` operations;
/// ADR 0031) instead of shelling out to the `symvault` binary, because iOS
/// cannot spawn subprocesses. All payloads cross the FFI boundary as JSON
/// strings per ADR 0006 D2.
///
/// ABI v2 exposes structural metadata separately from a single approved value.
public enum MobileVaultCoreError: Error, LocalizedError, Sendable {
    case frameworkError(String)
    case invalidResponse

    public var errorDescription: String? {
        switch self {
        case .frameworkError(let msg): return msg
        case .invalidResponse: return L("The vault core returned an invalid response.")
        }
    }
}

public struct MobileVaultEntry: Decodable, Sendable, Identifiable, Hashable {
    public struct Field: Decodable, Sendable, Hashable, Identifiable {
        public var id: String { name }
        public let name: String
        public let kind: String
        public let revealable: Bool
    }

    public var id: String { path }
    public var title: String { path.split(separator: "/").last.map(String.init) ?? path }
    public let path: String
    public let version: String
    public let fieldCount: Int
    public let fields: [Field]

    enum CodingKeys: String, CodingKey {
        case path, version, fields
        case fieldCount = "field_count"
    }
}

public struct MobileVaultCore: Sendable {
    public let vaultDirectory: URL
    /// Where the core's D1 pre-migration backup goes; `nil` means
    /// `MobileVaultBackup.defaultDirectory()` (Application Support, excluded
    /// from iCloud backup).
    public let backupDirectory: URL?

    public init(vaultDirectory: URL, backupDirectory: URL? = nil) {
        self.vaultDirectory = vaultDirectory
        self.backupDirectory = backupDirectory
    }

    /// Runs one core call and reports every failure as `.frameworkError` with
    /// the core's text, the surface callers saw from the gomobile `NSError`
    /// (`localizedDescription` was the Go error text; the Rust core returns the
    /// same text, `SymvaultFFIError.go`). Contained panics and unusable
    /// arguments are reported the same way.
    private func core<T>(_ body: () throws -> T) throws -> T {
        do {
            return try body()
        } catch let error as SymvaultFFIError {
            throw MobileVaultCoreError.frameworkError(error.description)
        }
    }

    /// A core call that opens or writes the vault: first points the Rust core
    /// at the backup-excluded directory (the data-safety gate may back up a
    /// Go-created vault before its first write), then runs `body`. When the
    /// directory cannot be prepared the call fails and nothing touches the
    /// vault.
    private func vaultCore<T>(_ body: () throws -> T) throws -> T {
        try core { try withVaultBackup(body) }
    }

    private func withVaultBackup<T>(_ body: () throws -> T) throws -> T {
        let directory = try backupDirectory ?? MobileVaultBackup.defaultDirectory()
        try MobileVaultBackup.prepare(directory)
        return try SymvaultFFI.withBackupDirectory(directory.standardizedFileURL.path, body)
    }

    public func generateIdentity() throws -> String {
        try core { try SymvaultFFI.generateIdentity() }
    }

    public func publicKey(for identity: String) throws -> String {
        try core { try SymvaultFFI.identityPublicKey(identity: identity) }
    }

    /// The Go function could not fail and the signature is non-throwing; a
    /// boundary failure (not reachable for valid UTF-8 input) yields an empty
    /// fingerprint rather than a crash.
    public func fingerprint(of pubkey: String) -> String {
        (try? SymvaultFFI.publicKeyFingerprint(pubkey: pubkey)) ?? ""
    }

    public func initVault(passphrase: String) throws {
        try vaultCore { try SymvaultFFI.initVault(vaultDir: vaultDirectory.path, passphrase: passphrase) }
    }

    public func listEntries(prefix: String = "", identity: String) throws -> [String] {
        let json = try vaultCore {
            try SymvaultFFI.listEntriesJSON(
                vaultDir: vaultDirectory.path, prefix: prefix, identity: identity)
        }
        guard let data = json.data(using: .utf8) else {
            throw MobileVaultCoreError.invalidResponse
        }
        return try JSONDecoder().decode([String].self, from: data)
    }

    func metadata(entryPath: String, identity: String) throws -> MobileVaultEntry {
        let json = try approvalBoundary {
            try withVaultBackup {
                try SymvaultFFI.entryMetadataJSON(vaultDir: vaultDirectory.path, entryPath: entryPath, identity: identity)
            }
        }
        let metadata = try decode(MobileVaultEntry.self, json)
        guard metadata.path == entryPath else { throw MobileVaultCoreError.invalidResponse }
        return metadata
    }

    func readValue(entry: MobileVaultEntry, field: String, identity: String) throws -> ApprovedVaultValue {
        let json = try approvalBoundary {
            try withVaultBackup {
                try SymvaultFFI.readValueJSON(vaultDir: vaultDirectory.path, entryPath: entry.path,
                                              field: field, expectVersion: entry.version, identity: identity)
            }
        }
        return try decode(ApprovedVaultValue.self, json)
    }

    struct Listing: Sendable {
        let entries: [MobileVaultEntry]
        let unavailableCount: Int

        var warning: String? {
            unavailableCount > 0
                ? L("Some entries could not be opened. Check that they are shared with this iPhone, then refresh.")
                : nil
        }
    }

    func listMetadata(identity: String) throws -> Listing {
        var entries: [MobileVaultEntry] = []
        var unavailableCount = 0
        for path in try listEntries(identity: identity) {
            do { entries.append(try metadata(entryPath: path, identity: identity)) }
            catch let error as VaultApprovalError where error.code == "entry_changed" || error.code == "vault_unavailable" {
                // F15 may enumerate a path whose ciphertext disappeared or is
                // not shared with this key. Do not hide all the readable rows.
                unavailableCount += 1
            }
        }
        return Listing(entries: entries, unavailableCount: unavailableCount)
    }

    private func decode<T: Decodable>(_ type: T.Type, _ json: String) throws -> T {
        // Do not expose a decoder's context containing an untrusted payload.
        do { return try JSONDecoder().decode(type, from: Data(json.utf8)) }
        catch { throw MobileVaultCoreError.invalidResponse }
    }

    private func approvalBoundary(_ body: () throws -> String) throws -> String {
        do { return try body() }
        catch let SymvaultFFIError.go(json) { throw try decode(VaultApprovalError.self, json) }
        catch { throw MobileVaultCoreError.invalidResponse }
    }

    public func verifyManifest(identity: String) throws -> Bool {
        try vaultCore {
            try SymvaultFFI.verifyManifestIntegrity(
                vaultDir: vaultDirectory.path, identity: identity)
        }
    }


}
