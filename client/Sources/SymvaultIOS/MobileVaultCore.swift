import Foundation
import SymvaultFFI

/// iOS vault core. Talks to the Rust `symvault-ffi` core (`SymvaultFFI`, a
/// narrow C ABI over the former gomobile `pkg/mobilebind` operations;
/// ADR 0031) instead of shelling out to the `symvault` binary, because iOS
/// cannot spawn subprocesses. All payloads cross the FFI boundary as JSON
/// strings per ADR 0006 D2.
///
/// ABI v2 (Symaira Vault design §7.5.1) removed the whole-entry read and the
/// identity export, so this layer no longer unlocks the vault or reads field
/// values: it lists paths and writes entries. Per-value reads arrive with the
/// `symvault_read_value_json` export in slice S6b.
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

public struct MobileVaultEntry: Sendable, Identifiable, Hashable {
    public let id: String
    public let path: String
    public let fields: [String: String]
    public let metadata: [String: String]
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
        try core {
            let directory = try backupDirectory ?? MobileVaultBackup.defaultDirectory()
            try MobileVaultBackup.prepare(directory)
            return try SymvaultFFI.withBackupDirectory(directory.standardizedFileURL.path, body)
        }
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

    public func verifyManifest(identity: String) throws -> Bool {
        try vaultCore {
            try SymvaultFFI.verifyManifestIntegrity(
                vaultDir: vaultDirectory.path, identity: identity)
        }
    }


}
