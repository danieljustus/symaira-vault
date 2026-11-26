import Foundation

struct VaultApprovalError: Error, Equatable, LocalizedError, Decodable, Sendable {
    let code: String
    let reason: String

    var errorDescription: String? {
        switch code {
        case "approval_denied": return L("Approval was denied or cancelled.")
        case "approval_timeout": return L("Approval timed out.")
        case "approval_busy": return L("An approval is already in progress.")
        case "approval_unavailable": return L("Approval is unavailable on this device right now.")
        case "entry_changed": return L("This entry changed. Refresh it before trying again.")
        default: return L("The vault could not release this value.")
        }
    }

    static let busy = Self(code: "approval_busy", reason: "in_flight")
    static let backgrounded = Self(code: "approval_denied", reason: "backgrounded")
}

struct ApprovedVaultValue: Decodable, Sendable {
    enum Method: String, Decodable, Sendable {
        case biometry
        case devicePassword = "device_password"

        var label: String {
            self == .biometry ? L("Approved with Face ID") : L("Approved with device passcode (weaker)")
        }
    }

    let path: String
    let field: String
    let version: String
    let value: String
    let approval: Method
}

/// Moves the blocking, core-owned approval onto a dedicated serial queue.
/// Reentrant callers get busy, not the next slot in a prompt queue.
actor VaultApprovalService {
    typealias Read = @Sendable (MobileVaultEntry, String, String) throws -> ApprovedVaultValue
    private let queue = DispatchQueue(label: "com.symaira.vault.value-approval", qos: .userInitiated)
    private let read: Read
    private var inFlight = false

    init(read: @escaping Read) { self.read = read }

    func approve(entry: MobileVaultEntry, field: String, identity: String) async throws -> ApprovedVaultValue {
        try Task.checkCancellation()
        guard !inFlight else { throw VaultApprovalError.busy }
        inFlight = true
        defer { inFlight = false }
        let read = self.read
        let result: ApprovedVaultValue = try await withCheckedThrowingContinuation { continuation in
            queue.async {
                assert(pthread_main_np() == 0)
                continuation.resume(with: Result { try read(entry, field, identity) })
            }
        }
        try Task.checkCancellation()
        guard result.path == entry.path, result.version == entry.version, result.field == field else {
            throw MobileVaultCoreError.invalidResponse
        }
        return result
    }
}
