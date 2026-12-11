import Foundation
import LocalAuthentication
import Security
#if os(iOS)
import UIKit
#endif

enum IdentityMode: String, Sendable {
    case biometry, userPresence

    var flags: SecAccessControlCreateFlags {
        self == .biometry ? .biometryCurrentSet : .userPresence
    }

    var label: String {
        self == .biometry ? L("Face ID") : L("Device passcode (weaker)")
    }
}

enum IdentityAccount: String, CaseIterable, Sendable {
    case legacy = "masterIdentity"
    case first = "masterIdentity.1"
    case second = "masterIdentity.2"

    var slot: Int? {
        switch self { case .legacy: nil; case .first: 1; case .second: 2 }
    }

    var other: Self { self == .first ? .second : .first }
}

enum IdentityFailure: Error, LocalizedError, Equatable, Sendable {
    case unavailable, unreadable, busy, backgrounded, cancelled, timeout
    case needsBiometry, needsPasscode, duplicate, noSpareSlot, copyMismatch, conflict, pointerWrite
    case keychain(OSStatus)

    var code: String {
        switch self {
        case .unavailable, .needsBiometry, .needsPasscode: "approval_unavailable"
        case .unreadable: "identity_unreadable"
        case .busy: "approval_busy"
        case .backgrounded, .cancelled: "approval_denied"
        case .timeout: "identity_read_timeout"
        case .duplicate: "identity_duplicate"
        case .noSpareSlot: "identity_no_spare_slot"
        case .copyMismatch: "identity_copy_mismatch"
        case .conflict: "identity_conflict"
        case .pointerWrite: "identity_pointer_write"
        case .keychain: "identity_keychain_error"
        }
    }

    var reason: String {
        switch self { case .backgrounded: "backgrounded"; case .cancelled: "cancelled"; default: code }
    }

    var errorDescription: String? {
        switch self {
        case .needsBiometry: L("Set a device passcode and enrol Face ID to use this mode, or choose device passcode protection.")
        case .needsPasscode: L("Set a device passcode before enrolling this device.")
        case .unreadable: L("This device identity cannot be read. Try again or re-pair this device. The old item has not been deleted.")
        case .unavailable: L("The device identity is unavailable. Unlock this iPhone and try again.")
        case .busy: L("A device identity operation is already in progress.")
        case .backgrounded, .cancelled: L("The device identity read was cancelled.")
        case .timeout: L("The device identity read timed out.")
        case .noSpareSlot, .duplicate: L("No empty identity slot is available. Existing identities were kept.")
        case .copyMismatch: L("The replacement identity could not be verified. The previous identity was kept.")
        case .conflict: L("The legacy and active identities do not match. Both were kept.")
        case .pointerWrite: L("The active identity slot could not be recorded. The previous identity was kept.")
        case .keychain(let status): L("The device identity could not be accessed (%d).", Int(status))
        }
    }
}

/// A keychain item that exists. `mode` is nil when the item's access control
/// hides its attributes until the user authenticates.
struct ProbedIdentity: Equatable, Sendable {
    let mode: IdentityMode?
}

protocol IdentityKeychain: Sendable {
    func probe(_ account: IdentityAccount) throws -> ProbedIdentity?
    func read(_ account: IdentityAccount, context: LAContext) throws -> Data
    func add(_ account: IdentityAccount, data: Data, mode: IdentityMode, checkAvailability: Bool) throws
    func delete(_ account: IdentityAccount) throws
}

struct SystemIdentityKeychain: IdentityKeychain {
    let service: String

    init(service: String = "com.symaira.vault.deviceIdentity") { self.service = service }

    private func query(_ account: IdentityAccount) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: service,
         kSecAttrAccount as String: account.rawValue,
         kSecAttrSynchronizable as String: false]
    }

    func probe(_ account: IdentityAccount) throws -> ProbedIdentity? {
        var query = query(account)
        let context = LAContext()
        context.interactionNotAllowed = true
        defer { context.invalidate() }
        query[kSecUseAuthenticationContext as String] = context
        query[kSecReturnAttributes as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound { return nil }
        // An item behind Face ID or the passcode exists but answers a query
        // that may not prompt with errSecInteractionNotAllowed (#1737).
        if status == errSecInteractionNotAllowed { return ProbedIdentity(mode: nil) }
        guard status == errSecSuccess, let attributes = item as? [String: Any] else {
            // Permission failures do not prove an item is absent.
            throw IdentityFailure.keychain(status)
        }
        let label = attributes[kSecAttrLabel as String] as? String
        return ProbedIdentity(mode: label.flatMap(IdentityMode.init(rawValue:)) ?? .biometry)
    }

    func read(_ account: IdentityAccount, context: LAContext) throws -> Data {
        var query = query(account)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        query[kSecUseAuthenticationContext as String] = context
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecUserCanceled { throw IdentityFailure.cancelled }
        guard status == errSecSuccess, let data = item as? Data, !data.isEmpty else {
            throw IdentityFailure.unreadable
        }
        return data
    }

    func add(_ account: IdentityAccount, data: Data, mode: IdentityMode, checkAvailability: Bool) throws {
        if checkAvailability {
            let context = LAContext()
            defer { context.invalidate() }
            var error: NSError?
            let policy: LAPolicy = mode == .biometry ? .deviceOwnerAuthenticationWithBiometrics : .deviceOwnerAuthentication
            guard context.canEvaluatePolicy(policy, error: &error) else {
                throw mode == .biometry ? IdentityFailure.needsBiometry : IdentityFailure.needsPasscode
            }
        }
        guard let acl = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
                                                         mode.flags, nil) else {
            throw mode == .biometry ? IdentityFailure.needsBiometry : IdentityFailure.needsPasscode
        }
        var query = query(account)
        query[kSecAttrLabel as String] = mode.rawValue
        query[kSecAttrAccessControl as String] = acl
        query[kSecValueData as String] = data
        let status = SecItemAdd(query as CFDictionary, nil)
        if status == errSecDuplicateItem { throw IdentityFailure.duplicate }
        guard status == errSecSuccess else { throw IdentityFailure.keychain(status) }
    }

    func delete(_ account: IdentityAccount) throws {
        let status = SecItemDelete(query(account) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw IdentityFailure.keychain(status) }
    }
}

/// Keychain work is separate from core approval: no LAContext is shared.
enum DeviceIdentityStore {
    static let deadline: Duration = .seconds(60)
    typealias Sleep = @Sendable (Duration) async throws -> Void

    final class Reader: @unchecked Sendable {
        private let queue = DispatchQueue(label: "com.symaira.vault.identity-read", qos: .userInitiated)
        private let keychain: any IdentityKeychain
        private let sleep: Sleep
        private let active: @MainActor @Sendable () -> Bool
        private let lock = NSLock()
        private var pending: Attempt?
        private var observer: (any NSObjectProtocol)?

        init(keychain: any IdentityKeychain = SystemIdentityKeychain(),
             active: @escaping @MainActor @Sendable () -> Bool = {
                 #if os(iOS)
                 UIApplication.shared.applicationState == .active
                 #else
                 false
                 #endif
             },
             sleep: @escaping Sleep = { try await Task.sleep(for: $0) }) {
            self.keychain = keychain
            self.active = active
            self.sleep = sleep
            #if os(iOS)
            observer = NotificationCenter.default.addObserver(forName: UIApplication.didEnterBackgroundNotification,
                                                               object: nil, queue: .main) { [weak self] _ in
                self?.background()
            }
            #endif
        }

        deinit { if let observer { NotificationCenter.default.removeObserver(observer) } }

        func background() { lock.withLock { pending }?.cancel(.backgrounded) }

        @MainActor
        func read(_ account: IdentityAccount) async throws -> Data {
            try Task.checkCancellation()
            guard active() else { throw IdentityFailure.unavailable }
            let attempt = Attempt()
            try lock.withLock {
                guard pending == nil else { throw IdentityFailure.busy }
                pending = attempt
            }
            defer { lock.withLock { pending = nil } }
            let sleep = self.sleep
            let deadline = Task.detached {
                do { try await sleep(DeviceIdentityStore.deadline); attempt.cancel(.timeout) }
                catch { }
            }
            defer { deadline.cancel() }
            let result = try await withTaskCancellationHandler {
                try await run { keychain in
                    assert(pthread_main_np() == 0)
                    let context = LAContext()
                    defer { context.invalidate() }
                    try attempt.attach(context)
                    defer { attempt.detach() }
                    let result = Result { try keychain.read(account, context: context) }
                    try attempt.check()
                    return try result.get()
                }
            } onCancel: { attempt.cancel(.cancelled) }
            try attempt.check()
            return result
        }

        func run<T: Sendable>(_ work: @escaping @Sendable (any IdentityKeychain) throws -> T) async throws -> T {
            let keychain = self.keychain
            return try await withCheckedThrowingContinuation { continuation in
                queue.async { continuation.resume(with: Result { try work(keychain) }) }
            }
        }
    }

    private final class Attempt: @unchecked Sendable {
        private let lock = NSLock()
        private var context: LAContext?
        private var failure: IdentityFailure?

        func attach(_ context: LAContext) throws {
            try lock.withLock {
                if let failure { throw failure }
                self.context = context
            }
        }

        func detach() { lock.withLock { context = nil } }

        func check() throws { if let failure = lock.withLock({ failure }) { throw failure } }

        func cancel(_ failure: IdentityFailure) {
            let active = lock.withLock { () -> LAContext? in
                guard self.failure == nil else { return nil }
                self.failure = failure
                return context
            }
            active?.invalidate()
        }
    }
}
