import Foundation

struct IdentityInventory: Sendable {
    enum Classification: String, Sendable {
        case fresh
        case legacySingle = "legacy_single"
        case legacySlotUnpointed = "legacy_slot_unpointed"
        case legacyPlusSlot = "legacy_plus_slot"
        case slotted
        case slotRecovery = "slot_recovery"
        case unavailable = "identity_unavailable"
    }

    let items: [IdentityAccount: IdentityMode]
    let pointer: IdentityAccount?
    let hasPointer: Bool

    var resolutionOrder: [IdentityAccount] {
        let first = pointer ?? .first
        return [first, first.other, .legacy].filter { items[$0] != nil }
    }

    var classification: Classification {
        let slot = resolutionOrder.first { $0 != .legacy }
        if items[.legacy] != nil {
            guard let slot else { return .legacySingle }
            return pointer == slot ? .legacyPlusSlot : .legacySlotUnpointed
        }
        if let slot { return slot == pointer ? .slotted : .slotRecovery }
        return hasPointer ? .unavailable : .fresh
    }
}

@MainActor
protocol IdentityPreferences {
    var pointer: IdentityAccount? { get }
    var hasPointer: Bool { get }
    /// The protection mode recorded together with the pointer.
    var mode: IdentityMode? { get }
    func write(_ account: IdentityAccount?, mode: IdentityMode?) throws
    func recordMigration(to account: IdentityAccount)
}

@MainActor
struct DefaultsIdentityPreferences: IdentityPreferences {
    let defaults: UserDefaults
    private let slotKey = "deviceIdentitySlot"
    private let modeKey = "identity_mode"

    var pointer: IdentityAccount? {
        switch defaults.integer(forKey: slotKey) { case 1: .first; case 2: .second; default: nil }
    }
    var hasPointer: Bool { defaults.object(forKey: slotKey) != nil }
    var mode: IdentityMode? { defaults.string(forKey: modeKey).flatMap(IdentityMode.init(rawValue:)) }

    func write(_ account: IdentityAccount?, mode: IdentityMode?) throws {
        defaults.set(mode?.rawValue, forKey: modeKey)
        defaults.set(account?.slot, forKey: slotKey)
        guard pointer == account, defaults.string(forKey: modeKey) == mode?.rawValue else {
            throw IdentityFailure.pointerWrite
        }
    }

    func recordMigration(to account: IdentityAccount) {
        defaults.set(["event": "identity_migration: legacy→slot.\(account.slot ?? 0)", "at": Date()] as [String: Any],
                     forKey: "identity_migration")
    }
}

/// Owns whole transactions (not just the individual Keychain queries). Only a
/// successful add by this transaction can be rolled back before the commit point.
@MainActor
final class IdentityLifecycle {
    struct Resolved {
        let data: Data
        let mode: IdentityMode
        var warning: IdentityFailure? = nil
    }

    private let reader: DeviceIdentityStore.Reader
    private let preferences: any IdentityPreferences
    private let record: (String) -> Void
    private var busy = false

    init(reader: DeviceIdentityStore.Reader, preferences: any IdentityPreferences,
         record: @escaping (String) -> Void = { _ in }) {
        self.reader = reader
        self.preferences = preferences
        self.record = record
    }

    func classify() async throws -> IdentityInventory { try await transaction { try await inventory() } }

    func unlock() async throws -> Resolved {
        try await transaction {
            let state = try await inventory()
            switch state.classification {
            case .legacySingle, .legacySlotUnpointed, .legacyPlusSlot:
                return try await upgrade(state)
            default:
                return try await resolve(state)
            }
        }
    }

    func enroll(_ data: Data, mode: IdentityMode, replacingUnreadable: Bool = false) async throws {
        try await transaction {
            let state = try await inventory()
            guard replacingUnreadable || state.classification == .fresh else { throw IdentityFailure.conflict }
            let old = state.resolutionOrder.first
            guard let spare = [IdentityAccount.first, .second].first(where: { state.items[$0] == nil }) else {
                throw IdentityFailure.noSpareSlot
            }
            try await replace(data, mode: mode, spare: spare, old: old, state: state)
        }
    }

    func downgrade() async throws {
        try await transaction {
            let state = try await inventory()
            // Refuse to overwrite a second identity, or downgrade a pending migration.
            guard state.classification == .slotted, let old = state.pointer,
                  state.items[old] == .biometry else { throw IdentityFailure.conflict }
            guard state.items[old.other] == nil else { throw IdentityFailure.noSpareSlot }
            let data = try await reader.read(old)
            try await replace(data, mode: .userPresence, spare: old.other, old: old, state: state)
        }
    }

    static let resetConfirmation = "RESET"

    func reset(confirmation: String) async throws {
        guard confirmation == Self.resetConfirmation else { throw IdentityFailure.cancelled }
        try await transaction {
            let state = try await inventory()
            for account in state.resolutionOrder.reversed() { try await delete(account) }
            try preferences.write(nil, mode: nil)
        }
    }

    private func transaction<T>(_ work: () async throws -> T) async throws -> T {
        guard !busy else { throw IdentityFailure.busy }
        busy = true
        defer { busy = false }
        try Task.checkCancellation()
        return try await work()
    }

    private func inventory() async throws -> IdentityInventory {
        let probed = try await reader.run { keychain in
            try IdentityAccount.allCases.reduce(into: [IdentityAccount: ProbedIdentity]()) { items, account in
                items[account] = try keychain.probe(account)
            }
        }
        let pointer = preferences.pointer
        // A protected item hides its label until the user authenticates; the
        // active slot's mode was recorded with the pointer, any other item
        // keeps the default an unlabelled item always had.
        let items = probed.reduce(into: [IdentityAccount: IdentityMode]()) { items, entry in
            items[entry.key] = entry.value.mode ?? (entry.key == pointer ? preferences.mode : nil) ?? .biometry
        }
        return IdentityInventory(items: items, pointer: pointer, hasPointer: preferences.hasPointer)
    }

    private func resolve(_ state: IdentityInventory) async throws -> Resolved {
        guard !state.resolutionOrder.isEmpty else { throw IdentityFailure.unavailable }
        for account in state.resolutionOrder {
            let data: Data
            do { data = try await reader.read(account) }
            catch IdentityFailure.unreadable { continue }
            let mode = state.items[account] ?? .biometry
            if account != .legacy {
                // An undurable preference repair must not hide a readable copy.
                do { try preferences.write(account, mode: mode) }
                catch { return Resolved(data: data, mode: mode, warning: .pointerWrite) }
            }
            return Resolved(data: data, mode: mode)
        }
        throw IdentityFailure.unreadable
    }

    private func upgrade(_ state: IdentityInventory) async throws -> Resolved {
        // U0: exactly once, with the original item and its original ACL.
        let legacy: Data
        do { legacy = try await reader.read(.legacy) }
        catch let error as IdentityFailure where error == .unreadable || error == .cancelled {
            // A denied U0 on a legacy-only install must not write anything.
            // On a previously interrupted install, a proven readable slot is
            // still an unlock route if biometry invalidated only the legacy item.
            if error == .unreadable && state.classification != .legacySingle {
                let slots = IdentityInventory(items: state.items.filter { $0.key != .legacy },
                                              pointer: state.pointer, hasPointer: state.hasPointer)
                var available = try await resolve(slots)
                if available.warning == nil { available.warning = .unreadable }
                return available
            }
            throw IdentityFailure.unreadable
        }

        // U1: never use a delete-and-add replacement. A duplicate, including
        // one discovered since the probe, goes through the compare branch.
        let slot = state.resolutionOrder.first { $0 != .legacy } ?? .first
        let mode = state.items[slot] ?? .biometry
        var created = false
        if state.items[slot] == nil {
            do { try await add(slot, data: legacy, mode: .biometry, checkAvailability: false); created = true }
            catch IdentityFailure.duplicate { }
            catch let failure as IdentityFailure { return Resolved(data: legacy, mode: .biometry, warning: failure) }
        }

        // U2: compare bytes, not String equality or a public-key fingerprint.
        let firstRead: Data
        do { firstRead = try await reader.read(slot) }
        catch {
            if created { try? await delete(slot) }
            if error as? IdentityFailure == .backgrounded || Task.isCancelled { throw error }
            return Resolved(data: legacy, mode: .biometry, warning: .copyMismatch)
        }
        guard firstRead == legacy else {
            if created {
                try? await delete(slot)
                return Resolved(data: legacy, mode: .biometry, warning: .copyMismatch)
            }
            // If there is no pointer yet, the slot still precedes legacy in the resolution order.
            return Resolved(data: firstRead, mode: mode, warning: .conflict)
        }

        // U3: flip (unless already pointed), then re-resolve and read again.
        // If interrupted before U4, classification will see both items.
        do {
            try Task.checkCancellation()
            if state.pointer != slot { try preferences.write(slot, mode: mode) }
            let pointed = try await inventory()
            guard pointed.pointer == slot, pointed.resolutionOrder.first == slot,
                  try await reader.read(slot) == legacy else { throw IdentityFailure.copyMismatch }
            try Task.checkCancellation()
        } catch {
            try? preferences.write(state.pointer, mode: state.pointer.flatMap { state.items[$0] })
            if error as? IdentityFailure == .backgrounded || Task.isCancelled { throw error }
            return Resolved(data: legacy, mode: .biometry, warning: error as? IdentityFailure ?? .pointerWrite)
        }

        // U4/U5: an equal, previously pointed pair gets here too, and never
        // skips deletion. A failure leaves two independently verified copies.
        do { try await delete(.legacy) }
        catch { return Resolved(data: legacy, mode: mode, warning: error as? IdentityFailure ?? .unavailable) }
        preferences.recordMigration(to: slot)
        record("identity_migration: legacy→slot.\(slot.slot ?? 0)")
        return Resolved(data: legacy, mode: mode)
    }

    private func replace(_ data: Data, mode: IdentityMode, spare: IdentityAccount,
                         old: IdentityAccount?, state: IdentityInventory) async throws {
        try await add(spare, data: data, mode: mode, checkAvailability: true)
        do {
            guard try await reader.read(spare) == data else { throw IdentityFailure.copyMismatch }
            try Task.checkCancellation()
            try preferences.write(spare, mode: mode)
        } catch {
            try? preferences.write(state.pointer, mode: state.pointer.flatMap { state.items[$0] })
            // If the pointer cannot be rolled back, leave both items intact.
            if preferences.pointer == state.pointer { try? await delete(spare) }
            throw error
        }
        if let old {
            // Once pointed, never roll back the replacement on old-item cleanup failure.
            do { try await delete(old) }
            catch { record("identity_replacement.cleanup_pending") }
        }
    }

    private func add(_ account: IdentityAccount, data: Data, mode: IdentityMode, checkAvailability: Bool) async throws {
        try Task.checkCancellation()
        try await reader.run { try $0.add(account, data: data, mode: mode, checkAvailability: checkAvailability) }
    }

    private func delete(_ account: IdentityAccount) async throws {
        try await reader.run { try $0.delete(account) }
    }
}
