import Foundation
import LocalAuthentication
import Security
import Testing

@testable import SymvaultIOS

final class KeychainSpy: IdentityKeychain, @unchecked Sendable {
    struct Item { let data: Data; let mode: IdentityMode }
    struct State {
        var items: [IdentityAccount: Item]
        var events: [String] = []
        var reads: [LAContext] = []
        var failures: [IdentityAccount: IdentityFailure] = [:]
        var allowBiometry = true
        var refuseDelete = false
        var blocked = false
        /// Probe like an access-controlled item on a device: present, label hidden.
        var protectedProbe = false
    }
    private let lock = NSLock()
    private var state: State

    init(_ items: [IdentityAccount: Item] = [:]) { state = State(items: items) }
    var snapshot: State { lock.withLock { state } }
    func edit(_ body: (inout State) -> Void) { lock.withLock { body(&state) } }

    func probe(_ account: IdentityAccount) throws -> ProbedIdentity? {
        let state = snapshot
        return state.items[account].map { ProbedIdentity(mode: state.protectedProbe ? nil : $0.mode) }
    }

    func read(_ account: IdentityAccount, context: LAContext) throws -> Data {
        let initial = lock.withLock {
            state.events.append("read:\(account.rawValue):main=\(pthread_main_np())")
            state.reads.append(context)
            return state
        }
        if initial.blocked {
            let deadline = ContinuousClock.now + .seconds(3)
            while ContinuousClock.now < deadline, snapshot.blocked {
                var error: NSError?
                _ = context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error)
                if error?.domain == LAError.errorDomain, error?.code == LAError.invalidContext.rawValue {
                    edit { $0.events.append("invalidated") }
                    throw IdentityFailure.cancelled
                }
                Thread.sleep(forTimeInterval: 0.005)
            }
        }
        if let failure = initial.failures[account] { throw failure }
        guard let item = initial.items[account] else { throw IdentityFailure.unreadable }
        return item.data
    }

    func add(_ account: IdentityAccount, data: Data, mode: IdentityMode, checkAvailability: Bool) throws {
        try lock.withLock {
            state.events.append("add:\(account.rawValue):\(mode.rawValue)")
            if checkAvailability, mode == .biometry, !state.allowBiometry { throw IdentityFailure.needsBiometry }
            guard state.items[account] == nil else { throw IdentityFailure.duplicate }
            state.items[account] = Item(data: data, mode: mode)
        }
    }

    func delete(_ account: IdentityAccount) throws {
        try lock.withLock {
            if state.refuseDelete { throw IdentityFailure.keychain(errSecInteractionNotAllowed) }
            state.events.append("delete:\(account.rawValue)")
            state.items.removeValue(forKey: account)
        }
    }
}

@MainActor
final class PointerSpy: IdentityPreferences {
    var pointer: IdentityAccount?
    var hasPointer: Bool { pointer != nil }
    var mode: IdentityMode?
    var markers = 0
    var failWrite = false
    private let keychain: KeychainSpy

    init(_ keychain: KeychainSpy, pointer: IdentityAccount? = nil) {
        self.keychain = keychain
        self.pointer = pointer
    }

    func write(_ account: IdentityAccount?, mode: IdentityMode?) throws {
        if failWrite { throw IdentityFailure.pointerWrite }
        self.pointer = account
        self.mode = mode
        keychain.edit { $0.events.append("pointer:\(account?.rawValue ?? "none")") }
    }
    func recordMigration(to account: IdentityAccount) { markers += 1 }
}

@MainActor
func waitForS6c(_ condition: () async -> Bool) async throws {
    let deadline = ContinuousClock.now + .seconds(2)
    while !(await condition()) {
        try #require(ContinuousClock.now < deadline, "condition did not become true")
        try await Task.sleep(for: .milliseconds(5))
    }
}

@MainActor
@Suite struct DeviceIdentityStoreTests {
    private let bytes = Data("synthetic-identity".utf8)
    private var strong: KeychainSpy.Item { .init(data: bytes, mode: .biometry) }

    private func lifecycle(_ keychain: KeychainSpy, pointer: IdentityAccount? = nil) -> (IdentityLifecycle, PointerSpy) {
        let preferences = PointerSpy(keychain, pointer: pointer)
        return (IdentityLifecycle(reader: .init(keychain: keychain, active: { true }), preferences: preferences), preferences)
    }

    @Test func tI6PasscodeModeAndUnavailableFaceID() async throws {
        let chain = KeychainSpy()
        chain.edit { $0.allowBiometry = false }
        let (identity, pointer) = lifecycle(chain)
        #expect(try await identity.classify().classification == .fresh)
        await #expect(throws: IdentityFailure.needsBiometry) { try await identity.enroll(bytes, mode: .biometry) }
        #expect(chain.snapshot.items.isEmpty)
        try await identity.enroll(bytes, mode: .userPresence)
        #expect(pointer.mode == .userPresence)
        #expect(chain.snapshot.items[.first]?.mode == .userPresence)
        #expect(IdentityMode.userPresence.flags == [.userPresence])
        #expect(IdentityMode.biometry.flags == [.biometryCurrentSet])
        #expect(IdentityMode.userPresence.label == L("Device passcode (weaker)"))
        #expect(IdentityFailure.needsBiometry.localizedDescription.contains("Face ID"))
    }

    @Test func tI26ProtectedProbeKeepsTheRecordedModeAndUnlocks() async throws {
        // On a device an access-controlled item hides its label until Face ID
        // or the passcode succeeds; the probe must not fail on it (#1737).
        let chain = KeychainSpy([.first: .init(data: bytes, mode: .userPresence)])
        chain.edit { $0.protectedProbe = true }
        let (identity, pointer) = lifecycle(chain, pointer: .first)
        pointer.mode = .userPresence
        let state = try await identity.classify()
        #expect(state.classification == .slotted)
        #expect(state.items[.first] == .userPresence)
        let resolved = try await identity.unlock()
        #expect(resolved.data == bytes)
        #expect(resolved.mode == .userPresence)
        #expect(resolved.warning == nil)
        #expect(pointer.mode == .userPresence)
    }

    @Test func tI26ProtectedLegacyProbeStillUpgrades() async throws {
        let chain = KeychainSpy([.legacy: strong])
        chain.edit { $0.protectedProbe = true }
        let (identity, pointer) = lifecycle(chain)
        #expect(try await identity.classify().classification == .legacySingle)
        let resolved = try await identity.unlock()
        #expect(resolved.data == bytes)
        #expect(resolved.warning == nil)
        #expect(pointer.pointer == .first)
        #expect(chain.snapshot.items[.legacy] == nil)
        #expect(chain.snapshot.items[.first]?.mode == .biometry)
    }

    @Test func tI14DowngradeVerifiesBeforePointerAndRollsBackOnFailedRead() async throws {
        let chain = KeychainSpy([.first: strong])
        let (identity, pointer) = lifecycle(chain, pointer: .first)
        chain.edit { $0.failures[.second] = .unreadable }
        await #expect(throws: IdentityFailure.unreadable) { try await identity.downgrade() }
        #expect(pointer.pointer == .first)
        #expect(try await identity.unlock().data == bytes)
        #expect(chain.snapshot.items[.second] == nil)
        chain.edit { $0.events = []; $0.failures = [:] }
        try await identity.downgrade()
        #expect(chain.snapshot.events == ["read:masterIdentity.1:main=0", "add:masterIdentity.2:userPresence",
                                         "read:masterIdentity.2:main=0", "pointer:masterIdentity.2", "delete:masterIdentity.1"])
        #expect(pointer.pointer == .second)
        #expect(chain.snapshot.items[.first] == nil)
        #expect(try await identity.unlock().data == bytes)
    }

    @Test func tI15UnreadableStrongSlotIsKeptUntilVerifiedRepair() async throws {
        let chain = KeychainSpy([.first: strong])
        let (identity, pointer) = lifecycle(chain, pointer: .first)
        chain.edit { $0.failures[.first] = .unreadable }
        await #expect(throws: IdentityFailure.unreadable) { try await identity.unlock() }
        await #expect(throws: IdentityFailure.unreadable) { try await identity.downgrade() }
        #expect(chain.snapshot.items[.first] != nil)
        let replacement = Data("replacement".utf8)
        chain.edit { $0.events = [] }
        try await identity.enroll(replacement, mode: .userPresence, replacingUnreadable: true)
        #expect(chain.snapshot.events == ["add:masterIdentity.2:userPresence", "read:masterIdentity.2:main=0",
                                         "pointer:masterIdentity.2", "delete:masterIdentity.1"])
        #expect(pointer.pointer == .second)
        #expect(try await identity.unlock().data == replacement)
    }

    @Test func tI16StrongACLDoesNotUsePasscodeFallback() async throws {
        let chain = KeychainSpy([.first: strong, .second: .init(data: bytes, mode: .userPresence)])
        let (identity, pointer) = lifecycle(chain, pointer: .first)
        chain.edit { $0.failures[.first] = .unreadable }
        let found = try await identity.unlock()
        #expect(found.mode == .userPresence)
        #expect(pointer.pointer == .second)
        #expect(chain.snapshot.items.count == 2)
        #expect(chain.snapshot.events == ["read:masterIdentity.1:main=0", "read:masterIdentity.2:main=0", "pointer:masterIdentity.2"])
    }

    @Test func tI17LegacyOnlyReadOnceThenTwiceVerifiedBeforeDeletion() async throws {
        let chain = KeychainSpy([.legacy: strong])
        let (identity, pointer) = lifecycle(chain)
        #expect(try await identity.classify().classification == .legacySingle)
        #expect(chain.snapshot.events.isEmpty)
        #expect(try await identity.unlock().data == bytes)
        #expect(chain.snapshot.events == ["read:masterIdentity:main=0", "add:masterIdentity.1:biometry",
                                         "read:masterIdentity.1:main=0", "pointer:masterIdentity.1",
                                         "read:masterIdentity.1:main=0", "delete:masterIdentity"])
        #expect(pointer.markers == 1)
        #expect(try await identity.classify().classification == .slotted)
    }

    @Test func tI18RestartAtBothSidesOfFlipAndAfterLegacyDelete() async throws {
        // Persisted states at the kill boundaries; a new lifecycle has no volatile state.
        for checkpoint in ["U1", "U3-before", "U3-after", "U4"] {
            let pointed: IdentityAccount? = checkpoint == "U3-after" || checkpoint == "U4" ? .first : nil
            let chain = KeychainSpy(checkpoint == "U4" ? [.first: strong] : [.legacy: strong, .first: strong])
            #expect(chain.snapshot.items[.first]?.data == bytes)
            if checkpoint != "U4" { #expect(chain.snapshot.items[.legacy]?.data == bytes) }
            let (identity, pointer) = lifecycle(chain, pointer: pointed)
            let start = try await identity.classify().classification
            #expect(start == (checkpoint == "U4" ? .slotted : pointed == nil ? .legacySlotUnpointed : .legacyPlusSlot))
            #expect(try await identity.unlock().data == bytes)
            #expect(chain.snapshot.items[.legacy] == nil)
            #expect(chain.snapshot.events.filter { $0 == "delete:masterIdentity" }.count == (checkpoint == "U4" ? 0 : 1))
            #expect(pointer.pointer == .first)
            #expect(try await identity.classify().classification == .slotted)
        }
    }

    @Test func tI18FailedPointerAndDeleteCanResumeWithoutLoss() async throws {
        let chain = KeychainSpy([.legacy: strong])
        let (initial, firstPointer) = lifecycle(chain)
        firstPointer.failWrite = true
        #expect(try await initial.unlock().warning == .pointerWrite)
        #expect(chain.snapshot.items.count == 2)
        chain.edit { $0.refuseDelete = true }
        let (second, pointer) = lifecycle(chain)
        #expect(try await second.unlock().warning == .keychain(errSecInteractionNotAllowed))
        #expect(chain.snapshot.items.count == 2)
        #expect(pointer.pointer == .first)
        chain.edit { $0.refuseDelete = false }
        let (final, _) = lifecycle(chain, pointer: .first)
        #expect(try await final.unlock().data == bytes)
        #expect(try await final.classify().classification == .slotted)
    }

    @Test func tI18UnreadableLegacyAndPointedSlotStillResolveReadableOtherSlot() async throws {
        let chain = KeychainSpy([.legacy: strong, .first: strong, .second: strong])
        let (identity, pointer) = lifecycle(chain, pointer: .first)
        chain.edit { $0.failures = [.legacy: .unreadable, .first: .unreadable] }
        let opened = try await identity.unlock()
        #expect(opened.warning == .unreadable && opened.data == bytes)
        #expect(pointer.pointer == .second)
        #expect(chain.snapshot.items.count == 3)
        #expect(chain.snapshot.events == ["read:masterIdentity:main=0", "read:masterIdentity.1:main=0",
                                         "read:masterIdentity.2:main=0", "pointer:masterIdentity.2"])
    }

    @Test func tI19DeniedLegacyReadDoesNotWriteOrDelete() async throws {
        for error in [IdentityFailure.cancelled, .unreadable] {
            let chain = KeychainSpy([.legacy: strong])
            let (identity, _) = lifecycle(chain)
            chain.edit { $0.failures[.legacy] = error }
            await #expect(throws: IdentityFailure.unreadable) { try await identity.unlock() }
            #expect(chain.snapshot.events == ["read:masterIdentity:main=0"])
            #expect(chain.snapshot.items[.legacy]?.data == bytes)
        }
    }

    @Test func tI20DifferingLegacyAndPointedSlotKeptAndPointerUsed() async throws {
        let different = Data("different".utf8)
        let chain = KeychainSpy([.legacy: strong, .second: .init(data: different, mode: .biometry)])
        let (identity, pointer) = lifecycle(chain, pointer: .second)
        let opened = try await identity.unlock()
        #expect(opened.warning == .conflict)
        #expect(opened.data == different)
        #expect(pointer.pointer == .second && pointer.markers == 0)
        #expect(chain.snapshot.items.count == 2)
        #expect(chain.snapshot.events == ["read:masterIdentity:main=0", "read:masterIdentity.2:main=0"])
    }

    @Test func tI21And25WorkerDoesNotBlockHeartbeatOrQueueAnotherPrompt() async throws {
        let chain = KeychainSpy([.first: strong])
        chain.edit { $0.blocked = true }
        let reader = DeviceIdentityStore.Reader(keychain: chain, active: { true })
        let first = Task { try await reader.read(.first) }
        defer { first.cancel() }
        try await waitForS6c { chain.snapshot.reads.count == 1 }
        await #expect(throws: IdentityFailure.busy) { try await reader.read(.first) }
        for _ in 0..<5 {
            try await Task.sleep(for: .milliseconds(10))
            #expect(chain.snapshot.blocked)
            #expect(pthread_main_np() == 1)
        }
        chain.edit { $0.blocked = false }
        #expect(try await first.value == bytes)
        #expect(chain.snapshot.events == ["read:masterIdentity.1:main=0"])
    }

    @Test func tI22BackgroundCancelsSameContextAndT24ContextsAreDistinct() async throws {
        let chain = KeychainSpy([.first: strong])
        chain.edit { $0.blocked = true }
        let reader = DeviceIdentityStore.Reader(keychain: chain, active: { true })
        let first = Task { try await reader.read(.first) }
        defer { first.cancel() }
        try await waitForS6c { chain.snapshot.reads.count == 1 }
        let start = ContinuousClock.now
        reader.background()
        await #expect(throws: IdentityFailure.backgrounded) { try await first.value }
        #expect(start.duration(to: .now) < .seconds(1))
        #expect(chain.snapshot.events.contains("invalidated"))
        #expect(IdentityFailure.backgrounded.code == "approval_denied")
        chain.edit { $0.blocked = false }
        _ = try await reader.read(.first)
        let contexts = chain.snapshot.reads
        #expect(contexts.count == 2 && contexts[0] !== contexts[1])
    }

    @Test func tI23DeadlineAndTaskCancellationInvalidateTheQueryContext() async throws {
        let chain = KeychainSpy([.first: strong])
        chain.edit { $0.blocked = true }
        let (clock, timer) = AsyncStream<Void>.makeStream()
        let reader = DeviceIdentityStore.Reader(keychain: chain, active: { true }, sleep: { duration in
            #expect(duration == .seconds(60))
            for await _ in clock { return }
            throw CancellationError()
        })
        let task = Task { try await reader.read(.first) }
        defer { task.cancel(); timer.finish() }
        try await waitForS6c { chain.snapshot.reads.count == 1 }
        timer.yield(())
        await #expect(throws: IdentityFailure.timeout) { try await task.value }
        #expect(chain.snapshot.events.contains("invalidated"))
        let subsequent = DeviceIdentityStore.Reader(keychain: chain, active: { true })
        let cancelled = Task { try await subsequent.read(.first) }
        defer { cancelled.cancel() }
        try await waitForS6c { chain.snapshot.reads.count == 2 }
        cancelled.cancel()
        await #expect(throws: IdentityFailure.cancelled) { try await cancelled.value }
        #expect(chain.snapshot.events.filter { $0 == "invalidated" }.count == 2)
    }

    @Test func inactiveReaderNeverQueriesAndResetNeedsExactConfirmation() async throws {
        let chain = KeychainSpy([.legacy: strong])
        let (identity, _) = lifecycle(chain)
        let reader = DeviceIdentityStore.Reader(keychain: chain, active: { false })
        await #expect(throws: IdentityFailure.unavailable) { try await reader.read(.legacy) }
        await #expect(throws: IdentityFailure.cancelled) { try await identity.reset(confirmation: "reset") }
        #expect(chain.snapshot.events.isEmpty)
        #expect(chain.snapshot.items[.legacy] != nil)
    }
}
