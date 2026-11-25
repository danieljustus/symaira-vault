#if SYMVAULT_APP_HOSTED_TESTS
import Foundation
import SwiftUI
import Testing
import UIKit

@testable import SymvaultIOS

@MainActor
@Suite struct VaultStoreS6cTests {
    private func makeStore(_ fixture: S6cVaultFixture, chain: KeychainSpy? = nil, worker: ValueWorkerSpy,
                           paste: @escaping (String, Date) -> Void = { _, _ in },
                           sleep: @escaping DeviceIdentityStore.Sleep = { try await Task.sleep(for: $0) })
        -> (VaultStore, KeychainSpy) {
        let chain = chain ?? KeychainSpy([.first: .init(data: Data(fixture.identity.utf8), mode: .biometry)])
        let pointer: IdentityAccount? = chain.snapshot.items[.first] == nil ? nil : .first
        let store = VaultStore(core: fixture.core, reader: .init(keychain: chain, active: { true }),
                               preferences: PointerSpy(chain, pointer: pointer),
                               approvals: VaultApprovalService(read: worker.read), writePasteboard: paste, sleep: sleep)
        store.sceneChanged(.active)
        return (store, chain)
    }

    @Test func revealAndCopyAreSeparateApprovalsAndOnlyTheFieldIsInTheNotice() async throws {
        let fixture = try S6cVaultFixture()
        let worker = ValueWorkerSpy(method: .devicePassword)
        var pasted: (String, Date)?
        let (store, chain) = makeStore(fixture, worker: worker, paste: { pasted = ($0, $1) })
        await store.unlock()
        let entry = try #require(store.entries.first)
        let field = try #require(entry.fields.first { $0.name == "username" })
        #expect(store.configGateOff && worker.calls.isEmpty && store.revealed == nil)
        await store.request(.reveal, field: field, entry: entry)
        #expect(store.revealed?.field == "username")
        #expect(store.valueNotice == L("Approved with device passcode (weaker)"))
        let start = Date()
        await store.request(.copy, field: field, entry: entry)
        let copied = try #require(pasted)
        #expect(copied.0 == "approved-fixture")
        #expect(copied.1 >= start.addingTimeInterval(30) && copied.1 <= Date().addingTimeInterval(30))
        let options = VaultStore.pasteboardOptions(expiration: copied.1)
        #expect(options[.localOnly] as? Bool == true && options[.expirationDate] as? Date == copied.1)
        #expect(store.revealed == nil)
        #expect(store.valueNotice?.contains("username") == true)
        #expect(store.valueNotice?.contains(copied.0) == false)
        #expect(store.diagnostics == ["approval.reveal.granted", "approval.copy.granted"])
        #expect(worker.calls.map(\.0) == ["username", "username"])
        // The identity boundary has only the context it used to unlock.
        #expect(chain.snapshot.reads.count == 1)
    }

    @Test func tI8And12BackgroundDropsTheInFlightValueAndNeverCopies() async throws {
        for action in [VaultStore.ValueAction.reveal, .copy] {
            let fixture = try S6cVaultFixture()
            let worker = ValueWorkerSpy(hold: true)
            var copies = 0
            let (store, _) = makeStore(fixture, worker: worker, paste: { _, _ in copies += 1 })
            await store.unlock()
            let entry = try #require(store.entries.first)
            let field = try #require(entry.fields.first { $0.name == "url" })
            let request = Task { await store.request(action, field: field, entry: entry) }
            defer { worker.release(); request.cancel() }
            try await waitForS6c { worker.calls.count == 1 }
            store.sceneChanged(.inactive)
            store.sceneChanged(.background)
            store.sceneChanged(.active)
            worker.release()
            await request.value
            #expect(store.revealed == nil && store.valueNotice == nil && !store.isUnlocked)
            #expect(store.entries.isEmpty && copies == 0)
            #expect(store.diagnostics == ["approval.\(action.rawValue).denied"])
        }
    }

    @Test func tI8RenderedValueMasksOnInactiveAndAfterThirtySecondLifetime() async throws {
        let fixture = try S6cVaultFixture()
        let (clock, timer) = AsyncStream<Void>.makeStream()
        defer { timer.finish() }
        let (store, _) = makeStore(fixture, worker: ValueWorkerSpy(), sleep: { duration in
            #expect(duration == .seconds(30))
            for await _ in clock { return }
            throw CancellationError()
        })
        await store.unlock()
        let entry = try #require(store.entries.first)
        let field = try #require(entry.fields.first { $0.name == "username" })
        await store.request(.reveal, field: field, entry: entry)
        #expect(store.revealed != nil)
        store.sceneChanged(.inactive)
        #expect(store.revealed == nil)
        store.sceneChanged(.active)
        // Use a separate clock for the expiry path (cancelling an AsyncStream
        // iteration on the first store can close the stream).
        let (nextClock, nextTimer) = AsyncStream<Void>.makeStream()
        defer { nextTimer.finish() }
        let (next, _) = makeStore(fixture, worker: ValueWorkerSpy(), sleep: { duration in
            #expect(duration == .seconds(30))
            for await _ in nextClock { return }
            throw CancellationError()
        })
        await next.unlock()
        await next.request(.reveal, field: field, entry: entry)
        #expect(next.revealed != nil)
        nextTimer.yield(())
        try await waitForS6c { next.revealed == nil }
    }

    @Test func tI17LegacyUnlockOpensTheEncryptedFixtureAndT19OffersRepairOnDenial() async throws {
        let fixture = try S6cVaultFixture()
        let chain = KeychainSpy([.legacy: .init(data: Data(fixture.identity.utf8), mode: .biometry)])
        let (store, _) = makeStore(fixture, chain: chain, worker: ValueWorkerSpy())
        await store.classify()
        #expect(store.install == .existing)
        chain.edit { $0.failures[.legacy] = .cancelled }
        await store.unlock()
        #expect(store.canRepair && !store.isUnlocked && store.entries.isEmpty)
        #expect(chain.snapshot.items.count == 1 && chain.snapshot.items[.legacy] != nil)
        chain.edit { $0.failures = [:] }
        await store.unlock()
        #expect(!store.canRepair && store.isUnlocked && store.entries.first?.path == fixture.entryPath)
        #expect(chain.snapshot.items.count == 1 && chain.snapshot.items[.first] != nil)
    }

    @Test func syncedGateDisplayIsValueFreeAndRecognizesStructuredYAML() {
        #expect(SyncedGateDisplay.configuredOff("security: {value_approval: 'off'}"))
        #expect(SyncedGateDisplay.configuredOff("security:\n  value_approval: off # still required on iOS\n"))
        #expect(!SyncedGateDisplay.configuredOff("value_approval: off\nsecurity: {value_approval: required}"))
        #expect(!SyncedGateDisplay.configuredOff("# security: {value_approval: off}\n"))
    }
}
#endif
