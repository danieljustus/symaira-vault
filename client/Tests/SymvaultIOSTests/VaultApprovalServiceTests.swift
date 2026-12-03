import Foundation
import SymvaultFFI
import Testing

@testable import SymvaultIOS

@MainActor
final class S6cVaultFixture {
    let directory: URL
    let core: MobileVaultCore
    let identity: String
    let entryPath = "sites/example"
    let data = #"{"path":"sites/example","data":{"username":"user-fixture","url":"url-fixture","password":"password-fixture","otp":{"type":"totp","secret":"TOTP-fixture"},"object":{"inner":"object-fixture"}}}"#

    init() throws {
        directory = FileManager.default.temporaryDirectory.appendingPathComponent("s6c-\(UUID())", isDirectory: true)
        let root = directory.appendingPathComponent("vault", isDirectory: true)
        core = MobileVaultCore(vaultDirectory: root, backupDirectory: directory.appendingPathComponent("backups"))
        identity = try core.generateIdentity()
        let entries = root.appendingPathComponent("entries/sites")
        try FileManager.default.createDirectory(at: entries, withIntermediateDirectories: true)
        try Data("vault:\n  format_version: 2\nsecurity:\n  value_approval: off\n".utf8)
            .write(to: root.appendingPathComponent("config.yaml"))
        try rewrite()
    }

    deinit { try? FileManager.default.removeItem(at: directory) }

    func rewrite() throws {
        let recipient = try core.publicKey(for: identity)
        let ciphertext = try SymvaultFFI.encryptWithPublicKey(recipient: recipient, plaintext: Data(data.utf8))
        try ciphertext.write(to: core.vaultDirectory.appendingPathComponent("entries/\(entryPath).age"), options: .atomic)
    }

    func metadata() throws -> MobileVaultEntry { try core.metadata(entryPath: entryPath, identity: identity) }
}

final class ValueWorkerSpy: @unchecked Sendable {
    private let lock = NSLock()
    private var records: [(String, Bool)] = []
    private var released = false
    let hold: Bool
    let method: ApprovedVaultValue.Method
    let failure: VaultApprovalError?

    init(hold: Bool = false, method: ApprovedVaultValue.Method = .biometry, failure: VaultApprovalError? = nil) {
        self.hold = hold
        self.method = method
        self.failure = failure
    }

    var calls: [(String, Bool)] { lock.withLock { records } }
    func release() { lock.withLock { released = true } }

    func read(_ entry: MobileVaultEntry, _ field: String, _: String) throws -> ApprovedVaultValue {
        lock.withLock { records.append((field, Thread.isMainThread)) }
        if hold {
            let deadline = ContinuousClock.now + .seconds(5)
            while !lock.withLock({ released }) && ContinuousClock.now < deadline { Thread.sleep(forTimeInterval: 0.005) }
        }
        if let failure { throw failure }
        return ApprovedVaultValue(path: entry.path, field: field, version: entry.version, value: "approved-fixture", approval: method)
    }
}

@MainActor
@Suite struct VaultApprovalServiceTests {
    @Test(.enabled(if: ffiRunsTheIOSVaultPath, "iOS vault path: the macOS release slice refuses a pre-HK fixture vault (ADR 0060 round 5)")) func tI1RealF22ListsAllowListedMetadataAndNothingElse() throws {
        let fixture = try S6cVaultFixture()
        let listing = try fixture.core.listMetadata(identity: fixture.identity)
        let entry = try #require(listing.entries.first)
        #expect(listing.entries.count == 1 && entry.title == "example" && entry.path == fixture.entryPath)
        #expect(listing.unavailableCount == 0 && listing.warning == nil)
        #expect(entry.fieldCount == 5)
        #expect(Set(entry.fields.map(\.name)) == ["username", "url", "password", "otp", "object"])
        #expect(entry.fields.first { $0.name == "otp" }?.revealable == true)
        #expect(entry.fields.first { $0.name == "object" }?.revealable == false)
        let raw = try SymvaultFFI.entryMetadataJSON(vaultDir: fixture.core.vaultDirectory.path,
                                                   entryPath: entry.path, identity: fixture.identity)
        let json = try #require(JSONSerialization.jsonObject(with: Data(raw.utf8)) as? [String: Any])
        #expect(Set(json.keys) == ["path", "version", "field_count", "fields"])
        let rows = try #require(json["fields"] as? [[String: Any]])
        #expect(rows.allSatisfy { Set($0.keys) == ["name", "kind", "revealable"] })
        #expect(!raw.contains("fixture"))
    }

    @Test(.enabled(if: ffiRunsTheIOSVaultPath, "iOS vault path: the macOS release slice refuses a pre-HK fixture vault (ADR 0060 round 5)")) func tI1AnUnsharedEntryDoesNotHideSharedMetadata() throws {
        let fixture = try S6cVaultFixture()
        let other = try fixture.core.generateIdentity()
        let recipient = try fixture.core.publicKey(for: other)
        let unshared = try SymvaultFFI.encryptWithPublicKey(recipient: recipient, plaintext: Data(fixture.data.utf8))
        try unshared.write(to: fixture.core.vaultDirectory.appendingPathComponent("entries/sites/unshared.age"))
        let listing = try fixture.core.listMetadata(identity: fixture.identity)
        #expect(listing.entries.map(\.path) == [fixture.entryPath])
        #expect(listing.unavailableCount == 1 && listing.warning != nil)
    }

    @Test(.enabled(if: ffiRunsTheIOSVaultPath, "iOS vault path: the macOS release slice refuses a pre-HK fixture vault (ADR 0060 round 5)")) func tI2And4SeparateCallsAndLabelTheWeakerApproval() async throws {
        for method in [ApprovedVaultValue.Method.biometry, .devicePassword] {
            let fixture = try S6cVaultFixture()
            let entry = try fixture.metadata()
            let spy = ValueWorkerSpy(method: method)
            let service = VaultApprovalService(read: spy.read)
            for field in ["username", "username", "otp"] {
                let result = try await service.approve(entry: entry, field: field, identity: fixture.identity)
                #expect(result.approval == method)
                #expect(result.approval.label == (method == .devicePassword ? L("Approved with device passcode (weaker)") : L("Approved with Face ID")))
            }
            #expect(spy.calls.map(\.0) == ["username", "username", "otp"])
            #expect(spy.calls.allSatisfy { !$0.1 })
        }
    }

    @Test(.enabled(if: ffiRunsTheIOSVaultPath, "iOS vault path: the macOS release slice refuses a pre-HK fixture vault (ADR 0060 round 5)")) func tI3T4AndT13TypedRefusalHasNoValueAndIsNotRetried() async throws {
        let fixture = try S6cVaultFixture()
        let entry = try fixture.metadata()
        for code in ["approval_denied", "approval_unavailable", "approval_timeout"] {
            let refusal = VaultApprovalError(code: code, reason: "fixture")
            let spy = ValueWorkerSpy(failure: refusal)
            let service = VaultApprovalService(read: spy.read)
            await #expect(throws: refusal) {
                _ = try await service.approve(entry: entry, field: "username", identity: fixture.identity)
            }
            #expect(spy.calls.count == 1)
        }
    }

    @Test(.enabled(if: ffiRunsTheIOSVaultPath, "iOS vault path: the macOS release slice refuses a pre-HK fixture vault (ADR 0060 round 5)")) func tI11And13TwoHundredCallsOneWorkerAndMainActorHeartbeat() async throws {
        let fixture = try S6cVaultFixture()
        let entry = try fixture.metadata()
        let identity = fixture.identity
        let spy = ValueWorkerSpy(hold: true)
        let service = VaultApprovalService(read: spy.read)
        let first = Task { try await service.approve(entry: entry, field: "username", identity: identity) }
        defer { spy.release(); first.cancel() }
        try await waitForS6c { spy.calls.count == 1 }
        let busy = await withTaskGroup(of: Bool.self, returning: Int.self) { group in
            for _ in 0..<199 {
                group.addTask {
                    do { _ = try await service.approve(entry: entry, field: "url", identity: identity); return false }
                    catch { return error as? VaultApprovalError == .busy }
                }
            }
            var count = 0
            for await refused in group where refused { count += 1 }
            return count
        }
        for _ in 0..<5 {
            try await Task.sleep(for: .milliseconds(10))
            #expect(pthread_main_np() == 1 && spy.calls.count == 1)
        }
        #expect(busy == 199)
        spy.release()
        #expect(try await first.value.approval == .biometry)
        #expect(spy.calls.count == 1 && spy.calls[0].1 == false)
    }

    #if SYMVAULT_APP_HOSTED_TESTS
    @Test func tI9PurposeTextAndLinkedABI() throws {
        #expect(SymvaultFFI.abiVersion == 2)
        let purpose = try #require(Bundle.main.object(forInfoDictionaryKey: "NSFaceIDUsageDescription") as? String)
        #expect(purpose.contains("unlock your device identity") && purpose.contains("each vault value"))
        #expect(purpose.contains("show or copy") && purpose.contains("each TOTP code"))
    }

    @Test func tI10RealFFIRejectsMainThreadBeforeArgumentsAndPresence() throws {
        #expect(pthread_main_np() == 1)
        do {
            _ = try SymvaultFFI.readValueJSON(vaultDir: "", entryPath: "", field: "", expectVersion: "", identity: "")
            Issue.record("F23 accepted a main-thread call")
        } catch let SymvaultFFIError.go(json) {
            let raw = try #require(JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: String])
            #expect(raw["code"] == "invalid_thread")
            #expect(Set(raw.keys) == ["code", "reason"])
        }
    }

    @Test func tI5RealFFIRejectsAChangedCiphertextBeforePrompting() async throws {
        let fixture = try S6cVaultFixture()
        let entry = try fixture.metadata()
        try fixture.rewrite()
        #expect(try fixture.metadata().version != entry.version)
        let core = fixture.core
        let service = VaultApprovalService { try core.readValue(entry: $0, field: $1, identity: $2) }
        do {
            _ = try await service.approve(entry: entry, field: "username", identity: fixture.identity)
            Issue.record("F23 released a stale field")
        } catch let error as VaultApprovalError {
            #expect(error.code == "entry_changed")
        }
    }
    #endif
}
