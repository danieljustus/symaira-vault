import Combine
import Foundation
import SwiftUI
import UIKit

@MainActor
final class VaultStore: ObservableObject {
    enum Install { case checking, fresh, existing, failed }
    enum ValueAction: String { case reveal, copy }

    struct Revealed {
        let path: String
        let version: String
        let field: String
        let value: String
    }

    @Published private(set) var install: Install = .checking
    @Published private(set) var isUnlocked = false
    @Published private(set) var isBusy = false
    @Published private(set) var valueBusy = false
    @Published private(set) var entries: [MobileVaultEntry] = []
    @Published private(set) var revealed: Revealed?
    @Published private(set) var valueNotice: String?
    @Published private(set) var identityMode: IdentityMode = .biometry
    @Published private(set) var canRepair = false
    @Published private(set) var publicKey: String?
    @Published private(set) var configGateOff = false
    @Published var error: String?

    private(set) var diagnostics: [String] = []
    private let core: MobileVaultCore
    private let reader: DeviceIdentityStore.Reader
    private let approvals: VaultApprovalService
    private let preferences: any IdentityPreferences
    private let writePasteboard: (String, Date) -> Void
    private let sleep: DeviceIdentityStore.Sleep
    private lazy var identities = IdentityLifecycle(reader: reader, preferences: preferences) { [weak self] in
        self?.record($0)
    }

    // In-memory only: the identity unlocks the vault as a session, not each
    // value. F23 independently performs presence for every value and copy.
    private var identity: String?
    private var phase: ScenePhase = .inactive
    private var sceneGeneration = 0
    private var backgroundGeneration = 0
    private var valueGeneration = 0
    private var maskingTask: Task<Void, Never>?
    static let valueLifetime: TimeInterval = 30

    init(core: MobileVaultCore? = nil, reader: DeviceIdentityStore.Reader = .init(),
         preferences: (any IdentityPreferences)? = nil, approvals: VaultApprovalService? = nil,
         writePasteboard: ((String, Date) -> Void)? = nil,
         sleep: @escaping DeviceIdentityStore.Sleep = { try await Task.sleep(for: $0) }) {
        let core = core ?? MobileVaultCore(vaultDirectory: Self.defaultVaultDirectory())
        self.core = core
        self.reader = reader
        self.preferences = preferences ?? DefaultsIdentityPreferences(defaults: .standard)
        self.approvals = approvals ?? VaultApprovalService { try core.readValue(entry: $0, field: $1, identity: $2) }
        self.writePasteboard = writePasteboard ?? { value, expiration in
            UIPasteboard.general.setItems([["public.utf8-plain-text": value]], options: Self.pasteboardOptions(expiration: expiration))
        }
        self.sleep = sleep
    }

    static func pasteboardOptions(expiration: Date) -> [UIPasteboard.OptionsKey: Any] {
        [.localOnly: true, .expirationDate: expiration]
    }

    private static func defaultVaultDirectory() -> URL {
        let files = FileManager.default
        let directory = files.url(forUbiquityContainerIdentifier: nil)?.appendingPathComponent("Documents")
            ?? files.urls(for: .documentDirectory, in: .userDomainMask)[0]
        let vault = directory.appendingPathComponent("symaira-vault", isDirectory: true)
        try? files.createDirectory(at: vault, withIntermediateDirectories: true)
        return vault
    }

    func classify() async {
        guard !isBusy else { return }
        isBusy = true
        defer { isBusy = false }
        do {
            let state = try await identities.classify()
            install = state.classification == .fresh ? .fresh : .existing
            if let first = state.resolutionOrder.first, let mode = state.items[first] { identityMode = mode }
            canRepair = state.classification == .unavailable
        } catch {
            install = .failed
            self.error = error.localizedDescription
        }
    }

    func enroll(mode: IdentityMode, repair: Bool) async {
        guard !isBusy, phase == .active, !valueBusy, !repair || canRepair else { return }
        isBusy = true
        error = nil
        defer { isBusy = false }
        let generation = backgroundGeneration
        do {
            let identity = try core.generateIdentity()
            let recipient = try core.publicKey(for: identity)
            try await identities.enroll(Data(identity.utf8), mode: mode, replacingUnreadable: repair)
            install = .existing
            identityMode = mode
            canRepair = false
            guard generation == backgroundGeneration else { return }
            // Public, not the identity. Adding this recipient on the Mac is a
            // separate action; no claim that the new key decrypts old entries.
            publicKey = recipient
        } catch { self.error = error.localizedDescription }
    }

    func unlock() async {
        guard !isBusy, !isUnlocked, phase == .active else { return }
        isBusy = true
        error = nil
        defer { isBusy = false }
        let generation = backgroundGeneration
        do {
            let resolved = try await identities.unlock()
            guard let identity = String(data: resolved.data, encoding: .utf8) else { throw IdentityFailure.unreadable }
            let recipient = try core.publicKey(for: identity)
            let listing = try await metadata(identity: identity)
            guard generation == backgroundGeneration, !Task.isCancelled else { return }
            self.identity = identity
            identityMode = resolved.mode
            publicKey = recipient
            entries = listing.results.entries
            configGateOff = listing.configOff
            error = resolved.warning?.localizedDescription ?? listing.results.warning
            canRepair = false
            isUnlocked = true
        } catch {
            guard generation == backgroundGeneration, !Task.isCancelled else { return }
            self.error = error.localizedDescription
            canRepair = error as? IdentityFailure == .unreadable || error as? IdentityFailure == .unavailable
        }
    }

    func loadEntries() async {
        guard let identity, !isBusy, !valueBusy, phase == .active else { return }
        isBusy = true
        error = nil
        dismissValues()
        defer { isBusy = false }
        let generation = backgroundGeneration
        do {
            let listing = try await metadata(identity: identity)
            guard generation == backgroundGeneration, !Task.isCancelled else { return }
            entries = listing.results.entries
            configGateOff = listing.configOff
            error = listing.results.warning
        } catch {
            if generation == backgroundGeneration { self.error = error.localizedDescription }
        }
    }

    private func metadata(identity: String) async throws -> (results: MobileVaultCore.Listing, configOff: Bool) {
        let core = self.core
        return try await Task.detached(priority: .userInitiated) {
            (try core.listMetadata(identity: identity), SyncedGateDisplay.configuredOff(in: core.vaultDirectory))
        }.value
    }

    func downgrade() async {
        guard !isBusy, !valueBusy, phase == .active else { return }
        isBusy = true
        error = nil
        defer { isBusy = false }
        dismissValues()
        do {
            try await identities.downgrade()
            identityMode = .userPresence
        } catch {
            if error as? IdentityFailure == .unreadable {
                canRepair = true
                dropSession()
            }
            self.error = error.localizedDescription
        }
    }

    func reset(confirmation: String) async {
        guard !isBusy, !valueBusy, phase == .active else { return }
        isBusy = true
        defer { isBusy = false }
        do {
            try await identities.reset(confirmation: confirmation)
            dropSession()
            install = .fresh
            canRepair = false
            error = nil
        } catch {
            dropSession()
            self.error = error.localizedDescription
        }
    }

    func request(_ action: ValueAction, field: MobileVaultEntry.Field, entry: MobileVaultEntry) async {
        guard phase == .active, !isBusy, !valueBusy, field.revealable, let identity else { return }
        dismissValues()
        valueBusy = true
        defer { valueBusy = false }
        let scene = sceneGeneration
        let value = valueGeneration
        do {
            let result = try await approvals.approve(entry: entry, field: field.name, identity: identity)
            guard scene == sceneGeneration, value == valueGeneration, phase == .active, !Task.isCancelled else {
                record("approval.\(action.rawValue).denied")
                return
            }
            record("approval.\(action.rawValue).granted")
            switch action {
            case .reveal:
                revealed = Revealed(path: entry.path, version: entry.version, field: field.name, value: result.value)
                valueNotice = result.approval.label
                let sleep = self.sleep
                maskingTask = Task { [weak self] in
                    do { try await sleep(.seconds(Self.valueLifetime)) }
                    catch { return }
                    guard let self, self.valueGeneration == value, !Task.isCancelled else { return }
                    self.dismissValues()
                }
            case .copy:
                writePasteboard(result.value, Date().addingTimeInterval(Self.valueLifetime))
                valueNotice = L("%@ copied.", field.name) + " " + result.approval.label
            }
        } catch {
            record("approval.\(action.rawValue).denied")
            guard scene == sceneGeneration, value == valueGeneration, !Task.isCancelled else { return }
            valueNotice = error.localizedDescription
        }
    }

    func sceneChanged(_ phase: ScenePhase) {
        guard self.phase != phase else { return }
        self.phase = phase
        sceneGeneration += 1
        if phase != .active { dismissValues() }
        if phase == .background {
            backgroundGeneration += 1
            reader.background()
            dropSession()
        }
    }

    func dismissValues() {
        valueGeneration += 1
        maskingTask?.cancel()
        maskingTask = nil
        revealed = nil
        valueNotice = nil
    }

    private func dropSession() {
        dismissValues()
        identity = nil
        publicKey = nil
        entries = []
        isUnlocked = false
    }

    private func record(_ event: String) {
        diagnostics.append(event)
        if diagnostics.count > 64 { diagnostics.removeFirst(diagnostics.count - 64) }
    }
}
