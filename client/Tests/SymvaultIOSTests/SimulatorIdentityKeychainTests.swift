#if SYMVAULT_APP_HOSTED_TESTS && targetEnvironment(simulator)
import Foundation
import Security
import Testing

@testable import SymvaultIOS

@MainActor
@Suite struct SimulatorIdentityKeychainTests {
    @Test func metadataProbeAndWorkerReadUseAnIsolatedSimulatorService() async throws {
        let service = "com.symaira.vault.tests.s6c.\(UUID())"
        let chain = SystemIdentityKeychain(service: service)
        let reader = DeviceIdentityStore.Reader(keychain: chain, active: { true })
        let bytes = Data("simulator-fixture-identity".utf8)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: IdentityAccount.legacy.rawValue,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            kSecValueData as String: bytes,
        ]
        try #require(SecItemAdd(query as CFDictionary, nil) == errSecSuccess)
        defer { try? chain.delete(.legacy) }
        let lifecycle = IdentityLifecycle(reader: reader, preferences: PointerSpy(KeychainSpy()))
        let inventory = try await lifecycle.classify()
        #expect(inventory.classification == .legacySingle && inventory.items[.legacy] == .biometry)
        #expect(try await reader.read(.legacy) == bytes)
        #expect(try await reader.run { try $0.probe(.first) } == nil)
    }
}
#endif
