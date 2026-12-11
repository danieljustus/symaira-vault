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

    @Test func accessControlledItemProbesAsPresentWithoutPrompting() async throws {
        // #1737: the probe of an item behind an access control must report it
        // as present instead of failing with errSecInteractionNotAllowed.
        let service = "com.symaira.vault.tests.1737.\(UUID())"
        let chain = SystemIdentityKeychain(service: service)
        let acl = try #require(SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                                                               .userPresence, nil))
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: IdentityAccount.first.rawValue,
            kSecAttrLabel as String: IdentityMode.userPresence.rawValue,
            kSecAttrAccessControl as String: acl,
            kSecValueData as String: Data("simulator-fixture-identity".utf8),
        ]
        let added = SecItemAdd(query as CFDictionary, nil)
        try #require(added == errSecSuccess, "SecItemAdd returned \(added)")
        defer { try? chain.delete(.first) }
        let probed = try chain.probe(.first)
        print("identity-probe-1737: \(String(describing: probed))")
        #expect(probed != nil)
    }
}
#endif
