import Foundation
import Testing

@testable import SymvaultIOS

private func payload(host: String = "192.168.1.42", port: Int = 8443) -> ApprovalPairingPayload {
    ApprovalPairingPayload(
        host: host, port: port, code: "ABCD-EFGH", fingerprint: "ab" + String(repeating: "0", count: 62)
    )
}

/// #1614: Bonjour discovery fills host and port only. The one-time code and the
/// pinned fingerprint always come from the scanned or pasted payload.
struct PairingDiscoveryTests {
    @Test func discoveryReplacesTheAddressButNeverTheCodeOrFingerprint() {
        let scanned = payload(host: "192.168.1.42", port: 8443)
        let discovered = DiscoveredMac(id: "Studio", name: "Studio", host: "192.168.1.77", port: 9443)

        let merged = PairingEndpoint.merge(scanned, with: discovered)

        #expect(merged.host == "192.168.1.77")
        #expect(merged.port == 9443)
        #expect(merged.code == scanned.code)
        #expect(merged.fingerprint == scanned.fingerprint)
    }

    @Test func withoutASelectedMacTheScannedPayloadIsUsedUnchanged() {
        let scanned = payload()
        #expect(PairingEndpoint.merge(scanned, with: nil) == scanned)
    }

    @Test func anIncompleteDiscoveredEndpointIsIgnored() {
        let scanned = payload()
        let emptyHost = DiscoveredMac(id: "x", name: "x", host: "", port: 8443)
        let zeroPort = DiscoveredMac(id: "y", name: "y", host: "192.168.1.9", port: 0)
        #expect(PairingEndpoint.merge(scanned, with: emptyHost) == scanned)
        #expect(PairingEndpoint.merge(scanned, with: zeroPort) == scanned)
    }

    @Test func endpointAuthorityBracketsIPv6Literals() {
        #expect(PairingEndpoint.authority(host: "192.168.1.42", port: 8443) == "192.168.1.42:8443")
        #expect(
            PairingEndpoint.authority(host: "fd7a:115c:a1e0::1", port: 443) == "[fd7a:115c:a1e0::1]:443"
        )
        #expect(
            DiscoveredMac(id: "m", name: "Mac", host: "100.64.0.7", port: 8443).endpointDescription
                == "100.64.0.7:8443")
    }
}
