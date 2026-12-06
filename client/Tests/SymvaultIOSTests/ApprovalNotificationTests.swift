import Foundation
import Testing

@testable import SymvaultIOS

private func request(id: String = "req-1", agent: String = "claude", path: String = "aws/prod") -> ApprovalRequest {
    ApprovalRequest(
        id: id,
        agentName: agent,
        path: path,
        write: true,
        reason: "deploy",
        createdAt: Date(),
        expiresAt: Date().addingTimeInterval(300),
        status: "pending"
    )
}

private final class FailingTransport: ApprovalTransport, @unchecked Sendable {
    func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        throw URLError(.cannotConnectToHost)
    }
}

private final class EmptyTransport: ApprovalTransport, @unchecked Sendable {
    func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        let data = try! JSONSerialization.data(withJSONObject: ["requests": []])
        let response = HTTPURLResponse(
            url: URL(string: "https://127.0.0.1:1")!, statusCode: 200, httpVersion: nil,
            headerFields: nil)!
        return (data, response)
    }
}

private func session() -> ApprovalSession {
    ApprovalSession(
        token: "tok-1", deviceID: "dev-1", host: "192.168.1.42", port: 8443,
        fingerprint: "fp", expiresAt: Date().addingTimeInterval(3600))
}

/// #1681: the background notification is generic (no path, agent or code), and
/// a failed poll shows an unreachable state that names the endpoint instead of
/// an empty list.
struct ApprovalNotificationTests {
    @Test func anEmptyQueuePostsNoNotification() {
        #expect(ApprovalPendingNotice.make(pending: []) == nil)
    }

    @Test func theNoticeNamesNoPathAgentOrToken() throws {
        let notice = try #require(
            ApprovalPendingNotice.make(pending: [request(agent: "claude", path: "aws/prod")]))
        for secret in ["claude", "aws/prod", "deploy", "ABCD-EFGH"] {
            #expect(!notice.title.contains(secret))
            #expect(!notice.body.contains(secret))
        }
        #expect(notice.title == L("Approval needed"))
        #expect(notice.body == L("An agent request is waiting. Open Symaira Vault to review it."))
    }

    @Test func severalPendingRequestsCountThemWithoutNames() throws {
        let pending = [request(id: "a", agent: "one"), request(id: "b", agent: "two")]
        let notice = try #require(ApprovalPendingNotice.make(pending: pending))
        #expect(notice.title == L("Approvals needed"))
        #expect(notice.body.contains("2"))
        #expect(!notice.body.contains("one"))
        #expect(!notice.body.contains("two"))
    }

    @Test func theUnreachableMessageNamesTheEndpoint() {
        let message = ApprovalEndpoint.unreachableMessage(endpoint: "192.168.1.42:8443")
        #expect(message.contains("192.168.1.42:8443"))
        #expect(
            ApprovalEndpoint.description(host: "fd7a:115c:a1e0::1", port: 443)
                == "[fd7a:115c:a1e0::1]:443")
    }

    @MainActor
    @Test func aFailedPollMarksTheEndpointUnreachableAndItRecovers() async {
        let failing = ApprovalsStore(
            client: ApprovalDeviceClient(transportFactory: { _ in FailingTransport() }))
        failing.sessionReader = { session() }
        await failing.refresh()
        #expect(failing.unreachable)
        #expect(failing.pending.isEmpty)
        #expect(failing.pairedServer == "192.168.1.42:8443")

        let working = ApprovalsStore(
            client: ApprovalDeviceClient(transportFactory: { _ in EmptyTransport() }))
        working.sessionReader = { session() }
        await working.refresh()
        #expect(!working.unreachable)
    }

    @MainActor
    @Test func unpairClearsTheUnreachableState() async {
        let store = ApprovalsStore(
            client: ApprovalDeviceClient(transportFactory: { _ in FailingTransport() }))
        store.sessionReader = { session() }
        store.sessionClearer = {}
        await store.refresh()
        #expect(store.unreachable)
        store.unpair()
        #expect(!store.unreachable)
    }
}
