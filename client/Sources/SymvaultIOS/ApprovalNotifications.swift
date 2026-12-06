import Foundation

/// What a background refresh may say on the lock screen. A notification is
/// public: it carries no path, agent name, token or pairing code — only the
/// fact that a request is waiting, so the user opens the app to see details.
struct ApprovalPendingNotice: Equatable, Sendable {
    let title: String
    let body: String

    /// Returns the notice to post for `pending`, or `nil` when nothing is
    /// waiting (a quiet background refresh stays silent).
    static func make(pending: [ApprovalRequest]) -> ApprovalPendingNotice? {
        guard !pending.isEmpty else { return nil }
        if pending.count == 1 {
            return ApprovalPendingNotice(
                title: L("Approval needed"),
                body: L("An agent request is waiting. Open Symaira Vault to review it.")
            )
        }
        return ApprovalPendingNotice(
            title: L("Approvals needed"),
            body: L("%d agent requests are waiting. Open Symaira Vault to review them.", pending.count)
        )
    }
}

/// The values that describe where the app is trying to reach its paired Mac.
/// Used by both the unreachable state and the error text so the endpoint is
/// always named instead of leaving an empty list.
enum ApprovalEndpoint {
    static func description(host: String, port: Int) -> String {
        let host = host.contains(":") ? "[\(host)]" : host
        return "\(host):\(port)"
    }

    /// "No answer from 192.168.1.42:8443. …" — the placeholder is the endpoint.
    static func unreachableMessage(endpoint: String) -> String {
        L(
            "No answer from %@. Make sure your Mac is on and 'symvault serve' is running, then try again.",
            endpoint
        )
    }
}
