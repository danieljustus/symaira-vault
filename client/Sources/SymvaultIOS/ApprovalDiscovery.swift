import Combine
import Foundation
@preconcurrency import Network

/// One Mac found over Bonjour. Discovery yields the endpoint only: the
/// one-time code and the certificate fingerprint still come from the QR code
/// or the text payload, and nothing discovered here is trusted.
struct DiscoveredMac: Identifiable, Equatable, Sendable {
    /// Bonjour service name — unique per advertising Mac.
    let id: String
    let name: String
    let host: String
    let port: Int

    /// "host:port" for the list row.
    var endpointDescription: String {
        PairingEndpoint.authority(host: host, port: port)
    }
}

/// The one rule that joins discovery with pairing: a discovered Mac replaces
/// the address it was reached at, never the code or the pinned fingerprint.
enum PairingEndpoint {
    static func merge(
        _ payload: ApprovalPairingPayload, with discovered: DiscoveredMac?
    ) -> ApprovalPairingPayload {
        guard let discovered, discovered.port > 0, !discovered.host.isEmpty else {
            return payload
        }
        return ApprovalPairingPayload(
            host: discovered.host,
            port: discovered.port,
            code: payload.code,
            fingerprint: payload.fingerprint
        )
    }

    /// IPv6 literals are bracketed so the result is a valid URL authority.
    static func authority(host: String, port: Int) -> String {
        "\(host.contains(":") ? "[\(host)]" : host):\(port)"
    }
}

/// Browses `_symvault._tcp` and turns each service into a host/port pair by
/// connecting once and reading the resolved remote endpoint. Runs only while
/// the pairing sheet is open.
@MainActor
final class MacDiscovery: ObservableObject {
    /// The Bonjour service type the macOS app publishes (no trailing dot for
    /// `NWBrowser`).
    static let serviceType = "_symvault._tcp"

    @Published private(set) var macs: [DiscoveredMac] = []
    @Published private(set) var isBrowsing = false
    /// Set when browsing fails; the sheet then points at the QR/text path.
    @Published private(set) var unavailableReason: String?

    private let resolver = DiscoveryResolver()
    private var browser: NWBrowser?
    private let queue = DispatchQueue(label: "com.symaira.vault.discovery")

    func start() {
        stop()
        let parameters = NWParameters.tcp
        parameters.includePeerToPeer = true
        let browser = NWBrowser(
            for: .bonjour(type: Self.serviceType, domain: nil), using: parameters)
        browser.stateUpdateHandler = { [weak self] state in
            switch state {
            case .ready:
                Task { @MainActor in
                    self?.isBrowsing = true
                    self?.unavailableReason = nil
                }
            case .failed:
                Task { @MainActor in
                    self?.isBrowsing = false
                    self?.unavailableReason = L(
                        "Local network discovery is unavailable. Scan the QR code or enter the text instead."
                    )
                }
            default:
                break
            }
        }
        browser.browseResultsChangedHandler = { [weak self] results, _ in
            guard let self else { return }
            for result in results {
                guard case let .service(name, _, _, _) = result.endpoint else { continue }
                let resolver = self.resolver
                resolver.resolve(name: name, endpoint: result.endpoint) { mac in
                    guard let mac else { return }
                    Task { @MainActor in self.insert(mac) }
                }
            }
        }
        browser.start(queue: queue)
        self.browser = browser
        isBrowsing = true
        unavailableReason = nil
    }

    func stop() {
        browser?.cancel()
        browser = nil
        resolver.cancelAll()
        isBrowsing = false
    }

    private func insert(_ mac: DiscoveredMac) {
        if let index = macs.firstIndex(where: { $0.id == mac.id }) {
            guard macs[index] != mac else { return }
            macs[index] = mac
        } else {
            macs.append(mac)
            macs.sort { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
        }
    }
}

/// Resolves one Bonjour service to a host/port pair. Non-isolated so the
/// browser callback can use it directly; all mutable state is lock-guarded.
private final class DiscoveryResolver: @unchecked Sendable {
    private let queue = DispatchQueue(label: "com.symaira.vault.discovery.resolve")
    private let lock = NSLock()
    private var connections: [String: NWConnection] = [:]

    func resolve(
        name: String, endpoint: NWEndpoint,
        completion: @escaping @Sendable (DiscoveredMac?) -> Void
    ) {
        lock.lock()
        let alreadyResolving = connections[name] != nil
        lock.unlock()
        guard !alreadyResolving else { return }

        let connection = NWConnection(to: endpoint, using: .tcp)
        lock.lock()
        connections[name] = connection
        lock.unlock()

        connection.stateUpdateHandler = { [weak self, weak connection] state in
            switch state {
            case .ready:
                let resolved: DiscoveredMac? = {
                    guard case let .hostPort(host, port)? = connection?.currentPath?.remoteEndpoint
                    else { return nil }
                    return DiscoveredMac(
                        id: name,
                        name: name,
                        host: Self.describe(host),
                        port: Int(port.rawValue)
                    )
                }()
                completion(resolved)
                connection?.cancel()
                self?.forget(name)
            case .failed, .cancelled:
                self?.forget(name)
            default:
                break
            }
        }
        connection.start(queue: queue)
    }

    func cancelAll() {
        lock.lock()
        let open = connections.values
        connections.removeAll()
        lock.unlock()
        for connection in open {
            connection.cancel()
        }
    }

    private func forget(_ name: String) {
        lock.lock()
        connections[name] = nil
        lock.unlock()
    }

    /// `NWEndpoint.Host` only exposes its textual form; keep the bare address
    /// (no IPv6 scope id) so the value can go into a URL authority.
    private static func describe(_ host: NWEndpoint.Host) -> String {
        let text = host.debugDescription
        if let percent = text.firstIndex(of: "%") {
            return String(text[text.startIndex..<percent])
        }
        return text
    }
}
