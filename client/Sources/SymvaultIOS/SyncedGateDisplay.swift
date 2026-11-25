import Foundation
import Yams

/// Display only. F23's enforcement stays in Rust, regardless of this parser,
/// missing files, or a config edit between rendering and a value request.
enum SyncedGateDisplay {
    private struct Config: Decodable {
        struct Security: Decodable { let value_approval: String? }
        let security: Security?
    }

    static func configuredOff(_ text: String) -> Bool {
        (try? YAMLDecoder().decode(Config.self, from: text))?.security?.value_approval == "off"
    }

    static func configuredOff(in directory: URL) -> Bool {
        guard let data = try? String(contentsOf: directory.appendingPathComponent("config.yaml"), encoding: .utf8)
        else { return false }
        return configuredOff(data)
    }
}
