#if os(macOS)
  import AppKit
  import CoreImage
  import SwiftUI
  import SymairaTheme

  /// `symvault device approval-pair --json`: the machine-readable pairing
  /// payload. `expires_at` is informational only; the QR code and the copyable
  /// text carry exactly the four fields the iPhone decodes.
  struct PairingReport: Decodable, Equatable, Sendable {
    let host: String
    let port: Int
    let code: String
    let fingerprint: String
    let expiresAt: String

    enum CodingKeys: String, CodingKey {
      case host
      case port
      case code
      case fingerprint
      case expiresAt = "expires_at"
    }
  }

  /// The payload encoded into the QR code, byte-compatible with what
  /// `approval-pair` prints in its terminal QR: the same four fields the iOS
  /// `ApprovalPairingPayload` decodes.
  struct PairingQRPayload: Encodable, Sendable {
    let host: String
    let port: Int
    let code: String
    let fingerprint: String

    init(report: PairingReport) {
      host = report.host
      port = report.port
      code = report.code
      fingerprint = report.fingerprint
    }

    func encoded() throws -> String {
      let encoder = JSONEncoder()
      encoder.outputFormatting = [.sortedKeys]
      let data = try encoder.encode(self)
      return String(decoding: data, as: UTF8.self)
    }
  }

  /// Why the CLI produced no pairing payload. `isLoopbackOnly` and
  /// `serverNotRunning` pick the explanation the sheet shows.
  struct PairingFailure: Error, Equatable, Sendable {
    enum Kind: Equatable, Sendable {
      case notRunnable
      case serverNotRunning
      case loopbackOnly
      case other
    }

    let kind: Kind
    let detail: String
  }

  /// Runs the bundled/installed `symvault` for the pairing command. Kept tiny
  /// and Foundation-only so the sheet owns the whole flow: the CLI still mints
  /// the code (and therefore still asks for the access grant).
  enum PairingCLI {
    static let arguments = ["--color", "never", "device", "approval-pair", "--json"]

    static func pairing(binary: String?) async -> Result<PairingReport, PairingFailure> {
      guard let binary, !binary.isEmpty else {
        return .failure(
          PairingFailure(
            kind: .notRunnable,
            detail: L("symvault was not found. Check the runtime in Settings.")))
      }
      return await withCheckedContinuation { continuation in
        DispatchQueue.global(qos: .userInitiated).async {
          let process = Process()
          process.executableURL = URL(fileURLWithPath: binary)
          process.arguments = arguments
          let stdout = Pipe()
          let stderr = Pipe()
          process.standardOutput = stdout
          process.standardError = stderr
          do {
            try process.run()
          } catch {
            continuation.resume(
              returning: .failure(
                PairingFailure(kind: .notRunnable, detail: error.localizedDescription)))
            return
          }
          let output = stdout.fileHandleForReading.readDataToEndOfFile()
          let errors = stderr.fileHandleForReading.readDataToEndOfFile()
          process.waitUntilExit()
          continuation.resume(
            returning: decode(
              status: process.terminationStatus,
              stdout: output,
              stderr: String(decoding: errors, as: UTF8.self)))
        }
      }
    }

    /// Classifies one CLI run. The stderr text is the CLI's own English
    /// sentence; the sheet adds localized guidance around it.
    static func decode(
      status: Int32, stdout: Data, stderr: String
    ) -> Result<PairingReport, PairingFailure> {
      if status == 0, let report = try? JSONDecoder().decode(PairingReport.self, from: stdout) {
        return .success(report)
      }
      let detail = stderr
        .split(separator: "\n")
        .map { $0.hasPrefix("Error: ") ? $0.dropFirst("Error: ".count) : $0 }
        .reduce(into: [String]()) { lines, line in
          // cobra prints the failure from both the command and the root
          // executor; show the sentence once.
          if lines.last != String(line) { lines.append(String(line)) }
        }
        .joined(separator: "\n")
      let kind: PairingFailure.Kind
      if detail.contains("loopback-only") {
        kind = .loopbackOnly
      } else if detail.contains("is 'symvault serve' running?") {
        kind = .serverNotRunning
      } else {
        kind = .other
      }
      return .failure(
        PairingFailure(
          kind: kind,
          detail: detail.isEmpty ? L("The pairing command failed.") : detail))
    }
  }

  /// Renders the pairing payload as a QR code with CoreImage's built-in
  /// `CIQRCodeGenerator`, scaled to whole pixels so the modules stay crisp.
  enum PairingQRCode {
    static func image(for payload: String, scale: CGFloat = 8) -> NSImage? {
      guard
        let filter = CIFilter(name: "CIQRCodeGenerator"),
        let data = payload.data(using: .utf8)
      else { return nil }
      filter.setValue(data, forKey: "inputMessage")
      // Medium correction matches the CLI's terminal QR (EcLevel::M).
      filter.setValue("M", forKey: "inputCorrectionLevel")
      guard let output = filter.outputImage else { return nil }
      let scaled = output.transformed(by: CGAffineTransform(scaleX: scale, y: scale))
      guard let cgImage = CIContext().createCGImage(scaled, from: scaled.extent) else {
        return nil
      }
      return NSImage(
        cgImage: cgImage,
        size: NSSize(width: scaled.extent.width, height: scaled.extent.height))
    }
  }

  /// Publishes the running approval server as `_symvault._tcp` while the
  /// pairing sheet is open, so the iPhone can list this Mac. Discovery only
  /// fills host and port: the code and the pinned fingerprint still come from
  /// the QR/text payload, and nothing about trust is announced here.
  @MainActor
  final class BonjourAdvertiser {
    static let serviceType = "_symvault._tcp."
    private var service: NetService?

    func publish(port: Int) {
      stop()
      guard port > 0, port <= Int(Int32.max) else { return }
      let name = Host.current().localizedName ?? ProcessInfo.processInfo.hostName
      let service = NetService(
        domain: "local.", type: Self.serviceType, name: name, port: Int32(port))
      service.publish()
      self.service = service
    }

    func stop() {
      service?.stop()
      service = nil
    }
  }

  /// "Pair iPhone": one CLI run, a QR code, the copyable text payload, and
  /// actionable guidance when the server only listens on loopback.
  struct PairIPhoneSheet: View {
    let binaryPath: String?
    @Environment(\.dismiss) private var dismiss

    @State private var phase: Phase = .idle
    @State private var advertiser: BonjourAdvertiser?
    @State private var copied = false

    enum Phase {
      case idle
      case running
      case ready(PairingReport, String, NSImage?)
      case failed(PairingFailure)
    }

    var body: some View {
      SymairaSheetScaffold(
        title: L("Pair iPhone"),
        dismiss: { dismiss() },
        primaryTitle: L("Generate a New Code"),
        primaryDisabled: isRunning,
        primary: { Task { await generate() } }
      ) {
        content
      }
      .frame(width: 560)
      .task {
        if case .idle = phase { await generate() }
      }
      .onDisappear { advertiser?.stop() }
    }

    private var isRunning: Bool {
      if case .running = phase { return true }
      return false
    }

    @ViewBuilder
    private var content: some View {
      switch phase {
      case .idle, .running:
        SymairaLoadingState(L("Generating a pairing code…"))
          .frame(maxWidth: .infinity)
      case .ready(let report, let text, let qr):
        ready(report: report, text: text, qr: qr)
      case .failed(let failure):
        failed(failure)
      }
    }

    private func ready(report: PairingReport, text: String, qr: NSImage?) -> some View {
      VStack(alignment: .leading, spacing: SymairaSpacing.large) {
        SymairaFormSection(
          L("Pairing Code"),
          footer: L(
            "Scan this code with Symaira Vault on your iPhone, or paste the text below into the app. A code is valid for a few minutes."
          )
        ) {
          HStack(alignment: .top, spacing: SymairaSpacing.large) {
            VStack(spacing: SymairaSpacing.small) {
              if let qr {
                Image(nsImage: qr)
                  .interpolation(.none)
                  .resizable()
                  .frame(width: 180, height: 180)
                  .padding(SymairaSpacing.small)
                  .background(Color.white)
                  .clipShape(RoundedRectangle(cornerRadius: 8))
                  .accessibilityLabel(L("Pairing QR code"))
              } else {
                Text(L("The QR code could not be drawn. Use the text below."))
                  .symairaText(.secondary)
                  .frame(width: 180)
              }
            }
            VStack(alignment: .leading, spacing: SymairaSpacing.small) {
              SymairaFormRow(L("Mac")) {
                Text(verbatim: "\(report.host):\(report.port)")
                  .symairaText(.monoSmall)
                  .textSelection(.enabled)
              }
              SymairaFormRow(L("Code")) {
                Text(verbatim: report.code)
                  .symairaText(.monoSmall)
                  .textSelection(.enabled)
              }
              SymairaFormRow(L("Expires")) {
                Text(verbatim: report.expiresAt)
                  .symairaText(.monoSmall)
              }
              Spacer(minLength: 0)
            }
          }
        }

        SymairaFormSection(
          L("Or Enter Manually"),
          footer: L(
            "The text carries the one-time code and the certificate fingerprint your iPhone pins; the code alone is not enough to approve anything."
          )
        ) {
          Text(verbatim: text)
            .symairaText(.monoSmall)
            .textSelection(.enabled)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(SymairaSpacing.small)
            .background(SymairaTokens.canvas)
            .clipShape(RoundedRectangle(cornerRadius: 6))
          HStack {
            Spacer()
            Button(copied ? L("Copied") : L("Copy Text")) { copy(text) }
              .symairaButtonStyle(.secondary)
          }
          .padding(.vertical, SymairaSpacing.small)
        }
      }
    }

    private func failed(_ failure: PairingFailure) -> some View {
      VStack(alignment: .leading, spacing: SymairaSpacing.large) {
        SymairaNotice(message: failure.detail, tone: .critical)
        SymairaFormSection(L("Pairing Code"), footer: guidance(failure)) {
          VStack(alignment: .leading, spacing: SymairaSpacing.small) {
            Text(headline(failure))
              .symairaText(.body)
            if let command = command(failure) {
              Text(verbatim: command)
                .symairaText(.monoSmall)
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(SymairaSpacing.small)
                .background(SymairaTokens.canvas)
                .clipShape(RoundedRectangle(cornerRadius: 6))
              HStack {
                Spacer()
                Button(L("Copy Command")) { copy(command) }
                  .symairaButtonStyle(.secondary)
              }
            }
          }
          .padding(.vertical, SymairaSpacing.small)
        }
      }
    }

    private func headline(_ failure: PairingFailure) -> String {
      switch failure.kind {
      case .notRunnable:
        return L("symvault was not found. Check the runtime in Settings.")
      case .serverNotRunning:
        return L("The approval server is not running. Start it, then generate a new code.")
      case .loopbackOnly:
        return L("The server is listening only on this Mac, so your iPhone cannot reach it.")
      case .other:
        return L("The pairing code could not be created.")
      }
    }

    private func guidance(_ failure: PairingFailure) -> String? {
      switch failure.kind {
      case .loopbackOnly:
        return L(
          "Restart the server on the network your iPhone uses and generate a new code afterwards. Keep the same network for approving: the phone pins this server's certificate."
        )
      case .serverNotRunning:
        return L(
          "Start the server on the network your iPhone uses, then generate a new code. On a Mac with an overlay network this is the overlay address."
        )
      case .other:
        return L(
          "If the server moved, restart it on the network your iPhone uses and generate a new code."
        )
      case .notRunnable:
        return nil
      }
    }

    private func command(_ failure: PairingFailure) -> String? {
      switch failure.kind {
      case .loopbackOnly, .serverNotRunning:
        return "symvault mcp --bind \"$(ipconfig getifaddr en0)\" --port 8443"
      case .other, .notRunnable:
        return nil
      }
    }

    private func copy(_ text: String) {
      NSPasteboard.general.clearContents()
      NSPasteboard.general.setString(text, forType: .string)
      copied = true
      Task {
        try? await Task.sleep(for: .seconds(2))
        copied = false
      }
    }

    private func generate() async {
      phase = .running
      copied = false
      switch await PairingCLI.pairing(binary: binaryPath) {
      case .success(let report):
        let text = (try? PairingQRPayload(report: report).encoded()) ?? ""
        let qr = text.isEmpty ? nil : PairingQRCode.image(for: text)
        phase = .ready(report, text, qr)
        // Advertise only while a reachable payload exists and this sheet is
        // open; stopping happens when the sheet closes or on a new attempt.
        let advertiser = BonjourAdvertiser()
        self.advertiser = advertiser
        advertiser.publish(port: report.port)
      case .failure(let failure):
        advertiser?.stop()
        advertiser = nil
        phase = .failed(failure)
      }
    }
  }
#endif
