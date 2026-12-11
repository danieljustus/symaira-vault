import SwiftUI
import SymairaTheme
import UIKit
import VisionKit

/// Pairing entry point: scan the QR code shown by
/// `symvault device approval-pair`, or paste/type its JSON payload manually.
/// Manual entry exists both as an accessibility fallback and because QR
/// scanning needs a real camera — it never works in the iOS Simulator.
struct PairingScanView: View {
    @EnvironmentObject private var approvalsStore: ApprovalsStore
    @Environment(\.dismiss) private var dismiss

    @StateObject private var discovery = MacDiscovery()
    @State private var selectedMac: DiscoveredMac?
    @State private var manualPayload: String = ""
    @State private var deviceName: String = UIDevice.current.name
    @State private var showScanner = false
    @State private var copiedCommand = false

    var body: some View {
        SymairaSheetScaffold(
            title: L("Pair Approval Device"),
            dismiss: { dismiss() },
            primaryTitle: approvalsStore.isBusy ? L("Pairing…") : L("Pair Device"),
            primaryDisabled: manualPayload.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                || approvalsStore.isBusy,
            primary: { Task { await pair(manualPayload) } }
        ) {
            SymairaFormSection(L("This Device")) {
                SymairaFormRow(L("Device Name")) {
                    TextField(L("iPhone"), text: $deviceName)
                        .textFieldStyle(.symaira)
                        .multilineTextAlignment(.trailing)
                        .accessibilityLabel(L("Device Name"))
                }
            }

            macCommandSection

            SymairaFormSection(L("Scan"), footer: L("Point the camera at the QR code the command prints. iPhone and Mac must be on the same network.")) {
                if DataScannerViewController.isSupported && DataScannerViewController.isAvailable {
                    Button {
                        showScanner = true
                    } label: {
                        Label(L("Scan QR Code"), symairaIcon: .scan)
                            .frame(maxWidth: .infinity)
                    }
                    .symairaButtonStyle(.secondary)
                    .padding(.vertical, SymairaSpacing.small)
                } else {
                    Text(L("Camera scanning is not available on this device."))
                        .symairaText(.secondary)
                        .padding(.vertical, SymairaSpacing.small)
                }
            }

            nearbyMacsSection

            SymairaFormSection(L("Or Enter Manually"), footer: L("Paste the text shown below the QR code on your Mac.")) {
                TextField(L("Pairing code"), text: $manualPayload, axis: .vertical)
                    .lineLimit(3...6)
                    .textFieldStyle(.symaira)
                    .font(SymairaTypography.monoSmall)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .accessibilityLabel(L("Pairing code"))
                    .padding(.vertical, SymairaSpacing.small)
            }

            if let error = approvalsStore.error {
                SymairaNotice(message: error, tone: .critical) { approvalsStore.error = nil }
            }
        }
        .sheet(isPresented: $showScanner) {
            QRScannerRepresentable { scanned in
                showScanner = false
                Task { await pair(scanned) }
            }
        }
        .task { discovery.start() }
        .onDisappear { discovery.stop() }
    }

    /// #1739: the iPhone names where the code comes from instead of asking for a
    /// code "from your Mac". One command, copyable, so Universal Clipboard can
    /// carry it to the Mac in one paste; the macOS app stays the alternative.
    private var macCommandSection: some View {
        SymairaFormSection(
            L("Pair from Your Mac"),
            footer: L("Run this in Terminal on your Mac. It starts the vault server if none is running and prints the code to scan below.")
        ) {
            VStack(alignment: .leading, spacing: SymairaSpacing.small) {
                Text(verbatim: PairingSetupCommand.cli)
                    .symairaText(.monoSmall)
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(SymairaSpacing.small)
                    .background(SymairaTokens.canvas)
                    .clipShape(RoundedRectangle(cornerRadius: 6))
                    .accessibilityLabel(L("Mac pairing command"))
                HStack {
                    Spacer()
                    Button(copiedCommand ? L("Copied") : L("Copy Command")) { copyCommand() }
                        .symairaButtonStyle(.secondary)
                }
                Text(L("Using a Tailscale or other overlay address? Append %@ to the command.", PairingSetupCommand.overlayHint))
                    .symairaText(.secondary)
                Text(L("Or in the Symaira Vault app on your Mac: Vault > Pair iPhone (⇧⌘P)."))
                    .symairaText(.secondary)
            }
            .padding(.vertical, SymairaSpacing.small)
        }
    }

    private func copyCommand() {
        UIPasteboard.general.string = PairingSetupCommand.cli
        copiedCommand = true
        Task {
            try? await Task.sleep(for: .seconds(2))
            copiedCommand = false
        }
    }

    /// #1614: Macs that advertise `_symvault._tcp` while their "Pair iPhone"
    /// sheet is open. Picking one fills in the address; the one-time code and
    /// the pinned fingerprint still come from the scanned/pasted payload.
    @ViewBuilder
    private var nearbyMacsSection: some View {
        SymairaFormSection(
            L("Nearby Macs"),
            footer: L("Picking a Mac only fills in its address. The one-time code still comes from your Mac; the app never trusts a discovered address for the certificate.")
        ) {
            if discovery.macs.isEmpty {
                Text(discovery.unavailableReason
                     ?? L("No Mac found yet. On your Mac choose Vault > Pair iPhone and keep that window open."))
                    .symairaText(.secondary)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.vertical, SymairaSpacing.small)
            } else {
                ForEach(discovery.macs) { mac in
                    Button {
                        selectedMac = (selectedMac == mac) ? nil : mac
                    } label: {
                        HStack(spacing: SymairaSpacing.small) {
                            Image(symairaIcon: .device)
                                .foregroundStyle(SymairaTokens.ink2)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(verbatim: mac.name).symairaText(.body)
                                Text(verbatim: mac.endpointDescription)
                                    .symairaText(.monoSmall)
                                    .foregroundStyle(SymairaTokens.ink2)
                            }
                            Spacer()
                            if selectedMac == mac {
                                Image(systemName: "checkmark.circle.fill")
                                    .foregroundStyle(SymairaTokens.selected)
                            }
                        }
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .padding(.vertical, SymairaSpacing.xSmall)
                    .accessibilityLabel(L("%@, %@", mac.name, mac.endpointDescription))
                }
            }
        }
    }

    private func pair(_ raw: String) async {
        guard let data = raw.trimmingCharacters(in: .whitespacesAndNewlines).data(using: .utf8),
              let parsed = try? JSONDecoder().decode(ApprovalPairingPayload.self, from: data)
        else {
            approvalsStore.error = L("Could not read the pairing code. Copy the exact text shown by 'symvault device approval-pair'.")
            return
        }
        let payload = PairingEndpoint.merge(parsed, with: selectedMac)
        await approvalsStore.pair(with: payload, deviceName: deviceName)
        if approvalsStore.error == nil {
            dismiss()
        }
    }
}

/// Wraps VisionKit's DataScannerViewController to recognize a QR code and
/// hand its raw payload string back to SwiftUI.
private struct QRScannerRepresentable: UIViewControllerRepresentable {
    let onScan: (String) -> Void

    func makeUIViewController(context: Context) -> DataScannerViewController {
        let controller = DataScannerViewController(
            recognizedDataTypes: [.barcode(symbologies: [.qr])],
            qualityLevel: .balanced,
            isHighlightingEnabled: true
        )
        controller.delegate = context.coordinator
        try? controller.startScanning()
        return controller
    }

    func updateUIViewController(_ uiViewController: DataScannerViewController, context: Context) {}

    func makeCoordinator() -> Coordinator {
        Coordinator(onScan: onScan)
    }

    final class Coordinator: NSObject, DataScannerViewControllerDelegate {
        private let onScan: (String) -> Void
        private var handled = false

        init(onScan: @escaping (String) -> Void) {
            self.onScan = onScan
        }

        func dataScanner(_ dataScanner: DataScannerViewController, didAdd addedItems: [RecognizedItem], allItems: [RecognizedItem]) {
            guard !handled else { return }
            for item in addedItems {
                if case let .barcode(barcode) = item, let payload = barcode.payloadStringValue {
                    handled = true
                    onScan(payload)
                    return
                }
            }
        }
    }
}
