import Foundation

/// The one command the pairing screen shows. It starts the Mac's vault server
/// when none is running there and prints the code to scan, so re-pairing needs
/// no second terminal window and no knowledge of where the code comes from.
///
/// Shared by `PairingScanView` and `PairingCommandTests`: the app can never show
/// or copy a command the CLI does not accept. This file is part of the SwiftPM
/// `SymvaultIOS` target (the view itself is app-only), which is what lets the
/// simulator test bundle assert the exact text.
enum PairingSetupCommand {
    /// Shown verbatim and copied by the section's Copy button.
    static let cli = "symvault device approval-pair --start-server"
    /// Appended when the Mac is reached through a Tailscale/overlay address.
    static let overlayHint = "--host <address>"
}
