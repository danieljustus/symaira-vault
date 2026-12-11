import Foundation
import Testing

@testable import SymvaultIOS

/// #1739: the pairing screen shows exactly one Mac command. The view and this
/// test share the constant, so the text a user copies can never drift from the
/// CLI invocation it is supposed to be.
struct PairingCommandTests {
    @Test func theScreenShowsTheCLICommandWithTheStartFlag() {
        #expect(PairingSetupCommand.cli == "symvault device approval-pair --start-server")
    }

    @Test func theOverlayHintIsAppendedToTheSameCommand() {
        #expect(
            PairingSetupCommand.cli + " " + PairingSetupCommand.overlayHint
                == "symvault device approval-pair --start-server --host <address>"
        )
    }
}
