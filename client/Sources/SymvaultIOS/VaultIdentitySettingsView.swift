import SwiftUI

struct VaultIdentitySettingsView: View {
    @EnvironmentObject private var store: VaultStore
    @State private var confirmDowngrade = false

    var body: some View {
        NavigationStack {
            Form {
                Section(L("Device identity")) {
                    LabeledContent(L("Approval"), value: store.identityMode.label)
                    LabeledContent(L("Value gate"), value: store.configGateOff ? L("off (ignored on this device)") : L("Required"))
                    if store.identityMode == .biometry {
                        Button(L("Switch to device passcode")) { confirmDowngrade = true }
                            .disabled(store.isBusy || store.valueBusy)
                    }
                    ResetIdentityControl()
                }
                if let publicKey = store.publicKey { RecipientKeyView(publicKey: publicKey) }
                if store.isBusy { ProgressView(L("Verifying device identity…")) }
                if let error = store.error { Text(error).foregroundStyle(.red) }
            }
            .navigationTitle(L("Settings"))
            .confirmationDialog(L("Switch to device passcode?"), isPresented: $confirmDowngrade, titleVisibility: .visible) {
                Button(L("Switch to device passcode")) { Task { await store.downgrade() } }
            } message: {
                Text(L("Device passcode protection is weaker than Face ID-only protection."))
            }
        }
    }
}

struct RecipientKeyView: View {
    let publicKey: String

    var body: some View {
        Section(L("Vault recipient")) {
            Text(L("Add this device’s public key as a recipient on your Mac to share entries."))
            Text(verbatim: publicKey).font(.footnote.monospaced()).textSelection(.enabled)
        }
    }
}

struct ResetIdentityControl: View {
    @EnvironmentObject private var store: VaultStore
    @State private var isPresented = false
    @State private var typed = ""

    var body: some View {
        Button(L("Reset this device’s vault identity"), role: .destructive) {
            typed = ""
            isPresented = true
        }
        .disabled(store.isBusy || store.valueBusy)
        .alert(L("Reset this device’s vault identity?"), isPresented: $isPresented) {
            TextField(IdentityLifecycle.resetConfirmation, text: $typed)
                .autocorrectionDisabled()
            Button(L("Cancel"), role: .cancel) { typed = "" }
            Button(L("Reset"), role: .destructive) {
                let confirmation = typed
                typed = ""
                Task { await store.reset(confirmation: confirmation) }
            }
            .disabled(typed != IdentityLifecycle.resetConfirmation)
        } message: {
            Text(L("Type RESET to delete this device’s identity. Your vault on the server is unchanged. You must re-pair this device to use it again."))
        }
    }
}
