import SwiftUI
import SymairaTheme

struct EnrollView: View {
    var body: some View {
        NavigationStack {
            SymairaPage(title: L("Symaira Vault"), subtitle: L("Your vault, read-only on this iPhone")) {
                IdentityModeChoices(repair: false)
            }
            .toolbar(.hidden, for: .navigationBar)
        }
    }
}

struct IdentityModeChoices: View {
    @EnvironmentObject private var store: VaultStore
    let repair: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: SymairaSpacing.large) {
            Text(repair
                 ? L("Re-pairing creates a new device identity. Add its public key as a recipient on your Mac to share entries again.")
                 : L("The device identity stays on this iPhone. Only its public key is shared with your Mac."))
            Button(L("Use Face ID")) { Task { await store.enroll(mode: .biometry, repair: repair) } }
                .symairaButtonStyle(.primary)
                .disabled(store.isBusy)
            Button(L("Use device passcode instead")) { Task { await store.enroll(mode: .userPresence, repair: repair) } }
                .symairaButtonStyle(.secondary)
                .disabled(store.isBusy)
            Text(L("Device passcode protection is weaker than Face ID-only protection.")).symairaText(.secondary)
            if store.isBusy { ProgressView(L("Verifying device identity…")) }
            if let error = store.error {
                SymairaNotice(message: error, tone: .critical) { store.error = nil }
            }
        }
    }
}
