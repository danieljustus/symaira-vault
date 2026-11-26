import SwiftUI
import SymairaTheme

struct UnlockView: View {
    @EnvironmentObject private var store: VaultStore
    @State private var showRepair = false
    @State private var topography = SymairaTopoModel()

    var body: some View {
        NavigationStack {
            SymairaPage(title: L("Unlock Vault"), subtitle: store.identityMode.label) {
                VStack(alignment: .leading, spacing: SymairaSpacing.large) {
                    if store.isBusy {
                        SymairaLoadingState(L("Unlocking…"))
                            .frame(maxWidth: .infinity, minHeight: SymairaPageLayout.stateHeight)
                    } else {
                        if let publicKey = store.publicKey { RecipientKeyView(publicKey: publicKey) }
                        Button(L("Unlock Vault")) { Task { await store.unlock() } }
                            .symairaButtonStyle(.primary)
                        if store.canRepair {
                            Button(L("Re-pair this device")) { showRepair = true }
                                .symairaButtonStyle(.secondary)
                            ResetIdentityControl()
                        }
                    }
                    if let error = store.error {
                        SymairaNotice(title: L("Vault Still Locked"), message: error, tone: .critical) {
                            store.error = nil
                        }
                    }
                }
            }
            .symairaTopography(topography)
            .toolbar(.hidden, for: .navigationBar)
        }
        .onAppear { topography.state = .input }
        .sheet(isPresented: $showRepair) {
            NavigationStack {
                Form { IdentityModeChoices(repair: true) }
                    .navigationTitle(L("Re-pair this device"))
                    .toolbar { Button(L("Done")) { showRepair = false } }
            }
            .onChange(of: store.canRepair) { _, canRepair in if !canRepair { showRepair = false } }
        }
    }
}
