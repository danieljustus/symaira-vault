import SwiftUI
import SymairaTheme

@main
struct SymvaultIOSApp: App {
    @StateObject private var store = VaultStore()
    @StateObject private var approvalsStore = ApprovalsStore()
    @Environment(\.scenePhase) private var phase

    var body: some Scene {
        WindowGroup {
            ZStack {
                switch store.install {
                case .checking:
                    ProgressView(L("Checking device identity…"))
                case .failed:
                    VStack {
                        if let error = store.error { Text(error) }
                        Button(L("Try Again")) { Task { await store.classify() } }
                    }
                case .fresh:
                    EnrollView()
                case .existing:
                    if store.isUnlocked { MainTabView() } else { UnlockView() }
                }
            }
            .overlay {
                if phase != .active { Color(uiColor: .systemBackground).ignoresSafeArea().accessibilityHidden(true) }
            }
            .onChange(of: phase, initial: true) { _, phase in store.sceneChanged(phase) }
            .task {
                await store.classify()
                if store.install == .existing { await store.unlock() }
            }
            .onChange(of: store.install) { before, after in
                // Only genuinely fresh enrolment clears any stale approval-device session.
                if before == .fresh, after == .existing { approvalsStore.unpair() }
            }
            .environmentObject(store)
            .environmentObject(approvalsStore)
            .tint(SymairaTokens.selected)
        }
    }
}

/// Signed-in shell: the vault and the approval device, native `TabView` (IOS-1).
struct MainTabView: View {
    enum Tab: Hashable { case vault, approvals, settings }

    @EnvironmentObject private var approvalsStore: ApprovalsStore
    @State private var tab: Tab = .vault

    var body: some View {
        TabView(selection: $tab) {
            EntryListView()
                // The tab bar renders only Image, so the icon is a still (IOS-6).
                .tabItem { Label { Text(L("Vault")) } icon: { Image(symairaIcon: .productVault) } }
                .tag(Tab.vault)
            ApprovalsListView()
                .tabItem { Label { Text(L("Approvals")) } icon: { Image(symairaIcon: .shieldCheck) } }
                .badge(approvalsStore.pending.count)
                .tag(Tab.approvals)
            VaultIdentitySettingsView()
                .tabItem { Label(L("Settings"), systemImage: "gearshape") }
                .tag(Tab.settings)
        }
    }
}
