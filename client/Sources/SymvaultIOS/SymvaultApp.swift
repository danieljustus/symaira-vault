import SwiftUI
import SymairaTheme
import BackgroundTasks
import UserNotifications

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
            .onChange(of: phase) { _, newPhase in
                // Ask iOS for a background refresh slot once the app leaves the
                // foreground; a pending request then still reaches the user.
                if newPhase == .background { BackgroundApprovalRefresh.schedule() }
            }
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
        // #1681: one background poll while the app is not in the foreground;
        // `backgroundTask` is a Scene modifier, so it sits on the WindowGroup.
        .backgroundTask(.appRefresh(BackgroundApprovalRefresh.taskIdentifier)) {
            await BackgroundApprovalRefresh.run()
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

/// #1681: a pending request reaches the user without the app in the
/// foreground. `BGAppRefreshTask` (through SwiftUI's `backgroundTask`
/// modifier) performs one poll and posts a generic local notification; there
/// is no APNs, and the notification text carries no path, agent name, token
/// or pairing code, so a lock screen reveals only that something is waiting.
///
/// This lives in the app target (excluded from the SwiftPM library) because
/// `BackgroundTasks` is iOS-only.
enum BackgroundApprovalRefresh {
    static let taskIdentifier = "com.symaira.vault.ios.approvals-refresh"

    /// Asks iOS for the next background slot. The Simulator and a device with
    /// Background App Refresh switched off reject the request; the foreground
    /// poll keeps working, so the failure stays silent.
    static func schedule() {
        let request = BGAppRefreshTaskRequest(identifier: taskIdentifier)
        request.earliestBeginDate = Date(timeIntervalSinceNow: 15 * 60)
        try? BGTaskScheduler.shared.submit(request)
    }

    @MainActor
    static func run() async {
        schedule()
        guard let session = try? ApprovalSessionStore.read() else { return }
        let client = ApprovalDeviceClient()
        guard let pending = try? await client.fetchPendingApprovals(session: session) else {
            return
        }
        guard let notice = ApprovalPendingNotice.make(pending: pending) else { return }
        await post(notice)
    }

    private static func post(_ notice: ApprovalPendingNotice) async {
        let center = UNUserNotificationCenter.current()
        switch await center.notificationSettings().authorizationStatus {
        case .notDetermined:
            guard (try? await center.requestAuthorization(options: [.alert, .sound])) == true else {
                return
            }
        case .authorized, .provisional, .ephemeral:
            break
        default:
            return
        }
        let content = UNMutableNotificationContent()
        content.title = notice.title
        content.body = notice.body
        content.sound = .default
        // One stable identifier: a second poll replaces the first notice
        // instead of stacking lock-screen entries.
        try? await center.add(
            UNNotificationRequest(identifier: "approval-pending", content: content, trigger: nil))
    }
}
