import SwiftUI
import UserNotifications

@main
struct VigilApp: App {
    @Environment(\.scenePhase) private var scenePhase
    @StateObject private var store = VulnStore.shared

    init() {
        UNUserNotificationCenter.current().delegate = NotificationDelegate.shared
    }

    var body: some Scene {
        WindowGroup {
            RootView()
                .environmentObject(store)
                .task {
                    _ = await Notifier.requestAuthorization()
                    BackgroundRefresh.schedule()
                    await store.refresh(trigger: .launch)
                }
        }
        .onChange(of: scenePhase) { _, phase in
            if phase == .background { BackgroundRefresh.schedule() }
        }
        .backgroundTask(.appRefresh(BackgroundRefresh.identifier)) {
            BackgroundRefresh.schedule()
            await VulnStore.shared.refresh(trigger: .background)
        }
    }
}
