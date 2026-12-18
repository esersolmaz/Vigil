import SwiftUI
import UserNotifications

@main
struct VigilApp: App {
    @Environment(\.scenePhase) private var scenePhase
    @StateObject private var store = VulnStore.shared
    @StateObject private var inventory = InventoryStore.shared
    @StateObject private var triage = TriageStore.shared
    @StateObject private var notes = NoteStore.shared
    @StateObject private var explainer = ExplanationStore.shared
    @StateObject private var exploits = ExploitIndex.shared
    @StateObject private var vendors = VendorStore.shared

    init() {
        UNUserNotificationCenter.current().delegate = NotificationDelegate.shared
    }

    var body: some Scene {
        WindowGroup {
            RootView()
                .environmentObject(store)
                .environmentObject(inventory)
                .environmentObject(triage)
                .environmentObject(notes)
                .environmentObject(explainer)
                .environmentObject(exploits)
                .environmentObject(vendors)
                .task {
                    InventoryStore.followInventory(inventory.sources)
                    _ = await Notifier.requestAuthorization()
                    BackgroundRefresh.schedule()
                    await Notifier.scheduleSigning(enabled: store.settings.notifySigning)
                    await store.refresh(trigger: .launch)
                }
        }
        .onChange(of: scenePhase) { _, phase in
            if phase == .background {
                BackgroundRefresh.schedule()
                WidgetBridge.update()
            }
        }
        .backgroundTask(.appRefresh(BackgroundRefresh.identifier)) {
            BackgroundRefresh.schedule()
            await Notifier.scheduleSigning(enabled: VulnStore.shared.settings.notifySigning)
            await VulnStore.shared.refresh(trigger: .background)
        }
    }
}
