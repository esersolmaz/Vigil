import Foundation
import WidgetKit

/// Writes the dashboard summary for the widgets and asks WidgetKit to redraw them when it changed.
@MainActor
enum WidgetBridge {
    static func update() {
        let store = VulnStore.shared
        let stats = DashboardStats(store: store)
        let triage = TriageStore.shared
        let inventory = InventoryStore.shared
        let open = triage.open(inventory.findings)
        let level: WidgetSnapshot.Level = switch stats.level {
        case .loading: .loading
        case .calm: .calm
        case .attention: .attention
        case .action: .action
        }
        let snapshot = WidgetSnapshot(
            level: level,
            headline: stats.headline,
            openAlerts: stats.alerts3d,
            newKEV7d: stats.kev7d,
            hasInventory: !inventory.sources.isEmpty,
            inventoryOpen: open.count,
            inventoryKEV: open.filter(\.advisory.inKEV).count,
            pendingIOS: store.pendingIOSUpdate?.shortName,
            installedIOS: store.installedIOS,
            latestKEV: store.items.filter(\.inKEV)
                .sorted { ($0.kevDateAdded ?? .distantPast) > ($1.kevDateAdded ?? .distantPast) }
                .prefix(3).map { .init(id: $0.id, title: $0.title, score: $0.score) },
            updated: Date())
        if snapshot.save() { WidgetCenter.shared.reloadAllTimelines() }
    }
}
