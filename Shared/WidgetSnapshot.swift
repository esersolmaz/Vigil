import Foundation

/// The summary the app writes for its widgets. Shared through the App Group container.
struct WidgetSnapshot: Codable, Equatable {
    enum Level: String, Codable { case loading, calm, attention, action }

    struct Item: Codable, Equatable, Identifiable {
        var id: String
        var title: String
        var score: Double?
    }

    var level: Level
    var headline: String
    var openAlerts: Int
    var newKEV7d: Int
    var hasInventory: Bool
    var inventoryOpen: Int
    var inventoryKEV: Int
    var pendingIOS: String?
    var installedIOS: String
    var latestKEV: [Item]
    var updated: Date

    /// Open items the user still has to look at.
    var openTotal: Int { openAlerts + inventoryOpen }

    var symbol: String {
        switch level {
        case .loading: "shield.lefthalf.filled"
        case .calm: "checkmark.shield.fill"
        case .attention: "exclamationmark.shield.fill"
        case .action: "xmark.shield.fill"
        }
    }

    static let preview = WidgetSnapshot(
        level: .attention, headline: "3 alerts to review", openAlerts: 3, newKEV7d: 12,
        hasInventory: true, inventoryOpen: 2, inventoryKEV: 0, pendingIOS: nil, installedIOS: "27.2.1",
        latestKEV: [
            Item(id: "CVE-2026-105519", title: "Microsoft Windows Improper Resolution of Path Equivalence", score: 8.1),
            Item(id: "CVE-2026-147577", title: "Fortinet FortiAnalyzer Improper Authentication", score: 9.8),
            Item(id: "CVE-2026-140097", title: "Vite Improper Encoding or Escaping of Output", score: nil),
        ],
        updated: Date())

    // MARK: Storage

    static var groupID: String? { Bundle.main.object(forInfoDictionaryKey: "VigilAppGroup") as? String }

    static var url: URL? {
        groupID.flatMap { FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: $0) }?
            .appendingPathComponent("widget.json")
    }

    static func load() -> WidgetSnapshot? {
        guard let url, let data = try? Data(contentsOf: url) else { return nil }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return try? decoder.decode(WidgetSnapshot.self, from: data)
    }

    /// Returns false when nothing changed, so the caller can skip reloading widget timelines.
    @discardableResult
    func save() -> Bool {
        guard let url = Self.url else { return false }
        var old = Self.load()
        old?.updated = updated
        if old == self { return false }
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        guard let data = try? encoder.encode(self) else { return false }
        try? data.write(to: url, options: [.atomic])
        return true
    }
}
