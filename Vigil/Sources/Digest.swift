import Foundation
import UserNotifications

/// Non-urgent alerts collected for the daily digest notification.
struct DigestQueue: Codable, Equatable {
    struct Item: Codable, Equatable {
        enum Kind: String, Codable { case vuln, advisory }
        var id: String
        var title: String
        var kind: Kind
        var score: Double?
        var added: Date
    }

    var items: [Item] = []

    /// The latest digest time at or before `now`, at `hour`:00 local time.
    static func lastDigest(before now: Date, hour: Int, calendar: Calendar = .current) -> Date {
        let today = calendar.date(bySettingHour: hour, minute: 0, second: 0, of: now) ?? now
        return today <= now ? today : calendar.date(byAdding: .day, value: -1, to: today) ?? today
    }

    /// The next digest time strictly after `now`.
    static func nextDigest(after now: Date, hour: Int, calendar: Calendar = .current) -> Date {
        let today = calendar.date(bySettingHour: hour, minute: 0, second: 0, of: now) ?? now
        return today > now ? today : calendar.date(byAdding: .day, value: 1, to: today) ?? today
    }

    /// Adds items, skipping ids already queued.
    mutating func add(_ new: [Item]) {
        for item in new where !items.contains(where: { $0.id == item.id }) { items.append(item) }
    }

    /// Items queued before the last digest time were in the notification that already fired.
    mutating func dropDelivered(now: Date, hour: Int, calendar: Calendar = .current) {
        let last = Self.lastDigest(before: now, hour: hour, calendar: calendar)
        items.removeAll { $0.added < last }
    }

    /// Highest score first.
    var sorted: [Item] { items.sorted { ($0.score ?? -1) > ($1.score ?? -1) } }
}

enum Digest {
    static let requestID = "daily-digest"
    private static let storageKey = "digestQueue.v1"

    static func load() -> DigestQueue {
        UserDefaults.standard.data(forKey: storageKey).flatMap { try? JSONDecoder().decode(DigestQueue.self, from: $0) } ?? DigestQueue()
    }

    private static func save(_ q: DigestQueue) {
        if let data = try? JSONEncoder().encode(q) { UserDefaults.standard.set(data, forKey: storageKey) }
    }

    /// Queues items and reschedules the pending digest notification with the new contents.
    static func enqueue(_ items: [DigestQueue.Item], hour: Int) async {
        var q = load()
        q.dropDelivered(now: Date(), hour: hour)
        q.add(items)
        save(q)
        await schedule(q, hour: hour)
    }

    /// Called after refreshes and when settings change: forgets what was delivered and keeps the pending notification current.
    static func sync(enabled: Bool, hour: Int) async {
        var q = load()
        if !enabled {
            // Turning the digest off: deliver what was waiting now instead of losing it.
            UNUserNotificationCenter.current().removePendingNotificationRequests(withIdentifiers: [requestID])
            q.dropDelivered(now: Date(), hour: hour)
            if !q.items.isEmpty, let content = content(for: q) {
                try? await UNUserNotificationCenter.current().add(UNNotificationRequest(identifier: "digest-now-\(Date().timeIntervalSince1970)", content: content, trigger: nil))
            }
            save(DigestQueue())
            return
        }
        q.dropDelivered(now: Date(), hour: hour)
        save(q)
        await schedule(q, hour: hour)
    }

    private static func schedule(_ q: DigestQueue, hour: Int) async {
        let center = UNUserNotificationCenter.current()
        center.removePendingNotificationRequests(withIdentifiers: [requestID])
        guard let content = content(for: q) else { return }
        let next = DigestQueue.nextDigest(after: Date(), hour: hour)
        let parts = Calendar.current.dateComponents([.year, .month, .day, .hour, .minute], from: next)
        let trigger = UNCalendarNotificationTrigger(dateMatching: parts, repeats: false)
        try? await center.add(UNNotificationRequest(identifier: requestID, content: content, trigger: trigger))
    }

    static func content(for q: DigestQueue) -> UNMutableNotificationContent? {
        guard !q.items.isEmpty else { return nil }
        let content = UNMutableNotificationContent()
        content.title = String(localized: "Daily digest: \(q.items.count) new entries")
        let vulns = q.items.filter { $0.kind == .vuln }.count
        let advisories = q.items.count - vulns
        var parts: [String] = []
        if vulns > 0 { parts.append(String(localized: "\(vulns) matching your rules")) }
        if advisories > 0 { parts.append(String(localized: "\(advisories) in your inventory")) }
        content.subtitle = parts.joined(separator: " · ")
        content.body = q.sorted.prefix(4).map { item in
            item.score.map { "\(item.id) (\(String(format: "%.1f", $0)))" } ?? item.id
        }.joined(separator: ", ")
        content.sound = .default
        content.threadIdentifier = "digest"
        content.userInfo = ["tab": advisories > vulns ? "inventory" : "feed"]
        return content
    }
}
