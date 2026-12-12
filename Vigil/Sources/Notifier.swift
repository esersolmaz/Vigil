import Foundation
import UserNotifications
import BackgroundTasks

enum Notifier {
    static func requestAuthorization() async -> Bool {
        (try? await UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound, .badge])) ?? false
    }

    static func status() async -> UNAuthorizationStatus {
        await UNUserNotificationCenter.current().notificationSettings().authorizationStatus
    }

    /// KEV ve kritik kayıtlar tek tek, ürün eşleşmeleri ürün başına gruplanarak bildirilir.
    /// En fazla 6 bildirim; kalanlar tek bir özette toplanır.
    static func post(_ alerts: [PendingAlert], apple: [AppleUpdate], installedIOS: String, settings: AlertSettings) async {
        let center = UNUserNotificationCenter.current()
        var outgoing: [UNMutableNotificationContent] = []

        for u in apple { outgoing.append(appleContent(u, installedIOS: installedIOS)) }

        var individual: [PendingAlert] = []
        var groups: [String: (ProductWatch, [PendingAlert])] = [:]
        for a in alerts {
            if a.reasons == [.product], let w = a.products.first {
                groups[w.id, default: (w, [])].1.append(a)
            } else {
                individual.append(a)
            }
        }
        for (_, list) in groups.values where list.count <= 2 { individual += list }
        individual.sort { priority($0.vuln) > priority($1.vuln) }
        for a in individual { outgoing.append(vulnContent(a, settings: settings)) }
        for (w, list) in groups.values.sorted(by: { $0.1.count > $1.1.count }) where list.count > 2 {
            outgoing.append(groupContent(w, list.map(\.vuln)))
        }

        let limit = 6
        for (i, content) in outgoing.prefix(limit).enumerated() {
            try? await center.add(UNNotificationRequest(identifier: "alert-\(Date().timeIntervalSince1970)-\(i)", content: content, trigger: nil))
        }
        if outgoing.count > limit {
            let rest = outgoing.dropFirst(limit)
            let content = UNMutableNotificationContent()
            content.title = String(localized: "\(rest.count) more notifications")
            content.body = rest.prefix(4).map(\.title).joined(separator: " · ")
            content.threadIdentifier = "vulns"
            try? await center.add(UNNotificationRequest(identifier: "summary-\(Date().timeIntervalSince1970)", content: content, trigger: nil))
        }
    }

    private static func vulnContent(_ a: PendingAlert, settings: AlertSettings) -> UNMutableNotificationContent {
        let v = a.vuln
        let content = UNMutableNotificationContent()
        var tags: [String] = []
        for r in a.reasons {
            switch r {
            case .kev: tags.append(String(localized: "Actively exploited (KEV)"))
            case .critical: tags.append(String(localized: "Critical"))
            case .product: tags += a.products.map(\.label)
            case .keyword: tags += settings.matchedKeywords(for: v).map { "“\($0)”" }
            }
        }
        let score = v.score.map { String(format: "CVSS %.1f", $0) }
        let epss = v.epss.map { "EPSS " + EPSSBadge.percent($0) }
        content.title = [v.id, score, epss].compactMap { $0 }.joined(separator: " · ")
        content.subtitle = tags.joined(separator: ", ")
        content.body = v.title
        content.sound = .default
        content.threadIdentifier = "vulns"
        content.userInfo = ["cve": v.id]
        return content
    }

    private static func groupContent(_ w: ProductWatch, _ list: [Vuln]) -> UNMutableNotificationContent {
        let content = UNMutableNotificationContent()
        let top = list.max { ($0.score ?? 0) < ($1.score ?? 0) }
        content.title = String(localized: "\(w.label): \(list.count) new CVEs")
        var parts: [String] = []
        if let s = top?.score { parts.append(String(localized: "Highest CVSS \(s.formatted(.number.precision(.fractionLength(1))))")) }
        let critical = list.filter { ($0.score ?? 0) >= 9 }.count
        if critical > 0 { parts.append(String(localized: "\(critical) critical")) }
        content.subtitle = parts.joined(separator: " · ")
        content.body = list.sorted { ($0.score ?? 0) > ($1.score ?? 0) }.prefix(4).map(\.id).joined(separator: ", ")
        content.sound = .default
        content.threadIdentifier = "vulns"
        if let top { content.userInfo = ["cve": top.id] }
        return content
    }

    private static func appleContent(_ u: AppleUpdate, installedIOS: String) -> UNMutableNotificationContent {
        let content = UNMutableNotificationContent()
        content.title = String(localized: "Apple security update: \(u.shortName)")
        var parts: [String] = []
        if let n = u.cveCount, n > 0 { parts.append(String(localized: "\(n) CVEs fixed")) }
        if u.exploited == true { parts.append(String(localized: "may have been exploited")) }
        content.subtitle = parts.joined(separator: " · ")
        if let v = u.iosVersion, let inst = Version.parse(installedIOS), Version.isNewer(v, than: inst), v.first == inst.first {
            content.body = String(localized: "Your iPhone is on iOS \(installedIOS). Update in Settings › General › Software Update.")
        } else {
            content.body = u.availableFor
        }
        content.sound = .default
        content.threadIdentifier = "apple"
        return content
    }

    private static func priority(_ v: Vuln) -> Double {
        (v.inKEV ? 100 : 0) + (v.score ?? 0) + (v.epss ?? 0) * 10
    }

    static func sendTest() async {
        let content = UNMutableNotificationContent()
        content.title = "Vigil"
        content.body = String(localized: "Test notification: notifications are working.")
        content.sound = .default
        let trigger = UNTimeIntervalNotificationTrigger(timeInterval: 3, repeats: false)
        try? await UNUserNotificationCenter.current().add(UNNotificationRequest(identifier: "test", content: content, trigger: trigger))
    }
}

/// Uygulama ön plandayken de banner göster, bildirime dokununca ilgili CVE'yi aç.
final class NotificationDelegate: NSObject, UNUserNotificationCenterDelegate {
    static let shared = NotificationDelegate()

    func userNotificationCenter(_ center: UNUserNotificationCenter, willPresent notification: UNNotification) async -> UNNotificationPresentationOptions {
        [.banner, .list, .sound]
    }

    func userNotificationCenter(_ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse) async {
        if let cve = response.notification.request.content.userInfo["cve"] as? String {
            await MainActor.run { VulnStore.shared.openCVE = cve }
        }
    }
}

enum BackgroundRefresh {
    static let identifier = (Bundle.main.bundleIdentifier ?? "vigil") + ".refresh"

    /// iOS en erken 30 dk sonra çalıştırır; gerçek sıklığı kullanım alışkanlığına göre sistem belirler.
    static func schedule() {
        let request = BGAppRefreshTaskRequest(identifier: identifier)
        request.earliestBeginDate = Date(timeIntervalSinceNow: 30 * 60)
        try? BGTaskScheduler.shared.submit(request)
    }
}
