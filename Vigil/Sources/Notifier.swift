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
        var alerts = alerts
        if settings.digestEnabled {
            let later = alerts.filter { !isUrgent($0) }
            alerts = alerts.filter(isUrgent)
            await Digest.enqueue(later.map { .init(id: $0.vuln.id, title: $0.vuln.title, kind: .vuln, score: $0.vuln.score, added: Date()) },
                                 hour: settings.digestHour)
        }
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

    /// One notification per saved search with new matches; with the digest on they wait for it.
    static func postSearches(_ hits: [(SavedSearch, [Vuln])], settings: AlertSettings) async {
        guard !hits.isEmpty else { return }
        if settings.digestEnabled {
            let items = hits.flatMap(\.1).map { DigestQueue.Item(id: $0.id, title: $0.title, kind: .vuln, score: $0.score, added: Date()) }
            await Digest.enqueue(items, hour: settings.digestHour)
            return
        }
        let center = UNUserNotificationCenter.current()
        for (i, (s, list)) in hits.prefix(4).enumerated() {
            let sorted = list.sorted { priority($0) > priority($1) }
            let content = UNMutableNotificationContent()
            if sorted.count == 1, let v = sorted.first {
                content.title = [v.id, v.score.map { String(format: "CVSS %.1f", $0) }].compactMap { $0 }.joined(separator: " · ")
                content.subtitle = String(localized: "Saved search: \(s.name)")
                content.body = v.title
                content.userInfo = ["cve": v.id]
            } else {
                content.title = String(localized: "\(s.name): \(sorted.count) new matches")
                content.body = sorted.prefix(4).map(\.id).joined(separator: ", ")
                content.userInfo = ["search": s.id.uuidString]
            }
            content.sound = .default
            content.threadIdentifier = "searches"
            try? await center.add(UNNotificationRequest(identifier: "search-\(Date().timeIntervalSince1970)-\(i)", content: content, trigger: nil))
        }
    }

    /// Replaces the planned patch deadline notifications.
    static func scheduleDeadlines(_ notices: [DeadlineBook.Notice]) async {
        let center = UNUserNotificationCenter.current()
        center.removePendingNotificationRequests(withIdentifiers: (0..<DeadlineBook.noticeDays).map { "deadline-\($0)" })
        func ids(_ list: [String]) -> String {
            list.prefix(3).joined(separator: ", ") + (list.count > 3 ? " +\(list.count - 3)" : "")
        }
        for (i, n) in notices.enumerated() {
            let content = UNMutableNotificationContent()
            content.title = if !n.passed.isEmpty {
                String(localized: "\(n.passed.count) patch deadlines passed")
            } else if !n.dueToday.isEmpty {
                String(localized: "\(n.dueToday.count) patches due today")
            } else {
                String(localized: "\(n.dueTomorrow.count) patches due tomorrow")
            }
            var lines: [String] = []
            if !n.passed.isEmpty { lines.append(String(localized: "Overdue: \(ids(n.passed))")) }
            if !n.dueToday.isEmpty { lines.append(String(localized: "Due today: \(ids(n.dueToday))")) }
            if !n.dueTomorrow.isEmpty { lines.append(String(localized: "Due tomorrow: \(ids(n.dueTomorrow))")) }
            content.body = lines.joined(separator: "\n")
            content.sound = .default
            content.threadIdentifier = "deadlines"
            content.userInfo = ["tab": "deadlines"]
            let parts = Calendar.current.dateComponents([.year, .month, .day, .hour, .minute], from: n.date)
            try? await center.add(UNNotificationRequest(identifier: "deadline-\(i)", content: content,
                                                        trigger: UNCalendarNotificationTrigger(dateMatching: parts, repeats: false)))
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
            case .exploit: tags.append(String(localized: "Public exploit code"))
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

    /// New advisories for imported packages: up to three individually, otherwise one summary.
    /// KEV and critical entries are never held back for the digest.
    static func isUrgent(_ a: PendingAlert) -> Bool { a.reasons.contains(.kev) || a.reasons.contains(.critical) || a.reasons.contains(.exploit) }

    static func isUrgent(_ f: InventoryStore.Finding, exploit: Bool = false) -> Bool {
        exploit || f.advisory.inKEV || (f.advisory.effectiveScore ?? 0) >= 9
    }

    /// `exploits`: finding id → collections with public attack code.
    static func postInventory(_ findings: [InventoryStore.Finding], exploits: [String: ExploitInfo] = [:], settings: AlertSettings) async {
        var findings = findings
        if settings.digestEnabled {
            let urgent = { (f: InventoryStore.Finding) in isUrgent(f, exploit: exploits[f.id] != nil) }
            let later = findings.filter { !urgent($0) }
            findings = findings.filter(urgent)
            await Digest.enqueue(later.map { .init(id: $0.advisory.displayID, title: $0.advisory.title, kind: .advisory,
                                                    score: $0.advisory.effectiveScore, added: Date()) },
                                 hour: settings.digestHour)
            if findings.isEmpty { return }
        }
        let center = UNUserNotificationCenter.current()
        let stamp = Date().timeIntervalSince1970
        if findings.count <= 3 {
            for (i, f) in findings.enumerated() {
                let content = UNMutableNotificationContent()
                let a = f.advisory
                let pkg = f.packages.first.map { "\($0.package.name) \($0.package.version)" } ?? ""
                content.title = String(localized: "Inventory: \(pkg)")
                var parts = [a.displayID]
                if a.inKEV { parts.append(String(localized: "Actively exploited (KEV)")) }
                else if exploits[f.id] != nil { parts.append(String(localized: "Public exploit code")) }
                if let s = a.score { parts.append(String(format: "CVSS %.1f", s)) } else if let t = a.severityText { parts.append(t) }
                if let fix = f.packages.first?.fixed { parts.append(String(localized: "fixed in \(fix)")) }
                content.subtitle = parts.joined(separator: " · ")
                content.body = a.title
                content.sound = .default
                content.threadIdentifier = "inventory"
                content.userInfo = ["advisory": a.id]
                try? await center.add(UNNotificationRequest(identifier: "inv-\(stamp)-\(i)", content: content, trigger: nil))
            }
        } else {
            let content = UNMutableNotificationContent()
            content.title = String(localized: "\(findings.count) new advisories in your inventory")
            let kev = findings.filter(\.advisory.inKEV).count
            let critical = findings.filter { ($0.advisory.effectiveScore ?? 0) >= 9 }.count
            var parts: [String] = []
            if kev > 0 { parts.append(String(localized: "\(kev) actively exploited")) }
            let withCode = findings.filter { exploits[$0.id] != nil && !$0.advisory.inKEV }.count
            if withCode > 0 { parts.append(String(localized: "\(withCode) with public exploit")) }
            if critical > 0 { parts.append(String(localized: "\(critical) critical")) }
            content.subtitle = parts.joined(separator: " · ")
            content.body = Array(Set(findings.flatMap { $0.packages.map(\.package.name) })).sorted().prefix(5).joined(separator: ", ")
            content.sound = .default
            content.threadIdentifier = "inventory"
            content.userInfo = ["tab": "inventory"]
            try? await center.add(UNNotificationRequest(identifier: "inv-summary-\(stamp)", content: content, trigger: nil))
        }
    }

    /// Attack code appeared for advisories already in the inventory. Always sent right away.
    static func postInventoryExploits(_ list: [(finding: InventoryStore.Finding, info: ExploitInfo)]) async {
        guard !list.isEmpty else { return }
        let center = UNUserNotificationCenter.current()
        let stamp = Date().timeIntervalSince1970
        let content = UNMutableNotificationContent()
        if list.count == 1, let (f, info) = list.first {
            let a = f.advisory
            let pkg = f.packages.first.map { "\($0.package.name) \($0.package.version)" } ?? a.displayID
            content.title = String(localized: "Public exploit: \(pkg)")
            var parts = [a.displayID, info.sources.filter(\.isAttackCode).map(\.title).joined(separator: ", ")]
            if let fix = f.packages.first?.fixed { parts.append(String(localized: "fixed in \(fix)")) }
            content.subtitle = parts.joined(separator: " · ")
            content.body = a.title
            content.userInfo = ["advisory": a.id]
        } else {
            content.title = String(localized: "Public exploit: \(list.count) inventory advisories")
            content.body = list.map(\.finding.advisory.displayID).prefix(5).joined(separator: ", ")
            content.userInfo = ["tab": "inventory"]
        }
        content.sound = .default
        content.threadIdentifier = "inventory"
        try? await center.add(UNNotificationRequest(identifier: "inv-exploit-\(stamp)", content: content, trigger: nil))
    }

    /// New vendor advisories: one notification per vendor (single advisory in full, otherwise a count).
    /// Critical, actively exploited or exploit-code advisories are sent right away; others may wait for the digest.
    static func postVendors(_ list: [VendorAdvisory], insights: [String: VendorInsight], settings: AlertSettings) async {
        var list = list
        if settings.digestEnabled {
            let later = list.filter { insights[$0.id]?.isUrgent != true }
            list = list.filter { insights[$0.id]?.isUrgent == true }
            await Digest.enqueue(later.map { .init(id: $0.cves.first ?? $0.vendor.title, title: "\($0.vendor.title): \($0.title)",
                                                    kind: .advisory, score: $0.score, added: Date()) },
                                 hour: settings.digestHour)
        }
        let center = UNUserNotificationCenter.current()
        let stamp = Date().timeIntervalSince1970
        let groups = Dictionary(grouping: list, by: \.vendor)
        for (i, vendor) in groups.keys.sorted(by: { $0.rawValue < $1.rawValue }).prefix(4).enumerated() {
            let items = groups[vendor]!
            let content = UNMutableNotificationContent()
            let kev = items.reduce(0) { $0 + (insights[$1.id]?.kevCount ?? 0) }
            let code = items.reduce(0) { $0 + (insights[$1.id]?.exploitCount ?? 0) }
            var parts: [String] = []
            if items.count == 1, let a = items.first {
                content.title = "\(vendor.title): \(a.title)"
                if let s = insights[a.id]?.severity { parts.append(s.title) }
                if !a.cves.isEmpty { parts.append(a.cves.count == 1 ? a.cves[0] : String(localized: "\(a.cves.count) CVEs")) }
                content.body = a.summary.isEmpty ? a.title : String(a.summary.prefix(180))
            } else {
                content.title = String(localized: "\(vendor.title): \(items.count) new advisories")
                let critical = items.filter { insights[$0.id]?.severity == .critical }.count
                if critical > 0 { parts.append(String(localized: "\(critical) critical")) }
                content.body = items.prefix(3).map(\.title).joined(separator: " · ")
            }
            if kev > 0 { parts.append(String(localized: "\(kev) actively exploited")) }
            if code > 0 { parts.append(String(localized: "\(code) with public exploit")) }
            content.subtitle = parts.joined(separator: " · ")
            content.sound = .default
            content.threadIdentifier = "vendors"
            content.userInfo = ["tab": "vendors"]
            try? await center.add(UNNotificationRequest(identifier: "vendor-\(stamp)-\(i)", content: content, trigger: nil))
        }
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

    // Completion handler versions on purpose: the async ones answer iOS from a background thread,
    // and UIKit then aborts the app while it opens from a tapped notification.
    func userNotificationCenter(_ center: UNUserNotificationCenter, willPresent notification: UNNotification,
                                withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void) {
        completionHandler([.banner, .list, .sound])
    }

    func userNotificationCenter(_ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse,
                                withCompletionHandler completionHandler: @escaping () -> Void) {
        let info = response.notification.request.content.userInfo
        DispatchQueue.main.async {
            Self.open(info)
            completionHandler()
        }
    }

    /// Shows what a notification is about.
    @MainActor static func open(_ info: [AnyHashable: Any]) {
        let store = VulnStore.shared
        if let cve = info["cve"] as? String {
            store.openCVE = cve
        } else if let id = (info["search"] as? String).flatMap(UUID.init) {
            SavedSearchStore.shared.active = id
            store.selectedTab = .feed
        } else if let id = info["advisory"] as? String {
            store.selectedTab = .inventory
            InventoryStore.shared.openAdvisory = id
        } else {
            switch info["tab"] as? String {
            case "inventory": store.selectedTab = .inventory
            case "deadlines":
                store.selectedTab = .dashboard
                store.openDeadlines = true
            case "settings": store.selectedTab = .settings
            case "vendors":
                UserDefaults.standard.set(AdvisoryScope.vendors.rawValue, forKey: AdvisoryScope.key)
                store.selectedTab = .apple
            case "feed":
                store.feedFilter = .alerts
                store.selectedTab = .feed
            default: break
            }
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
