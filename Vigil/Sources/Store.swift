import Foundation
import SwiftUI
import UIKit

enum RefreshTrigger { case launch, manual, background }

/// Bildirim için hazırlanmış yeni bir uyarı.
struct PendingAlert {
    let vuln: Vuln
    let reasons: [AlertReason]
    let products: [ProductWatch]
}

@MainActor
final class VulnStore: ObservableObject {
    static let shared = VulnStore()

    @Published private(set) var items: [Vuln] = [] {
        didSet { vulnByID = Dictionary(items.map { ($0.id, $0) }, uniquingKeysWith: { a, _ in a }) }
    }
    /// Lookup by CVE id.
    private(set) var vulnByID: [String: Vuln] = [:]
    @Published private(set) var appleUpdates: [AppleUpdate] = []
    @Published private(set) var isLoading = false
    @Published private(set) var lastRefresh: Date?
    @Published private(set) var lastError: String?
    @Published var openCVE: String?
    /// Pushes the patch deadline list on the dashboard.
    @Published var openDeadlines = false
    @Published var selectedTab: AppTab = .dashboard
    @Published var feedFilter: FeedFilter = .alerts
    @Published var settings: AlertSettings {
        didSet {
            guard settings != oldValue else { return }
            save(settings, key: Keys.settings)
            let (a, b) = (settings, oldValue)
            if (a.deadlineCritical, a.deadlineHigh, a.deadlineMedium) != (b.deadlineCritical, b.deadlineHigh, b.deadlineMedium)
                || a.deadlinesEnabled != b.deadlinesEnabled || a.notifyDeadlines != b.notifyDeadlines || a.products != b.products {
                DeadlineStore.shared.settingsChanged()
            }
            if a.notifySigning != b.notifySigning { Task { await Notifier.scheduleSigning(enabled: a.notifySigning) } }
        }
    }

    let installedIOS = UIDevice.current.systemVersion
    var pendingIOSUpdate: AppleUpdate? { Version.pendingUpdate(installed: installedIOS, updates: appleUpdates) }

    private let feed = FeedService()
    private let defaults = UserDefaults.standard
    private var seenAlerts: Set<String>
    private var lastNVDEnd: Date?

    private enum Keys {
        static let settings = "settings.v1"
        static let seen = "seenAlerts.v1"
        /// v2: ürün, EPSS ve Apple kuralları eklendi; yükseltmeden sonraki ilk yenileme sessiz geçer.
        static let baseline = "baselineDone.v2"
        static let nvdEnd = "lastNVDEnd.v1"
        static let lastRefresh = "lastRefresh.v1"
    }

    /// Yalnızca son N gün içindeki olaylar bildirim üretir (yeni kural eklenince eski kayıtlar yağmasın).
    private let alertWindow: TimeInterval = 3 * 86_400
    private let appleAlertWindow: TimeInterval = 14 * 86_400
    private let nvdRetention: TimeInterval = 5 * 86_400

    private init() {
        settings = (try? JSONDecoder().decode(AlertSettings.self, from: defaults.data(forKey: Keys.settings) ?? Data())) ?? AlertSettings()
        seenAlerts = Set(defaults.stringArray(forKey: Keys.seen) ?? [])
        lastNVDEnd = defaults.object(forKey: Keys.nvdEnd) as? Date
        lastRefresh = defaults.object(forKey: Keys.lastRefresh) as? Date
        items = Self.load([Vuln].self, file: "vulns.json") ?? []
        vulnByID = Dictionary(items.map { ($0.id, $0) }, uniquingKeysWith: { a, _ in a })
        appleUpdates = Self.load([AppleUpdate].self, file: "apple.json") ?? []
    }

    // MARK: Yenileme

    @discardableResult
    func refresh(trigger: RefreshTrigger) async -> Int {
        if isLoading { return 0 }
        isLoading = true
        defer { isLoading = false }

        var errors: [String] = []
        var byID: [String: Vuln] = [:]
        let cachedEPSS = Dictionary(items.compactMap { v in v.epss.map { _ in (v.id, v) } }, uniquingKeysWith: { a, _ in a })

        // Önbellekteki NVD kayıtlarını koru, KEV her seferinde baştan gelir.
        let cutoff = Date().addingTimeInterval(-nvdRetention)
        for v in items where v.published.map({ $0 >= cutoff }) ?? false {
            var copy = v
            copy.inKEV = false; copy.kevDateAdded = nil; copy.kevDueDate = nil
            copy.requiredAction = nil; copy.ransomware = false; copy.vendor = nil; copy.product = nil
            byID[v.id] = copy
        }
        let previousKEV = items.filter(\.inKEV)

        async let exploitTask: Void = ExploitIndex.shared.refresh(force: trigger == .manual, waitingAtMost: .seconds(15))
        async let vendorTask = VendorStore.shared.refresh(feeds: settings.enabledVendors, force: trigger == .manual)
        async let kevTask = feed.fetchKEV()
        async let appleTask = feed.fetchAppleUpdates()
        let now = Date()
        let since = max((lastNVDEnd ?? .distantPast).addingTimeInterval(-2 * 3600),
                        now.addingTimeInterval(trigger == .background ? -2 * 86_400 : -3 * 86_400))
        var nvdOK = false
        do {
            for var v in try await feed.fetchNVD(since: since, until: now) {
                if let old = cachedEPSS[v.id] { v.epss = old.epss; v.epssPercentile = old.epssPercentile; v.epssDate = old.epssDate }
                byID[v.id] = v
            }
            nvdOK = true
        } catch {
            errors.append("NVD: \(error.localizedDescription)")
        }

        var kev: [Vuln]
        do {
            kev = try await kevTask
        } catch {
            errors.append("KEV: \(error.localizedDescription)")
            kev = previousKEV
        }
        for k in kev {
            if var existing = byID[k.id] {
                existing.inKEV = true
                existing.kevDateAdded = k.kevDateAdded
                existing.kevDueDate = k.kevDueDate
                existing.requiredAction = k.requiredAction
                existing.ransomware = k.ransomware
                existing.vendor = k.vendor
                existing.product = k.product
                existing.title = k.title
                byID[k.id] = existing
            } else {
                var k = k
                if let old = cachedEPSS[k.id] { k.epss = old.epss; k.epssPercentile = old.epssPercentile; k.epssDate = old.epssDate }
                byID[k.id] = k
            }
        }

        do {
            let fresh = try await appleTask
            let known = Dictionary(appleUpdates.map { ($0.id, $0) }, uniquingKeysWith: { a, _ in a })
            appleUpdates = fresh.map { u in
                var u = u
                if let old = known[u.id] { u.cveCount = old.cveCount; u.exploited = old.exploited }
                return u
            }
            Self.store(appleUpdates, file: "apple.json")
        } catch {
            errors.append("Apple: \(error.localizedDescription)")
        }

        await exploitTask
        let freshVendor = await vendorTask
        if byID.isEmpty && !errors.isEmpty {
            lastError = errors.joined(separator: "\n")
            return 0
        }

        await updateEPSS(&byID, errors: &errors)

        items = byID.values.sorted { $0.activityDate > $1.activityDate }
        lastError = errors.isEmpty ? nil : errors.joined(separator: "\n")
        if nvdOK { lastNVDEnd = now; defaults.set(now, forKey: Keys.nvdEnd) }
        lastRefresh = now
        defaults.set(now, forKey: Keys.lastRefresh)
        Self.store(items, file: "vulns.json")

        let alerts = await processAlerts()
        await notifyVendors(freshVendor)
        DeadlineStore.shared.syncVulns()
        await InventoryStore.shared.scan(force: trigger == .manual, notify: true)
        // The scan skips itself if the last one is recent; the known findings still need their deadlines.
        DeadlineStore.shared.syncInventory(complete: false)
        WidgetBridge.update()
        await Digest.sync(enabled: settings.digestEnabled, hour: settings.digestHour)
        return alerts
    }

    /// New vendor advisories, grouped per vendor. Feeds turned off since the download are skipped.
    private func notifyVendors(_ list: [VendorAdvisory]) async {
        let enabled = Set(settings.enabledVendors)
        let list = list.filter { enabled.contains($0.vendor) }
        guard settings.notifyVendors, !list.isEmpty else { return }
        var insights: [String: VendorInsight] = [:]
        for a in list { insights[a.id] = VendorInsight.of(a, vulns: vulnByID, exploits: ExploitIndex.shared) }
        await Notifier.postVendors(list, insights: insights, settings: settings)
    }

    /// Kritik kural adayları ve son KEV kayıtları için EPSS'i günde bir kez günceller.
    private func updateEPSS(_ byID: inout [String: Vuln], errors: inout [String]) async {
        let today = DateParsing.day.string(from: Date())
        let window = Date().addingTimeInterval(-alertWindow)
        let kevWindow = Date().addingTimeInterval(-30 * 86_400)
        let wanted = byID.values.filter { v in
            guard v.epssDate != today else { return false }
            if (v.kevDateAdded ?? .distantPast) >= kevWindow { return true }
            guard (v.published ?? .distantPast) >= window else { return false }
            return (v.score ?? 0) >= min(settings.criticalThreshold, 7.0) || !settings.matchedProducts(for: v).isEmpty
        }
        .sorted { ($0.score ?? 0) > ($1.score ?? 0) }
        .prefix(600)
        .map(\.id)
        guard !wanted.isEmpty else { return }
        do {
            let scores = try await feed.fetchEPSS(cves: Array(wanted))
            for id in wanted {
                guard var v = byID[id] else { continue }
                if let s = scores[id] {
                    v.epss = s.epss; v.epssPercentile = s.percentile; v.epssDate = s.date
                }
                byID[id] = v
            }
        } catch {
            errors.append("EPSS: \(error.localizedDescription)")
        }
    }

    /// Yeni eşleşmeleri bulur, bildirim gönderir ve "görüldü" olarak işaretler.
    private func processAlerts() async -> Int {
        let windowStart = Date().addingTimeInterval(-alertWindow)
        var fresh: [PendingAlert] = []
        let exploits = ExploitIndex.shared
        for v in items {
            let exploit = exploits.info(v.id)
            let reasons = settings.reasons(for: v, exploit: exploit).filter { reason in
                let date: Date? = switch reason {
                case .kev: v.kevDateAdded
                // Only exploits Vigil saw appear after its first download; the CVE itself may be older.
                case .exploit: exploit?.firstSeen
                default: v.published
                }
                return (date ?? .distantPast) >= windowStart && !seenAlerts.contains(Self.key(v.id, reason.rawValue))
            }
            if !reasons.isEmpty {
                fresh.append(PendingAlert(vuln: v, reasons: reasons,
                                          products: reasons.contains(.product) ? settings.matchedProducts(for: v) : []))
            }
        }

        let appleStart = Date().addingTimeInterval(-appleAlertWindow)
        var freshApple: [AppleUpdate] = []
        if settings.notifyApple {
            freshApple = appleUpdates.filter { u in
                u.date >= appleStart && settings.applePlatforms.contains(where: u.isPlatform)
                    && !seenAlerts.contains(Self.key(u.id, "apple"))
            }
        }

        // Saved searches: new matches not already notified by a rule above.
        let alerted = Set(fresh.map(\.vuln.id))
        let notifiedBefore = { (id: String) in AlertReason.allCases.contains { self.seenAlerts.contains(Self.key(id, $0.rawValue)) } }
        var searchHits: [(SavedSearch, [Vuln])] = []
        for s in SavedSearchStore.shared.searches where s.notify {
            let hits = s.select(items, settings: settings, exploits: exploits).filter { v in
                v.activityDate >= windowStart && !seenAlerts.contains(Self.searchKey(v.id, s.id))
            }
            hits.forEach { seenAlerts.insert(Self.searchKey($0.id, s.id)) }
            let new = hits.filter { !alerted.contains($0.id) && !notifiedBefore($0.id) }
            if !new.isEmpty { searchHits.append((s, new)) }
        }

        let firstRun = !defaults.bool(forKey: Keys.baseline)
        for a in fresh { a.reasons.forEach { seenAlerts.insert(Self.key(a.vuln.id, $0.rawValue)) } }
        for u in freshApple { seenAlerts.insert(Self.key(u.id, "apple")) }
        pruneSeen()
        defaults.set(Array(seenAlerts), forKey: Keys.seen)

        if firstRun {
            // İlk açılışta (ve yükseltmeden sonra) mevcut kayıtlar için bildirim yağdırma.
            defaults.set(true, forKey: Keys.baseline)
            return 0
        }

        for i in freshApple.indices { await loadBulletin(freshApple[i].id) }
        let enrichedApple = freshApple.compactMap { u in appleUpdates.first { $0.id == u.id } }
        await Notifier.post(fresh, apple: enrichedApple, installedIOS: installedIOS, settings: settings)
        await Notifier.postSearches(searchHits, settings: settings)
        return fresh.count + freshApple.count + searchHits.reduce(0) { $0 + $1.1.count }
    }

    /// Bülten sayfasından CVE sayısını ve istismar bilgisini bir kez çeker.
    func loadBulletin(_ id: String) async {
        guard let i = appleUpdates.firstIndex(where: { $0.id == id }), appleUpdates[i].cveCount == nil,
              let url = appleUpdates[i].url else { return }
        guard let info = try? await feed.fetchAppleBulletin(url),
              let j = appleUpdates.firstIndex(where: { $0.id == id }) else { return }
        appleUpdates[j].cveCount = info.cveCount
        appleUpdates[j].exploited = info.exploited
        Self.store(appleUpdates, file: "apple.json")
    }

    /// The stored entry, or a fresh copy from NVD when the feed no longer holds it.
    func lookUp(_ cve: String) async throws -> Vuln? {
        if let v = vulnByID[cve] ?? DeadlineStore.shared.vuln(cve) { return v }
        guard var v = try await feed.fetchNVD(cve: cve) else { return nil }
        if let s = try? await feed.fetchEPSS(cves: [cve])[cve] {
            v.epss = s.epss; v.epssPercentile = s.percentile; v.epssDate = s.date
        }
        return v
    }

    private static func key(_ id: String, _ reason: String) -> String { "\(id)|\(reason)" }
    private static func searchKey(_ id: String, _ search: SavedSearch.ID) -> String { "\(id)|search-\(search.uuidString)" }

    /// What a saved search matches now counts as seen, so turning on its notifications only alerts for new entries.
    func markSeen(search s: SavedSearch) {
        for v in s.select(items, settings: settings, exploits: ExploitIndex.shared) { seenAlerts.insert(Self.searchKey(v.id, s.id)) }
        defaults.set(Array(seenAlerts), forKey: Keys.seen)
    }

    private func pruneSeen() {
        guard seenAlerts.count > 20_000 else { return }
        var live = Set(items.flatMap { v in AlertReason.allCases.map { Self.key(v.id, $0.rawValue) } })
        appleUpdates.forEach { live.insert(Self.key($0.id, "apple")) }
        let searches = SavedSearchStore.shared.searches.map(\.id)
        for v in items { searches.forEach { live.insert(Self.searchKey(v.id, $0)) } }
        seenAlerts.formIntersection(live)
    }

    func alertReasons(for v: Vuln) -> [AlertReason] { settings.reasons(for: v, exploit: ExploitIndex.shared.info(v.id)) }

    /// Ürün seçici için yerel verideki üretici/ürün çiftleri, en sık görülenden başlayarak.
    func knownProducts() -> [(ref: ProductRef, count: Int)] {
        var counts: [String: (ProductRef, Int)] = [:]
        for v in items {
            for p in v.allProducts {
                let k = Norm.key(p.vendor) + "/" + Norm.key(p.product)
                counts[k, default: (p, 0)].1 += 1
            }
        }
        return counts.values.map { (ref: $0.0, count: $0.1) }.sorted { $0.count > $1.count }
    }

    // MARK: Kalıcılık

    private func save<T: Encodable>(_ value: T, key: String) {
        if let data = try? JSONEncoder().encode(value) { defaults.set(data, forKey: key) }
    }

    private static func url(_ file: String) -> URL {
        FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask)[0].appendingPathComponent(file)
    }

    private static func load<T: Decodable>(_ type: T.Type, file: String) -> T? {
        guard let data = try? Data(contentsOf: url(file)) else { return nil }
        return try? JSONDecoder().decode(type, from: data)
    }

    private static func store<T: Encodable>(_ value: T, file: String) {
        if let data = try? JSONEncoder().encode(value) {
            try? data.write(to: url(file), options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        }
    }
}
