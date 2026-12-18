import SwiftUI
import UIKit

// MARK: Snapshot

/// Everything a report shows, copied out of the stores so it can be built, tested and rendered on its own.
struct ReportData: Equatable {
    struct Options: Equatable {
        var deadlines = true
        var alerts = true
        var inventory = true
        var vendors = true
        var triage = true
        /// Also list entries marked fixed / not affected / snoozed.
        var includeClosed = false
    }

    enum Level: Equatable { case calm, attention, action, loading }

    struct Counter: Equatable { var label: String; var value: String }

    struct VulnRow: Equatable {
        var id: String
        var title: String
        var score: Double?
        var epss: Double?
        var kev: Bool
        var exploit: Bool
        var product: String?
        var reasons: String
        var triage: String?
    }

    struct FindingRow: Equatable {
        var id: String
        var title: String
        var score: Double?
        var severity: String?
        var package: String
        var fixed: String?
        var kev: Bool
        var exploit: Bool
        var triage: String?
    }

    struct VendorRow: Equatable {
        var vendor: String
        var title: String
        var date: Date
        var severity: String?
        var cves: Int
        var kev: Int
        var exploit: Int
    }

    struct DeadlineRow: Equatable {
        var id: String
        var title: String
        var score: Double?
        var kev: Bool
        var due: Date
        var label: String
        var overdue: Bool
    }

    struct UpgradeRow: Equatable {
        var package: String
        var from: String
        var to: String
        var score: Double?
        var kev: Bool
        var exploit: Bool
        var closes: Int
        var remaining: Int
        var verified: Bool
    }

    struct ProductRow: Equatable { var label: String; var count: Int; var maxScore: Double?; var kev: Int }

    var generated: Date
    var options: Options
    var level: Level
    var headline: String
    var detail: String
    var installedIOS: String
    var pendingIOS: String?
    var counters: [Counter]
    var products: [ProductRow]
    var alerts: [VulnRow]
    var alertsTotal: Int
    var inventorySources: Int
    var inventoryPackages: Int
    var inventoryVulnerable: Int
    var findings: [FindingRow]
    var findingsTotal: Int
    var vendorRows: [VendorRow]
    var triageCounts: [String: Int]   // state title → count
    /// Overdue or due within 7 days.
    var deadlines: [DeadlineRow] = []
    var deadlinesTotal = 0
    var upgrades: [UpgradeRow] = []
    var upgradesTotal = 0
}

// MARK: Building

@MainActor
enum ReportBuilder {
    static let alertLimit = 40
    static let findingLimit = 60
    static let vendorLimit = 20
    static let deadlineLimit = 40
    static let upgradeLimit = 40

    static func build(options: ReportData.Options, now: Date = Date()) -> ReportData {
        let store = VulnStore.shared
        let inventory = InventoryStore.shared
        let triage = TriageStore.shared
        let exploits = ExploitIndex.shared
        let stats = DashboardStats(store: store)
        let s = store.settings
        let weekAgo = now.addingTimeInterval(-7 * 86_400)

        let level: ReportData.Level = switch stats.level {
        case .calm: .calm
        case .attention: .attention
        case .action: .action
        case .loading: .loading
        }

        // Alerts: what the feed's "Alerts" filter shows, most pressing first.
        let alertVulns = store.items.filter { v in
            v.activityDate >= weekAgo && !s.reasons(for: v, exploit: exploits.info(v.id)).isEmpty
                && (options.includeClosed || !triage.isClosed(v))
        }
        let alerts = alertVulns.map { v -> ReportData.VulnRow in
            let info = exploits.info(v.id)
            return ReportData.VulnRow(
                id: v.id, title: v.title, score: v.score, epss: v.epss, kev: v.inKEV,
                exploit: info?.hasAttackCode == true,
                product: v.allProducts.first.map { "\($0.vendor) \($0.product)" },
                reasons: s.reasons(for: v, exploit: info).map(\.title).joined(separator: ", "),
                triage: triage.entry(TriageBook.key(v))?.label)
        }
        .sorted(by: alertOrder)

        let allFindings = inventory.findings.filter { options.includeClosed || !triage.isClosed($0) }
        let findings = allFindings.map { f -> ReportData.FindingRow in
            let a = f.advisory
            let p = f.packages.first
            return ReportData.FindingRow(
                id: a.displayID, title: a.title, score: a.score, severity: a.severityText,
                package: p.map { "\($0.package.name) \($0.package.version)" } ?? "",
                fixed: p?.fixed, kev: a.inKEV,
                exploit: exploits.info(anyOf: f.allIDs + a.aliases)?.hasAttackCode == true,
                triage: triage.entry(TriageBook.key(f))?.label)
        }
        .sorted(by: findingOrder)

        let enabled = Set(s.enabledVendors)
        let vendorRows = VendorStore.shared.advisories
            .filter { enabled.contains($0.vendor) && $0.date >= weekAgo }
            .map { a -> (VendorAdvisory, VendorInsight) in (a, VendorInsight.of(a, vulns: store.vulnByID, exploits: exploits)) }
            .filter { _, i in (i.severity ?? .low) >= .high || i.kevCount > 0 || i.exploitCount > 0 }
            .sorted { ($0.1.isUrgent ? 1 : 0, $0.0.date) > ($1.1.isUrgent ? 1 : 0, $1.0.date) }
            .prefix(vendorLimit)
            .map { a, i in
                ReportData.VendorRow(vendor: a.vendor.title, title: a.title, date: a.date, severity: i.severity?.title,
                                     cves: a.cves.count, kev: i.kevCount, exploit: i.exploitCount)
            }

        let deadlines = stats.deadlines.filter { $0.isOverdue || $0.isSoon }
        let deadlineRows = deadlines.prefix(deadlineLimit).map { d in
            ReportData.DeadlineRow(
                id: d.name,
                title: d.items.prefix(4).map(\.record.displayID).joined(separator: ", ")
                    + (d.items.count > 4 ? " +\(d.items.count - 4)" : ""),
                score: d.maxScore, kev: d.hasKEV, due: d.first.day, label: d.first.label, overdue: d.isOverdue)
        }

        let upgrades = UpgradePlanStore.shared.items.filter { $0.target != nil }
        let upgradeRows = upgrades.prefix(upgradeLimit).map { i in
            ReportData.UpgradeRow(package: i.package.name, from: i.package.version, to: i.target ?? "", score: i.maxScore,
                                  kev: i.hasKEV, exploit: i.hasExploit, closes: i.closed.count,
                                  remaining: i.result.remaining.count, verified: i.check == .verified)
        }

        var triageCounts: [String: Int] = [:]
        for key in triage.book.entries.keys {
            if let e = triage.entry(key) { triageCounts[e.state.title, default: 0] += 1 }
        }

        return ReportData(
            generated: now,
            options: options,
            level: level,
            headline: stats.headline,
            detail: stats.detail,
            installedIOS: store.installedIOS,
            pendingIOS: store.pendingIOSUpdate?.shortName,
            counters: [
                .init(label: String(localized: "Alerts (7 days)"), value: "\(stats.alerts3d)"),
                .init(label: String(localized: "New KEV (7 days)"), value: "\(stats.kev7d)"),
                .init(label: String(localized: "My products (5 days)"), value: "\(stats.product5d)"),
                .init(label: String(localized: "New CVEs (24 hours)"), value: "\(stats.newCVE24h)"),
            ],
            products: stats.products.map { .init(label: $0.watch.label, count: $0.count, maxScore: $0.maxScore, kev: $0.kev) },
            alerts: Array(alerts.prefix(alertLimit)),
            alertsTotal: alerts.count,
            inventorySources: inventory.sources.count,
            inventoryPackages: inventory.packageCount,
            inventoryVulnerable: inventory.vulnerablePackageIDs.count,
            findings: Array(findings.prefix(findingLimit)),
            findingsTotal: findings.count,
            vendorRows: Array(vendorRows),
            triageCounts: triageCounts,
            deadlines: deadlineRows,
            deadlinesTotal: deadlines.count,
            upgrades: upgradeRows,
            upgradesTotal: upgrades.count)
    }

    /// KEV first, then public exploit, then CVSS, then EPSS.
    nonisolated static func alertOrder(_ a: ReportData.VulnRow, _ b: ReportData.VulnRow) -> Bool {
        (a.kev ? 1 : 0, a.exploit ? 1 : 0, a.score ?? 0, a.epss ?? 0) > (b.kev ? 1 : 0, b.exploit ? 1 : 0, b.score ?? 0, b.epss ?? 0)
    }

    nonisolated static func findingOrder(_ a: ReportData.FindingRow, _ b: ReportData.FindingRow) -> Bool {
        (a.kev ? 1 : 0, a.exploit ? 1 : 0, a.score ?? severityScore(a.severity), a.id)
            > (b.kev ? 1 : 0, b.exploit ? 1 : 0, b.score ?? severityScore(b.severity), b.id)
    }

    nonisolated private static func severityScore(_ s: String?) -> Double {
        guard let s, let i = Theme.severityNames.firstIndex(of: s) else { return 0 }
        return [1.0, 4.0, 7.0, 9.0][i]
    }
}

// MARK: PDF

/// Lays SwiftUI blocks out on A4 pages and draws them as vector PDF.
@MainActor
enum ReportPDF {
    static let page = CGSize(width: 595, height: 842)
    static let margin: CGFloat = 40
    static let footer: CGFloat = 28
    static var contentWidth: CGFloat { page.width - 2 * margin }

    static func render(_ data: ReportData) -> Data {
        let blocks = ReportBlocks.make(data)
        // Measure, then pack blocks onto pages (a block never splits; a section title stays with its first row).
        let heights = blocks.map { measure($0.view) }
        var pages: [[Int]] = [[]]
        var y: CGFloat = 0
        let usable = page.height - 2 * margin - footer
        for (i, h) in heights.enumerated() {
            let keepWithNext = blocks[i].keepWithNext && i + 1 < heights.count ? heights[i + 1] : 0
            if y > 0 && y + h + keepWithNext > usable {
                pages.append([]); y = 0
            }
            pages[pages.count - 1].append(i)
            y += h
        }

        let renderer = UIGraphicsPDFRenderer(bounds: CGRect(origin: .zero, size: page), format: format(data))
        return renderer.pdfData { ctx in
            for (n, indices) in pages.enumerated() {
                ctx.beginPage()
                var y = margin
                for i in indices {
                    draw(blocks[i].view, at: CGPoint(x: margin, y: y), in: ctx.cgContext)
                    y += heights[i]
                }
                let foot = ReportFooter(generated: data.generated, page: n + 1, pages: pages.count)
                draw(AnyView(foot), at: CGPoint(x: margin, y: page.height - margin - footer + 8), in: ctx.cgContext)
            }
        }
    }

    private static func format(_ data: ReportData) -> UIGraphicsPDFRendererFormat {
        let f = UIGraphicsPDFRendererFormat()
        f.documentInfo = [
            kCGPDFContextTitle as String: String(localized: "Vigil security report"),
            kCGPDFContextCreator as String: "Vigil",
        ]
        return f
    }

    private static func renderer(_ view: AnyView) -> ImageRenderer<some View> {
        let r = ImageRenderer(content: view
            .frame(width: contentWidth, alignment: .leading)
            .environment(\.colorScheme, .light)
            .fontDesign(.rounded))
        r.proposedSize = ProposedViewSize(width: contentWidth, height: nil)
        return r
    }

    private static func measure(_ view: AnyView) -> CGFloat {
        var height: CGFloat = 0
        renderer(view).render { size, _ in height = size.height }
        return ceil(height)
    }

    private static func draw(_ view: AnyView, at origin: CGPoint, in cg: CGContext) {
        renderer(view).render { size, paint in
            cg.saveGState()
            // The PDF context is flipped (origin top-left); ImageRenderer draws in Core Graphics coordinates.
            cg.translateBy(x: origin.x, y: origin.y + size.height)
            cg.scaleBy(x: 1, y: -1)
            paint(cg)
            cg.restoreGState()
        }
    }

    /// Uses the local day; DateParsing.day is UTC and gives yesterday's date shortly after midnight.
    nonisolated static func filename(_ date: Date, calendar: Calendar = .current) -> String {
        var c = Calendar(identifier: .gregorian)
        c.timeZone = calendar.timeZone
        let d = c.dateComponents([.year, .month, .day], from: date)
        return String(format: "Vigil-%04d-%02d-%02d.pdf", d.year ?? 0, d.month ?? 0, d.day ?? 0)
    }

    /// Writes the PDF to a temporary file named after the date, for sharing.
    static func write(_ data: Data, generated: Date) throws -> URL {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(filename(generated))
        try data.write(to: url, options: [.atomic, .completeFileProtection])
        return url
    }
}
