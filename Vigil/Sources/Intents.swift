import AppIntents
import SwiftUI
import UniformTypeIdentifiers
import PDFKit

// MARK: Entities

/// A CVE as Shortcuts sees it: usable as input and output of actions.
struct VulnEntity: AppEntity, Identifiable {
    static let typeDisplayRepresentation = TypeDisplayRepresentation(name: "Vulnerability", numericFormat: "\(placeholder: .int) vulnerabilities")
    static let defaultQuery = VulnQuery()

    let id: String
    @Property(title: "Title") var title: String
    @Property(title: "CVSS score") var score: Double?
    @Property(title: "In CISA KEV") var inKEV: Bool
    @Property(title: "Public exploit code") var hasExploit: Bool
    @Property(title: "Exploitation probability (EPSS)") var epss: Double?
    @Property(title: "Product") var product: String?
    @Property(title: "Link") var url: URL

    init(_ v: Vuln, exploit: Bool) {
        id = v.id
        title = v.title
        score = v.score
        inKEV = v.inKEV
        hasExploit = exploit
        epss = v.epss
        product = v.allProducts.first.map { "\($0.vendor) \($0.product)" }
        url = URL(string: "https://nvd.nist.gov/vuln/detail/\(v.id)")!
    }

    @MainActor init(_ v: Vuln) {
        self.init(v, exploit: ExploitIndex.shared.info(v.id)?.hasAttackCode == true)
    }

    var displayRepresentation: DisplayRepresentation {
        var flags: [String] = []
        if let score { flags.append(String(format: "%.1f", score)) }
        if inKEV { flags.append("KEV") }
        if hasExploit { flags.append("Exploit") }
        let subtitle = ([title] + (flags.isEmpty ? [] : [flags.joined(separator: " · ")])).joined(separator: "\n")
        return DisplayRepresentation(title: "\(id)", subtitle: "\(subtitle)",
                                     image: .init(systemName: inKEV ? "flame.fill" : "shield.lefthalf.filled"))
    }
}

struct VulnQuery: EntityStringQuery {
    @MainActor
    func entities(for identifiers: [String]) async throws -> [VulnEntity] {
        let byID = VulnStore.shared.vulnByID
        return identifiers.compactMap { byID[$0.uppercased()] }.map(VulnEntity.init)
    }

    @MainActor
    func entities(matching string: String) async throws -> [VulnEntity] {
        let q = string.trimmingCharacters(in: .whitespaces)
        guard !q.isEmpty else { return try await suggestedEntities() }
        return VulnStore.shared.items
            .filter { $0.id.localizedCaseInsensitiveContains(q) || $0.title.localizedCaseInsensitiveContains(q) }
            .prefix(50).map(VulnEntity.init)
    }

    /// The current alerts, so the picker is useful without typing.
    @MainActor
    func suggestedEntities() async throws -> [VulnEntity] {
        IntentData.list(.alerts, days: 7, includeClosed: false).prefix(30).map(VulnEntity.init)
    }
}

// MARK: Enums

enum VulnListKind: String, AppEnum {
    case alerts, kev, products, exploit, critical

    static let typeDisplayRepresentation = TypeDisplayRepresentation(name: "List")
    static let caseDisplayRepresentations: [VulnListKind: DisplayRepresentation] = [
        .alerts: DisplayRepresentation(title: "Alerts", image: .init(systemName: "bell.badge.fill")),
        .kev: DisplayRepresentation(title: "KEV Additions", image: .init(systemName: "flame.fill")),
        .products: DisplayRepresentation(title: "My Products", image: .init(systemName: "star.fill")),
        .exploit: DisplayRepresentation(title: "Public Exploits", image: .init(systemName: "ladybug.fill")),
        .critical: DisplayRepresentation(title: "Critical", image: .init(systemName: "exclamationmark.triangle.fill")),
    ]

    var filter: FeedFilter {
        switch self {
        case .alerts: .alerts
        case .kev: .kev
        case .products: .products
        case .exploit: .exploit
        case .critical: .critical
        }
    }
}

enum VigilSection: String, AppEnum {
    case dashboard, alerts, inventory, apple, vendors, settings

    static let typeDisplayRepresentation = TypeDisplayRepresentation(name: "Section")
    static let caseDisplayRepresentations: [VigilSection: DisplayRepresentation] = [
        .dashboard: "Dashboard",
        .alerts: "Alerts",
        .inventory: "Inventory",
        .apple: "Apple updates",
        .vendors: "Vendor advisories",
        .settings: "Settings",
    ]
}

// MARK: Shared logic

/// The data the actions read, kept apart from the intents so it can be tested.
@MainActor
enum IntentData {
    /// Data older than this is refreshed before answering.
    static let staleAfter: TimeInterval = 30 * 60

    static func refreshIfStale(now: Date = Date()) async {
        let store = VulnStore.shared
        if store.items.isEmpty || now.timeIntervalSince(store.lastRefresh ?? .distantPast) > staleAfter {
            await store.refresh(trigger: .launch)
        }
    }

    /// Entries of one list, most pressing first: KEV, then exploit code, then CVSS.
    static func list(_ kind: VulnListKind, days: Int, includeClosed: Bool, now: Date = Date()) -> [Vuln] {
        let store = VulnStore.shared
        let exploits = ExploitIndex.shared
        let triage = TriageStore.shared
        let since = now.addingTimeInterval(-Double(max(1, days)) * 86_400)
        return kind.filter.select(store.items, settings: store.settings, exploits: exploits, now: now)
            .filter { v in
                let date = kind == .kev ? (v.kevDateAdded ?? v.activityDate) : v.activityDate
                return date >= since && (includeClosed || !triage.isClosed(v))
            }
            .sorted { a, b in
                let ea = exploits.info(a.id)?.hasAttackCode == true, eb = exploits.info(b.id)?.hasAttackCode == true
                return (a.inKEV ? 1 : 0, ea ? 1 : 0, a.score ?? 0, a.id) > (b.inKEV ? 1 : 0, eb ? 1 : 0, b.score ?? 0, b.id)
            }
    }

    /// One spoken/written sentence for a list result.
    static func summary(_ kind: VulnListKind, count: Int, days: Int, top: Vuln?) -> String {
        guard count > 0 else {
            return String(localized: "Nothing in \(kind.spokenName) for the last \(days) days.")
        }
        var s = String(localized: "\(count) entries in \(kind.spokenName) for the last \(days) days.")
        if let top {
            s += " " + String(localized: "Most urgent: \(top.id), \(top.title).")
        }
        return s
    }
}

extension VulnListKind {
    var spokenName: String {
        switch self {
        case .alerts: String(localized: "alerts")
        case .kev: String(localized: "KEV additions")
        case .products: String(localized: "my products")
        case .exploit: String(localized: "public exploits")
        case .critical: String(localized: "critical")
        }
    }
}

// MARK: Intents

struct SecurityStatusIntent: AppIntent {
    static let title: LocalizedStringResource = "Get Security Status"
    static let description = IntentDescription("Tells whether anything needs your attention: iOS updates, exploited vulnerabilities in your products or inventory, and open alerts.")

    @MainActor
    func perform() async throws -> some IntentResult & ReturnsValue<String> & ProvidesDialog & ShowsSnippetView {
        await IntentData.refreshIfStale()
        let stats = DashboardStats(store: VulnStore.shared)
        let text = "\(stats.headline). \(stats.detail)"
        return .result(value: text, dialog: IntentDialog(stringLiteral: text), view: StatusSnippet(stats: stats))
    }
}

struct ListVulnerabilitiesIntent: AppIntent {
    static let title: LocalizedStringResource = "Find Vulnerabilities"
    static let description = IntentDescription("Returns alerts, new KEV entries, entries for your products, entries with public exploit code or critical ones, most urgent first.")

    @Parameter(title: "List", default: .alerts) var kind: VulnListKind
    @Parameter(title: "Days", default: 7, inclusiveRange: (1, 30)) var days: Int
    @Parameter(title: "Limit", default: 10, inclusiveRange: (1, 100)) var limit: Int
    @Parameter(title: "Include closed entries", default: false) var includeClosed: Bool

    static var parameterSummary: some ParameterSummary {
        Summary("Find \(\.$kind) from the last \(\.$days) days") {
            \.$limit
            \.$includeClosed
        }
    }

    @MainActor
    func perform() async throws -> some IntentResult & ReturnsValue<[VulnEntity]> & ProvidesDialog {
        await IntentData.refreshIfStale()
        let all = IntentData.list(kind, days: days, includeClosed: includeClosed)
        let text = IntentData.summary(kind, count: all.count, days: days, top: all.first)
        return .result(value: all.prefix(limit).map(VulnEntity.init), dialog: IntentDialog(stringLiteral: text))
    }
}

struct RefreshIntent: AppIntent {
    static let title: LocalizedStringResource = "Refresh Vulnerabilities"
    static let description = IntentDescription("Downloads CISA KEV, NVD, EPSS, exploit and vendor feeds now, rescans your inventory and sends the usual notifications. Returns the number of new alerts.")

    @MainActor
    func perform() async throws -> some IntentResult & ReturnsValue<Int> & ProvidesDialog {
        let store = VulnStore.shared
        let fresh = await store.refresh(trigger: .manual)
        if let error = store.lastError, store.items.isEmpty {
            throw IntentError.message(error)
        }
        let text = fresh == 0
            ? String(localized: "Refreshed. No new alerts.")
            : String(localized: "Refreshed. \(fresh) new alerts.")
        return .result(value: fresh, dialog: IntentDialog(stringLiteral: text))
    }
}

struct ScanInventoryIntent: AppIntent {
    static let title: LocalizedStringResource = "Scan Inventory"
    static let description = IntentDescription("Checks your imported packages against OSV.dev now and returns the number of open advisories.")

    @MainActor
    func perform() async throws -> some IntentResult & ReturnsValue<Int> & ProvidesDialog {
        let inventory = InventoryStore.shared
        guard !inventory.sources.isEmpty else {
            return .result(value: 0, dialog: IntentDialog(stringLiteral: String(localized: "No inventory imported.")))
        }
        await inventory.scan(force: true, notify: true)
        let open = TriageStore.shared.open(inventory.findings)
        let kev = open.filter(\.advisory.inKEV).count
        let text = open.isEmpty
            ? String(localized: "No open advisories for your \(inventory.packageCount) packages.")
            : String(localized: "\(open.count) open advisories for your \(inventory.packageCount) packages, \(kev) in KEV.")
        return .result(value: open.count, dialog: IntentDialog(stringLiteral: text))
    }
}

struct CreateReportIntent: AppIntent {
    static let title: LocalizedStringResource = "Create Security Report"
    static let description = IntentDescription("Creates the PDF report with the status, open alerts, inventory findings, vendor advisories and triage summary.")

    @Parameter(title: "Inventory", default: true) var inventory: Bool
    @Parameter(title: "Vendor advisories", default: true) var vendors: Bool
    @Parameter(title: "Include closed entries", default: false) var includeClosed: Bool

    @MainActor
    func perform() async throws -> some IntentResult & ReturnsValue<IntentFile> & ProvidesDialog {
        await IntentData.refreshIfStale()
        var options = ReportData.Options()
        options.inventory = inventory
        options.vendors = vendors
        options.includeClosed = includeClosed
        if inventory { await UpgradePlanStore.shared.check() }
        let data = ReportBuilder.build(options: options)
        let pdf = ReportPDF.render(data)
        let name = ReportPDF.filename(data.generated)
        let pages = PDFDocument(data: pdf)?.pageCount ?? 0
        let text = String(localized: "Report created: \(pages) pages. Add a Share or Save File action after this one to send it.")
        return .result(value: IntentFile(data: pdf, filename: name, type: .pdf), dialog: IntentDialog(stringLiteral: text))
    }
}

struct OpenVulnerabilityIntent: AppIntent {
    static let title: LocalizedStringResource = "Open Vulnerability"
    static let description = IntentDescription("Opens a CVE in Vigil.")
    static let openAppWhenRun = true

    @Parameter(title: "Vulnerability") var vulnerability: VulnEntity

    @MainActor
    func perform() async throws -> some IntentResult {
        let store = VulnStore.shared
        store.selectedTab = .feed
        store.openCVE = vulnerability.id
        return .result()
    }
}

struct OpenSectionIntent: AppIntent {
    static let title: LocalizedStringResource = "Open Vigil Section"
    static let description = IntentDescription("Opens a screen of Vigil.")
    static let openAppWhenRun = true

    @Parameter(title: "Section", default: .dashboard) var section: VigilSection

    @MainActor
    func perform() async throws -> some IntentResult {
        let store = VulnStore.shared
        switch section {
        case .dashboard: store.selectedTab = .dashboard
        case .alerts:
            store.feedFilter = .alerts
            store.selectedTab = .feed
        case .inventory: store.selectedTab = .inventory
        case .apple:
            UserDefaults.standard.set(AdvisoryScope.apple.rawValue, forKey: AdvisoryScope.key)
            store.selectedTab = .apple
        case .vendors:
            UserDefaults.standard.set(AdvisoryScope.vendors.rawValue, forKey: AdvisoryScope.key)
            store.selectedTab = .apple
        case .settings: store.selectedTab = .settings
        }
        return .result()
    }
}

enum IntentError: Error, CustomLocalizedStringResourceConvertible {
    case message(String)
    var localizedStringResource: LocalizedStringResource {
        switch self { case .message(let m): "\(m)" }
    }
}

// MARK: Siri phrases

struct VigilShortcuts: AppShortcutsProvider {
    static var appShortcuts: [AppShortcut] {
        AppShortcut(intent: SecurityStatusIntent(), phrases: [
            "What's my \(.applicationName) status",
            "\(.applicationName) status",
            "Check security with \(.applicationName)",
        ], shortTitle: "Security Status", systemImageName: "checkmark.shield")

        AppShortcut(intent: ListVulnerabilitiesIntent(), phrases: [
            "Show \(\.$kind) in \(.applicationName)",
            "\(.applicationName) \(\.$kind)",
        ], shortTitle: "Find Vulnerabilities", systemImageName: "list.bullet.rectangle")

        AppShortcut(intent: RefreshIntent(), phrases: [
            "Refresh \(.applicationName)",
            "Check for new vulnerabilities in \(.applicationName)",
        ], shortTitle: "Refresh", systemImageName: "arrow.clockwise")

        AppShortcut(intent: ScanInventoryIntent(), phrases: [
            "Scan inventory with \(.applicationName)",
            "Scan my packages in \(.applicationName)",
        ], shortTitle: "Scan Inventory", systemImageName: "shippingbox")

        AppShortcut(intent: CreateReportIntent(), phrases: [
            "Create a \(.applicationName) report",
            "\(.applicationName) security report",
        ], shortTitle: "Security Report", systemImageName: "doc.text")
    }
}

// MARK: Snippet

/// Shown by Siri and Shortcuts under the spoken answer.
struct StatusSnippet: View {
    let stats: DashboardStats

    private var color: Color {
        switch stats.level { case .loading: Theme.accent; case .calm: Theme.good; case .attention: Theme.warning; case .action: Theme.critical }
    }
    private var symbol: String {
        switch stats.level {
        case .loading: "shield.lefthalf.filled"
        case .calm: "checkmark.shield.fill"
        case .attention: "exclamationmark.shield.fill"
        case .action: "xmark.shield.fill"
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                Image(systemName: symbol).font(.title).foregroundStyle(color)
                Text(stats.headline).font(.headline)
            }
            Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 10) {
                GridRow {
                    cell("\(stats.alerts3d)", "Alerts (7 days)")
                    cell("\(stats.kev7d)", "New KEV (7 days)")
                }
                GridRow {
                    cell("\(stats.product5d)", "My products (5 days)")
                    cell("\(stats.newCVE24h)", "New CVEs (24 hours)")
                }
            }
        }
        .foregroundStyle(.primary)
        .padding()
        .frame(maxWidth: .infinity, alignment: .leading)
        // Snippets may be drawn on either a light or a dark platter; an own background keeps the text readable.
        .background(Color(.secondarySystemBackground), in: RoundedRectangle(cornerRadius: 20))
        .fontDesign(.rounded)
    }

    private func cell(_ value: String, _ label: LocalizedStringKey) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(value).font(.title3.bold()).monospacedDigit()
            Text(label).font(.caption).foregroundStyle(.secondary).lineLimit(1).minimumScaleFactor(0.8)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}
