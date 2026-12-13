import SwiftUI
import UserNotifications

struct RootView: View {
    @EnvironmentObject var store: VulnStore
    @EnvironmentObject var inventory: InventoryStore

    var body: some View {
        TabView(selection: $store.selectedTab) {
            Tab("Dashboard", systemImage: "gauge.with.dots.needle.67percent", value: AppTab.dashboard) { DashboardView() }
            Tab("Feed", systemImage: "list.bullet.rectangle.portrait", value: AppTab.feed) { FeedView() }
            Tab("Inventory", systemImage: "shippingbox", value: AppTab.inventory) { InventoryView() }
            Tab("Bulletins", systemImage: "megaphone", value: AppTab.apple) { AppleUpdatesView() }
            Tab("Settings", systemImage: "slider.horizontal.3", value: AppTab.settings) { SettingsView() }
        }
        .tabBarMinimizeBehavior(.onScrollDown)
        .onOpenURL(perform: open)
        .tint(Theme.accent)
        .fontDesign(.rounded)
        .sheet(item: Binding(
            get: { store.openCVE.flatMap { id in store.items.first { $0.id == id } } },
            set: { if $0 == nil { store.openCVE = nil } }
        )) { v in
            NavigationStack { VulnDetailView(vuln: v) }
        }
        .sheet(item: Binding(
            get: { inventory.openAdvisory.flatMap { inventory.finding(for: $0) } },
            set: { if $0 == nil { inventory.openAdvisory = nil } }
        )) { f in
            NavigationStack { FindingDetailView(finding: f) }
        }
    }
}

extension RootView {
    /// Links from the widgets: vigil://dashboard, vigil://feed, vigil://inventory, vigil://apple, vigil://cve/<id>
    func open(_ url: URL) {
        if url.isFileURL {
            store.selectedTab = .inventory
            Task { await InventoryStore.shared.importOpened(url) }
            return
        }
        guard url.scheme == "vigil" else { return }
        switch url.host() {
        case "feed":
            store.feedFilter = .alerts
            store.selectedTab = .feed
        case "kev":
            store.feedFilter = .kev
            store.selectedTab = .feed
        case "inventory": store.selectedTab = .inventory
        case "apple":
            UserDefaults.standard.set(AdvisoryScope.apple.rawValue, forKey: AdvisoryScope.key)
            store.selectedTab = .apple
        case "vendors":
            UserDefaults.standard.set(AdvisoryScope.vendors.rawValue, forKey: AdvisoryScope.key)
            store.selectedTab = .apple
        case "cve":
            store.selectedTab = .feed
            store.openCVE = url.pathComponents.dropFirst().first
        default: store.selectedTab = .dashboard
        }
    }
}

// MARK: Feed

enum FeedFilter: String, CaseIterable, Identifiable {
    case alerts, products, kev, exploit, critical, all
    var id: String { rawValue }
    var title: String {
        switch self {
        case .alerts: String(localized: "Alerts")
        case .products: String(localized: "Products")
        case .kev: "KEV"
        case .exploit: "Exploit"
        case .critical: String(localized: "Critical")
        case .all: String(localized: "All")
        }
    }
}

extension FeedFilter {
    /// The entries this filter shows; shared by the feed and the Shortcuts actions.
    @MainActor
    func select(_ items: [Vuln], settings s: AlertSettings, exploits: ExploitIndex, now: Date = Date()) -> [Vuln] {
        let monthAgo = now.addingTimeInterval(-30 * 86_400)
        let weekAgo = now.addingTimeInterval(-7 * 86_400)
        switch self {
        case .alerts: return items.filter { !s.reasons(for: $0, exploit: exploits.info($0.id)).isEmpty && $0.activityDate >= weekAgo }
        case .products: return items.filter { !s.matchedProducts(for: $0).isEmpty }
        case .kev: return items.filter(\.inKEV)
        case .exploit: return items.filter { exploits.info($0.id)?.hasAttackCode == true }
        case .critical: return items.filter { ($0.score ?? 0) >= s.criticalThreshold }
        case .all: return items.filter { $0.activityDate >= monthAgo }
        }
    }
}

struct FeedView: View {
    @EnvironmentObject var store: VulnStore
    @EnvironmentObject var exploits: ExploitIndex
    @EnvironmentObject var triage: TriageStore
    @State private var query = ""
    @AppStorage("feed.showClosed") private var showClosed = false

    private var filtered: [Vuln] {
        let base = store.feedFilter.select(store.items, settings: store.settings, exploits: exploits)
        let q = query.trimmingCharacters(in: .whitespaces)
        guard !q.isEmpty else { return base }
        return base.filter { v in
            v.id.localizedCaseInsensitiveContains(q) || v.title.localizedCaseInsensitiveContains(q)
            || v.summary.localizedCaseInsensitiveContains(q)
            || v.allProducts.contains { $0.vendor.localizedCaseInsensitiveContains(q) || $0.product.localizedCaseInsensitiveContains(q) }
        }
    }

    var body: some View {
        NavigationStack {
            let all = filtered
            let list = showClosed ? all : all.filter { !triage.isClosed($0) }
            List {
                if let u = store.pendingIOSUpdate {
                    IOSUpdateBanner(update: u, installed: store.installedIOS)
                }
                Section {
                    FilterChips(selection: $store.feedFilter)
                        .listRowBackground(Color.clear)
                        .listRowInsets(EdgeInsets())
                } footer: {
                    StatusFooter(count: list.count, hidden: all.count - list.count)
                }
                if let err = store.lastError {
                    Label(err, systemImage: "exclamationmark.triangle")
                        .font(.footnote).foregroundStyle(.orange)
                }
                ForEach(list) { v in
                    NavigationLink(value: v) { VulnRow(vuln: v) }
                        .triageActions(key: TriageBook.key(v), reminder: .vuln(v))
                }
            }
            .overlay {
                if list.isEmpty && !store.isLoading {
                    ContentUnavailableView("No entries", systemImage: "checkmark.shield",
                                           description: Text("There are no vulnerabilities to show for this filter."))
                }
            }
            .scrollContentBackground(.hidden)
            .background { AuroraBackground() }
            .navigationTitle("Vulnerabilities")
            .navigationDestination(for: Vuln.self) { VulnDetailView(vuln: $0) }
            .searchable(text: $query, prompt: "CVE, product or vendor")
            .refreshable { await store.refresh(trigger: .manual) }
            .toolbar {
                if store.isLoading { ToolbarItem { ProgressView() } }
                ToolbarItem {
                    Menu {
                        Toggle("Show closed", isOn: $showClosed)
                    } label: {
                        Image(systemName: "line.3.horizontal.decrease")
                    }
                    .accessibilityLabel("List options")
                }
            }
        }
    }
}

/// Scrollable filter row; six segments do not fit a segmented control in Turkish.
struct FilterChips: View {
    @Binding var selection: FeedFilter

    var body: some View {
        ScrollViewReader { proxy in
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 8) {
                    ForEach(FeedFilter.allCases) { f in
                        let on = f == selection
                        Button { withAnimation(.snappy) { selection = f } } label: {
                            Text(f.title).font(.subheadline.weight(.semibold))
                                .padding(.horizontal, 14).padding(.vertical, 8)
                                .foregroundStyle(on ? Color.white : Color.primary)
                                .background(on ? AnyShapeStyle(Theme.accent) : AnyShapeStyle(.thinMaterial), in: Capsule())
                        }
                        .buttonStyle(.plain)
                        .accessibilityAddTraits(on ? .isSelected : [])
                        .id(f)
                    }
                }
                .padding(.vertical, 2)
            }
            .onAppear { proxy.scrollTo(selection, anchor: .center) }
            .onChange(of: selection) { proxy.scrollTo(selection, anchor: .center) }
        }
    }
}

struct IOSUpdateBanner: View {
    let update: AppleUpdate
    let installed: String
    var body: some View {
        Section {
            VStack(alignment: .leading, spacing: 6) {
                Label("iOS security update available", systemImage: "exclamationmark.shield.fill")
                    .font(.headline).foregroundStyle(.red)
                Text("\(update.shortName) was released on \(update.date.formatted(date: .abbreviated, time: .omitted)). Your iPhone is on iOS \(installed).")
                    .font(.subheadline)
                Text("Settings › General › Software Update").font(.caption).foregroundStyle(.secondary)
            }
        }
    }
}

struct StatusFooter: View {
    @EnvironmentObject var store: VulnStore
    let count: Int
    var hidden = 0
    var body: some View {
        HStack {
            Text("\(count) entries")
            if hidden > 0 { Text("· \(hidden) closed hidden") }
            Spacer()
            if let d = store.lastRefresh {
                Text("Last checked \(d.formatted(.relative(presentation: .named)))")
            }
        }
        .font(.caption)
        .padding(.top, 6)
    }
}

struct VulnRow: View {
    @EnvironmentObject var store: VulnStore
    let vuln: Vuln

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            ScoreRing(score: vuln.score)
            VStack(alignment: .leading, spacing: 5) {
                HStack(spacing: 6) {
                    Text(vuln.id).font(.subheadline.monospaced().weight(.semibold)).lineLimit(1).fixedSize()
                    RowBadges {
                        badges(compact: false)
                        Spacer(minLength: 0)
                        if let e = vuln.epss { EPSSBadge(epss: e) }
                    } compact: {
                        badges(compact: true)
                        Spacer(minLength: 0)
                        if let e = vuln.epss { EPSSBadge(epss: e) }
                    } minimal: {
                        badges(compact: true)
                        Spacer(minLength: 0)
                        if let e = vuln.epss { EPSSBadge(epss: e, short: true) }
                    }
                }
                Text(vuln.title).font(.subheadline).lineLimit(2)
                HStack(spacing: 6) {
                    if !store.settings.matchedProducts(for: vuln).isEmpty {
                        Image(systemName: "star.fill").foregroundStyle(Theme.warning)
                    }
                    if let p = vuln.allProducts.first { Text("\(p.vendor) \(p.product)").lineLimit(1) }
                    Spacer(minLength: 0)
                    Text(vuln.activityDate.formatted(.relative(presentation: .named)))
                }
                .font(.caption).foregroundStyle(.secondary)
            }
        }
        .padding(.vertical, 4)
    }

    @ViewBuilder private func badges(compact: Bool) -> some View {
        if vuln.inKEV { Badge(text: "KEV", color: Theme.critical) }
        if vuln.ransomware {
            if compact {
                Image(systemName: "lock.fill").font(.caption2).foregroundStyle(.purple)
                    .accessibilityLabel(Text("Ransomware"))
            } else {
                Badge(text: String(localized: "Ransomware"), color: .purple)
            }
        }
        ExploitBadge(ids: [vuln.id], compact: compact)
        TriageBadge(key: TriageBook.key(vuln))
    }
}

struct Badge: View {
    let text: String
    let color: Color
    var body: some View {
        Text(text)
            .font(.caption2.weight(.bold))
            .padding(.horizontal, 7).padding(.vertical, 3)
            .background(color.opacity(0.15), in: Capsule())
            .foregroundStyle(color)
            .lineLimit(1)
            .fixedSize()
    }
}

struct ScoreBadge: View {
    let score: Double
    var body: some View { Badge(text: String(format: "%.1f", score), color: Theme.scoreColor(score)) }
}

struct EPSSBadge: View {
    let epss: Double
    /// Percentage only, for narrow rows.
    var short = false
    var body: some View {
        Badge(text: (short ? "" : "EPSS ") + Self.percent(epss), color: epss >= 0.03 ? Theme.accent : .secondary)
            .accessibilityLabel(Text("EPSS " + Self.percent(epss)))
    }
    /// Yerel ayara uygun yüzde: "4%" (en), "%4" (tr).
    static func percent(_ e: Double) -> String {
        e.formatted(.percent.precision(.fractionLength(e < 0.01 ? 1 : 0)))
    }
}

// MARK: Detail

struct VulnDetailView: View {
    @EnvironmentObject var store: VulnStore
    let vuln: Vuln

    var body: some View {
        List {
            Section {
                Text(vuln.title).font(.headline)
                if !vuln.summary.isEmpty { Text(vuln.summary).font(.callout) }
            }
            ExplainSection(input: ExplanationInput(vuln: vuln))
            Section("Summary") {
                if let s = vuln.score {
                    LabeledContent("CVSS \(vuln.cvssVersion ?? "")") {
                        HStack { Text(vuln.severityLabel ?? ""); ScoreBadge(score: s) }
                    }
                } else {
                    LabeledContent("CVSS", value: String(localized: "Not scored yet"))
                }
                if let e = vuln.epss {
                    LabeledContent("EPSS (30 days)", value: EPSSBadge.percent(e))
                    if let p = vuln.epssPercentile {
                        LabeledContent("EPSS percentile", value: p.formatted(.percent.precision(.fractionLength(0))))
                    }
                } else {
                    LabeledContent("EPSS", value: String(localized: "Not available yet"))
                }
                if let p = vuln.published { LabeledContent("Published", value: p.formatted(date: .abbreviated, time: .shortened)) }
                let reasons = store.alertReasons(for: vuln)
                if !reasons.isEmpty {
                    LabeledContent("Alert reason", value: reasons.map(\.title).joined(separator: ", "))
                }
            }
            ExploitSection(ids: [vuln.id])
            TriageSection(key: TriageBook.key(vuln), reminder: .vuln(vuln))
            let products = vuln.allProducts
            if !products.isEmpty {
                Section("Affected products") {
                    ForEach(Array(products.prefix(12).enumerated()), id: \.offset) { _, p in
                        let watched = store.settings.products.contains { $0.matches(p) }
                        Label {
                            Text("\(p.vendor) · \(p.product)")
                        } icon: {
                            Image(systemName: watched ? "star.fill" : "shippingbox").foregroundStyle(watched ? Color.accentColor : .secondary)
                        }
                        .font(.callout)
                    }
                    if products.count > 12 { Text("+\(products.count - 12) more products").font(.caption).foregroundStyle(.secondary) }
                }
            }
            if vuln.inKEV {
                Section("CISA KEV – actively exploited") {
                    if let d = vuln.kevDateAdded { LabeledContent("Added to catalog", value: d.formatted(date: .abbreviated, time: .omitted)) }
                    if let due = vuln.kevDueDate { LabeledContent("Due date (US federal)", value: due) }
                    LabeledContent("Ransomware use", value: vuln.ransomware ? String(localized: "Known") : String(localized: "Unknown"))
                    if let action = vuln.requiredAction { Text(action).font(.callout) }
                }
            }
            Section("Links") {
                Link("NVD entry", destination: vuln.nvdURL)
                Link("CVE.org record", destination: vuln.cveOrgURL)
            }
        }
        .navigationTitle(vuln.id)
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ShareLink(item: vuln.nvdURL, subject: Text(vuln.id), message: Text(vuln.title))
        }
    }
}

// MARK: Apple

struct AppleUpdatesView: View {
    @EnvironmentObject var store: VulnStore
    @EnvironmentObject var vendors: VendorStore
    @State private var onlyWatched = true
    @AppStorage(AdvisoryScope.key) private var scope: AdvisoryScope = .apple

    private var list: [AppleUpdate] {
        let all = store.appleUpdates
        guard onlyWatched else { return Array(all.prefix(80)) }
        return all.filter { u in store.settings.applePlatforms.contains(where: u.isPlatform) }.prefix(80).map { $0 }
    }

    var body: some View {
        NavigationStack {
            List {
                Section {
                    Picker("Source", selection: $scope) {
                        Text("Apple").tag(AdvisoryScope.apple)
                        Text("Vendors").tag(AdvisoryScope.vendors)
                    }
                    .pickerStyle(.segmented)
                    .listRowBackground(Color.clear)
                    .listRowInsets(EdgeInsets())
                }
                if scope == .apple {
                    appleSections
                } else {
                    VendorSections()
                }
            }
            .overlay {
                if scope == .apple && store.appleUpdates.isEmpty && !store.isLoading {
                    ContentUnavailableView("No data", systemImage: "apple.logo", description: Text("Pull down to refresh."))
                }
            }
            .scrollContentBackground(.hidden)
            .background { AuroraBackground() }
            .navigationTitle("Bulletins")
            .navigationDestination(for: VendorAdvisory.self) { VendorAdvisoryDetail(advisory: $0) }
            .navigationDestination(for: Vuln.self) { VulnDetailView(vuln: $0) }
            .refreshable { await store.refresh(trigger: .manual) }
        }
    }

    @ViewBuilder private var appleSections: some View {
        if let u = store.pendingIOSUpdate {
            IOSUpdateBanner(update: u, installed: store.installedIOS)
        } else if !store.appleUpdates.isEmpty {
            Section {
                Label("iOS \(store.installedIOS) is up to date", systemImage: "checkmark.shield.fill").foregroundStyle(.green)
            }
        }
        Section {
            Toggle("Only platforms I follow", isOn: $onlyWatched)
        }
        Section("Security updates") {
            ForEach(list) { AppleUpdateRow(update: $0) }
        }
    }
}

struct AppleUpdateRow: View {
    @EnvironmentObject var store: VulnStore
    let update: AppleUpdate

    var body: some View {
        let content = VStack(alignment: .leading, spacing: 4) {
            HStack {
                Text(update.name).font(.subheadline.weight(.semibold))
                Spacer()
                if update.exploited == true { Badge(text: String(localized: "Exploited"), color: Theme.critical) }
            }
            HStack(spacing: 6) {
                Text(update.date.formatted(date: .abbreviated, time: .omitted))
                if let n = update.cveCount { if n > 0 { Text("\(n) CVEs") } else { Text("No CVEs") } }
            }
            .font(.caption).foregroundStyle(.secondary)
        }
        .task { await store.loadBulletin(update.id) }
        if let url = update.url {
            Link(destination: url) { content }.foregroundStyle(.primary)
        } else {
            content
        }
    }
}

// MARK: Settings

struct SettingsView: View {
    @EnvironmentObject var store: VulnStore
    @State private var newKeyword = ""

    private func syncDigest() {
        let s = store.settings
        Task { await Digest.sync(enabled: s.digestEnabled, hour: s.digestHour) }
    }
    @State private var authStatus: UNAuthorizationStatus = .notDetermined

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    ForEach(store.settings.products) { Text($0.label) }
                        .onDelete { store.settings.products.remove(atOffsets: $0) }
                    NavigationLink("Add product") { ProductPickerView() }
                    Toggle("Notify on product matches", isOn: $store.settings.notifyProducts)
                } header: { Text("My products") } footer: {
                    Text("Matched against the products reported by the CVE Numbering Authority (CNA), NVD CPE data and CISA KEV. Many new CVEs for the same product are grouped into one notification.")
                }

                Section {
                    Toggle("New CISA KEV entries", isOn: $store.settings.notifyKEV)
                    Toggle("Critical CVSS", isOn: $store.settings.notifyCritical)
                    if store.settings.notifyCritical {
                        Stepper(value: $store.settings.criticalThreshold, in: 7.0...10.0, step: 0.1) {
                            LabeledContent("CVSS threshold", value: String(format: "%.1f+", store.settings.criticalThreshold))
                        }
                        Toggle("Filter with EPSS", isOn: $store.settings.epssEnabled)
                        if store.settings.epssEnabled {
                            Stepper(value: $store.settings.epssThreshold, in: 0.01...0.9, step: 0.01) {
                                LabeledContent("EPSS threshold", value: store.settings.epssThreshold.formatted(.percent.precision(.fractionLength(0))) + "+")
                            }
                        }
                    }
                    Toggle("New advisories for my inventory", isOn: $store.settings.notifyInventory)
                } header: { Text("General rules") } footer: {
                    Text("EPSS is the probability that a vulnerability will be exploited in the next 30 days (FIRST). New CVEs usually get an EPSS score the next day and are notified once they pass the threshold. Only entries from the last 3 days are notified, each one only once.")
                }

                ExploitIndexSection()

                VendorSettingsSection()

                Section {
                    Toggle("Daily digest", isOn: $store.settings.digestEnabled)
                    if store.settings.digestEnabled {
                        Picker("Time", selection: $store.settings.digestHour) {
                            ForEach(5..<23, id: \.self) { h in
                                Text(Calendar.current.date(bySettingHour: h, minute: 0, second: 0, of: Date())!, format: .dateTime.hour().minute())
                                    .tag(h)
                            }
                        }
                    }
                } header: { Text("Digest") } footer: {
                    Text("Matches for your products and keywords and non-critical inventory advisories arrive together once a day. Actively exploited (KEV) and critical entries, public exploit code and Apple updates are still notified right away.")
                }
                .onChange(of: store.settings.digestEnabled) { syncDigest() }
                .onChange(of: store.settings.digestHour) { syncDigest() }

                Section {
                    Toggle("Apple security updates", isOn: $store.settings.notifyApple)
                    if store.settings.notifyApple {
                        ForEach(AppleUpdate.platforms, id: \.self) { p in
                            Toggle(p, isOn: Binding(
                                get: { store.settings.applePlatforms.contains(p) },
                                set: { on in
                                    store.settings.applePlatforms.removeAll { $0 == p }
                                    if on { store.settings.applePlatforms.append(p) }
                                }))
                        }
                    }
                } header: { Text("Apple") } footer: {
                    Text("Your iPhone is on iOS \(store.installedIOS). You also get an alert when a newer iOS security update is released.")
                }

                Section {
                    Toggle("Text search", isOn: $store.settings.notifyKeywords)
                    if store.settings.notifyKeywords {
                        ForEach(store.settings.keywords, id: \.self) { Text($0) }
                            .onDelete { store.settings.keywords.remove(atOffsets: $0) }
                        HStack {
                            TextField("Add a word", text: $newKeyword)
                                .textInputAutocapitalization(.never)
                                .autocorrectionDisabled()
                                .onSubmit(addKeyword)
                            Button("Add", action: addKeyword).disabled(newKeyword.trimmingCharacters(in: .whitespaces).isEmpty)
                        }
                    }
                } header: { Text("Advanced") } footer: {
                    Text("Searches descriptions for whole words. Produces more false matches than product matching.")
                }

                Section("Notification permission") {
                    LabeledContent("Status", value: statusText)
                    if authStatus == .denied {
                        Button("Open Settings") {
                            if let url = URL(string: UIApplication.openNotificationSettingsURLString) { UIApplication.shared.open(url) }
                        }
                    }
                    Button("Send test notification") { Task { await Notifier.sendTest() } }
                }

                Section {
                    LabeledContent("Last checked", value: store.lastRefresh?.formatted(date: .abbreviated, time: .shortened) ?? "—")
                    Button {
                        Task { await store.refresh(trigger: .manual) }
                    } label: {
                        HStack { Text("Check now"); if store.isLoading { Spacer(); ProgressView() } }
                    }
                    .disabled(store.isLoading)
                } header: { Text("Updates") } footer: {
                    Text("Sources: CISA KEV, NVD CVE API, FIRST EPSS, OSV.dev, Metasploit, Exploit-DB, Nuclei, vendor advisory feeds and the Apple security releases page. iOS decides how often background checks run (usually a few times a day). Keep Background App Refresh on and do not swipe the app away in the app switcher.")
                }
            }
            .scrollContentBackground(.hidden)
            .background { AuroraBackground() }
            .navigationTitle("Settings")
            .task { authStatus = await Notifier.status() }
        }
    }

    private var statusText: String {
        switch authStatus {
        case .authorized, .provisional, .ephemeral: return String(localized: "Allowed")
        case .denied: return String(localized: "Denied")
        default: return String(localized: "Not asked")
        }
    }

    private func addKeyword() {
        let k = newKeyword.trimmingCharacters(in: .whitespaces)
        guard !k.isEmpty, !store.settings.keywords.contains(where: { $0.caseInsensitiveCompare(k) == .orderedSame }) else { return }
        store.settings.keywords.append(k)
        newKeyword = ""
    }
}

struct CPEProductRow: View {
    let item: CPEProduct
    let watched: Bool
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text(item.productTitle).foregroundStyle(.primary)
                    Text("\(item.vendorTitle) · \(item.part.title)").font(.caption).foregroundStyle(.secondary)
                }
                Spacer()
                if watched {
                    Image(systemName: "checkmark.circle.fill").foregroundStyle(Theme.good)
                        .accessibilityLabel("Already watched")
                } else {
                    Text("\(item.count) versions").font(.caption).foregroundStyle(.secondary)
                }
            }
        }
        .disabled(watched)
    }
}

struct ProductPickerView: View {
    @EnvironmentObject var store: VulnStore
    @Environment(\.dismiss) private var dismiss
    @State private var vendor = ""
    @State private var product = ""
    @State private var query = ""
    @State private var known: [(ref: ProductRef, count: Int)] = []
    @State private var cpe: [CPEProduct] = []
    @State private var cpeState: CPEState = .idle

    enum CPEState: Equatable { case idle, searching, done, failed(String) }

    private var watchedIDs: Set<String> {
        Set(store.settings.products.map { Norm.key($0.vendor) + "/" + Norm.key($0.product ?? "") })
    }

    private var suggestions: [(ref: ProductRef, count: Int)] {
        let q = CPESearch.normalizedQuery(query)
        let list = q.isEmpty ? known : known.filter {
            CPESearch.normalizedQuery($0.ref.vendor + " " + $0.ref.product).contains(q)
                || CPESearch.normalizedQuery($0.ref.product).contains(q)
        }
        return Array(list.prefix(60))
    }

    var body: some View {
        Form {
            Section {
                TextField("Vendor (e.g. Apple)", text: $vendor).autocorrectionDisabled()
                TextField("Product (empty: all products)", text: $product).autocorrectionDisabled()
                Button("Add") { add(ProductWatch(vendor: vendor.trimmingCharacters(in: .whitespaces),
                                                  product: product.trimmingCharacters(in: .whitespaces).isEmpty ? nil : product.trimmingCharacters(in: .whitespaces))) }
                    .disabled(vendor.trimmingCharacters(in: .whitespaces).isEmpty)
            } header: { Text("Add manually") } footer: {
                Text("Product names match word by word: \"Windows\" covers \"Windows 11\" and \"Windows Server 2025\".")
            }
            if CPESearch.normalizedQuery(query).count >= 2 {
                Section {
                    switch cpeState {
                    case .searching where cpe.isEmpty:
                        HStack { ProgressView(); Text("Searching the NVD CPE dictionary…").foregroundStyle(.secondary) }
                    case .failed(let message):
                        Label(message, systemImage: "exclamationmark.triangle").foregroundStyle(.secondary)
                    case .done where cpe.isEmpty:
                        Text("No products found in the NVD CPE dictionary.").foregroundStyle(.secondary)
                    default:
                        ForEach(cpe.prefix(40)) { item in
                            CPEProductRow(item: item, watched: watchedIDs.contains(item.id)) {
                                add(ProductWatch(vendor: item.vendorTitle, product: item.productTitle))
                            }
                        }
                    }
                } header: {
                    HStack { Text("NVD CPE dictionary"); if cpeState == .searching && !cpe.isEmpty { ProgressView().controlSize(.mini) } }
                } footer: {
                    Text("Official product names used in CVE records. Each version is a separate entry; the first 1,000 matches are grouped by product.")
                }
            }
            Section("Products seen in recent data") {
                ForEach(suggestions, id: \.ref) { item in
                    Button { add(ProductWatch(vendor: item.ref.vendor, product: item.ref.product)) } label: {
                        HStack {
                            VStack(alignment: .leading) {
                                Text(item.ref.product).foregroundStyle(.primary)
                                Text(item.ref.vendor).font(.caption).foregroundStyle(.secondary)
                            }
                            Spacer()
                            Text("\(item.count)").font(.caption).foregroundStyle(.secondary)
                        }
                    }
                }
            }
        }
        .searchable(text: $query, placement: .navigationBarDrawer(displayMode: .always), prompt: "Search products or vendors")
        .navigationTitle("Add product")
        .task { known = store.knownProducts() }
        .task(id: CPESearch.normalizedQuery(query)) { await searchCPE() }
    }

    /// Waits until typing pauses, then asks NVD; results for the same words come from memory.
    private func searchCPE() async {
        let q = CPESearch.normalizedQuery(query)
        guard q.count >= 2 else { cpe = []; cpeState = .idle; return }
        cpeState = .searching
        do {
            try await Task.sleep(for: .milliseconds(700))
            let result = try await CPESearch.shared.search(q)
            try Task.checkCancellation()
            cpe = result
            cpeState = .done
        } catch is CancellationError {
        } catch let error as URLError where error.code == .cancelled {
        } catch {
            cpe = []
            cpeState = .failed(error.localizedDescription)
        }
    }

    private func add(_ w: ProductWatch) {
        let key = { (p: ProductWatch) in Norm.key(p.vendor) + "/" + Norm.key(p.product ?? "") }
        if !store.settings.products.contains(where: { key($0) == key(w) }) { store.settings.products.append(w) }
        // Close the search first, or its field can stay on screen over the settings after going back.
        query = ""
        Task { @MainActor in
            try? await Task.sleep(for: .milliseconds(250))
            dismiss()
        }
    }
}
