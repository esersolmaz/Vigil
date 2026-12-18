import SwiftUI
import Charts

/// Panelde gösterilen özet değerler; her çizimde bir kez hesaplanır.
struct DashboardStats {
    struct DayBucket: Identifiable {
        let day: Date
        let severity: Int
        let count: Int
        var id: String { "\(day.timeIntervalSince1970)-\(severity)" }
        var severityName: String { Theme.severityNames[severity] }
    }

    struct ProductSummary: Identifiable {
        let watch: ProductWatch
        let count: Int
        let maxScore: Double?
        let kev: Int
        var id: String { watch.id }
    }

    enum Level { case loading, calm, attention, action }

    let newCVE24h: Int
    let kev7d: Int
    let alerts3d: Int
    let product5d: Int
    let buckets: [DayBucket]
    let unscored5d: Int
    let days: [Date]
    let products: [ProductSummary]
    let topEPSS: [Vuln]
    let recentKEV: [Vuln]
    let deadlines: [DeadlineGroup]
    let level: Level
    let headline: String
    let detail: String

    @MainActor
    init(store: VulnStore) {
        let now = Date()
        let cal = Calendar.current
        let s = store.settings
        let items = store.items
        let d1 = now.addingTimeInterval(-86_400)
        let d5 = now.addingTimeInterval(-5 * 86_400), d7 = now.addingTimeInterval(-7 * 86_400)

        let recent = items.filter { ($0.published ?? .distantPast) >= d5 }
        newCVE24h = recent.filter { $0.published! >= d1 }.count
        let kevRecent = items.filter { ($0.kevDateAdded ?? .distantPast) >= d7 }
        kev7d = kevRecent.count
        let triage = TriageStore.shared
        let exploits = ExploitIndex.shared
        alerts3d = items.filter { $0.activityDate >= d7 && !s.reasons(for: $0, exploit: exploits.info($0.id)).isEmpty && !triage.isClosed($0) }.count

        // Günlük önem dağılımı (son 5 takvim günü, bugün dahil)
        // Yalnızca verisi tam olan günler: indirilen en eski kaydın günü yarımsa o gün atlanır.
        let today = cal.startOfDay(for: now)
        let earliest = recent.compactMap(\.published).min() ?? now
        let firstFull = earliest.timeIntervalSince(cal.startOfDay(for: earliest)) < 3600
            ? cal.startOfDay(for: earliest) : cal.date(byAdding: .day, value: 1, to: cal.startOfDay(for: earliest))!
        days = (0..<5).reversed().compactMap { cal.date(byAdding: .day, value: -$0, to: today) }.filter { $0 >= firstFull }
        var counts: [Date: [Int]] = [:]
        var unscored = 0
        for v in recent {
            let day = cal.startOfDay(for: v.published!)
            guard days.contains(day) else { continue }
            guard let score = v.score else { unscored += 1; continue }
            counts[day, default: [0, 0, 0, 0]][Theme.severityIndex(score)] += 1
        }
        unscored5d = unscored
        buckets = days.flatMap { day in (0..<4).map { DayBucket(day: day, severity: $0, count: counts[day]?[$0] ?? 0) } }

        var matchedProduct = 0
        products = s.products.map { w in
            let hits = items.filter { v in v.activityDate >= d5 && (w.verdict(for: v).map { $0 != .notAffected } ?? false) }
            matchedProduct += hits.count
            return ProductSummary(watch: w, count: hits.count, maxScore: hits.compactMap(\.score).max(), kev: hits.filter(\.inKEV).count)
        }
        product5d = Set(items.filter { $0.activityDate >= d5 && !s.matchedProducts(for: $0).isEmpty }.map(\.id)).count

        topEPSS = items.filter { $0.activityDate >= d7 && $0.epss != nil }
            .sorted { ($0.epss ?? 0) > ($1.epss ?? 0) }.prefix(3).map { $0 }
        recentKEV = kevRecent.sorted { ($0.kevDateAdded ?? .distantPast) > ($1.kevDateAdded ?? .distantPast) }.prefix(3).map { $0 }

        deadlines = DeadlineStore.shared.open
        let overdue = deadlines.filter(\.isOverdue).count

        let myKEV = kevRecent.filter { !s.matchedProducts(for: $0).isEmpty && !triage.isClosed($0) }
        let invFindings = triage.open(InventoryStore.shared.findings)
        let invKEV = Set(invFindings.filter(\.advisory.inKEV).flatMap { $0.packages.map(\.package.id) }).count
        let invCritical = invFindings.filter { ($0.advisory.effectiveScore ?? 0) >= 9 }.count
        if items.isEmpty {
            level = .loading
            headline = store.isLoading ? String(localized: "Loading data") : String(localized: "No data yet")
            detail = store.isLoading ? String(localized: "Checking CISA KEV, NVD, EPSS and Apple sources.") : String(localized: "Tap the button in the top-right corner to refresh.")
        } else if let u = store.pendingIOSUpdate {
            level = .action
            headline = String(localized: "Update required")
            detail = String(localized: "\(u.shortName) is available. Your iPhone is on iOS \(store.installedIOS).")
        } else if !myKEV.isEmpty {
            level = .action
            headline = String(localized: "Active exploitation in your products")
            detail = String(localized: "\(myKEV.count) vulnerabilities affecting your products were added to the KEV catalog in the last 7 days.")
        } else if invKEV > 0 {
            level = .action
            headline = String(localized: "Exploited vulnerability in your inventory")
            detail = String(localized: "\(invKEV) packages you use have vulnerabilities in the CISA KEV catalog. Update them.")
        } else if overdue > 0 {
            level = .attention
            headline = String(localized: "\(overdue) patch deadlines passed")
            detail = String(localized: "Update the affected products or mark the entries as fixed.")
        } else if alerts3d > 0 {
            level = .attention
            headline = String(localized: "\(alerts3d) alerts to review")
            detail = String(localized: "Some entries from the last 7 days match your rules. iOS \(store.installedIOS) is up to date.")
        } else if invCritical > 0 {
            level = .attention
            headline = String(localized: "\(invCritical) critical advisories in your inventory")
            detail = String(localized: "Update the affected packages. iOS \(store.installedIOS) is up to date.")
        } else {
            level = .calm
            headline = String(localized: "All clear")
            detail = String(localized: "No new entries match your rules. iOS \(store.installedIOS) is up to date.")
        }
    }
}

struct DashboardView: View {
    @EnvironmentObject var store: VulnStore
    @EnvironmentObject var inventory: InventoryStore
    @EnvironmentObject var triage: TriageStore
    @ObservedObject private var deadlines = DeadlineStore.shared
    @State private var selectedDay: Date?
    @State private var showReport = false

    var body: some View {
        let stats = DashboardStats(store: store)
        NavigationStack {
            ScrollView {
                VStack(spacing: 16) {
                    HeroCard(stats: stats)
                    SigningCard()
                    StatGrid(stats: stats)
                    if !stats.deadlines.isEmpty { DeadlineCard(items: stats.deadlines) }
                    TrendCard(stats: stats, selectedDay: $selectedDay)
                    if !stats.products.isEmpty { ProductStrip(products: stats.products) }
                    InventoryCard()
                    if !stats.recentKEV.isEmpty {
                        VulnListCard(title: "Latest KEV additions", systemImage: "flame.fill", items: stats.recentKEV)
                    }
                    if !stats.topEPSS.isEmpty {
                        VulnListCard(title: "Highest exploitation probability", systemImage: "chart.line.uptrend.xyaxis", items: stats.topEPSS)
                    }
                    AppleCard()
                    Text("Sources: CISA KEV · NVD · FIRST EPSS · OSV.dev · Apple")
                        .font(.caption2).foregroundStyle(.secondary).padding(.bottom, 8)
                }
                .padding(.horizontal)
                .padding(.top, 4)
                .animation(.smooth, value: store.items.count)
            }
            .scrollContentBackground(.hidden)
            .background { AuroraBackground() }
            .navigationTitle("Security Dashboard")
            .navigationDestination(for: Vuln.self) { VulnDetailView(vuln: $0) }
            .navigationDestination(isPresented: $store.openDeadlines) { DeadlineListView() }
            .refreshable { await store.refresh(trigger: .manual) }
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button { showReport = true } label: { Label("Report", systemImage: "doc.text") }
                        .disabled(store.items.isEmpty)
                }
            }
            .sheet(isPresented: $showReport) { ReportSheet() }
        }
    }
}

// MARK: Kahraman kartı

struct HeroCard: View {
    @EnvironmentObject var store: VulnStore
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
        VStack(alignment: .leading, spacing: 14) {
            HStack(alignment: .top) {
                Image(systemName: symbol)
                    .font(.system(size: 44, weight: .semibold))
                    .foregroundStyle(color.gradient)
                    .symbolEffect(.pulse, options: .repeat(stats.level == .calm ? 0 : 2), value: stats.level == .calm)
                    .contentTransition(.symbolEffect(.replace))
                Spacer()
                Button {
                    Task { await store.refresh(trigger: .manual) }
                } label: {
                    Group {
                        if store.isLoading { ProgressView() } else { Image(systemName: "arrow.clockwise") }
                    }
                    .frame(width: 22, height: 22)
                }
                .buttonStyle(.glass)
                .disabled(store.isLoading)
                .accessibilityLabel("Check now")
            }
            VStack(alignment: .leading, spacing: 4) {
                Text(stats.headline).font(.title2.weight(.bold))
                Text(stats.detail).font(.subheadline).foregroundStyle(.secondary)
            }
            HStack(spacing: 6) {
                Circle().fill(store.lastError == nil ? Theme.good : Theme.warning).frame(width: 7, height: 7)
                if let d = store.lastRefresh {
                    Text("Last checked \(d.formatted(.relative(presentation: .named)))")
                } else {
                    Text("Not checked yet")
                }
                if store.lastError != nil { Text("· some sources were unreachable") }
            }
            .font(.caption).foregroundStyle(.secondary)
        }
        .glassCard(cornerRadius: 28, tint: color)
    }
}

// MARK: Sayı kutucukları

struct StatGrid: View {
    @EnvironmentObject var store: VulnStore
    let stats: DashboardStats

    var body: some View {
        LazyVGrid(columns: [GridItem(.flexible(), spacing: 12), GridItem(.flexible(), spacing: 12)], spacing: 12) {
            StatTile(value: stats.alerts3d, title: "Alerts", caption: "last 7 days", symbol: "bell.badge.fill", tint: Theme.accent) {
                open(.alerts)
            }
            StatTile(value: stats.kev7d, title: "New KEV", caption: "last 7 days", symbol: "flame.fill", tint: Theme.critical) {
                open(.kev)
            }
            StatTile(value: stats.product5d, title: "My products", caption: "last 5 days", symbol: "star.fill", tint: Theme.warning) {
                open(.products)
            }
            StatTile(value: stats.newCVE24h, title: "New CVEs", caption: "last 24 hours", symbol: "doc.text.magnifyingglass", tint: Theme.accent2) {
                open(.all)
            }
        }
    }

    private func open(_ f: FeedFilter) {
        store.feedFilter = f
        store.selectedTab = .feed
    }
}

struct StatTile: View {
    let value: Int
    let title: LocalizedStringKey
    let caption: LocalizedStringKey
    let symbol: String
    let tint: Color
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    Image(systemName: symbol)
                        .font(.footnote.weight(.semibold))
                        .foregroundStyle(tint)
                        .frame(width: 30, height: 30)
                        .background(tint.opacity(0.15), in: Circle())
                    Spacer()
                    Image(systemName: "chevron.right").font(.caption2.weight(.bold)).foregroundStyle(.tertiary)
                }
                Text(value.formatted())
                    .font(.system(size: 32, weight: .bold, design: .rounded))
                    .contentTransition(.numericText(value: Double(value)))
                    .foregroundStyle(.primary)
                VStack(alignment: .leading, spacing: 1) {
                    Text(title).font(.subheadline.weight(.semibold)).foregroundStyle(.primary)
                    Text(caption).font(.caption).foregroundStyle(.secondary)
                }
            }
            .glassCard(cornerRadius: 22)
        }
        .buttonStyle(.plain)
        .accessibilityElement(children: .combine)
        .accessibilityHint("Opens the list")
    }
}

// MARK: Eğilim grafiği

struct TrendCard: View {
    let stats: DashboardStats
    @Binding var selectedDay: Date?

    private var selectedTotals: (day: Date, counts: [Int])? {
        guard let sel = selectedDay else { return nil }
        let cal = Calendar.current
        guard let day = stats.days.first(where: { cal.isDate($0, inSameDayAs: sel) }) else { return nil }
        let counts = (0..<4).map { i in stats.buckets.first { $0.day == day && $0.severity == i }?.count ?? 0 }
        return (day, counts)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .firstTextBaseline) {
                Label("New CVEs per day", systemImage: "chart.bar.fill").font(.headline)
                Spacer()
                Text("by CVSS").font(.caption).foregroundStyle(.secondary)
            }
            Chart {
                ForEach(stats.buckets) { b in
                    BarMark(x: .value("Day", b.day, unit: .day), y: .value("CVE", b.count), width: .ratio(0.55))
                        .foregroundStyle(by: .value("Severity", b.severityName))
                        .clipShape(RoundedRectangle(cornerRadius: 4))
                        .opacity(selectedTotals == nil || selectedTotals?.day == b.day ? 1 : 0.35)
                }
                if let sel = selectedTotals {
                    RuleMark(x: .value("Day", sel.day, unit: .day))
                        .foregroundStyle(.secondary.opacity(0.3))
                        .lineStyle(StrokeStyle(lineWidth: 1))
                        .annotation(position: .top, overflowResolution: .init(x: .fit(to: .chart), y: .disabled)) {
                            ChartTooltip(day: sel.day, counts: sel.counts)
                        }
                }
            }
            .chartForegroundStyleScale(domain: Theme.severityNames, range: Theme.severityRamp)
            .chartLegend(position: .top, alignment: .leading, spacing: 10)
            .chartXAxis {
                AxisMarks(values: stats.days) { value in
                    AxisValueLabel {
                        if let d = value.as(Date.self) {
                            Text(Calendar.current.isDateInToday(d) ? String(localized: "Today") : d.formatted(.dateTime.weekday(.abbreviated)))
                        }
                    }
                }
            }
            .chartYAxis {
                AxisMarks(position: .leading) { _ in
                    AxisGridLine(stroke: StrokeStyle(lineWidth: 0.5)).foregroundStyle(.secondary.opacity(0.25))
                    AxisValueLabel()
                }
            }
            .chartXSelection(value: $selectedDay)
            .frame(height: 210)
            Text(stats.unscored5d > 0
                 ? String(localized: "Tap a day for details. \(stats.unscored5d) entries without a CVSS score are not shown.")
                 : String(localized: "Tap a day for details."))
                .font(.caption2).foregroundStyle(.secondary)
        }
        .glassCard()
    }
}

struct ChartTooltip: View {
    let day: Date
    let counts: [Int]

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(day.formatted(.dateTime.day().month().weekday(.wide))).font(.caption.weight(.semibold))
            ForEach((0..<4).reversed(), id: \.self) { i in
                HStack(spacing: 6) {
                    RoundedRectangle(cornerRadius: 2).fill(Theme.severityRamp[i]).frame(width: 8, height: 8)
                    Text(Theme.severityNames[i])
                    Spacer(minLength: 12)
                    Text("\(counts[i])").monospacedDigit()
                }
                .font(.caption2)
            }
            Divider()
            HStack { Text("Total"); Spacer(); Text("\(counts.reduce(0, +))").monospacedDigit() }
                .font(.caption2.weight(.semibold))
        }
        .padding(10)
        .frame(width: 150)
        .glassEffect(.regular, in: .rect(cornerRadius: 12))
    }
}

// MARK: Ürünlerim şeridi

struct ProductStrip: View {
    @EnvironmentObject var store: VulnStore
    let products: [DashboardStats.ProductSummary]

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Label("My products · last 5 days", systemImage: "star.fill").font(.headline).padding(.leading, 4)
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 12) {
                    ForEach(products) { p in
                        Button {
                            store.feedFilter = .products
                            store.selectedTab = .feed
                        } label: {
                            VStack(alignment: .leading, spacing: 8) {
                                Text(p.watch.product ?? String(localized: "All products")).font(.subheadline.weight(.semibold)).lineLimit(1)
                                Text(p.watch.vendor).font(.caption).foregroundStyle(.secondary).lineLimit(1)
                                HStack(alignment: .firstTextBaseline, spacing: 4) {
                                    Text("\(p.count)").font(.system(.title, design: .rounded).weight(.bold))
                                    Text(p.count == 1 ? "CVE" : "CVEs").font(.caption).foregroundStyle(.secondary)
                                }
                                HStack(spacing: 4) {
                                    if let m = p.maxScore { ScoreBadge(score: m) }
                                    if p.kev > 0 { Badge(text: "\(p.kev) KEV", color: Theme.critical) }
                                    if p.count == 0 { Badge(text: String(localized: "Clean"), color: Theme.good) }
                                }
                            }
                            .frame(width: 130, alignment: .leading)
                            .glassCard(cornerRadius: 20)
                        }
                        .buttonStyle(.plain)
                    }
                }
                .padding(.horizontal, 2)
                .padding(.vertical, 2)
            }
            .scrollClipDisabled()
        }
    }
}

// MARK: Liste kartları

struct VulnListCard: View {
    let title: LocalizedStringKey
    let systemImage: String
    let items: [Vuln]

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Label(title, systemImage: systemImage).font(.headline).padding(.bottom, 6)
            ForEach(Array(items.enumerated()), id: \.element.id) { i, v in
                NavigationLink(value: v) {
                    HStack(spacing: 12) {
                        ScoreRing(score: v.score)
                        VStack(alignment: .leading, spacing: 2) {
                            HStack(spacing: 6) {
                                Text(v.id).font(.footnote.monospaced().weight(.semibold))
                                if v.inKEV { Badge(text: "KEV", color: Theme.critical) }
                                if let e = v.epss { EPSSBadge(epss: e) }
                            }
                            Text(v.title).font(.footnote).foregroundStyle(.secondary).lineLimit(2)
                        }
                        Spacer(minLength: 0)
                        Image(systemName: "chevron.right").font(.caption2.weight(.bold)).foregroundStyle(.tertiary)
                    }
                    .padding(.vertical, 6)
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                if i < items.count - 1 { Divider().padding(.leading, 52) }
            }
        }
        .glassCard()
    }
}

// MARK: Apple kartı

struct AppleCard: View {
    @EnvironmentObject var store: VulnStore

    var body: some View {
        let pending = store.pendingIOSUpdate
        let latest = store.appleUpdates.first { $0.isPlatform("iOS") }
        Button { store.selectedTab = .apple } label: {
            HStack(spacing: 14) {
                Image(systemName: "apple.logo")
                    .font(.title2)
                    .frame(width: 46, height: 46)
                    .background(.primary.opacity(0.08), in: RoundedRectangle(cornerRadius: 14))
                VStack(alignment: .leading, spacing: 3) {
                    Text("iPhone · iOS \(store.installedIOS)").font(.subheadline.weight(.semibold))
                    if let pending {
                        Label("\(pending.shortName) pending", systemImage: "exclamationmark.triangle.fill")
                            .font(.caption).foregroundStyle(Theme.critical)
                    } else {
                        Label("Up to date", systemImage: "checkmark.circle.fill").font(.caption).foregroundStyle(Theme.good)
                    }
                    if let latest {
                        Text("Latest iOS security release: \(latest.date.formatted(date: .abbreviated, time: .omitted))")
                            .font(.caption2).foregroundStyle(.secondary)
                    }
                }
                Spacer()
                Image(systemName: "chevron.right").font(.caption2.weight(.bold)).foregroundStyle(.tertiary)
            }
            .glassCard()
        }
        .buttonStyle(.plain)
    }
}

/// CVSS puanını halka şeklinde gösterir.
struct ScoreRing: View {
    let score: Double?
    /// Used when there is no CVSS score but a severity label (e.g. from GitHub): the ring shows the label, not a number.
    var fallback: (score: Double, label: String)? = nil

    var body: some View {
        ZStack {
            Circle().stroke(.primary.opacity(0.1), lineWidth: 4)
            if let score {
                Circle()
                    .trim(from: 0, to: score / 10)
                    .stroke(Theme.scoreColor(score), style: StrokeStyle(lineWidth: 4, lineCap: .round))
                    .rotationEffect(.degrees(-90))
                Text(String(format: "%.1f", score)).font(.system(size: 11, weight: .bold, design: .rounded))
            } else if let fallback {
                Circle()
                    .trim(from: 0, to: fallback.score / 10)
                    .stroke(Theme.scoreColor(fallback.score), style: StrokeStyle(lineWidth: 4, lineCap: .round))
                    .rotationEffect(.degrees(-90))
                Text(fallback.label).font(.system(size: 8, weight: .bold, design: .rounded))
                    .minimumScaleFactor(0.6).lineLimit(1).padding(.horizontal, 5)
            } else {
                Text("—").font(.caption2).foregroundStyle(.secondary)
            }
        }
        .frame(width: 40, height: 40)
        .accessibilityLabel(score.map { String(format: "CVSS %.1f", $0) } ?? fallback?.label ?? String(localized: "No CVSS score"))
    }
}
