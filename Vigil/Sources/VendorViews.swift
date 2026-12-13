import SwiftUI

enum AdvisoryScope: String {
    case apple, vendors
    static let key = "advisories.scope"
}

/// Vendor advisories from the enabled feeds, newest first.
struct VendorSections: View {
    @EnvironmentObject var store: VulnStore
    @EnvironmentObject var vendors: VendorStore
    @EnvironmentObject var exploits: ExploitIndex
    @State private var vendorFilter: VendorFeed?

    var body: some View {
        let enabled = store.settings.enabledVendors
        let list = vendors.advisories.filter { a in enabled.contains(a.vendor) && (vendorFilter == nil || a.vendor == vendorFilter) }
        if enabled.isEmpty {
            Section {
                ContentUnavailableView("No vendors selected", systemImage: "megaphone",
                                       description: Text("Choose vendors in Settings › Vendor advisories."))
            }
        } else {
            Section {
                Menu {
                    Picker("Vendor", selection: $vendorFilter) {
                        Text("All vendors").tag(VendorFeed?.none)
                        ForEach(enabled) { Text($0.title).tag(VendorFeed?.some($0)) }
                    }
                } label: {
                    LabeledContent("Vendor", value: vendorFilter?.title ?? String(localized: "All vendors"))
                }
            } footer: {
                if let err = vendors.lastError {
                    Label(err, systemImage: "exclamationmark.triangle").foregroundStyle(.orange)
                } else {
                    Text("Last 30 days from the vendors' own security feeds.")
                }
            }
            Section {
                if list.isEmpty {
                    Text("No advisories yet. Pull down to refresh.").foregroundStyle(.secondary)
                }
                ForEach(list.prefix(150)) { a in
                    NavigationLink(value: a) {
                        VendorAdvisoryRow(advisory: a, insight: VendorInsight.of(a, vulns: store.vulnByID, exploits: exploits))
                    }
                }
            }
        }
    }
}

struct VendorAdvisoryRow: View {
    let advisory: VendorAdvisory
    let insight: VendorInsight

    var body: some View {
        VStack(alignment: .leading, spacing: 5) {
            HStack(spacing: 6) {
                Text(advisory.vendor.title).font(.caption.weight(.semibold)).foregroundStyle(.secondary).lineLimit(1)
                if let s = insight.severity { SeverityBadge(severity: s) }
                if insight.kevCount > 0 { Badge(text: "KEV", color: Theme.critical) }
                if insight.exploitCount > 0 { Badge(text: "Exploit", color: Theme.warning) }
                Spacer(minLength: 0)
            }
            Text(advisory.title).font(.subheadline).lineLimit(2)
            HStack(spacing: 6) {
                Text(advisory.date.formatted(date: .abbreviated, time: .omitted))
                if advisory.cves.count == 1 {
                    Text(advisory.cves[0]).monospaced()
                } else if advisory.cves.count > 1 {
                    Text("\(advisory.cves.count) CVEs")
                }
            }
            .font(.caption).foregroundStyle(.secondary)
        }
        .padding(.vertical, 2)
    }
}

struct SeverityBadge: View {
    let severity: VendorSeverity
    var body: some View {
        Badge(text: severity.title, color: Theme.scoreColor(Double(severity.rawValue) * 2.4))
    }
}

struct VendorAdvisoryDetail: View {
    @EnvironmentObject var store: VulnStore
    @EnvironmentObject var exploits: ExploitIndex
    let advisory: VendorAdvisory

    var body: some View {
        let insight = VendorInsight.of(advisory, vulns: store.vulnByID, exploits: exploits)
        List {
            Section {
                Text(advisory.title).font(.headline)
                if !advisory.summary.isEmpty { Text(advisory.summary).font(.callout) }
            }
            Section("Summary") {
                LabeledContent("Vendor", value: advisory.vendor.title)
                LabeledContent("Published", value: advisory.date.formatted(date: .abbreviated, time: .shortened))
                if let s = insight.severity {
                    LabeledContent("Severity") {
                        HStack {
                            if let score = advisory.score { Text(String(format: "CVSS %.1f", score)) }
                            SeverityBadge(severity: s)
                        }
                    }
                }
                if insight.kevCount > 0 {
                    Label("\(insight.kevCount) actively exploited (CISA KEV)", systemImage: "flame.fill").foregroundStyle(Theme.critical)
                }
                if insight.exploitCount > 0 {
                    Label("\(insight.exploitCount) with public exploit code", systemImage: "bolt.trianglebadge.exclamationmark.fill")
                        .foregroundStyle(Theme.warning)
                }
            }
            if !advisory.cves.isEmpty {
                Section("CVEs") {
                    ForEach(advisory.cves.prefix(60), id: \.self) { cve in
                        if let v = store.vulnByID[cve] {
                            NavigationLink(value: v) { CVELine(id: cve, vuln: v) }
                        } else if let url = URL(string: "https://nvd.nist.gov/vuln/detail/\(cve)") {
                            Link(destination: url) { CVELine(id: cve, vuln: nil) }.foregroundStyle(.primary)
                        }
                    }
                    if advisory.cves.count > 60 {
                        Text("+\(advisory.cves.count - 60) more").font(.caption).foregroundStyle(.secondary)
                    }
                }
            }
            if let url = advisory.url {
                Section { Link("Open the vendor advisory", destination: url) }
            }
        }
        .navigationTitle(advisory.vendor.title)
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            if let url = advisory.url { ShareLink(item: url, subject: Text(advisory.title)) }
        }
    }
}

private struct CVELine: View {
    @EnvironmentObject var exploits: ExploitIndex
    let id: String
    let vuln: Vuln?

    var body: some View {
        HStack(spacing: 6) {
            Text(id).font(.callout.monospaced())
            if vuln?.inKEV == true { Badge(text: "KEV", color: Theme.critical) }
            ExploitBadge(ids: [id], compact: true)
            Spacer(minLength: 0)
            if let s = vuln?.score { ScoreBadge(score: s) }
        }
    }
}

struct VendorSettingsSection: View {
    @EnvironmentObject var store: VulnStore

    var body: some View {
        Section {
            Toggle("Notify on new advisories", isOn: $store.settings.notifyVendors)
            ForEach(VendorFeed.allCases) { feed in
                Toggle(feed.title, isOn: Binding(
                    get: { store.settings.vendorFeeds.contains(feed.rawValue) },
                    set: { on in
                        store.settings.vendorFeeds.removeAll { $0 == feed.rawValue }
                        if on { store.settings.vendorFeeds.append(feed.rawValue) }
                    }))
            }
        } header: { Text("Vendor advisories") } footer: {
            Text("Read from each vendor's public security feed every two hours; unchanged feeds are not downloaded again. The Microsoft feed (about 3 MB) is only downloaded on Wi-Fi. A vendor's first download does not notify. Critical, actively exploited and exploit-code advisories are notified right away.")
        }
    }
}
