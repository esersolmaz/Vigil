import SwiftUI
import PDFKit

// MARK: Page blocks

struct ReportBlock {
    var view: AnyView
    /// Section titles stay on the same page as the first row below them.
    var keepWithNext = false
}

/// The report as a list of blocks the PDF renderer can paginate. Printed in light mode, without the app's glass styling.
@MainActor
enum ReportBlocks {
    static func make(_ d: ReportData) -> [ReportBlock] {
        var out: [ReportBlock] = []
        func add<V: View>(_ v: V, keep: Bool = false) { out.append(ReportBlock(view: AnyView(v), keepWithNext: keep)) }

        add(ReportHeader(data: d))
        add(ReportStatus(data: d))
        add(ReportCounters(counters: d.counters))
        if !d.products.isEmpty {
            add(SectionTitle(title: String(localized: "My products"), note: String(localized: "last 5 days")), keep: true)
            for p in d.products { add(ProductLine(row: p)) }
        }

        if d.options.deadlines && !d.deadlines.isEmpty {
            add(SectionTitle(title: String(localized: "Patch deadlines"),
                             note: String(localized: "overdue or due within 7 days")), keep: true)
            if d.deadlines.count < d.deadlinesTotal { add(EmptyLine(text: shownNote(d.deadlines.count, d.deadlinesTotal)), keep: true) }
            for r in d.deadlines { add(DeadlineLine(row: r)) }
        }

        if d.options.alerts {
            add(SectionTitle(title: String(localized: "Open alerts"),
                             note: shownNote(d.alerts.count, d.alertsTotal)), keep: true)
            if d.alerts.isEmpty { add(EmptyLine(text: String(localized: "No alerts in the last 7 days."))) }
            for r in d.alerts { add(VulnLine(row: r)) }
        }

        if d.options.inventory && !d.upgrades.isEmpty {
            add(SectionTitle(title: String(localized: "Upgrade plan"),
                             note: String(localized: "lowest version that closes the known vulnerabilities")), keep: true)
            if d.upgrades.count < d.upgradesTotal { add(EmptyLine(text: shownNote(d.upgrades.count, d.upgradesTotal)), keep: true) }
            for r in d.upgrades { add(UpgradeLine(row: r)) }
        }

        if d.options.inventory {
            add(SectionTitle(title: String(localized: "Inventory"),
                             note: String(localized: "\(d.inventorySources) files · \(d.inventoryPackages) packages · \(d.inventoryVulnerable) vulnerable")),
                keep: true)
            if d.inventorySources == 0 {
                add(EmptyLine(text: String(localized: "No inventory imported.")))
            } else if d.findings.isEmpty {
                add(EmptyLine(text: String(localized: "No open advisories for your packages.")))
            } else {
                add(EmptyLine(text: shownNote(d.findings.count, d.findingsTotal)))
            }
            for r in d.findings { add(FindingLine(row: r)) }
        }

        if d.options.vendors {
            add(SectionTitle(title: String(localized: "Vendor advisories"),
                             note: String(localized: "high or critical, last 7 days")), keep: true)
            if d.vendorRows.isEmpty { add(EmptyLine(text: String(localized: "No high or critical vendor advisories."))) }
            for r in d.vendorRows { add(VendorLine(row: r)) }
        }

        if d.options.triage {
            add(SectionTitle(title: String(localized: "Triage"), note: nil), keep: true)
            if d.triageCounts.isEmpty {
                add(EmptyLine(text: String(localized: "Nothing has been marked yet.")))
            } else {
                add(ReportCounters(counters: d.triageCounts.sorted { $0.key < $1.key }.map { .init(label: $0.key, value: "\($0.value)") }))
            }
        }

        add(ReportSources())
        return out
    }

    private static func shownNote(_ shown: Int, _ total: Int) -> String {
        shown < total ? String(localized: "\(shown) of \(total) shown, most urgent first") : String(localized: "\(total) entries")
    }
}

// MARK: Pieces

private let ink = Color(white: 0.1)
private let muted = Color(white: 0.42)
private let rule = Color(white: 0.86)

private struct ReportHeader: View {
    let data: ReportData
    var body: some View {
        HStack(alignment: .firstTextBaseline) {
            VStack(alignment: .leading, spacing: 2) {
                Text("Vigil security report").font(.system(size: 22, weight: .bold))
                Text(data.generated.formatted(date: .long, time: .shortened)).font(.system(size: 10)).foregroundStyle(muted)
            }
            Spacer()
            Text("iOS \(data.installedIOS)").font(.system(size: 10)).foregroundStyle(muted)
        }
        .foregroundStyle(ink)
        .padding(.bottom, 14)
    }
}

private struct ReportStatus: View {
    let data: ReportData
    private var color: Color {
        switch data.level { case .calm: Theme.good; case .attention: Theme.warning; case .action: Theme.critical; case .loading: Theme.accent }
    }
    private var symbol: String {
        switch data.level {
        case .calm: "checkmark.shield.fill"
        case .attention: "exclamationmark.shield.fill"
        case .action: "xmark.shield.fill"
        case .loading: "shield.lefthalf.filled"
        }
    }
    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: symbol).font(.system(size: 22)).foregroundStyle(color)
            VStack(alignment: .leading, spacing: 3) {
                Text(data.headline).font(.system(size: 14, weight: .semibold))
                Text(data.detail).font(.system(size: 10)).foregroundStyle(muted)
            }
            Spacer(minLength: 0)
        }
        .foregroundStyle(ink)
        .padding(10)
        .background(color.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
        .padding(.bottom, 10)
    }
}

private struct ReportCounters: View {
    let counters: [ReportData.Counter]
    var body: some View {
        HStack(spacing: 8) {
            ForEach(counters, id: \.label) { c in
                VStack(alignment: .leading, spacing: 2) {
                    Text(c.value).font(.system(size: 18, weight: .bold)).monospacedDigit()
                    Text(c.label).font(.system(size: 8.5)).foregroundStyle(muted).lineLimit(2)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(8)
                .overlay(RoundedRectangle(cornerRadius: 6).stroke(rule))
            }
        }
        .foregroundStyle(ink)
        .padding(.bottom, 6)
    }
}

private struct SectionTitle: View {
    let title: String
    let note: String?
    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(alignment: .firstTextBaseline) {
                Text(title).font(.system(size: 13, weight: .bold))
                Spacer()
                if let note { Text(note).font(.system(size: 9)).foregroundStyle(muted) }
            }
            Rectangle().fill(ink).frame(height: 0.8)
        }
        .foregroundStyle(ink)
        .padding(.top, 14)
        .padding(.bottom, 4)
    }
}

private struct EmptyLine: View {
    let text: String
    var body: some View {
        Text(text).font(.system(size: 9.5)).foregroundStyle(muted).padding(.vertical, 3)
            .frame(maxWidth: .infinity, alignment: .leading)
    }
}

private struct Flag: View {
    let text: String
    let color: Color
    var body: some View {
        Text(text).font(.system(size: 7.5, weight: .bold))
            .padding(.horizontal, 4).padding(.vertical, 1.5)
            .background(color.opacity(0.14), in: Capsule())
            .foregroundStyle(color)
    }
}

private struct ScoreCell: View {
    let score: Double?
    let fallback: String?
    var body: some View {
        Group {
            if let score {
                Text(String(format: "%.1f", score)).foregroundStyle(Theme.scoreColor(score))
                    .font(.system(size: 9.5, weight: .bold)).monospacedDigit()
            } else if let fallback, let i = Theme.severityNames.firstIndex(of: fallback) {
                // Severity name without a CVSS score: colour it like the matching score band.
                Text(fallback).foregroundStyle(Theme.scoreColor([2.0, 5.0, 7.5, 9.5][i]))
                    .font(.system(size: 7.5, weight: .bold))
            } else {
                Text(fallback ?? "–").foregroundStyle(muted).font(.system(size: fallback == nil ? 9.5 : 7.5, weight: .bold))
            }
        }
        .lineLimit(1)
        .minimumScaleFactor(0.7)
        .frame(width: 38, alignment: .leading)
    }
}

/// One table row: score column, then a two-line body, separated by a hairline.
private struct Line<Content: View>: View {
    let score: Double?
    var fallback: String? = nil
    @ViewBuilder var content: Content
    var body: some View {
        VStack(spacing: 0) {
            HStack(alignment: .top, spacing: 6) {
                ScoreCell(score: score, fallback: fallback)
                VStack(alignment: .leading, spacing: 2) { content }
                Spacer(minLength: 0)
            }
            .padding(.vertical, 4)
            Rectangle().fill(rule).frame(height: 0.5)
        }
        .foregroundStyle(ink)
    }
}

private struct VulnLine: View {
    let row: ReportData.VulnRow
    var body: some View {
        Line(score: row.score) {
            HStack(spacing: 4) {
                Text(row.id).font(.system(size: 9.5, weight: .semibold).monospaced())
                if row.kev { Flag(text: "KEV", color: Theme.critical) }
                if row.exploit { Flag(text: "Exploit", color: Theme.warning) }
                if let e = row.epss { Text("EPSS " + EPSSBadge.percent(e)).font(.system(size: 8)).foregroundStyle(muted) }
                Spacer(minLength: 0)
                if let t = row.triage { Text(t).font(.system(size: 8)).foregroundStyle(muted) }
            }
            Text(row.title).font(.system(size: 9)).lineLimit(2)
            Text([row.product, row.reasons].compactMap { $0 }.filter { !$0.isEmpty }.joined(separator: " · "))
                .font(.system(size: 8)).foregroundStyle(muted).lineLimit(1)
        }
    }
}

private struct FindingLine: View {
    let row: ReportData.FindingRow
    var body: some View {
        Line(score: row.score, fallback: row.severity) {
            HStack(spacing: 4) {
                Text(row.id).font(.system(size: 9.5, weight: .semibold).monospaced())
                if row.kev { Flag(text: "KEV", color: Theme.critical) }
                if row.exploit { Flag(text: "Exploit", color: Theme.warning) }
                Spacer(minLength: 0)
                if let t = row.triage { Text(t).font(.system(size: 8)).foregroundStyle(muted) }
            }
            Text(row.title).font(.system(size: 9)).lineLimit(2)
            HStack(spacing: 3) {
                Text(row.package)
                if let fix = row.fixed {
                    Text("→ \(fix)").foregroundStyle(Theme.good)
                } else {
                    Text("No fixed version listed")
                }
            }
            .font(.system(size: 8)).foregroundStyle(muted).lineLimit(1)
        }
    }
}

private struct DeadlineLine: View {
    let row: ReportData.DeadlineRow
    var body: some View {
        Line(score: row.score) {
            HStack(spacing: 4) {
                Text(row.id).font(.system(size: 9.5, weight: .semibold))
                if row.kev { Flag(text: "KEV", color: Theme.critical) }
                Spacer(minLength: 0)
                Text(row.due.formatted(date: .abbreviated, time: .omitted)).font(.system(size: 8)).foregroundStyle(muted)
                Flag(text: row.label, color: row.overdue ? Theme.critical : Theme.warning)
            }
            Text(row.title).font(.system(size: 9)).lineLimit(2)
        }
    }
}

private struct UpgradeLine: View {
    let row: ReportData.UpgradeRow
    var body: some View {
        Line(score: row.score) {
            HStack(spacing: 4) {
                Text("\(row.package) \(row.from) → \(row.to)").font(.system(size: 9.5, weight: .semibold))
                if row.kev { Flag(text: "KEV", color: Theme.critical) }
                if row.exploit { Flag(text: "Exploit", color: Theme.warning) }
                Spacer(minLength: 0)
                if !row.verified { Text("not checked").font(.system(size: 8)).foregroundStyle(muted) }
                Text("closes \(row.closes)").font(.system(size: 8)).foregroundStyle(muted)
                if row.remaining > 0 { Flag(text: String(localized: "\(row.remaining) stay open"), color: Theme.warning) }
            }
        }
    }
}

private struct VendorLine: View {
    let row: ReportData.VendorRow
    var body: some View {
        Line(score: nil, fallback: row.severity) {
            HStack(spacing: 4) {
                Text(row.vendor).font(.system(size: 9, weight: .semibold))
                if row.kev > 0 { Flag(text: "KEV", color: Theme.critical) }
                if row.exploit > 0 { Flag(text: "Exploit", color: Theme.warning) }
                Spacer(minLength: 0)
                Text(row.date.formatted(date: .abbreviated, time: .omitted)).font(.system(size: 8)).foregroundStyle(muted)
            }
            Text(row.title).font(.system(size: 9)).lineLimit(2)
            if row.cves > 0 { Text("\(row.cves) CVEs").font(.system(size: 8)).foregroundStyle(muted) }
        }
    }
}

private struct ProductLine: View {
    let row: ReportData.ProductRow
    var body: some View {
        Line(score: row.maxScore) {
            HStack(spacing: 4) {
                Text(row.label).font(.system(size: 9.5, weight: .semibold))
                if row.kev > 0 { Flag(text: "KEV \(row.kev)", color: Theme.critical) }
                Spacer(minLength: 0)
                Text("\(row.count) CVEs").font(.system(size: 8.5)).foregroundStyle(muted)
            }
        }
    }
}

private struct ReportSources: View {
    var body: some View {
        Text("Sources: CISA KEV, NVD, FIRST EPSS, OSV.dev, Metasploit, Exploit-DB, Nuclei, vendor feeds and Apple. Generated on the device by Vigil; scores and matches are automatic and may be incomplete.")
            .font(.system(size: 8)).foregroundStyle(muted)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.top, 16)
    }
}

struct ReportFooter: View {
    let generated: Date
    let page: Int
    let pages: Int
    var body: some View {
        HStack {
            Text("Vigil · \(generated.formatted(date: .abbreviated, time: .shortened))")
            Spacer()
            Text("Page \(page) of \(pages)")
        }
        .font(.system(size: 8)).foregroundStyle(muted)
    }
}

// MARK: Screen

/// Options, preview and sharing.
struct ReportSheet: View {
    @Environment(\.dismiss) private var dismiss
    @State private var options = ReportData.Options()
    @State private var file: URL?
    @State private var pdf: Data?
    @State private var error: String?
    @State private var working = false

    var body: some View {
        NavigationStack {
            Group {
                if let pdf, let file {
                    PDFPreview(data: pdf)
                        .ignoresSafeArea(edges: .bottom)
                        .toolbar {
                            ToolbarItem(placement: .topBarTrailing) {
                                ShareLink(item: file) { Label("Share", systemImage: "square.and.arrow.up") }
                            }
                            ToolbarItem(placement: .topBarLeading) {
                                Button("Options") { self.pdf = nil; self.file = nil }
                            }
                        }
                } else {
                    Form {
                        Section {
                            Toggle("Patch deadlines", isOn: $options.deadlines)
                            Toggle("Open alerts", isOn: $options.alerts)
                            Toggle("Inventory", isOn: $options.inventory)
                            Toggle("Vendor advisories", isOn: $options.vendors)
                            Toggle("Triage summary", isOn: $options.triage)
                            Toggle("Include closed entries", isOn: $options.includeClosed)
                        } header: { Text("Contents") } footer: {
                            Text("The report is created on this device and is only shared when you choose to. It lists package names and versions from your inventory.")
                        }
                        Section {
                            Button {
                                create()
                            } label: {
                                HStack { Text("Create PDF"); if working { Spacer(); ProgressView() } }
                            }
                            .disabled(working)
                            if let error { Text(error).foregroundStyle(.red).font(.footnote) }
                        }
                    }
                    .toolbar {
                        ToolbarItem(placement: .cancellationAction) { Button("Close") { dismiss() } }
                    }
                }
            }
            .navigationTitle("Report")
            .navigationBarTitleDisplayMode(.inline)
        }
    }

    private func create() {
        working = true
        error = nil
        // Let the progress indicator appear before the (main-thread) rendering starts.
        Task {
            try? await Task.sleep(for: .milliseconds(50))
            if options.inventory { await UpgradePlanStore.shared.check() }
            let data = ReportBuilder.build(options: options)
            let pdf = ReportPDF.render(data)
            do {
                file = try ReportPDF.write(pdf, generated: data.generated)
                self.pdf = pdf
            } catch {
                self.error = error.localizedDescription
            }
            working = false
        }
    }
}

private struct PDFPreview: UIViewRepresentable {
    let data: Data
    func makeUIView(context: Context) -> PDFView {
        let v = PDFView()
        v.autoScales = true
        v.displayMode = .singlePageContinuous
        v.backgroundColor = .secondarySystemBackground
        v.document = PDFDocument(data: data)
        return v
    }
    func updateUIView(_ v: PDFView, context: Context) {}
}
