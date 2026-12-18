import SwiftUI

// MARK: Inventory tab

struct InventoryView: View {
    @EnvironmentObject var inventory: InventoryStore
    @EnvironmentObject var triage: TriageStore
    @State private var importing = false
    @State private var addingGitHub = false
    @State private var importError: String?

    var body: some View {
        NavigationStack {
            List {
                if !inventory.sources.isEmpty {
                    Section {
                        InventorySummary()
                            .listRowBackground(Color.clear)
                            .listRowInsets(EdgeInsets())
                    }
                    if let err = inventory.lastError {
                        Label(err, systemImage: "exclamationmark.triangle").font(.footnote).foregroundStyle(.orange)
                    }
                    Section { UpgradePlanLink() }
                    let open = triage.open(inventory.findings)
                    let closed = inventory.findings.filter { triage.isClosed($0) }
                    Section {
                        if open.isEmpty {
                            if inventory.lastScan == nil {
                                Label("Scanning…", systemImage: "hourglass").foregroundStyle(.secondary)
                            } else if closed.isEmpty {
                                Label("No known vulnerabilities", systemImage: "checkmark.shield.fill").foregroundStyle(Theme.good)
                            } else {
                                Label("All findings are closed", systemImage: "checkmark.shield.fill").foregroundStyle(Theme.good)
                            }
                        }
                        ForEach(open) { f in
                            NavigationLink(value: f) { FindingRow(finding: f) }
                                .triageActions(key: TriageBook.key(f), reminder: .finding(f))
                        }
                    } header: { Text("Vulnerabilities") }
                    if !closed.isEmpty {
                        Section {
                            DisclosureGroup("Closed (\(closed.count))") {
                                ForEach(closed) { f in
                                    NavigationLink(value: f) { FindingRow(finding: f) }
                                        .triageActions(key: TriageBook.key(f), reminder: .finding(f))
                                }
                            }
                        }
                    }
                    Section {
                        ForEach(inventory.sources) { s in
                            NavigationLink(value: s) { SourceRow(source: s) }
                        }
                        .onDelete { offsets in offsets.map { inventory.sources[$0] }.forEach(inventory.remove) }
                        Button { importing = true } label: { Label("Import a file", systemImage: "plus") }
                        Button { addingGitHub = true } label: { Label("Add from GitHub", systemImage: "arrow.triangle.branch") }
                    } header: { Text("Sources") } footer: {
                        PrivacyNote()
                    }
                }
            }
            .overlay {
                if inventory.sources.isEmpty {
                    ContentUnavailableView {
                        Label("No inventory yet", systemImage: "shippingbox")
                    } description: {
                        Text("Import a lockfile or SBOM to see which of your dependencies have known vulnerabilities.")
                    } actions: {
                        Button("Import a file") { importing = true }.buttonStyle(.glassProminent)
                        Button("Add from GitHub") { addingGitHub = true }.buttonStyle(.glass)
                        Button("Try a sample") { inventory.addSample() }.buttonStyle(.glass)
                        Text("Supported: package-lock.json, yarn.lock, pnpm-lock.yaml, package.json, requirements.txt, poetry.lock, uv.lock, go.mod, Gemfile.lock, Cargo.lock, composer.lock, Package.resolved, pom.xml, gradle.lockfile, packages.lock.json, packages.config, .csproj, CycloneDX and SPDX JSON.")
                            .font(.caption).foregroundStyle(.secondary).padding(.top, 8)
                        PrivacyNote()
                    }
                }
            }
            .scrollContentBackground(.hidden)
            .background { AuroraBackground() }
            .navigationTitle("Inventory")
            .navigationDestination(for: InventoryStore.Finding.self) { FindingDetailView(finding: $0) }
            .navigationDestination(for: InventorySource.self) { SourceDetailView(source: $0) }
            .refreshable { await inventory.scan(force: true, notify: false) }
            .toolbar {
                if inventory.isScanning { ToolbarItem { ProgressView() } }
                ToolbarItem {
                    Menu {
                        Button { importing = true } label: { Label("Import a file", systemImage: "doc.badge.plus") }
                        Button { addingGitHub = true } label: { Label("Add from GitHub", systemImage: "arrow.triangle.branch") }
                    } label: { Image(systemName: "plus") }
                        .accessibilityLabel("Add a source")
                }
            }
            .sheet(isPresented: $addingGitHub) { GitHubImportView() }
            .fileImporter(isPresented: $importing, allowedContentTypes: [.item], allowsMultipleSelection: true) { result in
                Task { await handleImport(result) }
            }
            .alert("Open in Vigil", isPresented: Binding(get: { inventory.openNotice != nil }, set: { if !$0 { inventory.openNotice = nil } })) {
                Button("OK", role: .cancel) {}
            } message: {
                Text(inventory.openNotice ?? "")
            }
            .alert("Import failed", isPresented: Binding(get: { importError != nil }, set: { if !$0 { importError = nil } })) {
                Button("OK", role: .cancel) {}
            } message: {
                Text(importError ?? "")
            }
        }
    }

    private func handleImport(_ result: Result<[URL], Error>) async {
        switch result {
        case .failure(let error):
            importError = error.localizedDescription
        case .success(let urls):
            var errors: [String] = []
            for url in urls {
                do { _ = try await inventory.importFile(url) } catch { errors.append("\(url.lastPathComponent): \(error.localizedDescription)") }
            }
            if !errors.isEmpty { importError = errors.joined(separator: "\n\n") }
        }
    }
}

struct PrivacyNote: View {
    var body: some View {
        Label("Package names and versions are sent to OSV.dev (run by Google) to look up advisories. The files themselves never leave your iPhone.",
              systemImage: "lock.shield")
            .font(.caption).foregroundStyle(.secondary)
    }
}

struct InventorySummary: View {
    @EnvironmentObject var inventory: InventoryStore
    @EnvironmentObject var triage: TriageStore

    var body: some View {
        let findings = triage.open(inventory.findings)
        let kev = findings.filter(\.advisory.inKEV).count
        let critical = findings.filter { ($0.advisory.effectiveScore ?? 0) >= 9 }.count
        let vulnerable = Set(findings.flatMap { $0.packages.map(\.package.id) }).count
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 0) {
                metric("\(inventory.packageCount)", "Packages")
                metric("\(vulnerable)", "Vulnerable", color: vulnerable > 0 ? Theme.warning : nil)
                metric("\(findings.count)", "Advisories")
            }
            HStack(spacing: 6) {
                if kev > 0 { Badge(text: String(localized: "\(kev) actively exploited"), color: Theme.critical) }
                if critical > 0 { Badge(text: String(localized: "\(critical) critical"), color: Theme.critical) }
                if findings.isEmpty && inventory.lastScan != nil { Badge(text: String(localized: "Clean"), color: Theme.good) }
                let closed = inventory.findings.count - findings.count
                if closed > 0 { Badge(text: String(localized: "\(closed) closed"), color: .secondary) }
                Spacer(minLength: 0)
                if let d = inventory.lastScan {
                    Text("Checked \(d.formatted(.relative(presentation: .named)))").font(.caption2).foregroundStyle(.secondary)
                }
            }
        }
        .glassCard()
    }

    private func metric(_ value: String, _ label: LocalizedStringKey, color: Color? = nil) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(value).font(.system(.title, design: .rounded).weight(.bold)).foregroundStyle(color ?? .primary)
            Text(label).font(.caption).foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

struct SourceRow: View {
    @EnvironmentObject var inventory: InventoryStore
    @EnvironmentObject var triage: TriageStore
    let source: InventorySource

    var body: some View {
        let openIDs = Set(triage.open(inventory.findings).flatMap { $0.packages.map(\.package.id) })
        let vulnerable = source.packages.filter { openIDs.contains($0.id) }.count
        HStack(spacing: 12) {
            Image(systemName: source.remote != nil ? "arrow.triangle.branch" : source.format == .sample ? "sparkles" : "doc.text")
                .frame(width: 32, height: 32)
                .background(.primary.opacity(0.08), in: RoundedRectangle(cornerRadius: 9))
            VStack(alignment: .leading, spacing: 2) {
                Text(source.name).font(.subheadline.weight(.semibold)).lineLimit(1)
                Text("\(source.format.title) · \(source.packages.count) packages").font(.caption).foregroundStyle(.secondary)
                if let remote = source.remote { RemoteStatus(remote: remote) }
            }
            Spacer()
            if vulnerable > 0 {
                Badge(text: String(localized: "\(vulnerable) vulnerable"), color: Theme.warning)
            } else if inventory.lastScan != nil {
                Image(systemName: "checkmark.circle.fill").foregroundStyle(Theme.good).accessibilityLabel("Clean")
            }
        }
    }
}

struct FindingRow: View {
    let finding: InventoryStore.Finding

    var body: some View {
        let a = finding.advisory
        HStack(alignment: .top, spacing: 12) {
            ScoreRing(score: a.score, fallback: a.score == nil ? a.effectiveScore.map { ($0, a.severityText ?? "") } : nil)
            VStack(alignment: .leading, spacing: 5) {
                HStack(spacing: 6) {
                    Text(a.displayID).font(.subheadline.monospaced().weight(.semibold)).lineLimit(1).fixedSize()
                    RowBadges {
                        if a.inKEV { Badge(text: "KEV", color: Theme.critical) }
                        ExploitBadge(ids: finding.allIDs + a.aliases)
                        TriageBadge(key: TriageBook.key(finding))
                        NoteBadge(key: TriageBook.key(finding))
                        DeadlineBadge(key: TriageBook.key(finding))
                        Spacer(minLength: 0)
                        if let e = a.epss { EPSSBadge(epss: e) }
                    } compact: {
                        if a.inKEV { Badge(text: "KEV", color: Theme.critical) }
                        ExploitBadge(ids: finding.allIDs + a.aliases, compact: true)
                        TriageBadge(key: TriageBook.key(finding))
                        NoteBadge(key: TriageBook.key(finding))
                        DeadlineBadge(key: TriageBook.key(finding))
                        Spacer(minLength: 0)
                        if let e = a.epss { EPSSBadge(epss: e) }
                    } minimal: {
                        if a.inKEV { Badge(text: "KEV", color: Theme.critical) }
                        ExploitBadge(ids: finding.allIDs + a.aliases, compact: true)
                        TriageBadge(key: TriageBook.key(finding))
                        NoteBadge(key: TriageBook.key(finding))
                        DeadlineBadge(key: TriageBook.key(finding))
                        Spacer(minLength: 0)
                        if let e = a.epss { EPSSBadge(epss: e, short: true) }
                    }
                }
                Text(a.title).font(.subheadline).lineLimit(2)
                if let p = finding.packages.first {
                    HStack(spacing: 4) {
                        Text("\(p.package.name) \(p.package.version)").lineLimit(1)
                        if let fix = p.fixed {
                            Image(systemName: "arrow.right")
                            Text(fix).foregroundStyle(Theme.good)
                        }
                        if finding.packages.count > 1 { Text("+\(finding.packages.count - 1)") }
                    }
                    .font(.caption).foregroundStyle(.secondary)
                }
            }
        }
        .padding(.vertical, 4)
    }
}

// MARK: Detail screens

struct FindingDetailView: View {
    let finding: InventoryStore.Finding
    @State private var expanded = false

    var body: some View {
        let a = finding.advisory
        List {
            Section {
                Text(a.title).font(.headline)
                let details = a.details.trimmingCharacters(in: .whitespacesAndNewlines)
                if !details.isEmpty && details != a.summary {
                    Text(Self.markdown(expanded || details.count <= 600 ? details : String(details.prefix(600)) + "…"))
                        .font(.callout)
                    if details.count > 600 {
                        Button(expanded ? "Show less" : "Show more") { withAnimation { expanded.toggle() } }.font(.callout)
                    }
                }
            }
            ExplainSection(input: ExplanationInput(finding: finding))
            Section("Summary") {
                if let s = a.score {
                    LabeledContent("CVSS \(a.cvssVector.flatMap(Self.cvssVersion) ?? "")") {
                        HStack { Text(a.severityText ?? ""); ScoreBadge(score: s) }
                    }
                } else if let t = a.severityText {
                    LabeledContent("Severity", value: t)
                }
                if a.inKEV {
                    Label("Actively exploited (CISA KEV)", systemImage: "flame.fill").foregroundStyle(Theme.critical)
                }
                if let e = a.epss { LabeledContent("EPSS (30 days)", value: EPSSBadge.percent(e)) }
                if let p = a.published { LabeledContent("Published", value: p.formatted(date: .abbreviated, time: .omitted)) }
                LabeledContent("IDs", value: ([a.id] + finding.otherIDs + a.aliases).uniqued().joined(separator: ", "))
            }
            ExploitSection(ids: finding.allIDs + a.aliases)
            TriageSection(key: TriageBook.key(finding), reminder: .finding(finding))
            DeadlineSection(record: DeadlineRecord(finding: finding,
                                                   cisaDue: a.cveID.flatMap { VulnStore.shared.vulnByID[$0]?.kevDueDate },
                                                   start: Date()))
            NoteSection(key: TriageBook.key(finding))
            Section("Affected packages") {
                ForEach(finding.packages) { p in
                    VStack(alignment: .leading, spacing: 4) {
                        HStack {
                            Text(p.package.name).font(.subheadline.weight(.semibold))
                            Spacer()
                            Text(p.package.ecosystem.displayName).font(.caption).foregroundStyle(.secondary)
                        }
                        HStack(spacing: 6) {
                            Text("Installed \(p.package.version)")
                            Image(systemName: "arrow.right").foregroundStyle(.secondary)
                            if let fix = p.fixed {
                                Text("Fixed in \(fix)").foregroundStyle(Theme.good)
                            } else {
                                Text("No fixed version listed").foregroundStyle(Theme.warning)
                            }
                        }
                        .font(.callout)
                        Text(p.sources.joined(separator: ", ")).font(.caption).foregroundStyle(.secondary)
                    }
                }
            }
            Section("Links") {
                Link("OSV.dev record", destination: a.osvURL)
                if let cve = a.cveID, let url = URL(string: "https://nvd.nist.gov/vuln/detail/\(cve)") {
                    Link("NVD entry", destination: url)
                }
                if a.id.hasPrefix("GHSA-") || finding.otherIDs.contains(where: { $0.hasPrefix("GHSA-") }),
                   let ghsa = ([a.id] + finding.otherIDs).first(where: { $0.hasPrefix("GHSA-") }),
                   let url = URL(string: "https://github.com/advisories/\(ghsa)") {
                    Link("GitHub advisory", destination: url)
                }
            }
        }
        .navigationTitle(a.displayID)
        .navigationBarTitleDisplayMode(.inline)
        .toolbar { ShareLink(item: a.osvURL, subject: Text(a.displayID), message: Text(a.title)) }
    }

    /// Advisory details are Markdown: render inline styles and links, drop heading markers.
    static func markdown(_ text: String) -> AttributedString {
        let cleaned = text.split(separator: "\n", omittingEmptySubsequences: false).map { line -> String in
            guard line.hasPrefix("#") else { return String(line) }
            return String(line.drop(while: { $0 == "#" })).trimmingCharacters(in: .whitespaces)
        }.joined(separator: "\n")
        let options = AttributedString.MarkdownParsingOptions(interpretedSyntax: .inlineOnlyPreservingWhitespace)
        return (try? AttributedString(markdown: cleaned, options: options)) ?? AttributedString(cleaned)
    }

    static func cvssVersion(_ vector: String) -> String? {
        guard vector.hasPrefix("CVSS:"), let v = vector.dropFirst(5).split(separator: "/").first else { return nil }
        return String(v)
    }
}

struct SourceDetailView: View {
    @EnvironmentObject var inventory: InventoryStore
    @Environment(\.dismiss) private var dismiss
    let initial: InventorySource
    @State private var query = ""
    @State private var confirmRemove = false
    @State private var syncing = false
    @State private var tracking: InventoryPackage?

    init(source: InventorySource) { initial = source }

    /// The current copy, so a sync that happens while this screen is open shows up.
    private var source: InventorySource { inventory.sources.first { $0.id == initial.id } ?? initial }

    var body: some View {
        let source = source
        let vulnerableIDs = inventory.vulnerablePackageIDs
        let q = query.trimmingCharacters(in: .whitespaces)
        let packages = source.packages.filter { q.isEmpty || $0.name.localizedCaseInsensitiveContains(q) }
        let vulnerable = packages.filter { vulnerableIDs.contains($0.id) }
        List {
            Section {
                LabeledContent("Format", value: source.format.title)
                LabeledContent("Packages", value: "\(source.packages.count)")
                LabeledContent(source.remote == nil ? "Imported" : "Last changed", value: source.importedAt.formatted(date: .abbreviated, time: .shortened))
            } footer: {
                if source.format.isApproximate {
                    Text("package.json lists version ranges, so the lowest allowed version is checked. Import package-lock.json for exact results.")
                } else if source.format.isDirectOnly {
                    Text("pom.xml lists only direct dependencies with a written version. For the full tree, import a CycloneDX SBOM (for example from the CycloneDX Maven plugin).")
                }
            }
            if let remote = source.remote {
                Section {
                    LabeledContent("Repository", value: remote.repoName)
                    LabeledContent("Branch", value: remote.branch)
                    LabeledContent("Path", value: remote.path)
                    RemoteStatus(remote: remote)
                    Button {
                        Task {
                            syncing = true
                            await inventory.syncRemote(force: true)
                            await inventory.scan(force: true, notify: false)
                            syncing = false
                        }
                    } label: {
                        HStack {
                            Label("Sync now", systemImage: "arrow.clockwise")
                            if syncing { Spacer(); ProgressView() }
                        }
                    }
                    .disabled(syncing)
                    if let url = remote.webURL { Link(destination: url) { Label("Open on GitHub", systemImage: "safari") } }
                } header: { Text("GitHub") } footer: {
                    Text("Checked again on every refresh; unchanged files are not downloaded again.")
                }
            }
            if !vulnerable.isEmpty {
                Section("Vulnerable packages") {
                    ForEach(vulnerable) { pkg in
                        let list = inventory.findings(for: pkg)
                        VStack(alignment: .leading, spacing: 2) {
                            PackageLine(package: pkg)
                            ForEach(list) { f in
                                NavigationLink(value: f) {
                                    HStack(spacing: 6) {
                                        if let s = f.advisory.score {
                                            ScoreBadge(score: s)
                                        } else if let e = f.advisory.effectiveScore, let t = f.advisory.severityText {
                                            Badge(text: t, color: Theme.scoreColor(e))
                                        }
                                        Text(f.advisory.displayID).font(.caption.monospaced())
                                        Text(f.advisory.title).font(.caption).foregroundStyle(.secondary).lineLimit(1)
                                    }
                                }
                            }
                        }
                    }
                }
            }
            Section {
                ForEach(packages) { pkg in
                    Button { tracking = pkg } label: {
                        PackageLine(package: pkg, vulnerable: vulnerableIDs.contains(pkg.id))
                    }
                    .tint(.primary)
                }
            } header: { Text("All packages") } footer: {
                Text("Tap a package to follow it as a product: its CVEs are then matched with the version from your inventory.")
            }
            Section {
                Button("Remove from inventory", role: .destructive) { confirmRemove = true }
            }
        }
        .searchable(text: $query, prompt: "Search packages")
        .navigationTitle(source.name)
        .navigationBarTitleDisplayMode(.inline)
        .sheet(item: $tracking) { TrackPackageSheet(package: $0) }
        .confirmationDialog("Remove \(source.name)?", isPresented: $confirmRemove, titleVisibility: .visible) {
            Button("Remove", role: .destructive) {
                inventory.remove(source)
                dismiss()
            }
        }
    }
}

struct PackageLine: View {
    @EnvironmentObject var store: VulnStore
    let package: InventoryPackage
    var vulnerable = false

    var body: some View {
        HStack {
            if let w = store.settings.watch(following: package) {
                Image(systemName: "star.fill").foregroundStyle(Color.accentColor).font(.caption)
                    .accessibilityLabel(Text("Followed as \(w.label)"))
            }
            if vulnerable { Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(Theme.warning).accessibilityLabel("Vulnerable") }
            VStack(alignment: .leading, spacing: 1) {
                Text(package.name).font(.subheadline).lineLimit(1)
                Text(package.ecosystem.displayName).font(.caption2).foregroundStyle(.secondary)
            }
            Spacer()
            Text(package.version).font(.caption.monospaced()).foregroundStyle(.secondary)
        }
    }
}

// MARK: Dashboard card

struct InventoryCard: View {
    @EnvironmentObject var store: VulnStore
    @EnvironmentObject var inventory: InventoryStore
    @EnvironmentObject var triage: TriageStore

    var body: some View {
        let findings = triage.open(inventory.findings)
        let kev = findings.filter(\.advisory.inKEV).count
        let critical = findings.filter { ($0.advisory.effectiveScore ?? 0) >= 9 }.count
        let vulnerable = Set(findings.flatMap { $0.packages.map(\.package.id) }).count
        Button { store.selectedTab = .inventory } label: {
            HStack(spacing: 14) {
                Image(systemName: "shippingbox.fill")
                    .font(.title2)
                    .frame(width: 46, height: 46)
                    .background(.primary.opacity(0.08), in: RoundedRectangle(cornerRadius: 14))
                VStack(alignment: .leading, spacing: 4) {
                    if inventory.sources.isEmpty {
                        Text("Inventory").font(.subheadline.weight(.semibold))
                        Text("Import a lockfile or SBOM to check your own dependencies.")
                            .font(.caption).foregroundStyle(.secondary)
                    } else {
                        Text("Inventory · \(inventory.packageCount) packages").font(.subheadline.weight(.semibold))
                        if vulnerable == 0 {
                            Label(inventory.lastScan == nil ? "Scanning…" : "No known vulnerabilities",
                                  systemImage: "checkmark.circle.fill")
                                .font(.caption).foregroundStyle(inventory.lastScan == nil ? Color.secondary : Theme.good)
                        } else {
                            Label("\(vulnerable) vulnerable packages", systemImage: "exclamationmark.triangle.fill")
                                .font(.caption).foregroundStyle(kev + critical > 0 ? Theme.critical : Theme.warning)
                            HStack(spacing: 4) {
                                if kev > 0 { Badge(text: "\(kev) KEV", color: Theme.critical) }
                                if critical > 0 { Badge(text: String(localized: "\(critical) critical"), color: Theme.critical) }
                                Badge(text: String(localized: "\(findings.count) advisories"), color: Theme.accent)
                            }
                        }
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

extension Array where Element: Hashable {
    func uniqued() -> [Element] {
        var seen = Set<Element>()
        return filter { seen.insert($0).inserted }
    }
}
