import SwiftUI
import UIKit

/// Row on the inventory screen that opens the plan.
struct UpgradePlanLink: View {
    @EnvironmentObject var inventory: InventoryStore
    @EnvironmentObject var triage: TriageStore
    @ObservedObject private var plan = UpgradePlanStore.shared

    var body: some View {
        let items = plan.items.filter { $0.target != nil }
        if !items.isEmpty {
            let closed = Set(items.flatMap { $0.closed.map(\.id) }).count
            NavigationLink { UpgradePlanView() } label: {
                HStack(spacing: 12) {
                    Image(systemName: "arrow.up.circle.fill").font(.title2).foregroundStyle(Theme.good)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Upgrade plan").font(.subheadline.weight(.semibold))
                        Text("\(items.count) packages to update · closes \(closed) advisories").font(.caption).foregroundStyle(.secondary)
                    }
                }
            }
        }
    }
}

struct UpgradePlanView: View {
    @EnvironmentObject var inventory: InventoryStore
    @EnvironmentObject var triage: TriageStore
    @ObservedObject private var plan = UpgradePlanStore.shared
    @State private var copied = false

    var body: some View {
        let items = plan.items
        let updates = items.filter { $0.target != nil }
        let none = items.filter { $0.target == nil }
        List {
            if let error = plan.lastError {
                Section {
                    Label(error, systemImage: "exclamationmark.triangle").font(.footnote).foregroundStyle(.orange)
                    Button("Check again") { Task { await plan.check() } }
                } footer: { Text("The versions below come from the advisories on this iPhone and have not been checked yet.") }
            }
            if !updates.isEmpty {
                Section {
                    ForEach(updates) { i in
                        NavigationLink { UpgradeDetailView(id: i.id, name: i.package.name) } label: { UpgradeRow(item: i) }
                    }
                } header: {
                    HStack { Text("Update"); Spacer(); Text(updates.count, format: .number) }
                } footer: {
                    Text("The lowest version that closes the known vulnerabilities, checked with OSV.dev. Most urgent first. A package another dependency brings in may need that dependency updated.")
                }
            }
            if !none.isEmpty {
                Section {
                    ForEach(none) { i in
                        NavigationLink { UpgradeDetailView(id: i.id, name: i.package.name) } label: { UpgradeRow(item: i) }
                    }
                } header: {
                    HStack { Text("No fixed version listed"); Spacer(); Text(none.count, format: .number) }
                }
            }
        }
        .overlay {
            if items.isEmpty {
                ContentUnavailableView("Nothing to update", systemImage: "checkmark.shield",
                                       description: Text("Your packages have no open vulnerabilities."))
            }
        }
        .scrollContentBackground(.hidden)
        .background { AuroraBackground() }
        .navigationTitle("Upgrade plan")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            if plan.isChecking {
                ToolbarItem { ProgressView() }
            } else if !items.isEmpty {
                ToolbarItem {
                    Menu {
                        ShareLink(item: UpgradeItem.text(items)) { Label("Share list", systemImage: "square.and.arrow.up") }
                        Button { UIPasteboard.general.string = UpgradeItem.text(items); copied = true } label: {
                            Label("Copy list", systemImage: "doc.on.doc")
                        }
                    } label: { Label("Share", systemImage: "square.and.arrow.up") }
                }
            }
        }
        .sensoryFeedback(.success, trigger: copied) { _, new in new }
        .onChange(of: copied) { if copied { Task { try? await Task.sleep(for: .seconds(1)); copied = false } } }
        .refreshable { await plan.check(force: true) }
        .task(id: inventory.findings.map(\.id)) { await plan.check() }
    }
}

private struct UpgradeRow: View {
    let item: UpgradeItem

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            ScoreRing(score: item.maxScore)
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 6) {
                    Text(item.package.name).font(.subheadline.weight(.semibold)).lineLimit(1).truncationMode(.middle)
                    if item.hasKEV { Badge(text: "KEV", color: Theme.critical) }
                    if item.hasExploit { Badge(text: "Exploit", color: Theme.warning) }
                }
                UpgradeVersions(item: item).font(.callout)
                HStack(spacing: 6) {
                    if item.target == nil {
                        Text("\(item.findings.count) open advisories")
                    } else {
                        Text("closes \(item.closed.count)")
                        if !item.result.remaining.isEmpty { Text("\(item.result.remaining.count) stay open").foregroundStyle(Theme.warning) }
                    }
                    if item.isMajor { Badge(text: String(localized: "May break"), color: Theme.warning) }
                    Spacer(minLength: 0)
                    if item.target != nil { UpgradeCheckIcon(check: item.check) }
                }
                .font(.caption).foregroundStyle(.secondary)
            }
        }
        .padding(.vertical, 4)
    }
}

private struct UpgradeVersions: View {
    let item: UpgradeItem
    var body: some View {
        HStack(spacing: 6) {
            Text(item.package.version)
            if let t = item.target {
                Image(systemName: "arrow.right").font(.caption).foregroundStyle(.secondary)
                Text(t).fontWeight(.semibold).foregroundStyle(Theme.good)
            }
        }
        .lineLimit(1)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(item.target.map { Text("Update from \(item.package.version) to \($0)") } ?? Text(item.package.version))
    }
}

private struct UpgradeCheckIcon: View {
    let check: UpgradeItem.Check
    var body: some View {
        switch check {
        case .verified: Image(systemName: "checkmark.seal.fill").foregroundStyle(Theme.good).accessibilityLabel("Checked with OSV.dev")
        case .pending: Image(systemName: "hourglass").accessibilityLabel("Checking")
        case .failed: Image(systemName: "questionmark.circle").foregroundStyle(Theme.warning).accessibilityLabel("Not checked")
        }
    }
}

private struct UpgradeDetailView: View {
    @EnvironmentObject var inventory: InventoryStore
    @EnvironmentObject var triage: TriageStore
    @ObservedObject private var plan = UpgradePlanStore.shared
    let id: String
    let name: String

    var body: some View {
        let item = plan.items.first { $0.id == id }
        List {
            if let item {
                Section {
                    LabeledContent("Installed", value: item.package.version)
                    LabeledContent("Update to") {
                        if let t = item.target {
                            Text(t).fontWeight(.semibold).foregroundStyle(Theme.good).textSelection(.enabled)
                        } else {
                            Text("No fixed version listed").foregroundStyle(Theme.warning)
                        }
                    }
                    LabeledContent("Ecosystem", value: item.package.ecosystem.displayName)
                    LabeledContent("Sources", value: item.sources.joined(separator: ", "))
                } footer: { footer(item) }
                if !item.result.remaining.isEmpty && item.target != nil {
                    Section {
                        ForEach(item.result.remaining, id: \.self) { Text($0).font(.callout.monospaced()).textSelection(.enabled) }
                    } header: { Text("Stays open") } footer: {
                        Text("No newer version that fixes these is listed yet.")
                    }
                }
                if !item.closed.isEmpty { findings("Closed by this update", item.closed) }
                let rest = item.findings.filter { f in !item.closed.contains { $0.id == f.id } }
                if item.target == nil { findings("Open advisories", rest) }
            }
        }
        .scrollContentBackground(.hidden)
        .background { AuroraBackground() }
        .navigationTitle(name)
        .navigationBarTitleDisplayMode(.inline)
    }

    @ViewBuilder private func footer(_ item: UpgradeItem) -> some View {
        if item.target != nil {
            VStack(alignment: .leading, spacing: 4) {
                switch item.check {
                case .verified:
                    if item.result.remaining.isEmpty { Text("OSV.dev lists no open vulnerability for this version.") }
                case .pending: Text("Checking this version with OSV.dev…")
                case .failed: Text("This version could not be checked with OSV.dev.")
                }
                if item.isMajor { Text("This jump can contain breaking changes: read the release notes first.") }
            }
        }
    }

    private func findings(_ title: LocalizedStringKey, _ list: [InventoryStore.Finding]) -> some View {
        Section {
            ForEach(list) { f in NavigationLink { FindingDetailView(finding: f) } label: { FindingRow(finding: f) } }
        } header: {
            HStack { Text(title); Spacer(); Text(list.count, format: .number) }
        }
    }
}
