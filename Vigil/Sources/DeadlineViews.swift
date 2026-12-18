import SwiftUI

extension Deadline {
    var color: Color { isOverdue ? Theme.critical : isSoon ? Theme.warning : .secondary }
    var symbol: String { isOverdue ? "calendar.badge.exclamationmark" : "calendar.badge.clock" }
}

// MARK: Dashboard

struct DeadlineCard: View {
    @EnvironmentObject var store: VulnStore
    let items: [DeadlineGroup]

    var body: some View {
        let overdue = items.filter(\.isOverdue).count
        let soon = items.filter(\.isSoon).count
        Button { store.openDeadlines = true } label: {
            VStack(alignment: .leading, spacing: 12) {
                HStack {
                    Label("Patch deadlines", systemImage: "calendar.badge.clock").font(.headline)
                    Spacer()
                    Image(systemName: "chevron.right").font(.caption2.weight(.bold)).foregroundStyle(.tertiary)
                }
                HStack(spacing: 12) {
                    count(overdue, "Overdue", overdue > 0 ? Theme.critical : .secondary)
                    count(soon, "Next 7 days", soon > 0 ? Theme.warning : .secondary)
                    count(items.count - overdue - soon, "Later", .secondary)
                }
                if let next = items.first {
                    HStack(spacing: 6) {
                        Text(next.name).font(.footnote.weight(.semibold)).lineLimit(1)
                        Spacer(minLength: 4)
                        Text(next.first.label).font(.footnote.weight(.semibold)).foregroundStyle(next.first.color)
                    }
                }
            }
            .glassCard()
        }
        .buttonStyle(.plain)
        .accessibilityElement(children: .combine)
        .accessibilityHint("Opens the list")
    }

    private func count(_ value: Int, _ title: LocalizedStringKey, _ color: Color) -> some View {
        VStack(alignment: .leading, spacing: 1) {
            Text(value.formatted()).font(.system(size: 26, weight: .bold, design: .rounded)).foregroundStyle(color)
            Text(title).font(.caption).foregroundStyle(.secondary).lineLimit(1).minimumScaleFactor(0.8)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

// MARK: List

/// One row per product or package, because one update usually fixes all of its entries.
struct DeadlineListView: View {
    @EnvironmentObject var triage: TriageStore
    @ObservedObject private var deadlines = DeadlineStore.shared

    var body: some View {
        let groups = deadlines.open
        List {
            section("Overdue", groups.filter(\.isOverdue))
            section("Next 7 days", groups.filter(\.isSoon))
            section("Later", groups.filter { !$0.isOverdue && !$0.isSoon })
        }
        .overlay {
            if groups.isEmpty {
                ContentUnavailableView("No open deadlines", systemImage: "calendar.badge.checkmark",
                                       description: Text("New vulnerabilities in your products and inventory get a patch deadline based on severity."))
            }
        }
        .scrollContentBackground(.hidden)
        .background { AuroraBackground() }
        .navigationTitle("Patch deadlines")
        .navigationBarTitleDisplayMode(.inline)
    }

    @ViewBuilder private func section(_ title: LocalizedStringKey, _ groups: [DeadlineGroup]) -> some View {
        if !groups.isEmpty {
            Section {
                ForEach(groups) { g in
                    if g.items.count == 1 {
                        DeadlineLink(deadline: g.first)
                    } else {
                        NavigationLink { DeadlineGroupView(groupID: g.id, name: g.name) } label: { DeadlineGroupRow(group: g) }
                            .swipeActions(edge: .trailing) {
                                Button("Fixed", systemImage: TriageState.fixed.systemImage) {
                                    withAnimation { triage.set(g.keys, .fixed) }
                                }
                                .tint(Theme.good)
                            }
                    }
                }
            } header: {
                HStack { Text(title); Spacer(); Text(groups.count, format: .number) }
            }
        }
    }
}

private struct DeadlineGroupRow: View {
    let group: DeadlineGroup

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            ScoreRing(score: group.maxScore)
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 6) {
                    Text(group.name).font(.subheadline.weight(.semibold)).lineLimit(2)
                    if group.hasKEV { Badge(text: "KEV", color: Theme.critical) }
                }
                HStack(spacing: 6) {
                    Text("\(group.items.count) entries")
                    Spacer(minLength: 0)
                    Text(group.first.label).fontWeight(.semibold).foregroundStyle(group.first.color).fixedSize()
                }
                .font(.caption).foregroundStyle(.secondary)
            }
        }
        .padding(.vertical, 4)
    }
}

/// The entries of one product or package.
struct DeadlineGroupView: View {
    @Environment(\.dismiss) private var dismiss
    @EnvironmentObject var triage: TriageStore
    @ObservedObject private var deadlines = DeadlineStore.shared
    let groupID: String
    let name: String

    var body: some View {
        let group = deadlines.open.first { $0.id == groupID }
        List {
            if let group {
                Section {
                    Button { close(group, .fixed) } label: {
                        Label("I updated it: mark all as fixed", systemImage: TriageState.fixed.systemImage).foregroundStyle(Theme.good)
                    }
                    Button { close(group, .notAffected) } label: {
                        Label("None of them affect me", systemImage: TriageState.notAffected.systemImage)
                    }
                }
                Section {
                    ForEach(group.items) { DeadlineLink(deadline: $0) }
                } header: {
                    HStack { Text("Entries"); Spacer(); Text(group.items.count, format: .number) }
                }
            }
        }
        .scrollContentBackground(.hidden)
        .background { AuroraBackground() }
        .navigationTitle(name)
        .navigationBarTitleDisplayMode(.inline)
    }

    private func close(_ group: DeadlineGroup, _ state: TriageState) {
        triage.set(group.keys, state)
        dismiss()
    }
}

/// A single entry, opening its detail screen.
private struct DeadlineLink: View {
    @EnvironmentObject var store: VulnStore
    @EnvironmentObject var inventory: InventoryStore
    let deadline: Deadline

    var body: some View {
        let r = deadline.record
        NavigationLink { destination(r) } label: { DeadlineRow(deadline: deadline) }
            .triageActions(key: deadline.id, reminder: .init(
                title: r.displayID, userInfo: r.advisoryID.map { ["advisory": $0] } ?? ["cve": r.displayID]))
    }

    @ViewBuilder private func destination(_ r: DeadlineRecord) -> some View {
        if let id = r.advisoryID, let f = inventory.finding(for: id) {
            FindingDetailView(finding: f)
        } else if let v = r.vuln {
            // The feed's copy is newer while it is still there.
            VulnDetailView(vuln: store.vulnByID[v.id] ?? v)
        } else {
            ContentUnavailableView("No details yet", systemImage: "arrow.clockwise",
                                   description: Text("Details appear after the next inventory check."))
        }
    }
}

private struct DeadlineRow: View {
    let deadline: Deadline

    var body: some View {
        let r = deadline.record
        HStack(alignment: .top, spacing: 12) {
            ScoreRing(score: r.score)
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 6) {
                    Text(r.displayID).font(.subheadline.monospaced().weight(.semibold)).lineLimit(1).minimumScaleFactor(0.8)
                    if r.kev { Badge(text: "KEV", color: Theme.critical) }
                    NoteBadge(key: r.key)
                }
                Text(r.title).font(.subheadline).lineLimit(2)
                HStack(spacing: 6) {
                    if let s = r.subject { Text(s).lineLimit(1) }
                    Spacer(minLength: 0)
                    Text(deadline.label).fontWeight(.semibold).foregroundStyle(deadline.color).fixedSize()
                }
                .font(.caption).foregroundStyle(.secondary)
            }
        }
        .padding(.vertical, 4)
    }
}

/// Shown on rows when the deadline is near or has passed.
struct DeadlineBadge: View {
    @EnvironmentObject var triage: TriageStore
    @ObservedObject private var deadlines = DeadlineStore.shared
    let key: String

    var body: some View {
        if let d = deadlines.deadline(key), d.isOverdue || d.isSoon {
            Image(systemName: d.symbol)
                .font(.footnote)
                .foregroundStyle(d.color)
                .accessibilityLabel(Text(d.label))
        }
    }
}

// MARK: Detail

/// Shows the deadline of a CVE or finding and lets the user pick another date.
struct DeadlineSection: View {
    @EnvironmentObject var store: VulnStore
    @EnvironmentObject var triage: TriageStore
    @ObservedObject private var deadlines = DeadlineStore.shared
    let record: DeadlineRecord

    var body: some View {
        if store.settings.deadlinesEnabled && !triage.isClosed(record.key) {
            let current = deadlines.deadline(record.key)
            Section {
                if let d = current {
                    LabeledContent {
                        Text(d.label).fontWeight(.semibold).foregroundStyle(d.color)
                    } label: {
                        Label(d.day.formatted(date: .abbreviated, time: .omitted), systemImage: d.symbol)
                    }
                    DatePicker("Change date", selection: Binding(
                        get: { d.day },
                        set: { deadlines.setCustom($0, for: d.record) }
                    ), displayedComponents: .date)
                    if d.record.manual {
                        Button("Remove deadline", systemImage: "calendar.badge.minus", role: .destructive) {
                            withAnimation { deadlines.remove(record.key) }
                        }
                    } else if d.basis == .custom {
                        Button("Use the default date", systemImage: "arrow.uturn.backward") {
                            withAnimation { deadlines.setCustom(nil, for: d.record) }
                        }
                    }
                } else {
                    Button("Set a patch deadline", systemImage: "calendar.badge.plus") {
                        let days = max(store.settings.deadlineDays(score: record.kev ? 10 : record.score), 7)
                        withAnimation {
                            deadlines.setCustom(Calendar.current.date(byAdding: .day, value: days, to: Date()), for: record)
                        }
                    }
                }
            } header: { Text("Patch deadline") } footer: {
                if let d = current { Text(footer(d.basis)) }
            }
        }
    }

    private func footer(_ b: DeadlineRecord.Basis) -> String {
        switch b {
        case .custom: String(localized: "You picked this date.")
        case .cisa: String(localized: "CISA's due date for this actively exploited vulnerability.")
        case .days(let n): String(localized: "\(n) days for this severity, counted from the day Vigil first saw it.")
        }
    }
}

// MARK: Settings

struct DeadlineSettingsSection: View {
    @EnvironmentObject var store: VulnStore
    private static let choices = [0, 3, 7, 14, 30, 60, 90]

    var body: some View {
        Section {
            Toggle("Track patch deadlines", isOn: $store.settings.deadlinesEnabled)
            if store.settings.deadlinesEnabled {
                picker("Critical (CVSS 9+)", $store.settings.deadlineCritical)
                picker("High (CVSS 7–8.9)", $store.settings.deadlineHigh)
                picker("Medium (CVSS 4–6.9)", $store.settings.deadlineMedium)
                Toggle("Deadline reminders", isOn: $store.settings.notifyDeadlines)
            }
        } header: { Text("Patch deadlines") } footer: {
            Text("New vulnerabilities in your products and inventory get a deadline, counted from the day Vigil first saw them. Actively exploited (KEV) entries use CISA's due date. Reminders arrive at 9:00 on the day before a deadline and the day after it passes.")
        }
    }

    private func picker(_ title: LocalizedStringKey, _ value: Binding<Int>) -> some View {
        Picker(title, selection: value) {
            ForEach(Self.choices, id: \.self) { n in
                if n == 0 { Text("No deadline").tag(0) } else { Text("\(n) days").tag(n) }
            }
        }
    }
}
