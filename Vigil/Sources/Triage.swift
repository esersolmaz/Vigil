import SwiftUI
import UserNotifications

// MARK: Model

/// What the user decided about a vulnerability. Closed items leave the counts and the default lists.
enum TriageState: String, Codable, CaseIterable {
    case fixed, notAffected, snoozed

    var title: String {
        switch self {
        case .fixed: String(localized: "Fixed")
        case .notAffected: String(localized: "Not affected")
        case .snoozed: String(localized: "Snoozed")
        }
    }

    var systemImage: String {
        switch self {
        case .fixed: "checkmark.circle.fill"
        case .notAffected: "minus.circle.fill"
        case .snoozed: "moon.zzz.fill"
        }
    }

    var color: Color {
        switch self {
        case .fixed: Theme.good
        case .notAffected: .secondary
        case .snoozed: Theme.warning
        }
    }
}

struct TriageEntry: Codable, Equatable {
    var state: TriageState
    var date: Date
    /// Snoozed items reopen at this time.
    var until: Date?

    func isActive(at now: Date = Date()) -> Bool {
        state != .snoozed || (until ?? .distantPast) > now
    }

    var label: String {
        if state == .snoozed, let until {
            return String(localized: "Snoozed until \(until.formatted(date: .abbreviated, time: .omitted))")
        }
        return state.title
    }
}

/// Pure triage bookkeeping, kept free of UI and storage so it can be unit tested.
struct TriageBook: Codable, Equatable {
    private(set) var entries: [String: TriageEntry] = [:]

    func entry(_ key: String, now: Date = Date()) -> TriageEntry? {
        guard let e = entries[key], e.isActive(at: now) else { return nil }
        return e
    }

    func isClosed(_ key: String, now: Date = Date()) -> Bool { entry(key, now: now) != nil }

    mutating func set(_ key: String, _ state: TriageState, days: Int? = nil, now: Date = Date()) {
        let until = state == .snoozed ? now.addingTimeInterval(Double(days ?? 7) * 86_400) : nil
        entries[key] = TriageEntry(state: state, date: now, until: until)
    }

    mutating func reopen(_ key: String) { entries[key] = nil }

    mutating func setEntry(_ key: String, _ entry: TriageEntry) { entries[key] = entry }

    /// Drops expired snoozes and decisions older than a year.
    mutating func prune(now: Date = Date()) {
        let yearAgo = now.addingTimeInterval(-365 * 86_400)
        entries = entries.filter { _, e in e.isActive(at: now) && e.date >= yearAgo }
    }

    static func key(_ v: Vuln) -> String { "cve|\(v.id)" }

    /// Stable across rescans: the CVE if there is one, otherwise the smallest advisory id.
    static func key(_ f: InventoryStore.Finding) -> String {
        "inv|" + (f.advisory.cveID ?? f.allIDs.min() ?? f.id)
    }
}

// MARK: Store

@MainActor
final class TriageStore: ObservableObject {
    static let shared = TriageStore()
    private static let storageKey = "triage.v1"

    @Published private(set) var book: TriageBook

    private init() {
        var b = (try? JSONDecoder().decode(TriageBook.self, from: UserDefaults.standard.data(forKey: Self.storageKey) ?? Data())) ?? TriageBook()
        b.prune()
        book = b
    }

    func entry(_ key: String) -> TriageEntry? { book.entry(key) }
    func isClosed(_ key: String) -> Bool { book.isClosed(key) }

    func isClosed(_ v: Vuln) -> Bool { book.isClosed(TriageBook.key(v)) }
    func isClosed(_ f: InventoryStore.Finding) -> Bool { book.isClosed(TriageBook.key(f)) }

    func open(_ findings: [InventoryStore.Finding]) -> [InventoryStore.Finding] { findings.filter { !isClosed($0) } }

    /// Snoozing schedules a reminder that opens the item when it fires.
    func set(_ key: String, _ state: TriageState, days: Int? = nil, reminder: Reminder? = nil) {
        book.set(key, state, days: days)
        save()
        cancelReminder(key)
        if state == .snoozed, let reminder, let until = book.entry(key)?.until {
            let content = UNMutableNotificationContent()
            content.title = String(localized: "Reminder: \(reminder.title)")
            content.body = String(localized: "You snoozed this vulnerability. Is it still open?")
            content.sound = .default
            content.userInfo = reminder.userInfo
            let trigger = UNTimeIntervalNotificationTrigger(timeInterval: max(60, until.timeIntervalSinceNow), repeats: false)
            UNUserNotificationCenter.current().add(UNNotificationRequest(identifier: Self.reminderID(key), content: content, trigger: trigger))
        }
    }

    /// Closes several items at once.
    func set(_ keys: Set<String>, _ state: TriageState) {
        for key in keys {
            book.set(key, state)
            cancelReminder(key)
        }
        save()
    }

    /// Restored decisions; reminders for snoozes are not scheduled again.
    func merge(_ other: TriageBook) {
        book.merge(other)
        book.prune()
        save()
    }

    func reopen(_ key: String) {
        book.reopen(key)
        save()
        cancelReminder(key)
    }

    struct Reminder {
        let title: String
        let userInfo: [String: String]
    }

    private static func reminderID(_ key: String) -> String { "snooze-\(key)" }

    private func cancelReminder(_ key: String) {
        UNUserNotificationCenter.current().removePendingNotificationRequests(withIdentifiers: [Self.reminderID(key)])
    }

    private func save() {
        if let data = try? JSONEncoder().encode(book) { UserDefaults.standard.set(data, forKey: Self.storageKey) }
        WidgetBridge.update()
    }
}

// MARK: Views

/// "Status" section for detail screens.
struct TriageSection: View {
    @EnvironmentObject var triage: TriageStore
    let key: String
    let reminder: TriageStore.Reminder

    var body: some View {
        Section {
            if let e = triage.entry(key) {
                Label {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(e.label)
                        Text("Closed \(e.date.formatted(date: .abbreviated, time: .omitted))").font(.caption).foregroundStyle(.secondary)
                    }
                } icon: {
                    Image(systemName: e.state.systemImage).foregroundStyle(e.state.color)
                }
                Button("Reopen", systemImage: "arrow.uturn.backward") { withAnimation { triage.reopen(key) } }
            } else {
                Button { withAnimation { triage.set(key, .fixed) } } label: {
                    Label("I fixed it", systemImage: TriageState.fixed.systemImage).foregroundStyle(Theme.good)
                }
                Button { withAnimation { triage.set(key, .notAffected) } } label: {
                    Label("Doesn't affect me", systemImage: TriageState.notAffected.systemImage)
                }
                Menu {
                    Button("In 7 days") { triage.set(key, .snoozed, days: 7, reminder: reminder) }
                    Button("In 30 days") { triage.set(key, .snoozed, days: 30, reminder: reminder) }
                } label: {
                    Label("Remind me later", systemImage: TriageState.snoozed.systemImage).foregroundStyle(Theme.warning)
                }
            }
        } header: { Text("Status") } footer: {
            if triage.entry(key) == nil {
                Text("Closed items are hidden from lists and left out of the dashboard counts.")
            }
        }
    }
}

/// Status icon shown on rows of closed items (compact), or a labelled badge.
struct TriageBadge: View {
    @EnvironmentObject var triage: TriageStore
    let key: String
    var compact = true

    var body: some View {
        if let e = triage.entry(key) {
            if compact {
                Image(systemName: e.state.systemImage)
                    .font(.footnote)
                    .foregroundStyle(e.state.color)
                    .accessibilityLabel(e.label)
            } else {
                badge(e)
            }
        }
    }

    private func badge(_ e: TriageEntry) -> some View {
            Label(e.state.title, systemImage: e.state.systemImage)
                .labelStyle(.titleAndIcon)
                .font(.caption2.weight(.bold))
                .padding(.horizontal, 7).padding(.vertical, 3)
                .background(e.state.color.opacity(0.15), in: Capsule())
                .foregroundStyle(e.state.color)
                .lineLimit(1)
                .fixedSize()
    }
}

private struct TriageActions: ViewModifier {
    @EnvironmentObject var triage: TriageStore
    let key: String
    let reminder: TriageStore.Reminder

    func body(content: Content) -> some View {
        let closed = triage.isClosed(key)
        content
            .swipeActions(edge: .leading, allowsFullSwipe: true) {
                if !closed {
                    Button("Fixed", systemImage: TriageState.fixed.systemImage) { withAnimation { triage.set(key, .fixed) } }
                        .tint(Theme.good)
                }
            }
            .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                if closed {
                    Button("Reopen", systemImage: "arrow.uturn.backward") { withAnimation { triage.reopen(key) } }
                        .tint(Theme.accent)
                } else {
                    Button("Not affected", systemImage: TriageState.notAffected.systemImage) { withAnimation { triage.set(key, .notAffected) } }
                        .tint(.gray)
                    Button("Snooze", systemImage: TriageState.snoozed.systemImage) {
                        withAnimation { triage.set(key, .snoozed, days: 7, reminder: reminder) }
                    }
                    .tint(Theme.warning)
                }
            }
            .contextMenu {
                if closed {
                    Button("Reopen", systemImage: "arrow.uturn.backward") { triage.reopen(key) }
                } else {
                    Button("I fixed it", systemImage: TriageState.fixed.systemImage) { triage.set(key, .fixed) }
                    Button("Doesn't affect me", systemImage: TriageState.notAffected.systemImage) { triage.set(key, .notAffected) }
                    Button("Remind me in 7 days", systemImage: TriageState.snoozed.systemImage) { triage.set(key, .snoozed, days: 7, reminder: reminder) }
                    Button("Remind me in 30 days", systemImage: "calendar") { triage.set(key, .snoozed, days: 30, reminder: reminder) }
                }
            }
    }
}

extension View {
    func triageActions(key: String, reminder: TriageStore.Reminder) -> some View {
        modifier(TriageActions(key: key, reminder: reminder))
    }
}

extension TriageStore.Reminder {
    static func vuln(_ v: Vuln) -> Self { .init(title: v.id, userInfo: ["cve": v.id]) }
    static func finding(_ f: InventoryStore.Finding) -> Self { .init(title: f.advisory.displayID, userInfo: ["advisory": f.id]) }
}
