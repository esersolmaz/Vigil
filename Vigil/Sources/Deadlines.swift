import Combine
import Foundation
import UserNotifications

// MARK: Model

/// An open item with a patch deadline. Holds a copy of the CVE, because the feed only keeps recent ones.
struct DeadlineRecord: Codable, Equatable, Identifiable {
    /// The triage key, so closing an item also closes its deadline.
    var key: String
    var displayID: String
    var title: String
    var score: Double?
    var kev = false
    /// CISA's due date for KEV entries, "yyyy-MM-dd".
    var cisaDue: String?
    /// Affected product or package.
    var subject: String?
    /// What gets updated: the watched product or the package name. One update fixes all its entries.
    var group: String?
    /// When Vigil first saw the item; the severity windows count from here.
    var start: Date
    /// A date the user picked; replaces the rules.
    var custom: Date?
    /// Added by the user for an item the rules do not track.
    var manual = false
    var vuln: Vuln?
    var advisoryID: String?

    var id: String { key }
    var isInventory: Bool { advisoryID != nil }

    enum Basis: Equatable { case custom, cisa, days(Int) }

    /// Start of the due day and the rule it comes from; nil when no rule applies.
    func due(_ s: AlertSettings, calendar: Calendar = .current) -> (day: Date, basis: Basis)? {
        if let custom { return (calendar.startOfDay(for: custom), .custom) }
        let first = calendar.startOfDay(for: start)
        // A CISA date that had passed before the item was found (an old KEV entry in a new inventory)
        // would be overdue at once; the critical window applies instead.
        if kev, let day = cisaDue.flatMap({ Self.localDay($0, calendar: calendar) }), day >= first { return (day, .cisa) }
        let days = s.deadlineDays(score: kev ? 10 : score)
        guard days > 0, let day = calendar.date(byAdding: .day, value: days, to: first) else { return nil }
        return (day, .days(days))
    }

    /// "2026-12-25" as that calendar day here, not midnight UTC.
    static func localDay(_ text: String, calendar: Calendar = .current) -> Date? {
        let p = text.prefix(10).split(separator: "-").compactMap { Int($0) }
        guard p.count == 3 else { return nil }
        return calendar.date(from: DateComponents(year: p[0], month: p[1], day: p[2]))
    }

    init(vuln v: Vuln, start: Date) {
        key = TriageBook.key(v)
        self.start = start
        displayID = v.id
        title = v.title
        update(from: v)
    }

    init(finding f: InventoryStore.Finding, cisaDue: String?, start: Date) {
        key = TriageBook.key(f)
        self.start = start
        displayID = f.advisory.displayID
        title = f.advisory.title
        update(from: f, cisaDue: cisaDue)
    }

    mutating func update(from v: Vuln) {
        title = v.title; score = v.score; kev = v.inKEV; cisaDue = v.kevDueDate
        subject = v.allProducts.first.map { "\($0.vendor) \($0.product)" }
        vuln = v
    }

    mutating func update(from f: InventoryStore.Finding, cisaDue: String?) {
        title = f.advisory.title; score = f.advisory.effectiveScore; kev = f.advisory.inKEV
        self.cisaDue = cisaDue ?? self.cisaDue
        subject = f.packages.first.map { "\($0.package.name) \($0.package.version)" }
        group = f.packages.first?.package.name
        advisoryID = f.id
    }
}

extension AlertSettings {
    /// Days allowed for a CVSS score; 0 means no deadline.
    func deadlineDays(score: Double?) -> Int {
        guard let score else { return 0 }
        return switch score {
        case 9...: deadlineCritical
        case 7..<9: deadlineHigh
        case 4..<7: deadlineMedium
        default: 0
        }
    }
}

struct Deadline: Identifiable, Equatable {
    let record: DeadlineRecord
    let day: Date
    let basis: DeadlineRecord.Basis
    /// Whole days until the due day; negative when overdue.
    let daysLeft: Int
    var id: String { record.key }
    var isOverdue: Bool { daysLeft < 0 }
    var isSoon: Bool { (0...7).contains(daysLeft) }

    var label: String {
        switch daysLeft {
        case ..<0: String(localized: "\(-daysLeft) days overdue")
        case 0: String(localized: "Due today")
        case 1: String(localized: "Due tomorrow")
        default: String(localized: "\(daysLeft) days left")
        }
    }
}

/// Open deadlines of one product or package. Chrome alone can bring 200 CVEs that a single update fixes.
struct DeadlineGroup: Identifiable, Equatable {
    let id: String
    let name: String
    /// Earliest due day first; never empty.
    let items: [Deadline]
    var first: Deadline { items[0] }
    var isOverdue: Bool { first.isOverdue }
    var isSoon: Bool { first.isSoon }
    var keys: Set<String> { Set(items.map(\.id)) }
    var maxScore: Double? { items.compactMap(\.record.score).max() }
    var hasKEV: Bool { items.contains(where: \.record.kev) }

    /// Keeps the order of `items`, so groups are sorted by their earliest due day.
    static func make(_ items: [Deadline]) -> [DeadlineGroup] {
        var order: [String] = []
        var byID: [String: [Deadline]] = [:]
        for d in items {
            let id = d.record.group.map { (d.record.isInventory ? "inv|" : "cve|") + $0 } ?? d.id
            if byID[id] == nil { order.append(id) }
            byID[id, default: []].append(d)
        }
        return order.map { id in
            let list = byID[id]!
            return DeadlineGroup(id: id, name: list[0].record.group ?? list[0].record.displayID, items: list)
        }
    }
}

/// Deadline bookkeeping without UI or storage.
struct DeadlineBook: Codable, Equatable {
    private(set) var records: [String: DeadlineRecord] = [:]

    /// New CVEs are tracked when they appear; older ones the user could already see are not.
    static let newWindow: TimeInterval = 7 * 86_400

    /// Tracks recent CVEs of watched products and refreshes the stored ones.
    mutating func sync(vulns: [Vuln], settings s: AlertSettings, now: Date = Date()) {
        let byID = Dictionary(vulns.map { ($0.id, $0) }, uniquingKeysWith: { a, _ in a })
        for (key, r) in records {
            guard let stored = r.vuln else { continue }
            let v = byID[stored.id] ?? stored
            let watch = s.matchedProducts(for: v).first
            if !r.manual && watch == nil { records[key] = nil; continue }
            records[key]?.update(from: v)
            records[key]?.group = watch.map(Self.groupName)
        }
        for v in vulns where v.activityDate >= now.addingTimeInterval(-Self.newWindow) && records[TriageBook.key(v)] == nil {
            var r = DeadlineRecord(vuln: v, start: now)
            guard r.due(s) != nil, let watch = s.matchedProducts(for: v).first else { continue }
            r.group = Self.groupName(watch)
            records[r.key] = r
        }
    }

    private static func groupName(_ w: ProductWatch) -> String {
        var w = w
        w.version = nil
        return w.label
    }

    /// Tracks inventory findings. Records without a finding are dropped (the package was updated),
    /// unless the scan was incomplete.
    mutating func sync(findings: [InventoryStore.Finding], complete: Bool, kevDue: (String) -> String?,
                       settings s: AlertSettings, now: Date = Date()) {
        var live: Set<String> = []
        for f in findings {
            let key = TriageBook.key(f)
            live.insert(key)
            let due = f.advisory.cveID.flatMap(kevDue)
            if records[key] != nil {
                records[key]?.update(from: f, cisaDue: due)
            } else {
                let r = DeadlineRecord(finding: f, cisaDue: due, start: now)
                if r.due(s) != nil { records[key] = r }
            }
        }
        if complete { records = records.filter { !$0.value.isInventory || live.contains($0.key) } }
    }

    /// A date picked by the user. `record` is added as a manual one if it was not tracked.
    mutating func setCustom(_ day: Date?, for record: DeadlineRecord) {
        if records[record.key] == nil {
            var r = record
            r.manual = true
            records[r.key] = r
        }
        records[record.key]?.custom = day
    }

    mutating func remove(_ key: String) { records[key] = nil }

    /// Closed items are kept for reopening, but not forever.
    mutating func prune(triage: TriageBook, now: Date = Date()) {
        let old = now.addingTimeInterval(-180 * 86_400)
        records = records.filter { key, r in r.start >= old || !triage.isClosed(key, now: now) }
    }

    /// From a backup: the earlier start counts, and a date picked on this phone stays.
    mutating func merge(_ other: DeadlineBook) {
        for (key, theirs) in other.records {
            guard var mine = records[key] else { records[key] = theirs; continue }
            mine.start = min(mine.start, theirs.start)
            mine.custom = mine.custom ?? theirs.custom
            mine.manual = mine.manual && theirs.manual
            records[key] = mine
        }
    }

    func deadline(_ key: String, settings s: AlertSettings, now: Date = Date(), calendar: Calendar = .current) -> Deadline? {
        guard s.deadlinesEnabled, let r = records[key], let due = r.due(s, calendar: calendar) else { return nil }
        let left = calendar.dateComponents([.day], from: calendar.startOfDay(for: now), to: due.day).day ?? 0
        return Deadline(record: r, day: due.day, basis: due.basis, daysLeft: left)
    }

    /// Open items, earliest due day first. A CVE that is also an inventory finding is listed once, as the finding.
    func open(triage: TriageBook, settings s: AlertSettings, now: Date = Date(), calendar: Calendar = .current) -> [Deadline] {
        let inInventory = Set(records.values.filter(\.isInventory).map(\.displayID))
        return records.values
            .filter { !triage.isClosed($0.key, now: now) && ($0.isInventory || !inInventory.contains($0.displayID)) }
            .compactMap { deadline($0.key, settings: s, now: now, calendar: calendar) }
            .sorted { a, b in
                if a.day != b.day { return a.day < b.day }
                if a.record.kev != b.record.kev { return a.record.kev }
                if a.record.score != b.record.score { return (a.record.score ?? 0) > (b.record.score ?? 0) }
                return a.id < b.id
            }
    }

    struct Notice: Equatable {
        let date: Date
        /// Product and package names.
        let dueTomorrow: [String]
        let passed: [String]
        /// Found too late for the reminder on the day before.
        var dueToday: [String] = []
    }

    static let noticeHour = 9
    static let noticeDays = 14

    /// One notice per morning: what is due the next day and what ran out the day before.
    func notices(triage: TriageBook, settings s: AlertSettings, now: Date = Date(), calendar: Calendar = .current) -> [Notice] {
        guard s.deadlinesEnabled, s.notifyDeadlines else { return [] }
        let today = calendar.startOfDay(for: now)
        return (0..<Self.noticeDays).compactMap { i in
            guard let day = calendar.date(byAdding: .day, value: i, to: today),
                  let at = calendar.date(bySettingHour: Self.noticeHour, minute: 0, second: 0, of: day), at > now else { return nil }
            // Evaluated for that morning, so a snooze that ends before then counts as open.
            let list = open(triage: triage, settings: s, now: at, calendar: calendar)
            let tomorrow = DeadlineGroup.make(list.filter { $0.daysLeft == 1 }).map(\.name)
            let passed = DeadlineGroup.make(list.filter { $0.daysLeft == -1 }).map(\.name)
            let dayBefore = calendar.date(byAdding: .day, value: -1, to: at) ?? at
            let today = DeadlineGroup.make(list.filter { $0.daysLeft == 0 && $0.record.start >= dayBefore }).map(\.name)
            return tomorrow.isEmpty && passed.isEmpty && today.isEmpty
                ? nil : Notice(date: at, dueTomorrow: tomorrow, passed: passed, dueToday: today)
        }
    }
}

// MARK: Store

@MainActor
final class DeadlineStore: ObservableObject {
    static let shared = DeadlineStore()

    @Published private(set) var book: DeadlineBook
    private var triageChanges: AnyCancellable?
    private var scheduling: Task<Void, Never>?

    private static var url: URL {
        let dir = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir.appendingPathComponent("deadlines.json")
    }

    private init() {
        book = (try? Data(contentsOf: Self.url)).flatMap { try? JSONDecoder().decode(DeadlineBook.self, from: $0) } ?? DeadlineBook()
        // Closing or snoozing an item changes the planned notifications.
        triageChanges = TriageStore.shared.$book.dropFirst().receive(on: DispatchQueue.main).sink { [weak self] _ in self?.reschedule() }
    }

    private var settings: AlertSettings { VulnStore.shared.settings }

    var open: [DeadlineGroup] { DeadlineGroup.make(book.open(triage: TriageStore.shared.book, settings: settings)) }

    func deadline(_ key: String) -> Deadline? {
        TriageStore.shared.isClosed(key) ? nil : book.deadline(key, settings: settings)
    }

    func vuln(_ id: String) -> Vuln? { book.records["cve|\(id)"]?.vuln }

    func syncVulns() {
        guard settings.deadlinesEnabled else { return }
        change {
            $0.sync(vulns: VulnStore.shared.items, settings: settings)
            $0.prune(triage: TriageStore.shared.book)
        }
    }

    func syncInventory(complete: Bool) {
        guard settings.deadlinesEnabled else { return }
        let vulns = VulnStore.shared.vulnByID
        change {
            $0.sync(findings: InventoryStore.shared.findings, complete: complete,
                    kevDue: { vulns[$0]?.kevDueDate }, settings: settings)
        }
    }

    func setCustom(_ day: Date?, for record: DeadlineRecord) { change { $0.setCustom(day, for: record) } }
    func remove(_ key: String) { change { $0.remove(key) } }
    func merge(_ other: DeadlineBook) { change { $0.merge(other) } }

    /// After a rule changed: items the new rules cover are added, and notifications are planned again.
    func settingsChanged() {
        syncVulns()
        if InventoryStore.shared.lastScan != nil { syncInventory(complete: false) }
        reschedule()
    }

    private func change(_ body: (inout DeadlineBook) -> Void) {
        var b = book
        body(&b)
        if b != book {
            book = b
            if let data = try? JSONEncoder().encode(b) {
                try? data.write(to: Self.url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
            }
        }
        reschedule()
    }

    /// Replaces the planned notifications. Planned ahead, because iOS does not run background refreshes on time.
    func reschedule() {
        let notices = book.notices(triage: TriageStore.shared.book, settings: settings)
        let previous = scheduling
        scheduling = Task {
            await previous?.value
            await Notifier.scheduleDeadlines(notices)
        }
    }
}
