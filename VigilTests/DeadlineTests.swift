import XCTest
@testable import Vigil

@MainActor
final class DeadlineTests: XCTestCase {
    private let cal = Calendar.current
    /// Noon, so day arithmetic does not sit on a boundary.
    private lazy var now = cal.date(from: DateComponents(year: 2026, month: 12, day: 10, hour: 12))!
    private var settings = AlertSettings()

    private func day(_ offset: Int) -> Date { cal.date(byAdding: .day, value: offset, to: cal.startOfDay(for: now))! }

    private func vuln(_ id: String, score: Double?, product: String = "Windows", kevDue: String? = nil, daysAgo: Int = 1) -> Vuln {
        var v = Vuln(id: id, title: "T \(id)", summary: "", score: score, published: day(-daysAgo),
                     products: [ProductRef(vendor: "Microsoft", product: product)])
        v.inKEV = kevDue != nil
        v.kevDueDate = kevDue
        return v
    }

    private func finding(_ id: String, score: Double, kev: Bool = false) -> InventoryStore.Finding {
        var a = OSVAdvisory(id: id, modified: "", aliases: [], summary: "F", details: "", score: score, affected: [])
        a.inKEV = kev
        let pkg = InventoryPackage(ecosystem: .pypi, name: "django", version: "4.2")
        return .init(advisory: a, otherIDs: [], packages: [.init(package: pkg, sources: ["r"], fixed: nil)])
    }

    private func open(_ b: DeadlineBook, triage: TriageBook = .init(), at date: Date? = nil) -> [String: Int] {
        Dictionary(uniqueKeysWithValues: b.open(triage: triage, settings: settings, now: date ?? now).map { ($0.record.displayID, $0.daysLeft) })
    }

    func testSeverityWindowsAndCISADate() {
        var b = DeadlineBook()
        b.sync(vulns: [vuln("CVE-1", score: 9.8), vuln("CVE-2", score: 7.5), vuln("CVE-3", score: 5), vuln("CVE-4", score: nil),
                       vuln("CVE-5", score: 9.1, product: "Unwatched"), vuln("CVE-6", score: 8, daysAgo: 20),
                       vuln("CVE-7", score: nil, kevDue: "2026-12-12"), vuln("CVE-8", score: 5, kevDue: "2021-12-24")],
               settings: settings, now: now)
        // Medium has no deadline by default; a CISA date already passed when found falls back to the critical window.
        XCTAssertEqual(open(b), ["CVE-1": 7, "CVE-2": 30, "CVE-7": 2, "CVE-8": 7])
        XCTAssertEqual(b.deadline("cve|CVE-7", settings: settings, now: now)?.basis, .cisa)

        settings.deadlineHigh = 14
        XCTAssertEqual(open(b)["CVE-2"], 14)
        settings.deadlineHigh = 0
        XCTAssertNil(open(b)["CVE-2"])
        settings.deadlinesEnabled = false
        XCTAssertTrue(open(b).isEmpty)
    }

    func testKeepsCVEsTheFeedDropped() {
        var b = DeadlineBook()
        b.sync(vulns: [vuln("CVE-1", score: 9.8)], settings: settings, now: now)
        b.sync(vulns: [], settings: settings, now: day(10))
        XCTAssertEqual(open(b, at: day(10)), ["CVE-1": -3])
        // Unwatching the product, or entering a version that is not affected, ends tracking.
        settings.products = []
        b.sync(vulns: [], settings: settings, now: day(10))
        XCTAssertTrue(b.records.isEmpty)
    }

    func testInventoryRecordsFollowFindings() {
        var b = DeadlineBook()
        let f = finding("CVE-2024-1", score: 9.8)
        b.sync(findings: [f, finding("CVE-2024-2", score: 5)], complete: true, kevDue: { _ in nil }, settings: settings, now: now)
        XCTAssertEqual(open(b), ["CVE-2024-1": 7])
        // Later scans do not restart the clock, and a failed scan drops nothing.
        b.sync(findings: [f], complete: true, kevDue: { _ in nil }, settings: settings, now: day(3))
        b.sync(findings: [], complete: false, kevDue: { _ in nil }, settings: settings, now: day(3))
        XCTAssertEqual(open(b, at: day(3)), ["CVE-2024-1": 4])
        b.sync(findings: [], complete: true, kevDue: { _ in nil }, settings: settings, now: day(3))
        XCTAssertTrue(b.records.isEmpty)
    }

    func testSameCVEInFeedAndInventoryIsListedOnce() {
        var b = DeadlineBook()
        b.sync(vulns: [vuln("CVE-1", score: 9.8)], settings: settings, now: now)
        b.sync(findings: [finding("CVE-1", score: 9.8)], complete: true, kevDue: { _ in nil }, settings: settings, now: now)
        let list = b.open(triage: .init(), settings: settings, now: now)
        XCTAssertEqual(list.map(\.id), ["inv|CVE-1"])
    }

    func testCustomAndManualDates() {
        var b = DeadlineBook()
        b.sync(vulns: [vuln("CVE-1", score: 9.8)], settings: settings, now: now)
        b.setCustom(day(2), for: b.records["cve|CVE-1"]!)
        XCTAssertEqual(open(b), ["CVE-1": 2])
        b.setCustom(nil, for: b.records["cve|CVE-1"]!)
        XCTAssertEqual(open(b), ["CVE-1": 7])
        // A manual one stays although its product is not watched.
        let other = vuln("CVE-9", score: 5, product: "Other")
        b.setCustom(day(3), for: DeadlineRecord(vuln: other, start: now))
        b.sync(vulns: [], settings: settings, now: now)
        XCTAssertEqual(open(b), ["CVE-1": 7, "CVE-9": 3])
    }

    func testClosedAndSnoozedItems() {
        var b = DeadlineBook(), t = TriageBook()
        b.sync(vulns: [vuln("CVE-1", score: 9.8), vuln("CVE-2", score: 9.8)], settings: settings, now: now)
        t.set("cve|CVE-1", .fixed, now: now)
        t.set("cve|CVE-2", .snoozed, days: 7, now: now)
        XCTAssertTrue(open(b, triage: t).isEmpty)
        XCTAssertEqual(open(b, triage: t, at: day(9)), ["CVE-2": -2])
        // Closed items are dropped after half a year, open ones never.
        b.prune(triage: t, now: day(200))
        XCTAssertEqual(Array(b.records.keys), ["cve|CVE-2"])
    }

    func testGroupsByProductAndPackage() {
        var b = DeadlineBook()
        settings.products = [ProductWatch(vendor: "Microsoft", product: "Windows", version: "10.0")]
        b.sync(vulns: [vuln("CVE-1", score: 7.5), vuln("CVE-2", score: 9.8), vuln("CVE-3", score: 9.1)], settings: settings, now: now)
        b.sync(findings: [finding("CVE-2024-1", score: 8)], complete: true, kevDue: { _ in nil }, settings: settings, now: now)
        b.setCustom(day(1), for: DeadlineRecord(vuln: vuln("CVE-9", score: 5, product: "Other"), start: now))
        let g = DeadlineGroup.make(b.open(triage: .init(), settings: settings, now: now))
        XCTAssertEqual(g.map(\.name), ["CVE-9", "Microsoft · Windows", "django"])
        XCTAssertEqual(g[1].items.map(\.record.displayID), ["CVE-2", "CVE-3", "CVE-1"])
        XCTAssertEqual(g[1].first.daysLeft, 7)
        XCTAssertEqual(g[1].maxScore, 9.8)
    }

    func testNotices() {
        var b = DeadlineBook()
        b.sync(vulns: [vuln("CVE-1", score: 9.8), vuln("CVE-2", score: 7.5)], settings: settings, now: now)
        // Due on day 7: a notice on day 6 and one on day 8, at 9:00. Day 30 is beyond the planning window.
        let n = b.notices(triage: .init(), settings: settings, now: now)
        func at9(_ d: Int) -> Date { cal.date(bySettingHour: 9, minute: 0, second: 0, of: day(d))! }
        XCTAssertEqual(n, [.init(date: at9(6), dueTomorrow: ["Microsoft · Windows"], passed: []), .init(date: at9(8), dueTomorrow: [], passed: ["Microsoft · Windows"])])
        // Found at noon with CISA's date on the next day: the reminder for the day before is missed, so it comes that morning.
        var late = DeadlineBook()
        late.sync(vulns: [vuln("CVE-3", score: nil, kevDue: "2026-12-11")], settings: settings, now: now)
        XCTAssertEqual(late.notices(triage: .init(), settings: settings, now: now).map(\.dueToday), [["Microsoft · Windows"], []])
        settings.notifyDeadlines = false
        XCTAssertTrue(b.notices(triage: .init(), settings: settings, now: now).isEmpty)
    }

    func testMergeAndCoding() throws {
        var mine = DeadlineBook(), theirs = DeadlineBook()
        theirs.sync(vulns: [vuln("CVE-1", score: 9.8), vuln("CVE-2", score: 9.8)], settings: settings, now: now)
        theirs.setCustom(day(20), for: theirs.records["cve|CVE-1"]!)
        mine.sync(vulns: [vuln("CVE-1", score: 9.8, daysAgo: 0)], settings: settings, now: day(5))
        mine.merge(theirs)
        XCTAssertEqual(open(mine), ["CVE-1": 20, "CVE-2": 7])
        XCTAssertEqual(mine.records["cve|CVE-1"]?.start, now)
        let b = VigilBackup(created: now, settings: settings, triage: .init(), notes: .init(), deadlines: mine)
        XCTAssertEqual(try VigilBackup.read(b.data()).deadlines, mine)
        // Settings saved before deadlines existed get the defaults.
        let old = try JSONDecoder().decode(AlertSettings.self, from: Data("{}".utf8))
        XCTAssertEqual([old.deadlineCritical, old.deadlineHigh, old.deadlineMedium], [7, 30, 0])
    }
}
