import XCTest
@testable import Vigil

final class DigestTests: XCTestCase {
    private var cal: Calendar = {
        var c = Calendar(identifier: .gregorian)
        c.timeZone = TimeZone(identifier: "Europe/Istanbul")!
        return c
    }()

    private func date(_ d: Int, _ h: Int, _ m: Int = 0) -> Date {
        cal.date(from: DateComponents(year: 2026, month: 12, day: d, hour: h, minute: m))!
    }

    func testDigestTimes() {
        XCTAssertEqual(DigestQueue.nextDigest(after: date(13, 7, 59), hour: 8, calendar: cal), date(13, 8))
        XCTAssertEqual(DigestQueue.nextDigest(after: date(13, 8), hour: 8, calendar: cal), date(14, 8))
        XCTAssertEqual(DigestQueue.lastDigest(before: date(13, 7), hour: 8, calendar: cal), date(12, 8))
        XCTAssertEqual(DigestQueue.lastDigest(before: date(13, 8, 1), hour: 8, calendar: cal), date(13, 8))
    }

    func testQueueDropsDeliveredAndDeduplicates() {
        var q = DigestQueue()
        q.add([.init(id: "CVE-1", title: "a", kind: .vuln, score: 5, added: date(12, 20)),
               .init(id: "CVE-2", title: "b", kind: .vuln, score: 8, added: date(13, 7, 30))])
        q.add([.init(id: "CVE-2", title: "b", kind: .vuln, score: 8, added: date(13, 7, 45))])
        XCTAssertEqual(q.items.count, 2, "an id is queued once")
        XCTAssertEqual(q.sorted.first?.id, "CVE-2", "highest score first")

        q.dropDelivered(now: date(13, 7, 50), hour: 8, calendar: cal)
        XCTAssertEqual(q.items.count, 2, "nothing delivered before 08:00")
        q.dropDelivered(now: date(13, 9), hour: 8, calendar: cal)
        XCTAssertTrue(q.items.isEmpty, "both went out in the 08:00 digest")
    }

    func testDigestContent() {
        var q = DigestQueue()
        XCTAssertNil(Digest.content(for: q))
        q.add([.init(id: "CVE-1", title: "a", kind: .vuln, score: 6.5, added: Date()),
               .init(id: "GHSA-x", title: "b", kind: .advisory, score: nil, added: Date())])
        let c = Digest.content(for: q)!
        XCTAssertTrue(c.body.contains("CVE-1 (6.5)"))
        XCTAssertTrue(c.body.contains("GHSA-x"))
        XCTAssertEqual(c.threadIdentifier, "digest")
    }

    func testUrgencySplit() {
        let v = Vuln(id: "CVE-1", title: "t", summary: "", vendor: "a", product: "b")
        XCTAssertTrue(Notifier.isUrgent(PendingAlert(vuln: v, reasons: [.kev], products: [])))
        XCTAssertTrue(Notifier.isUrgent(PendingAlert(vuln: v, reasons: [.product, .critical], products: [])))
        XCTAssertFalse(Notifier.isUrgent(PendingAlert(vuln: v, reasons: [.product], products: [])))
        XCTAssertFalse(Notifier.isUrgent(PendingAlert(vuln: v, reasons: [.keyword], products: [])))
    }

    func testOldSettingsDecodeWithDigestOff() throws {
        let s = try JSONDecoder().decode(AlertSettings.self, from: Data(#"{"notifyKEV":true,"products":[]}"#.utf8))
        XCTAssertFalse(s.digestEnabled)
        XCTAssertEqual(s.digestHour, 8)
    }

    func testWidgetSnapshotRoundTrip() throws {
        let enc = JSONEncoder(); enc.dateEncodingStrategy = .iso8601
        let dec = JSONDecoder(); dec.dateDecodingStrategy = .iso8601
        var s = WidgetSnapshot.preview
        s.updated = Date(timeIntervalSince1970: 1_800_000_000)
        XCTAssertEqual(try dec.decode(WidgetSnapshot.self, from: enc.encode(s)), s)
        XCTAssertEqual(s.openTotal, 5)
    }
}
