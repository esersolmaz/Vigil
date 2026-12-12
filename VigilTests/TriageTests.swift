import XCTest
@testable import Vigil

final class TriageTests: XCTestCase {
    private let now = Date(timeIntervalSince1970: 1_800_000_000)

    func testFixedAndNotAffectedStayClosedUntilReopened() {
        var book = TriageBook()
        book.set("cve|CVE-1", .fixed, now: now)
        book.set("cve|CVE-2", .notAffected, now: now)
        XCTAssertTrue(book.isClosed("cve|CVE-1", now: now.addingTimeInterval(200 * 86_400)))
        XCTAssertEqual(book.entry("cve|CVE-2", now: now)?.state, .notAffected)
        XCTAssertFalse(book.isClosed("cve|CVE-3", now: now))

        book.reopen("cve|CVE-1")
        XCTAssertFalse(book.isClosed("cve|CVE-1", now: now))
    }

    func testSnoozeReopensAfterItsPeriod() {
        var book = TriageBook()
        book.set("inv|CVE-9", .snoozed, days: 7, now: now)
        XCTAssertTrue(book.isClosed("inv|CVE-9", now: now.addingTimeInterval(6 * 86_400)))
        XCTAssertFalse(book.isClosed("inv|CVE-9", now: now.addingTimeInterval(7 * 86_400 + 1)))

        book.set("inv|CVE-10", .snoozed, days: 30, now: now)
        XCTAssertEqual(book.entry("inv|CVE-10", now: now)?.until, now.addingTimeInterval(30 * 86_400))
    }

    func testPruneDropsExpiredSnoozesAndOldDecisions() {
        var book = TriageBook()
        book.set("a", .snoozed, days: 7, now: now)
        book.set("b", .fixed, now: now.addingTimeInterval(-400 * 86_400))
        book.set("c", .fixed, now: now)
        book.prune(now: now.addingTimeInterval(8 * 86_400))
        XCTAssertNil(book.entry("a", now: now))
        XCTAssertNil(book.entry("b", now: now))
        XCTAssertNotNil(book.entry("c", now: now))
    }

    func testBookRoundTripsThroughJSON() throws {
        var book = TriageBook()
        book.set("cve|CVE-1", .snoozed, days: 7, now: now)
        let decoded = try JSONDecoder().decode(TriageBook.self, from: JSONEncoder().encode(book))
        XCTAssertEqual(decoded, book)
    }

    func testFindingKeyPrefersCVEThenSmallestID() {
        let pkg = InventoryStore.AffectedPackage(package: InventoryPackage(ecosystem: .npm, name: "x", version: "1.0.0"), sources: ["s"], fixed: nil)
        let withCVE = InventoryStore.Finding(
            advisory: OSVAdvisory(id: "GHSA-b", modified: "", aliases: ["CVE-2024-1"], summary: "", details: "", affected: []),
            otherIDs: ["PYSEC-1"], packages: [pkg])
        XCTAssertEqual(TriageBook.key(withCVE), "inv|CVE-2024-1")

        let noCVE = InventoryStore.Finding(
            advisory: OSVAdvisory(id: "GHSA-z", modified: "", aliases: [], summary: "", details: "", affected: []),
            otherIDs: ["GHSA-a"], packages: [pkg])
        XCTAssertEqual(TriageBook.key(noCVE), "inv|GHSA-a", "the key must not depend on which advisory is primary")
    }
}
