import XCTest
@testable import Vigil

@MainActor
final class SavedSearchTests: XCTestCase {
    private let now = Date(timeIntervalSince1970: 1_800_000_000)

    private func vuln(_ id: String, _ title: String, score: Double?, daysAgo: Double, kev: Bool = false,
                      products: [ProductRef] = []) -> Vuln {
        var v = Vuln(id: id, title: title, summary: "", score: score,
                     published: now.addingTimeInterval(-daysAgo * 86_400), products: products)
        v.inKEV = kev
        if kev { v.kevDateAdded = v.published }
        return v
    }

    private var items: [Vuln] {
        [vuln("CVE-2026-1", "Heap overflow in SSL VPN", score: 9.8, daysAgo: 1.5, kev: true,
              products: [ProductRef(vendor: "Fortinet", product: "FortiOS")]),
         vuln("CVE-2026-2", "XSS in admin page", score: 5.4, daysAgo: 2,
              products: [ProductRef(vendor: "Fortinet", product: "FortiManager")]),
         vuln("CVE-2026-3", "Path traversal in VPN portal", score: 7.5, daysAgo: 10,
              products: [ProductRef(vendor: "Ivanti", product: "Connect Secure")]),
         vuln("CVE-2026-4", "Old Fortinet bug", score: 8.1, daysAgo: 20)]
    }

    private func select(_ s: SavedSearch) -> [String] {
        s.select(items, settings: AlertSettings(), exploits: ExploitIndex.shared, now: now).map(\.id)
    }

    func testQueryWordsMustAllMatch() {
        XCTAssertEqual(select(SavedSearch(name: "f", query: "fortinet")), ["CVE-2026-1", "CVE-2026-2", "CVE-2026-4"])
        XCTAssertEqual(select(SavedSearch(name: "f", query: "fortinet vpn")), ["CVE-2026-1"])
        // Product names count; case and accents are ignored.
        XCTAssertEqual(select(SavedSearch(name: "f", query: "CONNECT secure")), ["CVE-2026-3"])
        XCTAssertEqual(select(SavedSearch(name: "f", query: "  ")).count, 4)
        XCTAssertEqual(select(SavedSearch(name: "f", query: "İvantı")), ["CVE-2026-3"])
        XCTAssertEqual(select(SavedSearch(name: "f", query: "FORTİOS")), ["CVE-2026-1"])
    }

    func testScorePeriodAndFilter() {
        XCTAssertEqual(select(SavedSearch(name: "f", query: "fortinet", minScore: 7)), ["CVE-2026-1", "CVE-2026-4"])
        XCTAssertEqual(select(SavedSearch(name: "f", query: "fortinet", period: .week)), ["CVE-2026-1", "CVE-2026-2"])
        XCTAssertEqual(select(SavedSearch(name: "f", minScore: 7, period: .month)), ["CVE-2026-1", "CVE-2026-3", "CVE-2026-4"])
        XCTAssertEqual(select(SavedSearch(name: "f", filter: .kev, query: "vpn")), ["CVE-2026-1"])
        XCTAssertEqual(select(SavedSearch(name: "f", minScore: 9, period: .day)), [])
    }

    func testSummary() {
        let s = SavedSearch(name: "x", filter: .kev, query: " fortinet ", minScore: 7, period: .week)
        XCTAssertEqual(s.summary, "KEV · “fortinet” · CVSS 7+ · \(SavedSearch.Period.week.title)")
    }

    func testCodableAndBackup() throws {
        let s = SavedSearch(name: "Fortinet KEV", filter: .kev, query: "fortinet", minScore: 9, period: .month, notify: true)
        let back = try JSONDecoder().decode(SavedSearch.self, from: JSONEncoder().encode(s))
        XCTAssertEqual(back, s)
        let json = try String(decoding: JSONEncoder().encode(s), as: UTF8.self)
        XCTAssertTrue(json.contains("\"filter\":\"kev\""))
        XCTAssertTrue(json.contains("\"period\":30"))

        let b = VigilBackup(created: now, settings: AlertSettings(), triage: TriageBook(), notes: NoteBook(), savedSearches: [s])
        XCTAssertEqual(try VigilBackup.read(b.data()).savedSearches, [s])
        // Backups made before saved searches existed still read.
        let old = #"{"format":"vigil-backup","version":1,"created":"2027-01-15T08:00:00Z","settings":{},"triage":{"entries":{}},"notes":{"notes":{}}}"#
        XCTAssertNil(try VigilBackup.read(Data(old.utf8)).savedSearches)
    }
}
