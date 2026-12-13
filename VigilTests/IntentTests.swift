import XCTest
import AppIntents
@testable import Vigil

@MainActor
final class IntentTests: XCTestCase {
    private func vuln(_ id: String, score: Double? = nil, kev: Bool = false, published: Date = Date()) -> Vuln {
        var v = Vuln(id: id, title: "Title \(id)", summary: "", vendor: "Acme", product: "Widget")
        v.score = score
        v.inKEV = kev
        v.published = published
        if kev { v.kevDateAdded = published }
        return v
    }

    func testListKindsMapToFeedFilters() {
        XCTAssertEqual(VulnListKind.alerts.filter, .alerts)
        XCTAssertEqual(VulnListKind.kev.filter, .kev)
        XCTAssertEqual(VulnListKind.products.filter, .products)
        XCTAssertEqual(VulnListKind.exploit.filter, .exploit)
        XCTAssertEqual(VulnListKind.critical.filter, .critical)
        XCTAssertEqual(Set(VulnListKind.allCases.map(\.rawValue)).count, VulnListKind.allCases.count)
    }

    func testFeedFilterSelectsByWindowAndKind() {
        let now = Date()
        let old = now.addingTimeInterval(-40 * 86_400)
        let items = [vuln("CVE-A", score: 9.8), vuln("CVE-B", kev: true), vuln("CVE-C", score: 3, published: old)]
        let settings = AlertSettings()
        XCTAssertEqual(FeedFilter.kev.select(items, settings: settings, exploits: .shared, now: now).map(\.id), ["CVE-B"])
        XCTAssertEqual(FeedFilter.critical.select(items, settings: settings, exploits: .shared, now: now).map(\.id), ["CVE-A"])
        XCTAssertFalse(FeedFilter.all.select(items, settings: settings, exploits: .shared, now: now).map(\.id).contains("CVE-C"))
    }

    func testSummarySentences() {
        let none = IntentData.summary(.kev, count: 0, days: 7, top: nil)
        XCTAssertTrue(none.contains("7"))
        let some = IntentData.summary(.alerts, count: 3, days: 2, top: vuln("CVE-2026-9", score: 9))
        XCTAssertTrue(some.contains("3"))
        XCTAssertTrue(some.contains("CVE-2026-9"))
        XCTAssertTrue(some.contains("Title CVE-2026-9"))
    }

    func testEntityCarriesFlagsAndLink() {
        let e = VulnEntity(vuln("CVE-2026-1234", score: 8.1, kev: true), exploit: true)
        XCTAssertEqual(e.id, "CVE-2026-1234")
        XCTAssertEqual(e.score, 8.1)
        XCTAssertTrue(e.inKEV)
        XCTAssertTrue(e.hasExploit)
        XCTAssertEqual(e.product, "Acme Widget")
        XCTAssertEqual(e.url.absoluteString, "https://nvd.nist.gov/vuln/detail/CVE-2026-1234")
    }

    func testShortcutPhrasesAllNameTheApp() {
        let shortcuts = VigilShortcuts.appShortcuts
        XCTAssertEqual(shortcuts.count, 5)
        XCTAssertLessThanOrEqual(shortcuts.count, 10, "iOS allows at most 10 App Shortcuts")
    }
}
