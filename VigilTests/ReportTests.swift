import XCTest
import PDFKit
@testable import Vigil

@MainActor
final class ReportTests: XCTestCase {
    private func vuln(_ id: String, score: Double? = nil, epss: Double? = nil, kev: Bool = false, exploit: Bool = false) -> ReportData.VulnRow {
        .init(id: id, title: "Title \(id)", score: score, epss: epss, kev: kev, exploit: exploit, product: "Acme Widget", reasons: "KEV", triage: nil)
    }

    private func finding(_ id: String, score: Double? = nil, severity: String? = nil, kev: Bool = false) -> ReportData.FindingRow {
        .init(id: id, title: "Advisory \(id)", score: score, severity: severity, package: "pkg 1.0", fixed: "1.1", kev: kev, exploit: false, triage: nil)
    }

    private func data(alerts: Int = 3, findings: Int = 2, options: ReportData.Options = .init()) -> ReportData {
        ReportData(
            generated: Date(timeIntervalSince1970: 1_797_000_000), options: options, level: .attention,
            headline: "3 alerts to review", detail: "Details", installedIOS: "27.0", pendingIOS: nil,
            counters: [.init(label: "Alerts", value: "3"), .init(label: "KEV", value: "1")],
            products: [.init(label: "Microsoft · Windows", count: 2, maxScore: 8.1, kev: 1)],
            alerts: (0..<alerts).map { vuln("CVE-2026-\(1000 + $0)", score: 7.5) }, alertsTotal: alerts,
            inventorySources: 1, inventoryPackages: 10, inventoryVulnerable: 2,
            findings: (0..<findings).map { finding("GHSA-\($0)", score: 5) }, findingsTotal: findings,
            vendorRows: [.init(vendor: "Cisco", title: "IOS XE", date: Date(timeIntervalSince1970: 1_796_900_000), severity: Theme.severityNames[2], cves: 1, kev: 0, exploit: 0)],
            triageCounts: ["Fixed": 2])
    }

    func testAlertOrderPutsKEVThenExploitThenScore() {
        let rows = [vuln("a", score: 9.8), vuln("b", score: 5, kev: true), vuln("c", score: 6, exploit: true), vuln("d", score: 9.9, epss: 0.5)]
        XCTAssertEqual(rows.sorted(by: ReportBuilder.alertOrder).map(\.id), ["b", "c", "d", "a"])
    }

    func testFindingOrderUsesSeverityWhenScoreMissing() {
        let names = Theme.severityNames
        let rows = [finding("low", score: 3), finding("crit", severity: names[3]), finding("high", score: 8), finding("kev", score: 2, kev: true)]
        XCTAssertEqual(rows.sorted(by: ReportBuilder.findingOrder).map(\.id), ["kev", "crit", "high", "low"])
    }

    func testOptionsRemoveSections() {
        let all = ReportBlocks.make(data()).count
        var opts = ReportData.Options()
        opts.alerts = false
        opts.inventory = false
        let fewer = ReportBlocks.make(data(options: opts)).count
        // Each section is a title plus its rows (and the inventory's count line).
        XCTAssertEqual(all - fewer, (1 + 3) + (1 + 1 + 2))
    }

    func testRendersPaginatedPDF() throws {
        let small = try XCTUnwrap(PDFDocument(data: ReportPDF.render(data(alerts: 1, findings: 1))))
        XCTAssertEqual(small.pageCount, 1)
        XCTAssertEqual(small.page(at: 0)?.bounds(for: .mediaBox).size, ReportPDF.page)

        let large = try XCTUnwrap(PDFDocument(data: ReportPDF.render(data(alerts: 40, findings: 60))))
        XCTAssertGreaterThan(large.pageCount, 3)
        let text = large.string ?? ""
        XCTAssertTrue(text.contains("CVE-2026-1039"), "last alert is on some page")
        XCTAssertTrue(text.contains("GHSA-59"), "last finding is on some page")
        let last = large.page(at: large.pageCount - 1)?.string ?? ""
        XCTAssertTrue(last.contains("\(large.pageCount)"), "footer shows the page number")
    }

    func testFilenameUsesTheLocalDay() {
        var istanbul = Calendar(identifier: .gregorian)
        istanbul.timeZone = TimeZone(identifier: "Europe/Istanbul")!
        // 18 December 22:30 UTC is already 19 December in Istanbul.
        let date = ISO8601DateFormatter().date(from: "2026-12-18T22:30:00Z")!
        XCTAssertEqual(ReportPDF.filename(date, calendar: istanbul), "Vigil-2026-12-19.pdf")
    }

    func testWritesShareableFile() throws {
        let pdf = ReportPDF.render(data())
        let url = try ReportPDF.write(pdf, generated: Date(timeIntervalSince1970: 1_797_000_000))
        defer { try? FileManager.default.removeItem(at: url) }
        XCTAssertTrue(url.lastPathComponent.hasPrefix("Vigil-"))
        XCTAssertEqual(url.pathExtension, "pdf")
        XCTAssertEqual(try Data(contentsOf: url), pdf)
    }
}
