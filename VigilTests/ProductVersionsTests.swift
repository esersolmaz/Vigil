import XCTest
@testable import Vigil

final class ProductVersionsTests: XCTestCase {
    func testCNAEntries() throws {
        let span = try XCTUnwrap(VersionRange.cna(version: "7.2.0", lessThan: nil, lessThanOrEqual: "7.2.5", status: "affected"))
        XCTAssertTrue(span.contains("7.2.0")); XCTAssertTrue(span.contains("7.2.5")); XCTAssertFalse(span.contains("7.2.6"))
        XCTAssertFalse(span.contains("7.0.9"))

        let below = try XCTUnwrap(VersionRange.cna(version: "0", lessThan: "158.0.8127.107", lessThanOrEqual: nil, status: "affected"))
        XCTAssertNil(below.start)
        XCTAssertTrue(below.contains("158.0.8127.106")); XCTAssertFalse(below.contains("158.0.8127.107"))

        let exact = try XCTUnwrap(VersionRange.cna(version: "3.1.4", lessThan: nil, lessThanOrEqual: nil, status: "affected"))
        XCTAssertTrue(exact.contains("3.1.4")); XCTAssertFalse(exact.contains("3.1.5"))

        let written = try XCTUnwrap(VersionRange.cna(version: "< 2.4.60", lessThan: nil, lessThanOrEqual: nil, status: "affected"))
        XCTAssertTrue(written.contains("2.4.59")); XCTAssertFalse(written.contains("2.4.60"))

        let fixed = try XCTUnwrap(VersionRange.cna(version: "6.1.120", lessThan: nil, lessThanOrEqual: "6.1.*", status: "unaffected"))
        XCTAssertFalse(fixed.affected)
        XCTAssertTrue(fixed.contains("6.1.125")); XCTAssertFalse(fixed.contains("6.1.119")); XCTAssertFalse(fixed.contains("6.2"))

        XCTAssertNil(VersionRange.cna(version: "1da177e4c3f4", lessThan: "5c0b0c676ac2", lessThanOrEqual: nil, status: "affected", versionType: "git"))
        XCTAssertNil(VersionRange.cna(version: "1.0", lessThan: nil, lessThanOrEqual: nil, status: "unknown"))
        XCTAssertEqual(VersionRange.cna(version: "*", lessThan: nil, lessThanOrEqual: nil, status: "affected"), .all)

        // Chrome: version == lessThan means "below".
        let chrome = try XCTUnwrap(VersionRange.cna(version: "158.0.8127.107", lessThan: "158.0.8127.107", lessThanOrEqual: nil, status: "affected"))
        XCTAssertTrue(chrome.contains("143.0.7499.40")); XCTAssertFalse(chrome.contains("158.0.8127.107"))
        XCTAssertEqual(chrome.text, "< 158.0.8127.107")
        // Fortinet: lessThan "7.4.*" covers the whole branch.
        let branch = try XCTUnwrap(VersionRange.cna(version: "7.4.0", lessThan: "7.4.*", lessThanOrEqual: nil, status: "affected"))
        XCTAssertTrue(branch.contains("7.4.0")); XCTAssertTrue(branch.contains("7.4.11")); XCTAssertFalse(branch.contains("7.6.0"))
        XCTAssertEqual(branch.text, "7.4.0 – 7.4.*")
    }

    func testCPEMatches() {
        let open = VersionRange.cpe(criteria: "cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*", startIncluding: nil, startExcluding: nil,
                                    endIncluding: nil, endExcluding: "158.0.8127.107")
        XCTAssertTrue(open.contains("157.0")); XCTAssertFalse(open.contains("158.0.8127.107"))
        let span = VersionRange.cpe(criteria: "cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*", startIncluding: "7.4.0", startExcluding: nil,
                                    endIncluding: "7.4.3", endExcluding: nil)
        XCTAssertTrue(span.contains("7.4.3")); XCTAssertFalse(span.contains("7.2.9")); XCTAssertEqual(span.text, "7.4.0 – 7.4.3")
        let exact = VersionRange.cpe(criteria: "cpe:2.3:o:fortinet:fortios:7.2.5:*:*:*:*:*:*:*", startIncluding: nil, startExcluding: nil,
                                     endIncluding: nil, endExcluding: nil)
        XCTAssertEqual(exact, .exact("7.2.5"))
        XCTAssertEqual(VersionRange.cpe(criteria: "cpe:2.3:a:x:y:-:*:*:*:*:*:*:*", startIncluding: nil, startExcluding: nil,
                                        endIncluding: nil, endExcluding: nil), .all)
    }

    func testComparability() {
        XCTAssertTrue(VersionRange.isVersionLike("v1.2.3"))
        XCTAssertFalse(VersionRange.isVersionLike("DKCMAIN 80-06-95-00/00"))
        XCTAssertFalse(VersionRange.isVersionLike("1da177e4c3f4"))
        XCTAssertTrue(VersionRange.isVersionLike("2024"))
        XCTAssertFalse(VersionRange(end: "DKCMAIN 80-06").isComparable)
    }

    private func vuln(_ refs: [ProductRef]) -> Vuln {
        var v = Vuln(id: "CVE-2026-0001", title: "t", summary: "")
        v.products = refs
        return v
    }

    func testVerdicts() {
        let cna = ProductRef(vendor: "Fortinet", product: "FortiOS", ranges: [
            VersionRange(start: "7.4.0", end: "7.4.3", endInclusive: true),
            VersionRange(start: "7.2.0", end: "7.2.8", endInclusive: true),
        ])
        var w = ProductWatch(vendor: "Fortinet", product: "FortiOS", version: "7.2.5")
        XCTAssertEqual(w.verdict(for: vuln([cna])), .affected)
        w.version = "7.6.1"
        XCTAssertEqual(w.verdict(for: vuln([cna])), .notAffected)
        // A KEV entry without versions keeps it undetermined.
        XCTAssertEqual(w.verdict(for: vuln([cna, ProductRef(vendor: "Fortinet", product: "FortiOS")])), .unknown)
        // One source listing the version is enough.
        let cpe = ProductRef(vendor: "fortinet", product: "fortios", ranges: [.exact("7.6.1")])
        XCTAssertEqual(w.verdict(for: vuln([cna, cpe])), .affected)
        // Uncomparable spans leave it open.
        XCTAssertEqual(w.verdict(for: vuln([ProductRef(vendor: "Fortinet", product: "FortiOS", ranges: [VersionRange(end: "build 7xx")])])), .unknown)
        // Default "affected" with the version listed as unaffected.
        let fixedBranch = ProductRef(vendor: "Linux", product: "Linux", ranges: [
            VersionRange(start: "6.1.120", end: "6.1.*", endInclusive: true, affected: false), .all,
        ])
        XCTAssertEqual(ProductWatch(vendor: "Linux", product: "Linux", version: "6.1.130").verdict(for: vuln([fixedBranch])), .notAffected)
        XCTAssertEqual(ProductWatch(vendor: "Linux", product: "Linux", version: "6.6.1").verdict(for: vuln([fixedBranch])), .affected)
        // No version entered, or another product.
        XCTAssertEqual(ProductWatch(vendor: "Fortinet", product: "FortiOS").verdict(for: vuln([cna])), .unknown)
        XCTAssertNil(ProductWatch(vendor: "Fortinet", product: "FortiProxy", version: "7.2.5").verdict(for: vuln([cna])))
    }

    func testMatchedProductsDropsUnaffectedVersions() {
        var s = AlertSettings()
        s.products = [ProductWatch(vendor: "Fortinet", product: "FortiOS", version: "7.6.1"), ProductWatch(vendor: "Fortinet", product: nil)]
        let v = vuln([ProductRef(vendor: "Fortinet", product: "FortiOS", ranges: [VersionRange(start: "7.2.0", end: "7.2.8")])])
        XCTAssertEqual(s.matchedProducts(for: v).map(\.id), ["fortinet/*"])
        s.products.removeLast()
        XCTAssertTrue(s.matchedProducts(for: v).isEmpty)
        XCTAssertFalse(s.reasons(for: v).contains(.product))
    }

    func testLabelsAndOldSettings() throws {
        XCTAssertEqual(ProductWatch(vendor: "Fortinet", product: "FortiOS", version: " 7.2.5 ").label, "Fortinet · FortiOS 7.2.5")
        XCTAssertNil(ProductWatch(vendor: "Fortinet", product: nil, version: "7").trimmedVersion)
        let old = Data(#"{"products":[{"vendor":"Apple","product":"iOS"}]}"#.utf8)
        let s = try JSONDecoder().decode(AlertSettings.self, from: old)
        XCTAssertEqual(s.products.first?.version, nil)
        XCTAssertEqual(s.products.first?.id, "apple/ios")
    }

    func testNVDRecordMergesSources() throws {
        let json = #"""
        {"resultsPerPage":1,"startIndex":0,"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2026-1","published":"2026-12-10T10:00:00.000","descriptions":[{"lang":"en","value":"x"}],
        "affected":[{"affectedData":[{"vendor":"Fortinet","product":"FortiOS","defaultStatus":"unaffected","versions":[
          {"version":"7.4.0","lessThanOrEqual":"7.4.3","status":"affected","versionType":"semver"}]}]}],
        "configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*","versionStartIncluding":"7.2.0","versionEndExcluding":"7.2.9"}]}]}]}}]}
        """#
        let resp = try JSONDecoder().decode(FeedService.NVDResponse.self, from: Data(json.utf8))
        let v = try XCTUnwrap(FeedService.map(resp.vulnerabilities[0]))
        XCTAssertEqual(v.products?.count, 1)
        XCTAssertEqual(v.products?.first?.ranges?.count, 2)
        XCTAssertEqual(ProductWatch(vendor: "Fortinet", product: "FortiOS", version: "7.2.5").verdict(for: v), .affected)
        XCTAssertEqual(ProductWatch(vendor: "Fortinet", product: "FortiOS", version: "7.6.0").verdict(for: v), .notAffected)
    }

    func testRealNVDPage() throws {
        guard let path = ProcessInfo.processInfo.environment["VIGIL_NVD_FIXTURE"] else { throw XCTSkip("no fixture") }
        let resp = try JSONDecoder().decode(FeedService.NVDResponse.self, from: Data(contentsOf: URL(fileURLWithPath: path)))
        let vulns = resp.vulnerabilities.compactMap(FeedService.map)
        let refs = vulns.flatMap { $0.products ?? [] }
        let withRanges = refs.filter { $0.ranges != nil }
        let comparable = withRanges.filter { $0.ranges!.allSatisfy(\.isComparable) }
        print("nvd: \(vulns.count) CVEs, \(refs.count) products, \(withRanges.count) with versions, \(comparable.count) fully comparable")
        for name in ["chrome", "fortios", "linux kernel", "windows"] {
            if let r = refs.first(where: { $0.product.lowercased().contains(name) && $0.ranges != nil }) {
                print("nvd \(r.vendor) \(r.product): \(r.ranges!.prefix(4).map(\.text))")
            }
        }
        XCTAssertGreaterThan(withRanges.count, refs.count / 2)
    }
}
