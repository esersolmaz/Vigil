import XCTest
@testable import Vigil

final class CPESearchTests: XCTestCase {
    private func json(_ names: [(String, String, Bool)]) -> Data {
        let items = names.map { name, title, deprecated in
            #"{"cpe":{"cpeName":"\#(name)","deprecated":\#(deprecated),"titles":[{"title":"\#(title)","lang":"en"}]}}"#
        }
        return Data(#"{"resultsPerPage":\#(names.count),"totalResults":\#(names.count),"products":[\#(items.joined(separator: ","))]}"#.utf8)
    }

    func testGroupsVersionsByProductMostFirst() throws {
        let data = json([
            ("cpe:2.3:o:fortinet:fortios_ips_engine:5.0:*:*:*:*:*:*:*", "Fortinet FortiOS IPS Engine 5.0", false),
            ("cpe:2.3:o:fortinet:fortios:7.0.1:*:*:*:*:*:*:*", "Fortinet FortiOS 7.0.1", false),
            ("cpe:2.3:o:fortinet:fortios:7.0.2:*:*:*:*:*:*:*", "Fortinet FortiOS 7.0.2", false),
            ("cpe:2.3:o:fortinet:fortios:6.4.0:*:*:*:*:*:*:*", "Fortinet FortiOS 6.4.0", true),
            ("cpe:2.3:h:fortinet:fortigate-60e:-:*:*:*:*:*:*:*", "Fortinet FortiGate-60E", false),
        ])
        let products = try CPESearch.group(data)
        XCTAssertEqual(products.map(\.product), ["fortios", "fortios ips engine", "fortigate-60e"])
        XCTAssertEqual(products[0].count, 2, "deprecated names are skipped")
        XCTAssertEqual(products[0].productTitle, "FortiOS")
        XCTAssertEqual(products[0].vendorTitle, "Fortinet")
        XCTAssertEqual(products[0].part, .os)
        XCTAssertEqual(products[1].productTitle, "FortiOS IPS Engine")
        XCTAssertEqual(products[2].part, .hardware)
        XCTAssertEqual(products[2].productTitle, "FortiGate-60E")
    }

    func testUnderscoresBecomeWordsAndMatchWatches() throws {
        let data = json([("cpe:2.3:a:microsoft:internet_explorer:11:*:*:*:*:*:*:*", "Microsoft Internet Explorer 11", false)])
        let p = try XCTUnwrap(CPESearch.group(data).first)
        XCTAssertEqual(p.vendor, "microsoft")
        XCTAssertEqual(p.product, "internet explorer")
        XCTAssertEqual(p.productTitle, "Internet Explorer")
        // A watch made from it matches the CPE-derived product of an NVD record and the KEV spelling.
        let watch = ProductWatch(vendor: p.vendor, product: p.product)
        XCTAssertTrue(watch.matches(ProductRef(vendor: "microsoft", product: "internet explorer")))
        XCTAssertTrue(watch.matches(ProductRef(vendor: "Microsoft", product: "Internet Explorer")))
    }

    func testSpellingFallbacks() {
        XCTAssertEqual(CPESearch.spelled("windows 11 22h2", in: "Microsoft Windows 11 22H2 10.0.22621"), "Windows 11 22H2")
        XCTAssertEqual(CPESearch.spelled("node.js", in: "Node.js Node.js 20.1.0"), "Node.js")
        XCTAssertEqual(CPESearch.spelled("http server", in: "Apache HTTP-Server 2.4"), "HTTP-Server")
        XCTAssertEqual(CPESearch.spelled("c++ builder", in: "Something else"), "C++ builder")
        XCTAssertEqual(CPESearch.unescape(#"foo\!bar_baz"#), "foo!bar baz")
    }

    func testQueryIsFoldedToASCII() {
        XCTAssertEqual(CPESearch.normalizedQuery("  FortIOS  "), "fortios")
        XCTAssertEqual(CPESearch.normalizedQuery("fortıos"), "fortios")
        XCTAssertEqual(CPESearch.normalizedQuery("İOS   Şifre ğüçö"), "ios sifre guco")
    }

    func testRealResponses() throws {
        guard let dir = ProcessInfo.processInfo.environment["VIGIL_CPE_FIXTURES"] else { throw XCTSkip("no fixtures") }
        for file in try FileManager.default.contentsOfDirectory(atPath: dir).sorted() where file.hasSuffix(".json") {
            let products = try CPESearch.group(Data(contentsOf: URL(fileURLWithPath: dir).appendingPathComponent(file)))
            print("cpe \(file): \(products.count) products, top \(products.prefix(4).map { "\($0.vendorTitle) \($0.productTitle) (\($0.count))" })")
            XCTAssertFalse(products.isEmpty)
        }
    }
}
