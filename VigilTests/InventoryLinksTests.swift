import XCTest
@testable import Vigil

final class InventoryLinksTests: XCTestCase {
    private let packages = [
        InventoryPackage(ecosystem: .pypi, name: "Django", version: "4.2.10"),
        InventoryPackage(ecosystem: .pypi, name: "django", version: "5.0.2"),
        InventoryPackage(ecosystem: .npm, name: "lodash", version: "4.17.21"),
        InventoryPackage(ecosystem: .npm, name: "Lodash", version: "1.0.0"),
        InventoryPackage(ecosystem: .pypi, name: "zope.interface", version: "6.1"),
    ]

    func testMatchingAndVersions() {
        let django = InventoryLink(ecosystem: .pypi, name: "django")
        XCTAssertEqual(django.versions(in: packages), ["4.2.10", "5.0.2"])
        XCTAssertEqual(InventoryLink(ecosystem: .pypi, name: "zope-interface").versions(in: packages), ["6.1"])
        // npm names are case-sensitive.
        XCTAssertEqual(InventoryLink(ecosystem: .npm, name: "lodash").versions(in: packages), ["4.17.21"])
        XCTAssertTrue(InventoryLink(ecosystem: .npm, name: "django").versions(in: packages).isEmpty)
    }

    func testApplyInventoryFollowsAndKeepsMissing() {
        var s = AlertSettings()
        s.products = [
            ProductWatch(vendor: "Django Project", product: "Django", version: "3.2", link: InventoryLink(ecosystem: .pypi, name: "Django")),
            ProductWatch(vendor: "OpenSSL", product: "OpenSSL", version: "3.0.13", link: InventoryLink(ecosystem: .npm, name: "gone")),
            ProductWatch(vendor: "Fortinet", product: "FortiOS", version: "7.2.5"),
        ]
        XCTAssertTrue(s.applyInventory(packages))
        XCTAssertEqual(s.products.map(\.version), ["4.2.10, 5.0.2", "3.0.13", "7.2.5"])
        XCTAssertFalse(s.applyInventory(packages))
        XCTAssertEqual(s.products[0].label, "Django Project · Django 4.2.10, 5.0.2")
    }

    func testTrackAddsOrLinks() {
        var s = AlertSettings()
        s.products = [ProductWatch(vendor: "Django Project", product: "Django")]
        // "djangoproject" and "Django Project" are the same key: the existing watch is linked.
        let django = CPEProduct(vendor: "djangoproject", product: "django", part: .application,
                                vendorTitle: "Djangoproject", productTitle: "Django", count: 400)
        s.track(django, package: packages[0], packages: packages)
        XCTAssertEqual(s.products.count, 1)
        XCTAssertEqual(s.products[0].link, InventoryLink(ecosystem: .pypi, name: "Django"))
        XCTAssertEqual(s.products[0].version, "4.2.10, 5.0.2")
        XCTAssertEqual(s.watch(following: packages[1])?.product, "Django")

        let lodash = CPEProduct(vendor: "lodash", product: "lodash", part: .application,
                                vendorTitle: "Lodash", productTitle: "Lodash", count: 50)
        s.track(lodash, package: packages[2], packages: packages)
        XCTAssertEqual(s.products.count, 2)
        XCTAssertEqual(s.products[1].label, "Lodash · Lodash 4.17.21")
    }

    func testMultipleVersionsVerdict() {
        var v = Vuln(id: "CVE-2026-2", title: "t", summary: "")
        v.products = [ProductRef(vendor: "djangoproject", product: "django", ranges: [VersionRange(start: "5.0", end: "5.0.3")])]
        var w = ProductWatch(vendor: "djangoproject", product: "django", version: "4.2.10, 5.0.2")
        XCTAssertEqual(w.versionList, ["4.2.10", "5.0.2"])
        XCTAssertEqual(w.verdict(for: v), .affected)
        w.version = "4.2.10; 5.0.4"
        XCTAssertEqual(w.verdict(for: v), .notAffected)
        w.version = " , "
        XCTAssertEqual(w.verdict(for: v), .unknown)
        XCTAssertNil(w.trimmedVersion)
    }

    func testSearchTerms() {
        func term(_ e: Ecosystem, _ n: String) -> String { PackageSearch.term(for: InventoryPackage(ecosystem: e, name: n, version: "1")) }
        XCTAssertEqual(term(.maven, "org.apache.logging.log4j:log4j-core"), "log4j core")
        XCTAssertEqual(term(.npm, "@angular/core"), "core")
        XCTAssertEqual(term(.npm, "express"), "express")
        XCTAssertEqual(term(.go, "github.com/gin-gonic/gin"), "gin")
        XCTAssertEqual(term(.go, "github.com/jackc/pgx/v5"), "pgx")
        XCTAssertEqual(term(.swift, "https://github.com/apple/swift-nio.git"), "swift nio")
        XCTAssertEqual(term(.packagist, "laravel/framework"), "framework")
        XCTAssertEqual(term(.pypi, "python_multipart"), "python multipart")
    }

    func testOldWatchesDecode() throws {
        let old = Data(#"{"vendor":"Apple","product":"iOS","version":"18.1"}"#.utf8)
        let w = try JSONDecoder().decode(ProductWatch.self, from: old)
        XCTAssertNil(w.link)
        XCTAssertEqual(w.version, "18.1")
    }
}
