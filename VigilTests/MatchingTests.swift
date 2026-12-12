import XCTest
@testable import Vigil

final class ProductMatchingTests: XCTestCase {
    func ref(_ v: String, _ p: String) -> ProductRef { ProductRef(vendor: v, product: p) }

    func testIOSMatchesCNAAndCPENames() {
        let w = ProductWatch(vendor: "Apple", product: "iOS")
        XCTAssertTrue(w.matches(ref("Apple", "iOS and iPadOS")))
        XCTAssertTrue(w.matches(ref("apple", "iphone os")))          // NVD CPE: apple:iphone_os
        XCTAssertFalse(w.matches(ref("Apple", "macOS")))
        XCTAssertFalse(w.matches(ref("Apple", "visionOS")))
        XCTAssertFalse(w.matches(ref("Acme", "iOS SDK")))             // farklı üretici
    }

    func testWindowsCoversVersionsButNotOtherVendors() {
        let w = ProductWatch(vendor: "Microsoft", product: "Windows")
        XCTAssertTrue(w.matches(ref("Microsoft", "Windows 11 Version 24H2")))
        XCTAssertTrue(w.matches(ref("Microsoft", "Windows Server 2025")))
        XCTAssertFalse(w.matches(ref("Microsoft", "Office")))
        XCTAssertFalse(w.matches(ref("Goat Studio", "Goat Simulator for Windows")))
    }

    func testVendorNormalizationAndWholeVendor() {
        let w = ProductWatch(vendor: "Red Hat", product: nil)
        XCTAssertTrue(w.matches(ref("red hat", "enterprise linux")))   // CPE: red_hat
        XCTAssertTrue(w.matches(ref("redhat", "openshift")))
        XCTAssertFalse(w.matches(ref("Fedora", "Linux")))
    }

    func testProductRuleUsesKEVVendorFields() {
        var v = Vuln(id: "CVE-2026-0001", title: "t", summary: "s", vendor: "Apple", product: "Multiple Products")
        v.inKEV = true
        var s = AlertSettings()
        s.products = [ProductWatch(vendor: "Apple", product: nil)]
        XCTAssertEqual(s.matchedProducts(for: v).count, 1)
        XCTAssertTrue(s.reasons(for: v).contains(.product))
    }
}

final class AlertRuleTests: XCTestCase {
    func vuln(score: Double?, epss: Double?) -> Vuln {
        var v = Vuln(id: "CVE-2026-0002", title: "t", summary: "s")
        v.score = score; v.epss = epss
        return v
    }

    func testCriticalNeedsEPSSWhenEnabled() {
        var s = AlertSettings()
        s.products = []
        XCTAssertFalse(s.reasons(for: vuln(score: 9.8, epss: nil)).contains(.critical), "EPSS yokken beklet")
        XCTAssertFalse(s.reasons(for: vuln(score: 9.8, epss: 0.02)).contains(.critical))
        XCTAssertTrue(s.reasons(for: vuln(score: 9.8, epss: 0.25)).contains(.critical))
        XCTAssertFalse(s.reasons(for: vuln(score: 8.9, epss: 0.9)).contains(.critical))
        s.epssEnabled = false
        XCTAssertTrue(s.reasons(for: vuln(score: 9.8, epss: nil)).contains(.critical))
    }

    func testOldSettingsMigrateKeepingKeywordsButDisablingTextSearch() throws {
        let old = #"{"notifyKEV":false,"notifyCritical":true,"notifyKeywords":true,"criticalThreshold":9.5,"keywords":["Fortinet"]}"#
        let s = try JSONDecoder().decode(AlertSettings.self, from: Data(old.utf8))
        XCTAssertFalse(s.notifyKEV)
        XCTAssertEqual(s.criticalThreshold, 9.5)
        XCTAssertEqual(s.keywords, ["Fortinet"])
        XCTAssertFalse(s.notifyKeywords)
        XCTAssertFalse(s.products.isEmpty)
        XCTAssertTrue(s.epssEnabled)
    }

    func testNewSettingsRoundTrip() throws {
        var s = AlertSettings()
        s.notifyKeywords = true
        s.products = [ProductWatch(vendor: "Fortinet", product: nil)]
        let back = try JSONDecoder().decode(AlertSettings.self, from: JSONEncoder().encode(s))
        XCTAssertEqual(back, s)
    }
}

final class AppleTests: XCTestCase {
    let html = """
    <table><tr><th>Name</th><th>Available for</th><th>Release date</th></tr>
    <tr><td class="x"><p><a href="https://support.apple.com/en-us/900002" class="a">iOS 27.2.2 and iPadOS 27.2.2</a></p></td><td><p>iPhone 11 and later</p></td><td><p>10 Dec 2026</p></td></tr>
    <tr><td><p><a href="/en-us/900001">macOS Tahoe 27.2</a></p></td><td><p>macOS Tahoe</p></td><td><p>01 Dec 2026</p></td></tr>
    <tr><td><p>Safari 27.2</p><p>Details coming soon</p></td><td><p>Details coming soon</p></td><td><p>30 Nov 2026</p></td></tr>
    <tr><td><p><a href="https://support.apple.com/en-us/900000">iOS 26.7.4 and iPadOS 26.7.4</a></p></td><td><p>iPhone XS</p></td><td><p>10 Dec 2026</p></td></tr>
    </table>
    """

    func testParseIndex() {
        let list = FeedService.parseAppleIndex(html)
        XCTAssertEqual(list.count, 4)
        XCTAssertEqual(list[0].name, "iOS 27.2.2 and iPadOS 27.2.2")
        XCTAssertEqual(list[0].iosVersion, [27, 2, 2])
        XCTAssertEqual(list[1].url?.absoluteString, "https://support.apple.com/en-us/900001")
        XCTAssertNil(list[2].url)
        XCTAssertEqual(list[2].name, "Safari 27.2")
        XCTAssertTrue(list[0].isPlatform("iOS"))
        XCTAssertTrue(list[0].isPlatform("iPadOS"))
        XCTAssertFalse(list[1].isPlatform("iOS"))
    }

    func testPendingUpdateOnlyInSameMajorLine() {
        let list = FeedService.parseAppleIndex(html)
        XCTAssertEqual(Version.pendingUpdate(installed: "27.2.1", updates: list)?.name, "iOS 27.2.2 and iPadOS 27.2.2")
        XCTAssertNil(Version.pendingUpdate(installed: "27.2.2", updates: list))
        XCTAssertNil(Version.pendingUpdate(installed: "27.3", updates: list))
        XCTAssertEqual(Version.pendingUpdate(installed: "26.7", updates: list)?.name, "iOS 26.7.4 and iPadOS 26.7.4")
    }

    func testBulletin() {
        let page = "<p>CVE-2026-1111</p><p>CVE-2026-1111</p><p>CVE-2026-22222</p><p>Apple is aware of a report that this issue may have been exploited.</p>"
        let r = FeedService.parseAppleBulletin(page)
        XCTAssertEqual(r.cveCount, 2)
        XCTAssertTrue(r.exploited)
        XCTAssertFalse(FeedService.parseAppleBulletin("<p>CVE-2026-1</p>").exploited)
    }
}
