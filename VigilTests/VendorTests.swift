import XCTest
@testable import Vigil

final class VendorTests: XCTestCase {
    private let now = FeedXML.date("Sun, 13 Dec 2026 12:00:00 +0000")!

    private func rss(_ items: String) -> Data {
        Data(#"<?xml version="1.0"?><rss version="2.0"><channel><title>x</title>\#(items)</channel></rss>"#.utf8)
    }

    func testMicrosoftKeepsFirstPublicationOnly() {
        let data = rss("""
        <item><guid>CVE-2026-1001</guid><link>https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-1001</link>
        <title>CVE-2026-1001 Windows Kernel Elevation of Privilege Vulnerability</title>
        <description>Updated FAQ information. This is an informational change only.</description>
        <pubDate>Sat, 12 Dec 2026 08:00:00 -0800</pubDate></item>
        <item><guid>CVE-2026-1001</guid><link>https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-1001</link>
        <title>CVE-2026-1001 Windows Kernel Elevation of Privilege Vulnerability</title>
        <description>Information published.</description>
        <pubDate>Tue, 08 Dec 2026 10:00:00 -0800</pubDate></item>
        <item><guid>CVE-2026-2002</guid><title>CVE-2026-2002 Chromium: Use after free in V8</title>
        <description>This CVE was assigned by Chrome. Microsoft Edge (Chromium-based) ingests Chromium.</description>
        <pubDate>Tue, 08 Dec 2026 10:00:00 -0800</pubDate></item>
        """)
        let list = VendorParser.parse(.microsoft, data: data, now: now)
        XCTAssertEqual(list.count, 1)
        XCTAssertEqual(list[0].id, "msrc|CVE-2026-1001")
        XCTAssertEqual(list[0].title, "Windows Kernel Elevation of Privilege Vulnerability")
        XCTAssertEqual(list[0].cves, ["CVE-2026-1001"])
    }

    func testCiscoSeverityAndCVEFromEscapedHTML() {
        let data = rss("""
        <item><title>Cisco IOS XE Software Web UI Privilege Escalation Vulnerability</title>
        <link>https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-x?vs_f=a</link>
        <description>&lt;p&gt;A vulnerability in the web UI.&lt;/p&gt;&amp;lt;br/&amp;gt;Security Impact Rating: Critical &amp;lt;br/&amp;gt;CVE: CVE-2026-20198</description>
        <pubDate>2026-12-10 22:30:25.0</pubDate>
        <guid>https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-x</guid></item>
        """)
        let a = VendorParser.parse(.cisco, data: data, now: now).first
        XCTAssertEqual(a?.severity, .critical)
        XCTAssertEqual(a?.cves, ["CVE-2026-20198"])
        XCTAssertFalse(a?.summary.contains("<") ?? true)
    }

    func testFortinetScoreAndPaloAltoTitleSeverity() {
        let forti = rss("""
        <item><title>Heap overflow in sslvpnd</title><link>https://fortiguard.fortinet.com/psirt/FG-IR-26-001</link>
        <description><![CDATA[<p><strong>CVSSv3 Score:</strong> 9.8</p><p>A heap overflow. CVE-2026-3001</p>]]></description>
        <guid isPermaLink="true">https://fortiguard.fortinet.com/psirt/FG-IR-26-001</guid>
        <pubDate>Wed, 09 Dec 2026 00:00:00 -0700</pubDate></item>
        """)
        let f = VendorParser.parse(.fortinet, data: forti, now: now).first
        XCTAssertEqual(f?.score, 9.8)
        XCTAssertEqual(f?.severity, .critical)

        let pan = rss("""
        <item><title>CVE-2026-0342 PAN-OS: Improper Signature Validation Vulnerability (Severity: HIGH)</title>
        <pubDate>2026-12-11T23:45:00.000Z</pubDate><link>https://security.paloaltonetworks.com/CVE-2026-0342</link>
        <guid>https://security.paloaltonetworks.com/CVE-2026-0342</guid></item>
        """)
        let p = VendorParser.parse(.paloAlto, data: pan, now: now).first
        XCTAssertEqual(p?.severity, .high)
        XCTAssertEqual(p?.title, "CVE-2026-0342 PAN-OS: Improper Signature Validation Vulnerability")
    }

    func testChromeStableDesktopOnly() {
        let atom = Data("""
        <?xml version='1.0' encoding='UTF-8'?><feed xmlns='http://www.w3.org/2005/Atom'>
        <entry><id>tag:1</id><published>2026-12-09T10:00:00.000-08:00</published>
        <title type='text'>Stable Channel Update for Desktop</title>
        <content type='html'>&lt;p&gt;The Stable channel has been updated to Chrome 159.0.8154.58 for Windows.&lt;/p&gt; [$10,000][1] High CVE-2026-1111: Use after free in V8. [N/A][2] Critical CVE-2026-2222: Heap overflow in ANGLE.</content>
        <link rel='replies' href='http://example.com/comments'/>
        <link rel='alternate' type='text/html' href='http://chromereleases.googleblog.com/2026/12/stable.html'/></entry>
        <entry><id>tag:2</id><published>2026-12-10T10:00:00.000-08:00</published>
        <title type='text'>Chrome Dev for Desktop Update</title><content type='html'>dev</content></entry>
        </feed>
        """.utf8)
        let list = VendorParser.parse(.chrome, data: atom, now: now)
        XCTAssertEqual(list.count, 1)
        XCTAssertEqual(list[0].title, "Chrome 159.0.8154.58")
        XCTAssertEqual(list[0].severity, .critical)
        XCTAssertEqual(list[0].cves, ["CVE-2026-1111", "CVE-2026-2222"])
        XCTAssertEqual(list[0].url?.absoluteString, "https://chromereleases.googleblog.com/2026/12/stable.html")
    }

    func testOldItemsAreDropped() {
        let data = rss("""
        <item><title>USN-1-1: old</title><link>https://ubuntu.com/security/notices/USN-1-1</link>
        <pubDate>Mon, 01 Jun 2026 00:00:00 +0000</pubDate></item>
        """)
        XCTAssertTrue(VendorParser.parse(.ubuntu, data: data, now: now).isEmpty)
    }

    @MainActor
    func testInsightUsesCVSSWhenFeedHasNoSeverity() {
        var v = Vuln(id: "CVE-2026-1001", title: "t", summary: "")
        v.score = 9.1
        v.inKEV = true
        let a = VendorAdvisory(id: "x", vendor: .microsoft, title: "t", url: nil, date: now, cves: ["CVE-2026-1001", "CVE-2026-9999"],
                               severity: nil, score: nil, summary: "")
        let i = VendorInsight.of(a, vulns: [v.id: v], exploits: ExploitIndex.shared)
        XCTAssertEqual(i.severity, .critical)
        XCTAssertEqual(i.kevCount, 1)
        XCTAssertTrue(i.isUrgent)
    }

    func testOldSettingsGetDefaultVendors() throws {
        let s = try JSONDecoder().decode(AlertSettings.self, from: Data(#"{"notifyKEV":true,"products":[]}"#.utf8))
        XCTAssertEqual(s.enabledVendors, [.microsoft, .chrome])
        XCTAssertTrue(s.notifyVendors)
    }

    /// Optional check against real feeds downloaded to a scratch folder beforehand.
    func testRealFeedsIfPresent() throws {
        guard let dir = ProcessInfo.processInfo.environment["VIGIL_VENDOR_FIXTURES"] else { throw XCTSkip("no fixtures") }
        let base = URL(fileURLWithPath: dir)
        let files: [(String, VendorFeed)] = [("msrc.xml", .microsoft), ("cisco.xml", .cisco), ("forti.xml", .fortinet),
                                             ("pan.xml", .paloAlto), ("chrome.xml", .chrome), ("ivanti.xml", .ivanti), ("ubuntu.xml", .ubuntu)]
        for (file, feed) in files {
            guard let data = try? Data(contentsOf: base.appendingPathComponent(file)) else { continue }
            let list = VendorParser.parse(feed, data: data, now: Date())
            let rated = list.filter { $0.severity != nil }.count
            print("vendor \(feed.rawValue): \(list.count) advisories, \(rated) rated, \(list.reduce(0) { $0 + $1.cves.count }) CVEs; first: \(list.first?.title ?? "-")")
            XCTAssertFalse(list.isEmpty, feed.rawValue)
        }
    }
}
