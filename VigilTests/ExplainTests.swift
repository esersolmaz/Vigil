import XCTest
@testable import Vigil

final class ExplainTests: XCTestCase {
    func testVulnPromptContainsOnlyGivenFacts() {
        var v = Vuln(id: "CVE-2026-1", title: "RCE in Widget", summary: String(repeating: "a", count: 3000),
                     vendor: "Acme", product: "Widget")
        v.score = 9.8
        v.epss = 0.123
        v.inKEV = true
        v.requiredAction = "Apply the update."
        let prompt = ExplanationInput(vuln: v).prompt
        XCTAssertTrue(prompt.contains("Vulnerability: CVE-2026-1"))
        XCTAssertTrue(prompt.contains("CVSS score: 9.8"))
        XCTAssertTrue(prompt.contains("Severity: critical"))
        XCTAssertTrue(prompt.contains("(EPSS): 12%"))
        XCTAssertTrue(prompt.contains("actively exploited (listed in CISA KEV): yes"))
        XCTAssertTrue(prompt.contains("Recommended action from CISA: Apply the update."))
        XCTAssertTrue(prompt.contains("Affected products: Acme Widget"))
        XCTAssertLessThan(prompt.count, 2200, "long descriptions are cut to fit the model context")
    }

    func testFindingPromptNamesInstalledAndFixedVersions() {
        let pkg = InventoryStore.AffectedPackage(package: InventoryPackage(ecosystem: .pypi, name: "django", version: "4.2.0"),
                                                 sources: ["requirements.txt"], fixed: "4.2.1")
        let none = InventoryStore.AffectedPackage(package: InventoryPackage(ecosystem: .npm, name: "x", version: "1.0.0"),
                                                  sources: ["s"], fixed: nil)
        let f = InventoryStore.Finding(
            advisory: OSVAdvisory(id: "GHSA-x", modified: "", aliases: ["CVE-2023-31047"], summary: "Bypass", details: "",
                                  severityLabel: "HIGH", affected: []),
            otherIDs: [], packages: [pkg, none])
        let prompt = ExplanationInput(finding: f).prompt
        XCTAssertTrue(prompt.contains("Vulnerability: CVE-2023-31047"))
        XCTAssertTrue(prompt.contains("Severity: high"))
        XCTAssertFalse(prompt.contains("CVSS score"), "no score is invented when only a label exists")
        XCTAssertTrue(prompt.contains("package django version 4.2.0 installed. Fixed in version 4.2.1."))
        XCTAssertTrue(prompt.contains("package x version 1.0.0 installed. No fixed version is listed."))
        XCTAssertTrue(prompt.contains("Listed in CISA KEV: no"))
    }
}
