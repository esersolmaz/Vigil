import XCTest
@testable import Vigil

final class InventoryTests: XCTestCase {
    private func parse(_ text: String, _ filename: String) throws -> (InventoryFormat, [InventoryPackage]) {
        try InventoryParser.parse(Data(text.utf8), filename: filename)
    }

    private func has(_ pkgs: [InventoryPackage], _ eco: Ecosystem, _ name: String, _ version: String) -> Bool {
        pkgs.contains(InventoryPackage(ecosystem: eco, name: name, version: version))
    }

    func testNpmLockV3() throws {
        let json = """
        {"name":"app","lockfileVersion":3,"packages":{
          "":{"name":"app","version":"1.0.0"},
          "node_modules/lodash":{"version":"4.17.15"},
          "node_modules/@babel/core":{"version":"7.20.0"},
          "node_modules/a/node_modules/minimist":{"version":"1.2.0"},
          "node_modules/local":{"link":true}}}
        """
        let (format, pkgs) = try parse(json, "package-lock.json")
        XCTAssertEqual(format, .npmLock)
        XCTAssertEqual(pkgs.count, 3)
        XCTAssertTrue(has(pkgs, .npm, "@babel/core", "7.20.0"))
        XCTAssertTrue(has(pkgs, .npm, "minimist", "1.2.0"))
    }

    func testNpmLockV1AndManifest() throws {
        let v1 = #"{"lockfileVersion":1,"dependencies":{"axios":{"version":"0.21.0","dependencies":{"follow-redirects":{"version":"1.13.0"}}}}}"#
        XCTAssertEqual(try parse(v1, "package-lock.json").1.count, 2)

        let manifest = #"{"name":"x","dependencies":{"lodash":"^4.17.15","react":"18.2.0","foo":"latest","bar":">=1.0.0"},"devDependencies":{"jest":"~29.1.0"}}"#
        let (format, pkgs) = try parse(manifest, "package.json")
        XCTAssertEqual(format, .npmManifest)
        XCTAssertEqual(pkgs.count, 3)
        XCTAssertTrue(has(pkgs, .npm, "lodash", "4.17.15"))
        XCTAssertTrue(has(pkgs, .npm, "jest", "29.1.0"))
    }

    func testRequirements() throws {
        let text = """
        # comment
        Django==4.2.0
        requests[security] == 2.31.0  # pinned
        Flask_Cors==3.0.9 ; python_version >= "3.8"
        numpy>=1.20
        -r other.txt
        """
        let (format, pkgs) = try parse(text, "requirements.txt")
        XCTAssertEqual(format, .pipRequirements)
        XCTAssertEqual(pkgs.count, 3)
        XCTAssertTrue(has(pkgs, .pypi, "django", "4.2.0"))
        XCTAssertTrue(has(pkgs, .pypi, "flask-cors", "3.0.9"))
    }

    func testGoMod() throws {
        let text = """
        module example.com/app

        go 1.21

        require golang.org/x/text v0.3.7
        require (
            golang.org/x/net v0.17.0 // indirect
            github.com/gin-gonic/gin v1.9.0
        )
        replace example.com/old => ./old
        """
        let pkgs = try parse(text, "go.mod").1
        XCTAssertEqual(pkgs.count, 3)
        XCTAssertTrue(has(pkgs, .go, "golang.org/x/net", "v0.17.0"))
    }

    func testGemfileAndCargoLock() throws {
        let gem = """
        GEM
          remote: https://rubygems.org/
          specs:
            nokogiri (1.15.4-arm64-darwin)
              racc (~> 1.4)
            rack (2.2.8)

        PLATFORMS
          arm64-darwin
        """
        let gems = try parse(gem, "Gemfile.lock").1
        XCTAssertEqual(gems.count, 2)
        XCTAssertTrue(has(gems, .rubygems, "nokogiri", "1.15.4"))

        let cargo = """
        [[package]]
        name = "myapp"
        version = "0.1.0"

        [[package]]
        name = "serde_yaml"
        version = "0.8.0"
        source = "registry+https://github.com/rust-lang/crates.io-index"
        """
        let crates = try parse(cargo, "Cargo.lock").1
        XCTAssertEqual(crates, [InventoryPackage(ecosystem: .crates, name: "serde_yaml", version: "0.8.0")])
    }

    func testComposerAndSwiftResolved() throws {
        let composer = #"{"content-hash":"x","packages":[{"name":"guzzlehttp/guzzle","version":"v6.5.8"},{"name":"a/b","version":"dev-main"}],"packages-dev":[]}"#
        XCTAssertEqual(try parse(composer, "composer.lock").1, [InventoryPackage(ecosystem: .packagist, name: "guzzlehttp/guzzle", version: "6.5.8")])

        let resolved = #"{"pins":[{"identity":"swift-nio","location":"https://github.com/apple/swift-nio.git","state":{"revision":"abc","version":"2.62.0"}},{"identity":"x","location":"https://github.com/a/x","state":{"branch":"main","revision":"def"}}],"version":2}"#
        XCTAssertEqual(try parse(resolved, "Package.resolved").1, [InventoryPackage(ecosystem: .swift, name: "github.com/apple/swift-nio", version: "2.62.0")])
    }

    func testSBOMsAndPURL() throws {
        let cdx = #"{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"name":"log4j-core","purl":"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar"},{"name":"g","purl":"pkg:npm/%40angular/core@16.0.0","components":[{"purl":"pkg:pypi/Django@4.2.0"}]},{"name":"nopurl"}]}"#
        let (format, pkgs) = try parse(cdx, "bom.json")
        XCTAssertEqual(format, .cycloneDX)
        XCTAssertTrue(has(pkgs, .maven, "org.apache.logging.log4j:log4j-core", "2.14.1"))
        XCTAssertTrue(has(pkgs, .npm, "@angular/core", "16.0.0"))
        XCTAssertTrue(has(pkgs, .pypi, "django", "4.2.0"))

        let spdx = #"{"spdxVersion":"SPDX-2.3","packages":[{"name":"x","externalRefs":[{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":"pkg:golang/golang.org/x/net@v0.17.0"}]}]}"#
        XCTAssertEqual(try parse(spdx, "sbom.spdx.json").1, [InventoryPackage(ecosystem: .go, name: "golang.org/x/net", version: "v0.17.0")])

        XCTAssertNil(InventoryParser.parsePURL("pkg:unknown/x@1"))
        XCTAssertNil(InventoryParser.parsePURL("pkg:npm/noversion"))
    }

    func testUnsupportedAndEmpty() {
        XCTAssertThrowsError(try parse(#"{"hello":"world"}"#, "x.json"))
        XCTAssertThrowsError(try parse("numpy>=1.0\n", "requirements.txt"))
    }

    func testLooseVersion() {
        XCTAssertEqual(LooseVersion.compare("4.17.15", "4.17.21"), .orderedAscending)
        XCTAssertEqual(LooseVersion.compare("v1.10.0", "1.9.9"), .orderedDescending)
        XCTAssertEqual(LooseVersion.compare("1.0.0-beta", "1.0.0"), .orderedAscending)
        XCTAssertEqual(LooseVersion.compare("1.0.0rc1", "1.0.0"), .orderedAscending)
        XCTAssertEqual(LooseVersion.compare("2.0", "2.0.0"), .orderedSame)
        XCTAssertEqual(LooseVersion.compare("1.0.1", "1.0"), .orderedDescending)
    }

    func testCVSS3() {
        XCTAssertEqual(CVSS.v3BaseScore("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8)
        XCTAssertEqual(CVSS.v3BaseScore("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"), 10.0)
        XCTAssertEqual(CVSS.v3BaseScore("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L"), 5.3)
        XCTAssertEqual(CVSS.v3BaseScore("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"), 7.8)
        XCTAssertEqual(CVSS.v3BaseScore("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"), 6.1)
        XCTAssertEqual(CVSS.v3BaseScore("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"), 0)
        XCTAssertNil(CVSS.v3BaseScore("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"))
        XCTAssertNil(CVSS.v3BaseScore("CVSS:3.1/AV:X/AC:L"))
    }

    func testOSVAdvisoryParsingAndFixedVersion() throws {
        let json = """
        {"id":"GHSA-29mw-wpgm-hmr9","modified":"2024-01-01T00:00:00Z","published":"2022-01-06T20:30:46Z",
         "aliases":["CVE-2020-28500"],"summary":"ReDoS in lodash","details":"Long text",
         "severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L"}],
         "affected":[{"package":{"ecosystem":"npm","name":"lodash"},
                      "ranges":[{"type":"SEMVER","events":[{"introduced":"4.0.0"},{"fixed":"4.17.21"}]},
                                {"type":"GIT","repo":"x","events":[{"introduced":"0"}]}]},
                     {"package":{"ecosystem":"npm","name":"lodash-es"},
                      "ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.17.21"}]}]}],
         "database_specific":{"severity":"MODERATE"}}
        """
        let adv = try OSVClient.parseAdvisory(Data(json.utf8))
        XCTAssertEqual(adv.cveID, "CVE-2020-28500")
        XCTAssertEqual(adv.displayID, "CVE-2020-28500")
        XCTAssertEqual(adv.score, 5.3)
        XCTAssertEqual(adv.severityLabel, "MODERATE")
        XCTAssertNotNil(adv.published)
        XCTAssertEqual(adv.affected.first?.ranges.count, 1, "GIT ranges are dropped")
        XCTAssertEqual(adv.fixedVersion(for: InventoryPackage(ecosystem: .npm, name: "lodash", version: "4.17.15")), "4.17.21")
        XCTAssertNil(adv.fixedVersion(for: InventoryPackage(ecosystem: .npm, name: "underscore", version: "1.0.0")))

        let multi = OSVAdvisory(id: "X", modified: "", aliases: [], summary: "", details: "", affected: [
            .init(ecosystem: "PyPI", name: "Django", ranges: [
                [.init(kind: "introduced", version: "3.2"), .init(kind: "fixed", version: "3.2.20")],
                [.init(kind: "introduced", version: "4.0"), .init(kind: "fixed", version: "4.1.10")],
                [.init(kind: "introduced", version: "4.2"), .init(kind: "fixed", version: "4.2.4")],
            ])])
        XCTAssertEqual(multi.fixedVersion(for: InventoryPackage(ecosystem: .pypi, name: "django", version: "4.2.0")), "4.2.4")
        XCTAssertEqual(multi.fixedVersion(for: InventoryPackage(ecosystem: .pypi, name: "django", version: "3.2.5")), "3.2.20")
    }

    func testSeverityFallback() {
        var adv = OSVAdvisory(id: "GHSA-x", modified: "", aliases: [], summary: "s", details: "", severityLabel: "HIGH", affected: [])
        XCTAssertNil(adv.score)
        XCTAssertEqual(adv.effectiveScore, 7.0)
        adv.score = 9.1
        XCTAssertEqual(adv.effectiveScore, 9.1)
    }

    func testSettingsDecodeWithoutInventoryKey() throws {
        let old = #"{"notifyKEV":false,"products":[]}"#
        let s = try JSONDecoder().decode(AlertSettings.self, from: Data(old.utf8))
        XCTAssertTrue(s.notifyInventory)
        XCTAssertFalse(s.notifyKEV)
    }
}
