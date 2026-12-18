import XCTest
@testable import Vigil

final class UpgradePlanTests: XCTestCase {
    private let pkg = InventoryPackage(ecosystem: .pypi, name: "django", version: "5.0.2")

    /// Ranges as (introduced, fixed); nil = no fix.
    private func adv(_ id: String, _ ranges: [(String, String?)], aliases: [String] = []) -> OSVAdvisory {
        OSVAdvisory(id: id, modified: "", aliases: aliases, summary: id, details: "", affected: [
            .init(ecosystem: "PyPI", name: "Django", ranges: ranges.map { r in
                [.init(kind: "introduced", version: r.0)] + (r.1.map { [.init(kind: "fixed", version: $0)] } ?? [])
            })])
    }

    /// A fake OSV that answers from the advisories' own ranges.
    private func source(_ all: [OSVAdvisory]) -> UpgradePlanner.Source {
        .init(query: { pkgs in Dictionary(uniqueKeysWithValues: pkgs.map { p in (p.id, all.filter { $0.affects(p) }.map(\.id)) }) },
              advisory: { id in all.first { $0.id == id }! })
    }

    func testHighestFixOnTheReleaseLine() {
        let r = UpgradePlanner.estimate(pkg, groups: [[adv("A", [("4.2", "4.2.10"), ("5.0", "5.0.3")])], [adv("B", [("5.0", "5.0.10")])]])
        XCTAssertEqual(r, .init(target: "5.0.10", remaining: []))
    }

    func testRaisesTargetThatIsItselfAffected() {
        // B is only fixed in 5.1.1, where A is still open until 5.1.4.
        let r = UpgradePlanner.estimate(pkg, groups: [[adv("A", [("5.0", "5.0.8"), ("5.1", "5.1.4")])], [adv("B", [("0", "5.1.1")])]])
        XCTAssertEqual(r, .init(target: "5.1.4", remaining: []))
    }

    func testAdvisoriesWithoutFixStayOpen() {
        let open = adv("C", [("0", nil)])
        XCTAssertEqual(UpgradePlanner.estimate(pkg, groups: [[adv("A", [("5.0", "5.0.3")])], [open]]), .init(target: "5.0.3", remaining: ["C"]))
        XCTAssertEqual(UpgradePlanner.estimate(pkg, groups: [[open]]), .init(target: nil, remaining: ["C"]))
    }

    func testVerifyFindsAdvisoriesTheInstalledVersionNeverHad() async throws {
        let all = [adv("A", [("5.0", "5.0.10")]), adv("NEW", [("5.0.9", "5.0.12")]), adv("NOFIX", [("5.0.12", nil)])]
        let r = try await UpgradePlanner.verify([(pkg, "5.0.10")], ignored: [], source: source(all))
        XCTAssertEqual(r[pkg.id], .init(target: "5.0.12", remaining: ["NOFIX"]))
        let ignoring = try await UpgradePlanner.verify([(pkg, "5.0.10")], ignored: ["NEW"], source: source(all))
        XCTAssertEqual(ignoring[pkg.id], .init(target: "5.0.10", remaining: []))
    }

    func testVerifyCountsAliasesOnceAndHonorsIgnoredAliases() async throws {
        let all = [adv("GHSA-1", [("0", nil)], aliases: ["CVE-2026-1"]), adv("PYSEC-1", [("0", nil)], aliases: ["CVE-2026-1"])]
        let r = try await UpgradePlanner.verify([(pkg, "5.0.3")], ignored: [], source: source(all))
        XCTAssertEqual(r[pkg.id]?.remaining, ["CVE-2026-1"])
        let closed = try await UpgradePlanner.verify([(pkg, "5.0.3")], ignored: ["CVE-2026-1"], source: source(all))
        XCTAssertEqual(closed[pkg.id]?.remaining, [])
    }

    func testVerifyPassesErrorsOn() async {
        let failing = UpgradePlanner.Source(query: { _ in throw URLError(.notConnectedToInternet) }, advisory: { _ in throw URLError(.notConnectedToInternet) })
        do {
            _ = try await UpgradePlanner.verify([(pkg, "5.0.3")], ignored: [], source: failing)
            XCTFail("expected an error")
        } catch {}
    }

    func testAffects() {
        var last = adv("L", [])
        last.affected[0].ranges = [[.init(kind: "introduced", version: "0"), .init(kind: "last_affected", version: "5.0.2")]]
        XCTAssertTrue(last.affects(pkg))
        XCTAssertFalse(last.affects(pkg.with(version: "5.0.3")))
        XCTAssertFalse(adv("A", [("5.0", "5.0.2")]).affects(pkg))
        XCTAssertFalse(adv("A", [("5.1", nil)]).affects(pkg))
    }

    func testMajorVersion() {
        XCTAssertFalse(UpgradePlanner.isMajor(from: "5.0.2", to: "5.2.1"))
        XCTAssertTrue(UpgradePlanner.isMajor(from: "4.17.2", to: "5.0.0"))
        XCTAssertTrue(UpgradePlanner.isMajor(from: "0.21.1", to: "0.28.0"))
        XCTAssertFalse(UpgradePlanner.isMajor(from: "v0.3.7", to: "0.3.8"))
    }

    func testOrderAndText() {
        func item(_ name: String, score: Double, kev: Bool = false, target: String?) -> UpgradeItem {
            var a = adv("CVE-\(name)", [])
            a.score = score
            a.inKEV = kev
            let p = InventoryPackage(ecosystem: .npm, name: name, version: "1.0.0")
            return UpgradeItem(package: p, sources: ["lock"], findings: [.init(advisory: a, otherIDs: [], packages: [])],
                               result: .init(target: target, remaining: target == nil ? ["CVE-\(name)"] : []), check: .verified)
        }
        let items = [item("low", score: 5, target: "1.0.1"), item("high", score: 9, target: "2.0.0"), item("kev", score: 6, kev: true, target: "1.1.0"), item("stuck", score: 8, target: nil)]
        XCTAssertEqual(items.sorted(by: UpgradeItem.order).map(\.package.name), ["kev", "high", "stuck", "low"])
        let lines = UpgradeItem.text(items).components(separatedBy: "\n")
        XCTAssertEqual(Array(lines[1...5]), ["", "npm", "- kev 1.0.0 → 1.1.0: CVE-kev", "- high 1.0.0 → 2.0.0: CVE-high", "- low 1.0.0 → 1.0.1: CVE-low"])
        XCTAssertEqual(lines.last, "- stuck 1.0.0: CVE-stuck")
    }
}
