import XCTest
@testable import Vigil

final class BackupTests: XCTestCase {
    private let t0 = Date(timeIntervalSince1970: 1_800_000_000)

    func testNotes() {
        var b = NoteBook()
        b.set("cve|CVE-1", "  patch on Friday \n", now: t0)
        XCTAssertEqual(b.note("cve|CVE-1"), Note(text: "patch on Friday", updated: t0))
        // Same text keeps the date.
        b.set("cve|CVE-1", "patch on Friday", now: t0.addingTimeInterval(60))
        XCTAssertEqual(b.note("cve|CVE-1")?.updated, t0)
        b.set("cve|CVE-1", String(repeating: "x", count: 5000), now: t0)
        XCTAssertEqual(b.note("cve|CVE-1")?.text.count, NoteBook.maxLength)
        b.set("cve|CVE-1", "   ")
        XCTAssertNil(b.note("cve|CVE-1"))
    }

    func testNoteMergeNewerWins() {
        var mine = NoteBook(), theirs = NoteBook()
        mine.set("a", "mine old", now: t0)
        mine.set("b", "mine new", now: t0.addingTimeInterval(100))
        theirs.set("a", "theirs new", now: t0.addingTimeInterval(50))
        theirs.set("b", "theirs old", now: t0)
        theirs.set("c", "only theirs", now: t0)
        mine.merge(theirs)
        XCTAssertEqual(mine.note("a")?.text, "theirs new")
        XCTAssertEqual(mine.note("b")?.text, "mine new")
        XCTAssertEqual(mine.note("c")?.text, "only theirs")
    }

    func testTriageMergeNewerWins() {
        let now = Date()
        var mine = TriageBook(), theirs = TriageBook()
        mine.set("cve|1", .fixed, now: now.addingTimeInterval(-100))
        theirs.set("cve|1", .notAffected, now: now)
        theirs.set("cve|2", .fixed, now: now.addingTimeInterval(-500))
        mine.set("cve|3", .fixed, now: now)
        theirs.set("cve|3", .notAffected, now: now.addingTimeInterval(-50))
        mine.merge(theirs)
        XCTAssertEqual(mine.entry("cve|1")?.state, .notAffected)
        XCTAssertEqual(mine.entry("cve|2")?.state, .fixed)
        XCTAssertEqual(mine.entry("cve|3")?.state, .fixed)
    }

    private func sample() -> VigilBackup {
        var s = AlertSettings()
        s.products.append(ProductWatch(vendor: "Djangoproject", product: "Django", version: "5.0.2",
                                       link: InventoryLink(ecosystem: .pypi, name: "django")))
        s.keywords = ["openssl"]
        var triage = TriageBook()
        triage.set("cve|CVE-2026-1", .snoozed, days: 7, now: t0)
        var notes = NoteBook()
        notes.set("inv|CVE-2024-53908", "Oracle backend not used", now: t0)
        let source = InventorySource(name: "requirements.txt", format: .pipRequirements, importedAt: t0,
                                     packages: [InventoryPackage(ecosystem: .pypi, name: "django", version: "5.0.2")],
                                     remote: RemoteRef(owner: "o", repo: "r", branch: "main", path: "requirements.txt"))
        return VigilBackup(created: t0, appVersion: "1.0", settings: s, triage: triage, notes: notes, inventory: [source])
    }

    func testRoundTrip() throws {
        let b = sample()
        let data = try b.data()
        XCTAssertTrue(VigilBackup.isBackup(data))
        let back = try VigilBackup.read(data)
        XCTAssertEqual(back, b)
        XCTAssertEqual(back.settings.products.last?.link?.name, "django")
        XCTAssertEqual(back.packageCount, 1)
        XCTAssertEqual(b.fileName, "Vigil-backup-2027-01-15.json")
        // Readable: dates as ISO 8601, no token field anywhere.
        let text = String(decoding: data, as: UTF8.self)
        XCTAssertTrue(text.contains("\"created\" : \"2027-01-15T08:00:00Z\""))
        XCTAssertFalse(text.lowercased().contains("token"))
    }

    func testRejectsOtherFiles() throws {
        let sbom = Data(#"{"bomFormat":"CycloneDX","specVersion":"1.5","components":[]}"#.utf8)
        XCTAssertFalse(VigilBackup.isBackup(sbom))
        XCTAssertThrowsError(try VigilBackup.read(sbom)) { XCTAssertEqual($0 as? VigilBackup.ReadError, .notBackup) }
        var newer = try JSONSerialization.jsonObject(with: sample().data()) as! [String: Any]
        newer["version"] = 99
        let newerData = try JSONSerialization.data(withJSONObject: newer)
        XCTAssertThrowsError(try VigilBackup.read(newerData)) { XCTAssertEqual($0 as? VigilBackup.ReadError, .newerVersion(99)) }
    }

    func testOlderFieldsMissingStillRead() throws {
        // A backup without inventory and with settings from an older app version.
        let json = #"{"format":"vigil-backup","version":1,"created":"2027-01-15T08:00:00Z","settings":{"products":[{"vendor":"Apple","product":"iOS"}]},"triage":{"entries":{}},"notes":{"notes":{}}}"#
        let b = try VigilBackup.read(Data(json.utf8))
        XCTAssertNil(b.inventory)
        XCTAssertEqual(b.settings.products.map(\.id), ["apple/ios"])
        XCTAssertTrue(b.settings.notifyKEV)
    }
}
