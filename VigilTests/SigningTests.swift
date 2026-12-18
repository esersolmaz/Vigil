import XCTest
@testable import Vigil

final class SigningTests: XCTestCase {
    private var calendar: Calendar = {
        var c = Calendar(identifier: .gregorian)
        c.timeZone = TimeZone(identifier: "Europe/Istanbul")!
        return c
    }()
    private func date(_ s: String) -> Date { ISO8601DateFormatter().date(from: s)! }

    /// Same layout as a real file: binary signature data around the XML.
    private func profile(_ expires: String) -> Data {
        var d = Data([0x30, 0x82, 0xFF, 0x00, 0x80])
        d += Data("""
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0"><dict><key>Name</key><string>Test</string>
        <key>ExpirationDate</key><date>\(expires)</date><key>TimeToLive</key><integer>7</integer></dict></plist>
        """.utf8)
        return d + Data([0xA0, 0x82, 0x00, 0xFE])
    }

    func testReadsExpiration() {
        XCTAssertEqual(SigningInfo.expiration(in: profile("2026-12-25T20:46:59Z")), date("2026-12-25T20:46:59Z"))
        XCTAssertNil(SigningInfo.expiration(in: Data("not a profile".utf8)))
        XCTAssertNil(SigningInfo.expiration(in: Data("<?xml version=\"1.0\"?><plist>".utf8)))
    }

    func testEarlierOfAppAndWidgetCounts() throws {
        let app = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: app) }
        let widget = app.appendingPathComponent("PlugIns/Widget.appex")
        try FileManager.default.createDirectory(at: widget, withIntermediateDirectories: true)
        XCTAssertNil(SigningInfo.load(from: app))
        try profile("2026-12-25T20:47:02Z").write(to: app.appendingPathComponent("embedded.mobileprovision"))
        XCTAssertEqual(SigningInfo.load(from: app)?.expires, date("2026-12-25T20:47:02Z"))
        try profile("2026-12-24T10:00:00Z").write(to: widget.appendingPathComponent("embedded.mobileprovision"))
        XCTAssertEqual(SigningInfo.load(from: app)?.expires, date("2026-12-24T10:00:00Z"))
    }

    func testRemindersAndDaysLeft() {
        // 25 December 23:46 in Istanbul.
        let info = SigningInfo(expires: date("2026-12-25T20:46:59Z"))
        let start = date("2026-12-18T21:00:00Z") // 19 December 00:00
        XCTAssertEqual(info.reminders(now: start, calendar: calendar).map(\.days), [2, 1])
        XCTAssertEqual(info.reminders(now: start, calendar: calendar).map(\.date), [date("2026-12-23T07:00:00Z"), date("2026-12-24T07:00:00Z")])
        XCTAssertEqual(info.daysLeft(now: start, calendar: calendar), 6)
        XCTAssertFalse(info.isSoon(now: start, calendar: calendar))
        // Past reminders are not planned again.
        let late = date("2026-12-23T08:00:00Z")
        XCTAssertEqual(info.reminders(now: late, calendar: calendar).map(\.days), [1])
        XCTAssertTrue(info.isSoon(now: late, calendar: calendar))
        XCTAssertTrue(info.reminders(now: date("2026-12-25T09:00:00Z"), calendar: calendar).isEmpty)
        XCTAssertEqual(info.daysLeft(now: date("2026-12-25T09:00:00Z"), calendar: calendar), 0)
    }

    func testSettingDefaultsToOnForOlderData() throws {
        XCTAssertTrue(try JSONDecoder().decode(AlertSettings.self, from: Data("{}".utf8)).notifySigning)
    }
}
