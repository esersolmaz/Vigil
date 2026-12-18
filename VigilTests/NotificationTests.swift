import XCTest
import UserNotifications
@testable import Vigil

@MainActor
final class NotificationTests: XCTestCase {
    override func tearDown() async throws {
        VulnStore.shared.openCVE = nil
        VulnStore.shared.openDeadlines = false
        InventoryStore.shared.openAdvisory = nil
        VulnStore.shared.selectedTab = .dashboard
    }

    func testTapOpensWhatTheNotificationIsAbout() {
        let store = VulnStore.shared
        NotificationDelegate.open(["cve": "CVE-2021-44228"])
        XCTAssertEqual(store.openCVE, "CVE-2021-44228")
        NotificationDelegate.open(["advisory": "GHSA-1"])
        XCTAssertEqual(InventoryStore.shared.openAdvisory, "GHSA-1")
        XCTAssertEqual(store.selectedTab, .inventory)
        NotificationDelegate.open(["tab": "settings"])
        XCTAssertEqual(store.selectedTab, .settings)
        NotificationDelegate.open(["tab": "deadlines"])
        XCTAssertEqual(store.selectedTab, .dashboard)
        XCTAssertTrue(store.openDeadlines)
        NotificationDelegate.open([:])
        XCTAssertEqual(store.selectedTab, .dashboard)
    }

    /// The async delegate methods answer iOS off the main thread, which aborts the app when a notification is tapped.
    /// Both styles have the same Objective-C selector, so the source is what can be checked.
    func testDelegateDoesNotUseAsyncMethods() throws {
        let file = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("Vigil/Sources/Notifier.swift")
        let source = try String(contentsOf: file, encoding: .utf8)
        XCTAssertNil(source.range(of: #"func userNotificationCenter\([^{]*\)\s*async"#, options: .regularExpression))
        XCTAssertNotNil(source.range(of: "withCompletionHandler completionHandler: @escaping () -> Void"))
    }
}
