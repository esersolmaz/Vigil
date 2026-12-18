import Foundation
import SwiftUI
import UserNotifications

/// When this build stops opening. Apps installed from Xcode carry a provisioning profile that lasts 7 days with a
/// free Apple ID and a year with a paid one. App Store, TestFlight and simulator builds have none.
struct SigningInfo: Equatable {
    let expires: Date

    /// The app and its widget are signed separately; the earlier date counts.
    static let current: SigningInfo? = load(from: Bundle.main.bundleURL)

    static func load(from app: URL) -> SigningInfo? {
        let plugins = app.appendingPathComponent("PlugIns")
        let extensions = (try? FileManager.default.contentsOfDirectory(at: plugins, includingPropertiesForKeys: nil)) ?? []
        return ([app] + extensions)
            .compactMap { try? Data(contentsOf: $0.appendingPathComponent("embedded.mobileprovision")) }
            .compactMap(expiration)
            .min()
            .map(SigningInfo.init)
    }

    /// The profile is a signed container around a plain XML property list.
    static func expiration(in profile: Data) -> Date? {
        guard let start = profile.range(of: Data("<?xml".utf8)),
              let end = profile.range(of: Data("</plist>".utf8), in: start.lowerBound..<profile.endIndex),
              let plist = try? PropertyListSerialization.propertyList(from: profile[start.lowerBound..<end.upperBound], format: nil)
        else { return nil }
        return (plist as? [String: Any])?["ExpirationDate"] as? Date
    }

    /// Calendar days until the signature ends; 0 on the last day.
    func daysLeft(now: Date = Date(), calendar: Calendar = .current) -> Int {
        calendar.dateComponents([.day], from: calendar.startOfDay(for: now), to: calendar.startOfDay(for: expires)).day ?? 0
    }

    func isSoon(now: Date = Date(), calendar: Calendar = .current) -> Bool {
        daysLeft(now: now, calendar: calendar) <= Self.reminderDays.max()!
    }

    static let reminderDays = [2, 1]
    static let reminderHour = 10

    /// Reminder times still ahead: 10:00 two days and one day before the last day.
    func reminders(now: Date = Date(), calendar: Calendar = .current) -> [(days: Int, date: Date)] {
        Self.reminderDays.compactMap { n in
            guard let day = calendar.date(byAdding: .day, value: -n, to: calendar.startOfDay(for: expires)),
                  let at = calendar.date(bySettingHour: Self.reminderHour, minute: 0, second: 0, of: day), at > now else { return nil }
            return (n, at)
        }
    }

    var label: String {
        let n = daysLeft()
        return switch n {
        case ..<0: String(localized: "Expired")
        case 0: String(localized: "Expires today")
        case 1: String(localized: "Expires tomorrow")
        default: String(localized: "\(n) days left")
        }
    }
    var color: Color { daysLeft() <= 1 ? Theme.critical : isSoon() ? Theme.warning : .secondary }
    var dateText: String { expires.formatted(date: .abbreviated, time: .shortened) }
}

extension Notifier {
    /// Replaces the planned reminders. Runs at every launch and background check, so a reinstall moves them.
    static func scheduleSigning(_ info: SigningInfo? = .current, enabled: Bool) async {
        let center = UNUserNotificationCenter.current()
        center.removePendingNotificationRequests(withIdentifiers: SigningInfo.reminderDays.map { "signing-\($0)" })
        guard enabled, let info else { return }
        for r in info.reminders() {
            let content = UNMutableNotificationContent()
            content.title = r.days == 1
                ? String(localized: "Vigil's signature expires tomorrow")
                : String(localized: "Vigil's signature expires in \(r.days) days")
            content.body = String(localized: "Vigil will not open after \(info.dateText). Connect your iPhone to your Mac and install it again; your data is kept.")
            content.sound = .default
            content.threadIdentifier = "signing"
            content.userInfo = ["tab": "settings"]
            let parts = Calendar.current.dateComponents([.year, .month, .day, .hour, .minute], from: r.date)
            try? await center.add(UNNotificationRequest(identifier: "signing-\(r.days)", content: content,
                                                        trigger: UNCalendarNotificationTrigger(dateMatching: parts, repeats: false)))
        }
    }
}

/// Hidden when the build has no profile.
struct SigningSettingsSection: View {
    @EnvironmentObject var store: VulnStore

    var body: some View {
        if let info = SigningInfo.current {
            Section {
                LabeledContent("Valid until", value: info.dateText)
                LabeledContent("Remaining") { Text(info.label).foregroundStyle(info.color) }
                Toggle("Remind me before it expires", isOn: $store.settings.notifySigning)
            } header: { Text("App signature") } footer: {
                Text("An app installed from Xcode stops opening when its signature expires: after 7 days with a free Apple ID, after a year with a paid one. Installing it again from your Mac renews it and keeps your data. Reminders arrive at 10:00, two days and one day before.")
            }
        }
    }
}

/// Dashboard notice for the last days.
struct SigningCard: View {
    var body: some View {
        if let info = SigningInfo.current, info.isSoon() {
            HStack(alignment: .top, spacing: 12) {
                Image(systemName: "signature").font(.title3.weight(.semibold)).foregroundStyle(info.color)
                VStack(alignment: .leading, spacing: 3) {
                    HStack {
                        Text("App signature").font(.subheadline.weight(.semibold))
                        Spacer()
                        Text(info.label).font(.footnote.weight(.semibold)).foregroundStyle(info.color)
                    }
                    Text("Vigil will not open after \(info.dateText). Connect your iPhone to your Mac and install it again; your data is kept.")
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
            .glassCard(cornerRadius: 22)
            .accessibilityElement(children: .combine)
        }
    }
}
