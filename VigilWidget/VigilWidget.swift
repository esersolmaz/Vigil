import SwiftUI
import WidgetKit

// MARK: Timeline

struct VigilEntry: TimelineEntry {
    var date: Date
    var snapshot: WidgetSnapshot?
}

struct VigilProvider: TimelineProvider {
    func placeholder(in context: Context) -> VigilEntry { VigilEntry(date: Date(), snapshot: .preview) }

    func getSnapshot(in context: Context, completion: @escaping (VigilEntry) -> Void) {
        completion(VigilEntry(date: Date(), snapshot: context.isPreview ? (WidgetSnapshot.load() ?? .preview) : WidgetSnapshot.load()))
    }

    /// The app pushes fresh data and reloads timelines; the hourly entry only keeps the "updated" time honest.
    func getTimeline(in context: Context, completion: @escaping (Timeline<VigilEntry>) -> Void) {
        let entry = VigilEntry(date: Date(), snapshot: WidgetSnapshot.load())
        completion(Timeline(entries: [entry], policy: .after(Date().addingTimeInterval(3600))))
    }
}

// MARK: Bundle

@main
struct VigilWidgets: WidgetBundle {
    var body: some Widget {
        StatusWidget()
        KEVWidget()
    }
}

/// Status shield and open counts; lock screen and home screen.
struct StatusWidget: Widget {
    var body: some WidgetConfiguration {
        StaticConfiguration(kind: "status", provider: VigilProvider()) { entry in
            StatusWidgetView(entry: entry)
                .containerBackground(for: .widget) { WidgetBackground() }
        }
        .configurationDisplayName("Security status")
        .description("Your status, open alerts and inventory findings at a glance.")
        .supportedFamilies([.systemSmall, .accessoryCircular, .accessoryRectangular, .accessoryInline])
    }
}

/// Latest actively exploited vulnerabilities and the iOS update state.
struct KEVWidget: Widget {
    var body: some WidgetConfiguration {
        StaticConfiguration(kind: "kev", provider: VigilProvider()) { entry in
            KEVWidgetView(entry: entry)
                .containerBackground(for: .widget) { WidgetBackground() }
        }
        .configurationDisplayName("Actively exploited")
        .description("The newest entries in the CISA KEV catalog and whether your iPhone needs an update.")
        .supportedFamilies([.systemMedium, .systemLarge])
    }
}

// MARK: Shared pieces

struct WidgetBackground: View {
    var body: some View {
        LinearGradient(colors: [Theme.accent.opacity(0.18), Theme.accent2.opacity(0.06)], startPoint: .topLeading, endPoint: .bottomTrailing)
    }
}

extension WidgetSnapshot.Level {
    var color: Color {
        switch self {
        case .loading: Theme.accent
        case .calm: Theme.good
        case .attention: Theme.warning
        case .action: Theme.critical
        }
    }
}

struct NoDataView: View {
    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Image(systemName: "shield.lefthalf.filled").font(.title2).foregroundStyle(Theme.accent)
            Text("Open Vigil once to load data.").font(.caption).foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
    }
}

struct UpdatedLabel: View {
    let date: Date
    var body: some View {
        // Clock time of the last refresh; a relative timer would tick every second.
        Text(date, format: .dateTime.hour().minute()).font(.caption2).foregroundStyle(.secondary).monospacedDigit()
    }
}

// MARK: Status views

struct StatusWidgetView: View {
    @Environment(\.widgetFamily) var family
    let entry: VigilEntry

    var body: some View {
        if let s = entry.snapshot {
            content(s).widgetURL(URL(string: s.openTotal > 0 ? "vigil://feed" : "vigil://dashboard"))
        } else if family == .accessoryInline {
            Label("Vigil", systemImage: "shield.lefthalf.filled")
        } else if family == .accessoryCircular {
            Image(systemName: "shield.lefthalf.filled").font(.title)
        } else {
            NoDataView()
        }
    }

    @ViewBuilder
    private func content(_ s: WidgetSnapshot) -> some View {
        switch family {
        case .accessoryInline:
            if s.openTotal > 0 {
                Label("\(s.openTotal) open", systemImage: s.symbol)
            } else {
                Label("All clear", systemImage: s.symbol)
            }
        case .accessoryCircular:
            ZStack {
                AccessoryWidgetBackground()
                VStack(spacing: 0) {
                    Image(systemName: s.symbol).font(.system(size: 15, weight: .semibold))
                    Text("\(s.openTotal)").font(.system(size: 17, weight: .bold, design: .rounded)).minimumScaleFactor(0.6)
                }
            }
            .widgetAccentable()
        case .accessoryRectangular:
            VStack(alignment: .leading, spacing: 1) {
                Label(s.headline, systemImage: s.symbol).font(.headline).lineLimit(1).widgetAccentable()
                Text("\(s.openAlerts) alerts · \(s.newKEV7d) new KEV").font(.caption).lineLimit(1)
                if let ios = s.pendingIOS {
                    Text("\(ios) pending").font(.caption).lineLimit(1)
                } else if s.hasInventory {
                    Text("Inventory: \(s.inventoryOpen) open").font(.caption).lineLimit(1)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        default:
            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Image(systemName: s.symbol).font(.title2).foregroundStyle(s.level.color)
                    Spacer()
                    UpdatedLabel(date: s.updated)
                }
                Text(s.headline).font(.subheadline.weight(.semibold)).lineLimit(3).minimumScaleFactor(0.8)
                Spacer(minLength: 0)
                HStack(spacing: 12) {
                    count(s.openAlerts, "bell.badge.fill", Theme.accent)
                    count(s.newKEV7d, "flame.fill", Theme.critical)
                    if s.hasInventory { count(s.inventoryOpen, "shippingbox.fill", Theme.accent2) }
                }
            }
        }
    }

    private func count(_ n: Int, _ icon: String, _ tint: Color) -> some View {
        HStack(spacing: 3) {
            Image(systemName: icon).font(.caption2).foregroundStyle(tint)
            Text("\(n)").font(.caption.weight(.semibold)).monospacedDigit()
        }
    }
}

// MARK: KEV views

struct KEVWidgetView: View {
    @Environment(\.widgetFamily) var family
    let entry: VigilEntry

    var body: some View {
        if let s = entry.snapshot {
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 6) {
                    Image(systemName: s.symbol).foregroundStyle(s.level.color)
                    Text(s.headline).font(.subheadline.weight(.semibold)).lineLimit(1).minimumScaleFactor(0.75)
                    Spacer(minLength: 4)
                    UpdatedLabel(date: s.updated)
                }
                if s.latestKEV.isEmpty {
                    Text("No KEV entries yet.").font(.caption).foregroundStyle(.secondary)
                } else {
                    ForEach(s.latestKEV.prefix(family == .systemLarge ? 3 : 2)) { item in
                        Link(destination: URL(string: "vigil://cve/\(item.id)")!) { row(item) }
                    }
                }
                Spacer(minLength: 0)
                Link(destination: URL(string: "vigil://apple")!) {
                    if let ios = s.pendingIOS {
                        Label("\(ios) is available · you have iOS \(s.installedIOS)", systemImage: "exclamationmark.triangle.fill")
                            .foregroundStyle(Theme.warning)
                    } else {
                        Label("iOS \(s.installedIOS) is up to date", systemImage: "checkmark.circle.fill")
                            .foregroundStyle(.secondary)
                    }
                }
                .font(.caption2).lineLimit(1)
            }
            .widgetURL(URL(string: "vigil://kev"))
        } else {
            NoDataView()
        }
    }

    private func row(_ item: WidgetSnapshot.Item) -> some View {
        HStack(alignment: .top, spacing: 8) {
            Image(systemName: "flame.fill").font(.caption).foregroundStyle(Theme.critical)
            VStack(alignment: .leading, spacing: 1) {
                Text(item.title).font(.caption.weight(.medium)).lineLimit(family == .systemLarge ? 2 : 1)
                Text(item.id).font(.caption2).foregroundStyle(.secondary)
            }
            Spacer(minLength: 4)
            if let score = item.score {
                Text(String(format: "%.1f", score)).font(.caption2.weight(.bold)).monospacedDigit()
                    .padding(.horizontal, 5).padding(.vertical, 2)
                    .background(Theme.scoreColor(score).opacity(0.2), in: Capsule())
            }
        }
    }
}

#Preview(as: .systemSmall) { StatusWidget() } timeline: { VigilEntry(date: .now, snapshot: .preview) }
#Preview(as: .systemMedium) { KEVWidget() } timeline: { VigilEntry(date: .now, snapshot: .preview) }
