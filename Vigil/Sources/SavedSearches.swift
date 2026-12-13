import SwiftUI

// MARK: Model

/// A named feed filter with a search text and optional score and period limits.
struct SavedSearch: Codable, Hashable, Identifiable {
    enum Period: Int, Codable, CaseIterable, Identifiable {
        case any = 0, day = 1, week = 7, month = 30
        var id: Int { rawValue }
        var title: String {
            switch self {
            case .any: String(localized: "Any time")
            case .day: String(localized: "Last 24 hours")
            case .week: String(localized: "Last 7 days")
            case .month: String(localized: "Last 30 days")
            }
        }
    }

    var id = UUID()
    var name: String
    var filter: FeedFilter = .all
    var query: String = ""
    var minScore: Double?
    var period: Period = .any
    var notify = false

    static let scoreSteps: [Double] = [4, 7, 9]

    var trimmedQuery: String { query.trimmingCharacters(in: .whitespacesAndNewlines) }

    /// Short description, e.g. "KEV · “fortinet” · CVSS 7+ · Last 7 days".
    var summary: String {
        var parts = [filter.title]
        if !trimmedQuery.isEmpty { parts.append("“\(trimmedQuery)”") }
        if let s = minScore { parts.append("CVSS \(s.formatted(.number.precision(.fractionLength(0))))+") }
        if period != .any { parts.append(period.title) }
        return parts.joined(separator: " · ")
    }

    @MainActor
    func select(_ items: [Vuln], settings: AlertSettings, exploits: ExploitIndex, now: Date = Date()) -> [Vuln] {
        let start = period == .any ? nil : now.addingTimeInterval(-Double(period.rawValue) * 86_400)
        let q = trimmedQuery
        return filter.select(items, settings: settings, exploits: exploits, now: now).filter { v in
            if let start, v.activityDate < start { return false }
            if let m = minScore, (v.score ?? 0) < m { return false }
            return q.isEmpty || v.matches(query: q)
        }
    }
}

extension FeedFilter: Codable {}

extension Vuln {
    /// The feed's search: id, title, description, vendor and product names. Several words must all appear.
    func matches(query: String) -> Bool {
        let words = query.split(whereSeparator: \.isWhitespace).map { Self.fold(String($0)) }
        guard !words.isEmpty else { return true }
        let names = allProducts.flatMap { [$0.vendor, $0.product] }
        let fields = ([id, title, summary, vendor ?? "", product ?? ""] + names).map(Self.fold)
        return words.allSatisfy { w in fields.contains { $0.contains(w) } }
    }

    /// Lowercased without accents; Turkish dotted and dotless i become "i" so "mıcrosoft" finds Microsoft.
    static func fold(_ s: String) -> String {
        s.replacingOccurrences(of: "ı", with: "i").replacingOccurrences(of: "İ", with: "i")
            .folding(options: [.caseInsensitive, .diacriticInsensitive], locale: Locale(identifier: "en_US_POSIX"))
    }
}

// MARK: Store

@MainActor
final class SavedSearchStore: ObservableObject {
    static let shared = SavedSearchStore()
    private static let key = "savedSearches.v1"

    @Published private(set) var searches: [SavedSearch] = []
    /// The saved search shown in the feed instead of the filter chips.
    @Published var active: SavedSearch.ID?

    private init() {
        searches = UserDefaults.standard.data(forKey: Self.key)
            .flatMap { try? JSONDecoder().decode([SavedSearch].self, from: $0) } ?? []
    }

    func search(_ id: SavedSearch.ID?) -> SavedSearch? { searches.first { $0.id == id } }

    /// Adds or updates. Turning notifications on marks what already matches as seen, so only new entries alert.
    func save(_ s: SavedSearch) {
        let wasNotifying = search(s.id)?.notify ?? false
        if let i = searches.firstIndex(where: { $0.id == s.id }) { searches[i] = s } else { searches.append(s) }
        persist()
        if s.notify && !wasNotifying { VulnStore.shared.markSeen(search: s) }
    }

    func remove(_ id: SavedSearch.ID) {
        searches.removeAll { $0.id == id }
        if active == id { active = nil }
        persist()
    }

    func move(from: IndexSet, to: Int) {
        searches.move(fromOffsets: from, toOffset: to)
        persist()
    }

    /// From a backup: replaces searches with the same id, adds the rest.
    func restore(_ list: [SavedSearch]) {
        for s in list { save(s) }
    }

    private func persist() {
        if let data = try? JSONEncoder().encode(searches) { UserDefaults.standard.set(data, forKey: Self.key) }
    }
}

// MARK: Views

/// Create or edit a saved search; `onSave` runs after storing it.
struct SavedSearchEditor: View {
    @Environment(\.dismiss) private var dismiss
    @EnvironmentObject var store: VulnStore
    @EnvironmentObject var exploits: ExploitIndex
    @State var search: SavedSearch
    let isNew: Bool
    var onSave: (SavedSearch) -> Void = { _ in }

    private var matchCount: Int { search.select(store.items, settings: store.settings, exploits: exploits).count }
    private var canSave: Bool { !search.name.trimmingCharacters(in: .whitespaces).isEmpty }

    var body: some View {
        Form {
            Section {
                TextField("Name", text: $search.name)
            }
            Section {
                Picker("Show", selection: $search.filter) {
                    ForEach(FeedFilter.allCases) { Text($0.title).tag($0) }
                }
                TextField("Search text, e.g. fortinet vpn", text: $search.query)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                Picker("Minimum CVSS", selection: $search.minScore) {
                    Text("Any").tag(Double?.none)
                    ForEach(SavedSearch.scoreSteps, id: \.self) { s in
                        Text("\(s.formatted(.number.precision(.fractionLength(0))))+").tag(Double?.some(s))
                    }
                }
                Picker("Period", selection: $search.period) {
                    ForEach(SavedSearch.Period.allCases) { Text($0.title).tag($0) }
                }
            } header: { Text("Criteria") } footer: {
                Text("\(matchCount) entries match now. All words of the search text must appear in the CVE id, title, description, vendor or product.")
            }
            Section {
                Toggle("Notify on new matches", isOn: $search.notify)
            } footer: {
                Text("New entries from the last 3 days that match are notified once, unless another rule already notified them. With the daily digest on they wait for the digest.")
            }
        }
        .navigationTitle(isNew ? String(localized: "Save search") : search.name)
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .confirmationAction) {
                Button("Save") {
                    search.name = search.name.trimmingCharacters(in: .whitespaces)
                    SavedSearchStore.shared.save(search)
                    onSave(search)
                    dismiss()
                }
                .disabled(!canSave)
            }
            if isNew {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
            }
        }
    }
}

/// Settings section listing the saved searches.
struct SavedSearchesSection: View {
    @EnvironmentObject var store: VulnStore
    @EnvironmentObject var exploits: ExploitIndex
    @ObservedObject private var saved = SavedSearchStore.shared
    @State private var creating = false

    var body: some View {
        Section {
            ForEach(saved.searches) { s in
                NavigationLink {
                    SavedSearchEditor(search: s, isNew: false)
                } label: {
                    SavedSearchRow(search: s, count: s.select(store.items, settings: store.settings, exploits: exploits).count)
                }
            }
            .onDelete { idx in idx.map { saved.searches[$0].id }.forEach(saved.remove) }
            .onMove(perform: saved.move)
            Button("Add saved search", systemImage: "plus") { creating = true }
        } header: { Text("Saved searches") } footer: {
            Text("Open them from the Feed's list menu. A saved search can notify you when a new entry matches it.")
        }
        .sheet(isPresented: $creating) {
            NavigationStack { SavedSearchEditor(search: SavedSearch(name: ""), isNew: true) }
        }
    }
}

struct SavedSearchRow: View {
    let search: SavedSearch
    let count: Int

    var body: some View {
        HStack {
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text(search.name)
                    if search.notify {
                        Image(systemName: "bell.fill").font(.caption2).foregroundStyle(.secondary)
                            .accessibilityLabel("Notifies")
                    }
                }
                Text(search.summary).font(.caption).foregroundStyle(.secondary).lineLimit(1)
            }
            Spacer()
            Text(count, format: .number).font(.subheadline.monospacedDigit()).foregroundStyle(.secondary)
        }
    }
}

/// Shown above the feed while a saved search is open.
struct ActiveSearchBar: View {
    let search: SavedSearch
    var edit: () -> Void
    var close: () -> Void

    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: "bookmark.fill").foregroundStyle(Theme.accent)
            VStack(alignment: .leading, spacing: 1) {
                Text(search.name).font(.subheadline.weight(.semibold))
                Text(search.summary).font(.caption).foregroundStyle(.secondary).lineLimit(1)
            }
            Spacer()
            Button("Edit", systemImage: "slider.horizontal.3", action: edit).labelStyle(.iconOnly)
            Button("Close saved search", systemImage: "xmark.circle.fill", action: close)
                .labelStyle(.iconOnly).foregroundStyle(.secondary)
        }
        .buttonStyle(.borderless)
    }
}
