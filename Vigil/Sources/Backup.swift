import SwiftUI
import UniformTypeIdentifiers

// MARK: Model

/// Everything the user set up or decided, in one JSON file: alert settings and watched products,
/// triage decisions, notes and (optionally) the inventory. Never the GitHub token, which stays in the Keychain.
struct VigilBackup: Codable, Equatable {
    static let formatID = "vigil-backup"
    static let currentVersion = 1

    var format = formatID
    var version = currentVersion
    var created: Date
    var appVersion: String?
    var settings: AlertSettings
    var triage: TriageBook
    var notes: NoteBook
    var inventory: [InventorySource]?
    var savedSearches: [SavedSearch]?
    var deadlines: DeadlineBook?

    private struct Header: Decodable { let format: String?; let version: Int? }

    static let encoder: JSONEncoder = {
        let e = JSONEncoder()
        e.outputFormatting = [.prettyPrinted, .sortedKeys]
        e.dateEncodingStrategy = .iso8601
        return e
    }()

    static let decoder: JSONDecoder = {
        let d = JSONDecoder()
        d.dateDecodingStrategy = .iso8601
        return d
    }()

    static func isBackup(_ data: Data) -> Bool {
        (try? decoder.decode(Header.self, from: data))?.format == formatID
    }

    enum ReadError: LocalizedError, Equatable {
        case notBackup, newerVersion(Int)
        var errorDescription: String? {
            switch self {
            case .notBackup: String(localized: "This file is not a Vigil backup.")
            case .newerVersion(let v): String(localized: "This backup was made by a newer version of Vigil (format \(v)). Update the app first.")
            }
        }
    }

    static func read(_ data: Data) throws -> VigilBackup {
        guard let header = try? decoder.decode(Header.self, from: data), header.format == formatID else { throw ReadError.notBackup }
        if let v = header.version, v > currentVersion { throw ReadError.newerVersion(v) }
        return try decoder.decode(VigilBackup.self, from: data)
    }

    func data() throws -> Data { try Self.encoder.encode(self) }

    var fileName: String {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "yyyy-MM-dd"
        return "Vigil-backup-\(f.string(from: created)).json"
    }

    var packageCount: Int { inventory?.reduce(0) { $0 + $1.packages.count } ?? 0 }
}

extension TriageBook {
    /// Adds `other`'s decisions; for a key in both, the later decision wins.
    mutating func merge(_ other: TriageBook) {
        for (k, e) in other.entries where (entries[k]?.date ?? .distantPast) < e.date { setEntry(k, e) }
    }
}

// MARK: Making and restoring

@MainActor
enum BackupManager {
    static func make(includeInventory: Bool, now: Date = Date()) -> VigilBackup {
        VigilBackup(created: now,
                    appVersion: Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String,
                    settings: VulnStore.shared.settings,
                    triage: TriageStore.shared.book,
                    notes: NoteStore.shared.book,
                    inventory: includeInventory ? InventoryStore.shared.sources : nil,
                    savedSearches: SavedSearchStore.shared.searches,
                    deadlines: DeadlineStore.shared.book)
    }

    struct RestoreOptions {
        var settings = true
        var decisions = true
        var inventory = true
    }

    /// Settings are replaced; decisions and notes are merged (the newer one wins); inventory files are added,
    /// replacing a file of the same name and format.
    static func restore(_ b: VigilBackup, options: RestoreOptions) {
        if options.settings {
            VulnStore.shared.settings = b.settings
            SavedSearchStore.shared.restore(b.savedSearches ?? [])
        }
        if options.decisions {
            TriageStore.shared.merge(b.triage)
            NoteStore.shared.merge(b.notes)
            if let d = b.deadlines { DeadlineStore.shared.merge(d) }
        }
        if options.inventory, let sources = b.inventory, !sources.isEmpty {
            InventoryStore.shared.restore(sources)
        }
        // Linked products take the restored inventory's versions.
        InventoryStore.followInventory(InventoryStore.shared.sources)
    }
}

/// A backup file opened from another app ("Open in Vigil"), waiting for the user to confirm.
@MainActor
final class BackupCenter: ObservableObject {
    static let shared = BackupCenter()
    @Published var pending: VigilBackup?
}

struct BackupDocument: FileDocument {
    static var readableContentTypes: [UTType] { [.json] }
    let data: Data

    init(_ backup: VigilBackup) throws { data = try backup.data() }
    init(configuration: ReadConfiguration) throws { data = configuration.file.regularFileContents ?? Data() }

    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper { FileWrapper(regularFileWithContents: data) }
}

// MARK: Views

/// Settings section: export to Files, or pick a backup to restore.
struct BackupSection: View {
    @EnvironmentObject var inventory: InventoryStore
    @AppStorage("backupIncludesInventory") private var includeInventory = true
    @State private var exporting: BackupDocument?
    @State private var exportName = ""
    @State private var importing = false
    @State private var toRestore: VigilBackup?
    @State private var message: String?

    var body: some View {
        Section {
            Toggle("Include inventory", isOn: $includeInventory)
            Button("Export backup", systemImage: "square.and.arrow.up") {
                do {
                    let b = BackupManager.make(includeInventory: includeInventory)
                    exportName = b.fileName
                    exporting = try BackupDocument(b)
                } catch {
                    message = error.localizedDescription
                }
            }
            Button("Restore from backup", systemImage: "square.and.arrow.down") { importing = true }
        } header: { Text("Backup") } footer: {
            Text("One JSON file with your settings, watched products, keywords, saved searches, statuses and notes\(includeInventory ? String(localized: ", and your inventory") : ""). The GitHub token is never included. Save it to Files or iCloud Drive; opening it with Vigil restores it.")
        }
        .fileExporter(isPresented: Binding(get: { exporting != nil }, set: { if !$0 { exporting = nil } }),
                      document: exporting, contentType: .json, defaultFilename: exportName) { result in
            if case .failure(let error) = result { message = error.localizedDescription }
        }
        .fileImporter(isPresented: $importing, allowedContentTypes: [.json]) { result in
            switch result {
            case .success(let url):
                let scoped = url.startAccessingSecurityScopedResource()
                defer { if scoped { url.stopAccessingSecurityScopedResource() } }
                do { toRestore = try VigilBackup.read(Data(contentsOf: url)) } catch { message = error.localizedDescription }
            case .failure(let error):
                message = error.localizedDescription
            }
        }
        .sheet(item: Binding(get: { toRestore.map(IdentifiedBackup.init) }, set: { if $0 == nil { toRestore = nil } })) {
            RestoreSheet(backup: $0.backup)
        }
        .alert("Backup", isPresented: Binding(get: { message != nil }, set: { if !$0 { message = nil } })) {
            Button("OK") { message = nil }
        } message: { Text(message ?? "") }
    }
}

struct IdentifiedBackup: Identifiable {
    let backup: VigilBackup
    var id: Date { backup.created }
}

/// What a backup holds and what to restore from it.
struct RestoreSheet: View {
    @Environment(\.dismiss) private var dismiss
    let backup: VigilBackup
    @State private var options = BackupManager.RestoreOptions()
    @State private var done = false

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    LabeledContent("Created", value: backup.created.formatted(date: .abbreviated, time: .shortened))
                    if let v = backup.appVersion { LabeledContent("App version", value: v) }
                }
                Section {
                    Toggle(isOn: $options.settings) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Settings and watched products")
                            Text("\(backup.settings.products.count) products, \(backup.settings.keywords.count) keywords, \(backup.savedSearches?.count ?? 0) saved searches")
                                .font(.caption).foregroundStyle(.secondary)
                        }
                    }
                    Toggle(isOn: $options.decisions) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Statuses and notes")
                            Text("\(backup.triage.entries.count) statuses, \(backup.notes.count) notes")
                                .font(.caption).foregroundStyle(.secondary)
                        }
                    }
                    if let inv = backup.inventory, !inv.isEmpty {
                        Toggle(isOn: $options.inventory) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text("Inventory")
                                Text("\(inv.count) files, \(backup.packageCount) packages")
                                    .font(.caption).foregroundStyle(.secondary)
                            }
                        }
                    }
                } footer: {
                    Text("Settings are replaced. Statuses and notes are merged with the ones on this iPhone; where both have one, the newer wins. Inventory files replace files of the same name. Private GitHub repositories need the token added again.")
                }
                Section {
                    Button("Restore") {
                        BackupManager.restore(backup, options: options)
                        done = true
                    }
                    .disabled(!options.settings && !options.decisions && !(options.inventory && backup.inventory?.isEmpty == false))
                }
            }
            .navigationTitle("Restore backup")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } } }
            .alert("Backup restored", isPresented: $done) {
                Button("OK") { dismiss() }
            }
        }
    }
}
