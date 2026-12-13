import SwiftUI

// MARK: Model

struct Note: Codable, Equatable {
    var text: String
    var updated: Date
}

/// Free-text notes on CVEs and inventory findings, keyed like triage (`TriageBook.key`).
/// Kept apart from triage so a note outlives a decision being reopened or pruned.
struct NoteBook: Codable, Equatable {
    private(set) var notes: [String: Note] = [:]

    static let maxLength = 2000

    func note(_ key: String) -> Note? { notes[key] }

    /// An empty text removes the note.
    mutating func set(_ key: String, _ text: String, now: Date = Date()) {
        let t = String(text.trimmingCharacters(in: .whitespacesAndNewlines).prefix(Self.maxLength))
        if t.isEmpty {
            notes[key] = nil
        } else if notes[key]?.text != t {
            notes[key] = Note(text: t, updated: now)
        }
    }

    /// Adds `other`'s notes; for a key in both, the more recently edited note wins.
    mutating func merge(_ other: NoteBook) {
        for (k, n) in other.notes where (notes[k]?.updated ?? .distantPast) < n.updated { notes[k] = n }
    }

    var count: Int { notes.count }
}

// MARK: Store

@MainActor
final class NoteStore: ObservableObject {
    static let shared = NoteStore()
    private static let storageKey = "notes.v1"

    @Published private(set) var book: NoteBook

    private init() {
        book = (try? JSONDecoder().decode(NoteBook.self, from: UserDefaults.standard.data(forKey: Self.storageKey) ?? Data())) ?? NoteBook()
    }

    func note(_ key: String) -> Note? { book.note(key) }

    func set(_ key: String, _ text: String) {
        var b = book
        b.set(key, text)
        guard b != book else { return }
        book = b
        save()
    }

    func replace(with other: NoteBook) {
        book = other
        save()
    }

    func merge(_ other: NoteBook) {
        book.merge(other)
        save()
    }

    private func save() {
        if let data = try? JSONEncoder().encode(book) { UserDefaults.standard.set(data, forKey: Self.storageKey) }
    }
}

// MARK: Views

/// "Note" section for detail screens; saves as you type.
struct NoteSection: View {
    @EnvironmentObject var notes: NoteStore
    let key: String
    @State private var text = ""
    @State private var loaded = false
    @FocusState private var focused: Bool

    var body: some View {
        Section {
            TextField("Add a note, e.g. patch planned for Friday", text: $text, axis: .vertical)
                .lineLimit(2...8)
                .focused($focused)
                .onChange(of: text) { if loaded { notes.set(key, text) } }
            if focused {
                Button("Done") { focused = false }
            }
        } header: { Text("Note") } footer: {
            if let n = notes.note(key) {
                Text("Edited \(n.updated.formatted(date: .abbreviated, time: .shortened)). Notes stay on this iPhone and are included in backups.")
            } else {
                Text("Notes stay on this iPhone and are included in backups.")
            }
        }
        .onAppear {
            text = notes.note(key)?.text ?? ""
            loaded = true
        }
    }
}

/// Small icon on list rows of items with a note.
struct NoteBadge: View {
    @EnvironmentObject var notes: NoteStore
    let key: String

    var body: some View {
        if notes.note(key) != nil {
            Image(systemName: "note.text")
                .font(.footnote)
                .foregroundStyle(.secondary)
                .accessibilityLabel("Has a note")
        }
    }
}
