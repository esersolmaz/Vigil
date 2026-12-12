import SwiftUI

/// Sheet for adding inventory files from a GitHub repository.
struct GitHubImportView: View {
    @EnvironmentObject var inventory: InventoryStore
    @Environment(\.dismiss) private var dismiss

    @State private var input = ""
    @State private var repo: RepoRef?
    @State private var branch = ""
    @State private var found: [String] = []
    @State private var selected: Set<String> = []
    @State private var searched = false
    @State private var busy = false
    @State private var error: String?
    @State private var showToken = false

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField("owner/repository or GitHub link", text: $input)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .keyboardType(.URL)
                        .submitLabel(.search)
                        .onSubmit { Task { await find() } }
                    Button {
                        Task { await find() }
                    } label: {
                        HStack {
                            Label("Find inventory files", systemImage: "magnifyingglass")
                            if busy { Spacer(); ProgressView() }
                        }
                    }
                    .disabled(RepoRef.parse(input) == nil || busy)
                } footer: {
                    Text("Vigil looks for lockfiles, requirements.txt, go.mod, Package.resolved and SBOMs in the repository and checks them again on every refresh.")
                }

                if let error {
                    Section { Text(error).font(.footnote).foregroundStyle(Theme.warning) }
                }

                if searched, let repo {
                    Section {
                        if found.isEmpty {
                            Text("No supported files were found in this branch.").foregroundStyle(.secondary)
                        }
                        ForEach(found, id: \.self) { path in
                            Toggle(isOn: Binding(
                                get: { selected.contains(path) },
                                set: { if $0 { selected.insert(path) } else { selected.remove(path) } }
                            )) {
                                VStack(alignment: .leading, spacing: 1) {
                                    Text((path as NSString).lastPathComponent).font(.subheadline)
                                    let folder = (path as NSString).deletingLastPathComponent
                                    Text(folder.isEmpty ? String(localized: "Repository root") : folder)
                                        .font(.caption).foregroundStyle(.secondary).lineLimit(1)
                                }
                            }
                        }
                    } header: {
                        Text("\(repo.owner)/\(repo.repo) · \(branch)")
                    }
                }

                Section {
                    Button {
                        showToken = true
                    } label: {
                        LabeledContent("GitHub token") {
                            Text(GitHubToken.isSet ? String(localized: "Saved") : String(localized: "Not set"))
                        }
                    }
                    .foregroundStyle(.primary)
                } footer: {
                    Text("Public repositories need no token. A token is needed for private repositories and raises the hourly limit.")
                }
            }
            .navigationTitle("Add from GitHub")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button(selected.isEmpty ? String(localized: "Add") : String(localized: "Add \(selected.count)")) {
                        Task { await add() }
                    }
                    .disabled(selected.isEmpty || busy)
                }
            }
            .sheet(isPresented: $showToken) { GitHubTokenView() }
        }
    }

    private func find() async {
        guard var ref = RepoRef.parse(input) else { return }
        busy = true
        error = nil
        defer { busy = false }
        let client = GitHubClient(token: GitHubToken.load())
        do {
            let b: String
            if let given = ref.branch { b = given } else { b = try await client.defaultBranch(ref) }
            ref.branch = b
            let paths = try await client.discover(ref, branch: b)
            repo = ref
            branch = b
            found = paths
            let existing = Set(inventory.sources.compactMap { $0.remote }.filter { $0.repoName == "\(ref.owner)/\(ref.repo)" }.map(\.path))
            selected = Set(paths.filter { !existing.contains($0) })
            searched = true
        } catch {
            self.error = error.localizedDescription
            searched = false
        }
    }

    private func add() async {
        guard let repo else { return }
        busy = true
        defer { busy = false }
        let errors = await inventory.addFromGitHub(repo, branch: branch, paths: found.filter(selected.contains))
        if errors.isEmpty {
            dismiss()
        } else {
            error = errors.joined(separator: "\n")
        }
    }
}

/// Entering or removing the optional GitHub token.
struct GitHubTokenView: View {
    @Environment(\.dismiss) private var dismiss
    @State private var token = ""
    @State private var isSet = GitHubToken.isSet

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    SecureField(isSet ? String(localized: "Replace the saved token") : String(localized: "Paste your token"), text: $token)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    if isSet {
                        Button("Remove token", role: .destructive) {
                            GitHubToken.delete()
                            isSet = false
                        }
                    }
                } footer: {
                    Text("Create a fine-grained token on GitHub with read-only access to Contents for the repositories you want. It is stored only in this iPhone's Keychain and sent only to api.github.com.")
                }
            }
            .navigationTitle("GitHub token")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save") {
                        GitHubToken.save(token)
                        dismiss()
                    }
                    .disabled(token.trimmingCharacters(in: .whitespaces).isEmpty)
                }
            }
        }
    }
}

/// "GitHub · synced 10 min ago" line for a synced source.
struct RemoteStatus: View {
    let remote: RemoteRef

    var body: some View {
        if let err = remote.lastError {
            Label(err, systemImage: "exclamationmark.triangle.fill")
                .font(.caption).foregroundStyle(Theme.warning).lineLimit(2)
        } else if let date = remote.lastSync {
            Text("Synced \(date, format: .relative(presentation: .named))").font(.caption).foregroundStyle(.secondary)
        }
    }
}
