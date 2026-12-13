import Foundation
import Security

/// Where a synced inventory file lives on GitHub.
struct RemoteRef: Codable, Hashable {
    var owner: String
    var repo: String
    var branch: String
    var path: String
    var etag: String?
    var lastSync: Date?
    var lastError: String?

    var repoName: String { "\(owner)/\(repo)" }
    var webURL: URL? { URL(string: "https://github.com/\(owner)/\(repo)/blob/\(branch)/\(path)") }
}

/// A GitHub repository reference parsed from what the user typed.
struct RepoRef: Equatable {
    var owner: String
    var repo: String
    var branch: String?

    /// Accepts "owner/repo", "github.com/owner/repo", full URLs, ".git" suffixes and "/tree/<branch>" links.
    static func parse(_ input: String) -> RepoRef? {
        var s = input.trimmingCharacters(in: .whitespacesAndNewlines)
        if s.hasPrefix("git@github.com:") { s = String(s.dropFirst("git@github.com:".count)) }
        for prefix in ["https://", "http://"] where s.lowercased().hasPrefix(prefix) { s = String(s.dropFirst(prefix.count)) }
        if s.lowercased().hasPrefix("www.") { s = String(s.dropFirst(4)) }
        if s.lowercased().hasPrefix("github.com/") { s = String(s.dropFirst("github.com/".count)) }
        if let q = s.firstIndex(where: { $0 == "?" || $0 == "#" }) { s = String(s[..<q]) }
        let parts = s.split(separator: "/").map(String.init)
        guard parts.count >= 2 else { return nil }
        var repo = parts[1]
        if repo.hasSuffix(".git") { repo = String(repo.dropLast(4)) }
        // GitHub owners use letters, digits and hyphens; repository names may also use "." and "_", but not "." or "..".
        let ascii = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
        let ownerChars = ascii.union(CharacterSet(charactersIn: "-"))
        let repoChars = ascii.union(CharacterSet(charactersIn: "-_."))
        guard !parts[0].isEmpty, !repo.isEmpty, repo != ".", repo != "..",
              parts[0].unicodeScalars.allSatisfy(ownerChars.contains), repo.unicodeScalars.allSatisfy(repoChars.contains)
        else { return nil }
        var branch: String?
        if parts.count >= 4, parts[2] == "tree" { branch = parts[3...].joined(separator: "/") }
        return RepoRef(owner: parts[0], repo: repo, branch: branch)
    }
}

enum GitHubFiles {
    /// Folders that hold vendored or test copies rather than the project's own dependencies.
    static let skippedFolders: Set<String> = ["node_modules", "vendor", ".build", "pods", "testdata", "fixtures", "__fixtures__", "third_party", ".git"]

    /// Whether a repository path looks like an inventory file Vigil can read.
    static func isSupported(_ path: String) -> Bool {
        let parts = path.split(separator: "/").map { $0.lowercased() }
        guard let name = parts.last, !parts.dropLast().contains(where: skippedFolders.contains) else { return false }
        switch name {
        case "package-lock.json", "package.json", "yarn.lock", "pnpm-lock.yaml", "pom.xml", "go.mod", "gemfile.lock", "cargo.lock", "composer.lock", "package.resolved", "bom.json",
             "poetry.lock", "uv.lock", "gradle.lockfile", "packages.lock.json", "packages.config", "directory.packages.props":
            return true
        default:
            return name.hasSuffix(".cdx.json") || name.hasSuffix(".spdx.json")
                || name.hasSuffix(".csproj") || name.hasSuffix(".fsproj") || name.hasSuffix(".vbproj")
                || (name.hasSuffix(".lockfile") && parts.dropLast().last == "dependency-locks")
                || (name.hasPrefix("requirements") && name.hasSuffix(".txt"))
        }
    }

    /// Supported files, dropping a package.json when the same folder has a package-lock.json (exact versions win).
    static func select(_ paths: [String], limit: Int = 40) -> [String] {
        let supported = paths.filter(isSupported)
        let lockNames = ["package-lock.json", "yarn.lock", "pnpm-lock.yaml"]
        let folder = { (p: String) in (p as NSString).deletingLastPathComponent }
        let locked = Set(supported.filter { p in lockNames.contains { p.hasSuffix($0) } }.map(folder))
        // A NuGet lockfile has the full tree; the project file next to it only adds direct references.
        let nugetLocked = Set(supported.filter { $0.lowercased().hasSuffix("packages.lock.json") }.map(folder))
        let isProjectFile = { (p: String) in [".csproj", ".fsproj", ".vbproj"].contains { p.lowercased().hasSuffix($0) } }
        // With central package management the versions live in Directory.Packages.props, not in the projects below it.
        let central = supported.filter { $0.lowercased().hasSuffix("directory.packages.props") }.map(folder)
        let underCentral = { (p: String) in central.contains { root in root.isEmpty || p.hasPrefix(root + "/") } }
        return supported
            .filter { !($0.hasSuffix("package.json") && locked.contains(folder($0))) }
            .filter { !(isProjectFile($0) && (nugetLocked.contains(folder($0)) || underCentral($0))) }
            .sorted { ($0.components(separatedBy: "/").count, $0) < ($1.components(separatedBy: "/").count, $1) }
            .prefix(limit).map { $0 }
    }
}

struct GitHubClient {
    enum Failure: LocalizedError, Equatable {
        case notFound
        case unauthorized
        case rateLimited(reset: Date?)
        case tooLarge
        case http(Int)

        var errorDescription: String? {
            switch self {
            case .notFound: String(localized: "Repository or file not found. For a private repository, add a GitHub token.")
            case .unauthorized: String(localized: "GitHub rejected the token. Check that it is valid and can read this repository.")
            case .rateLimited(let reset):
                if let reset {
                    String(localized: "GitHub's hourly request limit was reached. Try again after \(reset.formatted(date: .omitted, time: .shortened)), or add a token for a higher limit.")
                } else {
                    String(localized: "GitHub's hourly request limit was reached. Try again later, or add a token for a higher limit.")
                }
            case .tooLarge: String(localized: "The file is larger than 20 MB.")
            case .http(let code): String(localized: "GitHub returned an error (\(code)).")
            }
        }
    }

    enum FileResult: Equatable {
        case unchanged
        case changed(Data, etag: String?)
    }

    var token: String?
    var session: URLSession = .shared

    private func request(_ path: String, accept: String = "application/vnd.github+json", etag: String? = nil) -> URLRequest {
        var r = URLRequest(url: URL(string: "https://api.github.com" + path)!)
        r.setValue(accept, forHTTPHeaderField: "Accept")
        r.setValue("2022-11-28", forHTTPHeaderField: "X-GitHub-Api-Version")
        r.setValue("Vigil-iOS", forHTTPHeaderField: "User-Agent")
        if let token, !token.isEmpty { r.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization") }
        if let etag { r.setValue(etag, forHTTPHeaderField: "If-None-Match") }
        r.timeoutInterval = 30
        return r
    }

    static func failure(for response: HTTPURLResponse) -> Failure {
        switch response.statusCode {
        case 401: return .unauthorized
        case 404: return .notFound
        case 403, 429:
            if response.value(forHTTPHeaderField: "X-RateLimit-Remaining") == "0" || response.statusCode == 429 {
                let reset = response.value(forHTTPHeaderField: "X-RateLimit-Reset").flatMap(TimeInterval.init).map(Date.init(timeIntervalSince1970:))
                return .rateLimited(reset: reset)
            }
            return .notFound
        default: return .http(response.statusCode)
        }
    }

    private func send(_ r: URLRequest) async throws -> (Data, HTTPURLResponse) {
        let (data, response) = try await session.data(for: r)
        guard let http = response as? HTTPURLResponse else { throw Failure.http(0) }
        return (data, http)
    }

    private static func escape(_ path: String) -> String {
        path.split(separator: "/").map { $0.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed.subtracting(CharacterSet(charactersIn: "/?#"))) ?? String($0) }
            .joined(separator: "/")
    }

    /// The repository's default branch.
    func defaultBranch(_ repo: RepoRef) async throws -> String {
        let (data, http) = try await send(request("/repos/\(repo.owner)/\(repo.repo)"))
        guard http.statusCode == 200 else { throw Self.failure(for: http) }
        let json = try JSONSerialization.jsonObject(with: data) as? [String: Any]
        return json?["default_branch"] as? String ?? "main"
    }

    /// Inventory files in the branch, found from the repository tree.
    func discover(_ repo: RepoRef, branch: String) async throws -> [String] {
        let (data, http) = try await send(request("/repos/\(repo.owner)/\(repo.repo)/git/trees/\(Self.escape(branch))?recursive=1"))
        guard http.statusCode == 200 else { throw Self.failure(for: http) }
        let json = try JSONSerialization.jsonObject(with: data) as? [String: Any]
        let paths = (json?["tree"] as? [[String: Any]] ?? []).compactMap { e -> String? in
            guard e["type"] as? String == "blob" else { return nil }
            if let size = e["size"] as? Int, size > InventoryParser.maxSize { return nil }
            return e["path"] as? String
        }
        return GitHubFiles.select(paths)
    }

    /// Downloads a file, or reports it unchanged when the ETag still matches (such requests do not use up the rate limit).
    func file(_ ref: RemoteRef) async throws -> FileResult {
        let path = "/repos/\(ref.owner)/\(ref.repo)/contents/\(Self.escape(ref.path))?ref=\(ref.branch.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? ref.branch)"
        let (data, http) = try await send(request(path, accept: "application/vnd.github.raw+json", etag: ref.etag))
        if http.statusCode == 304 { return .unchanged }
        guard http.statusCode == 200 else { throw Self.failure(for: http) }
        guard data.count <= InventoryParser.maxSize else { throw Failure.tooLarge }
        return .changed(data, etag: http.value(forHTTPHeaderField: "ETag"))
    }
}

/// The optional GitHub token, kept only in this device's Keychain.
enum GitHubToken {
    private static let service = "vigil.github"
    private static let account = "token"

    static func load() -> String? {
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service,
                                    kSecAttrAccount as String: account, kSecReturnData as String: true]
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess, let data = item as? Data else { return nil }
        return String(data: data, encoding: .utf8)
    }

    static var isSet: Bool { load()?.isEmpty == false }

    static func save(_ token: String) {
        delete()
        let value = token.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !value.isEmpty else { return }
        let item: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service,
                                   kSecAttrAccount as String: account, kSecValueData as String: Data(value.utf8),
                                   kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly]
        SecItemAdd(item as CFDictionary, nil)
    }

    static func delete() {
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service,
                                    kSecAttrAccount as String: account]
        SecItemDelete(query as CFDictionary)
    }
}
