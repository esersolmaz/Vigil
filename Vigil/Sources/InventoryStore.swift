import Foundation

/// Imported dependency lists and their OSV.dev scan results.
@MainActor
final class InventoryStore: ObservableObject {
    static let shared = InventoryStore()

    struct AffectedPackage: Hashable, Identifiable {
        let package: InventoryPackage
        let sources: [String]
        let fixed: String?
        var id: String { package.id }
    }

    /// One vulnerability, possibly reported under several ids (GHSA, PYSEC, CVE…), with the packages it hits.
    struct Finding: Hashable, Identifiable {
        let advisory: OSVAdvisory
        let otherIDs: [String]
        let packages: [AffectedPackage]
        var id: String { advisory.id }
        var allIDs: [String] { [advisory.id] + otherIDs }
    }

    @Published private(set) var sources: [InventorySource] = [] {
        didSet { if sources != oldValue { Self.followInventory(sources) } }
    }

    /// Keeps the versions of products linked to inventory packages current.
    static func followInventory(_ sources: [InventorySource]) {
        VulnStore.shared.settings.applyInventory(sources.flatMap(\.packages))
    }
    @Published private(set) var advisories: [String: OSVAdvisory] = [:]
    /// Package id → advisory ids from the last scan.
    @Published private(set) var hits: [String: [String]] = [:]
    @Published private(set) var isScanning = false
    @Published private(set) var lastScan: Date?
    @Published private(set) var lastError: String?
    @Published private(set) var findings: [Finding] = []
    @Published var openAdvisory: String?
    /// Result of a file opened from another app ("Open in Vigil"), shown once on the inventory screen.
    @Published var openNotice: String?

    private let client = OSVClient()
    private let defaults = UserDefaults.standard
    private var seen: Set<String>
    private static let seenKey = "inventorySeen.v1"
    private static func exploitKey(_ id: String) -> String { "exploit|\(id)" }
    /// Background refreshes rescan at most this often; OSV data changes slowly.
    private let rescanInterval: TimeInterval = 3 * 3600

    private struct ScanCache: Codable {
        var advisories: [String: OSVAdvisory]
        var hits: [String: [String]]
        var lastScan: Date?
    }

    private init() {
        seen = Set(defaults.stringArray(forKey: Self.seenKey) ?? [])
        sources = Self.load([InventorySource].self, from: Self.sourcesURL) ?? []
        if let cache = Self.load(ScanCache.self, from: Self.cacheURL) {
            advisories = cache.advisories
            hits = cache.hits
            lastScan = cache.lastScan
        }
        rebuildFindings()
    }

    // MARK: Derived values

    var packageCount: Int { Set(sources.flatMap(\.packages)).count }

    var vulnerablePackageIDs: Set<String> { Set(hits.filter { !$0.value.isEmpty }.keys) }

    func vulnerableCount(in source: InventorySource) -> Int {
        let ids = vulnerablePackageIDs
        return source.packages.filter { ids.contains($0.id) }.count
    }

    func finding(for id: String) -> Finding? { findings.first { $0.allIDs.contains(id) } }

    func findings(for pkg: InventoryPackage) -> [Finding] {
        findings.filter { f in f.packages.contains { $0.package == pkg } }
    }

    // MARK: Sources

    func importFile(_ url: URL) async throws -> InventorySource {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        let size = (try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0
        guard size <= InventoryParser.maxSize else { throw InventoryParser.ParseError.tooLarge }
        let data = try Data(contentsOf: url)
        let (format, packages) = try InventoryParser.parse(data, filename: url.lastPathComponent)
        let source = InventorySource(name: url.lastPathComponent, format: format, importedAt: Date(), packages: packages)
        add(source)
        return source
    }

    /// A file shared to Vigil from Files, Mail, Safari or another app. iOS copies it into Documents/Inbox.
    func importOpened(_ url: URL) async {
        defer {
            let inbox = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0].appendingPathComponent("Inbox")
            if url.standardizedFileURL.path.hasPrefix(inbox.standardizedFileURL.path) { try? FileManager.default.removeItem(at: url) }
        }
        // A backup shared to Vigil is offered for restoring instead of being read as an inventory file.
        if let data = try? Data(contentsOf: url), data.count < 50_000_000, VigilBackup.isBackup(data) {
            do {
                BackupCenter.shared.pending = try VigilBackup.read(data)
                VulnStore.shared.selectedTab = .settings
            } catch {
                openNotice = "\(url.lastPathComponent): \(error.localizedDescription)"
            }
            return
        }
        do {
            let source = try await importFile(url)
            openNotice = String(localized: "Added \(source.name): \(source.packages.count) packages. Checking for vulnerabilities…")
        } catch {
            openNotice = "\(url.lastPathComponent): \(error.localizedDescription)"
        }
    }

    func addSample() {
        guard !sources.contains(where: { $0.format == .sample }) else { return }
        var s = InventoryParser.sample
        s.importedAt = Date()
        add(s)
    }

    private func add(_ source: InventorySource) {
        // Re-importing a file with the same name replaces the old copy.
        sources.removeAll { $0.name == source.name && $0.format == source.format }
        sources.append(source)
        saveSources()
        rebuildFindings()
        // Advisories that already exist for a new file are shown, not notified.
        Task {
            while isScanning { try? await Task.sleep(for: .milliseconds(300)) }
            await scan(force: true, notify: false)
        }
    }

    // MARK: GitHub sync

    /// Files synced from GitHub are checked again on scans, at most this often.
    private let syncInterval: TimeInterval = 5 * 60

    var hasRemoteSources: Bool { sources.contains { $0.remote != nil } }

    /// Adds files from a GitHub repository as synced sources. Returns error lines for files that could not be added.
    func addFromGitHub(_ repo: RepoRef, branch: String, paths: [String]) async -> [String] {
        let client = GitHubClient(token: GitHubToken.load())
        var errors: [String] = []
        var added = 0
        for path in paths {
            var ref = RemoteRef(owner: repo.owner, repo: repo.repo, branch: branch, path: path)
            do {
                guard case .changed(let data, let etag) = try await client.file(ref) else { continue }
                let (format, packages) = try InventoryParser.parse(data, filename: path)
                ref.etag = etag
                ref.lastSync = Date()
                sources.removeAll { $0.remote?.repoName == ref.repoName && $0.remote?.path == path }
                sources.append(InventorySource(name: Self.displayName(ref), format: format, importedAt: Date(), packages: packages, remote: ref))
                added += 1
            } catch {
                errors.append("\(path): \(error.localizedDescription)")
                if case GitHubClient.Failure.rateLimited = error { break }
            }
        }
        if added > 0 {
            saveSources()
            rebuildFindings()
            while isScanning { try? await Task.sleep(for: .milliseconds(300)) }
            await scan(force: true, notify: false)
        }
        return errors
    }

    static func displayName(_ ref: RemoteRef) -> String { "\(ref.repo)/\(ref.path)" }

    /// Re-downloads synced files that changed on GitHub. Unchanged files cost no rate limit thanks to ETags.
    func syncRemote(force: Bool = false) async {
        let due = sources.indices.filter { i in
            guard let r = sources[i].remote else { return false }
            return force || r.lastSync.map { Date().timeIntervalSince($0) >= syncInterval } ?? true
        }
        guard !due.isEmpty else { return }
        let client = GitHubClient(token: GitHubToken.load())
        var changed = false
        for i in due {
            guard var ref = sources[i].remote else { continue }
            do {
                switch try await client.file(ref) {
                case .unchanged:
                    break
                case .changed(let data, let etag):
                    let (format, packages) = try InventoryParser.parse(data, filename: ref.path)
                    if packages != sources[i].packages {
                        sources[i].packages = packages
                        sources[i].importedAt = Date()
                    }
                    sources[i].format = format
                    ref.etag = etag
                }
                ref.lastSync = Date()
                ref.lastError = nil
            } catch {
                ref.lastError = error.localizedDescription
                if case GitHubClient.Failure.rateLimited = error {
                    sources[i].remote = ref
                    changed = true
                    break
                }
            }
            sources[i].remote = ref
            changed = true
        }
        if changed {
            saveSources()
            rebuildFindings()
        }
    }

    /// Files from a backup: each replaces a file with the same id, or the same name and format.
    func restore(_ restored: [InventorySource]) {
        for s in restored {
            sources.removeAll { $0.id == s.id || ($0.name == s.name && $0.format == s.format) }
            sources.append(s)
        }
        saveSources()
        rebuildFindings()
        Task {
            while isScanning { try? await Task.sleep(for: .milliseconds(300)) }
            await scan(force: true, notify: false)
        }
    }

    func remove(_ source: InventorySource) {
        sources.removeAll { $0.id == source.id }
        saveSources()
        let live = Set(sources.flatMap(\.packages).map(\.id))
        hits = hits.filter { live.contains($0.key) }
        let ids = Set(hits.values.joined())
        advisories = advisories.filter { ids.contains($0.key) }
        saveCache()
        rebuildFindings()
        DeadlineStore.shared.syncInventory(complete: true)
        WidgetBridge.update()
    }

    // MARK: Scanning

    /// Queries OSV.dev for every package, fetches new or changed advisories and notifies about new findings.
    func scan(force: Bool, notify: Bool) async {
        guard !isScanning, !sources.isEmpty else { return }
        if !force, let lastScan, Date().timeIntervalSince(lastScan) < rescanInterval { return }
        isScanning = true
        defer { isScanning = false }

        await syncRemote(force: force)
        let packages = Array(Set(sources.flatMap(\.packages)))
        var errors: [String] = []
        let result: [String: [OSVClient.Hit]]
        do {
            result = try await client.query(packages)
        } catch {
            lastError = "OSV: \(error.localizedDescription)"
            return
        }

        // Fetch details only for advisories that are new or were modified upstream.
        let allHits = Set(result.values.joined())
        let wanted = allHits.filter { h in advisories[h.id]?.modified != h.modified || advisories[h.id] == nil }.map(\.id)
        var fetched: [String: OSVAdvisory] = [:]
        var failures = 0
        await withTaskGroup(of: (String, OSVAdvisory?).self) { group in
            var queue = Array(Set(wanted))[...]
            func next() {
                guard let id = queue.popFirst() else { return }
                group.addTask { [client] in (id, try? await client.advisory(id)) }
            }
            for _ in 0..<6 { next() }
            for await (id, adv) in group {
                if let adv { fetched[id] = adv } else { failures += 1 }
                next()
            }
        }
        if failures > 0 { errors.append(String(localized: "OSV: \(failures) advisories could not be loaded.")) }

        var merged = advisories
        for (id, adv) in fetched { merged[id] = adv }
        let liveIDs = Set(allHits.map(\.id))
        merged = merged.filter { liveIDs.contains($0.key) }

        // KEV comes from the main feed; EPSS is refreshed once a day.
        let kev = Set(VulnStore.shared.items.filter(\.inKEV).map(\.id))
        let today = DateParsing.day.string(from: Date())
        for (id, adv) in merged { merged[id]?.inKEV = adv.cveID.map(kev.contains) ?? false }
        let needEPSS = Array(Set(merged.values.filter { $0.epssDate != today }.compactMap(\.cveID)))
        if !needEPSS.isEmpty {
            do {
                let scores = try await FeedService().fetchEPSS(cves: needEPSS)
                for (id, adv) in merged {
                    guard let cve = adv.cveID, adv.epssDate != today else { continue }
                    merged[id]?.epss = scores[cve]?.epss ?? adv.epss
                    merged[id]?.epssDate = today
                }
            } catch {
                errors.append("EPSS: \(error.localizedDescription)")
            }
        }

        advisories = merged
        hits = result.mapValues { $0.map(\.id).filter { merged[$0] != nil } }.filter { !$0.value.isEmpty }
        lastScan = Date()
        lastError = errors.isEmpty ? nil : errors.joined(separator: "\n")
        saveCache()
        rebuildFindings()
        // Not in rebuildFindings(): right after an import, findings are missing until the scan ends,
        // and dropping their records would restart the deadlines.
        DeadlineStore.shared.syncInventory(complete: failures == 0)
        WidgetBridge.update()

        let fresh = findings.filter { f in !f.allIDs.contains { seen.contains($0) } }
        fresh.forEach { seen.formUnion($0.allIDs) }

        // Attack code that appeared after Vigil's first download of the exploit lists, for findings seen before.
        let index = ExploitIndex.shared
        var withCode: [String: ExploitInfo] = [:]
        for f in findings {
            if let info = index.info(anyOf: f.allIDs + f.advisory.aliases), info.hasAttackCode { withCode[f.id] = info }
        }
        let freshIDs = Set(fresh.map(\.id))
        let newCode = findings.compactMap { f -> (finding: Finding, info: ExploitInfo)? in
            guard let info = withCode[f.id], info.firstSeen != nil, !freshIDs.contains(f.id),
                  !seen.contains(Self.exploitKey(f.id)) else { return nil }
            return (f, info)
        }
        withCode.keys.forEach { seen.insert(Self.exploitKey($0)) }

        if seen.count > 20_000 {
            let ids = findings.flatMap(\.allIDs)
            seen.formIntersection(Set(ids + findings.map { Self.exploitKey($0.id) }))
        }
        defaults.set(Array(seen), forKey: Self.seenKey)
        let settings = VulnStore.shared.settings
        if notify && settings.notifyInventory && !fresh.isEmpty {
            await Notifier.postInventory(fresh, exploits: withCode, settings: settings)
        }
        if notify && settings.notifyInventory && settings.notifyExploit {
            await Notifier.postInventoryExploits(newCode)
        }
    }

    /// Groups advisories that alias each other and joins them with the packages they affect.
    private func rebuildFindings() {
        var parent: [String: String] = [:]
        func root(_ x: String) -> String {
            var x = x
            while let p = parent[x], p != x { x = p }
            return x
        }
        func union(_ a: String, _ b: String) {
            let ra = root(a), rb = root(b)
            if ra != rb { parent[rb] = ra }
        }
        for adv in advisories.values {
            parent[adv.id] = parent[adv.id] ?? adv.id
            for alias in adv.aliases {
                parent[alias] = parent[alias] ?? alias
                union(adv.id, alias)
            }
        }

        var groups: [String: [OSVAdvisory]] = [:]
        for adv in advisories.values { groups[root(adv.id), default: []].append(adv) }

        let byPackage = Dictionary(sources.flatMap { s in s.packages.map { ($0.id, ($0, s.name)) } }, uniquingKeysWith: { a, b in (a.0, a.1 + ", " + b.1) })
        var packagesForGroup: [String: [String]] = [:]
        for (pkgID, ids) in hits {
            for id in ids where advisories[id] != nil { packagesForGroup[root(id), default: []].append(pkgID) }
        }

        findings = groups.compactMap { key, list -> Finding? in
            // Prefer the advisory with the most information: a CVSS score, then a GitHub label.
            let sorted = list.sorted { a, b in
                let ra = (a.score != nil ? 2 : 0) + (a.severityLabel != nil ? 1 : 0)
                let rb = (b.score != nil ? 2 : 0) + (b.severityLabel != nil ? 1 : 0)
                return ra != rb ? ra > rb : a.id < b.id
            }
            guard var primary = sorted.first else { return nil }
            primary.inKEV = list.contains(where: \.inKEV)
            primary.epss = list.compactMap(\.epss).max()
            if primary.score == nil, let s = list.compactMap(\.score).max() { primary.score = s }
            if primary.severityLabel == nil { primary.severityLabel = list.compactMap(\.severityLabel).first }
            let pkgIDs = Set(packagesForGroup[key] ?? [])
            let affected = pkgIDs.compactMap { byPackage[$0] }.map { pkg, src in
                AffectedPackage(package: pkg, sources: src.components(separatedBy: ", "),
                                fixed: list.lazy.compactMap { $0.fixedVersion(for: pkg) }.first)
            }
            .sorted { $0.package.name < $1.package.name }
            guard !affected.isEmpty else { return nil }
            return Finding(advisory: primary, otherIDs: list.map(\.id).filter { $0 != primary.id }.sorted(), packages: affected)
        }
        .sorted(by: Self.priority)
    }

    static func priority(_ a: Finding, _ b: Finding) -> Bool {
        if a.advisory.inKEV != b.advisory.inKEV { return a.advisory.inKEV }
        let sa = a.advisory.effectiveScore ?? 0, sb = b.advisory.effectiveScore ?? 0
        if sa != sb { return sa > sb }
        if (a.advisory.epss ?? 0) != (b.advisory.epss ?? 0) { return (a.advisory.epss ?? 0) > (b.advisory.epss ?? 0) }
        return a.advisory.displayID > b.advisory.displayID
    }

    // MARK: Persistence

    private static var sourcesURL: URL {
        let dir = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir.appendingPathComponent("inventory.json")
    }

    private static var cacheURL: URL {
        FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask)[0].appendingPathComponent("osv.json")
    }

    private func saveSources() { Self.write(sources, to: Self.sourcesURL) }
    private func saveCache() { Self.write(ScanCache(advisories: advisories, hits: hits, lastScan: lastScan), to: Self.cacheURL) }

    private static func load<T: Decodable>(_ type: T.Type, from url: URL) -> T? {
        guard let data = try? Data(contentsOf: url) else { return nil }
        return try? JSONDecoder().decode(type, from: data)
    }

    private static func write<T: Encodable>(_ value: T, to url: URL) {
        if let data = try? JSONEncoder().encode(value) {
            try? data.write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        }
    }
}
