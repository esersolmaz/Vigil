import Foundation

/// Finds the lowest version of a package that closes its known vulnerabilities.
///
/// The highest "fixed in" version is not enough: that version can itself be affected, by an advisory that was
/// fixed later on its release line or by one the installed version never had. So the result is checked with
/// OSV.dev like any other version, and raised until OSV knows nothing more that a newer version fixes.
enum UpgradePlanner {
    struct Result: Equatable {
        /// nil when no advisory lists a fixed version.
        var target: String?
        /// Advisories that stay open at `target` because no fix is listed.
        var remaining: [String] = []
    }

    /// The lookups `verify` needs, so tests can run without a network.
    struct Source {
        /// Package id → advisory ids.
        var query: ([InventoryPackage]) async throws -> [String: [String]]
        var advisory: (String) async throws -> OSVAdvisory
    }

    private static let maxRounds = 8

    /// Offline estimate from advisories already on the device. Each group is one vulnerability under its ids.
    static func estimate(_ pkg: InventoryPackage, groups: [[OSVAdvisory]]) -> Result {
        var target: String?
        for g in groups { target = higher(target, fix(g, pkg)) }
        guard var version = target else { return Result(target: nil, remaining: groups.compactMap { $0.first?.displayID }) }
        for _ in 0..<maxRounds {
            let at = pkg.with(version: version)
            let next = groups.map { $0.filter { $0.affects(at) } }.reduce(nil as String?) { higher($0, fix($1, at)) }
            guard let next else { break }
            version = next
        }
        let at = pkg.with(version: version)
        let open = groups.filter { g in fix(g, pkg) == nil || g.contains { $0.affects(at) } }
        return Result(target: version, remaining: open.compactMap { $0.first?.displayID })
    }

    /// Checks the estimated versions with OSV. `ignored` holds ids the user closed. Keys are package ids.
    static func verify(_ items: [(package: InventoryPackage, target: String)], ignored: Set<String>, source: Source) async throws -> [String: Result] {
        var open = Dictionary(items.map { ($0.package.id, $0) }, uniquingKeysWith: { a, _ in a })
        var done: [String: Result] = [:]
        var known: [String: OSVAdvisory] = [:]
        for round in 1...maxRounds where !open.isEmpty {
            let candidates = open.mapValues { $0.package.with(version: $0.target) }
            let hits = try await source.query(Array(candidates.values))
            for (id, item) in open {
                let at = candidates[id]!
                var list: [OSVAdvisory] = []
                for hit in hits[at.id] ?? [] where !ignored.contains(hit) {
                    if known[hit] == nil { known[hit] = try await source.advisory(hit) }
                    if let a = known[hit], ignored.isDisjoint(with: a.aliases) { list.append(a) }
                }
                let groups = group(list)
                if round < maxRounds, let next = groups.reduce(nil as String?, { higher($0, fix($1, at)) }) {
                    open[id] = (item.package, next)
                } else {
                    done[id] = Result(target: item.target, remaining: groups.compactMap { $0.first?.displayID }.sorted())
                    open[id] = nil
                }
            }
        }
        return done
    }

    /// Joins advisories that name each other as aliases.
    static func group(_ list: [OSVAdvisory]) -> [[OSVAdvisory]] {
        var out: [(ids: Set<String>, items: [OSVAdvisory])] = []
        for a in list {
            var merged = (ids: Set([a.id] + a.aliases), items: [a])
            for g in out where !g.ids.isDisjoint(with: merged.ids) {
                merged.ids.formUnion(g.ids)
                merged.items = g.items + merged.items
            }
            out.removeAll { !$0.ids.isDisjoint(with: merged.ids) }
            out.append(merged)
        }
        return out.map(\.items)
    }

    private static func fix(_ group: [OSVAdvisory], _ pkg: InventoryPackage) -> String? {
        group.reduce(nil) { higher($0, $1.fixedVersion(for: pkg)) }
    }

    private static func higher(_ a: String?, _ b: String?) -> String? {
        guard let a, let b else { return a ?? b }
        return LooseVersion.compare(a, b) == .orderedAscending ? b : a
    }

    /// Whether an upgrade crosses a major version, where breaking changes are expected (0.x: the second number).
    static func isMajor(from a: String, to b: String) -> Bool {
        func line(_ v: String) -> [LooseVersion.Token] {
            let t = LooseVersion.tokens(v)
            return Array(t.prefix(t.first == .number(0) ? 2 : 1))
        }
        return line(a) != line(b)
    }
}

extension InventoryPackage {
    func with(version: String) -> InventoryPackage {
        var p = self
        p.version = version
        return p
    }
}

extension OSVAdvisory {
    /// Whether a listed range contains the package's version. Advisories that only enumerate versions say no here.
    func affects(_ pkg: InventoryPackage) -> Bool {
        func reached(_ v: String) -> Bool { v == "0" || LooseVersion.compare(pkg.version, v) != .orderedAscending }
        return affected.contains { a in
            a.ecosystem.caseInsensitiveCompare(pkg.ecosystem.rawValue) == .orderedSame
                && Self.sameName(a.name, pkg.name, ecosystem: pkg.ecosystem)
                && a.ranges.contains { range in
                    range.reduce(false) { inside, e in
                        switch e.kind {
                        case "introduced": reached(e.version) ? true : inside
                        case "fixed": reached(e.version) ? false : inside
                        case "last_affected": LooseVersion.compare(pkg.version, e.version) == .orderedDescending ? false : inside
                        default: inside
                        }
                    }
                }
        }
    }
}

/// One package to update, with the open findings the update is for.
struct UpgradeItem: Identifiable {
    enum Check: Equatable { case pending, verified, failed }

    let package: InventoryPackage
    let sources: [String]
    let findings: [InventoryStore.Finding]
    var result: UpgradePlanner.Result
    var check: Check
    var hasExploit = false

    var id: String { package.id }
    var target: String? { result.target }
    /// Findings the update closes.
    var closed: [InventoryStore.Finding] {
        target == nil ? [] : findings.filter { f in !result.remaining.contains { f.allIDs.contains($0) || f.advisory.aliases.contains($0) } }
    }
    var hasKEV: Bool { findings.contains(where: \.advisory.inKEV) }
    var maxScore: Double? { findings.compactMap(\.advisory.effectiveScore).max() }
    var isMajor: Bool { target.map { UpgradePlanner.isMajor(from: package.version, to: $0) } ?? false }

    /// Actively exploited first, then public exploit code, severity, and the number of vulnerabilities closed.
    static func order(_ a: UpgradeItem, _ b: UpgradeItem) -> Bool {
        let x = (a.hasKEV ? 1 : 0, a.hasExploit ? 1 : 0, a.maxScore ?? 0, a.findings.count)
        let y = (b.hasKEV ? 1 : 0, b.hasExploit ? 1 : 0, b.maxScore ?? 0, b.findings.count)
        return x != y ? x > y : a.id < b.id
    }

    /// The plan as plain text (Markdown list) for a ticket or a message.
    static func text(_ items: [UpgradeItem], date: Date = Date()) -> String {
        var out = [String(localized: "Upgrade plan") + " · " + date.formatted(date: .abbreviated, time: .omitted)]
        func ids(_ list: [String]) -> String { list.prefix(10).joined(separator: ", ") + (list.count > 10 ? " +\(list.count - 10)" : "") }
        for (eco, list) in Dictionary(grouping: items.filter { $0.target != nil }, by: \.package.ecosystem).sorted(by: { $0.key.rawValue < $1.key.rawValue }) {
            out += ["", eco.displayName]
            for i in list.sorted(by: order) {
                var line = "- \(i.package.name) \(i.package.version) → \(i.target!)"
                if i.check != .verified { line += " (" + String(localized: "not checked") + ")" }
                if !i.closed.isEmpty { line += ": " + ids(i.closed.map(\.advisory.displayID)) }
                out.append(line)
                if !i.result.remaining.isEmpty { out.append("  " + String(localized: "Stays open: \(ids(i.result.remaining))")) }
            }
        }
        let none = items.filter { $0.target == nil }
        if !none.isEmpty {
            out += ["", String(localized: "No fixed version listed")]
            out += none.sorted(by: order).map { "- \($0.package.name) \($0.package.version): \(ids($0.findings.map(\.advisory.displayID)))" }
        }
        return out.joined(separator: "\n")
    }
}

/// Builds the plan from the inventory's open findings and keeps the versions OSV confirmed.
@MainActor
final class UpgradePlanStore: ObservableObject {
    static let shared = UpgradePlanStore()

    @Published private(set) var isChecking = false
    @Published private(set) var lastError: String?
    /// Confirmed results by package and the findings they were computed for, so a new finding asks again.
    @Published private var confirmed: [String: UpgradePlanner.Result] = [:]

    private let source: UpgradePlanner.Source
    init(source: UpgradePlanner.Source? = nil) {
        let client = OSVClient()
        self.source = source ?? .init(query: { try await client.query($0).mapValues { $0.map(\.id) } },
                                      advisory: { try await client.advisory($0) })
    }

    var items: [UpgradeItem] {
        let inventory = InventoryStore.shared, exploits = ExploitIndex.shared
        var byPackage: [String: (InventoryStore.AffectedPackage, [InventoryStore.Finding])] = [:]
        for f in TriageStore.shared.open(inventory.findings) {
            for p in f.packages { byPackage[p.id, default: (p, [])].1.append(f) }
        }
        return byPackage.values.map { p, findings in
            let groups = findings.map { f in
                let list = f.allIDs.compactMap { inventory.advisories[$0] }
                return list.isEmpty ? [f.advisory] : list
            }
            let known = confirmed[Self.key(p.package, findings)]
            let estimate = known ?? UpgradePlanner.estimate(p.package, groups: groups)
            let check: UpgradeItem.Check = known != nil || estimate.target == nil ? .verified : lastError != nil ? .failed : .pending
            return UpgradeItem(package: p.package, sources: p.sources, findings: findings, result: estimate, check: check,
                               hasExploit: findings.contains { exploits.info(anyOf: $0.allIDs + $0.advisory.aliases)?.hasAttackCode == true })
        }
        .sorted(by: UpgradeItem.order)
    }

    private static func key(_ pkg: InventoryPackage, _ findings: [InventoryStore.Finding]) -> String {
        pkg.id + "|" + findings.map(\.id).sorted().joined(separator: ",")
    }

    /// Asks OSV about the planned versions. Sends package names and versions, like the inventory scan.
    func check(force: Bool = false) async {
        guard !isChecking else { return }
        isChecking = true
        defer { isChecking = false }
        if force { confirmed = [:] }
        lastError = nil
        let open = items.filter { $0.check != .verified }
        let ask = open.compactMap { i in i.target.map { (package: i.package, target: $0) } }
        guard !ask.isEmpty else { return }
        let closed = InventoryStore.shared.findings.filter { TriageStore.shared.isClosed($0) }
        do {
            let results = try await UpgradePlanner.verify(ask, ignored: Set(closed.flatMap { $0.allIDs + $0.advisory.aliases }), source: source)
            for i in open { if let r = results[i.id] { confirmed[Self.key(i.package, i.findings)] = r } }
        } catch is CancellationError {
        } catch let error as URLError where error.code == .cancelled {
        } catch {
            lastError = "OSV: \(error.localizedDescription)"
        }
    }
}
