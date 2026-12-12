import Foundation

// MARK: Advisory model

/// An OSV.dev advisory (GHSA, PYSEC, GO, RUSTSEC, …), reduced to what the app shows.
struct OSVAdvisory: Codable, Hashable, Identifiable {
    struct Affected: Codable, Hashable {
        var ecosystem: String
        var name: String
        /// Each range as ordered events: ("introduced", "0"), ("fixed", "4.17.21"), …
        var ranges: [[Event]]
    }

    struct Event: Codable, Hashable {
        var kind: String
        var version: String
    }

    var id: String
    var modified: String
    var aliases: [String]
    var summary: String
    var details: String
    var published: Date?
    var score: Double?
    var cvssVector: String?
    /// GitHub's label: LOW, MODERATE, HIGH, CRITICAL.
    var severityLabel: String?
    var affected: [Affected]

    // Enrichment from other sources, refreshed on every scan.
    var inKEV = false
    var epss: Double?
    var epssDate: String?

    var cveID: String? { id.hasPrefix("CVE-") ? id : aliases.first { $0.hasPrefix("CVE-") } }
    var displayID: String { cveID ?? id }
    var osvURL: URL { URL(string: "https://osv.dev/vulnerability/\(id)")! }
    var title: String { summary.isEmpty ? String(details.prefix(140)) : summary }

    /// CVSS score if known, otherwise a stand-in from the GitHub label (for sorting and colors).
    var effectiveScore: Double? {
        if let score { return score }
        switch severityLabel?.uppercased() {
        case "CRITICAL": return 9.0
        case "HIGH": return 7.0
        case "MODERATE", "MEDIUM": return 4.0
        case "LOW": return 1.0
        default: return nil
        }
    }

    var severityText: String? {
        guard let s = effectiveScore else { return nil }
        return Theme.severityNames[Theme.severityIndex(s)]
    }

    /// The version that fixes `pkg`, chosen from the range that contains the installed version.
    func fixedVersion(for pkg: InventoryPackage) -> String? {
        let mine = affected.filter { a in
            a.ecosystem.caseInsensitiveCompare(pkg.ecosystem.rawValue) == .orderedSame
                && Self.sameName(a.name, pkg.name, ecosystem: pkg.ecosystem)
        }
        var candidates: [String] = []
        for a in mine {
            for range in a.ranges {
                var introduced = "0"
                for e in range {
                    switch e.kind {
                    case "introduced": introduced = e.version
                    case "fixed":
                        candidates.append(e.version)
                        let afterStart = introduced == "0" || LooseVersion.compare(pkg.version, introduced) != .orderedAscending
                        if afterStart && LooseVersion.compare(pkg.version, e.version) == .orderedAscending { return e.version }
                    default: break
                    }
                }
            }
        }
        // Fall back to the lowest fix above the installed version.
        return candidates.filter { LooseVersion.compare($0, pkg.version) == .orderedDescending }
            .min { LooseVersion.compare($0, $1) == .orderedAscending }
    }

    static func sameName(_ a: String, _ b: String, ecosystem: Ecosystem) -> Bool {
        switch ecosystem {
        case .pypi: InventoryParser.normalizePyPI(a) == InventoryParser.normalizePyPI(b)
        case .nuget, .packagist: a.caseInsensitiveCompare(b) == .orderedSame
        default: a == b
        }
    }
}

// MARK: Client

/// OSV.dev API client: https://google.github.io/osv.dev/api/ (no key, HTTPS only).
struct OSVClient {
    static let batchURL = URL(string: "https://api.osv.dev/v1/querybatch")!
    static func vulnURL(_ id: String) -> URL { URL(string: "https://api.osv.dev/v1/vulns/\(id)")! }

    let session: URLSession = {
        let c = URLSessionConfiguration.default
        c.timeoutIntervalForRequest = 30
        c.requestCachePolicy = .reloadIgnoringLocalCacheData
        return URLSession(configuration: c)
    }()

    struct Hit: Hashable { let id: String; let modified: String }

    private struct BatchRequest: Encodable {
        struct Query: Encodable {
            struct Package: Encodable { let name: String; let ecosystem: String }
            let package: Package
            let version: String
        }
        let queries: [Query]
    }

    private struct BatchResponse: Decodable {
        struct Result: Decodable {
            struct V: Decodable { let id: String; let modified: String? }
            let vulns: [V]?
        }
        let results: [Result]
    }

    /// Advisory ids per package id. Sends only ecosystem, name and version.
    func query(_ packages: [InventoryPackage]) async throws -> [String: [Hit]] {
        var out: [String: [Hit]] = [:]
        for chunk in stride(from: 0, to: packages.count, by: 500).map({ Array(packages[$0..<min($0 + 500, packages.count)]) }) {
            var req = URLRequest(url: Self.batchURL)
            req.httpMethod = "POST"
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            req.setValue("Vigil/1.0 (+https://github.com)", forHTTPHeaderField: "User-Agent")
            req.httpBody = try JSONEncoder().encode(BatchRequest(queries: chunk.map {
                .init(package: .init(name: $0.name, ecosystem: $0.ecosystem.rawValue), version: $0.version)
            }))
            let data = try await fetch(req, source: "OSV")
            let resp = try JSONDecoder().decode(BatchResponse.self, from: data)
            for (pkg, result) in zip(chunk, resp.results) {
                let hits = (result.vulns ?? []).map { Hit(id: $0.id, modified: $0.modified ?? "") }
                if !hits.isEmpty { out[pkg.id] = hits }
            }
        }
        return out
    }

    private struct VulnResponse: Decodable {
        struct Severity: Decodable { let type: String; let score: String }
        struct Affected: Decodable {
            struct Package: Decodable { let ecosystem: String; let name: String }
            struct Range: Decodable { let type: String; let events: [[String: String]] }
            let package: Package?
            let ranges: [Range]?
        }
        struct DBSpecific: Decodable { let severity: String? }
        let id: String
        let modified: String?
        let published: String?
        let aliases: [String]?
        let summary: String?
        let details: String?
        let severity: [Severity]?
        let affected: [Affected]?
        let database_specific: DBSpecific?
    }

    func advisory(_ id: String) async throws -> OSVAdvisory {
        var req = URLRequest(url: Self.vulnURL(id))
        req.setValue("Vigil/1.0 (+https://github.com)", forHTTPHeaderField: "User-Agent")
        let data = try await fetch(req, source: "OSV")
        return Self.parseAdvisory(try JSONDecoder().decode(VulnResponse.self, from: data))
    }

    static func parseAdvisory(_ data: Data) throws -> OSVAdvisory {
        parseAdvisory(try JSONDecoder().decode(VulnResponse.self, from: data))
    }

    private static func parseAdvisory(_ r: VulnResponse) -> OSVAdvisory {
        let vectors = r.severity ?? []
        let v3 = vectors.first { $0.type == "CVSS_V3" }?.score
        let vector = v3 ?? vectors.first?.score
        return OSVAdvisory(
            id: r.id,
            modified: r.modified ?? "",
            aliases: r.aliases ?? [],
            summary: r.summary ?? "",
            details: r.details ?? "",
            published: r.published.flatMap { ISO8601DateFormatter().date(from: $0) ?? Self.fractional.date(from: $0) },
            score: v3.flatMap(CVSS.v3BaseScore),
            cvssVector: vector,
            severityLabel: r.database_specific?.severity,
            affected: (r.affected ?? []).compactMap { a in
                guard let p = a.package else { return nil }
                let ranges = (a.ranges ?? []).filter { $0.type != "GIT" }.map { range in
                    range.events.flatMap { $0.map { OSVAdvisory.Event(kind: $0.key, version: $0.value) } }
                }
                return .init(ecosystem: p.ecosystem, name: p.name, ranges: ranges)
            })
    }

    private static let fractional: ISO8601DateFormatter = {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return f
    }()

    private func fetch(_ req: URLRequest, source: String) async throws -> Data {
        let (data, resp) = try await session.data(for: req)
        if let h = resp as? HTTPURLResponse, !(200..<300).contains(h.statusCode) {
            throw FeedService.FeedError.http(source, h.statusCode)
        }
        return data
    }
}
