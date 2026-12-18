import Foundation

/// CISA KEV ve NVD CVE API 2.0 istemcisi. Yalnızca HTTPS kullanır, kimlik bilgisi gerektirmez.
struct FeedService {
    static let kevURL = URL(string: "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")!
    static let nvdURL = URL(string: "https://services.nvd.nist.gov/rest/json/cves/2.0")!

    let session: URLSession = {
        let c = URLSessionConfiguration.default
        c.timeoutIntervalForRequest = 25
        c.requestCachePolicy = .reloadIgnoringLocalCacheData
        c.waitsForConnectivity = false
        return URLSession(configuration: c)
    }()

    enum FeedError: LocalizedError {
        case http(String, Int)
        var errorDescription: String? {
            switch self {
            case let .http(src, code): return String(localized: "\(src) returned HTTP \(code).")
            }
        }
    }

    private func get(_ url: URL, source: String) async throws -> Data {
        var req = URLRequest(url: url)
        req.setValue("Vigil/1.0 (+https://github.com)", forHTTPHeaderField: "User-Agent")
        let (data, resp) = try await session.data(for: req)
        if let h = resp as? HTTPURLResponse, !(200..<300).contains(h.statusCode) {
            throw FeedError.http(source, h.statusCode)
        }
        return data
    }

    // MARK: CISA KEV

    private struct KEVCatalog: Decodable {
        struct Entry: Decodable {
            let cveID: String
            let vendorProject: String?
            let product: String?
            let vulnerabilityName: String?
            let dateAdded: String
            let shortDescription: String?
            let requiredAction: String?
            let dueDate: String?
            let knownRansomwareCampaignUse: String?
        }
        let vulnerabilities: [Entry]
    }

    func fetchKEV() async throws -> [Vuln] {
        let data = try await get(Self.kevURL, source: "CISA KEV")
        let catalog = try JSONDecoder().decode(KEVCatalog.self, from: data)
        return catalog.vulnerabilities.map { e in
            var v = Vuln(id: e.cveID,
                         title: e.vulnerabilityName ?? e.cveID,
                         summary: e.shortDescription ?? "",
                         vendor: e.vendorProject,
                         product: e.product)
            v.inKEV = true
            v.kevDateAdded = DateParsing.day.date(from: e.dateAdded)
            v.kevDueDate = e.dueDate
            v.requiredAction = e.requiredAction
            v.ransomware = (e.knownRansomwareCampaignUse ?? "").lowercased() == "known"
            return v
        }
    }

    // MARK: NVD

    struct NVDResponse: Decodable {
        let resultsPerPage: Int
        let startIndex: Int
        let totalResults: Int
        let vulnerabilities: [Item]
        struct Item: Decodable { let cve: CVE }
        struct CVE: Decodable {
            let id: String
            let published: String
            let vulnStatus: String?
            let descriptions: [Desc]
            let metrics: Metrics?
            let affected: [Affected]?
            let configurations: [Config]?
        }
        struct Affected: Decodable {
            let affectedData: [AffectedData]?
        }
        struct AffectedData: Decodable {
            let vendor: String?
            let product: String?
            let defaultStatus: String?
            let versions: [CNAVersion]?
        }
        struct CNAVersion: Decodable {
            let version: String?
            let lessThan: String?
            let lessThanOrEqual: String?
            let status: String?
            let versionType: String?
        }
        struct Config: Decodable { let nodes: [Node]? }
        struct Node: Decodable { let cpeMatch: [CPEMatch]? }
        struct CPEMatch: Decodable {
            let criteria: String
            let vulnerable: Bool?
            let versionStartIncluding: String?
            let versionStartExcluding: String?
            let versionEndIncluding: String?
            let versionEndExcluding: String?
        }
        struct Desc: Decodable { let lang: String; let value: String }
        struct Metrics: Decodable {
            let cvssMetricV40: [Metric]?
            let cvssMetricV31: [Metric]?
            let cvssMetricV30: [Metric]?
            let cvssMetricV2: [Metric]?
        }
        struct Metric: Decodable {
            let type: String?
            let cvssData: CVSSData
            let baseSeverity: String?
        }
        struct CVSSData: Decodable {
            let version: String?
            let baseScore: Double
            let baseSeverity: String?
        }
    }

    /// `since` ile `until` arasında yayımlanan CVE'leri getirir (en fazla 3 sayfa).
    func fetchNVD(since: Date, until: Date) async throws -> [Vuln] {
        var result: [Vuln] = []
        var start = 0
        let pageSize = 2000
        for page in 0..<3 {
            if page > 0 { try await Task.sleep(for: .seconds(6)) } // anahtarsız limit: 5 istek / 30 sn
            var comps = URLComponents(url: Self.nvdURL, resolvingAgainstBaseURL: false)!
            comps.queryItems = [
                .init(name: "pubStartDate", value: DateParsing.nvdOut.string(from: since)),
                .init(name: "pubEndDate", value: DateParsing.nvdOut.string(from: until)),
                .init(name: "resultsPerPage", value: String(pageSize)),
                .init(name: "startIndex", value: String(start)),
                .init(name: "noRejected", value: nil),
            ]
            let data = try await get(comps.url!, source: "NVD")
            let resp = try JSONDecoder().decode(NVDResponse.self, from: data)
            result += resp.vulnerabilities.compactMap(Self.map)
            start += resp.resultsPerPage
            if resp.resultsPerPage == 0 || start >= resp.totalResults { break }
        }
        return result
    }

    /// A single CVE, for links to entries the feed no longer holds. nil when NVD does not know it.
    func fetchNVD(cve: String) async throws -> Vuln? {
        var comps = URLComponents(url: Self.nvdURL, resolvingAgainstBaseURL: false)!
        comps.queryItems = [.init(name: "cveId", value: cve)]
        let data = try await get(comps.url!, source: "NVD")
        return try JSONDecoder().decode(NVDResponse.self, from: data).vulnerabilities.compactMap(Self.map).first
    }

    static func map(_ item: NVDResponse.Item) -> Vuln? {
        let c = item.cve
        if c.vulnStatus == "Rejected" { return nil }
        let desc = c.descriptions.first { $0.lang == "en" }?.value ?? c.descriptions.first?.value ?? ""
        var v = Vuln(id: c.id, title: shortTitle(desc, fallback: c.id), summary: desc)
        v.published = DateParsing.nvd(c.published)
        v.products = products(c)
        if let m = c.metrics {
            for list in [m.cvssMetricV40, m.cvssMetricV31, m.cvssMetricV30, m.cvssMetricV2] {
                guard let list, !list.isEmpty else { continue }
                let best = list.first { $0.type == "Primary" } ?? list[0]
                v.score = best.cvssData.baseScore
                v.severity = best.cvssData.baseSeverity ?? best.baseSeverity
                v.cvssVersion = best.cvssData.version
                break
            }
        }
        return v
    }

    /// CNA'nın bildirdiği ürünler + NVD CPE'leri (cpe:2.3:a:vendor:product:...). Tekilleştirilir, en fazla 30.
    /// The versions both list for the same product are merged, at most `maxRanges` per product.
    static func products(_ c: NVDResponse.CVE) -> [ProductRef]? {
        var index: [String: Int] = [:]
        var list: [ProductRef] = []
        func add(_ vendor: String?, _ product: String?, _ ranges: [VersionRange]) {
            guard let vendor, let product, !vendor.isEmpty, !product.isEmpty, vendor != "n/a", product != "n/a" else { return }
            let key = Norm.key(vendor) + "/" + Norm.key(product)
            if let i = index[key] {
                for r in ranges where !(list[i].ranges ?? []).contains(r) && (list[i].ranges?.count ?? 0) < maxRanges {
                    list[i].ranges = (list[i].ranges ?? []) + [r]
                }
            } else if list.count < 30 {
                index[key] = list.count
                list.append(ProductRef(vendor: vendor, product: product, ranges: ranges.isEmpty ? nil : Array(ranges.prefix(maxRanges))))
            }
        }
        for a in c.affected ?? [] {
            for d in a.affectedData ?? [] {
                var ranges = (d.versions ?? []).compactMap {
                    VersionRange.cna(version: $0.version, lessThan: $0.lessThan, lessThanOrEqual: $0.lessThanOrEqual,
                                     status: $0.status, versionType: $0.versionType)
                }
                // "affected" by default: every version not listed as unaffected.
                if d.defaultStatus?.lowercased() == "affected" { ranges.append(.all) }
                add(d.vendor, d.product, ranges)
            }
        }
        for cfg in c.configurations ?? [] {
            for node in cfg.nodes ?? [] {
                for m in node.cpeMatch ?? [] where m.vulnerable ?? true {
                    let parts = m.criteria.split(separator: ":", omittingEmptySubsequences: false)
                    if parts.count > 4 {
                        let range = VersionRange.cpe(criteria: m.criteria, startIncluding: m.versionStartIncluding,
                                                     startExcluding: m.versionStartExcluding,
                                                     endIncluding: m.versionEndIncluding, endExcluding: m.versionEndExcluding)
                        add(parts[3].replacingOccurrences(of: "_", with: " "), parts[4].replacingOccurrences(of: "_", with: " "), [range])
                    }
                }
            }
        }
        return list.isEmpty ? nil : list
    }

    static let maxRanges = 16

    // MARK: EPSS (FIRST)

    private struct EPSSResponse: Decodable {
        struct Row: Decodable { let cve: String; let epss: String; let percentile: String; let date: String }
        let data: [Row]
    }

    struct EPSSScore { let epss: Double; let percentile: Double; let date: String }

    /// En fazla 100'lük gruplar hâlinde sorgular.
    func fetchEPSS(cves: [String]) async throws -> [String: EPSSScore] {
        var out: [String: EPSSScore] = [:]
        for start in stride(from: 0, to: cves.count, by: 100) {
            let batch = cves[start..<min(start + 100, cves.count)]
            var comps = URLComponents(string: "https://api.first.org/data/v1/epss")!
            comps.queryItems = [.init(name: "cve", value: batch.joined(separator: ",")), .init(name: "limit", value: "100")]
            let data = try await get(comps.url!, source: "EPSS")
            for r in try JSONDecoder().decode(EPSSResponse.self, from: data).data {
                if let e = Double(r.epss), let p = Double(r.percentile) {
                    out[r.cve] = EPSSScore(epss: e, percentile: p, date: r.date)
                }
            }
        }
        return out
    }

    // MARK: Apple güvenlik güncellemeleri

    static let appleURL = URL(string: "https://support.apple.com/en-us/100100")!

    func fetchAppleUpdates() async throws -> [AppleUpdate] {
        let data = try await get(Self.appleURL, source: "Apple")
        return Self.parseAppleIndex(String(decoding: data, as: UTF8.self))
    }

    /// Bülten sayfasından CVE sayısı ve "istismar edilmiş olabilir" ibaresi.
    func fetchAppleBulletin(_ url: URL) async throws -> (cveCount: Int, exploited: Bool) {
        let html = String(decoding: try await get(url, source: "Apple"), as: UTF8.self)
        return Self.parseAppleBulletin(html)
    }

    static func parseAppleIndex(_ html: String) -> [AppleUpdate] {
        var result: [AppleUpdate] = []
        for row in matches(#"<tr[^>]*>(.*?)</tr>"#, in: html) {
            let cells = matches(#"<td[^>]*>(.*?)</td>"#, in: row)
            guard cells.count >= 3 else { continue }
            // Ad: bağlantı metni, yoksa ilk paragraf ("Details coming soon" gibi ek notlar hariç).
            let name = plain(matches(#"<a[^>]*>(.*?)</a>"#, in: cells[0]).first
                             ?? matches(#"<p[^>]*>(.*?)</p>"#, in: cells[0]).first ?? cells[0])
            guard !name.isEmpty, let date = DateParsing.apple.date(from: plain(cells[2])) else { continue }
            let href = matches(#"href="([^"]+)""#, in: cells[0]).first
            result.append(AppleUpdate(name: name, url: href.flatMap { URL(string: $0, relativeTo: appleURL)?.absoluteURL },
                                      availableFor: plain(cells[1]), date: date))
        }
        return result
    }

    static func parseAppleBulletin(_ html: String) -> (cveCount: Int, exploited: Bool) {
        let cves = Set(matches(#"(CVE-[0-9]{4}-[0-9]{4,})"#, in: html))
        let text = html.lowercased()
        let exploited = text.contains("may have been exploited") || text.contains("may have been actively exploited")
        return (cves.count, exploited)
    }

    private static func matches(_ pattern: String, in s: String) -> [String] {
        guard let re = try? NSRegularExpression(pattern: pattern, options: [.dotMatchesLineSeparators, .caseInsensitive]) else { return [] }
        return re.matches(in: s, range: NSRange(s.startIndex..., in: s)).compactMap { m in
            Range(m.range(at: 1), in: s).map { String(s[$0]) }
        }
    }

    private static func plain(_ s: String) -> String {
        var t = s.replacingOccurrences(of: "<[^>]+>", with: " ", options: .regularExpression)
        for (k, v) in ["&amp;": "&", "&nbsp;": " ", "&#39;": "'", "&#x27;": "'", "&quot;": "\"", "&lt;": "<", "&gt;": ">"] {
            t = t.replacingOccurrences(of: k, with: v)
        }
        return t.replacingOccurrences(of: "\\s+", with: " ", options: .regularExpression).trimmingCharacters(in: .whitespaces)
    }

    private static func shortTitle(_ s: String, fallback: String) -> String {
        let firstSentence = s.split(separator: ".", maxSplits: 1).first.map(String.init) ?? s
        let t = firstSentence.trimmingCharacters(in: .whitespacesAndNewlines)
        if t.isEmpty { return fallback }
        return t.count > 110 ? String(t.prefix(107)) + "…" : t
    }
}
