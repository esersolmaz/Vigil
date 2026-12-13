import Foundation

// MARK: Model

/// Vendor security advisory feeds (public RSS/Atom, no account needed).
enum VendorFeed: String, Codable, CaseIterable, Identifiable, Hashable {
    case microsoft, cisco, fortinet, paloAlto, chrome, ivanti, ubuntu

    var id: String { rawValue }

    var title: String {
        switch self {
        case .microsoft: "Microsoft"
        case .cisco: "Cisco"
        case .fortinet: "Fortinet"
        case .paloAlto: "Palo Alto Networks"
        case .chrome: "Google Chrome"
        case .ivanti: "Ivanti"
        case .ubuntu: "Ubuntu"
        }
    }

    var url: URL {
        switch self {
        case .microsoft: URL(string: "https://api.msrc.microsoft.com/update-guide/rss")!
        case .cisco: URL(string: "https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml")!
        case .fortinet: URL(string: "https://filestore.fortinet.com/fortiguard/rss/ir.xml")!
        case .paloAlto: URL(string: "https://security.paloaltonetworks.com/rss.xml")!
        case .chrome: URL(string: "https://chromereleases.googleblog.com/feeds/posts/default?redirect=false&max-results=80")!
        case .ivanti: URL(string: "https://www.ivanti.com/blog/topics/security-advisory/rss")!
        case .ubuntu: URL(string: "https://ubuntu.com/security/notices/rss.xml")!
        }
    }

    /// The Microsoft feed is about 3 MB: only over Wi-Fi or another unmetered network.
    var isLarge: Bool { self == .microsoft }

    static let defaults: [VendorFeed] = [.microsoft, .chrome]
}

enum VendorSeverity: Int, Codable, Comparable, Hashable {
    case low = 1, medium, high, critical

    init?(label: String) {
        switch label.lowercased() {
        case "critical": self = .critical
        case "high", "important": self = .high
        case "medium", "moderate": self = .medium
        case "low": self = .low
        default: return nil
        }
    }

    init(score: Double) {
        switch score {
        case 9...: self = .critical
        case 7..<9: self = .high
        case 4..<7: self = .medium
        default: self = .low
        }
    }

    var title: String { Theme.severityNames[rawValue - 1] }
    static func < (a: Self, b: Self) -> Bool { a.rawValue < b.rawValue }
}

struct VendorAdvisory: Codable, Hashable, Identifiable {
    var id: String
    var vendor: VendorFeed
    var title: String
    var url: URL?
    var date: Date
    var cves: [String]
    var severity: VendorSeverity?
    var score: Double?
    var summary: String
}

// MARK: Parsing

enum VendorParser {
    /// Advisories older than this are dropped.
    static let window: TimeInterval = 30 * 86_400

    static func parse(_ feed: VendorFeed, data: Data, now: Date = Date()) -> [VendorAdvisory] {
        let entries = FeedXML.entries(data)
        let cutoff = now.addingTimeInterval(-window)
        var out: [VendorAdvisory] = []
        var seen = Set<String>()
        for e in entries {
            guard let a = advisory(feed, e), a.date >= cutoff, seen.insert(a.id).inserted else { continue }
            out.append(a)
        }
        return out
    }

    private static func advisory(_ feed: VendorFeed, _ e: FeedXML.Entry) -> VendorAdvisory? {
        guard let date = e.date else { return nil }
        let text = plain(e.body)
        let title = plain(e.title)
        var cves = cveIDs(in: title + " " + text)
        var severity: VendorSeverity?
        var score: Double?
        var keepTitle = title
        // Blogger lists http:// links; App Transport Security and good sense want https.
        let link = e.link.map { $0.hasPrefix("http://") ? "https://" + $0.dropFirst(7) : $0 }.flatMap(URL.init(string:))

        switch feed {
        case .microsoft:
            // The feed repeats a CVE for every revision; only first publications count as new advisories.
            // "This CVE was assigned by Chrome" entries are Chromium fixes shipped in Edge; Chrome has its own feed.
            guard text.hasPrefix("Information published"), let cve = cves.first else { return nil }
            cves = [cve]
            keepTitle = title.replacingOccurrences(of: cve, with: "")
                .replacingOccurrences(of: "\\s+", with: " ", options: .regularExpression).trimmingCharacters(in: .whitespaces)
            return VendorAdvisory(id: "msrc|\(cve)", vendor: feed, title: keepTitle, url: link, date: date,
                                  cves: cves, severity: nil, score: nil, summary: "")
        case .cisco:
            if let s = firstMatch(#"Security Impact Rating:\s*(\w+)"#, in: text) { severity = VendorSeverity(label: s) }
        case .fortinet:
            if let s = firstMatch(#"CVSSv3 Score:\s*([0-9.]+)"#, in: text).flatMap(Double.init) {
                score = s; severity = VendorSeverity(score: s)
            }
        case .paloAlto:
            if let s = firstMatch(#"\(Severity:\s*(\w+)\)"#, in: title) {
                severity = VendorSeverity(label: s)
                keepTitle = title.replacingOccurrences(of: #"\s*\(Severity:\s*\w+\)"#, with: "", options: .regularExpression)
            }
        case .chrome:
            guard title == "Stable Channel Update for Desktop" else { return nil }
            let rated = matches(#"(Critical|High|Medium|Low)\s+(CVE-\d{4}-\d{4,})"#, in: text)
            severity = rated.compactMap { VendorSeverity(label: $0[0]) }.max()
            if let v = firstMatch(#"Chrome ([0-9]+\.[0-9.]+)"#, in: text) { keepTitle = "Chrome \(v)" }
        case .ivanti, .ubuntu:
            break
        }
        let id = "\(feed.rawValue)|\(e.id ?? e.link ?? title)"
        let summary = text.count > 600 ? String(text.prefix(597)) + "…" : text
        return VendorAdvisory(id: id, vendor: feed, title: keepTitle, url: link, date: date,
                              cves: Array(cves.prefix(400)), severity: severity, score: score, summary: summary)
    }

    static func cveIDs(in s: String) -> [String] {
        var seen = Set<String>()
        return matches(#"(CVE-\d{4}-\d{4,})"#, in: s).map { $0[0] }.filter { seen.insert($0).inserted }
    }

    static func plain(_ s: String) -> String {
        var t = s
        // Some feeds escape their HTML twice (&lt;br/&gt;).
        for (k, v) in ["&lt;": "<", "&gt;": ">"] { t = t.replacingOccurrences(of: k, with: v) }
        t = t.replacingOccurrences(of: "<[^>]+>", with: " ", options: .regularExpression)
        for (k, v) in ["&amp;": "&", "&nbsp;": " ", "&#39;": "'", "&#x27;": "'", "&quot;": "\"", "&rsquo;": "’"] {
            t = t.replacingOccurrences(of: k, with: v)
        }
        return t.replacingOccurrences(of: "\\s+", with: " ", options: .regularExpression).trimmingCharacters(in: .whitespaces)
    }

    private static func firstMatch(_ pattern: String, in s: String) -> String? { matches(pattern, in: s).first?.first }

    private static func matches(_ pattern: String, in s: String) -> [[String]] {
        guard let re = try? NSRegularExpression(pattern: pattern) else { return [] }
        return re.matches(in: s, range: NSRange(s.startIndex..., in: s)).map { m in
            (1..<m.numberOfRanges).compactMap { Range(m.range(at: $0), in: s).map { String(s[$0]) } }
        }
    }
}

/// Reads RSS 2.0 `<item>` and Atom `<entry>` elements.
final class FeedXML: NSObject, XMLParserDelegate {
    struct Entry {
        var id: String?
        var title = ""
        var link: String?
        var body = ""
        var dateText: String?

        var date: Date? { dateText.flatMap(FeedXML.date) }
    }

    private var entries: [Entry] = []
    private var current: Entry?
    private var text = ""

    static func entries(_ data: Data) -> [Entry] {
        let reader = FeedXML()
        let parser = XMLParser(data: data)
        parser.delegate = reader
        parser.shouldResolveExternalEntities = false
        parser.parse()
        return reader.entries
    }

    func parser(_ parser: XMLParser, didStartElement name: String, namespaceURI: String?, qualifiedName: String?,
                attributes: [String: String] = [:]) {
        let tag = name.lowercased()
        if tag == "item" || tag == "entry" { current = Entry(); text = ""; return }
        guard current != nil else { return }
        // Atom: <link rel="alternate" href="…"/>
        if tag == "link", let href = attributes["href"], (attributes["rel"] ?? "alternate") == "alternate" {
            current?.link = href
        }
        text = ""
    }

    func parser(_ parser: XMLParser, foundCharacters string: String) { if current != nil { text += string } }

    func parser(_ parser: XMLParser, foundCDATA block: Data) {
        if current != nil { text += String(decoding: block, as: UTF8.self) }
    }

    func parser(_ parser: XMLParser, didEndElement name: String, namespaceURI: String?, qualifiedName: String?) {
        guard current != nil else { return }
        let tag = name.lowercased()
        let value = text.trimmingCharacters(in: .whitespacesAndNewlines)
        switch tag {
        case "item", "entry":
            if let c = current { entries.append(c) }
            current = nil
        case "title": current?.title = value
        case "link": if current?.link == nil, !value.isEmpty { current?.link = value }  // first RSS link wins
        case "guid", "id": current?.id = value
        case "description", "content", "summary": if value.count > (current?.body.count ?? 0) { current?.body = value }
        case "pubdate", "published": current?.dateText = value
        case "updated": if current?.dateText == nil { current?.dateText = value }
        default: break
        }
        text = ""
    }

    private static let formatters: [DateFormatter] = [
        "EEE, dd MMM yyyy HH:mm:ss Z", "EEE, dd MMM yyyy HH:mm:ss zzz", "EEE, dd MMM yyyy HH:mm:ss 'Z'",
        "yyyy-MM-dd HH:mm:ss.S", "yyyy-MM-dd'T'HH:mm:ss.SSSXXXXX", "yyyy-MM-dd'T'HH:mm:ssXXXXX",
    ].map {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.timeZone = TimeZone(identifier: "UTC")
        f.dateFormat = $0
        return f
    }

    static func date(_ s: String) -> Date? {
        for f in formatters { if let d = f.date(from: s) { return d } }
        return nil
    }
}

// MARK: Store

/// Downloads the enabled vendor feeds (conditional requests, at most every two hours) and keeps 30 days of advisories.
@MainActor
final class VendorStore: ObservableObject {
    static let shared = VendorStore()

    @Published private(set) var advisories: [VendorAdvisory] = []
    @Published private(set) var lastError: String?

    private struct Stored: Codable {
        var advisories: [VendorAdvisory] = []
        var etags: [String: String] = [:]
        var checked: [String: Date] = [:]
        /// Feeds downloaded at least once; their first download does not notify.
        var baselined: Set<String> = []
        var notified: Set<String> = []
    }

    private var stored = Stored()
    private var isRefreshing = false
    private let interval: TimeInterval = 2 * 3600

    private init() {
        if let data = try? Data(contentsOf: Self.fileURL), let s = try? JSONDecoder().decode(Stored.self, from: data) {
            stored = s
            advisories = s.advisories
        }
    }

    func lastCheck(_ feed: VendorFeed) -> Date? { stored.checked[feed.rawValue] }

    /// Refreshes due feeds and returns advisories that should be notified (new since the last check, at most 7 days old).
    @discardableResult
    func refresh(feeds: [VendorFeed], force: Bool = false) async -> [VendorAdvisory] {
        guard !isRefreshing else { return [] }
        let now = Date()
        let due = feeds.filter { f in force || stored.checked[f.rawValue].map { now.timeIntervalSince($0) >= interval } ?? true }
        guard !due.isEmpty else { return [] }
        isRefreshing = true
        defer { isRefreshing = false }

        var errors: [String] = []
        var fresh: [VendorAdvisory] = []
        await withTaskGroup(of: (VendorFeed, Result<(Data, String?)?, Error>).self) { group in
            for feed in due {
                let etag = stored.etags[feed.rawValue]
                group.addTask {
                    do { return (feed, .success(try await Self.download(feed, etag: etag))) }
                    catch { return (feed, .failure(error)) }
                }
            }
            for await (feed, result) in group {
                switch result {
                case .success(let payload?):
                    let (data, etag) = payload
                    let parsed = await Task.detached(priority: .utility) { VendorParser.parse(feed, data: data) }.value
                    let known = Set(stored.advisories.map(\.id)).union(stored.notified)
                    if stored.baselined.contains(feed.rawValue) {
                        fresh += parsed.filter { !known.contains($0.id) && now.timeIntervalSince($0.date) < 7 * 86_400 }
                    }
                    stored.baselined.insert(feed.rawValue)
                    // Merge: older advisories that dropped out of the feed stay for the 30-day window.
                    let ids = Set(parsed.map(\.id))
                    stored.advisories.removeAll { ids.contains($0.id) }
                    stored.advisories += parsed
                    stored.etags[feed.rawValue] = etag
                    stored.checked[feed.rawValue] = now
                case .success(nil):
                    stored.checked[feed.rawValue] = now
                case .failure(let error as URLError) where error.networkUnavailableReason != nil:
                    break // Large feeds wait for Wi-Fi.
                case .failure(let error):
                    errors.append("\(feed.title): \(error.localizedDescription)")
                }
            }
        }
        let cutoff = now.addingTimeInterval(-VendorParser.window)
        stored.advisories = stored.advisories.filter { $0.date >= cutoff }.sorted { $0.date > $1.date }
        stored.notified.formUnion(fresh.map(\.id))
        let live = Set(stored.advisories.map(\.id))
        stored.notified.formIntersection(live)
        advisories = stored.advisories
        lastError = errors.isEmpty ? nil : errors.sorted().joined(separator: "\n")
        save()
        return fresh.sorted { $0.date > $1.date }
    }

    private func save() {
        if let data = try? JSONEncoder().encode(stored) {
            try? data.write(to: Self.fileURL, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        }
    }

    nonisolated private static var fileURL: URL {
        FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask)[0].appendingPathComponent("vendors.json")
    }

    /// nil when the server answers 304 Not Modified.
    nonisolated private static func download(_ feed: VendorFeed, etag: String?) async throws -> (Data, String?)? {
        var req = URLRequest(url: feed.url, timeoutInterval: 45)
        req.setValue("Vigil-iOS", forHTTPHeaderField: "User-Agent")
        if let etag { req.setValue(etag, forHTTPHeaderField: "If-None-Match") }
        if feed.isLarge { req.allowsExpensiveNetworkAccess = false; req.allowsConstrainedNetworkAccess = false }
        let (data, resp) = try await URLSession.shared.data(for: req)
        guard let http = resp as? HTTPURLResponse else { return nil }
        if http.statusCode == 304 { return nil }
        guard (200..<300).contains(http.statusCode) else { throw FeedService.FeedError.http(feed.title, http.statusCode) }
        return (data, http.value(forHTTPHeaderField: "ETag"))
    }
}

// MARK: Enrichment

/// What the rest of Vigil knows about an advisory's CVEs.
struct VendorInsight: Hashable {
    var severity: VendorSeverity?
    var kevCount = 0
    var exploitCount = 0

    var isUrgent: Bool { severity == .critical || kevCount > 0 || exploitCount > 0 }

    /// Severity from the feed, otherwise from the highest CVSS score Vigil has for the listed CVEs.
    @MainActor
    static func of(_ a: VendorAdvisory, vulns: [String: Vuln], exploits: ExploitIndex) -> VendorInsight {
        var i = VendorInsight(severity: a.severity)
        var best: Double?
        for cve in a.cves {
            let v = vulns[cve]
            if v?.inKEV == true { i.kevCount += 1 }
            if exploits.info(cve)?.hasAttackCode == true { i.exploitCount += 1 }
            if let s = v?.score { best = max(best ?? 0, s) }
        }
        if i.severity == nil, let best { i.severity = VendorSeverity(score: best) }
        return i
    }
}
