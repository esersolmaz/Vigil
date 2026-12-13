import Foundation

/// One vendor/product pair from the NVD CPE dictionary, with how many CPE names (versions, editions) it has.
struct CPEProduct: Hashable, Identifiable {
    enum Part: String { case application = "a", os = "o", hardware = "h" }

    /// As written in CPE names, underscores turned into spaces ("google", "chrome"); this is what watches store,
    /// so they match the CPE-derived products of NVD records.
    var vendor: String
    var product: String
    var part: Part
    /// Readable names taken from the dictionary's English titles where they spell the same words ("Google", "Chrome").
    var vendorTitle: String
    var productTitle: String
    var count: Int

    var id: String { Norm.key(vendor) + "/" + Norm.key(product) }
    var ref: ProductRef { ProductRef(vendor: vendor, product: product) }
}

/// Searches the NVD CPE dictionary (https://nvd.nist.gov/developers/products) by keyword.
/// Each version of a product is its own CPE name, so one page is fetched and grouped by vendor and product.
actor CPESearch {
    static let shared = CPESearch()
    static let url = URL(string: "https://services.nvd.nist.gov/rest/json/cpes/2.0")!
    static let pageSize = 1000

    enum Failure: LocalizedError {
        case rateLimited, http(Int)
        var errorDescription: String? {
            switch self {
            case .rateLimited: String(localized: "NVD is limiting requests. Try again in half a minute.")
            case .http(let code): String(localized: "NVD returned HTTP \(code).")
            }
        }
    }

    private let session: URLSession
    private var cache: [String: [CPEProduct]] = [:]
    /// Start times of recent requests; NVD allows 5 requests in a rolling 30 seconds without an API key.
    private var recent: [Date] = []

    init(session: URLSession = .shared) { self.session = session }

    /// Lowercased, single-spaced and folded to ASCII: CPE names are ASCII, while a Turkish keyboard easily
    /// types "ı" for "i" ("fortıos") or "ş", "ğ", "ç", "ö", "ü".
    static func normalizedQuery(_ q: String) -> String {
        q.replacingOccurrences(of: "ı", with: "i").replacingOccurrences(of: "İ", with: "i")
            .folding(options: [.diacriticInsensitive, .caseInsensitive, .widthInsensitive], locale: Locale(identifier: "en_US_POSIX"))
            .lowercased()
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .components(separatedBy: .whitespaces).filter { !$0.isEmpty }.joined(separator: " ")
    }

    func search(_ query: String) async throws -> [CPEProduct] {
        let q = Self.normalizedQuery(query)
        guard q.count >= 2 else { return [] }
        if let hit = cache[q] { return hit }

        // Wait for a free slot instead of letting NVD answer 403.
        let now = Date()
        recent = recent.filter { now.timeIntervalSince($0) < 30 }
        if recent.count >= 5, let oldest = recent.first {
            try await Task.sleep(for: .seconds(30 - now.timeIntervalSince(oldest) + 0.5))
        }
        try Task.checkCancellation()
        recent.append(Date())

        var comps = URLComponents(url: Self.url, resolvingAgainstBaseURL: false)!
        comps.queryItems = [.init(name: "keywordSearch", value: q), .init(name: "resultsPerPage", value: String(Self.pageSize))]
        var req = URLRequest(url: comps.url!, timeoutInterval: 30)
        req.setValue("Vigil/1.0 (+https://github.com)", forHTTPHeaderField: "User-Agent")
        let (data, resp) = try await session.data(for: req)
        if let h = resp as? HTTPURLResponse, !(200..<300).contains(h.statusCode) {
            throw h.statusCode == 403 || h.statusCode == 429 ? Failure.rateLimited : Failure.http(h.statusCode)
        }
        let result = try Self.group(data)
        cache[q] = result
        return result
    }

    // MARK: Parsing

    private struct Response: Decodable {
        struct Item: Decodable { let cpe: CPE }
        struct CPE: Decodable {
            struct Title: Decodable { let title: String; let lang: String }
            let cpeName: String
            let deprecated: Bool?
            let titles: [Title]?
        }
        let products: [Item]
    }

    /// Groups CPE names by vendor and product, most versions first. Deprecated names are skipped.
    static func group(_ data: Data) throws -> [CPEProduct] {
        let items = try JSONDecoder().decode(Response.self, from: data).products
        var byID: [String: CPEProduct] = [:]
        var order: [String] = []
        for item in items where item.cpe.deprecated != true {
            // cpe:2.3:part:vendor:product:version:...
            let parts = item.cpe.cpeName.split(separator: ":", omittingEmptySubsequences: false).map(String.init)
            guard parts.count > 4, let part = CPEProduct.Part(rawValue: parts[2]) else { continue }
            let vendor = unescape(parts[3]), product = unescape(parts[4])
            guard !vendor.isEmpty, !product.isEmpty, vendor != "*", product != "*" else { continue }
            let id = Norm.key(vendor) + "/" + Norm.key(product)
            if byID[id] != nil {
                byID[id]!.count += 1
                continue
            }
            let title = item.cpe.titles?.first { $0.lang.hasPrefix("en") }?.title ?? ""
            byID[id] = CPEProduct(vendor: vendor, product: product, part: part,
                                  vendorTitle: spelled(vendor, in: title), productTitle: spelled(product, in: title), count: 1)
            order.append(id)
        }
        // Stable: equal counts keep the dictionary's order.
        return order.enumerated().sorted { a, b in
            let ca = byID[a.element]!.count, cb = byID[b.element]!.count
            return ca != cb ? ca > cb : a.offset < b.offset
        }.map { byID[$0.element]! }
    }

    /// CPE component → words: "internet_explorer" → "internet explorer", "node.js" stays, "\!" escapes dropped.
    static func unescape(_ s: String) -> String {
        s.replacingOccurrences(of: "\\", with: "").replacingOccurrences(of: "_", with: " ")
    }

    /// The title's own spelling of `words` when the title contains them ("Microsoft Windows 11 22H2" → "Windows 11 22H2"),
    /// otherwise the words with a capital first letter.
    static func spelled(_ words: String, in title: String) -> String {
        if let r = title.range(of: words, options: [.caseInsensitive, .diacriticInsensitive]) {
            return String(title[r])
        }
        // Titles often write hyphens or dots where CPE names use underscores.
        let loose = words.split(separator: " ").map { NSRegularExpression.escapedPattern(for: String($0)) }.joined(separator: "[ _.-]?")
        if let r = title.range(of: loose, options: [.caseInsensitive, .regularExpression]) {
            return String(title[r])
        }
        return words.prefix(1).uppercased() + words.dropFirst()
    }
}

extension CPEProduct.Part {
    var title: String {
        switch self {
        case .application: String(localized: "Application")
        case .os: String(localized: "Operating system")
        case .hardware: String(localized: "Hardware")
        }
    }
}
