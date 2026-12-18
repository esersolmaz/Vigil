import Foundation

/// Bir CVE'nin etkilediği üretici/ürün çifti (CNA verisi, NVD CPE'si veya CISA KEV).
struct ProductRef: Codable, Hashable {
    var vendor: String
    var product: String
    /// Versions the record lists for this product; nil when it lists none (KEV, many CNA entries).
    var ranges: [VersionRange]? = nil
}

/// Tek bir CVE kaydı. KEV ve NVD verileri aynı CVE kimliği altında birleştirilir.
struct Vuln: Codable, Identifiable, Hashable {
    var id: String
    var title: String
    var summary: String
    var vendor: String?
    var product: String?
    var score: Double?
    var severity: String?
    var cvssVersion: String?
    var published: Date?
    var products: [ProductRef]?

    // EPSS (FIRST): 30 gün içinde istismar edilme olasılığı
    var epss: Double?
    var epssPercentile: Double?
    var epssDate: String?

    // CISA KEV alanları
    var inKEV: Bool = false
    var kevDateAdded: Date?
    var kevDueDate: String?
    var requiredAction: String?
    var ransomware: Bool = false

    /// Listede sıralama için kullanılan en son olay tarihi.
    var activityDate: Date {
        [published, kevDateAdded].compactMap { $0 }.max() ?? .distantPast
    }

    /// KEV ve NVD ürünlerinin birleşimi.
    var allProducts: [ProductRef] {
        var list = products ?? []
        if let v = vendor, let p = product { list.append(ProductRef(vendor: v, product: p)) }
        return list
    }

    var nvdURL: URL { URL(string: "https://nvd.nist.gov/vuln/detail/\(id)")! }
    var cveOrgURL: URL { URL(string: "https://www.cve.org/CVERecord?id=\(id)")! }

    var severityLabel: String? {
        guard let score else { return nil }
        switch score {
        case 9.0...: return String(localized: "Critical")
        case 7.0..<9.0: return String(localized: "High")
        case 4.0..<7.0: return String(localized: "Medium")
        case 0.1..<4.0: return String(localized: "Low")
        default: return String(localized: "None")
        }
    }
}

enum AlertReason: String, Codable, CaseIterable, Hashable {
    case kev = "KEV"
    case critical = "Kritik"
    case product = "Ürün"
    case keyword = "Anahtar kelime"
    case exploit = "Exploit"
    // Ham değerler "görüldü" anahtarlarında kullanılır; değiştirmeyin. Ekranda `title` gösterilir.

    var title: String {
        switch self {
        case .kev: "KEV"
        case .critical: String(localized: "Critical")
        case .product: String(localized: "Product")
        case .keyword: String(localized: "Keyword")
        case .exploit: String(localized: "Public exploit")
        }
    }
}

// MARK: Ürün eşleştirme

enum Norm {
    /// Küçük harf, yalnızca harf ve rakam: "Red Hat" → "redhat", "iphone_os" → "iphoneos".
    static func key(_ s: String) -> String {
        String(s.lowercased().unicodeScalars.filter { CharacterSet.alphanumerics.contains($0) }.map(Character.init))
    }

    static func tokens(_ s: String) -> Set<String> {
        Set(s.lowercased().components(separatedBy: CharacterSet.alphanumerics.inverted).filter { !$0.isEmpty })
    }

    /// CPE adlarıyla günlük adlar arasındaki bilinen farklar.
    static let productAliases: [String: [String]] = [
        "iphoneos": ["ios"],
        "macosx": ["macos"],
        "edgechromium": ["edge"],
    ]
}

struct ProductWatch: Codable, Hashable, Identifiable {
    var vendor: String
    /// nil: üreticinin tüm ürünleri
    var product: String?
    /// The version in use ("7.2.5", or several: "3.0.13, 1.1.1w"). CVEs whose listed versions exclude all of them are not matched.
    var version: String? = nil
    /// Set when the version follows an inventory package; refreshed whenever the inventory changes.
    var link: InventoryLink? = nil

    var id: String { "\(Norm.key(vendor))/\(product.map(Norm.key) ?? "*")" }
    var label: String {
        guard let product else { return String(localized: "\(vendor) · all products") }
        return trimmedVersion.map { "\(vendor) · \(product) \($0)" } ?? "\(vendor) · \(product)"
    }

    func matches(_ ref: ProductRef) -> Bool {
        let wv = Norm.tokens(vendor), rv = Norm.tokens(ref.vendor)
        guard !wv.isEmpty, Norm.key(vendor) == Norm.key(ref.vendor) || wv.isSubset(of: rv) else { return false }
        guard let product, !product.trimmingCharacters(in: .whitespaces).isEmpty else { return true }
        let rk = Norm.key(ref.product)
        if Norm.key(product) == rk { return true }
        let rp = Norm.tokens(ref.product).union(Norm.productAliases[rk] ?? [])
        let wp = Norm.tokens(product)
        return !wp.isEmpty && wp.isSubset(of: rp)
    }
}

struct AlertSettings: Codable, Equatable {
    var notifyKEV = true
    var notifyCritical = true
    var criticalThreshold = 9.0
    var epssEnabled = true
    var epssThreshold = 0.03
    var notifyProducts = true
    var products: [ProductWatch] = [
        ProductWatch(vendor: "Apple", product: "iOS"),
        ProductWatch(vendor: "Google", product: "Chrome"),
        ProductWatch(vendor: "Microsoft", product: "Windows"),
    ]
    var notifyApple = true
    var applePlatforms: [String] = ["iOS"]
    var notifyKeywords = false
    var keywords: [String] = []
    var notifyInventory = true
    /// Public attack code (Metasploit, Exploit-DB) appeared for a high-scoring or watched CVE.
    var notifyExploit = true
    /// New vendor advisories from the feeds in `vendorFeeds`.
    var notifyVendors = true
    var vendorFeeds: [String] = VendorFeed.defaults.map(\.rawValue)
    /// Collect non-urgent alerts into one notification a day; KEV, critical and Apple updates stay immediate.
    var digestEnabled = false
    var digestHour = 8
    /// Patch deadlines: days allowed per severity, counted from the day Vigil first saw the item; 0 = none.
    var deadlinesEnabled = true
    var notifyDeadlines = true
    var deadlineCritical = 7
    var deadlineHigh = 30
    var deadlineMedium = 0
    /// Reminders before the app's own signature expires.
    var notifySigning = true

    init() {}

    /// Eski sürümden kalan ayarlar kaybolmasın diye eksik alanlar varsayılanla doldurulur.
    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let d = AlertSettings()
        notifyKEV = try c.decodeIfPresent(Bool.self, forKey: .notifyKEV) ?? d.notifyKEV
        notifyCritical = try c.decodeIfPresent(Bool.self, forKey: .notifyCritical) ?? d.notifyCritical
        criticalThreshold = try c.decodeIfPresent(Double.self, forKey: .criticalThreshold) ?? d.criticalThreshold
        epssEnabled = try c.decodeIfPresent(Bool.self, forKey: .epssEnabled) ?? d.epssEnabled
        epssThreshold = try c.decodeIfPresent(Double.self, forKey: .epssThreshold) ?? d.epssThreshold
        notifyProducts = try c.decodeIfPresent(Bool.self, forKey: .notifyProducts) ?? d.notifyProducts
        products = try c.decodeIfPresent([ProductWatch].self, forKey: .products) ?? d.products
        notifyApple = try c.decodeIfPresent(Bool.self, forKey: .notifyApple) ?? d.notifyApple
        applePlatforms = try c.decodeIfPresent([String].self, forKey: .applePlatforms) ?? d.applePlatforms
        notifyKeywords = try c.decodeIfPresent(Bool.self, forKey: .notifyKeywords) ?? d.notifyKeywords
        keywords = try c.decodeIfPresent([String].self, forKey: .keywords) ?? d.keywords
        notifyInventory = try c.decodeIfPresent(Bool.self, forKey: .notifyInventory) ?? d.notifyInventory
        notifyExploit = try c.decodeIfPresent(Bool.self, forKey: .notifyExploit) ?? d.notifyExploit
        notifyVendors = try c.decodeIfPresent(Bool.self, forKey: .notifyVendors) ?? d.notifyVendors
        vendorFeeds = try c.decodeIfPresent([String].self, forKey: .vendorFeeds) ?? d.vendorFeeds
        digestEnabled = try c.decodeIfPresent(Bool.self, forKey: .digestEnabled) ?? d.digestEnabled
        digestHour = try c.decodeIfPresent(Int.self, forKey: .digestHour) ?? d.digestHour
        deadlinesEnabled = try c.decodeIfPresent(Bool.self, forKey: .deadlinesEnabled) ?? d.deadlinesEnabled
        notifyDeadlines = try c.decodeIfPresent(Bool.self, forKey: .notifyDeadlines) ?? d.notifyDeadlines
        deadlineCritical = try c.decodeIfPresent(Int.self, forKey: .deadlineCritical) ?? d.deadlineCritical
        deadlineHigh = try c.decodeIfPresent(Int.self, forKey: .deadlineHigh) ?? d.deadlineHigh
        deadlineMedium = try c.decodeIfPresent(Int.self, forKey: .deadlineMedium) ?? d.deadlineMedium
        notifySigning = try c.decodeIfPresent(Bool.self, forKey: .notifySigning) ?? d.notifySigning
        // 1.0 sürümünden geçiş: ürün eşleştirme metin aramasının yerini alır (liste korunur, kural kapatılır).
        if !c.contains(.products) { notifyKeywords = false }
    }

    var enabledVendors: [VendorFeed] { VendorFeed.allCases.filter { vendorFeeds.contains($0.rawValue) } }

    func passesCritical(_ v: Vuln) -> Bool {
        guard let s = v.score, s >= criticalThreshold else { return false }
        guard epssEnabled else { return true }
        // EPSS yeni CVE'ler için genellikle ertesi gün çıkar; o zamana kadar bekletilir ve sonra yeniden değerlendirilir.
        return (v.epss ?? 0) >= epssThreshold
    }

    func reasons(for v: Vuln, exploit: ExploitInfo? = nil) -> [AlertReason] {
        var r: [AlertReason] = []
        if notifyKEV && v.inKEV { r.append(.kev) }
        if notifyCritical && passesCritical(v) { r.append(.critical) }
        if notifyProducts && !matchedProducts(for: v).isEmpty { r.append(.product) }
        if notifyKeywords && !matchedKeywords(for: v).isEmpty { r.append(.keyword) }
        if passesExploit(v, exploit) { r.append(.exploit) }
        return r
    }

    /// Attack code for a CVE that is not yet in KEV (KEV already says "exploited") and is either
    /// high-scoring (CVSS 7+) or affects a watched product. Detection templates alone do not count.
    func passesExploit(_ v: Vuln, _ exploit: ExploitInfo?) -> Bool {
        guard notifyExploit, !v.inKEV, let exploit, exploit.hasAttackCode else { return false }
        return (v.score ?? 0) >= 7 || !matchedProducts(for: v).isEmpty
    }

    /// Watches the CVE names, minus those whose entered version it lists as not affected.
    func matchedProducts(for v: Vuln) -> [ProductWatch] {
        products.filter { w in
            guard let verdict = w.verdict(for: v) else { return false }
            return verdict != .notAffected
        }
    }

    func matchedKeywords(for v: Vuln) -> [String] {
        let haystack = [v.title, v.summary, v.vendor ?? "", v.product ?? ""].joined(separator: " ")
        return keywords.filter { kw in
            let k = kw.trimmingCharacters(in: .whitespaces)
            guard !k.isEmpty else { return false }
            return haystack.range(of: "\\b\(NSRegularExpression.escapedPattern(for: k))\\b",
                                  options: [.regularExpression, .caseInsensitive]) != nil
        }
    }
}

// MARK: Apple güvenlik güncellemeleri

struct AppleUpdate: Codable, Identifiable, Hashable {
    var name: String
    var url: URL?
    var availableFor: String
    var date: Date
    var cveCount: Int?
    var exploited: Bool?

    var id: String { url?.absoluteString ?? "\(name)|\(DateParsing.day.string(from: date))" }

    static let platforms = ["iOS", "iPadOS", "macOS", "watchOS", "visionOS", "tvOS", "Safari"]

    /// "iOS 27.2.1 and iPadOS 27.2.1" → "iOS 27.2.1"
    var shortName: String {
        name.components(separatedBy: " and ").first ?? name
    }

    func isPlatform(_ p: String) -> Bool {
        name.range(of: "\\b\(p)\\b", options: [.regularExpression, .caseInsensitive]) != nil
    }

    /// "iOS 27.2.1 and iPadOS 27.2.1" → [27, 2, 1]
    var iosVersion: [Int]? {
        guard let r = name.range(of: "^iOS ([0-9]+(\\.[0-9]+)*)", options: .regularExpression) else { return nil }
        return Version.parse(String(name[r].dropFirst(4)))
    }
}

enum Version {
    static func parse(_ s: String) -> [Int]? {
        let parts = s.split(separator: ".").map { Int($0) }
        guard !parts.isEmpty, !parts.contains(nil) else { return nil }
        return parts.compactMap { $0 }
    }

    static func isNewer(_ a: [Int], than b: [Int]) -> Bool {
        for i in 0..<max(a.count, b.count) {
            let x = i < a.count ? a[i] : 0, y = i < b.count ? b[i] : 0
            if x != y { return x > y }
        }
        return false
    }

    /// Cihazın ana sürüm hattındaki en yeni iOS güvenlik güncellemesi kurulu sürümden yeniyse onu döndürür.
    static func pendingUpdate(installed: String, updates: [AppleUpdate]) -> AppleUpdate? {
        guard let inst = parse(installed), let major = inst.first else { return nil }
        let candidates = updates.filter { ($0.iosVersion?.first ?? -1) == major }
        guard let newest = candidates.max(by: { isNewer($1.iosVersion!, than: $0.iosVersion!) }),
              isNewer(newest.iosVersion!, than: inst) else { return nil }
        return newest
    }
}

enum DateParsing {
    static let utc = TimeZone(identifier: "UTC")!

    static let nvdIn: [DateFormatter] = ["yyyy-MM-dd'T'HH:mm:ss.SSS", "yyyy-MM-dd'T'HH:mm:ss"].map {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.timeZone = utc
        f.dateFormat = $0
        return f
    }

    static let nvdOut: DateFormatter = {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.timeZone = utc
        f.dateFormat = "yyyy-MM-dd'T'HH:mm:ss.SSS'Z'"
        return f
    }()

    static let day: DateFormatter = {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.timeZone = utc
        f.dateFormat = "yyyy-MM-dd"
        return f
    }()

    /// Apple sayfasındaki "09 Nov 2026" biçimi.
    static let apple: DateFormatter = {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.timeZone = utc
        f.dateFormat = "dd MMM yyyy"
        return f
    }()

    static func nvd(_ s: String) -> Date? {
        for f in nvdIn { if let d = f.date(from: s) { return d } }
        return nil
    }
}
