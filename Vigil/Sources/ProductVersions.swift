import Foundation

/// One version span a CVE record lists for a product: from the CNA's `affected[].versions`
/// (CVE JSON 5) or an NVD CPE match (`versionStartIncluding`, `versionEndExcluding`, …).
struct VersionRange: Codable, Hashable {
    /// nil: from the first version.
    var start: String?
    var startInclusive = true
    /// nil: no upper bound.
    var end: String?
    var endInclusive = false
    /// false for spans the CNA marks "unaffected" (e.g. a fixed branch inside an affected product).
    var affected = true

    static let all = VersionRange()
    static func exact(_ v: String, affected: Bool = true) -> VersionRange {
        VersionRange(start: v, startInclusive: true, end: v, endInclusive: true, affected: affected)
    }

    /// Both bounds can be compared as version numbers; custom strings ("DKCMAIN 80-06-95") cannot.
    var isComparable: Bool {
        [start, end].allSatisfy { $0.map(VersionRange.isVersionLike) ?? true }
    }

    func contains(_ v: String) -> Bool {
        if let start {
            let c = LooseVersion.compare(v, start)
            if c == .orderedAscending || (c == .orderedSame && !startInclusive) { return false }
        }
        if let end {
            // "lessThan 7.4.*" means every 7.4 release, so a wildcard bound always includes its own branch.
            let c = Self.compare(v, end)
            if c == .orderedDescending || (c == .orderedSame && !endInclusive && !end.hasSuffix("*")) { return false }
        }
        return true
    }

    /// Like `LooseVersion.compare`, but a bound ending in "*" ("6.1.*") compares only the parts it gives,
    /// so "6.1.120" equals "6.1.*".
    static func compare(_ v: String, _ bound: String) -> ComparisonResult {
        guard bound.hasSuffix("*") else { return LooseVersion.compare(v, bound) }
        let prefix = LooseVersion.tokens(String(bound.dropLast()))
        let head = LooseVersion.tokens(v).prefix(prefix.count)
        func text(_ t: some Sequence<LooseVersion.Token>) -> String {
            t.map { if case let .number(n) = $0 { String(n) } else if case let .text(s) = $0 { s } else { "" } }.joined(separator: ".")
        }
        return LooseVersion.compare(text(head), text(prefix))
    }

    /// "7.2.0 – 7.2.5", "< 7.2.6", "≥ 7.4.0", "7.2.5", "all versions".
    var text: String {
        let body: String
        switch (start, end) {
        case let (s?, e?) where s == e: body = s
        case let (s?, e?): body = (startInclusive ? "" : "> ") + s + " – " + (endInclusive || e.hasSuffix("*") ? "" : "< ") + e
        case let (s?, nil): body = (startInclusive ? "≥ " : "> ") + s
        case let (nil, e?): body = (endInclusive || e.hasSuffix("*") ? "≤ " : "< ") + e
        case (nil, nil): body = String(localized: "all versions")
        }
        return affected ? body : String(localized: "not \(body)")
    }

    static func isVersionLike(_ s: String) -> Bool {
        var t = Substring(s.trimmingCharacters(in: .whitespaces).lowercased())
        if t.hasPrefix("v") { t = t.dropFirst() }
        guard t.first?.isNumber == true else { return false }
        // A commit id ("1da177e4c3f4") starts with a digit too.
        let hex = t.allSatisfy(\.isHexDigit)
        return !(hex && t.count >= 7 && t.contains(where: \.isLetter))
    }

    /// Bounds that mean "no bound" in CVE records.
    static func bound(_ s: String?) -> String? {
        guard let s = s?.trimmingCharacters(in: .whitespaces), !s.isEmpty else { return nil }
        return ["*", "-", "0", "n/a", "all", "unspecified"].contains(s.lowercased()) ? nil : s
    }

    // MARK: Parsing

    /// One CVE JSON 5 `versions[]` entry. `version` with `lessThan`/`lessThanOrEqual` is a span,
    /// `version` alone one version. CNAs also write "< 7.2.6" or "<= 7.2.5" into `version`.
    static func cna(version: String?, lessThan: String?, lessThanOrEqual: String?, status: String?,
                    versionType: String? = nil) -> VersionRange? {
        // Commit ids cannot be compared with a release number.
        if versionType?.lowercased() == "git" { return nil }
        let affected: Bool
        switch status?.lowercased() {
        case "affected": affected = true
        case "unaffected": affected = false
        default: return nil
        }
        if lessThan != nil || lessThanOrEqual != nil {
            let lt = lessThan.flatMap(bound), le = lessThanOrEqual.flatMap(bound)
            var start = bound(version)
            // Chrome's CNA writes {"version": X, "lessThan": X} for "below X".
            if let s = start, s == lt { start = nil }
            return VersionRange(start: start, end: lt ?? le, endInclusive: lt == nil && le != nil, affected: affected)
        }
        guard let raw = version?.trimmingCharacters(in: .whitespaces), !raw.isEmpty else { return nil }
        for (op, inclusive) in [("<=", true), ("≤", true), ("<", false)] where raw.hasPrefix(op) {
            let rest = raw.dropFirst(op.count).trimmingCharacters(in: .whitespaces)
            return VersionRange(end: bound(rest), endInclusive: inclusive, affected: affected)
        }
        for (op, inclusive) in [(">=", true), ("≥", true), (">", false)] where raw.hasPrefix(op) {
            let rest = raw.dropFirst(op.count).trimmingCharacters(in: .whitespaces)
            return VersionRange(start: bound(rest), startInclusive: inclusive, affected: affected)
        }
        guard let v = bound(raw) else { return VersionRange(affected: affected) }
        return .exact(v, affected: affected)
    }

    /// An NVD CPE match: the version in the CPE name, or the start/end fields when it is "*".
    static func cpe(criteria: String, startIncluding: String?, startExcluding: String?,
                    endIncluding: String?, endExcluding: String?) -> VersionRange {
        let parts = criteria.split(separator: ":", omittingEmptySubsequences: false)
        if parts.count > 5, let v = bound(String(parts[5]).replacingOccurrences(of: "\\", with: "")) {
            // An update field ("7.2.5:beta1") is part of the version for comparison.
            if parts.count > 6, let u = bound(String(parts[6])) { return .exact(v + "-" + u) }
            return .exact(v)
        }
        let start = bound(startIncluding) ?? bound(startExcluding), end = bound(endExcluding) ?? bound(endIncluding)
        return VersionRange(start: start, startInclusive: start == nil || bound(startIncluding) != nil,
                            end: end, endInclusive: end != nil && bound(endExcluding) == nil)
    }
}

/// Whether the version you entered for a watched product falls in what a CVE lists.
enum VersionVerdict: Equatable {
    case affected
    case notAffected
    /// No version entered, no version data in the record, or data that cannot be compared.
    case unknown
}

extension ProductRef {
    /// - affected: an affected span contains the version and no unaffected span does
    /// - notAffected: every span could be compared and none of the affected ones contains it
    /// - unknown: no spans, or spans that cannot be compared
    func verdict(for version: String) -> VersionVerdict {
        guard let ranges, !ranges.isEmpty else { return .unknown }
        let comparable = ranges.filter(\.isComparable)
        if comparable.contains(where: { !$0.affected && $0.contains(version) }) { return .notAffected }
        if comparable.contains(where: { $0.affected && $0.contains(version) }) { return .affected }
        return comparable.count == ranges.count ? .notAffected : .unknown
    }
}

extension ProductWatch {
    /// The entered versions, as written: "3.0.13" or several, "3.0.13, 1.1.1w". nil for none or an all-products watch.
    var trimmedVersion: String? {
        let list = versionList
        return list.isEmpty ? nil : list.joined(separator: ", ")
    }

    /// Versions split on commas and semicolons; empty for an all-products watch.
    var versionList: [String] {
        guard product != nil, let version else { return [] }
        var seen = Set<String>()
        return version.split(whereSeparator: { $0 == "," || $0 == ";" })
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty && seen.insert($0).inserted }
    }

    /// One entry's verdict over all entered versions: affected if any is, not affected if all are not.
    func verdict(for ref: ProductRef) -> VersionVerdict {
        let list = versionList
        guard !list.isEmpty else { return .unknown }
        return Self.combine(list.map { ref.verdict(for: $0) })
    }

    /// nil when the CVE does not name this product. Over several matching entries (CNA, NVD CPE, KEV)
    /// one "affected" wins, then "unknown"; "not affected" only when all of them say so.
    func verdict(for v: Vuln) -> VersionVerdict? {
        let refs = v.allProducts.filter(matches)
        guard !refs.isEmpty else { return nil }
        guard !versionList.isEmpty else { return .unknown }
        return Self.combine(refs.map { verdict(for: $0) })
    }

    static func combine(_ verdicts: [VersionVerdict]) -> VersionVerdict {
        if verdicts.contains(.affected) { return .affected }
        if verdicts.contains(.unknown) || verdicts.isEmpty { return .unknown }
        return .notAffected
    }
}
