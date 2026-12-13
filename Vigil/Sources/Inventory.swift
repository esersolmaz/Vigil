import Foundation

// MARK: Inventory model

/// Package ecosystems, named as OSV.dev expects them (https://ossf.github.io/osv-schema/).
enum Ecosystem: String, Codable, CaseIterable, Hashable {
    case npm = "npm"
    case pypi = "PyPI"
    case go = "Go"
    case maven = "Maven"
    case rubygems = "RubyGems"
    case crates = "crates.io"
    case packagist = "Packagist"
    case nuget = "NuGet"
    case pub = "Pub"
    case hex = "Hex"
    case swift = "SwiftURL"

    /// Package URL type → ecosystem (https://github.com/package-url/purl-spec).
    init?(purlType: String) {
        switch purlType.lowercased() {
        case "npm": self = .npm
        case "pypi": self = .pypi
        case "golang": self = .go
        case "maven": self = .maven
        case "gem": self = .rubygems
        case "cargo": self = .crates
        case "composer": self = .packagist
        case "nuget": self = .nuget
        case "pub": self = .pub
        case "hex": self = .hex
        case "swift": self = .swift
        default: return nil
        }
    }

    var displayName: String { self == .swift ? "Swift" : rawValue }
}

struct InventoryPackage: Codable, Hashable, Identifiable {
    var ecosystem: Ecosystem
    var name: String
    var version: String

    var id: String { "\(ecosystem.rawValue):\(name)@\(version)" }
}

enum InventoryFormat: String, Codable, Hashable {
    case npmLock, npmManifest, yarnLock, pnpmLock, pipRequirements, poetryLock, uvLock, gradleLock, nugetLock, nugetConfig, msbuildProject, goMod, gemfileLock, cargoLock, composerLock, swiftResolved, mavenPom, cycloneDX, spdx, sample

    var title: String {
        switch self {
        case .npmLock: "package-lock.json"
        case .npmManifest: "package.json"
        case .yarnLock: "yarn.lock"
        case .pnpmLock: "pnpm-lock.yaml"
        case .mavenPom: "pom.xml"
        case .pipRequirements: "requirements.txt"
        case .poetryLock: "poetry.lock"
        case .uvLock: "uv.lock"
        case .gradleLock: "gradle.lockfile"
        case .nugetLock: "packages.lock.json"
        case .nugetConfig: "packages.config"
        case .msbuildProject: String(localized: ".NET project file")
        case .goMod: "go.mod"
        case .gemfileLock: "Gemfile.lock"
        case .cargoLock: "Cargo.lock"
        case .composerLock: "composer.lock"
        case .swiftResolved: "Package.resolved"
        case .cycloneDX: "CycloneDX SBOM"
        case .spdx: "SPDX SBOM"
        case .sample: String(localized: "Sample")
        }
    }

    /// Manifests list version ranges, not installed versions, so results are approximate.
    var isApproximate: Bool { self == .npmManifest }

    /// Files that list only direct dependencies, not the full resolved tree.
    var isDirectOnly: Bool { self == .mavenPom || self == .msbuildProject }
}

/// One imported file (or the built-in sample).
struct InventorySource: Codable, Hashable, Identifiable {
    var id = UUID()
    var name: String
    var format: InventoryFormat
    var importedAt: Date
    var packages: [InventoryPackage]
    /// Set for files synced from GitHub; nil for imported files.
    var remote: RemoteRef?
}

// MARK: Parsing

enum InventoryParser {
    enum ParseError: LocalizedError {
        case unsupported, noPackages, tooLarge
        var errorDescription: String? {
            switch self {
            case .unsupported: String(localized: "This file type is not supported. Use a lockfile, requirements.txt, go.mod, pom.xml, poetry.lock, uv.lock, gradle.lockfile, packages.lock.json, packages.config, a .csproj file or a CycloneDX/SPDX JSON SBOM.")
            case .noPackages: String(localized: "No packages with exact versions were found in this file.")
            case .tooLarge: String(localized: "The file is larger than 20 MB.")
            }
        }
    }

    static let maxSize = 20 * 1024 * 1024

    static func parse(_ data: Data, filename: String) throws -> (InventoryFormat, [InventoryPackage]) {
        guard data.count <= maxSize else { throw ParseError.tooLarge }
        let lower = (filename as NSString).lastPathComponent.lowercased()
        let text = String(decoding: data, as: UTF8.self)
        let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any]

        let result: (InventoryFormat, [InventoryPackage])
        if let json {
            if json["bomFormat"] as? String == "CycloneDX" || (json["components"] != nil && json["specVersion"] != nil) {
                result = (.cycloneDX, cycloneDX(json))
            } else if json["spdxVersion"] != nil {
                result = (.spdx, spdx(json))
            } else if json["lockfileVersion"] != nil {
                result = (.npmLock, npmLock(json))
            } else if json["pins"] != nil || (json["object"] as? [String: Any])?["pins"] != nil {
                result = (.swiftResolved, swiftResolved(json))
            } else if json["content-hash"] != nil || (json["packages"] is [Any] && json["packages-dev"] != nil) {
                result = (.composerLock, composerLock(json))
            } else if isNuGetLock(json) {
                result = (.nugetLock, nugetLock(json))
            } else if json["dependencies"] != nil || json["devDependencies"] != nil {
                result = (.npmManifest, npmManifest(json))
            } else {
                throw ParseError.unsupported
            }
        } else if lower == "yarn.lock" || text.contains("# yarn lockfile v1") || text.hasPrefix("__metadata:") || text.contains("\n__metadata:") {
            result = (.yarnLock, yarnLock(text))
        } else if lower == "pnpm-lock.yaml" || text.hasPrefix("lockfileVersion:") {
            result = (.pnpmLock, pnpmLock(text))
        } else if lower == "packages.config" || (text.contains("<packages") && text.contains("<package id=")) {
            result = (.nugetConfig, nugetXML(data))
        } else if isNuGetProject(lower) || text.contains("<PackageReference") || text.contains("<PackageVersion") {
            result = (.msbuildProject, nugetXML(data))
        } else if lower == "pom.xml" || (text.contains("<project") && text.contains("<artifactId>")) {
            result = (.mavenPom, mavenPom(data))
        } else if lower == "poetry.lock" || (text.contains("[[package]]") && text.contains("python-versions")) {
            result = (.poetryLock, tomlPackages(text))
        } else if lower == "uv.lock" || (text.contains("[[package]]") && text.contains("requires-python")) {
            result = (.uvLock, tomlPackages(text))
        } else if lower.hasSuffix(".lockfile") || text.contains("# This is a Gradle generated file") {
            result = (.gradleLock, gradleLockfile(text))
        } else if lower == "go.mod" || text.hasPrefix("module ") {
            result = (.goMod, goMod(text))
        } else if lower == "gemfile.lock" || text.contains("\nGEM\n") || text.hasPrefix("GEM\n") {
            result = (.gemfileLock, gemfileLock(text))
        } else if lower == "cargo.lock" || text.contains("[[package]]") {
            result = (.cargoLock, cargoLock(text))
        } else if lower.hasSuffix(".txt") || lower.contains("requirements") || text.contains("==") {
            result = (.pipRequirements, requirements(text))
        } else {
            throw ParseError.unsupported
        }
        let unique = Array(Set(result.1)).sorted { ($0.ecosystem.rawValue, $0.name.lowercased()) < ($1.ecosystem.rawValue, $1.name.lowercased()) }
        guard !unique.isEmpty else { throw ParseError.noPackages }
        return (result.0, unique)
    }

    // npm package-lock.json, lockfile v1 (dependencies tree) and v2/v3 (flat "packages" map).
    static func npmLock(_ json: [String: Any]) -> [InventoryPackage] {
        var out: [InventoryPackage] = []
        if let packages = json["packages"] as? [String: Any] {
            for (path, value) in packages {
                guard let entry = value as? [String: Any], entry["link"] as? Bool != true,
                      let version = entry["version"] as? String,
                      let range = path.range(of: "node_modules/", options: .backwards) else { continue }
                let name = (entry["name"] as? String) ?? String(path[range.upperBound...])
                out.append(InventoryPackage(ecosystem: .npm, name: name, version: version))
            }
        } else if let deps = json["dependencies"] as? [String: Any] {
            func walk(_ deps: [String: Any]) {
                for (name, value) in deps {
                    guard let entry = value as? [String: Any] else { continue }
                    if let version = entry["version"] as? String, isExactVersion(version) {
                        out.append(InventoryPackage(ecosystem: .npm, name: name, version: version))
                    }
                    if let nested = entry["dependencies"] as? [String: Any] { walk(nested) }
                }
            }
            walk(deps)
        }
        return out
    }

    /// package.json: keeps only ranges that pin a full version ("^4.17.15" → 4.17.15, the lowest allowed).
    static func npmManifest(_ json: [String: Any]) -> [InventoryPackage] {
        var out: [InventoryPackage] = []
        for key in ["dependencies", "devDependencies", "optionalDependencies"] {
            for (name, value) in json[key] as? [String: String] ?? [:] {
                if let v = firstMatch(#"^\s*[\^~=v]*\s*(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)\s*$"#, in: value) {
                    out.append(InventoryPackage(ecosystem: .npm, name: name, version: v))
                }
            }
        }
        return out
    }

    /// requirements.txt: only pinned lines ("name==1.2.3"), extras and environment markers are ignored.
    static func requirements(_ text: String) -> [InventoryPackage] {
        text.split(whereSeparator: \.isNewline).compactMap { raw in
            let line = raw.split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false).first.map(String.init) ?? ""
            let spec = line.split(separator: ";", maxSplits: 1, omittingEmptySubsequences: false).first.map(String.init) ?? ""
            guard let m = matches(#"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*===?\s*([0-9][^\s,]*)\s*$"#, in: spec),
                  m.count == 2 else { return nil }
            return InventoryPackage(ecosystem: .pypi, name: normalizePyPI(m[0]), version: m[1])
        }
    }

    /// PEP 503 name normalization.
    static func normalizePyPI(_ name: String) -> String {
        name.lowercased().replacingOccurrences(of: "[-_.]+", with: "-", options: .regularExpression)
    }

    static func goMod(_ text: String) -> [InventoryPackage] {
        var out: [InventoryPackage] = []
        var inRequire = false
        for raw in text.split(whereSeparator: \.isNewline) {
            var line = raw.trimmingCharacters(in: .whitespaces)
            if let c = line.range(of: "//") { line = String(line[..<c.lowerBound]).trimmingCharacters(in: .whitespaces) }
            if line.hasPrefix("require (") || line == "require(" { inRequire = true; continue }
            if inRequire && line == ")" { inRequire = false; continue }
            if line.hasPrefix("require ") { line = String(line.dropFirst(8)) } else if !inRequire { continue }
            let parts = line.split(separator: " ", omittingEmptySubsequences: true)
            guard parts.count >= 2, parts[1].hasPrefix("v") else { continue }
            out.append(InventoryPackage(ecosystem: .go, name: String(parts[0]), version: String(parts[1])))
        }
        return out
    }

    /// Gemfile.lock: top-level specs under GEM (four-space indent). Platform suffixes are dropped.
    static func gemfileLock(_ text: String) -> [InventoryPackage] {
        var out: [InventoryPackage] = []
        var section = ""
        for line in text.components(separatedBy: .newlines) {
            if let first = line.first, !first.isWhitespace { section = line.trimmingCharacters(in: .whitespaces) }
            guard section == "GEM", let m = matches(#"^    ([A-Za-z0-9_.-]+) \(([^)]+)\)$"#, in: line), m.count == 2 else { continue }
            let version = m[1].split(separator: "-").first.map(String.init) ?? m[1]
            out.append(InventoryPackage(ecosystem: .rubygems, name: m[0], version: version))
        }
        return out
    }

    /// Cargo.lock: registry crates only (workspace members have no source).
    static func cargoLock(_ text: String) -> [InventoryPackage] {
        var out: [InventoryPackage] = []
        var name: String?, version: String?, source: String?
        func flush() {
            if let name, let version, source?.hasPrefix("registry+") == true {
                out.append(InventoryPackage(ecosystem: .crates, name: name, version: version))
            }
            name = nil; version = nil; source = nil
        }
        for raw in text.components(separatedBy: .newlines) {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line == "[[package]]" { flush(); continue }
            if line.hasPrefix("[") { flush(); continue }
            guard let m = matches(#"^(name|version|source)\s*=\s*"([^"]*)"$"#, in: line), m.count == 2 else { continue }
            switch m[0] {
            case "name": name = m[1]
            case "version": version = m[1]
            default: source = m[1]
            }
        }
        flush()
        return out
    }

    static func composerLock(_ json: [String: Any]) -> [InventoryPackage] {
        ["packages", "packages-dev"].flatMap { key in
            (json[key] as? [[String: Any]] ?? []).compactMap { p -> InventoryPackage? in
                guard let name = p["name"] as? String, var version = p["version"] as? String,
                      !version.hasPrefix("dev-") else { return nil }
                if version.hasPrefix("v") { version.removeFirst() }
                return InventoryPackage(ecosystem: .packagist, name: name, version: version)
            }
        }
    }

    /// Package.resolved v1 ("object.pins") and v2/v3 ("pins").
    static func swiftResolved(_ json: [String: Any]) -> [InventoryPackage] {
        let pins = (json["pins"] as? [[String: Any]]) ?? ((json["object"] as? [String: Any])?["pins"] as? [[String: Any]]) ?? []
        return pins.compactMap { pin in
            guard let location = (pin["location"] as? String) ?? (pin["repositoryURL"] as? String),
                  let version = (pin["state"] as? [String: Any])?["version"] as? String else { return nil }
            return InventoryPackage(ecosystem: .swift, name: swiftName(location), version: version)
        }
    }

    /// "https://github.com/apple/swift-nio.git" → "github.com/apple/swift-nio" (OSV SwiftURL form).
    static func swiftName(_ url: String) -> String {
        var s = url.trimmingCharacters(in: .whitespaces)
        for prefix in ["https://", "http://", "ssh://", "git@"] where s.hasPrefix(prefix) { s.removeFirst(prefix.count) }
        if s.hasSuffix(".git") { s.removeLast(4) }
        if s.hasSuffix("/") { s.removeLast() }
        return s.replacingOccurrences(of: ":", with: "/")
    }

    static func cycloneDX(_ json: [String: Any]) -> [InventoryPackage] {
        var out: [InventoryPackage] = []
        func walk(_ components: [[String: Any]]) {
            for c in components {
                if let purl = c["purl"] as? String, let p = parsePURL(purl) { out.append(p) }
                if let nested = c["components"] as? [[String: Any]] { walk(nested) }
            }
        }
        walk(json["components"] as? [[String: Any]] ?? [])
        return out
    }

    static func spdx(_ json: [String: Any]) -> [InventoryPackage] {
        (json["packages"] as? [[String: Any]] ?? []).compactMap { p in
            let refs = p["externalRefs"] as? [[String: Any]] ?? []
            let purl = refs.first { ($0["referenceType"] as? String)?.lowercased() == "purl" }?["referenceLocator"] as? String
            return purl.flatMap(parsePURL)
        }
    }

    /// "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1" → Maven, "org.apache.logging.log4j:log4j-core", "2.14.1"
    static func parsePURL(_ purl: String) -> InventoryPackage? {
        guard purl.hasPrefix("pkg:") else { return nil }
        var rest = String(purl.dropFirst(4))
        if let i = rest.firstIndex(of: "#") { rest = String(rest[..<i]) }
        if let i = rest.firstIndex(of: "?") { rest = String(rest[..<i]) }
        guard let at = rest.lastIndex(of: "@") else { return nil }
        let version = String(rest[rest.index(after: at)...]).removingPercentEncoding ?? ""
        let path = rest[..<at].split(separator: "/").map { String($0).removingPercentEncoding ?? String($0) }
        guard path.count >= 2, let eco = Ecosystem(purlType: path[0]), !version.isEmpty else { return nil }
        let parts = Array(path.dropFirst())
        let name: String
        switch eco {
        case .maven: name = parts.count >= 2 ? parts.dropLast().joined(separator: ".") + ":" + parts.last! : parts[0]
        case .pypi: name = normalizePyPI(parts.joined(separator: "/"))
        default: name = parts.joined(separator: "/")
        }
        return InventoryPackage(ecosystem: eco, name: name, version: version)
    }

    static func isExactVersion(_ v: String) -> Bool { v.first?.isNumber == true }

    private static func matches(_ pattern: String, in s: String) -> [String]? {
        guard let re = try? NSRegularExpression(pattern: pattern),
              let m = re.firstMatch(in: s, range: NSRange(s.startIndex..., in: s)) else { return nil }
        return (1..<m.numberOfRanges).compactMap { Range(m.range(at: $0), in: s).map { String(s[$0]) } }
    }

    private static func firstMatch(_ pattern: String, in s: String) -> String? { matches(pattern, in: s)?.first }

    /// Built-in demo so the feature can be tried without a file.
    static let sample = InventorySource(name: String(localized: "Sample inventory"), format: .sample, importedAt: Date(), packages: [
        InventoryPackage(ecosystem: .maven, name: "org.apache.logging.log4j:log4j-core", version: "2.14.1"),
        InventoryPackage(ecosystem: .npm, name: "lodash", version: "4.17.15"),
        InventoryPackage(ecosystem: .npm, name: "axios", version: "0.21.0"),
        InventoryPackage(ecosystem: .pypi, name: "django", version: "4.2.0"),
        InventoryPackage(ecosystem: .pypi, name: "requests", version: "2.31.0"),
        InventoryPackage(ecosystem: .go, name: "golang.org/x/net", version: "v0.17.0"),
        InventoryPackage(ecosystem: .swift, name: "github.com/apple/swift-nio", version: "2.62.0"),
    ])
}

// MARK: Versions

enum LooseVersion {
    /// Compares versions across ecosystems: numeric parts numerically, a pre-release tag
    /// ("1.0.0-beta", "1.0.0rc1") sorts before the release. Good enough to pick a fix version.
    static func compare(_ a: String, _ b: String) -> ComparisonResult {
        let x = tokens(a), y = tokens(b)
        for i in 0..<max(x.count, y.count) {
            // A missing part counts as 0 against a number ("2.0" == "2.0.0") and as a release against a tag.
            if i >= x.count, !y[i].isNumber { return .orderedDescending }
            if i >= y.count, !x[i].isNumber { return .orderedAscending }
            let l = i < x.count ? x[i] : .number(0), r = i < y.count ? y[i] : .number(0)
            switch (l, r) {
            case let (.number(p), .number(q)) where p != q: return p < q ? .orderedAscending : .orderedDescending
            case let (.text(p), .text(q)) where p != q: return p < q ? .orderedAscending : .orderedDescending
            case (.number, .text): return .orderedDescending
            case (.text, .number): return .orderedAscending
            default: continue
            }
        }
        return .orderedSame
    }

    enum Token: Equatable {
        case number(Int), text(String)
        var isNumber: Bool { if case .number = self { true } else { false } }
    }

    static func tokens(_ v: String) -> [Token] {
        var s = v.lowercased()
        if s.hasPrefix("v") { s.removeFirst() }
        if let plus = s.firstIndex(of: "+") { s = String(s[..<plus]) }
        var out: [Token] = []
        var current = ""
        var numeric = false
        func flush() {
            guard !current.isEmpty else { return }
            out.append(numeric ? .number(Int(current.prefix(18)) ?? 0) : .text(current))
            current = ""
        }
        for ch in s {
            if ch.isNumber {
                if !numeric { flush(); numeric = true }
                current.append(ch)
            } else if ch.isLetter {
                if numeric { flush(); numeric = false }
                current.append(ch)
            } else {
                flush()
            }
        }
        flush()
        return out
    }
}

// MARK: CVSS

enum CVSS {
    /// CVSS v3.x base score from a vector such as "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H".
    static func v3BaseScore(_ vector: String) -> Double? {
        guard vector.hasPrefix("CVSS:3") else { return nil }
        var m: [String: String] = [:]
        for part in vector.split(separator: "/").dropFirst() {
            let kv = part.split(separator: ":")
            if kv.count == 2 { m[String(kv[0])] = String(kv[1]) }
        }
        let changed = m["S"] == "C"
        guard let av = ["N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2][m["AV"] ?? ""],
              let ac = ["L": 0.77, "H": 0.44][m["AC"] ?? ""],
              let pr = (changed ? ["N": 0.85, "L": 0.68, "H": 0.5] : ["N": 0.85, "L": 0.62, "H": 0.27])[m["PR"] ?? ""],
              let ui = ["N": 0.85, "R": 0.62][m["UI"] ?? ""],
              m["S"] == "U" || changed else { return nil }
        let cia = ["H": 0.56, "L": 0.22, "N": 0.0]
        guard let c = cia[m["C"] ?? ""], let i = cia[m["I"] ?? ""], let a = cia[m["A"] ?? ""] else { return nil }
        let iss = 1 - (1 - c) * (1 - i) * (1 - a)
        let impact = changed ? 7.52 * (iss - 0.029) - 3.25 * pow(iss - 0.02, 15) : 6.42 * iss
        guard impact > 0 else { return 0 }
        let exploitability = 8.22 * av * ac * pr * ui
        return roundUp(min((changed ? 1.08 : 1) * (impact + exploitability), 10))
    }

    /// CVSS v3.1 "Roundup": smallest number with one decimal that is >= the input.
    static func roundUp(_ x: Double) -> Double {
        let n = Int((x * 100_000).rounded())
        return n % 10_000 == 0 ? Double(n) / 100_000 : (Double(n / 10_000) + 1) / 10
    }
}
