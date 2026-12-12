import Foundation

// yarn.lock, pnpm-lock.yaml and Maven pom.xml. These are read with small line-based or XML parsers
// instead of a full YAML library: the lockfiles use a fixed, generated layout.
extension InventoryParser {
    // MARK: yarn.lock

    /// yarn.lock v1 (`version "1.2.3"`) and Berry v2+ (`version: 1.2.3`). Workspace and local packages are skipped.
    static func yarnLock(_ text: String) -> [InventoryPackage] {
        var out: [InventoryPackage] = []
        var name: String?
        var skip = false
        for raw in text.components(separatedBy: .newlines) {
            if raw.isEmpty || raw.hasPrefix("#") { continue }
            if !raw.hasPrefix(" ") {
                // Header: one or more specs, e.g. `"@babel/core@^7.0.0", "@babel/core@^7.1.0":` or `lodash@npm:^4.17.15:`
                guard raw.hasSuffix(":") else { name = nil; continue }
                let first = String(raw.dropLast()).components(separatedBy: ", ").first ?? ""
                let spec = first.trimmingCharacters(in: CharacterSet(charactersIn: "\" "))
                if spec == "__metadata" { name = nil; continue }
                skip = spec.contains("@workspace:") || spec.contains("@link:") || spec.contains("@portal:") || spec.contains("@file:") || spec.contains("@patch:")
                name = packageName(fromSpec: spec)
                continue
            }
            guard let current = name, !skip else { continue }
            let line = raw.trimmingCharacters(in: .whitespaces)
            guard line.hasPrefix("version ") || line.hasPrefix("version:") else { continue }
            let version = line.dropFirst("version".count).trimmingCharacters(in: CharacterSet(charactersIn: ": \""))
            if isPlainVersion(version), !version.hasPrefix("0.0.0-use.local") {
                out.append(InventoryPackage(ecosystem: .npm, name: current, version: version))
            }
            name = nil
        }
        return out
    }

    /// "@scope/name@^1.0.0" → "@scope/name"; "name@npm:^1.0.0" → "name".
    static func packageName(fromSpec spec: String) -> String? {
        let body = spec.hasPrefix("@") ? String(spec.dropFirst()) : spec
        guard let at = body.firstIndex(of: "@") else { return nil }
        let name = (spec.hasPrefix("@") ? "@" : "") + body[..<at]
        return name.isEmpty || name == "@" ? nil : name
    }

    // MARK: pnpm-lock.yaml

    /// pnpm lockfile v5 (`/name/1.2.3`), v6 (`/name@1.2.3(peer@x)`) and v9 (`name@1.2.3`) package keys.
    static func pnpmLock(_ text: String) -> [InventoryPackage] {
        var out: [InventoryPackage] = []
        var inPackages = false
        for raw in text.components(separatedBy: .newlines) {
            if !raw.hasPrefix(" "), !raw.isEmpty {
                inPackages = raw == "packages:" || raw == "snapshots:"
                continue
            }
            // Package keys sit at exactly two spaces of indentation.
            guard inPackages, raw.hasPrefix("  "), !raw.hasPrefix("   "), raw.hasSuffix(":") else { continue }
            var key = String(raw.dropFirst(2).dropLast()).trimmingCharacters(in: CharacterSet(charactersIn: "'\""))
            if let paren = key.firstIndex(of: "(") { key = String(key[..<paren]) }
            if key.hasPrefix("/") { key = String(key.dropFirst()) }
            if let pkg = pnpmPackage(key) { out.append(pkg) }
        }
        return out
    }

    static func pnpmPackage(_ key: String) -> InventoryPackage? {
        let scoped = key.hasPrefix("@")
        let body = scoped ? String(key.dropFirst()) : key
        var name: String
        var version: String
        let segments = body.split(separator: "/", omittingEmptySubsequences: false)
        if segments.count >= 2, segments.last?.first?.isNumber == true, !segments.dropLast().joined(separator: "/").contains("@") {
            // v5: name/version, with peer dependencies after "_" (e.g. 18.0.0_react@18.2.0)
            name = segments.dropLast().joined(separator: "/")
            version = String(segments.last!)
            if let us = version.firstIndex(of: "_") { version = String(version[..<us]) }
        } else if let at = body.lastIndex(of: "@"), body[..<at].count > 0 {
            name = String(body[..<at])
            version = String(body[body.index(after: at)...])
        } else {
            return nil
        }
        if scoped { name = "@" + name }
        guard !name.isEmpty, isPlainVersion(version) else { return nil }
        return InventoryPackage(ecosystem: .npm, name: name, version: version)
    }

    /// "1.2.3", "1.2.3-beta.1"; not ranges, tags, URLs or file paths.
    static func isPlainVersion(_ v: String) -> Bool {
        guard let first = v.first, first.isNumber else { return false }
        return !v.contains(where: { " /:<>=^~*|".contains($0) })
    }

    // MARK: Maven pom.xml

    /// Dependencies with a version written in the pom (directly or through a property). Only direct dependencies are listed.
    static func mavenPom(_ data: Data) -> [InventoryPackage] {
        let reader = PomReader()
        let parser = XMLParser(data: data)
        parser.shouldResolveExternalEntities = false
        parser.delegate = reader
        parser.parse()
        var props = reader.properties
        if let v = reader.projectVersion ?? reader.parentVersion { props["project.version"] = v; props["version"] = v }
        if let g = reader.projectGroup ?? reader.parentGroup { props["project.groupId"] = g }

        func resolve(_ s: String?) -> String? {
            guard var s = s?.trimmingCharacters(in: .whitespacesAndNewlines), !s.isEmpty else { return nil }
            for _ in 0..<5 where s.contains("${") {
                guard let start = s.range(of: "${"), let end = s.range(of: "}", range: start.upperBound..<s.endIndex) else { break }
                guard let value = props[String(s[start.upperBound..<end.lowerBound])] else { return nil }
                s.replaceSubrange(start.lowerBound..<end.upperBound, with: value)
            }
            return s.contains("${") ? nil : s
        }

        return reader.dependencies.compactMap { d in
            guard let g = resolve(d.group), let a = resolve(d.artifact), let v = resolve(d.version),
                  isPlainVersion(v), !v.contains(",") else { return nil }
            return InventoryPackage(ecosystem: .maven, name: "\(g):\(a)", version: v)
        }
    }
}

private final class PomReader: NSObject, XMLParserDelegate {
    struct Dependency { var group: String?; var artifact: String?; var version: String? }

    var properties: [String: String] = [:]
    var dependencies: [Dependency] = []
    var projectVersion: String?
    var projectGroup: String?
    var parentVersion: String?
    var parentGroup: String?

    private var path: [String] = []
    private var text = ""
    private var current: Dependency?

    func parser(_ parser: XMLParser, didStartElement name: String, namespaceURI: String?, qualifiedName: String?, attributes: [String: String] = [:]) {
        path.append(name)
        text = ""
        if name == "dependency" { current = Dependency() }
    }

    func parser(_ parser: XMLParser, foundCharacters string: String) { text += string }

    func parser(_ parser: XMLParser, didEndElement name: String, namespaceURI: String?, qualifiedName: String?) {
        let value = text.trimmingCharacters(in: .whitespacesAndNewlines)
        let parent = path.dropLast().last
        if path.count == 3, parent == "properties" {
            properties[name] = value
        } else if path.count == 2 {
            if name == "version" { projectVersion = value }
            if name == "groupId" { projectGroup = value }
        } else if path.count == 3, parent == "parent" {
            if name == "version" { parentVersion = value }
            if name == "groupId" { parentGroup = value }
        } else if parent == "dependency", current != nil {
            switch name {
            case "groupId": current?.group = value
            case "artifactId": current?.artifact = value
            case "version": current?.version = value
            default: break
            }
        }
        if name == "dependency", let d = current {
            // Plugins have <dependency> blocks too; only project dependencies count.
            if !path.contains("plugin") { dependencies.append(d) }
            current = nil
        }
        path.removeLast()
        text = ""
    }
}
