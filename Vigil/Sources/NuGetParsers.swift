import Foundation

// .NET / NuGet: packages.lock.json (full resolved tree), packages.config (classic projects, exact versions),
// and the PackageReference / PackageVersion items of SDK-style project files and Directory.Packages.props.
extension InventoryParser {
    /// packages.lock.json: every package resolved for every target framework. Project references are skipped.
    static func nugetLock(_ json: [String: Any]) -> [InventoryPackage] {
        guard let frameworks = json["dependencies"] as? [String: Any] else { return [] }
        var out: [InventoryPackage] = []
        for case let packages as [String: Any] in frameworks.values {
            for (name, value) in packages {
                guard let entry = value as? [String: Any],
                      (entry["type"] as? String)?.lowercased() != "project",
                      let resolved = entry["resolved"] as? String, isPlainVersion(resolved) else { continue }
                out.append(InventoryPackage(ecosystem: .nuget, name: name, version: resolved))
            }
        }
        return out
    }

    /// True for a NuGet lockfile: {"version": 1|2, "dependencies": {"<tfm>": {"<id>": {"type", "resolved"}}}}.
    static func isNuGetLock(_ json: [String: Any]) -> Bool {
        guard json["version"] is NSNumber, let frameworks = json["dependencies"] as? [String: Any] else { return false }
        return frameworks.values.contains { tfm in
            (tfm as? [String: Any])?.values.contains { ($0 as? [String: Any])?["resolved"] != nil } == true
        }
    }

    /// packages.config, *.csproj / *.fsproj / *.vbproj and Directory.Packages.props.
    /// Floating versions ("1.*") and ranges ("[1.0,2.0)") are skipped; "[1.2.3]" counts as 1.2.3.
    static func nugetXML(_ data: Data) -> [InventoryPackage] {
        let reader = NuGetXMLReader()
        let parser = XMLParser(data: data)
        parser.shouldResolveExternalEntities = false
        parser.delegate = reader
        parser.parse()
        // Central package management: versions come from PackageVersion items when a reference has none.
        let central = Dictionary(reader.items.filter { $0.kind == "packageversion" }.compactMap { i in i.version.map { (i.id.lowercased(), $0) } },
                                 uniquingKeysWith: { a, _ in a })
        let references = reader.items.filter { $0.kind != "packageversion" }
        // Versions defined centrally but not referenced in this file are listed too (Directory.Packages.props).
        let referenced = Set(references.map { $0.id.lowercased() })
        let source = references + reader.items.filter { $0.kind == "packageversion" && !referenced.contains($0.id.lowercased()) }
        return source.compactMap { item in
            guard !item.id.isEmpty, let raw = item.version ?? central[item.id.lowercased()],
                  let version = exactNuGetVersion(raw) else { return nil }
            return InventoryPackage(ecosystem: .nuget, name: item.id, version: version)
        }
    }

    /// "1.2.3" and "[1.2.3]" → "1.2.3"; ranges, floating versions and MSBuild properties → nil.
    static func exactNuGetVersion(_ raw: String) -> String? {
        var v = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if v.hasPrefix("[") && v.hasSuffix("]") && !v.contains(",") {
            v = String(v.dropFirst().dropLast()).trimmingCharacters(in: .whitespaces)
        }
        guard !v.contains("$("), !v.contains(","), !v.contains("("), !v.contains("["), isPlainVersion(v) else { return nil }
        return v
    }

    /// File names (lowercased, last path component) that hold NuGet references.
    static func isNuGetProject(_ name: String) -> Bool {
        name == "packages.config" || name == "directory.packages.props"
            || name.hasSuffix(".csproj") || name.hasSuffix(".fsproj") || name.hasSuffix(".vbproj")
    }
}

private final class NuGetXMLReader: NSObject, XMLParserDelegate {
    struct Item { var kind: String; var id: String; var version: String? }

    var items: [Item] = []
    private var current: Item?
    private var inVersion = false
    private var text = ""

    func parser(_ parser: XMLParser, didStartElement name: String, namespaceURI: String?, qualifiedName: String?, attributes: [String: String] = [:]) {
        let kind = name.lowercased()
        // Attribute names are case-insensitive in MSBuild.
        let attrs = Dictionary(attributes.map { ($0.key.lowercased(), $0.value) }, uniquingKeysWith: { a, _ in a })
        switch kind {
        case "package":                                   // packages.config
            if let id = attrs["id"] { items.append(Item(kind: kind, id: id, version: attrs["version"])) }
        case "packagereference", "packageversion", "globalpackagereference":
            // Update= changes an item defined elsewhere; only Include= adds a package.
            guard let id = attrs["include"] else { return }
            current = Item(kind: kind, id: id, version: attrs["version"] ?? attrs["versionoverride"])
        case "version", "versionoverride":
            if current != nil { inVersion = true; text = "" }
        default: break
        }
    }

    func parser(_ parser: XMLParser, foundCharacters string: String) {
        if inVersion { text += string }
    }

    func parser(_ parser: XMLParser, didEndElement name: String, namespaceURI: String?, qualifiedName: String?) {
        switch name.lowercased() {
        case "version", "versionoverride":
            if inVersion, current != nil { current?.version = text.trimmingCharacters(in: .whitespacesAndNewlines) }
            inVersion = false
        case "packagereference", "packageversion", "globalpackagereference":
            if let c = current { items.append(c) }
            current = nil
        default: break
        }
    }
}
