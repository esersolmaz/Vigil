import Foundation

// poetry.lock, uv.lock (TOML) and Gradle dependency lockfiles. The TOML files are generated with a fixed
// layout, so a small line reader that understands `[[package]]` blocks is enough.
extension InventoryParser {
    /// Registry packages from the `[[package]]` blocks of poetry.lock and uv.lock.
    /// Git, path, directory, URL, editable and virtual (the project itself) entries are skipped.
    static func tomlPackages(_ text: String) -> [InventoryPackage] {
        var out: [InventoryPackage] = []
        var inPackage = false
        var table: String?           // nil: the package's own keys; "source": [package.source]; other: ignored
        var name: String?, version: String?, sourceKind: String?
        func flush() {
            if let name, let version, isPlainVersion(version), sourceKind == nil || ["registry", "legacy"].contains(sourceKind!) {
                out.append(InventoryPackage(ecosystem: .pypi, name: normalizePyPI(name), version: version))
            }
            name = nil; version = nil; sourceKind = nil
        }
        for raw in text.components(separatedBy: .newlines) {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#") { continue }
            if line.hasPrefix("[") && !raw.hasPrefix(" ") && !raw.hasPrefix("\t") {
                if line == "[[package]]" {
                    flush(); inPackage = true; table = nil
                } else if line == "[package.source]" {
                    table = "source"
                } else if line.hasPrefix("[package.") || line.hasPrefix("[[package.") {
                    table = "other"
                } else {
                    flush(); inPackage = false
                }
                continue
            }
            guard inPackage, let eq = line.firstIndex(of: "=") else { continue }
            let key = line[..<eq].trimmingCharacters(in: .whitespaces)
            let value = line[line.index(after: eq)...].trimmingCharacters(in: .whitespaces)
            switch (table, key) {
            case (nil, "name"): name = unquote(value)
            case (nil, "version"): version = unquote(value)
            case (nil, "source"):
                // uv: source = { registry = "https://pypi.org/simple" } / { editable = "." } / { git = "…" }
                if value.hasPrefix("{"), let k = value.dropFirst().split(separator: "=").first {
                    sourceKind = k.trimmingCharacters(in: .whitespaces)
                }
            case ("source", "type"): sourceKind = unquote(value)   // poetry: git, directory, file, url, legacy
            default: break
            }
        }
        flush()
        return out
    }

    /// Gradle `gradle.lockfile` (and older per-configuration `.lockfile`s):
    /// `group:artifact:version=compileClasspath,runtimeClasspath`.
    static func gradleLockfile(_ text: String) -> [InventoryPackage] {
        text.split(whereSeparator: \.isNewline).compactMap { raw in
            let line = raw.trimmingCharacters(in: .whitespaces)
            guard !line.hasPrefix("#"), !line.hasPrefix("empty=") else { return nil }
            let coord = line.split(separator: "=", maxSplits: 1).first.map(String.init) ?? line
            let parts = coord.split(separator: ":").map(String.init)
            guard parts.count == 3, !parts[0].isEmpty, !parts[1].isEmpty, isPlainVersion(parts[2]) else { return nil }
            return InventoryPackage(ecosystem: .maven, name: "\(parts[0]):\(parts[1])", version: parts[2])
        }
    }

    private static func unquote(_ s: String) -> String {
        var t = s
        if let hash = t.range(of: " #") { t = String(t[..<hash.lowerBound]) }
        return t.trimmingCharacters(in: CharacterSet(charactersIn: "\"' "))
    }
}
