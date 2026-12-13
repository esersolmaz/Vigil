import Foundation
import SwiftUI

/// The inventory package a watched product follows, so its version stays in step with lockfiles and SBOMs.
struct InventoryLink: Codable, Hashable {
    var ecosystem: String
    var name: String

    init(ecosystem: Ecosystem, name: String) {
        self.ecosystem = ecosystem.rawValue
        self.name = name
    }

    var ecosystemName: String { Ecosystem(rawValue: ecosystem)?.displayName ?? ecosystem }

    /// Package names are case-insensitive in PyPI, NuGet and Packagist; elsewhere case is kept.
    func matches(_ p: InventoryPackage) -> Bool {
        guard p.ecosystem.rawValue == ecosystem else { return false }
        switch p.ecosystem {
        case .pypi, .nuget, .packagist:
            return Self.foldName(p.name) == Self.foldName(name)
        default:
            return p.name == name
        }
    }

    /// PEP 503: "-", "_" and "." are the same in PyPI names.
    private static func foldName(_ s: String) -> String {
        s.lowercased().replacingOccurrences(of: "_", with: "-").replacingOccurrences(of: ".", with: "-")
    }

    /// Versions of the package across all inventory sources, lowest first.
    func versions(in packages: [InventoryPackage]) -> [String] {
        let list = Set(packages.filter(matches).map(\.version))
        return list.sorted { LooseVersion.compare($0, $1) == .orderedAscending }
    }
}

extension AlertSettings {
    /// Sets each linked watch's version to the versions of its package in the inventory. A package that is
    /// no longer in the inventory keeps its last version. Returns whether anything changed.
    @discardableResult
    mutating func applyInventory(_ packages: [InventoryPackage]) -> Bool {
        var changed = false
        for i in products.indices {
            guard let link = products[i].link else { continue }
            let versions = link.versions(in: packages)
            guard !versions.isEmpty else { continue }
            let joined = versions.joined(separator: ", ")
            if products[i].version != joined {
                products[i].version = joined
                changed = true
            }
        }
        return changed
    }

    /// Adds a watch for the dictionary product that follows `package`, or links the existing watch for it.
    mutating func track(_ product: CPEProduct, package: InventoryPackage, packages: [InventoryPackage]) {
        let link = InventoryLink(ecosystem: package.ecosystem, name: package.name)
        let version = link.versions(in: packages).joined(separator: ", ")
        let key = Norm.key(product.vendor) + "/" + Norm.key(product.product)
        if let i = products.firstIndex(where: { Norm.key($0.vendor) + "/" + Norm.key($0.product ?? "") == key }) {
            products[i].link = link
            products[i].version = version.isEmpty ? package.version : version
        } else {
            products.append(ProductWatch(vendor: product.vendorTitle, product: product.productTitle,
                                         version: version.isEmpty ? package.version : version, link: link))
        }
    }

    func watch(following package: InventoryPackage) -> ProductWatch? {
        products.first { $0.link?.matches(package) == true }
    }
}

enum PackageSearch {
    /// The words to look up in the CPE dictionary for a package: the artifact of a Maven coordinate,
    /// the name of a scoped npm package, the last part of a Go or Swift URL, with separators as spaces.
    static func term(for p: InventoryPackage) -> String {
        var name = p.name
        switch p.ecosystem {
        case .maven:
            name = name.split(separator: ":").last.map(String.init) ?? name
        case .npm:
            if name.hasPrefix("@"), let slash = name.firstIndex(of: "/") { name = String(name[name.index(after: slash)...]) }
        case .go, .swift:
            var parts = name.split(separator: "/").map(String.init)
            if let last = parts.last, last.range(of: #"^v\d+$"#, options: .regularExpression) != nil { parts.removeLast() }
            name = parts.last ?? name
            if name.hasSuffix(".git") { name.removeLast(4) }
        case .packagist:
            name = name.split(separator: "/").last.map(String.init) ?? name
        default:
            break
        }
        return name.replacingOccurrences(of: "_", with: " ").replacingOccurrences(of: "-", with: " ")
    }
}

/// Finds the NVD dictionary product for an inventory package and watches it with the package's versions.
struct TrackPackageSheet: View {
    @EnvironmentObject var store: VulnStore
    @EnvironmentObject var inventory: InventoryStore
    @Environment(\.dismiss) private var dismiss
    let package: InventoryPackage
    @State private var query = ""
    @State private var results: [CPEProduct] = []
    @State private var state: ProductPickerView.CPEState = .idle

    private var allPackages: [InventoryPackage] { inventory.sources.flatMap(\.packages) }
    private var following: ProductWatch? { store.settings.watch(following: package) }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    LabeledContent("Package", value: package.name)
                    LabeledContent("Ecosystem", value: package.ecosystem.displayName)
                    LabeledContent("Versions in inventory",
                                   value: InventoryLink(ecosystem: package.ecosystem, name: package.name).versions(in: allPackages).joined(separator: ", "))
                    if let w = following {
                        LabeledContent("Followed as", value: w.label)
                        Button("Stop following", role: .destructive) { unlink() }
                    }
                } footer: {
                    Text("Pick the product CVE records use for this package. Its version then follows your inventory, so CVEs for other versions stop alerting. Inventory packages are already checked against OSV.dev; this adds NVD, CNA and KEV matching.")
                }
                Section {
                    TextField("Search the NVD CPE dictionary", text: $query)
                        .autocorrectionDisabled().textInputAutocapitalization(.never)
                    switch state {
                    case .searching where results.isEmpty:
                        HStack { ProgressView(); Text("Searching the NVD CPE dictionary…").foregroundStyle(.secondary) }
                    case .failed(let message):
                        Label(message, systemImage: "exclamationmark.triangle").foregroundStyle(.secondary)
                    case .done where results.isEmpty:
                        Text("No products found in the NVD CPE dictionary.").foregroundStyle(.secondary)
                    default:
                        ForEach(results.prefix(30)) { item in
                            CPEProductRow(item: item, watched: isFollowing(item)) { track(item) }
                        }
                    }
                } header: { Text("NVD CPE dictionary") }
            }
            .navigationTitle("Track as product")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Close") { dismiss() } } }
            .onAppear { if query.isEmpty { query = PackageSearch.term(for: package) } }
            .task(id: CPESearch.normalizedQuery(query)) { await search() }
        }
    }

    private func isFollowing(_ item: CPEProduct) -> Bool {
        guard let w = following else { return false }
        return Norm.key(w.vendor) + "/" + Norm.key(w.product ?? "") == item.id
    }

    private func track(_ item: CPEProduct) {
        store.settings.track(item, package: package, packages: allPackages)
        dismiss()
    }

    private func unlink() {
        guard let i = store.settings.products.firstIndex(where: { $0.link?.matches(package) == true }) else { return }
        store.settings.products[i].link = nil
    }

    private func search() async {
        let q = CPESearch.normalizedQuery(query)
        guard q.count >= 2 else { results = []; state = .idle; return }
        state = .searching
        do {
            try await Task.sleep(for: .milliseconds(600))
            let found = try await CPESearch.shared.search(q)
            try Task.checkCancellation()
            results = found
            state = .done
        } catch is CancellationError {
        } catch let error as URLError where error.code == .cancelled {
        } catch {
            results = []
            state = .failed(error.localizedDescription)
        }
    }
}
