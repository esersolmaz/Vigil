import SwiftUI
import FoundationModels

// MARK: Model

/// A plain-language explanation produced on the device by Apple's language model.
struct Explanation: Codable, Equatable {
    var whatItMeans: String
    var whoIsAffected: String
    var whatToDo: String
    var language: String
    var created: Date
}

@Generable
struct GeneratedExplanation {
    @Guide(description: "One or two short, plain sentences: what an attacker can do with this vulnerability. No jargon, no CVE numbers.")
    var whatItMeans: String
    @Guide(description: "One short sentence: who or what is affected, based only on the products and versions given.")
    var whoIsAffected: String
    @Guide(description: "One or two short sentences: the concrete action to take, such as updating to the fixed version if one is given.")
    var whatToDo: String
}

/// The facts the model may use. Keeping them explicit limits made-up details.
struct ExplanationInput {
    var id: String
    var title: String
    var description: String
    var score: Double?
    var severity: String?
    var epss: Double?
    var inKEV: Bool
    var requiredAction: String?
    var products: [String]
    var packages: [(name: String, installed: String, fixed: String?)] = []

    init(vuln v: Vuln) {
        id = v.id
        title = v.title
        description = v.summary
        score = v.score
        severity = v.score.map { Theme.severityIndex($0) }.map { ["low", "medium", "high", "critical"][$0] }
        epss = v.epss
        inKEV = v.inKEV
        requiredAction = v.requiredAction
        products = v.allProducts.prefix(5).map { "\($0.vendor) \($0.product)" }
    }

    init(finding f: InventoryStore.Finding) {
        let a = f.advisory
        id = a.displayID
        title = a.title
        description = a.details.isEmpty ? a.summary : a.details
        score = a.score
        severity = a.effectiveScore.map { ["low", "medium", "high", "critical"][Theme.severityIndex($0)] }
        epss = a.epss
        inKEV = a.inKEV
        requiredAction = nil
        products = []
        packages = f.packages.prefix(5).map { ($0.package.name, $0.package.version, $0.fixed) }
    }

    /// Prompt text; long advisory bodies are cut so the request fits the model's context.
    var prompt: String {
        var lines = ["Vulnerability: \(id)", "Title: \(title)"]
        let body = description.trimmingCharacters(in: .whitespacesAndNewlines)
        if !body.isEmpty { lines.append("Description: \(String(body.prefix(1800)))") }
        if let score { lines.append("CVSS score: \(String(format: "%.1f", score))") }
        if let severity { lines.append("Severity: \(severity)") }
        if let epss { lines.append("Probability of exploitation in the next 30 days (EPSS): \(Int((epss * 100).rounded()))%") }
        lines.append(inKEV ? "Known to be actively exploited (listed in CISA KEV): yes" : "Listed in CISA KEV: no")
        if let requiredAction { lines.append("Recommended action from CISA: \(requiredAction)") }
        if !products.isEmpty { lines.append("Affected products: \(products.joined(separator: "; "))") }
        for p in packages {
            lines.append("The user has package \(p.name) version \(p.installed) installed. " + (p.fixed.map { "Fixed in version \($0)." } ?? "No fixed version is listed."))
        }
        return lines.joined(separator: "\n")
    }
}

// MARK: Store

@MainActor
final class ExplanationStore: ObservableObject {
    static let shared = ExplanationStore()

    enum Support: Equatable {
        case available
        case needsAppleIntelligence
        case modelNotReady
        case unsupported
    }

    @Published private(set) var cache: [String: Explanation] = [:]
    @Published private(set) var loading: Set<String> = []
    @Published private(set) var failures: [String: String] = [:]

    private init() {
        cache = (try? JSONDecoder().decode([String: Explanation].self, from: Data(contentsOf: Self.url))) ?? [:]
    }

    var support: Support {
        switch SystemLanguageModel.default.availability {
        case .available: return .available
        case .unavailable(.appleIntelligenceNotEnabled): return .needsAppleIntelligence
        case .unavailable(.modelNotReady): return .modelNotReady
        default: return .unsupported
        }
    }

    /// The language to answer in: the app's language if the model supports it, otherwise English.
    var outputLanguage: String {
        let code = Locale.current.language.languageCode?.identifier ?? "en"
        let supported = SystemLanguageModel.default.supportedLanguages.contains { $0.languageCode?.identifier == code }
        return supported ? code : "en"
    }

    func key(_ id: String) -> String { "\(id)|\(outputLanguage)" }
    func explanation(for id: String) -> Explanation? { cache[key(id)] }
    func isLoading(_ id: String) -> Bool { loading.contains(key(id)) }
    func failure(for id: String) -> String? { failures[key(id)] }

    func explain(_ input: ExplanationInput) async {
        let k = key(input.id)
        guard !loading.contains(k) else { return }
        loading.insert(k)
        failures[k] = nil
        defer { loading.remove(k) }

        let lang = outputLanguage
        let languageName = Locale(identifier: "en").localizedString(forLanguageCode: lang) ?? "English"
        let session = LanguageModelSession(instructions: """
            You explain software vulnerabilities to someone who is not a security expert.
            Use only the facts in the request. Do not invent version numbers, products or details.
            Be brief and calm. Write in \(languageName).
            """)
        do {
            let response = try await session.respond(to: input.prompt, generating: GeneratedExplanation.self)
            let g = response.content
            cache[k] = Explanation(whatItMeans: g.whatItMeans, whoIsAffected: g.whoIsAffected, whatToDo: g.whatToDo,
                                   language: lang, created: Date())
            save()
        } catch {
            // System errors are not user-friendly (and the error types changed in iOS 27), so give one clear hint.
            failures[k] = String(localized: "The on-device model could not explain this entry. Make sure Apple Intelligence is on and its model has finished downloading, then try again.")
        }
    }

    private static var url: URL {
        FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask)[0].appendingPathComponent("explanations.json")
    }

    private func save() {
        // Keep the newest 300 explanations.
        if cache.count > 300 {
            let keep = cache.sorted { $0.value.created > $1.value.created }.prefix(300)
            cache = Dictionary(uniqueKeysWithValues: keep.map { ($0.key, $0.value) })
        }
        if let data = try? JSONEncoder().encode(cache) {
            try? data.write(to: Self.url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        }
    }
}

// MARK: View

/// "What does this mean?" section for detail screens.
struct ExplainSection: View {
    @EnvironmentObject var explainer: ExplanationStore
    let input: ExplanationInput

    var body: some View {
        switch explainer.support {
        case .unsupported:
            EmptyView()
        case .needsAppleIntelligence:
            Section {
                Label("Turn on Apple Intelligence in Settings to get plain-language explanations.", systemImage: "apple.intelligence")
                    .font(.footnote).foregroundStyle(.secondary)
            }
        case .modelNotReady:
            Section {
                Label("The on-device model is still downloading. Try again later.", systemImage: "arrow.down.circle")
                    .font(.footnote).foregroundStyle(.secondary)
            }
        case .available:
            Section {
                if let e = explainer.explanation(for: input.id) {
                    part("What it means", "exclamationmark.bubble", e.whatItMeans)
                    part("Who is affected", "person.2", e.whoIsAffected)
                    part("What to do", "checkmark.seal", e.whatToDo)
                } else if explainer.isLoading(input.id) {
                    HStack(spacing: 10) {
                        ProgressView()
                        Text("Preparing an explanation on your iPhone…").foregroundStyle(.secondary)
                    }
                } else {
                    Button {
                        Task { await explainer.explain(input) }
                    } label: {
                        Label("Explain in plain language", systemImage: "sparkles")
                    }
                    if let err = explainer.failure(for: input.id) {
                        Text(err).font(.caption).foregroundStyle(Theme.warning)
                    }
                }
            } header: {
                Text("What does this mean?")
            } footer: {
                Text("Generated on your device by Apple Intelligence; nothing is sent to a server. It can contain mistakes, so check the source before acting.")
            }
        }
    }

    private func part(_ title: LocalizedStringKey, _ icon: String, _ text: String) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Label(title, systemImage: icon).font(.caption.weight(.semibold)).foregroundStyle(Theme.accent)
            Text(text).font(.callout)
        }
        .padding(.vertical, 2)
    }
}
