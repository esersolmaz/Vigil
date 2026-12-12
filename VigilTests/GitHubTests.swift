import XCTest
@testable import Vigil

final class GitHubTests: XCTestCase {
    func testRepoParsing() {
        XCTAssertEqual(RepoRef.parse("apple/swift-nio"), RepoRef(owner: "apple", repo: "swift-nio", branch: nil))
        XCTAssertEqual(RepoRef.parse(" https://github.com/apple/swift-nio.git "), RepoRef(owner: "apple", repo: "swift-nio", branch: nil))
        XCTAssertEqual(RepoRef.parse("github.com/vercel/next.js/tree/canary"), RepoRef(owner: "vercel", repo: "next.js", branch: "canary"))
        XCTAssertEqual(RepoRef.parse("https://github.com/o/r/tree/release/1.x"), RepoRef(owner: "o", repo: "r", branch: "release/1.x"))
        XCTAssertEqual(RepoRef.parse("git@github.com:o/r.git"), RepoRef(owner: "o", repo: "r", branch: nil))
        XCTAssertEqual(RepoRef.parse("https://github.com/o/r?tab=readme"), RepoRef(owner: "o", repo: "r", branch: nil))
        XCTAssertNil(RepoRef.parse("just-a-name"))
        XCTAssertNil(RepoRef.parse("o/r r"))
        XCTAssertNil(RepoRef.parse("../etc/passwd"))
    }

    func testFileSelection() {
        let paths = [
            "package.json", "package-lock.json",          // lockfile wins in the same folder
            "web/package.json",                           // no lockfile here: kept
            "node_modules/x/package-lock.json",           // vendored: skipped
            "server/requirements-dev.txt", "go.mod", "README.md",
            "Tests/Fixtures/Package.resolved",            // fixture: skipped
            "App.xcworkspace/xcshareddata/swiftpm/Package.resolved",
            "sbom/app.cdx.json", "vendor/github.com/x/go.mod",
        ]
        XCTAssertEqual(Set(GitHubFiles.select(paths)), [
            "package-lock.json", "web/package.json", "server/requirements-dev.txt", "go.mod",
            "App.xcworkspace/xcshareddata/swiftpm/Package.resolved", "sbom/app.cdx.json",
        ])
        XCTAssertEqual(GitHubFiles.select(paths).first, "go.mod", "root files first")
        XCTAssertEqual(GitHubFiles.select((1...100).map { "p\($0)/go.mod" }).count, 40, "capped")
    }

    func testFailureMapping() {
        func response(_ code: Int, _ headers: [String: String] = [:]) -> HTTPURLResponse {
            HTTPURLResponse(url: URL(string: "https://api.github.com")!, statusCode: code, httpVersion: nil, headerFields: headers)!
        }
        XCTAssertEqual(GitHubClient.failure(for: response(404)), .notFound)
        XCTAssertEqual(GitHubClient.failure(for: response(401)), .unauthorized)
        XCTAssertEqual(GitHubClient.failure(for: response(403, ["X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "1800000000"])),
                       .rateLimited(reset: Date(timeIntervalSince1970: 1_800_000_000)))
        XCTAssertEqual(GitHubClient.failure(for: response(500)), .http(500))
    }

    func testConditionalFetch() async throws {
        let session = URLSession(configuration: {
            let c = URLSessionConfiguration.ephemeral
            c.protocolClasses = [MockGitHub.self]
            return c
        }())
        let client = GitHubClient(token: "test-token", session: session)
        var ref = RemoteRef(owner: "o", repo: "r", branch: "main", path: "app/go.mod")

        let first = try await client.file(ref)
        guard case .changed(let data, let etag) = first else { return XCTFail("expected content") }
        XCTAssertEqual(String(decoding: data, as: UTF8.self), MockGitHub.body)
        XCTAssertEqual(etag, "\"v1\"")
        XCTAssertEqual(MockGitHub.lastRequest?.url?.path, "/repos/o/r/contents/app/go.mod")
        XCTAssertEqual(MockGitHub.lastRequest?.value(forHTTPHeaderField: "Authorization"), "Bearer test-token")

        ref.etag = etag
        let second = try await client.file(ref)
        XCTAssertEqual(second, .unchanged)
        XCTAssertEqual(MockGitHub.lastRequest?.value(forHTTPHeaderField: "If-None-Match"), "\"v1\"")
    }

    func testOldSourcesDecodeWithoutRemote() throws {
        let json = #"[{"id":"7B4E5D2C-1111-4A4A-9B9B-123456789ABC","name":"go.mod","format":"goMod","importedAt":0,"packages":[]}]"#
        let sources = try JSONDecoder().decode([InventorySource].self, from: Data(json.utf8))
        XCTAssertNil(sources.first?.remote)
    }
}

/// Serves one file with ETag "v1" and answers 304 when the client sends it back.
final class MockGitHub: URLProtocol {
    static let body = "module example.com/app\n\nrequire golang.org/x/net v0.17.0\n"
    nonisolated(unsafe) static var lastRequest: URLRequest?

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func stopLoading() {}

    override func startLoading() {
        Self.lastRequest = request
        let unchanged = request.value(forHTTPHeaderField: "If-None-Match") == "\"v1\""
        let response = HTTPURLResponse(url: request.url!, statusCode: unchanged ? 304 : 200, httpVersion: nil,
                                       headerFields: ["ETag": "\"v1\""])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        if !unchanged { client?.urlProtocol(self, didLoad: Data(Self.body.utf8)) }
        client?.urlProtocolDidFinishLoading(self)
    }
}
