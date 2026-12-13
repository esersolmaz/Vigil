import XCTest
@testable import Vigil

final class NuGetParsersTests: XCTestCase {
    private func parse(_ text: String, _ name: String) throws -> (InventoryFormat, [InventoryPackage]) {
        try InventoryParser.parse(Data(text.utf8), filename: name)
    }

    func testPackagesLockJsonAllFrameworksSkipsProjects() throws {
        let (format, pkgs) = try parse("""
        {
          "version": 2,
          "dependencies": {
            "net8.0": {
              "Newtonsoft.Json": { "type": "Direct", "requested": "[12.0.1, )", "resolved": "12.0.1", "contentHash": "x" },
              "System.Text.Json": { "type": "Transitive", "resolved": "8.0.0", "contentHash": "y" },
              "MyLib": { "type": "Project", "dependencies": { "Serilog": "[3.1.1, )" } }
            },
            "net6.0": {
              "Newtonsoft.Json": { "type": "Direct", "requested": "[12.0.1, )", "resolved": "12.0.1" },
              "Serilog": { "type": "CentralTransitive", "requested": "[3.1.1, )", "resolved": "3.1.1" }
            }
          }
        }
        """, "packages.lock.json")
        XCTAssertEqual(format, .nugetLock)
        XCTAssertEqual(pkgs.map(\.id), ["NuGet:Newtonsoft.Json@12.0.1", "NuGet:Serilog@3.1.1", "NuGet:System.Text.Json@8.0.0"])
    }

    func testNuGetLockIsNotMistakenForPackageJson() throws {
        let (format, _) = try parse(#"{"name":"x","dependencies":{"left-pad":"1.3.0"}}"#, "package.json")
        XCTAssertEqual(format, .npmManifest)
        // Sniffed without a file name, too.
        let (lock, _) = try parse(#"{"version":1,"dependencies":{"net8.0":{"Dapper":{"type":"Direct","resolved":"2.1.35"}}}}"#, "deps.json")
        XCTAssertEqual(lock, .nugetLock)
    }

    func testPackagesConfig() throws {
        let (format, pkgs) = try parse("""
        <?xml version="1.0" encoding="utf-8"?>
        <packages>
          <package id="log4net" version="2.0.8" targetFramework="net45" />
          <package id="Newtonsoft.Json" version="9.0.1" targetFramework="net45" developmentDependency="false" />
        </packages>
        """, "packages.config")
        XCTAssertEqual(format, .nugetConfig)
        XCTAssertEqual(pkgs.map(\.id), ["NuGet:log4net@2.0.8", "NuGet:Newtonsoft.Json@9.0.1"])
    }

    func testCsprojAttributesChildElementsAndRanges() throws {
        let (format, pkgs) = try parse("""
        <Project Sdk="Microsoft.NET.Sdk">
          <ItemGroup>
            <PackageReference Include="Serilog" Version="3.1.1" />
            <PackageReference Include="Dapper"><Version>2.1.35</Version></PackageReference>
            <PackageReference Include="Pinned" Version="[1.2.3]" />
            <PackageReference Include="Range" Version="[1.0,2.0)" />
            <PackageReference Include="Floating" Version="1.*" />
            <PackageReference Include="FromProperty" Version="$(FooVersion)" />
            <PackageReference Update="Serilog" Version="9.9.9" />
            <ProjectReference Include="..\\Lib\\Lib.csproj" />
          </ItemGroup>
        </Project>
        """, "App.csproj")
        XCTAssertEqual(format, .msbuildProject)
        XCTAssertTrue(format.isDirectOnly)
        XCTAssertEqual(pkgs.map(\.id), ["NuGet:Dapper@2.1.35", "NuGet:Pinned@1.2.3", "NuGet:Serilog@3.1.1"])
    }

    func testCentralPackageManagement() throws {
        // Directory.Packages.props on its own: every PackageVersion with a version.
        let (format, pkgs) = try parse("""
        <Project>
          <PropertyGroup><ManagePackageVersionsCentrally>true</ManagePackageVersionsCentrally></PropertyGroup>
          <ItemGroup>
            <PackageVersion Include="xunit" Version="2.9.0" />
            <PackageVersion Include="Moq" Version="4.20.70" />
            <GlobalPackageReference Include="Nerdbank.GitVersioning" Version="3.6.143" />
          </ItemGroup>
        </Project>
        """, "Directory.Packages.props")
        XCTAssertEqual(format, .msbuildProject)
        XCTAssertEqual(pkgs.map(\.id), ["NuGet:Moq@4.20.70", "NuGet:Nerdbank.GitVersioning@3.6.143", "NuGet:xunit@2.9.0"])

        // A project with versionless references and no versions anywhere has nothing to check.
        XCTAssertThrowsError(try parse(#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="xunit" /></ItemGroup></Project>"#, "Tests.csproj"))
    }

    func testExactVersion() {
        XCTAssertEqual(InventoryParser.exactNuGetVersion("1.2.3"), "1.2.3")
        XCTAssertEqual(InventoryParser.exactNuGetVersion(" [6.0.0-preview.1] "), "6.0.0-preview.1")
        XCTAssertNil(InventoryParser.exactNuGetVersion("[1.0, 2.0)"))
        XCTAssertNil(InventoryParser.exactNuGetVersion("(1.0,)"))
        XCTAssertNil(InventoryParser.exactNuGetVersion("1.*"))
        XCTAssertNil(InventoryParser.exactNuGetVersion("$(Version)"))
    }

    func testGitHubSelectsNuGetFiles() {
        XCTAssertTrue(GitHubFiles.isSupported("src/Api/packages.lock.json"))
        XCTAssertTrue(GitHubFiles.isSupported("src/Api/Api.csproj"))
        XCTAssertTrue(GitHubFiles.isSupported("Directory.Packages.props"))
        XCTAssertTrue(GitHubFiles.isSupported("legacy/packages.config"))
        XCTAssertFalse(GitHubFiles.isSupported("src/Api/appsettings.json"))
        // The lockfile wins over the project file in the same folder.
        let picked = GitHubFiles.select(["src/Api/Api.csproj", "src/Api/packages.lock.json", "src/Web/Web.csproj"])
        XCTAssertEqual(picked, ["src/Api/packages.lock.json", "src/Web/Web.csproj"])
        // Under Directory.Packages.props the project files carry no versions.
        XCTAssertEqual(GitHubFiles.select(["Directory.Packages.props", "src/App/App.csproj"]), ["Directory.Packages.props"])
        XCTAssertEqual(GitHubFiles.select(["svc/Directory.Packages.props", "svc/A/A.csproj", "other/B.csproj"]),
                       ["other/B.csproj", "svc/Directory.Packages.props"])
    }

    func testRealFixtures() throws {
        guard let dir = ProcessInfo.processInfo.environment["VIGIL_NUGET_FIXTURES"] else { throw XCTSkip("no fixtures") }
        let base = URL(fileURLWithPath: dir)
        let files = (try? FileManager.default.contentsOfDirectory(atPath: dir)) ?? []
        XCTAssertFalse(files.isEmpty)
        for file in files.sorted() {
            let data = try Data(contentsOf: base.appendingPathComponent(file))
            do {
                let (f, pkgs) = try InventoryParser.parse(data, filename: file)
                print("nuget \(file): \(f.rawValue) \(pkgs.count) packages, e.g. \(pkgs.prefix(3).map(\.id))")
            } catch {
                print("nuget \(file): \(error.localizedDescription)")
            }
        }
    }
}
