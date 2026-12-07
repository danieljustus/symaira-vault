#if os(macOS)
  import Foundation
  import SymairaUpdateCheck
  import Testing

  @testable import SymvaultKit

  // MARK: - Release asset

  private func makeRelease(tag: String, assetNames: [String]) -> ReleaseInfo {
    ReleaseInfo(
      tagName: tag,
      htmlURL: "https://github.com/danieljustus/symaira-vault/releases/tag/\(tag)",
      assets: assetNames.map {
        Asset(
          name: $0,
          browserDownloadURL:
            "https://github.com/danieljustus/symaira-vault/releases/download/\(tag)/\($0)",
          size: 1)
      })
  }

  @Test func releaseTagBecomesAPlainVersion() {
    #expect(VaultUpdatePolicy.version(fromTag: "v0.27.0") == "0.27.0")
    #expect(VaultUpdatePolicy.version(fromTag: "0.27.0") == "0.27.0")
    #expect(VaultUpdatePolicy.version(fromTag: "v0.27") == nil)
    #expect(VaultUpdatePolicy.version(fromTag: "v1.0.0-beta.1") == nil)
    #expect(VaultUpdatePolicy.version(fromTag: "nightly") == nil)
  }

  @Test func appAssetIsTheOneTheUpdaterCanSelect() {
    // `UpdateApplier` selects an asset by the OS and architecture in its name.
    let name = VaultUpdatePolicy.appAssetName(version: "0.27.0")
    #expect(name == "symaira-vault_0.27.0_darwin_arm64.dmg")
    #expect(name.contains("darwin"))
    #expect(name.contains("arm64"))
    #expect(!name.contains("checksums"))
  }

  @Test func releaseExposesOnlyTheAppAsset() {
    let release = makeRelease(
      tag: "v0.27.0",
      assetNames: [
        "Symaira-Vault-0.27.0-macos.zip",
        "Symaira-Vault-v0.27.0-macos.dmg",
        "symaira-vault_0.27.0_checksums.txt",
        "symaira-vault_0.27.0_darwin_arm64.dmg",
      ])
    #expect(VaultUpdatePolicy.appAsset(in: release)?.name == "symaira-vault_0.27.0_darwin_arm64.dmg")

    let withoutAsset = makeRelease(tag: "v0.27.0", assetNames: ["Symaira-Vault-v0.27.0-macos.dmg"])
    #expect(VaultUpdatePolicy.appAsset(in: withoutAsset) == nil)
    // A tag the asset name cannot be derived from has no app asset either.
    let devTag = makeRelease(tag: "nightly", assetNames: ["symaira-vault_nightly_darwin_arm64.dmg"])
    #expect(VaultUpdatePolicy.appAsset(in: devTag) == nil)
  }

  @Test func theReleaseHasExactlyOneDarwinArm64Asset() {
    // The asset set a v0.27.0 release publishes: goreleaser's CLI archives and
    // checksums, the wrapper cask zip, the app DMG under its old and its
    // updater name. `UpdateApplier` takes the *first* asset that is not a
    // checksums file and carries the OS and the architecture in its name, so
    // exactly one may match, and it must be the app.
    let release = makeRelease(
      tag: "v0.27.0",
      assetNames: [
        "Symaira-Vault-0.27.0-macos.zip",
        "Symaira-Vault-0.27.0-macos.zip.sha256",
        "Symaira-Vault-v0.27.0-macos.dmg",
        "symaira-vault_0.27.0_checksums.txt",
        "symaira-vault_0.27.0_checksums.txt.pem",
        "symaira-vault_0.27.0_checksums.txt.sig",
        "symaira-vault_0.27.0_linux_amd64.tar.gz",
        "symaira-vault_0.27.0_linux_amd64.tar.gz.sbom.json",
        "symaira-vault_0.27.0_linux_arm64.tar.gz",
        "symvault_0.27.0_linux_amd64.deb",
        "symvault_0.27.0_linux_arm64.deb",
        "symvault_0.27.0_linux_amd64.mcpb",
        "symaira-vault_0.27.0_darwin_arm64.dmg",
      ])

    let selectable = release.assets.filter {
      let name = $0.name.lowercased()
      return !name.contains("checksums") && name.contains("darwin") && name.contains("arm64")
    }
    #expect(selectable.map(\.name) == [VaultUpdatePolicy.appAssetName(version: "0.27.0")])
    #expect(VaultUpdatePolicy.appAsset(in: release)?.name == selectable.first?.name)
  }

  // MARK: - Install method

  @Test func releaseInstallUpdatesItself() {
    #expect(VaultUpdatePolicy.decision(installMethod: .directDownload) == .selfUpdate)
    #expect(VaultUpdatePolicy.decision(installMethod: .unknown) == .selfUpdate)
  }

  @Test func homebrewInstallDefersToBrew() {
    let decision = VaultUpdatePolicy.decision(installMethod: .homebrew)
    #expect(decision == .homebrewUpgrade(command: "brew upgrade --cask danieljustus/tap/symvault"))
    #expect(decision.isSelfUpdate == false)
    #expect(decision.homebrewCommand == "brew upgrade --cask danieljustus/tap/symvault")

    // The receipt is the authority: a cask copy sits in /Applications, which
    // is group-writable and would otherwise detect as a release download.
    #expect(
      VaultUpdatePolicy.decision(
        installMethod: .directDownload, isCaskManaged: true) == decision)
    #expect(
      VaultUpdatePolicy.decision(
        installMethod: .directDownload, isInsideCaskroom: true) == decision)
  }

  @Test func otherInstallsAreNotReplaced() {
    #expect(
      VaultUpdatePolicy.decision(installMethod: .buildFromSource)
        == .unsupported(method: .buildFromSource))
    #expect(
      VaultUpdatePolicy.decision(installMethod: .packageManager)
        == .unsupported(method: .packageManager))
  }

  @Test func caskReceiptIsReadFromTheCaskroom() throws {
    let home = FileManager.default.temporaryDirectory
      .appendingPathComponent("vault-cask-\(UUID().uuidString)", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: home) }

    // A synthetic root: the machine's real Caskroom may or may not have the
    // token, and the test must not read it.
    let root = home.appendingPathComponent("Caskroom", isDirectory: true)
    let receipt = root.appendingPathComponent("symvault/0.27.0", isDirectory: true)
    try FileManager.default.createDirectory(at: receipt, withIntermediateDirectories: true)
    let roots = [root.path]

    #expect(VaultHomebrewCask.isInstalled(token: "symvault", roots: roots))
    #expect(!VaultHomebrewCask.isInstalled(token: "other", roots: roots))
    // An empty receipt folder is not an install.
    let empty = root.appendingPathComponent("other", isDirectory: true)
    try FileManager.default.createDirectory(at: empty, withIntermediateDirectories: true)
    #expect(!VaultHomebrewCask.isInstalled(token: "other", roots: roots))
    // The prefix from the environment is checked first, as Homebrew sets it.
    #expect(
      VaultHomebrewCask.roots(
        environment: ["HOMEBREW_PREFIX": "/opt/custom"], home: "/Users/example"
      ).first == "/opt/custom/Caskroom")
  }

  @Test func homebrewHintIsScopedToTheRunningBundle() throws {
    let home = FileManager.default.temporaryDirectory
      .appendingPathComponent("vault-cask-bundle-\(UUID().uuidString)", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: home) }
    let manager = FileManager.default
    let root = home.appendingPathComponent("Caskroom", isDirectory: true)

    // Homebrew links Caskroom/<token>/<version>/<AppName>.app to the copy it
    // installed; the receipt alone says nothing about a bundle elsewhere.
    let receipt = root.appendingPathComponent("symvault/0.27.0", isDirectory: true)
    try manager.createDirectory(at: receipt, withIntermediateDirectories: true)
    let installed = home.appendingPathComponent("Applications/Symaira Vault.app")
    try manager.createDirectory(at: installed, withIntermediateDirectories: true)
    try manager.createSymbolicLink(
      atPath: receipt.appendingPathComponent("Symaira Vault.app").path,
      withDestinationPath: installed.path)
    let roots = [root.path]

    #expect(VaultHomebrewCask.manages(bundle: installed, token: "symvault", roots: roots))

    // A GUI app downloaded elsewhere on the same machine keeps updating
    // itself: the receipt is for the app at `installed`, not for this copy.
    let downloaded = home.appendingPathComponent("Downloads/Symaira Vault.app")
    try manager.createDirectory(at: downloaded, withIntermediateDirectories: true)
    #expect(!VaultHomebrewCask.manages(bundle: downloaded, token: "symvault", roots: roots))

    // A bundle that lives inside a Caskroom is Homebrew's by path.
    #expect(
      VaultHomebrewCask.manages(
        bundle: receipt.appendingPathComponent("Symaira Vault.app"),
        token: "symvault", roots: roots))

    // No receipt for the token: nothing is claimed.
    #expect(!VaultHomebrewCask.manages(bundle: installed, token: "other", roots: roots))
  }

  // MARK: - Skipped versions

  /// Answers the latest-release request with one fixed body.
  private struct StubClient: UpdateHTTPClient {
    let body: Data
    func data(for request: URLRequest) async throws -> (Data, URLResponse) {
      (
        body,
        HTTPURLResponse(
          url: request.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!
      )
    }
  }

  private func latestReleaseBody(tag: String) -> Data {
    Data(
      """
      {"tag_name":"\(tag)","html_url":"https://github.com/danieljustus/symaira-vault/releases/tag/\(tag)",
       "draft":false,"prerelease":false,
       "assets":[{"name":"symaira-vault_0.27.0_darwin_arm64.dmg",
       "browser_download_url":"https://github.com/danieljustus/symaira-vault/releases/download/\(tag)/symaira-vault_0.27.0_darwin_arm64.dmg",
       "size":1}]}
      """.utf8)
  }

  @Test @MainActor func skippedVersionIsRememberedPerApp() async throws {
    let suite = "com.symaira.vault.update-tests.\(UUID().uuidString)"
    let defaults = try #require(UserDefaults(suiteName: suite))
    defer { defaults.removePersistentDomain(forName: suite) }
    let cache = FileManager.default.temporaryDirectory
      .appendingPathComponent("vault-update-cache-\(UUID().uuidString)", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: cache) }
    let checker = UpdateChecker(
      owner: VaultUpdatePolicy.owner,
      repo: VaultUpdatePolicy.repo,
      client: StubClient(body: latestReleaseBody(tag: "v0.27.0")),
      cacheTTL: 0,
      cacheDirectory: cache)

    let app = AppUpdateChecker(
      checker: checker,
      store: UserDefaultsSkippedVersionStore(
        key: VaultUpdatePolicy.skippedVersionKey, defaults: defaults),
      currentVersion: { "0.26.2" })

    await app.checkForUpdate(force: true)
    guard case .available(let release) = app.status else {
      Issue.record("expected an available release, got \(app.status)")
      return
    }
    #expect(VaultUpdatePolicy.appAsset(in: release) != nil)

    app.skip(release)
    #expect(app.status == .skipped(release))
    #expect(defaults.string(forKey: VaultUpdatePolicy.skippedVersionKey) == "v0.27.0")

    // Same app, same key: the skip survives a restart and is reported.
    let restarted = AppUpdateChecker(
      checker: checker,
      store: UserDefaultsSkippedVersionStore(
        key: VaultUpdatePolicy.skippedVersionKey, defaults: defaults),
      currentVersion: { "0.26.2" })
    await restarted.checkForUpdate()
    #expect(restarted.status == .skipped(release))

    // An explicit check ignores the skip, so the user can still install it.
    await restarted.checkForUpdate(force: true)
    #expect(restarted.status == .available(release))

    // Another app on the same machine keeps its own key.
    let other = AppUpdateChecker(
      checker: checker,
      store: UserDefaultsSkippedVersionStore(
        key: "com.symaira.other.updateSkippedTag", defaults: defaults),
      currentVersion: { "0.26.2" })
    await other.checkForUpdate()
    #expect(other.status == .available(release))
  }
#endif
