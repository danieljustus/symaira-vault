#if os(macOS)
  import Foundation
  import SymairaCLIRunner
  import SymairaUpdateCheck

  /// What the macOS app knows about updating itself from GitHub releases
  /// (#1669): which release asset is the app, which installation may be
  /// replaced at all, and the publisher the checker verifies against.
  ///
  /// The checker (`AppUpdateChecker`) and the installer (`UpdateApplier`) come
  /// from CoreKit, so this file holds only the Vault-specific half: the asset
  /// name the release workflow publishes, the per-app preference keys, and the
  /// install-method decision that turns a Homebrew copy into a `brew upgrade`
  /// hint instead of an in-place replacement.
  ///
  /// Everything here is plain data and functions: no network, no disk outside
  /// the injected roots, no `/Applications` write, so it is testable.
  public enum VaultUpdatePolicy {
    public static let owner = "danieljustus"
    public static let repo = "symaira-vault"
    /// `AppUpdateChecker` forms its preference key as `<prefix>.autoCheckEnabled`.
    public static let preferencePrefix = "com.symaira.vault"
    /// Skipped releases are tracked per app, never shared with another product.
    public static let skippedVersionKey = "com.symaira.vault.updateSkippedTag"
    /// The cask that installs the shipped macOS app
    /// (`scripts/homebrew-cask.sh`, `homebrew-tap/Casks/symvault.rb`).
    public static let caskToken = "symvault"
    /// The command a Homebrew-managed copy is updated with instead.
    public static let homebrewUpgradeCommand = "brew upgrade --cask danieljustus/tap/symvault"
    /// The release page, for a download the app cannot install itself.
    public static let releasesPageURL = URL(string: "https://github.com/danieljustus/symaira-vault/releases")!
    /// The certificate identity of the release workflow that signs the
    /// release's checksums. `release.yml` signs keylessly, so cosign matches
    /// the workflow file and the tag ref, not a key.
    public static let cosignIdentityRegexp =
      #"https://github\.com/danieljustus/symaira-vault/\.github/workflows/release\.yml@refs/tags/v.*"#

    // MARK: - Asset

    /// `v0.27.0` or `0.27.0` becomes `0.27.0`; anything that is not a plain
    /// three-part version is rejected, so no tag text reaches a file name.
    public static func version(fromTag tag: String) -> String? {
      let trimmed = tag.hasPrefix("v") ? String(tag.dropFirst()) : tag
      let parts = trimmed.split(separator: ".", omittingEmptySubsequences: false)
      guard parts.count == 3,
        parts.allSatisfy({ !$0.isEmpty && $0.allSatisfy({ $0.isASCII && $0.isNumber }) })
      else { return nil }
      return trimmed
    }

    /// The app archive of a release. `release.yml` publishes the signed,
    /// notarised and stapled app as a DMG under the GoReleaser asset-name
    /// convention, so the shared `UpdateApplier` selects it: the name carries
    /// both the OS and the architecture its matcher looks for.
    public static func appAssetName(version: String) -> String {
      "symaira-vault_\(version)_darwin_arm64.dmg"
    }

    /// The release's app asset, or nil when this release has none the app can
    /// install. Existence is checked by exact name: the folder a release also
    /// carries the CLI wrapper zip and the DMG under its older name, and only
    /// this one is the GUI app.
    ///
    /// `UpdateApplier` itself selects the *first* asset whose name carries the
    /// OS and the architecture, so this name must stay the only
    /// darwin/arm64 asset in the release; `UpdatePolicyTests` pins that against
    /// the published asset list.
    public static func appAsset(in release: ReleaseInfo) -> Asset? {
      guard let version = version(fromTag: release.tagName) else { return nil }
      let name = appAssetName(version: version)
      return release.assets.first { $0.name == name }
    }

    // MARK: - Install method

    /// How this copy updates itself, given how it was installed.
    public enum Decision: Equatable, Sendable {
      /// A release download: the app replaces itself in place.
      case selfUpdate
      /// Homebrew owns the copy; the user updates it with the command.
      case homebrewUpgrade(command: String)
      /// A build this app does not replace (source build, package manager).
      case unsupported(method: InstallMethod)

      public var isSelfUpdate: Bool {
        if case .selfUpdate = self { return true }
        return false
      }

      /// The shell command a Homebrew copy is updated with, when that is the
      /// decision.
      public var homebrewCommand: String? {
        if case .homebrewUpgrade(let command) = self { return command }
        return nil
      }
    }

    /// The install-method decision. Homebrew comes first: it is the case where
    /// the answer is "use brew", and it must not be overridden by the
    /// writability of `/Applications` (a cask-installed app sits there too).
    public static func decision(
      installMethod: InstallMethod,
      isCaskManaged: Bool = false,
      isInsideCaskroom: Bool = false
    ) -> Decision {
      if installMethod == .homebrew || isCaskManaged || isInsideCaskroom {
        return .homebrewUpgrade(command: homebrewUpgradeCommand)
      }
      if UpdateApplier.isSelfUpdateSupported(installMethod) { return .selfUpdate }
      return .unsupported(method: installMethod)
    }

    /// The running app's stable version (`0.27.0`), or nil for a build whose
    /// version is not a plain release version (a development build with `1.0`
    /// in the bundle), which the checker treats as up to date.
    public static func installedVersion(bundle: Bundle = .main) -> String? {
      guard let raw = bundle.infoDictionary?["CFBundleShortVersionString"] as? String,
        let version = version(fromTag: raw.trimmingCharacters(in: .whitespaces)),
        StableVersion(version) != nil
      else { return nil }
      return version
    }

    /// Adds the Homebrew prefixes to this process's `PATH`.
    ///
    /// A Finder-launched app inherits `/usr/bin:/bin:/usr/sbin:/sbin` only, so
    /// the `cosign` CLI the checker shells out to would not be found. Same
    /// prefix as `CLIRunner` uses for the `symvault` binary.
    @discardableResult
    public static func augmentProcessSearchPath(
      environment: [String: String] = ProcessInfo.processInfo.environment
    ) -> String {
      let path = CLIRunner.augmentedEnvironment(environment)["PATH"] ?? ""
      setenv("PATH", path, 1)
      return path
    }
  }

  // MARK: - Homebrew cask receipts

  /// Whether Homebrew considers this app its own.
  ///
  /// A cask installs an ordinary copy into `/Applications` and keeps the
  /// receipt in its `Caskroom`, so the app's path alone says nothing. The
  /// roots checked are the two standard prefixes, `HOMEBREW_PREFIX` when the
  /// process has it, and the per-user prefixes. Residual: a cask under another
  /// custom prefix, launched from Finder (which does not pass
  /// `HOMEBREW_PREFIX`), leaves nothing readable here without running `brew`;
  /// such a copy is offered the in-place update.
  public enum VaultHomebrewCask {
    public static func roots(
      environment: [String: String] = ProcessInfo.processInfo.environment,
      home: String = NSHomeDirectory()
    ) -> [String] {
      var roots = [
        "/opt/homebrew/Caskroom", "/usr/local/Caskroom",
        home + "/homebrew/Caskroom", home + "/.homebrew/Caskroom", home + "/Homebrew/Caskroom",
      ]
      if let prefix = environment["HOMEBREW_PREFIX"], !prefix.isEmpty {
        roots.insert(prefix + "/Caskroom", at: 0)
      }
      return roots
    }

    /// A receipt folder with content means Homebrew installed that token.
    public static func isInstalled(
      token: String, roots: [String] = roots(), fileManager: FileManager = .default
    ) -> Bool {
      roots.contains { root in
        guard let entries = try? fileManager.contentsOfDirectory(atPath: root + "/" + token)
        else { return false }
        return !entries.isEmpty
      }
    }

    /// The app, or what it resolves to, lives inside a `Caskroom`.
    public static func isInsideCaskroom(_ url: URL) -> Bool {
      url.pathComponents.contains("Caskroom")
        || url.resolvingSymlinksInPath().pathComponents.contains("Caskroom")
    }

    /// Whether Homebrew owns *this* app bundle.
    ///
    /// A receipt folder for the token proves only that the cask is installed
    /// somewhere on the machine — a `symvault` CLI cask next to an app
    /// downloaded from the DMG is the normal case, and offering that app a
    /// "brew upgrade" would be wrong. So the bundle counts as Homebrew's only
    /// when it lives inside a Caskroom, or when a receipt's `app` artifact
    /// resolves to exactly this bundle: Homebrew links
    /// `Caskroom/<token>/<version>/<AppName>.app` to the copy it installed.
    ///
    /// The residual is the reverse case: an app copied over the path a cask
    /// recorded is treated as Homebrew-managed, because that path is then the
    /// only evidence there is, and refusing to overwrite a Homebrew-owned path
    /// is the safe direction.
    public static func manages(
      bundle: URL,
      token: String,
      roots: [String] = roots(),
      fileManager: FileManager = .default
    ) -> Bool {
      if isInsideCaskroom(bundle) { return true }
      let bundlePath = bundle.standardizedFileURL.path
      return roots.contains { root in
        receiptArtifacts(
          receipt: root + "/" + token,
          appName: bundle.lastPathComponent,
          fileManager: fileManager
        ).contains(bundlePath)
      }
    }

    /// The paths a token's receipts point at, one link per installed version,
    /// named after the app artifact. A receipt version staged as a directory
    /// instead of a link is the Caskroom copy itself and is covered by
    /// ``isInsideCaskroom(_:)``.
    static func receiptArtifacts(
      receipt: String, appName: String, fileManager: FileManager
    ) -> [String] {
      guard let versions = try? fileManager.contentsOfDirectory(atPath: receipt) else {
        return []
      }
      return versions.filter { !$0.hasPrefix(".") }.compactMap { version in
        let artifact = receipt + "/" + version + "/" + appName
        guard let destination = try? fileManager.destinationOfSymbolicLink(atPath: artifact)
        else { return nil }
        let absolute =
          destination.hasPrefix("/")
          ? destination
          : receipt + "/" + version + "/" + destination
        return URL(fileURLWithPath: absolute).standardizedFileURL.path
      }
    }
  }
#endif
