#if os(macOS)
  import AppKit
  import Foundation
  import SwiftUI
  import SymairaUpdateCheck
  import SymvaultKit

  /// The Settings ▸ Updates state of the macOS app (#1669): check, skip and
  /// install for Symaira Vault.
  ///
  /// Checking and skipping are CoreKit's `AppUpdateChecker` with this app's
  /// own skipped-version key; installing is `UpdateApplier`, which downloads
  /// the release's app asset, verifies its SHA-256 against the release's
  /// cosign-signed checksums and copies the `.app` into `/Applications`.
  /// `VaultUpdatePolicy` decides first whether this copy may be replaced at
  /// all, so a Homebrew-managed install gets the `brew upgrade` hint instead.
  ///
  /// Nothing starts on its own: `checkOnLaunchIfEnabled` runs only when the
  /// user switched "Check for Updates Automatically" on (default off).
  @MainActor
  public final class VaultUpdateModel: ObservableObject {
    /// Where the update flow is right now, next to the checker's own status.
    public enum Phase: Equatable, Sendable {
      case idle
      case checking
      /// `progress` is 0.0...1.0 while the asset downloads.
      case installing(progress: Double)
      case installed(path: String)
      case failed(Problem)
    }

    /// Why a check or install was refused or failed, as data. The view
    /// localizes every case; no English prose is built here.
    public enum Problem: Equatable, Sendable {
      case homebrewManaged(command: String)
      case unsupported(method: InstallMethod)
      case noAsset
      case applicationsNotWritable
      /// The release carries no checksums manifest.
      case missingChecksums
      /// The manifest has no parseable entry for the app asset.
      case unreadableChecksums
      /// The downloaded bytes and the manifest disagree; `asset` is the file
      /// name from the release, not a sentence.
      case checksumMismatch(asset: String)
      /// The cosign signature on the manifest did not verify.
      case signatureRejected
      case download
      case install
      case other
    }

    /// Everything the install decision and the installer read from the
    /// machine, injected so a test never touches the real disk or Homebrew.
    public struct Environment: Sendable {
      public var appURL: URL
      public var installMethod: @Sendable (String) -> InstallMethod
      /// Whether Homebrew owns *this* bundle, not merely whether the cask is
      /// installed somewhere on the machine.
      public var isCaskManaged: @Sendable () -> Bool

      public init(
        appURL: URL,
        installMethod: @escaping @Sendable (String) -> InstallMethod,
        isCaskManaged: @escaping @Sendable () -> Bool
      ) {
        self.appURL = appURL
        self.installMethod = installMethod
        self.isCaskManaged = isCaskManaged
      }

      public static func live(bundleURL: URL = Bundle.main.bundleURL) -> Environment {
        Environment(
          appURL: bundleURL,
          installMethod: { UpdateApplier.detectInstallMethod(at: $0) },
          isCaskManaged: {
            VaultHomebrewCask.manages(bundle: bundleURL, token: VaultUpdatePolicy.caskToken)
          })
      }
    }

    public static let shared = VaultUpdateModel()

    /// The checker's verdict, mirrored here after every call so the view can
    /// observe one object.
    @Published public private(set) var status: AppUpdateStatus = .unknown
    @Published public private(set) var phase: Phase = .idle
    /// Diagnostic output of the last failed install (a bounded cosign stderr
    /// line, or the transport error's description). It is machine output, not
    /// copy: the view shows it in a mono row and no localized sentence
    /// interpolates it.
    @Published public private(set) var diagnostics: String?

    private let checker: AppUpdateChecker
    private let preferences: UserDefaultsAutoUpdatePreferenceStore
    private let environment: Environment

    public init(
      defaults: UserDefaults = .standard,
      checker: UpdateChecker = UpdateChecker(owner: VaultUpdatePolicy.owner, repo: VaultUpdatePolicy.repo),
      currentVersion: @escaping () -> String = {
        Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "0.0.0"
      },
      environment: Environment = .live()
    ) {
      let preferences = UserDefaultsAutoUpdatePreferenceStore(
        keyPrefix: VaultUpdatePolicy.preferencePrefix, defaults: defaults)
      self.preferences = preferences
      self.environment = environment
      self.checker = AppUpdateChecker(
        checker: checker,
        store: UserDefaultsSkippedVersionStore(
          key: VaultUpdatePolicy.skippedVersionKey, defaults: defaults),
        currentVersion: currentVersion,
        autoPrefs: preferences)
    }

    // MARK: - Preferences

    /// Whether the app checks once on launch. Off until the user opts in.
    public var autoCheckEnabled: Bool {
      get { preferences.autoCheckEnabled }
      set {
        var preferences = preferences
        preferences.autoCheckEnabled = newValue
        objectWillChange.send()
      }
    }

    /// The version this build reports (`0.27.0`), nil for a development build.
    public var installedVersion: String? { VaultUpdatePolicy.installedVersion() }

    /// How this copy updates itself.
    public var decision: VaultUpdatePolicy.Decision {
      VaultUpdatePolicy.decision(
        installMethod: environment.installMethod(environment.appURL.path),
        isCaskManaged: environment.isCaskManaged())
    }

    public var isBusy: Bool {
      switch phase {
      case .checking, .installing: return true
      case .idle, .installed, .failed: return false
      }
    }

    // MARK: - Check and skip

    public func checkForUpdates() async {
      guard !isBusy else { return }
      phase = .checking
      await checker.checkForUpdate(force: true)
      status = checker.status
      phase = .idle
    }

    public func checkOnLaunchIfEnabled() async {
      guard !isBusy, autoCheckEnabled else { return }
      await checker.checkOnLaunchIfEnabled()
      status = checker.status
    }

    /// Dismiss a release so it is not offered again for this app.
    public func skip(_ release: ReleaseInfo) {
      checker.skip(release)
      status = checker.status
    }

    // MARK: - Install

    /// Why Install is not offered for this release, or nil when it is.
    public func block(for release: ReleaseInfo) -> Problem? {
      switch decision {
      case .homebrewUpgrade(let command): return .homebrewManaged(command: command)
      case .unsupported(let method): return .unsupported(method: method)
      case .selfUpdate: break
      }
      return VaultUpdatePolicy.appAsset(in: release) == nil ? .noAsset : nil
    }

    public func install(_ release: ReleaseInfo) async {
      guard !isBusy else { return }
      if let block = block(for: release) {
        phase = .failed(block)
        return
      }
      // cosign ships in the Homebrew prefix; a Finder-launched app has no
      // shell PATH, so the verifier would not find it.
      VaultUpdatePolicy.augmentProcessSearchPath()
      let applier = UpdateApplier(
        progress: { [weak self] written, total in
          guard total > 0 else { return }
          let value = min(1, max(0, Double(written) / Double(total)))
          Task { @MainActor in self?.phase = .installing(progress: value) }
        },
        checkInstallMethod: true,
        binaryName: "Symaira Vault",
        cosignConfig: CosignConfig(
          repo: "\(VaultUpdatePolicy.owner)/\(VaultUpdatePolicy.repo)",
          binaryName: "symaira-vault",
          identityRegexp: VaultUpdatePolicy.cosignIdentityRegexp))
      phase = .installing(progress: 0)
      diagnostics = nil
      do {
        let installed = try await applier.applyBundle(
          release: release, targetPath: environment.appURL.path)
        phase = .installed(path: installed.path)
      } catch let error as UpdateApplierError {
        diagnostics = Self.diagnostic(for: error)
        phase = .failed(Problem(error))
      } catch {
        diagnostics = error.localizedDescription
        phase = .failed(.other)
      }
    }

    /// Starts the installed copy and quits this one. Only after a confirmed
    /// install.
    public func relaunch() {
      guard case .installed(let path) = phase else { return }
      NSWorkspace.shared.open(URL(fileURLWithPath: path))
      NSApplication.shared.terminate(nil)
    }
  }

  extension VaultUpdateModel.Problem {
    /// The checker's typed errors, mapped without building user-facing text.
    init(_ error: UpdateApplierError) {
      switch error {
      case .noMatchingAsset:
        self = .noAsset
      case .missingChecksumsAsset:
        self = .missingChecksums
      case .unparseableChecksums:
        self = .unreadableChecksums
      case .checksumMismatch(let assetName, _, _):
        self = .checksumMismatch(asset: assetName)
      case .cosignVerificationFailed, .cosignVerificationFailedDiagnostic:
        self = .signatureRejected
      case .unsupportedInstallMethod(let method, _):
        self = .unsupported(method: method)
      case .applicationsNotWritable:
        self = .applicationsNotWritable
      case .downloadFailed, .httpStatus:
        self = .download
      case .destinationNotWritable, .dmgMountFailed, .appBundleNotFound, .appBundleCopyFailed:
        self = .install
      case .subprocessTimeout:
        self = .other
      }
    }
  }

  extension VaultUpdateModel {
    /// The one line of machine output worth keeping for a failure: cosign's
    /// first stderr line (it names a missing CLI or a rejected signature), the
    /// expected/got hashes of a mismatch, or the transport's description.
    /// Shown as diagnostic text, never inside a localized sentence.
    static func diagnostic(for error: UpdateApplierError) -> String? {
      switch error {
      case .cosignVerificationFailed(let message):
        return message
      case .cosignVerificationFailedDiagnostic(let stderr):
        return firstLine(of: stderr)
      case .checksumMismatch(let assetName, let got, let expected):
        return "\(assetName): sha256 \(got) != \(expected)"
      case .downloadFailed(let detail), .dmgMountFailed(let detail):
        return detail
      case .subprocessTimeout(let detail):
        return detail
      default:
        return nil
      }
    }

    /// The first non-empty line, bounded, so a long cosign stderr does not
    /// become the status line.
    static func firstLine(of text: String) -> String {
      let line =
        text.split(whereSeparator: \.isNewline).first.map(String.init)?
        .trimmingCharacters(in: .whitespaces) ?? ""
      return line.count > 200 ? String(line.prefix(200)) + "…" : line
    }
  }
#endif
