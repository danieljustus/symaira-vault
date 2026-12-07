#if os(macOS)
  import AppKit
  import SwiftUI
  import SymairaTheme
  import SymairaUpdateCheck
  import SymvaultKit

  /// The native Settings window (⌘,): appearance, runtime, updates, about.
  public struct VaultSettingsView: View {
    private let model: VaultAppModel
    /// One update state for the app: the Settings section and the launch
    /// check share it.
    @ObservedObject private var updates = VaultUpdateModel.shared
    @AppStorage(VaultPreferenceKey.appearance) private var appearance: SymairaAppearance = .system

    public init(model: VaultAppModel) {
      self.model = model
    }

    private var store: VaultStore { model.store }

    public var body: some View {
      ScrollView {
        VStack(alignment: .leading, spacing: SymairaSpacing.large) {
          SymairaFormSection(L("Appearance")) {
            SymairaFormRow(L("Color Scheme")) {
              SymairaAppearancePicker(selection: $appearance)
                .frame(width: 300)
            }
          }

          SymairaFormSection(
            L("Runtime"),
            footer:
              L("The app uses the symvault bundled with it, then PATH and the Homebrew prefixes.")
          ) {
            SymairaFormRow(L("Status")) {
              SymairaStatusLabel(statusLabel.text, tone: statusLabel.tone)
            }
            if let runtime = store.runtime {
              SymairaFormDivider()
              SymairaFormRow(L("Version")) { value(runtime.version ?? L("Unknown")) }
              SymairaFormDivider()
              SymairaFormRow(L("Source")) { value(runtime.source) }
              SymairaFormDivider()
              SymairaFormRow(L("Path")) { value(runtime.path) }
              SymairaFormDivider()
              SymairaFormRow(L("JSON Schema")) {
                value(runtime.schemaVersion.map(String.init) ?? L("Unknown"))
              }
            }
            HStack {
              Spacer()
              Button(L("Check Runtime"), action: model.refresh)
                .symairaButtonStyle(.secondary)
                .disabled(store.isBusy)
            }
            .padding(.bottom, SymairaSpacing.small)
          }

          SymairaFormSection(
            L("Updates"),
            footer:
              L(
                "The app checks this project's GitHub releases. A release whose checksum and signature verify installs in place; a Homebrew install is updated with brew instead."
              )
          ) {
            SymairaFormRow(L("Installed Version")) {
              value(updates.installedVersion ?? L("Unknown"))
            }
            SymairaFormDivider()
            SymairaFormRow(L("Status")) { updateStatus }
            if let command = updates.decision.homebrewCommand {
              SymairaFormDivider()
              SymairaFormRow(L("Homebrew")) { value(command) }
            }
            if case .installing(let progress) = updates.phase {
              SymairaFormDivider()
              SymairaFormRow(L("Progress")) { ProgressView(value: progress).frame(width: 200) }
            }
            if case .installed = updates.phase {
              SymairaFormDivider()
              SymairaFormRow(L("Installed")) { note(installNote) }
            }
            if case .failed(let problem) = updates.phase {
              SymairaFormDivider()
              SymairaFormRow(L("Last Attempt")) { note(problemText(problem)) }
            }
            if let diagnostics = updates.diagnostics, case .failed = updates.phase {
              SymairaFormDivider()
              // Machine output (cosign's line, a transport error), not copy.
              SymairaFormRow(L("Details")) { value(diagnostics) }
            }
            if case .error(let message) = updates.status {
              SymairaFormDivider()
              SymairaFormRow(L("Reason")) { note(String(message.prefix(400))) }
            }
            if case .installed = updates.phase {
              HStack {
                Spacer()
                Button(L("Relaunch"), action: updates.relaunch)
                  .symairaButtonStyle(.primary)
              }
              .padding(.bottom, SymairaSpacing.small)
            } else if case .available(let release) = updates.status {
              HStack {
                if updates.block(for: release) == nil {
                  Button(L("Install Update")) { Task { await updates.install(release) } }
                    .symairaButtonStyle(.primary)
                    .disabled(updates.isBusy)
                } else {
                  Button(L("Download")) { openReleasePage(release) }
                    .symairaButtonStyle(.secondary)
                }
                Button(L("Skip This Version")) { updates.skip(release) }
                  .symairaButtonStyle(.secondary)
                  .disabled(updates.isBusy)
                Spacer()
                Button(L("Check for Updates")) { Task { await updates.checkForUpdates() } }
                  .symairaButtonStyle(.secondary)
                  .disabled(updates.isBusy)
              }
              .padding(.bottom, SymairaSpacing.small)
            } else {
              HStack {
                Spacer()
                Button(L("Check for Updates")) { Task { await updates.checkForUpdates() } }
                  .symairaButtonStyle(.secondary)
                  .disabled(updates.isBusy)
              }
              .padding(.bottom, SymairaSpacing.small)
            }
            SymairaFormDivider()
            SymairaFormRow(L("Check for Updates Automatically")) {
              Toggle(
                "",
                isOn: Binding(
                  get: { updates.autoCheckEnabled },
                  set: { updates.autoCheckEnabled = $0 })
              )
              .labelsHidden()
              .toggleStyle(.switch)
              .centeredOnFormLabel()
            }
          }

          SymairaFormSection(
            L("About"),
            footer:
              L(
                "Symaira Vault is the native client for the self-hosted symvault runtime. Copied secrets leave the clipboard after 30 seconds."
              )
          ) {
            SymairaFormRow(L("App")) { value(appVersion) }
          }
        }
        .padding(SymairaSpacing.xLarge)
      }
      .background(SymairaTokens.canvas)
      .onAppear { appearance.apply() }
      .onChange(of: appearance) { _, value in value.apply() }
    }

    private func value(_ text: String) -> some View {
      Text(verbatim: text)
        .symairaText(.monoSmall)
        .foregroundStyle(SymairaTokens.ink)
        .textSelection(.enabled)
        .lineLimit(1)
        .truncationMode(.middle)
        .frame(maxWidth: 320, alignment: .trailing)
        .help(text)
    }

    private var statusLabel: (text: String, tone: SymairaTone) {
      switch store.availability {
      case .checking: (L("Connecting…"), .neutral)
      case .missing: (L("Not Found"), .critical)
      case .locked: (L("Locked"), .warning)
      case .ready: (L("Unlocked"), .positive)
      case .failed: (L("Unavailable"), .critical)
      }
    }

    /// The checker's verdict, in the form's row.
    @ViewBuilder private var updateStatus: some View {
      switch updates.status {
      case .unknown:
        value(L("Not Checked Yet"))
      case .upToDate:
        SymairaStatusLabel(L("Up To Date"), tone: .positive)
      case .available(let release):
        SymairaStatusLabel(L("Version %@ Is Available", release.tagName), tone: .warning)
      case .skipped(let release):
        SymairaStatusLabel(L("Version %@ Is Skipped", release.tagName), tone: .neutral)
      case .installing:
        SymairaStatusLabel(L("Installing…"), tone: .neutral)
      case .readyToRelaunch:
        SymairaStatusLabel(L("Ready To Relaunch"), tone: .positive)
      case .error:
        SymairaStatusLabel(L("Check Failed"), tone: .critical)
      }
    }

    /// Why an install was refused or failed, next to the actionable step.
    private func problemText(_ problem: VaultUpdateModel.Problem) -> String {
      switch problem {
      case .homebrewManaged(let command):
        return L("Homebrew manages this copy. Run %@ in Terminal.", command)
      case .unsupported(let method):
        return L(
          "Installation method: %@. The app does not replace this copy. Download the release.",
          installMethodName(method))
      case .noAsset:
        return L("This release has no macOS app asset. Download it from the release page.")
      case .applicationsNotWritable:
        return L("The Applications folder is not writable for this account.")
      case .missingChecksums:
        return L(
          "The release has no checksums file, so the download cannot be checked. Nothing was changed."
        )
      case .unreadableChecksums:
        return L(
          "The release checksums file holds no entry for this app. Nothing was changed.")
      case .checksumMismatch(let asset):
        return L("%@ does not match the release checksum. Nothing was changed.", asset)
      case .signatureRejected:
        return L("The release checksums are not signed by this project. Nothing was changed.")
      case .download:
        return L("The update could not be downloaded. Nothing was changed.")
      case .install:
        return L("The downloaded app could not be installed. Nothing was changed.")
      case .other:
        return L("The update failed. Nothing was changed.")
      }
    }

    /// How this copy was installed, in the form's language; `InstallMethod`
    /// itself only carries machine tokens.
    private func installMethodName(_ method: InstallMethod) -> String {
      switch method {
      case .directDownload: return L("Release Download")
      case .homebrew: return L("Homebrew")
      case .goInstall: return L("Go Install")
      case .packageManager: return L("Package Manager")
      case .buildFromSource: return L("Source Build")
      case .unknown: return L("Unknown Method")
      }
    }

    private var installNote: String {
      guard case .installed(let path) = updates.phase else { return L("Installed") }
      return L("Installed in %@. Relaunch to use it.", path)
    }

    /// A wrapping caption for the outcome of the last attempt; `value` is
    /// single-line and would truncate the reason.
    private func note(_ text: String) -> some View {
      Text(text)
        .symairaText(.caption)
        .foregroundStyle(SymairaTokens.ink2)
        .multilineTextAlignment(.trailing)
        .fixedSize(horizontal: false, vertical: true)
        .frame(maxWidth: 320, alignment: .trailing)
    }

    private func openReleasePage(_ release: ReleaseInfo) {
      guard let url = URL(string: release.htmlURL) else { return }
      NSWorkspace.shared.open(url)
    }

    private var appVersion: String {
      let info = Bundle.main.infoDictionary
      let version = info?["CFBundleShortVersionString"] as? String ?? "0.0"
      let build = info?["CFBundleVersion"] as? String ?? "0"
      return "\(version) (\(build))"
    }
  }
#endif
