# HK1 macOS packaging (Symaira Vault.app)

Scope: build/sign/notarise preparation only (design §4.2, §8.2 item 7, §10.1
HK1, extended by HK2). HK1/HK2 do **not** sign with the real Developer ID, do
not notarise, do not install, and do not launch via LaunchServices. The helper
is now the HK2 XPC adapter (`helper/xpc_service.m`) linked against the Rust
`symvault-hk` staticlib; the direct invocation remains the HK1 bundle probe.
See [ADR 0057](../../docs/adr/0057-hk1-macos-wrapper-identifier.md) and
[ADR 0058](../../docs/adr/0058-hk2-presence-store.md).

## Layout

```
Symaira Vault.app/
  Contents/
    Info.plist                         # com.symaira.symvault, version from --version
    MacOS/symvault                     # release CLI
    embedded.provisionprofile          # from --profile-main (placeholder locally)
    Resources/
    Library/LaunchAgents/
      com.symaira.symvault.helper.plist # HK2: publishes the Mach service
    Library/LoginItems/
      Symaira Vault Helper.app/
        Contents/Info.plist            # com.symaira.symvault.helper
        Contents/MacOS/symvault-helper # HK1 probe + HK2 XPC adapter + Rust core
        Contents/embedded.provisionprofile
```

The LaunchAgent plist uses `BundleProgram` with a path relative to the app
bundle root (`Contents/Library/LoginItems/...`), never an absolute install
path: `SMAppService.agent(plistName:)` registers the calling bundle, which may
live outside `/Applications` (issue #1639). `run-tests.sh` checks both the keys
and that the relative path resolves inside the assembled bundle.

Entitlements (`packaging/macos/entitlements/`): both real files request exactly
`M4744F3TAA.com.symaira.symvault`, carry the concrete application identifier
and team, and contain no `get-task-allow` and no runtime exceptions.
`adhoc-test.entitlements` is empty and is used **only** with `-s - --allow-adhoc`:
an ad-hoc signature cannot authorise restricted entitlements without a valid
profile and the kernel kills such a binary at exec.

The two real Developer ID provisioning profiles are committed in
`packaging/macos/profiles/*.provisionprofile` (CMS-signed metadata for team
`M4744F3TAA`, no private key; both expire 2044-11-18). The
`*.provisionprofile.placeholder` files remain the ad-hoc/local fallback only.
The release workflow verifies the committed profiles (team, no private key,
unexpired) before embedding them; no profile secret is needed on the repo.
`scripts/homebrew-cask.sh` renders `Casks/symvault.rb` from the HK1 draft for
the signed/notarised zip; `Formula/symvault.rb` in the tap is retired in favour
of the cask (design §10.2 item 8), while Linux CLI tar.gz archives stay as
plain GitHub release assets.

## Local ad-hoc test (safe)

From the repository root, with a release CLI already built:

```bash
bash packaging/macos/tests/run-tests.sh /absolute/path/to/symvault
```

This exercises the dry-run modes of all three scripts, notarisation fail-closed
without credentials, an ad-hoc bundle build, `codesign --verify --strict --deep`,
a direct-path helper run, a zip round trip and the post-install probe through a
cask-shaped symlink. The probe is expected to report missing Developer ID
markers, no team and no secure timestamp for an ad-hoc bundle; exit 1 is the
expected probe result in that test.

`build_helper.sh` builds the `symvault-hk` staticlib before compiling the
adapter. It uses `$CARGO` (default `cargo`) and requires `CARGO_TARGET_DIR` or
an explicit `SYMVAULT_HK_STATICLIB`; no second Cargo target directory is made.
Under launchd the helper enters the XPC service only when `XPC_SERVICE_NAME`
equals the job Label `com.symaira.symvault.helper` (launchd sets the Label
there, not the Mach service name `com.symaira.symvault.helper.xpc` the adapter
listens on); any other inherited value leaves the HK1 direct probe intact.
`register_helper.sh` prints the
`"$APP/Contents/MacOS/symvault" helper register --confirm` call but never
executes it unless `SYMVAULT_HK_ALLOW_REGISTER=1` is set explicitly in HK5 on
the signed, installed app. The CLI is the bundle executable and therefore the
only correct caller of `SMAppService.agent(plistName:)`; a `swift -e` caller
resolves the plist in Swift's own main bundle and always reports `notFound`.

## XPC protocol v1

The typed protocol (status, begin_unlock, store_identity, identity, gate_check,
gate_seal, lock) lives in `crates/symvault-hk`; the Objective-C files are only
the Mach transport. Every peer connection gets the Developer-ID/team/identifier
requirement before messages are processed, applied by XPC to the audit token.
No operation returns a passphrase, wrap key, gate key, presence-slot content or
raw session key.

## Real signing and notarisation (coordinator only)

Never run these with the real identity inside an agent session. All commands
run from the repository root; `$BUILD` is a disposable directory outside
`/Applications`. Obtain the identity from the keychain, do not paste secrets
into a script.

```bash
VERSION="0.26.0"                       # release version, without the leading v
BUILD="/path/to/disposable/build/dir"
IDENTITY="Developer ID Application: Daniel Justus (M4744F3TAA)"
PROFILE_MAIN="/path/to/com.symaira.symvault.provisionprofile"
PROFILE_HELPER="/path/to/com.symaira.symvault.helper.provisionprofile"

bash packaging/macos/build_helper.sh --version "$VERSION" --out "$BUILD/symvault-helper"
bash packaging/macos/build_bundle.sh \
  --cli target/release/symvault --helper "$BUILD/symvault-helper" \
  --version "$VERSION" --out "$BUILD/Symaira Vault.app" \
  --profile-main "$PROFILE_MAIN" --profile-helper "$PROFILE_HELPER"
bash packaging/macos/sign_bundle.sh \
  --app "$BUILD/Symaira Vault.app" --identity "$IDENTITY" \
  --profile-main "$PROFILE_MAIN" --profile-helper "$PROFILE_HELPER"

ASC_API_KEY="$ASC_API_KEY" ASC_KEY_ID="$ASC_KEY_ID" ASC_ISSUER_ID="$ASC_ISSUER_ID" \
  python3 packaging/macos/notarize.py --app "$BUILD/Symaira Vault.app" \
  --zip "$BUILD/Symaira-Vault-notarization.zip"

python3 packaging/macos/probe_installed.py \
  --app "$BUILD/Symaira Vault.app" \
  --cli "$BUILD/Symaira Vault.app/Contents/MacOS/symvault"

ZIP="Symaira-Vault-${VERSION}-macos.zip"
/usr/bin/ditto -c -k --sequesterRsrc --keepParent "$BUILD/Symaira Vault.app" "$ZIP"
shasum -a 256 "$ZIP" > "$ZIP.sha256"
```

`notarize.py` reads only `ASC_API_KEY`, `ASC_KEY_ID` and `ASC_ISSUER_ID` from the
environment, writes the key with 0600 into a temporary directory, requires
`status == Accepted`, staples, and runs `spctl`. `--dry-run` prints the command
sequence without reading credentials or calling the network. The signing script
prints its commands with `--dry-run`. It does not run `spctl`: Gatekeeper
rejects every real Developer ID build until it is notarised, so the assessment
belongs after stapling in `notarize.py`, where an unnotarised or quarantined
bundle would be killed (HK0 F4). Do not install or open the app to test it.

## Release workflow and cask

`macos-wrapper` in `.github/workflows/release.yml` performs the same sequence on
a macOS runner after `release`, uploads `Symaira-Vault-<version>-macos.zip` plus
`.sha256` to the GitHub release. Required secrets: the existing
`CERTIFICATE_P12`, `CERTIFICATE_PASSWORD`, `KEYCHAIN_PASSWORD`, plus
`SYMVAULT_DEV_ID_PROFILE_B64`, `SYMVAULT_HELPER_DEV_ID_PROFILE_B64`,
`ASC_API_KEY`, `ASC_KEY_ID`, `ASC_ISSUER_ID`. It was actionlint-checked but
never executed in HK1.

`packaging/homebrew/symvault.rb` is a draft for the tap (the tap repository is
untouched). Fill in `version` and `sha256` from the release checksum, then open
the tap PR manually. It installs the app, links `Contents/MacOS/symvault` into
`bin`, and declares `conflicts_with formula: "symvault"` so the bare formula is
replaced.

## CLI-side check

`symvault_platform::bundle_path` exposes `current_wrapper_bundle()`,
`wrapper_bundle_for_executable()` and the two identifier constants. On macOS it
uses `_NSGetExecutablePath` plus realpath, so a cask symlink resolves into the
bundle (HK0 F3); a copied-out binary resolves to `None`. HK1 deliberately does
**not** enforce this at startup. No `doctor` row was added: the frozen Go
differential fixtures compare the doctor result array field by field and
count, so adding a row would break them. The doctor line belongs to the slice
that reseals those fixtures (S4/HK3).
