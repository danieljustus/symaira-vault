# HK1 macOS packaging (Symaira Vault.app)

Scope: build/sign/notarise preparation only (design §4.2, §8.2 item 7, §10.1
HK1). HK1 does **not** sign with the real Developer ID, does not notarise,
does not install, and does not launch via LaunchServices. The helper here is a
placeholder executable; its XPC service is HK2. See [ADR 0057](../../docs/adr/0057-hk1-macos-wrapper-identifier.md)
for the identifier decision. The coordinator records the evidence in
`/Volumes/1TB_NVMe_SN850X/Dev/evidence/symaira/umbau-2026-11/v1/hk1/README.md`.

## Layout

```
Symaira Vault.app/
  Contents/
    Info.plist                         # com.symaira.symvault, version from --version
    MacOS/symvault                     # release CLI
    embedded.provisionprofile          # from --profile-main (placeholder locally)
    Resources/
    Library/LoginItems/
      Symaira Vault Helper.app/
        Contents/Info.plist            # com.symaira.symvault.helper
        Contents/MacOS/symvault-helper # placeholder: version + bundle check
        Contents/embedded.provisionprofile
```

Entitlements (`packaging/macos/entitlements/`): both real files request exactly
`M4744F3TAA.com.symaira.symvault`, carry the concrete application identifier
and team, and contain no `get-task-allow` and no runtime exceptions.
`adhoc-test.entitlements` is empty and is used **only** with `-s - --allow-adhoc`:
an ad-hoc signature cannot authorise restricted entitlements without a valid
profile and the kernel kills such a binary at exec.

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
prints its commands with `--dry-run`; a real identity must pass `spctl` (no
`--allow-adhoc`), because an unnotarised/quarantined bundle is killed by
Gatekeeper (HK0 F4). Do not install or open the app to test it.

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
