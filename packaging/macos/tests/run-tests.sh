#!/bin/bash
# HK1 packaging script tests. Ad-hoc only: no real identity, no notarisation,
# no install, no LaunchServices, no keychain access.
set -euo pipefail

CLI="${1:-}"
[ -n "$CLI" ] || { echo "usage: run-tests.sh /absolute/path/to/symvault" >&2; exit 2; }
[ -f "$CLI" ] || { echo "CLI not found: $CLI" >&2; exit 2; }

PKG="$(cd "$(dirname "$0")/.." && pwd)"
WORK="${SYMVAULT_HK1_TEST_DIR:-$(mktemp -d "${TMPDIR:-/tmp}/symvault-hk1-tests.XXXXXX")}"
mkdir -p "$WORK"
info() { printf '\n== %s\n' "$1"; }
contains() { grep -q -- "$2" "$1" || { printf 'missing %q in %s\n' "$2" "$1" >&2; exit 1; }; }

info "static entitlement check (real signing files)"
/usr/bin/plutil -extract keychain-access-groups.0 raw -o - "$PKG/entitlements/symvault.entitlements" \
  | tee "$WORK/ent-main.log"
contains "$WORK/ent-main.log" 'M4744F3TAA.com.symaira.symvault'
/usr/bin/plutil -extract keychain-access-groups.0 raw -o - "$PKG/entitlements/helper.entitlements" \
  | tee "$WORK/ent-helper.log"
contains "$WORK/ent-helper.log" 'M4744F3TAA.com.symaira.symvault'
if grep -R -q 'get-task-allow\|disable-library-validation\|allow-dyld-environment-variables' \
   "$PKG/entitlements"; then
  echo "forbidden entitlement found in real signing files" >&2; exit 1
fi

info "probe parser unit tests (captured macOS 27 codesign text)"
python3 -m unittest discover -s "$(dirname "$0")" -p 'test_probe_installed.py' \
  2>&1 | tee "$WORK/probe-unit.log"
contains "$WORK/probe-unit.log" 'Ran 8 tests'

info "dry-run: build_helper.sh"
bash "$PKG/build_helper.sh" --out "$WORK/dry-symvault-helper" --version 9.9.9 --dry-run \
  | tee "$WORK/dry-helper.log"
contains "$WORK/dry-helper.log" 'clang'
[ ! -e "$WORK/dry-symvault-helper" ]

info "dry-run: build_bundle.sh"
bash "$PKG/build_bundle.sh" --cli "$CLI" --helper "$WORK/dry-symvault-helper" \
  --version 9.9.9 --out "$WORK/Symaira Vault.app" --dry-run | tee "$WORK/dry-bundle.log"
contains "$WORK/dry-bundle.log" 'Info.plist'
contains "$WORK/dry-bundle.log" 'embedded.provisionprofile'
[ ! -e "$WORK/Symaira Vault.app" ]

info "dry-run: sign_bundle.sh"
bash "$PKG/sign_bundle.sh" --app "$WORK/Symaira Vault.app" --identity - --dry-run \
  | tee "$WORK/dry-sign.log"
contains "$WORK/dry-sign.log" 'codesign'
# Gatekeeper runs only after notarisation (notarize.py), never while signing.
if grep -q 'spctl' "$WORK/dry-sign.log"; then
  echo "sign_bundle.sh must not run spctl before notarisation" >&2; exit 1
fi

info "dry-run: notarize.py (no credentials read)"
python3 "$PKG/notarize.py" --app "$WORK/Symaira Vault.app" --dry-run | tee "$WORK/dry-notarize.log"
contains "$WORK/dry-notarize.log" 'notarytool'
contains "$WORK/dry-notarize.log" 'DRY-RUN'

info "fail-closed: notarize.py without credentials"
if env -u ASC_API_KEY -u ASC_KEY_ID -u ASC_ISSUER_ID \
   python3 "$PKG/notarize.py" --app "$WORK/Symaira Vault.app" >"$WORK/no-creds.log" 2>&1; then
  echo "notarize.py must fail without ASC credentials" >&2; exit 1
fi
contains "$WORK/no-creds.log" 'ASC_API_KEY'

info "ad-hoc end-to-end build + sign"
bash "$PKG/build_helper.sh" --out "$WORK/symvault-helper" --version 0.0.0-test
APP="$WORK/Symaira Vault.app"
HELPER_APP="$APP/Contents/Library/LoginItems/Symaira Vault Helper.app"
bash "$PKG/build_bundle.sh" --cli "$CLI" --helper "$WORK/symvault-helper" \
  --version 0.0.0-test --out "$APP"
bash "$PKG/sign_bundle.sh" --app "$APP" --identity - --allow-adhoc | tee "$WORK/sign.log"
contains "$WORK/sign.log" "identifier ok: com.symaira.symvault"

info "codesign --verify --strict --deep (direct check)"
/usr/bin/codesign --verify --strict --deep --verbose=2 "$APP" 2>&1 | tee "$WORK/verify.log"

info "helper reports version and bundle location (direct path only)"
"$HELPER_APP/Contents/MacOS/symvault-helper" | tee "$WORK/helper.log"
contains "$WORK/helper.log" 'Symaira Vault Helper 0.0.0-test'
contains "$WORK/helper.log" 'bundle=ok'

info "helper LaunchAgent plist uses a bundle-relative BundleProgram (#1639)"
SYMVAULT_TEST_BUNDLE="$APP" python3 -m unittest discover -s "$(dirname "$0")" -p 'test_helper_launch_agent.py' \
  2>&1 | tee "$WORK/helper-plist.log"
contains "$WORK/helper-plist.log" 'Ran 2 tests'
contains "$WORK/helper-plist.log" 'OK'

info "helper links every framework its Rust code declares (HK5 run 4)"
SYMVAULT_TEST_HELPER="$HELPER_APP/Contents/MacOS/symvault-helper" \
  python3 -m unittest discover -s "$(dirname "$0")" -p 'test_helper_link_frameworks.py' -v \
  2>&1 | tee "$WORK/helper-frameworks.log"
contains "$WORK/helper-frameworks.log" 'Ran 2 tests'
contains "$WORK/helper-frameworks.log" 'OK'
if grep -q 'skipped' "$WORK/helper-frameworks.log"; then
  echo "the built-helper framework check must not be skipped here" >&2; exit 1
fi

info "zip round trip preserves signature"
/usr/bin/ditto -c -k --sequesterRsrc --keepParent "$APP" "$WORK/bundle.zip"
/usr/bin/ditto -x -k "$WORK/bundle.zip" "$WORK/unpacked"
/usr/bin/codesign --verify --strict --deep "$WORK/unpacked/Symaira Vault.app"

info "probe through a cask-shaped symlink (Developer ID markers must be reported missing)"
mkdir -p "$WORK/bin"
ln -sf "$APP/Contents/MacOS/symvault" "$WORK/bin/symvault"
if python3 "$PKG/probe_installed.py" --app "$APP" --cli "$WORK/bin/symvault" \
   --json | tee "$WORK/probe.log"; then
  echo "ad-hoc bundle must fail the Developer ID probe" >&2; exit 1
fi
contains "$WORK/probe.log" 'FAIL app developer_id_markers:'
contains "$WORK/probe.log" 'FAIL cli developer_id_markers:'
contains "$WORK/probe.log" 'OK helper identifier:'
contains "$WORK/probe.log" 'OK cli symlink_resolves_into_bundle:'

info "register_helper.sh dry run names the bundle CLI and never swift"
bash -n "$PKG/register_helper.sh"
bash "$PKG/register_helper.sh" --app "$APP" --register >"$WORK/register-dry.log" 2>&1
contains "$WORK/register-dry.log" "Contents/MacOS/symvault helper register --confirm"
contains "$WORK/register-dry.log" 'DRY-RUN'
if grep -q 'swift' "$WORK/register-dry.log"; then
  echo "register_helper.sh must not invoke swift" >&2; exit 1
fi

info "register_helper.sh consent path calls the bundle CLI only (stub, no SMAppService)"
STUB_APP="$WORK/Stub.app"
mkdir -p "$STUB_APP/Contents/MacOS"
printf '#!/bin/bash\nprintf "STUB CLI argv: %%s\\n" "$*"\n' > "$STUB_APP/Contents/MacOS/symvault"
chmod +x "$STUB_APP/Contents/MacOS/symvault"
env SYMVAULT_HK_ALLOW_REGISTER=1 bash "$PKG/register_helper.sh" --app "$STUB_APP" --unregister \
  >"$WORK/register-consent.log" 2>&1
contains "$WORK/register-consent.log" "helper unregister --confirm"
contains "$WORK/register-consent.log" 'STUB CLI argv: helper unregister --confirm'
if grep -q 'swift\|SMAppService' "$WORK/register-consent.log"; then
  echo "register_helper.sh must not call swift or SMAppService directly" >&2; exit 1
fi

info "cask generator caveats name explicit one-time helper registration"
REPO="$(cd "$(dirname "$0")/../../.." && pwd)"
bash "$REPO/scripts/homebrew-cask.sh" 0.26.0 \
  0000000000000000000000000000000000000000000000000000000000000000 \
  "$WORK/generated-symvault.rb"
ruby -c "$WORK/generated-symvault.rb" >"$WORK/cask-ruby.log" 2>&1
contains "$WORK/cask-ruby.log" 'Syntax OK'
contains "$WORK/generated-symvault.rb" 'depends_on arch: :arm64'
contains "$WORK/generated-symvault.rb" 'depends_on formula: "git"'
contains "$WORK/generated-symvault.rb" 'depends_on macos: :sonoma'
contains "$WORK/generated-symvault.rb" 'symvault helper register --confirm'

echo "PACKAGING TESTS OK: $WORK"
