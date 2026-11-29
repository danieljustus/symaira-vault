#!/bin/bash
# HK1: assemble Symaira Vault.app. No signing, no notarisation, no install.
set -euo pipefail

usage() {
  cat >&2 <<'USAGE'
Usage: build_bundle.sh --cli PATH --helper PATH --version VERSION --out APP
                       [--profile-main PATH] [--profile-helper PATH] [--dry-run]
  --cli/--helper   Binaries to embed (release symvault and the minimal helper)
  --version        Release version written into both Info.plist files
  --out            Destination, basename must be "Symaira Vault.app"
  --profile-*      Developer ID .provisionprofile paths; placeholders if omitted
  --dry-run        Print commands only; do not write
USAGE
  exit 2
}

CLI=""
HELPER=""
VERSION=""
OUT=""
MAIN_PROFILE=""
HELPER_PROFILE=""
DRY_RUN=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    --cli) CLI="${2:-}"; shift 2 ;;
    --helper) HELPER="${2:-}"; shift 2 ;;
    --version) VERSION="${2:-}"; shift 2 ;;
    --out) OUT="${2:-}"; shift 2 ;;
    --profile-main) MAIN_PROFILE="${2:-}"; shift 2 ;;
    --profile-helper) HELPER_PROFILE="${2:-}"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage ;;
    *) printf 'unknown argument: %s\n' "$1" >&2; usage ;;
  esac
done

for required in "$CLI" "$HELPER" "$VERSION" "$OUT"; do
  [ -n "$required" ] || { echo "missing required argument" >&2; usage; }
done
[[ "$VERSION" =~ ^[0-9A-Za-z][0-9A-Za-z.+-]*$ ]] || {
  echo "--version must be a simple release string" >&2; exit 2;
}
[ "$(basename "$OUT")" = "Symaira Vault.app" ] || {
  echo "--out basename must be 'Symaira Vault.app'" >&2; exit 2;
}
PKG="$(cd "$(dirname "$0")" && pwd)"
HELPER_APP="$OUT/Contents/Library/LoginItems/Symaira Vault Helper.app"

run() {
  if [ "$DRY_RUN" -eq 1 ]; then
    printf '+'
    printf ' %q' "$@"
    printf '\n'
  else
    "$@"
  fi
}

render_plist() {
  local template="$1" destination="$2"
  if [ "$DRY_RUN" -eq 1 ]; then
    printf '+ sed s|__VERSION__|%s|g %q > %q\n' "$VERSION" "$template" "$destination"
  else
    sed "s|__VERSION__|$VERSION|g" "$template" > "$destination"
    run /usr/bin/plutil -lint "$destination"
  fi
}

copy_profile() {
  local profile="$1" destination="$2" placeholder="$3"
  if [ -z "$profile" ]; then
    profile="$PKG/profiles/$placeholder"
    echo "NOTE: using placeholder profile $placeholder (test builds only)"
  fi
  run /bin/cp "$profile" "$destination"
}

if [ "$DRY_RUN" -eq 0 ]; then
  [ -f "$CLI" ] || { echo "CLI not found: $CLI" >&2; exit 2; }
  [ -f "$HELPER" ] || { echo "helper not found: $HELPER" >&2; exit 2; }
  # N-M2/R4-M8: refuse a dev-profile CLI before creating any bundle directory.
  # The required release marker is compiled only when debug_assertions is off;
  # debug env seams are derived from the current sources, so renaming one of
  # them cannot silently disable the guard.
  source_root=$(cd "$(dirname "$0")/../.." && pwd)
  markers=$(grep -rhoE 'SYMVAULT_HK2B_[A-Z0-9_]+' "$source_root/crates" 2>/dev/null | sort -u || true)
  debug_pattern=$(printf '%s\n' "$markers" 'dp_authoritative_for_fixture' | paste -sd '|' -)
  cli_strings=$(strings "$CLI" 2>/dev/null || true)
  if ! grep -q 'SYMVAULT_RELEASE_PROFILE_GUARD_V1' <<<"$cli_strings"; then
    echo "refusing to package a CLI without the release profile marker: $CLI" >&2
    exit 2
  fi
  if grep -qE "$debug_pattern" <<<"$cli_strings"; then
    echo "refusing to package a debug CLI build: $CLI" >&2
    exit 2
  fi
  [ -f "$MAIN_PROFILE" ] || [ -z "$MAIN_PROFILE" ] || {
    echo "main profile not found: $MAIN_PROFILE" >&2; exit 2; }
  [ -f "$HELPER_PROFILE" ] || [ -z "$HELPER_PROFILE" ] || {
    echo "helper profile not found: $HELPER_PROFILE" >&2; exit 2; }
fi

run /bin/mkdir -p "$OUT/Contents/MacOS" "$OUT/Contents/Resources" \
  "$OUT/Contents/Library/LoginItems" "$OUT/Contents/Library/LaunchAgents" \
  "$HELPER_APP/Contents/MacOS" "$HELPER_APP/Contents/Resources"
run /bin/cp "$CLI" "$OUT/Contents/MacOS/symvault"
run /bin/chmod 755 "$OUT/Contents/MacOS/symvault"
run /bin/cp "$HELPER" "$HELPER_APP/Contents/MacOS/symvault-helper"
run /bin/chmod 755 "$HELPER_APP/Contents/MacOS/symvault-helper"
render_plist "$PKG/Info.plist" "$OUT/Contents/Info.plist"
render_plist "$PKG/Helper-Info.plist" "$HELPER_APP/Contents/Info.plist"
# HK2: SMAppService.agent(plistName:) loads this copy from the app bundle.
run /bin/cp "$PKG/com.symaira.symvault.helper.plist" \
  "$OUT/Contents/Library/LaunchAgents/com.symaira.symvault.helper.plist"
copy_profile "$MAIN_PROFILE" "$OUT/Contents/embedded.provisionprofile" \
  "com.symaira.symvault.provisionprofile.placeholder"
copy_profile "$HELPER_PROFILE" "$HELPER_APP/Contents/embedded.provisionprofile" \
  "com.symaira.symvault.helper.provisionprofile.placeholder"

echo "bundle: $OUT (version $VERSION, dry-run=$DRY_RUN)"
