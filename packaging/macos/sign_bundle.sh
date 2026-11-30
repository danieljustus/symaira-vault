#!/bin/bash
# HK1: sign inside-out with hardened runtime and a secure timestamp.
# Identity and profile paths are parameters only; no secret is stored here.
set -euo pipefail

usage() {
  cat >&2 <<'USAGE'
Usage: sign_bundle.sh --app APP --identity IDENTITY
                      [--profile-main PATH] [--profile-helper PATH] [--allow-adhoc] [--dry-run]
  --identity     Codesign identity string, or '-' for ad-hoc test builds
  --profile-*    Profiles to embed; required for a real (non-ad-hoc) identity
  --allow-adhoc  With identity '-': sign with the empty test entitlements
  --dry-run      Print commands only; do not write or sign
USAGE
  exit 2
}

APP=""
IDENTITY=""
MAIN_PROFILE=""
HELPER_PROFILE=""
ALLOW_ADHOC=0
DRY_RUN=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    --app) APP="${2:-}"; shift 2 ;;
    --identity) IDENTITY="${2:-}"; shift 2 ;;
    --profile-main) MAIN_PROFILE="${2:-}"; shift 2 ;;
    --profile-helper) HELPER_PROFILE="${2:-}"; shift 2 ;;
    --allow-adhoc) ALLOW_ADHOC=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage ;;
    *) printf 'unknown argument: %s\n' "$1" >&2; usage ;;
  esac
done

[ -n "$APP" ] && [ -n "$IDENTITY" ] || { echo "--app and --identity are required" >&2; usage; }
PKG="$(cd "$(dirname "$0")" && pwd)"
ENT_MAIN="$PKG/entitlements/symvault.entitlements"
ENT_HELPER="$PKG/entitlements/helper.entitlements"
if [ "$IDENTITY" = "-" ] && [ "$ALLOW_ADHOC" -eq 1 ]; then
  # Ad-hoc signatures cannot authorise restricted entitlements without a valid
  # profile; AMFI kills such a binary at exec. Test builds use empty ones.
  ENT_MAIN="$PKG/entitlements/adhoc-test.entitlements"
  ENT_HELPER="$ENT_MAIN"
fi
HELPER_APP="$APP/Contents/Library/LoginItems/Symaira Vault Helper.app"
MAIN_EXE="$APP/Contents/MacOS/symvault"
HELPER_EXE="$HELPER_APP/Contents/MacOS/symvault-helper"

if [ "$DRY_RUN" -eq 0 ]; then
  for path in "$APP/Contents/Info.plist" "$MAIN_EXE" "$HELPER_APP/Contents/Info.plist" "$HELPER_EXE"; do
    [ -f "$path" ] || { echo "bundle is incomplete: missing $path" >&2; exit 2; }
  done
  if [ "$IDENTITY" != "-" ]; then
    [ -n "$MAIN_PROFILE" ] && [ -n "$HELPER_PROFILE" ] || {
      echo "real signing requires both --profile-* paths" >&2; exit 2; }
    [ -f "$MAIN_PROFILE" ] && [ -f "$HELPER_PROFILE" ] || {
      echo "profile path not found" >&2; exit 2; }
    case "$MAIN_PROFILE$HELPER_PROFILE" in
      *placeholder*) echo "refusing placeholder provisioning profiles for real signing" >&2; exit 2 ;;
    esac
  fi
fi

run() {
  if [ "$DRY_RUN" -eq 1 ]; then
    printf '+'
    printf ' %q' "$@"
    printf '\n'
  else
    "$@"
  fi
}

if [ -n "$MAIN_PROFILE" ]; then
  run /bin/cp "$MAIN_PROFILE" "$APP/Contents/embedded.provisionprofile"
fi
if [ -n "$HELPER_PROFILE" ]; then
  run /bin/cp "$HELPER_PROFILE" "$HELPER_APP/Contents/embedded.provisionprofile"
fi

# Inside-out: helper first, then its enclosing app.
run /usr/bin/codesign --force --options runtime --timestamp -s "$IDENTITY" \
  --entitlements "$ENT_HELPER" --generate-entitlement-der "$HELPER_APP"
run /usr/bin/codesign --force --options runtime --timestamp -s "$IDENTITY" \
  --entitlements "$ENT_MAIN" --generate-entitlement-der "$APP"
run /usr/bin/codesign --verify --strict --deep --verbose=2 "$APP"

if [ "$DRY_RUN" -eq 1 ]; then
  echo "DRY-RUN: no signature was created"
  exit 0
fi

# No Gatekeeper assessment here: before notarisation spctl rejects every real
# Developer ID build ("Unnotarized Developer ID"), which under `set -e` aborted
# signing before the identifier checks and failed the release job. notarize.py
# runs spctl after stapling, where acceptance is the actual release gate.

check_identifier() {
  local target="$1" expected="$2"
  local actual
  actual=$(/usr/bin/codesign -dvvv "$target" 2>&1 | sed -n 's/^Identifier=//p' | head -1)
  if [ "$actual" != "$expected" ]; then
    printf 'identifier mismatch for %s: %s (expected %s)\n' "$target" "$actual" "$expected" >&2
    return 1
  fi
  printf 'identifier ok: %s\n' "$expected"
}
check_identifier "$MAIN_EXE" "com.symaira.symvault"
check_identifier "$HELPER_EXE" "com.symaira.symvault.helper"

echo "signature summary:"
/usr/bin/codesign -dvvv "$MAIN_EXE" 2>&1 | grep -E '^(Identifier|TeamIdentifier|flags|Timestamp)=' || true
/usr/bin/codesign -dvvv "$HELPER_EXE" 2>&1 | grep -E '^(Identifier|TeamIdentifier|flags|Timestamp)=' || true
echo "signed: $APP (identity $IDENTITY)"
