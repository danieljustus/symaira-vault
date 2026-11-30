#!/bin/bash
# HK2/HK5 seam: explicit register/unregister of the nested helper.
# The CLI is the bundle executable (Contents/MacOS/symvault), so it is the
# process whose main bundle contains the helper plist. `swift -e` cannot work:
# Swift resolves SMAppService.agent(plistName:) against its own main bundle,
# not against Symaira Vault.app, and the app path is not an input file.
# No registration happens unless SYMVAULT_HK_ALLOW_REGISTER=1 is set.
# The CLI enforces --confirm on register/unregister: it is a required explicit
# acknowledgement, not a decoration, and a missing flag exits 9.
set -euo pipefail
APP=""
ACTION=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --app) APP="${2:-}"; shift 2 ;;
    --register|--unregister) ACTION="${1#--}"; shift ;;
    -h|--help) echo "usage: $0 --app '/Applications/Symaira Vault.app' --register|--unregister" >&2; exit 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
[ -n "$APP" ] || { echo "--app is required" >&2; exit 2; }
[ -n "$ACTION" ] || { echo "--register or --unregister is required" >&2; exit 2; }
CLI="$APP/Contents/MacOS/symvault"
printf '%q helper %q --confirm\n' "$CLI" "$ACTION"
if [ "${SYMVAULT_HK_ALLOW_REGISTER:-0}" != "1" ]; then
  echo "DRY-RUN: registration needs explicit consent; set SYMVAULT_HK_ALLOW_REGISTER=1 in HK5" >&2
  exit 0
fi
[ -x "$CLI" ] || { echo "bundle CLI not found or not executable: $CLI" >&2; exit 2; }
exec "$CLI" helper "$ACTION" --confirm
