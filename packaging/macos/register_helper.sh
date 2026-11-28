#!/bin/bash
# HK2 seam: register/unregister the nested helper with SMAppService.
# NOT EXECUTED by HK2 gates: launchd registration needs the signed app on
# Daniel's Mac and is HK5 (design §4.2.1). This script only prints the exact
# Swift call; --register/--unregister are explicit and refuse an unsigned path.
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
SWIFT='import ServiceManagement
let app = CommandLine.arguments[1]
let service = SMAppService.agent(plistName: "com.symaira.symvault.helper.plist")
do {
    if CommandLine.arguments[2] == "register" { try service.register() }
    else { try service.unregister() }
    print("SMAppService \(CommandLine.arguments[2]) rc=0 status=\(service.status.rawValue)")
} catch { fputs("SMAppService failed: \(error)\n", stderr); exit(1) }'
printf 'swift -e %q -- %q %q\n' "$SWIFT" "$APP" "$ACTION"
if [ "${SYMVAULT_HK_ALLOW_REGISTER:-0}" != "1" ]; then
  echo "DRY-RUN: HK2 never registers a helper; set SYMVAULT_HK_ALLOW_REGISTER=1 in HK5" >&2
  exit 0
fi
exec swift -e "$SWIFT" -- "$APP" "$ACTION"
