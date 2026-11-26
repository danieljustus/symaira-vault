#!/bin/bash
# HK1: compile the minimal helper executable (HK2 replaces its body with XPC).
set -euo pipefail

usage() {
  cat >&2 <<'USAGE'
Usage: build_helper.sh --out PATH --version VERSION [--dry-run]
  --out      Destination executable (normally .../MacOS/symvault-helper)
  --version  CFBundleShortVersionString to embed
  --dry-run  Print commands only; do not compile or write
USAGE
  exit 2
}

OUT=""
VERSION=""
DRY_RUN=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    --out) OUT="${2:-}"; shift 2 ;;
    --version) VERSION="${2:-}"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage ;;
    *) printf 'unknown argument: %s\n' "$1" >&2; usage ;;
  esac
done

[ -n "$OUT" ] || { echo "--out is required" >&2; exit 2; }
[ -n "$VERSION" ] || { echo "--version is required" >&2; exit 2; }
[[ "$VERSION" =~ ^[0-9A-Za-z][0-9A-Za-z.+-]*$ ]] || {
  echo "--version must be a simple release string" >&2; exit 2;
}
PKG="$(cd "$(dirname "$0")" && pwd)"
CLANG="${CLANG:-/usr/bin/clang}"
CMD=("$CLANG" -O2 -Wall -Wextra -Werror "-DSYMVAULT_HELPER_VERSION=\"$VERSION\"" \
     "$PKG/helper/main.c" -o "$OUT")

if [ "$DRY_RUN" -eq 1 ]; then
  printf '+'
  printf ' %q' "${CMD[@]}"
  printf '\n'
  echo "DRY-RUN: no helper was compiled"
  exit 0
fi

mkdir -p "$(dirname "$OUT")"
"${CMD[@]}"
echo "helper: $OUT (version $VERSION)"
