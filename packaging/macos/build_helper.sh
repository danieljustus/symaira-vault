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
# HK2: the helper's transport is Objective-C/XPC; all protocol, session and
# keychain decisions live in the Rust staticlib. The gate hands the warm Cargo
# target dir through CARGO_TARGET_DIR; no second target directory is created.
read -r -a CARGO_CMD <<< "${CARGO:-cargo}"
RUST_LIB="${SYMVAULT_HK_STATICLIB:-}"
if [ -z "$RUST_LIB" ] && [ "$DRY_RUN" -eq 0 ]; then
  : "${CARGO_TARGET_DIR:?HK2 helper build needs CARGO_TARGET_DIR or SYMVAULT_HK_STATICLIB}"
  "${CARGO_CMD[@]}" build --release --locked -p symvault-hk --lib
  RUST_LIB="$CARGO_TARGET_DIR/release/libsymvault_hk.a"
fi
CMD=("$CLANG" -O2 -Wall -Wextra -Werror -fblocks \
     "-DSYMVAULT_HELPER_VERSION=\"$VERSION\"" \
     "$PKG/helper/main.c" "$PKG/helper/xpc_service.m")
if [ -n "$RUST_LIB" ]; then
  CMD+=("$RUST_LIB")
fi
# A Rust staticlib does not carry its #[link(kind = "framework")] attributes to
# this clang link, and objc2 resolves classes such as LAContext at run time, so
# a missing framework links cleanly and then aborts the helper on the first
# Touch ID prompt (HK5 run 4). Every macOS framework named in symvault-hk and
# symvault-platform belongs here; test_helper_link_frameworks.py enforces it.
CMD+=(-framework Foundation -framework AppKit -framework Security \
      -framework LocalAuthentication -framework ServiceManagement -o "$OUT")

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
