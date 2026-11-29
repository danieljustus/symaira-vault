#!/usr/bin/env bash
# FFI-001: package crates/symvault-ffi as SymvaultFFI.xcframework.
#
# Builds libsymvault_ffi.a with the `ffi` Cargo profile (release + panic=unwind,
# see ADR 0031) for three slices
#
#   aarch64-apple-darwin     macOS arm64
#   aarch64-apple-ios        iOS device arm64
#   aarch64-apple-ios-sim    iOS Simulator arm64
#
# and joins them with `xcodebuild -create-xcframework`, each slice carrying the
# C header and a `CSymvaultFFI` module map (so `import CSymvaultFFI` in the Swift
# wrapper resolves against the framework).
#
# Everything lands below $CARGO_TARGET_DIR (default: <repo>/target, which is
# git-ignored); nothing is written into the tracked tree. Override the output
# directory with SYMVAULT_XCFRAMEWORK_OUT. Tool launchers are overridable:
#   CARGO="dev-external cargo" scripts/rust-port/build-ffi-xcframework.sh
# xcodebuild is deliberately not wrapped (XCFRAMEWORK_XCODEBUILD, default
# `xcodebuild`): dev-external appends -derivedDataPath, which
# `xcodebuild -create-xcframework` rejects (it only joins prebuilt libraries).
#
# Prints one `SIZE` line per slice and a `TOTAL` line (bytes), for ADR 0031.
#
# Two things are checked rather than assumed:
#   * the three Rust targets must be installed (`rustup target add …`); a host
#     without them exits 3 before a single object is compiled, so a missing
#     toolchain can never be mistaken for a broken build. The release-symbol
#     check of design §8.2 item 10 is then run on both iOS slices.
#   * each slice's exported `symvault_*` set must equal
#     testdata/ffi/release-symbols.txt exactly (18 symbols, ABI v2). The value
#     of `symvault_ffi_abi_version()` is bound at runtime by the app's probe
#     (T-I9) and is not readable from a static archive.
set -euo pipefail

if [ "$(uname -s)" != "Darwin" ]; then
  echo "build-ffi-xcframework: needs macOS (xcodebuild -create-xcframework); host: $(uname -s)" >&2
  exit 2
fi

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$repo_root"

triples=(aarch64-apple-darwin aarch64-apple-ios aarch64-apple-ios-sim)

# 0. Preflight: every slice target must be installed. Reported as a separate
#    exit status so "no iOS toolchain on this host" is not confused with a
#    compile error.
if command -v rustup >/dev/null 2>&1; then
  installed="$(rustup target list --installed 2>/dev/null || true)"
  missing=()
  for triple in "${triples[@]}"; do
    if ! printf '%s\n' "$installed" | grep -qx "$triple"; then
      missing+=("$triple")
    fi
  done
  if [ "${#missing[@]}" -gt 0 ]; then
    echo "build-ffi-xcframework: missing Rust target(s): ${missing[*]}" >&2
    echo "  install with: rustup target add ${missing[*]}" >&2
    echo "  (no slice was built; the XCFramework was not produced)" >&2
    exit 3
  fi
else
  echo "build-ffi-xcframework: rustup not found; cannot verify the slice targets" >&2
  exit 3
fi

cargo_cmd="${CARGO:-cargo}"
xcodebuild_cmd="${XCFRAMEWORK_XCODEBUILD:-xcodebuild}"
target_dir="${CARGO_TARGET_DIR:-target}"
case "$target_dir" in /*) ;; *) target_dir="$repo_root/$target_dir" ;; esac
out_dir="${SYMVAULT_XCFRAMEWORK_OUT:-$target_dir/xcframework}"
case "$out_dir" in /*) ;; *) out_dir="$repo_root/$out_dir" ;; esac

# Never write into the checkout except the git-ignored default target/.
case "$out_dir/" in
  "$repo_root/target/"*) ;;
  "$repo_root/"*)
    echo "build-ffi-xcframework: refusing to write inside the repository: $out_dir" >&2
    exit 2
    ;;
esac

header_src="crates/symvault-ffi/swift/Sources/CSymvaultFFI/include/symvault_ffi.h"
[ -f "$header_src" ] || { echo "missing header: $header_src" >&2; exit 2; }

framework="$out_dir/SymvaultFFI.xcframework"
headers="$out_dir/headers"
slices="$out_dir/slices"

# 1. one staticlib per slice (ffi profile; the pinned toolchain must have the
#    targets: `rustup target add aarch64-apple-ios aarch64-apple-ios-sim`).
for triple in "${triples[@]}"; do
  echo "== build $triple"
  # shellcheck disable=SC2086
  CARGO_TARGET_DIR="$target_dir" $cargo_cmd build -p symvault-ffi --profile ffi --locked --target "$triple"
done

# 2. header dir shared by all slices.
rm -rf "$out_dir/headers" "$slices" "$framework"
mkdir -p "$headers" "$slices"
cp "$header_src" "$headers/symvault_ffi.h"
cat > "$headers/module.modulemap" <<'EOF'
module CSymvaultFFI {
    header "symvault_ffi.h"
    export *
}
EOF

# 3. XCFramework.
args=()
for triple in "${triples[@]}"; do
  lib="$target_dir/$triple/ffi/libsymvault_ffi.a"
  [ -s "$lib" ] || { echo "missing staticlib: $lib" >&2; exit 1; }
  mkdir -p "$slices/$triple"
  cp "$lib" "$slices/$triple/libsymvault_ffi.a"
  args+=(-library "$slices/$triple/libsymvault_ffi.a" -headers "$headers")
done
echo "== create $framework"
# shellcheck disable=SC2086
$xcodebuild_cmd -create-xcframework "${args[@]}" -output "$framework"

# 4. verify three slices and report sizes.
plist="$framework/Info.plist"
count="$(/usr/libexec/PlistBuddy -c 'Print :AvailableLibraries' "$plist" | grep -c 'LibraryIdentifier')"
if [ "$count" != "3" ]; then
  echo "expected 3 slices in $plist, found $count" >&2
  exit 1
fi

total=0
echo "== slices ($plist)"
for dir in "$framework"/*/; do
  id="$(basename "$dir")"
  lib="$dir/libsymvault_ffi.a"
  [ -f "$lib" ] || { echo "slice $id has no libsymvault_ffi.a" >&2; exit 1; }
  [ -f "$dir/Headers/symvault_ffi.h" ] || { echo "slice $id has no header" >&2; exit 1; }
  size="$(stat -f %z "$lib")"
  total=$((total + size))
  printf 'SIZE %-28s %12d bytes\n' "$id" "$size"
done
printf 'TOTAL %-27s %12d bytes (sum of the %s libsymvault_ffi.a slices)\n' SymvaultFFI.xcframework "$total" "$count"
du -sk "$framework" | awk '{ printf "DISK  SymvaultFFI.xcframework        %12d KiB on disk (du -sk)\n", $1 }'

# 4b. Release-symbol check per iOS slice (design §8.2 item 10): the exported
#     `symvault_*` set equals the contract, and no removed export and no
#     test-double marker string is present.
contract="$repo_root/testdata/ffi/release-symbols.txt"
[ -f "$contract" ] || { echo "missing contract: $contract" >&2; exit 2; }
host_triple="$(rustc -vV | awk '/^host: / { print $2 }')"
nm_cmd="$(rustc --print sysroot)/lib/rustlib/$host_triple/bin/llvm-nm"
[ -x "$nm_cmd" ] || nm_cmd="nm"

symbol_check_failed=0
check_slice_symbols() { # <slice id> <library>
  local id="$1" lib="$2" found expected
  found="$("$nm_cmd" -g "$lib" | awk '$2 ~ /^[TtDdBbSsRrGgCcWwVv]$/ { print $3 }' \
    | sed 's/^_//' | grep -E '^symvault_' | sort -u || true)"
  expected="$(grep -v '^[[:space:]]*#' "$contract" | sed '/^[[:space:]]*$/d' | sort -u)"
  if [ "$found" != "$expected" ]; then
    echo "SYMBOLS FAIL $id: exported set differs from $(basename "$contract")" >&2
    diff <(printf '%s\n' "$expected") <(printf '%s\n' "$found") >&2 || true
    symbol_check_failed=1
    return 0
  fi
  local forbidden
  for forbidden in symvault_decrypt_with_identity symvault_decrypt_with_passphrase \
    symvault_open_vault_with_passphrase symvault_read_entry_json symvault_ffi_selftest_panic; do
    if printf '%s\n' "$found" | grep -qx "$forbidden"; then
      echo "SYMBOLS FAIL $id: forbidden export $forbidden is present" >&2
      symbol_check_failed=1
    fi
  done
  if strings -a "$lib" | grep -q 'approver-test-double-marker'; then
    echo "SYMBOLS FAIL $id: the test-double marker string is in the slice" >&2
    symbol_check_failed=1
  fi
  printf 'SYMBOLS %-27s %3d exports match ABI v2, no forbidden symbol\n' \
    "$id" "$(printf '%s\n' "$found" | wc -l | tr -d ' ')"
}

check_slice_symbols ios-arm64 "$framework/ios-arm64/libsymvault_ffi.a"
check_slice_symbols ios-arm64-simulator "$framework/ios-arm64-simulator/libsymvault_ffi.a"
if [ "$symbol_check_failed" != 0 ]; then
  echo "build-ffi-xcframework: the shipped slice symbol set violates design §8.2 item 10" >&2
  exit 1
fi

# 5. What an app actually pays: the .a above is a build input carrying every
#    object of the dependency tree. Link a stub executable that keeps all
#    exported symbols (-u) with -dead_strip per slice and report its size (the
#    stub itself is a few KiB).
#
#    This link is also the link-contract check (review A3): the archive carries C
#    symbols, not the Rust `#[link(kind = "framework")]` attributes, so every
#    framework the presence stack references is named here exactly as a consumer
#    must name it. Creating the XCFramework is not link verification; this step
#    is.
linkdir="$out_dir/linksize"
rm -rf "$linkdir"
mkdir -p "$linkdir"
# `main` reaches F23 by address, so the linker really resolves the export the
# presence path lives behind, not only the ABI-version constant.
cat > "$linkdir/main.c" <<'EOF'
#include "symvault_ffi.h"
#include <TargetConditionals.h>
#include <objc/runtime.h>
int main(void) {
    int32_t (*read_value)(const uint8_t *, size_t, const uint8_t *, size_t,
                          const uint8_t *, size_t, const uint8_t *, size_t,
                          const uint8_t *, size_t, SvBuf *, SvBuf *) =
        symvault_read_value_json;
    if (read_value == 0) return 1;
    /* R4-I2: a static archive does not carry Rust framework link attributes.
       Resolve the class the release init_vault bootstrap needs at run time. */
#if TARGET_OS_OSX
    if (objc_getClass("SMAppService") == NULL) return 3;
#endif
    return symvault_ffi_abi_version() == 2 ? 0 : 4;
}
EOF
keep=()
while IFS= read -r sym; do keep+=("-Wl,-u,_$sym"); done \
  < <(grep -oE 'symvault_[a-z0-9_]+\(' "$header_src" | tr -d '(' | sort -u)
link_slice() { # <slice id> <target triple> <sdk> <framework...>
  local id="$1" tgt="$2" sdk="$3"
  shift 3
  local exe frameworks=()
  local name
  for name in "$@"; do frameworks+=(-framework "$name"); done
  exe="$linkdir/link-$id"
  xcrun clang -O2 -I "$headers" -target "$tgt" -isysroot "$(xcrun --sdk "$sdk" --show-sdk-path)" \
    "$linkdir/main.c" "$framework/$id/libsymvault_ffi.a" -liconv -lobjc "${frameworks[@]}" \
    -Wl,-dead_strip "${keep[@]}" -o "$exe"
  printf 'LINKED %-27s %12d bytes (%s, %d exports kept, -dead_strip, %d frameworks; %s)\n' \
    "$id" "$(stat -f %z "$exe")" "$tgt" "${#keep[@]}" "$#" \
    "$(xcrun vtool -show-build "$exe" | awk '/platform/ { print $2 }')"
}
# The framework set each platform actually needs: every one of them is
# referenced by `symvault-platform`'s presence code. UIKit is iOS-only.
link_slice macos-arm64 arm64-apple-macos13 macosx \
  Security CoreFoundation Foundation LocalAuthentication ServiceManagement
# The macOS smoke binary is executable on this host: run it, so a missing
# ServiceManagement load command is a build failure rather than a note.
"$linkdir/link-macos-arm64"
echo "LINKED macos-arm64 runtime probe: SMAppService resolved"
link_slice ios-arm64 arm64-apple-ios16.0 iphoneos \
  Security CoreFoundation Foundation LocalAuthentication UIKit
link_slice ios-arm64-simulator arm64-apple-ios16.0-simulator iphonesimulator \
  Security CoreFoundation Foundation LocalAuthentication UIKit
echo "xcframework: $framework"
