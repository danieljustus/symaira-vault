#!/bin/bash
# HK2b round 5 gate 14: FFI macOS framework-link evidence.
#
# A static library does not carry Rust `#[link(kind = "framework")]`
# attributes, so ServiceManagement must be present in BOTH the XCFramework
# link list and the SwiftPM linker settings. The runtime probe is compiled with
# the same framework set and resolves SMAppService through objc_getClass; it
# does not build, install or register a helper and touches no keychain.
set -euo pipefail
repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
evidence=${EVIDENCE_DIR:?EVIDENCE_DIR required}
mkdir -p "$evidence"
log="$evidence/ffi-link-gate.log"
: > "$log"

check_source() { # <file> <grep pattern> <human label>
  local file=$1 pattern=$2 label=$3 found
  found=$(grep -A1 -F -e "$pattern" "$repo_root/$file" 2>/dev/null || true)
  if ! grep -q 'ServiceManagement' <<<"$found"; then
    printf 'FAIL: %s does not link ServiceManagement\n' "$label" >&2
    exit 1
  fi
  printf 'static: %s links ServiceManagement\n' "$label" >> "$log"
}
check_source scripts/rust-port/build-ffi-xcframework.sh 'link_slice macos-arm64' 'XCFramework macOS slice'
check_source crates/symvault-ffi/swift/Package.swift 'linkedFramework("ServiceManagement"' 'SwiftPM linkerSettings'

probe_dir="$evidence/ffi-link-probe"
rm -rf "$probe_dir"
mkdir -p "$probe_dir"
cat > "$probe_dir/probe.c" <<'EOF'
#include <objc/runtime.h>
#include <stdio.h>
int main(void) {
    if (objc_getClass("SMAppService") == NULL) {
        fprintf(stderr, "SMAppService did not resolve\n");
        return 3;
    }
    return 0;
}
EOF
sdk=$(xcrun --sdk macosx --show-sdk-path)
xcrun clang -O2 -target arm64-apple-macos13 -isysroot "$sdk" \
  -framework Foundation -framework ServiceManagement -lobjc \
  "$probe_dir/probe.c" -o "$probe_dir/probe" >> "$log" 2>&1
otool -L "$probe_dir/probe" >> "$log"
"$probe_dir/probe"
rm -rf "$probe_dir"
printf 'runtime: SMAppService resolved with ServiceManagement in load commands\n' >> "$log"
cat "$log"
