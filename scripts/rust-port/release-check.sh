#!/bin/bash
# HK2b round 4 gate 12: build both release variants at the current HEAD and
# run the candidate-bound hygiene, framework-link and packaging guards.
# Usage: EVIDENCE_DIR=... CARGO_TARGET_DIR=... bash scripts/rust-port/release-check.sh
set -euo pipefail
read -r -a cargo_cmd <<< "${CARGO:-cargo}"
target=${CARGO_TARGET_DIR:?CARGO_TARGET_DIR required}
evidence=${EVIDENCE_DIR:?EVIDENCE_DIR required}
mkdir -p "$evidence"
unstripped="$evidence/release-unstripped-symvault"
stripped="$target/release/symvault"

printf 'building unstripped release copy\n'
CARGO_PROFILE_RELEASE_STRIP=none "${cargo_cmd[@]}" build --locked --release -p symvault-cli --bin symvault
cp "$stripped" "$unstripped"
printf 'building shipped stripped release binary\n'
"${cargo_cmd[@]}" build --locked --release -p symvault-cli --bin symvault

bash scripts/rust-port/release-hygiene-check.sh "$stripped" "$unstripped" \
  "$evidence/release-hygiene.txt"

# A dev-profile CLI must never be embedded in a bundle (N-M2).
dummy_helper="$evidence/dummy-symvault-helper"
: > "$dummy_helper"
if bash packaging/macos/build_bundle.sh \
    --cli "$target/debug/symvault" --helper "$dummy_helper" \
    --version 0.0.0-test --out "$evidence/debug-bundle-guard/Symaira Vault.app" \
    >"$evidence/debug-bundle-guard.log" 2>&1; then
  printf 'FAIL: packaging guard accepted a debug CLI\n' >&2
  exit 1
fi
grep -q 'refusing to package a debug CLI build' "$evidence/debug-bundle-guard.log"
printf 'release-check: hygiene=0 otool=0 debug-packaging-guard=0\n'
