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
# R4-M8: build the debug CLI here instead of relying on a leftover from an
# earlier gate, and prove both hygiene self-test and debug-packaging refusal.
printf 'building debug CLI for the packaging guard\n'
"${cargo_cmd[@]}" build --locked -p symvault-cli --bin symvault
debug_cli="$evidence/debug-symvault-cli"
cp "$target/debug/symvault" "$debug_cli"
bash scripts/rust-port/release-hygiene-check.sh --self-test > "$evidence/hygiene-self-test.log"
bash scripts/rust-port/release-hygiene-check.sh "$stripped" "$unstripped" \
  "$evidence/release-hygiene.txt"

# A dev-profile CLI must never be embedded in a bundle (N-M2/R4-M8).
dummy_helper="$evidence/dummy-symvault-helper"
: > "$dummy_helper"
if bash packaging/macos/build_bundle.sh \
    --cli "$debug_cli" --helper "$dummy_helper" \
    --version 0.0.0-test --out "$evidence/debug-bundle-guard/Symaira Vault.app" \
    >"$evidence/debug-bundle-guard.log" 2>&1; then
  printf 'FAIL: packaging guard accepted a debug CLI\n' >&2
  exit 1
fi
grep -q 'refusing to package a debug CLI build\|refusing to package a CLI without the release profile marker' "$evidence/debug-bundle-guard.log"
# Positive control: the release CLI of this same HEAD must pass the guard.
release_probe="$evidence/guard-release-probe/Symaira Vault.app"
rm -rf "$evidence/guard-release-probe"
if ! bash packaging/macos/build_bundle.sh \
    --cli "$stripped" --helper "$dummy_helper" \
    --version 0.0.0-test --out "$release_probe" \
    >"$evidence/guard-release-probe.log" 2>&1; then
  printf 'FAIL: packaging guard refused the release CLI\n' >&2
  exit 1
fi
rm -rf "$evidence/guard-release-probe"
printf 'release-check: hygiene-self-test=0 hygiene=0 otool=0 debug-packaging-guard=0 release-packaging-control=0\n'
