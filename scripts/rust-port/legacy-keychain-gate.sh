#!/bin/bash
# HK2b round 5 gate 13: execute the shipped release legacy-keychain adapter
# against a disposable file keychain. The test itself creates the keychain with
# `security create-keychain`, adds a synthetic item with
# `security add-generic-password <keychain-path>` and deletes it on drop.
# It never touches the login keychain, the search list, the helper or
# ~/.symvault. Debug tests cannot execute this path: the backend is compiled
# only with debug_assertions off.
set -euo pipefail
read -r -a cargo_cmd <<< "${CARGO:-cargo}"
target=${CARGO_TARGET_DIR:?CARGO_TARGET_DIR required}
evidence=${EVIDENCE_DIR:?EVIDENCE_DIR required}
mkdir -p "$evidence"
log="$evidence/legacy-keychain-release.log"

before=$(security list-keychains -d user)
env MallocScribble=1 CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$target" \
  "${cargo_cmd[@]}" test --release -p symvault-hk --lib release_keychain -- --nocapture \
  >"$log" 2>&1
# A successful cargo exit with zero matching tests is not a replay.
grep -q 'test result: ok. 2 passed; 0 failed' "$log"
after=$(security list-keychains -d user)
if [ "$before" != "$after" ]; then
  printf 'FAIL: the disposable-keychain test changed the search list\n' >&2
  exit 1
fi
printf 'legacy-keychain gate: 200 iterations rc=0 search-list=unchanged\n'
