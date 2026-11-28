#!/bin/bash
# HK2b round 4 (N-M2/N-I1): candidate-bound release hygiene receipt.
# Usage: release-hygiene-check.sh STRIPPED_CLI UNSTRIPPED_CLI RECEIPT
# The unstripped copy comes from CARGO_PROFILE_RELEASE_STRIP=none; `nm` on the
# shipped stripped binary would prove nothing. No signing, install or launch.
set -euo pipefail
stripped=$1
unstripped=$2
receipt=$3
head_sha=$(git rev-parse HEAD)
{
  printf 'head=%s\n' "$head_sha"
  printf 'stripped=%s\n' "$stripped"
  printf 'unstripped=%s\n' "$unstripped"
  printf 'sha256_stripped='; shasum -a 256 "$stripped"
  printf 'sha256_unstripped='; shasum -a 256 "$unstripped"
  printf '\n== otool -L shipped binary ==\n'
  otool -L "$stripped"
  printf '\n== nm -gj unstripped: forbidden test seams ==\n'
  nm -gj "$unstripped" | grep -E 'FakeKeychain|RecordingTransport|FixedHelperRegistration|FixedHelperStatus|MemoryLegacyBackend|NoPrompt|dp_authoritative_for_fixture|debug_hold_vault_lock|try_state_under_lock|fixture_backed_gate' || true
  printf '\n== strings shipped binary: debug env seams ==\n'
  strings "$stripped" | grep -E 'SYMVAULT_HK2B_|dp_authoritative_for_fixture' || true
  printf '\n== strings shipped binary: pre-existing TEST_KEYRING sites ==\n'
  strings "$stripped" | grep -c 'SYMVAULT_TEST_KEYRING' || true
} > "$receipt"

fail=0
for framework in ServiceManagement Security Foundation LocalAuthentication; do
  if ! otool -L "$stripped" | grep -q "$framework.framework"; then
    printf 'FAIL: %s missing from shipped binary\n' "$framework" >&2
    fail=1
  fi
done
if nm -gj "$unstripped" | grep -qE 'FakeKeychain|RecordingTransport|FixedHelperRegistration|FixedHelperStatus|MemoryLegacyBackend|NoPrompt|dp_authoritative_for_fixture|debug_hold_vault_lock|try_state_under_lock|fixture_backed_gate'; then
  printf 'FAIL: debug seam symbol in unstripped release binary\n' >&2
  fail=1
fi
if strings "$stripped" | grep -qE 'SYMVAULT_HK2B_|dp_authoritative_for_fixture'; then
  printf 'FAIL: debug env seam string in shipped binary\n' >&2
  fail=1
fi
count=$(strings "$stripped" | grep -c 'SYMVAULT_TEST_KEYRING' || true)
if [ "$count" -gt 2 ]; then
  printf 'FAIL: unexpected SYMVAULT_TEST_KEYRING sites: %s\n' "$count" >&2
  fail=1
fi
printf 'head=%s release-hygiene=%s\n' "$head_sha" "$fail"
exit "$fail"
