#!/bin/bash
# HK2b round 6 (R5-I1): candidate-bound release hygiene receipt.
# Usage: release-hygiene-check.sh STRIPPED_CLI UNSTRIPPED_CLI RECEIPT
#        release-hygiene-check.sh --self-test
# The unstripped copy comes from CARGO_PROFILE_RELEASE_STRIP=none; `nm` on the
# shipped stripped binary would prove nothing. No signing, install or launch.
#
# R4-I3: under `set -o pipefail`, `producer | grep -q` can report failure even
# when the marker exists (grep closes the pipe, the producer dies of SIGPIPE).
# Every check below greps a captured variable with a here-string, never a pipe.
# `--self-test` feeds known-bad captures through the SAME function and requires
# each planted marker to be refused, including real `nm -j` output of a tiny
# compiled binary that actually contains a forbidden symbol (R5-I1).
set -euo pipefail

# `NoPrompt` is deliberately NOT forbidden: it is the production fail-closed
# default prompt of `MigrationEngine::new` and is present in the shipped
# release CLI. `nm -j` (all symbols, not just external ones) is required because
# Rust test-only types usually compile as local symbols in an executable.
#
# Issue #1646/#1689: `debug_hold_vault_lock`, `with_fault_hook`,
# `MigrationEngine::with_fault`, `MigrationEngine::with_legacy_keychain` and
# `FakeLegacyKeychain` (plus the `try_state_under_lock` re-export) are compiled
# only under the non-default `hk-test-hooks` feature, and `symvault-hk`'s
# `lib.rs` refuses a release build that enables it via `compile_error!`. This
# capture is the release-side probe: the shipped CLI links `symvault-hk` without
# that feature, so any of these names here means a release artefact grew a
# crash-injection or test-double seam. `with_fault` also matches the older
# `with_fault_hook` spelling; both stay listed so the intent is readable.
symbol_pattern='FakeKeychain|FakeLegacyKeychain|RecordingTransport|FixedHelperRegistration|FixedHelperStatus|MemoryLegacyBackend|dp_authoritative_for_fixture|debug_hold_vault_lock|with_fault_hook|with_fault|with_legacy_keychain|try_state_under_lock|fixture_backed_gate'
positive_symbol='MacOsPresencePrompt'
env_pattern='SYMVAULT_HK2B_|dp_authoritative_for_fixture'
frameworks_required=(ServiceManagement Security Foundation LocalAuthentication)

capture_symbols() { nm -j "$1" 2>/dev/null || true; }

# check_captures <nm -j text> <strings text> <otool -L text>
# Prints FAIL lines for every broken invariant; returns 1 if any fired.
check_captures() {
  local symbols=$1 strings_text=$2 linked=$3
  local bad=0 count framework
  if [ -z "$symbols" ] || [ -z "$strings_text" ] || [ -z "$linked" ]; then
    printf 'FAIL: empty capture (nm/strings/otool failed or found nothing)\n' >&2
    bad=1
  fi
  # The positive control must live in the SAME capture as the negative check;
  # an unsupported `nm -j` or a wrong binary cannot masquerade as a clean run.
  if ! grep -qF "$positive_symbol" <<<"$symbols"; then
    printf 'FAIL: positive control symbol %s missing from nm -j capture\n' "$positive_symbol" >&2
    bad=1
  fi
  if grep -qE "$symbol_pattern" <<<"$symbols"; then
    printf 'FAIL: debug seam symbol in unstripped release binary\n' >&2
    bad=1
  fi
  if grep -qE "$env_pattern" <<<"$strings_text"; then
    printf 'FAIL: debug env seam string in shipped binary\n' >&2
    bad=1
  fi
  count=$(grep -c 'SYMVAULT_TEST_KEYRING' <<<"$strings_text" || true)
  if [ "$count" -gt 2 ]; then
    printf 'FAIL: unexpected SYMVAULT_TEST_KEYRING sites: %s\n' "$count" >&2
    bad=1
  fi
  for framework in "${frameworks_required[@]}"; do
    if ! grep -q "$framework.framework" <<<"$linked"; then
      printf 'FAIL: %s missing from shipped binary\n' "$framework" >&2
      bad=1
    fi
  done
  return "$bad"
}

if [ "${1:-}" = "--self-test" ]; then
  clean_symbols='MacOsPresencePrompt
_symvault_init_vault'
  clean_strings='SYMVAULT_TEST_KEYRING
SYMVAULT_TEST_KEYRING'
  clean_linked=$(printf '%s.framework\n' "${frameworks_required[@]}")
  if ! check_captures "$clean_symbols" "$clean_strings" "$clean_linked"; then
    printf 'FAIL: hygiene self-test clean sample was refused\n' >&2
    exit 1
  fi
  planted=0
  for bad in FakeKeychain FakeLegacyKeychain MemoryLegacyBackend fixture_backed_gate with_fault_hook with_fault with_legacy_keychain; do
    if check_captures "$clean_symbols
$bad" "$clean_strings" "$clean_linked" 2>/dev/null; then
      printf 'FAIL: planted symbol marker was accepted: %s\n' "$bad" >&2
      exit 1
    fi
    planted=$((planted + 1))
  done
  for bad in \
    'SYMVAULT_HK2B_TEST_BACKEND' \
    'dp_authoritative_for_fixture' \
    'SYMVAULT_TEST_KEYRING
SYMVAULT_TEST_KEYRING
SYMVAULT_TEST_KEYRING'; do
    if check_captures "$clean_symbols" "$bad" "$clean_linked" 2>/dev/null; then
      printf 'FAIL: planted string marker was accepted: %s\n' "$bad" >&2
      exit 1
    fi
    planted=$((planted + 1))
  done
  if check_captures "$clean_symbols" "$clean_strings" \
    'Security.framework Foundation.framework LocalAuthentication.framework' 2>/dev/null; then
    printf 'FAIL: missing ServiceManagement was accepted\n' >&2
    exit 1
  fi
  planted=$((planted + 1))
  if check_captures '' "$clean_strings" "$clean_linked" 2>/dev/null \
      || check_captures "$clean_symbols" '' "$clean_linked" 2>/dev/null \
      || check_captures "$clean_symbols" "$clean_strings" '' 2>/dev/null; then
    printf 'FAIL: an empty capture was accepted\n' >&2
    exit 1
  fi
  planted=$((planted + 3))
  # R5-I1: a hand-written string is not proof that the capture path sees real
  # nm output. Compile a tiny unstripped binary exporting both the positive
  # control and a forbidden name, then feed its REAL `nm -j` output to the same
  # function. A clean sibling binary must still be accepted.
  # R6-M5: a runner service may not export TMPDIR. Use the platform scratch
  # directory in that case; an explicit TMPDIR still wins.
  probe_dir=$(mktemp -d "${TMPDIR:-/tmp}/hk2b-hygiene.XXXXXX")
  trap 'rm -rf "$probe_dir"' EXIT
  cat >"$probe_dir/bad.c" <<'EOF'
void MacOsPresencePrompt(void) {}
void FakeKeychain(void) {}
int main(void) { return 0; }
EOF
  cat >"$probe_dir/good.c" <<'EOF'
void MacOsPresencePrompt(void) {}
int main(void) { return 0; }
EOF
  xcrun clang -O0 "$probe_dir/bad.c" -o "$probe_dir/bad" >/dev/null 2>&1
  xcrun clang -O0 "$probe_dir/good.c" -o "$probe_dir/good" >/dev/null 2>&1
  bad_symbols=$(capture_symbols "$probe_dir/bad")
  good_symbols=$(capture_symbols "$probe_dir/good")
  if ! grep -qF "$positive_symbol" <<<"$bad_symbols" \
      || ! grep -qF 'FakeKeychain' <<<"$bad_symbols" \
      || ! grep -qF "$positive_symbol" <<<"$good_symbols" \
      || grep -qF 'FakeKeychain' <<<"$good_symbols"; then
    printf 'FAIL: real nm -j probe did not produce the planted symbols\n' >&2
    exit 1
  fi
  if check_captures "$bad_symbols" "$clean_strings" "$clean_linked" 2>/dev/null; then
    printf 'FAIL: real nm -j output with a forbidden symbol was accepted\n' >&2
    exit 1
  fi
  planted=$((planted + 1))
  if ! check_captures "$good_symbols" "$clean_strings" "$clean_linked"; then
    printf 'FAIL: real nm -j clean output was refused\n' >&2
    exit 1
  fi
  printf 'hygiene self-test: clean=0 planted-refusals=%d real-nm-probe=1\n' "$planted"
  exit 0
fi

stripped=$1
unstripped=$2
receipt=$3
head_sha=$(git rev-parse HEAD)
# Same command in the receipt and in the check: `capture_symbols` is the only
# place `nm` is invoked (R5-I1).
symbols=$(capture_symbols "$unstripped")
strings_text=$(strings "$stripped" 2>/dev/null || true)
linked=$(otool -L "$stripped" 2>/dev/null || true)
{
  printf 'head=%s\n' "$head_sha"
  printf 'stripped=%s\n' "$stripped"
  printf 'unstripped=%s\n' "$unstripped"
  printf 'sha256_stripped='; shasum -a 256 "$stripped"
  printf 'sha256_unstripped='; shasum -a 256 "$unstripped"
  printf '\n== otool -L shipped binary ==\n'
  otool -L "$stripped"
  printf '\n== nm -j unstripped: symbol count ==\n'
  grep -c . <<<"$symbols" || true
  printf '\n== nm -j unstripped: forbidden test seams (must be empty) ==\n'
  grep -E "$symbol_pattern" <<<"$symbols" || true
  printf '\n== nm -j unstripped: positive control %s ==\n' "$positive_symbol"
  grep -F "$positive_symbol" <<<"$symbols" || true
  printf '\n== strings shipped binary: debug env seams ==\n'
  strings "$stripped" | grep -E "$env_pattern" || true
  printf '\n== strings shipped binary: pre-existing TEST_KEYRING sites ==\n'
  strings "$stripped" | grep -c 'SYMVAULT_TEST_KEYRING' || true
} > "$receipt"

# Full command substitutions: no producer/grep pipe, so SIGPIPE cannot mask a
# leaked seam. Failures are reported by the same function the self-test uses.
check_captures "$symbols" "$strings_text" "$linked"
printf 'head=%s release-hygiene=0 nm-command=nm-j\n' "$head_sha"
