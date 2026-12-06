#!/usr/bin/env bash
# #1676: the client package ships its own copy of the reviewed Swift wrapper.
#
# SwiftPM refuses a target whose sources live outside the package root, and a
# tracked symlink is an unsafe checkout path for the CoreKit consumer verifier,
# so client/Sources/SymvaultFFI is a real directory. The canonical, reviewed
# wrapper stays in crates/symvault-ffi/swift/Sources/SymvaultFFI (the FFI
# package builds it and its tests run against it); the client copy must stay
# byte-identical. This gate fails on drift, on a missing or extra file, and on
# a symlink reappearing in either location.
#
# Run `make ffi-wrapper-sync` to refresh the client copy from the crate.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
canonical="$repo_root/crates/symvault-ffi/swift/Sources/SymvaultFFI"
copy="$repo_root/client/Sources/SymvaultFFI"
status=0

fail() { echo "ffi-wrapper-drift: $*" >&2; status=1; }

for dir in "$canonical" "$copy"; do
  [ -d "$dir" ] || fail "missing directory ${dir#"$repo_root"/}"
done
[ "$status" -eq 0 ] || exit 1

while IFS= read -r link; do
  fail "symlink ${link#"$repo_root"/} (the checkout must contain the wrapper as real files)"
done < <(find "$canonical" "$copy" -type l)

canonical_files="$(cd "$canonical" && find . -type f | LC_ALL=C sort)"
copy_files="$(cd "$copy" && find . -type f | LC_ALL=C sort)"
if [ "$canonical_files" != "$copy_files" ]; then
  echo "ffi-wrapper-drift: the two directories hold different files" >&2
  diff <(printf '%s\n' "$canonical_files") <(printf '%s\n' "$copy_files") >&2 || true
  status=1
fi

while IFS= read -r rel; do
  [ -n "$rel" ] || continue
  rel="${rel#./}"
  [ -f "$copy/$rel" ] || continue
  cmp -s "$canonical/$rel" "$copy/$rel" || fail "client/Sources/SymvaultFFI/$rel differs from crates/symvault-ffi/swift/Sources/SymvaultFFI/$rel; run \`make ffi-wrapper-sync\` after editing the crate copy"
done <<<"$canonical_files"

if [ "$status" -ne 0 ]; then
  echo "ffi-wrapper-drift: client/Sources/SymvaultFFI must byte-match crates/symvault-ffi/swift/Sources/SymvaultFFI" >&2
  exit 1
fi

count="$(printf '%s\n' "$canonical_files" | wc -l | tr -d ' ')"
echo "ffi-wrapper-drift: client/Sources/SymvaultFFI matches the crate copy (${count} file(s))"
