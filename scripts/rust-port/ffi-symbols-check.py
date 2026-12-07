#!/usr/bin/env python3
"""Release probe: the FFI staticlib exports exactly the contract list.

Design r9 §8.2 item 8 requires the exported symbol set of the built artefact to
equal a pinned list, with the removed symbols absent:

    testdata/ffi/release-symbols.txt

The ABI v2 list is

    F01-F21 minus F07, F09, F16, F17 (removed) minus F21 (test-only), plus the
    two iOS read exports F22/F23 = 18 symbols

and the check fails on a missing symbol, an extra symbol, or a symbol the design
removed. It also fails when the test-double marker string is in the archive
(design §8.2 item 4) or when any `hk-test-hooks` test seam (issue #1689) is:
the release artefact must not carry the scripted hosts or an injected legacy
store / fault hook.

Usage (from the repository root, with the workspace configured):

    python3 scripts/rust-port/ffi-symbols-check.py [--target-dir DIR]

It builds `symvault-ffi` in release with `--locked`, runs `nm` on the produced
staticlib, and exits non-zero on any missing or extra `symvault_*` global
defined symbol. Nothing is written outside the cargo target directory.
"""

from __future__ import annotations

import argparse
import os
import shlex
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CONTRACT = ROOT / "testdata" / "ffi" / "release-symbols.txt"
LIBRARY = "libsymvault_ffi.a"
MARKER = "approver-test-double-marker"

REMOVED = [
    "symvault_decrypt_with_identity",
    "symvault_decrypt_with_passphrase",
    "symvault_open_vault_with_passphrase",
    "symvault_read_entry_json",
    "symvault_ffi_selftest_panic",
]

# Issue #1689: the migration and rotation test seams are compiled only with
# `symvault-hk`'s non-default `hk-test-hooks` feature, so the release archive
# must not carry them either. Rust symbols are mangled with their identifier
# text, so the archive bytes are searched directly, exactly like MARKER below.
#
# `FakeKeychain` is deliberately not listed: it is a public type of the release
# library and only the linker removes it from a binary, so a static archive
# always contains it. `release-hygiene-check.sh` checks the same name in the
# shipped, linked binary, where dead-code elimination applies.
SEAMS = (
    "FakeLegacyKeychain",
    "with_fault",
    "with_legacy_keychain",
    "debug_hold_vault_lock",
)


def contract() -> list[str]:
    return [
        line.strip()
        for line in CONTRACT.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]


def build(target_dir: Path | None) -> Path:
    env = dict(os.environ)
    if target_dir is not None:
        env["CARGO_TARGET_DIR"] = str(target_dir)
    # `CARGO` may name a wrapper: "dev-external cargo" in this repository's
    # local gate, plain `cargo` elsewhere.
    command = shlex.split(os.environ.get("CARGO", "cargo")) + [
        "build",
        "--release",
        "--locked",
        "-p",
        "symvault-ffi",
    ]
    print("+ " + " ".join(command), flush=True)
    subprocess.run(command, cwd=ROOT, env=env, check=True)
    directory = Path(env.get("CARGO_TARGET_DIR", ROOT / "target")) / "release"
    library = directory / LIBRARY
    if not library.is_file():
        raise SystemExit(f"missing staticlib: {library}")
    return library


def symbol_tool() -> str:
    """The `nm` that can read this toolchain's objects.

    The platform `nm` rejects LLVM object files newer than its own reader
    ("Unknown attribute kind"), so the toolchain's own `llvm-nm` is preferred;
    plain `nm` is the fallback on hosts whose reader is new enough.
    """
    rustc = os.environ.get("RUSTC", "rustc")
    try:
        sysroot = subprocess.run(
            [rustc, "--print", "sysroot"], capture_output=True, text=True, check=True
        ).stdout.strip()
        host = ""
        for line in subprocess.run(
            [rustc, "-vV"], capture_output=True, text=True, check=True
        ).stdout.splitlines():
            if line.startswith("host: "):
                host = line.removeprefix("host: ").strip()
        candidate = Path(sysroot) / "lib" / "rustlib" / host / "bin" / "llvm-nm"
        if candidate.is_file():
            return str(candidate)
    except (OSError, subprocess.CalledProcessError):
        pass
    override = os.environ.get("NM")
    return override or "nm"


def defined_symbols(library: Path) -> set[str]:
    # `nm -g` on both linkers; the type column says defined (T/D/S/B/R/…) or
    # undefined (U), so the filter does not depend on `--defined-only`, which
    # macOS nm does not have. macOS prefixes C names with `_`.
    tool = symbol_tool()
    result = subprocess.run(
        [tool, "-g", str(library)], capture_output=True, text=True
    )
    if not (result.stdout or result.stderr):
        raise SystemExit(f"{tool} produced no output for {library}")
    defined = set("TtDdBbSsRrGgCcWwVv")
    symbols: set[str] = set()
    for line in result.stdout.splitlines():
        parts = line.split()
        if len(parts) < 2 or parts[-2] not in defined:
            continue
        name = parts[-1]
        if name.startswith("_symvault_"):
            symbols.add(name[1:])
        elif name.startswith("symvault_"):
            symbols.add(name)
    return symbols


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-dir", type=Path, default=None)
    parser.add_argument(
        "--no-build",
        action="store_true",
        help="check an already built staticlib in <target-dir>/release",
    )
    args = parser.parse_args()

    library = (
        Path(args.target_dir or os.environ.get("CARGO_TARGET_DIR", ROOT / "target"))
        / "release"
        / LIBRARY
    )
    if not args.no_build:
        library = build(args.target_dir)

    expected = set(contract())
    found = defined_symbols(library)

    missing = sorted(expected - found)
    extra = sorted(found - expected)
    returned = sorted(symbol for symbol in REMOVED if symbol in found)
    archive = library.read_bytes()
    marker = MARKER.encode() in archive
    leaked = [seam for seam in SEAMS if seam.encode() in archive]

    print(f"staticlib: {library}")
    print(f"nm:        {symbol_tool()}")
    print(f"contract:  {len(expected)} symbols ({CONTRACT.relative_to(ROOT)})")
    print(f"found:     {len(found)} symvault_* globals")
    for symbol in sorted(expected & found):
        print(f"  ok        {symbol}")
    for symbol in missing:
        print(f"  MISSING   {symbol}")
    for symbol in extra:
        print(f"  EXTRA     {symbol}")
    for symbol in returned:
        print(f"  RETURNED  {symbol} (must not be exported)")
    for seam in leaked:
        print(f"  SEAM      {seam} (must not be in a release archive)")
    print(f"  marker    {MARKER}: {'PRESENT' if marker else 'absent'}")
    print(f"  seams     {len(SEAMS) - len(leaked)}/{len(SEAMS)} absent")

    if missing or extra or returned or marker or leaked:
        print("FAIL: the exported symbol set differs from the release contract")
        return 1
    print("PASS: exported symbol set equals the release contract")
    return 0


if __name__ == "__main__":
    sys.exit(main())
