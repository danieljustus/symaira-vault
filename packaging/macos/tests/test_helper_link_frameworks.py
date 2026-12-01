#!/usr/bin/env python3
"""The helper link line must name every macOS framework its Rust code needs.

`build_helper.sh` links the `symvault-hk` staticlib with clang. A staticlib does
not pass its `#[link(name = ..., kind = "framework")]` attributes on, and objc2
looks classes up at run time, so a framework missing from the clang command
links cleanly and aborts the helper the first time the class is used (HK5 run 4:
`LAContext` without LocalAuthentication, SIGABRT on the first Touch ID prompt).

Run by ``packaging/macos/tests/run-tests.sh``; with ``SYMVAULT_TEST_HELPER``
pointing at a built helper it also checks the binary's load commands.
"""

import os
import pathlib
import re
import subprocess
import unittest

PACKAGING = pathlib.Path(__file__).resolve().parents[1]
REPO = PACKAGING.parents[1]
# Crates linked into the helper staticlib that declare frameworks. ios_shim.rs
# is the iOS build of symvault-platform and never reaches the macOS helper.
SOURCES = ("crates/symvault-hk/src", "crates/symvault-platform/src")
IOS_ONLY = {"ios_shim.rs"}
LINK = re.compile(r'#\[link\(name = "([A-Za-z]+)", kind = "framework"\)\]')


def declared_frameworks():
    names = set()
    for root in SOURCES:
        for path in (REPO / root).rglob("*.rs"):
            if path.name in IOS_ONLY:
                continue
            names.update(LINK.findall(path.read_text()))
    return names


class HelperLinkFrameworkTests(unittest.TestCase):
    def test_build_helper_links_every_declared_framework(self):
        declared = declared_frameworks()
        self.assertIn("LocalAuthentication", declared)
        script = (PACKAGING / "build_helper.sh").read_text()
        linked = set(re.findall(r"-framework ([A-Za-z]+)", script))
        self.assertEqual(declared - linked, set(), "missing on the helper link line")

    def test_built_helper_loads_every_declared_framework(self):
        helper = os.environ.get("SYMVAULT_TEST_HELPER")
        if not helper:
            self.skipTest("SYMVAULT_TEST_HELPER not set (no built helper)")
        loads = subprocess.run(
            ["/usr/bin/otool", "-L", helper], check=True, capture_output=True, text=True
        ).stdout
        for name in sorted(declared_frameworks()):
            self.assertIn(f"/{name}.framework/", loads, name)


if __name__ == "__main__":
    unittest.main()
