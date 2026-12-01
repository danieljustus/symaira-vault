#!/usr/bin/env python3
"""Issue #1639: the helper LaunchAgent must point inside its own bundle.

Run by ``packaging/macos/tests/run-tests.sh`` with ``SYMVAULT_TEST_BUNDLE``
pointing at a bundle assembled by ``build_bundle.sh``. Without that variable the
test uses a fixture with the same layout. ``SYMVAULT_TEST_PLIST`` can select a
candidate plist so the regression can be replayed against the old committed
content. No signing, launchd, SMAppService or keychain access is involved.
"""

import os
import pathlib
import plistlib
import tempfile
import unittest

PACKAGING = pathlib.Path(__file__).resolve().parents[1]
SOURCE_PLIST = pathlib.Path(
    os.environ.get(
        "SYMVAULT_TEST_PLIST",
        PACKAGING / "com.symaira.symvault.helper.plist",
    )
)
PLIST_IN_BUNDLE = "Contents/Library/LaunchAgents/com.symaira.symvault.helper.plist"
BUNDLE_PROGRAM = (
    "Contents/Library/LoginItems/Symaira Vault Helper.app/Contents/MacOS/symvault-helper"
)
MACH_SERVICE = "com.symaira.symvault.helper.xpc"


class HelperLaunchAgentTests(unittest.TestCase):
    def test_bundle_program_is_relative_and_resolves_to_the_bundled_helper(self):
        raw = SOURCE_PLIST.read_bytes()
        agent = plistlib.loads(raw)

        self.assertEqual(agent.get("Label"), "com.symaira.symvault.helper")
        self.assertEqual(agent.get("MachServices", {}).get(MACH_SERVICE), True)
        # The old launchd keys must be gone: ProgramArguments hard-coded
        # /Applications, Program has the same absolute-path failure mode.
        self.assertNotIn("ProgramArguments", agent)
        self.assertNotIn("Program", agent)

        def string_values(value):
            if isinstance(value, str):
                yield value
            elif isinstance(value, dict):
                for key, item in value.items():
                    yield from string_values(key)
                    yield from string_values(item)
            elif isinstance(value, list):
                for item in value:
                    yield from string_values(item)

        self.assertFalse(
            [text for text in string_values(agent) if "/Applications" in text]
        )

        program = agent.get("BundleProgram")
        self.assertEqual(program, BUNDLE_PROGRAM)
        self.assertFalse(os.path.isabs(program))

        configured_bundle = os.environ.get("SYMVAULT_TEST_BUNDLE")
        if configured_bundle:
            bundle = pathlib.Path(configured_bundle)
            installed = bundle / PLIST_IN_BUNDLE
            self.assertEqual(
                installed.read_bytes(),
                raw,
                "build_bundle.sh must copy the checked plist verbatim",
            )
        else:
            fixture_root = tempfile.TemporaryDirectory(prefix="symvault-helper-plist-")
            self.addCleanup(fixture_root.cleanup)
            bundle = pathlib.Path(fixture_root.name) / "Symaira Vault.app"
            helper_fixture = bundle / BUNDLE_PROGRAM
            helper_fixture.parent.mkdir(parents=True)
            helper_fixture.write_bytes(b"fixture helper\n")

        helper = bundle / BUNDLE_PROGRAM
        self.assertTrue(helper.is_file(), f"BundleProgram does not resolve: {helper}")
        resolved = helper.resolve()
        self.assertTrue(
            bundle.resolve() in resolved.parents,
            f"BundleProgram escapes the bundle: {resolved}",
        )
        self.assertEqual(resolved.name, "symvault-helper")

    def test_helper_enters_xpc_under_the_label_launchd_sets(self):
        # launchd exports the job Label as XPC_SERVICE_NAME, not the
        # MachServices name. Gating on the Mach service name sent every launchd
        # start into the direct probe, which exits 0 without listening (HK5
        # run 3: `Error: io` on the first CLI call).
        label = plistlib.loads(SOURCE_PLIST.read_bytes())["Label"]
        main_c = (PACKAGING / "helper" / "main.c").read_text()
        self.assertIn(f'kLaunchdLabel[] = "{label}";', main_c)
        self.assertIn("strcmp(service, kLaunchdLabel)", main_c)
        self.assertNotIn(f'strcmp(service, "{MACH_SERVICE}")', main_c)


if __name__ == "__main__":
    unittest.main()
