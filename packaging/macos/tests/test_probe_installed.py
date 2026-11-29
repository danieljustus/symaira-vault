#!/usr/bin/env python3
"""Unit tests for the static HK5 installed-artefact probe parsers.

Fixtures are verbatim public ``codesign`` text captured from the stapled HK5
candidate on macOS 27.2.1 (no secrets, no values). No binary is launched and
no keychain is read. Run: python3 -m unittest discover -s packaging/macos/tests
"""

import importlib.util
import pathlib
import unittest

PROBE = pathlib.Path(__file__).resolve().parents[1] / "probe_installed.py"
spec = importlib.util.spec_from_file_location("probe_installed", PROBE)
assert spec is not None and spec.loader is not None
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)

# Captured from `codesign -dvvv "Symaira Vault.app"` on macOS 27.2.1.
CODESIGN_27 = """Executable=/evidence/run-20261129/Symaira Vault.app/Contents/MacOS/symvault
Identifier=com.symaira.symvault
Format=app bundle with Mach-O thin (arm64)
CodeDirectory v=20500 size=33376 flags=0x10000(runtime) hashes=1032+7 location=embedded
Hash type=sha256 size=32
Authority=Developer ID Application: Daniel Justus (M4744F3TAA)
Timestamp=29. Nov 2026 at 15:36:10
TeamIdentifier=M4744F3TAA
Runtime Version=27.2.0
"""

# Older codesign layout where flags were emitted on their own line.
CODESIGN_LEGACY = """Identifier=com.symaira.symvault
flags=0x10000(runtime)
TeamIdentifier=M4744F3TAA
"""

CODESIGN_ADHOC = """Identifier=com.symaira.symvault
CodeDirectory v=20500 size=100 flags=0x2(adhoc) hashes=1+0 location=embedded
"""

CODESIGN_UNSIGNED = """Identifier=com.symaira.symvault
CodeDirectory v=20500 size=100 flags=0x0(none) hashes=1+0 location=embedded
"""

# Captured from `codesign -dr -` on the real, stapled app on macOS 27.2.1.
DESIGNATED_REQUIREMENT = (
    'designated => identifier "com.symaira.symvault" and anchor apple generic '
    "and certificate 1[field.1.2.840.113635.100.6.2.6] /* exists */ "
    "and certificate leaf[field.1.2.840.113635.100.6.1.13] /* exists */ "
    "and certificate leaf[subject.OU] = M4744F3TAA\n"
)
ADHOC_REQUIREMENT = (
    'designated => identifier "com.symaira.symvault" and anchor apple\n'
)


class ProbeParserTests(unittest.TestCase):
    def test_runtime_flag_on_macOS_27_code_directory_line(self):
        match = probe.parse_flags(CODESIGN_27)
        self.assertIsNotNone(match)
        self.assertEqual(int(match.group(1), 16), probe.FLAG_RUNTIME)
        self.assertEqual(match.group(2), "runtime")
        self.assertTrue(probe.hardened_runtime(CODESIGN_27))

    def test_runtime_flag_on_legacy_standalone_line(self):
        self.assertTrue(probe.hardened_runtime(CODESIGN_LEGACY))

    def test_adhoc_signature_is_not_hardened(self):
        self.assertFalse(probe.hardened_runtime(CODESIGN_ADHOC))

    def test_missing_flags_fail_closed(self):
        self.assertIsNone(probe.parse_flags("Identifier=com.symaira.symvault\n"))
        self.assertFalse(probe.hardened_runtime(CODESIGN_UNSIGNED))
        self.assertFalse(probe.hardened_runtime("Identifier=com.symaira.symvault\n"))

    def test_designated_requirement_carries_both_marker_oids(self):
        self.assertEqual(probe.designator_markers(DESIGNATED_REQUIREMENT),
                         list(probe.DEV_ID_MARKERS))
        self.assertEqual(probe.missing_markers(DESIGNATED_REQUIREMENT), [])

    def test_designated_requirement_without_markers_fails(self):
        self.assertEqual(probe.designator_markers(ADHOC_REQUIREMENT), [])
        self.assertEqual(probe.missing_markers(ADHOC_REQUIREMENT),
                         list(probe.DEV_ID_MARKERS))

    def test_extracted_certificates_remain_a_secondary_source(self):
        cert_text = "X509v3 extensions: 1.2.840.113635.100.6.2.6 and 1.2.840.113635.100.6.1.13"
        self.assertEqual(probe.missing_markers("", [cert_text]), [])

    def test_certificate_file_names_on_both_macos_generations(self):
        for name in ("codesign0", "codesign1", "codesign12",
                     "CodesignCertificate0", "CodesignCertificate2"):
            with self.subTest(name=name):
                self.assertTrue(probe.is_certificate_file(name))
        for name in ("codesign", "codesignx", "CodesignCertificate", "other"):
            with self.subTest(name=name):
                self.assertFalse(probe.is_certificate_file(name))


if __name__ == "__main__":
    unittest.main()
