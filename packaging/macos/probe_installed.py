#!/usr/bin/env python3
"""HK1 post-install probe (design §8.2 item 7, preparation for T-HK15).

Static checks only: no process is launched, no keychain is read. Checks the
installed app, the symlinked CLI and the nested helper for identifier, team,
hardened runtime, forbidden entitlements, Developer ID certificate markers,
secure timestamp and Gatekeeper assessment. Exit 1 when any check fails.

macOS 27.2.1 note: ``codesign -dvvv`` prints the runtime flag on the
``CodeDirectory`` line (``flags=0x10000(runtime)``), not on a line of its own,
and ``codesign --extract-certificates`` writes files named ``codesign0`` ...
rather than ``CodesignCertificate0`` ... . The parse helpers below accept both
spellings and, for the Developer ID markers, read the designated requirement
(``codesign -dr -``), which names both marker OIDs for a Developer ID chain.
"""

import argparse
import json
import os
import plistlib
import re
import subprocess
import sys
import tempfile

GROUP = "M4744F3TAA.com.symaira.symvault"
TEAM = "M4744F3TAA"
MAIN_ID = "com.symaira.symvault"
HELPER_ID = "com.symaira.symvault.helper"
DEV_ID_MARKERS = ("1.2.840.113635.100.6.2.6", "1.2.840.113635.100.6.1.13")
FORBIDDEN_ENTITLEMENTS = (
    "get-task-allow",
    "com.apple.security.cs.debugger",
    "com.apple.security.cs.disable-library-validation",
    "com.apple.security.cs.allow-dyld-environment-variables",
    "com.apple.security.cs.allow-unsigned-executable-memory",
    "com.apple.security.cs.disable-executable-page-protection",
)
# codesign's CodeDirectory flag bits; the human-readable suffix is advisory.
FLAG_RUNTIME = 0x10000
FLAG_ADHOC = 0x0002
FLAGS_RE = re.compile(r"flags=(0x[0-9a-fA-F]+)(?:\(([^)]*)\))?")


def run(argv, cwd=None):
    completed = subprocess.run(argv, cwd=cwd, capture_output=True, check=False)
    return completed.returncode, (completed.stdout or b"") + (completed.stderr or b"")


def stdout_only(argv):
    """codesign writes a deprecation warning to stderr; plists must be stdout."""
    return subprocess.run(argv, capture_output=True, check=False).stdout or b""


def text(argv):
    _, output = run(argv)
    return output.decode("utf-8", "replace")


def field(output, key):
    match = re.search(rf"^{re.escape(key)}=(.*)$", output, re.MULTILINE)
    return match.group(1).strip() if match else ""


def parse_flags(info):
    """Return (numeric_flags, suffix_text) from codesign output.

    Prefer the CodeDirectory line: on macOS 27 the runtime flag is only there.
    Fall back to any line carrying a flags= token for older tool output.
    """
    match = None
    for line in info.splitlines():
        candidate = FLAGS_RE.search(line)
        if candidate is None:
            continue
        if "CodeDirectory" in line:
            return candidate
        if match is None:
            match = candidate
    if match is None:
        return None
    return match


def hardened_runtime(info):
    """True for a hardened-runtime signature, false for ad-hoc/unsigned."""
    match = parse_flags(info)
    if match is None:
        return False
    value = int(match.group(1), 16)
    suffix = match.group(2) or ""
    runtime = bool(value & FLAG_RUNTIME) or bool(re.search(r"\bruntime\b", suffix))
    adhoc = bool(value & FLAG_ADHOC) or bool(re.search(r"\badhoc\b", suffix))
    return runtime and not adhoc


def is_certificate_file(name):
    """Recognise both macOS 27 ``codesign0`` and older ``CodesignCertificate0``."""
    for prefix in ("codesign", "CodesignCertificate"):
        if name.startswith(prefix) and name[len(prefix):].isdigit():
            return True
    return False


def designator_markers(requirement):
    """Developer ID marker OIDs present in ``codesign -dr -`` output."""
    return [oid for oid in DEV_ID_MARKERS if oid in requirement]


def missing_markers(requirement, certificate_texts=()):
    """Missing Developer ID markers from the designated requirement and certs.

    The designated requirement is authoritative: a Developer ID signature
    embeds both Apple marker OIDs in its certificate constraints. Extracted
    certificates remain a secondary source for older codesign versions.
    """
    found = set(designator_markers(requirement))
    for certificate in certificate_texts:
        found.update(oid for oid in DEV_ID_MARKERS if oid in certificate)
    return [oid for oid in DEV_ID_MARKERS if oid not in found]


def probe_component(path, expected_id, checks, label):
    info = text(["/usr/bin/codesign", "-dvvv", path])
    identifier = field(info, "Identifier")
    team = field(info, "TeamIdentifier")
    timestamp = field(info, "Timestamp")
    checks.append((label, "identifier", identifier == expected_id,
                   f"{identifier or '(none)'} expected {expected_id}"))
    checks.append((label, "team", team == TEAM, f"{team or '(none)'} expected {TEAM}"))
    flags_text = parse_flags(info)
    shown_flags = flags_text.group(0) if flags_text else "(none)"
    checks.append((label, "hardened_runtime", hardened_runtime(info),
                   shown_flags))
    checks.append((label, "secure_timestamp", bool(timestamp),
                   timestamp or "Timestamp= missing"))

    entitlement_bytes = stdout_only(
        ["/usr/bin/codesign", "-d", "--entitlements", ":-", path]
    )
    try:
        entitlements = plistlib.loads(entitlement_bytes)
    except (ValueError, plistlib.InvalidFileException, TypeError):
        entitlements = {}
    groups = entitlements.get("keychain-access-groups")
    checks.append((label, "keychain_access_group", groups == [GROUP],
                   f"{groups!r} expected [{GROUP!r}]"))
    forbidden = sorted(set(FORBIDDEN_ENTITLEMENTS).intersection(entitlements))
    checks.append((label, "no_debug_or_runtime_exceptions", not forbidden,
                   "forbidden=" + ",".join(forbidden) if forbidden else "none"))

    requirement = text(["/usr/bin/codesign", "-dr", "-", path])
    certificate_texts = []
    with tempfile.TemporaryDirectory(prefix="symvault-probe-",
                                     dir=os.environ.get("TMPDIR")) as work:
        run(["/usr/bin/codesign", "-d", "--extract-certificates", path], cwd=work)
        for name in sorted(os.listdir(work)):
            # macOS 27 names these codesign0/1/2; older releases used
            # CodesignCertificate0. Both are DER X.509 certificates.
            if not is_certificate_file(name):
                continue
            _, certificate = run(["/usr/bin/openssl", "x509", "-inform", "DER",
                                  "-in", os.path.join(work, name), "-noout", "-text"])
            certificate_texts.append(certificate.decode("utf-8", "replace"))
    missing = missing_markers(requirement, certificate_texts)
    checks.append((label, "developer_id_markers", not missing,
                   "missing=" + ",".join(missing) if missing else "both present"))

    rc, output = run(["/usr/sbin/spctl", "--assess", "--type", "execute", "--verbose=4", path])
    checks.append((label, "spctl", rc == 0,
                   output.decode("utf-8", "replace").strip().splitlines()[-1] if output.strip()
                   else f"rc={rc}"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--app", required=True, help="installed Symaira Vault.app")
    parser.add_argument("--cli", help="cask-linked CLI; defaults to the bundle executable")
    parser.add_argument("--json", action="store_true", help="also emit a JSON summary")
    args = parser.parse_args()

    app = os.path.realpath(args.app)
    helper = os.path.join(app, "Contents/Library/LoginItems",
                          "Symaira Vault Helper.app")
    bundled_cli = os.path.join(app, "Contents/MacOS/symvault")
    cli = args.cli or bundled_cli
    checks = []
    probe_component(app, MAIN_ID, checks, "app")
    probe_component(os.path.join(helper), HELPER_ID, checks, "helper")
    probe_component(bundled_cli, MAIN_ID, checks, "cli")

    real_cli = os.path.realpath(cli)
    inside = os.path.commonpath([app, real_cli]) == app
    checks.append(("cli", "symlink_resolves_into_bundle", inside,
                   os.path.relpath(real_cli, app) if inside else real_cli))

    for component, name, ok, detail in checks:
        print(f"{'OK' if ok else 'FAIL'} {component} {name}: {detail}")
    failed = [f"{c}.{n}" for c, n, ok, _ in checks if not ok]
    if args.json:
        print(json.dumps({"ok": not failed, "failed": failed, "checks": len(checks)}))
    print(f"probe: {len(checks) - len(failed)}/{len(checks)} OK")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
