#!/usr/bin/env python3
"""HK1 post-install probe (design §8.2 item 7, preparation for T-HK15).

Static checks only: no process is launched, no keychain is read. Checks the
installed app, the symlinked CLI and the nested helper for identifier, team,
hardened runtime, forbidden entitlements, Developer ID certificate markers,
secure timestamp and Gatekeeper assessment. Exit 1 when any check fails.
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


def probe_component(path, expected_id, checks, label):
    info = text(["/usr/bin/codesign", "-dvvv", path])
    identifier = field(info, "Identifier")
    team = field(info, "TeamIdentifier")
    flags = field(info, "flags")
    timestamp = field(info, "Timestamp")
    checks.append((label, "identifier", identifier == expected_id,
                   f"{identifier or '(none)'} expected {expected_id}"))
    checks.append((label, "team", team == TEAM, f"{team or '(none)'} expected {TEAM}"))
    runtime = bool(re.search(r"\bruntime\b", flags))
    adhoc = bool(re.search(r"\badhoc\b", flags))
    checks.append((label, "hardened_runtime", runtime and not adhoc,
                   f"flags={flags or '(none)'}"))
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

    found_markers = []
    with tempfile.TemporaryDirectory(prefix="symvault-probe-",
                                     dir=os.environ.get("TMPDIR")) as work:
        run(["/usr/bin/codesign", "-d", "--extract-certificates", path], cwd=work)
        for name in sorted(os.listdir(work)):
            if not name.startswith("CodesignCertificate"):
                continue
            _, certificate = run(["/usr/bin/openssl", "x509", "-inform", "DER",
                                  "-in", os.path.join(work, name), "-noout", "-text"])
            content = certificate.decode("utf-8", "replace")
            found_markers.extend(oid for oid in DEV_ID_MARKERS if oid in content)
    missing = [oid for oid in DEV_ID_MARKERS if oid not in found_markers]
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
