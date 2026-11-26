#!/usr/bin/env python3
"""Notarize and staple the signed wrapper. Prints status only, never secrets.

Credentials are read only from ASC_API_KEY, ASC_KEY_ID and ASC_ISSUER_ID.
Modelled on the HK0 spike's notarize.py; no credential is accepted as an
argument, logged or written anywhere except a 0600 temporary key file.
"""

import argparse
import base64
import json
import os
import shutil
import subprocess
import sys
import tempfile

ENV_NAMES = ("ASC_API_KEY", "ASC_KEY_ID", "ASC_ISSUER_ID")


def command_output(argv, cwd=None):
    result = subprocess.run(argv, cwd=cwd, capture_output=True, text=True, check=False)
    return result.returncode, result.stdout, result.stderr


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--app", required=True, help="signed Symaira Vault.app")
    parser.add_argument("--zip", help="optional submission zip path (temporary if omitted)")
    parser.add_argument("--dry-run", action="store_true", help="print commands only")
    args = parser.parse_args()

    if args.dry_run:
        print("+ ditto -c -k --sequesterRsrc --keepParent <app> <submission.zip>")
        print("+ xcrun notarytool submit <submission.zip> --key <0600-keyfile> "
              "--key-id <ASC_KEY_ID> --issuer <ASC_ISSUER_ID> --wait "
              "--timeout 30m --output-format json")
        print("+ xcrun stapler staple <app>   # only after status == Accepted")
        print("+ spctl --assess --type execute <app>")
        print("DRY-RUN: no credentials read, no network call, no staple")
        return 0

    missing = [name for name in ENV_NAMES if not os.environ.get(name)]
    if missing:
        print("missing required environment variables: " + ", ".join(missing), file=sys.stderr)
        return 2

    raw_key = os.environ["ASC_API_KEY"]
    key_id = os.environ["ASC_KEY_ID"]
    issuer = os.environ["ASC_ISSUER_ID"]
    try:
        key = base64.b64decode(raw_key, validate=True).decode()
        if "BEGIN PRIVATE KEY" not in key:
            key = raw_key
    except (ValueError, UnicodeDecodeError):
        key = raw_key

    work = tempfile.mkdtemp(prefix="symvault-notary-", dir=os.environ.get("TMPDIR"))
    key_file = os.path.join(work, "AuthKey.p8")
    submission_zip = args.zip or os.path.join(work, "Symaira-Vault-notarization.zip")
    result = {}
    try:
        descriptor = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w") as handle:
            handle.write(key)

        rc, _, err = command_output(
            ["/usr/bin/ditto", "-c", "-k", "--sequesterRsrc", "--keepParent",
             args.app, submission_zip]
        )
        result["zip_rc"] = rc
        if rc != 0:
            result["zip_error"] = err[-500:]
            print(json.dumps(result, indent=2))
            return 1

        rc, out, err = command_output(
            ["xcrun", "notarytool", "submit", submission_zip, "--key", key_file,
             "--key-id", key_id, "--issuer", issuer, "--wait", "--timeout", "30m",
             "--output-format", "json"]
        )
        result["submit_rc"] = rc
        submission = {}
        try:
            submission = json.loads(out)
            result["submission"] = {field: submission.get(field)
                                    for field in ("id", "status", "message")}
        except ValueError:
            result["submit_stderr_tail"] = err[-500:]
        if submission.get("status") != "Accepted":
            submission_id = submission.get("id")
            if submission_id:
                _, log_out, _ = command_output(
                    ["xcrun", "notarytool", "log", submission_id, "--key", key_file,
                     "--key-id", key_id, "--issuer", issuer]
                )
                result["log_tail"] = log_out[-2000:]
            print(json.dumps(result, indent=2))
            return 1

        rc, out, err = command_output(["xcrun", "stapler", "staple", args.app])
        result["staple_rc"] = rc
        result["staple_output"] = (out + err).strip()[-500:]
        rc, out, err = command_output(
            ["/usr/sbin/spctl", "--assess", "--type", "execute", "--verbose=4", args.app]
        )
        result["spctl_rc"] = rc
        result["spctl_output"] = (out + err).strip().splitlines()[:3]
        return 0 if result["staple_rc"] == 0 and result["spctl_rc"] == 0 else 1
    finally:
        shutil.rmtree(work, ignore_errors=True)
        if args.zip:
            try:
                os.remove(submission_zip)
            except FileNotFoundError:
                pass


if __name__ == "__main__":
    sys.exit(main())
