#!/usr/bin/env python3
"""Exercise the production Linux `access reveal` dispatcher in a disposable container."""

import argparse
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import platform
import pty
import re
import secrets
import select
import socket
import subprocess
import sys
import tempfile
import termios
import time


ENTRY = "acceptance/login"
CUE = b"Vault passphrase: "
TIMEOUT = 45


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def cli(args, env, root, data=b""):
    # No controlling terminal even if this harness was launched from one.
    return subprocess.run(
        args, env=env, cwd=root, input=data, capture_output=True,
        start_new_session=True, timeout=TIMEOUT, check=False,
    )


def tty_cli(args, env, root, answer):
    def attach():
        os.setsid()
        fcntl.ioctl(slave, termios.TIOCSCTTY, 0)
        os.close(slave)

    master, slave = pty.openpty()
    try:
        with tempfile.TemporaryFile(dir=root) as out, tempfile.TemporaryFile(dir=root) as err:
            with subprocess.Popen(
                args, env=env, cwd=root, stdin=subprocess.DEVNULL, stdout=out,
                stderr=err, pass_fds=(slave,), preexec_fn=attach,
            ) as child:
                transcript = bytearray()
                sent = False
                deadline = time.monotonic() + TIMEOUT
                try:
                    while True:
                        if not sent and CUE in transcript and not termios.tcgetattr(slave)[3] & termios.ECHO:
                            os.write(master, answer + b"\n")
                            sent = True
                        remaining = deadline - time.monotonic()
                        require(remaining > 0, f"PTY deadline exceeded (answer sent={sent})")
                        ready, _, _ = select.select([master], [], [], min(0.05, remaining))
                        chunk = b""
                        if ready:
                            try:
                                chunk = os.read(master, 4096)
                            except OSError as error:
                                if error.errno != errno.EIO:  # Linux PTY end-of-stream.
                                    raise
                                chunk = b""
                            transcript.extend(chunk)
                            require(len(transcript) <= 16_384, "unexpectedly large PTY transcript")
                        if child.poll() is not None and not chunk:
                            break
                    out.seek(0)
                    err.seek(0)
                    return child.returncode, out.read(), err.read(), bytes(transcript), sent
                finally:
                    if child.poll() is None:
                        child.kill()
    finally:
        os.close(slave)
        os.close(master)


def json_document(data, label):
    try:
        result = json.loads(data)
    except (ValueError, UnicodeError):
        raise RuntimeError(f"{label}: expected exactly one JSON document") from None
    require(isinstance(result, dict), f"{label}: expected a JSON object")
    return result


def approval_rows(vault):
    path = vault / "audit-symvault.log"
    if not path.exists():
        return [], b""
    data = path.read_bytes()
    return [json_document(row, "audit row") for row in data.split(b"\n") if row], data


def exercise(binary, root):
    vault = root / "vault"
    entry_value = f"Synthetic-entry-{secrets.token_hex(20)}".encode()
    passphrase = f"Synthetic-unlock-{secrets.token_hex(20)}".encode()
    wrong = f"Wrong-approval-{secrets.token_hex(20)}".encode()
    env = {
        "PATH": "/usr/bin:/bin", "TZ": "UTC", "NO_COLOR": "1", "TERM": "dumb",
        "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
        "XDG_CONFIG_HOME": str(root / "config"), "XDG_DATA_HOME": str(root / "data"),
        "XDG_STATE_HOME": str(root / "state"), "XDG_RUNTIME_DIR": str(root),
        "DBUS_SESSION_BUS_ADDRESS": f"unix:path={root}/absent-dbus",
        "SYMVAULT_PASSPHRASE": passphrase.decode(), "SYMVAULT_ALLOW_ENV_PASSPHRASE": "1",
    }
    if "HOME" in os.environ:
        env["HOME"] = os.environ["HOME"]  # The container's HOME, never a host mount.
    setup_env = dict(env, CI="1", SYMVAULT_TEST_KEYRING="memory")
    command = [str(binary), "--vault", str(vault)]
    initialized = cli(command + ["init", "--auth", "passphrase"], setup_env, root)
    require(initialized.returncode == 0, f"fixture init failed: exit {initialized.returncode}")
    config = vault / "config.yaml"
    original = config.read_bytes()
    require(not re.search(rb"(?m)^security:", original), "fixture already has a security section")
    config.write_bytes(original.rstrip(b"\n") + b"\nsecurity:\n  value_approval: required\n")
    added = cli(command + ["add", ENTRY, "--type", "password", "--stdin-value"],
                setup_env, root, entry_value + b"\n")
    require(added.returncode == 0, f"fixture add failed: exit {added.returncode}")

    # The forced memory test switch would also disable the production approver.
    # No service exists at the isolated DBus address; check the actual fallback
    # in the shipped binary before exercising approval with the same environment.
    unlocked = cli(command + ["unlock"], env, root)
    require(unlocked.returncode != 0 and b"session cache is memory-only" in unlocked.stderr,
            "isolated production keyring did not fall back to process memory")
    print("PASS production keyring fallback: memory-only", flush=True)
    fields = cli(command + ["access", "fields", ENTRY, "--json"], setup_env, root)
    require(fields.returncode == 0 and not fields.stderr and entry_value not in fields.stdout,
            "could not read fixture entry metadata without a value")
    metadata = json_document(fields.stdout, "fields")
    require(any(field.get("name") == "password" and field.get("revealable") is True
                for field in metadata.get("fields", [])), "fixture did not create a revealable password")
    version = metadata.get("version")
    require(isinstance(version, str) and re.fullmatch(r"[0-9a-f]{16}", version), "bad entry version")
    reveal = command + ["access", "reveal", ENTRY, "--field", "password", "--expect-version", version, "--json"]

    for label, answer, expected in (
        ("correct", passphrase, None), ("wrong", wrong, "approval_denied"),
        ("empty", b"", "approval_denied"), ("no-tty", None, "approval_unavailable"),
    ):
        previous, _ = approval_rows(vault)
        if answer is None:
            result = cli(reveal, env, root)
            rc, stdout, stderr, terminal, sent = result.returncode, result.stdout, result.stderr, b"", False
        else:
            rc, stdout, stderr, terminal, sent = tty_cli(reveal, env, root, answer)
        document = json_document(stdout, label)
        code = document.get("error", {}).get("code")
        safe_code = code if code is None or isinstance(code, str) and re.fullmatch(r"[a-z_]{1,48}", code) else "invalid"
        require(rc == (0 if expected is None else 5) and code == expected,
                f"{label}: unexpected exit/code ({rc}, {safe_code})")
        require(not stderr and document.get("schema_version") == 1, f"{label}: unexpected stderr or schema")
        require(sent == (answer is not None), f"{label}: missing real no-echo prompt")
        require(all(secret not in terminal for secret in (passphrase, wrong, entry_value)),
                f"{label}: credential found in terminal transcript")
        after, audit = approval_rows(vault)
        require(after[:len(previous)] == previous, f"{label}: prior audit rows changed")
        new = after[len(previous):]
        actions = [row.get("action") for row in new]
        require(all(secret not in audit for secret in (passphrase, wrong, entry_value)),
                f"{label}: credential found in audit")
        if expected is None:
            require(document.get("value") == entry_value.decode() and document.get("version") == version
                    and document.get("path") == ENTRY and document.get("field") == "password", "correct: wrong release")
            require(actions == ["approval.reveal.requested", "approval.reveal.granted", "reveal.released"],
                    "correct: missing or out-of-order approval audit rows")
            request = document.get("req_id")
            require(request and all(row.get("req_id") == request for row in new) and new[-1].get("ok") is True,
                    "correct: successful release audit does not match the response")
        else:
            require(document["error"].get("exit_code") == 5 and "value" not in document and entry_value not in stdout,
                    f"{label}: wrong error shape or released value")
            if answer is None:
                require(not actions, "no-tty: unexpected audit append before availability check")
            else:
                require(actions == ["approval.reveal.requested", "approval.reveal.denied"]
                        and new[-1].get("reason") == expected, f"{label}: missing denial audit or release recorded")
        print(f"PASS {label}: exit={rc} code={code or 'ok'} audit_rows={len(new)}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    args = parser.parse_args()
    require(sys.platform == "linux" and os.geteuid() != 0
            and os.statvfs("/").f_flag & os.ST_RDONLY
            and {name for _, name in socket.if_nameindex()} == {"lo"},
            "run this gate in an unprivileged read-only Linux container with --network=none")
    binary = args.binary.resolve(strict=True)
    require(binary.is_file() and os.access(binary, os.X_OK), "supply the release-profile symvault binary")
    with binary.open("rb") as artifact:
        require(artifact.read(4) == b"\x7fELF", "the supplied binary is not Linux ELF")
        artifact.seek(0)
        print(f"Linux {platform.machine()} binary sha256={hashlib.file_digest(artifact, 'sha256').hexdigest()}", flush=True)
    with tempfile.TemporaryDirectory(prefix="symvault-approval-", dir="/tmp") as sandbox:
        exercise(binary, Path(sandbox))
    print("PASS Linux approval acceptance: 4 dispatcher cases", flush=True)


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, subprocess.TimeoutExpired) as error:
        sys.exit(f"FAIL Linux approval acceptance: {error}")
