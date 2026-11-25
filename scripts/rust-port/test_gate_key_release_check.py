#!/usr/bin/env python3
"""Release negative check for the S19 `SYMVAULT_TEST_GATE_KEY` seam (S19-C2).

The finding: the gate-key override was reachable in a release build, so a
release `symvault` started with `SYMVAULT_TEST_KEYRING=memory` and
`SYMVAULT_TEST_GATE_KEY=<known>` would accept a handoff computed from a key the
attacker chose — no OS dialog, no signed approval process.

The fix compiles the override only with the `test-gate-key` cargo feature, and
that feature carries a `compile_error!` for `not(debug_assertions)`. This script
proves both halves on the real artifacts:

1. a default release build produces a binary whose strings do not contain
   `SYMVAULT_TEST_GATE_KEY`;
2. `cargo build --release --features test-gate-key` fails, for the CLI and for
   the library the FFI/MCP artifacts link;
3. black box: the same sealed pending flow, the same two environment variables
   and the same `mcp oauth approve` command are run against a debug binary that
   *has* the seam (exit 5 `approval_unavailable`, i.e. the record verified and
   the prompt was refused) and against the release binary (exit 9
   `oauth_flow_invalid`, i.e. the override was ignored and the record's MAC did
   not verify). The differing exit is the proof; without the seam the release
   process generates its own key and cannot authenticate the record.

Nothing here touches the login keychain: every process runs with
`SYMVAULT_TEST_KEYRING=memory`, and `HOME`/`XDG_*` are redirected into a scratch
directory. The sealed record is synthetic (a fixed test key).

Run it through the repository gate: `make s19-test-gate-key-release-check`.
`CARGO`, `CARGO_TARGET_DIR` and the guard environment are inherited.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ENV_NAME = "SYMVAULT_TEST_GATE_KEY"
GATE_KEY_HEX = "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0"
FLOW_ID = "cd" * 32
CLIENT_ID = "0123456789abcdef0123456789abcdef"
REDIRECT = "http://localhost/callback"
CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
COMPILE_ERROR = "must never be enabled in a release build"


def push_(part: bytes) -> bytes:
    return len(part).to_bytes(8, "big") + part


def canonical_request() -> bytes:
    out = push_(b"oauth-request-v1")
    out += push_(CLIENT_ID.encode())
    out += push_(REDIRECT.encode())
    out += push_((0).to_bytes(8, "big"))  # no scopes: the shipping scope rule
    out += push_(b"default")
    out += push_(b"state-1")
    out += push_(CHALLENGE.encode())
    out += push_(b"S256")
    return out


def sealed_record(now: int) -> bytes:
    created_at = now
    expires_at = now + 300
    envelope = push_(b"oauth-pending-envelope-v1")
    envelope += push_((2).to_bytes(4, "big"))  # `OAUTH_PENDING_SCHEMA: u32`
    envelope += push_(FLOW_ID.encode())
    envelope += push_(created_at.to_bytes(8, "big"))
    envelope += push_(expires_at.to_bytes(8, "big"))
    envelope += push_(canonical_request())
    key = bytes.fromhex(GATE_KEY_HEX)
    tag = hmac.new(key, push_(b"oauth-pending-v1") + push_(envelope), hashlib.sha256).hexdigest()
    record = {
        "schema": 2,
        "flow_id": FLOW_ID,
        "created_at": created_at,
        "expires_at": expires_at,
        "request": {
            "client_id": CLIENT_ID,
            "redirect_uri": REDIRECT,
            "scopes": [],
            "agent_name": "default",
            "state": "state-1",
            "code_challenge": CHALLENGE,
            "code_challenge_method": "S256",
        },
        "request_mac": tag,
    }
    return json.dumps(record, separators=(",", ":")).encode()


def seed_vault(root: Path, now: int) -> None:
    pending = root / ".oauth-pending"
    pending.mkdir(mode=0o700, parents=True)
    record = pending / f"{FLOW_ID}.json"
    record.write_bytes(sealed_record(now))
    record.chmod(0o600)
    clients = {
        "version": 1,
        "clients": {
            CLIENT_ID: {
                "client_id": CLIENT_ID,
                "redirect_uris": [REDIRECT],
                "created_at": "2027-01-15T08:00:00Z",
            }
        },
    }
    (root / "mcp-oauth-clients.json").write_text(json.dumps(clients))
    # The approval command reads the serving port before it touches the record
    # (`RuntimePortPoster::for_vault`); port 9 is the discard port and nothing
    # listens on it, so a run that ever got past the gate would fail at the
    # transport, not at the record.
    (root / ".runtime-port").write_text(json.dumps({"port": 9}))


def run(cargo: list[str], args: list[str], log: Path) -> int:
    with log.open("wb") as handle:
        handle.write(("+ " + " ".join(cargo + args) + "\n").encode())
        handle.flush()
        return subprocess.run(cargo + args, stdout=handle, stderr=subprocess.STDOUT).returncode


def scan(binary: Path) -> tuple[bool, str]:
    data = binary.read_bytes()
    hit = ENV_NAME.encode() in data
    return hit, hashlib.sha256(data).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--cargo",
        default=os.environ.get("CARGO_BIN", "cargo"),
        help="cargo command, e.g. '/path/to/dev-external cargo'",
    )
    parser.add_argument("--log-dir", default=os.environ.get("S19_NEGATIVE_LOG_DIR"))
    parser.add_argument("--skip-builds", action="store_true", help="only rerun the black-box half")
    options = parser.parse_args()
    cargo = shlex.split(options.cargo)
    if not cargo or (not shutil.which(cargo[0]) and not Path(cargo[0]).is_file()):
        print(f"FAIL: cargo program not found: {cargo}", file=sys.stderr)
        return 2
    log_dir = Path(options.log_dir) if options.log_dir else None
    if log_dir is None:
        print("FAIL: pass --log-dir (the gate writes one log per step)", file=sys.stderr)
        return 2
    log_dir.mkdir(parents=True, exist_ok=True)
    target = Path(os.environ.get("CARGO_TARGET_DIR", "target"))
    failures: list[str] = []

    if not options.skip_builds:
        # (1) Default release build: the seam's variable name must be absent.
        rc = run(cargo, ["build", "--release", "-p", "symvault-cli", "--locked"],
                 log_dir / "08a-release-build.log")
        if rc != 0:
            failures.append(f"release build failed (exit {rc})")
        else:
            hit, digest = scan(target / "release" / "symvault")
            line = (f"release binary sha256={digest} contains-{ENV_NAME}={hit}")
            print(line)
            (log_dir / "08b-release-strings.txt").write_text(line + "\n")
            if hit:
                failures.append(f"release binary still contains {ENV_NAME}")

        # (2)+(3) The feature must not compile in release, for the CLI and lib.
        for crate, log in (("symvault-cli", "08c-feature-release-cli.log"),
                           ("symvault-core", "08d-feature-release-core.log")):
            rc = run(cargo, ["build", "--release", "-p", crate, "--features", "test-gate-key"],
                     log_dir / log)
            text = (log_dir / log).read_text(errors="replace")
            refused = rc != 0 and COMPILE_ERROR in text
            print(f"{crate} release+feature exit={rc} refused={refused}")
            if not refused:
                failures.append(f"{crate} release build with test-gate-key did not refuse")

        # (4a) A debug binary that has the seam, for the control run.
        rc = run(cargo, ["build", "-p", "symvault-cli", "--features", "test-gate-key"],
                 log_dir / "08e-debug-feature-build.log")
        if rc != 0:
            failures.append(f"debug+feature build failed (exit {rc})")

    # (4b) Black box: same record, same variables, two builds.
    observations = {}
    for label, binary in (("debug+feature", target / "debug" / "symvault"),
                          ("release", target / "release" / "symvault")):
        if not binary.is_file():
            failures.append(f"missing binary for {label}: {binary}")
            continue
        scratch = Path(tempfile.mkdtemp(prefix="s19-gate-key-"))
        try:
            root = scratch / "vault"
            root.mkdir()
            home = scratch / "home"
            home.mkdir()
            (home / "xdg").mkdir()
            # Seed per run with the current clock: the record lives 300 s, and
            # the release build above can take longer than that on a loaded
            # host, which used to make the control run fail as `expired`.
            seed_vault(root, int(time.time()))
            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": str(home),
                "XDG_CONFIG_HOME": str(home / "xdg"),
                "XDG_DATA_HOME": str(home / "xdg"),
                "XDG_CACHE_HOME": str(home / "xdg"),
                "CI": "1",
                "SYMVAULT_TEST_KEYRING": "memory",
                ENV_NAME: GATE_KEY_HEX,
                "SYMVAULT_NO_ENV_WARNING": "1",
            }
            completed = subprocess.run(
                [str(binary), "--vault", str(root), "mcp", "oauth", "approve",
                 "--flow", FLOW_ID, "--json"],
                capture_output=True, env=env, cwd=scratch, timeout=120,
            )
            body = completed.stdout.decode(errors="replace").strip()
            try:
                parsed = json.loads(body)
            except ValueError:
                parsed = {}
            observations[label] = (completed.returncode, parsed.get("error"), body)
            print(f"black-box {label}: exit={completed.returncode} error={parsed.get('error')}")
            (log_dir / f"08f-blackbox-{label.replace('+', '-')}.txt").write_text(
                f"exit={completed.returncode}\nstdout={body}\nstderr="
                + completed.stderr.decode(errors="replace")
                + "\n")
        finally:
            shutil.rmtree(scratch, ignore_errors=True)

    control = observations.get("debug+feature")
    release = observations.get("release")
    if control is None or release is None:
        failures.append("black-box runs did not both complete")
    else:
        if control[0] != 5 or control[1] != "approval_unavailable":
            failures.append(
                "control run (debug + feature) did not verify the sealed record "
                f"(exit {control[0]}, error {control[1]})")
        if release[0] != 9 or release[1] != "oauth_flow_invalid":
            failures.append(
                "release run did not ignore the override "
                f"(exit {release[0]}, error {release[1]})")

    if failures:
        for failure in failures:
            print(f"FAIL: {failure}")
        return 1
    print("PASS: the release artifacts carry no test gate key and cannot approve "
          "with a chosen key")
    return 0


if __name__ == "__main__":
    sys.exit(main())
