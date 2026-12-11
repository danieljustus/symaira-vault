#!/usr/bin/env python3
"""A fake ``symvault`` CLI for the backend tests.

It answers the commands the backend runs with the JSON documents and exit codes
the real CLI documents (``docs/access-approval.md`` § 6, ``symvault access
--help``):
``unlock --check``, ``list``, ``access status``, ``access fields``,
``access reveal`` and ``access totp``.

State lives in a JSON file (``--fake-state``); every invocation appends its argv
to ``--fake-log`` so a test can prove which commands ran — in particular that a
value was never passed as an argument and that a ``required`` gate was never
asked for a value at all.

It reads no secret from anywhere: the canaries in the fixture state exist only to
prove they do not leak into metadata, logs or error text.

Exit classes: 0 ok, 1 drift, 2 not found, 3 uninitialized, 4 locked,
5 approval/policy, 9 invalid input.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import NoReturn

GLOBAL_FLAGS_WITH_VALUE = {"--vault", "--color", "--output", "--theme", "--profile"}
GLOBAL_FLAGS = {"--json", "--quiet", "--no-pipe-warning"}


def _fail(code: str, exit_code: int, message: str) -> NoReturn:
    document = {
        "schema_version": 1,
        "error": {"code": code, "exit_code": exit_code, "message": message},
    }
    print(json.dumps(document))
    raise SystemExit(exit_code)


def _split(argv: list[str]) -> tuple[dict[str, str], bool, list[str]]:
    """Strip the global flags; return (flags, json_output, words after them)."""
    flags: dict[str, str] = {}
    json_output = False
    words: list[str] = []
    index = 0
    while index < len(argv):
        word = argv[index]
        if word in GLOBAL_FLAGS_WITH_VALUE:
            flags[word] = argv[index + 1] if index + 1 < len(argv) else ""
            index += 2
            continue
        if word.startswith("--") and "=" in word:
            key, _, value = word.partition("=")
            if key in GLOBAL_FLAGS_WITH_VALUE:
                flags[key] = value
                index += 1
                continue
        if word in GLOBAL_FLAGS:
            json_output = json_output or word == "--json"
            index += 1
            continue
        words.append(word)
        index += 1
    return flags, json_output, words


def main(argv: list[str]) -> int:
    state_path = argv[argv.index("--fake-state") + 1]
    log_path = argv[argv.index("--fake-log") + 1]
    rest = [word for index, word in enumerate(argv)
            if index not in (argv.index("--fake-state") + 1, argv.index("--fake-log") + 1)
            and word not in ("--fake-state", "--fake-log")]
    Path(log_path).open("a", encoding="utf-8").write(json.dumps({"argv": rest}) + "\n")

    flags, json_output, words = _split(rest)
    state = json.loads(Path(state_path).read_text(encoding="utf-8"))
    unlocked = bool(state.get("unlocked", True))
    value_gate = state.get("value_gate", "off")
    entries = state.get("entries") or {}

    def require_unlocked() -> None:
        if not unlocked:
            _fail("locked", 4, "unlock the vault first")

    def require_gate() -> None:
        if value_gate != "off":
            _fail("approval_unavailable", 5, "no usable approval method here")

    def entry(path: str) -> dict:
        found = entries.get(path)
        if not isinstance(found, dict):
            _fail("entry_not_found", 2, f"no such entry: {path}")
        return found

    if not words:
        _fail("invalid_value", 9, "no command")

    verb = words[0]
    if verb == "unlock" and json_output:
        # The real CLI: "output format \"json\" is not supported by 'symvault unlock'".
        _fail("invalid_value", 9, "output format \"json\" is not supported by 'symvault unlock'")
    if verb == "unlock" and "--check" in words:
        if not unlocked:
            print("no active session", file=sys.stderr)
            return 1
        print("session active")
        return 0

    if verb == "list":
        require_unlocked()
        if not entries:
            print("null")
            return 0
        print(json.dumps([{"path": path} for path in entries]))
        return 0

    if verb == "access":
        if len(words) < 2:
            _fail("invalid_value", 9, "no access verb")
        sub = words[1]
        if sub == "status":
            document = {
                "schema_version": 1,
                "value_gate": value_gate,
                "approval": state.get("approval") or ("none" if value_gate == "off" else "touch_id"),
                "idle_lock": "none",
                "hardening_state": "pending",
                "capabilities": state.get("capabilities")
                or {"fields": True, "reveal": True, "totp": True},
                "keychain": {"hardening": "pending", "origin": "none", "passphrase_presence": "absent"},
            }
            print(json.dumps(document))
            return 0
        if sub == "fields":
            require_unlocked()
            found = entry(words[2])
            rows = [
                {"name": name, "kind": field.get("kind", "string"),
                 "revealable": field.get("kind", "string") == "string"}
                for name, field in (found.get("fields") or {}).items()
            ]
            print(json.dumps({
                "schema_version": 1,
                "path": words[2],
                "version": found["version"],
                "field_count": len(rows),
                "fields": rows,
            }))
            return 0
        if sub == "reveal":
            require_gate()
            require_unlocked()
            path = words[2]
            found = entry(path)
            field_name = _flag(words, "--field")
            expect = _flag(words, "--expect-version")
            if expect != found["version"]:
                _fail("entry_changed", 1, "the entry changed; re-read access fields")
            stored = (found.get("fields") or {}).get(field_name)
            if stored is None:
                _fail("field_not_found", 2, f"no such field: {field_name}")
            if stored.get("kind", "string") != "string":
                _fail("field_not_revealable", 9, "the field is not a revealable scalar")
            print(json.dumps({
                "schema_version": 1,
                "path": path,
                "field": field_name,
                "version": found["version"],
                "value": stored["value"],
                "req_id": "req-1",
            }))
            return 0
        if sub == "totp":
            require_gate()
            require_unlocked()
            path = words[2]
            found = entry(path)
            expect = _flag(words, "--expect-version")
            if expect != found["version"]:
                _fail("entry_changed", 1, "the entry changed; re-read access fields")
            stored = (found.get("fields") or {}).get("totp")
            if stored is None or stored.get("kind") != "totp":
                _fail("field_not_found", 2, "the entry's 'totp' field holds no TOTP seed")
            print(json.dumps({
                "schema_version": 1,
                "path": path,
                "field": "totp",
                "version": found["version"],
                "code": stored["code"],
                "period": 30,
                "remaining": 12,
                "req_id": "req-1",
            }))
            return 0
        _fail("invalid_value", 9, f"unsupported access verb: {sub}")

    _fail("invalid_value", 9, f"unsupported command: {verb}")
    return 9


def _flag(words: list[str], name: str) -> str:
    if name in words:
        return words[words.index(name) + 1]
    for word in words:
        if word.startswith(f"{name}="):
            return word.partition("=")[2]
    return ""


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
