"""Shared helpers for the backend tests: paths, the plugin loader and the fake CLI.

Imported by ``conftest.py`` and the test modules.  It puts the vendored Hermes
contract stub and this directory on ``sys.path`` so the plugin module (which
imports ``agent.vault_store``) loads without a Hermes checkout.
"""

from __future__ import annotations

import importlib
import importlib.util
import json
import stat
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PLUGIN_DIR = HERE.parent
STUB_DIR = HERE / "hermes_stub"
FAKE_CLI = HERE / "fake_symvault.py"

for _path in (str(HERE), str(STUB_DIR)):
    if _path not in sys.path:
        sys.path.insert(0, _path)


def load_backend_module():
    """Import the plugin's ``backend.py`` as a real package submodule (relative imports work)."""
    package_name = "symvault_login_backend_under_test"
    if package_name in sys.modules:
        return sys.modules[f"{package_name}.backend"]
    spec = importlib.util.spec_from_file_location(
        package_name, PLUGIN_DIR / "__init__.py", submodule_search_locations=[str(PLUGIN_DIR)]
    )
    if spec is None or spec.loader is None:  # pragma: no cover - the file is tracked
        raise RuntimeError("cannot load the plugin package")
    module = importlib.util.module_from_spec(spec)
    # Mirror the Hermes loader: the plugin is a package, so its own relative
    # imports resolve against this name.
    module.__package__ = package_name
    module.__path__ = [str(PLUGIN_DIR)]
    sys.modules[package_name] = module
    spec.loader.exec_module(module)
    # The package imports its backend lazily (registration time), so pull the
    # submodule in explicitly — this is what makes the tests load the code.
    return importlib.import_module(f"{package_name}.backend")


backend_module = load_backend_module()

#: Canaries: values the vault may hold, which no metadata, error or log may echo.
CANARY_PASSWORD = "CANARY-PASSWORD-7f3a"
CANARY_USERNAME = "canary-user@example.test"
CANARY_CODE = "424242"
CANARY_TOTP_SEED = "CANARYSEEDJBSWY3DPEHPK3PXP"


def _sh_quote(value: str) -> str:
    return "'" + value.replace("'", "'\"'\"'") + "'"


class FakeSymvault:
    """The ``symvault`` executable the backend spawns, backed by a JSON state file."""

    def __init__(self, root: Path):
        self.root = root
        self.state_path = root / "state.json"
        self.argv_log = root / "argv.jsonl"
        self.binary = root / "symvault"
        self.argv_log.write_text("", encoding="utf-8")
        self.binary.write_text(
            "#!/bin/sh\nexec {python} {script} --fake-state {state} --fake-log {log} \"$@\"\n".format(
                python=_sh_quote(sys.executable),
                script=_sh_quote(str(FAKE_CLI)),
                state=_sh_quote(str(self.state_path)),
                log=_sh_quote(str(self.argv_log)),
            ),
            encoding="utf-8",
        )
        self.binary.chmod(self.binary.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    def write_state(self, **state) -> dict:
        document = {
            "unlocked": True,
            "value_gate": "off",
            "capabilities": {"fields": True, "reveal": True, "totp": True},
            "entries": {},
        }
        document.update(state)
        self.state_path.write_text(json.dumps(document), encoding="utf-8")
        return document

    def calls(self) -> list[list[str]]:
        raw = self.argv_log.read_text(encoding="utf-8").splitlines()
        return [json.loads(line)["argv"] for line in raw if line.strip()]

    def commands(self) -> list[list[str]]:
        """Each spawn's words with the global flags removed, e.g. ``["access", "reveal", "a"]``."""
        out: list[list[str]] = []
        for argv in self.calls():
            words: list[str] = []
            index = 0
            while index < len(argv):
                word = argv[index]
                if word in _GLOBAL_FLAGS_WITH_VALUE:
                    index += 2
                    continue
                if word in _GLOBAL_FLAGS:
                    index += 1
                    continue
                words.append(word)
                index += 1
            out.append(words)
        return out

    def value_ops(self) -> list[list[str]]:
        """Only the gated value verbs the backend ran (``reveal``/``totp``)."""
        return [words for words in self.commands()
                if len(words) >= 2 and words[0] == "access" and words[1] in ("reveal", "totp")]


#: The global flags the backend passes before the subcommand; skipped when a test
#: compares the commands that actually ran.
_GLOBAL_FLAGS_WITH_VALUE = {"--vault", "--color", "--output", "--theme", "--profile"}
_GLOBAL_FLAGS = {"--json", "--quiet", "--no-pipe-warning"}


def entry(version: str = "0011223344556677", *, url="https://github.test/login",
          password="CANARY-PASSWORD-7f3a", username="alice", code="424242", totp=True):
    fields = {"url": {"kind": "string", "value": url}}
    if username is not None:
        fields["username"] = {"kind": "string", "value": username}
    if password is not None:
        fields["password"] = {"kind": "string", "value": password}
    if totp:
        fields["totp"] = {
            "kind": "totp",
            "code": code,
            # The seed stays in the fake vault: `access totp` prints a code and
            # never the seed, and nothing in this harness may echo this value.
            "seed": CANARY_TOTP_SEED,
            "structure": {"digits": 6, "period": 30, "algorithm": "SHA1"},
        }
    return {"version": version, "fields": fields}
