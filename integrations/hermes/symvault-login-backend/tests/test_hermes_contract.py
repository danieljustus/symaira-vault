"""Optional check against the real Hermes ``LoginBackend`` contract.

Skipped unless a Hermes checkout is available (``HERMES_AGENT_REPO`` or the
default install path).  It runs in a subprocess so its real ``agent`` package
never mixes with the test double in ``hermes_stub/``, and it exercises the
admission rules the plugin has to pass:

* ``isinstance(backend, LoginBackend)`` and ``static_name()`` — the plugin's
  plain ``name``/``prefix``/``needs_unlock`` attributes;
* ``register_provider`` + ``PluginLoginBackend`` — the wrapper every plugin
  backend reaches ``browser_vault`` through, including its fixed-text error
  replacement (the only path a plugin's exception text could otherwise escape).
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from support import CANARY_PASSWORD, PLUGIN_DIR, FakeSymvault, entry

DEFAULT_HERMES_REPO = Path.home() / ".hermes" / "hermes-agent"


def _hermes_repo() -> Path | None:
    candidate = Path(os.environ.get("HERMES_AGENT_REPO") or DEFAULT_HERMES_REPO)
    if (candidate / "agent" / "vault_backends" / "base.py").is_file():
        return candidate
    return None


SCRIPT = r"""
import importlib, importlib.util, json, sys
plugin_dir, hermes_repo = sys.argv[1], sys.argv[2]
sys.path.insert(0, hermes_repo)
import importlib.util

spec = importlib.util.spec_from_file_location(
    "symvault_login_backend_under_test", plugin_dir + "/__init__.py",
    submodule_search_locations=[plugin_dir])
module = importlib.util.module_from_spec(spec)
module.__package__ = spec.name
module.__path__ = [plugin_dir]
sys.modules[spec.name] = module
spec.loader.exec_module(module)
backend_module = importlib.import_module(spec.name + ".backend")

from agent.vault_backends.base import LoginBackend
from agent.vault_backends.plugin import PluginBackendError, PluginLoginBackend
from agent.vault_backend_registry import register_provider, static_name

cfg = json.loads(sys.argv[3])
backend = backend_module.SymvaultLoginBackend(cfg)
out = {
    "subclass": isinstance(backend, LoginBackend),
    "static_name": static_name(backend),
    "owns": [backend.owns("symvault:a/b"), backend.owns("bw:a/b"), backend.needs_unlock],
}
register_provider(backend)
wrapped = PluginLoginBackend("symvault", backend)
metas = wrapped.list_items()
out["metas"] = [m.to_dict() for m in metas]
out["password"] = wrapped.resolve_password("symvault:github/work")
out["otp"] = wrapped.resolve_otp("symvault:github/work")
out["meta_roundtrip"] = (wrapped.get_meta("symvault:github/work") or {}).__class__.__name__
out["foreign_handle"] = wrapped.get_meta("bw:github/work")
try:
    wrapped.resolve_password("symvault:github/missing")
except PluginBackendError as exc:
    out["error"] = {"type": type(exc).__name__, "text": str(exc)}
except Exception as exc:  # noqa: BLE001 - any other type is a contract failure
    out["error"] = {"type": "UNEXPECTED:" + type(exc).__name__, "text": str(exc)}
print(json.dumps(out))
"""


@pytest.mark.skipif(_hermes_repo() is None, reason="no Hermes checkout to test the real contract against")
def test_the_backend_passes_the_real_hermes_contract(tmp_path):
    fake = FakeSymvault(tmp_path)
    fake.write_state(entries={"github/work": entry()})
    config = {"binary_path": str(fake.binary), "vault_path": str(tmp_path / "vault"), "timeout": 20}

    env = {key: os.environ[key] for key in ("PATH", "HOME", "TMPDIR", "LANG") if key in os.environ}
    env["HERMES_HOME"] = str(tmp_path / "hermes-home")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    proc = subprocess.run(
        [sys.executable, "-c", SCRIPT, str(PLUGIN_DIR), str(_hermes_repo()), json.dumps(config)],
        capture_output=True, text=True, timeout=120, env=env, check=False,
    )
    assert proc.returncode == 0, proc.stderr[-2000:]
    result = json.loads(proc.stdout.strip().splitlines()[-1])

    assert result["subclass"] is True
    assert result["static_name"] == "symvault"
    assert result["owns"] == [True, False, False]
    assert [meta["id"] for meta in result["metas"]] == ["symvault:github/work"]
    assert result["metas"][0]["origin"] == "https://github.test"
    assert result["password"] == CANARY_PASSWORD
    assert result["otp"] == "424242"
    assert result["meta_roundtrip"] == "VaultItemMeta"
    assert result["foreign_handle"] is None
    # A plugin's own error text never reaches the tool: the wrapper replaces it.
    assert result["error"]["type"] == "PluginBackendError"
    assert "CANARY" not in result["error"]["text"]
