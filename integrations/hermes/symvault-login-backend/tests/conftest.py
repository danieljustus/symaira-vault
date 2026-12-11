"""Fixtures for the Symaira Vault browser-login backend tests.

See ``tests/support.py`` for the vendored Hermes contract stub and the fake CLI.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from support import FakeSymvault, backend_module  # noqa: E402


@pytest.fixture()
def fake(tmp_path) -> FakeSymvault:
    return FakeSymvault(tmp_path)


@pytest.fixture()
def make_backend(fake, tmp_path):
    """A backend bound to the fake CLI and a throwaway vault path."""

    def build(**config):
        cfg = {
            "binary_path": str(fake.binary),
            "vault_path": str(tmp_path / "agent-vault"),
            "timeout": 10,
        }
        cfg.update(config)
        return backend_module.SymvaultLoginBackend(cfg)

    return build


@pytest.fixture(autouse=True)
def _no_ambient_symvault(monkeypatch):
    """Never let a test reach a real ``symvault`` on PATH or a real vault passphrase."""
    for name in ("SYMVAULT_PASSPHRASE", "SYMVAULT_VAULT", "SYMVAULT_ALLOW_ENV_PASSPHRASE"):
        monkeypatch.delenv(name, raising=False)
    yield
