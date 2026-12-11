"""Hermes plugin: Symaira Vault as an optional ``browser_vault`` login backend.

Loading this plugin only *offers* the backend.  Hermes enables it when the
profile sets ``vault.symvault.enabled: true`` (``agent.vault_backend_registry``
requires that explicit opt-in), so installing the plugin changes nothing on its
own.  See README.md for the install/enable steps and the agent-vault profile
the backend expects.
"""

from __future__ import annotations

from typing import Any


def register(ctx: Any) -> None:
    """Register the Symaira Vault login backend with the browser vault.

    The backend module is imported here, not at package import time: the plugin's
    registration is the only place that needs it, and a tool that merely loads
    the package (a packaging or docs check, say) must not pull in ``agent.*``.
    """
    from .backend import SymvaultLoginBackend

    ctx.register_login_backend(SymvaultLoginBackend())
