"""Test double for the parts of the Hermes ``agent`` package the plugin imports.

This is NOT a copy of Hermes: it is the smallest faithful surface the backend
needs — ``VaultItemMeta`` (metadata-only item view) and ``normalize_origin``
(``scheme://host[:port]`` with default ports stripped) from
``agent.vault_store``, plus ``LoginBackend``/``UnlockRequired`` from
``agent.vault_backends.base``.  ``tests/test_hermes_contract.py`` runs the same
backend against the real classes when a Hermes checkout is present, so a drift
between this stub and the real contract shows up there instead of silently
passing here.
"""
