"""Test double for ``agent.vault_backends.base`` (contract shape only)."""

from __future__ import annotations

from abc import ABC, abstractmethod
from contextlib import AbstractContextManager, nullcontext
from typing import Optional

from agent.vault_store import VaultItemMeta


class UnlockRequired(Exception):
    """The backend is locked for this session."""

    def __init__(self, backend: "LoginBackend"):
        super().__init__(f"{backend.display_name} is locked")
        self.backend = backend


class LoginBackend(ABC):
    name: str
    display_name: str
    prefix: str
    needs_unlock: bool = False

    def owns(self, handle: str) -> bool:
        return handle.startswith(self.prefix)

    def is_unlocked(self) -> bool:
        return True

    def fill_context(self) -> AbstractContextManager:
        return nullcontext()

    @abstractmethod
    def list_items(self) -> list[VaultItemMeta]: ...

    @abstractmethod
    def get_meta(self, handle: str) -> Optional[VaultItemMeta]: ...

    @abstractmethod
    def resolve_password(self, handle: str) -> str: ...

    def resolve_otp(self, handle: str) -> Optional[str]:
        return None

    def resolve_secret(self, handle: str) -> dict[str, str]:
        return {"password": self.resolve_password(handle)}
