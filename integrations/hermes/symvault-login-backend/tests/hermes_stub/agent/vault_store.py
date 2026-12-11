"""Test-double subset of ``agent.vault_store`` (see ``agent/__init__.py``)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional
from urllib.parse import urlsplit

_DEFAULT_PORTS = {"http": 80, "https": 443}
VAULT_KINDS = ("login", "payment", "address", "note")


class VaultError(Exception):
    """The real module's error type; the backend never raises or catches it directly."""


@dataclass(frozen=True)
class VaultItemMeta:
    """Metadata-only view of a vault item.  Never contains secret values."""

    id: str
    kind: str
    label: str
    origin: Optional[str]
    created_at: str
    identifier_type: Optional[str] = None
    identifier: Optional[str] = None
    has_otp: bool = False
    allowed_origins: tuple = field(default=())

    def to_dict(self) -> dict[str, Any]:
        out = {
            "id": self.id,
            "kind": self.kind,
            "label": self.label,
            "origin": self.origin,
            "created_at": self.created_at,
        }
        if self.identifier is not None:
            out["identifier"] = self.identifier
            out["identifier_type"] = self.identifier_type
        if self.has_otp:
            out["has_otp"] = True
        if len(self.allowed_origins) > 1:
            out["allowed_origins"] = list(self.allowed_origins)
        return out


def normalize_origin(url_or_origin: str) -> str:
    """``scheme://host[:port]`` with default ports stripped (same rule as Hermes)."""
    value = (url_or_origin or "").strip()
    if not value:
        raise VaultError("origin is required")
    if "://" not in value:
        raise VaultError(f"origin must include a scheme (got {value!r})")
    parts = urlsplit(value)
    scheme = (parts.scheme or "").lower()
    host = (parts.hostname or "").lower()
    if not scheme or not host:
        raise VaultError(f"could not parse origin from {value!r}")
    if ":" in host:
        host = f"[{host}]"
    try:
        port = parts.port
    except ValueError as exc:
        raise VaultError(f"invalid port in origin {value!r}") from exc
    if port is None or port == _DEFAULT_PORTS.get(scheme):
        return f"{scheme}://{host}"
    return f"{scheme}://{host}:{port}"
