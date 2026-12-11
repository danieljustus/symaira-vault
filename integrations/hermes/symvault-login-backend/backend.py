"""Symaira Vault as an optional Hermes ``browser_vault`` login backend.

The plugin maps the ``LoginBackend`` contract onto the ``symvault`` CLI's
gated ``access`` group, so ``browser_vault`` can fill a password and mint the
TOTP step while neither value ever enters the agent's context:

======================================  =====================================
``LoginBackend``                        ``symvault``
======================================  =====================================
``list_items``                          ``list`` + ``access fields`` (names,
                                        kinds, version; never a value) plus
                                        one ``access reveal`` of the ``url``
                                        field per entry to learn its exact
                                        origin
``get_meta``                            the same read for one entry
``resolve_password``                    ``access reveal <path> --field
                                        password --expect-version <token>``
``resolve_otp``                         ``access totp <path>
                                        --expect-version <token>`` (code only)
``is_unlocked``                         ``unlock --check`` (never prompts)
======================================  =====================================

Rules this module keeps, and why:

* **No value on an argv, ever.**  Values are printed by the CLI on stdout and
  read here; the password is never an argument, so it cannot show up in a
  process listing, a shell history or a log line.  Captured stdout/stderr is
  parsed and dropped; no code path formats it into an exception or a log
  record.
* **The gate is never bypassed and never prompted.**  Before any value
  operation the plugin reads ``access status`` and proceeds only when
  ``value_gate`` is ``off`` — the documented shape of a dedicated agent vault
  (``docs/access-approval.md`` § 5.3).  A ``required`` vault is refused, so an
  agent process can never pop Touch ID or a terminal prompt from the
  background.  The child is started with ``start_new_session=True`` and
  ``stdin=DEVNULL`` for the same reason.
* **Origins are exact and never guessed.**  An entry is listed only when its
  ``url`` field yields exactly one ``http(s)`` origin.  Several origins, a
  non-web scheme or an unparsable value is refused rather than matched
  loosely.
* **A locked vault is reported as locked.**  ``list_items`` returns ``[]`` and
  logs one non-secret line; nothing prompts.
"""

from __future__ import annotations

import json
import logging
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from agent.vault_backends.base import LoginBackend
from agent.vault_store import VaultItemMeta

logger = logging.getLogger(__name__)

_TIMEOUT_DEFAULT = 30.0
_TIMEOUT_MIN = 5.0
_TIMEOUT_MAX = 300.0
_URL_FIELD = "url"
_PASSWORD_FIELD = "password"
_TOTP_FIELD = "totp"
_HTTP_SCHEMES = ("http", "https")
_TOTP_CODE = re.compile(r"[0-9]{6,10}")
#: Variables the child may see.  Everything else — notably ``SYMVAULT_PASSPHRASE``
#: and every bearer token in this process — is dropped, so the CLI never inherits
#: a credential from the agent (docs/access-approval.md P-A).
_ENV_KEEP = ("PATH", "HOME", "USERPROFILE", "TMPDIR", "TMP", "TEMP", "LANG", "LC_ALL", "XDG_CONFIG_HOME")


class SymvaultError(RuntimeError):
    """A fixed-text failure.  ``str()`` of one never carries a vault value."""


class SymvaultLocked(SymvaultError):
    """The vault is locked (CLI exit 4): the human unlocks, this process never does."""


class SymvaultRefused(SymvaultError):
    """Policy refused the operation (CLI exit 5): approval missing, denied, or not usable here."""


class SymvaultNotFound(SymvaultError):
    """The entry or field does not exist (CLI exit 2)."""


def _exit_error(returncode: int, what: str) -> SymvaultError:
    """Map a ``symvault access`` exit class onto a fixed-text exception.

    The CLI's own stderr is deliberately not read: an error document can quote a
    path or a field name, and one malformed invocation must never be able to
    turn a parse failure into a secret in a log line.
    """
    if returncode == 4:
        return SymvaultLocked(f"{what}: the Symaira Vault is locked")
    if returncode == 5:
        return SymvaultRefused(f"{what}: Symaira Vault policy refused the value read")
    if returncode == 2:
        return SymvaultNotFound(f"{what}: no such entry or field in Symaira Vault")
    if returncode == 3:
        return SymvaultError(f"{what}: the Symaira Vault is not initialized")
    return SymvaultError(f"{what}: symvault failed (exit {returncode})")


def _section(section: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """The ``vault.symvault`` config section, read lazily when none was injected."""
    if section is not None:
        return section
    try:
        from hermes_cli.config import load_config_readonly

        cfg = (load_config_readonly() or {}).get("vault") or {}
    except Exception:  # health: allow BLE001 -- a missing config must not break discovery
        return {}
    live = cfg.get("symvault") if isinstance(cfg, dict) else None
    return live if isinstance(live, dict) else {}


def normalize_origin(url_or_origin: str) -> str:
    """``scheme://host[:port]`` for one URL, using Hermes' own normalizer.

    Imported from ``agent.vault_store`` so an origin produced here compares
    equal to ``page.origin`` by construction instead of by a lookalike rule.
    """
    from agent.vault_store import normalize_origin as hermes_normalize_origin

    return hermes_normalize_origin(url_or_origin)


def _origins_from_url(value: Any) -> Tuple[str, ...]:
    """The distinct web origins one ``url`` field value names.

    Raises :class:`SymvaultError` for anything that is not exactly one web
    origin; the caller then refuses the entry instead of guessing which site a
    credential belongs to.
    """
    if not isinstance(value, str) or not value.strip():
        raise SymvaultError("the url field holds no origin")
    parts = value.split()
    if not parts:
        raise SymvaultError("the url field holds no origin")
    origins: List[str] = []
    for part in parts:
        try:
            scheme = urlsplit(part).scheme.lower()
        except ValueError as exc:
            raise SymvaultError("the url field is not a URL") from exc
        if scheme not in _HTTP_SCHEMES:
            raise SymvaultError("the url field is not an http(s) URL")
        try:
            origin = normalize_origin(part)
        except Exception as exc:  # health: allow BLE001 -- any parse failure refuses the entry
            raise SymvaultError("the url field is not a URL") from exc
        if origin not in origins:
            origins.append(origin)
    if len(origins) != 1:
        raise SymvaultError("the url field names more than one origin")
    return (origins[0],)


class SymvaultLoginBackend(LoginBackend):
    """``browser_vault`` logins stored in Symaira Vault (``symvault:`` handles)."""

    name = "symvault"
    display_name = "Symaira Vault"
    prefix = "symvault:"
    #: Hermes' master-password prompt must never run for this backend: unlocking
    #: is the human's job (`symvault unlock`), not the agent's.
    needs_unlock = False

    def __init__(self, cfg: Optional[dict] = None):
        self._cfg = cfg
        #: ``(path, version) -> origin``; the version token changes whenever the
        #: ciphertext does, so a stale origin can never be reused.
        self._origins: Dict[Tuple[str, str], str] = {}

    # -- configuration -------------------------------------------------------------------------

    def _config(self) -> Dict[str, Any]:
        return _section(self._cfg)

    def _binary(self) -> str:
        explicit = str(self._config().get("binary_path") or "").strip()
        found = explicit or shutil.which("symvault")
        if not found:
            raise SymvaultError("the symvault CLI was not found (install Symaira Vault or set "
                                "vault.symvault.binary_path)")
        return found

    def _vault(self) -> str:
        raw = str(self._config().get("vault_path") or "").strip()
        # The documented unattended location (docs/access-approval.md § 5.3).
        return str(Path(raw or "~/.symvault-agent").expanduser())

    def _timeout(self) -> float:
        try:
            seconds = float(self._config().get("timeout") or _TIMEOUT_DEFAULT)
        except (TypeError, ValueError):
            seconds = _TIMEOUT_DEFAULT
        return min(max(seconds, _TIMEOUT_MIN), _TIMEOUT_MAX)

    def _env(self) -> Dict[str, str]:
        env = {key: os.environ[key] for key in _ENV_KEEP if key in os.environ}
        env["NO_COLOR"] = "1"
        return env

    # -- CLI plumbing --------------------------------------------------------------------------

    def _run(self, tail: List[str], *, what: str, json_output: bool = True) -> str:
        """Run one ``symvault`` command and return its stdout.

        Raises a fixed-text exception for a non-zero exit.  stdout/stderr are
        never attached to the exception: they can hold a value.
        """
        argv = [self._binary(), "--vault", self._vault(), "--color", "never"]
        if json_output:
            argv.append("--json")
        argv.extend(tail)
        try:
            proc = subprocess.run(
                argv,
                env=self._env(),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=self._timeout(),
                check=False,
                # A fresh session has no controlling terminal, so nothing in the
                # CLI can open /dev/tty and ask a human mid-fill.
                start_new_session=True,
            )
        except subprocess.TimeoutExpired as exc:
            raise SymvaultError(f"{what}: symvault timed out") from exc
        except OSError as exc:
            raise SymvaultError(f"{what}: the symvault CLI could not be started") from exc
        if proc.returncode != 0:
            raise _exit_error(proc.returncode, what)
        return proc.stdout or ""

    @staticmethod
    def _document(raw: str, what: str) -> Any:
        try:
            return json.loads(raw) if raw.strip() else None
        except ValueError as exc:
            # The parse error's text quotes document content; keep the message fixed.
            raise SymvaultError(f"{what}: symvault returned no usable JSON") from exc

    def _require_value_gate(self) -> None:
        """Proceed only when this vault releases values without an approval prompt.

        ``security.value_approval: off`` is the documented agent-vault shape.  A
        ``required`` vault would have to ask a human for every read, and this
        process is not allowed to ask: refusing here is what keeps a background
        agent from raising a Touch ID or terminal prompt.
        """
        document = self._document(self._run(["access", "status"], what="access status"),
                                  what="access status")
        state = document.get("value_gate") if isinstance(document, dict) else None
        if state != "off":
            raise SymvaultRefused("value reads need an agent vault with "
                                  "security.value_approval: off; a required vault is never "
                                  "prompted from a background process")
        capabilities = document.get("capabilities") if isinstance(document, dict) else None
        if isinstance(capabilities, dict):
            for verb in ("reveal", "totp"):
                if capabilities.get(verb) is False:
                    raise SymvaultRefused(f"this symvault build does not provide access {verb}")

    # -- reads ---------------------------------------------------------------------------------

    def is_unlocked(self) -> bool:
        """Whether this vault has an active session.  ``unlock --check`` never prompts."""
        try:
            # `unlock` refuses structured output (the real CLI answers
            # "output format json is not supported by 'symvault unlock'"), so this
            # probe runs without --json and only its exit status is read.
            self._run(["unlock", "--check"], what="unlock --check", json_output=False)
        except SymvaultLocked:
            return False
        except SymvaultError:
            return False
        return True

    def _paths(self) -> List[str]:
        document = self._document(self._run(["list"], what="list"), what="list")
        if document is None:
            return []
        if not isinstance(document, list):
            raise SymvaultError("list: symvault returned an unexpected listing")
        out: List[str] = []
        for row in document:
            path = row.get("path") if isinstance(row, dict) else None
            if isinstance(path, str) and path:
                out.append(path)
        return out

    def _fields(self, path: str) -> Optional[Tuple[str, Dict[str, Tuple[str, bool]]]]:
        """``(version, {name: (kind, revealable)})`` — ungated metadata, never a value."""
        try:
            document = self._document(
                self._run(["access", "fields", path], what="access fields"), what="access fields")
        except SymvaultNotFound:
            return None
        if not isinstance(document, dict):
            raise SymvaultError("access fields: symvault returned an unexpected projection")
        version = document.get("version")
        rows = document.get("fields")
        if not isinstance(version, str) or not isinstance(rows, list):
            raise SymvaultError("access fields: symvault returned an unexpected projection")
        fields: Dict[str, Tuple[str, bool]] = {}
        for row in rows:
            if not isinstance(row, dict):
                continue
            field_name, kind = row.get("name"), row.get("kind")
            if isinstance(field_name, str) and isinstance(kind, str):
                fields[field_name] = (kind, row.get("revealable") is True)
        return version, fields

    def _reveal(self, path: str, field: str, version: str) -> str:
        """One gated read of one scalar field.  The value never leaves this call."""
        tail = ["access", "reveal", path, "--field", field, "--expect-version", version]
        document = self._document(self._run(tail, what="access reveal"), what="access reveal")
        value = document.get("value") if isinstance(document, dict) else None
        if not isinstance(value, str):
            raise SymvaultError("access reveal: symvault returned no value")
        return value

    def _origin(self, path: str, version: str) -> str:
        """The single exact origin ``path`` binds, cached by ciphertext version."""
        cached = self._origins.get((path, version))
        if cached is not None:
            return cached
        if not self.is_unlocked():
            raise SymvaultLocked("the Symaira Vault is locked")
        self._require_value_gate()
        origin = _origins_from_url(self._reveal(path, _URL_FIELD, version))[0]
        self._origins[(path, version)] = origin
        return origin

    def _meta_for(self, path: str) -> Optional[VaultItemMeta]:
        """Metadata for one entry, or ``None`` when it is not a fillable login.

        A fillable login has a ``url`` field naming exactly one web origin; every
        other entry is skipped, never listed with a guessed origin.
        """
        projection = self._fields(path)
        if projection is None:
            return None
        version, fields = projection
        if _URL_FIELD not in fields:
            return None
        origin = self._origin(path, version)  # may raise: locked / refused / ambiguous
        has_otp = fields.get(_TOTP_FIELD, ("", False))[0] == _TOTP_FIELD
        return VaultItemMeta(
            id=f"{self.prefix}{path}",
            kind="login",
            label=path,
            origin=origin,
            created_at="",
            identifier_type=None,
            identifier=None,
            has_otp=has_otp,
            allowed_origins=(origin,),
        )

    def list_items(self) -> List[VaultItemMeta]:
        if not self.is_unlocked():
            # Never prompt: the human runs `symvault unlock`.
            logger.info("symvault: %s is locked; no browser logins listed", self._vault())
            return []
        out: List[VaultItemMeta] = []
        try:
            paths = self._paths()
        except SymvaultLocked:
            logger.info("symvault: %s locked during listing; no browser logins listed",
                        self._vault())
            return []
        except SymvaultError as exc:
            logger.info("symvault: cannot list %s (%s)", self._vault(), exc)
            return []
        for path in paths:
            try:
                meta = self._meta_for(path)
            except SymvaultLocked:
                logger.info("symvault: %s locked during listing; no browser logins listed",
                            self._vault())
                return []
            except SymvaultError as exc:
                # One unresolvable entry (no origin, refused read, stale version)
                # must not hide the rest of the vault; the message is fixed text.
                logger.info("symvault: skipping %s (%s)", path, exc)
                continue
            if meta is not None:
                out.append(meta)
        return out

    def get_meta(self, handle: str) -> Optional[VaultItemMeta]:
        path = self._maybe_path(handle)
        if path is None or not self.is_unlocked():
            return None
        try:
            meta = self._meta_for(path)
        except SymvaultError as exc:
            logger.info("symvault: no metadata for %s (%s)", path, exc)
            return None
        return meta if meta is not None and meta.id == handle else None

    # -- value resolution ----------------------------------------------------------------------

    def _maybe_path(self, handle: str) -> Optional[str]:
        """The vault path a handle names, or ``None`` when it is not ours to read."""
        return self._path_of(handle) if self.owns(handle) else None

    def _path_of(self, handle: str) -> str:
        if not isinstance(handle, str) or not handle.startswith(self.prefix):
            raise SymvaultError("handle is outside the symvault namespace")
        path = handle[len(self.prefix):]
        if not path or any(ch in path for ch in ("\x00", "\n", "\r")):
            raise SymvaultError("handle is not a vault path")
        return path

    def _bindable(self, path: str) -> Tuple[str, Dict[str, Tuple[str, bool]]]:
        """The entry's projection, with its origin bound to exactly one page."""
        projection = self._fields(path)
        if projection is None:
            raise SymvaultNotFound("no such entry in Symaira Vault")
        version, fields = projection
        if _URL_FIELD not in fields:
            raise SymvaultError("the entry has no url field; it is not bound to a website")
        self._origin(path, version)  # refuses when the origin is ambiguous
        return version, fields

    def resolve_password(self, handle: str) -> str:
        path = self._path_of(handle)
        version, fields = self._bindable(path)
        if _PASSWORD_FIELD not in fields:
            raise SymvaultNotFound("the entry has no password field")
        if not fields[_PASSWORD_FIELD][1]:
            raise SymvaultRefused("the entry's password field is not revealable")
        return self._reveal(path, _PASSWORD_FIELD, version)

    def resolve_otp(self, handle: str) -> Optional[str]:
        path = self._path_of(handle)
        version, fields = self._bindable(path)
        if _TOTP_FIELD not in fields or fields[_TOTP_FIELD][0] != _TOTP_FIELD:
            return None  # nothing stored: Hermes asks the user for the code
        tail = ["access", "totp", path, "--expect-version", version]
        document = self._document(self._run(tail, what="access totp"), what="access totp")
        code = document.get("code") if isinstance(document, dict) else None
        if not isinstance(code, str) or not _TOTP_CODE.fullmatch(code):
            raise SymvaultError("access totp: symvault returned no code")
        return code
