"""Behaviour of the Symaira Vault browser-login backend against a fake CLI.

Every test runs the backend exactly as Hermes would: it spawns a real
executable, so argv shape, exit classes and JSON parsing are covered.  The
secret-hygiene tests use canary values that must never appear in metadata, an
exception's text, or a log record.
"""

from __future__ import annotations

import json
import logging

import pytest

from support import (
    CANARY_CODE,
    CANARY_PASSWORD,
    CANARY_TOTP_SEED,
    CANARY_USERNAME,
    backend_module,
    entry,
)


def _meta_dicts(metas):
    return [meta.to_dict() if hasattr(meta, "to_dict") else meta for meta in metas]


# -- listing ------------------------------------------------------------------------------------


def test_list_items_reports_metadata_only(fake, make_backend):
    fake.write_state(entries={"github/work": entry()})
    backend = make_backend()

    metas = backend.list_items()

    assert len(metas) == 1
    meta = metas[0]
    assert meta.id == "symvault:github/work"
    assert meta.kind == "login"
    assert meta.origin == "https://github.test"
    assert meta.allowed_origins == ("https://github.test",)
    assert meta.has_otp is True
    # The username is a value in Symaira Vault (masked in every structured read),
    # so the plugin never claims it as metadata.
    assert meta.identifier is None
    # Listing needs the ungated projections and one gated read of `url` only.
    assert fake.value_ops() == [["access", "reveal", "github/work", "--field", "url",
                                "--expect-version", "0011223344556677"]]


def test_list_items_skips_entries_without_a_url(fake, make_backend):
    fake.write_state(entries={"github/work": entry()})
    state = json.loads(fake.state_path.read_text(encoding="utf-8"))
    # An entry with no url field at all, as `access fields` reports it.
    state["entries"]["api/token"] = {"version": "aabbccddeeff0011",
                                     "fields": {"token": {"kind": "string", "value": "x"}}}
    fake.state_path.write_text(json.dumps(state), encoding="utf-8")

    metas = make_backend().list_items()

    assert [meta.id for meta in metas] == ["symvault:github/work"]


def test_list_items_returns_empty_when_locked(fake, make_backend, caplog):
    fake.write_state(unlocked=False, entries={"github/work": entry()})
    backend = make_backend()

    with caplog.at_level(logging.DEBUG):
        assert backend.list_items() == []

    # A locked vault is reported, never prompted: no value verb ran.
    assert fake.value_ops() == []
    assert any("locked" in record.getMessage().lower() for record in caplog.records)


def test_is_unlocked_uses_the_non_prompting_check(fake, make_backend):
    fake.write_state(unlocked=False, entries={"github/work": entry()})
    backend = make_backend()

    assert backend.is_unlocked() is False
    assert fake.commands() == [["unlock", "--check"]]
    # `unlock` refuses structured output on the real CLI; asking for it would be
    # a false "locked" on every call.
    assert all("--json" not in argv for argv in fake.calls())
    assert fake.value_ops() == []

    fake.write_state(unlocked=True, entries={"github/work": entry()})
    assert make_backend().is_unlocked() is True


# -- resolution ---------------------------------------------------------------------------------


def test_resolve_password_reveals_the_password_field_only(fake, make_backend):
    fake.write_state(entries={"github/work": entry(password=CANARY_PASSWORD)})
    backend = make_backend()

    assert backend.resolve_password("symvault:github/work") == CANARY_PASSWORD

    reveals = [words for words in fake.commands() if words[:2] == ["access", "reveal"]]
    # The bind check reads the entry's url once (then it is cached by version);
    # the value read is the password field and nothing else.
    assert reveals == [
        ["access", "reveal", "github/work", "--field", "url",
         "--expect-version", "0011223344556677"],
        ["access", "reveal", "github/work", "--field", "password",
         "--expect-version", "0011223344556677"],
    ]
    # The value travelled on stdout only; no argv word carries it.
    for argv in fake.calls():
        assert CANARY_PASSWORD not in argv


def test_resolve_password_refuses_a_handle_outside_its_namespace(fake, make_backend):
    fake.write_state(entries={"github/work": entry()})
    backend = make_backend()

    with pytest.raises(backend_module.SymvaultError):
        backend.resolve_password("bw:github/work")
    assert fake.calls() == []


def test_resolve_password_reports_a_missing_entry(fake, make_backend):
    fake.write_state(entries={"github/work": entry()})
    backend = make_backend()

    with pytest.raises(backend_module.SymvaultError):
        backend.resolve_password("symvault:github/other")
    assert fake.value_ops() == []


def test_resolve_otp_returns_the_code_only(fake, make_backend):
    fake.write_state(entries={"github/work": entry(code=CANARY_CODE)})
    backend = make_backend()

    assert backend.resolve_otp("symvault:github/work") == CANARY_CODE
    totp_calls = [words for words in fake.commands() if words[:2] == ["access", "totp"]]
    assert totp_calls == [["access", "totp", "github/work", "--expect-version",
                           "0011223344556677"]]
    # Only the code came back; the fake returns no seed and no argv names one.
    assert CANARY_TOTP_SEED not in json.dumps(fake.calls())


def test_resolve_otp_returns_none_without_a_stored_seed(fake, make_backend):
    fake.write_state(entries={"github/work": entry(totp=False)})
    backend = make_backend()

    assert backend.resolve_otp("symvault:github/work") is None
    assert [words for words in fake.commands() if words[:2] == ["access", "totp"]] == []


def test_get_meta_round_trips_the_handle(fake, make_backend):
    fake.write_state(entries={"github/work": entry()})
    backend = make_backend()

    meta = backend.get_meta("symvault:github/work")
    assert meta is not None and meta.id == "symvault:github/work"
    assert backend.get_meta("symvault:github/missing") is None
    assert backend.get_meta("bw:github/work") is None


# -- origin rules -------------------------------------------------------------------------------


def test_an_ambiguous_origin_is_refused_not_guessed(fake, make_backend, caplog):
    fake.write_state(entries={
        "github/work": entry(url="https://github.test/login https://gitlab.test/login"),
    })
    backend = make_backend()

    with caplog.at_level(logging.DEBUG):
        assert backend.list_items() == []
        assert backend.get_meta("symvault:github/work") is None
        with pytest.raises(backend_module.SymvaultError) as raised:
            backend.resolve_password("symvault:github/work")

    assert "origin" in str(raised.value)
    assert any("skipping" in record.getMessage().lower() for record in caplog.records)
    # The entry never becomes fillable: no password was released for it.
    assert [words for words in fake.value_ops() if "--field" in words and "password" in words] == []


def test_a_non_web_url_is_not_a_fill_target(fake, make_backend):
    fake.write_state(entries={"android/app": entry(url="androidapp://com.example.app")})

    assert make_backend().list_items() == []


def test_the_origin_is_reused_until_the_ciphertext_changes(fake, make_backend):
    fake.write_state(entries={"github/work": entry()})
    backend = make_backend()

    first = backend.list_items()
    second = backend.list_items()
    assert [meta.origin for meta in first] == [meta.origin for meta in second]
    assert len(fake.value_ops()) == 1  # one gated url read, cached by version

    fake.write_state(entries={"github/work": entry(version="ffeeddccbbaa9988",
                                                   url="https://github-enterprise.test/sso")})
    third = backend.list_items()
    assert [meta.origin for meta in third] == ["https://github-enterprise.test"]
    assert len(fake.value_ops()) == 2


def test_a_url_path_and_default_port_collapse_to_the_page_origin(fake, make_backend):
    fake.write_state(entries={"github/work": entry(url="https://github.test:443/login?next=/home")})
    assert [meta.origin for meta in make_backend().list_items()] == ["https://github.test"]


# -- the value gate -----------------------------------------------------------------------------


def test_a_required_gate_is_refused_before_any_value_call(fake, make_backend):
    fake.write_state(value_gate="required", entries={"github/work": entry()})
    backend = make_backend()

    assert backend.list_items() == []
    with pytest.raises(backend_module.SymvaultRefused):
        backend.resolve_password("symvault:github/work")

    # Nothing that could prompt a human ran: only status/fields/list probes.
    assert fake.value_ops() == []
    for words in fake.commands():
        assert words[:2] in (["access", "status"], ["list"], ["unlock", "--check"],
                             ["access", "fields"])


def test_a_build_without_the_reveal_verb_is_refused(fake, make_backend):
    fake.write_state(entries={"github/work": entry()},
                     capabilities={"fields": True, "reveal": False, "totp": True})

    assert make_backend().list_items() == []
    assert fake.value_ops() == []


# -- secret hygiene -----------------------------------------------------------------------------


def test_no_value_reaches_metadata_errors_or_logs(fake, make_backend, caplog):
    """Canaries: password, username and code never appear outside a resolver's return value."""
    fake.write_state(entries={
        "github/work": entry(password=CANARY_PASSWORD, username=CANARY_USERNAME, code=CANARY_CODE),
        "github/broken": entry(url="not-a-url"),
    })
    backend = make_backend()
    secrets = (CANARY_PASSWORD, CANARY_USERNAME, CANARY_CODE, CANARY_TOTP_SEED)

    with caplog.at_level(logging.DEBUG):
        metas = backend.list_items()
        assert backend.get_meta("symvault:github/work") is not None
        assert backend.resolve_password("symvault:github/work") == CANARY_PASSWORD
        assert backend.resolve_otp("symvault:github/work") == CANARY_CODE
        errors = []
        for handle in ("symvault:github/broken", "symvault:github/missing", "symvault:"):
            for call in (backend.resolve_password, backend.resolve_otp, backend.get_meta):
                try:
                    call(handle)
                except backend_module.SymvaultError as exc:
                    errors.append(str(exc))

    metadata = json.dumps(_meta_dicts(metas))
    log_text = "\n".join(record.getMessage() for record in caplog.records)
    argv_text = json.dumps(fake.calls())
    for secret in secrets:
        assert secret not in metadata
        assert secret not in log_text
        assert secret not in argv_text
        assert all(secret not in message for message in errors)


def test_a_malformed_document_is_refused_without_quoting_it(fake, make_backend):
    backend = make_backend()
    # A CLI that reports a session but answers every other command with a
    # document containing a secret. The parse error must not quote it.
    fake.binary.write_text(
        "#!/bin/sh\ncase \"$*\" in *unlock*) exit 0 ;; esac\n"
        "printf 'CANARY-PASSWORD-7f3a{, not json'\n",
        encoding="utf-8",
    )
    fake.binary.chmod(0o755)

    with pytest.raises(backend_module.SymvaultError) as raised:
        backend.resolve_password("symvault:github/work")

    assert "CANARY" not in str(raised.value)
    assert "no usable JSON" in str(raised.value)


def test_a_missing_cli_fails_closed(tmp_path, monkeypatch):
    backend = backend_module.SymvaultLoginBackend({
        "binary_path": str(tmp_path / "nope" / "symvault"),
        "vault_path": str(tmp_path / "vault"),
    })
    monkeypatch.setenv("PATH", "")

    # An unreachable CLI is a locked/unusable vault, not an exception the tool
    # has to interpret: the list is empty and a fill raises a fixed error.
    assert backend.is_unlocked() is False
    assert backend.list_items() == []
    with pytest.raises(backend_module.SymvaultError):
        backend.resolve_password("symvault:github/work")


# -- configuration ------------------------------------------------------------------------------


def test_config_is_read_lazily_and_clamped(tmp_path, monkeypatch):
    import sys
    import types

    seen = {}

    def fake_config():
        seen["called"] = True
        return {"vault": {"symvault": {"vault_path": str(tmp_path / "v"), "timeout": 1}}}

    package = types.ModuleType("hermes_cli")
    package.__path__ = []  # type: ignore[attr-defined]
    config_module = types.ModuleType("hermes_cli.config")
    config_module.load_config_readonly = fake_config  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "hermes_cli", package)
    monkeypatch.setitem(sys.modules, "hermes_cli.config", config_module)
    backend = backend_module.SymvaultLoginBackend()

    assert backend._vault() == str(tmp_path / "v")
    assert backend._timeout() == backend_module._TIMEOUT_MIN
    assert seen.get("called") is True


def test_the_default_vault_is_the_documented_agent_vault():
    backend = backend_module.SymvaultLoginBackend({})
    assert backend._vault().endswith(".symvault-agent")


def test_registration_declares_a_plain_plugin_namespace():
    backend = backend_module.SymvaultLoginBackend({})
    assert backend.name == "symvault"
    assert backend.prefix == "symvault:"
    assert backend.needs_unlock is False
    assert backend.owns("symvault:a/b") and not backend.owns("bw:a/b")
