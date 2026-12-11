# Symaira Vault login backend for Hermes (`browser_vault`)

An **optional, default-off** Hermes plugin that lets `browser_vault` sign an
agent into a website with a password and a TOTP code stored in Symaira Vault —
without either value entering the agent's context.

This directory is a Hermes *plugin package* (`plugin.yaml` + `__init__.py` with
`register(ctx)`). It is shipped inside the Symaira Vault repository for
convenience only: **nothing in the Rust core, the CLI or the MCP server depends
on it, and Hermes is not a dependency of Symaira Vault.**

## What it maps

| `LoginBackend` | `symvault` | Notes |
|---|---|---|
| `is_unlocked` | `unlock --check` | Never prompts; a locked vault reports locked. |
| `list_items` | `list` + `access fields` | Metadata only: paths, field names, field kinds, ciphertext version. |
| `get_meta` | `access fields` (+ the `url` read below) | One entry. |
| `resolve_password` | `access reveal <path> --field password --expect-version <token>` | One gated read, one audited release. |
| `resolve_otp` | `access totp <path> --expect-version <token>` | Returns the 6–10 digit code only; the seed never leaves the vault. |

`list_items` additionally reads one field per entry: `url`. In Symaira Vault a
URL is *a value* (`docs/access-approval.md` § 1), so the origin a login may be
filled on can only come from a gated read. It happens once per entry per
ciphertext version and is cached in the backend instance.

## What it never does

- No password, TOTP seed or code is ever passed on an argv, written to a log,
  put in an exception message, or returned to the agent: `browser_vault` types
  the value into the page, this backend only hands it the value from the CLI's
  stdout.
- It never asks a human for anything. The CLI child is started in its own
  session with `stdin` closed, and the backend reads `access status` first and
  proceeds only when `value_gate` is `off`. On a `required` vault every read is
  refused instead of opening a Touch ID or terminal prompt from a background
  process.
- It never guesses an origin. An entry whose `url` field names zero, two or
  more web origins, or a non-`http(s)` URL, is not listed and cannot be filled.

## Requirements

- `symvault` **0.26 or newer** — the plugin uses the gated `access` group
  (`access status|fields|reveal|totp`) documented in
  [`docs/access-approval.md`](../../../docs/access-approval.md).
- A **dedicated agent vault** with `security.value_approval: off`, not the main
  vault. This is the documented shape for unattended callers; a `required` vault
  refuses the reads (by design) so nothing can be listed or filled from it.

  ```bash
  symvault init ~/.symvault-agent
  symvault --vault ~/.symvault-agent unlock --ttl 8h
  symvault --vault ~/.symvault-agent config set security.value_approval off
  symvault --vault ~/.symvault-agent access status     # expect value_gate: off
  ```

  Move only the login entries the agent may fill into that vault with
  `symvault access migrate` (one approval per field, on the main vault):

  ```bash
  symvault access fields github/work                            # main vault
  symvault --vault ~/.symvault-agent access migrate github/work \
    --field url      --expect-version <token>  --to ~/.symvault-agent --to-path github/work
  symvault --vault ~/.symvault-agent access migrate github/work \
    --field password --expect-version <token>  --to ~/.symvault-agent --to-path github/work
  ```

  (Repeat per field; `access migrate` copies one scalar at a time and refuses
  object fields, so a `totp` seed is stored directly in the agent vault with
  `symvault --vault ~/.symvault-agent set github/work --totp-secret …` — that
  flag is visible in a process listing, so paste it at a terminal, not in a
  script.)

## Entry shape

An entry is fillable when it has:

| Field | Kind | Required | Purpose |
|---|---|---|---|
| `url` | string, exactly one `http(s)` URL | yes | The origin the login binds to (exact match, no wildcards). |
| `password` | string | yes | Filled into the password input. |
| `totp` | TOTP object with a `secret` | no | `enter_code` mints the code automatically. |

Other fields (including `username`) are never read by this backend: in Symaira
Vault they are values, not metadata, so `browser_vault` reports no identifier
and the agent asks the user for it.

## Install and enable

The plugin must be **installed where Hermes accepts a login backend**. Hermes
admits `register_login_backend` only from bundled plugins and from catalog
installs pinned at tier `verified` or `official`
(`hermes_cli/plugins_cmd_catalog.py:login_backend_provenance_error`). A plain
local-directory or Git-URL install loads but the registration is refused with:

> password-manager login backends are accepted only from plugins bundled with
> Hermes or installed from the Hermes plugin catalog at tier verified or
> official (published by the password-manager vendor itself or by Nous); this
> plugin was not installed from the Hermes plugin catalog (a local directory or
> Git URL install)

Use one of:

1. **Bundled** — place this directory under `<hermes-agent>/plugins/symvault/`
   in the Hermes checkout/bundle (the route Hermes itself controls).
2. **Catalog** — publish it in the Hermes plugin catalog and install it from
   there at `verified`/`official` tier (`hermes plugins install <name>`), which
   records the provenance the admission rule reads.

Then enable it explicitly for the profile that should use it
(`~/.hermes/config.yaml`):

```yaml
vault:
  symvault:
    enabled: true                 # default off; nothing is registered without this
    vault_path: ~/.symvault-agent # default: ~/.symvault-agent
    # binary_path: /path/to/symvault   # default: `symvault` on PATH
    # timeout: 30                      # seconds per CLI call, clamped to 5..300
```

Restart Hermes (or reload plugins) and check:

```bash
hermes plugins list                 # the plugin is loaded, not in error
hermes config get vault.symvault.enabled
```

Then, in a browser task on the login page:

```
browser_vault action=list
```

Expected: handles of the form `symvault:<entry path>`, each with the exact
`origin`, `has_otp` where a TOTP seed is stored, and no `identifier`. `fill`
uses the password; `enter_code` uses the TOTP code.

## Behaviour worth knowing

- **Locked vault** → `list` shows no symvault items and nothing prompts. Unlock
  from a terminal (`symvault --vault ~/.symvault-agent unlock`), then list again.
- **`required` vault** → no items, no fill; the plugin logs one non-secret line
  explaining the gate. This is deliberate: an agent process must never raise an
  approval dialog.
- **Plugin failures are opaque by contract.** Hermes replaces a plugin backend's
  exception text with a fixed message, so the agent sees "The symvault login
  backend failed." rather than the symvault error. Diagnose with
  `symvault --vault ~/.symvault-agent access status` and Hermes' debug log.
- **Identifiers/usernames are not provided** (see the entry shape above).
- **SMS/email codes and push approvals are out of scope**: the plugin only mints
  a code from a stored `totp` seed; otherwise Hermes asks the user.

## Tests

The suite runs without Hermes and without a real vault: a vendored copy of the
`agent.vault_store` / `agent.vault_backends.base` contract plus a fake `symvault`
executable driven by a JSON state file.

```bash
cd integrations/hermes/symvault-login-backend
PYTHONDONTWRITEBYTECODE=1 python3 -m pytest -q -p no:cacheprovider
```

`tests/test_hermes_contract.py` additionally loads the plugin through the real
Hermes `LoginBackend`, `PluginLoginBackend` and `static_name` admission rules and
is skipped when no Hermes checkout is present (set `HERMES_AGENT_REPO` to point at
one). The repository's CI has no Python test job, so this suite is run locally;
see the task notes in `docs/agent-integration.md`.
