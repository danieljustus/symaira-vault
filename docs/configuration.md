# Configuration Reference

Global config is stored at `$XDG_CONFIG_HOME/symaira-vault/config.yaml`
(default `~/.config/symaira-vault/config.yaml`). The default vault directory is
`$XDG_DATA_HOME/symaira-vault` (default `~/.local/share/symaira-vault`).
When `~/.symvault` exists and the XDG data directory does not, both config and
data fall back to `~/.symvault`; when both data directories exist, XDG takes
precedence. Vault-specific config is stored in the selected vault directory.
Use [`config.yaml.example`](../config.yaml.example) as a commented starting point.

## Environment Variables

- `SYMVAULT_VAULT` — Path to vault directory (default: XDG data path above, with conditional legacy fallback)

Or use the `--vault` flag to override for any command:
```bash
symvault --vault ~/work-vault get aws.secret
```

## config.yaml

```yaml
# ~/.config/symaira-vault/config.yaml — Global configuration (XDG default)

# Default vault directory
vaultDir: ~/.local/share/symaira-vault

# Default agent for MCP (can be overridden via --agent flag)
defaultAgent: default

# Session timeout for OS keyring cache (default: 15m)
sessionTimeout: 15m

# Absolute maximum lifetime for a cached session (default: 8h)
sessionMaxLifetime: 8h

# Unlock method: passphrase or touchid
authMethod: passphrase

# Agent profiles for MCP server
agents:
  default:
    allowedPaths: ["*"]
    canWrite: false
    canManageConfig: false
    approvalMode: none
  claude-code:
    allowedPaths: ["*"]
    canWrite: true
    approvalMode: none

# Vault-specific configuration (optional, can also be in vault/config.yaml)
vault:
  path: ~/my-vault
  default_recipients:
    - age1...

# Git configuration
git:
  auto_push: true
  commit_template: "Update from Symaira Vault"

# MCP server configuration
mcp:
  port: 8080
  bind: 127.0.0.1
  stdio: false
  httpTokenFile: auto
```

## Config Options

| Option | Default | Description |
|--------|---------|-------------|
| `vaultDir` | XDG data path above | Default vault directory, with conditional legacy fallback |
| `defaultAgent` | `default` | Default MCP agent profile |
| `sessionTimeout` | `15m` | OS keyring cache TTL |
| `sessionMaxLifetime` | `8h` | Absolute maximum lifetime of an OS keyring session |
| `authMethod` | `passphrase` | Unlock method: `passphrase` or macOS `touchid` |

## Config secrets live in the vault, not in config.yaml

A secret-bearing `config.yaml` value — any leaf whose name matches
`api_key|api_keys|apikey|apikeys|token|tokens|password|passwords|passphrase|
passphrases|secret|secrets|credential|credentials|webhook|webhooks|private_key|
private_keys` (`base_url`, `rate_limit_per_min` and `allow_private` are
configuration, not secrets, and so is a plural of a non-secret name such as
`hosts`) — belongs in the vault. Migration runs on the first eligible startup
that obtains the vault identity without prompting. The automatic hook skips
`symvault backup`, `symvault restore`, `symvault doctor` and
`symvault config migrate-secrets`: backup and restore do not run migration
before their own checks, `doctor` diagnoses migration state, and
`config migrate-secrets` runs the rule explicitly. Starting the MCP server via
`symvault mcp` runs the hook before it serves requests. See
[automatic config-secret migration](access-approval.md#51-automatic-config-secret-migration)
for when migration is deferred or refused.

After the migration `config.yaml` holds a reference instead of the value:

```yaml
mcp:
  perplexity:
    api_key: symvault://_config/perplexity/api_key#credential
    base_url: https://api.perplexity.ai
```

The value lives in the entry `_config/<provider>/<leaf>` in the field
`credential`, byte-identical to what the document carried. `_config/` is
reserved: `set` and `import` refuse it. These are encrypted vault entries,
so the normal Git and backup allow-lists can include their ciphertext; the
plaintext config and migration artefacts are not default backup members.

The migration is idempotent and journaled in `.config-secret-migration.json`
(`0600`). It keeps the plaintext document as `config.yaml.pre-migration`
(`0600`) until the rewrite is verified, one further resolve succeeds and the
pre-push scan is clean; only then is the copy deleted. A crash at any point is
resumed by the next command — the journal is the authority, the config is the
evidence — and a failure during verification rolls the whole migration back,
restoring the document and deleting only the entries the journal named. The
manual form and the report:

```bash
symvault config migrate-secrets           # key names and phases, never a value
symvault config migrate-secrets --json
```

Migration refusals that need operator action exit `9`. In `access` JSON,
`config_migration_conflict` means journal evidence drift,
`config_secret_conflict` means a migration target already holds a different value,
and `config_secret_rollback_unavailable` means a needed rollback is unavailable.
Journal drift stops migration before writes; a target collision leaves the target
and `config.yaml` unchanged but can leave earlier journaled work in place.
`symvault doctor` reports drift as a FAIL and checks target collisions read-only
when an identity is available without prompting. A collision FAIL names only the
keys. If the vault is locked, the target check is deferred with a pending warning;
startup never raises an approval prompt on its own.

Reading a secret back:

```bash
symvault config get mcp.perplexity.api_key            # prints the reference
symvault config get mcp.perplexity.api_key --reveal   # one config_reveal approval, then the value
symvault config list                                  # references as-is, `***` for any plaintext secret
```

`config list` never resolves a reference and has no reveal mode. It masks every
plaintext secret-bearing leaf of the document — including values nested in
sequences (`providers[0].api_key`, or a list of values under a secret-bearing
key or its plural, `api_keys: [k1, k2]`) — with the same traversal the migration
uses, so a value cannot be masked for one consumer and printed for another. An
unresolvable reference is `config_reference_unresolved` (exit `1`) — never an
empty value. A reference is resolved only behind that one `config_reveal`
approval, whatever the key is called: a hand-written `symvault://` value under a
non-secret key name is not a way around the gate. The same resolver runs in every
consumer (the MCP `perplexity_*` tools release the entry under the
`third_party_send` approval they already ask for).

`config get` classifies by the leaf the requested path **resolves**, not by its
last dotted segment: an indexed element (`mcp.perplexity.api_keys.0`,
`mcp.credentials.1.token`) and a path selecting a secret-bearing subtree
(`mcp.perplexity.api_keys`, `mcp`) need the same `config_reveal` approval, in
text and `--json`. A numeric segment addresses a sequence element; a non-secret
plural element (`hosts.0`) and a numeric mapping key stay printable.

`config get`, `config set`, `config list` and `config validate` follow the
normal vault selection: `--vault`, then `SYMVAULT_VAULT`, then the profile, and
only without any of those `$HOME/.symvault/config.yaml`. A selected vault is
read on its own; the default config file is not consulted at all.

## Agent Profile Options

| Option | Description |
|--------|-------------|
| `allowedPaths` | Path patterns the agent can access (prefix patterns, `*` for all) |
| `canWrite` | Whether the agent can create/update/delete entries |
| `canManageConfig` | Whether the agent can change Symaira Vault auth/config settings via MCP |
| `approvalMode` | `none` (allow all), `deny` (reject writes), `prompt` (degrades to deny with no approval device enrolled; blocks on a paired phone's decision once one is — see [Approval devices](approval-devices.md)) |

## Vault Config Options

| Option | Description |
|--------|-------------|
| `path` | Vault directory path |
| `default_recipients` | Default age recipients for new entries |
| `confirm_remove` | Ask for confirmation before removing recipients |
| `authMethod` | Optional per-vault override: `passphrase` or `touchid` |
| `argon2id_time` | Argon2id time cost parameter (default: 3, floor: 2, ceiling: 16) |
| `argon2id_memory` | Argon2id memory cost parameter in KiB (default: 65536, floor: 19456, ceiling: 2097152) |
| `argon2id_threads` | Argon2id parallelism parameter (default: 4, floor: 1, ceiling: 16) |

## Sync Config Options (filesystem sync / iCloud Drive)

Symaira Vault supports replicating a vault across devices through a filesystem
sync engine (currently iCloud Drive) instead of the built-in git backend. The
Go CLI writes a plain vault directory, so an iCloud container path simply works
as the vault directory — no Apple framework integration is required. This is
what makes the vault usable from the CLI and the clients without operating any
service (ADR 0006, D3/F4).

Enable it with a `sync` block in the vault-specific config:

```yaml
# <vault>/config.yaml
sync:
  method: icloud-drive   # or "git" (default)
```

| Option | Default | Description |
|--------|---------|-------------|
| `sync.method` | `git` | Replication backend: `git` (default, in-tree `.git`) or `icloud-drive` (filesystem sync engine) |

Behavior when `method: icloud-drive`:

- **`.git` stays out of the synced folder.** The git repository is relocated to
  a local-only directory (derived from `XDG_DATA_HOME`), so the sync engine never
  replicates git internals. This reuses the separate-git-directory support from
  #863; the CLI remains the source of truth.
- **Manifest verification on load.** `VerifyManifestIntegrity` and
  `DetectOutOfBandEntries` run when the vault is opened. Out-of-band entries
  (`.age` files present on disk but not in the manifest) are surfaced via
  `Vault.SyncReport` rather than silently rebuilt, so the user can inspect
  changes made directly in the synced folder.
- **Deterministic conflict resolution.** When two devices edit the same entry,
  the higher `EntryMetadata.Version` wins (last-writer-wins). The losing copy
  is preserved as a conflict copy (`<name>.conflict-<timestamp>.age`) so no
  data is ever lost.
- **Keep `.git` out of the synced folder** is the only requirement; the macOS
  and iOS clients consume the same vault directory. Non-Apple platforms continue
  to use the git path.

CloudKit is intentionally not used.

### What a vault commit may contain

`symvault` stages commits by an **explicit allow-list**, never with `git add -A`
over the vault root: `identity.age`, `manifest.age`, `entries/**`,
`versions/**`, `templates/**`, `.gitignore` and a legacy vault's root-level
`*.age` entries. An auto-commit (an entry write, a device join, a passphrase
rotation) therefore cannot sweep configuration or runtime state into history.

A **credential-path deny-list** overrides the allow-list everywhere — staging, the
pre-push scan, backups and `doctor`:

`config.yaml`, `config.yaml.pre-migration`, `mcp-token*`, `mcp-tokens.json`,
`mcp-tokens/**`, `*.token`, `.runtime-access.*`, `.runtime-port`,
`.hk-migration.json`, `.config-secret-migration.json`, `.rotation.*`,
`.oauth-pending/`, `identity.age.prev`, `identity.age.new`, `*.new`,
`*.conflict-*`, `.quarantine/`, `.symvault/`, `.symvault-migrated`, `*.bak`,
`.lock`, logs.

The generated `.gitignore` lists the same names as defence in depth, and
`symvault sync` merges missing lines into an existing file. `symvault git push`
and `symvault sync --push` refuse to publish when the index or an outgoing commit
carries one of those paths, when `config.yaml` holds a plaintext secret-bearing
value, or when the remote URL stores a password in its userinfo. The refusal
names the path, the commit and the key — never a value.

A legacy vault that already tracks `config.yaml` (or another deny-listed file)
is migrated explicitly:

```bash
symvault sync migrate-config
```

It removes those paths from the index in one commit and **keeps the working
files**. History is not rewritten, so anything the repository already published
stays exposed: `symvault doctor` lists the commits, paths and secret-bearing key
names, and the remediation is rotating the affected values
(`symvault auth rotate-passphrase` for the vault, plus rotating each leaked
credential at its provider).

### Conflict copies live in `.quarantine/`

A pull or force pull that would lose a local change preserves it below
`<vault>/.quarantine/` (directory `0700`, files `0600`) instead of the tree root.
Quarantined copies are never committed, never staged and never part of a backup
archive; `symvault doctor` reports `conflict_copies: <n> (.quarantine/)` and
`symvault sync` lists the files it created. A pull that would write a
secret-bearing `config.yaml` or a token store into the worktree is refused before
anything is materialised, and the local file stays byte-identical.

Use `symvault auth status` to inspect the current unlock method and session
cache backend. Use `symvault auth set touchid` on macOS to enable Touch ID
unlock, or `symvault auth set passphrase` to return to passphrase-only unlock.

Touch ID is a convenience layer over the vault passphrase: the passphrase
remains the cryptographic secret and is stored in a biometric-protected macOS
Keychain item when Touch ID is enabled.

## Git Config Options

| Option | Default | Description |
|--------|---------|-------------|
| `auto_push` | `true` | Automatically push after commit |
| `commit_template` | `"Update from Symaira Vault"` | Commit message template |

## MCP Config Options

| Option | Default | Description |
|--------|---------|-------------|
| `port` | `8080` | HTTP server port |
| `bind` | `127.0.0.1` | Bind address |
| `stdio` | `false` | Enable stdio transport |
| `httpTokenFile` | `auto` | Bearer token file path |

## Clipboard Config Options

| Option | Default | Description |
|--------|---------|-------------|
| `auto_clear_duration` | `30` | Seconds before copied secrets are cleared; `0` disables auto-clear |
| `copyByDefault` | `true` | Copy field values to the clipboard by default on a TTY; set `false` to print to stdout |

## Logging Config Options

Logging is configured via environment variables. A `logging` block in `config.yaml` is reserved for future file-based configuration.

| Environment Variable | Default | Description |
|---------------------|---------|-------------|
| `SYMVAULT_LOG_LEVEL` | `warn` | Log level: `debug`, `info`, `warn`, `error` |
| `SYMVAULT_LOG_FORMAT` | `text` | Output format: `text` or `json` |

All log output is written to `os.Stderr` to keep `stdout` clean for stdio MCP transport.

**Example:**
```bash
SYMVAULT_LOG_LEVEL=debug SYMVAULT_LOG_FORMAT=json symvault mcp --stdio
```

## Profiles

Profiles allow switching between multiple vaults without manually specifying paths each time.

### Configuration

Add profiles to your `config.yaml`:

```yaml
profiles:
  work:
    vault: ~/.symvault-work
  family:
    vault: ~/vaults/family
defaultProfile: work
```

### Resolution Order

Vault selection follows this priority, from highest to lowest:

1. `--vault` flag
2. `SYMVAULT_VAULT` environment variable
3. `--profile` flag
4. `SYMVAULT_PROFILE` environment variable
5. `defaultProfile` from config
6. Resolved XDG data path (or conditional legacy fallback)

### Commands

```bash
# List profiles
symvault profile list

# Add a profile
symvault profile add work --vault ~/.symvault-work

# Set default profile
symvault profile use work
```

## Entry Format & Conventions

Vault entry data is stored as a flexible map of key-value pairs (`map[string]any`). While keys are free-form, several well-known keys follow standard conventions across CLI commands, MCP integrations, and client extensions.

### Well-Known Field: `url`

The `url` key associates credentials with web services, domains, or internal network endpoints. It is used by `symvault find --url <value>` and platform integrations (such as iOS AutoFill, ADR 0006 D4) to match stored credentials to requested services.

- **Validation**: URLs must be non-empty, contain no illegal whitespace or control characters, and resolve to a valid hostname or IP address.
- **Scheme Defaulting**: If a scheme is omitted (e.g. `github.com` or `gitlab.company.internal/login`), `https://` is assumed by default.
- **Host Lowercasing**: Hostnames are case-insensitive and normalized to lowercase (e.g. `GITHUB.COM` is stored and indexed as `github.com`).
- **Port Handling**: Default protocol ports (`80` for `http`/`ws`, `443` for `https`/`wss`, `22` for `ssh`/`sftp`, `21` for `ftp`) are stripped during normalization (e.g. `https://github.com:443` normalizes to `github.com`). Non-standard ports (e.g. `http://localhost:3000`, `https://example.com:8443`) are preserved in host matching.
- **Same-Host Matching**: Service lookups match against the normalized host representation, allowing scheme-insensitive and port-normalized queries to find corresponding entries.
- **Encrypted Index**: Host mappings are indexed within the vault's encrypted search index (`.search-index`), preventing unencrypted plaintext leakage of service names on disk.

## Validation

Symaira Vault validates your configuration file on load. You can also manually validate it:

```bash
symvault config validate
```

Use structured JSON output for scripts or CI checks:

```bash
symvault config validate --json
```

### Validation Rules

The following rules are checked:

| Rule | Description |
|------|-------------|
| `vaultDir` | Must not be empty |
| `sessionTimeout` | Must be greater than 0 when present; omit the key to take the default |
| `sessionMaxLifetime` | Must be greater than 0 when present; omit the key to take the default |
| `defaultAgent` | Must reference an agent that exists in `agents` |
| `agents.*.approvalMode` | Must be one of: `none`, `deny`, `prompt`, `auto` |
| `agents.*.allowedPaths` | Each path must be a valid glob pattern |
| `audit.maxFileSize` | Must be greater than 0, if the audit section is present |
| `clipboard.autoClearDuration` | Must be non-negative, if the clipboard section is present |

The file must also contain exactly one YAML document. A second document after a
`---` separator is rejected: only the first was ever read, so anything written
after the separator would have looked active without being so. (A `---` on the
first line is a document start, not a second document, and is fine.)

### JSON Schema

The checked-in `docs/symvault-config.schema.json` does not currently match the
serialized YAML contract (including key casing, optional sections and duration
strings). Do not use it to validate YAML configuration. Use
`config.yaml.example` and `symvault config validate` until the schema is corrected.
