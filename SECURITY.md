# Security Policy

## Supported Versions

Symaira Vault currently follows the public v0.x release line. Security reports
are accepted for the latest public v0.x release. Snapshots and local builds are
unsupported except where a maintainer explicitly requests reproduction details
for a current fix.

| Version                   | Supported         | Notes                                                   |
| ------------------------- | ----------------- | ------------------------------------------------------- |
| v0.x                      | :white_check_mark: | Current public self-hosted release line                 |
| Snapshots and local builds | :x:               | Reproduce on the latest stable release before reporting |

### Stable Security Support

We prioritize vulnerability fixes based on impact. Fixes may ship as a patch
release, documentation update, or configuration guidance. Unsupported snapshots
and local builds do not receive maintenance releases or backports.

## Reporting a Vulnerability

We take security vulnerabilities seriously. If you discover a security issue, please report it responsibly.

### Reporting Process

1. **Do NOT** open a public GitHub issue for security vulnerabilities
2. Submit a private vulnerability report via [GitHub Security Advisories](https://github.com/danieljustus/symaira-vault/security/advisories/new)
3. Include the following in your report:
   - Description of the vulnerability
   - Steps to reproduce the issue
   - Potential impact of the vulnerability
   - Any suggested fixes (optional)

### What to Expect

- **Initial Response**: Within 48 hours, we will acknowledge receipt of your report
- **Status Update**: We aim to provide a timeline for when a fix will be available
- **Credit**: With your permission, we will credit you in the security advisory (if public)
- **Disclosure**: We follow a coordinated disclosure process

### Scope

The following are within scope for vulnerability reports:
- Encryption implementation (age X25519 + ChaCha20-Poly1305)
- Passphrase handling and storage
- Session management and keyring integration
- MCP server security (stdio and HTTP modes)
- Vault file format and entry encryption

The following are **out of scope**:
- Social engineering attacks
- Physical security of the user's machine
- Third-party dependencies (report to their respective maintainers)

## Known Vulnerabilities

**No known vulnerabilities at this time.**

For historical security advisories, see the [Security Advisories](https://github.com/danieljustus/symaira-vault/security/advisories) page.

## Release Artifact Verification

Symaira Vault releases publish SHA-256 checksums for downloadable artifacts. To verify
a downloaded artifact:

```bash
sha256sum --check symaira-vault_VERSION_checksums.txt
```

On macOS, use `shasum -a 256 --check symaira-vault_VERSION_checksums.txt` if
`sha256sum` is not installed.

## Security-Related Configuration

### Update Checker TLS Configuration

The `symvault update check` command queries the GitHub API for the latest release.
All outbound HTTPS connections from the update checker enforce **TLS 1.3** as the
minimum protocol version. Connections to servers that do not support TLS 1.3
will be rejected.

TLS certificate verification errors produce a user-friendly error message:

```
update check failed: TLS certificate verification error - ...
```

This ensures that:
- Downgrade attacks to TLS 1.2 or earlier are prevented
- Certificate validation failures are clearly communicated
- The update channel cannot be intercepted by malicious endpoints with weak TLS configurations

### Vault Permissions

Ensure your vault directory has appropriate access controls:

```bash
# Restrict vault directory access (Unix-like systems)
chmod 700 ~/.symvault
chmod 600 ~/.symvault/identity.age
```

### Prompt Injection & Agent Safety

Symaira Vault exposes vault credentials to LLM agents via the MCP server. That
makes prompt injection (OWASP LLM01, MITRE ATLAS AML.T0051) the primary
threat class for this surface. The full threat model — covering direct and
indirect prompt injection, tool poisoning, sensitive-information disclosure,
path traversal, and excessive agency — lives in
[`docs/threat-model.md`](docs/threat-model.md).

Headline defenses:

- **Central output chokepoint** — every MCP tool response passes through
  a three-phase sanitizer (Unicode NFKC, dangerous-Unicode strip, byte-level
  ANSI/XML/HTML scrubber) in `internal/mcp/render.go` before reaching the
  LLM. Implemented as a single chokepoint so no handler can opt out.
- **Out-of-band TTY approval** for all Critical-tier tools (`set_entry_field`,
  `delete_entry`, `execute_api_request`, `secure_input`,
  `request_credential`). The TTY is a separate channel from the MCP
  transport so a jailbroken agent cannot self-approve.
- **Sealing** for high-classification secrets — agents receive an opaque
  `op://path/field` handle by default and must explicitly call
  `secret_unseal` (with its own approval) to reveal a value.
- **Compile-time taint system** (`internal/vault/taint/`, enforced by the
  custom `passlint` linter) — `Untrusted` values cannot be stringified by
  accident; the type's `Format()` emits `<untrusted:Source>` instead of
  content for any `%s/%v/%q`.
- **Token-scoped tool & path allowlists**, constant-time token comparison,
  rate-limiting, and audit logging on every call.
- **Anomaly detection** — desktop notifications for canary access, sweep
  patterns, request-rate spikes, and off-hours activity.

If you are integrating an agent profile, start from
[`docs/agent-integration.md`](docs/agent-integration.md) (metadata-first
adoption pattern) and review the [`hermes-safe-adoption.md`](docs/hermes-safe-adoption.md) gates.

### MCP Server Security

#### Stdio Mode (Recommended for Local Agents)

- Uses process isolation; no network exposure
- Agent permissions controlled via `approvalMode` setting

#### HTTP Mode

- Binds to `127.0.0.1` only (localhost) — not exposed to network
- Bearer token authentication required
- Token auto-generated and stored at `<vault>/mcp-token`
- Agent identified per-request via `X-Symaira-Agent` header
- Max request body size: 1MB (requests exceeding this return 413 Request Entity Too Large)

**Security recommendations for HTTP mode:**
- Never expose the MCP server port to the network
- Use `approvalMode: deny` or `approvalMode: prompt` for untrusted agents
- **Cleartext tokens on loopback**: When TLS is disabled (the default for loopback), bearer tokens are transmitted in cleartext over the loopback interface. While loopback traffic is generally safe from remote attackers, other local processes with sufficient privileges can sniff loopback traffic. For highest security, enable TLS or use stdio mode (`symvault mcp --stdio`).

#### Metrics Endpoint

The `/metrics` endpoint exposes Prometheus-format metrics for **local monitoring only**. This is not outbound telemetry — metrics are served on-request to local monitoring tools and never transmitted to external services.

- On loopback binds (`127.0.0.1`, `::1`, `localhost`), `/metrics` is accessible without authentication
- On non-loopback binds, `/metrics` requires bearer token authentication by default
- This behavior is controlled via the `metrics_auth_required` config option:

```yaml
mcp:
  metrics_auth_required: true   # default: require auth on non-loopback binds
```

Setting `metrics_auth_required: false` allows anonymous access to `/metrics` when bound to non-local addresses. Only disable this if you have other access controls (e.g., firewall rules or reverse-proxy auth) in place.

#### Scoped Token Rotation

Use a separate scoped token for each HTTP agent and rotate it by agent name:

```bash
symvault agent token rotate <agent>
```

This revokes every active scoped token for that agent and prints the replacement
raw token exactly once. Update the agent's configuration immediately, and do not
put the token in shell history, logs, source control, or chat.

#### Safe Agent Setup and Explicit Token Export

Normal HTTP setup creates a scoped token, stores it in a private per-agent token
file, and updates the detected client configuration without printing the raw
token:

```bash
symvault agent install claude-code --http --config-only
```

The command reports only the token ID and affected paths. If you explicitly need
a new raw token for manual configuration, create it directly:

```bash
symvault agent token new <agent> --tools list_entries --ttl 24h
```

The raw token is shown exactly once. Copy it directly to the intended client;
do not capture it in shell history, logs, source control, or chat.

### Multi-User Vaults and MCP

When using shared vaults with recipients (multiple people who can decrypt entries), MCP write operations (`set_entry_field`) preserve multi-recipient encryption. Unlike a plain `vault.WriteEntry` which only encrypts for the current user, MCP writes use `MergeEntryWithRecipients` (for updates) or `WriteEntryWithRecipients` (for new entries) to ensure all configured recipients can continue to decrypt the entry.

This means agents can safely update shared vault entries without breaking access for other recipients.

### Agent Configuration Security

```yaml
# ~/.symvault/config.yaml
agents:
  # Trusted local agents
  claude-code:
    allowedPaths: ["*"]
    canWrite: true
    approvalMode: none

  # Untrusted or external agents
  external-agent:
    allowedPaths: ["public/*", "work/*"]
    canWrite: false
    approvalMode: deny
```

#### Field Redaction for Sensitive Data

Agents can be configured to have sensitive fields redacted from `get_entry` responses using `redactFields`:

```yaml
agents:
  # Agent that should not see TOTP secrets
  readonly-agent:
    allowedPaths: ["*"]
    canWrite: false
    redactFields: ["totp.secret"]
```

When `totp.secret` is redacted, the agent receives `[REDACTED]` instead of the actual TOTP seed. The `generate_totp` tool continues to work normally for generating TOTP codes.

Supported patterns:
- `"totp.secret"` - redacts the TOTP secret field specifically
- `"*"` - redacts all fields (use with caution)

**Recommendation**: For agents that only need TOTP codes, configure `redactFields: ["totp.secret"]` and use the `generate_totp` tool instead of `get_entry`.

### Touch ID / Biometric Authentication (macOS)

Symaira Vault supports optional Touch ID authentication for vault unlock on macOS. When enabled, Touch ID is used instead of typing your passphrase for unlock, while still maintaining secure keyring-cached session storage.

#### Setup

Set the auth method with the CLI:

```bash
symvault auth set touchid
```

Or add to your config (`~/.symvault/config.yaml` or vault `config.yaml`):

```yaml
authMethod: touchid
```

Legacy `useTouchID: true` and `vault.useTouchID: true` are still accepted for
backward compatibility. Prefer `authMethod: touchid` for new configs.

You can switch back at any time:

```bash
symvault auth set passphrase
```

#### How It Works

1. Enabling Touch ID validates your passphrase or active session
2. The passphrase is stored in a biometric-protected macOS Keychain item
3. On subsequent unlocks, Touch ID prompts instead of passphrase
4. If Touch ID succeeds, the passphrase is retrieved from Keychain
5. If Touch ID fails or is cancelled, interactive CLI commands fall back to a passphrase prompt

#### Limitations

- **macOS only**: Touch ID requires macOS with Touch ID hardware. Linux uses the
  direct `passphrase_tty` value-approval route; it has no helper, DP store or
  macOS approval primitive. No Windows or macOS Intel artefact is published.
- **Data-protection Keychain**: in the signed cask install, session material
  lives in DP items in access group `M4744F3TAA.com.symaira.symvault`, not in
  the legacy login keyring. Unentitled tools cannot read those items.
- **Not a replacement for the passphrase**: the passphrase remains the ultimate
  factor. Touch ID lets the helper release a wrapped identity for at most eight
  hours; the passphrase itself is never returned to a client or an XPC reply.
- **Biometric availability**: Touch ID must be configured and available
  (`authMethod: touchid`; the legacy `useTouchID` field is still read). When
  biometrics cannot be used, LocalAuthentication may fall back to the macOS
  account password, which is labelled `device_password` and is weaker;
  `security.approval_fallback` can disallow it.

#### Threat Model Considerations

The value gate and Keychain hardening are protective only under these
preconditions (design §3.0; see
[docs/access-approval.md](docs/access-approval.md#2-security-preconditions)):

- **P-A** — no agent or shell process holds the main-vault passphrase, and none
  can read `identity.age` plus the entry ciphertext with another tool;
- **P-B** — the only `symvault` on `PATH` is the cask-installed wrapper CLI; a
  bare Homebrew formula binary is refused in a release build;
- **P-C** — unattended agents use a separate agent vault containing only agent
  credentials;
- **P-D** — a human reads the prompt. Approval fatigue and deceptive UI around
  the sheet are not defended.

Under P-A–P-D the controls stop other same-user processes from reading DP
items, stop non-Symaira peers from asking the helper for identity or keys, and
require an OS prompt for every value through the shipped entry points. They do
**not** protect a process that already holds the passphrase or identity, and
they do not recover a value after release to a terminal, editor, child process
or pasteboard. During an unlocked eight-hour session a same-user agent can run
the real `symvault`, see allow-listed metadata and request values; each value
needs a prompt, and a human who approves an agent-caused prompt releases that
value. The helper enforces a sealed gate state but cannot verify approval
provenance.

`idle_lock: none` means there is no idle timeout within the eight-hour maximum;
`symvault lock` ends the session immediately. Sleep, screen lock, logout and a
helper restart also destroy the in-memory session. Signed-device verification
of these behaviours is pending (HK5); see
[docs/migration-0.26.md](docs/migration-0.26.md) for the upgrade steps.

### Environment Variables

| Variable                    | Purpose                                      | Security Note                      |
| --------------------------- | -------------------------------------------- | ---------------------------------- |
| `SYMVAULT_VAULT`            | Override vault location                      | Ensure path has proper permissions |
| `SYMVAULT_PASSPHRASE`       | Non-interactive vault unlock                 | **Unset after reading** to prevent leakage to child processes |
| `SYMVAULT_MCP_TOKEN`        | Override MCP bearer token (HTTP mode)        | **Unset after reading** to prevent leakage to child processes |
| `SYMVAULT_AUDIT_MAX_SIZE_MB` | Max audit log file size in MB                | Higher values increase disk usage  |
| `SYMVAULT_AUDIT_MAX_BACKUPS` | Number of audit backups to retain           | More backups use more disk space   |
| `SYMVAULT_AUDIT_MAX_AGE_DAYS` | Days before audit backups are deleted       | Longer retention uses more space   |

## Security Best Practices

1. **Keep backups**: Regularly backup your vault directory
2. **Use strong passphrases**: Use `symvault generate --length 32 --symbols`
3. **Lock sessions**: Use `symvault lock` when leaving your terminal
4. **Review agent permissions**: Only grant `canWrite: true` to trusted agents
5. **Rotate tokens**: Periodically rotate MCP bearer tokens in HTTP mode
6. **Secure your Git repository**: If using Git sync, ensure your remote is secure

## Encryption Details

Symaira Vault uses [age](https://age-encryption.org/) for encryption:

- **Key Exchange**: X25519 (Curve25519 elliptic curve Diffie-Hellman)
- **Encryption**: ChaCha20-Poly1305 (authenticated encryption)
- **Identity File**: Encrypted with the identity's own public key, protected by a passphrase-derived key (argon2id for new vaults; scrypt for vaults not yet migrated — see below)

Each vault entry is encrypted individually as a standalone `.age` file, ensuring:
- No compound encryption failures
- Efficient partial access patterns
- Git history contains only ciphertext

### KDF Migration Path (scrypt → argon2id)

Symaira Vault historically used **scrypt** (N=262144, r=8, p=1 — work factor 18) for
passphrase-based key derivation. **argon2id** is the industry-standard memory-hard KDF
(RFC 9106) and provides stronger resistance against GPU/ASIC-based attacks. As of
`symvault init` uses argon2id for all newly created vaults (#705); vaults created
before this change (format v1) still use scrypt until migrated.

#### Current Status

| Vault Format | KDF    | Work Factor    | Doctor Check              |
|-------------|--------|-----------------|---------------------------|
| v1 (legacy)  | scrypt | 18              | `crypto.kdf.modern` warns |
| v2 (current, default for new vaults) | argon2id | time=3, memory=64 MiB, threads=4 | `crypto.kdf.modern` OK |

#### Migrating an Existing Vault

- `symvault migrate kdf` re-encrypts `identity.age` from scrypt to argon2id.
- Setting `vault.auto_migrate_kdf: true` in `config.yaml` migrates automatically on the
  next unlock instead of requiring the explicit command.
- Run `symvault doctor` at any time to check the current KDF status
  (`crypto.kdf.modern` check).

#### Before Migrating

1. **Back up your vault** before running the migration:
   ```bash
   cp -r ~/.symvault ~/.symvault.backup
   ```
2. Run `symvault doctor` to confirm the current format and KDF.
3. Run `symvault migrate kdf` (or enable `auto_migrate_kdf`) to upgrade.

#### Why argon2id?

- **Memory-hard**: Resistant to GPU, FPGA, and ASIC acceleration
- **Side-channel resistant**: argon2id mode resists both timing and cache-timing attacks
- **Industry standard**: Winner of the 2015 Password Hashing Competition (PHC)
- **RFC 9106**: Standardized by the IETF
- **Broader ecosystem**: Used by major password managers and security tools

### Memory Wiping Limitations

Symaira Vault uses `unsafe.Pointer` and package-level sink variables to attempt to clear sensitive data (passphrases, decrypted entry contents) from memory after use via `crypto.Wipe()`. This is a **best-effort measure** with known limitations:

- String conversions, library calls and OS interfaces may retain copies that `Wipe()` cannot reach; it overwrites only the supplied byte slice
- The OS may swap memory to disk
- Memory clearing is not guaranteed by the Go language specification

**Explicit threat model boundary:** Symaira Vault's memory wiping protects against casual recovery of secrets from stale process memory (e.g., reused heap pages). It does **not** protect against an attacker with memory dump access (core dumps, swap analysis, debugger attachment, or /proc/pid/mem inspection). The `crypto.Wipe` mechanism raises the bar for post-compromise forensics but is not a defense against a determined local attacker.

A full evaluation of `github.com/awnumar/memguard` (which provides `mlock(2)`-backed guarded heap allocations) was performed in [ADR 0003](docs/adr/0003-memory-wipe-for-sensitive-data.md). The decision was to keep the zero-dependency best-effort approach because:
- Unlock operations wipe caller-owned passphrase buffers after use; environment-passphrase and session caches have separate lifetimes
- Adding `memguard` would require refactoring every crypto and vault API
- The primary threat for a CLI password manager is local malware, where `Wipe` raises the bar sufficiently

The ADR will be revisited if a concrete threat model justifies the complexity cost of guarded memory allocations.

### OS Keyring Buffer Retention

Symaira Vault uses [`zalando/go-keyring`](https://github.com/zalando/go-keyring) to
cache session passphrases in the OS keyring. The library interface uses Go `string`
values (`keyring.Set(service, user, password string)`), which introduces additional
memory copies beyond Symaira Vault's own `crypto.Wipe` scope:

- **macOS**: Passphrases are piped via `stdin` to `/usr/bin/security`. The kernel
  manages the stdin buffer, and the command-line tool may retain the value in its
  own memory space until the process exits.
- **Linux / D-Bus**: Passphrases are serialized into D-Bus message buffers (Secret
  Service API). D-Bus is a local IPC bus; message buffers are managed by the
  D-Bus daemon and may persist in the daemon's memory beyond the library call.
- **Windows**: Passphrases pass through the Credential Manager API, which may
  retain data in internal buffers managed by the operating system.

These intermediate copies are created by the OS keyring transport layer and are
outside Go's control — they cannot be reached by `crypto.Wipe()`. An attacker with
kernel-level memory access, swap analysis, or D-Bus message interception capability
may recover passphrase fragments from these buffers.

**Evaluation of go-keyring wipe hooks** (May 2026): The `go-keyring` v0.2.8
library exposes no zeroing or wipe API. Its `Keyring` interface defines only
`Set`, `Get`, `Delete`, and `DeleteAll`. The library communicates with OS-native
tools (`security`, D-Bus, Credential Manager) that manage their own buffers
independently. No amount of Go-level memory zeroing can reach these
OS-managed buffers.

**Deployment advisory for high-security environments:**

- **Enable mlock where supported**: On Linux, use `setrlimit(RLIMIT_MEMLOCK)` to
  prevent the process heap from being swapped to disk. This reduces the risk of
  passphrase data appearing in swap files. The `symvault` binary does not call
  `mlock` by default; site operators must configure this via systemd or PAM.
  ```ini
  # systemd service unit
  [Service]
  LimitMEMLOCK=infinity
  MemoryDenyWriteExecute=yes
  ```
- **Minimize session TTL**: Set a very short `sessionTimeout` in `config.yaml`,
  for example `1m`, and run `symvault lock` when you finish a task. There is no
  setting that disables session caching outright: `sessionTimeout: 0` was
  documented here as doing so, but the loader discarded non-positive durations
  and ran with the 15m default instead, so the advice never had the effect it
  claimed. Such a value is now rejected rather than silently ignored.
- **Bound active sessions**: `sessionMaxLifetime` defaults to 8 hours. It limits
  the total lifetime of a cached session even when the idle timeout is refreshed.
- **Use stdio MCP mode**: The `symvault mcp --stdio` mode avoids D-Bus entirely
  for MCP transport, reducing the keyring's attack surface to the unlock path.
- **Prefer passphrase-only unlock**: Set `authMethod: passphrase` to avoid
  biometric keychain items that may have different access control properties.

## Privacy & Telemetry

Symaira Vault does **NOT** collect any product analytics, error reports, or usage telemetry.

### Our Privacy Commitment

As a password manager handling highly sensitive credentials, we believe telemetry would create unacceptable privacy and security risks:

- **No external telemetry services**: We don't use Sentry, Datadog, Crashlytics, or similar services
- **No in-app analytics**: We don't track user behavior, command usage, or feature adoption
- **No error reporting services**: User errors stay local; no data exfiltration to third parties
- **No network phoning home**: Symaira Vault operates entirely offline after installation
- **Local metrics only**: The `/metrics` endpoint serves Prometheus metrics locally on request; no metrics are pushed or transmitted to external services

### What Stays Local

All data remains on your device:
- **Vault contents**: Your passwords, TOTP secrets, and notes are never transmitted
- **Audit logs**: Stored locally in `~/.symvault/audit-*.log` with rotation and retention limits
- **Error information**: Diagnostic commands like `symvault --version` and `symvault list` stay on your machine
- **Session data**: Cached via OS keyring, never transmitted

### Audit Logs

Symaira Vault maintains local audit logs for MCP tool calls (see `internal/audit/audit.go`). These logs:
- Are stored in `~/.symvault/audit-<agent>.log`
- Rotate when they exceed 100MB per file or 30 days old
- Are retained up to 5 backup files before oldest are pruned
- Contain only action metadata, no field values or secrets

#### Audit Log Configuration

Audit log rotation is configurable via environment variables:

| Variable | Default | Description |
|----------|---------|-------------|
| `SYMVAULT_AUDIT_MAX_SIZE_MB` | 100 | Max size in MB per audit log file before rotation |
| `SYMVAULT_AUDIT_MAX_BACKUPS` | 5 | Number of rotated backup files to retain |
| `SYMVAULT_AUDIT_MAX_AGE_DAYS` | 30 | Max age in days before rotated files are deleted |

### GDPR Compliance

Symaira Vault is GDPR-compliant by design:
- No personal data is collected
- No data is processed by third parties
- No consent dialogs required for telemetry (because there is no telemetry)

For more details on error tracking strategy, see [docs/error-tracking-strategy.md](docs/error-tracking-strategy.md).

## Contact

- **GitHub Security Advisories**: https://github.com/danieljustus/symaira-vault/security/advisories/new
- **Public Security Advisories**: https://github.com/danieljustus/symaira-vault/security/advisories

For non-security issues, please use the [public issue tracker](https://github.com/danieljustus/symaira-vault/issues).
