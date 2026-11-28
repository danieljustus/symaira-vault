# Value approval in Symaira Vault

**Audience:** people who use `symvault` interactively, script it, run agents
against it, or ship the macOS/iOS clients. This page describes the behaviour of
the `v1/int8` release candidate. Where the V1 design promises a control that
this candidate does not contain, the text says so in a boxed **Pending (V1 gate
item, not in this build)** note; those notes are not release claims. The design
itself lives outside this repository; the decisions ratified here are in [ADR 0053](adr/0053-adr-a-final-v1-approvals.md) and the
slice ADRs it collects ([ADR 0038](adr/0038-slice-s1-output-hardening-divergences.md)
through [ADR 0050](adr/0050-slice-s6b-ffi-abi-v2.md)).

Names in this document: **Symaira Vault** is the product, `symvault` is its CLI
and MCP server. "Main vault" means the credential vault a human unlocks;
"agent vault" means the separate credential vault intended for unattended
agents (see the pending note in [Agent vaults](#53-agent-vaults)). Other products
that call themselves a vault are not covered by this document.

## 1. Short version

- A value is any decrypted field content: a password, a username, a URL, a
  note, a TOTP code, an API key resolved from `config.yaml`, a rendered `.env`,
  a generated code sent to a child process. Field *names*, kinds, counts and
  the ciphertext version token are metadata and stay readable without a prompt.
- On macOS, a gated value operation asks for Touch ID, or for the macOS account
  password when biometrics cannot be used. The account-password result is
  labelled **`device_password`** and is explicitly the weaker method.
- On Linux, `security.value_approval: required` has a direct CLI TTY route
  (`passphrase_tty`) only when the process passes the test/CI guard and can
  open its controlling terminal; see [availability](#33-availability-and-prompt-content).
  MCP has no Linux approval route.
- On iOS, the shipped static library performs a presence evaluation inside the
  FFI read call. The app layer that drives that call on each reveal/copy is a
  separate pending slice; see [iOS](#4-ios-what-the-library-does-and-what-the-app-does-not-yet-do).
- The gate protects Symaira Vault's own entry points. It cannot protect a
  process that already holds the vault passphrase or the vault identity file:
  that process can decrypt the vault with other tools. See
  [Security preconditions](#2-security-preconditions).
- `symvault doctor` reports `passphrase_env`, `value_approval`, `value_gate` and
  `approval`. A present `SYMVAULT_PASSPHRASE` on an interactive vault is a
  **FAIL** row because it violates a precondition, not because the value was
  printed.

## 2. Security preconditions

The gate and any later Keychain hardening are protective only when all of these
hold:

- **P-A** — No agent or shell process holds the main-vault passphrase, in an
  environment variable, a file, an argument, the configuration, or memory, and
  no such process can read `identity.age` together with the entry ciphertext
  using a different tool. A process with both can bypass every control here;
  the honest claim is then "per-value approval applies to Symaira Vault entry
  points", **not** "no value leaves without approval".
- **P-B** — The only `symvault` on `PATH` is the supported installed CLI; no old
  binary or self-built copy is reachable by an agent. Detection of a second
  binary and enforcement of a wrapper-only path belong to the pending
  signing/packaging work. The shipped macOS wrapper's code-signing identifier
  is `com.symaira.symvault` (HK0 step 10, [ADR 0057](adr/0057-hk1-macos-wrapper-identifier.md));
  `symvault` remains only the command and cask link name.
- **P-C** — Agents that require unattended access use a dedicated agent vault
  containing only agent credentials, not the main vault.
- **P-D** — A human actually reads the prompt. Approval fatigue, deceptive UI
  around the sheet and a human who approves a prompt an agent caused are not
  defended; the rate limiter only bounds how often a prompt can appear.

### Threat model: defended and not defended

Actors: **A** = untrusted content in Symaira Desktop; **B** = an agent reached
through MCP; **B′** = a shell-capable same-user agent; **C** = other same-user
code; **E** = a modified iOS host or a self-built library consumer. Other users,
remote attackers, physical access and root are out of scope.

Defended, given P-A–P-D and a working required-approval method: A/B/B′ obtaining
a value through Symaira Vault entry points without a prompt naming the entry,
field, operation and caller; C obtaining session/identity/gate secrets from a
protected Keychain store (pending HK work); E obtaining a value through the
shipped FFI build without a core-issued presence evaluation.

Not defended: B′ with the passphrase or identity (P-A violated); an agent
causing a sheet that a human approves; values after release (terminal output,
editor, child process, pasteboard, Desktop/iOS memory); a host that replaces or
re-signs the FFI library; approval fatigue. Metadata such as field names and
`field_count` is deliberately available without a prompt.

### Protection matrix — design §3.5, checked against this build

"Yes" means the actor succeeds; "No" means a control blocks it; "Prompt" means
a human decides. Rows marked **pending** describe the design target, not a
behaviour present in this build.

| # | Actor and attack | Result here | Control / residual |
|---|---|---|---|
| 1 | A reads a main value through Desktop or MCP without approval | No for MCP; Desktop controls pending | MCP dispatch owns the gate; Desktop D1–D8 live in another repository |
| 2 | B reads a main value through MCP without approval | No | Gate owner is the MCP dispatch layer; inner handlers cannot prompt |
| 3 | B′ reads a main value through `symvault` commands | Prompt | One prompt per value operation, one per TOTP code |
| 4 | B′ during an unlocked session lists metadata | **Yes (accepted)** | `list`, `access fields`, `access status` expose only the allow-list; values still prompt |
| 5 | C reads session items, identity cache, passphrase or gate key via `/usr/bin/security` | **Pending** | Keychain data-protection group and entitlements are HK work |
| 6 | A non-Symaira process asks a helper for identity or keys | **Pending** | Helper/XPC peer check is HK work; no helper exists in this build |
| 7 | B′ reads the main identity while locked | **Pending** | Helper refuses while locked; the shipping unlock path is used here |
| 8 | B′ edits `config.yaml` to `value_approval: off` | **Pending** | Design requires a gate MAC; this build honours explicit `off` and labels it `off (unauthenticated)` |
| 9 | B′ downgrades the gate through the CLI | **Pending** | `config_downgrade` manifest exists; the `config set` write path is not gated here |
| 10 | B′ copies main entries into an agent vault | **Pending** | `access migrate` is not registered in this build (S14) |
| 11 | B′ reads the agent vault | **Pending** | Agent-vault bootstrap and lifecycle are S14 |
| 12 | C reads agent session items | **Pending** | Data-protection items for the agent vault are HK work |
| 13 | C/B′ reads tokens or config secrets from backups or Git | No by default | Backup allow-list, one credential-path deny-list and pre-push scan |
| 14 | B′ edits backup or sync policy | Partly | The pre-push scan still fails closed on deny-list paths |
| 15 | Approval fatigue | Residual | 6 prompts/minute, 3 non-approvals → 30 s cooldown; unlock adds a prompt only when its HK work lands |
| 16 | Code injection into `symvault` or helper | **Pending** | Hardened runtime and codesign checks are HK work |
| 17 | Pre-0.26 bare binary on `PATH` | Residual | P-B; a doctor line for a binary outside the wrapper is pending HK1 |
| 18 | Helper crash, sleep, logout, screen lock | **Pending** | Design ends the session; this build has no helper session |
| 19 | B′ supplies a passphrase-holding environment to a child | **Yes** | P-A residual; `doctor` prints `passphrase_env: present (FAIL)` |
| 20 | Unmodified iOS app/host reads via shipped FFI | Prompt in the library | Core-owned presence evaluation inside F23; app adapter pending (S6c) |
| 21 | Modified iOS host, jailbreak, self-built library | **Yes (out of gate)** | App signing and sandbox are the controls; ABI reduction only |
| 22 | FFI host without the data-protection group; root/physical/other user | **Pending / out of scope** | `keychain_hardening_unavailable` is designed but not present in this build |

Rows 4, 11, 15, 17, 19 and 21 are the honest residuals in the design; 19 and 21
are preconditions, not controls.

## 3. macOS, Linux and CLI behaviour

### 3.1 Resolution order

For each vault, `symvault` resolves `security.value_approval` from that vault's
`config.yaml`:

| Configuration | macOS | Linux | Other platforms |
|---|---|---|---|
| key absent | `required` | `off`, with the doctor warning `off (default on this platform; values are not gated)` | `required` |
| `required` | prompt required | hidden `/dev/tty` prompt required | no primitive → `approval_unavailable` |
| `off` | no approval | no approval | no approval |
| unparseable config | treated as absent → `required` | treated as absent → `off` | `required` |

An explicit `off` is currently honoured but **cannot be authenticated**: no
gate MAC exists in this build, so `doctor` and `access status` say
`off (unauthenticated)`. The design requires an absent or invalid MAC to resolve
back to `required`; that is pending HK4. Do not treat `off (unauthenticated)`
as a sealed setting.

> **Pending (V1 gate item, not in this build)** — Gate MAC and counter,
> `config set` downgrade approval (`config_downgrade`), detection of a second
> `symvault` binary on `PATH`, a helper/XPC presence session with an 8-hour
> maximum and no idle lock, and the signed/wrapper-only distribution. The
> `idle_lock: none (session maximum 8 h)` doctor line is design text printed by
> this build; it does not mean a helper session exists here.

### 3.2 Approval methods and the weaker label

| Method | Where | Label and limitation |
|---|---|---|
| Touch ID | macOS LocalAuthentication biometry | primary method; an explicit Touch ID cancel never falls back |
| Account password | macOS LocalAuthentication device-owner authentication | shown as `device_password (weaker than Touch ID)`; used when biometrics are not evaluable, or when they become unavailable mid-call and the policy allows it |
| `passphrase_tty` | direct CLI only, hidden prompt on `/dev/tty` | the only Linux method; never counts for MCP or Desktop; needs a controlling terminal |
| `none` | gate `off` | no prompt; intended only for a separate unattended agent vault |

`security.approval_fallback: none` or `passphrase_tty` disallows the weaker
account-password path. With only a device-password primitive available under
that policy, the effective state is `unavailable` and gated calls fail with exit
5 before a read. `SYMVAULT_PASSPHRASE` can unlock a session in this build but
never approves a value; on an interactive vault its presence is a doctor FAIL.

### 3.3 Availability and prompt content

Direct CLI approval first checks the process-wide test/CI guard: non-empty
`CI`, `GITHUB_ACTIONS` or `HEADLESS`, or `SYMVAULT_TEST_KEYRING=memory`, makes
approval unavailable. After that, macOS requires an Aqua GUI session and a
usable LocalAuthentication method; a controlling TTY is irrelevant. On Linux,
`passphrase_tty` requires a controlling `/dev/tty` that can be opened; the
`access` prompt also needs it to be writable. MCP has no Linux approval route,
even with a TTY. An unavailable method refuses the requested release with
`approval_unavailable` (exit 5 on the CLI). The Linux TTY prompt **is** a fresh
check of the vault passphrase: it re-reads `identity.age`, decrypts it with the
typed answer, and compares the resulting recipient with the active release
identity. An empty, wrong or mismatched answer denies the operation
(`approval_denied`, exit 5) and counts toward the limiter; a successful answer
does not unlock the vault for later commands.

The prompt names Symaira Vault, the entry path, the field, the operation and the
caller. Verified Symaira callers are named "Symaira (verified)" only when code
signature checks pass (Developer ID, team M4744F3TAA, bundle identifier
`com.symaira`); otherwise the sheet says `unverified process` or `agent
profile … via MCP (profile name, not authenticated)`. Builds still signed as
`com.symaira.desktop` and Apple Development builds of the same team are
therefore shown as not authenticated (PB-2026-09-09 revision 11); there is no
fallback to the former identifier. Paths and field names are
sanitised against control and bidirectional characters and long paths are
truncated with a digest marker.

### 3.4 What needs a prompt

One operation, one process, one approval. `--expect-version` is the token from
`access fields`; it is compared with the ciphertext before the prompt and again
after the grant. The entry is decrypted only from the bytes that were hashed,
and only the approved scalar is released.

| Surface | Operation | Approval |
|---|---|---|
| `get`, `access reveal` | `reveal` | per field/entry |
| `access copy`, `copy_to_clipboard` | `copy` | per field; concealed pasteboard, never stdout |
| `access totp`, `generate_totp` | `totp` | one prompt per generated code, never for the seed |
| `find --scope values`, `search` | `search_values` | one bulk prompt before any decrypt; default `--scope paths` is ungated |
| `run`, `run_command`, `execute_with_secret` | `run` | one prompt naming all references and sanitised argv |
| `edit`, `file get`, `file use`, `export` | `edit`/`file_export`/`file_use`/`export` | per operation before the value reaches an editor, file or child |
| `template generate` | `template_render` | one prompt over the template digest and every referenced entry |
| `config get` (resolve a reference with `--reveal`, or disclose a plaintext secret) | `config_reveal` | one prompt when approval is required; printing a reference without resolving it is ungated |
| `config list` | — | ungated; prints references as-is, redacts plaintext secrets, never resolves |
| `backup --include-config/--include-secrets` | `backup_secrets` | one prompt naming every extra archive member |
| `recipients`, `device pair/accept`, `agent token`, `approve_share` | `access_grant` | one prompt before registry/token changes; a token prints only after the grant |
| MCP sends (`execute_api_request`, `perplexity_*`, `fetch`, `prepare_payment`, `autotype`, `secret_unseal`) | per-tool operations | one prompt inside the MCP dispatch layer |
| `mcp oauth approve --flow <id>` | `oauth_grant` | OS dialog even when the vault's gate is `off` |
| `set_auth_method` over MCP | `auth_change` | mandatory; `touchid` is refused over MCP |
| F23 `symvault_read_value_json` | `ffi_read` | core-owned presence evaluation on iOS; see §4 |
| `list`, `access fields`, `access status`, `get --metadata` | — | no prompt; allow-listed metadata only |

`symvault access set`, `set --clear`, `create` and `clipboard-clear` release no
value, so they need no approval; writes use compare-and-set on the version token
and a verified receipt.

For S9b recovery, `access status --json` advertises
`features: ["clipboard_recovery_token"]`. A client that loses the copy receipt
can save a random 128-bit token before `access copy --recovery-token TOKEN
--json` and later call `access clipboard-clear --recovery-token TOKEN --json`.
The token is a ledger selector, not an approval or a capability to clear: the
same exact-item, keyed-digest and change-count guards apply, the selector is
mutually exclusive with `--copy-id` and `--clearer`, and neither the token nor
its hash appears in receipts, errors or audit rows. The detached clearer stays
ID-only and needs no approval. The `access` group is deliberately absent from frozen
help, completion and manual-page output; it parses its own arguments and returns
one JSON document with empty stderr for every refusal.

### 3.5 Rate limit and audit

`<vault>/.runtime-access.json` (0600) records prompts under an exclusive lock
on a separate `.runtime-access.lock`. Limits: six prompts per rolling minute;
three consecutive non-approvals start a 30-second cooldown; an approval resets
the streak. Corrupt state or a clock earlier than the recorded timestamp starts
a cooldown. A concurrent prompt gets `approval_busy` (exit 5) immediately rather
than a second sheet.

Every CLI or MCP gate operation shares one `req_id` across its audit rows:
`approval.<op>.requested`, `.granted`, `.denied` and `<op>.released`. A release
through that gate is fail-closed: if a required `requested`, `granted` or
`released` append fails, the operation is refused with `audit_unavailable`
(exit 1 on the CLI) without emitting plaintext. The iOS file-audit exception
is described below. Values, seeds and codes are never written to the audit log.
See [Audit fields](#7-audit-fields) and [docs/audit-schema.md](audit-schema.md).

## 4. iOS: what the library does and what the app does not yet do

The shipped FFI library is version 2 with 18 exports. F22
`symvault_entry_metadata_json` is the ungated projection: path, version token,
`field_count` and field names/kinds/`revealable`. F23
`symvault_read_value_json(vaultDir, entryPath, field, expectVersion, identity)`
is the only export that returns a scalar. There is no approval token, callback
pointer, "trusted host" flag, or whole-entry export across the ABI.

Inside one blocking F23 call the core: installs the background observer before
reading app state; refuses a main-thread caller (`invalid_thread`) and a
backgrounded app (`approval_unavailable`) before any read; hashes the ciphertext
and compares `expectVersion` (`entry_changed`); takes the single in-flight slot
(`approval_busy`, never queued); asks the core-owned LocalAuthentication backend
(Touch ID, then the weaker device-owner fallback labelled `device_password`);
re-checks app state and ciphertext; then decrypts only the approved field. A
TOTP field yields one generated code, never the seed. The 60-second deadline is
compiled into the library and cancellation is `LAContext.invalidate()` — there
is no host-controlled cancel export. The sheet is composed by the core and
names the field and path; the app cannot suppress it. A synced
`security.value_approval: off` is ignored on this surface. iOS has no audit
file sink: the core discards the rows and the app is expected to keep its own
value-free diagnostic line, so the desktop fail-closed audit rule does not apply
there.

Threading limits: F23 must be called off the main thread; the iOS identity read
must likewise run on a serial worker queue with a fresh, retained `LAContext`
passed via `kSecUseAuthenticationContext`, invalidated on timeout, background or
supersession. No context may be reused between value and identity reads. A
revealed value is meant to be masked after 30 seconds and a copy sent to a
local-only pasteboard with a 30-second expiry.

The iOS **app** slice S6c merged at `731f594e`: `VaultStore` now has a
non-`@MainActor` `VaultApprovalService`, an identity slot upgrade and a
passcode-mode path, and `EntryDetailView` gates per-field Show/Copy with a
30-second reveal lifecycle and `scenePhase` masking. The library contract above
is source-verified in the merged tree. Device evidence (T-I1–T-I25), the signed
TestFlight build, the exact 18-export check on shipped XCFramework slices and
the `NSFaceIDUsageDescription` wording naming *per-value* approval remain
HK7 release work; they are not claims of this source candidate.

> **Pending (V1 gate item, not in this build)** — Signed/notarised artefacts,
> shipped XCFramework slices, an actual device run and TestFlight evidence are
> outside this source candidate. The S6c app flow is merged but not proven on a
> device here.

## 5. Migration and existing installs

### 5.1 Automatic config-secret migration

The automatic hook runs before normal command dispatch on the first eligible
startup that can obtain the vault identity without prompting. It also runs
for hidden `access` invocations other than help, and on CLI-driven MCP server
startup. The ordinary CLI exempts `doctor` (diagnoses the state), `backup`
(snapshots the existing vault), `restore` (applies its own archive checks), and
`config migrate-secrets` (runs the rule explicitly and reports its result).

If the vault is locked and no identity can be loaded without a prompt, a new
migration leaves secrets in plaintext and an in-progress journal waits for the
next eligible unlocked startup. A completed journal also waits if its evidence
check needs an identity. Without a journal, an unreadable or unclassifiable
config can defer to the command's own error handling; with a journal, those
failures are migration conflicts. Multi-document YAML is refused even without
a journal, and the explicit migration command refuses an unclassifiable
readable document. Startup itself does not prompt.

Migration creates encrypted entries under `_config/<provider>/<leaf>` and
replaces each plaintext value in `config.yaml` with a
`symvault://_config/<provider>/<leaf>#credential` reference. The journal
`<vault>/.config-secret-migration.json` (0600) tracks the entries created before
the rewrite. After rewriting, migration verifies the references and values;
it keeps `config.yaml.pre-migration` (0600) until verification, a further
successful resolve, and a clean pre-push scan. If verification fails and
valid rollback evidence is available, the original config can be restored.
Startup resumes interrupted work from the journal. A terminal journal is
removed only after its evidence check, then startup re-evaluates the config.

For an in-progress journal, an edited config that matches neither recorded
hash is `config_migration_conflict` (exit 9): the evidence check refuses before
changing the config, journal, rollback copy or entries; `doctor` reports the
mismatch. A reserved target that holds a different value is
`config_secret_conflict` (exit 9): that value and `config.yaml` are not
overwritten, but the journal and entries created for earlier keys may remain
for a later resume or rollback. `doctor` can report the pending phase without
recognising the target collision.

`config list` is ungated: it prints references as-is, redacts plaintext
secrets as `***`, and never resolves a reference. `config get` prints a
reference without approval; resolving it with `--reveal` uses `config_reveal`.
The same gate applies when `config get` would print a plaintext secret, even
without `--reveal`. An unresolvable reference is
`config_reference_unresolved` (exit 1), never an empty value.

> **Pending (V1 gate item, not in this build)** — The design allows a
> `config_downgrade` approval to protect a deliberate gate weakening. In this
> build the manifest builder exists but `config set` does not call the gate;
> until HK4 and that wiring land, treat a hand-edited `off` as unauthenticated
> and keep a backup of the vault before changing config.

### 5.2 Backups and restores

A default `backup` contains allow-listed vault content: `identity.age`,
`manifest.age`, `entries/**`, `versions/**`, `templates/**`, store-enumerated
legacy `*.age` entries, `recipients.txt` when present, and the non-secret
`.symvault-layout` marker when the vault uses pseudonymized paths. The marker
carries only that boolean layout flag, no path or value. `recipients.txt` is
a plaintext list of public recipients, not an encrypted file. **`config.yaml`
and `mcp-token*` are not in the default archive.** `backup --include-config`
adds `config.yaml` only when every secret-bearing leaf is a `symvault://`
reference; a plaintext secret causes `config_has_secrets` (exit 1), naming
only the keys and pointing at `config migrate-secrets`. `--include-secrets`
implies `--include-config` and admits plaintext values and token stores. The
sheet and warning name the extra members, never their values.

`restore` accepts an archive without `config.yaml`: it writes a minimal config
with no `security` block (⇒ `required` on macOS) and keeps an existing target
config. When the archive carries the layout marker, the minimal config also
gets `vault.pseudonymize_paths: true` so logical entry names survive the
restore; `verify` and `doctor` fail on the inconsistent state where the marker
exists but the config flag is missing. An archived config/token store is restored only with `--with-config` /
`--with-secrets`. One credential-path deny-list governs backup members, Git
staging, the pre-push scan and the generated `.gitignore`; a tracked legacy
config is untracked by the hidden `symvault sync migrate-config`, while values
already present in history must be rotated — history is not rewritten.

> **Pending (V1 gate item, not in this build)** — Backups must be checked with
> the release binary (design release probe 13) and the signed distribution must
> be shown to contain no wrapper bypass (HK1/H1). This document reports the
> merged source and its tests, not a release-artefact probe.

### 5.3 Agent vaults

Unattended callers must use a separate vault holding only agent credentials,
with `security.value_approval: off`, and keep the main passphrase out of agent
environments and MCP launchers. The Hermes launcher cutover is tracked outside
this repository and is a pre-tag release gate.

> **Pending (V1 gate item, not in this build)** — S14 (agent-vault bootstrap,
> protected headless storage, `unlock --ttl 8h`, `access migrate` with byte-exact
> one-field copy) and H1 (removing the launcher's environment passphrase,
> restarting, rotating the main passphrase and proving the unattended denial)
> are not part of `v1/int8`. Do not claim a working agent-vault migration or a
> completed Hermes cutover from this document.

## 6. Exit codes and JSON

Every `symvault access` refusal is one JSON document on stdout with
`schema_version: 1`, `error.code`, `error.exit_code` and `error.message`, and an
empty stderr. Parser-level refusals are `invalid_value` with exit 9. The numeric
classes follow [docs/cli-exit-codes.md](cli-exit-codes.md): 1 state/IO drift,
2 not found, 3 uninitialised, 4 locked, 5 approval/permission, 6 configuration,
9 invalid input.

| Code | Exit | Meaning / what to do |
|---|---:|---|
| `entry_changed` | 1 | Ciphertext or enumerated set changed after the token was read; re-read `access fields` and retry |
| `config_changed` | 1 | The config file changed after approval; re-read before retrying |
| `audit_unavailable` | 1 | Audit row could not be appended; nothing was released |
| `clipboard_not_ours`, `clipboard_clear_failed`, `pasteboard_unavailable` | 1 | Copy-clear guard or pasteboard failure; use `access clipboard-clear --copy-id` |
| `field_not_found` | 2 | Missing field; check `access fields` |
| `copy_not_found` | 2 | No pending copy with that id |
| `locked` | 4 | Unlock the vault first |
| `approval_unavailable` | 5 | No usable method here (headless, non-Aqua, unusable terminal, unsupported platform); no value was released |
| `approval_busy` | 5 | Another prompt is in flight or the limiter is cooling down; retry shortly |
| `approval_denied` | 5 | The person or policy declined; do not auto-retry |
| `approval_timeout` | 5 | 60-second prompt deadline elapsed |
| `policy_denied` | 5 | Agent/profile policy vetoed the operation |
| `config_invalid`, `config_reference_unresolved` | 6/1 | Invalid config or unresolved reference; see §5.1 |
| `invalid_value`, `invalid_version`, `invalid_manifest`, `required_field`, `entry_exists` | 9 | Bad request; `--expect-version` is 16 hex characters |
| `oauth_flow_invalid`, `oauth_flow_changed` | 9 | Pending OAuth flow unusable or changed; restart the authorization |
| `config_migration_conflict` | 9 | Migration evidence or classification conflict. A hash mismatch when resuming an in-progress journal leaves the config, journal, rollback copy and entries unchanged. |
| `config_secret_conflict` | 9 | Reserved target holds a different value. It and `config.yaml` are not overwritten; the journal and earlier entries may remain. |

The hidden `access` group currently reports both migration conflicts as
`error.code: config_migration_conflict`. For a target collision, the specific
`config_secret_conflict` reason appears in `error.message`.

The FFI v2 error document uses `{"code","reason"}` with stable codes
`invalid_thread`, `approval_unavailable`, `approval_busy`, `approval_denied`,
`approval_timeout`, `policy_denied`, `entry_changed`, `field_not_found`,
`field_not_scalar`, `field_not_revealable`, `invalid_version`, `invalid_identity`,
`invalid_manifest`, `audit_unavailable`, `vault_unavailable` and `internal`.

## 7. Audit fields

Gate rows use the `LogEntry` JSONL schema in
[docs/audit-schema.md](audit-schema.md). Fields actually emitted by the current
store code:

| Field | Meaning | When present |
|---|---|---|
| `ts` | RFC 3339 UTC timestamp | always |
| `agent` | Agent name | always |
| `action` | `approval.<op>.requested|granted|denied` or `<op>.released` | always |
| `path` | Entry path, or a reason before path resolution | conditional |
| `field` | Field name only — **never** the value | conditional |
| `transport` | `stdio` or `http` | conditional |
| `reason` | Refusal reason | conditional |
| `share_id`, `from_agent`, `to_agent`, `share_action` | Sharing events | optional |
| `dur_ms` | Duration in milliseconds | optional |
| `token_id`, `sess_id` | MCP token/session correlation | optional |
| `req_id` | Shared by all audit rows of one operation. CLI uses the 32-hex core ID; MCP uses its Go-compatible 16-hex call ID when present, otherwise the core ID. | CLI/MCP gate audit rows |
| `kid` | HMAC key generation | when keyed |
| `hmac` | Chained SHA-256 HMAC | when a key is available |
| `argv_hash` | Sanitised argv digest on `run` rows | conditional |
| `client_id`, `flow_id`, `scopes`, `manifest_sha256` | OAuth grant subject (names/digest, never a code/token) | `approval.oauth_grant.*` |
| `ok` | `true` for success, `false` for denial/error | always |

Values, seeds, generated codes and resolved references are never audit fields.
The `released` row is the record of the release itself, including for a gate-off
vault.

## 8. Troubleshooting

- **`approval_unavailable` with a good password** — This is not an
  authentication error. Check the process environment: `CI`, `GITHUB_ACTIONS`,
  `HEADLESS`, a non-Aqua session, or (on Linux) no `/dev/tty`. A service or SSH
  child cannot present a macOS sheet.
- **`approval_busy`** — Another prompt is open, or the six-per-minute limit or
  the 30-second cooldown is active. Wait and retry; do not open a second sheet.
- **`approval_denied` / `approval_timeout`** — The person declined or did not
  answer in 60 seconds. Nothing was decrypted. Do not auto-retry a denial.
- **`entry_changed`** — The ciphertext moved between `access fields` and the
  prompt. Fetch a fresh token; the old one cannot release the new bytes.
- **`passphrase_env: present (FAIL)`** — Unset `SYMVAULT_PASSPHRASE` and
  `SYMVAULT_ALLOW_ENV_PASSPHRASE` on an interactive vault; move unattended work
  to a separate agent vault (pending in this build) instead.
- **`value_gate: off (unauthenticated)`** — An explicit `off` is visible but
  not sealed in this build. Treat a hand edit as untrusted; HK4 adds the MAC.
- **`config_migration_conflict` (exit 9)** — `config.yaml` no longer matches
  the migration journal. Do not delete `.config-secret-migration.json` or the
  `.pre-migration` copy; restore the config from a backup and use `symvault
  doctor` to see the keys involved (never their values).
- **`config_has_secrets` on backup** — Run `symvault config migrate-secrets`,
  or omit `--include-config`; a default backup contains no config at all.
- **`clipboard_not_ours` / `clearer: false`** — The clipboard changed after the
  copy, or the detached clearer could not start. Use
  `access clipboard-clear --copy-id <id>`; the pending copy record stays until
  it is settled.
- **`invalid_thread` / `approval_unavailable` from an iOS host** — F23 was
  called on the main thread, or the app was not active. The host must move the
  call to a worker queue; the core will not release a value into a background
  snapshot.

## 9. Related documents

- [Release-note draft for 0.26.0](release-notes-v0.26.0-draft.md)
- [Audit event schema](audit-schema.md)
- [CLI exit codes](cli-exit-codes.md)
- [Configuration reference](configuration.md)
- [Agent integration](agent-integration.md)
- [ADR 0053: final V1 approval decisions](adr/0053-adr-a-final-v1-approvals.md)
