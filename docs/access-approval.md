# Value approval in Symaira Vault

**Audience:** people who use `symvault` interactively, script it, run agents
against it, or ship the macOS/iOS clients. This page describes the behaviour of
the approved `v1/hk2b-wiring` source candidate targeted at Symaira Vault 0.26.0
(final candidate `0141e2f3`). Controls that are wired in this source but can
only be proven with signed binaries, real Keychain hardware or a device are
marked **Pending (HK5/HK7 signed-device evidence)**; those notes are not release
claims. No 0.26.0 tag or GitHub release exists yet. The design lives outside
this repository; the ratified decisions are in [ADR 0053](adr/0053-adr-a-final-v1-approvals.md),
[ADR 0057](adr/0057-hk1-macos-wrapper-identifier.md) and the slice ADRs
([ADR 0038](adr/0038-slice-s1-output-hardening-divergences.md) through
[ADR 0060](adr/0060-hk2b-wiring-decisions.md)).

Names in this document: **Symaira Vault** is the product, `symvault` is its CLI
and MCP server. "Main vault" means the credential vault a human unlocks;
"agent vault" means the separate credential vault intended for unattended
agents (see [Agent vaults](#53-agent-vaults)). Other products
that call themselves a vault are not covered by this document.

**Hardening** (HK2–HK4 below) means the macOS data-protection (DP) Keychain
store, the launchd helper and its XPC session, the gate MAC, and the migration
and rotation engine. It is separate from the value gate on Linux and from the
in-core iOS presence check.

## 1. Short version

- A value is any decrypted field content: a password, a username, a URL, a
  note, a TOTP code, an API key resolved from `config.yaml`, a rendered `.env`,
  a generated code sent to a child process. Field *names*, kinds, counts and
  the ciphertext version token are metadata and stay readable without a prompt.
- On macOS, a gated value operation asks for Touch ID, or for the macOS account
  password when biometrics cannot be used. The account-password result is
  labelled **`device_password`** and is explicitly the weaker method. The
  helper owns an in-memory identity/gate-key session for at most eight hours;
  there is no idle timeout, and sleep, screen lock, logout or a helper restart
  ends it. Only `begin_unlock` prompts for the session; value reads prompt
  through the value gate, not through the helper.
- On Linux, `security.value_approval: required` has a direct CLI TTY route
  (`passphrase_tty`) only when the process passes the test/CI guard and can
  open its controlling terminal; see [availability](#33-availability-and-prompt-content).
  MCP has no Linux approval route. There is no helper or DP store on Linux.
- On iOS, the shipped static library performs a presence evaluation inside the
  FFI read call; the S6c app adapter is merged. Signed device/TestFlight
  evidence is pending; see [iOS](#4-ios-what-the-library-does-and-what-the-app-does-not-yet-do).
- The gate protects Symaira Vault's own entry points. It cannot protect a
  process that already holds the vault passphrase or the vault identity file:
  that process can decrypt the vault with other tools. See
  [Security preconditions](#2-security-preconditions).
- A hand edit of `security.value_approval` cannot turn the gate off: `off` is
  honoured only with a valid gate MAC and counter. The helper does not verify
  that an approval really came from a human; it only checks the sealed state.
- `symvault doctor` reports `passphrase_env`, `value_approval`, `value_gate`,
  `approval`, `keychain_hardening` and `rotation`. A present
  `SYMVAULT_PASSPHRASE` on an interactive vault is a **FAIL** row because it
  violates a precondition, not because the value was printed.

## 2. Security preconditions

The gate and any later Keychain hardening are protective only when all of these
hold:

- **P-A** — No agent or shell process holds the main-vault passphrase, in an
  environment variable, a file, an argument, the configuration, or memory, and
  no such process can read `identity.age` together with the entry ciphertext
  using a different tool. A process with both can bypass every control here;
  the honest claim is then "per-value approval applies to Symaira Vault entry
  points", **not** "no value leaves without approval".
- **P-B** — The only `symvault` on `PATH` is the CLI inside the signed
  `Symaira Vault.app` bundle, reached through the cask's link. On macOS a
  release binary refuses every command (including `version`) when its real
  path is outside that bundle or the DP probe fails; there is no fallback to
  legacy items or an unprotected cache. `doctor` reports a `symvault` outside
  the wrapper and a second copy in a Cellar or formula directory. A bare
  Homebrew formula binary is therefore not a supported install; the cask
  replaces the formula. The wrapper's code-signing identifier is
  `com.symaira.symvault` (HK0 step 10, [ADR 0057](adr/0057-hk1-macos-wrapper-identifier.md));
  `symvault` remains only the command and cask link name. The installed pair's
  signature and the refusal are HK5 signed-build checks.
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
field, operation and caller; C obtaining session, identity-cache, passphrase-slot
or gate-key material from the DP Keychain store with an unentitled tool (the DP
access group is the control); a non-Symaira process asking the helper for
identity or keys (XPC peer requirement); E obtaining a value through the
shipped FFI build without a core-issued presence evaluation.

Not defended, stated plainly:
- B′ with the passphrase or identity (P-A violated): full decryption outside
  every control here.
- During an unlocked eight-hour session B′ can run the real `symvault`, list
  allow-listed metadata and request values; each value still needs an OS
  prompt, and a human who approves a prompt an agent caused releases that value
  (the sheet marks the caller unverified). The helper enforces a sealed gate
  state, but it cannot verify approval provenance (§3.5 row 9 of the design).
- Human error, approval fatigue and deceptive UI around the sheet; values
  after release (terminal output, editor, child process, pasteboard,
  Desktop/iOS memory). No zeroisation is promised beyond the identity and
  gate-key buffers and the XPC reply wrapper.
- A host that replaces or re-signs the FFI library; iOS code signing and the
  app sandbox are those controls, not the gate. Root, physical access and
  other users are out of scope.
- A same-user process that swaps a path component between init target
  resolution and directory creation can leave an empty directory outside the
  intended tree; it cannot make vault files land there. This is the usual
  same-user race and an accepted residual.
Metadata such as field names and `field_count` is deliberately available
without a prompt.

### Protection matrix — design §3.5, checked against this build

"Yes" means the actor succeeds; "No" means a control blocks it; "Prompt" means
a human decides. The HK2b source wires the controls in the macOS release path;
rows marked **signed check pending** mean the code and injected-seam tests
exist but a signed binary, real Keychain hardware or a device has not been
exercised here (HK5/HK7). A row is not a release claim until that check lands.

| # | Actor and attack | Result here | Control / residual |
|---|---|---|---|
| 1 | A reads a main value through Desktop or MCP without approval | No for MCP; Desktop controls pending | MCP dispatch owns the gate; Desktop D1–D8 live in another repository |
| 2 | B reads a main value through MCP without approval | No | Gate owner is the MCP dispatch layer; inner handlers cannot prompt |
| 3 | B′ reads a main value through `symvault` commands | Prompt | One prompt per value operation, one per TOTP code |
| 4 | B′ during an unlocked session lists metadata | **Yes (accepted)** | `list`, `access fields`, `access status` expose only the allow-list; values still prompt |
| 5 | C reads session items, identity cache, passphrase or gate key via `/usr/bin/security` | No (signed check pending) | DP access group and entitlements; unentitled code gets -34018 or not found |
| 6 | A non-Symaira process asks a helper for identity or keys | No (signed check pending) | XPC peer requirement; connection invalidated before any request |
| 7 | B′ reads the main identity while locked | No (signed check pending) | A locked helper refuses identity; only `begin_unlock` prompts |
| 8 | B′ edits `config.yaml` to `value_approval: off` | No | Absent or invalid gate MAC resolves to `required` (HK4); the debug-only fixture seam is disabled in release |
| 9 | B′ downgrades the gate through the CLI | Prompt | `config_downgrade` approval; the helper cannot verify approval provenance |
| 10 | B′ copies main entries into an agent vault | Prompt per field | `access migrate` with byte-exact one-field copy |
| 11 | B′ reads the agent vault | Yes, by design | Agent credentials only; presence-free for headless use |
| 12 | C reads agent session items | No (signed check pending) | DP items for the agent vault under its own `vault-id` |
| 13 | C/B′ reads tokens or config secrets from backups or Git | No by default | Backup allow-list, one credential-path deny-list and pre-push scan |
| 14 | B′ edits backup or sync policy | Partly | The pre-push scan still fails closed on deny-list paths |
| 15 | Approval fatigue | Residual | Six prompts per rolling minute, three non-approvals start a 30 s cooldown; unlock adds a prompt |
| 16 | Code injection into `symvault` or the helper | Blocked (signed check pending) | Hardened runtime, no `get-task-allow`, no exceptions; checked on both binaries |
| 17 | Pre-0.26 bare binary on `PATH` | Residual | P-B; `doctor` reports a binary outside the wrapper or in Cellar/formula |
| 18 | Helper crash, sleep, logout, screen lock | Session ends (signed check pending) | In-memory session, no state file, no silent reopen |
| 19 | B′ supplies a passphrase-holding environment to a child | **Yes** | P-A residual; `doctor` prints `passphrase_env: present (FAIL)` |
| 20 | Unmodified iOS app/host reads via shipped FFI | Prompt in the library | Core-owned presence evaluation inside F23; device evidence pending (HK7) |
| 21 | Modified iOS host, jailbreak, self-built library | **Yes (out of gate)** | App signing and sandbox are the controls; ABI reduction only |
| 22 | FFI host without the DP group; root/physical/other user | No / out of scope | Release host gets `keychain_hardening_unavailable` (§4.2.7); other actors out of scope |

Rows 4, 11, 15, 17, 19 and 21 are the honest residuals in the design; 19 and 21
are preconditions, not controls. Rows 5–7, 12, 16, 18 and 22 need the signed HK5
checks before their "No" is a release claim.

## 3. macOS, Linux and CLI behaviour

### 3.1 Resolution order

For each vault, `symvault` resolves `security.value_approval` from that vault's
`config.yaml`:

| Configuration | macOS | Linux | Other platforms |
|---|---|---|---|
| key absent | `required` | `off`, with the doctor warning `off (default on this platform; values are not gated)` | `required` |
| `required` | prompt required | hidden `/dev/tty` prompt required | no primitive → `approval_unavailable` |
| `off` | no approval only with a valid MAC; otherwise `required` | no approval | no approval |
| unparseable config | treated as absent → `required` | treated as absent → `off` | `required` |

An explicit `off` is honoured only when the gate MAC and counter verify (HK4).
An absent or invalid MAC resolves back to `required`; `doctor` and
`access status` show `off (unauthenticated)` for a state that says `off`
without a valid MAC. That label is a diagnostic, not a usable setting. The
frozen Go fixtures keep the old behaviour through a debug-and-test-only seam
(`CI=1` or `SYMVAULT_TEST_KEYRING=memory`); a release macOS binary has no
state-file authority path. Do not treat `off (unauthenticated)` as sealed.

> **Pending (HK5/HK7 signed-device evidence)** — The gate MAC, `config set`
> downgrade approval, wrapper-only refusal, second-binary detection and the
> helper/XPC session are wired in the macOS release path and exercised with
> injected seams. A signed/notarised install, real SMAppService approval, real
> DP items, XPC round trips, Touch ID sheets, sleep/lock/logout behaviour and
> the eight-hour clock are not exercised in this source candidate. `doctor`'s
> `idle_lock: none (session maximum 8 h)` line describes the wired contract.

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
| `find --scope values`, `search`, MCP `find_entries` with `scope: "values"` | `search_values` | one bulk prompt before any decrypt; the default scope — `find`, and MCP `find_entries` without a `scope` — matches paths and field names only and is ungated |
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

### 3.6 Hardening states, migration and rotation

`hardening status [--json]` reports the terminal state of the migration and the
rotation marker. A product command refuses with `hardening_migration_required`
(exit 5) until the vault is fully cut over; `status`, `doctor`, `lock` and the
repair commands stay reachable so the vault can be diagnosed and recovered.
While a rotation marker is set every command except `status` and `lock` refuses
with `rotation_in_progress` (exit 5) and no prompt is shown. A journal/state
contradiction is `rotation_incomplete` (exit 1); use `symvault doctor` and
`hardening verify-presence --recover`, never a forced open.

The hidden hardening group is:

```
symvault hardening status [--json]
symvault hardening migrate [--passphrase-presence] [--json]
symvault hardening verify-presence [--recover] [--json]
symvault hardening forget-passphrase [--json]
symvault hardening purge-legacy --item <name> --confirm [--json]
```

`--vault-kind main|agent` selects the vault kind (default `main`). The group
prints value-free answers only. A canonical vault path cannot be relabelled by
`hardening migrate`: `--vault-kind agent` on `$HOME/.symvault` (including a
symlink or a `..` spelling) and `--vault-kind main` on `$HOME/.symvault-agent`
are refused with `vault_kind_mismatch` (exit 9) before the preflight, any
prompt, keychain or state write. This uses the same realpath decision as
`init`, so it also covers a vault with no state record. Use a separate
throwaway path for an agent-kind migration. The group is deliberately absent
from the frozen main help, shell completion and manual pages; `symvault
hardening` without a verb prints the usage above.

**What a fresh install does.** CLI `init`, FFI `init_vault` and `hardening
migrate` use one shared bootstrap. A fresh target (no state record, no pre-HK
files) is checked, locked and written through one resolved directory; leftover
legacy keychain items are refused before any file is written. The bootstrap
installs the DP gate material (B0–B8), the passphrase presence slot when
`--passphrase-presence` is used, and the state record. The fresh-vault canary
(`NewVaultCanary`) checks that `identity.age` is readable and non-empty, that
the supplied identity parses and that a recipient is derivable; it is a
documented deviation from design §4.4.3, not an authentication of the envelope
or a second independent ciphertext. On macOS the helper must already be
registered and approved; a debug build substitutes fail-closed test seams.
A bare unsigned binary refuses before any of this (P-B).

### 3.7 Command reference and help surfaces

Visible commands relevant to this page are `init`, `setup`, `restore`, `doctor`,
`lock`, `unlock` and `auth rotate-passphrase`. The `access` and `hardening`
groups are hidden: they parse their own arguments, return one value-free JSON
document on stdout for a refusal and keep stderr empty. `symvault access` and
`symvault hardening` without a verb print their own usage text; `__complete`
entry lookups are preflighted but never open a store or prompt. The frozen main
help, shell completions (`completions/`) and manual pages (`docs/man/`) are
intentionally unchanged — they do not advertise hidden commands, and no
frozen string was edited for this slice.

Stable refusal texts that callers should handle:

| Text | Where |
|---|---|
| `init_vault refuses to overwrite an existing vault; migrate it first` | FFI `init_vault`, every platform |
| `init_vault refuses to overwrite legacy keychain items; run hardening migrate first` | FFI `init_vault`, macOS |
| `init_vault refuses a symbolic link before '..' in <dir>` | FFI target resolution |
| `init_vault refuses to leave the filesystem root: <dir>` | FFI target resolution |
| `resolve: <reason>` | FFI unresolvable target |
| `hardening_migration_required` | Product commands before cutover (exit 5); the next step follows on a second stderr line |
| `keychain_hardening_unavailable` | Bundle path, DP probe, helper or group failure (exit 5) |
| `helper_unavailable` | Registered helper not answering a session request (exit 5); run `symvault helper status` and re-register |
| `rotation_in_progress` / `rotation_incomplete` | Active marker (exit 5) / journal contradiction (exit 1) |
| `off (unauthenticated)` | Diagnostic label for `off` without a valid MAC |

**What an upgrade does.** `hardening migrate` moves the existing vault into
the DP store, seals the gate state, then removes legacy items. It may prompt
once for presence and once for the typed passphrase. A hand-edited config or a
corrupt state record refuses rather than guessing. See
[docs/migration-0.26.md](migration-0.26.md) for the user steps.

**Rotation and recovery.** `auth rotate-passphrase` runs R0–R9 under a
vault-wide marker and a `.rotation.lock`. The old passphrase stays valid until
the new identity file is published; the new passphrase is canary-checked before
publication and through the real unlock path before the old presence slot is
deleted. The journal `<vault>/.rotation.json` decides every crash prefix C0–C11
by digest, never by timestamp; startup recovery runs before service is
restored. A verified rotation is complete even if the final postcheck fails:
that is an availability defect with a one-command repair (`hardening
verify-presence`, or a typed unlock rebuilding the identity cache), never a
lost identity. Presence slots `.1`/`.2` hold one active passphrase with a
generation counter; `absent` and `declined` are supported modes.

**Prompts to expect:** one Touch ID/account-password prompt per `begin_unlock`,
one value-gate prompt per value operation (one per TOTP code), one for a
deliberate gate downgrade and one for a destructive approval. There is no idle
timeout inside the eight-hour window, and `begin_unlock` on an active session
does not extend it.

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

> **Pending (HK7 signed-device evidence)** — Signed/notarised artefacts,
> shipped XCFramework slices, an actual device run and TestFlight evidence are
> outside this source candidate. The S6c app flow is merged but not proven on a
> device here.

**FFI `init_vault` on Apple platforms.** The C ABI creates a fresh vault only.
It refuses an existing vault on **every** platform, including iOS
(`init_vault refuses to overwrite an existing vault; migrate it first`) and
refuses leftover legacy keychain items (`init_vault refuses to overwrite legacy
keychain items; run hardening migrate first`). A path with a symbolic link
before `..` is refused (`init_vault refuses a symbolic link before '..' in
<dir>`), a path that would leave the filesystem root is refused
(`init_vault refuses to leave the filesystem root: <dir>`), and an unresolvable
component reports `resolve: <reason>`. The recorded `vaultDir` keeps the
caller's spelling; the freshness check, the write lock and every vault-file
write use one resolved directory. On macOS the helper must already be approved;
there is no interactive destructive approval through the FFI. On the macOS
release flow a failed final marker write on a complete vault is reported as
success; on iOS and debug builds there is no state record, so the same failure
returns an error with the files already written and a retry is then refused as
non-fresh. Desktop and iOS callers must handle all of these refusal texts.

## 5. Migration and existing installs

For the user-facing upgrade steps — replacing the Homebrew formula with the
cask, approving the helper in System Settings and the prompts to expect — see
[docs/migration-0.26.md](migration-0.26.md).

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

> **HK2b state** — `config set` now seals a deliberate downgrade behind
> `config_downgrade` and stores the MAC under DP custody on macOS release
> builds. Keep a backup before changing `security.value_approval`; a hand edit
> is detected and resolves to `required`, not silently honoured. The helper
> cannot verify that the approval came from a human (see Limits).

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

> **Pending (HK5/H1 signed-build evidence)** — Backups must still be checked
> with the release binary (design release probe 13) and the signed distribution
> must be shown to contain no wrapper bypass. This document reports the merged
> source and its tests, not a release-artefact probe.

### 5.3 Agent vaults

Unattended callers must use a separate vault holding only agent credentials,
with `security.value_approval: off`, and keep the main passphrase out of agent
environments and MCP launchers. The agent vault has its own DP items
(`agent-wrap-key`, `agent-identity-cache`, `agent-session`, `agent-gate-key`,
`agent-gate-counter`) under its own `vault-id`, with no presence item, so it
works headlessly. After cutover its `off` is sealed with a gate MAC that needs
no presence. The MCP HTTP server uses the DP `K_gate` and refuses a value
operation without it; a release macOS build has no runtime-keyring fallback.
`symvault config set security.value_approval off` refuses a vault whose HK state
says `main`, or the canonical `~/.symvault` path; create a separate agent vault
instead.

Create and fill the agent vault once, from an interactive shell:

```
symvault init ~/.symvault-agent
symvault --vault ~/.symvault-agent unlock --ttl 8h       # session for the migrate target
symvault --vault ~/.symvault-agent config set security.value_approval off
symvault --vault ~/.symvault-agent access status          # value_gate: off
symvault access fields <path>                             # on the main vault
symvault --vault ~/.symvault access migrate <path> --field <name> \
  --expect-version <token> --to ~/.symvault-agent --to-path <path>
```

`access migrate` opens the target vault **before** it asks for the source
approval. That unlock is non-interactive — the target session is the one
`symvault --vault ~/.symvault-agent unlock` established — so a locked target is
refused with `locked` (exit 4) and a hint naming that command, and no approval
is requested, granted or spent on a migration that could not complete.

`access migrate` prompts once on the main vault, re-hashes the approved source
bytes, and writes only that one scalar into the target with compare-and-set. It
refuses object, TOTP, attachment and array fields with `migration_unsupported`,
and a NUL byte with `invalid_value`. LF, CRLF, trailing whitespace and Unicode
are preserved byte for byte; a stale target version leaves the target unchanged.
The receipt names paths and fields, never the value. The agent session follows
the same eight-hour maximum as the main vault (`unlock --ttl 8h`, no idle lock).

A left-behind `symvault-biometric:<agent-path>` item is recorded as
`legacy_ignored` by `init` and reported by `symvault doctor` as
`legacy_presence_item_present`; it is never read.

`symvault hardening <verb> --vault-kind agent` selects the agent vault for
the hidden hardening group (a root flag before `hardening` also works). For
`hardening migrate`, the canonical main path is never an agent vault: the
refusal is `vault_kind_mismatch` (exit 9), before any prompt or write.

> **Pending (HK5 / H1)** — The Hermes launcher cutover, removing the
> environment passphrase, rotating the main passphrase, and the signed-device
> proof of the unattended denial are outside this source candidate. A separate
> agent vault is not a licence to keep the main passphrase in an agent
> environment (P-A).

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
| `hardening_migration_required` | 5 | The vault is not fully cut over; run `symvault hardening status` and `symvault hardening migrate` first |
| `keychain_hardening_unavailable` | 5 | Bundle path, DP probe, helper registration or DP group unavailable; there is no legacy fallback |
| `helper_unsupported` | 5 | `symvault helper` in a debug or non-macOS build cannot call SMAppService; use the signed cask |
| `helper_unavailable` | 5 | Helper not usable: a signed build with no wrapper bundle, SMAppService refused the operation, or the helper is registered but not loaded (a session request answered `io`); run `symvault helper status`, then re-register with `symvault helper register --confirm` |
| `rotation_in_progress` | 5 | A rotation holds the vault-wide marker; only `status` and `lock` are served and no prompt is shown. `hardening verify-presence` stays reachable too (design §4.2.10b): it is a read-only presence check of the active slot and never prompts |
| `rotation_incomplete` | 1 | Journal/state contradiction; use `symvault doctor` and `hardening verify-presence --recover` |
| `legacy_items_pending` | 1 | Legacy keychain items remain; cutover or remove them with `hardening purge-legacy --confirm` |
| `approval_unavailable` | 5 | No usable method here (headless, non-Aqua, unusable terminal, unsupported platform); no value was released |
| `approval_busy` | 5 | Another prompt is in flight or the limiter is cooling down; retry shortly |
| `approval_denied` | 5 | The person or policy declined; do not auto-retry |
| `approval_timeout` | 5 | 60-second prompt deadline elapsed |
| `policy_denied` | 5 | Agent/profile policy vetoed the operation |
| `config_invalid`, `config_reference_unresolved` | 6/1 | Invalid config or unresolved reference; see §5.1 |
| `invalid_value`, `invalid_version`, `invalid_manifest`, `required_field`, `entry_exists` | 9 | Bad request; `--expect-version` is 16 hex characters |
| `vault_kind_mismatch` | 9 | `hardening migrate` would relabel a canonical vault path; use a separate vault and `--vault-kind agent` there |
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
  to a separate agent vault instead (see [Agent vaults](#53-agent-vaults)).
- **`value_gate: off (unauthenticated)`** — A state that says `off` without a
  valid MAC is not honoured; the effective state is `required`. Restore the
  config from a backup and set `off` again through `config set` instead of
  editing the file.
- **`hardening_migration_required` / `keychain_hardening_unavailable`** — The
  vault has not been cut over, or the signed wrapper, approved helper or DP
  probe is unavailable. Install the cask, approve the helper in System
  Settings, then run `symvault hardening status` and `symvault hardening
  migrate`; see the [migration guide](migration-0.26.md).
- **`rotation_in_progress` / `rotation_incomplete`** — A rotation is active or
  its journal contradicts the state record. `status` and `lock` stay
  available; do not force the vault open. Follow `symvault doctor` and use
  `hardening verify-presence --recover` when it reports a repairable journal.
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
- [Migration guide for Symaira Vault 0.26.0](migration-0.26.md)
- [ADR 0053: final V1 approval decisions](adr/0053-adr-a-final-v1-approvals.md)
- [ADR 0060: HK2b wiring decisions](adr/0060-hk2b-wiring-decisions.md)

## 10. Limits and accepted residuals

These are limits of the source candidate, not defects to be hidden. Platform
scope is Apple (macOS arm64 and iOS) plus the Linux CLI; no Windows or macOS
Intel behaviour or artefact is claimed.

- **P-A violation.** A same-user process that holds the main passphrase or the
  identity can decrypt entries with any age implementation. The honest claim
  is "per-value approval applies to Symaira Vault entry points".
- **Same-user agent in an unlocked session.** It can run the real `symvault`
  and request values; every value still needs an OS prompt, and a human who
  approves an agent-caused prompt releases that value. The prompt marks the
  caller unverified. Metadata is ungated by design.
- **Approval provenance.** The helper checks the sealed gate state, not who
  caused an approval (design §3.5 row 9). `config_downgrade` and
  `gate_seal` cannot distinguish a human decision from a caller that replayed
  it inside an authorized process.
- **Swap residual.** A same-user component swap between init target
  resolution and the raw `mkdir` chain can leave an empty directory outside
  the intended tree. Vault files are written only through the resolved,
  re-checked root, so they cannot land there. This is the usual same-user race.
- **Memory hygiene.** Identity and gate-key buffers are zeroised and `mlock`ed
  best effort; swap remains a residual. CString copies in the XPC transport
  are not zeroised — the zeroisation claim covers the reply wrapper only.
  `PT_DENY_ATTACH` and `RLIMIT_CORE=0` are set in release builds; a signed
  device check is pending.
- **Exposed seams.** Test doubles and some platform types (`SecurityKeychain`,
  `FakeKeychain`, `FixedHelper*`, `NoPrompt`) remain compiled into release
  libraries; `GateMacKey::new` remains public; the `cutover` capability feature
  can be unified across a workspace. These are accepted residuals — none
  grants a caller a value without the value gate.
- **`NoPrompt` in the release binary.** `NoPrompt` is the fail-closed default
  prompt of `MigrationEngine::new`, present in the shipped CLI by design. It
  is not a forbidden test seam; the hygiene guard instead requires
  `MacOsPresencePrompt` as a positive control in the same `nm -j` capture.
- **B0–B8 admission.** The bootstrap state record is the admission rule; there
  is no independent DP cross-check of that record. DP authority governs
  gate-key custody, not admission.
- **Rotation postcheck.** A postcheck failure after a completed rotation is
  an availability defect with a one-command repair, never a lost identity.
  Power-loss durability of the DP store is not claimed.
- **Frozen fixtures.** The Go oracle recordings keep their old bytes,
  including the two re-init cases recorded as data-loss-protection divergences
  in `known-divergences.json`. The top-level "does not reproduce yet" comment
  predates those permanent entries; the entries are identified by their
  `approval` field ([ADR 0060](adr/0060-hk2b-wiring-decisions.md)).
- **Debug-only seams.** `CI=1`, `SYMVAULT_TEST_KEYRING=memory`,
  `SYMVAULT_HK2B_*` and the debug fixture authority select test backends;
  release macOS builds always return false for fixture authority. The
  packaging guard derives its debug marker list from crate sources and
  requires `SYMVAULT_RELEASE_PROFILE_GUARD_V1`. `SYMVAULT_TEST_TOUCH_ID`,
  `SYMVAULT_TEST_MUTATE_BACKUP_MEMBER` and `SYMVAULT_TEST_CRASH_AT` are
  pre-existing test seams not reviewed in this slice.
- **Corrupt default config.** In a release build a corrupt default config makes
  `init`, `setup` and `restore` refuse with the hardening-unavailable message.
  The refusal is fail closed, but the text names the store rather than the bad
  config; treat it as a misleading message, not as evidence that the Keychain
  is broken.
- **Command reference.** The hidden `access` and `hardening` groups are absent
  from frozen main help, shell completion and manual pages by design. Their
  own usage text is printed by the binary; no frozen surface was edited to
  advertise them.
