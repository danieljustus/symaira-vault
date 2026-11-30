# Draft release note — Symaira Vault 0.26.0

> **Draft, not published.** This is a documentation slice refreshed for the
> approved `v1/hk2b-wiring` source candidate (`0141e2f3`). It is not a tag, a
> GitHub release, or a claim that the 0.26.0 release gate has passed. Controls
> wired in source but only provable on a signed install or a device are marked
> **Pending (HK5/HK7 signed-device evidence)**. No Homebrew tap, website or
> GitHub publication was made. See [docs/access-approval.md](access-approval.md)
> for the full description, [docs/migration-0.26.md](migration-0.26.md) for the
> user steps, and [ADR 0053](adr/0053-adr-a-final-v1-approvals.md) and
> [ADR 0060](adr/0060-hk2b-wiring-decisions.md) for the ratified decisions.

## What's changed (draft)

### Added

- A hidden `symvault access` command group: `status`, `fields`, `reveal`,
  `copy`, `totp`, `clipboard-clear`, `set`, `set --clear` and `create`. Every
  refusal is one JSON document on stdout with empty stderr; `status` reports
  the six capabilities this binary actually implements. The group is absent
  from frozen help, completion and manual pages.
- `access copy` writes one approved field to the concealed pasteboard without
  printing it; `access clipboard-clear` re-checks the guarded copy. Writes use
  compare-and-set on the ciphertext version token and a verified receipt.
- Automatic migration of secret-bearing `config.yaml` values into reserved
  entries under `_config/` runs on the first eligible CLI startup that can
  obtain the vault identity without prompting. `doctor`, `backup`, `restore`
  and `config migrate-secrets` skip the automatic hook; the last command runs
  the migration explicitly. A locked vault defers both new and pending
  migrations. See [migration and existing installs](access-approval.md#51-automatic-config-secret-migration).
  `config list` is ungated and redacts plaintext secrets; `config get` gates
  reference resolution and plaintext-secret output under `config_reveal`.
- macOS keychain hardening is wired into the release path: a data-protection
  Keychain store, a launchd helper with an eight-hour in-memory presence
  session, a gate-state MAC and counter, and migration and passphrase-rotation
  engines with a journal and crash recovery. A fresh install bootstraps B0–B8;
  `auth rotate-passphrase` runs R0–R9 on a complete macOS vault. A bare
  unsigned binary refuses every command, including `version`; the Homebrew
  cask replaces the formula. The signed-install checks are pending.
- A hidden `symvault hardening` group (`status`, `migrate`, `verify-presence`,
  `forget-passphrase`, `purge-legacy`) with `--vault-kind main|agent`. Its usage
  text is printed by the binary; no frozen help, completion or manual page was
  changed to advertise it.
- A hidden `symvault helper` group (`status`, `register`, `unregister`) gives
  the signed bundle CLI an explicit one-time registration path. `status`
  reports a stable status name and the probe-verified raw `SMAppService.Status`
  value; `requires_approval` names System Settings > General > Login Items &
  Extensions. Nothing registers silently during `init`, migration or a status
  read. `--json`/`--output json` are honoured; debug and non-macOS builds refuse
  with exit 5 and code `helper_unsupported` (a signed build without the wrapper
  uses exit 5 and `helper_unavailable`). The group stays out of frozen help and
  completion output.
- Agent vaults use their own DP items (`agent-wrap-key`, `agent-identity-cache`,
  `agent-session`, `agent-gate-key`, `agent-gate-counter`) with no presence
  item, so they work headlessly. After cutover `off` is sealed with a gate MAC;
  the MCP HTTP server uses the DP `K_gate` and refuses without it. `access
  migrate` copies one field at a time, byte-exact, with an approval per field.
- OAuth grants require an OS dialog through `symvault mcp oauth approve --flow
  <id>`; a TTY answer, a browser field or an API call can no longer issue a
  grant. Every grant approval needs the dialog even on a gate-off vault.
- FFI ABI v2: 18 exported symbols; F22 returns metadata and F23 returns exactly
  one approved scalar. F07, F09, F16, F17 and the test-only F21 are absent from
  the release symbol contract.

### Changed

- macOS 0.26.0 ships the CLI only inside the signed, notarised and stapled
  wrapper cask (design §4.2.6 and §10.2 item 8). GoReleaser no longer builds a
  darwin target: the bare darwin tar.gz/MCPB and the post-publication
  notarisation step are gone, because notarising an already published archive
  cannot protect it. Linux `symaira-vault_<version>_linux_<arch>.tar.gz`
  archives, checksums and deb/rpm/apk packages are unchanged; the bare
  Homebrew formula is retired on Linux too, so Linux users install the tarball
  or a package.
- `init` on a fresh target, `setup`, `restore` and FFI `init_vault` now share one
  freshness rule: an existing vault is refused, never silently overwritten.
  FFI `init_vault` refuses on **every** platform, including iOS, where the Go
  bridge used to overwrite; this is recorded as a data-loss-protection
  divergence in `testdata/port/ffi/known-divergences.json`. New refusals:
  `init_vault refuses a symbolic link before '..' in <dir>`,
  `init_vault refuses to leave the filesystem root: <dir>` and
  `resolve: <reason>`. The recorded `vaultDir` keeps the caller's spelling;
  freshness, the write lock and every vault-file write use one resolved
  directory. A failed final marker write after a complete bootstrap is
  reported as success on the macOS release flow; on iOS and debug builds there
  is no state record, so it is reported as an error with the files written and
  a retry is then refused as non-fresh. Desktop and iOS callers must handle all
  of these texts.
- Plaintext config secrets can remain until migration can run. Default backups
  exclude `config.yaml` and MCP tokens; they do include the plaintext public
  recipient list `recipients.txt` when present. `backup --include-config`
  refuses plaintext secrets; `--include-secrets` names the extra members and
  requires one `backup_secrets` approval when the gate is required.
- On desktop platforms, CLI and MCP value-gate releases are fail-closed if a
  `requested`, `granted` or `released` audit append fails. All audit rows for
  a gate operation share a `req_id`. The iOS library still gates F23 reads,
  but has a silent core audit sink: the app contract calls for a local,
  value-free diagnostic line, not fail-closed file audit. The S6c app adapter
  is merged; signed device evidence is pending.
- `find`/`search` default to path and field *name* matching; `--scope values`
  asks for one bulk approval before scanning.
- Gate state is observable: `symvault doctor` reports `value_approval`,
  `value_gate`, `approval`, `passphrase_env`, `keychain_hardening` and
  `rotation`, and exits non-zero on any FAIL row. A hand-edited `off` resolves
  back to `required`; `off (unauthenticated)` is a diagnostic, not a setting.
- On iOS the library resolves value approval as required regardless of a
  synced `off`, and one F23 call carries one presence evaluation, one
  in-flight slot and a compiled 60-second deadline. The merged S6c app calls
  F23 through an approval service with per-field reveal/copy; device evidence
  is pending.
- Per PB-2026-09-09 revision 11 (the unified product is named Symaira), a
  caller is named "Symaira (verified)" only for a Developer ID build of team
  M4744F3TAA signed with bundle identifier `com.symaira` (`com.symaira.ios` on
  iOS). Builds still signed as `com.symaira.desktop` and Apple Development
  builds of the same team are deliberately shown as not authenticated. This is
  an intentional breaking change for installed old-identifier builds: update
  to a Symaira-signed build to regain verified-caller prompts; there is no
  compatibility fallback.

### Security (release-gate wording)

> Draft wording required by design §5.11, with the §3.0 and §7.5.3 qualifiers:

"Symaira Vault 0.26.0: value access needs your approval at this Mac — Touch ID,
or your macOS account password (the account-password fallback is weaker). Your
unlocked session is kept for up to 8 hours in a protected Keychain store other
programs cannot read, and it ends when the Mac sleeps, locks or you log out.
Programs you run can still ask for values, and each value still needs your
approval; this protects Symaira Vault's own entry points (Desktop, the command
line, MCP and the iPhone app) **on the condition that no program running as you
holds your vault passphrase or your vault identity file** — a program that does
can decrypt the vault with other tools. Keep the vault passphrase out of agent
environments. Unattended agents must use a separate vault with value approval
off ([docs/access-approval.md](access-approval.md)). On iPhone the check is
enforced by the app's own code, not by the operating system: it stops accidental
and agent-driven reads inside the app, but a modified or self-built app that
holds the vault identity can still read the vault. Backups no longer include
`config.yaml` or MCP tokens unless you ask for them; secret values in
`config.yaml` move into the vault automatically on upgrade. After upgrading,
install the cask, run `symvault helper register` once and approve the helper in
System Settings, then run `symvault hardening migrate`. Editing `config.yaml` by hand is detected, not blocked."

The quoted paragraph is the **release-gate wording**, not a statement that
every sentence is true of this source candidate. Wired here, pending signed or
device proof:

> **Pending (HK5/HK7 signed-device evidence)** — The helper/XPC session, DP
> store, eight-hour lifetime and sleep/lock/logout invalidation are wired in
> the macOS release path and exercised with injected seams; the signed install,
> SMAppService approval, real DP items, XPC round trips, Touch ID sheets and
> the eight-hour clock are not. `doctor`'s `idle_lock` line describes the wired
> contract. The signed wrapper-only refusal, second-binary detection, gate MAC
> detection of a hand-edited `off`, real login-keychain cutover, rotation kill
> points, the Hermes launcher cutover (H1) and the Desktop D1–D8 consumer
> changes are not proven here. iOS code signing and the app sandbox — not the
> gate — are the controls against a modified or self-built library. Approved
> prompts do not survive release: values remain in the process, terminal,
> editor, child or pasteboard after disclosure. A person who approves a prompt
> caused by an agent releases that value to the agent (the sheet marks the
> caller unverified). The helper enforces a sealed gate state but cannot verify
> approval provenance.

### Fixes

- Approval refusals keep their exit class (5) and one JSON envelope; the hidden
  group's Linux `/dev/tty` prompt no longer leaves prose on stderr. That prompt
  now verifies the typed passphrase against the active vault identity before
  release; wrong, empty or mismatched answers deny and count toward the limiter.
- `access status --json` reports the `clipboard_recovery_token` feature (S9b)
  together with the policy-effective approval method and the capabilities of
  the installed command table.
- F23 re-checks application state and the version token after the prompt and
  releases a TOTP code instead of refusing the whole `totp` field.
- The release hygiene guard uses `nm -j` on an unstripped binary, refuses empty
  captures and requires a positive control. `NoPrompt` is the fail-closed
  default prompt in the shipped CLI by design, not a forbidden seam.
- A freshness check, its write lock and all vault-file writes use one resolved
  directory; a symbolic link before `..` is refused instead of locking one
  directory and writing another.

### Tests

- Test inventory and hidden-group absence checks (S11a).
- Contract tests for the access group, OAuth grants, backup opt-ins, config
  migration, MCP single-owner gate, the FFI ABI and the new init refusals.
- The approved candidate `0141e2f3` records formatting, clippy, the workspace
  nextest suite, doctests, frozen fixtures, ordered MCP fixtures, docs and the
  release symbol contract in `evidence/.../v1/hk2b-r7`. The counts and exit
  codes are bound to that SHA in that evidence directory, not in this draft.
  Real native sheets, the real pasteboard, signed binaries and a device were
  not exercised.

### CI & Docs

- New [value-approval guide](access-approval.md), [draft release note](release-notes-v0.26.0-draft.md),
  [migration guide](migration-0.26.md), final approval ADR
  ([ADR 0053](adr/0053-adr-a-final-v1-approvals.md)) and HK2b wiring ADR
  ([ADR 0060](adr/0060-hk2b-wiring-decisions.md)).
- Gates 12–14 are repository make targets (`release-hygiene`,
  `legacy-keychain-check`, `ffi-link-check`) plus a macOS-only main/schedule
  workflow; gate 13 needs a macOS host that allows `security create-keychain`.

### Release probes (design §8.2)

These probes are release-gate requirements, not results of this docs slice.

| Probe | Status from `hk2b-r7` evidence |
|---|---|
| 1–3 test-double builds/markers for CLI, MCP, FFI | Source guards and tests exist; negative release builds remain a release-gate step |
| 4 FFI staticlib marker | Covered by the 18-symbol contract check (gate 8, rc 0) |
| 5–6 no gate-disable path, trybuild/clippy allow-list | Source and tests exist; not re-run here |
| 7 entitlements, hardened runtime, no `get-task-allow`, injection/attach probes | Pending HK1/HK5 signing and notarisation |
| 8–9 exact 18 exported symbols, abi v2, F21 absent | Gate 8 rc 0 on the staticlib |
| 10 shipped XCFramework slices | Script checks both slices; no shipped framework was built here |
| 11 `NSFaceIDUsageDescription` naming per-value approval | Wording/T-I9 pending |
| 12 signed TestFlight build with T-I1–T-I25 | Pending HK7 device evidence |
| 13 release-binary backup default and restore | Source and tests exist; release-binary probe pending |

**Full Changelog**: pending — no v0.26.0 tag or GitHub release was created by
this documentation slice.
