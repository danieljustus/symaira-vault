# ADR 0059 — HK3 migration, bootstrap and terminal state

Status: proposed 2026-11-28 (HK3 implementation); authoritative contract is
`design.md` §4.1, §4.2.10, §4.4.1–§4.4.8, §4.5, §6.9, §10.1 and the rereview
dispositions I1/I3 in the v0 evidence tree.

## Context

HK2 established the DP item layout, helper protocol, session and rotation
journal. HK3 turns the legacy login-keychain items into that layout and handles
a fresh install. HK4 (gate MAC) and HK5 (signed-build verification) are
separate slices; S14 (agent vault) consumes HK3's agent items and bootstrap
engine but is not part of this slice.

## Decision

- `crates/symvault-hk/src/migration.rs` owns one engine for both migration
  (P0–P8) and fresh bootstrap (B0–B8). It enumerates L1–L6 by metadata only,
  reads a legacy item at most once per run, and counts every foreign-ACL sheet
  in the state record (`migration_prompts`, HK0 Befund 12). The state record is
  `<vault>/.hk-migration.json`, schema 3, metadata only and 0600.
- Identity precedence and passphrase-presence precedence are separate
  (§4.4.3). A stale L4/L5 can never block identity migration: candidates are
  verified through the P3.5 canary in order, one written slot and one presence
  prompt per candidate, and failures are recorded by stable error code. A
  declined user entry ends in `needs_attention`, never `complete`. An agent
  bootstrap ignores L4/L5/L6, deletes only its own target set and records
  `origin=fresh` when only ignored items exist (M-7).
- Every step boundary is fault-injectable (`StepFault`), every target write is
  recorded by item name and rolled back only by that list, P7 deletes one item
  at a time with an absence check, and P8 re-enumerates on **every** run so a
  reappearing legacy item overrides an empty `legacy_pending`.
- Terminal state follows §4.4.6: `command_decision` gates product commands,
  `doctor_failure` supplies the value-free doctor FAIL line, and repair is
  limited to `hardening status|migrate [--passphrase-presence]|purge-legacy
  [--item <name> --confirm]|verify-presence [--recover]`, `doctor`, `lock` and
  `--help`. `purge_legacy` requires one `hardening_purge` approval and names
  exactly one item.
- `vault_kind` selects the target set. Main uses `wrap-key`, `identity-cache`,
  `passphrase-presence.1`, `gate-key`, `gate-counter`. Agent uses
  `agent-wrap-key`, `agent-identity-cache`, `agent-session`, `agent-gate-key`,
  `agent-gate-counter`; it never reads L4/L5, records such an item in
  `legacy_ignored`, writes no presence item, and fails on any presence prompt
  (`unexpected_prompt`). No account outside the vault's own prefix is touched.
- The hidden `hardening` argv group is intercepted before clap so frozen help,
  completion and Go fixture surfaces stay byte-identical. Its JSON envelopes
  are value-free (`status`, `verify-presence`, `migrate`, `forget-passphrase`,
  `purge-legacy`).

## Cross-slice seams (fail closed until joined)

- `GateCutoverSeal`: P6/B6 calls a narrow trait; production default
  `UnavailableGateSeal` fails before any write. HK4 supplies
  `Hk2GateSeal<G: GateMacVerifier>`; the adapter already exists in this crate.
- `DestructiveApproval`: production default `NoApproval`; HK4/HK5 wire the
  gated `hardening_purge`/`auth_change` approval.
- `PresencePrompt` and the OS Touch ID sheet: production CLI uses `NoPrompt`
  until HK5 wires the real helper path.
- `SessionTerminator`: `NoSessions` by default; HK5 wires
  `SessionManager::lock(vault)` so P1/B1 and both repair paths end open
  sessions. Tests inject a spy to assert the call.
- `IdentityCanary`: `RecipientsCanary` compares the recipient; HK5 replaces it
  with the one-entry/manifest decrypt through the production store.
- `LegacyReader` / `DefaultInventory`: the macOS Security adapter and the
  metadata-only enumerator are injected; CLI startup recovery wiring and the
  real `doctor` output route remain with HK5.
- The CLI's `helper_registered` is `false` until HK5 finds the installed
  helper, so a bare CLI cannot reach legacy readers.

## Consequences

- Frozen fixtures and §6.9 byte-exact `access migrate` output were not changed.
  The new group is additive and hidden.
- No real keychain, signing, notarisation or install is exercised. All tests
  use the fake backend and disposable `tempfile` vaults; no login keychain and
  no `~/.symvault` are touched.
- HK5 must verify on the signed installed pair: real per-item prompt count for
  foreign-ACL legacy items (Befund 12), gate MAC cutover, real approval sheets,
  session termination, doctor output, and T-HK1–T-HK18.

## HK3 fix-round amendments (2026-11-28, review HK3)

These amendments supersede the older seam descriptions above where they
conflict; they are still local-only and use fakes/disposable vaults.

- **Legacy decoding and addresses.** L1–L3 are decoded exactly as
  `symvault-core/src/session.rs` writes them: L3 is base64 text, L1 is JSON
  `StoredSession`, L2 is JSON `StoredIdentity`. Test seeds use those production
  encoders. Enumeration includes `symvault:/tmp/…` and every
  `openpass-biometric:*` address instead of guessing one key. `FakeLegacyKeychain`
  and the production-shaped reader count reads; one run reads each item at most
  once, including refused sheets (I-1, I-2, HK0 Befund 12).
- **Identity and presence.** `init` owns `identity.age`; the engine never
  overwrites it. A wrong typed passphrase with no legacy candidate is an
  `unsupported` error, not a fresh identity (C-1). L1 is preferred over L4/L5
  presence per §4.4.3, a cancelled presence sheet is recorded once as a
  resumable decline and never re-prompted, and an all-cancelled run ends
  `needs_attention`, not `absent`. P5 is offered at most once. P7 only deletes
  L1–L3 after cutover and the P8 conditions; `forget-passphrase` is not a §4.4.6
  repair operation and rotation `InProgress` maps to exit 5 (C-2, C-3, I-3–I-5).
- **Crash safety.** Each P4 target is written to a write-ahead list before the
  write; a failed write rolls back exactly that list and resets
  `active_slot`/`generation`. A crash between the cutover state write and the
  gate MAC write is repaired on resume; `command_decision` and `doctor_failure`
  still see the remaining legacy items (I-5, I-10).
- **HK4 cutover.** P6/B6 calls `GateCutoverSeal::seal_cutover` with a canonical
  §4.3 `GateState` (`GateState/for_cutover` semantics on the integrated branch),
  where the next counter is `max(keyring_counter, config_counter) + 1`. The
  returned MAC and counter are persisted with the state, and there is no
  preflight seal with counter 0. `StoreCanary` decrypts one real manifest/entry;
  `RecipientsCanary` is a test seam, not a production pass (I-6, I-7).
- **Hidden CLI group.** `hardening` is intercepted only when it is the command
  word after root flags; flag values such as `get hardening` and completions
  are never intercepted. Parse failures echo no argv token or flag name. The
  group runs under the vault lock with deadline, uses `HkError::exit_code()`,
  prompts through the injected passphrase source only when needed, and reads no
  legacy item after cutover. General CLI startup recovery and the doctor output
  route remain HK2b wiring: call `rotation::startup`, then
  `command_decision(read_state(vault).as_ref(), "<command>")`, and render
  `doctor_failure`/`doctor_failure_with_items` before any product command (I-8,
  I-9, I-11).
- **Canary, cleanup and prompt discipline.** `MigrationInput` has a redacted
  `Debug`; passphrase and legacy bytes are kept in `Zeroizing`; no prompt is
  issued before P3; the vault lock file is 0600 with a deadline; P7 backs off
  between deletion attempts (Minors).
