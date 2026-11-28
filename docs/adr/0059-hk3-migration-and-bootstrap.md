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
  declined user entry ends in `needs_attention`, never `complete`.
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
