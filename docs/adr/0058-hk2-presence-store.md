# ADR 0058 — HK2 presence-bound store, helper and rotation

Status: proposed 2026-11-28 (HK2 implementation); authoritative contract is
`design.md` §4.1 and §4.2.1–§4.2.10e in the v0 evidence tree.

## Context

HK1 shipped the signed wrapper, the nested helper placeholder and the one
identifier `com.symaira.symvault` (ADR 0057). HK2 adds the presence-bound
store, the 8-hour in-memory session, XPC protocol v1 and the rotation journal
with startup recovery. HK3 (migration), HK4 (gate MAC), HK5 (signed-build
verification) and HK6 (docs) are separate slices.

## Decision

- All main-vault secrets are data-protection generic passwords in group
  `M4744F3TAA.com.symaira.symvault`, service `com.symaira.symvault`, account
  `<vault-id>|<item>`; `vault-id` is the first 16 hex characters of SHA-256 of
  the canonical vault path. Only `wrap-key` (helper, `begin_unlock`) and the
  two `passphrase-presence` slots (helper, unlock path only) require presence.
  `identity-cache`, `gate-key` and `gate-counter` do not. There is no DP item
  in the vault directory and no presence item in the agent vault.
- The session lives only in helper memory: 8-hour fixed expiry, no idle
  timeout (`idle_lock: none`), no extension on `begin_unlock`, zeroisation on
  lock, sleep, screen lock, logout, helper exit and rotation.
- XPC protocol v1 offers exactly `status`, `begin_unlock`, `store_identity`,
  `identity`, `gate_check`, `gate_seal`, `lock`. Wrap key, gate key, passphrase,
  presence-slot content, raw session key, arbitrary encrypt/decrypt/MAC/sign
  and file access are **not offered** in any version. Unknown operations and
  wrong versions fail with no state change. While the rotation marker is set
  only `status` and `lock` are served.
- The peer requirement is applied to the kernel audit token via
  `xpc_connection_set_peer_code_signing_requirement` before the listener is
  resumed. It pins Developer ID markers, Team `M4744F3TAA` and the one
  identifier from ADR 0057; the CLI command name `symvault` is never accepted
  as an alternative.
- Rotation is journalled in `<vault>/.rotation.json` (0600, schema 1) under a
  `.rotation.lock` plus the vault write lock. The marker lives in
  `<vault>/.hk-migration.json` (0600, schema 3). Recovery runs before any
  session request, is journal/digest driven, never decrypts and never prompts.
  Every crash prefix C0–C11 has one decided outcome; cleanup after `verified`
  is a delete-if-present list. All three slot modes (`migrated`, `absent`,
  `declined`) complete or roll back.

## Consequences

- The untyped Mach transport is an Objective-C adapter; typed requests,
  responses, session states, item ACLs, marker gating, journal and recovery
  are in `crates/symvault-hk` and are tested with a fake keychain and fake
  clock. Linux CI builds and tests the same core; macOS-only Security
  framework code is behind `cfg(target_os = "macos")`.
- HK4 owns the gate MAC internals. This slice ships `gate_check`/`gate_seal`
  protocol operations with an injected verifier seam and a fail-closed
  production default; it does not implement the MAC itself.
- HK5 must verify on the truly signed, installed cask pair: peer rejection of
  ad-hoc and other-team clients, one presence prompt per unlock, 8-hour
  expiry and event-driven lock, all C0–C11 and R0–R9 points, and the
  Desktop → CLI → helper identifier chain (T-HK15).
