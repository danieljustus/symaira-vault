# ADR 0060 — HK2b wiring decisions

Status: accepted by coordinator; implemented locally on `v1/hk2b-wiring` (no publication).

## Decisions and implementation state

| # | Decision | Where it landed | State |
|---|---|---|---|
| 1 | Startup order everywhere: recovery → locked state read → `command_decision` → act; diagnostics/repairs tolerant of corrupt state | `symvault-hk/src/wiring.rs`, `hardening_commands.rs`, helper `RecoveringStatePolicy`, CLI release `harden_process` | Implemented for HK helper, hidden CLI hardening group and engine entries. General CLI/MCP/FFI command entry remains to be wired (HK5; see residuals). |
| 2 | One gate-key/counter custody on macOS: DP items only; runtime keyring legacy-only; missing material ⇒ `required` | `gate_mac::{dp_authoritative, gate_material_from_dp}`, CLI and MCP `value_gate.rs` | Implemented behind `target_os = "macos"`; Linux keeps D7. Composition test in `tests/gate_mac.rs`. |
| 3 | DP state/enumeration authoritative; `.hk-migration.json` advisory; pre-cutover product commands refuse with `hardening_migration_required` | `wiring::preflight`, `command_decision`, DP-authority test | Implemented in HK and the hardening group. General command entry still needs the product-command refusal. |
| 4 | `ApprovedGateState::for_cutover` requires a capability token; constructor behind non-default `cutover` feature, trybuild compile-fail | `symvault-core/src/gate/state_mac.rs`, `tests/ui/cutover_without_capability.rs` | Implemented. Only `symvault-hk` enables `cutover` in normal builds; test crates enable it as a dev-dependency. |
| 5 | Typed-passphrase unlock: at most one prompt; generate wrap key on write if absent | `PresenceStore::store_identity`, `tests/presence_store.rs` | Implemented and counted for both cases. |
| 6 | Rollback deletes exactly the journal-named spare slot (1 or 2); generation only undone if bumped by the run | `MigrationEngine::rollback` | Implemented with four unit tests. |
| 7 | Real `MacOsPresencePrompt` via `LAContext.evaluatePolicy`, composed reason, cancel/deny → `approval_denied` without loop; injected-evaluator test | `symvault-hk/src/macos.rs` | Mapping and reason tested. Real sheet counts remain HK5. |
| 8 | `auth rotate-passphrase` runs HK2 R0–R9; `hardening migrate`/`verify-presence --recover` share journal rules | Engine already owns R0–R7 and recovery; `verify_presence --recover` uses `rotation::startup` | CLI rewrite to the engine is NOT done; shipping CLI path on Linux/non-hardened vaults stays byte-identical. |
| 9 | CLI §4.2.6 bundle-path + DP probe refusal, `harden_process` in release, XPC client linked, `helper_registered` from signed helper, `helper.peer_rejected` log | `main.rs` release `harden_process`, helper log in `xpc_service.m` | `harden_process` and peer log done. Bundle-path refusal, XPC client link and SMAppService-derived registration remain HK5/signed-build work. |
| 10 | Replace fail-closed adapters with real ones; `NoApproval` only as explicit fail-closed default | Helper uses real `HkGateMac` + `MacOsPresencePrompt` + `RecoveringStatePolicy`; CLI hardening still uses `UnavailableGateSeal`/`NoApproval` | Partial: production legacy adapter does not exist yet (HK5), and ValueGate approval wiring for destructive repair remains. |
| 11 | Cheap cleanups: M8 rename, M-C seam, M-H canonical base64 | `b64_decode` now uses the workspace `base64` crate with canonical padding tests; `reindent_two_spaces` already renamed in candidate | `gate_key_for` seam left as documented residual; needs integration-test feature to tighten. |

## Frozen-contract conflict (decision recorded)

The frozen CLI fixture `hkfix4_gate_wiring::after_cutover_a_missing_or_invalid_mac_fails_closed_but_keeps_the_label`
pins the pre-HK2b behaviour for a keyring-seeded, bookkeeping-record-only vault.
Strict DP-only authority made it report the unattended `off` label instead of
`required (the configured off state could not be authenticated)`. The fixture
was NOT edited. A debug-and-test-only seam (`cfg(debug_assertions)` plus
`SYMVAULT_TEST_KEYRING=memory`) preserves the old verdict for that fixture; a
release macOS binary has no state-file authority path. This is a documented
decision, not a claim that N-6 is enforced in process tests.

## Consequences

- Linux and non-hardened command output is unchanged: all new production paths are `cfg(target_os = "macos")` or HK-library paths not reached by the frozen Go fixtures.
- No frozen fixture was edited. Rust engine fixtures were updated only to seed the newly required `complete` state before R0.
- Capability tokens are compile-time restricted; the trybuild artefacts live under `CARGO_TARGET_DIR` and no `/target/` files are tracked.
