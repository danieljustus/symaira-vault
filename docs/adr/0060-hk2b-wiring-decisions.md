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

## Round 2 (coordinator decisions A–F, local commits only)

- **A** — Product-command preflight: CLI product commands, MCP requests and FFI exports call the shared recovery-first preflight before store/session/value access. Backends where hardening does not apply (Linux and debug fixture backends) select a defined `NoOp`; frozen fixtures stay byte-identical. Commit A.
- **B** — `auth rotate-passphrase` branches by hardening state: HK2 RotationEngine R0–R9 for `complete` on macOS, unchanged Go-compatible path otherwise, `hardening_migration_required` for a partially migrated vault. Commit B.
- **C** — macOS release §4.2.6 bundle-path and DP-probe refusal before legacy/main/agent reads; `doctor` detects a wrapper-less `symvault` and a second copy in Cellar/formula dirs. Probes are injectable; debug fixtures and release symbol surface are unchanged. Commit C.
- **D** — CLI-side typed protocol v1 XPC client over `com.symaira.symvault.helper.xpc` with reply-message parsing, bounded timeout and stable error mapping; transport and `helper_registered` (SMAppService) are test seams. Debug binaries never contact launchd. Commit D.
- **E** — HK4 cutover seal (`Hk2GateSeal`) replaces `UnavailableGateSeal`; HK3 destructive approval uses a real ValueGate for `hardening_purge`. `auth_change` remains fail-closed at this seam because the engine passes only an item name, not config bytes/old+new values — an explicit HK5 follow-up. A generic legacy adapter with an in-memory test backend and a release-only file-based login-keychain backend replaces the unavailable default in release macOS builds; no test opens a real keychain. Commit E.
- **F** — Not closed: tightening `gate_key_for` and the cross-process `.lock` race test are deferred; they need a process harness that does not disturb the frozen fixtures.

## Round 2 verification boundary

Release profile compile, debug clippy and the targeted receipts under
`evidence/.../v1/hk2b-r2/` cover compile-time isolation, injected transports
and decision branches. Real helper round trips, signed install/§4.2.6
acceptance, real login-keychain reads and launchd registration remain HK5.

