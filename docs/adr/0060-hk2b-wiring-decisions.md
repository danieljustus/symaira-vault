# ADR 0060 — HK2b wiring decisions

Status: accepted by coordinator; implemented locally on `v1/hk2b-wiring` (no publication).

## Decisions and implementation state

| # | Decision | Where it landed | State |
|---|---|---|---|
| 1 | Startup order everywhere: recovery → locked state read → `command_decision` → act; diagnostics/repairs tolerant of corrupt state | `symvault-hk/src/wiring.rs`, `hardening_commands.rs`, helper `RecoveringStatePolicy`, CLI release `harden_process` | Implemented in the shared CLI preflight, all direct CLI/access/completion intercepts, MCP requests and FFI vault exports (round 3 C-1/I-1). |
| 2 | One gate-key/counter custody on macOS: DP items only; runtime keyring legacy-only; missing material ⇒ `required` | `gate_mac::{dp_authoritative, gate_material_from_dp}`, CLI and MCP `value_gate.rs` | Implemented behind `target_os = "macos"`; round 3 made `dp_authoritative` fail closed and routed `config set`/OAuth MAC keys through DP custody (I-4/I-5). Linux keeps D7. |
| 3 | DP gate probes advisory to admission; `.hk-migration.json` state record decides admission; pre-cutover product commands refuse with `hardening_migration_required` | `wiring::preflight`, `command_decision`, DP-authority test | Implemented in HK, the shared CLI preflight, the `access` group and `__complete`. No DP cross-check of the record is performed (M-5); a release `dp_authoritative` governs gate-key custody, not admission. |
| 4 | `ApprovedGateState::for_cutover` requires a capability token; constructor behind non-default `cutover` feature, trybuild compile-fail | `symvault-core/src/gate/state_mac.rs`, `tests/ui/cutover_without_capability.rs` | Implemented. Only `symvault-hk` enables `cutover` in normal builds; test crates enable it as a dev-dependency. |
| 5 | Typed-passphrase unlock: at most one prompt; generate wrap key on write if absent | `PresenceStore::store_identity`, `tests/presence_store.rs` | Implemented and counted for both cases. |
| 6 | Rollback deletes exactly the journal-named spare slot (1 or 2); generation only undone if bumped by the run | `MigrationEngine::rollback` | Implemented with four unit tests. |
| 7 | Real `MacOsPresencePrompt` via the probed reply-block `LAContext` selector, composed reason, cancel/deny → `approval_denied` without loop; injected-evaluator test | `symvault-platform/src/local_auth.rs`, `symvault-hk/src/macos.rs` | Selector and LAError codes probed against MacOSX27.2 (hk2b-r3/apple-probes); mapping and reason tested. Real sheet counts remain HK5. |
| 8 | `auth rotate-passphrase` runs HK2 R0–R9; `hardening migrate`/`verify-presence --recover` share journal rules | CLI branch in `main.rs`/`hardened_rotation.rs` plus the rotation engine | Branch and engine wired; the shipping non-hardened CLI path stays byte-identical. R8 postcheck remains HK5 device verification. |
| 9 | CLI §4.2.6 bundle-path + DP probe refusal, `harden_process` in release, XPC client linked, `helper_registered` from the helper agent service, `helper.peer_rejected` log | `main.rs` release `harden_process`, `xpc_client.rs`, helper log in `xpc_service.m` | `harden_process`, envelope, reply parsing and peer pin are wired; round 3 fixed the SMAppService agent/status mapping and connection lifecycle (I-7/I-8). Signed bundle/helper round trips remain HK5/signed-build work. |
| 10 | Replace fail-closed adapters with real ones; `NoApproval` only as explicit fail-closed default | Helper uses real `HkGateMac` + `MacOsPresencePrompt` + `RecoveringStatePolicy`; CLI uses `Hk2GateSeal` and a ValueGate-backed approval | Round 3 wired `auth_change` old/new config values (was HK5) and the fail-closed legacy file-keychain adapter with provider-value decoding (I-9); real signed keychain/launchd runs remain HK5. |
| 11 | Cheap cleanups: M8 rename, M-C seam, M-H canonical base64 | `b64_decode`, `gate_key_for`/`test-support` feature, two-process lock harness | Canonical base64, tightened `gate_key_for` and the two-process `.lock` race test are closed (round 3). |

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

## Round 3 (HK2b re-review closure, local commits only)

- **C-1/I-1** — Every early-dispatched CLI entry (`access` verbs, `__complete`) now runs the same preflight before store/session/value access.
- **I-2** — Repair, `doctor`, `lock` and `status` stay reachable under `InProgress`/`Incomplete`; recovery state writes hold `.lock`.
- **I-3/I-4/I-5** — Fresh installs bootstrap B0–B7 from `init`; `product_operation` comes from the typed enum; gate sealing and OAuth MAC keys use DP custody; DP authority fails closed.
- **I-6/I-7/I-8** — Apple selectors, SMAppService status values and XPC functions were probed against MacOSX27.2 (`evidence/.../v1/hk2b-r3/apple-probes/`); the reply-block presence call, agent-service status and resumed/pinned Mach connection are wired. Real device behaviour is still HK5.
- **I-9/M-K** — Legacy enumeration propagates backend errors, decodes shipped provider wrappers, opens the file keychain through `SecKeychainRef`/`kSecMatchSearchList`, and enumerates canonical plus raw vault spellings.
- **F/M-C** — `gate_key_for` is a debug/feature-gated seam with a crate-private production accessor; a two-process `.lock` race test exercises real `flock`.
- **E (auth_change)** — The HK3 seam carries live config bytes and old/new values into a real `auth_change` ValueGate approval.
- **M-1/M-3/M-6/M-10** — Unreadable state refuses, unresolvable vaults refuse in release, XPC JSON strings are zeroised, and ordinary helper disconnects no longer log `helper.peer_rejected`.
- M-4 (reduced `doctor`), M-7 (atomic `wrap-key` across processes), M-8 (this table) and M-9 (round-2 red evidence) are documented/handoff items: M-4/M-7 need device or cross-process work in HK5; M-8 is corrected here; M-9's missing red log is recorded as missing, not recreated.


## Round 4 (release-only path closure, local commits only)

- **B0–B8 bootstrap is one function.** `symvault_hk::bootstrap_after_init_with`
  is called by CLI `init`, FFI `init_vault` (fresh macOS vaults) and the
  regression tests. Only the injected backend, prompt, approval, session
  terminator and helper answer differ; no `#[cfg(not(debug_assertions))]`
  twin owns the flow. The creation `.lock` is dropped before the engine takes
  the same lock (N-C1); a failed bootstrap removes the fresh artifacts.
- **`init` and `hardening migrate` share `wired_engine`.** Both use the real
  presence prompt, DP gate seal, ValueGate approval and XPC session end
  (N-I4/N-15/HK3 I-9/M-2).
- **Helper lookup fails closed.** ServiceManagement is linked into the release
  binary (`otool -L` receipt); `SMAppService` is resolved with `AnyClass::get`
  and a missing class maps to `KeychainHardeningUnavailable`. The XPC peer
  requirement setter is declared with its SDK `int` return and a non-zero
  result stops the connection before `resume` (N-I1/N-I5).
- **Gate custody.** The MCP HTTP server uses DP `K_gate` after cutover with no
  runtime-keyring fallback (N-I3); one debug-only `fixture_backed_gate()` in
  `symvault-core` governs CLI, MCP and HTTP; `dp_authoritative_for_fixture` is
  debug-only (N-M3).
- **Fresh means fresh.** `setup`, `restore`, CLI `init` and FFI `init_vault`
  exempt only a target with no state record and no pre-HK files. FFI refuses
  to overwrite an existing vault instead of marking-and-clobbering (N-I2). The
  frozen Go recordings keep their old bytes; the two re-init cases are pinned
  as security divergences in the Rust replay helper with a dedicated test that
  fails if Rust converges back to overwriting.
- **Fresh-vault canary.** Writing `recipients.txt` during `init` to satisfy the
  legacy `StoreCanary` changed the file manifest that frozen CLI and C-ABI
  recordings compare. Fresh bootstrap instead selects `NewVaultCanary`: the
  passphrase-derived identity has already decrypted `identity.age`; the canary
  checks a fresh envelope and a parseable identity without a new file.
  `hardening migrate` still uses `StoreCanary` for legacy vaults.
- **Minor fixes:** L4/L5 legacy values stay raw bytes (N-M1); the release
  receipt is SHA-bound with `nm` on an unstripped build and `strings`/`otool`
  on the shipped binary, and `build_bundle.sh` refuses a debug CLI (N-M2);
  `access clipboard-clear` is exempt while an unresolvable vault refuses
  (N-M4); the README states 48 operations (N-M5); a rejected helper peer is
  logged on the invalid-connection event (N-M6); the legacy keychain path
  comes from the account database, not `$HOME` (N-M7); presence falls back
  once to `deviceOwnerAuthentication` only when biometrics is unusable
  (N-M8); `__complete` preflights only entry lookups (N-M10); CFString
  wrappers and XPC reply strings are released/zeroized (N-M11/M-12).
- **Still open by design:** B0–B8 remains a record-admission rule with no DP
  cross-check (M-5 accepted); signed helper/launchd, real keychain and Touch
  ID device checks remain HK5; release notes, migration guide and man/completion
  wording remain HK6. CString copies in the XPC transport are not zeroized —
  the claim is limited to the transport reply wrapper.
