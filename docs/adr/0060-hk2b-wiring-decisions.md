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

> **Round-5 correction:** the release-only claims below were reviewed against
> executed evidence in `hk2b-r4-review/review.md`. The bootstrap really is one
> function, but the engine has **three** builders (`init`, FFI `init_vault`,
> `hardening migrate`), the CLI fresh-target exemption was unconditional
> (R4-I1), the helper `peer_rejected` marker was dead (R4-M1), the CF callbacks
> were non-retaining (R4-C1), the keychain-path test was tautological
> (R4-M2) and the hygiene greps could pass on a missing marker (R4-I3).
> The affected bullets are preserved as history and superseded by Round 5.

- **B0–B8 bootstrap is one function.** `symvault_hk::bootstrap_after_init_with`
  is called by CLI `init`, FFI `init_vault` (fresh macOS vaults) and the
  regression tests. Only the injected backend, prompt, approval, session
  terminator and helper answer differ; no `#[cfg(not(debug_assertions))]`
  twin owns the flow. The creation `.lock` is dropped before the engine takes
  the same lock (N-C1); a failed bootstrap removes the fresh artifacts.
- **`init` and `hardening migrate` share the same seams, not one builder.** As
  originally claimed they both used the real presence prompt, DP gate seal,
  ValueGate approval and XPC session end (N-I4/N-15/HK3 I-9/M-2); Round 5
  keeps those seams and makes the three builders explicit.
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
  fails if Rust converges back to overwriting. **Corrected in Round 5:** the
  CLI exemption was still unconditional; the shared divergences now live in
  `known-divergences.json` and are read by Rust and the Swift replay.
- **Fresh-vault canary.** Writing `recipients.txt` during `init` to satisfy the
  legacy `StoreCanary` changed the file manifest that frozen CLI and C-ABI
  recordings compare. Fresh bootstrap instead selects `NewVaultCanary`: the
  passphrase-derived identity has already decrypted `identity.age`; the canary
  checks a fresh envelope and a parseable identity without a new file.
  `hardening migrate` still uses `StoreCanary` for legacy vaults.
- **Minor fixes (as claimed in round 4, corrected in round 5):** L4/L5 legacy
  values stay raw bytes (N-M1); the release receipt is SHA-bound with `nm` on
  an unstripped build and `strings`/`otool` on the shipped binary, and
  `build_bundle.sh` refuses a debug CLI (N-M2 — the original guard used
  `grep -q` under `pipefail` and could pass on a debug binary); `access
  clipboard-clear` is exempt while an unresolvable vault refuses (N-M4); the
  README states 48 operations (N-M5); a rejected helper peer was *claimed*
  logged (N-M6 — the marker was unreachable, removed in R4-M1); the legacy
  keychain path comes from the account database, not `$HOME` (N-M7 — the
  original test never changed `HOME` and was tautological); presence falls
  back once to `deviceOwnerAuthentication` only when biometrics is unusable
  (N-M8 — sequencing is now covered by `presence_policy_tests`); `__complete`
  preflights only entry lookups (N-M10); CFString wrappers and XPC reply strings
  were *claimed* released/zeroized (N-M11 — the CF callbacks were non-retaining,
  fixed and executed 200 times in R4-C1).
- **Still open by design:** B0–B8 remains a record-admission rule with no DP
  cross-check (M-5 accepted); signed helper/launchd, real keychain and Touch
  ID device checks remain HK5; release notes, migration guide and man/completion
  wording remain HK6. CString copies in the XPC transport are not zeroized —
  the claim is limited to the transport reply wrapper.

## Round 5 (round-4 re-review closure, local commits only)

Coordinator decisions recorded here; every fix has an executed receipt in
`evidence/.../v1/hk2b-r5/README.md`.

- **R4-C1 (Critical) — real legacy adapter executed.** CFDictionary/CFArray are
  built with the retaining `kCFType*CallBacks`, and every retained object is
  released on success and error. The macOS-only test drives the production
  adapter against a disposable `security create-keychain` file, adds an item
  with `security add-generic-password -A`, runs 200 create/enumerate cycles and
  deletes the keychain. It never uses the login keychain, search list or
  `~/.symvault`; gate 13 runs it on the committed HEAD.
- **R4-I1 — fresh-target rule through real dispatch.** `Init`, `Setup` and
  `Restore` no longer bypass admission unconditionally; the single decision
  function is reached from `main.rs` and covered by CLI process tests, including
  a pre-HK vault and a rotation lock.
- **R4-I2 — FFI bootstrap parity.** `build-ffi-xcframework.sh` and
  `Package.swift` link ServiceManagement on macOS; the FFI XCFramework was
  built locally (rc 0) and a C probe resolved `SMAppService`. `symvault_init_vault`
  now uses the same creation envelope as the CLI: leftover legacy items are
  refused before any file is written, the helper is checked first, gate material
  is installed through the shared bootstrap, and a failure removes gate items
  plus fresh files. The destructive approval remains CLI-only by design.
- **R4-I3 — guards that can fail.** Release hygiene and FFI link guards capture
  command output before matching, refuse empty captures, and self-test with a
  planted bad sample. The earlier `strings | grep -q` SIGPIPE mask is gone.
- **R4-I4 — shared divergence record and canary decision.** FFI re-init refusal
  is accepted on **all** platforms, including iOS: silent overwrite risks
  data-loss and beats frozen-overwrite compatibility. Both re-init cases are
  recorded in `testdata/port/ffi/known-divergences.json` with approval
  `coordinator 2026-11-29, ADR 0060 round 5 (data-loss protection)`; the Rust
  replay helper and Swift replay read that shared file. `NewVaultCanary` is
  accepted as a documented deviation from design §4.4.3: the identity used for
  bootstrap was produced by decrypting `identity.age` with the user's typed
  passphrase and is verified again by the passphrase canary. The canary itself
  checks exactly three things: `identity.age` can be read and is non-empty, the
  supplied identity bytes parse, and `crypto.recipient(identity)` yields a
  non-empty recipient. It does not prove writer authenticity or a second
  independent ciphertext; legacy vaults still use `StoreCanary`.
- **R4-M1..M8** — dead XPC marker removed (invalid/interrupted peers are labelled
  `connection_lost`, setter failures `peer_rejected`); tautological tests replaced
  with value assertions and positive controls; rollback deletes DP gate items
  written after cutover before removing fresh files; debug `hardening migrate`
  uses `NoPrompt` so frozen process tests never construct an LAContext while the
  release profile keeps `MacOsPresencePrompt`; `presence_policy_tests` pins the
  biometric → device-owner sequencing and deadline; ADR/README claims corrected.
- **Release-only path table**, gate receipts and remaining HK5/HK6 work are in
  the round-5 handoff README; the invariant remains one flow with injected
  seams, but the three engine builders are named explicitly.

## Round 6 (round-5 re-review closure, local commits only)

The receipts and the finding → commit map are in
`evidence/.../v1/hk2b-r6/README.md`. No push, release, signing, install or
GitHub write. Frozen fixture bytes are unchanged in this round.

- **R5-I1 — the hygiene symbol check sees local symbols.** The gate uses
  `nm -j` on an unstripped release binary, refuses empty captures, and requires
  `MacOsPresencePrompt` in the SAME capture as a positive control. `NoPrompt`
  is no longer forbidden: it is the fail-closed default prompt of
  `MigrationEngine::new`, present in the shipped release CLI by design. The
  self-test plants forbidden names and feeds real `nm -j` output of a tiny
  compiled binary through the same predicate.
- **R5-M1 — CF ownership is RAII.** `build_query` opens the keychain before
  creating CF values and releases both on every error path; a release-only test
  checks the retain count through an injected opener.
- **R5-M2/M3 — creation entrypoints.** `init <dir>` preflights the positional
  target, not the resolved `--vault`. The FFI freshness check and its writes
  share one `.lock` critical section that ends before the engine takes the
  same lock. A failed marker write after a complete bootstrap is not reported
  as a failed init.
- **R5-M4/M5 — one path spelling and one builder.** CLI and FFI share
  `login_keychain_path_from_home`; the shipped engine builder is exercised by
  test on injected backends, and the keychain-path test gives the child process
  a real decoy `HOME`. Legacy enumeration runs once per FFI flow.
- **R5-M6 — receipts.** Round-6 receipts are bound to the final committed HEAD.
  Stale round-5 probe paths are not repeated as current evidence; the helper
  source compiles (`probes/xpc-compile.log`), and an XCFramework build remains
  an HK5 signed-host gate.
- **R5-M7 — divergence ledger wording.** The frozen `known-divergences.json`
  bytes are not edited in this round. The top-level "does not reproduce yet"
  phrase is historical wording predating the two permanent decision entries;
  those entries are identified by their `approval` field and documented here.
  A fixture-byte edit would require `FROZEN.sha256` regeneration, which this
  round's constraints exclude.
- **R5-M8/M9 — gates and cleanup reporting.** Gates 12–14 are repository make
  targets (`release-hygiene`, `legacy-keychain-check`, `ffi-link-check`) and a
  macOS-only main/schedule workflow; no PR-required gate was added. Failed DP
  gate deletions are named in the rollback error instead of being discarded.

## Round 7 and final documentation summary (HK6, local commits only)

Round 7 (`0141e2f3`) closed the symlink-before-`..` freshness gap. No Rust code
was changed by the documentation slice; the behaviour below is recorded from
the approved candidate and documented in user-facing text.

- **One resolved directory.** `init_vault` resolves the target component by
  component, canonicalises existing ancestors, refuses a dangling symlink and a
  symlink before `..`, and refuses a target that would leave the filesystem
  root. The freshness check, the write lock and every vault-file write use that
  one root. The raw `mkdir` chain runs first but creates directories only; it
  is not part of the trusted write path. A missing component can leave an empty
  directory, the same-user swap residual documented in
  `docs/access-approval.md`.
- **New refusal texts** (`crates/symvault-ffi/src/vault.rs`):
  `init_vault refuses a symbolic link before '..' in <dir>`,
  `init_vault refuses to leave the filesystem root: <dir>` and
  `resolve: <reason>`. They join the existing
  `init_vault refuses to overwrite an existing vault; migrate it first` (all
  platforms, including iOS) and the legacy-items refusal. The recorded
  `vaultDir` keeps the caller's spelling; only the checked root is used for
  files. The Go oracle never recorded a symlink-before-`..` case, so it is not
  in the divergence ledger; the two re-init cases remain under the
  `data-loss-protection` category with their `approval` field.
- **Count correction.** Round 2 above said "B0–B7"; the final fresh-install
  bootstrap is **B0–B8** (Round 4). The engine has **three** builders (CLI
  `init`, FFI `init_vault`, `hardening migrate`), not one profile-specific
  twin.
- **Debug-only seams.** `CI=1` and `SYMVAULT_TEST_KEYRING=memory` select the
  frozen-fixture authority only in debug builds (`symvault-core/src/gate/fixture.rs`);
  a release macOS binary always returns false. `SYMVAULT_HK2B_*`,
  `SYMVAULT_TEST_TOUCH_ID`, `SYMVAULT_TEST_MUTATE_BACKUP_MEMBER` and
  `SYMVAULT_TEST_CRASH_AT` are test seams, not release controls. `NoPrompt`
  is the fail-closed default prompt of `MigrationEngine::new` and is present in
  the shipped release CLI by design; the hygiene guard requires
  `MacOsPresencePrompt` in the same `nm -j` capture instead.
- **Deviation retained.** `NewVaultCanary` is a documented deviation from
  design §4.4.3: it checks a readable, non-empty `identity.age`, a parseable
  identity and a derivable recipient. It does not authenticate the envelope or
  prove a second independent ciphertext. Legacy vaults keep `StoreCanary`.
- **Accepted residuals** are stated as limits, not hidden: B0–B8 admission has
  no DP cross-check; the helper cannot verify approval provenance; a same-user
  agent can run the real `symvault` and request values with an OS prompt; a
  same-user path-component swap can leave an empty directory; CString copies
  in the XPC transport are not zeroised; test doubles and `GateMacKey::new`
  remain public; the `cutover` capability feature can unify across a workspace.
- **Documentation cross-links**
  ([docs/access-approval.md](../access-approval.md),
  [docs/release-notes-v0.26.0-draft.md](../release-notes-v0.26.0-draft.md),
  [docs/migration-0.26.md](../migration-0.26.md)) carry the preconditions,
  protection matrix, migration steps and refusal texts. Gate commands are
  `make release-hygiene`, `make legacy-keychain-check` and
  `make ffi-link-check`; gate 13 needs a macOS host that allows
  `security create-keychain`. Signed-device (HK5), iOS device (HK7) and
  launcher (H1) evidence remain pending; no 0.26.0 tag or publication is
  claimed.
