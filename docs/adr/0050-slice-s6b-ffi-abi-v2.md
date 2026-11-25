# ADR 0050: V1 slice S6b — FFI ABI v2, the iOS host approver and the shipped XCFramework

Status: **Accepted** 2026-11-25. V1 slice S6b of design r9 (`design.md` §7.5.1,
§7.5.2, §7.5.2a, §7.5.3, §8.2 items 4 and 8–10, §10.1 row S6b) on branch
`v1/s6b-ffi-abi2`, based on `v1/int5` (`0ed176b4`). It records the divergence and
implementation rows that ADR-A (design §8.3) collects, and it lists what this
slice deliberately leaves to S6c/HK1/HK7.

## Context

S6 removed the four FFI exports that could return plaintext, a whole entry or the
vault identity (F07, F09, F16, F17; ADR 0042) and made the test-only panic hook
F21 a `cfg(test)` function. That left a 16-symbol library that **cannot return a
value at all** — safe, but useless to the iOS app, which still has to show a
field after a presence check. What did not exist: an API that releases exactly
one value, a presence evaluation the *core* performs (not a host callback), a
thread and application-state rule that makes a blocking call harmless to the UI,
one approval in flight per process, a deadline with a cancellation the host
cannot forge, and a release artefact whose symbol set is checked per slice.

## Decision

| # | Row | Before | After | Why safe | Evidence |
|---|---|---|---|---|---|
| 1 | ABI surface (§7.5.1) | 16 exports, no way to read a value | **18 exports**: F01–F21 minus F07/F09/F16/F17/F21, plus **F22** `symvault_entry_metadata_json` and **F23** `symvault_read_value_json`. `symvault_ffi_abi_version() == 2` | the number is not a comment: `testdata/ffi/release-symbols.txt` is the contract and `scripts/rust-port/ffi-symbols-check.py` fails on a missing, extra or returned symbol and on the test-double marker string (§8.2 items 4, 8) | `crates/symvault-ffi/src/abi.rs`, `testdata/ffi/release-symbols.txt`, `scripts/rust-port/ffi-symbols-check.py`, `make ffi-release-symbols` |
| 2 | No approval crosses the ABI (§7.5.2) | — | F23 takes `(vaultDir, entryPath, field, expectVersion, identity)` and **nothing else**: no token, no callback pointer, no "trusted" flag, no whole-entry export. `ApprovedCall` stays private to `symvault-core::gate`, and the release path decrypts through `Store::release`, which re-checks the token of the bytes it decrypts | the capability exists only inside the call that performed the presence evaluation, so a host cannot hoist an approval out of one call or replay it into another | `crates/symvault-ffi/src/value.rs` (`read_value_json_with`), `symvault-store::Store::release` |
| 3 | The order inside F23 (§7.5.2/§7.5.2a) | — | thread check → application state → policy → ciphertext hash + `expectVersion` → single flight → presence → post-grant re-hash → decrypt one field → field policy → one scalar | a main-thread call costs no prompt and no read; a stale token is `entry_changed` before the sheet; a drift during the sheet is caught by the re-hash; a TOTP seed or an object is refused **after** the approval and never printed | `crates/symvault-ffi/src/value.rs`; 23 tests in `crates/symvault-ffi/tests/value_gate.rs` |
| 4 | Gate state on iOS (§7.5.5 step 7) | — | the FFI resolves `security.value_approval` as **`required`, always**: a synced `off` is ignored (`Settings` shows `off (ignored on this device)`), and only `security.approval_fallback` is honoured | design D9 makes the iOS host an approver for *every* value. Honouring `off` would let a synced config disable the one control the product promises on the phone; there is no flag, environment variable or host argument that off switches | `crates/symvault-ffi/src/value.rs` (`effective_gate`), test `a_synced_config_off_is_ignored_on_the_ffi_surface` |
| 5 | Thread guard (§7.5.2a) | — | `symvault-platform::mobile::on_main_thread()` (`pthread_main_np()` on iOS, `false` elsewhere); a main-thread F23 returns `invalid_thread` before a prompt or a read | the ABI is blocking by design. A main-thread call would freeze the run loop for the whole sheet, so the refusal is not a policy choice but the only correct answer; the adapter that moves the call off the main thread is S6c | `crates/symvault-platform/src/mobile.rs`, `crates/symvault-platform/src/ios_shim.rs`; T-I10 `a_main_thread_call_is_invalid_thread_without_a_prompt` |
| 6 | Single flight (§7.5.2a) | — | one process-wide `AtomicBool` with `compare_exchange`; a second call from any thread — or a reentrant one after a UI callback — is `approval_busy` and never queues; the flag is cleared by a guard, including on a contained panic | one sheet cannot become two, and a panic cannot wedge every later read into `approval_busy`. The limiter's own cooldown remains active on top of it | `crates/symvault-ffi/src/value.rs` (`InFlight`); T-I11 `concurrent_calls_show_one_sheet_and_the_rest_are_busy` (16 contenders, one sheet), `the_single_flight_flag_is_released_after_a_refusal` |
| 7 | Deadline and cancellation (§7.5.2a) | — | `FFI_APPROVAL_TIMEOUT` = 60 s, compiled; on expiry the **platform** calls `LAContext.invalidate()`, which dismisses the sheet and makes the reply `LAError.appCancel`; there is no cancel export and no host-held token | §7.5.2a: `invalidate()` is the only cancellation mechanism, so a compromised host cannot suppress the sheet in a way the core cannot observe | `crates/symvault-ffi/src/value.rs`, `crates/symvault-platform/src/ios_shim.rs`; T-I13 `an_expired_prompt_is_approval_timeout_and_releases_nothing`, `the_prompt_deadline_is_a_compiled_sixty_second_constant` |
| 8 | Background invalidation (§7.5.2a) | — | the iOS shim observes `UIApplicationDidEnterBackgroundNotification` (a system notification, not a host callback), invalidates the in-flight context and bumps a generation counter; F23 requires `applicationState == .active` at entry (`approval_unavailable`) and re-checks state and generation **after** the grant (`approval_denied`, `reason: backgrounded`) | a grant that raced the transition is dropped instead of being rendered into the app-switcher snapshot, and a backgrounded app never starts a Keychain read | `crates/symvault-platform/src/mobile.rs` (`background_generation`), `crates/symvault-ffi/src/value.rs` (`refusal`); T-I12 `a_background_transition_during_the_prompt_drops_the_grant`, `a_background_app_is_refused_before_any_read` |
| 9 | Presence backend (§7.5.2) | no iOS backend; `UnavailablePresence` off macOS | `symvault-platform/src/ios_shim.rs`: `LAContext` through `objc2`, policy 1 then policy 2 after `biometryNotAvailable`/`NotEnrolled`/`Lockout` (the existing `SystemPresenceApprover` retry rule), the weaker result labelled `device_password`, one context per call with a manual retain in one process-wide slot | the same policy order, refusal mapping and "a shown-and-refused sheet never falls back" rule the macOS backend uses, so the iOS answer is the gate's answer and not a second invention | `crates/symvault-platform/src/ios_shim.rs`, `crates/symvault-platform/src/presence.rs`; type-checked on a macOS host by `make ios-shim-check` |
| 10 | Prompt text and requester (§7.5.2) | — | the core composes `Symaira Vault — reveal <field> of <path>`; `GateOperation::FfiRead` now requires the field name, so a sheet can never omit what it releases; a new `Requester::HostApplication` renders `Caller: <app> (this app)` instead of claiming a verification the FFI cannot perform | the sheet is the user's only evidence of what is being released; showing a field-less prompt or a fake "verified" line would misstate it | `crates/symvault-core/src/gate/prompt.rs`; unit tests `the_ffi_read_sheet_names_the_field_and_the_host`, `every_operation_composes_a_prompt_with_the_product_name` |
| 11 | Audit on iOS (§7.5.2) | — | the core's audit sink is `SilentAudit`: it accepts and discards the `requested`/`granted`/`released` rows, because iOS has no audit file sink and the app writes its own value-free line | §6.5's fail-closed rule is about *the audit trail the platform can write*; a sink that cannot exist must not make every read fail. It is not a way to disable the gate: the policy is always `required`, the prompt still runs and `SilentAudit` lives in the FFI crate only | `crates/symvault-ffi/src/value.rs` (`SilentAudit`) |
| 12 | Limiter on iOS (§5.5) | — | the process-wide `MemoryApprovalState` gives the same window, cooldown and non-approval streak the CLI keeps in `.runtime-access.json`; the cross-process state lock is not used because one app process owns the vault | the rate limit exists to stop prompt spam; on iOS the spammer is in the same process, so an in-memory store is the exact equivalent, and it cannot leak a state file into the app container | `crates/symvault-ffi/src/value.rs` (`limiter`) |
| 13 | Error mapping (§7.5.1, "error mapping") | status 1 carried Go prose only | v2 refusals are a JSON document in `*err`: `{"code","reason"}` with the stable codes `invalid_thread`, `approval_unavailable`, `approval_busy`, `approval_denied`, `approval_timeout`, `policy_denied`, `entry_changed`, `field_not_found`, `field_not_scalar`, `field_not_revealable`, `invalid_version`, `invalid_identity`, `invalid_manifest`, `audit_unavailable`, `vault_unavailable`, `internal`. A success document never carries `code`, a refusal never carries `value` or `fields` | the app has to branch on a machine code, not on English; keeping the two key sets disjoint makes "did I get a value?" a key-presence test | `crates/symvault-ffi/src/value.rs` (`FfiError`, `FfiErrorCode`), `crates/symvault-ffi/swift/Sources/CSymvaultFFI/include/symvault_ffi.h`; tests `an_error_document_never_carries_a_value_key`, `every_code_has_a_distinct_snake_case_name`, `the_c_export_returns_the_value_and_reports_a_refusal_as_json` |
| 14 | F22 shape (§7.5.1, §5.10) | the removed `ReadEntryJSON` returned every value | `{"path","version","field_count","fields":[{"name","kind","revealable"}]}` from `Store::metadata`; `version` is the ciphertext version token F23 takes as `expectVersion` | names, kinds and counts are the ungated structural metadata of D10; the projection is built from `MetadataView`, which cannot carry a value, a length or a digest | `crates/symvault-ffi/src/value.rs` (`entry_metadata_json`); `metadata_is_value_free_and_names_the_allow_listed_keys_only` |
| 15 | Test seam (§8.2 items 3–4) | — | `approver-test-double` on `symvault-ffi` enables `testing::ScriptedHost`/`ScriptedGateApprover`/`DeadlineApprover` and is refused in a release build by `compile_error!`; the marker string is probed in the release archive | the scripted host is what can tell F23 "you are on the main thread" or "the app just backgrounded"; that must not exist in a shipped library, so it is removed by *not compiling it*, not by a runtime switch | `crates/symvault-ffi/src/lib.rs`, `crates/symvault-ffi/src/value.rs` (`testing`), `scripts/rust-port/ffi-symbols-check.py` |
| 16 | XCFramework (§8.2 item 10) | the script built three slices and only counted them | a preflight refuses (`exit 3`) when `aarch64-apple-ios`/`-ios-sim` are missing, and **each iOS slice is symbol-checked** against the contract, for a forbidden export and for the test-double marker | the shipped framework is what the app links; a slice-level check is the only place the contract can be applied to the real artefact, and a missing toolchain must not read as a broken build | `scripts/rust-port/build-ffi-xcframework.sh` |
| 17 | `ios-shim-check` (§11.2) | the Objective-C iOS path could not be compiled at all on this host | a feature compiles the same module for the macOS target; only the framework `#[link]` attributes are iOS-only, so nothing links UIKit and no behaviour changes | §11.2 lists "can the Rust core present `LAContext` from the staticlib on iOS" as an open unknown for HK0 step 13. This makes the *types* checkable today without claiming the runtime works — the honest middle step | `crates/symvault-platform/Cargo.toml`, `crates/symvault-platform/src/lib.rs`, `make ios-shim-check` |

## Deliberately not in this slice

- **The iOS app**: `VaultApprovalService`, the metadata list, per-value reveal and
  copy, `scenePhase` masking, Settings, identity slots and the legacy-account
  upgrade are S6c (§7.5.4–§7.5.6).
- **The runtime that only a device can show**: whether `LAContext` can be
  presented from a staticlib on iOS, whether `invalidate()` dismisses a live
  sheet on the target OS, whether the background notification wins the race with
  the reply, and `applicationState` reads off the main thread (§11.2). The
  deadline bounds the worst case in each; T-I12 records the real behaviour.
- **The shipped build**: no `SymvaultFFI.xcframework` was produced here, because
  this host has neither `aarch64-apple-ios` nor `aarch64-apple-ios-sim`
  installed and installing a toolchain is out of scope. The script refuses with
  `exit 3` and names the two targets.
- **Swift wrapper methods for F22/F23** and the `NSFaceIDUsageDescription`
  text: S6c, which owns the SwiftUI surface and the Info.plist.

## Consequences

The library can now release exactly one value, only inside a call that performed
its own presence evaluation, with one sheet in flight and a deadline the host
cannot cancel. The release contract is 18 symbols and is checked on the staticlib
and on each XCFramework slice. The residual risk is the one design §7.5.3 states
honestly: the host holds the vault identity, so this is a product-enforced
per-value control, not a cryptographic boundary.
