# HK7 — Verify the signed iOS vault build on a physical iPhone

**Pending.** Run only with Daniel's approval, the exact signed TestFlight build
from HK1, and a disposable fixture vault/account. Do not reset, replace, or
experiment with Daniel's production identity, passcode, or vault. Use a
spare authorized device/fixture where a step calls for removing the passcode,
changing Face ID enrolment, injecting a failure, or killing an upgrade. Record
build number, candidate SHA, iOS version, device model, result per step, and
elapsed cancellation times, without recording any identities or field values.

| Row | Physical acceptance checklist |
| --- | --- |
| T-I1 | Unlock with a shared fixture. Scroll and search; no value-approval sheet appears while listing. Confirm rows contain only last segment and field count; `username` and `url` remain masked in detail. |
| T-I2 | Show a field, hide it, then show again; count two system sheets. Press Copy and confirm it prompts separately, the notice names only the field, and paste from the local clipboard stops working after 30 seconds. Repeat for a TOTP code. |
| T-I3 | Cancel Show and Copy sheets separately; observe denial, no retry and no clipboard change. |
| T-I4 | With a usable identity session, lock out Face ID. Confirm the next F23 approval shows the passcode fallback, labels the result weaker, and prompts again for the next read. On a no-passcode fixture use the trusted F23 diagnostic path to record `approval_unavailable`, not a released value. |
| T-I5 | Keep detail open. Replace the ciphertext via the test vault on the Mac; wait for iCloud sync. Confirm the stale detail refuses without a sheet; refresh and retry successfully. |
| T-I6 | With a passcode but no enrolled biometry, select Face ID and confirm the explanatory refusal. Choose passcode protection and confirm enrolment, unlock and weaker Settings label. |
| T-I7 | From the exact HK1 release input/provenance, inspect each shipped FFI architecture archive with the toolchain `llvm-nm` and `scripts/rust-port/ffi-symbols-check.py`. Compare to `testdata/ffi/release-symbols.txt`: exactly 18, F23 present, F07/F09/F16/F17/F21 and test-double marker absent. Correlate archives and package hash with the TestFlight build; a device app alone is subject to linker dead stripping. |
| T-I8 | Show a synthetic value, enter the app switcher, and confirm the snapshot has no value. Reopen and confirm the previous reveal stays masked. Repeat while the approval sheet is pending. |
| T-I9 | Inspect the built bundle and sign-off the displayed Face ID reason (unlock, each reveal/copy, TOTP). Verify ABI 2 from the linked test host of the same input. |
| T-I10 | Keep the hosted main-thread F23 regression receipt (invalid arguments still return `invalid_thread` first, before any sheet). |
| T-I11 | Keep the hosted fake-worker and Rust test-double receipts for 200 calls, one worker/sheet path and 199 busy. On the phone rapid-tap the UI and verify only one system sheet, with no delayed second sheet. |
| T-I12 | While a real F23 sheet is pending, return to Home. Record dismissal and `approval_denied`/`backgrounded` within 1 s via a value-free test probe. Confirm the app switcher and pasteboard contain no new value. |
| T-I13 | Hold the F23 sheet open with a value-free heartbeat/instrumented fixture, verify the main run loop advances, and leave the sheet unapproved until the timeout. Confirm dismissal, `approval_timeout`, and no value. Budget is one 60 s call, including fallback. |
| T-I14 | On a strong disposable slot, select Switch to device passcode. Observe Face ID read followed by replacement read-back, then successful weaker-mode unlock. Cancel read-back in a second trial; confirm the strong identity still opens and replacement does not become active. |
| T-I15 | Invalidate a disposable strong slot by changing enrolment. Unlock should report unreadable and offer re-pair, not auto-delete. Re-pair in the chosen mode, authorize read-back, then register the new public recipient on the Mac and verify access. |
| T-I16 | During identity lockout, a strong slot must not silently fall back. A `.userPresence` slot accepts the passcode. Verify neither path deletes an item. This is separate from F23 fallback (T-I4). |
| T-I17 | Upgrade a dedicated fixture app install seeded by the old shipping version with only `masterIdentity`. On first unlock, verify one legacy read, verified slot and pointer before deletion, then open the same encrypted entry. |
| T-I18 | With instrumented disposable install state, kill after U1, before and after writing U3's pointer, and after U4. Before U4 legacy remains; after U4 the verified slot survives. Reopen and verify equal pre-U4 pairs reach U4 and finish `slotted`; no run has zero readable copies. |
| T-I19 | Cancel the original item's U0 sheet or lock it out. Confirm no slot write or deletion and that the UI can re-pair without touching the fixture item until replacement verification. |
| T-I20 | Seed different identities under pointed slot and legacy. Confirm conflict, both items preserved, and the pointed slot opens its own encrypted fixture. |
| T-I21 | Verify the main run loop/heartbeat runs during a pending identity sheet; retain the hosted worker-thread assertion and a heartbeat trace. |
| T-I22 | Background during a real identity sheet; record same-context dismissal and `approval_denied`/`backgrounded` within one second. Cannot publish identity/entries or expose them in the app switcher. |
| T-I23 | Allow a real identity sheet to run past 60 seconds; confirm `identity_read_timeout`, dismissal and no unlock. The hosted clock seam exercises cancellation without waiting. |
| T-I24 | Keep the hosted distinct-context assertion; consecutive unlocks should not skip the sheet due to an earlier identity or value approval. Do not capture context contents. |
| T-I25 | Keep the hosted simultaneous-read regression (`approval_busy` and one query). Rapid-tap unlock/identity actions while pending; do not observe a second or queued sheet. |

> Error codes and timing which are not shown by the release UI require an
> instrumented, value-free companion test matching the TestFlight source.
> Keep those receipts separate from the signed TestFlight bundle inspection.
