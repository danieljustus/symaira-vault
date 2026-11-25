# ADR 0048: V1 slices S9 and S10 — copy, clipboard clear, and the write surface of `access`

Status: **Proposed for acceptance** 2026-11-25 (V1 slices S9 and S10 of design
r9: `design.md` §6.1, §6.2, §6.4, §6.5, §6.7, §7.2, §10.1 rows S9 and S10;
implementation on branch `v1/s9-s10-access-write` from `v1/int5` `581cc6e5`).
It records the divergence rows ADR-A (design §8.3) collects, the decisions this
slice had to make where r9 is silent, and what stays open.

## Context

S8 shipped the read surface of the hidden group: `status`, `fields`, `reveal`,
`totp` — one process, one approval, a compare-and-set version token and a JSON
document for every answer (ADR 0045). Two things were still missing, and both
are needed before Desktop D1–D8 can exist:

* **S9 — the destination that is not stdout.** Desktop's copy button and the
  TOTP "copy instead of reveal" path need a value that leaves this process
  *without* appearing on any stream: written by `symvault` itself to the general
  pasteboard with the concealed marker, cleared again on a timer, and cleared
  only if the pasteboard still holds our write (design §6.4).
* **S10 — the write side.** Desktop's edit sheet needs to change one field of an
  existing entry and to create a new one, with compare-and-set on the version
  token and an answer that says the write **landed** — because the old Desktop
  check compared its own `displayString` against a read that returns `***` for
  sensitive fields (`desk:VaultClient.swift:185-199`, design §7.2).

## Decision

### S9 — `access copy`, `totp --copy`, `access clipboard-clear`, the detached clearer

| # | Row | Before | After | Why safe | Evidence |
|---|---|---|---|---|---|
| 1 | `access copy` | no copy verb on the machine surface | `access copy <path> --field <name> --expect-version <tok> [--ttl 30s] [--timeout DUR] [--json]` is the S8 order exactly (§6.2) with `GateOperation::Copy` and `FieldAccess::CopyScalar`, and the released scalar goes to the concealed pasteboard **instead of stdout**: one approval, one write, no value on stdout, stderr or in the receipt | copy is a release, so it must not be cheaper than a reveal: same availability check, same session check, same pre-prompt token comparison, same post-grant re-hash, same `released` audit row, same wipe. The only change is the destination, and the destination is a `ConcealedPasteboard` call made by this process (§6.4), not a shell-out | `access_commands::run_copy`, `copied_scalar`, `copy_to_pasteboard`; unit test `a_copy_appends_the_release_row_before_the_single_pasteboard_write`; e2e `copy_is_refused_without_approval_before_any_pasteboard_write` |
| 2 | `totp --copy` | `access totp` printed the code | `--copy` generates the code under the same one-approval-per-code rule and sends it through the copy tail; no `code` key and no code on stdout | one approval covers one code, as before; the value simply moves to the pasteboard. The seed still never leaves the store | `access_commands::run_totp`; e2e `copy_is_refused_without_approval_before_any_pasteboard_write` (refusal path), unit test `totp_copy_is_a_flag_and_not_a_second_verb` |
| 3 | Order of the copy tail | — | `released` audit row → sweep of expired records → pasteboard write → ledger record → start the clearer → receipt | the audit is fail-closed *before* a byte reaches the pasteboard (§6.5), and the record exists before the clearer does, so the value is always addressable by `clipboard-clear --copy-id` | `copy_to_pasteboard`; unit tests `a_copy_appends_…` (order asserted from one event log) and `an_audit_failure_leaves_the_pasteboard_and_the_ledger_untouched` |
| 4 | The copy ledger | no clipboard state existed | `<vault>/.runtime-access.clipboard.json`: `{schema_version, records[{copy_id, change_count, expires_at, path, field, cleared}]}`, 0600, atomic replace, value-free | it is runtime state next to the approval limiter, and its name is chosen so the existing `.runtime-access.*` deny rule already keeps it out of commits, backups and the pre-push scan — no second rule for the same class of file. A corrupt or foreign document loads as empty: the ledger is a recovery aid, not a lock, and every consequence of a lost record is the safe one | `access_clipboard::{CopyLedger, CopyRecord, LEDGER_FILE, write_private}`; unit tests `a_foreign_or_corrupt_ledger_loads_as_empty…`, `a_record_carries_no_value_only_the_target_and_the_counter`, `a_save_leaves_no_temporary_file_behind` |
| 5 | The detached clearer | — | the copier re-executes itself as `access clipboard-clear --copy-id <id> --clearer --json` with null stdio | the child inherits the environment (same vault, same keyring decision) and none of the streams, so the copy's one document stays the only thing on stdout. The deadline lives in the record, so the child needs no argument for it | `access_clipboard::ProcessClearerSpawner`, `ClearerSpawner`; unit test `the_clearer_waits_for_the_recorded_deadline_only` |
| 6 | Guarded clear | the S3 platform seam existed, unused | a clear runs only when the pasteboard's change count still equals the recorded one; otherwise `cleared:false` and nothing is destroyed. A second query for a **finished** copy reports the recorded result instead of clearing again | re-clearing after our own clear would answer `cleared:false` about a pasteboard this vault did clear, because our clear moved the count on. Reporting the recorded result makes the re-query (Desktop D7) idempotent and honest | `access_clipboard::guarded_clear`, `access_commands::clear_record`; unit tests `a_recorded_copy_is_cleared_once_and_a_newer_clipboard_is_left_alone`, `a_guarded_clear_does_nothing_when_a_newer_clipboard_write_happened` |
| 7 | A killed clearer | nothing re-checked a lost clear | every copy first re-checks the expired, uncleared records it finds, and `access clipboard-clear --copy-id` re-checks one on demand | §6.4 names both paths. Only a record whose change count still matches can clear anything, so at most the newest write is taken back and an unrelated later copy is never destroyed | `access_commands::sweep_expired`; unit test `the_next_copy_rechecks_an_expired_record_before_it_writes` |
| 8 | `access clipboard-clear` | — | `access clipboard-clear [--copy-id <id>] [--json]`; no approval, **no unlock**; without an id it acts on the most recent record | a clear releases nothing, and it must be able to finish after the session, the Desktop or the application that copied is gone. "Clear whatever is on the clipboard" is deliberately not offered: without a record the guard rule cannot be evaluated | `access_commands::run_clipboard_clear`, `clear_record`; e2e `clipboard_clear_refuses_an_unknown_or_malformed_copy_id`; unit test `an_unknown_copy_id_is_a_not_found_refusal` |
| 9 | A ledger that cannot be written | — | the pasteboard is cleared again (guarded, with our own count) and the command exits 1 (`write_failed`) | an unaddressable secret on the pasteboard is the one outcome no later command can repair. Losing the copy is recoverable; losing track of it is not | `copy_to_pasteboard`; unit test `an_unreachable_pasteboard_is_a_refusal_and_leaves_no_record` (the neighbouring case: no record is written when the write itself fails) |
| 10 | A clearer that cannot start | — | the receipt says `clearer: false` and the record stays | the copy itself succeeded and the record still names it, so `clipboard-clear --copy-id` (Desktop D7) and the next copy clear it. Claiming a running timer would be a lie | `copy_to_pasteboard`, `CopyReceipt::clearer` |
| 11 | New refusal codes | §6.6 lists no pasteboard or copy code | `pasteboard_unavailable` (exit 1), `copy_not_found` (exit 2) | the group already answers with codes outside §6.6's sampler (`entry_not_found`, `read_failed`, `open_failed`, `unlock_failed`, `write_failed`); both new codes follow the documented numeric classes (1 = state/IO, 2 = not found) | `AccessError::{pasteboard, copy_not_found}`; unit tests `an_unreachable_pasteboard_is_a_refusal_and_leaves_no_record`, `an_unknown_copy_id_is_a_not_found_refusal` |

### S10 — `access set`, `set --clear`, `access create`

| # | Row | Before | After | Why safe | Evidence |
|---|---|---|---|---|---|
| 12 | `access set` | — | `access set <path> --field <name> --expect-version <tok> [--json]`, value on stdin: compare the ciphertext token **inside** `Store::with_write_lock`, decrypt, change one field, encrypt and write atomically (§6.7) | the token that was compared is the snapshot that is edited, because the cross-process lock is held across the read and the write. A stale token is `entry_changed` (exit 1) and writes nothing | `access_commands::run_set`, `apply_set_locked`; e2e `set_writes_one_field_with_a_verified_receipt_and_no_approval`, `a_stale_expect_version_is_entry_changed_and_changes_nothing` |
| 13 | `set --clear` | — | removes the field, needs `--expect-version`, no approval; `required_field` (exit 9) when the type requires the field; `field_not_found` (exit 2) when the entry does not have it | an entry of a known type without its primary field is broken rather than smaller. Clearing an absent field is a miss, not a silent success: the caller's token may name a different entry than they think | `apply_set_locked`; e2e `set_clear_removes_an_ordinary_field_and_refuses_a_required_one` |
| 14 | Empty stdin | — | never a clear: `invalid_value` (exit 9), and the same for a NUL byte, non-UTF-8 and a value over the 4096-byte field limit | §6.7 states the rule for the empty case; the rest are the writer's own limits, applied before the vault is opened | `read_stdin_value`; e2e `an_empty_stdin_is_never_a_clear` |
| 15 | `access create` | — | `access create <path> [--type <name>] [--tags a,b] [--expires-at <rfc3339>] [--json]`, values as a JSON object on stdin; `entry_exists` (exit 9) when the path exists; refuses `_config/` | a create never overwrites, and the reserved prefix is where the S18 migration keeps the config secrets `config.yaml` resolves — a user write there could silently replace a resolved credential | `run_create`, `apply_create_locked`, `read_stdin_fields`; e2e `create_writes_a_new_entry_and_refuses_an_existing_path`, `the_reserved_config_prefix_is_never_written` |
| 16 | `_config/` for writes | `write_commands::write_fields` refused it for `set`/`create`/`import` | `access set`, `set --clear` and `access create` refuse it too, before the vault is opened, with `invalid_value` (exit 9) | one reservation, every writer. The code is `invalid_value` because §6.6's `config_secret_conflict` names a *migration* conflict, not a user write | `is_reserved_entry_path`, `AccessError::reserved`; e2e `the_reserved_config_prefix_is_never_written` |
| 17 | Receipts | `WriteReceiptJson` existed in the S2 core, unused | `{schema_version: 1, ok, path, field, version, verified, field_count, req_id}`; `field` is absent for a whole-entry `create`; `verified` comes from a re-read **under the same lock** compared with the input | this is the contract that replaces Desktop's `***` comparison (§7.2): the caller no longer has to read a masked field to learn whether the write landed. `schema_version` is added to the document at the JSON boundary because the S2 type predates the group and §6.6 requires it on every `access` document | `emit_write_receipt`; e2e `assert_write_receipt` (exact key set), unit test `a_receipt_with_verified_false_still_answers_and_exits_one` |
| 18 | An unverified write | — | the receipt is printed with `verified: false` and the process exits **1** — no second document follows | §6.7 asks for exactly that: the receipt is the answer, so an error envelope after it would break the one-document contract | `Done`, `emit_write_receipt`; unit test `a_receipt_with_verified_false_still_answers_and_exits_one` |
| 19 | Writes need no approval | the gate covers releases only | no approval and no `approval.*`/`released` audit row for `set`/`create`/`clear`; the write is recorded in the entry's own `meta.write_history` (`set`/`clear` as an update, `create` as a create record) | §5.1's operation list has no write operation and §6.7 says `--clear` needs none; inventing a gate operation would also invent a `GateOperation` variant, which §5.1 closes. The value travels *into* the vault, so there is nothing to approve | `run_set`, `run_create`, `apply_create_locked`; e2e `set_writes_one_field_with_a_verified_receipt_and_no_approval` (on a `required`-gate vault) |
| 20 | A write under a held lock (**store defect**) | `write_entry_with_recipients_at` took the vault write lock for its own manifest update | new `Store::write_entry_with_recipients_locked` updates the manifest through the unlocked path; `access set`/`create` use it | an `flock` belongs to the open file description, so the nested acquisition blocked on our own lock, waited out the 30-second deadline and then **silently dropped the manifest record**. Measured before the fix: every `access set` took ~30.7 s and left `manifest.age` stale | `crates/symvault-store/src/lib.rs` (`write_entry_with_recipients_locked`, `publish_prepared_entry(…, lock_manifest)`); store regression test `a_write_under_a_held_lock_updates_the_manifest_without_taking_the_lock_again` |

### Divergences from the Go oracle

None. `access` is a new group: no Go command, endpoint or output exists for it,
no frozen fixture asserts it, and no fixture was regenerated or re-sealed
(`scripts/rust-port/fixtures_verify.py` unchanged and green). The frozen help,
completion and manpage artifacts stay byte-identical: the group is still
intercepted before clap (ADR 0045 row 1), and the S8 artifact test still passes.

## Decisions taken where r9 is silent (coordinator-reviewable)

1. **The ledger file name.** `.runtime-access.clipboard.json`, so the existing
   `.runtime-access.*` deny rule covers it (commit, backup, pre-push scan)
   without adding a line to `DEFAULT_GITIGNORE` and without touching the S15
   fixtures.
2. **`--ttl` bounds.** Default 30 s as documented; accepted range 1 s–300 s,
   `0s` and anything longer refused as `invalid_value`. r9 names the default but
   no ceiling, and an unbounded lifetime would turn a copy into a pasteboard
   secret that only a change-count match could ever take back.
3. **The internal `--clearer` flag.** The detached child needs to know that it
   *is* the clearer (otherwise a Desktop re-query would sleep until the
   deadline). It is an unlisted flag: §6.1's surface is unchanged and the flag is
   not in the `--help` block. Passing it by hand only makes the clear wait.
4. **No separate `access clear` verb.** Slice S10's name says "clear"; §6.1's
   surface, which is exhaustive, spells it `access set … --clear`. Adding a
   verb the design does not list would be a new surface.
5. **`clipboard-clear` without `--copy-id` acts on the newest record.** Only the
   newest write can still own the pasteboard, and every other record would answer
   `cleared:false`. With no record at all the command refuses (`copy_not_found`)
   rather than clearing blindly — the guard rule is the whole point of §6.4.
6. **A finished copy reports its recorded result.** See row 6: a re-query is
   idempotent, and `cleared:false` is reserved for "someone else owns the
   pasteboard now".
7. **`required_field` uses the ten stored types' primary field**
   (`add_commands::primary_field`: `api_key`, `token`, `basic_auth`,
   `private_key`, `cert_pem`, `connection_string`, `seed`, `card_number`,
   `password`). A type name outside that set (the fixtures' `login`, for example)
   declares no required field, so its fields are all clearable. Guessing a
   requirement for an unknown type would refuse writes nobody asked to refuse.
8. **`create` types.** `--type` is validated against the ten names; without it
   the entry is stored as `custom`. Deriving a type from the value would store a
   claim the caller never made.
9. **`create` stdin is one JSON object of field name → string.** Scalars only:
   an object, array or number is refused with a message naming the field. A TOTP
   seed or an attachment is enrolled by `add --totp-secret` / `file add`, not by
   this verb.
10. **One trailing line terminator is stripped from stdin** (LF or CRLF).
    `printf secret`, `echo secret` and a here-document must store the same bytes;
    anything else is stored byte for byte, and the re-read comparison compares the
    stripped value.
11. **An absent field on `--clear` is `field_not_found` (exit 2)**, not a silent
    success: a caller whose token names a different entry than they think must
    learn that.
12. **The `_config/` refusal is `invalid_value` (exit 9).** §6.6 has no code for
    a reserved path; `config_secret_conflict` (also 9) names a migration
    conflict, not a user write.
13. **The Desktop half of §7.2 is not in this repository.** S10 delivers the
    receipt contract; the consumer change (`VaultClient.swift` comparing
    `displayString` with a `***` read) is Desktop slice D4 in
    `symaira-desktop`, which is outside this worktree.
14. **`copy` and `set` text mode.** Tab-separated `key<TAB>value` rows, the same
    shape `status` and `fields` use, and no value either way. With `--json` the
    document is the receipt.

## Evidence

* `crates/symvault-cli/src/access_clipboard.rs` (new: the ledger, the guarded
  clear, the copy id, the clearer spawner and sleeper, 8 unit tests).
* `crates/symvault-cli/src/access_commands.rs`: the two verbs' parser surface
  (`Flags`, `Invocation::{Copy, ClipboardClear, Set, Create}`), `run_copy`,
  `copied_scalar`, `copy_to_pasteboard`, `sweep_expired`, `run_clipboard_clear`,
  `clear_record`, `run_set`, `run_create`, `apply_set_locked`,
  `apply_create_locked`, `read_stdin_value`, `read_stdin_fields`,
  `emit_write_receipt`, `Done`; 11 further unit tests.
* `crates/symvault-cli/tests/s9_s10_access_write.rs` (10 end-to-end cases through
  the real binary plus one `#[ignore]`d attended pasteboard case).
* `crates/symvault-store/src/lib.rs`:
  `write_entry_with_recipients_locked` and the `lock_manifest` parameter of
  `publish_prepared_entry`; `crates/symvault-store/src/tests.rs`: the regression
  test.
* `crates/symvault-cli/src/add_commands.rs`: `primary_field` is `pub(crate)`.
* Gate logs and transcripts: `Dev/evidence/symaira/umbau-2026-11/v1/s9-s10/` on
  the build volume.

## What S9/S10 do not close

1. **`access migrate`** — slice S14 (agent vault).
2. **Desktop D3/D4/D7** consume `copy`, `set`, `create` and `clipboard-clear`
   with `copy_id`; those consumers, their 3-requests-per-minute limit and their
   own `changeCount`-guarded clear are `symaira-desktop` work.
3. **The iOS pasteboard** (`UIPasteboard`, `localOnly`, 30-s `expirationDate`) is
   §7.5 / S6c, not this group.
4. **`T-A20`-style fault hooks** for the copy path would need the
   `approver-test-double` build; the ordering is asserted structurally and by the
   scripted-pasteboard unit tests instead.
5. **The attended real-pasteboard case** is `#[ignore]`d and was **not executed**
   on this host: no automated run may touch the pasteboard of the machine it runs
   on (design §6.4, harness rule). The real `NSPasteboard` path therefore stays
   source-verified until an attended run records it.
