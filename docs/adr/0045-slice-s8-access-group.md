# ADR 0045: V1 slice S8 — the hidden `access` group (`status`, `fields`, `reveal`, `totp`)

Status: **Accepted** 2026-11-24 (V1 slice S8 of design r9: `design.md` §6.1,
§6.2, §6.6, §5.10, §6.8, §10.1 row S8; implementation on branch
`v1/s8-access`, every gate green). It records the S8 divergence rows that
ADR-A (design §8.3) collects and lists what this slice deliberately does not
close.

## Context

S2 fixed the field policy, the prompt composer, the version token, the manifest
hashing, the limiter, the exit mapping and the `access` JSON shapes; S4 built
`ValueGate`, `status_document` and the audit sink; S5 and S6 put the
user-facing value commands behind the gate; S7 made MCP a single gate owner.
What did not exist was the **machine-facing** value surface itself: the four
operations Desktop and the shell drive (`access status`, `fields`, `reveal`,
`totp`), with one process and one approval per operation, a compare-and-set
version token and a JSON document for every answer — including the refusals —
while the group stays invisible in the frozen Go help, completion and manual
artifacts.

## Decision

| # | Row | Before | After | Why safe | Evidence |
|---|---|---|---|---|---|
| 1 | Hidden group | no `access` command anywhere | the group is **intercepted before cobra emulation and clap**: `run_cli` hands an `access` argv to `access_commands::intercept` and never builds the command tree for it. It is not a `hide = true` clap subcommand | the S8 contract is that the frozen Go artifacts (root help, `__complete`, per-shell completions, manpages) stay **byte-identical and name no `access` command**. A hidden clap subcommand still exists in `Cli::command()`, which is what `cobra_usage` and the artifact tests compare against; interception keeps the tree literally unchanged | `crates/symvault-cli/src/main.rs` (`run_cli`), `crates/symvault-cli/src/access_commands.rs` (`intercept`, `parse_access`), unit test `the_hidden_group_is_absent_from_the_frozen_help_completion_and_man_pages`, CLI test `the_group_stays_hidden_from_help_and_completion` |
| 2 | Parser and the §6.6 envelope | clap prints usage to stderr with exit 2 | the group parses its own argv; **every refusal is one JSON document on stdout** (`schema_version: 1`, `error.code`, `error.exit_code`, `error.message`) with an **empty stderr**, and a parser-level refusal is `invalid_value` with exit 9. Root flags (`--vault`, `--profile`, `--json`, `--output`, `--color`, `--theme`, `--quiet`, `--no-pipe-warning`) are honoured before or after the command word | a caller that cannot be reached by clap's usage path cannot accidentally parse a prose error, and one document shape covers gate and parse refusals (§6.6 "parser-level JSON for `access`, exit 9 with empty stderr"). The text mode is unchanged for **successes** (tab-separated rows, or the bare value for `reveal`/`totp`) | `ErrorJson::new` (`symvault-core/src/gate/json.rs`), `access_commands::parse`, `parse_access`, `command_index`; CLI test `parser_refusals_are_json_on_stdout_with_exit_nine` |
| 3 | Version protocol | no machine surface for the token | `--expect-version` is **required** for `reveal` and `totp`; it is compared against the entry's ciphertext **before any prompt** (`entry_changed`, exit 1) and then **again after the grant** against the manifest the approval bound (`ApprovedCall::version_of`), before any decrypt | the design asks for the pre-prompt comparison only (§6.2). Between that comparison and the gate's manifest read a writer can still change the entry, and the prompt would then approve a snapshot the caller never saw: the post-grant comparison closes that window with no new state, and a drift releases nothing | `access_commands::compare_expect_version`, `bind_expect_version`; CLI tests `a_stale_expect_version_is_refused_before_any_plaintext`, `reveal_releases_exactly_the_requested_field` |
| 4 | `fields` is one snapshot | the token and the names would come from two reads | `Store::metadata_snapshot(path, identity)` returns the **version token and the `MetadataView` from the same ciphertext bytes**, and `Store::release_with_batch` + `metadata_snapshot` now share one private reader (`read_entry_snapshot`), so the value-bearing and the value-free path cannot drift in decryption, limits or the token comparison | names, kinds, `revealable` and `field_count` are ungated structural metadata (D10, §5.10); the entry is decrypted inside the store and every value is dropped by `MetadataView`, so no value, length or digest reaches the document — and a writer between the two reads can no longer make the names describe a different version than the token (§6.8, T-A5/T-A14) | `crates/symvault-store/src/lib.rs` (`metadata_snapshot`, `read_entry_snapshot`, `release_with_batch`); CLI test `fields_is_ungated_metadata_with_the_ciphertext_version_token` |
| 5 | `reveal` / `totp` order | — | validate → availability (§5.3, **before** the session) → session (`locked`, exit 4) → open store → `--expect-version` → rate limit / lock / audit `requested` → prompt → post-grant version check → `Store::release` (decrypts only the approved bytes) → field policy → audit `released` (fail-closed) → stdout or pasteboard → wipe | the same order S5/S7 use, so a refusal costs no decrypt, a planted entry change is `entry_changed` with no plaintext, and a release row that cannot be appended stops the byte at the boundary (§6.2, §6.5) | `access_commands::run_reveal`, `run_totp`; CLI tests `a_required_vault_refuses_every_release_with_exit_five`, `an_unknown_or_unrevealable_field_is_refused` |
| 6 | `totp` target | — | the code is generated from the entry's canonical `totp` field only (the field name `add --totp-secret` writes and `get --totp` reads); `--field` is refused. A `totp` field that is not a seed object (a bare string, an object without `secret`) is `field_not_found` with exit 2, naming the reason | §6.2 fixes the target before the prompt; a differently named field is not guessed at after the approval. One approval per code: no seed, no code, and the seed itself is never printed | `access_commands::run_totp`, `TOTP_FIELD`; CLI tests `totp_releases_a_code_and_never_the_seed`, `an_entry_without_a_seed_object_has_no_totp_field` |
| 7 | `status` | `status_document` existed, unused | `access status` prints the S4 document (JSON, or one `key value` row per line): `value_gate`, `approval`, `idle_lock`, `hardening_state`, `keychain{hardening, origin, passphrase_presence, presence_slots, generation, rotation, legacy_pending}`. The keychain block is a **declared interim**: `hardening: unavailable`, `origin: "unknown"`, `absent/0/0/none/0` | no hardening state record exists before HK3, and inventing `ok` would be a claim this build cannot support; the block names exactly that. Nothing in it is value-derived | `access_commands::run_status`; CLI test `status_is_a_value_free_document_on_both_gate_states` |
| 8 | Session | `device::unlock_vault` prompts on a TTY | unchanged: the shipping unlock path (session cache, Touch ID, environment passphrase under `security.allow_env_passphrase`) with the CLI's own `vault locked:` → **exit 4** mapping | the HK2 helper/XPC presence session does not exist yet; reusing the shipping path keeps `access` consistent with `get`/`export`/MCP instead of inventing a second unlock mechanism. When HK2 lands, only `unlock()` changes | `access_commands::unlock`; the CLI tests always spawn with the guard pair |

### Divergences from the Go oracle

None. `access` is a new group: no Go command, endpoint or output exists for
it, no frozen fixture asserts it, and no fixture was regenerated or re-sealed
(`scripts/rust-port/fixtures_verify.py` is unchanged and green). The frozen
help, completion and manpage artifacts are untouched by construction.

## Evidence

* `crates/symvault-cli/src/access_commands.rs` (new, ~1.2k lines incl. 9 unit
  tests), `crates/symvault-cli/tests/s8_access_cli.rs` (12 end-to-end cases
  through the real binary, gate-off and `required` fixtures, guard pair
  `CI=1 SYMVAULT_TEST_KEYRING=memory`).
* `crates/symvault-store/src/lib.rs`: `metadata_snapshot` and the shared
  `read_entry_snapshot` (`release_with_batch` keeps its exact semantics).
* `crates/symvault-cli/src/value_gate.rs`: `build_gate_with_timeout` /
  `VaultApproval::with_timeout` (`--timeout`, default 60 s from the gate).
* `crates/symvault-core/src/gate/json.rs`: `ErrorJson::new` for refusals that
  are not a `GateError`.
* Gate log and command transcripts: `Dev/evidence/symaira/umbau-2026-11/v1/s8/`
  on the build volume (`README.md`, `nextest-full.log`, `doctests.log`,
  `fixtures-verify.log`, `mcp-ordered-fixtures.log`, `docs-check.log`,
  `release-negative.log`, `flake-rerun.log`).

## What S8 does not close

1. **`access copy`, `clipboard-clear`, the detached clearer** — slice S9.
2. **`access set`, `create`, `--clear`, receipts** — slice S10.
3. **`access migrate`** — slice S14 (agent vault).
4. **The Desktop capability object.** Design §7.4 D1 has Desktop read
   `capabilities {fields, reveal, copy, totp, set, create}` and
   `approval.available` from `access status`. This slice prints the S4
   document, in which `approval` is a string (`touch_id`/`device_password`/
   `passphrase_tty`/`none`/`unavailable`) and there is no `capabilities`
   object; the consumer side (`D1`) reads it and must be given that shape when
   D1 lands, either by adding the object there or by changing S4's contract
   with its own ADR row.
5. **The HK3 hardening block** (row 7) and the **HK2 presence session** (row
   8): `status` reports `unavailable`/`unknown` because no state record exists,
   and `access` uses the shipping unlock.
6. **The `T-A20` fault hook** (a concurrent writer between the manifest hash and
   the decrypt inside `fields`) needs the `approver-test-double` build; the
   single-snapshot property is asserted structurally by row 4 and stays a
   slice-S11a test item.
7. **`docs/access-approval.md`** (threat model, §3.0 preconditions, release
   note) — slice S11b. The group's `--help` block is the only user-facing text
   this slice adds, and it is hidden from the frozen artifacts.

## Review of the carried WIP (commit `88195757`)

The interrupted worker's snapshot was reviewed change by change.

* **Sound and kept:** the interception point (before `cobra_usage::check` and
  clap), the hand-written parser with its per-verb flag rejection, the
  `Data`-free JSON shapes (`FieldsJson`, `ErrorJson`), the prompt shape
  (`single(op, path).path().field()`), the release order, the plan to seed the
  keychain block with an explicit "unavailable" rather than a claim, and the
  artifact unit test. `ErrorJson::new`, `build_gate_with_timeout` and
  `VaultApproval::with_timeout` are minimal and used as written.
* **Fixed:** `command_index` did not understand the inline spelling
  (`--vault=/v access …` fell through to the normal dispatcher), and the
  pre-command root flags were dropped entirely — `symvault --vault /v access
  status` would have resolved the **default** vault and the caller's selected
  vault would have been silently ignored. `intercept` was also executing
  commands from a unit test (`access status` resolved a real vault). Both are
  fixed by splitting the decision (`parse_access`) from the execution and
  concatenating the pre-command flags into the parsed argv.
* **Fixed:** `Store::metadata_snapshot` duplicated the whole decryption body of
  `release_with_batch`; the two now share `read_entry_snapshot`, so the
  value-free and the value-bearing reader cannot diverge.
* **Fixed:** the version token was only checked before the prompt, and the
  `Path::new(".")` refusal shim could have printed a nonsense vault path in an
  `approval_unavailable` sentence; the refusal helper now has a vault-free
  form for `entry_changed`/invalid tokens, and `bind_expect_version` closes the
  pre-prompt → manifest window.
* **Fixed:** a `totp` field without a seed object was reported as
  `invalid_value`/exit 9 after the approval; it is `field_not_found`/exit 2
  with the reason spelled out, which matches the field policy's own absence
  class.
* **Added:** the twelve end-to-end CLI cases (the WIP had none for the group
  itself), the `--output`/inline-flag coverage, and the usage text's exit-code
  list (2 was missing).
