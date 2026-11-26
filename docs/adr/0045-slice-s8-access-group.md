# ADR 0045: V1 slice S8 — the hidden `access` group (`status`, `fields`, `reveal`, `totp`)

Status: **Accepted** 2026-11-24 (V1 slice S8 of design r9: `design.md` §6.1,
§6.2, §6.6, §5.10, §6.8, §10.1 row S8; implementation on branch
`v1/s8-access`, every gate green). It records the S8 divergence rows that
ADR-A (design §8.3) collects and lists what this slice deliberately does not
close. A follow-up on branch `v1/s8b-capabilities` closed open item 4 — the
Desktop capability object of design §7.4 D1 — as row 10.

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
| 2a | Prompt channel (Linux `passphrase_tty`) | the approver printed the headline and caller line with `eprintln!` before an empty/denied answer became an `approval_denied` envelope — JSON on stdout **plus** prose on stderr | **channel rule: the prompt prose goes to `/dev/tty` and nowhere else.** Which stream carries the headline and caller line is a per-caller `PromptChannel`: `Stderr` keeps the unchanged CLI behaviour for `get`/`export`/`run`, and `Tty` is the hidden `access` group, whose gate uses a store-bound `PassphraseTtyApprover` (ADR 0039). The `Tty` channel opens `/dev/tty` **read+write**, writes the same two lines there, and if the terminal cannot be opened it refuses with `approval_unavailable` (exit 5, one JSON document, empty stderr) **before any byte is written and before the passphrase read** — never a fallback onto stderr | the only thing that moved is *where the conversation with the person is written*: the method, the prompt bytes, the empty-answer denial and the `Vault passphrase: ` read (`rpassword`, TTY-only, no echo) are identical, and no value, code, document or exit class changes. macOS selects the same native sheet on both channels, so nothing changes there. Failing closed on a missing terminal keeps the `access` contract on the one platform that reaches this approver (review-s7fix-s8 B) | `crates/symvault-cli/src/value_gate.rs` (`PromptChannel`, `PassphraseTtyApprover::new`, `ask`/`ask_with`, `open_prompt_terminal`, `approver_for`, `build_access_gate`, `VaultApproval::for_access`), `access_commands::run_reveal`/`run_totp`; unit tests `the_access_prompt_channel_keeps_process_stderr_empty` (terminal file and typed answer injected through the same open-then-converse path, plus the stderr-channel control, each in a child process so “empty stderr” is a real stream) and `a_missing_terminal_refuses_without_a_prompt` (a child that leaves its session has no `/dev/tty`: `approval_unavailable`, exit 5, empty stderr); native Linux PTY regression `tty_passphrase_approval_verifies_on_an_isolated_linux_pty` (isolated session, no user terminal). |
| 3 | Version protocol | no machine surface for the token | `--expect-version` is **required** for `reveal` and `totp`; it is compared against the entry's ciphertext **before any prompt** (`entry_changed`, exit 1) and then **again after the grant** against the manifest the approval bound (`ApprovedCall::version_of`), before any decrypt | the design asks for the pre-prompt comparison only (§6.2). Between that comparison and the gate's manifest read a writer can still change the entry, and the prompt would then approve a snapshot the caller never saw: the post-grant comparison closes that window with no new state, and a drift releases nothing | `access_commands::compare_expect_version`, `bind_expect_version`; CLI tests `a_stale_expect_version_is_refused_before_any_plaintext`, `reveal_releases_exactly_the_requested_field` |
| 4 | `fields` is one snapshot | the token and the names would come from two reads | `Store::metadata_snapshot(path, identity)` returns the **version token and the `MetadataView` from the same ciphertext bytes**, and `Store::release_with_batch` + `metadata_snapshot` now share one private reader (`read_entry_snapshot`), so the value-bearing and the value-free path cannot drift in decryption, limits or the token comparison | names, kinds, `revealable` and `field_count` are ungated structural metadata (D10, §5.10); the entry is decrypted inside the store and every value is dropped by `MetadataView`, so no value, length or digest reaches the document — and a writer between the two reads can no longer make the names describe a different version than the token (§6.8, T-A5/T-A14) | `crates/symvault-store/src/lib.rs` (`metadata_snapshot`, `read_entry_snapshot`, `release_with_batch`); CLI test `fields_is_ungated_metadata_with_the_ciphertext_version_token` |
| 5 | `reveal` / `totp` order | — | validate → availability (§5.3, **before** the session) → session (`locked`, exit 4) → open store → `--expect-version` → rate limit / lock / audit `requested` → prompt → post-grant version check → `Store::release` (decrypts only the approved bytes) → field policy → audit `released` (fail-closed) → stdout or pasteboard → wipe | the same order S5/S7 use, so a refusal costs no decrypt, a planted entry change is `entry_changed` with no plaintext, and a release row that cannot be appended stops the byte at the boundary (§6.2, §6.5) | `access_commands::run_reveal`, `run_totp`; CLI tests `a_required_vault_refuses_every_release_with_exit_five`, `an_unknown_or_unrevealable_field_is_refused` |
| 6 | `totp` target | — | the code is generated from the entry's canonical `totp` field only (the field name `add --totp-secret` writes and `get --totp` reads); `--field` is refused. A `totp` field that is not a seed object (a bare string, an object without `secret`) is `field_not_found` with exit 2, naming the reason | §6.2 fixes the target before the prompt; a differently named field is not guessed at after the approval. One approval per code: no seed, no code, and the seed itself is never printed | `access_commands::run_totp`, `TOTP_FIELD`; CLI tests `totp_releases_a_code_and_never_the_seed`, `an_entry_without_a_seed_object_has_no_totp_field` |
| 7 | `status` | `status_document` existed, unused | `access status` prints the S4 document (JSON, or one `key value` row per line): `value_gate`, `approval`, `idle_lock`, `hardening_state`, `keychain{hardening, origin, passphrase_presence, presence_slots, generation, rotation, legacy_pending}`. The keychain block is a **declared interim**: `hardening: unavailable`, `origin: "unknown"`, `absent/0/0/none/0` | no hardening state record exists before HK3, and inventing `ok` would be a claim this build cannot support; the block names exactly that. Nothing in it is value-derived | `access_commands::run_status`; CLI test `status_is_a_value_free_document_on_both_gate_states` |
| 8 | Session | `device::unlock_vault` prompts on a TTY | unchanged: the shipping unlock path (session cache, Touch ID, environment passphrase under `security.allow_env_passphrase`) with the CLI's own `vault locked:` → **exit 4** mapping | the HK2 helper/XPC presence session does not exist yet; reusing the shipping path keeps `access` consistent with `get`/`export`/MCP instead of inventing a second unlock mechanism. When HK2 lands, only `unlock()` changes | `access_commands::unlock`; the CLI tests always spawn with the guard pair |
| 9 | First-command config-secret rule (review INT5-F1, integration branch int5) | the group was intercepted before clap and therefore skipped the S18 startup hook: `access status\|fields\|reveal\|totp` ran against a pending or conflicting migration journal | after `parse_access` and before dispatch, a non-help invocation runs `config_secret_migration::startup`; a refusal is this group's envelope — `config_migration_conflict`, `config_secret_conflict`, or `config_secret_rollback_unavailable` (exit 9), `config_invalid` (6), or `migration_failed` (1) — one JSON document on stdout with empty stderr. No requested access operation runs, but a target collision can leave earlier journaled migration work. The environment-passphrase warning is suppressed only for `access`. `access --help` reads no vault and stays exempt; the four ordinary exemptions (`doctor`, `config migrate-secrets`, `restore`, `backup`) are unchanged and `access` is not one of them | the group is the machine-facing value surface, so a half-migrated or conflicting `config.yaml` must refuse it exactly as it refuses `get`/`export`; converting the migration error keeps the §6.6 stream contract instead of printing prose to stderr | `access_commands::intercept`, `AccessError::migration`, `crates/symvault-cli/tests/int5_cross_slice.rs` (`the_hidden_access_group_obeys_the_first_command_migration_rule`), `docs/adr/0047-slice-s18-config-secret-migration.md` rows 6 and 35 |
| 10 | The Desktop capability object — **closes open item 4** (design §7.4 D1), branch `v1/s8b-capabilities` | `status` printed the S4 document only: `approval` as a method string and no `capabilities` object, so D1 could not tell which value verbs the installed binary has | `status` adds `capabilities {fields, reveal, copy, totp, set, create}` — one boolean per D1 capability, all six always present — **derived from the hidden group's command table** (`ACCESS_COMMANDS`), the same table `parse` dispatches from. On this base `fields`, `reveal` and `totp` are `true`; `copy`, `set` and `create` are `false` because slice S9/S10 has not registered those verbs. The text form gains the six `capabilities.<name>` rows. `schema_version` stays `1` | a capability can only be claimed by a command that exists: `parse` refuses a verb that is not in the table, `capabilities()` unions the table's rows, and `validate_commands` rejects a value row that names no capability (asserted on every `status` run, proven by the unit test named below) — so the S9/S10 merge turns the three booleans on by adding their rows, and no hand-maintained list can drift from the dispatcher. The object carries no value, length or digest, only booleans over a verb list. The object is additive: an older consumer ignores it, and D1 treats a missing or `false` member as unavailable, so reporting `false` for an unimplemented verb keeps the Desktop controls hidden rather than offering a command that would be refused | `crates/symvault-core/src/gate/json.rs` (`Capability`, `CapabilitiesJson`, `AccessStatusJson::capabilities`), `crates/symvault-core/src/gate/status.rs` (`status_document`), `crates/symvault-cli/src/access_commands.rs` (`ACCESS_COMMANDS`, `command_for`, `validate_commands`, `capabilities`, `run_status`); tests `the_capabilities_object_names_all_six_keys_in_the_documented_order`, `capabilities_are_derived_from_the_capabilities_a_caller_provides` (core), `status_advertises_exactly_the_registered_value_commands`, `every_registered_command_is_dispatched_and_declares_its_capability` (mapper + table, incl. the missing-capability failure), CLI `status_reports_the_capabilities_the_desktop_handshake_reads` |

### Why `approval` stays a method string (row 10 note)

D1's sentence reads "`capabilities {…}`, `value_gate == "required"` and
`approval.available`". The shipped D1 parser accepts both spellings and derives
availability from the §6.6 string (`touch_id` and `device_password` count;
`passphrase_tty` "does not count for MCP or Desktop", §6.3; `none`/`unavailable`
do not), so the contract keeps `approval` a string. Turning it into an object
would change a documented §6.6 key without adding information, and would break
every reader that expects the method name. The informational part D1 needs is
therefore the policy-effective method, `value_gate` and the capability set.
`access status` and the value gate use the same availability decision:
`value_approval: off` reports `none`; a required gate reports `touch_id` when
usable, and `device_password` only if it is usable and the fallback policy
allows it (the macOS default). With only device-owner authentication and
`approval_fallback: none` or `passphrase_tty`, status reports `unavailable`
and the value command refuses. Linux's native `passphrase_tty` still does not
count for Desktop.

### Exact copy recovery (S9b status extension)

`access status --json` adds the top-level `features` list, containing
`"clipboard_recovery_token"` when both `access copy` and
`access clipboard-clear` accept the recovery selector (ADR 0048, row 12).
`schema_version` remains `1`; the six capability booleans, text status and
policy-effective `approval` are unchanged. A missing list or missing entry
means the client must not send `--recovery-token`. The feature reports CLI
protocol support, not current approval or pasteboard availability.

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
* `crates/symvault-cli/src/value_gate.rs`: the `access` approval gate
  (`--timeout`, default 60 s). The WIP's `build_gate_with_timeout` /
  `VaultApproval::with_timeout` had no caller other than `access` and were
  folded into `build_access_gate` / `VaultApproval::for_access` in the B-1 fix
  round (see below) instead of being left dead under `-D warnings`.
* `crates/symvault-core/src/gate/json.rs`: `ErrorJson::new` for refusals that
  are not a `GateError`.
* Gate log and command transcripts: `Dev/evidence/symaira/umbau-2026-11/v1/s8/`
  on the build volume (`README.md`, `nextest-full.log`, `doctests.log`,
  `fixtures-verify.log`, `mcp-ordered-fixtures.log`, `docs-check.log`,
  `release-negative.log`, `flake-rerun.log`).
* The capability object (row 10, branch `v1/s8b-capabilities`): gate logs in
  `Dev/evidence/symaira/umbau-2026-11/v1/s8b/` (`fmt.log`, `clippy.log`,
  `nextest-full.log`, `doctests.log`, `fixtures-verify.log`,
  `mcp-ordered-fixtures.log`, `docs-check.log`, each with its `.rc`).

## What S8 does not close

1. **`access copy`, `clipboard-clear`, the detached clearer** — slice S9.
2. **`access set`, `create`, `--clear`, receipts** — slice S10.
3. **`access migrate`** — slice S14 (agent vault).
4. **The Desktop capability object** — **closed** on branch `v1/s8b-capabilities`
   (row 10, `docs/adr/0045` decision table). `access status` now prints
   `capabilities {fields, reveal, copy, totp, set, create}`, derived from the
   group's command table, so D1 can read the shape design §7.4 D1 asks for.
   The S8b-only build reported `copy`, `set` and `create` as `false`. S9/S10
   registers those verbs in `ACCESS_COMMANDS`, so the merged binary reports
   all six as `true`. `clipboard-clear` is registered as state-only: it clears
   a tracked item but releases no value and claims no Desktop capability.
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

## Fix round: review-s7fix-s8 B-1 (present prompt on `/dev/tty`)

The independent review (`review-s7fix-s8.md`, section "B finding") accepted the
rest of S8 and left one finding: on Linux, `access reveal`/`access totp` used
`PassphraseTtyApprover`, which wrote the prompt headline and caller line with
`eprintln!` before an empty or denied answer became the `approval_denied`
envelope, so a refusal was one JSON document on stdout **and** prose on stderr.

* **Rule (row 2a):** the prompt prose is a terminal conversation, not part of
  the machine answer. It is written to `/dev/tty` only; stdout carries the
  document, stderr stays empty, and a terminal that cannot be opened is
  `approval_unavailable`/exit 5 with no prompt at all. The normal CLI keeps its
  stderr channel, and macOS is untouched (same native sheet on both channels).
* **Tests:** `the_access_prompt_channel_keeps_process_stderr_empty` exercises
  the `Tty` channel's open and the prompt bytes through the same code the
  approver runs (terminal file and answer injected; the stderr channel is the
  control, so a green run cannot come from capturing nothing), and
  `a_missing_terminal_refuses_without_a_prompt` proves the fail-closed open in a
  child process that has left its session. Both run on macOS; both were
  mutation-checked (writing the prose to stderr, and falling back to stderr when
  the open fails, each make their test fail).
* **Not executed in that fix round:** the PTY test
  `the_denied_prompt_over_a_real_terminal_keeps_stderr_empty` is
  `#[cfg(target_os = "linux")]` and `#[ignore]`d, so this macOS host neither
  compiled nor ran it. No native Linux execution was performed for this fix; the
  Linux `passphrase_tty` path is source-verified and simulated, not observed on
  a Linux terminal.
* **Scope of the carried WIP (`a766295e`, 288 lines):** the channel/`converse`
  split and the empty-answer denial were kept; the public `access_approver`,
  `build_gate_for_access` and `build_gate_for_access_with_timeout` were replaced
  by one private `build_access_gate` over `approver_for(channel)`, the unused
  `output()` accessor and `with_channel` were dropped, and the child-process
  test was sorted before the code it covers. Everything else in the WIP was the
  doc row and the tests for this finding; no unrelated change was carried.

## Review of the carried WIP (commit `88195757`)

The interrupted worker's snapshot was reviewed change by change.

* **Sound and kept:** the interception point (before `cobra_usage::check` and
  clap), the hand-written parser with its per-verb flag rejection, the
  `Data`-free JSON shapes (`FieldsJson`, `ErrorJson`), the prompt shape
  (`single(op, path).path().field()`), the release order, the plan to seed the
  keychain block with an explicit "unavailable" rather than a claim, and the
  artifact unit test. `ErrorJson::new` is minimal and used as written; the two
  timeout constructors it also carried were later folded into the `access` path
  (see the fix round below).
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
