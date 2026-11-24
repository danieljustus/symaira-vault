# ADR 0040: V1 slice S5 — CLI value commands, `config` redaction, backup allow-list and the TUI pane

Status: **Accepted** 2026-11-23, amended 2026-11-24 after the independent
review `v1/review-s5-s16.md` (V1 slice S5 of design r9: `design.md` §5.1, §5.6,
§5.7, §5.9.1, §6.5, §6.6, §7.3 and §10.1 row S5; fixture rule §8.1). Records the
divergence rows for ADR-A (design §8.3) that slice S5 introduces. No product
decision changes and no contract row status moves.

## Context

S5 wires the commands that release a value through `ValueGate::require`:
`get`, `run`, `edit`, `file get` / `file use`, `export`, `config get` /
`config list`, the TUI details pane and `tui_copy`, plus the backup allow-list
mechanics of §5.9.1. Before this slice each of them decrypted first and asked
nothing, which is the behaviour the Go oracle recorded.

Two things made a mechanical port impossible, and both are recorded here rather
than hidden:

1. A `required` gate must refuse a non-interactive caller **before** the value
   is read, so a replay of a Go recording that prints a value can only run
   against a vault whose own config says `value_approval: off` (§8.1). Recorded
   Go *output*, exit codes and command arguments are never edited; the fixture
   vault is: every recorded `config.yaml` write of a value-command call delta
   carries the two-line `security: value_approval: off` block, so the replayed
   vault keeps the gate-off policy for the whole case. Harnesses that seed a
   vault themselves apply the same block and assert it resolves to `off` before
   the replay, and harnesses that compare the file (the config-prompt corpus)
   strip it again.
2. The default backup no longer carries `config.yaml` (§5.9.1, D11), so an
   archive member list recorded by Go can never match again.

## Decision

| # | Row | Go behaviour | Rust behaviour | Why safe | Evidence |
|---|---|---|---|---|---|
| 1 | `get` is gated | prints the value (masked only in structured output) with no approval | `Reveal` for `path.field`, `RevealEntry` for a whole entry, `--length`/`--digest`/`--metadata` as `Reveal` **regardless of `--quiet`** (a projection is value-derived: its length and digest come from the plaintext, so quiet suppresses the output, not the decrypt); a `required` vault in a non-interactive process exits 5 `approval_unavailable` with empty stdout. `--quiet` without a projection and masked structured output (`--json`/`--output json\|yaml` without `--print`) release nothing and ask nothing | a value that reaches stdout is a release (§3.4); `***` and a path list are metadata (§5.10). The gate runs before the first decrypt, and `read_target` is the only remaining decrypt site | `crates/symvault-cli/src/main.rs` (`run_get`, `resolve_get_target`, `gate_failure`), `vault_commands::read_target`, `tests/s5_cli_gate.rs` |
| 2 | `get`'s search fallback is path-only | falls back to `find`, which also matches decrypted field values | the fallback matches entry **paths** only | matching a value is a value read before the approval; §6.8 moves value search to `find --scope values` (slice S6), which has its own `search_values` approval | `run_get` (`resolve_get_target`), `tests/s5_cli_gate.rs` |
| 3 | `run` is gated once | resolves every `--env`/`--env-file` reference and starts the child | one `Run` approval over the candidate paths of every reference (prefix and whole reference, §5.6) plus the argv and the environment **names** as statements; **the sheet shows the sanitised argv and every resolved reference as their own clamped lines**; a reference that names no entry fails `secret ref not found` before any prompt | one operation, one approval (§6.2); the argv is shown sanitised and cannot contain a value because the values do not exist yet, and every entry the child will read is named on the sheet | `main.rs` (`Command::Run`), `run_commands::{parse_reference_mappings, candidate_paths}`, `tests/s5_cli_gate.rs` |
| 4 | `edit`, `file get`, `file use`, `export` are gated | decrypt and hand values to an editor, a file or a child | one `Edit` / `FileExport` / `FileUse` approval over the entry; one `Export` approval over every entry in scope (bulk drift ⇒ `entry_changed`); the output file is created only after the grant | these are release channels by design (§3.4); the manifest re-hash after the grant is the TOCTOU control | `edit_commands::edit`, `file_commands`, `export_commands::run_export` (`authorize` callback), `tests/s5_cli_gate.rs` |
| 5 | `config get` of a secret-bearing key is gated; `config list` redacts | prints any config scalar; `config list` dumps the file | `config_reveal` approval with the config file's bytes as a `Config` subject; `config list` replaces every plaintext secret-bearing value with the quoted scalar `'***'` and never resolves a `symvault://` reference (the resolver itself is S18) | D12 makes a config secret a vault value; listing it in a tracked file is the leak the design closes | `crates/symvault-cli/src/config.rs` (`mask_secret_values`), `crates/symvault-core/src/config.rs` (`leaf_is_secret_bearing`, the one classifier §5.9.2 names), `tests/s5_cli_gate.rs` |
| 6 | Backup default members | walks the whole vault into the archive | allow-list (`identity.age`, `manifest.age`, `entries/**`, `versions/**`, `templates/**`); `config.yaml`, `mcp-token*`, `mcp-tokens.json`, `.runtime-access.*`, `.hk-migration.json`, `.git/`, `.lock`, quarantine, logs and temporaries are never members. The pre-mutation data-safety copy keeps `BackupMembers::All` (a rollback must restore everything it replaces) | D11: a backup is not a second, unprotected copy of the vault's secrets; token files in an archive are the incident the design closes. The switches (`--include-config`, `--include-secrets`) remain S17's row | `crates/symvault-sync/src/backup_writer.rs` (`BackupMembers`, `is_default_backup_member`), `tests/s5_cli_gate.rs` |
| 7 | `restore` accepts an archive without `config.yaml` | requires `config.yaml` in the archive | writes a minimal config (no `security` block ⇒ `required` on macOS) when neither the archive nor the target has one; an existing target config is kept | without it the new default archive could not be restored at all; §5.9.1 lists the rule under S17, and the allow-list default makes it a precondition of a roundtrip, so S5 lands the mechanics and S17 keeps the switches | `crates/symvault-cli/src/backup_commands.rs`, `tests/s5_cli_gate.rs` |
| 8 | TUI details pane | decrypts the selected entry and masks only names that look sensitive (`username` visible) | the pane holds a value-free field list; **every** value is masked until one `tui_display` approval per reveal; `Enter` is a separate `tui_copy` approval; the revealed snapshot is wiped when the reveal ends, the selection moves or the view is dropped | D10: `username` and `url` are values; §7.3 names `tui_display` and `tui_copy` as the pane's operations | `crates/symvault-cli/src/tui.rs`, `tui::tests::every_field_is_masked_until_an_approved_reveal` |
| 9 | Reveal *scope* in the TUI | n/a | one `tui_display` approval reveals the selected entry's fields together; there is no per-field cursor, so per-field approval is the `access reveal` surface (S8) | the pane is one surface and the prompt names the entry; a reveal never outlives the selection | `tui::Model::toggle_reveal` |
| 10 | `<op>.released` audit row | no such stage: the trail stopped at the approval | every CLI release site (`get`/`--print`, the projections, `run`, `edit`, `file get`, `file use`, `export`, `config get <secret>`, `tui_display`, `tui_copy`) appends `released` through one helper — `ApprovedCall::record_release` behind `ValueGate::release` and `value_gate::record_release` — in the last step before the value can leave: after the read, before stdout/the clipboard/the editor document/the export write. A refused row exits 1 `audit_unavailable` with empty stdout, no child, no editor and an unwritten export (the output file may exist empty: Go creates it before the first read). `file get`/`file use` and `run` record before the call that reads and emits in one step, so their row can precede a failed read — conservative in the safe direction, never a missing row and never a value without one | design §6.5 makes the third stage fail-closed exactly like `requested` and `granted`; without it the trail cannot tell granted-then-crashed from released, and a log that fails after the grant would still yield the plaintext (review S5-I1) | `crates/symvault-core/src/gate/approved.rs` (`record_release`), `gate/value.rs` (`ValueGate::release`), `crates/symvault-cli/src/value_gate.rs` (`ValueApproval::released`, `record_release`), every release site, `tests/s5_cli_gate.rs` (`a_release_whose_audit_row_cannot_be_appended_produces_no_plaintext`), `gate::value::tests::a_failing_release_row_is_fail_closed` |
| 11 | `config list` on an unanalysable document | prints the raw bytes | refuses: a document that does not parse, is not valid UTF-8, or holds a secret-bearing leaf `yaml-edit` cannot address exits 6 with `cannot list config: …` and writes nothing | §5.9.2 says `list` "never prints a value"; the classifier cannot prove the absence of one in a document it cannot read, so printing it is a fail-open (review S5-M3). `config get` already failed closed on the same file | `crates/symvault-cli/src/config.rs` (`list`, `mask_secret_values`), `tests/s5_cli_gate.rs` (`config_list_refuses_a_document_it_cannot_analyse`, `config_list_refuses_bytes_that_are_not_utf8`), `tests/config_inspect.rs` (`LIST_REFUSAL_CASES`) |
| 12 | The pre-S5 decrypt-first `get` family | `get` / `get_exact` / `exact_field` were the only read path | deleted; the store-level contract is exercised through `read_target`, the function the gated command actually calls | they were `#[allow(dead_code)]` bypass-shaped decrypts one refactor away from the wire (review S5-M4); §5.12.2's rule is to make a bypass non-expressible rather than carry it | `crates/symvault-cli/src/vault_commands.rs`, `tests/vault_commands.rs` |
| 13 | Remainder for masked structured output | n/a | masked `--json`/`--output yaml` still decrypts and then masks (S1's recorded contract) instead of building from `MetadataView` | nothing is released and the decrypt is not value-derived output, but it is the §5.10 "only ungated store read" that stays open with `Store::release`; recorded here so the interim is not mistaken for the target shape (review S5-M1 second half) | `run_get` (`masked_output`), ADR 0038 |

## Consequences

- Every value command now needs an `ApprovedCall`; `ApprovedCall` still has one
  producer, so a command that skips `ValueGate::require` cannot release a value.
  The CLI composes the manifest in one place (`value_gate::ApprovalRequest` /
  `VaultApproval`), and commands take `&dyn ValueApproval` so the release path is
  exercised in tests with a gate-off vault instead of a bypass.
- `Store::ciphertext(path, identity)` is new and read-only: it returns the first
  existing candidate's bytes without decrypting, so the version token always
  describes the file a later read decrypts (design §5.6).
- The gate reads the policy through `Config::load_quiet`, which does not route
  the loader's deprecation warnings through `set_warn_hook`: Go does not load
  the config a second time for the gate, so a gated command must not print one
  more warning line than its recording (ADR 0034 item 9 pins those counts).
- A replay of a value command runs against a gate-off fixture vault (§8.1). The
  export/backup/restore corpus additionally projects the expected archive member
  list through `is_default_backup_member` and asserts the projection dropped at
  least one recorded member, so the divergence stays visible. Three recorded
  steps change exit class by contract and are listed explicitly in
  `S5_CONTRACT_STEPS`; each asserts its replacement exit exactly.
- Every value release now writes one audit row more than the Go binary did:
  `approval.<op>.requested`, `approval.<op>.granted`, `<op>.released`, sharing
  one `req_id`. The row is part of the release, not a side effect — a sink that
  cannot append it stops the command. Under `value_approval: off` no approval
  rows exist, but the `released` row is still written and still fail-closed: a
  gate-off vault is a policy choice, not an audit exemption.
- The replays that compare an audit log (`tests/output_modes.rs`,
  `tests/export_backup_restore_contract.rs`) project `<op>.released` out of the
  observed lines after asserting each dropped row is `ok: true` and sealed, and
  ignore a log whose projection is empty (a release that landed before a failing
  output write). No recorded Go line was edited and no fixture was re-sealed for
  this slice; the `f1_output_hardening` cases were extended to assert exactly one
  `released` row per successful release and none for a quiet read.
- `--length`, `--digest` and `--metadata` ask for approval on a `required` vault
  even with `--quiet`. The output is suppressed, so nothing is released, but the
  decrypt behind the projection is the value read §5.1 gates; they print nothing
  when the gate refuses.
- `config list` can now fail where Go succeeded: a broken or non-UTF-8
  `config.yaml` exits 6 instead of echoing bytes. Two recorded cases in
  `testdata/port/cli/config-inspect.json` (`list_malformed`, `list_invalid_utf8`)
  keep their Go expectations and are projected through `LIST_REFUSAL_CASES` in
  `tests/config_inspect.rs`, which asserts the replacement exit, empty stdout and
  the refusal text — the recorded oracle output is not edited and no fixture was
  re-sealed for this slice.
- `config get`/`config list` still resolve the config path the Go way
  (`$HOME/.symvault/config.yaml` unless `--file`). Honouring `--vault` is the
  addendum r9.1 row A10, owned by S18; the gate for a config value therefore
  lives in the file's own directory.
- Interactive approval was **not** exercised on this Mac: every test runs with
  `CI=1 SYMVAULT_TEST_KEYRING=memory`, where `value_gate::availability()` reports
  no usable method by construction. The positive path is proven with gate-off
  fixtures, the negative path with the real `required` policy.
