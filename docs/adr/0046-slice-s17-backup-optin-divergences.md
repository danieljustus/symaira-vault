# ADR 0046: V1 slice S17 — backup opt-in classes, the archive manifest and restore-without-config

Status: **Accepted** 2026-11-24, **revised 2026-11-25** after the independent
round-2 review (rows 1 and 11 carry the derived content set; rows 14–16 add the
closed opt-in member set, the immutable restore source and the refused-restore
replay guard). V1 slice S17 of design r9 (`design.md` §5.9.1, §8.2 item 13,
§10.1 row S17; addendum r9.1 A3/A4) plus the coordinator decision D11. Records
the divergence rows for ADR-A (design §8.3) that slice S17 introduces. No
product decision changes; §5.9.1 is implemented as written. (Number 0045 stays
reserved for the next slice.)

## Context

Before this slice `backup` walked the whole vault (`symvault-sync/src/backup_writer.rs`
archived every regular file) and `restore` required the archive to contain
`config.yaml` (`crates/symvault-cli/src/backup_commands.rs`). S0 found the
consequence: an archive carried `config.yaml`, `config.yaml.pre-migration`,
`config*.conflict-*`, `mcp-tokens.json`, `.symvault/device-sessions.json` and
`.git/` (addendum A3), so a backup was a second, unprotected copy of the vault's
bearer tokens and its configuration — and a restore wrote them back over the
target's own files without a word.

S17 makes the default archive the vault's encrypted content and puts every other
member behind an explicit, warned, approved opt-in. It also has to keep three
things intact that pull in opposite directions:

1. The pre-mutation data-safety copy (`backup_writer::create_backup`) must still
   capture **everything** it is about to replace, or a rollback cannot restore
   `config.yaml`.
2. The recorded Go CLI corpus (`export-backup-restore.json`, `restore-errors.json`,
   the gzip corpora) was produced by a Go binary whose restore always wrote the
   archived config and token files. Those recordings are never edited.
3. The `-cc` help/man-page fixtures are frozen against the Go oracle, so a new
   switch cannot appear in `--help` without re-recording them.

## Decision

| # | Row | Go behaviour | Rust behaviour | Why safe | Evidence |
|---|---|---|---|---|---|
| 1 | `backup` member set | walks the vault; `config.yaml`, `mcp-tokens.json`, `.symvault/`, `.git/` and conflict copies are members | allow-list (`identity.age`, `manifest.age`, `entries/**`, `versions/**`, `templates/**`) **plus everything the store itself enumerates** — `recipients.txt` and every legacy `*.age` entry at any depth (review S17-F2) — derived from `symvault_store::{is_entry_path, is_recipients_path}` so the archive cannot drift from what the store reads; everything else is structurally excluded, not filtered by name, and the deny-list runs first | an archive is not a second copy of the secrets the gate exists to protect (D11, §3.4), but it must be a *complete* copy of the vault's content: round 1 silently dropped the multi-device recipient authority and every pre-v4 entry | `backup_writer::{BackupMembers, is_default_backup_member}`, `symvault_store::{is_entry_path, is_recipients_path, is_enumerated_content}`, `tests/s17_backup_round2.rs::a_default_backup_round_trips_recipients_and_legacy_entries`, `tests/s17_backup_optin.rs::probe_13_…`, `tests/s5_cli_gate.rs` |
| 2 | `--include-config` | n/a | adds the root `config.yaml` only when every secret-bearing leaf is a `symvault://` reference; otherwise `config_has_secrets` (exit 1) names the keys and points at `config migrate-secrets`. A document the classifier cannot parse is refused too | a config that cannot be proven clean must not be archived. The check is a **content** check, so it runs after the one `backup_secrets` approval and before the first archive byte: reading the config before the grant would be exactly the pre-approval secret read review S17-I1 rejected | `backup_commands::config_secret_keys`, `tests/s17_backup_optin.rs::include_config_refuses_…`, `tests/s17_review_fixes.rs::an_opt_in_backup_asks_the_gate_before_it_reads_the_config` |
| 3 | `--include-secrets` | n/a | implies `--include-config` and additionally admits plaintext secret values and the `mcp-token*` stores; the warning names keys and files, never a value | the only path to a secret-bearing archive is an explicit one; the warning is the human-readable half of the same decision | `backup_commands::{BackupOptions, BackupReport::warnings}` |
| 4 | `backup_secrets` approval | n/a | one `FileSubjectApproval` with `GateOperation::BackupSecrets` binds the planned member **set** — each member's name plus its stat record (length, mode, mtime-ns, device, inode) as a manifest statement, naming each member on the sheet — and nothing else. No member byte is read before the grant; after it, each member is read once and the archive is written from that snapshot (row 10). A default backup binds nothing and asks nothing; a gate-off vault answers without a sheet | §5.1 lists `backup_secrets` as a gated operation; the archive *is* the release, so the fail-closed `released` row is appended after the snapshot is verified and before the first archive byte | `main.rs::{VaultBackupApproval, run_backup}`, `backup_commands::{plan, snapshot}`, `tests/s17_backup_approval_order.rs`, `tests/s17_review_fixes.rs::an_opt_in_backup_asks_the_gate_before_it_reads_the_config` |
| 5 | archive manifest | none | an opt-in archive writes `<archive>.manifest.json` (0600) with `schema_version`, the archive name, the classes (`vault`, `config`, `agent-tokens`) and every member path. A default archive writes no manifest, so its observable side effects stay Go's | §5.9.1 requires the extra members to be named in the manifest; keeping the default manifest-free keeps the Go surface byte-identical | `backup_writer::{manifest_path, write_manifest, backup_with}` |
| 6 | `restore` without `config.yaml` | refuses (`missing required file: config.yaml`) | writes a minimal `config.yaml` with no `security` block (⇒ `required` on macOS) and keeps any existing target config | design §5.9.1; a default archive cannot carry a config, so the old requirement would make every default backup unrestorable | `backup_commands::restore_members`, `tests/s17_backup_optin.rs::probe_13_…` |
| 7 | `restore` of an archived config/token store | writes every member | writes them only with `--with-config` / `--with-secrets` and reports each skipped member on stderr | "restore must never silently overwrite local config/tokens" (D11). Silence was the defect: the first WIP revision skipped the members but reported nothing on the default path, which is why the restore always returns the skipped list | `backup_commands::{RestoreOptions, restore_backup, restore_warnings}`, `tests/s17_backup_optin.rs::restore_keeps_…` |
| 10 | member snapshot rule | n/a (Go re-reads each path while writing) | `plan` reads **no** content; the approval binds the stat record; `snapshot` reads each member exactly once, re-checks the stat record before and after the read, and the writer archives those bytes, re-checking the stat record at write time. Any drift is `config_changed` with no archive and no manifest; a member missing from the write walk aborts too | the archive must carry the bytes that were verified, not whatever the path holds when the writer gets there — the TOCTOU review S17-I2 named. A file that changes under the sheet is a refusal, never a silent substitution | `backup_commands::{plan, snapshot, execute}`, `backup_writer::{MemberSnapshot, MemberStat, backup_with_snapshot}`, `tests/s17_backup_approval_order.rs`, `tests/s17_review_fixes.rs::a_member_mutated_after_the_approval_aborts_the_backup` |
| 11 | `restore` member policy | writes every archived member | **allow-list**: `identity.age`, `manifest.age`, the `entries`/`versions`/`templates` subtrees and the store-enumerated content (`recipients.txt`, legacy `*.age` entries, review S17-F2) — the default archive's own rule, read from the same functions — plus exactly the root `config.yaml` and root `mcp-token*` stores a switch asks for. Every member is classified before the first write: **write** (allowed), **skip** (opt-in class whose switch is off, reported on stderr) or **reject** (denied state or not vault content) | a restore that writes only what a backup can produce cannot plant control state. `gitpolicy::deny_class_any_component` runs first, so a nested `entries/config.yaml`, `.config-secret-migration.json`, `config.yaml.pre-migration`, `.hk-migration.json`, `.reencrypt.journal`, `.rotation.*`, `.runtime-access.*`, `.quotas.json`, `.oauth-pending/`, `.quarantine/`, `.symvault/`, `.symvault-migrated`, `.migrated`, `.git/` and an unknown root file are refused. The report format is fixed (see below) | `backup_commands::{RestoreOptions::decision, restore_backup, refusal_report}`, `archive::scan`, `tests/s17_restore_allowlist.rs`, `tests/s17_review_fixes.rs::a_crafted_state_member_never_reaches_the_vault` |
| 12 | whole-archive validation | a bad member fails while extraction is already running | `archive::scan` walks every header first: gzip framing, entry limit, `cleanBackupMemberName` (traversal, absolute, backslash), entry type (symlink/hardlink/device/fifo refused), both size caps, negative mode and **duplicate cleaned paths**. Only then does extraction start; a rejected archive leaves the target byte-identical | a security decision cannot depend on member order, and a duplicate used to mean "last one wins". The pre-pass is read-only, so validation never half-applies | `archive::{scan, ScannedMember}`, `tests/s17_restore_allowlist.rs` (duplicate, traversal and entry-type cases) |
| 13 | deny-list before the default allow-list | n/a (no archive policy) | `BackupMembers::is_member`/`descends` apply `gitpolicy::deny_class_any_component` to the whole path first and only then the default allow-list; a denied directory is pruned, not walked. `BackupMembers::everything()` (the internal data-safety rollback copy) keeps every file | the old first-component rule let `entries/config.yaml`, `templates/api.token`, `entries/*.conflict-*.age` and `versions/.config-secret-migration.json` into a default archive — a confidentiality defect, not a naming preference. The opt-in classes are checked before the deny-list because they *are* deny-listed by design, and they remain limited to the root | `backup_writer::{BackupMembers, is_member, descends}`, `gitpolicy::deny_class_any_component`, `crates/symvault-sync/tests/backup_members_policy.rs`, `tests/s17_review_fixes.rs::the_default_archive_omits_nested_denied_files` |
| 8 | switches in `--help` | Go has no switches | `--include-config`, `--include-secrets`, `--with-config`, `--with-secrets` are hidden from `--help`, which stays byte-identical; they are documented in `docs/troubleshooting.md` (and §6.1 of the design names them) | the command tree, `cli_help*.json` and `docs/man/symvault-backup.1` are frozen oracle fixtures; a visible flag would re-record them for a V1 gap that is documentation, not surface | `main.rs` (`Command::Backup`/`Restore`), `make cli-help-differential` |
| 9 | token class breadth | `mcp-token`, `mcp-token.*` | `mcp-token*` at the root: the deny-list and the opt-in class now share one prefix rule, so `mcp-token-work` cannot be a member, be staged or be pushed. `DEFAULT_GITIGNORE` is **not** changed — its hash is a frozen contract — the deny rule is the operative one | design §5.9.1 spells `mcp-token*`; a narrower port would leave a name that both the archive and the scan miss | `gitpolicy::{deny_class, is_agent_token_store}`, `crates/symvault-sync/tests/contracts.rs` (unchanged hash) |

| 14 | closed opt-in member set | n/a (Go re-reads the tree while writing) | the writer archives an opt-in member **only** from the snapshot the approval bound. An opt-in path present at write time without a snapshot entry — a `config.yaml` that appeared, a new `mcp-token*`, or anything created after an empty plan — aborts the backup with `member <path> (<class>) appeared after the approval`, before the file is opened; a switched backup removes the partial archive and manifest. A metadata failure other than not-found is an error, never "no member". Directories of an opt-in class carry no content and are still archived as headers | round 1 fell through to `fs::File::open` for any unplanned opt-in path, so a config created in the plan→write window was archived in plaintext with no approval and no `config_secret_keys` check. The approval must cover a **closed** set: unplanned means unapproved, and unapproved means never read (review S17-F1) | `backup_writer::{BackupMembers::opt_in_class, Walk::append}`, `backup_commands::{plan, execute}`, `tests/s17_backup_round2.rs::a_config_that_appears_after_an_empty_plan_aborts_the_backup`, `…::a_token_that_appears_after_the_approval_aborts_without_being_read` |
| 15 | immutable restore source | Go opens the archive once and streams it | `restore_backup` copies the archive once into an anonymous, unlinked temporary file, verifies the copy's SHA-256 against a second pass, and runs both the whole-archive validation and the extraction against that capture (`archive::{ArchiveSpool, scan_file, restore_skipping_file}`). The source path is not read again after the policy pass | validation and extraction used two opens of a path a writer could replace in between: the policy pass saw an allowed archive, the extractor a denied one. A single private capture with a verified digest closes that window and keeps the Go error text (the display path is the caller's) (review S17-F4) | `archive::ArchiveSpool`, `backup_commands::restore_backup`, `tests/s17_backup_round2.rs::an_archive_swapped_after_validation_cannot_plant_content`, `…::the_capture_is_bound_to_the_bytes_it_read` |
| 16 | refused-restore replay assertions | n/a (no policy) | the frozen replay snapshots the destination of **every** restore step before it runs and compares it byte for byte afterwards whenever the restore refused or failed; the only steps skipped after such a step are those that name a path inside the failed destination, and the skip count is asserted non-zero. The comparison ignores the documented pre-restore artifacts (`.symvault-rust`, `.lock`, `.git/info`, `.git/info/exclude`) and nothing else | round 1 set a case-wide `cascaded` flag that silenced every later step, including independent non-restore ones, and its `untouched` filter removed the destination from the tree diff without ever comparing it — the all-or-nothing claim was asserted, not measured. The guard's mutation control writes one canary into a refused destination and must fail the replay (review S17-F3) | `tests/export_backup_restore_contract.rs::{replay::destination_drift, the_destination_guard_is_a_mutation_control, export_backup_restore_match_frozen_go_oracle}` |

## Restore refusal report

A refused archive is reported once, by name, with the class that refused it, and
the command exits 1. The format is fixed so tests and the release note can quote
it (`backup_commands::refusal_report`):

```
restore failed: refused archive: 3 member(s) are not vault content or are denied state
  - .config-secret-migration.json: denied state (migration-journal)
  - config.yaml.pre-migration: denied state (config-pre-migration)
  - evil.sh: not vault content
No file was written.
```

Rules the format keeps:

- one line per refused member, `  - <path>: <reason>`, in archive order;
- the reason is either `denied state (<class>)` with the `gitpolicy::DenyClass`
  name, or `not vault content` for a member outside the allow-list;
- no value, length or digest of any member appears in the report;
- the trailing line states that nothing was written, and it is true: the policy
  check runs on the `archive::scan` pre-pass, before the extractor opens the
  first target file.

An *opt-in* member whose switch is off is not a refusal: it is skipped and
reported by the existing `Warning: the archive carries …` lines, so an archive
produced by `backup --include-secrets` still restores its vault content.

## Harness and fixture decisions

- **Recorded restore corpora replay under the Go policy.** `restore-errors.json`,
  the two gzip corpora and `restore_gzip_*` call the module API directly, so they
  pass `RestoreOptions { with_config: true, with_secrets: true }`: the policy that
  reproduces the recorded tree byte for byte. No recording was edited or re-sealed.
  The narrowed default is covered by `s17_backup_optin.rs`.
- **The CLI replay keeps the recorded argv and projects two warning lines.**
  `export_backup_restore_contract.rs` still runs `restore <archive>` exactly as
  recorded; the harness removes the two §5.9.1 `Warning: the archive carries …`
  lines from the observed stderr before comparing them, by fixed prefix, and
  nothing else. A line that named a value could not match those prefixes and
  would still fail the case. Its existing `is_restored_config` /
  `is_restored_deny_listed` tree projections (S5) already cover the missing
  members.
- **The replay asserts the allow-list refusal where the recording restored a Go
  archive.** A Go-era archive carries `.git/`, `.lock`, `.symvault-migrated`,
  `*.token` or a migration journal, so the S17 restore refuses it as a whole.
  The harness derives that expectation from the fixture archive itself —
  `archive::scan` plus `RestoreOptions::decision` on the step's own switches —
  and then asserts the contract instead of the recording: exit 1, a `restore
  failed: refused archive:` report naming **every** refused member, and the
  trailing `No file was written.`. Where `scan` itself fails (a truncated
  member, a duplicate name), the scan's own error is asserted instead.
- **A refused or failed restore must leave its destination byte-identical, and
  the replay measures it.** The destination of every restore step is captured
  before the step (`Sandbox::bytes_of`: kinds and content digests, read-only)
  and compared after it whenever the restore refused or failed; the comparison
  ignores the documented pre-restore artifacts (`.symvault-rust`, `.lock`,
  `.git/info`, `.git/info/exclude`) and nothing else. Round 1 removed the
  destination from the tree diff instead, which cannot tell "untouched" from
  "written and ignored" (review S17-F3).
- **Only steps that read the failed destination are skipped, and the skips are
  counted.** A later step whose vault, archive or `--vault`/`SYMVAULT_VAULT`
  path lies inside a destination a refused restore targeted cannot match the
  recording and is skipped (`DEPENDENT_SKIPS`); every other step keeps its full
  exit/stdout/stderr comparison. The run asserts both `REFUSED_DESTINATIONS`
  and `DEPENDENT_SKIPS` are non-zero, so neither guard can become a no-op.
- This is a projection derived from the frozen corpus, not an edit of it: no
  recording, oracle pin or fixture seal changed.
- **No fixture was re-sealed.** `scripts/rust-port/fixtures_verify.py` passes
  unchanged.
- **Gate-off fixtures.** Opt-in backup cases need a vault whose own config says
  `security.value_approval: off` (design §8.1); a `required` vault in a `CI=1`
  process has no usable method by construction, which is what the negative case
  proves.

## Consequences

- An archive no longer restores a complete environment: the config (and the agent
  tokens) of the source vault travel only when asked for. A restore into a fresh
  directory therefore starts at `value_approval: required` on macOS unless
  `--with-config` is given — the fail-closed default, not an omission.
- **A pre-S17 (Go-era) archive is refused as a whole, but its content members
  are no longer the reason.** Round 1 also refused `recipients.txt` and every
  entry outside `entries`/`versions`/`templates`; both are vault content and are
  now admitted on backup and restore (review S17-F2). The refusal that remains
  is the deny-list: a Go archive carries `.git/`, `.lock`, `.symvault-migrated`,
  `*.log`, `.search-index`, `.config-secret-migration.json` or
  `config.yaml.pre-migration`, i.e. control state that steers later commands.
  Restore is all-or-nothing, so **one** such member refuses the whole archive
  with the report and writes nothing — a Go archive whose only members are
  content now restores. There is deliberately **no** `--skip-state` switch: a
  filter that silently drops "just the state" would re-open exactly the surface
  review S17-C1 closed, and the honest migration path is the Go binary or a
  fresh `init` plus `import`. A sanitizer that rewrites an old archive outside
  the vault would be a separate reviewed decision. `cli_differential`'s round
  trip consequently backs the vault up with the Rust writer.
- `backup` acquires a system sheet on a gate-required vault when an opt-in switch
  is used, and costs nothing otherwise. Scripts that only need the encrypted
  content are unaffected.
- The pre-mutation data-safety copy keeps `BackupMembers::everything()`: a
  rollback must restore the config it replaced. It is an internal, ephemeral copy
  outside the `backup` command and is not described as a backup archive.
- `doctor`, `status` and the release note gain no rows here; the release-note
  sentence is S11b's (§5.11) and already states that backups no longer include
  `config.yaml` or MCP tokens unless asked.
