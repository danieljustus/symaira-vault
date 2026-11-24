# ADR 0046: V1 slice S17 — backup opt-in classes, the archive manifest and restore-without-config

Status: **Accepted** 2026-11-24. V1 slice S17 of design r9 (`design.md` §5.9.1,
§8.2 item 13, §10.1 row S17; addendum r9.1 A3/A4) plus the coordinator decision
D11. Records the divergence rows for ADR-A (design §8.3) that slice S17
introduces. No product decision changes; §5.9.1 is implemented as written.
(Number 0045 stays reserved for the next slice.)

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
| 1 | `backup` member set | walks the vault; `config.yaml`, `mcp-tokens.json`, `.symvault/`, `.git/` and conflict copies are members | allow-list (`identity.age`, `manifest.age`, `entries/**`, `versions/**`, `templates/**`); everything else is structurally excluded, not filtered by name | an archive is not a second copy of the secrets the gate exists to protect (D11, §3.4) | `backup_writer::{BackupMembers, is_default_backup_member}`, `tests/s17_backup_optin.rs::probe_13_…`, `tests/s5_cli_gate.rs` |
| 2 | `--include-config` | n/a | adds the root `config.yaml` only when every secret-bearing leaf is a `symvault://` reference; otherwise `config_has_secrets` (exit 1) names the keys and points at `config migrate-secrets`. A document the classifier cannot parse is refused too | a config that cannot be proven clean must not be archived. The check is a **content** check, so it runs after the one `backup_secrets` approval and before the first archive byte: reading the config before the grant would be exactly the pre-approval secret read review S17-I1 rejected | `backup_commands::config_secret_keys`, `tests/s17_backup_optin.rs::include_config_refuses_…`, `tests/s17_review_fixes.rs::an_opt_in_backup_asks_the_gate_before_it_reads_the_config` |
| 3 | `--include-secrets` | n/a | implies `--include-config` and additionally admits plaintext secret values and the `mcp-token*` stores; the warning names keys and files, never a value | the only path to a secret-bearing archive is an explicit one; the warning is the human-readable half of the same decision | `backup_commands::{BackupOptions, BackupReport::warnings}` |
| 4 | `backup_secrets` approval | n/a | one `FileSubjectApproval` with `GateOperation::BackupSecrets` binds the planned member **set** — each member's name plus its stat record (length, mode, mtime-ns, device, inode) as a manifest statement, naming each member on the sheet — and nothing else. No member byte is read before the grant; after it, each member is read once and the archive is written from that snapshot (row 10). A default backup binds nothing and asks nothing; a gate-off vault answers without a sheet | §5.1 lists `backup_secrets` as a gated operation; the archive *is* the release, so the fail-closed `released` row is appended after the snapshot is verified and before the first archive byte | `main.rs::{VaultBackupApproval, run_backup}`, `backup_commands::{plan, snapshot}`, `tests/s17_backup_approval_order.rs`, `tests/s17_review_fixes.rs::an_opt_in_backup_asks_the_gate_before_it_reads_the_config` |
| 5 | archive manifest | none | an opt-in archive writes `<archive>.manifest.json` (0600) with `schema_version`, the archive name, the classes (`vault`, `config`, `agent-tokens`) and every member path. A default archive writes no manifest, so its observable side effects stay Go's | §5.9.1 requires the extra members to be named in the manifest; keeping the default manifest-free keeps the Go surface byte-identical | `backup_writer::{manifest_path, write_manifest, backup_with}` |
| 6 | `restore` without `config.yaml` | refuses (`missing required file: config.yaml`) | writes a minimal `config.yaml` with no `security` block (⇒ `required` on macOS) and keeps any existing target config | design §5.9.1; a default archive cannot carry a config, so the old requirement would make every default backup unrestorable | `backup_commands::restore_members`, `tests/s17_backup_optin.rs::probe_13_…` |
| 7 | `restore` of an archived config/token store | writes every member | writes them only with `--with-config` / `--with-secrets` and reports each skipped member on stderr | "restore must never silently overwrite local config/tokens" (D11). Silence was the defect: the first WIP revision skipped the members but reported nothing on the default path, which is why the restore always returns the skipped list | `backup_commands::{RestoreOptions, restore_backup, restore_warnings}`, `tests/s17_backup_optin.rs::restore_keeps_…` |
| 10 | member snapshot rule | n/a (Go re-reads each path while writing) | `plan` reads **no** content; the approval binds the stat record; `snapshot` reads each member exactly once, re-checks the stat record before and after the read, and the writer archives those bytes, re-checking the stat record at write time. Any drift is `config_changed` with no archive and no manifest; a member missing from the write walk aborts too | the archive must carry the bytes that were verified, not whatever the path holds when the writer gets there — the TOCTOU review S17-I2 named. A file that changes under the sheet is a refusal, never a silent substitution | `backup_commands::{plan, snapshot, execute}`, `backup_writer::{MemberSnapshot, MemberStat, backup_with_snapshot}`, `tests/s17_backup_approval_order.rs`, `tests/s17_review_fixes.rs::a_member_mutated_after_the_approval_aborts_the_backup` |
| 11 | `restore` member policy | writes every archived member | **allow-list**: `identity.age`, `manifest.age` and the `entries`/`versions`/`templates` subtrees — the default archive's own rule — plus exactly the root `config.yaml` and root `mcp-token*` stores a switch asks for. Every member is classified before the first write: **write** (allowed), **skip** (opt-in class whose switch is off, reported on stderr) or **reject** (denied state or not vault content) | a restore that writes only what a backup can produce cannot plant control state. `gitpolicy::deny_class_any_component` runs first, so a nested `entries/config.yaml`, `.config-secret-migration.json`, `config.yaml.pre-migration`, `.hk-migration.json`, `.reencrypt.journal`, `.rotation.*`, `.runtime-access.*`, `.quotas.json`, `.oauth-pending/`, `.quarantine/`, `.symvault/`, `.symvault-migrated`, `.migrated`, `.git/` and an unknown root file are refused. The report format is fixed (see below) | `backup_commands::{RestoreOptions::decision, restore_backup, refusal_report}`, `archive::scan`, `tests/s17_restore_allowlist.rs`, `tests/s17_review_fixes.rs::a_crafted_state_member_never_reaches_the_vault` |
| 12 | whole-archive validation | a bad member fails while extraction is already running | `archive::scan` walks every header first: gzip framing, entry limit, `cleanBackupMemberName` (traversal, absolute, backslash), entry type (symlink/hardlink/device/fifo refused), both size caps, negative mode and **duplicate cleaned paths**. Only then does extraction start; a rejected archive leaves the target byte-identical | a security decision cannot depend on member order, and a duplicate used to mean "last one wins". The pre-pass is read-only, so validation never half-applies | `archive::{scan, ScannedMember}`, `tests/s17_restore_allowlist.rs` (duplicate, traversal and entry-type cases) |
| 13 | deny-list before the default allow-list | n/a (no archive policy) | `BackupMembers::is_member`/`descends` apply `gitpolicy::deny_class_any_component` to the whole path first and only then the default allow-list; a denied directory is pruned, not walked. `BackupMembers::everything()` (the internal data-safety rollback copy) keeps every file | the old first-component rule let `entries/config.yaml`, `templates/api.token`, `entries/*.conflict-*.age` and `versions/.config-secret-migration.json` into a default archive — a confidentiality defect, not a naming preference. The opt-in classes are checked before the deny-list because they *are* deny-listed by design, and they remain limited to the root | `backup_writer::{BackupMembers, is_member, descends}`, `gitpolicy::deny_class_any_component`, `crates/symvault-sync/tests/backup_members_policy.rs`, `tests/s17_review_fixes.rs::the_default_archive_omits_nested_denied_files` |
| 8 | switches in `--help` | Go has no switches | `--include-config`, `--include-secrets`, `--with-config`, `--with-secrets` are hidden from `--help`, which stays byte-identical; they are documented in `docs/troubleshooting.md` (and §6.1 of the design names them) | the command tree, `cli_help*.json` and `docs/man/symvault-backup.1` are frozen oracle fixtures; a visible flag would re-record them for a V1 gap that is documentation, not surface | `main.rs` (`Command::Backup`/`Restore`), `make cli-help-differential` |
| 9 | token class breadth | `mcp-token`, `mcp-token.*` | `mcp-token*` at the root: the deny-list and the opt-in class now share one prefix rule, so `mcp-token-work` cannot be a member, be staged or be pushed. `DEFAULT_GITIGNORE` is **not** changed — its hash is a frozen contract — the deny rule is the operative one | design §5.9.1 spells `mcp-token*`; a narrower port would leave a name that both the archive and the scan miss | `gitpolicy::{deny_class, is_agent_token_store}`, `crates/symvault-sync/tests/contracts.rs` (unchanged hash) |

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
  `*.token` or an entry path outside `entries/versions/templates`, so the S17
  restore refuses it. The harness derives that expectation from the fixture
  archive itself — `archive::scan` plus `RestoreOptions::decision` on the step's
  own switches — and then asserts the contract instead of the recording: exit 1,
  a `restore failed: refused archive:` report naming **every** refused member,
  the trailing `No file was written.`, and an untouched destination (the
  recorded restored tree and the `removed` list under that destination are not
  compared). Where `scan` itself fails (a truncated member, a duplicate name),
  the scan's own error is asserted instead. Steps after such a step are not
  compared: they run against a vault that was never restored. This is a
  projection derived from the frozen corpus, not an edit of it: no recording,
  oracle pin or fixture seal changed.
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
- **A pre-S17 (Go-era) archive is refused.** Such an archive carries `.git/`,
  `.lock`, `.symvault-migrated`, `*.log`, `.search-index`, `recipients.txt` and
  entry paths outside `entries`/`versions`/`templates`, i.e. members no current
  backup can produce and several that steer later commands. Restoring one with
  this build fails with the refusal report. The migration path is the Go binary
  (or a fresh `init` plus `import`), not a widened allow-list; a deliberate
  legacy-restore escape hatch would need its own reviewed decision, because it
  re-opens exactly the surface review S17-C1 closed. `cli_differential`'s round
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
