# ADR 0043: V1 slice S15 — sync and Git policy (allow-list staging, credential-path deny-list, quarantine, pre-push scan)

Status: **Proposed** 2026-11-24. V1 slice S15 of design r9: `design.md` §5.9.1
and §10.1 row S15, plus the S15-owned rows of `design-addendum-r9.1.md`
(A1/**(g)**, A2/**(a)**, A4/**(e)**, A8 doctor line) and the S0 evidence
`v1/s0-evidence.md` (S0-1a, S0-1c, S0-1d, S0-3b, S0-7, S0-8). Records the
divergence rows for ADR-A (design §8.3) that slice S15 introduces. No product
decision changes and no contract row status moves.

## Context

Before this slice every product-initiated commit staged with
`git add --all -- <paths>` and, for a rotation or a device join, with `--paths`
defaulting to `.` — the whole vault. S0-1d recorded the consequence: a
`auth rotate-passphrase` run committed `config.yaml` (a plaintext
secret-bearing document), `config.conflict-unknown.yaml`, `.lock`,
`.symvault/device-sessions.json` and `.symvault-migrated` next to the entries it
was meant to record. S0-1c recorded the other half: `git push` published those
paths without a scan, and S0-7 recorded that a remote URL with a password in its
userinfo was accepted and used silently.

Nothing in the port is a superset of the Go behaviour here: the Go oracle walks
the vault, so every divergence below is a deliberate tightening required by
§5.9.1 and by the addendum decisions, and each one is visible in a test rather
than in a release note alone.

## Decision

| # | Row | Go behaviour | Rust behaviour | Why safe | Evidence |
|---|---|---|---|---|---|
| 1 | Staging is by allow-list (addendum A2/**(a)**) | rotation and device auto-commit pass empty `affected_paths`, so `git add --all -- .` stages the whole vault | `GitRepository::commit` stages only allow-listed paths: `identity.age`, `manifest.age`, `entries/**`, `versions/**`, `templates/**`, `.gitignore` and a legacy vault's bare `*.age` entry **at any depth** — that layout stores an entry path verbatim plus `.age`, so `legacy/banking.age` is the legacy form of the entry `legacy/banking` (review S15-M1). With no caller paths the candidate set is `git status` **plus** `git ls-files --others --ignored --exclude-standard` (ignored content such as `identity.age` never appears in status), and the add is `git add -A -f -- <explicit paths>` — `-f` applies to computed paths, never to a `.` pathspec | a rotation can no longer publish configuration, a conflict copy or runtime state; the bare `*.age` member keeps a pre-v4 vault's entries committed (`Store::entry_candidates` reads both layouts). The member is ciphertext only — the deny-list runs first, so a plaintext `legacy/notes.txt` is still refused | `crates/symvault-sync/src/git.rs` (`commit`, `stageable_paths`), `crates/symvault-sync/src/gitpolicy.rs`, `tests/git_policy.rs` (`rotation_commit_carries_only_the_allow_list`), `crates/symvault-cli/tests/sync_git_policy.rs` (`rotation_commits_only_the_allow_list`) |
| 2 | One credential-path deny-list (addendum A1/**(g)**, A3) | `config.yaml` was neither ignored nor tracked in a fresh vault; `.rotate`/`.lock`/`.symvault/` were not ignored at all | `gitpolicy::deny_class` is the single rule: `config.yaml`, `config.yaml.pre-migration`, `mcp-token*`, `mcp-tokens.json`, `mcp-tokens/**`, `*.token`, `.runtime-access.*`, `.runtime-port`, `.hk-migration.json`, `.config-secret-migration.json`, `.rotation.*`, `.oauth-pending/`, `identity.age.prev`, `identity.age.new`, `*.new`, `*.conflict-*`, `.quarantine/`, `.symvault/`, `.symvault-migrated`, `*.bak`, `.lock`, logs, `.git/`. `DEFAULT_GITIGNORE` carries the same names; `create_gitignore` merges them into an existing file | the dotted `.rotation.*` and `.runtime-access.*` prefixes match by base name as well as at the root, so `sub/.runtime-access.json` is runtime state and not an allow-listed entry (review S15-M4); staging, the pre-push scan, `doctor` and the backup allow-list read one predicate, so the lists cannot drift. The ignore file is defence in depth, never the only control | `crates/symvault-sync/src/gitpolicy.rs`, `git.rs` (`DEFAULT_GITIGNORE`, `create_gitignore`), `tests/git_policy.rs`, `gitpolicy::tests::every_gitignore_deny_line_is_classified_as_denied` |
| 3 | Conflict copies live in `.quarantine/` (addendum A4/**(e)**) | a preserved local copy is written as `<path>.conflict-<device>.<ext>` in the vault tree and is therefore one `git add --all`, one backup and one rotation commit away from publication | `conflict_copy_path` returns `.quarantine/<path>.conflict-<device>.<ext>`; the directory is created `0700` and the copies are `0600`. Quarantined copies are outside the commit allow-list, outside the backup members, and invisible to `git status` | the copy exists for recovery only; keeping it out of the tree removes the leak path without changing what a pull preserves. `doctor` reports `conflict_copies: <n> (.quarantine/)` | `git.rs` (`conflict_copy_path`, `write_conflict_copy`), `crates/symvault-cli/src/sync_commands.rs` (`conflict_files`), `crates/symvault-cli/src/doctor_commands.rs` (`walk_conflicts`, `check_conflict_copies`), `tests/git_policy.rs` (`a_diverged_config_is_quarantined_and_never_backed_up`) |
| 4 | Pre-push scan, fail closed (S0-1c, A8) | no scan: a committed `config.yaml` or `mcp-tokens.json` was pushed silently | `pre_push_refusal` refuses a remote URL whose userinfo carries a password (host only), a deny-list path in the index, and a deny-list path in an outgoing commit (upstream range, else the remote-tracking range, else the whole history — a first push of a legacy vault is the case the scan exists for). A `config.yaml` without a plaintext value is not a hit: `symvault://` is not a secret | the push does not happen and the message names the path, the short commit and the key, never a value. `sync --push` keeps Go's exit contract (0) and prints the refusal as `Warning:` on stderr | `git.rs` (`pre_push_refusal`, `outgoing_denied_paths`, `history_denied_paths`), `sync_commands::sync`, `tests/git_policy.rs` (`the_pre_push_scan_refuses_userinfo_staged_and_outgoing_paths`), `tests/sync_git_policy.rs` (`sync_push_reports_the_refusal_and_publishes_nothing`) |
| 5 | A pull of a secret-bearing change is refused before materialisation (S0-3, §5.9.1) | a diverged tracked `config.yaml` produced a conflict copy in the tree; a fresh pull of a secret-bearing config could write it into the worktree | `pull` and `force_pull` fetch first and scan the incoming change set, **including on an unborn HEAD** (a fresh `symvault init` never commits; the whole remote tree is then incoming, so the scan reads `ls-tree -r <remote_branch>` instead of a `HEAD...` diff — review S15-I1). A secret-bearing `config.yaml`, a `config.yaml.pre-migration`, a token store, an identity variant or a conflict copy is **refused** — nothing is written and the local file stays byte-identical. Other deny-list paths (a journal, a lock, a reference-only config) are ignored, not refused | the design says such changes are "quarantined"; refusing keeps strictly more of the remote content out of the tree, and the local secret is never overwritten. Recorded as a wording deviation, not an intent deviation | `git.rs` (`incoming_refusal`, `config_at_is_secret`, `pull`, `force_pull`), `tests/git_policy.rs` (`a_pull_of_a_secret_bearing_config_is_refused`, `a_pull_onto_an_unborn_head_scans_the_remote_tree`, `a_force_pull_onto_an_unborn_head_refuses_the_secret_config`, `a_force_pull_onto_an_unborn_head_quarantines_the_local_config`) |
| 6 | `symvault sync migrate-config` is a **hidden** subcommand (addendum A1) | the Go command tree has no such command | `Command::Sync` gains an optional `SyncCommand::MigrateConfig` marked `hide = true`, so `sync --help`, the root help and the generated completions keep their recorded Go bytes. The run untracks every deny-list path in one commit (`git rm --cached --force`, working files kept) and prints the untracked paths plus, when history still carries them, the rotation warning | the design names `symvault sync migrate-config` as an explicit migration; hiding it from help is the only way to keep the frozen help/completion contracts byte-identical without inventing a Go-era command | `crates/symvault-cli/src/main.rs` (`SyncCommand`), `crates/symvault-cli/src/sync_commands.rs` (`migrate_config`), `git.rs` (`migrate_config`), `tests/git_policy.rs`, `tests/sync_git_policy.rs` (`sync_migrate_config_untracks_a_legacy_config`) |
| 7 | The migration commits the index, and refuses an unrelated staged change | n/a | `git commit -- <path>` cannot record an index-only deletion while the file stays on disk (`git` would commit the worktree version and reports "nothing added to commit"), so `migrate_config` checks that the index holds nothing outside the deny-list paths and then commits the index | the refusal keeps the untracking commit one change instead of smuggling a user's staged work into it. Fail closed | `git.rs` (`migrate_config`, `staged_paths`), `tests/git_policy.rs` |
| 8 | `commit` refuses a pre-staged deny-list path | n/a (Go staged everything anyway) | `git commit` records the whole index, so `commit` returns `GitError::DataSafety` naming the staged deny-list path instead of publishing it | a user's `git add config.yaml` cannot ride into a rotation commit; the message says how to unstage | `git.rs` (`staged_denied_path`), `tests/git_policy.rs` (`commit_refuses_a_preexisting_staged_deny_list_path`) |
| 9 | Doctor exposure rows are conditional (A1, A4, A8, S0-8) | `doctor` had no history, conflict-copy, tracked-config or remote-userinfo row | four checks — `git.conflict_copies`, `git.remote.userinfo`, `git.tracked_config`, `git.history.denylist` — are marked `omit_when_ok`, so a clean vault prints none of them and the frozen `doctor` recordings stay byte-identical. Lines: `conflict_copies: <n> (.quarantine/)`, `git_remote_userinfo: present (FAIL)` (a FAIL row, exit 1 per addendum A9), `config_tracked: <paths> tracked (legacy)` with the `sync migrate-config` hint, `history: <n> path(s) in <m> commit(s) — rotate the exposed values` with up to three `path @ sha (key)` entries | the rows report an exposure; printing "none" for four rows on every clean vault would be noise and would re-seal the recordings for no information gain. History is a WARN because the remediation is an operator rotation, while the push refusal is the hard block | `doctor_commands.rs` (`DoctorResult::omit_when_ok`, `check_conflict_copies`, `check_git_remote_userinfo`, `check_git_tracked_config`, `check_git_history_denylist`), `tests/sync_git_policy.rs` (`doctor_reports_the_four_exposure_rows`) |
| 10 | `pull` performs a `git fetch` before the merge | one `git pull` | `git fetch <remote>` (or the caller's fetch in `force_pull`), the incoming scan — run whenever the remote has the branch, with no dependence on a local HEAD — then the unchanged `git pull --no-edit --no-rebase` / `git reset --hard` | error classification is unchanged because a transport failure now surfaces from `fetch` with the same markers (`is_offline_transport_error`, `contains_auth_marker`), which the sync replay exercises. Cost: one extra network round trip per pull | `git.rs` (`pull`), `crates/symvault-cli/tests/sync_differential.rs` |
| 11 | A force pull preserves the local `config.yaml` before it resets | the Go `sync --force` hard-reset the worktree; a documented "force" was understood to discard local state | a force pull whose incoming tree carries `config.yaml` snapshots the local document to `.quarantine/config.conflict-<device>.yaml` (0600) before the reset, exactly as it already does for a modified tracked entry; an identical document is skipped, and an existing divergent copy is reported instead of replaced | `config.yaml` is never committed by a Rust vault, so no index entry can describe it and the tracked-change set of the force path never contains it — without this the reset silently replaced the vault's own configuration (review S15-I1). Keeping the copy in `.quarantine/` matches addendum A4: recovery only, outside the allow-list, the backup members and `git status` | `git.rs` (`force_pull`), `tests/git_policy.rs` (`a_force_pull_onto_an_unborn_head_quarantines_the_local_config`) |

## Re-sealed fixtures

The generated ignore file is part of every frozen vault tree, so extending
`DEFAULT_GITIGNORE` (row 2) changes the *bytes* of `.gitignore` wherever a
fixture records it. Nothing else about those fixtures changes: no recorded
stdout, stderr, exit code, argument list or file outside `.gitignore` was
edited, and the secret-bearing behaviour they assert is unchanged.

| # | Fixture(s) | Change |
|---|---|---|
| 1 | `testdata/port/sync/sync.json`, `testdata/port/sync/portable.json` | `GIT-001-local.expected.gitignore_sha256` `2b50a708…c824e` → `d334418b…5b048` (the S15 constant) |
| 2 | `testdata/port/cli-transcripts/` — `approval_pair`, `audit_rotate`, `auth`, `cli`, `cli_error_residuals`, `cli_mcp_agent_spelling`, `doctor`, `edit`, `mcp_payment_perplexity`, `mcp_set_auth_method`, `migrate_v4`, `remote`, `run`, `sync` differentials | the frozen `init` seed's `root/.gitignore` text |
| 3 | `testdata/port/cli/output-modes.json` (6), `error-taxonomy.json` (1), `setup-wizard/go-results.json` (8) | the recorded `.gitignore` text of the fixture vaults. `export-backup-restore.json` is **not** in this table: its recorded archive listing carries no `.gitignore`, so it is untouched (the README's note is the correct one — review S15-M3) |
| 4 | `testdata/port/cli-observations/zero_key_differential.json` (23 base64 vault bodies) | the same text inside the encoded fixture trees |
| 5 | `testdata/port/FROZEN.sha256` | 20 rewritten lines — one per path named in rows 1–4 (review S15-M3) |

Procedure (`docs/rust-port/go-oracle-archive.md`):

```bash
python3 -B scripts/rust-port/fixtures_verify.py --write \
  --generator-ref 4f9bd5790d5a35f5923e385b1ede1570880315e6
```

`--generator-ref` repeats the ref the manifest was frozen with: the default
`legacy/go-oracle` no longer recomputes two unrelated generator digests, so the
ratchet is kept instead of downgrading them (`--write` refuses the downgrade).
`testdata/port/FROZEN.oracle.json` is unchanged; `fixtures_verify.py` reports
`OK` afterwards.

Deliberately **not** re-sealed: the recorded Go `fs_delta` of
`sync_differential::force_sync_preserves_dirty_config_like_go`, which still
describes the Go run writing `config.conflict-<device>.yaml` into the tree. That
record is a statement about the Go binary, and the Rust side asserts the new
`.quarantine/` location in the same test.

## Consequences

- A vault commit now carries content and control files only. Two paths that a
  user may legitimately expect to travel — `config.yaml` and a runtime file —
  deliberately do not; §5.9.1's backup allow-list applies the same rule.
- The hidden migration subcommand is the only new CLI surface. `symvault sync`
  without a subcommand behaves exactly as recorded, including the
  `Warning:` line that now accompanies a refused push.
- `doctor` gains up to four rows on a vault that actually has something to
  report, and `git_remote_userinfo: present (FAIL)` makes such a vault exit 1
  (addendum A9 semantics).
- History is never rewritten. An exposed value stays exposed until it is
  rotated; `sync migrate-config` and `doctor` only stop the bleeding and name
  the exposure by commit, path and key.
- Test-only adjustments: `crates/symvault-sync/tests/contracts.rs` uses
  `entries/secret.age` (allow-listed) instead of a root-level `secret.age`, and
  the two conflict-copy assertions moved to `.quarantine/`.
