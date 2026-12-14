# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

> **Note — release series:** The releases `v1.0.0` through `v4.0.0` were
> published under the legacy **OpenPass** name. The current **Symaira Vault**
> series begins at `v0.1.0` and follows the `v0.x` line. Historical OpenPass
> releases remain in this changelog for reference only and are not part of the
> current Symaira Vault release target. See
> [docs/MIGRATION-RENAME.md](docs/MIGRATION-RENAME.md) for the rename context
> and [docs/commercial-boundary.md](docs/commercial-boundary.md) for the
> current release-line policy. (Added 2026-06-10, see #384.)

## [Unreleased]

## [v0.29.0] - 2026-12-14

### Added
- `symvault unlock --check --json` (also `--output json`) prints one
  machine-readable line describing the session:
  `{"unlocked":<bool>,"expires_in_s":<u64|null>,"idle_lock":"none","session":"helper"|"agent"|"legacy"}`.
  `expires_in_s` is the seconds left of the fixed eight-hour maximum, read from
  the hardened helper's `status` reply or the agent vault's `agent-session`
  window; the legacy cache reports `null` because it stores presence, not a
  remaining lifetime. `--check` still never prompts and never changes state,
  and text mode (the `Session active` line, the exit codes and the locked
  stderr) is unchanged. Every other `unlock` form keeps refusing `--json`
  (exit 9). Documented in `docs/scripting-contract.md`.

## [v0.28.0] - 2026-12-12

### Added
- Pairing a phone needs one command: `symvault device approval-pair
  --start-server` starts `symvault serve` in the background on the selected
  address when no server runs (log in `<vault>/logs/serve.log`), waits for it
  and prints the code to scan; a running server is reused, never restarted. The
  iPhone pairing screen shows that command with a Copy button, the `--host`
  hint for overlay addresses such as Tailscale, and the macOS app's Pair iPhone
  item as the alternative (#1739).
- `symvault export --format apple|chrome|firefox` writes CSV files with the
  exact headers of the matching import profile and TOTP seeds as `otpauth://`
  URIs, so a re-import keeps 2FA; `--format cxf` writes an unencrypted local
  Credential Exchange Format archive that the CXF importer reads back, imported
  passkeys included. Lossy fields are listed in `docs/migration.md` (#1741).
- Optional Hermes `browser_vault` login backend under
  `integrations/hermes/symvault-login-backend/`: an agent can fill a stored
  password and the TOTP step of a website login through `symvault access`
  without any value entering its context. Default off, never prompts, reads
  only from an agent vault without a value gate (#1742).

### Fixed
- `symvault device approval-pair` now mints a pairing code when the server is
  bound to a LAN or overlay address: the server also listens on
  `127.0.0.1` with the same port, TLS certificate and state, so the loopback-only
  enrollment and OAuth approval routes are reachable from the Mac. Minting still
  requires a loopback peer plus the vault-ownership proof (#1740).
- `symvault mcp install` and `symvault serve install` install the launchd agent
  under `~/Library/LaunchAgents`, where launchd loads per-user agents, and move
  a plist left at the old `~/LaunchAgents` path; `status` shows the new path and
  flags a leftover legacy file. The plist writes its booleans as `<true/>`,
  because launchd on macOS 27 rejects `<true></true>` with `Load failed: 5:
  Input/output error` (#1738).
- iOS: the app opens again with a paired device identity stored behind Face ID
  or the passcode; the launch check counted the keychain's
  `errSecInteractionNotAllowed` answer as a failure and stopped before the
  unlock (#1737).

## [v0.27.2] - 2026-12-11

### Security
- Dependencies: `p521` moves to 0.14.1 for RUSTSEC-2026-0662 (ECDSA nonce reuse
  on long prehashes); crates.io yanked 0.14.0. Symaira Vault reaches `p521` only
  through `hpke` (via `age`) for key agreement and has no `ecdsa` crate in its
  lockfiles, so no vault key was exposed. The root and `fuzz/Cargo.lock`
  lockfiles carry the change.

## [v0.27.1] - 2026-12-10

### Changed
- Dependencies: `serde`, `serde_core` and `serde_derive` move to 1.0.230 and the
  Rust `symaira-core-version` pin to CoreKit `v0.31.2`. crates.io yanked 1.0.229
  on 2026-12-08 for an MSRV-metadata bug (no advisory, not a vulnerability), and
  CoreKit v0.31.2 is the release that pins the successor; the root and
  `fuzz/Cargo.lock` lockfiles carry the change.
- Dependencies: the vault store uses `walkdir` 3.1.0 (from 2.5.1); the root and
  `fuzz/Cargo.lock` lockfiles follow. The workspace test suite passes unchanged.
- The macOS and iOS apps build against CoreKit 0.31.2 (`client/Package.swift`
  and `client/project.yml`), the same release the Rust crates pin.
- The security gate (`make rust-security`, run by CI and the release workflow)
  now fails on yanked crates in `Cargo.lock` and `fuzz/Cargo.lock` instead of
  only warning, and also audits `third_party/argon2/Cargo.lock` (#1732).

### Fixed
- The standalone release evidence stores its build log with `<repo>` and
  `<target>` in place of absolute host paths, and `--verify` rejects a report
  that still contains one (#1726).

## [v0.27.0] - 2026-12-08

### Added
- Post-quantum vaults (ADR 0005, #1661): `symvault init`, `device join`,
  `device add --pair`, the setup wizard and the FFI `InitVault` create vaults
  with hybrid ML-KEM-768 + X25519 age recipients (`mlkem768x25519`,
  `age1pq1…`). `symvault migrate pq` re-encrypts an existing vault to the
  hybrid recipient set after a verified backup, keeps the previous key as
  `identity-legacy.age` for older ciphertexts and resumes after a crash from
  the stanza families on disk. `symvault doctor` reports a
  `Post-quantum readiness` warning while the vault or `recipients.txt` is
  X25519-only; sync and FFI accept hybrid keys and refuse mixed key families.
  Re-encryption does not remove old ciphertexts from Git history or backups;
  see `docs/migration-pq.md`.
- Approval devices work beyond the LAN (#1681): `docs/approval-devices.md`
  describes approving over an overlay network (`--bind`/`--host` with the
  overlay IP), LAN auto-detection skips the CGNAT range, and a launchd example
  keeps the approval server running. The macOS app pairs an iPhone from
  Vault ▸ Pair iPhone with the new `symvault device approval-pair --json`
  payload; the iOS app posts a generic local notification for pending requests
  and names the endpoint when the Mac is unreachable.
- The macOS app has an in-app update check (#1669): Settings ▸ Updates shows
  the installed version and the release status, can skip a version for this
  app, and installs a release in place after verifying its SHA-256 against the
  release's cosign-signed `symaira-vault_<version>_checksums.txt` and that
  manifest's keyless signature. Homebrew-managed copies are never replaced;
  they show `brew upgrade --cask danieljustus/tap/symvault`. The check is
  opt-in and Sparkle is not used. `release.yml` publishes the DMG the app
  expects as `symaira-vault_<version>_darwin_arm64.dmg` (same bytes as
  `Symaira-Vault-v<version>-macos.dmg`, whose name stays valid), appends the
  app asset to the existing checksums manifest and re-signs it with the
  release-workflow identity. The draft is published only after the GUI job's
  assets are in it: the wrapper job now waits for `gui-release` and refuses to
  flip the draft while the app asset, manifest, signature or certificate is
  missing. The macOS app build is stamped with the release version instead of
  the project's `1.0` placeholder.

### Changed
- Developer tooling: the hash-pinned pre-commit requirements
  (`scripts/dev-requirements.txt`) now resolve for Python 3.11 and later only.
  Every filelock release that fixes the open advisories requires Python 3.11,
  and 3.9 and 3.10 are past their end of life; `scripts/setup-dev.sh` falls
  back to Homebrew's pre-commit on an older interpreter. The editor workspace
  overrides minimatch to 11.0.11 instead of the affected 11.0.8. Neither
  touches the shipped `symvault` binary.
- `symvault mcp serve` (and `symvault serve`) runs on a hardened main vault
  again, without holding an identity: every tool call that needs one asks the
  signed helper `identity(vault)` once and drops the answer when the call
  returns, so nothing is cached between calls and a session that ended is never
  outlived (design r9 §4.2.2, D8). While no helper session is active the
  affected calls answer a `locked` tool result and never prompt, and the same
  process serves again after the next `symvault unlock` — no restart. Value
  tools keep their per-call approval (§5.1). The 0.26.0 exit-5 refusal is gone,
  and `--stdio --allow-locked` no longer changes a hardened main vault's server;
  every other vault keeps both behaviours unchanged (#1649).
- Build inputs no longer resolve from moving tags or unverified downloads:
  the container base images (`rust:*`, `alpine:*`, the local-gate `ubuntu:*`)
  are pinned by digest next to their tag, `ziglang` and the terminal
  validation tools install from hash-pinned requirements files, the editor
  plugins build with `npm ci` against the committed workspace lockfile and use
  the workspace-pinned `vsce`, and `setup-dev.sh` / the local-gate image fetch
  a pinned `rustup-init` whose sha256 is checked before it runs.
- CI: a macOS job that the self-hosted runner refuses before its first step
  (volume below its reserve) now reruns on a hosted image instead of failing
  `CI Success`; a job that started and failed still fails the run (#1722).
- Release tooling: `scripts/record_standalone_evidence.py` records the Rust
  standalone evidence CoreKit's consumer verifier reads for each release, and
  the Go rollback evidence is removed (#1676).
- The TLS listeners' hybrid `X25519MLKEM768` key exchange is pinned by a
  handshake test; a classical-only client still connects (#1661).

### Fixed
- `symvault run` no longer drops the last lines a child wrote when the machine
  is too loaded to schedule its output reader in time (#1720). After the child
  exits, a reader that shows no progress was cut off after the grace period
  even though its pipe still held output or was already at EOF. The pipe is now
  checked first; only an empty pipe that a live descendant keeps open is still
  cut off after the grace period.
- A value approval no longer fails with a spurious `approval_busy` while
  another thread starts a process (#1708). A child keeps a copy of every open
  descriptor between `fork` and `exec`, and with it the approval limiter's lock
  after this thread had already released it. The CLI and MCP limiters and the
  OAuth flow lock now retry a busy lock for up to 200 ms; a real holder, which
  keeps the lock across its prompt, is still `approval_busy`.
- A hardened main vault's `mcp serve` cannot reach an approval prompt while no
  helper session is active (#1649). The gated tools the server plans itself — a
  command over a vault reference, an `execute_api_request`, a payment, a
  Perplexity send and `approve_share` — answered a `locked` tool result but
  first asked for a value approval built from the entries they could not read;
  planning now stops on this call's recorded identity failure, before the gate,
  so the approver is never invoked. The `locked` answer is decided by that
  recorded failure instead of by searching the error text, so a path or a
  message can no longer impersonate it. Concurrent HTTP sessions of one agent
  keep their own per-call identity, so one call's end no longer drops another's.
- Sessions follow decision D8 everywhere: `symvault unlock` stores an
  eight-hour maximum with no idle lock instead of Go's 15-minute
  `sessionTimeout` window, so an idle session no longer disappears after
  fifteen minutes while `doctor` reports `idle_lock: none`. `unlock` now prints
  the same policy line as `doctor` (`session TTL: 8h0m0s, idle lock: none`), and
  `--ttl`/`sessionTimeout` are accepted for compatibility with one note that
  they no longer change the session (#1647).
- `<vault>/.hk-migration.json` is authenticated with the DP `gate-key`: its
  `vault_kind` and the rest of the record are covered by an HMAC, and a missing
  or invalid tag counts as no valid record. The CLI seals the record on every
  write it performs, so a record written before this change is re-sealed by the
  next authenticated write (bootstrap, `hardening migrate`, rotation, repair);
  until then a hand-edited file can no longer allow
  `config set security.value_approval off` on release macOS (#1637). An agent
  vault that has not completed the 0.26 cutover yet holds no DP `gate-key`, so
  its record stays unsealed and `off` is refused until `hardening migrate`
  finishes.
- `RotationEngine::with_fault_hook`, `MigrationEngine::with_fault`,
  `MigrationEngine::with_legacy_keychain` and `FakeLegacyKeychain` are compiled
  only with the non-default `hk-test-hooks` feature (renamed from
  `rotation-test-hooks`, which now covers the migration engine too); a release
  build that enables it fails to compile and the release symbol check rejects
  the seams. A release build installs the login-keychain adapter only through
  the typed `MigrationEngine::with_login_keychain`, so no shipped engine can be
  wired to an arbitrary legacy store (#1646, #1689). The migration fault- and
  legacy-store tests now declare `required-features`, and the HK gate HMAC
  rejects a supplied tag of any length other than 64 hex characters before
  decoding it.
- A rotation or `symvault lock` that cannot end a session no longer reports
  success: the helper `lock` failure is printed as a warning and recorded in the
  rotation output, `symvault lock` fails with `cannot end the helper session`
  instead of claiming the vault is locked, and `migrate-pq` warns when a cached
  CLI session could not be revoked (#1690). Successful runs keep their output
  byte for byte.
- Dropping a parsed `symvault_crypto::Identity` wipes the key material: age
  0.13 zeroizes its X25519 and post-quantum identity types on drop, the crate
  asserts that destructor still exists so an age or hpke upgrade cannot remove
  it silently, and `docs/threat-model.md` states the guarantee and its limits
  (#1692).

## [v0.26.2] - 2026-12-05

First published build of the 0.26 line. It contains everything listed under
v0.26.1 and v0.26.0 below; neither of those tags has a published release,
because both release runs failed before publishing.

### Fixed
- Release pipeline: the signed macOS wrapper job hands the Cargo target
  directory to the helper build, which links the `symvault-hk` staticlib. The
  v0.26.1 run stopped there before signing, so no wrapper was published. The
  shipped binaries are unchanged.

## [v0.26.1] - 2026-12-04

Release run failed in the macOS wrapper job before publishing (see v0.26.2).
It contains everything listed under v0.26.0 below (#1671).

### Fixed
- Release pipeline: shell completions and man pages are generated with a
  debug-profile build. Since 0.26.0 a release macOS binary outside the signed
  wrapper refuses every command, so the macOS release job could not run it to
  generate them. The shipped binaries are unchanged, and the completions are
  byte-identical to v0.25.0 (#1671).

## [v0.26.0] - 2026-12-02

Security release: macOS Keychain hardening with a signed helper, per-value
approval, agent vaults and the Homebrew cask. The signed-install acceptance
(HK5) passed on the notarised build; iOS device evidence (HK7) follows. See
[docs/migration-0.26.md](docs/migration-0.26.md) before upgrading.

### Known issues
- Cancelling the Touch ID sheet of `symvault unlock` reports
  `interaction_not_allowed` instead of `approval_denied`. The exit code (5) and
  the behaviour (one sheet, no retry, vault stays locked) are correct (#1655).
- When `Symaira Vault.app` lives on an external volume that mounts after login,
  macOS does not load the helper after a restart; `helper status` still says
  `enabled` and `unlock` fails with `Error: io`. Re-register with
  `symvault helper unregister --confirm` and `symvault helper register
  --confirm`. An install in /Applications is not affected (#1654).
- The MCP server refuses a hardened main vault (exit 5); only the read mode
  `--stdio --allow-locked` remains. Point agents at an agent vault such as
  `~/.symvault-agent`. Per-call identity for MCP is tracked in #1649 (#1648).
- An agent vault unlocks without passphrase and without Touch ID for the signed
  CLI running as the same user (8 hour session, design §4.5).

### Added
- macOS hardening is wired into the release path: a data-protection Keychain
  store and launchd helper with an eight-hour in-memory presence session, a
  gate-state MAC and counter, automatic migration, and passphrase rotation with
  a journal and crash recovery. A bare unsigned binary now refuses every
  command; the Homebrew cask replaces the formula. Signed-install and device
  verification remain open.
- FFI `init_vault` now refuses to overwrite an existing vault on **every**
  platform, including iOS, and refuses a symbolic link before `..` or a path
  that would leave the filesystem root. It records the caller's `vaultDir`
  spelling while using one resolved directory for the freshness check, the
  write lock and every vault-file write. Desktop and iOS callers must handle
  these refusal texts.
- A hidden `symvault hardening` group (`status`, `migrate`, `verify-presence`,
  `forget-passphrase`, `purge-legacy`) and `--vault-kind main|agent` are
  available; `auth rotate-passphrase` follows the R0–R9 journal on a complete
  macOS vault. The group stays out of frozen help, completion and man pages.
- Agent vaults use their own DP items and a sealed `off` state; the MCP HTTP
  server uses the DP gate key and refuses without it. `access migrate` copies
  one field at a time with an approval per field.
- The iOS vault now lists only field metadata and requires a fresh approval for
  each reveal, copy, or TOTP code. Revealed values are masked after 30 seconds
  and on leaving the active scene; copies are local-only and expire after 30
  seconds. Existing device identities upgrade in place, with no deletion until
  a replacement has been verified. Passcode-capable identity protection is an
  explicit, weaker option.
- A caller can persist a fresh, random `--recovery-token` before `access copy`,
  then run `access clipboard-clear --recovery-token TOKEN --json` if it loses
  the copy receipt. Recovery selects only that copy and still requires the
  concealed item, keyed digest and change-count proof. It works without unlock
  or approval and never falls back to the latest copy. The private ledger stores
  only the token's hash. `access status --json` advertises the protocol in
  `features` as `clipboard_recovery_token`, with schema version `1` unchanged.
- `symvault access status --json` reports a `capabilities` object —
  `{"fields","reveal","copy","totp","set","create"}`, one boolean per
  capability, all six always present — so the Desktop app (design §7.4 D1) can
  enable the value controls the installed binary really has instead of falling
  back to `get`. All six are now `true`, derived from the hidden group's
  command table, which also controls what the parser accepts. `schema_version`
  stays `1` (the field is additive). The text form gains the six
  `capabilities.<name>` rows.
- The hidden `symvault access` group gained the copy destination and the write
  surface. `access copy` releases one field under one approval and writes it to
  the concealed pasteboard **through this process** — the value never reaches
  stdout, stderr or the receipt — and `access totp --copy` does the same for one
  generated code. `access clipboard-clear [--copy-id]` verifies the complete
  concealed item, its keyed text digest, and the change count. A mismatch
  returns `clipboard_not_ours` without clearing. `NSPasteboard` has no atomic
  compare-and-clear; a write can still race the final count check and clear.
  Both markers are accepted before plaintext is sent. Each copy records a
  value-free ledger entry
  (`<vault>/.runtime-access.clipboard.json`, 0600) **before** the pasteboard
  write, keeps it under its own lock
  (`.runtime-access.clipboard.lock`) so a newer copy's record is never deleted by
  an older clearer, and starts a detached clearer that waits out the recorded
  `--ttl` (default 30 s, at most five minutes, and never longer than the TTL
  however the wall clock moves); a killed clearer is re-checked by
  `clipboard-clear --copy-id` and by the next copy. A copy refuses to publish
  unless its pending record is durable. If it may have published and guarded
  rollback fails, the pending record remains available for recovery. A clearer
  that cannot start is reported as `clearer: false`.
- CLI and wizard initialization and backup restore share the vault write lock,
  including for new directories; a restore refuses if initialization changed
  the target during archive validation. Git sync pull fetches before it takes
  the lock and scans and merges the fetched commit locally under it.
- `access set`, `access set --clear` and `access create` are the write side:
  compare-and-set on the `access fields` version token inside the vault write
  lock, a re-read verification under the same lock, and the receipt
  `{schema_version, ok, path, field, version, verified, field_count, req_id}`
  that tells the caller the write landed instead of asking them to compare a
  `***`-masked read. The token and the entry come from one ciphertext snapshot
  and every entry writer of the store now takes the same vault write lock, so a
  concurrent `symvault set`, edit, import or MCP write can neither be lost nor
  move the token out from under the compare. `--clear` refuses the type's own
  primary field (`required_field`) once the field exists — an absent field is
  `field_not_found`, and `custom` declares no required field — an empty stdin is
  never a clear, a typed create must carry its primary field while
  `--type totp_seed` is refused on this scalar-only surface, stdin is read
  through explicit ceilings (4096 bytes for `set`, 64 KiB for `create`) and the
  values are wiped, a create never overwrites (`entry_exists`, including a
  legacy-layout entry) and every write refuses the reserved `_config/` prefix in
  every spelling that reaches it on a case-insensitive volume (`_CONFIG/`,
  `_Config/`, backslashes, `./`). Writes need no approval: they release nothing,
  so no operation is invented for them. See
  [docs/adr/0048-slice-s9-s10-access-copy-and-write.md](docs/adr/0048-slice-s9-s10-access-copy-and-write.md).
- `Store::write_entry_with_recipients_locked` writes an entry for a caller that
  already holds `Store::with_write_lock` and updates the manifest through the
  unlocked path. The previous shape could not be used under the lock at all: the
  nested acquisition waited out the 30-second lock deadline and then dropped the
  entry's manifest record, which the new `access set`/`create` would have hit on
  every write. `Store::entry_snapshot` returns the version token and the entry
  from one ciphertext read, `Store::write_entry_at_locked` and
  `Store::write_new_entry_locked` are the locked counterparts of the two other
  entry writers, and every public entry mutation (write, delete) now takes the
  vault write lock itself, so an ordinary `symvault set` can no longer replace an
  entry between a compare-and-set's check and its publication.

### Fixed
- MCP value search discovers paths without decrypting entries, searches only
  approved in-scope entries, and refuses when the scope or bound ciphertext
  changes while approval is pending. This covers plain and pseudonymized vaults.
- Restored Git device pairing with encrypted invitation and response commits
  on dedicated refs, separate from the vault branch. The invitation binds the
  vault branch used for checkout and delivery. Join verifies its response on
  origin; accept verifies the re-encrypted entries before claiming delivery.
  Vault credentials are not inherited by Git subprocesses. Reissue older Git
  invitations on the updated issuer; manual file pairing is unaffected.
- `symvault access status` now reports the approval method the vault's value
  gate can use. It reports `none` when approval is off and no longer advertises
  `device_password` when the configured fallback forbids it.
- `symvault access` reports distinct exit-9 codes for a config-secret target
  collision (`config_secret_conflict`), journal drift (`config_migration_conflict`),
  and unavailable rollback (`config_secret_rollback_unavailable`). It suppresses
  the environment-passphrase warning so its stderr stays empty; other commands
  still warn as before. `symvault doctor` names colliding keys without showing
  values or writing migration files. A locked vault reports that the check was deferred.

### Security
- A hand-edited `security.value_approval` no longer disables the gate: an
  absent or invalid MAC resolves to `required`. The helper checks the sealed
  state but cannot verify approval provenance; a same-user agent can still
  request values during an unlocked session, one OS prompt each.
- Release hygiene captures all symbols with `nm -j`, refuses empty captures and
  requires a positive control in the same capture. `NoPrompt` is documented as
  the fail-closed default prompt, not a forbidden seam. Gates 12–14 are
  repository make targets plus a macOS-only main/schedule workflow.
- The approval sheet names a caller "Symaira (verified)" only for a
  Developer ID signed build of team M4744F3TAA with bundle identifier
  `com.symaira`. Older builds signed as `com.symaira.desktop` are now shown as
  not authenticated. Apple Development builds of the same team, which the
  previous requirement also accepted, are now shown as not authenticated.
- Linux `passphrase_tty` value approval now verifies each typed answer by
  decrypting the selected vault's identity and matching its public key to the
  active identity used for release. An empty or incorrect answer or mismatched
  identity denies the request (`approval_denied`, exit 5), counts toward the
  limiter, and releases no value.
- CLI and TUI value reads now decrypt only the ciphertext approved for the
  operation. Changing or removing an approved entry before its read returns
  `entry_changed` without releasing values or writing the export destination.
  TUI tag filtering and type sorting are no longer available; updated sorting
  uses only structural timestamps. Device join responses use a digest locator
  instead of repeating the pairing token. For mixed versions, update the
  accepting device first. See [ADR 0056](docs/adr/0056-slice-s11d-cli-release-boundary.md).
- CI now checks the reviewed inventory of CLI commands (including hidden
  `access`), MCP tools, the FFI ABI, TUI actions, and broker, backup/export,
  and config APIs. Synthetic vault tests exercise required-gate refusal and
  value-free outputs. Compiler checks protect the approval capability and the
  release build, and Clippy limits raw value APIs to named, reviewed functions.
  See [ADR 0052](docs/adr/0052-slice-s11a-value-inventory.md).
- The config-secret classifier is now an **allow-list**, and a YAML shape it
  does not positively understand is **opaque** and fails closed on every
  surface. Understood: mappings whose keys are plain or quoted string scalars
  (untagged or `!!str`), sequences, scalars, the core tags that agree with
  their node (`!!str`/`!!int`/`!!float`/`!!bool`/`!!null` on a scalar, `!!seq`
  on a sequence, `!!map` on a mapping), anchors/aliases, and an application tag
  that wraps exactly one readable node. Opaque: a complex, tagged, non-string
  or alias mapping key (`? [a, b]: v`, `!custom k: v`, `!!int 1: v`, `*k: v`),
  the key-carrying standard collections `!!set`/`!!pairs`/`!!omap`, `!!binary`,
  a standard tag that does not match its node (`api_key: !!str {nested: v}`),
  an unresolved merge key `<<`, an entry the parser cannot wrap, and a plain key
  that carries a YAML indicator (the `*k: v` form the two parsers read
  differently). `config get` then treats the node, its subtree and every
  ancestor that would render it as secret in text and `--json`; `config list`
  masks the whole node (`api_keys: '***'`) and still masks the rest of the
  document; `config migrate-secrets` refuses with `config_migration_conflict`;
  and the Git/backup classifiers report the document as secret-bearing instead
  of finding no leaves. The rule lives once, in
  `config_secrets::classify_node`/`opaque_nodes`/`masked_document`, so no
  consumer can keep a per-shape branch that the others do not have.
- A `config.yaml` with **more than one YAML document** is unclassifiable as a
  whole: `config list` now refuses it (non-zero exit, empty stdout) instead of
  printing the later documents verbatim, the automatic migration rule and
  `config migrate-secrets` refuse it with `config_migration_conflict` (exit 9,
  nothing written) instead of reporting `deferred`, the Git/backup classifiers
  report it as secret-bearing, and `doctor` fails the `config.secrets` row.
  `config get` keeps reading the first document, which is its frozen contract
  (`get_multidoc_first`). A trailing `---` counts as a second (empty) document.
- A mapping **name the dotted-path grammar cannot address** — a literal dot
  (`"a.api_key"`, `"mcp.retry.token"`), a backslash, a bracket or an empty
  name — is opaque under the same allow-list. Masking and the migration used to
  rewrite the *nested* `a.api_key` and leave the literal plaintext (and its
  canary) in place, while the migration verified the nested reference; now the
  enclosing mapping is masked whole, `config get` gates it and the migration
  refuses. `config list` also verifies its own output (every secret-bearing leaf
  of the masked bytes must be `***`) and migration verification refuses a
  rewritten document that still holds a plaintext candidate. A quoted numeric
  name (`counters: {"0": 42}`) stays an ordinary name.
- `symvault doctor` no longer reports `config.secrets: none` for a document the
  classifier cannot read: a classifier error is a FAIL row
  (`unclassifiable config: <reason>`, exit 1) with a remediation hint, in text
  and `--json`, instead of the `Clear` state that `unwrap_or_default` produced.
- The MCP **Perplexity** path reads `mcp.perplexity` only through that same
  allow-list: a document outside it (an opaque node, a literal dotted name, a
  second document) refuses the call with `config_unclassifiable` — no approval
  prompt for a send that cannot run, no config-derived key or host, no request,
  no `released` row. The verified-snapshot binding of the credential and the
  host is unchanged.
- A **typed mapping key** is part of that rule: `counters: {0: 42}` is opaque
  (the whole `counters` node is masked/gated), while the quoted
  `counters: {"0": 42}` is an ordinary name. `config get counters.0` therefore
  no longer bypasses the gate by naming a numeric key whose value the serde
  traversal skipped.
- A YAML **tag** is no longer a way past the config reveal gate: `api_keys:
  !!seq [k]`, `credentials: !!map {token: k}` and an application tag
  (`secrets: !custom [k]`) were classified only when the tag wrapped a scalar,
  so `config get` printed the tagged collection — and its plaintext — in text
  and `--json` without `config_reveal`. The read-side classifier
  (`path_discloses_secret`/`disclosing_paths`/`child_node`) and the shared
  `secret_leaves` now look through `!!` and application tags to the collection
  or scalar they wrap, for the gate, the `config list` mask, the migration and
  the Git/backup scans alike; an anchored value reached through an alias is
  classified like the anchor it names (the alias name is still all
  `config get` prints), a tag the traversal cannot see through under a
  secret-bearing name fails closed, and a cyclic anchor cannot loop the read
  side. `config get` also prints a tagged scalar as the scalar it holds, so a
  tagged `symvault://` reference is recognised and gated as a reference.
- **The chosen-key test seam is compiled out of release builds.** A release
  binary launched with `CI=1 SYMVAULT_TEST_KEYRING=memory SYMVAULT_TEST_GATE_KEY=<hex>`
  used to accept an OAuth approval handoff computed from that key with no system
  dialog. The override now lives behind the `test-gate-key` cargo feature, which
  refuses to compile in a release profile (`compile_error!` in `symvault-core`
  and `symvault-cli`), so the release CLI, MCP server, FFI and library contain
  neither the function nor the variable name. `make
  s19-test-gate-key-release-check` proves it: the release binary is scanned, a
  release build with the feature must fail, and one sealed flow verifies against
  a seam-enabled debug binary (exit 5) while the release binary refuses it
  (exit 9).
- **Refresh tokens belong to the grant that approved them.** A token minted from
  an OAuth code records the approved manifest digest (`approved_manifest_hash`),
  every rotation copies it unchanged, and `/mcp/oauth/token` refuses a refresh
  pair with no lineage — a pre-lineage registry or a local `agent token` record.
  Scopes and the agent are still cloned, never taken from the caller, so a
  refresh cannot widen anything.
- **`device approval-pair` is a grant.** Minting an enrollment code now needs one
  `access_grant` approval (host, port and the pinned server certificate) before
  any enroll-code request; a refusal or an unavailable dialog exits 5 and sends
  nothing, so no code and no device session exist.
  A refusal exits 5 from `symvault device approval-pair` as it does from the
  other gated commands: the `device` dispatch arm used to forward the
  refusal marker into the error printer that Go prints twice and exit 1.
- Automated approval-device pairing tests now exercise the gated HTTPS client
  against the recorded enroll handler: wrong and valid proofs, quiet output,
  and refusal of the wrong TLS certificate before any HTTP request. The
  scripted prompt is compiled only into the test harness. OAuth audit tests
  also verify that a denied grant retains its client, flow, scopes, manifest
  digest and denial reason without logging credentials or sending a handoff.
- **The approval server revalidates, and the redirect must match exactly.**
  `POST /mcp/oauth/approval` and the poll re-run the persisted request against
  the live client registry, so a client removed, expired or re-registered with
  another redirect after the CLI's check receives nothing. The registered
  redirect is compared byte-for-byte at `/authorize`, at the approval and at
  `/token`: a trailing slash, a case change, an equivalent percent-encoding or
  an added default port is a different redirect.
- OAuth grants need the Symaira Vault approval prompt. `GET /mcp/oauth/authorize`
  now persists the whole request — client, redirect, scopes, agent, `state`,
  S256 challenge and expiry — in `<vault>/.oauth-pending/<flow_id>.json` under
  an HMAC-SHA-256 key (`K_gate`) only the signed binary can read, renders a page
  that can only deny, and waits for `symvault mcp oauth approve --flow <id>` in
  a separate terminal: that command re-reads the record as untrusted input,
  revalidates it against the client registry, runs the system dialog and hands
  the approved digest back under a second MAC. A TTY `y`, a browser field or an
  API call can no longer authorize anything, and the consent type can no longer
  express approval. `/token` now requires the exact approved `redirect_uri`
  besides the PKCE verifier, and a consumed, expired or tampered flow issues
  nothing. See `docs/adr/0049-slice-s19-oauth-grant-approval.md`.
- **Every** OAuth grant needs the system dialog, whatever
  `security.value_approval` says: a gate-off vault no longer approves a grant
  with `ApprovalMethod::None`, and the Linux `passphrase_tty` method can never
  approve one. The approval command uses a presence-only gate (Touch ID, or the
  account password as the weaker fallback), refuses with
  `approval_unavailable` (exit 5) on a platform with no OS dialog — Linux,
  headless, no LocalAuthentication — and leaves the flow pending. The handoff
  MAC now covers the dialog, and `POST /mcp/oauth/approval` refuses a body that
  names anything else (`403 approval_unavailable`) instead of minting a code.
- `agent install` and `agent upgrade --rotate-token` ask for the `access_grant`
  like `agent token new/rotate` before they mint an agent token, so a refused
  approval writes no registry entry and no `<vault>/mcp-tokens/<agent>.token`.
  An `--http` install asks once per credential (display token and Bearer).
- `symvault config get` classifies a dotted path by the leaf it **resolves**,
  not by its final segment: a sequence element (`mcp.perplexity.api_keys.0`), a
  leaf inside a sequence of mappings (`mcp.credentials.1.token`) and a path that
  selects a secret-bearing subtree (`mcp.perplexity.api_keys`, `mcp`) now need
  the `config_reveal` approval in text and `--json`, through the same classifier
  `config list`, the migration and the backup use. A numeric segment addresses a
  sequence element, so the indexed path also resolves; `hosts.0` and the quoted
  numeric mapping key `counters: {"0": 42}` stay printable (the *typed* key is
  opaque, see above), and a document the classifier cannot analyse is refused
  rather than printed unclassified.
- The hidden `symvault access` group runs the first-command config-secret
  migration before `status`/`fields`/`reveal`/`totp`, so it can no longer read a
  vault with a pending or conflicting migration journal. A conflict is refused
  with the group's own JSON envelope (`config_migration_conflict`, exit `9`,
  empty stderr) before any entry is read or released.
- Vault commits are staged by an explicit allow-list (`identity.age`,
  `manifest.age`, `entries/**`, `versions/**`, `templates/**`, `.gitignore` and
  a legacy vault's root `*.age` entries) instead of `git add -A` over the
  vault: a passphrase rotation or a device join no longer commits
  `config.yaml`, a conflict copy or runtime state. One credential-path
  deny-list (`config.yaml*`, `mcp-token*`, `mcp-tokens.json`, `*.token`,
  `.runtime-access.*`, `.rotation.*`, `.oauth-pending/`, `identity.age.prev`,
  `*.conflict-*`, `.quarantine/`, `.symvault/`, locks, logs) now governs
  staging, the generated `.gitignore`, backups and a fail-closed pre-push scan
  that refuses a deny-list path, a secret-bearing `config.yaml` value and a
  remote URL with a password in its userinfo. Conflict copies move to
  `<vault>/.quarantine/` (0700, 0600 files) and are never committed or backed
  up. `symvault sync migrate-config` untracks a legacy vault's tracked
  deny-list files and keeps them on disk; `symvault doctor` reports
  `conflict_copies`, `git_remote_userinfo`, a tracked config and the commits
  that already carry such a path (rotate the values — history is not
  rewritten). See `docs/configuration.md#what-a-vault-commit-may-contain`.
- A migrated `mcp.perplexity.api_key` reference is resolved by the MCP
  `perplexity_search`/`perplexity_ask` tools from the **approved** `config.yaml`
  bytes only: the reference is parsed from the same snapshot the send is built
  from, the entry it names is bound into the approval and released under it, and
  a config edit — or a reference swapped to another entry — after the grant is
  `config_changed` with no request and no released row. The startup
  configuration snapshot is never a credential source. See
  `docs/adr/0047-slice-s18-config-secret-migration.md`.
- `symvault get` masks every value in structured output (`--json`,
  `--output json|yaml`) unless `--print` is given: `username`, `url`, `notes`,
  `pin`, `cvv`, `otp`, mnemonics, key material, arrays and objects were printed
  before. A TOTP object now renders as its `algorithm`, `digits` and `period`
  only — the seed, the issuer and the account never appear, in any output
  format, and a generated code is no longer part of structured output without
  `--print`.
- Every command that releases a plaintext value writes an `expose_plaintext`
  audit row: the text renderer, the clipboard copy, `file get`, `file use`,
  each resolved `run` reference, `edit` and `template generate`. Before only
  `get --print` did, and `get --print --quiet` recorded an exposure that never
  happened. `get <path> --quiet` releases nothing, so it now also prints no
  generated TOTP code (it used to write the code to stderr while recording no
  audit row).
- The write path treats `pin`, `cvv`, `cvc`, `otp`, `mnemonic`, `seed`,
  `private`, `credential`, `cookie`, `recovery`, `phrase` and `auth` as
  sensitive field names in addition to `password`, `token`, `secret`, `key`,
  `passwd` and `pwd`: an empty value is refused without `--allow-empty`, and the
  interactive `set` prompt asks for a confirmation.

### Changed
- OAuth grant audit rows carry their contractual fields: `approval.oauth_grant.requested|granted|denied`
  now record `client_id`, `flow_id`, `scopes` and `manifest_sha256` besides the
  shared `req_id` (`docs/audit-schema.md` adds the four optional columns). Rows
  of every other operation are unchanged, and no row ever carries a code, a
  verifier, a challenge or a token.
- The approval command compares the pending record's **raw bytes** after the
  prompt: re-spelling the same record (whitespace, key order, an equivalent
  `\u` escape, upper-cased MAC hex) is `oauth_flow_changed` and consumes the
  flow, because the file is what the person approved.
- A failed TTY read on the consent prompt is `Denied`, not `Pending`: end of
  file and I/O errors mean the terminal went away mid-question, so the flow is
  not left waiting for an answer that cannot arrive. A completed read — `y`
  included — still only opens the browser page.
- Every poll of a pending flow sweeps the directory of expired and unreadable
  flows, not only the one it was asked about (an expired target still answers
  its own `access_denied`).
- **The FFI library can no longer return a value without a presence
  evaluation.** `symvault_read_value_json` (F23) is the only export that returns
  a scalar: inside one blocking call it refuses a main-thread caller
  (`invalid_thread`) and a backgrounded app before reading anything, hashes the
  entry's ciphertext against a mandatory `expectVersion` (`entry_changed`), takes
  the one process-wide approval slot (`approval_busy`, never a second sheet),
  lets the **core** present Face ID or the device passcode through
  LocalAuthentication, re-hashes, and decrypts only the field the sheet named.
  No token, callback or whole-entry read crosses the boundary;
  `symvault_entry_metadata_json` (F22) is the ungated projection (path, version
  token, `field_count`, field names/kinds/`revealable`). The ABI stays at
  `2` and the release contract is 18 symbols (F01–F21 without F07/F09/F16/F17/
  F21, plus F22/F23), checked by `make ffi-release-symbols` and per slice by the
  XCFramework script. Refusals are a `{"code","reason"}` document; a synced
  `value_approval: off` is **ignored** on this surface, as the iOS Settings line
  says. See [docs/adr/0050](docs/adr/0050-slice-s6b-ffi-abi-v2.md).
- **The iOS value gate covers the paths the S6b review found open.** F23 now
  installs the `UIApplicationDidEnterBackgroundNotification` observer through the
  production host *before* it reads any application state (the shim had the
  observer but nothing registered it), publishes its `LAContext` before the sheet
  is presented and re-checks the transition immediately afterwards, so leaving
  the app denies the call in the same second instead of at the deadline.
  `symvault_entry_metadata_json` (F22) takes the version token and the field view
  from **one** `Store::metadata_snapshot` read, so a writer between two reads can
  no longer pair an old token with new field names. A `totp` field is released as
  one generated code — one approval per code, the seed never returned — instead of
  being refused. The whole F23 call shares one 60 s deadline, including the
  device-password fallback sheet. The XCFramework link contract names Security,
  CoreFoundation, Foundation, LocalAuthentication and (on iOS) UIKit on every
  slice and in the Swift package instead of leaving them to the consumer.
- Secret-bearing `config.yaml` values (for example `mcp.perplexity.api_key`)
  move into the vault automatically on the first command of any kind and the
  document keeps a `symvault://_config/<provider>/<leaf>#credential` reference.
  The migration is journaled (`.config-secret-migration.json`, 0600), resumes
  after a crash at every step, keeps the plaintext copy
  (`config.yaml.pre-migration`, 0600) until the rewrite is verified and the
  pre-push scan is clean, rolls back a failed verification, and never prints a
  value. `config list` prints references as-is and `***` for a plaintext secret,
  including a secret nested in a sequence (`providers[0].api_key`) and one under
  a plural name (`api_keys: [k1, k2]`, `credentials: k`, `webhooks`, `tokens`,
  `secrets`, `passwords`, `passphrases`, `apikeys`, `private_keys` — a plural of
  a non-secret name such as `hosts` stays printable), through the same traversal
  the migration uses; the Git history, pre-push and pull scans use that same
  traversal, so a document whose only plaintext sits in a sequence is an
  exposure instead of passing as clean;
  `config get <secret key>` prints the reference and resolves only with the new
  hidden `--reveal` flag (one `config_reveal` approval); an unresolvable
  reference is `config_reference_unresolved` (exit 1). Verification compares
  against the plaintext source the journal names and refuses to complete without
  it (only the documented no-copy state verifies on resolution alone), so a
  replaced or unreadable copy keeps the migration pending with a `doctor` FAIL
  instead of deleting the only plaintext. `config get/set/list/
  validate` now honour `--vault`/`SYMVAULT_VAULT`/`--profile` instead of always
  reading `$HOME/.symvault/config.yaml`, and `symvault config migrate-secrets`
  runs the migration explicitly. `symvault doctor` reports the migration state,
  including a migration journal that does not match `config.yaml`, a journal
  without a document, and a legacy `config.yaml` that is still in the vault's
  Git history (rotate those values; history is not rewritten). A legacy vault
  that tracks `config.yaml` is untracked before the plaintext copy is deleted.
  See `docs/configuration.md#config-secrets-live-in-the-vault-not-in-configyaml`
  and `docs/adr/0047-slice-s18-config-secret-migration.md`.
- `symvault restore` and `symvault backup` are exempt from the first-command
  config-secret migration: a refused archive (one carrying
  `.config-secret-migration.json` or `config.yaml.pre-migration`) leaves the
  vault byte-identical instead of finding `config.yaml` already migrated, and a
  backup snapshots the vault it finds instead of rewriting `config.yaml` (and
  creating `_config/` entries) first — which also keeps the
  `config_has_secrets` refusal of `backup --include-config` reachable. A
  restored or snapshotted plaintext config is migrated by the next command.
- `symvault sync --push` prints `Warning: push blocked: …` on stderr when the
  pre-push scan refuses, and a pull that would write a secret-bearing
  `config.yaml` or a token store into the worktree is refused before anything
  is materialised. `symvault sync migrate-config` is a hidden migration
  subcommand.
- `symvault list` and the MCP listing emit only the ungated metadata allow-list
  (`path`, `auto_rotate`, `field_count`); `type`, `usage_hint` and the
  value-derived `has_value` are gone, and so are `has_value`, `tags`, `type`,
  `usage_hint` and the per-field `op://` handle and usage hint in
  `get_entry`/`get_entry_metadata`. Field names, kinds and `revealable` stay.
  See `docs/adr/0038-slice-s1-output-hardening-divergences.md`.
- macOS app: new interface on the shared Symaira workspace (CoreKit
  `SymairaTheme` 0.23.0, pin raised from 0.20.0). The sidebar has Overview,
  Entries and Import (⌘1 to ⌘3); entries are a sortable table with a detail
  column, import is a destination instead of a sheet, and errors and the
  clipboard confirmation appear inline instead of as alerts. Settings (⌘,)
  hold the appearance (System, Light, Dark; new key `symvault.appearance`,
  the app was dark-only) and the runtime details. New Entry is ⌘N, Refresh
  ⌘R, Lock Vault ⇧⌘L.
- iOS app: new interface on the shared Symaira design (CoreKit `SymairaTheme`
  0.23.0): Vault and Approvals tabs, unlock and enrol pages, entry detail with
  hidden values, pairing as a sheet; errors appear inline instead of as
  alerts. English and German follow the system language.
- iOS app: the Approvals tab shows which Mac the device is paired with and
  offers Pair Again and Remove Pairing, and a fresh enrolment drops a pairing
  left in the Keychain by an earlier install. Before, a stale pairing showed
  only "could not connect" with no way to pair again (TestFlight feedback).
- `scripts/ios-testflight.sh` sets the build number from a UTC timestamp
  (override with `BUILD_NUMBER`), and the iOS app declares only exempt
  encryption (`ITSAppUsesNonExemptEncryption = NO`).
- macOS app: English and German interface that follows the system language,
  including the menus and the service ("Add to Symaira Vault" / "Zu Symaira
  Vault hinzufügen"). `scripts/check-client-strings.py` checks in CI that every
  text has a German entry.
- macOS app: the intake review is read-only, because promotion never applied
  the edits it offered (#1612).

### Security
- age and age-core 0.13.0 (from 0.12.1/0.12.0). Fixes RUSTSEC-2026-0620
  (curve25519-dalek 4.1.3, now 5.1.0) and RUSTSEC-2026-0387 (crypto-bigint
  0.5.5, now 0.7.11), so the scoped audit exception from #1502 is removed.
  The vault format is unchanged: identities and entries stay classic X25519
  and scrypt until the post-quantum migration (#1661).

## [v0.25.0] - 2026-11-16

Feature release: text intake from stdin and a macOS service, plus fixes.

### Added
- `symvault intake --stdin-as <entry>` reads one text source from stdin instead
  of file arguments and stages it under the named entry path, so a caller never
  has to put the text into a file. Recognized fields are stored as fields and
  the remaining lines as `notes`; the copy of the whole text is only kept (as
  the attachment) when no field was recognized. An existing entry is refused
  before anything is written (#1605).
- macOS app: the service "Zu Symaira Vault hinzufügen" (right click on selected
  text in any app, Services) opens a confirmation sheet with the entry name and
  the recognized field names and saves the selection as one entry (#1605).

### Changed
- The intake text parser reads the label up to the first `:` or `=` and
  tolerates spaces around it. It knows the German labels `Benutzername`,
  `Passwort`, `Kennwort` and their variants, `url`/`website`, and a bare
  `http(s)://` line; `.env` and JSON sources map `benutzername`, `passwort`
  and `kennwort` as well. Existing labels keep their field and confidence
  (#1605).
- Dependencies: `zip` 9.5.1 and `rpassword` 7.5.5. `make rust-fuzz-lock-sync`
  re-resolves the separate `fuzz/Cargo.lock` after a root bump of a crate the
  fuzzed crates require, which Dependabot does not cover (#1603).

### Fixed
- macOS app: intake results decode when the CLI omits the empty `suggestions`
  and `duplicates` lists (#1605).
- `import review promote` no longer warns `auto-commit failed … did not match
  any files` and leaves `manifest.age` uncommitted: a commit skips affected
  paths that git knows neither in the worktree nor in the index, such as the
  deleted quarantine entry that was never committed (#1606).
- MCP `find_entries` and `search` report `access denied: this agent profile has
  no allowed paths` for a profile whose `allowed_paths` is empty (or only holds
  paths that clean to nothing) instead of returning an empty result that looked
  like an empty vault (#1604).

### Security
- Dependencies: lockfile entries `quinn-proto` 0.11.19 (RUSTSEC-2026-0523,
  -0524) and `quinn-udp` 0.5.16 (RUSTSEC-2026-0538). Both belong to an optional
  dependency that no build enables, so released binaries never contained the
  affected code (#1607).

## [v0.24.1] - 2026-11-11

Maintenance release for the Rust `symvault` and the native clients.

### Changed

- The macOS build uses `objc2` 0.6.5 (patch update of the Objective-C bridge
  behind Touch ID and the macOS platform adapters).
- The Swift clients take the shared Symaira UI and toolkit products from
  `symaira-corekit` 0.20.0, which absorbed the former `symaira-appkit`
  package; product and module names are unchanged.
- The release workflow uses `docker/login-action` 4.8.0.

### Documentation

- `docs/rust-port/work-items.json` now matches the shipped state: RUST-007,
  RUST-008, RUST-010 and RUST-011 are passed; RUST-012 to RUST-014 name the two
  open contract rows (CLI-006 and FFI-002).

## [v0.24.0] - 2026-11-11

First stable release of the Rust implementation. Rust is the only shipped
`symvault`: there is no Go fallback binary. Existing vaults created by the Go
releases open unchanged; on the first vault-mutating command without a Rust
marker, the CLI creates a backup through the regular backup path, restores it
into a temporary directory and verifies it before the write proceeds. Windows
and macOS Intel builds are no longer published. Release candidate
`v0.24.0-rc.1` preceded this release; the hardware-bound checks (Touch ID,
clipboard and autotype, browser OAuth consent, iPhone) were accepted on
devices on 2026-11-10.

### Added
- `symvault run --broker --broker-templates name[,name]` and `symvault broker
  --templates name[,name]` restrict the egress broker to the named API templates
  (built-in or vault-local). Hosts of any other template are treated as hosts
  without a template: 403 with `--strict`, otherwise forwarded without
  credential injection. Unknown or empty names are refused before the broker
  listens (#1554).

### Changed
- The macOS Touch ID unlock evaluates LocalAuthentication inside the `symvault`
  process instead of through `osascript`, so the system dialog names
  `symvault`; cancel and the 30 second timeout fall back to the passphrase
  prompt (#1243).
- A vault without a legacy MCP token file and without `SYMVAULT_MCP_TOKEN` now
  gets an empty token registry on the first HTTP `mcp` start, during setup and
  in `doctor`. Previously a random wildcard-scoped `legacy` token was minted
  whose value was never shown, together with a misleading migration warning.
  Unauthenticated HTTP requests are still refused (#1592).
- macOS autotype refuses to type when the frontmost application has no window
  and returns `autotype: target has no focused window`; the MCP `autotype` tool
  reports this as an error instead of success (#1593).
- The CI job limit for the native Rust tests is 90 minutes (#1591).
- `symvault config set` refuses a config that is only a document start marker
  (`---`) with exit 6 and leaves the file unchanged, as the Go CLI did; the
  `yaml-edit` pin is lifted (now 0.3.6) (#1526).
- The local Rust gate (`scripts/rust-port/local-gate.sh`) refuses to start
  below `LOCAL_GATE_MIN_FREE_GB` (default 40) and prunes stale cargo artifacts
  after a successful lane (#1582).
- Contract rows promoted to `PASS (local)` at `ee4d6a56` (ADR 0037 accepted,
  #1584); hardware legs stay with the device acceptance runbook.

### Fixed
- iOS: opening a vault inside the app container failed with "Operation not
  permitted" on a real device, because the path was opened one directory at a
  time from `/`. Vault paths are now opened with a single kernel lookup that
  keeps refusing a final symlink and `..`.
- The biometric unlock reads its keychain item through Security.framework, so
  macOS no longer shows repeated keychain prompts on behalf of
  `/usr/bin/security` (#1034).
- CodeQL analysis ran with mismatched `github/codeql-action` versions and
  failed; all CodeQL actions are now updated together.
- `is_executable` (PATH lookup of desktop helpers) asks the kernel for the
  effective user's execute permission like Go's `exec.LookPath` (#1480).

### Removed
- Winsock ETW helper scripts and the remaining Windows-only Makefile branches
  (#1553).
- Go implementation, Go CI/release jobs; Rust-only. CI, release, packaging and
  developer tooling no longer need a Go toolchain: the `setup-go`, golangci-lint,
  gosec, govulncheck, Go fuzz/coverage and Go test jobs, the `gomod` Dependabot
  ecosystem, the `deferred-deps-check`, `mcp-http-shutdown`,
  `rust-store-observations` and `rust-sync-observations` workflows, the
  Windows/FreeBSD CI legs and scripts (`install.ps1`), `run_go_tests.py`,
  `check-go-coverage.sh`, `go-fuzz-target.sh`, `test_go_toolchains.py` and the
  gomobile Vaultcore mode of `scripts/build-vaultcore.sh` are gone.
  Binaries are built with `cargo build --release --locked -p symvault-cli --bin symvault`;
  osv-scanner scans `Cargo.lock`; `scripts/setup-dev.sh` installs rustup and the
  pinned cargo tools.
  The last Go tree is archived at tag `legacy/go-oracle`; frozen fixtures and
  recordings stay and are verified by `make fixtures-verify`. Reverse oracles
  (Go verifying Rust-written data), the Go backend test volume, the Go
  fuzzers, Windows/FreeBSD and the capture mode of the Rust differential helpers
  are no longer verified, see [ADR 0036](docs/adr/0036-go-removal.md). Flake
  packaging uses `rustPlatform.buildRustPackage`.

## [v0.23.2] - 2026-10-21

### Security
- Dependencies: `rustls-webpki` 0.103.16 (RUSTSEC-2026-0382, certificate
  verification could accept distrusted intermediates) and `webpki-root-certs`
  1.0.10 (RUSTSEC-2026-0383, bundled roots trusted distrusted emSign
  intermediates).
- Toolchain: release binaries are built with Go 1.26.10 (GO-2026-6809,
  `crypto/x509` certificate verification, reachable through approval
  client-identity validation).

### Fixed
- Configuration: an explicit `clipboard.autoClearDuration: 0` (auto-clear
  disabled) is no longer rewritten to 30 seconds when the configuration is
  saved or the vault is first opened (#1320).
- Configuration: an explicit `audit.maxBackups: 0` (retain no rotated audit
  backups) survives a configuration save instead of reverting to 5 (#1430).
- Release distribution: the Scoop manifest is published again with a
  refreshed bucket credential (#1413).

### Changed
- Dependencies: Rust (chacha20poly1305 0.11, getrandom 0.4, thiserror 2,
  time, clap, zeroize, rustix, tokio and others), Go (prometheus/common,
  golang.org/x/tools) and pinned GitHub Actions updated. `yaml-edit` is
  pinned to 0.3.3 (0.3.2 breaks block-scalar output, 0.3.4+ changes
  document-start-only handling) and `unicode-normalization` stays on a
  version that keeps Go-oracle parity (#1433).
- Documentation: setup, command and memory-security guidance aligned with
  the implementation (#1383); audit retention docs name the real
  `maxSizeMb` key.

## [v0.23.1] - 2026-10-18

### Fixed
- Release distribution: the Homebrew formula and Scoop manifest are now
  published as pull requests to the PR-protected tap and bucket. v0.23.0's
  GitHub release was published, but its Homebrew/Scoop update, macOS
  notarization, MCPB bundles and macOS app DMG did not complete; v0.23.1
  supersedes it with the same code.
- The Scoop bucket is not updated for v0.23.1 (expired publishing
  credential, #1413); install via Homebrew, the release archives or packages.

## [v0.23.0] - 2026-10-18

### Security
- Upgraded the `zip` dependency of the Rust CLI and importers to 9.0.5
  (RUSTSEC-2026-0367, -0368, -0369). SymVault never called the affected
  `ZipArchive::extract`, so no exposure was demonstrated (#1408).

### Fixed
- OAuth token issuance and refresh now reject lifetimes whose expiry cannot be
  represented instead of panicking, and fail before any token-registry write
  (#1332).

### Changed (breaking)
- `symvault get --output json` now masks sensitive fields (`password`,
  `token`, `secret`, `key`, `passwd`, `pwd`) as `***` unless `--print` is
  given, in both the Go and Rust CLI (#1106).
- The config loader now rejects a session duration the operator set to a
  non-positive value (`sessionTimeout` or `sessionMaxLifetime` set to `0s` or a
  negative duration) and a config file carrying more than one YAML document.
  Both used to load: the duration was silently replaced by the default, and
  everything after the first `---` was dropped without a word, so an operator
  could believe a setting was in force when it was not. `Validate` already
  stated the duration rule; the merge step discarded the value before
  `Validate` could see it. An absent key is unchanged and still takes the
  default. Only hand-edited files are affected — the writer has never emitted
  either form. Migration and a grep to find affected files:
  [docs/rust-port/consumer-handoff-config-20260915.md](docs/rust-port/consumer-handoff-config-20260915.md).

### Added
- `symvault update info` and the update surface are ported against the frozen
  Go oracle (28 → 24 known oracle gaps), with the CFG-003 step-two rejections
  pinned by new oracle tests.

## [v0.22.1] - 2026-09-04

### Fixed
- macOS releases now notarize and staple the app before packaging it, then
  Developer-ID-sign, notarize, staple, and Gatekeeper-assess the DMG itself.
  Missing signing credentials and failed stapling are release failures rather
  than warning-only unsigned artifacts (#976).

## [v0.22.0] - 2026-09-04

### Fixed
- MCP HTTP startup no longer fails intermittently with `bad file descriptor`
  while migrating a legacy token. The shared Unix `SafeRemove` helper closed
  its validated descriptor twice, allowing the second close to hit an audit
  log that had reused the descriptor under concurrent load (#972).
- The advertised Nix flake now builds and runs `symvault`, pins its inputs,
  carries the Apache-2.0 license metadata, and is exercised end to end in CI.
  Previously it failed during non-hermetic host-oriented tests and pointed
  `nix run` at a nonexistent executable (#974).
- Agent token and profile subcommands now use executable action-first syntax
  (`symvault agent token new|list|revoke|rotate <name>` and
  `symvault agent profile show|edit|export <name>`). The previous name-first
  examples could not reach Cobra subcommands, while action-first calls silently
  operated on agent `unknown`. Release, Homebrew, security, migration, generated
  skill, health, and man-page guidance now matches the working CLI.
- `symvault device approval-pair` now refuses with an actionable error
  instead of producing a QR code that can never connect, when
  `symvault serve`/`symvault mcp` is bound to loopback only (the default).
  The runtime port file now also records the server's bind address so this
  can be checked; existing plain-integer runtime port files are read
  without a bind address, so this check is skipped rather than false-flagged
  until the server is restarted (#961).

### Dependencies
- Bumped `corekit` from `v0.16.3` to the verified post-`v0.17.0` fix at
  `f3d3eb79b9b1`, which closes Unix `SafeRemove` descriptors exactly once.

### Documentation
- Added [docs/approval-devices.md](docs/approval-devices.md): pairing, revocation, TLS fingerprint pinning, and LAN exposure implications for the approval-device feature (`symvault device approval-pair`/`approval-list`/`approval-revoke`), which previously had no end-to-end documentation. README and the configuration reference now link to it; man pages for the three commands were generated.

## [v0.21.1] - 2026-08-29

### Fixed
- The macOS app could no longer unlock the vault: entering the passphrase and
  pressing "Entsperren" appeared to do nothing while the CLI kept working.
  `symvault unlock` short-circuited on the cached age identity and returned
  "Vault unlocked" without ever rewriting the session entry. Since the identity
  entry is renewed by every vault command and the session entry only when the
  passphrase is actually loaded, the session aged out permanently — and the
  app's `unlock --check` probe reported a locked vault forever, sending it
  straight back to the unlock screen.
  - `symvault unlock` now re-verifies the passphrase (or Touch ID) and always
    rewrites the session instead of taking the cached-identity shortcut. As a
    side effect it no longer reports success for a wrong passphrase, and a
    non-interactive `unlock` with no credential available now fails with
    `ExitLocked` instead of exiting 0.
  - `symvault unlock --check` now treats a valid cached identity as an active
    session, matching the vault every other command can already read.
  - The macOS app no longer returns to the unlock screen without a message when
    a reported-successful unlock leaves no active session.

## [v0.21.0] - 2026-08-28

### Added
- Added an expiring approval-device flow (#923).

### Security
- Validated the Perplexity MCP base URL against SSRF (#922).

### Fixed
- Surfaced iOS biometric enrollment failures (#924).

## [v0.20.0] - 2026-08-27

### Features
- Read-only iOS client (`SymvaultIOS`): unlocks an enrolled device identity and browses vault entries, mirroring the SymBrainMobile precedent. Talks to the embedded `Vaultcore` XCFramework (a gomobile bind of `pkg/mobilebind`) instead of shelling out to the `symvault` binary, because iOS cannot spawn subprocesses. Enrolment and Face ID unlock use the Keychain bound to `ThisDeviceOnly`. (#910, #868)

## [v0.16.1] - 2026-08-24

### Dependencies
- Bumped `corekit` from `v0.9.1` to `v0.11.0` (pulls in latest audit/security improvements from the corekit module).
- Bumped `appkit` from `0.4.0` to `0.10.0` in `client/Package.swift` (latest Swift Package release, includes `CLIRunnerError` plaintext-redaction security fix).

### Documentation
- Documented the deliberate audit-chain deviation from `corekit/auditkit` in `ARCHITECTURE.md` §8.
- Added `.github/CONTRIBUTING.md` for project contribution guidelines.

## [v0.16.0] - 2026-08-24

Secret verification, attachment handling and plaintext-exposure auditing (#854).

### Added

- **Metadata flags on `get`** — `get --length`, `get --digest` (SHA-256, first 12 hex chars) and `get --metadata` (JSON `{length, sha256_12}`) let scripts and agents verify stored secrets without ever printing plaintext. The flags are mutually exclusive with each other and with `--print`.
- **Plaintext-exposure auditing** — `get --print` now emits an `expose_plaintext` audit entry (vault path, field name, hashed argv — never raw argv), so incident response can answer "was this value ever printed?". A new `CountPlaintextExposures` query helper summarizes exposure history.

### Fixed

- **Chunked attachment reads** — `file get` and `file use` recognize `chunked-v1:` manifests on attachment fields, resolve each listed `<field>_NNNN` chunk from the same entry, concatenate them in order and decode the result. Previously the manifest string itself was fed to the base64 decoder (`illegal base64 data at input byte 7`).
- **Empty sensitive values are rejected** — `set` and `add` refuse empty values on sensitive fields (`password`, `token`, `secret`, `key`, …) with a non-zero exit unless `--allow-empty` is passed; interactive confirm prompts fail loudly on empty or mismatched retyped input instead of storing silently.

## [v0.15.5] - 2026-08-22

Changes on `main` since v0.15.4.

### Fixed

- **Git-sync wrote a conflict copy on every CLI invocation** — `ResolveConflicts` copied every locally modified vault file to `<name>.conflict-<device-id><ext>` without looking at what was already there, so a vault whose auto-pull fails (and therefore never records a sync timestamp) recreated byte-identical conflict copies on `list`, `get`, `unlock`, … forever. A conflict copy is now written only when it carries information: skipped when the working-tree content equals the committed version (no divergence, so no conflict) and skipped when the conflict copy on disk already holds exactly those bytes. A file missing from the working tree no longer aborts the sweep over the remaining files.
- **Orphaned conflict files are now detected** — `symvault doctor` reports git-sync conflict copies that are byte-identical to the file they shadow, including the hostname-named copies left next to device-id-named ones by the device-identity change (#806/#811); `symvault doctor --fix` removes them. Conflict copies whose content still differs, and copies whose original file is gone, are reported for manual review and never deleted automatically.
- **Touch ID keychain errors name the real cause** — `symvault auth set touchid` no longer fails with `errSecDuplicateItem` when the login keychain is the default keychain but missing from the keychain search list: the store falls back to `SecItemUpdate` on the existing item. Keychain statuses that have nothing to do with biometrics (`-25299`, `-25294`, `-25308`, ...) now map to dedicated errors with an actionable hint instead of being reported as "biometric authentication failed", and the search-list class points at `symvault doctor`, whose "Session keyring roundtrip" check already diagnoses it.

## [v0.15.2] - 2026-08-11

Git-sync, keyring and doctor reliability fixes.

### Fixed

- **Git-sync resilience** — auto-push is now best-effort and bounded by a 20s timeout, so a vault write never fails because the remote is unreachable; `manifest.age` is committed together with the entry on auto-commit so doctor no longer reports false tamper alarms; conflict files use a stable persisted device identity instead of the raw hostname (#806).
- **Audit keyring fixes** — `symvault audit rotate-key` now bootstraps when no HMAC key exists yet; `symvault doctor` keyring checks verify real OS-keychain persistence instead of being masked by the in-memory fallback, and a new check purges orphaned keyring entries for removed vault directories (#807).
- **Touch ID unlock without a TTY** — `symvault unlock` now attempts Touch ID whenever the configured auth method has a macOS GUI session, independent of TTY state (#808).
- **Stale temp-file cleanup** — `symvault doctor` detects and (with `--fix`) removes stale atomic-write temp files in the vault directory, using a 24-hour safety threshold so in-flight writes are never touched (#809).
- **Cross-platform build fix** — the doctor keyring probe now compiles on platforms without the OS-keyring implementation (FreeBSD, Linux/arm64, …) (#810).
- **Vault-scoped commit identity** — `user.name`/`user.email` for vault auto-commits are resolved from the vault repository, so unrelated project-local Git configuration can no longer change vault commit metadata (#811).

### Docs

- Corrected the Go requirement (`go.mod` requires 1.26.5) and dropped a stale `(v2.2.0+)` qualifier that referenced the historical OpenPass release line (#797).
- Removed the stale `release-notes.md` and in-repo `scoop/symvault.json` manifest; release notes are assembled at release time and the published Scoop channel lives in `danieljustus/scoop-bucket` (#814).

## [v0.15.1] - 2026-08-10

### Fixed

- **macOS DMG failed Gatekeeper verification** — the v0.15.0 `.dmg` release asset was signed and uploaded but never validly notarized: the release workflow's codesign step enabled hardened runtime on the top-level `Symvault.app` bundle but not on the embedded `symvault` CLI binary inside it (`Contents/Resources/symvault`), and Apple's notary service requires hardened runtime on every executable in a bundle. Apple rejected the submission (`statusCode 4000`, "The executable does not have the hardened runtime enabled"), and because the workflow only logged a warning on notarization/stapling failure instead of failing the job, the unnotarized DMG was uploaded anyway — surfacing to users as "Apple could not verify that 'Symvault' is free of malware" on launch. Fixed by adding `--options runtime` to the embedded binary's `codesign` invocation.

## [v0.15.0] - 2026-08-10

### Security

- **js-yaml quadratic CPU consumption (GHSA-5p4m-2wfm-xmqj)** — bumped the `js-yaml` override in the editors workspace from 4.3.0 to the patched 4.3.1 (#789).

### Changed

- **Removed OpenPass legacy compatibility surface** — the project was renamed from OpenPass to Symaira Vault / symvault a long time ago; the rename shims kept for backwards compatibility have been removed. **This is a breaking change** for anyone still relying on the legacy names: the `OPENPASS_*` environment variable fallback, the `~/.openpass` legacy vault directory fallback, and the legacy `openpass-biometric:` Touch ID keychain service prefix are all gone. Use the `SYMVAULT_*` environment variables and the default vault path instead.
- DMG installer: unified Symaira branding and a drag-to-Applications window (#788).

### Fixed

- Corrected a misspelling (`cancelled` → `canceled`) in `internal/session/touchid_test.go` flagged by `misspell`; only visible when linting on darwin, since the file is darwin-only and CI's Lint job runs on ubuntu-latest.

### Tests

- Added deterministic unit tests for the real (non-mock) `touchIDPassphraseStore` `Save`/`Load`/`Delete`/`IsAvailable` entry points; `internal/session` coverage 72.1% → 76.2% (#794).

### Docs

- Regenerated all `docs/man/*.1` pages for the current `symvault` command set and dropped the 114 stale `symaira-*.1` pages left over from before the rename (#795).
- Re-audited the deferred `golang/protobuf` transitive dependency (via `groupcache`/`grpc`); status quo maintained, no upstream fix available yet (#790).

## [v0.14.0] - 2026-08-07

Egress credential broker, MCP API template substitutions, and broker audit hardening.

### Added

- **Opt-in egress credential broker** — `symvault broker` is a loopback MITM forward proxy that attaches vault credentials to an agent's outbound HTTPS/HTTP requests server-side, so a brokered secret never enters the agent's process environment, argv or process listing. `symvault run --broker` runs a child command with the broker in-process (#769).
- **`symvault run --broker-strict` / `--broker-passthrough`** — strict mode rejects brokered requests for hosts without a matching API template with 403; passthrough mode tunnels selected hosts without TLS interception for certificate-pinning clients (#777).
- **MCP API template substitutions** — `execute_api_request` calls are shaped by API templates (YAML) with credential substitution, and the built-in API catalog was broadened (Anthropic, GitHub, OpenAI, Stripe, Telegram, and more) (#767).

### Fixed

- **Broker audit failures** — failed brokered requests are now audited as failures instead of being silently dropped (#771).
- **Template allowlist enforcement** — the broker forward path now enforces API-template allowlists for hosts, endpoints and methods (#780).
- **Embedded template lookup** — API template lookup uses slash paths for the embed.FS built-in store (#770).

### Changed

- Extracted a shared audit action constant for brokered requests (#781).
- Ignore local `docs/adopt` review artifacts.

### Tests

- Coverage for the API-template substitution engine (#778), SSRF error paths (#779), and command-layer CRUD paths (#768).

## [v0.13.0] - 2026-08-05

Import expansion, CLI constructor completion, and release-infrastructure hardening.

### Added

- **FIDO Credential Exchange Format (CXF) import** — import credentials from CXF archive exports (zip containing the CXF JSON document; FIDO Proposed Standard, August 2025) (#761).
- **otpauth:// TOTP normalization** — `otpauth://` URIs in imports are normalized into structured TOTP data, including the `OTPAuth` column of Apple Passwords CSV exports (#749).
- **Built-in CSV import profiles** — header-sniffing profiles for Apple Passwords / iCloud Keychain, Chrome / Chromium (Edge, Brave, Opera, …), and Firefox logins exports, selected with `--format apple|chrome|firefox` or auto-detected (#757).

### Changed

- Completed the CLI constructor migration — `NewCommands()` returns fresh command trees for root, MCP and passlint (#750, #756).

### Security

- Restrict notary key file permissions to 0600 in the release workflow (#748).

### CI

- Bump `github/codeql-action` (analyze, autobuild, init, upload-sarif) to 4.37.4 (#751, #752, #754, #755) and the go-dependencies group with 4 updates (#753).

### Tests

- Cover the auth lifecycle and remaining CRUD commands (#758) and the `add` paths with simplified assembly (#763); skip fake-editor tests on Windows (#762).

### Docs

- Research spikes for direct browser credential extraction (#759) and Apple Passwords app-to-app import / passkey portability (#760).

## [v0.12.1] - 2026-07-31

macOS GUI release fixes.

### Fixed

- Decode the base64 notary key and fix the GoReleaser v2 dist glob so the macOS release assets resolve correctly.
- Sign and notarize the macOS GUI (SwiftUI client) release.

## [v0.12.0] - 2026-07-30

CLI assembly refactor, output-flag restrictions, and search-index performance.

### Added

- **Top-level command grouping** in `--help` output (#729).

### Changed

- **CLI constructor migration** — replaced `init()` command registrations with explicit constructors, making command trees testable and fresh per invocation (#731).

### Fixed

- **`--output json` restricted to supported commands** — JSON output is no longer silently accepted where it has no effect (#730).
- **Argon2id parameters applied and bounded** — configured Argon2id parameters are now applied to key derivation with enforced bounds (#724).

### Performance

- **Search-index batch mode** — `Suspend`/`Resume` batch operations for the encrypted search index avoid per-entry write amplification (#728).

### CI

- Do not persist the `GITHUB_TOKEN` on checkout (#727); bump `docker/login-action` (#725) and the go-dependencies group (#726).

## [v0.11.1] - 2026-07-28

CLI hint fix and release prep.

### Fixed

- **Explicit passphrase hint** — `symvault` now prints a clear hint when `SYMVAULT_PASSPHRASE` is set but the environment passphrase opt-in gate is off (closes #714, #716).

### Changed

- Re-audited the deferred golang/protobuf dependency migration documentation (closes #713, #715).
- Release preparation: macOS-native app icons, KDF migration docs, brand assets.

### CI

- Split CI into PR-fast and main-comprehensive workflows with `paths-ignore` for docs-only changes.

## [v0.11.0] - 2026-07-24

Native macOS client, file attachments, agent-facing features, and hardening.

### Added

- **Native macOS vault client** — SwiftUI app for browsing, unlocking, creating, editing, generating, copying, and deleting local vault entries (#661).
- **`symvault file add/get/use`** — CLI commands for certificate/key attachments (#674).
- **Ephemeral file injection** — `run_command` accepts a `files` map to inject temporary files without persisting them in the vault (#673).
- **Per-entry HMAC key generation ID (kid)** — rotation-safe audit verification (#706).
- **`symvault doctor` diagnostics** for unsafe environment passphrase unlocking (#693).
- **Vault directory surfaced in MCP `whoami`** responses (#665).
- **Secret consumption discoverability** — agents that only see a reference can discover whether and how the secret was consumed (#670).

### Fixed

- **`symvault init` uses Argon2id** for new vaults (#705).
- **Environment passphrase unlocking is explicit opt-in** — no longer enabled implicitly (#692).
- Update `google.golang.org/grpc` to v1.82.1 (#681).
- Stop inferring certificate type from path for non-self-identifying values (#669).
- Fix a test-isolation bug in `ReloadConfig` cleanup ordering (#707).

### Security

- **Proactive local secret-leak detection** at process and output boundaries (#702).
- **Sensitive-named env vars rejected** even when explicitly requested (#699).

### Changed

- Delegate cosign/extract/install to corekit in the update command (#709).

### CI

- Bump actions (checkout 7.0.1, setup-go 7.0.0, codeql 4.37.3), go-dependencies group, and js-yaml 4.2.0 → 4.3.0 (#686–#691, #710).
- Leave fuzz scheduler headroom (#3555cfa).
- Add a GUI Release (macOS DMG) workflow job for the native SwiftUI client.
- macOS parallel agent/test runs no longer trigger spurious Keychain dialogs (#703).

### Tests

- Unit tests for the `file` add/get/use CLI commands (#712).

## [v0.10.1] - 2026-07-20

Export hardening, git auth classification, and toolchain refresh.

### Fixed

- **Plaintext export hardening** — output file permissions and error propagation for `export` (#655).
- **Git auth error classification** — push/pull auth errors are classified by precise status patterns, so users see actionable messages (#656).

### Changed

- Updated the golang/protobuf migration audit for #646 (#647).
- Refreshed the Nix `vendorHash` and added a CI drift check (#659).
- GitHub releases are now named after the tag, not "<project> <version>" (#660).

### CI

- Bump `golang/govulncheck-action` to 1.1.0 (#648) and the go-dependencies group with 8 updates (#649).

## [v0.10.0] - 2026-07-10

Version introspection, payment entries, and request hardening.

### Added

- **Version integration** — `versionkit` integration and a `--json` flag for machine-readable version output (#619).
- **Payment entry type** — new `payment` secret type with deny-by-default redaction (#644).

### Security

- **Executable allowlists** enforced for `execute_with_secret` (#640).
- **API template request hardening** — DNS-rebinding and private-redirection protection for template requests (#636).
- **Bounded subprocess output capture** during secret execution (#638).

### Fixed

- Encrypted search-index persistence failures are now surfaced instead of silently ignored (#639).

### CI

- Bump `docker/*` actions (build-push 7.3.0, login 4.4.0, metadata 6.2.0, setup-buildx 4.2.0), `codeql` upload-sarif 4.37.0, and the go-dependencies group with 6 updates (#622–#627).
- Ignore the local `symvault` build artifact (#620).

## [v0.9.0] - 2026-07-01

v0.9.0 extends secret execution and adds a template engine for generating configuration files from vault secrets.

### Added

- **`symvault run --env-file`** — load multiple secret-to-environment mappings from a file, one `NAME=path.field` per line, with comment and blank-line support (#594).
- **`symvault run --passthrough`** — pass through selected parent environment variables to the child process, so variables such as `NODE_ENV` and `PORT` stay available (#594).
- **`symvault template generate`** — generate `.env`, Docker Compose, Kubernetes Secret, GitHub Actions, and Terraform files from vault secrets (#594).
- **Positional `KEY=ref` template arguments** — map arbitrary template keys to specific vault refs on the command line (#594).
- **`symvault template generate --prefix`** — auto-select every entry under a vault path prefix (for example, `work/`) and include each field as a template variable (#594).

### Fixed

- **Stdin forwarding in `symvault run`** — child processes now receive stdin, enabling heredocs and piped input (#594).


### Security

- macOS release binaries are now signed with a Developer ID and notarized by Apple, eliminating Gatekeeper warnings (#583)

### Changed

- Rename title to Symaira Vault (symvault) with former name note (#582)
- Quarterly re-audit of golang/protobuf migration documentation (#585)

## [v0.8.0] - 2026-06-25

### Added

- Type detection: infer secret type from path and field names (#567)
- TUI: sort entries by type with grouped headers (#567)
- Backup codes: structured data model and migration (#567)

### Fixed

- stdin-value: accept values without trailing newline (#566)
- Git push: use system git for SSH remotes (#566)
- Generated-password field storage: force SecretTypePassword with --generate (#568)
- Goroutine leak in ReencryptAll on early error (#579)

## [v0.7.1] - 2026-06-23

Security hardening, KDF improvements, search-index persistence, and bug
fixes since v0.7.0.

### Security

- **Argon2id zero-key self-heal** — automatically replaces a corrupted
  zero-length Argon2id key derived from `identity.age`, preventing silent
  decryption failures on restored or migrated vaults. KDF state is now
  derived from `identity.age` instead of recomputing on every unlock
  (#516).
- **Harden policy storage and MCP policy loading** — search isolation
  improvements and a resolved gosec gate ensure that policy files and
  MCP-loaded policies cannot be tampered with at rest or in transit
  (#524).
- **Cursor path sanitizer** — escape backslashes first in the cursor
  path sanitizer to prevent path-traversal bypasses via backslash
  sequences (#527).
- **Weak-sensitive-data-hashing** — fix `go/weak-sensitive-data-hashing`
  finding in `internal/vault/search_index.go` by replacing the weak hash
  with a safe alternative (#543, #540).
- **G304 false positive annotation** — annotate a known false positive
  in the KDF doctor check where the file path is user-controlled but
  validated before use (#518).

### Added

- **Search-index persistence** — the search index is now persisted to
  disk and restored on server startup, eliminating a cold-start re-scan
  of the full vault on every `serve` invocation (#532).
- **Manifest rebuild** — a new manifest-rebuild path ensures the vault
  manifest stays consistent after entry create, update, or delete
  operations (#516).
- **Projects v2 board** — a new GitHub Projects v2 board named `Symaira
  Vault` (number 11) is linked to this repository. The board includes a
  `Status` single-select (Todo / In Progress / Done), a `Priority`
  single-select (Urgent / High / Medium / Low), and an `Iteration` field
  with two-week iterations starting `2026-06-16` (v0.7.x, v0.8.x, v0.9.x,
  v0.10.x). The previous Projects v2 board (`symaira-vault`, number 1)
  remains read-only historical context. Tracked issues can now be
  assigned to an iteration alongside the milestone. See #508.

### Fixed

- **Recipients remove no longer revokes access** — removing a recipient
  from the vault no longer invalidates access to entries that were
  already encrypted for that recipient (#537).
- **Password strength by rune count** — measure password strength by
  rune count instead of byte length so multi-byte characters (CJK,
  emoji, accented letters) are counted correctly (#526).

### Changed

- **Search-index refactor** — the search index internals were refactored
  for clarity and the Argon2id KDF path was hardened against edge cases;
  build artifacts were cleaned up (#543).
- **Server-bootstrap cleanup** — the MCP server bootstrap sequence was
  simplified to reduce startup latency and remove dead code (#532).

### CI

- **Pin `docker/*` GitHub Actions** — pin `docker/build-push-action` and
  `docker/login-action` to SHA-pinned versions and fix an invalid
  `github-script` pin to prevent supply-chain drift (#511).

## [v4.0.0] - 2026-05-21

v4.0 reshapes Symaira Vault around AI-agent integration. The CLI becomes a
first-class surface for agents (dual to MCP), agent profiles gain an explicit
tier system, skill packages ship inside the binary, and the MCP server defaults
to a lean 7-tool surface to reduce context-window pollution.

See [docs/migration-v3-to-v4.md](docs/migration-v3-to-v4.md) for the upgrade
guide and [docs/skills/symaira-agent/UPGRADE-TO-V4.md](docs/skills/symaira-agent/UPGRADE-TO-V4.md)
for an AI-agent-ready upgrade prompt. Run `symvault migrate v4 --dry-run` to
preview, then `symvault migrate v4` to apply.

### Breaking changes

- **CLI consolidation.** All AI-integration commands moved under
  `symvault agent`. Replaced: `symvault mcp install`, `symvault mcp-config`,
  `symvault mcp token …`, `symvault mcp-token-rotate`, `symvault agent setup`.
  Deprecation stubs remain in v4.0 (print replacement, exit 2) and will be
  removed in v4.1.
- **MCP tool `openpass_delete` removed** (was an alias for `delete_entry` since
  v2.x). Callers receive `ERR_TOOL_NOT_FOUND`. Use `delete_entry`.
- **Default tier for `symvault agent install` is `safe`** (metadata-only).
  Upgrade explicitly with `symvault agent upgrade <name> --tier standard`.
- **Token `tools: ["*"]` now means "inherit from profile"** instead of "all
  tools the server knows." Profile changes take effect on the next call.
- **MCP `tools/list` lean mode by default** — returns 7 essential tools at
  connect time. Pass `include_all_tools: true` in init or call `openpass_search`
  for the full surface.

### Added — agent integration

- **`symvault agent install <name>`** — single command for agent setup:
  generates scoped token + writes MCP config + drops embedded skill package +
  runs smoke test. Flags: `--auto-detect`, `--tier`, `--http`, `--dry-run`,
  `--skill-only`, `--config-only`, `--force`, `--output json|yaml|text`.
- **`symvault agent upgrade <name> --tier <tier>`** — explicit, audited tier
  change with interactive diff. Non-interactive `--yes --reason "…"` requires a
  reason for the audit trail. Optional `--rotate-token`.
- **`symvault agent uninstall <name>`** — removes profile, token, skill, and
  MCP config entry; skill files without the Symaira Vault sentinel are preserved.
- **`symvault agent doctor <name>` / `--all`** — end-to-end diagnostic for one
  or all agent integrations; detects skill drift via hash comparison.
- **`symvault agent list`** — installed agents with tier, token status, last-seen.
- **`symvault agent token new|list|revoke|rotate <name>`** — token management
  per agent.
- **`symvault agent audit <name>` / `audit self`** — per-agent audit log with
  `--since` and `--format table|json`.
- **`symvault agent profile show|edit|export <name>`** — agent profile
  inspection and editing in `$EDITOR` with schema validation + confirmation.
- **`symvault agent skill export|refresh <agent>`** — pack skill for org
  distribution or re-render in place.
- **`symvault agent whoami --output json`** — CLI form of the `openpass_whoami`
  MCP tool.
- **`symvault agent prompt <path>.<field>`** — CLI form of `secure_input`.
- **`symvault agent request <path>.<field> --reason "…"`** — CLI form of
  `request_credential`.

### Added — MCP tools

- **`openpass_whoami`** — agent self-introspection: tier, allowed paths,
  quotas, available tools, vault status, CLI-alternative hint. Available in
  every tier; agents should call once per session.
- **`openpass_audit_self`** — agents read their own recent audit events
  (success, denied, redacted). Other agents' trails are not exposed.
- **`openpass_search`** — discover and on-demand-load tools by intent string.
  Returns matching tool spec inline plus `cli_alternative` for each match.
- **Lean-mode `tools/list`** — 7-tool default surface (`openpass_whoami`,
  `openpass_search`, `health`, `find_entries`, `get_entry_metadata`,
  `request_credential`, `openpass_audit_self`); ~83% less initial context.
- **Structured error responses** — every MCP error now returns
  `{ code, message, hint, details, doc }` with codes from
  `internal/mcp/errors/codes.go` (`ERR_PATH_FORBIDDEN`, `ERR_TOOL_NOT_ALLOWED`,
  `ERR_APPROVAL_DENIED`, `ERR_QUOTA_EXCEEDED`, …).
- **Tool descriptions for LLMs** — every tool documented in
  `internal/mcp/tooldocs/<tool>.md` with `USE WHEN`, `DON'T USE WHEN`, `INPUT`,
  `OUTPUT`, `COMBINES WELL WITH`, `EXAMPLE` sections.
- **`find_entries` returns mini-metadata inline** — `path`, `name`, `updated`,
  `version`, `score` per hit; saves repeat `get_entry_metadata` round-trips.

### Added — tier system

- **Three tier presets** in `internal/config/presets.go`: `safe` (alias for
  `read-only`), `standard`, `admin`. Each is snapshot-tested to prevent silent
  drift.
- **`safe` (default)** — metadata-only tools, no writes, no clipboard/autotype,
  no commands, deny-mode approvals, strict redaction.
- **`standard`** — adds value-read, write, clipboard, autotype, prompts; uses
  `prompt`-mode approvals for destructive ops.
- **`admin`** — adds command execution, profile management, exposes
  value-returning tools; prompts only on destructive ops.
- **Audit events** for tier lifecycle: `AGENT_INSTALLED`, `AGENT_TIER_CHANGED`,
  `AGENT_TIER_CHANGE_DENIED`, `AGENT_TOKEN_ROTATED`, `AGENT_UNINSTALLED`,
  `AGENT_QUOTA_HIT`.

### Added — skill packages

- **Per-agent skills embedded in the binary** via `internal/agentskill/assets/`
  with templates for `hermes`, `claude-code`, `codex`, `opencode`, `openclaw`,
  plus a `common/` base.
- **Sentinel-based lifecycle** — frontmatter `managed_by: symvault` +
  SHA-256 hash. Install/refresh/uninstall only touch files with the sentinel;
  user-edited skills are preserved unless `--force` is passed.
- **Deterministic rendering** — golden-file tests in
  `internal/agentskill/testdata/` enforce byte-identical re-renders.
- **Per-agent paths** resolved automatically (`~/.claude/`, `~/.codex/`,
  `~/.config/opencode/`, `~/.hermes/`, `~/.openclaw/`).

### Added — CLI as agent surface

- **`OPENPASS_AGENT=<name>` environment variable** applies the agent profile
  (allowed paths, redaction, quotas, audit) to every CLI call. Same enforcement
  logic as MCP.
- **`internal/agentctx/`** — shared profile-context loader used by both CLI
  and MCP dispatch paths; eliminates duplicate enforcement code.
- **`internal/quotas/`** — file-lock-based shared quota counter between CLI
  and MCP; both paths increment the same `~/.openpass/state/quotas/<agent>.json`.
- **Standardized exit codes** on every command:
  0/1/2/10/11/12/13/14/15.
- **`--output text|json|yaml`** on every command; JSON output is the contract
  for agent-driven CLI calls.

### Added — migration

- **`symvault migrate v4 [--dry-run] [--yes]`** — classifies existing v3
  profiles into tiers, computes skill drift, backs up `config.yaml` to
  `config.yaml.bak.v3-<timestamp>`, renders skill packages, re-validates token
  registry, prints summary. Idempotent.
- **Profile classification:** `canRunCommands=true → admin`; `canWrite=true`
  and `canUseClipboard=true → standard`; metadata-only → `safe`; profiles
  with redact-field overrides that don't match a preset → `custom`.
- **`docs/migration-v3-to-v4.md`** — full user-facing upgrade guide.
- **`docs/skills/symaira-agent/UPGRADE-TO-V4.md`** — AI-agent-ready prompt
  to drive the upgrade end-to-end.

### Security

- Memory hygiene: TOTP secret, OPENPASS_PASSPHRASE, OPENPASS_MCP_TOKEN string
  backing arrays wiped after read; passphrase wiping via `[]byte` instead of
  `unsafe.StringData`; legacy passphrase wiped after migration (#154, #155,
  #158, #159, #177).
- Generated passwords protected with `SecureString` (mlock'd mmap) (#156).
- `SafeMkdirAll` hardened against symlink-traversal attacks (#157).
- `unsafe.StringData`/`unsafe.Slice` removed from TOTP input handling.
- Prompt-injection hardening: 4 fixes + threat model + e2e tests; per-tool
  `redactFields`, registry hash, tool-chain anomaly detection, import
  quarantine (#91-95, #97).
- API response sanitization for `execute_api_request` (#57, #62).
- `generate_totp` hardened: default clipboard, return-value gated on approval
  (#59).
- 32 + 27 + 15 + 6 + 5 gosec/code-scanning alerts resolved across
  the v3→v4 cycle (#121, #122, #123, #137 et al).

### Fixed

- `--dry-run` no longer creates real tokens in `mcp install` (#68).
- Token registry reloads when the file changes on disk (#67).
- Opencode install uses the correct root key and adds required fields (#66).
- `symvault auth status --output json` uses `PrintResult` instead of the
  deprecated `PrintJSON` (#180).
- `migrateLegacyEntries` walks skip `IsNotExist` errors instead of bailing
  out.
- 2 `goconst` lint findings in `internal/config/config_load.go` and
  `config_merge.go` resolved by reusing existing constants.

### Performance

- `EnforceRetention` uses `os.ReadDir` instead of `filepath.Glob`
  (orders-of-magnitude faster on large vaults) (#161).

### Refactored

- `init()` functions replaced with explicit package-level initialization
  (#162).
- `copyAgentProfiles` replaced with JSON deep-copy (#178).
- Session passphrase wiping uses `[]byte` instead of `unsafe.StringData`
  (#177).

### Documentation

- Expanded error-wrapping conventions in `CONTRIBUTING.md` (#163).
- Added CVE monitoring guidance for the deferred ProtonMail/go-crypto
  transitive dependency (#179).
- Added v4 release checklist (`docs/release-checklist-v4.md`).

## [v3.0.0] - 2026-05-15

### Added

- **Security: MCP response hardening** — new `taint.Untrusted` typesystem provides compile-time safety boundary between trusted and untrusted data; all MCP responses pass through `SanitizeForMCP` chokepoint; new `EmbedAsData()` helper wraps untrusted content in safe `<data>` tags; all 12 prompt injection points migrated to `EmbedAsData` (#38, #40)
- **Security: typed vault accessors** — `FieldUntrusted()`, `TagsUntrusted()`, `UsageHintUntrusted()` return `taint.Untrusted` values with provenance tracking; `SecretHandle` type with `ParseSecretHandle()` for `op://` path resolution; `HandleResolver` interface (#39)
- **Security: `CanReadValues` profile option** — gates `get_entry_value` behind explicit agent permission; `requireApproval()` helper with `Intent` struct, `ApprovalMode` (none/auto/deny/prompt), and audit-logged approval/rejection events (#40)
- **Security: custom Go vet analyzer (`passlint`)** — detects `fmt.Print*/Sprintf/Fprint*` with `taint.Untrusted` args; integrated into CI via `make vet` (#42)
- **Terminal output hardening** — all TUI, Doctor, and CLI output sanitized through `render.ForTerminal()` and `ForTerminalLine()` (#41)
- OAuth refresh token grant (RFC 6749 §6) with configurable TTLs (`ScopedToken` gains `RefreshTokenHash`/`RefreshExpiresAt`; `CreateWithRefresh()`/`RotateViaRefreshToken()`; single-use rotation) (#46)
- Persistent OAuth client registry — client registrations survive server restarts via JSON persistence (`oauthClientStore.Load()`/`Save()`); optional TTL with background expired-client cleanup (#45)
- Config options `mcp.oauth.access_token_ttl` (default 24h) and `mcp.oauth.refresh_token_ttl` (default 720h/30d) with file config + merge support (#46)
- Nix flake for NixOS/Nix support — `nix run github:danieljustus/symaira-vault` with `buildGoModule` package, default app, and dev shell (#36)
- New `internal/ui/render` package with `ForTerminal()`, `QuoteForTerminal()`, `ForTerminalLine()` sanitizers
- New `internal/mcp/render.go` with `RenderChokepoint` and `SanitizeForMCP()`

### Changed

- **Breaking: MCP `get_entry` response format** — `fields` now `[]map[string]{name, handle, kind}` instead of `[]string`; each field includes type-inferred `kind` (string, number, boolean, totp, object, null) (#40)
- **Breaking: `include_value` removed** — `handleGet` returns metadata only; `handleSanitizeOutput` delegates to `SanitizeForMCP` chokepoint (#42)
- **Breaking: prompt format migrated** — all user-supplied values in MCP prompts are now wrapped in `<data label=..>` tags with `(data)` annotation, removing `%s`/`%q` injection risk (#40)
- OAuth docs updated to reflect live OAuth implementation (removed "501 Not Implemented" claims) (#47)
- Agent integration docs: added OAuth DCR section with opencode configuration example (#47)
- `get_entry_metadata`: `UsageHint` sanitized through `SanitizeForMCP`
- `list_entries`/`find_entries`: `Path` and `UsageHint` sanitized through `SanitizeForMCP`
- `set_entry_field`/`delete_entry`: use `requireApproval()` instead of `requiresApproval`
- Bumped `github.com/mattn/go-runewidth` from v0.0.19 to v0.0.23 (#44)
- Bumped `actions/upload-artifact` from 4 to 7 (#43)
- `gocyclo` complexity threshold adjusted to 30 for existing codebase

### Fixed

- OAuth error response: `unauthorized_client` → `invalid_client` with `WWW-Authenticate` header (#45)
- Nix `vendorHash` resolved for reproducible builds (#36)
- `err` shadowing in `handlerForAgent` goroutine closure
- `gofmt` formatting across `config.go`, `taint_test.go`, `schema.go`, `token.go`, `oauth.go`, and test files
- `errcheck`: handle `fmt.Fprintf` return values in `taint.go`
- `goconst`: use `SecretTypePassword` constant in `types.go`
- `govet shadow`: rename `err` variables in `tools_delete.go` and `tools_get.go`
- `prealloc`: preallocate slice with capacity in `approval_helper.go`
- `unconvert`: remove unnecessary `string()` conversion
- `unused`: remove dead `buildVaultResolver` function
- Skip file permission assertion on Windows (`chmod` is no-op on Windows)
- `goimports`: formatting on `passlint_test.go`

## [v2.9.0] - 2026-05-13

### Added

- Weak password support: `AssessPasswordStrength` (non-blocking) alongside `ValidatePasswordStrength`, weak passwords accepted with confirmation in TTY mode, `--force` for scripted use, automatic `weak-password` tag on entries, and new doctor checks `password.strength` and `password.reuse` (#35)
- Centralized TUI theme system with visual polish and Esc-to-confirm (#33)
- Doctor enhancements: tag-based check filtering (`--quick`), 9 new checks (auto-type backend, clipboard, daemon, MCP server, dynamic secrets, agents, secure UI, pre-commit hooks, session keyring), `--fix-dry-run` flag, schema_version output (#31)
- Agent auto-install support for Codex and OpenCode alongside existing Claude Code config (#32)
- Theme symbols and styletheme packages for consistent UI styling

### Changed

- Wizard UX improvements: summary highlight, MultiDevice default to No, Enter-to-save on empty textarea, progress spinner with step counter, resume prompt with file age, passphrase autofocus, vault path validation, resume file moved to UserCacheDir with 0600 perms (#30)
- TOML config reader/writer (`FormatTOML` constant) for agent config generation

### Fixed

- Security: OAuth flow now requires client registration, TTY consent, and returns scoped tokens (#21)
- Security: `list_shares` scoped to calling agent instead of showing all grants (#22)
- Security: authorization gates (CanRunCommands, allowlist, approval) on `generate_dynamic_secret` (#23)
- Security: passphrase heap copy eliminated via `unsafe.String` aliasing before Wipe (#26)
- Security: Origin header warning + `approve_share` self-approval check (#27, #29)
- Security: global cooldown replacing per-guess failed-attempts map (#25)
- Removed `generate_dynamic_secret` tool (dead code — engines never registered) (#24)
- Removed duplicate `logAuditWithToken` helper (#28)
- Resolved 13 golangci-lint issues (errcheck, goconst, gocritic, govet, unused)
- Added timeout to `checkSessionKeyring` to prevent hang on headless macOS CI
- Lowered coverage threshold to 68.0% to match current baseline
- Added #nosec annotations for gosec G103/G304 false positives (10 alerts)
- gofmt formatting fixes across test files

## [v2.8.2] - 2026-05-12

### Fixed

- Resolve gosec code scanning alerts (G115, G302, G304):
  - Add overflow bounds check for int32 conversion in `SetTestScryptWorkFactor`
  - Fix nosec annotation format for directory permissions check
  - Fix nosec annotation format for controlled file read

## [v2.8.1] - 2026-05-12

### Fixed

- Accept `application/json; charset=utf-8` Content-Type in OAuth dynamic client registration
- Security hardening, concurrency locking, and audit error handling
- Resolve golangci-lint errors (prealloc, errorlint, errcheck)
- Fix test helper vars and Windows LockFileEx test skipping

## [v2.8.0] - 2026-05-12

### Added

- MCP **Prompts** capability with four slash commands surfaced in Claude Code, OpenCode, Hermes and other MCP clients: `add-credential`, `rotate-credential`, `find-and-use`, `share-credential`. Each prompt renders a guided workflow that the agent follows step-by-step (e.g. `/mcp__openpass__add-credential` walks the agent through collecting a new secret without ever exposing the value)
- `request_credential` MCP tool — the agent calls this when it discovers a credential is missing from the vault during a task; the user gets a native input dialog, types the value, and it lands in the vault without ever transiting the chat
- New `internal/secureui` package providing cross-platform secure input: native macOS dialogs via `osascript`, Linux dialogs via `zenity` or `kdialog`, Windows credential prompts via PowerShell `Get-Credential`, with the existing TTY backend as a fallback. Backend selection honors a new `OPENPASS_SECUREUI=tty|gui|none` environment override
- `auth_rotate` CLI command for credential rotation
- `verify` CLI command for vault integrity checks
- `internal/audit/keystore` with OS-level and fallback backends
- `internal/crypto/diceware` passphrase generator with EFF large wordlist
- Multi-device QR pairing in wizard
- Wizard state persistence
- Vault manifest for metadata tracking
- OAuth well-known endpoints for MCP server discovery

### Changed

- `secure_input` MCP tool is now available in HTTP mode as well, provided the host has a native dialog backend (previously stdio + TTY only)
- Server initialize response now advertises the `prompts` capability so clients enable the slash-command surface
- Doctor checks expanded for crypto KDF modern status and keystore health
- Vault entry, lock, reencrypt, and search improvements

## [v1.0.0] - 2026-04-22

Initial stable Symaira Vault release.

### Added

- Age-based encrypted vault storage with passphrase-protected identity files
- CLI commands for initializing vaults, adding, setting, getting, listing, finding, editing, deleting, and generating entries
- TOTP support for storing seeds and generating one-time codes
- Clipboard copy support with automatic clearing
- Session caching through the operating system keyring
- Git integration for vault history and synchronization
- Multi-recipient vault support for shared access
- MCP server support over stdio and local HTTP transports
- Agent profiles, path restrictions, write controls, metadata-only reads, and TOTP-safe redaction
- HTTP MCP bearer token authentication, request validation, health checks, and Prometheus metrics
- JSON output for automation-friendly CLI use
- Shell completions and generated manual pages
- Linux package, archive, and checksum release automation
- CI coverage checks, race tests, smoke tests, vulnerability scanning, and linting

### Security

- Entry files are encrypted independently with age X25519 and ChaCha20-Poly1305
- Passphrases are read through terminal password prompts and are not stored in plain text
- HTTP MCP binds to `127.0.0.1` by default and requires bearer token authentication
- Release checksums are published for artifact verification

## [v1.1.0] - 2026-04-23

Major update with vault improvements, self-update mechanism, and enhanced MCP transport.

### Added

- Update check command (`symvault update check`) for detecting newer releases
- Self-update mechanism for managing Symaira Vault installations
- MCP server stdio transport support for local agent integration
- Session management commands (`symvault unlock`, `symvault lock`) with configurable TTL
- Release smoke tests for validating published artifacts
- Installer scripts for cross-platform installation (`install.sh`, `install.ps1`)

### Changed

- Vault structure refactored to use `entries/` subdirectory for organized storage
- Entry format updated to structured YAML with individual file encryption
- Removed index cache in favor of direct filesystem operations
- Improved handler concurrency for better performance
- Enhanced context propagation throughout the codebase

### Fixed

- Audit error logging improved for better diagnostics

## [v1.1.1] - 2026-04-24

Documentation updates.

### Changed

- Updated documentation images and README content

## [v1.1.2] - 2026-04-24

Documentation fixes.

### Changed

- Additional documentation images and README updates (same commit as v1.1.1)

## [v1.1.3] - 2026-04-24

CI configuration fix.

### Fixed

- Skipped Homebrew tap publishing workflow until GitHub PAT is properly configured

## [v1.1.4] - 2026-04-24

CI fix for release validation.

### Fixed

- Fixed release smoke tests to properly validate published artifacts

## [v1.2.0] - 2026-04-24

Audit, backup, and security hardening release.

### Added

- Backup and restore commands with automated test coverage
- Audit log support and broader integration test coverage for vault operations

### Changed

- Enabled Homebrew tap publishing through the release workflow
- Raised package test coverage across vault, session, update, git, and audit paths

### Fixed

- Resolved CI lint failures and a serve race condition
- Fixed generated coverage artifact handling in Git ignores

### Security

- Hardened file handling against path traversal, symlink TOCTOU, and unsafe permissions
- Addressed gosec findings for integer conversion and weak crypto hash usage

## [v1.3.0] - 2026-04-26

MCP, vault search, and backup hardening release.

### Added

- Concurrent vault search with scoped `FindWithOptions` support
- Trusted proxy support for MCP HTTP deployments
- TOTP secret validation before storing credentials

### Changed

- Metrics endpoint authentication now respects loopback vs non-loopback bind security

### Fixed

- Password generation stores entries through the vault entry path helper

### Security

- Hardened backup restore against symlink and permission vulnerabilities
- Fixed additional integer overflow findings in backup restore handling

## [v2.0.0] - 2026-04-28

Platform expansion, transport hardening, and developer experience release.

### Added

- FreeBSD support with in-memory encrypted session cache fallback (AES-256-GCM)
- Scoop distribution channel for Windows
- TLS configuration support for update checker and HTTP MCP
- Batch MCP operations for efficient multi-entry workflows
- Quiet mode flag (`-q` / `--quiet`) for script-friendly output
- Sentinel errors and restructured exit codes for reliable automation
- Password normalization and enhanced TOTP metadata support
- Improved in-memory session cache with configurable expiration
- Graceful OS keyring fallback to memory cache when keyring is unavailable

### Changed

- Go version bumped to 1.26.3
- Comprehensive CI documentation with lint gates and FreeBSD guidance

### Fixed

- FreeBSD cross-compilation by isolating go-keyring imports
- golangci-lint findings across bodyclose, errorlint, shadow, and staticcheck
- Session prompt logic now checks active session before requesting passphrase

## [v2.2.0] - 2026-05-05

Autotype, secure secret execution, MCP token management, and session hardening release.

### Added

- Cross-platform autotype package for automatic password entry (macOS, Linux, Windows)
- MCP tools for autotype and clipboard operations
- Secure wrap key and encrypted identity storage in vault sessions
- Vault legacy mode detection for migration optimization
- Extended secure memory wipe to decrypted entries and additional paths
- `symvault run` command for executing commands with vault secrets as environment variables
- MCP tools for command execution with secret injection
- `CanRunCommands` permission for agent profiles
- MCP scoped token management with fine-grained access control
- Token registry with SHA-256 hashed storage
- `symvault mcp token` CLI commands (create, list, revoke)
- Tool registry for introspecting available MCP tools
- Scoped token authentication integrated into HTTP server authorization
- Fuzz test coverage for importer path normalization
- Windows arm64 to distribution platform matrix
- Installation problem issue template

### Changed

- Updated config schema with `PrintByDefault` and `LegacyMode` fields
- Moved OpenTelemetry dependencies to direct in go.mod
- Enhanced MCP tool registration across all tools
- Refactored touchid session handling
- Improved metrics infrastructure

### Fixed

- Resolved golangci-lint v2 compatibility failures across the codebase
- Fixed pre-existing lint issues: shadowed variables, copylocks, errorlint, exhaustive switches
- Fixed gofmt formatting and Windows path test failures in CI
- Added gosec nosec annotation for intentional subprocess execution
- Fixed macOS keychain hang in CI by stubbing session save identity
- Updated ADR-0003 with completed memory wipe phases

## [v2.2.1] - 2026-05-05

Documentation and bug fix release.

### Added

- Extended comparison table with 1Password, Bitwarden, and pass including accurate pricing, features, and legal disclaimers
- AI chat anti-pattern documentation highlighting the risks of pasting secrets into chat interfaces

### Changed

- Updated README comparison section with a comprehensive five-column feature matrix
- Revised MCP documentation to reflect v2.2.0 features

### Fixed

- Improved argument validation for auth set command with custom validation replacing cobra.ExactArgs, showing help on invalid input

## [v2.3.0] - 2026-05-06

Interactive form, secure memory handling, and MCP token migration release.

### Added

- Interactive Bubble Tea form for guided password entry creation
- Auto-migration of legacy MCP tokens to scoped tokens for enhanced security
- cliout package for consistent colored output with --quiet and NO_COLOR support
- Service interface abstraction in vault service layer

### Changed

- Refactored vault service errors into consolidated error types
- Extracted SafeWriteFile utility to break import cycles across packages
- Upgraded charmbracelet/bubbles to v1.0.0, bubbletea to v1.3.10, and lipgloss to v1.1.0
- Bumped prometheus/common dependency to v0.67.5

### Fixed

- Secret keys and passphrases are now wiped from heap after use
- Atomic file writes via SafeWriteFile pattern for crash-safe vault and config operations
- Touch ID now checks keychain item existence before prompting, preventing double authentication
- Resolved Windows test flakiness and data races in crypto Wipe operations
- Fixed gosec linting violations across the codebase

## [v2.4.0] - 2026-05-07

Daemon mode, device pairing, and multi-device synchronization release.

### Added

- Background daemon mode for persistent MCP server operation
- Device pairing workflow for linking multiple devices to the same vault
- New CLI commands: device, remote, sync, migrate, and serve-install
- Device support in vault and config layers with entry re-encryption for device-specific identities
- Enhanced search functionality for improved entry discovery
- Server handler improvements in MCP layer with bootstrap logic and refined service layer
- macOS notarization documentation and service management scripts

### Changed

- Updated README with multi-device workflow documentation
- Improved server bootstrap sequence for reliable daemon startup
- Refactored input handling across CLI commands for consistency

## [v2.5.0] - 2026-05-08

Dynamic secrets, secret sharing, template engine, and audit integrity release.

### Added

- AWS and PostgreSQL dynamic secret support with automatic lease management and rotation
- Agent-to-agent secret sharing with human approval workflow including ShareStore, approve, revoke, and list tools with full audit integration
- Template engine for secret generation with variable substitution support
- HMAC chain for audit log integrity with chained HMAC per entry and VerifyLogIntegrity function
- Output sanitization for MCP tools to redact secrets before LLM chat interactions
- New sanitize_output MCP tool for secret-safe agent communication
- Editor plugin build targets for IDE integration

### Changed

- Upgraded Go to 1.26.3, fixing eight CVEs (CVE-2026-39820, CVE-2026-39823, CVE-2026-33811, CVE-2026-39826, CVE-2026-42499, CVE-2026-39825, CVE-2026-39836, CVE-2026-33814)
- Refactored autotype string escaping into shared utilities for macOS and Windows

### Fixed

- Hardened crypto with explicit scrypt work factor configuration
- Added ZIP bomb protection in the importer for safe data migration
- Enforced secure deletion of temporary files
- Protected mcp-tokens.json as a runtime path in Git operations
- Resolved Windows CI failures and lint warnings across gosec and gofmt

## [v2.7.0] - 2026-05-11

KDF configuration, vault file locking, MCP security hardening, and platform diagnostics release. Supersedes all v2.6.0 changes (tagged but unreleased).

### Added

- Doctor command for vault health diagnostics including init check, config parsing, identity encryption, permissions, auth, session cache, Git, recipients, MCP tokens, audit log, update check, and vault size, with --no-network option and JSON and text output
- Interactive setup wizard with guided TUI for vault initialization covering passphrase, authentication, agents, backup, multi-device, recipients, profile, sync, and passphrase strength meter
- Scrypt KDF configuration parameter for age passphrase encryption
- Vault file locking using Unix flock and Windows LockFileEx with automatic cleanup on process exit
- OAuth well-known endpoints for MCP server discovery and integration
- Build tag infrastructure for platform-specific feature compilation
- Dynamic shell completion for entry names in symvault get, symvault delete, and related commands
- Hermes and OpenClaw safe adoption guidance documentation
- Expanded test coverage across multiple packages to reach the 70% threshold

### Changed

- Consolidated --json flag onto a persistent --output flag, with --json still functional but deprecated with a warning
- Go toolchain pinning for reproducible MCP agent builds
- Improved MCP agent integration test isolation and port allocation

### Fixed

- Suppressed ANSI color codes when stderr is not a TTY for scripted and piped usage
- Editor resolution now uses LookPath with a fallback chain of EDITOR, sensible-editor, vi, nano, and notepad
- Entry display truncation now operates on rune width instead of byte count for correct multi-byte character rendering
- WriteEntry is now atomic via temporary file write, fsync, and rename
- Command output redaction in MCP agent tests
- Resolved golangci-lint findings across copyloopvar, errcheck, gocyclo, goconst, revive, staticcheck, and unparam

### Performance

- Cached parsed vault configuration by modification time to avoid repeated file reads
- Skipped legacy top-level directory walk when LegacyMode is disabled

### Security

- Autotype now passes passwords via stdin instead of command-line arguments to prevent exposure in process listings
- MCP server now requires TLS or explicit opt-in for non-loopback bind addresses
- Capped RateLimiter map size with LRU eviction to prevent memory exhaustion attacks
- Added loud warning on legacy token migration with wildcard scope

## [v2.1.0] - 2026-04-29

Interactive TUI, vault management, and observability release.

### Added

- Interactive TUI using bubbletea for intuitive vault browsing and management
- Import command for migrating from 1Password, Bitwarden, pass, and CSV
- Config command with JSON schema validation for structured settings
- Profile command for multi-vault management and switching
- Auth command for passphrase and biometric (Touch ID) authentication setup
- Vault service layer for cleaner separation of concerns
- OpenTelemetry tracing support for operation observability
- Structured logging package with configurable verbosity
- Diag command for runtime metrics and environment inspection
- Windows path sanitization in importer to strip invalid characters

### Changed

- Refactored MCP server into focused files for maintainability
- Moved clipboard package to `internal/clipboard` for better organization
- Updated project documentation and generated man pages

### Fixed

- Resolved golangci-lint v2 compatibility issues
- Fixed Ubuntu CI session caching test flakiness
- Corrected release workflow environment variable duplication

[v1.0.0]: https://github.com/danieljustus/symaira-vault/releases/tag/v1.0.0
[v1.1.0]: https://github.com/danieljustus/symaira-vault/releases/tag/v1.1.0
[v1.1.1]: https://github.com/danieljustus/symaira-vault/releases/tag/v1.1.1
[v1.1.2]: https://github.com/danieljustus/symaira-vault/releases/tag/v1.1.2
[v1.1.3]: https://github.com/danieljustus/symaira-vault/releases/tag/v1.1.3
[v1.1.4]: https://github.com/danieljustus/symaira-vault/releases/tag/v1.1.4
[v1.2.0]: https://github.com/danieljustus/symaira-vault/releases/tag/v1.2.0
[v1.3.0]: https://github.com/danieljustus/symaira-vault/releases/tag/v1.3.0
[v2.0.0]: https://github.com/danieljustus/symaira-vault/releases/tag/v2.0.0
[v2.1.0]: https://github.com/danieljustus/symaira-vault/releases/tag/v2.1.0
[v2.2.0]: https://github.com/danieljustus/symaira-vault/releases/tag/v2.2.0
[v2.2.1]: https://github.com/danieljustus/symaira-vault/releases/tag/v2.2.1
[v2.3.0]: https://github.com/danieljustus/symaira-vault/releases/tag/v2.3.0
[v2.4.0]: https://github.com/danieljustus/symaira-vault/releases/tag/v2.4.0
[v2.5.0]: https://github.com/danieljustus/symaira-vault/releases/tag/v2.5.0
[v2.7.0]: https://github.com/danieljustus/symaira-vault/releases/tag/v2.7.0
[v3.0.0]: https://github.com/danieljustus/symaira-vault/releases/tag/v3.0.0
[v2.9.0]: https://github.com/danieljustus/symaira-vault/releases/tag/v2.9.0
[v2.8.2]: https://github.com/danieljustus/symaira-vault/releases/tag/v2.8.2
[v2.8.1]: https://github.com/danieljustus/symaira-vault/releases/tag/v2.8.1
[v2.8.0]: https://github.com/danieljustus/symaira-vault/releases/tag/v2.8.0
[v0.9.0]: https://github.com/danieljustus/symaira-vault/releases/tag/v0.9.0
[Unreleased]: https://github.com/danieljustus/symaira-vault/compare/v0.29.0...HEAD
[v0.29.0]: https://github.com/danieljustus/symaira-vault/compare/v0.28.0...v0.29.0
[v0.28.0]: https://github.com/danieljustus/symaira-vault/compare/v0.27.2...v0.28.0
[v0.27.2]: https://github.com/danieljustus/symaira-vault/compare/v0.27.1...v0.27.2
[v0.27.1]: https://github.com/danieljustus/symaira-vault/compare/v0.27.0...v0.27.1
[v0.27.0]: https://github.com/danieljustus/symaira-vault/compare/v0.26.2...v0.27.0
[v0.26.2]: https://github.com/danieljustus/symaira-vault/compare/v0.26.1...v0.26.2
[v0.26.1]: https://github.com/danieljustus/symaira-vault/compare/v0.26.0...v0.26.1
[v0.26.0]: https://github.com/danieljustus/symaira-vault/compare/v0.25.0...v0.26.0
[v0.25.0]: https://github.com/danieljustus/symaira-vault/compare/v0.24.1...v0.25.0
[v0.24.1]: https://github.com/danieljustus/symaira-vault/compare/v0.24.0...v0.24.1
[v0.24.0]: https://github.com/danieljustus/symaira-vault/compare/v0.23.2...v0.24.0
[v0.23.2]: https://github.com/danieljustus/symaira-vault/releases/tag/v0.23.2
[v0.23.1]: https://github.com/danieljustus/symaira-vault/releases/tag/v0.23.1
[v0.23.0]: https://github.com/danieljustus/symaira-vault/releases/tag/v0.23.0
[v0.22.1]: https://github.com/danieljustus/symaira-vault/releases/tag/v0.22.1
[v0.22.0]: https://github.com/danieljustus/symaira-vault/releases/tag/v0.22.0
[v0.21.1]: https://github.com/danieljustus/symaira-vault/releases/tag/v0.21.1
[v0.21.0]: https://github.com/danieljustus/symaira-vault/releases/tag/v0.21.0
[v0.20.0]: https://github.com/danieljustus/symaira-vault/releases/tag/v0.20.0
[v0.16.1]: https://github.com/danieljustus/symaira-vault/releases/tag/v0.16.1
[v0.15.2]: https://github.com/danieljustus/symaira-vault/releases/tag/v0.15.2
[v0.15.0]: https://github.com/danieljustus/symaira-vault/releases/tag/v0.15.0
[v0.15.1]: https://github.com/danieljustus/symaira-vault/releases/tag/v0.15.1
[v0.15.3]: https://github.com/danieljustus/symaira-vault/releases/tag/v0.15.3
[v0.15.4]: https://github.com/danieljustus/symaira-vault/releases/tag/v0.15.4
[v0.15.5]: https://github.com/danieljustus/symaira-vault/releases/tag/v0.15.5
[v0.10.0]: https://github.com/danieljustus/symaira-vault/releases/tag/v0.10.0
[v0.10.1]: https://github.com/danieljustus/symaira-vault/releases/tag/v0.10.1
[v0.11.0]: https://github.com/danieljustus/symaira-vault/releases/tag/v0.11.0
[v0.11.1]: https://github.com/danieljustus/symaira-vault/releases/tag/v0.11.1
[v0.12.0]: https://github.com/danieljustus/symaira-vault/releases/tag/v0.12.0
[v0.12.1]: https://github.com/danieljustus/symaira-vault/releases/tag/v0.12.1
[v0.13.0]: https://github.com/danieljustus/symaira-vault/releases/tag/v0.13.0
[v0.14.0]: https://github.com/danieljustus/symaira-vault/releases/tag/v0.14.0
