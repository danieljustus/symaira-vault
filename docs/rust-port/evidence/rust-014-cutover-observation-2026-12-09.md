# RUST-014 cutover observation (ledger closeout, 2026-12-09)

Scope: the maintainer rescope of #1256 on 2026-12-09. The stable Rust-only
cutover has shipped; this record closes RUST-013 and RUST-014 in
`docs/rust-port/work-items.json`. FFI-002 (#1251, the S5.5 host-app
measurement on a physical iPhone) stays tracked under RUST-012 and does not
block this closeout.

## Releases since the Rust-only prerelease

Read from the GitHub releases API on 2026-12-09 (published, not draft).

| Tag | Published (UTC) | Kind | Release workflow |
|---|---|---|---|
| v0.24.0-rc.1 | 2026-11-10T00:10:57Z | prerelease | readback `release-readback-v0.24.0-rc.1.json` |
| v0.24.0 | 2026-11-11T04:32:21Z | stable | Release run 42954737317: success |
| v0.24.1 | 2026-11-11T18:50:53Z | stable | Release run 43073321084: success |
| v0.25.0 | 2026-11-16T21:42:07Z | stable | Release run 43955345108: success |
| v0.26.2 | 2026-12-05T06:28:57Z | stable | Release run 47480384882: failure after publishing: only the post-release `Smoke Test (Homebrew tap)` job failed |
| v0.27.0 | 2026-12-08T21:27:50Z | stable | Release run 48148147460: success |

Tags `v0.26.0` and `v0.26.1` exist, but their release runs (47399387643,
47469603585) failed before publishing, so no release was created for them;
their changes shipped with `v0.26.2` (CHANGELOG). Every published release is Rust-only:
Go was removed by #1575 (ADR 0036) before `v0.24.0`, and the CoreKit consumer
record lists `go_status: retired` since `v0.27.0`. Homebrew installs the Rust
cask (`danieljustus/homebrew-tap#90`, cask 0.27.0, SHA-256 equal to the
release asset).

## Regression search

Query: every issue in this repository created from 2026-11-11 (the `v0.24.0`
release day) up to #1732 (created 2026-12-09T13:37Z), 67 issues, read through
the GitHub search API. Titles were checked for parity, compatibility,
regression, corruption, data loss, migration, backup, restore, decrypt and
vault open; the 31 issues labelled `bug` are listed below in full. #1733,
filed later that day for a CI trigger gap (contract workflows skipped direct
pushes to main), is after the cutoff and is no data-compatibility or parity
issue either.

Result: no issue reports a vault written by the Go implementation that a Rust
release fails to open or changes, a data loss, or a parity regression against
the frozen Go oracle. The bugs in the window are behaviour, tooling and CI
defects of the Rust implementation and its release pipeline; all but #1618 (a
CI snapshot diagnostic awaiting a recurrence) are closed as completed. The
data-safety contract that guards the first Rust mutation of a Go-created
vault (DIST-005, `make data-safety-differential`) is unchanged and stays
PASS (local) in `docs/rust-port/contract-matrix.md`.

| Issue | Created | State | Title |
|---|---|---|---|
| #1601 | 2026-11-11 | closed (completed) | make rust-coverage writes one profraw per process and can fill the build volume |
| #1602 | 2026-11-11 | closed (completed) | http_budget_combinations replay is flaky under CI load |
| #1603 | 2026-11-11 | closed (completed) | Dependabot cargo bumps leave fuzz/Cargo.lock stale and fail CI --locked |
| #1604 | 2026-11-15 | closed (completed) | Surface empty allowed_paths as an access error instead of an empty find result |
| #1606 | 2026-11-16 | closed (completed) | import review promote: auto-commit fails for the never-committed quarantine entry and leaves manifest.age uncommitted |
| #1607 | 2026-11-16 | closed (completed) | Dependency Scan fails: quinn-proto 0.11.18 and quinn-udp 0.5.15 advisories (RUSTSEC-2026-0523, -0524, -0538) |
| #1610 | 2026-11-16 | closed (completed) | Dependabot Swift updates for /client fail on the missing local XCFramework |
| #1611 | 2026-11-16 | closed (completed) | clipboard_linux_entrypoints: read_calls races the fake tool between seq and call file |
| #1612 | 2026-11-17 | closed (completed) | Intake review edits in the macOS app are never applied on promote |
| #1617 | 2026-11-18 | closed (completed) | Make the bearer-expiry parity test independent of runner scheduling |
| #1618 | 2026-11-18 | open (open) | Diagnose missing metadata during the macOS output-mode parity snapshot |
| #1619 | 2026-11-19 | closed (completed) | symvault run --env NAME=path without .field injects Go map text instead of failing |
| #1623 | 2026-11-20 | closed (completed) | symvault run puffert Ausgabe des Kindprozesses bis zum Ende und verliert sie bei SIGTERM |
| #1624 | 2026-11-22 | closed (completed) | generate --store mit path.field legt Eintrag mit Punkt im Namen an statt das Feld zu setzen |
| #1638 | 2026-11-30 | closed (completed) | access create/set on a locked vault report unlock_failed (exit 1) instead of locked (exit 4) |
| #1639 | 2026-11-30 | closed (completed) | 0.26.0: helper LaunchAgent plist hard-codes /Applications in ProgramArguments; use BundleProgram |
| #1640 | 2026-11-30 | closed (completed) | 0.26.0: doctor never reports needs_attention or failed rotation (doctor_failure is not wired) |
| #1645 | 2026-11-30 | closed (completed) | 0.26.0: release gate 13 (legacy-keychain-check) is always red: disposable keychain asserted after creation |
| #1647 | 2026-11-30 | closed (completed) | Design r9 drift: CLI idle TTL vs no idle lock, verify-presence during rotation |
| #1654 | 2026-12-02 | closed (completed) | unlock fails with bare 'Error: io' while helper status still reports enabled when the helper job is not loaded |
| #1655 | 2026-12-02 | closed (completed) | begin_unlock reports a cancelled Touch ID sheet as interaction_not_allowed instead of approval_denied |
| #1660 | 2026-12-02 | closed (completed) | Linux: cover the explicit value_approval: required path; refusal names "this Mac" on Linux |
| #1675 | 2026-12-05 | closed (completed) | hardening_migration_required after upgrade gives no next step |
| #1678 | 2026-12-05 | closed (completed) | access migrate asks for approval before checking that the agent vault is unlocked |
| #1679 | 2026-12-05 | closed (completed) | MCP find_entries requests a value-search approval on every call in --allow-locked mode |
| #1680 | 2026-12-05 | closed (completed) | doctor reports 'update check not available (dev build)' on release builds |
| #1683 | 2026-12-05 | closed (completed) | go-observations-selftest fails on main: committed rust-port evidence contains operator paths |
| #1688 | 2026-12-06 | closed (completed) | Flaky test: pass importer executes its fake gpg while it may be open for writing (ETXTBSY on Linux) |
| #1694 | 2026-12-06 | closed (completed) | editors: vsce package fails for the VS Code and Cursor extensions |
| #1720 | 2026-12-07 | closed (completed) | cli: run can drop the child's last output lines when a reader thread is starved |
| #1726 | 2026-12-08 | closed (completed) | record_standalone_evidence: build log stores the operator's absolute checkout path |

## Outcome

- RUST-013: passed. `v0.24.0-rc.1` was published and read back; its rows
  DIST-001..005 and VALUE-001 are PASS (`release-contract-79d939d8.json`,
  `value-gate-v0.24.0-rc.1.json`, `release-readback-v0.24.0-rc.1.json`).
- RUST-014: passed. Five stable Rust-only releases (`v0.24.0` to `v0.27.0`)
  shipped without a data-compatibility or parity regression.
- RUST-012 stays `in_progress` on FFI-002 (#1251); the dependency edge
  RUST-013 -> RUST-012 is waived by the 2026-12-09 maintainer decision, because
  FFI-002 measures the iOS host app on a device and never gated the CLI
  releases.
