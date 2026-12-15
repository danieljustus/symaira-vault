# MacBook macOS routing pilot

The CI workflow selects a trusted idle `macbook-symaira` ARM64 runner using a small
Ubuntu decision job, otherwise a GitHub-hosted macOS image. Fork PRs and unknown
events always stay hosted; API failures and an empty inventory secret also fail
safely to hosted without failing the decision job. `RUNNER_INVENTORY_TOKEN` is
passed explicitly to the reusable Ubuntu decision job, never to native jobs.
Its `GH_TOKEN` environment variable is used only for runner-inventory reads;
all other GitHub operations retain the normal `GITHUB_TOKEN`.

This pilot deliberately changes **CI only**. Existing job names, test commands,
acceptance conditions and Intel matrix entries stay unchanged; the hosted
fallback jobs below are additions. Release/signing jobs stay on
their existing selectors. Other native workflows are inventoried below and are
not yet migrated; expand only after the CI pilot has run on the actual MacBook.
The routing smoke workflow proves that `fromJSON(needs.decide.outputs.runs_on)`
creates a real native job. Do not arm auto-merge until a real MacBook job passes.
Desktop additionally waits for the Vault pilot to be verified on main.

## Security and capacity limits

Only push, workflow_dispatch, schedule and same-repository pull_request events
are eligible. The router tests fork, busy, offline, missing-label, denied-API and
unknown-event fallback. Run `python3 -B scripts/test_macos_runner_routing.py` and
`actionlint -oneline` locally. Synthetic controls are policy evidence, not actual
native execution. Repository fork approval is separately set to
`all_external_contributors`.

Capacity is a **snapshot, not a reservation**. Concurrent workflows or multiple
native jobs can see the same free runner and then queue locally; a machine that
disconnects after selection does not live-fail-over. One runner per repository is
intentional on this 24 GB development machine. The two repository runners can
still execute concurrently. Start with four Cargo build workers per listener.
GitHub denies runner inventory to `GITHUB_TOKEN` even with `actions: read`.
The repository secret `RUNNER_INVENTORY_TOKEN` holds a fine-grained PAT with
**Administration: Read-only** and **Metadata: Read-only**, restricted to
`symaira-vault` and `symaira-desktop`. It expires **2027-10-28**. Rotate it before
expiry, replace the repository secret in both repositories, and verify an
inventory HTTP 200 in a fresh routing run. During rotation gaps or on HTTP 403,
the router stays hosted. Fork PRs never query inventory, even with a token.
Do not print the credential or increase workflow token permissions.

### Runner refusal fallback

The router cannot see the runner's free space. When the job-started hook
(`preflight.sh`) refuses a job because the volume is below its reserve, the job
fails in "Set up runner" before any step runs. A self-hosted leg therefore
records `started` in its first step and `passed` in its last, and runs with
`continue-on-error` only when it was routed to the self-hosted runner. A
fallback job (`ci.yml / rust-native-fallback`, `ci.yml / ios-vaultcore-fallback`,
`macos-routing-check.yml / native-fallback`) then decides:

| Self-hosted leg | Fallback |
| --- | --- |
| passed | skipped |
| refused before its first step (no `started`) | runs the same suite on a hosted image (`.github/actions/rust-native-suite`) |
| started and failed | fails on Ubuntu, so the run stays red without a macOS minute |
| routed hosted, cancelled before its first step (no hosted machine assigned) | runs the same suite on the MacBook runner; trusted events only |

`ci.yml / ios-vaultcore` (iOS Simulator vault-path suite) joined the router on
2026-12-15. The hosted `xcode-27` pool had left it unassigned until GitHub
cancelled it after 15 minutes. A probe on the MacBook runner booted a
simulator and passed the suite (8 + 21 tests) in its SessionCreate session;
the same probe showed that the login Keychain is locked there (`User
interaction is not allowed`), so `macos-vaultcore` stays hosted. The suite
lives in `.github/actions/ios-vaultcore-suite` for both legs; it reads the
framework from `CARGO_TARGET_DIR` and reuses the owner's XcodeGen on the
runner. The job is outside `CI Success`, so its fallback decides only the run
result.

The second direction exists because the hosted macOS pool is not always
available: on 2026-12-15 GitHub left several `xcode-27` jobs unassigned until
it cancelled them after 15 minutes ("not acquired by Runner of type
hosted"), including runs where the router had picked hosted only because the
MacBook runner was busy. The hosted leg's own cancellation still marks the run
as failed; `CI Success` reads the fallback instead. Known gap: a local
rust-native fallback skips the disposable-keychain test, and keychain-native
does not run on a hosted route, so that one test is not covered in such a run.

`CI Success` derives the native verdict from these outputs, not from the
continue-on-error result, and its self-test pins every row. Dispatch
`macOS routing check` with `simulate_refusal: true` while the MacBook runner is
idle to exercise the fallback wiring end to end.

Each runner has its own workspace, Go/Cargo/tool caches, temporary directories,
regular Xcode DEVELOPER_DIR and 60 GiB external-volume job-start reserve. Checkout
retains local files only on self-hosted runners and Go's remote cache restoration
is disabled there; hosted checkout/cache behavior is unchanged. Persistent state
is not VM isolation and must never be trusted with arbitrary external code.

## Complete native workflow inventory at pilot creation

| Workflow / job | Original selector | Pilot treatment |
| --- | --- | --- |
| `ci.yml / rust-native` | `${{ matrix.os == 'macos-latest' && 'xcode-27' || matrix.os }}` | CI pilot |
| `ci.yml / macos-vaultcore` | `xcode-27` | CI pilot |
| `ci.yml / ios-vaultcore` | `xcode-27` | Routed since 2026-12-15 (added after pilot creation) |
| `ci.yml / keychain-native` | `xcode-27` | Routed since 2026-12-15; hosted fallback on any non-pass |
| `ci.yml / build` (darwin leg) | `macos-latest` | Routed since 2026-12-15; hosted route uses `xcode-27`; `build-darwin-fallback` |
| `ci.yml / test` | `${{ matrix.os == 'macos-latest' && 'xcode-27' || matrix.os }}` | CI pilot |
| `codeql.yml / analyze` | `${{ matrix.language == 'swift' && 'macos-latest' || 'ubuntu-latest' }}` | Unchanged: expand after pilot acceptance |
| `kdf-resource-policy.yml / native-policy` | `${{ matrix.os == 'macos-latest' && 'xcode-27' || matrix.os }}` | Unchanged: expand after pilot acceptance |
| `mcp-http-shutdown.yml / lifecycle` | `${{ matrix.os == 'macos-latest' && 'xcode-27' || matrix.os }}` | Unchanged: expand after pilot acceptance |
| `release.yml / release` | `macos-15` | Unchanged: release/signing excluded |
| `release.yml / gui-release` | `xcode-27` | Unchanged: release/signing excluded |
| `release.yml / smoke-test-macos` | `macos-latest` | Unchanged: release/signing excluded |
| `release.yml / smoke-test-homebrew` | `macos-latest` | Unchanged: release/signing excluded |
| `rust-api-transport.yml / api-transport` | `${{ matrix.os == 'macos-latest' && 'xcode-27' || matrix.os }}` | Unchanged: expand after pilot acceptance |
| `rust-audit.yml / audit-native` | `${{ matrix.os == 'macos-latest' && 'xcode-27' || matrix.os }}` | Routed since 2026-12-15 (macOS leg; `audit-native-fallback`) |
| `rust-broker-connect.yml / connect` | `${{ matrix.os == 'macos-latest' && 'xcode-27' || matrix.os }}` | Unchanged: expand after pilot acceptance |
| `rust-broker-egress.yml / egress` | `${{ matrix.os == 'macos-latest' && 'xcode-27' || matrix.os }}` | Unchanged: expand after pilot acceptance |
| `rust-cli-artifacts.yml / artifacts` | `${{ matrix.os == 'macos-latest' && 'xcode-27' || matrix.os }}` | Unchanged: expand after pilot acceptance |
| `rust-http-macos.yml / macos-http` | `xcode-27` | Unchanged: expand after pilot acceptance |
| `rust-intake-cli.yml / intake` | `${{ matrix.os == 'macos-latest' && 'xcode-27' || matrix.os }}` | Unchanged: expand after pilot acceptance |
| `rust-macos-satellites.yml / macos-mcp` | `xcode-27` | Unchanged: expand after pilot acceptance |
| `rust-macos-satellites.yml / macos-broker` | `xcode-27` | Unchanged: expand after pilot acceptance |
| `rust-macos-satellites.yml / macos-rest` | `xcode-27` | Unchanged: expand after pilot acceptance |
| `rust-mcp-http-process.yml / http-process` | `${{ matrix.os == 'macos-latest' && 'xcode-27' || matrix.os }}` | Unchanged: expand after pilot acceptance |
| `rust-mcp-process.yml / mcp-process` | `${{ matrix.os == 'macos-latest' && 'xcode-27' || matrix.os }}` | Unchanged: expand after pilot acceptance |
| `rust-pairing.yml / pairing-native` | `${{ matrix.os == 'macos-latest' && 'xcode-27' || matrix.os }}` | Never routed: disposable-runner tests (see Measured constraints) |
| `rust-serve-cli.yml / serve` | `${{ matrix.os == 'macos-latest' && 'xcode-27' || matrix.os }}` | Unchanged: expand after pilot acceptance |
| `rust-store-observations.yml / observations` | `${{ matrix.os == 'macos-latest' && 'xcode-27' || matrix.os }}` | Unchanged: expand after pilot acceptance |
| `rust-store.yml / storage-native` | `${{ matrix.os == 'macos-latest' && 'xcode-27' || matrix.os }}` | Unchanged: expand after pilot acceptance |
| `rust-sync-observations.yml / observations` | `${{ matrix.os == 'macos-latest' && 'xcode-27' || matrix.os }}` | Unchanged: expand after pilot acceptance |
| `rust-tui.yml / browser` | `${{ matrix.os == 'macos-latest' && 'xcode-27' || matrix.os }}` | Never routed: disposable-runner tests (see Measured constraints) |
| `vault-read-resource-policy.yml / policy` | `${{ matrix.os == 'macos-latest' && 'xcode-27' || matrix.os }}` | Unchanged: expand after pilot acceptance |

Default CodeQL setup is not configured. Advanced CodeQL Swift analysis remains unchanged until pilot acceptance.

## Measured constraints (2026-10-29)

- **Throttling.** A runner LaunchAgent with `ProcessType=Background` runs on the
  efficiency cores with throttled I/O: `Test (macos-latest)` took 45 min and hit
  30-min package timeouts. With `ProcessType=Standard`, `Nice=5` it took 1:57
  (hosted `xcode-27`: about 8 min).
- **Keychain.** The runner runs in its own security session (`SessionCreate`),
  so tests that create or store Keychain items failed there (status 100000 /
  -25308). Rust native skips the one disposable-keychain test on the
  self-hosted runner and the `keychain-native` job runs it; the CI gate
  requires that job whenever Rust native was routed locally. Since 2026-12-15
  `keychain-native` itself runs on the runner first (it passed there that day,
  the login Keychain stayed untouched), but only a self-hosted pass counts:
  any other outcome reruns it on hosted `xcode-27` in
  `keychain-native-fallback`, the authoritative environment. Vaultcore (Swift
  Keychain tests) stays on hosted `xcode-27`.
- **Disposable-runner tests never run here.** `rust-pairing` (native keyring,
  launchd and clipboard closeout) and `rust-tui` (native browser) set
  `SYMVAULT_DISPOSABLE_NATIVE_RUNNER` and change the owner's keychain, launchd
  domain or pasteboard. A 2026-12-15 probe on the runner cleared the owner's
  clipboard. Both stay hosted; `native_closeout.py` and the browser step refuse
  `RUNNER_ENVIRONMENT=self-hosted`.
- **Locale.** Git diagnostics follow the host locale; the runner `.env` sets
  `LANG`/`LC_ALL=en_US.UTF-8`. The product defect is tracked in #1555.
- **Persistent workspace.** Checkout keeps ignored files for the Cargo cache, so
  the Go test job removes stale Go evidence packages under `target/` first.
- **TMPDIR.** The runner `.env` points TMPDIR at the external volume; the macOS
  auth parity step needs a TMPDIR below `/private/var` and uses
  `getconf DARWIN_USER_TEMP_DIR` there.
- **Hosted fallback** stays `xcode-27`, the image `main` used before the pilot.
