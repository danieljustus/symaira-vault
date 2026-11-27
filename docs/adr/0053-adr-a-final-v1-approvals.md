# ADR 0053: final V1 ADR-A — value approval, output hardening, Keychain hardening and the FFI host approver

Status: **Accepted for the previously accepted rows only** (documentation slice
`v1/s11b`, refreshed for the `v1/int8` release candidate). This is the "ADR-A
final" of design
§8.3. It consolidates accepted decisions and records implemented but still
proposed rows for context. It does not ratify proposals 0043, 0047 or 0048,
change a fixture, or assert that pending V1 gate slices have shipped. Number
0053 is used because the parallel slices based on the same integration commit
reserve 0051 (iOS S6c) and 0052 (value inventory S11a).

## Context

The V1 design describes one security decision with many implementation slices:
per-operation value approval on the CLI, MCP and Desktop surfaces; strict
metadata and output redaction; config-secret migration and backup policy; a
Keychain-hardening engine with a helper and an 8-hour session; and an iOS FFI
host approver. Each slice recorded its own divergences in ADRs 0038–0050 as
"rows for ADR-A". This ADR is the final collection those rows point at. The
source of truth for current behaviour is the `v1/int8` candidate tree, its
`CHANGELOG.md` `[Unreleased]` section and the named slice ADRs; the design text
is the contract for work that has not landed.

## Decision

The status column is copied from each source ADR. Accepted rows are
consolidated here; the Proposed and Proposed for acceptance rows describe
current implementation but remain outside this ADR's accepted decision.
Reversing an accepted row requires a superseding ADR. Frozen Go recordings
remain pinned and are projected in replay tests where Rust behaviour is stricter.

| Slice ADR | Source status | Decision or implemented proposal |
|---|---|---|
| [0038](0038-slice-s1-output-hardening-divergences.md) | Accepted | One ungated metadata allow-list; every structured `get` value masked without `--print`; TOTP object reduced to algorithm/digits/period; wider sensitive-name list for writes; exposure audit on every release branch |
| [0039](0039-slice-s4-value-gate-divergences.md) | Accepted | Closed `GateOperation` vocabulary, tri-state `security.value_approval` and `security.approval_fallback`, `doctor` gate rows with a real `passphrase_env` presence probe and non-zero status on FAIL, fail-closed audit seam, `auth_change` fail closed |
| [0040](0040-slice-s5-cli-gate-divergences.md) | Accepted | Value-releasing `get`, `run`, `edit`, `file get`/`use` and `export` use the gate before decrypt. `config get` uses `config_reveal` before resolving a reference with `--reveal` or disclosing a plaintext secret; `config list` redacts plaintext secrets and never gates or resolves references. Gate-off replay vaults carry the policy in their own config; default backup excludes `config.yaml` |
| [0041](0041-slice-s16-manifests-divergences.md) | Accepted | Per-class manifests and compare-and-set subjects, the persisted OAuth flow record with two `K_gate` MACs, remote URL sanitisation |
| [0042](0042-slice-s6-cli-gate-broker-ffi-removal.md) | Accepted | `find` defaults to path/field-name scope; `template generate` and the TUI are gated; one human-started broker approval; `access_grant` before trust-set changes; removal of F07/F09/F16/F17 and F21 from the release ABI |
| [0043](0043-slice-s15-sync-git-policy-divergences.md) | Proposed | One staging allow-list and one credential-path deny-list, conflict copies in `.quarantine/`, fail-closed pre-push scan and remote-userinfo refusal |
| [0044](0044-slice-s7-mcp-value-gate.md) | Accepted | One MCP gate owner in the dispatch layer; `Store::release(&ApprovedCall)` as the only value capability; canary classification after the grant; policy deny kept, `require_biometry` suppressed for gated tools; all catalog tools mapped |
| [0045](0045-slice-s8-access-group.md) | Accepted | Hidden pre-clap `access` group, parser-level JSON envelope with empty stderr, mandatory `--expect-version`, one ciphertext snapshot for `fields`, capability object derived from the command table; Linux prompt prose on `/dev/tty` |
| [0046](0046-slice-s17-backup-optin-divergences.md) | Accepted | Allow-listed default archive (including plaintext public recipients in `recipients.txt`), opted-in config/token classes with a named manifest and one approval, restore without `config.yaml`, archived secrets restored only on request |
| [0047](0047-slice-s18-config-secret-migration.md) | Proposed | Journal-authoritative config-secret migration with G0–G7 resume, terminal-journal evidence cleanup, `_config/` entries, byte-identical resolution, `config list`/`get` redaction and `--vault` support |
| [0048](0048-slice-s9-s10-access-copy-and-write.md) | Proposed for acceptance | Concealed pasteboard copy with a durable ledger and guarded detached clearer; `access set`/`set --clear`/`create` compare-and-set writes and a verified receipt; `_config/` reserved for writes |
| [0049](0049-slice-s19-oauth-grant-approval.md) | Accepted | Persisted, MAC-bound flow; OS-dialog-only `oauth_grant`; no `Approved` consent variant, no TTY/browser passphrase route; exact redirect and challenge binding; grant lineage on refresh tokens |
| [0050](0050-slice-s6b-ffi-abi-v2.md) | Accepted | ABI v2 with 18 exports, core-owned presence evaluation inside F23, thread/application-state checks, single flight, compiled 60-second deadline with `invalidate()`, silent iOS audit sink, in-memory iOS limiter, generated TOTP code per call |

The s20 requester decision is part of this accepted set: only a Developer ID
build of team M4744F3TAA signed as `com.symaira` (iOS `com.symaira.ios`) is
named "Symaira (verified)" in an approval prompt. Per Daniel's decision of
2026-11-26 and PB-2026-09-09 revision 11, the former `com.symaira.desktop`
identifier and Apple Development signatures of the same team are intentionally
not authenticated, with no fallback. Installed old-identifier builds therefore
appear unverified until they are replaced by Symaira-signed builds; this is an
accepted compatibility break, not an omission in the requirement.

The audit vocabulary is closed by `GateOperation::ALL` and
`GateOperation::audit_action`: `approval.<op>.requested|granted|denied` and
`<op>.released`. All audit rows of one operation share a `req_id`: CLI rows
use the core's 32-hex ID; MCP gate rows use the outer Go-compatible 16-hex
call ID when present and the core ID otherwise. The `LogEntry` field list is
in [docs/audit-schema.md](../audit-schema.md) and the user-facing summary in
[docs/access-approval.md](../access-approval.md).

Alternatives rejected (design §8.3): opt-in-only approval; MCP-only or
Desktop-only gates; process confinement; JXA/osascript as an approval route;
per-profile exemptions; a test gate-off feature flag; a helper that returns
keys to arbitrary same-user callers; `LAContext` reuse as a session; a
host-callback approver in the FFI; keeping `read_entry_json` for iOS; an
in-place iOS ACL conversion; a browser passphrase field as OAuth authorization.

## Residuals and preconditions

The design's honest residuals remain: silent metadata during an unlocked
session (row 4), agent-vault credentials being readable by design (row 11),
approval fatigue bounded only by the limiter (row 15), a second `symvault`
binary on `PATH` (row 17), a process holding the main passphrase or identity
(row 19), and a modified/self-built iOS host (row 21). Rows 19 and 21 are
preconditions, not controls: under P-A violated the only truthful claim is
"approval applies to Symaira Vault entry points". Values remain available to
the terminal, editor, child process, pasteboard or app memory after release.
The iOS gate is a product-enforced per-value control, not a cryptographic
boundary, because the host holds the key material.

## Pending (V1 gate item, not in this build) — not decided as shipped here

- **HK1–HK7**: signing/notarisation, data-protection Keychain items, helper and
  XPC peer checks, presence-bound 8-hour session, gate MAC/counter, legacy
  migration terminal states, negative tests and release probe 7. Consequently
  `off (unauthenticated)` is the honest status of an explicit `off`; the
  `idle_lock` doctor line is not evidence of a helper session.
- **HK6 documentation dependency**: the release-note wording for a protected
  Keychain session and `symvault hardening migrate` is a design target;
  `hardening migrate` is not registered in this build.
- **S14 / H1**: agent-vault bootstrap, presence-free headless storage, `access
  migrate`, and the Hermes launcher cutover with main-passphrase rotation.
- **S6c / HK7**: the iOS app adapter, identity slots, passcode mode and per-field
  reveal/copy are merged in the tree; signed TestFlight and device evidence
  (T-I1–T-I25) and the per-value Face ID wording remain HK7 release work. The
  library contract is source-verified.
- **Desktop D1–D8**: GUI consumers live in `symaira-desktop`, outside this
  repository; old-Desktop/new-CLI degradation is a release-train gate.
- **Release probes** §8.2 items 1–13: source guards and the staticlib symbol
  contract are present and earlier candidates recorded rc 0 for the host-shim
  and symbol checks, but signed artefacts, shipped XCFramework slices,
  TestFlight and release-binary backup probe are unverified.

## Consequences

Users can audit which operations release values and why; scripts can map the
exit classes; the Desktop and iOS consumers can handshake with `access status`.
Reversing an accepted row means a new maintainer decision and a superseding
ADR, not a config edit. The three proposed rows retain their source status;
pending implementation must not be described as shipped without evidence from
its own slices and release gates.
