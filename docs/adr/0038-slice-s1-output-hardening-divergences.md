# ADR 0038: V1 slice S1 — sensitive-output hardening and the ungated metadata allow-list

Status: **Accepted** 2026-11-23 (V1 slice S1 of design r9, `design.md` §7.1,
§5.10 and §10.1 row S1; binding decisions D4 — every value including
`username` and `url` needs approval — and D10 — field names and `field_count`
are ungated structural metadata). This ADR records the divergence rows for the
output change that ADR-A (design §8.3) will collect; it changes no other
product decision and no contract row status.

## Context

The Go oracle leaked values through three shapes that the Rust port reproduced:

1. `get` in a structured format without `--print` masked a value only when the
   *field name* contained `password`, `token`, `secret`, `key`, `passwd` or
   `pwd`, and it looked at top-level names only. `username`, `url`, `notes`,
   `pin`, `cvv`, `otp`, `mnemonic`, key material and every nested object (a
   TOTP block with its `secret`) were printed.
2. `list` (and the MCP listing) emitted `type`, `usage_hint` and a
   value-derived `has_value` next to the entry path, and
   `get_entry_metadata` additionally emitted `tags` and per-field `op://`
   handles and usage hints.
3. Only `get --print` wrote an exposure-audit row, so every other branch that
   released plaintext — the text renderer, the clipboard copy, `file get`,
   `file use`, `run`, `edit`, `template generate` — left no trace.

## Decision

Rows below are ratified as Rust-stricter divergences from the Go recording. The
Go behaviour stays pinned (the frozen fixtures keep Go's bytes; where a fixture
is anchored byte for byte the replay projects the recorded side onto the
allow-list and fails when the projection stops changing anything).

| # | Row | Go behaviour | Rust behaviour | Why safe | Evidence |
|---|---|---|---|---|---|
| 1 | CLI-006 `list` | `path`, `type`, `usage_hint`, `auto_rotate`, `has_value`, `field_count` | `path`, `auto_rotate`, `field_count` only | `type`, `usage_hint` and `has_value` are stored or value-derived data, not structure; a caller that needs them goes through an approved read | `crates/symvault-cli/src/vault_commands.rs` (`ListEntryInfo`, `write_list`), `testdata/port/cli/output-modes.json` (re-sealed cases `list.*` and every `post: [list --json]`), `crates/symvault-cli/tests/f1_output_hardening.rs`, `crates/symvault-cli/tests/add_form_differential.rs` (`project_recorded_list`) |
| 2 | CLI-006 `get` structured without `--print` | masks only names containing `password`/`token`/`secret`/`key`/`passwd`/`pwd` at the top level | every value is `***`: scalars, arrays, objects, `username`, `url`, `notes` | the masked form is the non-reveal path; `--print` and the text renderer remain the reveal paths and are gated by the value gate in a later slice | `crates/symvault-cli/src/masking.rs`, `crates/symvault-cli/src/main.rs` (`emit_get_result`), re-sealed `get*` cases, T-F2 |
| 3 | CLI-006 TOTP | the whole `totp` object (seed, issuer, account) is printed as a field value in text and `--print` output; a generated `code` appears in structured output | a TOTP object renders as `algorithm`, `digits`, `period` in every format, including `--print` and the text renderer; the generated code is printed only on the text-diagnostics line (`TOTP Code: …`) and never in structured output without `--print` | the seed and the issuer/account are values (D4); the structural parameters are what a display needs; the code itself is a value | `symvault_core::metadata::totp_structure`, `crates/symvault-cli/src/vault_commands.rs` (`structural_fields`), T-F2 |
| 4 | CLI-006 sensitive names | `password`, `token`, `secret`, `key`, `passwd`, `pwd` | widened with `pin`, `cvv`, `cvc`, `otp`, `mnemonic`, `seed`, `private`, `credential`, `cookie`, `recovery`, `phrase`, `auth` (defence in depth for the write prompt, the empty-value refusal and the add form; the masked output path no longer depends on the list) | a wrong-but-stricter classification can only hide more | `crates/symvault-cli/src/write_commands.rs` (`sensitive_field`) |
| 5 | CLI-006 exposure audit | one `expose_plaintext` row for `get --print` only | one row per release branch: `get` text, `get --print`, `get` clipboard copy, `file get`, `file use`, each resolved `run` reference, `edit`, `template generate` without `--dry-run`; `--print --quiet` and plain `--quiet` release nothing and record nothing (row 7) | the audit records releases, and a release that is not recorded is the defect this row closes; audit failure stays best-effort as in Go | `crates/symvault-cli/src/main.rs` (`emit_exposure_audit` call sites), re-sealed `get.text`, `template-generate-ref.*` cases, T-F2 |
| 6 | MCP-003 `list_entries` / `get_entry` / `get_entry_metadata` / FFI `list_entries_json` | listing details carry `type`, `usage_hint`, `has_value`; metadata carries `has_value`, `tags`, `type`, `usage_hint`, per-field `handle` and `usage`; `kind` vocabulary is `string`/`number`/`boolean`/`null`/`[]serde_json::Value` | listing details carry `path`, `auto_rotate`, `field_count`; metadata carries `path`, `field_count`, `auto_rotate`, `expires_at`, `meta{created,updated,version}` and `fields[{name,kind,revealable}]` with `kind` limited to `string`/`totp`/`attachment`/`object`; the FFI listing stays a JSON array of path strings | one allow-list for every ungated surface (§5.10); handles are derivable from the path and field name and the value surfaces still return them | `crates/symvault-core/src/metadata.rs`, `crates/symvault-mcp/src/call.rs`, `crates/symvault-mcp/tests/metadata_allowlist_surface.rs`, `crates/symvault-mcp/tests/support/metadata_allowlist.rs` (declared projection over the anchored fixtures), `crates/symvault-ffi/tests/list_entries_metadata.rs` |
| 7 | CLI-006 `get` text with `--quiet` | prints the generated TOTP code on the stderr diagnostics line even with `--quiet`, while writing no `expose_plaintext` row | writes nothing at all in text mode with `--quiet`: no entry, no `TOTP Code:` line and no TOTP warning | `--quiet` is a non-release path (`emit_get_result` reports that nothing left the vault), and a code is a value (D4); a code printed there would be a release the audit misses | `crates/symvault-cli/src/vault_commands.rs` (`write_get_at`), `crates/symvault-cli/tests/f1_output_hardening.rs` (`quiet_text_releases_nothing_and_prints_no_totp_code`) |

## Fixtures

`testdata/port/cli/output-modes.json` is re-sealed for the 57 affected case
fields (cases `list.*`, every structured `get*` without `--print`, the `get`
text releases, `get --print --quiet`, `template-generate-ref.*`) and every
`post` `list --json` follow-up; the file's `notes` carry the re-seal statement.
No other frozen fixture changes: the MCP fixtures are anchored byte for byte by
`scripts/rust-port/mcp_fixture_contract.py`, so their replays project the
*recorded* side instead (`tests/support/metadata_allowlist.rs`), and a fixture
that stops carrying a gated key fails the replay instead of re-baselining.

`testdata/port/FROZEN.sha256` carries the file's new digest. The documented
freeze step (`python3 scripts/rust-port/fixtures_verify.py --write`, see
`docs/rust-port/go-oracle-archive.md` §"Freezing") **refused** here: the recorded
generator ref `4f9bd579` is not reachable in this worktree, so a `--write` would
recompute that digest class and downgrade two digest classifications. The bytes
section of `FROZEN.sha256` was therefore rewritten by hand — one line, the
digest of `output-modes.json` — and the digest sidecar (`FROZEN.oracle.json`)
was left untouched. `python3 scripts/rust-port/fixtures_verify.py
testdata/port/cli/output-modes.json` reports `OK` afterwards; the re-seal record
with the old and new digest is the slice's `reseal.txt`.

## Deferred

- `crates/symvault-mcp/src/tool_catalog.json` still describes `get_entry`'s
  `include_value` as "returns the full entry with secret values" and its
  description as "Returns type, usage hints, and field names". No dispatch path
  reads the flag: every `get_entry` route resolves to `get_entry_metadata`
  (`crates/symvault-mcp/src/call.rs`), so the text overstates the response, not
  the response itself. The embedded catalog is the Go registry byte for byte and
  its descriptions and schemas are part of the TOOLHASH-001 registry hash
  (`crates/symvault-mcp/src/toolhash.rs`), so editing the text here would break
  the Go↔Rust token compatibility the rollback path depends on. The wording is
  corrected where the value tools are reworked (S7) together with a new registry
  anchor; `docs/mcp-api.md` already states the metadata-only behaviour.

## Consequences

- Desktops and agents lose `type`, `usage_hint`, `has_value` and the per-field
  handles on ungated reads. The value surfaces (`get_entry_value`, `find`,
  `access …`) and the approved paths keep them.
- `username`, `url` and `notes` now require `--print` (later: an approval) to be
  read from structured output. A screen may still say "3 fields including
  `password` and `username`" — never the username itself.
- The exposure audit grows a row on every release branch; an operator who greps
  the audit log sees the truth about which commands released values.
- Reversing a row needs a new maintainer decision and an ADR that supersedes
  it.
