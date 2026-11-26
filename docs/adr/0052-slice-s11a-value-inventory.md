# ADR 0052: V1 slice S11a — enforce the value-release inventory

Status: **Accepted** — design §8.2 and the S11a slice. The guard does not change
runtime approval policy or frozen Go fixtures.

## Decision

Keep two TSVs in `scripts/rust-port/value-inventory/`: `value-reads.tsv` preserves the
97 reviewed design IDs with their current dispositions, while `surfaces.tsv`
tracks the live registrations separately. These are maintained policy tables,
not frozen Go-oracle fixtures. CI rejects missing and stale rows.
Every row has a named test, a reasoned exemption, or the release-symbol check
for an ABI removal. Test locators must point to non-ignored Rust test functions.
The main CI Rust suite runs existing mapped tests; `make value-inventory-check`
also runs the new or extended canary contracts, inventory unit tests, and compiler
probes directly.

| Axis | Drift guard | Executable evidence |
| --- | --- | --- |
| CLI | Actual `clap::CommandFactory` tree, including hidden names and aliases | S5/S6 CLI required-vault fixtures (including pairing), command-tree equality |
| Hidden `access` | The verb table consulted by the pre-clap parser and capability registry | S8–S10 access fixtures and verb-table equality |
| MCP | Exact catalog names; existing value-operation mapping contract | Existing MCP request matrix, now including required gate with no usable approver for the same valid requests; auth change has a separate fixture |
| FFI | Compare unmangled C exports with F01–F23 dispositions and the release symbol list | ABI metadata and gate tests; `make ffi-release-symbols` checks the optimized library. 18 ship, 4 are removed, F21 is private and test-only |
| TUI | Key-bearing dispatch expressions (duplicate keys listed separately) | Required-vault reveal/copy, masked pane, fake clipboard; edit uses the CLI editor gate |
| Broker | Broker API and explicitly reviewed private sinks | Denied request makes no outbound connection or disclosure; CI also runs the existing broker tests |
| Backup/export | CLI entry points and the archive/export API declarations | Required-vault export refusal; default, configured and sensitive backup/restore contracts |
| Config | CLI config and migration API declarations | Config redaction, opt-in reveal/refusal, migration and resolver checks |

Keep `ApprovedCall` opaque. Downstream trybuild cases assert that the private
constructor and private fields are unreachable and that `Store::release` and
`ReadSession::release` require the capability. A compile-pass control verifies
that the supported type is usable by a caller. A separate locked optimized
Cargo probe requires the actual compile-time rejection of `approver-test-double`
for CLI, MCP and FFI; an unrelated compilation error is not evidence.

Clippy denies 16 raw value APIs outside tests: the original seven
(entry decrypt, bounded decrypt, age decryptor, both `Secret` exposures,
both raw entry readers) plus `decrypt_scrypt`, `decrypt_argon2id`,
`decrypt_index`, `decrypt_identity`,
`decrypt_identity_for_legacy_kdf_migration`, both zero-key identity
recoverers, `Store::entry_snapshot` and `decode_entry_plaintext`. The scope is
APIs that return entry plaintext, a full `Entry`, raw decrypted plaintext from
a stored envelope, or a decrypted identity. Value-free metadata projections,
ciphertext reads, keyring session custody and plaintext scanners over
caller-supplied configuration documents are outside that boundary and stay
exempt by their own reviewed rows.

The exact function-local allowances live in `lint-owners.tsv` with reasons; the
guard requires an exact match to source and rejects non-function allowances in
product sources. Existing callers include storage projections, identity and KDF
owners, approved sinks, format/parity internals and write-side merges. An
exception does not authorize a new release; review callers and its corresponding
inventory/test row. Do not add a crate-wide or module-wide relaxation. A
throwaway downstream probe crate runs `clippy` once with a type-correct call to
every configured path and requires the exact `disallowed_methods` diagnostic
for each, plus a passing `Store::release` control; the driver refuses a config
whose path set differs from the probed set.

Denial canaries must be unique non-mask values for every stored field. The FFI
suite checks the success document, the error document, the error reason, the C
buffers and the gate's audit rows (observed through a scripted sink); the MCP
suite checks the refusal, the persisted tool/audit log, the gate rows, and
recording clipboard/autotype doubles that must have no calls on denial. Both
keep approved-path controls that show the same canaries really are released,
and mutation probes inject a canary into an audit double to prove the scans
fail when a channel carries one.

## Limits and maintenance

This detects registration and selected declaration drift, not arbitrary data
flow inside an existing handler. Internal APIs can be added outside the scanned
modules; the raw-API lint and runtime tests are independent backstops, not a proof
against intentionally modified source. Exemptions are individually recorded in
the TSVs (for example, pure metadata, write/status-only operations and value-free
bookkeeping); their reasoning is reviewed rather than inferred from a type. Host
clipboard and Keychain operations use test doubles in the new canary tests. Signed
artifact, device and hardened-Keychain acceptance remain separate release gates.

For a new or changed surface, update the appropriate TSV, add a required-vault
negative test (and a positive control where applicable), and run the inventory,
Clippy and workspace tests. Do not regenerate inventory entries solely to silence
CI.
