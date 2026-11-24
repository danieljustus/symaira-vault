# ADR 0042: V1 slice S6 — CLI part 2 through the gate, the egress broker exception and the FFI read removal

Status: **Accepted** 2026-11-24 (V1 slice S6 of design r9, `design.md` §5.6,
§5.8, §6.8, §7.5.1–§7.5.3, §10.1 row S6, plus the S6-owned rows of
`design-addendum-r9.1.md` and the `value-read-inventory.tsv` rows assigned to
S6). This ADR records the divergence rows for the second half of the CLI, the
broker exception and the FFI surface that ADR-A (design §8.3) collects; it
changes no other product decision and no contract row status.

## Context

S5 put `get`, `export`, `edit`, `file get/use`, `run` and `config get` behind
`ValueGate::require` and left the remaining value surfaces open: `find`
searched values by default, `template generate` resolved references without an
approval, the TUI details pane revealed and copied without one, the egress
broker injected credentials on a human's word alone, and the `recipients`,
`device` and `agent token` commands changed the vault's trust set (and printed
raw bearer tokens) without an `access_grant`. The FFI still exported four
functions that returned plaintext or the vault identity, which is the whole
surface §7.5.1 removes in this slice.

## Decision

| # | Row | Before | After | Why safe | Evidence |
|---|---|---|---|---|---|
| 1 | `find`/`search` default scope (§6.8) | one scan that decrypted every entry and matched values, no gate | `--scope paths` (default, ungated) matches entry paths and **field names** only; `--scope values` is one `search_values` approval over every in-scope entry (bulk manifest) asked **before** the first decrypt, with the fail-closed `released` row before any match is printed. The `--url` filter compares the stored `url` value, so it is answered **inside** that gated pass — it never narrows the set before the grant and never decrypts an entry twice (review S6-I1) | the value scan was the widest unapproved read in the CLI; splitting it means the default command makes no value comparison at all, and the gated scope scans nothing when the approval is unavailable (`approval_unavailable`, exit 5) | `crates/symvault-cli/src/search_commands.rs`, `crates/symvault-cli/src/main.rs` (`run_find`), `crates/symvault-cli/tests/s6_cli_gate.rs` |
| 2 | Field-name matches in the ungated scope | part of the value scan | the path scope reads an entry only to enumerate its **keys** (`collect_field_names`); no leaf value is compared, retained or printed (§5.10 structural metadata) | §6.8 explicitly keeps field-name matches ungated, so the entry must be opened; the invariant is that nothing value-derived leaves that loop, which the CLI test pins by searching for a value substring and getting no match | `search_commands.rs` (`path_and_name_matches`), `s6_cli_gate.rs` (`find_in_the_path_scope_needs_no_approval_and_reads_no_value`) |
| 3 | `find --url` in the path scope | compared the stored `url` field | refused with one line pointing at `--scope values`; the same search with `--scope values` asks for the approval | a URL filter is a value comparison; refusing it in the ungated scope is what keeps the default free of value reads | `search_commands.rs`, `s6_cli_gate.rs` (`find_by_url_in_the_path_scope_points_at_the_value_scope`) |
| 4 | Rust-only `--scope` flag | did not exist | declared in `cli_artifacts::RUST_ONLY_FLAGS`, so `--help` and shell completion document it; the flag carries `documented_in_man: false`, so the frozen `symvault-find.1` page keeps its recorded shape | the Go oracle predates the flag; the overlay is the documented way to add a local flag without editing the recording. The manual page is byte-frozen by the `generate manpages` cases, so the one surface that must stay identical stays identical, and the asymmetry is declared here rather than hidden | `crates/symvault-cli/src/cli_artifacts.rs`, `crates/symvault-cli/tests/completions.rs` (`DECLARED_ADDITIONS`) |
| 5 | `template generate` | resolved every reference and rendered, no approval; one source for built-in and custom templates | one `template_render` approval over the template digest and every referenced `(path, token)` before a single value is resolved; `--dry-run` renders `***` and asks nothing; the release row goes in before the rendered bytes leave | a rendered `.env` is a bulk value release; binding the template source (file or built-in) as a digest statement means the approved bytes are the rendered bytes | `crates/symvault-cli/src/template_commands.rs`, `crates/symvault-sync/src/template.rs` (`TemplateSource`, `CustomTemplates::path`), `crates/symvault-core/src/gate/manifests.rs`, `s6_cli_gate.rs` |
| 6 | TUI reveal and copy (§7.3) | masked only names the old list knew; copy took the value directly | every details-pane value is masked by default; one `tui_display` approval per **entry** reveal (all of that entry's fields at once, the §5.6 entry manifest) and one `tui_copy` approval per copy, both through `value_gate::VaultApproval`; the design's "per field" wording is the recorded deviation (deviation 7, review S6-M1) | the TUI is the one surface where a human reads values repeatedly; wiring it through the same seam keeps one approval mechanism, and the tests stay off the real pasteboard | `crates/symvault-cli/src/main.rs` (`Command::Ui`), `value_gate.rs` |
| 7 | Egress broker approval (§5.8) | bound credentials to hosts with no approval; the listener started first | one `broker` approval **before the listener exists**, over the host/template set and the credential `(path, field, token)`; a 15-minute `BROKER_APPROVAL_TTL` then re-hashes every injection against the approved manifest and refuses a changed credential; every injection appends a fail-closed `broker.injected` row | §5.8 keeps exactly one exception — the **human-started CLI broker** — and it is an approval of the whole session, not an exemption from the gate; re-hashing per request is what makes a post-grant edit of a credential the broker injects detectable. The MCP-side broker is not covered by this exception and keeps its own policy | `crates/symvault-cli/src/broker_commands.rs` (`CliBrokerAuthorization`), `crates/symvault-mcp/src/broker_egress.rs` (`BrokerAuthorization`, `BrokerRefusal`, `DeniedBrokerAuthorization`), `crates/symvault-mcp/src/broker.rs`, `s6_cli_gate.rs` (`broker_refuses_before_its_listener_exists`) |
| 8 | `recipients add/remove`, `device pair/accept`, `agent token new/rotate` | no approval; a token mint printed the raw bearer inline | one `access_grant` per command over the target identity/registry/token facts and every re-encrypted entry, asked **before** the registry or token store changes; the raw token is printed only after the release row | the trust set of a vault is the thing an approval exists for; printing a bearer token before the grant would hand out the credential the grant protects, so the print site moved behind `record_manifest_release` | `crates/symvault-cli/src/grant_commands.rs`, `crates/symvault-cli/src/agent_token_commands.rs`, `crates/symvault-cli/src/main.rs` (`recipients`, `device`), `s6_cli_gate.rs` (`token_new_and_rotate_print_no_raw_token_without_the_approval`, `recipients_add_refuses_and_leaves_the_registry_alone`) |
| 9 | `AccessGrant` builder | required at least one re-encrypted entry | an empty `reencrypted` is accepted when a registry or statement is bound; new `statements` field for the non-entry facts | a token mint or a recipient removal re-encrypts nothing in some paths, and the builder must still refuse a grant that binds *nothing* — the registry/statement requirement preserves that | `crates/symvault-core/src/gate/manifests.rs`, `crates/symvault-core/tests/gate_manifests.rs` |
| 10 | OAuth consent hook points (§5.12.3) | `/confirm` approve minted a code, with a passphrase fallback in the HTTP path | `OAuthConsentDecision { Denied, Pending, #[cfg(test)] Approved }`; approve answers `403 access_denied` and **no code** is issued; the passphrase fallback is removed from `http.rs`/`oauth.rs`/`mcp_commands.rs`; a TTY `y` or a timeout yields `Pending`/`Denied`; `issue_code`/`redirect_uri_with_code` stay `#[allow(dead_code)]` for S19 | S19 wires the `oauth_grant` approval itself; this slice's obligation is only that the consent path cannot issue a grant without one, which is what a code-free `access_denied` proves | `crates/symvault-mcp/src/oauth.rs`, `crates/symvault-mcp/src/http.rs`, `crates/symvault-cli/src/mcp_commands.rs`, `crates/symvault-mcp/src/oauth/expiry_replay.rs` |
| 11 | FFI exports F07/F09/F16/F17 (§7.5.1) | `symvault_decrypt_with_identity`, `symvault_decrypt_with_passphrase`, `symvault_open_vault_with_passphrase`, `symvault_read_entry_json` returned plaintext, a whole entry or the vault identity | all four removed from the crate, the C header, the Swift wrapper and the iOS `MobileVaultCore`/`VaultStore` consumers; `symvault_ffi_abi_version()` is **2**; the release symbol contract is `testdata/ffi/release-symbols.txt` | an FFI that can decrypt cannot be gated by the CLI's gate: the library has no process to prompt in, so the surface has to disappear rather than be wrapped. The contract file plus `scripts/rust-port/ffi-symbols-check.py` (nm over the built staticlib/dylib) is what makes a re-introduction fail the build | `crates/symvault-ffi/src/{lib,api,vault,marshal}.rs`, `crates/symvault-ffi/swift/`, `client/Sources/SymvaultIOS/{MobileVaultCore,VaultStore}.swift`, `testdata/ffi/release-symbols.txt`, `scripts/rust-port/ffi-symbols-check.py` |
| 12 | F21 `symvault_ffi_selftest_panic` (release ABI) | an exported function that existed to test the panic hook | `#[cfg(test)]` only, so no release artefact carries it; its panic test moved into `crates/symvault-ffi/src/abi.rs` unit tests. With F21 excluded the S6 release ABI is **16 exports**; §7.5.3's 18 is reached in **S6b**, which adds F22/F23 (the iOS read path) — not this slice | a test hook in a shipped library is an exported function with no product purpose; §8.2 item 9 forbids it in release artefacts. Keeping the 18 number for S6b is what keeps the contract list honest in both slices | `crates/symvault-ffi/src/abi.rs`, `crates/symvault-ffi/src/api.rs`, `testdata/ffi/release-symbols.txt` |
| 13 | FFI read gate | not applicable — the ABI could read freely | S6 has **no** FFI read path at all: F23 (`ffi_read`, one field per call, approval evaluated inside the core after the hash) is S6b. Until then the library cannot return a value, so no gate can be bypassed through it | an unimplemented gate is safe only when the operation is unimplemented; the symbol contract enforces that the read exports stay absent | `testdata/ffi/release-symbols.txt`, `scripts/rust-port/ffi-symbols-check.py` |
| 14 | FFI interop replay | replayed Go-written vaults by unlocking, reading every entry and comparing the reports; decrypted Go-sealed ciphertexts in both directions | the recording is still installed but only `ListEntriesJSON` and `VerifyManifestIntegrity` are replayed, plus the recorded identity/public-key/fingerprint agreement; the vaults Go wrote must still list and verify | the read and decrypt directions exercised exactly the removed exports, so replaying them would require re-adding the surface. List/verify still prove the on-disk compatibility that matters for the mobile client, and the fixture replay covers every remaining call | `crates/symvault-ffi/tests/interop.rs` |
| 15 | C ABI smoke program | exercised `decrypt_id`/`decrypt_pw`, opened a vault and read an entry | compiles against the header without them, asserts ABI version 2, encrypts and checks the age header, and writes/lists/verifies a vault with a generated identity | the C test is the proof that the header and the library agree; with the exports gone it must not reference them, and a `memcmp` on the age header keeps the remaining encrypt path honest | `crates/symvault-ffi/tests/c/abi_check.c`, `crates/symvault-ffi/tests/c_abi.rs` |
| 16 | Gate refusal exit codes in the CLI | a `reported` marker returned from a gated command was wrapped in a second `reported(1, …)`, so a refusal printed a marker text and exited 1 | the marker is propagated unchanged and the 19 arms that pre-print `Error: <error>` skip it, so a refusal keeps exit 5 and prints only its §5.3 sentence | a gate that refuses with the wrong exit class cannot be told apart from a crash, and the marker text is not a user-facing message | `crates/symvault-cli/src/main.rs` (`is_reported`, `template_commands` call site) |

| 17 | Argument and registry facts before the grant `recipients add/remove` | the grant was asked first, so an unparsable key (exit 9), an already present key or an unknown one on removal (exit 2) came back as `approval_unavailable` | `recipients_commands::precheck` validates the key and reads the registry (metadata only) before the `access_grant`; the registry is unchanged on every refusal | Go answers these without prompting, and an argument error must never look like a gate problem; the precheck reads no value, only the plaintext recipient list | `crates/symvault-cli/src/recipients_commands.rs`, `crates/symvault-cli/src/main.rs`, `crates/symvault-cli/tests/s6_cli_gate.rs` |
| 18 | Registry write check before the grant `agent token new/rotate` | a vault that cannot hold `mcp-tokens.json` failed inside the grant (exit 5) instead of at the write (exit 1) | `token_registry::precheck` reproduces Go's registry-write failure before the grant is asked | the failure is about the vault directory, not about a value; Go's message and exit class stay what the operator sees | `crates/symvault-store/src/token_registry.rs`, `crates/symvault-cli/src/agent_token_commands.rs`, `crates/symvault-cli/tests/cli_error_residuals.rs` |
| 19 | `released` row for an `off` gate | unchanged: the release appends its row whether the capability came from a sheet or from `ApprovalMethod::None` | S6 keeps that behaviour and makes the replay harness expect the audit log for the commands it now gates (the `device pair` tree cases name it, and the S6 gate test asserts the row exists after a gate-off release) | §6.5 makes the `released` row the fail-closed record of the release itself; an unattended vault still has to show which values left it, so the row is not an approval artefact | `crates/symvault-cli/tests/s6_cli_gate.rs`, `crates/symvault-cli/tests/output_modes.rs` |
| 20 | `find --url` field reporting | reported the value scan's fields, including the `path` pseudo-field | a `--url` filter is answered by the `url` field it matched: with no query the filter decides the result set, with a query the pseudo-field of a *path* match never enters the result set (a real `path` data field is a value match like any other) and both are read from the same decrypted snapshot | the filter matched the stored URL, so naming `url` is what the operator asked for; reporting `path` claimed a path match that never happened | `crates/symvault-cli/src/search_commands.rs`, `crates/symvault-cli/tests/cli_differential.rs` |
| 21 | `agent token new ""` (an unnamed agent) | Go mints a token whose `Agent:` line is empty | refused with `invalid approval manifest` (exit 9): the grant's subject is the agent identity, and an empty identity cannot be bound | §5.6 binds the target identity; a manifest that names nobody cannot be approved meaningfully. Go's output is a token an operator cannot attribute to anything, and no recorded flow uses it | `crates/symvault-core/src/gate/manifests.rs` (`access_grant` refuses an empty identity), `crates/symvault-cli/tests/agent_token_mutations_differential.rs` |
| 22 | Value-read inventory rows owned by S6 | n/a | the S6 rows of `value-read-inventory.tsv` (`find` default, `template generate`, TUI reveal/copy, broker injection, `recipients`/`device`/`agent token` mutations, OAuth consent, the four FFI exports) now point at the call site that asks the gate | the inventory is the map from "this command reads or grants a value" to "this is where it asks"; a row without a call site is an unapproved read | `design-addendum-r9.1.md`, `value-read-inventory.tsv`, this ADR |
## Consequences

- Every CLI command that compares, prints or grants a value now asks the gate
  before it decrypts, and the two new bulk operations (`find --scope values`,
  `template generate`) ask once for the whole set they will touch.
- The release library no longer contains a decrypt, an open-with-passphrase or
  a read-entry export. `nm` on the built artefact (the crate is
  `crate-type = ["staticlib", "rlib"]`, so the probe runs on
  `libsymvault_ffi.a`) and the contract file are the gate; S6b re-adds F22/F23
  with the `ffi_read` approval, reaching the 18 exports §7.5.3 names.
- The OAuth consent path can no longer issue a code, which is a deliberate
  regression of a partially working flow until S19 wires `oauth_grant`.
- Tests that build a vault fixture and expect a value to come out must now
  declare `security: value_approval: off` in the fixture's own `config.yaml`;
  this is the §8.1 policy, not a test-only switch.

## Deviations from the design text

1. **F21 in the count.** §7.5.3 states the release ABI is 18 exports. S6 removes
   four and F21 becomes test-only, leaving 16 until S6b's F22/F23. The number
   is met at S6b, not at S6; recorded here so the two slices cannot each claim
   the same two exports.
2. **Interop replay.** The recorded cross-implementation *read* and *decrypt*
   comparisons cannot be replayed against an ABI that no longer reads. The
   list/verify halves are kept and the removal is pinned by the symbol check.
3. **Field-name matching in the ungated scope** reads an entry to enumerate its
   keys. §6.8 requires the match and §5.10 permits structural metadata, so this
   is an interpretation rather than a new permission; no value is compared or
   retained on that path.
4. **Broker scope.** The CLI broker's 15-minute approval is a session grant, not
   a per-injection prompt; per-injection re-hashing and the fail-closed
   `broker.injected` row are the compensating controls.
5. **Documented surfaces differ by one flag.** `find --scope` appears in
   `--help`, in shell completion and in the recorded parity projections, but not
   in the generated manual page, which the output-mode corpus freezes byte for
   byte (row 4). The alternative — a declared divergence over every generated
   page — would hide a real diff inside a declaration instead of keeping the
   frozen surface frozen.
6. **Replay fixtures.** The shared `tests/support/gate_off.rs` now lists the S6
   commands (`find`, `search`, `template`, `recipients`, `device`, `agent`,
   `token`, `broker`) as value-releasing, so a replay of a recorded Go run runs
   against the §8.1 agent-vault policy. The recordings themselves are unchanged.
7. **TUI reveal is one approval per entry, not per field.** §7.3 says "reveal
   per field through `tui_display`". §5.6's manifest class for a reveal is the
   entry ciphertext `(path, token)`, the pane masks every value by default, and
   one prompt per field would multiply approvals over a single keystroke. The
   reveal therefore binds the entry and shows its fields together; `tui_copy`
   binds the entry and copies one field per approval. Stricter than Go either
   way (Go asked nothing); recorded so a later TUI slice can split the reveal
   without contradicting this ADR.
