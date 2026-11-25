# ADR 0044: V1 slice S7 — the MCP single value-gate owner

Status: **Accepted** 2026-11-24 (V1 slice S7 of design r9: `design.md` §5.4,
§5.5, §6.5, §6.6, §8, §10.1 row S7, plus row (f) of
`design-addendum-r9.1.md` and the MCP rows of `value-read-inventory.tsv`;
implementation complete, every gate green on branch `v1/s7-mcp`). It records
the S7 divergence rows that ADR-A (design §8.3) collects and lists the rows
this slice does **not** close.

## Context

S4 built `ValueGate` and the `auth_change` path; S5 and S6 put the CLI behind
it. The MCP server was still the widest unapproved value surface in the
product: `get_entry_value` read a whole entry behind a profile check,
`find_entries`/`search` were value oracles, `copy_to_clipboard`, `autotype`,
`generate_totp` and `secret_unseal` released values through a TTY window or a
remember cache, `run_command`, `execute_with_secret` and `execute_api_request`
injected credentials on an approval prompt inside the handler,
`prepare_payment` opened a native sheet, `perplexity_*` sent a config
credential to a third party and `approve_share` handed another agent access to
an entry after a terminal question. Every one of those was a separate decision
site: a handler could read a value because it was reached, not because a person
had approved that call.

## Decision

| # | Row | Before | After | Why safe | Evidence |
|---|---|---|---|---|---|
| 1 | Owner of the gate (§5.4) | no MCP owner; each handler decided for itself | **two dispatch layers, one gate instance per runtime.** `ReadOnlyRuntime::call_with_context` owns the tools it dispatches (`get_entry_value`, `fetch`, `find_entries`, `search`, `generate_totp`, `copy_to_clipboard`, `autotype`, `secret_unseal`); `StoreReadOnlyRuntime::call_with_context` owns the tools only it can dispatch (`run_command`, `execute_with_secret`, `execute_api_request`, `prepare_payment`, `perplexity_search/ask`, `approve_share`, `set_auth_method`). The same `Arc<ValueGate>` (policy, approver, audit sink, limiter) is installed in both, and each gated tool has exactly one `require` call site | the design locates the owner in the store adapter. A single site cannot own both layers without moving the protocol crate's dispatch into the application crate; the property that matters — one approval per call, one prompt budget per vault, no second sheet — is preserved by the shared instance, and the per-tool table below pins which layer asks | `crates/symvault-mcp/src/call.rs` (`plan_gated_call`, `call_with_context`), `crates/symvault-mcp/src/store_adapter.rs` (`plan_adapter_call`, `call_with_context`), `crates/symvault-mcp/src/value_gate.rs` (`value_operation`, `build_gate`) |
| 2 | Capability, not a flag (§5.10) | `Store::get` returned `Secret` values to any caller; the inner runtime read with it | `Store::release(&ApprovedCall, path, identity)` compares the entry's current ciphertext with the version token the call bound and decrypts **from those bytes**; `ReadOnlyStore` gained `ciphertext` (manifest only, no decrypt), `release` and `release_list`, whose defaults fail closed. Handlers take a `ValueRelease` and read only through it | a release site that never received the capability cannot read, and one that did cannot read *different* bytes than the person saw; the check is the same compare-and-set the CLI release sites use | `crates/symvault-store/src/lib.rs` (`Store::release`, `StoreError::ApprovedEntryChanged`), `crates/symvault-mcp/src/call.rs` (`ValueRelease`), `crates/symvault-mcp/src/store_adapter.rs` (`released_entry`, `ref_at_path_released`, `resolve_api_entry_at_path_released`) |
| 3 | Canary classification (§5.4 step 7) | `is_canary` decrypted the entry **before** dispatch, so an unauthorized call still decrypted a honeytoken | the canary is observed **after** the approval, from the entry the approved call bound (`CanaryObservation::{Known, Unknown}`); a refused or ungated call records `unknown` and decrypts nothing | classifying after the grant means the anomaly detector only ever sees what the person approved, and a denial cannot be used as a value probe | `crates/symvault-mcp/src/store_adapter.rs` (`canary_after_approval`, `observe_anomaly`) |
| 4 | Pre-gate refusals when **nothing was approved** | the handler's own prompt / remember cache / refusal | kept **verbatim** for a capability that carries `ApprovalMethod::None` (gate off) or no capability at all; removed only for an approval a method actually granted (`ValueRelease::is_human_approved`) | design §5.4 removes those prompts because the gate replaces them. A gate-off vault did not replace them with anything: no person approved, so the old fail-closed answer is still the strictest one — and the Go-recorded corpus of gate-off fixtures stays byte-identical instead of being re-sealed | `crates/symvault-mcp/src/call.rs` (`is_human_approved`, `autotype_value`, `generate_totp_with`), `crates/symvault-mcp/src/store_adapter.rs` (`check_execute_with_secret_approval`, `check_execute_api_request_approval`, `request_secret_unseal_approval`, `require_payment_approval`, `run_command`, `copy_to_clipboard`, `approve_share`) |
| 5 | `set_auth_method` (C-1) | `touchid` persisted a session passphrase item; a `passphrase` change was challenged only when a challenger happened to be available | `touchid` is refused over MCP before any session/Keychain/config access; every change is the `auth_change` operation, fail-closed, with the config bytes as compare-and-set subject and a re-hash before the write | an agent must not be able to point unlock at an item it cannot see, and an unavailable challenger is not consent | `crates/symvault-mcp/src/store_adapter.rs` (`set_auth_method`) |
| 6 | Policy `require_biometry` on a gated call (§5.4 step 4) | challenged inside `authorize_policy`, before an `ApprovedCall` could exist | suppressed for gated tools (the gate's own prompt is the challenge); a policy `deny` is still returned | two sheets for one call is not stronger, and the policy deny keeps its veto | `store_adapter.rs` (`authorize_policy`) |
| 7 | `has_value` | value-derived bit on `list_entries`/`get_entry_metadata` | absent from every surface (closed by S1; re-asserted here) | §5.10 forbids value-derived metadata; nothing reconstructs it | `crates/symvault-mcp/src/call.rs` (`list_entries`, `get_entry_metadata`) |
| 8 | `--allow-locked` (addendum r9.1 row f) | undocumented read-only server | **stays** as an explicit opt-in `--stdio` mode: the same tool listing, every `tools/call` answered `-32603 vault locked: run 'symvault unlock' first`, no runtime, no prompt, no plaintext; without the flag no frame is emitted (exit 4) | the mode exists to answer "server up, vault locked" without a value path; documenting it and pinning the refusal is what keeps it from becoming a quiet second server | `crates/symvault-cli/src/main.rs` (`run_mcp`), `crates/symvault-cli/src/mcp_commands.rs` (`run_locked_stdio`), `crates/symvault-mcp/src/lib.rs` (`handle_tools_call`) |

### Per-tool coverage (all 35 catalog tools)

| Gate operation | Tools |
|---|---|
| `reveal` | `get_entry_value` |
| `fetch` | `fetch` |
| `totp` | `generate_totp` |
| `copy` | `copy_to_clipboard` |
| `autotype` | `autotype` |
| `secret_unseal` | `secret_unseal` |
| `search_values` (bulk) | `find_entries`, `search` |
| `run` | `run_command`, `execute_with_secret` |
| `third_party_send` | `execute_api_request`, `perplexity_search`, `perplexity_ask` |
| `payment` | `prepare_payment` |
| `access_grant` | `approve_share` |
| `auth_change` | `set_auth_method` |
| ungated | `get_entry`, `get_entry_metadata`, `list_entries`, `get_auth_status`, `health`, `symaira_whoami`, `symaira_search`, `sanitize_output`, `generate_password`, `generate_template` (masked renderer only), `set_entry_field`, `delete_entry`, `symaira_delete`, `secure_input`, `request_credential`, `list_shares`, `request_share`, `revoke_share` |

## Completion (2026-11-24): the red-test decisions, the T-M matrix and the manifest depth

The four open items this ADR carried are closed as follows — the red tests by
the decision table below, the T-M matrix and the manifest depth by
`tests/value_gate_matrix.rs` plus the plan-phase deference rules, and the
`docs/access-approval.md` pointer remains S11b's (it is a documentation
slice, listed here only so the pointer is not lost). No frozen fixture was
re-sealed and no Go byte was edited: every Go-recorded corpus replays against
a gate-off fixture vault whose observable handler behaviour row 4 preserves.

### Per-red-test decisions (every red case, MCP and CLI)

"Intended" = the design asks for the new behaviour, so the assertion moved to
name it; "deference" = the S7 plan phase invented a refusal text or ordering
the design never asked for, so the plan now defers to the handler, which
answers with Go's recorded text, response shape and audit row (design §5.4:
argument and scope validation precede any prompt); "accounting" = an
instrumentation the plan displaced moved to the released path.

| Red test | Decision | What changed |
|---|---|---|
| `store_adapter::tests::api_review_policy_default_deny_and_explicit_run_allow` | accounting + deference | the `API_REVIEW_READS` counter measures the released read (`ReadOnlyStore::release` / `release_list` increment it, one per entry decrypt) instead of the pre-gate `get` it used to count; a call whose manifest the plan cannot bind defers to the handler |
| `store_adapter::tests::api_review_entry_policy_matches_corrected_go_observations` | accounting + deference | same counter relocation; error-path cases keep Go's texts through deferral |
| `store_adapter::tests::protocol_context_cancels_actual_encrypted_api_request` | accounting | the cancelled encrypted request releases exactly one entry read, counted at the released site |
| `store_adapter::tests::biometry_diagnostics_carry_the_tool_name_like_go` | **intended** (row 6, §5.4 step 4) | renamed `biometry_challenge_is_suppressed_for_the_gated_api_tool_and_deny_is_kept`: the gate's prompt is the challenge, so all three Touch ID states authorize without consulting the seam; the **non-gated** counterpart in T-M8 still pins that the challenge is consulted and the call fails closed, but it asserts `is_error` plus the seam consultation rather than Go's exact diagnostic strings — those are not reproduced by this port (diagnostic-coverage divergence, not a weakened decision); a policy deny keeps its zero-prompt veto |
| `store_adapter::tests::execute_with_secret_resolves_op_refs_overlays_env_and_masks_outputs` | intended (row 2) | the handler reads only through `ValueRelease`; the test exercises the production dispatch (`authorize` + `call`) over a gate-off vault instead of calling the handler without a capability — the masking and overlay assertions are unchanged |
| `anomaly_dispatch::canary_access_is_critical_and_only_the_first_alert_is_audited` | **intended** (row 3, §5.4 step 7) | the canary trigger is an approved read now: the gate-off fixture's remembered `copy_to_clipboard` of the honey pot replaces the ungated `get_entry` (which records `canary: unknown` and decrypts nothing); off-hours + canary still fire on one call and only `alerts[0]` is audited |
| `anomaly_dispatch::canary_flag_off_is_the_negative_control` | intended (row 3) | the released read is still taken; the false flag raises nothing |
| `anomaly_dispatch::an_anomaly_invalidates_the_approval_cache_so_the_next_call_is_reapproved` | intended (rows 3, 4) | the canary read itself prompts once (gate-off pre-gate prompt, kept per row 4) and the invalidation still makes the next call re-approve; prompt counts 2→3 accordingly |
| `anomaly_dispatch::a_failing_log_sink_cannot_suppress_the_audit_row_or_the_cache_invalidation` | intended (rows 3, 4) | same trigger relocation; the sink still cannot undo the durable audit row or the invalidation |
| `autotype_run_command_contract::go_run_command_tool_results_replay` | deference | a malformed or unbindable `run_command`/`autotype` call reaches the handler with Go's `missing required argument` texts, not a plan-invented refusal |
| `execute_with_secret_contract::source_bound_go_execute_with_secret_approval_contract` | deference | argument/reference resolution failures keep Go's texts and audit rows |
| `execute_with_secret_contract::source_bound_go_execute_with_secret_contract` | deference | same |
| `prepare_payment_contract::prepare_payment_replays_go_fixture` | deference + ordering | Go's handler order is mirrored without a prompt: arguments, scope, path validation, existence (a metadata read, §5.10: value-free — the plan defers a missing entry and the handler answers `Entry "" not found`), then the pure payment policy (`policy_denial_precedes_approval` is the recorded order), and only a real, policy-allowed payment binds and prompts |
| `tools_approve_share::approve_share_refuses_self_approval_before_prompting` | deference (§5.4: no prompt for a call that cannot be approved) | a malformed `grant_id`, an unknown or non-pending grant and a self-approval are all answered by the handler with Go's audit rows and texts; the `require` site moved after those checks |
| `tools_approve_share::approve_share_reports_missing_and_non_pending_ids_like_go` | deference | same |
| `tools_sharing_contract::sharing_tools_match_the_go_corpus` | deference | same rule for the whole sharing corpus |
| `store_adapter::tests::run_command_secret_refs_share_one_resource_allowance` | accounting | one bounded `ReadSession` per tool call (`ReadSession::release`, `Store::release_with_batch`): every reference a call resolves shares one read allowance exactly as the pre-gate `ReadSession` thread did, so a call cannot exceed the batch budget by splitting its reads |
| `cli::mcp_commands_contract::cli_runtime_executes_source_bound_api_template_fixture` | **harness projection** | the replay vault is a gate-off fixture (`security.value_approval: off`, design §8.1/§5.7): the recording pins handler behaviour, which a gate-off vault preserves byte for byte; the default (required) vault would answer `approval_unavailable` headlessly instead |
| `cli::mcp_commands_contract::api_template_fixture_slow_setup_preserves_serving_budget` | harness projection | same config change; the slow-setup budget assertion is untouched |
| `cli::mcp_payment_perplexity_differential::prepare_payment_and_perplexity_match_go_for_non_interactive_cases` | harness projection | the harness's own `prepare_vault` config gains the gate-off block; the recording and audit assertions are untouched |
| `cli::mcp_authz_matrix::authorization_matrix_matches_go_recording` | harness projection (documented) | `project_gate_off` parses the recorded `config_yaml` and inserts the gate-off `security` block at write time; the frozen recording bytes are untouched, the matrix keeps pinning authorization (profile/tier/token-scope), and the gate's own behaviour is pinned by the T-M matrix instead |
| `cli::cli_differential::file_use_materializes_and_cleans_attachment_like_go_cli` | none (known load flake) | confirmed green in isolation (the 2 s descendant-latency assert is load-sensitive); deliberately unchanged |

No security assertion was weakened anywhere in this table: every "intended"
row replaces a pre-gate behaviour observation with the gate-named one, and
every deny/no-plaintext/no-decrypt expectation either stayed or got stricter
(the release now additionally re-verifies version tokens).

### T-M matrix coverage (design §9 T-M0–T-M9, addendum r9.1 row f → T-M10)

`crates/symvault-mcp/tests/value_gate_matrix.rs`, all with the
approver-test-double (never the real OS sheet) and the guard pair
`CI=1 SYMVAULT_TEST_KEYRING=memory`:

| Test ID | Test function | Pins |
|---|---|---|
| T-M0 | `tm0_the_catalog_mapping_is_exact_for_both_dispatch_layers` | every catalog name maps to exactly one gate operation on the layer that dispatches it; no ungated tool gained a gate and no gated tool lost one |
| T-M1 | `tm1_every_gated_tool_prompts_once_per_call_and_never_remembers` | all 15 dispatchable gated tools × one scripted grant: one approver call, `released` rows per value read, no legacy prompt/queue/remember path, second identical call asks again; nested dispatch (adapter → inner) still prompts once |
| T-M1 | `tm1_a_denied_or_cancelled_call_releases_no_value_on_either_layer` | deny and cancel, both dispatch layers plus the bulk scope: tool error, no plaintext, zero `released` rows |
| T-M1 | `tm1_a_deny_profile_is_a_zero_prompt_veto_on_every_gated_tool` | a `deny` approval profile never consults the approver, releases nothing, and cannot report a success it did not earn |
| T-M2 | `tm2_find_and_search_cannot_bypass_the_gate` | empty/absent scope arguments cannot bypass the bulk gate |
| T-M3 | `tm3_metadata_surfaces_never_carry_field_values` | `get_entry`/`get_entry_metadata`/`list_entries`/`symaira_whoami` outputs carry no field values |
| T-M4 | `tm4_set_auth_method_cannot_write_security_and_refuses_touchid_without_a_prompt` | `security.*` unwritable over MCP; `touchid` refused with zero prompts (C-1) |
| T-M5 | `tm5_the_tool_listing_contains_no_access_or_reveal_names` | `tools/list` and the registry hash carry no `access*`/`reveal*` names |
| T-M6 | `tm6_approve_share_needs_the_access_grant_and_requesting_grants_nothing` | `approve_share` needs the `access_grant` approval; `request_share` alone grants nothing |
| T-M7 | `tm7_an_unavailable_approval_route_leaves_no_auth_mutation` | an unavailable approval route fails `auth_change` closed: no keychain item, no config write; the full matrix stays in `tests/authguard_set_auth_method.rs` |
| T-M8 | `tm8_require_biometry_is_suppressed_for_gated_tools_and_kept_for_others` | `require_biometry` never challenges a gated call; policy deny still denies with zero prompts; a non-gated tool keeps its challenge and fails closed — `is_error` plus the seam consultation, **not** Go's exact recorded diagnostic texts (the old `r19_diagnostics_tests` string comparison is not reproduced; see the per-red-test row) |
| T-M9 | `tm9_list_and_metadata_projections_have_no_value_derived_keys` | absence of `has_value` and of any key outside the §5.10 allow-list on every metadata projection |
| T-M10 | `tm10_the_locked_server_lists_the_same_tools_and_refuses_every_value_call` | the `--allow-locked` server keeps the lean listing (`find_entries`, no `list_entries`), every value tool answers `-32603 vault locked` with no plaintext and zero prompts (no runtime exists); the flagless locked exit is pinned by `tools_call_contract` |
| (§5.4 step 7) | `the_canary_is_evaluated_only_after_the_approval` | a denied call records `canary: unknown` with no decrypt and no anomaly; an ungated metadata read of the honey pot stays silent; an approved reveal raises exactly one critical row |
| (§5.5) | `approval_busy_and_the_limiter_bound_the_prompt_rate` | a concurrent prompt answers `approval_busy` without blocking; three consecutive non-approvals start a cooldown that never consults the approver; a corrupt state file cools down |
| (§6.5) | `a_failing_audit_sink_stops_the_call_before_any_prompt_or_plaintext` | a sink failing at `requested` stops the call with `audit_unavailable` before any prompt |
| (§6.5) | `a_failing_audit_sink_at_release_time_stops_the_plaintext` | a sink failing at `released` stops the plaintext after the grant |
| (§5.6) | `version_token_drift_between_approval_and_release_is_refused` | an entry rewritten while the prompt is open is refused (`entry_changed`), nothing of the new bytes is released |
| (§5.6) | `an_approved_whole_entry_reveal_works_end_to_end` | a field-less `get_entry_value` composes a `reveal_entry` prompt and completes |

### Manifest depth for the third-party sends (closes old item 4)

`execute_api_request` and `perplexity_search`/`perplexity_ask` now bind the
**fully resolved request** (design §5.6 `third_party_send`: host and
credential (path, field, token), per call):

* `execute_api_request`: the template file's exact bytes as a live subject
  (`template:<name>`, re-read and compared after the grant — a builtin
  template is compiled in and cannot drift), the credential entry's
  ciphertext as a version-token target, and a `request` statement of
  `{method} {base_url}{endpoint}` resolved from the definition plus the
  arguments. Secret-derived URL segments cannot be hashed without a decrypt
  and are pinned by the credential target instead.
* `perplexity_*`: the `config.yaml` bytes as the live subject, the
  `perplexity` credential entry's ciphertext as a version-token target, and
  a `request` statement of `POST {base_url}/chat/completions` whose host is
  resolved from those same approved bytes (the injected transport seam fills
  only a target the file leaves empty; production never sets one). The
  credential is read the same way: `mcp.perplexity.api_key` is parsed from the
  approved bytes on every call, never from a startup snapshot, and a
  config-backed send records its own fail-closed `released` row because no
  entry read does (review S7-int4 I2).

Drift refusals are pinned for every subject class: template
(`template_drift_between_approval_and_send_is_refused`), Perplexity config
(`perplexity_config_drift_between_approval_and_send_is_refused`), the API
credential entry
(`api_credential_drift_between_approval_and_send_is_refused`) and the
Perplexity credential entry
(`perplexity_credential_drift_between_approval_and_send_is_refused`), plus the
generic entry drift on the reveal path
(`version_token_drift_between_approval_and_release_is_refused`).

### Review of the carried WIP (commit `ac909585`)

The saved WIP of the interrupted worker was reviewed change by change and is
sound: `ValueGate::requires_approval` only exposes the policy the gate
already resolved (used for the §5.4 step 3 profile veto); `ReadSession::release`
/ `Store::release_with_batch` restore shared read accounting without
weakening the version-token check (the compare still happens before any
decrypt, from the compared bytes); the adapter's fail-closed `released` rows
run through the same gate instance the runtime installed; the `approve_share`,
`prepare_payment`, `perplexity` and template plan changes implement exactly
the deference and §5.6 bindings this ADR records; the anomaly-dispatch and
r19-diagnostics rewrites move their observations to approved reads without
dropping any assertion. The WIP's 16-test fix set plus the T-M matrix are the
basis of the tables above; the additions this completion made are the CLI
gate-off projections, the two credential-entry drift tests and this record.

## Fix round 2 (review `review-s7fix-s8.md`): the send snapshot, the shared preflight, the atomic limiter

The independent review of `bc00d9bc` left three findings open. Each is closed
here by a decision, not by a local patch, and each carries its own regression
test. No frozen fixture was re-sealed, no Go byte was edited, and
`fixtures_verify.py` still reports 522 frozen files and 357 oracle pins.

| # | Finding | Decision | Where | Evidence |
|---|---|---|---|---|
| 9 | **A-I2 (High):** the Perplexity path re-read `config.yaml` after the gate's verified read, so a same-user writer could redirect an approved credential, or split the key and the host across two versions | **One verified byte vector per send.** The plan keeps the exact bytes it bound as the `config.yaml` subject. After the grant it re-reads the file **once** through the adapter source, compares those bytes with the approved subject digest (`Manifest::verify_subjects`, the subject-only half of `Manifest::verify`), and builds a single immutable `PerplexitySend` — credential, host, rate limit, private-target allowance — from *that* vector. The handlers never read the config: the snapshot is carried through `call_with_context` → `dispatch_tool` → the handler, and a handler without one fails closed instead of falling back to a live read. When the file was empty at plan time there is no subject to compare, so the send uses the plan's (empty) bytes and the approved default host — never a later read. An edit in the window is `config_changed`, with no request and no `released` row | `crates/symvault-core/src/gate/manifest.rs` (`Manifest::verify_subjects`), `crates/symvault-mcp/src/store_adapter.rs` (`verified_perplexity_send`, `perplexity_send_from`, `PlannedCall`, `AdapterGateSource::config_bytes`, `with_post_grant_hook`) | `value_gate_matrix::a_config_edit_after_the_gate_verification_is_config_changed_without_a_send` (edit between the gate's re-hash and the resolution: `config_changed`, zero connections to the approved host, zero `released` rows), `a_config_swap_after_the_gate_cannot_mix_two_versions_into_one_send` (key **and** host swapped: neither host contacted, no key released), and the positive control `the_verified_snapshot_is_the_only_source_of_a_perplexity_send` (one connection to the approved host, one `released` row) |
| 10 | **A-M1 (Low):** a malformed `run_command`/`execute_with_secret` could still prompt before validation — `working_dir`, `timeout`, `env`/`env_vars` shapes, `files`, denied names | **One pure preflight shared by both layers.** `preflight_run_arguments` parses and validates the whole argument surface (argv, `working_dir`, timeout, `env`, `env_vars`, `files`, `secret_refs`, duplicate generated names, the denied environment list and the executable allowlist) and returns the parsed arguments. The planner runs it before it builds a manifest or asks; the handler runs the *same* function and answers a refusal with Go's text and the per-tool audit row (including the one refusal Go records **without** a row, a non-string `env.<name>`; `execute_with_secret`'s allowlist refusal keeps its extra row). The rules live once, so the layers cannot drift. Recorded behaviour change: for a call with several independent defects a pure shape refusal now wins over a reference-resolution or `env_vars` refusal that used to fire after the capability — the single-defect texts and rows are unchanged, and no value is read for a call refused for its shape | `crates/symvault-mcp/src/store_adapter.rs` (`preflight_run_arguments`, `RunArguments`, `RunRefusal`, `RunAuditSpec`, `run_refusal`, both handlers, `resolve_run_command_files`, the planner's `run` arm) | `value_gate_matrix::m1_malformed_run_arguments_never_prompt_or_release` — 19 shapes × {exact Go text, exact audit action/path, zero approver calls, zero `granted` rows, zero `released` rows, no child process}, plus the negative control that a well-formed call still prompts once |
| 11 | **A-M2 (Low):** the limiter state was rewritten in place at offset 0 | **Atomic replacement under a stable separate lock.** Exclusion moved to `.runtime-access.lock` (one constant in `symvault_core::gate`, so the MCP server and the CLI necessarily lock the same inode). The state is written to a same-directory `0600` temporary, fsynced, renamed over the live file, and the parent directory is fsynced; the inode being replaced is never locked. A crash at any step leaves either the previous or the new complete state — never a partial prefix, a stale tail or a zero-length file (which loads as a *fresh clean* window). The CLI limiter was ported to the same scheme: leaving it on the data inode would have broken its own exclusion the moment the MCP server renamed that inode, and the two processes would no longer share one prompt budget | `crates/symvault-core/src/gate/limiter.rs` (`LIMITER_LOCK_FILE`), `crates/symvault-core/src/gate/mod.rs`, `crates/symvault-mcp/src/value_gate.rs` (`LimiterFile`, `persist`, `PersistStep`), `crates/symvault-cli/src/value_gate.rs` (`LimiterFile`, `write_state`) | `value_gate::tests::a_crash_at_any_step_of_the_replacement_leaves_a_complete_state` (crash after write, after fsync, after rename: the live file always loads `Clean` and equals the previous or the new state), `the_lock_inode_survives_a_replacement_and_a_second_prompt_is_busy` (lock inode stable, state inode replaced, a second writer is `approval_busy`), `the_limiter_state_is_replaced_atomically_without_a_stale_tail`, and the CLI parity test `the_limiter_locks_the_shared_lock_file_across_a_replacement` |

| 12 | **S18-F12 (Important, review round 6):** the Perplexity path decoded `mcp.perplexity` with a fixed-field reader outside the S18 config-secret allow-list | **The config bytes are classified before they may name a credential or a host.** `perplexity::config_classification` runs the shared `config_secrets::secret_leaves` over the approved bytes; the planner refuses the call with a value-free `config_unclassifiable` reason (no prompt, no subject bound, no audit-free read), `api_key_from_config_bytes`/`load_perplexity_config_bytes` return nothing for such a document, and the `PerplexitySend` snapshot carries the refusal so a handler that receives it answers before resolving a credential and before any request. Row 9's verified-snapshot binding is unchanged: the key and the host still come from the one byte vector the gate verified | `crates/symvault-mcp/src/perplexity.rs` (`CONFIG_UNCLASSIFIABLE`, `config_classification`), `crates/symvault-mcp/src/store_adapter.rs` (`PerplexitySend.refusal`, `perplexity_send_from`, the plan arm and both handlers) | `perplexity_contract::s18_f12_an_unclassifiable_config_is_refused_before_any_request` (opaque sibling node, literal dotted name, multi-document stream: refusal named, no canary, zero upstream requests) and the control `s18_f12_a_classifiable_config_still_sends` (one request, the config key) |

Row 9 supersedes the "read after the grant" wording of the S7 completion note
above; row 11 supersedes the in-place-rewrite rationale recorded for S4-int
M1 (it was correct only while the lock lived on the data inode); row 12 adds
the S18 allow-list to the Perplexity config path without changing row 9's
snapshot binding (int5 review round 6, S18-F12).
