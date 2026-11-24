# ADR 0044: V1 slice S7 — the MCP single value-gate owner

Status: **Proposed** (V1 slice S7 of design r9, `design.md` §5.4, §5.5, §6.5,
§6.6, §8, §10.1 row S7, plus row (f) of `design-addendum-r9.1.md` and the MCP
rows of `value-read-inventory.tsv`). It records the S7 divergence rows that
ADR-A (design §8.3) collects and lists the rows this slice does **not** close.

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

## Open items (this slice is **not** complete)

The implementation above is in place and the mechanical gates pass, but the
slice is not finished. What is missing, and why it matters:

1. **Sixteen test cases are red.** They are the Go-recorded handler fixtures and
   the unit tests that assert the pre-gate prompt behaviour for `run_command`,
   `execute_with_secret`, `prepare_payment`, `approve_share`, the sharing
   corpus, the anomaly cache and the API review read counts. Each needs the
   same treatment row 4 gives the rest: either a guarded call of the Go path
   (gate off) or a rewritten assertion that names the gate as the approver.
   Listing them as "expected" without doing it would be the re-seal this ADR
   refuses.
2. **The T-M matrix (design §9, T-M0–T-M10) is not written.** The gate-on
   behaviour — one approval per call, deny leaves no plaintext and no decrypt,
   canary after approval, rate limit, fail-closed audit, `--allow-locked`
   refusal — has no test of its own yet.
3. **`docs/access-approval.md` does not exist yet** (S11b owns it). The
   `--allow-locked` section was added to `docs/mcp-api.md`; the agent-vault
   reference in the refusal sentence still points at the S11b page.
4. **`execute_api_request` and `perplexity_*` bind a statement/`config.yaml`
   subject plus the credential entry when it resolves**, not the fully resolved
   host/template set of §5.6. Stronger binding is a follow-up.
