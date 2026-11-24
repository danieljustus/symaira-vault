# ADR 0041: V1 slice S16 — per-class manifests, the OAuth flow record and remote URL sanitisation

Status: **Accepted** 2026-11-23, amended 2026-11-24 after the independent
review `v1/review-s5-s16.md` (V1 slice S16 of design r9, `design.md` §5.6,
§5.9.1, §5.12.3 and §10.1 row S16, plus the S16-owned row A8 of
`design-addendum-r9.1.md` and the review r9 minors M1/M2 of
`rereview8.md`). This ADR records the divergence rows for the manifest and
remote-URL surfaces that ADR-A (design §8.3) will collect; it changes no other
product decision and no contract row status.

## Context

S2 gave the gate one general `Manifest` type, and S4 wired `auth_change`
through it. Five further operation classes have their own approved shape in
§5.6 — `access_grant`, `config_downgrade`, `template_render`,
`hardening_purge` and `oauth_grant` — and leaving each call site to assemble
its own manifest means the weakest call site defines the guarantee. S0-7 added
a second gap: `git` accepts a remote URL with a password in its userinfo, the
Go binary masked it in `remote status`, and nothing refused it anywhere.

Review r9 left two implementation notes on the OAuth record (M1, M2): the
server-side process had no value it could pass to `issue_code`, and the record
MAC covered only the request, not the `flow_id` or the expiry that both approval
and sweeping trust.

## Decision

| # | Row | Before | After | Why safe | Evidence |
|---|---|---|---|---|---|
| 1 | Per-class manifest shape (§5.6) | every call site builds its own `Manifest`; `auth_change` (S4) bound the config subject and the new method only | `symvault_core::gate::manifests` owns one builder per class (`access_grant`, `config_downgrade`, `auth_change`, `hardening_purge`, `template_render`, `oauth_grant`), each fixing the subject, the target set and the statement digest, and refusing an empty part with `invalid_manifest` | the manifest is the only thing the sheet shows and the only thing re-hashed; a builder per class means a call site cannot approve a weaker set than the design names, and `commit_check` re-runs the re-hash immediately before the write so post-grant work cannot land on unapproved bytes | `crates/symvault-core/src/gate/manifests.rs`, `crates/symvault-core/tests/gate_manifests.rs`, `crates/symvault-mcp/src/store_adapter.rs` (`set_auth_method`) |
| 2 | `auth_change` manifest content | config SHA-256 + new method | config SHA-256 + `authMethod` + old method + new method (compare-and-set triple) | binding the old value is what makes a hand edit detectable before the write; the old method is read from the same file that is hashed, and neither value is a secret | `store_adapter.rs` (`set_auth_method`), `gate_manifests.rs` (`a_config_downgrade_is_bound_to_the_exact_config_bytes`) |
| 3 | `remote status` rendering | printed the stored URL verbatim (the Go binary masked the password; the port did not) | always renders the URL with the password replaced by `***`; a URL without a password is printed byte-identically | a credential in `.git/config` must not be echoed by a diagnostic command; not re-encoding preserves the recorded behaviour for URLs with non-ASCII, separators and newlines | `crates/symvault-sync/src/remote_url.rs`, `crates/symvault-cli/src/remote_commands.rs`, `crates/symvault-cli/tests/remote_userinfo.rs` |
| 4 | `remote status` on a stored password (addendum A8) | exit 0, masked only | prints the masked status, then refuses with exit 1, naming the host only | the state is unsafe and `remote status` is the one place the vault's git config is visible; exit 1 is the §6.6 state-drift class, and the message carries no user name, password, path or query | `remote_commands.rs` (`status`), `remote_userinfo.rs`, `symvault-sync::remote_url::userinfo_refusal` |
| 5 | `remote init` with a password in the target (addendum A8) | accepted, written to `git config`, used on the next push | refused before any git write, naming the host only; `ssh://user@host/…` (what `remote init` itself writes) stays legal, and so does a scp-like target without a password | refusing only a *password-bearing* userinfo keeps the product's own SSH target working; the check runs on the constructed URL as well as the target, so `user%3Apass` cannot slip through as a user name | `remote_commands.rs` (`init`), `remote_userinfo.rs` |
| 6 | OAuth record MAC (review r9 M2) | `request_mac` over `canonical(request)` only; `flow_id` and `expires_at` outside it | MAC over the envelope — schema, `flow_id`, `created_at`, `expires_at`, canonical request — with the same domain label `oauth-pending-v1` | an edit of the expiry or the flow id would otherwise keep a valid MAC while both approval and sweeping trust those fields; the envelope is the manifest subject, so the sheet is bound to the same bytes | `crates/symvault-core/src/gate/oauth_flow.rs`, `gate_manifests.rs` (`the_oauth_record_mac_covers_flow_id_expiry_and_request`) |
| 7 | Server-side OAuth approval proof (review r9 M1) | `issue_code` accepts only the CLI's process-local `GrantApproved`, which cannot cross the process boundary | `VerifiedGrantHandoff`, constructed only by `VerifiedFlow::accept_handoff` after the record MAC, the posted `flow_id`, the approved manifest digest and the handoff MAC all verify; no public constructor, no file-backed flag | the serving process needs *some* value to pass to `issue_code`; making the only constructor the verified handoff keeps "a code exists only after an OS prompt" a property of the type graph, and the handoff MAC still proves the caller could read `K_gate` | `oauth_flow.rs`, `gate_manifests.rs` (`the_only_server_side_proof_is_the_verified_handoff`), two `compile_fail` doctests on the type |
| 8 | Reason code `oauth_flow_invalid` | did not exist; the r9 record had no code for "this was never a valid pending flow" | new `GateError::OAuthFlowInvalid` (`oauth_flow_invalid`, exit 9) used for every record-shape, flow-id, expiry and MAC failure; `oauth_flow_changed` stays the post-prompt drift code | §5.12.3 names both codes; exit 9 (invalid input) is the class the other malformed-input refusals use, and keeping the two codes apart lets a caller retry an invalid flow with a new one while a changed flow must be restarted | `crates/symvault-core/src/gate/error.rs`, `gate_contract.rs` |

| 9 | Commit-time compare-and-set at `set_auth_method` (review S16-I1) | the gate's post-prompt re-hash was the only check; the `auth_change` manifest was built, approved and then the config was re-loaded and written unchecked | `commit_check(&manifest, &mut ConfigFileSource { … })` runs after the biometric challenge and **before** the Touch ID/passphrase Keychain write and the `config.yaml` write; a mismatch returns `config_changed` (`nothing was written`), audits `auth_config_changed` and leaves both the config and the Keychain item untouched | the window between `require` returning and `save_to` includes a second challenge and Keychain I/O; without the check a concurrent edit was silently overwritten and the `old` value shown on the sheet could be stale. Refusing before the Keychain write also keeps the approved state and the written state in step | `crates/symvault-mcp/src/store_adapter.rs` (`set_auth_method`), `crates/symvault-mcp/tests/authguard_set_auth_method.rs` (`a_config_edit_after_the_grant_is_refused_before_the_write`), `crates/symvault-core/src/gate/manifests.rs` (`commit_check`) |

## Consequences

- `commit_check` is no longer an API waiting for its first consumer: every
  `auth_change` over MCP compares the config bytes immediately before it writes,
  and a stale approval cannot clear the Touch ID item. The builders are pure: they take bytes the caller already read, never decrypt,
  never prompt and never touch the limiter or the audit trail. Every class
  manifest is non-empty by construction, so `ValueGate::require` cannot be
  reached with a manifest that binds nothing.
- `commit_check` is the documented second re-check. `ValueGate::require` already
  re-hashes after the prompt; the classes in this table do more work after that
  point (minting a token, re-encrypting entries, rewriting `config.yaml`), and
  the write must compare-and-set against the approved bytes, not against whatever
  the file holds when the write finally runs.
- `remote status` now exits 1 when the stored URL carries a password. That is a
  behaviour change for a read-only command: it is the §6.6 state-drift class, it
  prints the masked status first, and `--quiet` does not swallow it.
- The remote-URL predicate (`symvault_sync::remote_url::password_userinfo_host`)
  is the single definition S15's pre-push scan and the `git_remote_userinfo`
  doctor row must reuse; this slice does not add the doctor row (S15 owns it) and
  does not change the push path.
- `oauth_grant`'s manifest binds the flow's canonical envelope. The approval CLI
  therefore re-reads and re-parses the pending file after the prompt and feeds
  the recomputed envelope to `Manifest::verify`; a change of any persisted field
  is `oauth_flow_changed` even before the record MAC is consulted.
- The HTTP routes, the flock, the file writes, the poll/issuance path and
  `issue_code` itself remain S19's work: this slice supplies the record, the two
  MACs and the proof type, not the command wiring.
