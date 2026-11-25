# ADR 0049: V1 slice S19 — OAuth grant approval through the value gate

Status: **Accepted** 2026-11-25 (V1 slice S19 of design r9, `design.md`
§5.12.1–§5.12.5 and §10.1 row S19, plus decisions D13/I4/I6 and the r9 review
notes M1/M2 carried by ADR 0041 rows 6–7). This ADR records the implementation
decisions the specification left open; it changes no contract row status.

## Context

S6 removed every consent path that could mint an authorization code and left
`issue_code` reachable only from a `#[cfg(test)]` stand-in: `GET /authorize`
rendered a page that could not approve, and `POST /oauth/confirm` answered
`403`. S16 added the pure half of the persisted-flow contract
(`OAuthPendingRecord`, `VerifiedFlow`, `VerifiedGrantHandoff`, the
`oauth_grant` manifest) and stated explicitly that it opens no file, reads no
key and prompts nobody.

S19 wires the two processes together and closes the gap I6 names: an OAuth
grant now needs the same OS prompt as any other value operation, and no other
route — TTY answer, browser field, API call — can express approval.

## Decision

| # | Row | Before | After | Why safe | Evidence |
|---|---|---|---|---|---|
| 1 | `OAuthConsentDecision` (§5.12.2) | `{ Denied, Pending, #[cfg(test)] Approved }` | `{ Denied, Pending }`; the test stand-in is deleted, so no build can express approval through the hook | the closure's return type is the mechanism, not a checklist: a new consent path cannot approve because the variant does not exist | `crates/symvault-mcp/src/http.rs`, `crates/symvault-mcp/src/oauth.rs` |
| 2 | Code issuance (§5.12.2, r9 M1) | `issue_code(state, client_id, redirect, state, challenge, now)` reachable from a test variant | private `fn issue_code(state, &GrantApproved, now)`; `GrantApproved` has private fields and one constructor, `from_handoff`, which needs a `VerifiedGrantHandoff` **and** the record it was computed from (flow id and manifest digest must match). The handoff carries an `OsPresence` (`touch_id` or `device_password`) and nothing else, so the capability records which dialog approved it | the server cannot issue from a caller-supplied challenge, client or redirect: everything the code is bound to comes from the re-read record, and the only capability that opens the function is the MAC-verified handoff; typed by `OsPresence`, it cannot represent a gate-off `none` or a `passphrase_tty` answer (row 18) | `crates/symvault-mcp/src/oauth.rs` (`GrantApproved`, `issue_code`), `compile_fail` doctest on the public `oauth_pending` module (the collected negative case) |
| 3 | Persisted flow (§5.12.3, I4) | an in-memory `HashMap<flow_id, BrowserRequest>` per process | `<vault>/.oauth-pending/<flow_id>.json`, directory `0700`, file `0600`, atomic write, `OAuthPendingRecord` schema 2 with `request_mac = HMAC-SHA-256(K_gate, "oauth-pending-v1" ‖ envelope)`; reads are `O_NOFOLLOW` on a regular file owned by the effective user, bounded size, then schema/MAC/expiry | the file is the authority, so a restart before approval loses nothing; a same-user edit of client, redirect, scopes, agent, `state`, challenge, flow id or expiry breaks the MAC; approval state never lives in the file, so there is no `approved_*` key to forge. The symlink refusal is now provable rather than vacuous: the regression links a flow id's own path to a valid record, shows a plain read resolves it, and shows the guarded read refusing it, so removing `O_NOFOLLOW` fails the test (review S19-M2) | `crates/symvault-mcp/src/oauth_pending.rs`, `crates/symvault-core/src/gate/oauth_flow.rs` |
| 4 | Consent page and poll (§5.12.3) | page with a deny form; no poll | the page names client, agent, redirect **host**, `flow_id` and the exact approval command, keeps the deny form and polls `GET /mcp/oauth/authorize/poll?flow_id=…` every 2 s (`Cache-Control: no-store`): `202` pending, one `302` with the code when approved, `400 invalid_request` for unknown/consumed, `302 access_denied` for expired | the page cannot approve and cannot show a path, query or fragment of the redirect; the poll is the single issuance point, and it consumes the record before issuing so two polls cannot both succeed | `crates/symvault-mcp/src/oauth.rs` (`consent_page`, `poll`) |
| 5 | Approval handoff (§5.12.3 step 5) | none | `POST /mcp/oauth/approval {flow_id, manifest_sha256, mac}`; JSON only, deny-unknown-keys, `mac = HMAC-SHA-256(K_gate, "oauth-approval-v1" ‖ flow_id ‖ manifest_sha256 ‖ method)` with `method` = `touch_id` or `device_password`; the flow file is re-read and re-verified (the server may have restarted), a body naming any other method is `403 approval_unavailable` and leaves the flow pending, the request is then revalidated against the live client registry (still registered, unexpired, the exact registered redirect, the scope rule) and the resulting approval is an **in-memory** single-use entry with a 60-s TTL | the MAC proves the caller could read `K_gate`: in a shipped build that means a symvault process that obtained it from the keyring, because the chosen-key test seam is compiled out of release builds (row 16); the prompt itself is enforced by `GrantApproved` inside the only binary family that can compute the MAC (the same trust base as §4.3). Consumption revalidates, so the handoff can never ride on a stale CLI verdict (review S19-I4) | `crates/symvault-mcp/src/oauth.rs` (`approval`), `crates/symvault-cli/src/oauth_approval.rs` |
| 6 | The approval command (§5.12.3 steps 1–6) | none | `symvault mcp oauth approve --flow <id> [--json]`: exclusive `flock` on the record, untrusted re-read, independent revalidation (client, **byte-exact** registered redirect, scope), `PresenceApproval` (policy forced `required` with the `device_password` fallback, the macOS OS dialog or nothing; row 18), post-grant re-check of the **raw record bytes** kept from before the prompt and then `commit_check`, then the handoff | it is a separate process from the server by construction, so the "separate process" case is the normal case; everything before the prompt is untrusted-input handling, and everything after it is bound to the bytes the sheet described — including a re-spelling that keeps every field, which only the byte comparison sees (review S19-M1). The redirect comparison has no trailing-slash, case or percent normalisation; the Go tolerance is deliberately not inherited (review S19-I5) | `crates/symvault-cli/src/oauth_approval.rs` |
| 7 | `K_gate` source (§4.3) | no code read a gate key (`SealCheck::Unavailable`) | `symvault:<canonical-vault-path>|gate-key`, 32 random bytes created on first use through the runtime keyring; both the serving CLI and the approval command derive the same item name | §4.3 names `gate-key` as the MAC key; the path is canonicalised so a relative or symlinked invocation resolves the same item; in a test/CI process the runtime keyring is the in-memory one, so nothing reaches the login keychain | `crates/symvault-core/src/session.rs` (`gate_key_item`, `load_or_create_gate_key`), `crates/symvault-cli/src/oauth_approval.rs`, `crates/symvault-cli/src/mcp_commands.rs` |
| 8 | `/token` redemption (§5.12.3 step 6, I4 row 10) | `grant_type=authorization_code` checked the code, expiry and PKCE only | `PendingCode` gains `redirect_uri`; the request must name exactly that `redirect_uri` or it is `invalid_grant` | redemption is bound to the approved redirect as well as the persisted challenge, so a code leaked to another loopback listener cannot be redeemed there | `crates/symvault-mcp/src/oauth.rs` (`token`) |
| 9 | TTY consent (§5.12.4, I6) | `read_tty_approval` mapped `y`/`yes` to `Approved` | the TTY prompt only announces the browser flow; a completed read — `y` included — yields `Pending`, and a failed, timed-out or end-of-file read yields `Denied` (`read_tty_answer`), so a terminal that vanishes mid-question cannot leave a flow waiting | a keystroke is not an approval: the sheet must be the OS dialog, and the type closure of row 1 makes the old answer inexpressible | `crates/symvault-cli/src/mcp_commands.rs`, `crates/symvault-cli/tests/s19_oauth_approval.rs` (`a_tty_yes_persists_a_flow_but_authorizes_nothing`) |
| 10 | Browser passphrase and `verify_passphrase` (§5.12.4) | the form field and the hook were removed in S6; ADR 0042 row 10 recorded it | unchanged: no passphrase field, no verifier parameter on the server entry points | a passphrase typed into a page the server renders is not the OS dialog; keeping it out keeps one approval mechanism | `crates/symvault-mcp/src/oauth.rs` (`confirm` → `403`) |
| 11 | Nine issuing paths (§5.12.1) | enumerated in the design against the Go line numbers | each is gated or is not a grant, in the Rust tree: (1) consent `Denied` → no code; (2) the old `Approved` arm → deleted; (3) `Pending` → persists a flow, no code; (4) `/confirm` `approve` → `403`, no code; (5) `/token` `authorization_code` → only codes `issue_code` made, plus the exact `redirect_uri`; (6) `/token` `refresh_token` → continues the *same* approved grant: the issued record carries `approved_manifest_hash`, every rotation copies it unchanged, the OAuth entry point refuses a pair without it (a pre-lineage registry or a local `agent token` record), and the tool set and agent are cloned rather than taken from the caller — no prompt (review S19-I2); (7) `/oauth/register` → a registration, no grant; (8) `/enroll` pairing codes → one `access_grant` before the enroll-code request, binding the host, the port and the pinned server certificate, with no request or code on refusal or unavailability (row 11 note, review S19-I3); (9) `agent token new/rotate/install/upgrade` → one `access_grant` per minted credential (row 19) | the enumeration is the design's own; the closure is that only (5) can mint a token and only rows 5–6 above can create its input | `crates/symvault-mcp/src/oauth.rs`, `crates/symvault-mcp/src/enroll.rs`, `crates/symvault-cli/src/agent_token_commands.rs` |
| 12 | Deny, expiry, replay (§5.12.3) | deny removed an in-memory entry | the deny route verifies the file's MAC, unlinks it and answers the redirect with `access_denied`; a flow past `expires_at` is swept and answered `access_denied` on its next poll; an unknown, consumed or already-issued id is `invalid_request` on the poll and on the confirm route | every route that could answer with a redirect authenticates the bytes first, so an edited file can never choose the target; the approval entry and the record are both removed at issuance, so one flow yields one code | `crates/symvault-mcp/src/oauth.rs` (`confirm`, `poll`), `crates/symvault-mcp/src/oauth_pending.rs` (`sweep_expired`) |
| 13 | Concurrency bound (§5.12.3) | `MAX_BROWSER_CONSENTS` on the in-memory map | the same cap on live records in `.oauth-pending`, swept on every authorize and on **every** poll (`sweep_expired_except` keeps the flow the request is about, so an expired target still answers its own `access_denied`); a full table answers `503 server_error` | the bound still exists where the flows now live, and an expired flow frees its slot exactly at its expiry — a poll of any live flow reclaims every expired sibling, not just its own (review S19-M4) | `crates/symvault-mcp/src/oauth.rs` (`start_browser_consent`), `crates/symvault-mcp/src/oauth_pending.rs` (`live_count`) |
| 14 | Audit (§5.12.3) | none for grants | the gate's own fail-closed rows: `approval.oauth_grant.requested`, `.granted`, `.denied`, carrying `client_id`, `flow_id`, `scopes` (the sheet's "full tool access" wording when the grant names no scope), the manifest digest, the shared `req_id` and no vault path — never a token, a code, a verifier, a challenge or a client secret | the design's prose names `oauth.grant.*`; the action spelling stays `approval.oauth_grant.*` (the generic gate's spelling, acceptable under §6.5) but the fields are now explicit: `client_id`, `flow_id`, `scopes` and `manifest_sha256` are added to the audit schema as optional columns, so a row no longer relies on the digest to *imply* them (review S19-I6). Rows of other operations are byte-identical: they get the empty entry | `crates/symvault-cli/src/value_gate.rs` (`AuditSink`), `crates/symvault-cli/src/oauth_approval/tests.rs` (`the_audit_rows_name_the_oauth_grant_client_flow_scopes_and_digest`), `docs/audit-schema.md` |
| 15 | Approval availability (T-O4) | n/a | a process that cannot present a prompt exits `5` `approval_unavailable` and leaves the flow pending for later approval | an unavailable prompt is not a refusal: the person can run the command in a GUI terminal later, which is why the flow is not consumed | `crates/symvault-cli/src/oauth_approval.rs`, `crates/symvault-cli/tests/s19_oauth_approval.rs` |
| 16 | Test key seam (implementation note) | an integration test cannot share an in-memory keyring between two processes | `SYMVAULT_TEST_GATE_KEY` (64 hex chars) overrides `K_gate`, and only while `SYMVAULT_TEST_KEYRING=memory` is set — **and only in a build that enables the `test-gate-key` cargo feature**, which refuses to compile under `not(debug_assertions)` (`compile_error!` in `symvault-core` and `symvault-cli`, the `approver-test-double` pattern). A release build therefore contains neither the function nor the variable name | a release artifact cannot honour a caller-chosen `K_gate`; `make s19-test-gate-key-release-check` proves it three ways: the release binary's `strings` do not contain the variable, a release build with the feature fails to compile for the CLI and for the library, and one sealed flow run against a seam-enabled debug binary verifies (exit 5) while the release binary refuses it (exit 9). The seam that was reachable in release builds is what review S19-C2 rejected | `crates/symvault-core/src/session.rs` (`test_gate_key`), `crates/symvault-core/Cargo.toml` (`test-gate-key`), `crates/symvault-cli/tests/s19_oauth_approval.rs`, `scripts/rust-port/test_gate_key_release_check.py` |
| 17 | Restore and backup exclusions | S17 already refuses `.oauth-pending/` in restore and excludes it from backups | unchanged; the new writes stay inside the directory S17 already excludes | the flows carry a `state`, a challenge and a client id; they must not travel in a backup or a restore | `crates/symvault-cli/tests/s17_restore_allowlist.rs` |
| 18 | **Review fix S19-C1 — the grant approval is OS-dialog-only** | the approval took the vault's generic gate: on `security.value_approval: off` `ValueGate::require` returned `ApprovalMethod::None` without a prompt, and on Linux the TTY passphrase approver was allowed, so a new grant could be approved with no system dialog | `PresenceApproval` (`crates/symvault-cli/src/value_gate.rs`) resolves `required` with the `device_password` fallback whatever the vault's configured state is, injects an approver that can only be the macOS OS dialog (`presence_approver_for`: Linux, `Other`, a non-`Aqua` session and any test/CI process get `UnavailableApprover`), and rejects any capability whose method is not an `OsPresence` with `approval_unavailable` (exit 5, no code, flow left pending). `OsPresence` has exactly `touch_id` and `device_password`; `ApprovalMethod::None` and `PassphraseTty` do not map to it, and the handoff MAC binds it | Daniel's decision: every new OAuth grant needs the system dialog (`userPresence`, then `deviceOwnerAuthentication` as the labelled weaker fallback). The construction makes the gate-off early return unreachable, and the injected-approver check makes the rule assertable without a real sheet; a platform with no OS dialog refuses rather than degrading to a passphrase | `crates/symvault-cli/src/value_gate.rs` (`PresenceApproval`, `presence_only_policy`, `presence_approver_for`), `crates/symvault-core/src/gate/oauth_flow.rs` (`OsPresence`, `handoff_mac`), `crates/symvault-mcp/src/oauth.rs` (the `method` field), `crates/symvault-cli/src/oauth_approval/tests.rs`, `crates/symvault-cli/tests/s19_oauth_approval.rs`, `value_gate::tests` |
| 19 | **Review fix S19-I1 — `agent install` / `agent upgrade` mints are gated** | `agent install` minted `agent-install-<agent>` (and, for `--http`, `mcp-install-<agent>`) and `agent upgrade --rotate-token` minted `upgrade-<agent>-<tier>` straight into the registry; only `agent token new/rotate` asked for the `access_grant`, so design §5.12.1 row 9 was not actually closed | each mint is one `access_grant` through `grant_commands::token_grant` — the same manifest as `agent token new`: the token-store bytes, the agent identity, the `*` tool list, the TTL, the label and the tool-registry hash — asked **before** `token_registry::create`, with the `released` row before the raw token is written to `<vault>/mcp-tokens/<agent>.token`. A refusal writes no registry entry, no token file and no token directory | the token store is the vault's trust set; a credential minted without the grant is exactly what S6/ADR 0042 row 8 closed for `agent token`, and the install/upgrade paths were the remaining ungated mints. An `--http` install asks twice because it mints two different credentials (the display token and the Bearer) | `crates/symvault-cli/src/agent_install_commands.rs` (`create_agent_token_in_registry`, `build_http_server_config`, `step_error`), `crates/symvault-cli/src/agent_upgrade_commands.rs`, `crates/symvault-cli/tests/cli_agent_install.rs` (`install_without_the_grant_writes_no_token`), `crates/symvault-cli/tests/cli_agent_upgrade.rs` (`rotate_without_the_grant_writes_no_token`) |
| 20 | `/token` `redirect_uri` compatibility (review note) | row 8 already required the exact approved `redirect_uri` at redemption; this round checked every in-repo sender | every in-repo sender resends it: the S19 acceptance test, the `http.rs` route tests and `docs/mcp-api.md` all name it at `/authorize` and `/token`. The one exception was the manual runbook `docs/rust-port/device-acceptance.md` §S4, whose `curl` omitted it (and still described the removed browser passphrase field); it now sends `redirect_uri` and documents the CLI + system-dialog approval, and its server/approver wrapper no longer forces the in-memory keyring, so the sheet it describes can actually appear (review S19-M3). No in-repo client omits it | RFC 6749 §4.1.3 requires the parameter when it was present at the authorization request; an MCP client that omits it gets `invalid_grant` and must restart the flow. A client that never sent `redirect_uri` at `/authorize` is unaffected: the server requires the value it stored, which is the registered one | `docs/mcp-api.md` (§OAuth Flow Overview, Token Exchange), `docs/rust-port/device-acceptance.md` (§S4), `crates/symvault-cli/tests/s19_oauth_approval.rs`, `crates/symvault-mcp/src/http.rs` |

### Fix round 2 — review disposition

An independent review of the S19 branch (`review-s19-full.md`) rejected row 16
as release-blocking and rows 5, 6, 9, 11, 13 and 14 as must-change; every
finding is closed in this round, each with a regression that fails without the
fix.

| Finding | Change | Regression (red → green) |
|---|---|---|
| **S19-C2** (Critical) release-reachable chosen `K_gate` | the env override is behind the `test-gate-key` feature and refuses to compile in a release profile; a release build contains neither the function nor the name (row 16) | `make s19-test-gate-key-release-check`: release `strings` scan, release+feature compile failure for CLI *and* core, and one sealed flow whose debug+feature run verifies (exit 5) while the release binary refuses it (exit 9) |
| **S19-I2** refresh lineage | `approved_manifest_hash` on the token record and the pending code; rotation copies it; `/token` requires it (row 11) | `the_oauth_refresh_pair_descends_from_its_approved_grant`, `the_oauth_rotation_requires_and_preserves_the_approved_grant`, `a_code_minted_token_records_the_approved_grant_and_every_refresh_keeps_it` |
| **S19-I3** ungated approval-device `/enroll` | one `access_grant` before the enroll-code request, binding host, port and the pinned certificate (row 11); the `device` dispatch arm keeps the refusal's exit class instead of letting the Go-doubled printer swallow it (exit 1) | `a_pairing_code_needs_the_access_grant_before_any_enroll_request` (exit 5, no request, no enroll secret) and the black-box `approval_pair_stops_at_the_grant_before_any_enroll_request` (exit 5, no request at the recorded handler, no code, no proof) |
| **S19-I4** no server-side revalidation | `approval` and `poll` re-run the request against the live client registry; a refusal consumes the flow (row 5) | `a_client_store_change_after_the_cli_verdict_is_refused_at_approval_and_at_poll` (removed / expired / re-redirected client, corrupt store) |
| **S19-I5** redirect not exact | byte-exact registered-redirect comparison, no normalisation (row 6) | `the_registered_redirect_match_is_byte_exact` (trailing slash, case, percent-encoding, port, query, fragment, dot segments) |
| **S19-I6** audit rows lacked the contractual fields | `client_id`, `flow_id`, `scopes`, `manifest_sha256` on the `oauth_grant` rows, schema extended (row 14) | `the_audit_rows_name_the_oauth_grant_client_flow_scopes_and_digest` (parses every row) |
| **S19-M1** semantic-only post-prompt check | the bytes read before the prompt are kept and compared after it (row 6) | `a_semantically_equivalent_rewrite_during_the_prompt_is_still_oauth_flow_changed` (pretty print, trailing newline, reordered keys, `\u` escape, upper-cased MAC hex) |
| **S19-M2** vacuous symlink test | the link is created at a flow id's own path and the test proves a plain read resolves it first (row 3) | `the_read_refuses_a_symlinked_record_and_a_wide_mode`; removing `O_NOFOLLOW` fails it |
| **S19-M3** attended runbook could not complete | §S4 of `device-acceptance.md` uses a GUI-capable real-keyring wrapper, unsets the test selectors, expects the `Authorize MCP client` title and the additional pairing grant | attended run only; docs-check keeps the runbook parseable |
| **S19-M4** poll did not sweep | every poll sweeps the directory, keeping its own target (row 13) | `a_poll_sweeps_the_other_expired_flows_and_still_answers_its_own` |
| **S19-M5** failed TTY read → `Pending` | `read_tty_answer`: EOF and I/O errors are `Denied` (row 9) | `a_failed_tty_read_denies_and_a_yes_only_opens_the_page` |

### Fix round 3 — unattended pairing wire and refusal audit

`device approval-pair` still uses the production grant and release checks. The
CLI unit-test harness injects only the prompt verdict into the real manifest
gate; the injector is compiled only with `cfg(test)`. The normal CLI always
constructs the production approver. There is no new Cargo feature or runtime
switch, and the existing C2 release check still applies to `test-gate-key`.

The two attended-only wire differentials introduced by fix round 2 are replaced
by the following non-ignored tests in the `symvault` binary's unit-test target.
Both use the production HTTPS client and the unchanged recorded Go handler
responses in `testdata/port/approval/device-enroll.json` over loopback TLS.

| Former ignored test (`approval_pair_differential`) | Non-ignored replacement (`approval_commands::wire_tests`) |
|---|---|
| `approval_pair_proves_vault_ownership_against_recorded_go_handler` | `approved_pair_exchanges_proof_for_recorded_enroll_code`: one approval per attempt, recorded rejection of the wrong proof, recorded success (decoded code and expiry, live fingerprint, manual and QR output), and a successful quiet exchange with no pairing output. |
| `approval_pair_refuses_a_server_certificate_that_is_not_the_pinned_one` | `approved_pair_refuses_an_unpinned_server_certificate_before_http`: a valid grant reaches the local TLS listener but the other certificate is refused before HTTP; zero requests and no pairing output. |

The black-box `approval_pair_stops_at_the_grant_before_any_enroll_request` still
runs the ordinary CLI without approval and now checks that no TCP connection
was opened, in addition to exit 5, no code and no proof secret. None of these
tests verifies a real attended system sheet. The existing macOS-only
loopback-bind transcript covers a separate, pre-approval path.

The parsed audit checks cover requested/granted and requested/denied rows
(F2-2). `the_denied_oauth_audit_row_keeps_the_grant_fields_without_secrets`
requires `approval_denied`, the same request ID and exact client, flow, scope
and verified manifest digest on both rows, no vault path or secret fields, and
no handoff. Registered redirects remain byte-exact as in row 6.

### Coverage and its limits

* T-O1–T-O13 are covered as follows. Server side in
  `crates/symvault-mcp/src/oauth.rs` (`tests`): T-O1 (one code per approved
  flow, none on refresh), T-O2 (deny/expiry leaves no token), T-O5 (replay,
  expiry, single use), T-O6 (a registration alone yields nothing), T-O10 and
  T-O12 (tampered and changed records are consumed and issue nothing), T-O13
  (the persisted challenge and the exact `redirect_uri`). Approval side in
  `crates/symvault-cli/src/oauth_approval/tests.rs`: T-O1 (one prompt), T-O2/
  T-O4 (refusal and unavailability keep the flow), T-O3/T-O12 (edit during the
  prompt ⇒ `oauth_flow_changed`, consumed — including a re-spelling that keeps
  every field, `a_semantically_equivalent_rewrite_during_the_prompt_is_still_oauth_flow_changed`), T-O8 (the granted digest is recorded and survives two
  rotations, and a pair without lineage is refused), T-O10
  (pre-prompt tamper ⇒ `oauth_flow_invalid`, no prompt), T-O11 (the record and
  the key are the authority). Real binaries in
  `crates/symvault-cli/tests/s19_oauth_approval.rs`: T-O4 (exit 5), T-O7 (a
  TTY `y` persists a flow and authorizes nothing), T-O11 (a server restart
  between `/authorize` and the approval), T-O13 (redeem, mismatch, replay).
* T-O9's trybuild case is implemented as the module boundary plus a
  `compile_fail` doctest on the public `symvault_mcp::oauth_pending` module:
  `symvault_mcp::oauth` is private and `GrantApproved` has no other
  constructor, so an outside caller cannot name the route or build its
  argument. This is a stronger closure than "cannot be called with another
  argument type", and it is the mechanised negative case this crate can
  express without adding a `trybuild` dependency (`cargo test --doc` collects
  and passes it; the same case is documented on the type itself, whose doc
  block is not collected because the module is private).
* S19-C1 is covered mechanically:
  `oauth_approval::tests::a_gate_off_vault_never_approves_a_grant`,
  `::a_passphrase_approval_never_approves_a_grant`,
  `::an_os_dialog_method_issues_the_handoff`,
  `value_gate::tests::only_macos_gets_an_os_dialog_approver_for_a_grant` (Linux
  and `Other` get `UnavailableApprover`),
  `s19_oauth_approval::an_approval_post_naming_a_non_os_method_issues_nothing`
  at the wire, and
  `gate::oauth_flow::tests::the_handoff_binds_the_os_dialog_it_was_issued_for`.
  S19-I1 is covered by
  `cli_agent_install::install_without_the_grant_writes_no_token` and
  `cli_agent_upgrade::rotate_without_the_grant_writes_no_token` (exit 5, no
  registry entry, no token file), with the differential fixtures declaring the
  documented agent vault (`security.value_approval: off`).
* The real sheet (Touch ID, and the account-password fallback) is exercised
  only by an attended run in a GUI session: every automated approval here uses
  the scripted approver seam. The unattended assertion is the fail-closed one
  (exit 5, flow pending).

## Consequences

- An MCP client can obtain a grant again, and the only route is a human at
  this Mac: `symvault mcp oauth approve --flow <id>` plus the system dialog.
- A flow survives a server restart, and a failed or refused approval is
  retryable as long as the five-minute deadline holds; a tampered or changed
  flow is consumed and must be restarted from the browser.
- An agent vault (`security.value_approval: off`) no longer approves a grant
  silently: the grant always needs the OS dialog (row 18). Automating a grant
  is not possible by design; the flow waits for a person at the Mac.
- `agent install` and `agent upgrade --rotate-token` ask for the same
  `access_grant` as `agent token new` (row 19). An `--http` install asks twice
  (display token + Bearer), and an install on an attended vault that cannot
  answer the sheet exits 5 with the gate's sentence, writing no token.
- `/token` now requires `redirect_uri`, which is a wire change for a client
  that omitted it. Every in-repo sender resends it; the runbook that did not has
  been corrected (row 20). The approval tests pin both halves: the exact value
  redeems, a missing or different one is `invalid_grant`, and the code is
  consumed either way.
- The audit rows for grants are the gate's, so the trail names the operation
  and the flow subject and binds the client and scopes in the digest rather
  than in columns (row 14).
