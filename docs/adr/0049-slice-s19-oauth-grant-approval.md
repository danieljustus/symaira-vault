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
| 2 | Code issuance (§5.12.2, r9 M1) | `issue_code(state, client_id, redirect, state, challenge, now)` reachable from a test variant | private `fn issue_code(state, &GrantApproved, now)`; `GrantApproved` has private fields and one constructor, `from_handoff`, which needs a `VerifiedGrantHandoff` **and** the record it was computed from (flow id and manifest digest must match) | the server cannot issue from a caller-supplied challenge, client or redirect: everything the code is bound to comes from the re-read record, and the only capability that opens the function is the MAC-verified handoff | `crates/symvault-mcp/src/oauth.rs` (`GrantApproved`, `issue_code`), `compile_fail` doctest on the public `oauth_pending` module (the collected negative case) |
| 3 | Persisted flow (§5.12.3, I4) | an in-memory `HashMap<flow_id, BrowserRequest>` per process | `<vault>/.oauth-pending/<flow_id>.json`, directory `0700`, file `0600`, atomic write, `OAuthPendingRecord` schema 2 with `request_mac = HMAC-SHA-256(K_gate, "oauth-pending-v1" ‖ envelope)`; reads are `O_NOFOLLOW` on a regular file owned by the effective user, bounded size, then schema/MAC/expiry | the file is the authority, so a restart before approval loses nothing; a same-user edit of client, redirect, scopes, agent, `state`, challenge, flow id or expiry breaks the MAC; approval state never lives in the file, so there is no `approved_*` key to forge | `crates/symvault-mcp/src/oauth_pending.rs`, `crates/symvault-core/src/gate/oauth_flow.rs` |
| 4 | Consent page and poll (§5.12.3) | page with a deny form; no poll | the page names client, agent, redirect **host**, `flow_id` and the exact approval command, keeps the deny form and polls `GET /mcp/oauth/authorize/poll?flow_id=…` every 2 s (`Cache-Control: no-store`): `202` pending, one `302` with the code when approved, `400 invalid_request` for unknown/consumed, `302 access_denied` for expired | the page cannot approve and cannot show a path, query or fragment of the redirect; the poll is the single issuance point, and it consumes the record before issuing so two polls cannot both succeed | `crates/symvault-mcp/src/oauth.rs` (`consent_page`, `poll`) |
| 5 | Approval handoff (§5.12.3 step 5) | none | `POST /mcp/oauth/approval {flow_id, manifest_sha256, mac}`; JSON only, deny-unknown-keys, `mac = HMAC-SHA-256(K_gate, "oauth-approval-v1" ‖ flow_id ‖ manifest_sha256)`; the flow file is re-read and re-verified (the server may have restarted) and the resulting approval is an **in-memory** single-use entry with a 60-s TTL | the MAC proves the caller could read `K_gate`, which only a signed symvault process can; the prompt itself is enforced by `GrantApproved` inside the only binary family that can compute the MAC (the same trust base as §4.3) | `crates/symvault-mcp/src/oauth.rs` (`approval`), `crates/symvault-cli/src/oauth_approval.rs` |
| 6 | The approval command (§5.12.3 steps 1–6) | none | `symvault mcp oauth approve --flow <id> [--json]`: exclusive `flock` on the record, untrusted re-read, independent revalidation (client, exact registered redirect, scope), `ValueGate::require(oauth_grant, …)`, post-grant byte re-check (`commit_check`), then the handoff | it is a separate process from the server by construction, so the "separate process" case is the normal case; everything before the prompt is untrusted-input handling, and everything after it is bound to the bytes the sheet described | `crates/symvault-cli/src/oauth_approval.rs` |
| 7 | `K_gate` source (§4.3) | no code read a gate key (`SealCheck::Unavailable`) | `symvault:<canonical-vault-path>|gate-key`, 32 random bytes created on first use through the runtime keyring; both the serving CLI and the approval command derive the same item name | §4.3 names `gate-key` as the MAC key; the path is canonicalised so a relative or symlinked invocation resolves the same item; in a test/CI process the runtime keyring is the in-memory one, so nothing reaches the login keychain | `crates/symvault-core/src/session.rs` (`gate_key_item`, `load_or_create_gate_key`), `crates/symvault-cli/src/oauth_approval.rs`, `crates/symvault-cli/src/mcp_commands.rs` |
| 8 | `/token` redemption (§5.12.3 step 6, I4 row 10) | `grant_type=authorization_code` checked the code, expiry and PKCE only | `PendingCode` gains `redirect_uri`; the request must name exactly that `redirect_uri` or it is `invalid_grant` | redemption is bound to the approved redirect as well as the persisted challenge, so a code leaked to another loopback listener cannot be redeemed there | `crates/symvault-mcp/src/oauth.rs` (`token`) |
| 9 | TTY consent (§5.12.4, I6) | `read_tty_approval` mapped `y`/`yes` to `Approved` | the TTY prompt only announces the browser flow; every answer, `y` included, yields `Pending`, and a failed or timed-out read yields `Denied` | a keystroke is not an approval: the sheet must be the OS dialog, and the type closure of row 1 makes the old answer inexpressible | `crates/symvault-cli/src/mcp_commands.rs`, `crates/symvault-cli/tests/s19_oauth_approval.rs` (`a_tty_yes_persists_a_flow_but_authorizes_nothing`) |
| 10 | Browser passphrase and `verify_passphrase` (§5.12.4) | the form field and the hook were removed in S6; ADR 0042 row 10 recorded it | unchanged: no passphrase field, no verifier parameter on the server entry points | a passphrase typed into a page the server renders is not the OS dialog; keeping it out keeps one approval mechanism | `crates/symvault-mcp/src/oauth.rs` (`confirm` → `403`) |
| 11 | Nine issuing paths (§5.12.1) | enumerated in the design against the Go line numbers | each is gated or is not a grant, in the Rust tree: (1) consent `Denied` → no code; (2) the old `Approved` arm → deleted; (3) `Pending` → persists a flow, no code; (4) `/confirm` `approve` → `403`, no code; (5) `/token` `authorization_code` → only codes `issue_code` made, plus the exact `redirect_uri`; (6) `/token` `refresh_token` → continues an approved grant, cannot widen scopes or tools, no prompt; (7) `/oauth/register` → a registration, no grant; (8–9) `/enroll` pairing codes and `agent token` new/rotate/install/upgrade → `access_grant`, unchanged | the enumeration is the design's own; the closure is that only (5) can mint a token and only rows 5–6 above can create its input | `crates/symvault-mcp/src/oauth.rs`, `crates/symvault-mcp/src/enroll.rs`, `crates/symvault-cli/src/agent_token_commands.rs` |
| 12 | Deny, expiry, replay (§5.12.3) | deny removed an in-memory entry | the deny route verifies the file's MAC, unlinks it and answers the redirect with `access_denied`; a flow past `expires_at` is swept and answered `access_denied` on its next poll; an unknown, consumed or already-issued id is `invalid_request` on the poll and on the confirm route | every route that could answer with a redirect authenticates the bytes first, so an edited file can never choose the target; the approval entry and the record are both removed at issuance, so one flow yields one code | `crates/symvault-mcp/src/oauth.rs` (`confirm`, `poll`), `crates/symvault-mcp/src/oauth_pending.rs` (`sweep_expired`) |
| 13 | Concurrency bound (§5.12.3) | `MAX_BROWSER_CONSENTS` on the in-memory map | the same cap on live records in `.oauth-pending`, swept on every authorize and poll; a full table answers `503 server_error` | the bound still exists where the flows now live, and an expired flow frees its slot exactly at its expiry | `crates/symvault-mcp/src/oauth.rs` (`start_browser_consent`), `crates/symvault-mcp/src/oauth_pending.rs` (`live_count`) |
| 14 | Audit (§5.12.3) | none for grants | the gate's own fail-closed rows: `approval.oauth_grant.requested`, `.granted`, `.denied`, carrying the flow subject label, the `req_id` and the manifest digest — never a token, a challenge or a client secret | the design's prose names `oauth.grant.*` and asks for `client_id`/`scopes` on the row; the vault audit schema has no such columns, so the client, agent, scopes and challenge are bound **inside** the manifest digest the row carries, and the row stays value-free. Recorded as a deliberate deviation | `crates/symvault-cli/src/value_gate.rs` (`AuditSink`), `crates/symvault-cli/src/oauth_approval/tests.rs` (`the_audit_rows_name_the_oauth_grant_operation`) |
| 15 | Approval availability (T-O4) | n/a | a process that cannot present a prompt exits `5` `approval_unavailable` and leaves the flow pending for later approval | an unavailable prompt is not a refusal: the person can run the command in a GUI terminal later, which is why the flow is not consumed | `crates/symvault-cli/src/oauth_approval.rs`, `crates/symvault-cli/tests/s19_oauth_approval.rs` |
| 16 | Test key seam (implementation note) | an integration test cannot share an in-memory keyring between two processes | `SYMVAULT_TEST_GATE_KEY` (64 hex chars) overrides `K_gate`, and only while `SYMVAULT_TEST_KEYRING=memory` is set | both variables are test-harness switches; the second already replaces the OS keyring with the in-memory one, so no production path can reach the override | `crates/symvault-core/src/session.rs` (`test_gate_key_override`), `crates/symvault-cli/tests/s19_oauth_approval.rs` |
| 17 | Restore and backup exclusions | S17 already refuses `.oauth-pending/` in restore and excludes it from backups | unchanged; the new writes stay inside the directory S17 already excludes | the flows carry a `state`, a challenge and a client id; they must not travel in a backup or a restore | `crates/symvault-cli/tests/s17_restore_allowlist.rs` |

### Coverage and its limits

* T-O1–T-O13 are covered as follows. Server side in
  `crates/symvault-mcp/src/oauth.rs` (`tests`): T-O1 (one code per approved
  flow, none on refresh), T-O2 (deny/expiry leaves no token), T-O5 (replay,
  expiry, single use), T-O6 (a registration alone yields nothing), T-O10 and
  T-O12 (tampered and changed records are consumed and issue nothing), T-O13
  (the persisted challenge and the exact `redirect_uri`). Approval side in
  `crates/symvault-cli/src/oauth_approval/tests.rs`: T-O1 (one prompt), T-O2/
  T-O4 (refusal and unavailability keep the flow), T-O3/T-O12 (edit during the
  prompt ⇒ `oauth_flow_changed`, consumed), T-O8 (refresh cannot widen: the
  token registry path is unchanged and the S6/S8 tests pin it), T-O10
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
- `/token` now requires `redirect_uri`, which is a wire change for a client
  that omitted it. The approval tests pin both halves: the exact value
  redeems, a missing or different one is `invalid_grant`, and the code is
  consumed either way.
- The audit rows for grants are the gate's, so the trail names the operation
  and the flow subject and binds the client and scopes in the digest rather
  than in columns (row 14).
