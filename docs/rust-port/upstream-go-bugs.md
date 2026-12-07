# Upstream Go bugs found by the Rust port

Go behaviour that the port deliberately does **not** copy, or that it copies only because the contract is
byte-for-byte. Each entry is a candidate GitHub issue for the Go code base (`internal/...`); none has been filed
yet. Each says what Go does, how to reproduce it, and what it should do. Evidence for an entry is a recorded
Go oracle, never a reading of the source alone.

## 1. `Config.SaveTo` drops `paymentPolicies` (data loss, dangling reference)

- **Where:** `internal/config/config_save.go` builds a `raw := Config{...}` and copies a fixed list of fields;
  `PaymentPolicies` is not on it.
- **Repro:** a `config.yaml` with `paymentPolicies: {card: {instrument: cards/visa}}` and
  `agents: {bot: {paymentPolicy: card}}`; run any command that rewrites the config
  (`symvault agent uninstall other --yes`, `agent install`, `agent upgrade`, `doctor --fix`,
  `config validate --fix`). The saved file keeps `agents.bot.paymentPolicy: card` but has no
  `paymentPolicies` section. The next `Load` fails validation (`agent "bot": paymentPolicy "card" is not
  defined in paymentPolicies`).
- **Expected:** the section survives a rewrite, byte-identical in content, placed after `scan_patterns`
  (the struct order).
- **Rust:** keeps it (`write_payment_policies`). Declared deviation in `cli-gap-inventory.md` (CONFIG-WRITER);
  the only sections the byte differential treats as different are this one and `security`.
- **Evidence:** `testdata/port/config/rewrite.json` (`payment_policies_only`, `payment_policy_agent`; the
  recorded Go bytes have no `paymentPolicies`), live: `config_rewrite_differential.rs`.

## 2. `Config.SaveTo` drops `security`

- **Where:** same `raw` struct; `Security` is not copied.
- **Repro:** `security: {disable_env_passphrase: true}` or `{allow_env_passphrase: true}`, then any rewriting
  command. The section is gone, so the passphrase-from-environment policy silently reverts to the default.
- **Expected:** the section survives (it sits between `logging` and `vaultDir` in the struct).
- **Rust:** keeps it (`write_security`). Same declared deviation.
- **Evidence:** `rewrite.json` (`security_flags`, `security_empty`, `all_sections`).

## 3. `Config.SaveTo` drops `envAllowlist` / `envWhitelist` (not fixed in Rust)

- **Where:** `EnvAllowlist` and `EnvWhitelist` are not copied into `raw`.
- **Repro:** `envAllowlist: [A, B]`, rewrite: the key is gone.
- **Expected:** the allowlist survives a rewrite.
- **Rust:** the typed config does not model the list at all (no Rust caller consumes it), so it is dropped
  exactly like Go. This is the same class of data loss as 1 and 2 and is **not** a declared difference: the
  differential pins Go's bytes (`top_level_fields`). Fix both sides together when a Rust consumer needs it.

## 4. `Config.SaveTo` drops `vault.listing_cache_ttl`, `vault.manifest_generation` and `vault.sync`

- **Where:** the `VaultConfig` copy in `config_save.go` lists the other fields explicitly.
- **Repro:** set `vault.sync.method: icloud_drive`, rewrite: gone (recorded in `bytes.json` writer case
  `vault_all_modeled_fields`, `omitted_fields`).
- **Expected:** every field the loader reads is written back.
- **Rust:** copies Go (not emitted), by the byte contract; revisit with the Go fix.

## 5. `omitempty` on values whose zero is meaningful

- `audit.maxSizeMb: 0` is written without the key, so the next load reads the 100 MiB default instead of the
  operator's `0`. `logging.level: ''` / `format: ''` likewise reload as `warn` / `text`.
- `git.auto_push: false`, `git.auto_pull: false` and `clipboard.copyByDefault: false` are dropped, and the
  loader's default is `true`, so an unrelated rewrite turns an opt-out into an opt-in.
- **Expected:** pointer fields (or no `omitempty`) for the booleans and counts whose zero value differs from
  the default.
- **Rust:** `audit`/`logging` follow Go's bytes (the round trip is pinned in `config_rewrite_contract.rs`);
  `git` and `clipboard` booleans are the older declared Rust-safer deviation (`cli-gap-inventory.md`,
  CONFIG-LOAD-001).

## 6. `mergeAgentProfiles` never reads `pre_call_hooks` / `post_call_hooks`

- **Where:** `config_merge.go` merges every other agent field; the two hook lists are decoded but never copied
  into the merged profile, so a configured hook is silently ignored and lost on the first rewrite.
- **Repro:** `agents: {x: {pre_call_hooks: [/bin/pre]}}`; load, save: no hooks (`agent_all_fields` in
  `rewrite.json`).
- **Expected:** hooks are merged like the other lists, or the keys are rejected as unknown.
- **Rust:** does not model the hooks (matches Go's effective behaviour).

## 7. `profiles: {p: null}` panics the loader

- `mergeTopLevel` dereferences the nil `*Profile` (`config_merge.go:106`): `panic: runtime error: invalid
  memory address or nil pointer dereference`, exit 2 with a goroutine trace.
- **Expected:** a validation error (`profiles.p: profile must not be null`).
- **Rust:** returns that error (declared deviation, CONFIG-RESID).

## 8. `Config.SaveTo` drops `mcp.oauth`

- **Where:** the `raw.MCP = &MCPConfig{...}` copy in `config_save.go` lists the fields one by one and never copies
  `OAuth`.
- **Repro:** `mcp: {oauth: {access_token_ttl: 2h, refresh_token_ttl: 90m}}`, then `agent uninstall other --yes`:
  the `oauth` block is gone and the OAuth server falls back to its default token lifetimes.
- **Expected:** the block survives.
- **Rust:** keeps it (`write_mcp`), a declared difference like 1 and 2 (`declared_line_differences` of
  `rewrite.json`, case `mcp_oauth`; live: `agent_uninstall_keeps_every_mcp_field_go_keeps`).

## 9. yaml.v3 writes literal blocks that start with a line break, a space or a tab wrongly

- **Where:** `gopkg.in/yaml.v3` emitter, hit by `Config.SaveTo` for any string value.
- **Repro (a):** `scan_patterns: [{name: n, pattern: p, description: "\nlead", severity: low}]`, or
  `agents.bot.allowedPaths: ["\nlead", " sp\nx"]`, then any rewriting command. The saved file contains
  `severity: |4-` / `- |4-` with the content indented by the emitter's depth, and **neither Go nor Rust can load
  it** (`yaml: line N: did not find expected key`): the `4` indentation indicator is relative to the parent
  column while the emitter wrote the content at its own indent, and the two agree only at mapping depth 4 / 8.
  Recorded: cases `leading_break_list_item`, `leading_break_scan_pattern` (`go_saved_faithful: false`).
- **Repro (b):** `vault.path: "\nlead\nx"`: the file loads, but as `lead\nx` (the leading break is lost).
- **Repro (c):** a mapping **key** that starts with a line break: `agents: {"\na\nb": {...}, "a\nb": {...}}`,
  or a `perToolRedactFields` / `dynamicProviders` key `"\nk"`. The saved file holds `? |4-` / `a` / `b` and the
  key reloads as `a\nb`: two distinct agents collide on the next load (yaml.v3 rejects the duplicate or the
  later one wins, so one profile silently replaces the other). Recorded: case `leading_break_map_key`
  (`go_saved_faithful: false`; the generator now also compares map keys when it decides whether Go's bytes are
  faithful). A key with a leading space and a line break keeps its `? |4-` form on both sides because the
  indicator matches at that depth (case `leading_space_map_key`).
- **Repro (d):** a multi-line string whose first character is a **TAB** (`"\ta\nb"` as a list item, a value or a
  mapping key). yaml.v3 writes a literal block (`|-` / `? |-`) whose first content character is the tab, and
  neither Go nor Rust can load the saved file (`yaml: line N: found a tab character where an indentation space
  is expected`). Recorded: cases `leading_tab_list_item`, `leading_tab_map_value`, `leading_tab_map_key`
  (`go_saved_faithful: false`). Swept alongside it (probed against yaml.v3 at mapping depths 0-5 as value, list
  item and key): a leading CR, form feed, vertical tab, NBSP, NEL, BOM, NUL, BEL, DEL, ESC, ZWSP, EM SPACE or
  ideographic space is already written double-quoted by yaml.v3 and round-trips; only a leading LF, U+2028,
  U+2029, space (in a sequence item) and TAB break, so TAB is the only addition to the guard.
- **Expected:** a double-quoted scalar for these strings (or a correct indicator).
- **Rust:** writes them double-quoted (`yaml::string_value` for values and list items, `yaml::mapping_key` for the
  `? key` form; the guard is a leading line break, a leading tab, or a leading space off the indicator's
  depth), so the file always loads and reloads equal; every other string, multi-line included, is
  byte-identical to Go.

## 10. `Config.SaveTo` also drops `mcp.perplexity`, `mcp.approval_required`, `git.author`, `git.email`, `clipboard.printByDefault`

- Same `raw` copy. `mcp.perplexity.api_key` and `base_url` are lost on every rewrite, so a configured Perplexity
  client stops working silently after `agent install`. Recorded in `dropped_by_save_to` of `rewrite.json` (case
  `all_fields_non_zero`).
- **Rust (Rust-safer deviation, declared):** keeps all of them. `mcp.perplexity` (`api_key`, `base_url`,
  `rate_limit_per_min`, `allow_private`; Rust's Perplexity runtime reads `config.yaml` itself, so a rewrite used
  to switch a configured client off), `mcp.approval_required`, `git.author`, `git.email` and
  `clipboard.printByDefault` are modelled, written back in Go's field order and listed as `rust_adds`
  `declared_line_differences` of `rewrite.json` (cases `mcp_dropped_by_go`, `all_fields_non_zero`,
  `git_identity`, `clipboard_print_by_default`). `clipboard.printByDefault` is still folded into
  `copyByDefault` (so the effective value is the same) and written back next to it; `perplexity.allow_private`
  is carried through but, as in Go's loader, nothing reads it.
- **Unknown keys are dropped (same as Go):** only the four `mcp.perplexity` fields above are modelled, so an
  unknown nested key under `mcp.perplexity` (a typo or a future field) does not survive a rewrite. This is the
  codebase-wide unknown-key policy: Go's `Config` has no catch-all either, and the same holds for every other
  section.

## 11. `Config.SaveTo` widens a tiered profile's permissions

- **Where:** `Config.SaveTo` (`omitempty` on `AgentProfile.AllowedExecutables`, `ApprovalMode`) together with the
  loader (`mergeAgentProfile`: `ApplyTierPreset` runs for every `tier:` key and fills what the profile does not
  write).
- **Repro:** `agents.bot: {tier: standard, allowedExecutables: [], approvalMode: null}` (an operator who took
  the executables away), then any rewriting command (`agent uninstall other --yes`). Go writes `bot` without
  `allowedExecutables` and without `approvalMode`; the next load re-applies the `standard` preset and `bot`
  gains `curl, git, terraform, npm, node, python, python3, docker, kubectl` and the preset's `prompt` mode. A
  profile that was locked down by an explicit empty list is quietly opened by an unrelated command.
  Recorded: cases `tier_explicit_empty_read_only`, `tier_explicit_empty_standard`, `tier_explicit_empty_admin`
  (every preset-backed field written as false / empty / null).
- **Expected:** a rewrite never changes the effective profile; an explicit empty list stays `[]`.
- **Rust (Rust-safer deviation, declared):** `write_agent` keeps `allowedExecutables: []` when the profile's
  tier preset carries a non-empty list and `approvalMode: null` when the preset carries a mode and the profile
  replaced it with null. The other preset-backed fields (`canWrite`, `canRunCommands`, `canManageConfig`,
  `canUseClipboard`, `canUseAutotype`, `canReadValues`, `exposeValueTools`, `autoUnseal`, `requireApproval`)
  were already written for every tiered profile, false included. Both are `rust_adds`
  `declared_line_differences` of `rewrite.json` for the three `tier_explicit_empty_*` cases. Pinned by
  `a_rewrite_never_changes_the_effective_profile` (`config_rewrite_contract.rs`: every tier x every
  preset-backed field x true/false/null/empty, whole `AgentProfile` equal after a rewrite) and
  `agent_profile_show_is_unchanged_by_a_rewrite_for_every_tier` (`config_rewrite_differential.rs`:
  `agent profile show bot --output json` identical before and after `agent uninstall other --yes`), each with a
  negative control.
- **Builtin agents without a tier (narrowing, same as Go):** a builtin agent (e.g. `claude-code`) that has no
  `tier:` and an explicit `approvalMode: null` is rewritten to the builtin deny default (`approvalMode: deny`),
  because there is no preset whose mode a null could keep. That narrows the profile (deny is the strictest mode)
  rather than widening it, and Go writes the same bytes, so it is not a declared difference.
- **Related, not a widening:** Go writes no `canWrite` for a custom profile that never set it; Rust always writes
  `canWrite` (a missing one is `false` either way). Declared as `rust_adds` for case `custom_without_can_write`.

## 12. `allowed_tools` in a policy condition matches every tool

- **Where:** `policy.ContextProvider.BuildContext` (`internal/policy/context.go`) never sets
  `EvalContext.ToolName`; `matchAllowedTool` (`internal/policy/engine.go`) returns `true` for an empty
  tool name. Both production call sites (`authorizerImpl.checkPolicy`, `Server.checkPolicy`) use
  `BuildContext`.
- **Repro:** a rule `{action: deny, conditions: {allowed_tools: [delete_entry]}}` denies `get_entry`
  as well; `{action: allow, conditions: {allowed_tools: [get_entry]}}` allows `delete_entry`. The
  condition is a no-op, so an operator who scopes a rule to a tool gets a rule for all tools.
- **Expected (arguably):** the rule applies only to the named tools.
- **Rust (mirrors Go, security-driven):** `symvault_mcp::policy_context::build_context` also leaves
  `tool_name` empty, so a deny/prompt/require_biometry rule scoped by `allowed_tools` keeps applying
  to every tool. Passing the real tool name would make Rust *more permissive* than Go for those rules
  (the rule would stop applying to other tools), so the port deliberately does not. Fixing this belongs
  upstream in Go (set `ToolName` in the call sites); once Go changes, regenerate
  `testdata/port/mcp/policy-build-context.json` and pass the name through the helper. Pinned by
  `policy_build_context_contract.rs` (Go-recorded `eval_cases`) and `policy_context_authorize.rs`.

## 13. The sharing tools are unusable in production Go and `approve_share` panics on short ids

Found while recording the MCP-003 sharing corpus (`testdata/port/mcp/tools-sharing.json`, generator
`internal/mcp/server/mcp_sharing_fixture_generator_test.go`, `make mcp-sharing-fixtures-check`). Four Go
defects and one Rust fix that came out of the same recording.

- **13a. The share store is never attached.** `Server.shareStore` is declared in `server.go` and read by
  `checkShareAccess` (which guards `nil`), but no production constructor assigns it. `request_share`,
  `approve_share`, `revoke_share` and `list_shares` therefore dereference a nil `*ShareStore` and the Go
  dispatcher panics (`runtime error: invalid memory address or nil pointer dereference`; `authz-matrix.json` already pins
  this for `list_shares`). The corpus records the four panics as `go_defect` cases and records the intended
  behaviour with a store attached the way the in-package handler tests do. **Rust:** always has a store, so
  the tools work; the replay asserts only that the recorded Go panic is unchanged.
- **13b. `approve_share` panics for a grant id shorter than 8 bytes.** `grant.ID[:8]` in the prompt text has no
  length guard (`runtime error: slice bounds out of range [:8] with length 7`; recorded case
  `go_defect_approve_short_grant_id_panics`). Ids from `request_share` are 32 hex characters or `nonce:mac`, so
  only a hand-edited `mcp-shares.json` reaches it, but the panic escapes the dispatcher. **Rust:** shows the
  whole short id and answers normally.
- **13c. The same slice cuts a multi-byte id by bytes.** `ünï-grant-1` becomes `ünï-gr` (8 bytes). A cut in the
  middle of a rune puts an invalid UTF-8 byte into the terminal prompt. **Rust (fixed here):** it took 8
  *characters*; it now takes the first 8 *bytes* like Go (`ünï-gr`), matching the recorded prompt. Where the cut
  falls inside a rune Rust renders U+FFFD (a `String` cannot hold the invalid byte), so the `Details:` row of
  that prompt is a few bytes shorter than Go's before truncation; no recorded case sits on that boundary,
  so this stays an accepted difference.
- **13d. `list_shares` order is unspecified.** `ListForAgent` ranges a `map`, and `Save` writes the map in
  iteration order, so both the tool result and `mcp-shares.json` are shuffled between runs. The corpus sorts
  by id (keeping each element's exact bytes); **Rust** sorts by id, a valid refinement.
- **Rust fix in the same recording: the allowed-path boundary.** Go's `normalizeScopePath` is
  `path.Clean(strings.TrimSpace(filepath.ToSlash(p)))`. Rust's allowed-path check stripped a leading `/`,
  treated `\` as a separator and let `..` climb above a relative path, so `/prod/a`, `prod\a` and
  `../prod/a` were inside an allowed `prod` in Rust but outside in Go (recorded: `request_share` for
  `/prod/a` -> `access denied: path "/prod/a" outside allowed scope`). `go_scope_path` now follows
  `path.Clean` for `scope_allows` (every tool, since Go's `checkScope` is shared); `\` is a separator only on
  Windows like `filepath.ToSlash`. Store-relative entry paths keep `normalize_scope_path`.

## 14. An allowed path that cleans to nothing admits every absolute path

Go's `pathAllowed` compares `path.Clean` forms with `strings.HasPrefix(path, allowed+"/")`.
An agent `allowed_paths` entry of `""`, `"."` or `"a/.."` cleans to the empty string, so
`"/"` becomes the prefix and every absolute request path (`/secret`) is admitted.

Rust (`symvault_mcp::call::scope_allows`) admits a path only when both Go's `path.Clean`
boundary and the earlier Rust boundary (`normalize_scope_path`) admit it, and grants nothing
for an allowed path that cleans to empty. Go also admits `../prod` under an allowed `..` and
backslash forms the earlier Rust boundary denied (86 of 59,467 reviewed pairs); Rust keeps them denied. This is a
deliberate, stricter deviation (Rust must never be more permissive than Go or than its
own earlier behaviour); regression tests: `call::scope_tests`. Upstream fix: reject such
entries at profile load.

## 15. An environment mapping without `.field` injects Go's `map[...]` rendering

- **Where:** Go's `secrets` env resolver and the MCP `run_command` env map resolve a bare entry
  reference by formatting the whole field map, so `NAME=<entry>` yields `map[password:<value>]` as
  the variable value. The documented spelling is `NAME=path.field`.
- **Repro:** a one-field entry `notary/api-key`; `symvault run --env K=notary/api-key -- sh -c
  'printf %s "$K"'` prints `map[password:...]`. Seen in a TestFlight upload where all three App
  Store Connect variables carried the map text and `xcodebuild` failed with an ASN.1 error.
- **Expected:** never put a rendering of the entry into a variable. One field resolves to its
  value; several are an error that names the fields.
- **Rust:** the entry's only field is injected; a multi-field entry is refused before the child
  starts (`secret ref "<entry>" names no field; the entry has fields: <names> (use
  <entry>.<field>)`). Shared by `symvault run --env`, `--env-file` and the MCP `run_command` env
  map (`symvault_mcp::sole_entry_field`). Declared deviation in `cli-gap-inventory.md`.
- **Evidence:** `run_env_field.rs`, `run_commands::tests`, `symvault-mcp` `store_adapter::tests`.

## 16. `generate --store <path>.<field>` creates an entry with a dot in its name

- **Where:** Go's `generate --store` writes the given string as the entry path, while `set` and
  `run --env` read the same spelling as `<entry>.<field>`.
- **Repro:** `symvault generate --length 24 --store premium/fewo-owner.password --quiet`, then
  `symvault set premium/fewo-owner.username --value info@example.org`: `list` shows
  `premium/fewo-owner` and `premium/fewo-owner.password`, and `run --env P=premium/fewo-owner.password`
  returns the 38-character map rendering instead of the 24-character password.
- **Expected:** one notation everywhere; the field lands on `<entry>` and the value keeps `--length`.
- **Rust:** parses the store path with the same splitter as `set` (`entry_path_and_field`), so no
  entry whose name carries the field suffix is created. Declared deviation in
  `cli-gap-inventory.md`; existing dotted entries are out of scope.
- **Evidence:** `generate_store_field.rs`.

## 17. `run` buffers child output and loses it on a signal

- **Where:** Go's `secrets.RunCommand` assigns both child streams to unbounded buffers and truncates
  after `cmd.Run()` returns, so a long-running service shows no log; stderr appears after stdout; a
  SIGTERM to the CLI kills it and the buffered output is gone, while the child keeps running.
- **Repro:** `symvault run -- sh -c 'echo a; sleep 6; echo b' > out & sleep 3; wc -l out` reports 0
  lines; `symvault run -- sh -c 'echo a; sleep 6' > out & sleep 2; kill $!; cat out` is empty.
- **Expected:** forward each line while the child runs, keep stdout and stderr separate, and deliver
  SIGINT/SIGTERM to the child before exiting.
- **Rust:** `run` writes each masked line through `run_commands::StdioSink` as it arrives (with #634's
  100 KiB bound applied per line) and `child_group::forward_registered` signals the unbounded child's
  pid with every fatal signal the CLI receives (SIGINT, SIGTERM, SIGHUP, SIGQUIT). Declared deviation
  in `cli-gap-inventory.md`.
- **Evidence:** `run_streaming.rs`; `run_commands::tests`; the native signal contract
  (`signal_process_contract.py`, `expected_rust`: the line written before the signal is on stdout and
  the child does not survive).

## 18. `unlock` installs a 15-minute idle TTL while the product promises no idle lock

- **Where:** Go's `UnlockVaultForSession` stores `config.sessionTimeout` (default
  15m) as the cache TTL and `sessionMaxLifetime` (default 8h) as the absolute
  limit; `symvault unlock` prints `Vault unlocked (session TTL: 15m0s)` and an
  unused session disappears after fifteen idle minutes, while `doctor` reports
  `idle_lock: none (session maximum 8 h)`. Maintainer decision D8 (2026-11-30)
  fixes one policy: eight hours from the start, no idle lock, no idle extension.
- **Repro:** `symvault unlock`, wait 16 minutes, `symvault unlock --check`:
  `no active session` (exit 4) even though nothing ended the session.
- **Expected:** the session answers for the whole eight-hour maximum regardless
  of use, `unlock` and `doctor` state the same policy, and `--ttl` is reported
  as inapplicable instead of silently installing a shorter idle window.
- **Rust:** stores the maximum for both windows (`session_lifetime()`), prints
  `Vault unlocked (session TTL: 8h0m0s, idle lock: none)`, and accepts `--ttl`
  with one note that it is ignored. `config.sessionTimeout` and
  `sessionMaxLifetime` stay parsed for config/byte compatibility but no longer
  drive the session. Declared deviation in `cli-gap-inventory.md` (D8-SESSION).
- **Evidence:** `cli_unlock_ttl.rs` (33 Go-recorded cases; the recording is not
  edited — `projected_d8` asserts the recorded Go TTLs and replaces only the
  session fields); `session_policy_d8_tests` (injected clock: live after 16 idle
  minutes, gone one second past 8 h).
