# ADR 0039: V1 slice S4 — value gate, tri-state config, gate doctor rows and `auth_change`

Status: **Accepted** 2026-11-23 (V1 slice S4 of design r9, `design.md` §5.1–§5.5,
§5.11, §6.6 and §10.1 row S4, plus the S4-owned rows of
`design-addendum-r9.1.md` and the carry-forwards of `review-s1fix-s3.md` §M1/M3
and `review-s1-s2.md` §M4). This ADR records the divergence rows for the gate
surface that ADR-A (design §8.3) will collect; it changes no other product
decision and no contract row status.

## Context

Slice S4 lands the value gate itself (`ValueGate::require`, the only producer of
`ApprovedCall`), the tri-state `security.value_approval` config, the `status` and
`doctor` gate lines, the fail-closed audit sink, the approver seam with the
release `compile_error!`, and the `auth_change` fail-closed path. Three of those
change behaviour the Go oracle recorded, and one is a new judgement call about
how a non-Go config key is read.

The frozen recordings were **not** re-sealed or regenerated: the Go bytes stay
pinned, and the tests that compare against them project the Rust side and fail
when the projection stops changing anything (the pattern ADR 0038 introduced for
S1).

## Decision

| # | Row | Go behaviour | Rust behaviour | Why safe | Evidence |
|---|---|---|---|---|---|
| 1 | `doctor` exit status (addendum r9.1 A9) | exit 0 with any number of `✗` rows; `--strict` alone raises 8 (fail) / 7 (warn) | exit 1 when any row is `FAIL`, 0 when every row is `OK` or `WARN`; `--strict` keeps 8/7 | an exit 0 next to a `FAIL` row is a false success, and H1 step 7 greps the `keychain_hardening: ok` row while treating the process status as authoritative | `crates/symvault-cli/src/main.rs` (`run_doctor`), `crates/symvault-cli/tests/doctor_gate.rs` (T-S4a), `crates/symvault-cli/tests/doctor_differential.rs` (`expect_rust_exit`) |
| 2 | `doctor` gate rows | no gate concept; `security.env_passphrase` always reported `not set` (the value was never inspected) | three rows added (`security.value_approval`, `security.value_gate`, `security.approval`) and `security.env_passphrase` becomes a real presence probe rendering `passphrase_env: present (FAIL)` / `absent` | the gate is only protective when no process holds the passphrase (§3.0 P-A), so the row must be honest; the new rows are the only way `off`, `off (unauthenticated)` and the weaker fallback are visible (§4.3, D2) | `crates/symvault-cli/src/value_gate.rs`, `crates/symvault-core/src/gate/status.rs`, `tests/doctor_gate.rs`, `doctor_differential.rs` (`compare_gate_rows` liveness control) |
| 3 | MCP `set_auth_method` (C-1, C-2) | `touchid` sets the auth method when a biometric store is available; `passphrase` proceeds unchallenged when no challenger exists | `touchid` is refused over MCP; every `auth_change` needs an approval (`ValueGate::require(auth_change, …)`) and this process installs no approver until S7, so the call fails closed with no Keychain and no `config.yaml` write | an agent must not be able to redirect the vault's unlock authentication, and a config write is a state change the design gates; "no approver" is the safe default, not a bypass | `crates/symvault-mcp/src/store_adapter.rs` (`set_auth_method`, `ConfigFileSource`), `crates/symvault-mcp/tests/authguard_set_auth_method.rs`, `crates/symvault-cli/tests/mcp_set_auth_method_differential.rs` (`compare_gated`) |
| 4 | Config: `security.value_approval` / `security.approval_fallback` | the keys do not exist; an unknown key is ignored by Go's non-strict decode | both are read as `Option`s (`required \| off`, `device_password \| none \| passphrase_tty`), an absent key is never written back, an unrecognised value is ignored with one warning, and the keys are read outside the Go typed-decode model | the Go decode model (`config_typed`) reproduces `config set`'s `yaml: unmarshal errors` byte for byte; teaching it two fields would change those errors for a key Go never had. Reading the keys from the same document keeps the Go model intact and the gate state observable | `crates/symvault-core/src/config.rs` (`SecurityConfig`, `parse_gate_keys`, `write_security`), `config::tests` roundtrip cases |

## Consequences

- `status` and `doctor` can now say `off (unauthenticated)`: before slice HK4
  seals the gate state with a gate MAC (§4.3), an explicit `off` is honoured but
  reported as unauthenticated, and a *failed* seal resolves back to `required`.
  HK4 supplies `SealCheck::Verified` / `SealCheck::Failed` to
  `EffectiveGate::resolve`; the resolver's behaviour for both is already fixed
  and tested.
- `doctor` now exits non-zero on a `FAIL` row without `--strict`. Scripts that
  relied on exit 0 while reporting failures (H1 step 7 among them) get the
  fail-closed signal instead.
- Over MCP, `set_auth_method` no longer changes anything until slice S7 installs
  the single-owner approval path. The tool stays registered (removing it would
  change the tool registry and its `TOOLHASH-001` token); it refuses with a
  stable sentence naming the local-terminal route.
- The audit action for both new refusals is `auth_config_denied` (already in
  `docs/audit-schema.md`), with the reason code in `reason`. §6.5's eventual
  `auth_method.denied` spelling is S11b's schema work.
- The limiter file `<vault>/.runtime-access.json` (0600, `try_lock`) is created by
  the first gated operation, never by `doctor` or `status`.
