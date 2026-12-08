# Dependency Evaluation: a maintained YAML parser for `symvault-core`

**Work Item:** #1693
**Date:** 2026-12-07
**Evaluator:** autonomous package worker (wave 2)
**Scope:** `serde_yaml_ng 0.10.0` → `unsafe-libyaml 0.2.11` (`RUSTSEC-2024-0449`,
unmaintained) in `symvault-core` and the four crates that parse `config.yaml`
with it (`symvault-cli`, `symvault-mcp`, `symvault-store`, `symvault-sync`)

---

## Executive Summary

**Recommendation: NO SWAP. Keep `serde_yaml_ng 0.10.0` and record the advisory
with a reason and a review date (`2027-03-07`).**

Four candidate stacks were measured against the frozen Go corpus. Three fail
the parity contract outright: `saphyr` and `yaml-rust2`/`serde_yaml2` resolve
YAML 1.2 scalars where the pinned Go binary resolves YAML 1.1 forms, drop or
mangle application tags, and cannot word scanner errors as
`yaml: line N: <problem>`; `serde_yaml_bw` resolves merge keys inside the parser
and its error type does not render through the yaml.v3 wording at all.

The one candidate that *does* reproduce the current parser exactly
(`serde_norway 0.9.42`) is not a maintained successor in any sense that matters
here. It is the same `serde_yaml 0.9.34` lineage, carrying the same c2rust
translation of libyaml under a different crate name (`unsafe-libyaml-norway`,
248 `unsafe` occurrences in both ports, byte-for-byte the same generated code).
That swap would move the advisory identifier off the crate list without
changing a line of the parser that the advisory is about, while touching five
manifests, 40 files and 118 references, and re-opening every ADR row that is
written against this crate's tag/alias reading and `Debug` shape.

`basic-toml` (`RUSTSEC-2026-0374`) is upstream and stays: `i18n-config 0.4.8`,
the newest release, still declares `basic-toml ^0.1`, so even the current
`i18n-embed-fl 0.10.1` in the lock cannot drop it.

---

## The contract being protected

The YAML parser is not free to choose its own scalar model. `symvault-core`
ports the Go CLI byte for byte, and the YAML dialect is part of that port:

- `testdata/port/cli/config-yaml-syntax.json` freezes 276 matching cases and
  1062 replayed comparisons of `config validate`, `config get`, `config set`,
  `agent list`, `auth status` and five `doctor` checks against the pinned Go
  oracle (`0cc780626d3275afad14eb64c44abf8adb23d2ce`), plus 34 recorded open
  divergences. Consumed by `crates/symvault-cli/tests/config_yaml_syntax.rs`
  and `scripts/rust-port/check_yaml_syntax_cli.sh`
  (`make yaml-syntax-cli-differential`).
- `make config-cli-differential` replays the committed Go transcripts
  (`scripts/rust-port/check_config_cli.sh`), and
  `make config-rewrite-differential` replays the Go writer bytes
  (`scripts/rust-port/check_config_rewrite.sh`).
- `crates/symvault-core/src/go_yaml.rs` converts `serde_yaml_ng::Error`'s
  **`Debug` rendering** into yaml.v3's wording. It is pinned to `=0.10.0` and a
  unit test fails loudly if that shape changes.
- Scalar resolution is the Go one, not YAML 1.2's: `0100` and `1_000` reach the
  typed decoder as text and are read by Go's `strconv` rules (`0100` = 64,
  `1_000` = 1000), an application tag survives as `Value::Tagged`, and a
  `!!`-tagged node is resolved. ADR 0034, ADR 0039 and ADR 0047 record
  individual decisions that depend on those exact readings.

Any candidate therefore has to reproduce the *parse tree* of the current
parser, and the *wording and marks* of its libyaml failures, on the frozen
corpus. Nothing in that corpus may be regenerated or relaxed to fit a
candidate.

---

## Candidates

| Crate | Version | Released | License | Parser core | YAML model |
|-------|---------|----------|---------|--------------|------------|
| `serde_yaml_ng` (current) | 0.10.0 | 2024-05-26 | MIT OR Apache-2.0 | `unsafe-libyaml` 0.2.11, c2rust libyaml (248 `unsafe`) | libyaml scanner, Go-compatible 1.1 forms kept as text |
| `serde_norway` | 0.9.42 | 2024-12-21 | MIT OR Apache-2.0 | `unsafe-libyaml-norway` 0.2.15, same c2rust libyaml (248 `unsafe`) | identical lineage (`serde_yaml 0.9.34`) |
| `saphyr` | 0.4.1 | 2026-11-25 | MIT OR Apache-2.0 | pure Rust (`saphyr-parser` 0.4.1, 0 `unsafe`) | YAML 1.2 core schema |
| `yaml-rust2` (via `serde_yaml2`) | 0.13.2 (`serde_yaml2` 0.1.3) | 2026-11-21 | MIT OR Apache-2.0 | pure Rust (0 `unsafe`) | YAML 1.2 |
| `serde_yaml_bw` | 2.5.12 | active (2026) | MIT OR Apache-2.0 | `libyaml-rs` 0.3.0, c2rust libyaml (242 `unsafe`) | fork with built-in merge-key resolution, own `Value` type |

All licenses are Apache-2.0 compatible, so licensing is not a differentiator.

`serde_yaml_bw` is the only actively developed libyaml-lineage fork, and it is
not a drop-in: it does not depend on `unsafe-libyaml` but on `libyaml-rs 0.3.0`
(itself "libyaml transpiled to rust by c2rust", 242 `unsafe` occurrences), and
its `Value` is a different enum (`Null(Option<String>)`, `Bool(bool,
Option<String>)`, `Number(Number, Option<String>)`, `String(String,
Option<String>)`, `Alias(String)`, `Tagged`), so every one of the 118 call-site
references and the ADR-keyed `Value::Tagged`/alias handling would have to be
rewritten, not renamed.

---

## Measured parity

Method: a throwaway probe outside the repository depends on all candidates at
once and replays the frozen corpus (310 inputs: 276 matching cases + 34 open
divergences):

1. **Tree equality.** Parse each `config_hex` document with `serde_yaml_ng` and
   with the candidate, canonicalise both to `null`/`bool`/`int`/`float`/`str`/
   `seq`/`map`/`tag` and compare. This is what the typed decoder and the value
   classifier actually see.
2. **Error text.** Rebuild the `yaml: ...` line with the renderer copied from
   `go_yaml.rs` and compare candidate against candidate, and against the
   recorded Go line where the probe's simplified renderer can reach it (the
   real renderer adds first-document truncation, the 10000-level depth limit
   and the unknown-anchor wording, so the baseline itself only reaches 69/125
   without those layers; the measured quantity is candidate versus baseline).

| Candidate | Trees identical | Trees differing | Rejected documents | Recorded `yaml: ...` lines reproduced |
|-----------|-----------------|-----------------|--------------------|---------------------------------------|
| `serde_norway 0.9.42` | 173/173 | 0 | 0 | 109/109 identical to the current parser, and 69/69 of the lines the probe reaches |
| `serde_yaml_bw 2.5.12` | 164/173 | 9 | 0 | 2/125 |
| `yaml-rust2 0.13.2` | 163/173 | 7 | 3 | 44/125 problem phrase only, never the line format |
| `saphyr 0.4.1` | 163/173 | 6 | 4 | 38/125 problem phrase only, never the line format |

Corpus accounting: of the 310 inputs, 173 parse as a single document with
`serde_yaml_ng`, 110 are syntax-error cases, and 27 are the deep-nesting
(`nest_*`) inputs above 4 KiB which the probe excludes from tree building (the
loader never builds those trees either: `go_yaml_depth` rejects them at
10000 levels). 125 distinct Go `yaml: ...` lines are recorded; 16 belong to
those 4 KiB-plus inputs, leaving the 109 above.

### Concrete failures

`yaml-rust2` and `saphyr` fail the same classes. Both are YAML 1.2 parsers, and
the port's contract is Go's YAML 1.1-compatible scalar reading:

- `load_vault_argon2id_time_old_octal`: config `vault.argon2id_time: 0100`.
  `serde_yaml_ng` yields the string `"0100"`, which Go's typed decode reads as
  octal 64; the frozen answer is `argon2id_time: 64 exceeds`. Both candidates
  yield the integer `100`, so the CLI would print `100 exceeds`.
- `load_mcp_int_underscore_and_octal`: `mcp.rate_limit: 017` becomes `int 17`
  instead of the text `"017"`; `mcp.port: 1_000` happens to stay text in both.
- `load_agent_int_pointers`: `agents.x.max_secrets_in_session: 0100` becomes
  `int 100` instead of the text `"0100"`.
- `custom_tag_on_value`: `a: !t x`. `serde_yaml_ng` keeps
  `Value::Tagged(!t, "x")`; `yaml-rust2` drops the tag to `"x"`, `saphyr`
  reports the handle as `!`. ADR 0047 rows 36 and 37 classify exactly this
  shape (a tagged node must not bypass the reveal gate).
- `whitespace_next_line` and `whitespace_line_separator`: a document that is a
  lone U+0085 / U+2028 is `null` for Go and for `serde_yaml_ng`, and the string
  `"\u{85}"` / `"\u{2028}"` for both candidates.
- Empty inputs: `empty_file`, `comment_only`, `ascii_spaces_only` are accepted
  as an empty config by Go; both candidates report "0 documents" and refuse.
  `saphyr` also refuses `byte_order_mark_only`, which `yaml-rust2` accepts.
- Error wording: the candidates emit `while scanning a tag, did not find
  expected '!' at byte 0 line 1 column 1` where Go says
  `yaml: did not find expected '!'`, and they have no notion of Go's
  context-mark line, its +1 scanner shift or the `hexdecimal` spelling. Their
  problem phrases overlap the corpus on 44/125 (`yaml-rust2`) and 38/125
  (`saphyr`), and the surrounding format never matches.

Any of these would fail the replay above without editing the frozen fixture,
which is not allowed.

`serde_yaml_bw` fails on merge keys and on the error dialect:

- All 9 differing cases are the `<<` merge cases
  (`load_vault_use_touch_id_via_merge`, `load_agent_merged_prompt_injection_mode`,
  `load_mcp_bind_empty_via_merge`, `load_session_timeout_zero_via_merge`,
  `load_vault_use_touch_id_merge_inline`, ...). It resolves the merge in the
  parser, so the loader's own merge gate (which decides whether a merged value
  is validated, ignored or rejected, per ADR 0039 and the `load_agent_merged_*`
  cases) never sees the `<<` key.
- Only 2 of the 125 recorded `yaml: ...` lines survive its error type. The
  yaml.v3 dialect is built on `serde_yaml`'s `Debug` rendering
  (`Error { kind: SCANNER, problem: ... , problem_mark: Mark { line, column, index } }`);
  `serde_yaml_bw`'s error `Debug` does not expose that shape, so `go_yaml.rs`
  cannot word a single scanner/parser failure and CLI-005 would fail wholesale.

### Why `serde_norway` is not the maintained replacement

`serde_norway` clears the parity bar (173/173 trees, 109/109 error lines), and
`RUSTSEC-2025-0068` names it as the maintained alternative to `serde_yaml_ng`.
It is still the wrong trade here:

1. **It is the same parser.** `serde_norway 0.9.42` depends on
   `unsafe-libyaml-norway 0.2.15`; both ports contain 248 `unsafe` occurrences
   and the same 11.3k lines of c2rust-generated libyaml. The advisory is about
   that generated code staying unmaintained, and the fork has had no release
   since 2024-12-21 either. The swap changes the package name on the advisory
   list, not the code or its maintenance.
2. **It is older lineage.** `serde_norway` is `serde_yaml 0.9.34` plus the
   re-exported libyaml fork, while the port is pinned to, tested against and
   documented around `serde_yaml_ng 0.10.0` (`go_yaml.rs` parses its `Debug`
   output, and a unit test fails when that shape moves).
3. **The blast radius is the whole workspace.** Five manifests declare the
   dependency directly (`symvault-core`, `symvault-cli`, `symvault-mcp`,
   `symvault-store`, `symvault-sync`); 40 files reference it 118 times,
   including integration tests and the Go-dialect renderer. A partial swap in
   `symvault-core` alone would leave `unsafe-libyaml` in `Cargo.lock` and
   change nothing.

If the advisory identifier itself is worth clearing later, the cheapest honest
route is a workspace-wide rename in one change, with the full gate set
(`yaml-syntax-cli-differential`, `config-cli-differential`,
`config-rewrite-differential`, `cargo test --locked -p symvault-core`, and the
deny/audit pair), and with the `go_yaml.rs` pin and its shape test updated in
the same commit. That is a deliberate migration, not a dependency bump.

---

## Upstream: `basic-toml`

`RUSTSEC-2026-0374` reaches the lock as
`age 0.13.0` → `i18n-embed-fl 0.10.1` → `i18n-config 0.4.8` → `basic-toml 0.1.10`.
It is compile-time only: `i18n-embed-fl` is a proc-macro that parses `i18n.toml`
while `age` compiles, and nothing of it is linked into a release binary.

It cannot be dropped from our side today: `i18n-config 0.4.8` (2025-07-09, the
newest release) still declares `basic-toml = "^0.1"`, so the already-current
`i18n-embed-fl 0.10.1` does not help. `age` has to drop `i18n-embed-fl`, or
`i18n-config` has to move off `basic-toml`.

Upstream tracking:

- [str4d/rage#582](https://github.com/str4d/rage/issues/582) - "Add Optional
  Feature Flags to Minimize age Crate Dependencies": the only rage issue that
  proposes making the i18n stack optional. Closed 2025-12-07 without a change.
- [kellpossible/cargo-i18n#131](https://github.com/kellpossible/cargo-i18n/issues/131) -
  "Reduce number of dependencies", open, in the repository that owns
  `i18n-embed-fl` and `i18n-config`.
- [kellpossible/cargo-i18n#172](https://github.com/kellpossible/cargo-i18n/issues/172) -
  the sibling `proc-macro-error2` notice, same stack, closed; the current
  `i18n-embed-fl 0.10.1` already moved to `proc-macro-error3`.

No fork of `age` is introduced.

---

## Advisory register

`deny.toml` and `fuzz/deny.toml` now check the unmaintained notices for the
whole graph (`unmaintained = "all"`; with `"workspace"` every transitive notice
was silently skipped) and list each remaining one with a reason and a review
date of **2027-03-07**. A new advisory fails `cargo deny check` until it is
fixed or adjudicated there.

| Advisory | Crate | Why it stays |
|----------|-------|--------------|
| RUSTSEC-2024-0449 | `unsafe-libyaml 0.2.11` | this evaluation; no candidate both passes parity and changes the parser |
| RUSTSEC-2026-0374 | `basic-toml 0.1.10` | compile-time only, upstream `i18n-config` still requires it |
| RUSTSEC-2026-0370 | `zvariant 5.15.0` | Linux-only secret-service keyring stack, not in the macOS/Windows release build |
| RUSTSEC-2026-0371 | `zbus_names 4.3.4` | same |
| RUSTSEC-2026-0372 | `zvariant_derive 5.15.0` | same |

`cargo audit` reports the same five as INFO-level warnings and exits 0, so
`.cargo/audit.toml` keeps an empty ignore list; the adjudication is enforced by
`cargo deny`. `osv-scanner.toml` carries the same five ids with the same review
date.

---

## Decision

**Keep `serde_yaml_ng 0.10.0`.** Revisit on **2027-03-07**, or earlier if any of
these happens:

- a release of `serde_yaml_ng` that moves off `unsafe-libyaml`, or a maintained
  libyaml port that keeps the Go-parity contract;
- `saphyr` growing a YAML 1.1 mode that resolves `0100`/`1_000`/`017`, keeps
  application tags and reproduces libyaml marks (then re-run this corpus);
- `i18n-config` dropping `basic-toml`, which would retire `RUSTSEC-2026-0374`
  with a plain `cargo update`;
- a vulnerability (not an unmaintained notice) in `unsafe-libyaml 0.2.11` or
  `basic-toml 0.1.10`, which invalidates the "no known vulnerability" reason.

## Reproduction

The probe lives outside the repository at
`/Users/daniel/.hermes/cache/scratch/w2-yaml/probe` (a standalone Cargo
package depending on `serde_yaml_ng =0.10.0`, `serde_norway =0.9.42`,
`saphyr =0.4.1`, `yaml-rust2 =0.13.2`). It reads the frozen fixture directly:

```
cargo run --release -- testdata/port/cli/config-yaml-syntax.json
```

It never writes the fixture and never needs a Go toolchain.
