#!/usr/bin/env python3
"""Structural and selector checks for the consolidated PR macOS satellite jobs.

Run from the repository root:  python3 -B scripts/test_ci_macos_satellites.py
Needs PyYAML (CI installs a pinned copy into a throwaway venv).

Covers two consolidations:
- rust-http-macos.yml: the eight HTTP-family satellites (group "http").
- rust-macos-satellites.yml: the remaining PR-triggered macOS satellites in the
  groups "mcp", "broker" and "rest". Pairing and TUI keep their own macOS jobs.

What is proven here:
- the selector is fail-closed and covers every input the family compiles/executes;
- every macOS command that the original workflows executed at the pinned baseline
  commit still runs, verbatim and in order, with the same effective environment,
  shell, artifact definitions and gating;
- the original workflows changed only their os matrix line (sha256 of the
  reverted file equals the pinned original), so their ubuntu/windows legs and
  their macOS legs for push, schedule and workflow_dispatch are untouched,
  apart from the #1733 push trigger (Linux legs only), which is normalised
  back before hashing;
- mutations of the consolidated workflows (dropped command, changed env, dropped
  gate, dropped reset or artifact, extra keys) make the checks fail.
"""
import copy
import hashlib
import importlib.util
import json
import os
import re
import tomllib
import unittest

import yaml

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
BASELINE_PATH = os.path.join(ROOT, "scripts", "ci_macos_satellites_baseline.json")
SELECTOR_PATH = os.path.join(ROOT, "scripts", "ci_macos_satellites.py")
CONSOLIDATED_PATH = os.path.join(ROOT, ".github", "workflows", "rust-http-macos.yml")
GROUP_PATH = os.path.join(ROOT, ".github", "workflows", "rust-macos-satellites.yml")
PINNED_BASE = "c069d3f2b17d704525cedc1bd42840cc6a3e9896"
ORDER = ["head", "origin", "oauth", "deadline", "timeout", "write", "framing", "tls"]
FILES = {
    "head": "rust-http-head.yml",
    "origin": "rust-http-origin.yml",
    "oauth": "rust-http-oauth.yml",
    "deadline": "rust-http-read-deadlines.yml",
    "timeout": "rust-http-timeouts.yml",
    "write": "rust-http-write.yml",
    "framing": "rust-http-framing.yml",
    "tls": "rust-http-tls.yml",
}
NEW_FILES = {
    "mcp_process": "rust-mcp-process.yml",
    "mcp_http_process": "rust-mcp-http-process.yml",
    "broker_connect": "rust-broker-connect.yml",
    "broker_egress": "rust-broker-egress.yml",
    "audit": "rust-audit.yml",
    "api_transport": "rust-api-transport.yml",
    "cli_artifacts": "rust-cli-artifacts.yml",
    "intake_cli": "rust-intake-cli.yml",
    "serve_cli": "rust-serve-cli.yml",
    "kdf_policy": "kdf-resource-policy.yml",
    "vault_read_policy": "vault-read-resource-policy.yml",
}
GROUP_NAMES = ["mcp", "broker", "rest"]
ASSERT_NAME = "Assert actual native macOS arm64"
RUST_INSTALL = ("rustup toolchain install 1.100.1 --profile minimal "
                "--component rustfmt --component clippy")
RESET_MARKERS = ["git worktree prune", "git checkout --quiet -- .", "git clean -fd --quiet",
                 "test -z \"$(git status --porcelain=v1 --untracked-files=normal)\""]
ALLOWED_STEP_KEYS = {"name", "id", "if", "uses", "with", "run", "env", "shell"}
EXCLUDED_CONDITIONS = {"runner.os == 'Linux'", "runner.os == 'Windows'"}
STEP_OK_CONDITIONS = {"always()", "!cancelled()", "!cancelled() && runner.os == 'macOS'",
                      "runner.os == 'macOS'", "matrix.os == 'macos-latest'"}

# The 2026-12-03 toolchain-currency migration moved every setup-python step to
# python-version "3.x" (latest stable). The receipts in the baseline stay the
# untouched originals, so live files are normalised back to the recorded value
# before hashing and comparison; any other difference still fails.
RECORDED_PYTHON_VERSION = "3.13"
PYTHON_VERSION_LINE = re.compile(r"(python-version:\s*)['\"]3\.x['\"]")


def restore_recorded_python_text(text):
    """Undo the python-version bump in a workflow's text, byte for byte."""
    return PYTHON_VERSION_LINE.sub(
        lambda m: f"{m.group(1)}'{RECORDED_PYTHON_VERSION}'", text)


# #1733 gave the Linux contract workflows a push trigger on main that shares the
# pull_request filter through one YAML anchor, and moved the macOS leg of the
# matrix satellites from "every non-PR event" to workflow_dispatch only, so a
# push to main never takes hosted macOS capacity. The receipts stay the
# untouched originals: live files are normalised back byte for byte before
# hashing; any other difference still fails.
PUSH_TRIGGER_ANCHOR = "  pull_request: &contract_trigger\n"
PUSH_TRIGGER_LINES = (
    "  # Direct pushes to main never open a pull request; run the same contract\n"
    "  # there, with the same path filter (#1733).\n"
    "  push: *contract_trigger\n")
MATRIX_EXPR_PUSH = ("${{ github.event_name == 'workflow_dispatch' && "
                    "fromJSON('[\"ubuntu-latest\",\"macos-latest\"]') || "
                    "fromJSON('[\"ubuntu-latest\"]') }}")
MATRIX_LINE_PUSH = "        os: " + MATRIX_EXPR_PUSH
# NEW_FILES entries that carry the #1733 trigger; rust-audit and the KDF policy
# already ran on push before and are unchanged.
PUSH_TRIGGER_KEYS = {"mcp_process", "mcp_http_process", "broker_connect", "broker_egress",
                     "api_transport", "cli_artifacts", "intake_cli", "serve_cli",
                     "vault_read_policy"}
# Every workflow that got the #1733 trigger (the keys above plus the eight
# HTTP-family files and the signal-process contract).
PUSH_TRIGGER_WORKFLOWS = sorted(
    [NEW_FILES[k] for k in PUSH_TRIGGER_KEYS] + list(FILES.values())
    + ["rust-signal-process.yml"])


def restore_recorded_trigger_text(text, consolidated_line):
    """Undo the #1733 push trigger and matrix line in a workflow's text."""
    text = text.replace(PUSH_TRIGGER_ANCHOR, "  pull_request:\n", 1)
    text = text.replace(PUSH_TRIGGER_LINES, "", 1)
    return text.replace(MATRIX_LINE_PUSH, consolidated_line, 1)


# 2026-12-15: rust-audit's macOS leg follows the macOS router (MacBook runner
# first, hosted fallback, #1725 contract). The receipt stays the untouched
# original: these exact blocks are removed again before hashing and step
# comparison, so any other change to the file still fails.
ROUTED_KEYS = {"audit"}
ROUTER_RUNS_ON_ORIGINAL = "    runs-on: ${{ matrix.os == 'macos-latest' && 'xcode-27' || matrix.os }}\n"
ROUTER_HEADER = (
    '    needs: decide\n'
    '    # macOS follows the router in macos-runner.yml: the idle MacBook runner\n'
    '    # first, a hosted image when it is busy or refuses the job (#1725 contract:\n'
    '    # mac_started/mac_passed, audit-native-fallback). Only the macOS leg sets\n'
    '    # these outputs, so the Ubuntu leg cannot overwrite them.\n'
    "    runs-on: ${{ fromJSON(matrix.os == 'macos-latest' && needs.decide.outputs.runs_on || toJSON(matrix.os)) }}\n"
    "    continue-on-error: ${{ matrix.os == 'macos-latest' && contains(needs.decide.outputs.runs_on, 'self-hosted') }}\n"
    '    outputs:\n'
    '      mac_started: ${{ steps.started.outputs.started }}\n'
    '      mac_passed: ${{ steps.passed.outputs.passed }}\n')
ROUTER_FIRST_STEP = (
    '      - name: Record that the runner accepted the job\n'
    '        id: started\n'
    "        if: matrix.os == 'macos-latest'\n"
    '        run: echo started=true >> "$GITHUB_OUTPUT"\n')
ROUTER_TAIL = (
    '\n'
    '      - name: Record success\n'
    '        id: passed\n'
    "        if: matrix.os == 'macos-latest'\n"
    '        run: echo passed=true >> "$GITHUB_OUTPUT"\n'
    '\n'
    '  decide:\n'
    '    name: Select macOS capacity\n'
    '    permissions:\n'
    '      contents: read\n'
    '      actions: read\n'
    '    uses: ./.github/workflows/macos-runner.yml\n'
    '    with:\n'
    '      hosted: xcode-27\n'
    '    secrets:\n'
    '      RUNNER_INVENTORY_TOKEN: ${{ secrets.RUNNER_INVENTORY_TOKEN }}\n'
    '\n'
    '  audit-native-fallback:\n'
    '    name: Audit differential (macOS, fallback)\n'
    '    needs: [decide, audit-native]\n'
    '    # Only after a macOS leg that did not pass (pull requests run no macOS\n'
    '    # leg; every other trigger is trusted). Routed to the MacBook runner and\n'
    '    # refused before its first step: rerun hosted; started and failed: fail\n'
    '    # on Ubuntu. Routed hosted and never started (no hosted machine\n'
    '    # assigned): run it on the MacBook runner instead.\n'
    '    if: >-\n'
    "      !cancelled() && github.event_name != 'pull_request' &&\n"
    "      needs.audit-native.result != 'skipped' && needs.audit-native.outputs.mac_passed != 'true' &&\n"
    "      ((contains(needs.decide.outputs.runs_on, 'self-hosted') && needs.audit-native.result != 'cancelled') ||\n"
    "       (!contains(needs.decide.outputs.runs_on, 'self-hosted') && needs.audit-native.outputs.mac_started != 'true'))\n"
    '    runs-on: ${{ !contains(needs.decide.outputs.runs_on, \'self-hosted\') && fromJSON(\'["self-hosted","macOS","ARM64","macbook-symaira"]\') || (needs.audit-native.outputs.mac_started == \'true\' && \'ubuntu-latest\' || \'xcode-27\') }}\n'
    '    steps:\n'
    '      - name: Keep a real self-hosted failure red\n'
    "        if: needs.audit-native.outputs.mac_started == 'true'\n"
    '        run: |\n'
    '          echo "::error::Audit differential (macos-latest) started on the self-hosted runner and failed; see that job." >&2\n'
    '          exit 1\n'
    '\n'
    '      - name: Assert native macOS arm64 for the fallback\n'
    '        shell: bash\n'
    '        env:\n'
    "          ROUTED_LOCAL: ${{ contains(needs.decide.outputs.runs_on, 'self-hosted') }}\n"
    '        run: |\n'
    '          set -euo pipefail\n'
    '          if [ "$ROUTED_LOCAL" = true ]; then\n'
    '            echo "::notice::The self-hosted runner refused the job before its first step; running the audit differential hosted."\n'
    '            test "$RUNNER_ENVIRONMENT" = github-hosted\n'
    '          else\n'
    '            echo "::notice::GitHub assigned no hosted macOS runner; running the audit differential on the MacBook runner."\n'
    '            test "$RUNNER_ENVIRONMENT" = self-hosted\n'
    '          fi\n'
    '          test "$RUNNER_OS" = macOS\n'
    '          test "$(uname -m)" = arm64\n'
    '          sw_vers\n'
    '\n'
    '      - name: Checkout code\n'
    '        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1\n'
    '        with:\n'
    "          clean: ${{ runner.environment != 'self-hosted' }}\n"
    '          persist-credentials: false\n'
    '          fetch-depth: 0\n'
    '\n'
    '      - name: Install pinned Rust toolchain\n'
    '        shell: bash\n'
    '        run: rustup toolchain install 1.100.1 --profile minimal\n'
    '\n'
    '      - name: Verify toolchain identity\n'
    '        shell: bash\n'
    '        run: |\n'
    '          set -euo pipefail\n'
    '          test "$(rustc --version | awk \'{print $2}\')" = "1.100.1"\n'
    '\n'
    '      - name: Run clean audit differential\n'
    '        shell: bash\n'
    '        run: |\n'
    '          set -euo pipefail\n'
    '          make audit-differential\n'
)
ROUTER_STEP_NAMES = {"Record that the runner accepted the job", "Record success"}
ROUTER_RUNS_ON = ("${{ fromJSON(matrix.os == 'macos-latest' && "
                  "needs.decide.outputs.runs_on || toJSON(matrix.os)) }}")


def restore_recorded_router_text(text):
    """Undo the macOS router blocks in a routed workflow's text."""
    for block in (ROUTER_HEADER, ROUTER_FIRST_STEP):
        if text.count(block) != 1:
            raise AssertionError("router block missing or repeated")
    if not text.endswith(ROUTER_TAIL):
        raise AssertionError("router tail missing")
    text = text[: -len(ROUTER_TAIL)]
    text = text.replace(ROUTER_HEADER, ROUTER_RUNS_ON_ORIGINAL, 1)
    return text.replace(ROUTER_FIRST_STEP, "", 1)


def restore_recorded_python_with(with_):
    """Undo the python-version bump in a step's parsed `with` mapping."""
    if not isinstance(with_, dict):
        return with_
    restored = dict(with_)
    if "python-version" in restored:
        restored["python-version"] = RECORDED_PYTHON_VERSION
    return restored


def restore_recorded_python_steps(steps):
    restored = copy.deepcopy(steps)
    for step in restored:
        if "with" in step:
            step["with"] = restore_recorded_python_with(step["with"])
    return restored



def load_selector(path=SELECTOR_PATH):
    spec = importlib.util.spec_from_file_location("ci_macos_satellites", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def read(path):
    with open(os.path.join(ROOT, path), encoding="utf-8") as fh:
        return fh.read()


def load_baseline():
    with open(BASELINE_PATH, encoding="utf-8") as fh:
        return json.load(fh)


def live_pull_request_paths(text):
    """Extract `on.pull_request.paths` items without relying on YAML for this check."""
    lines = text.splitlines()
    paths, in_pr, in_paths = [], False, False
    for line in lines:
        if re.match(r"^  pull_request:(\s*&[\w-]+)?\s*$", line):
            in_pr = True
            continue
        if in_pr and re.match(r"^  \S", line):
            in_pr = False
        if in_pr and re.match(r"^    paths:\s*$", line):
            in_paths = True
            continue
        if in_paths:
            m = re.match(r"^      - ['\"]?([^'\"]+)['\"]?\s*$", line)
            if m:
                paths.append(m.group(1))
            else:
                break
    return paths


def mac_run_text(text):
    return text.replace("${{ matrix.os }}", "macos-latest")


def strip_expr(cond):
    c = str(cond or "").strip()
    if c.startswith("${{") and c.endswith("}}"):
        c = c[3:-2].strip()
    return c


def is_prologue(step):
    uses = step.get("uses") or ""
    return (step.get("name") == ASSERT_NAME or uses.startswith("actions/checkout")
            or (step.get("name") or "").startswith("Install pinned Rust"))


def mac_applicable_indexes(steps):
    return [i for i, s in enumerate(steps) if strip_expr(s.get("if")) not in EXCLUDED_CONDITIONS]


def chain_expectation(step):
    """Return 'chained', 'explicit' or raise for an original step's condition."""
    c = strip_expr(step.get("if"))
    if c in ("", ) or c == "runner.os == 'macOS'" or c == "matrix.os == 'macos-latest'":
        return "chained"
    if c in ("always()", "!cancelled()", "!cancelled() && runner.os == 'macOS'"):
        return "explicit"
    raise ValueError(f"unexpected original condition: {c!r}")


# ---------------------------------------------------------------------------
# Structural validation of a consolidated group job (shared with mutation tests)
# ---------------------------------------------------------------------------

def validate_group(doc, group, bl):
    errs = []
    g = bl["groups"][group]
    job = doc.get("jobs", {}).get(g["job_id"])
    if job is None:
        return [f"missing job {g['job_id']}"]
    job_env = {k: str(v) for k, v in (job.get("env") or {}).items()}
    if job.get("runs-on") != "xcode-27":
        errs.append("runs-on")
    if job.get("needs") != "select":
        errs.append("needs")
    cond = str(job.get("if", ""))
    for frag in ["!cancelled()", "needs.select.result != 'success'",
                 f"needs.select.outputs.group_{group} != 'false'"]:
        if frag not in cond:
            errs.append(f"job if lacks {frag}")
    if job.get("timeout-minutes") != g["timeout_minutes"]:
        errs.append("timeout-minutes")
    if (job.get("env") or {}) != g["job_env"]:
        errs.append("job env differs from intersection")
    if job.get("defaults") != {"run": {"shell": "bash"}}:
        errs.append("defaults")
    steps = job.get("steps", [])
    if len(steps) < 4:
        return errs + ["too few steps"]
    head = [s.get("name") for s in steps[:4]]
    if head != [ASSERT_NAME, "Checkout code", "Install pinned Rust", "Shared prologue complete"]:
        errs.append(f"prologue names {head}")
    first_raw = bl["satellites"][g["satellites"][0]]["steps"]
    if mac_run_text(steps[0].get("run", "")) != mac_run_text(first_raw[0]["run"]):
        errs.append("assert command differs from baseline")
    if steps[1].get("with") != {"fetch-depth": 0, "persist-credentials": False}:
        errs.append("checkout with")
    if (steps[2].get("run") or "").strip() != RUST_INSTALL:
        errs.append("rust install command")
    if steps[3].get("id") != "prologue":
        errs.append("prologue id")
    if steps[0].get("if") is not None:
        errs.append("assert step must not be gated by matrix")
    actual_ids = [s.get("id") for s in steps if s.get("id")]
    if len(actual_ids) != len(set(actual_ids)):
        errs.append("duplicate step ids")
    for s in steps:
        if set(s.keys()) - {"name", "id", "if", "uses", "with", "run", "env", "shell"}:
            errs.append(f"unexpected keys in step {s.get('name')}: {sorted(set(s) - ALLOWED_STEP_KEYS)}")
        if "matrix." in (s.get("run") or ""):
            errs.append(f"matrix reference in run of {s.get('name')}")
    positions = []
    for sat in g["satellites"]:
        errs += validate_block(steps, sat, bl, positions, job_env)
    if positions != sorted(positions):
        errs.append("satellite blocks out of order")
    return errs


def validate_block(steps, sat, bl, positions, job_env):
    errs = []
    s = bl["satellites"][sat]
    raw = s["steps"]
    expected = [raw[i] for i in s["mac_step_indexes"] if not is_prologue(raw[i])]
    id_re = re.compile(re.escape(sat) + r"-\d+")
    pos = [i for i, st in enumerate(steps) if id_re.fullmatch(str(st.get("id", "")))]
    if not pos:
        return [f"{sat}: no steps"]
    if pos != list(range(pos[0], pos[0] + len(pos))):
        errs.append(f"{sat}: steps not contiguous")
    actual = [steps[i] for i in pos]
    positions.append(pos[0])
    if len(actual) != len(expected):
        return errs + [f"{sat}: {len(actual)} steps, baseline expects {len(expected)}"]
    gate = f"needs.select.outputs.{sat} != 'false'"
    prev = "prologue"
    for n, (exp, act) in enumerate(zip(expected, actual), start=1):
        label = f"{sat}[{n}] {exp.get('name')!r}"
        if act.get("id") != f"{sat}-{n}":
            errs.append(f"{label}: id {act.get('id')!r}")
        if not str(act.get("name", "")).startswith(f"[{s['label']}] "):
            errs.append(f"{label}: name {act.get('name')!r}")
        if "run" in exp:
            if act.get("run") != mac_run_text(exp["run"]):
                errs.append(f"{label}: run command differs from baseline")
        if exp.get("uses"):
            if act.get("uses") != exp["uses"]:
                errs.append(f"{label}: uses differs")
            if (mac_run_text_json(restore_recorded_python_with(act.get("with")))
                    != mac_run_text_json(exp.get("with"))):
                errs.append(f"{label}: with differs")
        if act.get("shell") != exp.get("shell"):
            errs.append(f"{label}: shell differs")
        eff_exp = {k: str(v) for k, v in {**s["job_env"], **(exp.get("env") or {})}.items()}
        eff_act = {k: str(v) for k, v in {**job_env, **(act.get("env") or {})}.items()}
        if eff_exp != eff_act:
            errs.append(f"{label}: effective env differs {eff_exp} != {eff_act}")
        cond = str(act.get("if", ""))
        if "!cancelled()" not in cond or gate not in cond:
            errs.append(f"{label}: gate missing ({cond[:80]})")
        kind = chain_expectation(exp)
        if kind == "chained":
            want = f"steps.{prev}.outcome == 'success'"
            if want not in cond:
                errs.append(f"{label}: chain on {prev} missing")
        else:
            if "outcome == 'success'" in cond:
                errs.append(f"{label}: explicit step must not chain")
        extra = strip_expr(exp.get("if"))
        if extra == "runner.os == 'macOS'" or extra == "!cancelled() && runner.os == 'macOS'":
            if "runner.os == 'macOS'" not in cond:
                errs.append(f"{label}: macOS condition dropped")
        prev = act.get("id")
    reset = steps[pos[-1] + 1] if pos[-1] + 1 < len(steps) else {}
    if reset.get("id") != f"reset-{sat}":
        errs.append(f"{sat}: reset step missing after block")
    else:
        if gate not in str(reset.get("if", "")) or "!cancelled()" not in str(reset.get("if", "")):
            errs.append(f"{sat}: reset not gated")
        for marker in RESET_MARKERS:
            if marker not in str(reset.get("run", "")):
                errs.append(f"{sat}: reset lacks {marker!r}")
    return errs


def bl_group_of(bl, sat):
    return bl["satellites"][sat]["group"]


def mac_run_text_json(value):
    return json.dumps(value, sort_keys=True).replace("${{ matrix.os }}", "macos-latest")


def validate_select_job(doc, bl):
    errs = []
    select = doc["jobs"].get("select")
    if select is None:
        return ["missing select job"]
    keys = set(select.get("outputs", {}))
    want = set(NEW_FILES) | {f"group_{g}" for g in GROUP_NAMES}
    if keys != want:
        errs.append(f"select outputs {sorted(keys ^ want)}")
    text = yaml.safe_dump(select)
    for k in sorted(want):
        if k not in text:
            errs.append(f"select has no {k}")
    return errs


def validate_consolidated_http(doc, bl):
    """Checks for rust-http-macos.yml: the original HTTP job shape, now gated by group_http."""
    errs = []
    job = doc["jobs"]["macos-http"]
    if "needs.select.outputs.group_http != 'false'" not in job["if"]:
        errs.append("http job gate")
    if "needs.select.outputs.any" in job["if"]:
        errs.append("http job still gated by any")
    outputs = sorted(doc["jobs"]["select"]["outputs"].keys())
    if outputs != sorted(["group_http"] + ORDER):
        errs.append(f"http select outputs {outputs}")
    return errs


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

class SelectorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sel = load_selector()

    def chosen(self, changed, keys=None):
        """Sorted satellite keys selected by `changed` (default: the HTTP family)."""
        decisions = self.sel.select("pull_request", changed)
        keys = ORDER if keys is None else keys
        return sorted(k for k in keys if decisions[k])

    def groups(self, changed):
        decisions = self.sel.select("pull_request", changed)
        return sorted(g for g in self.sel.GROUPS if decisions["group_" + g])

    def test_glob_semantics(self):
        rx = self.sel.glob_to_regex
        self.assertTrue(rx("scripts/rust-port/http_oauth*").match("scripts/rust-port/http_oauth_contract.py"))
        self.assertFalse(rx("scripts/rust-port/http_oauth*").match("scripts/rust-port/http_oauth/x.py"))
        self.assertTrue(rx("crates/**").match("crates/symvault-crypto/src/lib.rs"))
        self.assertTrue(rx("Cargo.lock").match("Cargo.lock"))
        self.assertFalse(rx("Cargo.lock").match("Cargo.lock.bak"))
        self.assertFalse(rx("crates/symvault-cli/**").match("crates/symvault-clix/a.rs"))
        for bad in ["docs/[ab].md", "!docs/**", "docs/{a,b}.md"]:
            with self.assertRaises(ValueError):
                rx(bad)

    def test_docs_and_unrelated_paths_select_nothing(self):
        self.assertEqual(self.chosen(["docs/rust-port/README.md", "README.md"], self.sel.ALL_KEYS), [])
        self.assertEqual(self.chosen(["editors/x/src/app.ts"], self.sel.ALL_KEYS), [])
        self.assertEqual(self.chosen([], self.sel.ALL_KEYS), [])
        self.assertEqual(self.groups(["docs/rust-port/README.md"]), [])

    def test_shared_rust_inputs_select_the_whole_http_family(self):
        everything = sorted(ORDER)
        for changed in (
            ["Cargo.lock"],
            ["Cargo.toml"],
            ["rust-toolchain.toml"],
            ["crates/symvault-crypto/src/lib.rs"],
            ["crates/symvault-sync/src/lib.rs"],
            ["crates/symvault-gojson/src/lib.rs"],
            ["third_party/argon2/src/lib.c"],
        ):
            with self.subTest(changed=changed):
                self.assertEqual(self.chosen(changed), everything)

    def test_satellite_specific_inputs_select_only_their_satellites(self):
        self.assertEqual(self.chosen(["docs/adr/0025-live-tls-and-client-identity-proof.md"]), ["tls"])
        self.assertEqual(self.chosen(["scripts/rust-port/http_tls_contract.py"]), ["tls", "write"])
        self.assertEqual(self.chosen([".github/workflows/rust-http-framing.yml"]), ["framing"])

    def test_non_pull_request_events_select_everything(self):
        for event in ("workflow_dispatch", "push", "schedule", "unknown"):
            with self.subTest(event=event):
                decisions = self.sel.select(event, None)
                self.assertTrue(all(decisions[k] for k in self.sel.OUTPUT_KEYS))
                self.assertTrue(all(decisions["group_" + g] for g in self.sel.GROUPS))

    def test_truncated_or_missing_diff_is_refused(self):
        with self.assertRaises(ValueError):
            self.sel.select("pull_request", None)
        with self.assertRaises(ValueError):
            self.sel.select("pull_request", ["docs/x.md"] * self.sel.MAX_CHANGED_FILES)

    def test_pinned_baseline_patterns_are_covered(self):
        with open(BASELINE_PATH, encoding="utf-8") as fh:
            baseline = json.load(fh)
        self.assertEqual(baseline["source_commit"], PINNED_BASE)
        for key in ORDER:
            covered = set(self.sel.patterns_for(key))
            for pattern in baseline["satellites"][key]["pull_request_paths"]:
                self.assertIn(pattern, covered, (key, pattern))
            for shared in ["Cargo.toml", "Cargo.lock", "rust-toolchain.toml", "crates/**", "third_party/**"]:
                self.assertIn(shared, covered, (key, shared))
        for key in NEW_FILES:
            covered = set(self.sel.patterns_for(key))
            for pattern in baseline["satellites"][key]["pull_request_paths"]:
                self.assertIn(pattern, covered, (key, pattern))
            for infra in self.sel.GROUP_WORKFLOW_INPUTS:
                self.assertIn(infra, covered, (key, infra))

    def test_live_workflow_paths_are_covered_by_selector(self):
        for key in ORDER:
            live = live_pull_request_paths(read(f".github/workflows/{FILES[key]}"))
            self.assertTrue(live, FILES[key])
            covered = set(self.sel.patterns_for(key))
            for pattern in live:
                self.assertIn(pattern, covered, (key, pattern))
        for key, file in NEW_FILES.items():
            live = live_pull_request_paths(read(f".github/workflows/{file}"))
            self.assertTrue(live, file)
            covered = set(self.sel.patterns_for(key))
            for pattern in live:
                self.assertIn(pattern, covered, (key, pattern))

    def test_crate_closure_is_covered_by_shared_inputs(self):
        # Every workspace crate the HTTP family links against must be selected by crates/**;
        # every path dependency outside crates/ must be covered explicitly.
        crate_dirs = {}
        for manifest in sorted(os.listdir(os.path.join(ROOT, "crates"))):
            path = os.path.join(ROOT, "crates", manifest, "Cargo.toml")
            if os.path.isfile(path):
                with open(path, "rb") as fh:
                    data = tomllib.load(fh)
                crate_dirs[data["package"]["name"]] = data
        self.assertIn("symvault-crypto", crate_dirs)
        for name, data in crate_dirs.items():
            for section in ("dependencies", "build-dependencies", "dev-dependencies"):
                for dep in data.get(section, {}).values():
                    if isinstance(dep, dict) and "path" in dep:
                        target = os.path.normpath(os.path.join(ROOT, "crates", name, dep["path"]))
                        rel = os.path.relpath(target, ROOT).replace(os.sep, "/")
                        if rel.startswith("crates/"):
                            continue
                        self.assertTrue(any(self.sel.glob_to_regex(p).match(rel + "/x")
                                            for p in self.sel.SHARED_INPUTS), (name, rel))

    def test_crypto_sync_gojson_are_selected_for_every_http_satellite(self):
        # Regression for the original path lists, which omitted these crates.
        for key in ORDER:
            for changed in (["crates/symvault-crypto/src/lib.rs"], ["crates/symvault-sync/src/lib.rs"],
                            ["crates/symvault-gojson/src/lib.rs"]):
                self.assertIn(key, self.chosen(changed))

    def test_group_selection_by_change(self):
        self.assertEqual(self.groups([".github/workflows/rust-macos-satellites.yml"]), ["broker", "mcp", "rest"])
        self.assertEqual(self.groups(["Cargo.lock"]), ["broker", "http", "mcp", "rest"])
        self.assertEqual(self.groups([".github/workflows/rust-audit.yml"]), ["rest"])
        self.assertEqual(self.groups([".github/workflows/rust-mcp-http-process.yml"]), ["mcp"])
        self.assertEqual(self.groups([".github/workflows/rust-broker-egress.yml"]), ["broker"])
        # third_party/argon2 is a shared input of every group
        self.assertIn("rest", self.groups(["third_party/argon2/src/lib.c"]))

    def test_group_members_select_exactly_their_satellite(self):
        self.assertEqual(self.chosen([".github/workflows/rust-mcp-http-process.yml"], self.sel.ALL_KEYS),
                         ["mcp_http_process"])
        self.assertEqual(self.chosen([".github/workflows/rust-audit.yml"], self.sel.ALL_KEYS), ["audit"])

    def test_group_membership_matches_baseline(self):
        bl = load_baseline()
        for group, meta in bl["groups"].items():
            if group == "http":
                continue
            self.assertEqual(self.sel.GROUPS[group], meta["satellites"], group)
        for key in NEW_FILES:
            owners = [g for g, m in bl["groups"].items() if key in m["satellites"]]
            self.assertEqual(owners, [bl["satellites"][key]["group"]], key)

    def test_group_pattern_drop_is_detected(self):
        real = self.sel

        class Dropped:
            """Selector stub whose audit satellite lost one original path."""
            def patterns_for(self, key):
                pats = real.patterns_for(key)
                if key == "audit":
                    pats = [p for p in pats if p != "Cargo.lock"]
                return pats

        bl = load_baseline()
        stub = Dropped()
        missing = [p for p in bl["satellites"]["audit"]["pull_request_paths"]
                   if p not in stub.patterns_for("audit")]
        self.assertEqual(missing, ["Cargo.lock"])


class LiveWorkflowTests(unittest.TestCase):
    def test_satellites_keep_only_ubuntu_legs_on_pull_request(self):
        for key in ORDER:
            text = read(f".github/workflows/{FILES[key]}")
            doc = yaml.safe_load(text)
            job = list(doc["jobs"].values())[0]
            self.assertEqual(job["strategy"]["matrix"]["os"], [
                "ubuntu-latest"], key)
            self.assertEqual(job["runs-on"], "${{ matrix.os }}", key)
            self.assertNotIn("macos", text.replace("# macOS runs in rust-http-macos.yml", ""), key)
            self.assertNotIn("xcode-27", text, key)

    def test_live_run_commands_are_exactly_the_baseline_minus_macos_assert(self):
        baseline = load_baseline()
        for key in ORDER:
            doc = yaml.safe_load(read(f".github/workflows/{FILES[key]}"))
            job = list(doc["jobs"].values())[0]
            live = [s["run"] for s in job["steps"] if s.get("run")]
            expected = [r for r in baseline["satellites"][key]["all_run_strings"]
                        if "test \"$RUNNER_OS\" = macOS" not in r]
            self.assertEqual(live, expected, key)

    def test_new_originals_changed_only_their_matrix_line(self):
        bl = load_baseline()
        old = bl["matrix_line_original"]
        # The original receipt stays immutable; current support drops Windows.
        new = bl["matrix_line_consolidated"].replace(',"windows-latest"', "")
        for key, file in NEW_FILES.items():
            with self.subTest(file=file):
                text = read(f".github/workflows/{file}")
                if key in PUSH_TRIGGER_KEYS:
                    self.assertEqual(text.count(MATRIX_LINE_PUSH), 1)
                    self.assertEqual(text.count(PUSH_TRIGGER_LINES), 1)
                    text = restore_recorded_trigger_text(text, new)
                self.assertEqual(text.count(new), 1)
                if key in ROUTED_KEYS:
                    text = restore_recorded_router_text(text)
                reverted = text.replace(new, old, 1)
                reverted = restore_recorded_python_text(reverted)
                self.assertEqual(hashlib.sha256(reverted.encode("utf-8")).hexdigest(),
                                 bl["satellites"][key]["file_sha256"])

    def test_new_originals_steps_are_unchanged_and_keep_macos_off_pull_request(self):
        bl = load_baseline()
        for key, file in NEW_FILES.items():
            with self.subTest(file=file):
                doc = yaml.safe_load(read(f".github/workflows/{file}"))
                job = list(doc["jobs"].values())[0]
                steps = job["steps"]
                runs_on = "${{ matrix.os == 'macos-latest' && 'xcode-27' || matrix.os }}"
                if key in ROUTED_KEYS:
                    steps = [s for s in steps if s.get("name") not in ROUTER_STEP_NAMES]
                    runs_on = ROUTER_RUNS_ON
                self.assertEqual(restore_recorded_python_steps(steps),
                                 bl["satellites"][key]["steps"])
                self.assertEqual(job["runs-on"], runs_on)
                expr = doc["jobs"][list(doc["jobs"].keys())[0]]["strategy"]["matrix"]["os"]
                if key in PUSH_TRIGGER_KEYS:
                    # macOS only on workflow_dispatch: off pull_request and push.
                    self.assertEqual(expr, MATRIX_EXPR_PUSH)
                    continue
                self.assertIn("github.event_name == 'pull_request'", expr)
                self.assertIn('fromJSON(\'["ubuntu-latest","macos-latest"]\')', expr)
                self.assertIn('fromJSON(\'["ubuntu-latest"]\')', expr)

    def test_routed_audit_still_detects_any_other_change(self):
        text = read(".github/workflows/rust-audit.yml")
        restored = restore_recorded_router_text(text)
        self.assertNotIn("needs.decide", restored)
        mutated = text.replace("make audit-differential\n", "make audit-differential || true\n", 1)
        bl = load_baseline()
        old = bl["matrix_line_original"]
        new = bl["matrix_line_consolidated"].replace(',"windows-latest"', "")
        digest = hashlib.sha256(restore_recorded_python_text(
            restore_recorded_router_text(mutated).replace(new, old, 1)).encode("utf-8")).hexdigest()
        self.assertNotEqual(digest, bl["satellites"]["audit"]["file_sha256"])
        with self.assertRaises(AssertionError):
            restore_recorded_router_text(text.replace(ROUTER_FIRST_STEP, "", 1))

    def test_contract_workflows_also_run_on_push_to_main(self):
        # #1733: direct pushes to main skipped these contracts entirely.
        for file in PUSH_TRIGGER_WORKFLOWS:
            with self.subTest(file=file):
                doc = yaml.safe_load(read(f".github/workflows/{file}"))
                on = doc.get("on", doc.get(True))
                self.assertEqual(on["pull_request"]["branches"], ["main"])
                self.assertEqual(on["push"], on["pull_request"])
                self.assertIn("workflow_dispatch", on)

    def test_original_macos_only_steps_are_classified_as_expected(self):
        bl = load_baseline()
        for key in NEW_FILES:
            raw = bl["satellites"][key]["steps"]
            self.assertEqual(bl["satellites"][key]["mac_step_indexes"], mac_applicable_indexes(raw), key)
            for i, s in enumerate(raw):
                c = strip_expr(s.get("if"))
                if i in bl["satellites"][key]["mac_step_indexes"]:
                    self.assertTrue(c == "" or c in STEP_OK_CONDITIONS, (key, c))


class ConsolidatedHttpWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(BASELINE_PATH, encoding="utf-8") as fh:
            cls.baseline = json.load(fh)
        with open(CONSOLIDATED_PATH, encoding="utf-8") as fh:
            cls.doc = yaml.safe_load(fh)
        on = cls.doc.get(True, cls.doc.get("on"))
        cls.on = on
        cls.jobs = cls.doc["jobs"]
        cls.mac = cls.jobs["macos-http"]
        cls.steps = cls.mac["steps"]

    def test_triggers_and_permissions(self):
        self.assertEqual(sorted(self.on.keys()), ["pull_request", "workflow_dispatch"])
        self.assertEqual(self.on["pull_request"]["branches"], ["main"])
        self.assertEqual(self.doc["permissions"], {"contents": "read"})
        self.assertEqual(self.doc["concurrency"]["cancel-in-progress"], True)

    def test_macos_job_shape_matches_baseline(self):
        self.assertEqual(self.mac["runs-on"], "xcode-27")
        self.assertEqual(self.mac["needs"], "select")
        self.assertEqual(self.mac["env"], self.baseline["job_env"])
        self.assertEqual(self.mac["defaults"], {"run": {"shell": "bash"}})
        self.assertIn("needs.select.result != 'success'", self.mac["if"])
        self.assertIn("needs.select.outputs.group_http != 'false'", self.mac["if"])
        self.assertIn("!cancelled()", self.mac["if"])

    def test_selector_job_outputs_every_http_satellite_and_fails_closed(self):
        self.assertEqual(validate_consolidated_http(self.doc, self.baseline), [])
        select = self.jobs["select"]
        step = [s for s in select["steps"] if s.get("id") == "select"][0]
        self.assertIn("selecting all satellites", step["run"])
        self.assertIn("ci_macos_satellites.py select", step["run"])
        self.assertIn("for k in group_http head origin", step["run"])

    def test_prologue_is_identical_to_baseline(self):
        by_name = {s.get("name"): s for s in self.steps}
        assert_step = by_name[ASSERT_NAME]
        self.assertEqual(mac_run_text(assert_step["run"]), mac_run_text(
            self._baseline_run(ORDER[0], ASSERT_NAME)))
        install = by_name["Install pinned Rust"]
        self.assertEqual(install["run"], self._baseline_run(ORDER[0], "Install pinned Rust"))
        self.assertNotIn("Set up pinned Go", by_name)
        self.assertEqual(by_name["Checkout code"]["with"], {"fetch-depth": 0, "persist-credentials": False})

    def _baseline_run(self, key, name):
        for step in self.baseline["satellites"][key]["steps"]:
            if step["name"] == name:
                return step["run"]
        raise KeyError((key, name))

    def test_every_baseline_macos_command_runs_in_order_under_its_selector(self):
        for key in ORDER:
            with self.subTest(satellite=key):
                base_steps = [s for s in self.baseline["satellites"][key]["steps"]
                              if s["name"] not in {ASSERT_NAME, "Checkout code",
                                                   "Set up pinned Python", "Install pinned Rust",
                                                   "Checkout candidate and frozen observations",
                                                   "Shared prologue complete"}
                              and not is_prologue(s)]
                expected_runs = [mac_run_text(s["run"]) for s in base_steps if s.get("run")]
                gate = f"needs.select.outputs.{key} != 'false'"
                gated = [s for s in self.steps
                         if gate in str(s.get("if", "")) and "reset worktree" not in str(s.get("name"))]
                actual_runs = [mac_run_text(s["run"]) for s in gated if s.get("run")]
                self.assertEqual(actual_runs, expected_runs)

    def test_artifacts_match_baseline_uploads(self):
        for key in ORDER:
            base_uploads = [s for s in self.baseline["satellites"][key]["steps"]
                            if (s.get("uses") or "").startswith("actions/upload-artifact")]
            gate = f"needs.select.outputs.{key} != 'false'"
            new_uploads = [s for s in self.steps
                           if (s.get("uses") or "").startswith("actions/upload-artifact")
                           and gate in str(s.get("if", ""))]
            self.assertEqual(len(base_uploads), 1, key)
            self.assertEqual(len(new_uploads), 1, key)
            base_with = {k: mac_run_text(v) if isinstance(v, str) else v
                         for k, v in base_uploads[0]["with"].items()}
            self.assertEqual(new_uploads[0]["with"], base_with, key)

    def test_steps_are_gated_and_chained(self):
        for step in self.steps:
            name = step.get("name", "")
            if name in {ASSERT_NAME, "Checkout code", "Set up pinned Python",
                        "Install pinned Rust", "Checkout candidate and frozen observations",
                         "Shared prologue complete"}:
                continue
            cond = str(step.get("if", ""))
            self.assertIn("!cancelled()", cond, name)
            self.assertIn("needs.select.outputs.", cond, name)
            if "steps.prologue.outcome == 'success'" not in cond and "reset worktree" not in name \
                    and not (step.get("uses") or "").startswith("actions/upload-artifact"):
                self.assertRegex(cond, r"steps\.[A-Za-z0-9_-]+\.outcome == 'success'", name)

    def test_no_unresolved_matrix_references(self):
        for step in self.steps:
            run = step.get("run") or ""
            self.assertNotIn("matrix.os", run)


class ConsolidatedGroupWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bl = load_baseline()
        with open(GROUP_PATH, encoding="utf-8") as fh:
            cls.doc = yaml.safe_load(fh)
        cls.on = cls.doc.get(True, cls.doc.get("on"))

    def test_triggers_permissions_and_concurrency(self):
        self.assertEqual(sorted(self.on.keys()), ["pull_request", "workflow_dispatch"])
        self.assertEqual(self.on["pull_request"]["branches"], ["main"])
        self.assertEqual(self.doc["permissions"], {"contents": "read"})
        self.assertEqual(self.doc["concurrency"]["group"], "${{ github.workflow }}-${{ github.ref }}")
        self.assertEqual(self.doc["concurrency"]["cancel-in-progress"], True)

    def test_select_job_outputs_every_satellite_and_group(self):
        self.assertEqual(validate_select_job(self.doc, self.bl), [])

    def test_select_job_fallback_lists_every_output(self):
        select = self.doc["jobs"]["select"]
        step = [s for s in select["steps"] if s.get("id") == "select"][0]
        for key in list(NEW_FILES) + [f"group_{g}" for g in GROUP_NAMES]:
            self.assertIn(key, step["run"])

    def test_each_group_job_is_valid_against_baseline(self):
        for group in GROUP_NAMES:
            with self.subTest(group=group):
                self.assertEqual(validate_group(self.doc, group, self.bl), [])

    def test_group_membership_covers_each_new_satellite_once(self):
        members = [k for g in GROUP_NAMES for k in self.bl["groups"][g]["satellites"]]
        self.assertEqual(sorted(members), sorted(NEW_FILES))

    def test_group_job_env_is_the_intersection_of_member_envs(self):
        for group in GROUP_NAMES:
            members = self.bl["groups"][group]["satellites"]
            envs = [self.bl["satellites"][k]["job_env"] for k in members]
            inter = {k: v for k, v in envs[0].items() if all(e.get(k) == v for e in envs[1:])}
            self.assertEqual(self.bl["groups"][group]["job_env"], inter, group)
            self.assertEqual(self.doc["jobs"][self.bl["groups"][group]["job_id"]].get("env") or {}, inter)


class GroupMutationTests(unittest.TestCase):
    """Each mutation of a valid group job must be rejected by validate_group."""

    @classmethod
    def setUpClass(cls):
        cls.bl = load_baseline()
        with open(GROUP_PATH, encoding="utf-8") as fh:
            cls.base_doc = yaml.safe_load(fh)

    def mutate(self, group, fn):
        doc = copy.deepcopy(self.base_doc)
        job = doc["jobs"][self.bl["groups"][group]["job_id"]]
        fn(job)
        return validate_group(doc, group, self.bl)

    @staticmethod
    def index_by_id(job, step_id):
        hits = [i for i, s in enumerate(job["steps"]) if s.get("id") == step_id]
        assert len(hits) == 1, step_id
        return hits[0]

    @staticmethod
    def upload_index(job, sat):
        hits = [i for i, s in enumerate(job["steps"])
                if (s.get("uses") or "").startswith("actions/upload-artifact")
                and f"needs.select.outputs.{sat} " in str(s.get("if", ""))]
        assert len(hits) == 1, sat
        return hits[0]

    def test_baseline_document_is_valid(self):
        for group in GROUP_NAMES:
            self.assertEqual(validate_group(self.base_doc, group, self.bl), [])

    def test_dropped_command_is_rejected(self):
        def fn(job):
            del job["steps"][self.index_by_id(job, "audit-2")]
        self.assertTrue(self.mutate("rest", fn))

    def test_altered_command_is_rejected(self):
        def fn(job):
            i = self.index_by_id(job, "mcp_process-3")
            job["steps"][i]["run"] = job["steps"][i]["run"].replace(
                "make mcp-ordered-fixtures-check", "make mcp-ordered-fixtures-check-x")
        self.assertTrue(self.mutate("mcp", fn))

    def test_dropped_step_env_override_is_rejected(self):
        def fn(job):
            # mcp_process-3 carries SYMVAULT_TEST_KEYRING=memory from the original step
            i = self.index_by_id(job, "mcp_process-3")
            self.assertEqual(job["steps"][i]["env"]["SYMVAULT_TEST_KEYRING"], "memory")
            job["steps"][i]["env"].pop("SYMVAULT_TEST_KEYRING")
        self.assertTrue(self.mutate("mcp", fn))

    def test_removed_gate_is_rejected(self):
        def fn(job):
            i = self.index_by_id(job, "kdf_policy-1")
            job["steps"][i]["if"] = job["steps"][i]["if"].replace("!cancelled() && ", "")
        self.assertTrue(self.mutate("rest", fn))

    def test_gate_pointing_at_another_satellite_is_rejected(self):
        def fn(job):
            i = self.index_by_id(job, "vault_read_policy-1")
            job["steps"][i]["if"] = job["steps"][i]["if"].replace(
                "needs.select.outputs.vault_read_policy", "needs.select.outputs.kdf_policy")
        self.assertTrue(self.mutate("rest", fn))

    def test_dropped_reset_is_rejected(self):
        def fn(job):
            del job["steps"][self.index_by_id(job, "reset-vault_read_policy")]
        self.assertTrue(self.mutate("rest", fn))

    def test_dropped_upload_is_rejected(self):
        def fn(job):
            del job["steps"][self.upload_index(job, "vault_read_policy")]
        self.assertTrue(self.mutate("rest", fn))

    def test_explicit_upload_made_chained_is_rejected(self):
        def fn(job):
            i = self.upload_index(job, "cli_artifacts")
            job["steps"][i]["if"] = job["steps"][i]["if"].replace(
                " }}", " && steps.cli_artifacts-1.outcome == 'success' }}")
        self.assertTrue(self.mutate("rest", fn))

    def test_extra_key_is_rejected(self):
        def fn(job):
            job["steps"][self.index_by_id(job, "audit-1")]["continue-on-error"] = True
        self.assertTrue(self.mutate("rest", fn))

    def test_job_env_drift_is_rejected(self):
        def fn(job):
            job["env"]["RUST_TEST_THREADS"] = "1"
        self.assertTrue(self.mutate("broker", fn))

    def test_wrong_timeout_is_rejected(self):
        def fn(job):
            job["timeout-minutes"] = 360
        self.assertTrue(self.mutate("mcp", fn))

    def test_missing_macos_condition_is_rejected(self):
        def fn(job):
            # cli_artifacts' "Install native macOS shells" step is gated by runner.os == 'macOS'
            i = [k for k, s in enumerate(job["steps"]) if s.get("id") == "cli_artifacts-2"][0]
            self.assertIn("runner.os == 'macOS'", job["steps"][i]["if"])
            job["steps"][i]["if"] = job["steps"][i]["if"].replace(" && runner.os == 'macOS'", "")
        self.assertTrue(self.mutate("rest", fn))

    def test_group_job_without_select_gate_is_rejected(self):
        def fn(job):
            job["if"] = "${{ always() }}"
        self.assertTrue(self.mutate("broker", fn))


class SelectorOutputTests(unittest.TestCase):
    def test_write_output_lists_every_key_and_any(self):
        import tempfile
        sel = load_selector()
        decisions = sel.select("pull_request", ["Cargo.lock"])
        with tempfile.NamedTemporaryFile("w", delete=False) as fh:
            path = fh.name
        try:
            sel.write_output("pull_request", decisions, path)
            with open(path, encoding="utf-8") as fh:
                text = fh.read()
        finally:
            os.unlink(path)
        lines = dict(line.split("=", 1) for line in text.strip().splitlines())
        self.assertEqual(set(lines), {"any"} | set(sel.OUTPUT_KEYS))
        self.assertEqual(lines["group_http"], "true")
        self.assertEqual(lines["group_mcp"], "true")


if __name__ == "__main__":
    unittest.main(verbosity=2)
