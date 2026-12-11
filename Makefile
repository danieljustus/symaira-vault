.PHONY: ffi-release-symbols ios-shim-check keyring-key-fixtures-check biometric-fixtures-check biometric-differential all build install test test-fast test-coverage test-coverage-html test-core test-vault test-config test-crypto cover clean lint fmt fmt-check completions manpages release-manpages release-contract release-contract-selftest rust-cli manpages-differential port-fixtures-check core-fixtures-check quota-fixtures-check policy-fixtures-check store-metadata-fixtures-check rust-007-fixtures-check rust-007-differential config-session-differential sync-io-differential git-io-differential pairing-fixtures-check pairing-differential crypto-differential port-contract store-differential audit-fixtures-check audit-differential rust-build rust-check rust-lint rust-test rust-miri rust-features rust-coverage rust-security rust-fuzz-lock rust-fuzz-lock-sync rust-fuzz-smoke rust-fuzz rust-gates rust-gates-core help docs-check ffi-fixtures-check ffi-differential ffi-xcframework ffi-ios-simulator-test ffi-wrapper-drift-check ffi-wrapper-sync deps

# Variables
# R6-M5: derive default output paths from this Makefile, not the caller's cwd.
REPO_ROOT := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))
BINARY_NAME := symvault
CARGO := cargo
# Cargo replays of the fixture rows below use the in-memory keyring; select it
# in Make so no target touches a host keychain.
MEMORY_KEYRING_TARGETS := \
	port-fixtures-check \
	keyring-key-fixtures-check \
	quota-fixtures-check \
	policy-fixtures-check \
	mcp-init-fixtures-check \
	mcp-stdio-fixtures-check \
	mcp-http-init-fixtures-check \
	mcp-http-init-fixtures-run mcp-http-init-differential mcp-render-differential mcp-call-fixtures-check \
	rust-007-fixtures-check
$(MEMORY_KEYRING_TARGETS): export SYMVAULT_TEST_KEYRING := memory

# Keep harness binary paths aligned with Cargo's externally provided target dir.
# Default is absolute so a CI job never creates a relative `target/` in the
# checkout by accident (R6-M5); an explicit override still wins.
CARGO_TARGET_DIR ?= $(REPO_ROOT)/target
# Cargo must receive command-line overrides through the environment too.
export CARGO_TARGET_DIR
MIRI_TOOLCHAIN := nightly-2026-09-03
MIRI_TARGET_DIR := target/miri-2026-09-03
MIRI_FLAGS := -Zmiri-disable-isolation
# The workspace suite runs as a test process: memory keyring, fixture-backed
# gate, no system sheet (the per-command prefix every local v1 gate used).
RUST_TEST_ENV := CI=1 SYMVAULT_TEST_KEYRING=memory
MIRI_TEST_ARGS := --skip config::tests:: --skip config_typed::tests:: --skip config_secrets:: --skip go_yaml_depth::
RUST_FUZZ_TOOLCHAIN := nightly-2026-09-03
# Every cargo-fuzz target in fuzz/fuzz_targets (override to run a subset).
RUST_FUZZ_TARGETS ?= age_envelope import_csv import_csv_mapping import_bitwarden import_1pux import_cxf import_pass_entry import_normalize_path
RUST_FUZZ_RUNS ?= 128
RUST_FUZZ_MAX_TOTAL_TIME ?= 10
RUST_FUZZ_MAX_LEN ?= 4096
RUST_FUZZ_TIMEOUT ?= 5
RUST_FUZZ_RSS_LIMIT_MB ?= 512
RUST_FUZZ_DIR := fuzz
RUST_FUZZ_MANIFEST := $(RUST_FUZZ_DIR)/Cargo.toml
RUST_FUZZ_LOCK := $(RUST_FUZZ_DIR)/Cargo.lock
RUST_FUZZ_DENY := $(RUST_FUZZ_DIR)/deny.toml
COVERAGE_DIR := coverage
# cargo-llvm-cov's default profile name contains %p, so every process the CLI
# differential tests spawn writes its own profraw file (tens of GB per run,
# #1601). %4m merges online into four pool files per instrumented binary.
COVERAGE_PROFILE_FILE_NAME ?= symaira-vault-%4m.profraw
COVERAGE_FILE := $(COVERAGE_DIR)/coverage.out
COVERAGE_HTML := $(COVERAGE_DIR)/coverage.html
PREFIX ?= /usr/local
DESTDIR ?=

# Default target
all: build

# Version info (stamped into the release binary by rust-cli)
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")

# Build the release binary and copy it to ./$(BINARY_NAME) (the macOS client
# embeds ../symvault; see client/project.yml).
build: rust-cli
	cp -f $(RUST_RELEASE_BINARY) $(BINARY_NAME)

# Run all tests (nextest + doctests)
test: rust-test

# Run all tests with the plain cargo harness
test-fast:
	$(RUST_TEST_ENV) $(CARGO) test --workspace --all-features --locked

# Run tests with coverage
test-coverage: rust-coverage

# Generate HTML coverage report
test-coverage-html:
	$(RUST_TEST_ENV) LLVM_PROFILE_FILE_NAME='$(COVERAGE_PROFILE_FILE_NAME)' $(CARGO) llvm-cov nextest --workspace --all-features --locked --html --output-dir $(COVERAGE_DIR)
	@echo "HTML coverage report saved to $(COVERAGE_HTML)"

# Run tests for core crates only (store, core, crypto)
test-core:
	$(CARGO) test -p symvault-store -p symvault-core -p symvault-crypto --locked

# Run specific crate tests
test-vault:
	$(CARGO) test -p symvault-store --locked

test-config:
	$(CARGO) test -p symvault-core --locked

test-crypto:
	$(CARGO) test -p symvault-crypto --locked

# Coverage report (same as test-coverage)
cover: rust-coverage

# Clean local build outputs, coverage files and scratch directories. Cargo's
# target directory is shared with other worktrees; clear it deliberately with
# `cargo clean`, never from here.
clean:
	rm -f $(BINARY_NAME) *.test *.out coverage*.out *_output.txt
	rm -rf $(COVERAGE_DIR) dist/ coverage.html vault_coverage.html

# Run linter (rustfmt + clippy with warnings denied)
lint: rust-lint

# Format code
fmt:
	$(CARGO) fmt --all

# Check formatting (fails if rustfmt would change files)
fmt-check:
	$(CARGO) fmt --all -- --check

# Install binary
install: rust-cli
	install -d $(DESTDIR)$(PREFIX)/bin
	install -m 755 $(RUST_RELEASE_BINARY) $(DESTDIR)$(PREFIX)/bin/$(BINARY_NAME)

# Rust symvault CLI for the host, built in the release profile. The release
# pipeline (.goreleaser.yml) uses it; SYMVAULT_VERSION
# is the only build-time stamp the Rust CLI reads (crates/symvault-cli/src/main.rs).
RUST_RELEASE_BINARY := $(CARGO_TARGET_DIR)/release/symvault
SYMVAULT_VERSION ?= $(patsubst v%,%,$(VERSION))

.PHONY: rust-cli
rust-cli:
	SYMVAULT_VERSION="$(SYMVAULT_VERSION)" $(CARGO) build --release --locked -p symvault-cli --bin symvault

# Release gate: run only inside an unprivileged Linux Docker container.
# Point at the actual release-profile binary; this target never builds a double.
LINUX_APPROVAL_BIN ?= $(RUST_RELEASE_BINARY)
.PHONY: linux-approval-acceptance
linux-approval-acceptance:
	python3 -I -B scripts/rust-port/linux_approval_acceptance.py "$(LINUX_APPROVAL_BIN)"

# Generator for completions and manual pages. A release-profile macOS binary
# refuses every command outside the signed wrapper before parsing its
# arguments (§4.2.6), so the release job on macOS cannot run it bare. The
# debug profile compiles that refusal out and is the binary the completion and
# manpage differentials already check, so its output is the shipped output.
# Only the generated text is used; the shipped binary stays the release build.
RUST_GENERATOR_BINARY := $(CARGO_TARGET_DIR)/debug/symvault

.PHONY: rust-cli-generator
rust-cli-generator:
	SYMVAULT_VERSION="$(SYMVAULT_VERSION)" $(CARGO) build --locked -p symvault-cli --bin symvault

# Generate shell completions
completions: rust-cli-generator
	@mkdir -p completions
	$(RUST_GENERATOR_BINARY) completion bash > completions/symvault.bash
	$(RUST_GENERATOR_BINARY) completion zsh > completions/symvault.zsh
	$(RUST_GENERATOR_BINARY) completion fish > completions/symvault.fish

# Generate manual pages
manpages: rust-cli-generator
	@mkdir -p docs/man
	$(RUST_GENERATOR_BINARY) generate manpages docs/man

# Generate release manuals in ignored output so GoReleaser does not dirty docs/man.
# MAN_DIR is overridden by `make release-contract`, which keeps dist/ outside the repo.
MAN_DIR ?= dist/man
release-manpages: rust-cli-generator
	@mkdir -p $(MAN_DIR)
	$(RUST_GENERATOR_BINARY) generate manpages $(MAN_DIR)

# DIST-001/002: snapshot the release pipeline into an external dist dir and
# check names, members, checksums, packages, MCPB, SBOM and native runs.
RELEASE_CONTRACT_DIST ?= /Volumes/1TB_NVMe_SN850X/Dev/Symaira_Dev/builds/symaira-vault/dist
.PHONY: release-contract
release-contract:
	python3 scripts/rust-port/release_contract.py --dist "$(RELEASE_CONTRACT_DIST)"

# Self-test of the checker on a synthetic dist (no build, no docker, no disk):
# it must accept a well-formed dist and reject every tamper control.
release-contract-selftest:
	python3 scripts/rust-port/test_release_contract.py
	python3 scripts/test_supported_platforms.py
	python3 -B scripts/test_record_standalone_evidence.py

# VALUE-001 value gate (Go-free, stdlib Python; measured and reported, decision
# D5). Measures stripped release binaries, never builds them: pass the Go
# release binary and the Rust release binary, e.g.
#   make value-gate GO_BIN=/path/symvault-go RUST_BIN=target/release/symvault
# Refuses to run when the host 1-min load average is above 4. Set
# VALUE_GATE_ENFORCE=1 to make a missed rule exit non-zero.
GO_BIN ?=
RUST_BIN ?= target/release/symvault
VALUE_GATE_OUT ?= target/value-gate/value-gate.json
VALUE_GATE_FLAGS ?=
.PHONY: value-gate value-gate-selftest
value-gate:
	@test -n "$(GO_BIN)" || { echo "value-gate: set GO_BIN=<Go release binary> (RUST_BIN defaults to $(RUST_BIN))" >&2; exit 2; }
	python3 -B scripts/rust-port/valuegate.py measure --go "$(GO_BIN)" --rust "$(RUST_BIN)" --out "$(VALUE_GATE_OUT)" $(VALUE_GATE_FLAGS)
	python3 -B scripts/rust-port/valuegate.py check "$(VALUE_GATE_OUT)" $(if $(VALUE_GATE_ENFORCE),,--report-only)

# Unit tests of the value gate on fake shell-script binaries (no build, no Go).
value-gate-selftest:
	python3 -B scripts/rust-port/test_valuegate.py

# V1 S11a: declarative surfaces, actual CLI registrations, compiler privacy,
# and an exact negative release diagnostic for every shipping adapter.
.PHONY: value-inventory-check
value-inventory-check:
	python3 -B scripts/rust-port/value_inventory_check.py
	CI=1 SYMVAULT_TEST_KEYRING=memory $(CARGO) test --locked -p symvault-cli --bin symvault value_inventory::tests
	CI=1 SYMVAULT_TEST_KEYRING=memory $(CARGO) test --locked -p symvault-cli --bin symvault a_required_gate_refuses_the_reveal_without_a_sheet
	CI=1 SYMVAULT_TEST_KEYRING=memory $(CARGO) test --locked -p symvault-cli --test s6_cli_gate a_required_vault_refuses_device_pair_and_accept
	CI=1 SYMVAULT_TEST_KEYRING=memory $(CARGO) test --locked -p symvault-mcp --test value_gate_matrix tm1_every_gated_tool_prompts_once_per_call_and_never_remembers
	CI=1 SYMVAULT_TEST_KEYRING=memory $(CARGO) test --locked -p symvault-mcp --test egress_broker egress_without_approval_does_not_contact_upstream_or_expose_a_canary
	CI=1 SYMVAULT_TEST_KEYRING=memory $(CARGO) test --locked -p symvault-ffi --test list_entries_metadata
	CI=1 SYMVAULT_TEST_KEYRING=memory $(CARGO) test --locked -p symvault-store --test approval_visibility
	CI=1 SYMVAULT_TEST_KEYRING=memory python3 -B scripts/rust-port/value_inventory_release_check.py $(CARGO)
	CI=1 SYMVAULT_TEST_KEYRING=memory python3 -B scripts/rust-port/value_inventory_raw_api_check.py $(CARGO)
	CI=1 SYMVAULT_TEST_KEYRING=memory $(MAKE) --no-print-directory ffi-release-symbols

# S19-C2: no release artifact may carry the `SYMVAULT_TEST_GATE_KEY` seam.
# Builds the release CLI and proves the variable name is absent from it, proves
# a release build with the `test-gate-key` feature refuses to compile (CLI and
# the library the FFI/MCP artifacts link), then runs one sealed pending flow
# against a seam-enabled debug binary (exit 5 `approval_unavailable`, i.e. the
# record verified) and against the release binary (exit 9 `oauth_flow_invalid`,
# i.e. the override was ignored). The second run is what stops the check from
# passing vacuously. Never touches the login keychain.
S19_TEST_GATE_KEY_LOG_DIR ?= $(CARGO_TARGET_DIR)/s19-gate-key-check
S19_GATE_KEY_CARGO ?= $(CARGO)
.PHONY: s19-test-gate-key-release-check
s19-test-gate-key-release-check:
	@mkdir -p "$(S19_TEST_GATE_KEY_LOG_DIR)"
	python3 -B scripts/rust-port/test_gate_key_release_check.py \
		--cargo '$(S19_GATE_KEY_CARGO)' \
		--log-dir "$(S19_TEST_GATE_KEY_LOG_DIR)"

# Frozen oracle fixtures for the Rust port. They are verified, never regenerated, by
# `make fixtures-verify` (sha256 manifest + git-resolvable oracle pins). The generators
# live at tag legacy/go-oracle; see docs/rust-port/go-oracle-archive.md.
KEYRING_KEY_FIXTURE := testdata/port/session/keyring-keys.json
BIOMETRIC_FIXTURE := testdata/port/session/biometric.json
PORT_CLI_FIXTURE := testdata/port/cli/command-tree.json
PORT_CLI_CASES := testdata/port/cli/cases.json
PORT_ERROR_FIXTURE := testdata/port/core/error-contract.json
PORT_SECRET_REF_FIXTURE := testdata/port/core/secret-ref-contract.json
PORT_REDACT_FIXTURE := testdata/port/core/redact-contract.json
PORT_CRYPTO_FIXTURE := testdata/port/core/password-totp-contract.json
PORT_QUOTA_FIXTURE := testdata/port/core/quota-contract.json
PORT_POLICY_FIXTURE := testdata/port/core/policy-contract.json
PORT_MCP_INIT_FIXTURE := testdata/port/mcp/initialize.json
PORT_MCP_HTTP_INIT_FIXTURE := testdata/port/mcp/http-initialize.json
PORT_MCP_HTTP_RATELIMIT_FIXTURE := testdata/port/mcp/http-ratelimit.json
PORT_MCP_STDIO_FIXTURE := testdata/port/mcp/stdio-hygiene.json
PORT_GIT_WINNER_FIXTURE := testdata/port/sync/version-winner.json
PORT_GIT_OFFLINE_FIXTURE := testdata/port/sync/git-offline.json
CFG_PATH_FIXTURE := testdata/port/config/paths.json
CFG_BYTES_FIXTURE := testdata/port/config/bytes.json
CFG_PRECEDENCE_FIXTURE := testdata/port/config/precedence.json
CFG_SECTIONS_FIXTURE := testdata/port/config/sections.json
PORT_SYNC_FIXTURE := testdata/port/sync/sync.json
PORT_PAIRING_FIXTURE := testdata/port/pairing/contract.json
PORT_CONFIG_FIXTURE := testdata/port/config/contract.json
PORT_SESSION_FIXTURE := testdata/port/session/contract.json
PORT_PLATFORM_FIXTURE := testdata/port/platform/contract.json
PORT_PERSISTENT_QUOTA_FIXTURE := testdata/port/quotas/contract.json
RUST_BINARY := $(CARGO_TARGET_DIR)/debug/symvault
PORT_CONTRACT_VERSION ?= v0.0.0-port

port-fixtures-check:
	$(MAKE) --no-print-directory fixtures-verify FIXTURE="$(PORT_CLI_FIXTURE)"

keyring-key-fixtures-check:
	$(MAKE) --no-print-directory fixtures-verify FIXTURE="$(KEYRING_KEY_FIXTURE)"
	$(CARGO) test -p symvault-core --test keyring_keys_contract --locked

biometric-fixtures-check:
	$(MAKE) --no-print-directory fixtures-verify FIXTURE="$(BIOMETRIC_FIXTURE)"

# One cargo invocation per target: a positional test filter applies to every
# target of a `cargo test` run, so `--lib keychain_status --test biometric_contract`
# filtered the whole contract replay away ("0 passed; 10 filtered out") and the
# gate stayed green. The integration targets therefore run without a filter.
biometric-differential: biometric-fixtures-check
	$(CARGO) test -p symvault-core --lib --locked keychain_status
	$(CARGO) test -p symvault-core --test biometric_contract --locked
	$(CARGO) test -p symvault-platform --test native_biometric_item --locked

quota-fixtures-check:
	$(MAKE) --no-print-directory fixtures-verify FIXTURE="$(PORT_QUOTA_FIXTURE)"

core-fixtures-check: quota-fixtures-check
	$(MAKE) --no-print-directory fixtures-verify FIXTURE="$(PORT_ERROR_FIXTURE) $(PORT_SECRET_REF_FIXTURE) $(PORT_REDACT_FIXTURE) $(PORT_CRYPTO_FIXTURE)"

store-metadata-fixtures-check:
	$(MAKE) --no-print-directory fixtures-verify FIXTURE="testdata/port/store/metadata.json"

pairing-fixtures-check:
	$(MAKE) --no-print-directory fixtures-verify FIXTURE="$(PORT_PAIRING_FIXTURE)"

pairing-differential: pairing-fixtures-check
	$(CARGO) test -p symvault-sync --test pairing_contract --locked
	$(CARGO) test -p symvault-sync --lib --locked

.PHONY: device-session-fixtures-check device-session-differential
device-session-fixtures-check:
	$(MAKE) --no-print-directory fixtures-verify FIXTURE="testdata/port/device_sessions/contract.json"

device-session-differential: device-session-fixtures-check
	$(CARGO) test -p symvault-sync --test device_sessions_contract --locked
	$(CARGO) test -p symvault-sync --lib --locked

# APPROVAL-001 frozen local-approval-CLI contract. approvalgen records the real
# Go LocalHTTPHandler + Go CLI exchanges (pinned oracle sources, fixed certs);
# the replay needs no Go and is the evidence that survives Go removal.
.PHONY: approval-fixtures-check approval-replay
approval-fixtures-check:
	$(MAKE) --no-print-directory fixtures-verify FIXTURE="testdata/port/approval/queue.json testdata/port/approval/certs"

approval-replay:
	$(CARGO) test -p symvault-cli --test approval_queue_replay --locked

# APPROVAL-001 end to end: the Rust CLI against the production Rust listener
# (seeded queue, TLS and mTLS) and against a real `symvault mcp` process, plus
# the mTLS settings refusals frozen from the real Go `symvault mcp` by
# approvaltlsgen (pinned oracle sources). The e2e needs no Go.
.PHONY: approval-tls-fixtures-check approval-e2e
approval-tls-fixtures-check:
	$(MAKE) --no-print-directory fixtures-verify FIXTURE="testdata/port/approval/mtls_settings.json testdata/port/approval/certs"

approval-e2e:
	$(CARGO) test -p symvault-cli --test approval_e2e --locked

# APPROVAL-001 device-token /api/v1/approvals endpoint. deviceapprovalgen records
# the real Go HTTPHandler + DeviceSessionStore behind Go's ServeMux; the replay
# drives the Rust MCP HTTP server with the same scenarios and needs no Go.
.PHONY: device-approval-fixtures-check device-approval-replay
device-approval-fixtures-check:
	$(MAKE) --no-print-directory fixtures-verify FIXTURE="testdata/port/approval/device-approvals.json"

device-approval-replay:
	$(CARGO) test -p symvault-mcp --test device_approvals_replay --locked

# PAIRING-001 / APPROVAL-001 server-side device enrollment routes
# (/api/v1/devices/enroll-code and /enroll). deviceenrollgen records the real Go
# handlers over the real pairing.TokenStore and DeviceSessionStore behind Go's
# ServeMux (about 4 s of real-clock pauses); the replay drives the Rust MCP HTTP
# server with the same scenarios and needs no Go. Throttling of both routes is
# recorded by http002ratelimitgen (mcp-http-ratelimit-differential).
.PHONY: device-enroll-fixtures-check device-enroll-replay
device-enroll-fixtures-check:
	$(MAKE) --no-print-directory fixtures-verify FIXTURE="testdata/port/approval/device-enroll.json"

device-enroll-replay:
	$(CARGO) test -p symvault-mcp --test device_enroll_replay --locked

.PHONY: device-list-differential
DEVICE_LIST_REPORT ?= $(CARGO_TARGET_DIR)/device-list-differential-$(shell date -u +%Y%m%dT%H%M%SZ).json
device-list-differential:
	PYTHONDONTWRITEBYTECODE=1 python3 scripts/rust-port/test_device_list_differential.py
	$(CARGO) build -p symvault-cli --locked
	python3 scripts/rust-port/device_list_differential.py --rust "$(RUST_BINARY)" --report "$(DEVICE_LIST_REPORT)"

sync-io-differential: export-differential export-cli-differential restore-errors-differential cxf-import-differential onepass-import-differential zip-errors-differential pass-gpg-differential csv-import-differential pairing-fixtures-check git-io-differential
	$(MAKE) --no-print-directory fixtures-verify FIXTURE="$(PORT_SYNC_FIXTURE)"
	# Other sync integration suites already run through the prerequisites above.
	$(CARGO) test -p symvault-sync --all-features --locked --lib \
		--test contracts --test pairing_contract --test version_winner_contract --test git_offline_contract

# Go-free replay verification of the frozen oracle fixtures (replaces every Go
# generator --check): sha256 manifest (testdata/port/FROZEN.sha256), git-resolvable
# oracle pins held by a branch or tag, digests rebuilt from git blobs.
#   make fixtures-verify                      # whole frozen set
#   make fixtures-verify FIXTURE="path [path...]"  # only these files/directories
# The coordinator regenerates the manifests at the freeze:
#   python3 scripts/rust-port/fixtures_verify.py --write
FIXTURE ?=
.PHONY: fixtures-verify
fixtures-verify:
	python3 -B scripts/rust-port/fixtures_verify.py $(FIXTURE)

oracle-reachability-check:
	./scripts/rust-port/check_oracle_reachability.sh

cfg-precedence-fixtures-check:
	$(MAKE) --no-print-directory fixtures-verify FIXTURE="$(CFG_PRECEDENCE_FIXTURE)"
	$(CARGO) test -p symvault-core --test config_precedence_contract --locked

.PHONY: cfg-overrides-fixtures-check
cfg-overrides-fixtures-check:
	$(MAKE) --no-print-directory fixtures-verify FIXTURE="testdata/port/config/overrides.json"
	$(CARGO) test -p symvault-cli --bin symvault config_override_tests:: --locked -- --nocapture

cfg-sections-fixtures-check:
	$(MAKE) --no-print-directory fixtures-verify FIXTURE="$(CFG_SECTIONS_FIXTURE)"
	$(CARGO) test -p symvault-core --test config_sections_contract --test config_sections_process_guard --locked

cfg-bytes-fixtures-check:
	$(MAKE) --no-print-directory fixtures-verify FIXTURE="$(CFG_BYTES_FIXTURE)"
	$(CARGO) test -p symvault-core --test config_bytes_contract --locked

cfg-fixtures-check:
	$(MAKE) --no-print-directory fixtures-verify FIXTURE="$(CFG_PATH_FIXTURE)"
	$(CARGO) test -p symvault-core --test config_paths_contract --locked

mcp-init-fixtures-check:
	$(MAKE) --no-print-directory fixtures-verify FIXTURE="$(PORT_MCP_INIT_FIXTURE)"

# MCP-001 differential: the Go corpus replayed against the Rust transport.
mcp-init-differential: mcp-init-fixtures-check
	$(CARGO) test -p symvault-mcp --test initialize_contract --locked

# Replays the committed Go probe observation (keyring isolation of the HTTP fixture generator, macOS only) and
# authenticates the HTTP initialize fixture bytes; there is no generate mode in this tree.
.PHONY: mcp-http-init-fixtures-check mcp-http-init-fixtures-run mcp-http-init-differential
mcp-http-init-fixtures-check: mcp-ordered-fixtures-check
	PYTHONDONTWRITEBYTECODE=1 python3 scripts/rust-port/test_http001init_isolation.py

mcp-http-init-fixtures-run: mcp-http-init-fixtures-check

mcp-http-init-differential: mcp-http-init-fixtures-check
	$(CARGO) test -p symvault-mcp --lib http::tests --locked
	$(CARGO) test -p symvault-mcp --test http_initialize --locked

# HTTP-001/HTTP-002 per-client rate limiter. The producer verifies every declared
# production source against its pin (b1da45d1), so generation needs a checkout
# whose limiter sources are unchanged; the check is non-writing, uses a short
# real clock (about 10 s of sleeps) and is not part of port-contract.
# PLATFORM-002 / ADR 0034 item 29: the MCP anomaly detector. anomalygen records
# the real internal/anomaly detector (rate, off-hours, canary, sweep, tool
# chain) plus source-bound dispatch facts at the ordered reference
# mcp-anomaly-ordered-v1 (24acdb08); the replay and process tests need no Go.
.PHONY: mcp-anomaly-fixtures-check mcp-anomaly-replay
mcp-anomaly-fixtures-check:
	$(MAKE) --no-print-directory fixtures-verify FIXTURE="testdata/port/mcp/anomaly-detector.json"

mcp-anomaly-replay: mcp-anomaly-fixtures-check
	$(CARGO) test -p symvault-mcp --test anomaly_replay --test anomaly_dispatch --locked

.PHONY: mcp-http-ratelimit-fixtures-check mcp-http-ratelimit-differential
mcp-http-ratelimit-fixtures-check:
	$(MAKE) --no-print-directory fixtures-verify FIXTURE="$(PORT_MCP_HTTP_RATELIMIT_FIXTURE)"

mcp-http-ratelimit-differential: mcp-http-ratelimit-fixtures-check
	$(CARGO) test -p symvault-mcp --lib ratelimit::tests --locked
	$(CARGO) test -p symvault-mcp --test http_ratelimit --locked

# HTTP-003 paired production-handler and Rust adapter lifecycle contracts.
.PHONY: mcp-oauth-contract
# Go-free: the Go serverbootstrap OAuth tests were the oracle; the Rust tests below are the contract.
mcp-oauth-contract:
	$(CARGO) test -p symvault-mcp --lib oauth::tests --locked
	$(CARGO) test -p symvault-mcp --lib http::tests::authorization_server_discovery_is_reachable_through_oauth_listener --locked

mcp-stdio-fixtures-check:
	$(MAKE) --no-print-directory fixtures-verify FIXTURE="$(PORT_MCP_STDIO_FIXTURE)"

# MCP-004 differential: the hostile-frame corpus replayed against Rust.
mcp-stdio-differential: mcp-stdio-fixtures-check
	$(CARGO) test -p symvault-mcp --test stdio_hygiene_contract --locked

git-winner-fixtures-check:
	$(MAKE) --no-print-directory fixtures-verify FIXTURE="$(PORT_GIT_WINNER_FIXTURE)"

# GIT-003 differential: the version-winner corpus replayed against Rust.
git-winner-differential: git-winner-fixtures-check
	$(CARGO) test -p symvault-sync --test version_winner_contract --locked

# GIT-002 productive transport/cleanup cases replaying the source-bound Go fixture.
git-io-differential:
	$(MAKE) --no-print-directory fixtures-verify FIXTURE="testdata/port/sync/git-io.json"
	$(CARGO) test -p symvault-sync --test git_io_gaps --locked -- --test-threads=1

git-offline-fixtures-check:
	$(MAKE) --no-print-directory fixtures-verify FIXTURE="$(PORT_GIT_OFFLINE_FIXTURE)"

# GIT-002 differential: the offline-classification corpus replayed against Rust.
git-offline-differential: git-offline-fixtures-check
	$(CARGO) test -p symvault-sync --test git_offline_contract --locked

policy-fixtures-check:
	$(MAKE) --no-print-directory fixtures-verify FIXTURE="$(PORT_POLICY_FIXTURE)"

rust-007-fixtures-check: config-profile-fixtures-check
	$(MAKE) --no-print-directory fixtures-verify FIXTURE="$(PORT_CONFIG_FIXTURE) $(PORT_PLATFORM_FIXTURE) $(PORT_SESSION_FIXTURE) $(PORT_PERSISTENT_QUOTA_FIXTURE)"

rust-007-differential: rust-007-fixtures-check cfg-overrides-fixtures-check
	$(CARGO) test -p symvault-core --test config_session_contract --test session_cache_contract --all-features --locked
	$(CARGO) test -p symvault-platform --test platform_contract --test quota_platform_contract --test session_cache_fallback_contract --all-features --locked

.PHONY: config-profile-fixtures-check config-profile-differential
config-profile-fixtures-check:
	$(MAKE) --no-print-directory fixtures-verify FIXTURE="testdata/port/config_profiles_contract.json"

config-profile-differential: config-profile-fixtures-check
	$(CARGO) test -p symvault-core --test config_profiles_contract --locked

config-session-differential: rust-007-differential config-profile-differential cfg-sections-fixtures-check

# Replays the committed Go transcripts (testdata/port/cli-transcripts); needs no
# Go toolchain and no oracle binary. Re-recording needs the archived oracle
# (tag legacy/go-oracle, docs/rust-port/go-oracle-archive.md).
config-cli-differential:
	./scripts/rust-port/check_config_cli.sh

# CONFIG-WRITER: Go-recorded SaveTo bytes (pinned oracle 690647c5) replayed
# against the Rust writer, plus the recorded Go runs of the rewriting commands
# (testdata/port/cli-transcripts/config_rewrite_differential.json); no Go needed.
.PHONY: config-rewrite-differential
config-rewrite-differential:
	./scripts/rust-port/check_config_rewrite.sh

# CLI-005: go-yaml scanner/parser/reader error wording of config.yaml. Re-verifies
# the frozen Go corpus (pinned oracle 0cc78062) and replays it against the Rust CLI.
.PHONY: yaml-syntax-cli-differential
yaml-syntax-cli-differential:
	./scripts/rust-port/check_yaml_syntax_cli.sh

# CLI-005/CLI-006: cobra usage errors, argument validators, the output-format gate
# and the "vault not initialized" failure. Re-verifies the frozen Go corpus
# (pinned oracle 0cc78062) and replays it against the Rust CLI.
.PHONY: error-taxonomy-cli-differential
error-taxonomy-cli-differential:
	./scripts/rust-port/check_error_taxonomy_cli.sh

# IO-001: the complete `symvault import <source>` command (every flag, every
# format, existing-entry collisions, error paths and the resulting vault state)
# against the pinned Go binary (oracle bf7f687b). Re-verifies the frozen corpus
# against a rebuilt oracle, then replays it against the Rust CLI.
.PHONY: import-cli-differential
import-cli-differential:
	./scripts/rust-port/check_import_cli.sh

# IO-002: `export`, `backup` and `restore` end to end against the pinned Go
# binary (173 cases, oracle bf7f687b), then the Rust replay.
.PHONY: export-cli-differential
export-cli-differential:
	./scripts/rust-port/check_export_cli.sh

# CLI-006 (positive side): the accepted text, --json, --output yaml/json and
# --quiet output of every command path whose output-format gate lets --json
# and/or --output through, against the pinned Go binary (oracle bf7f687b).
# Re-verifies the frozen corpus against a rebuilt oracle, then replays it
# against the Rust CLI. The refusal side is error-taxonomy-cli-differential.
.PHONY: output-modes-cli-differential
output-modes-cli-differential:
	./scripts/rust-port/check_output_modes_cli.sh

# CLI-006: how the pinned gopkg.in/yaml.v3 renders odd strings (leading line
# break, astral characters, U+2028, BEL, U+FEFF, NEL, `<<`, ...) as a map value,
# map key, sequence item, nested field and document root, replayed against the
# Rust renderer behind `--output yaml`. Host independent: it records the module
# pinned by the oracle module, not a CLI build.
.PHONY: yaml-scalar-differential
yaml-scalar-differential:
	$(MAKE) --no-print-directory fixtures-verify FIXTURE="testdata/port/cli/yaml-scalars.json"
	$(CARGO) test -p symvault-gojson --test yaml_scalars --locked

crypto-differential:
	$(MAKE) --no-print-directory fixtures-verify FIXTURE="testdata/port/crypto/age-kdf.json"
	python3 scripts/rust-port/go_observations_common.py replay-checked crypto-fixture --file testdata/port/crypto/age-kdf.json
	$(CARGO) test -p symvault-crypto --all-features --locked
	# Go's cryptoverify checked a Rust-emitted file once; that verdict is the attestation verified below.
	python3 scripts/rust-port/go_observations_common.py verify-attestation crypto-differential

# Verify the independent fuzz workspace has a present, consistent lockfile.
# cargo-fuzz 0.13.2 has no --locked flag; the locked Cargo check validates
# checksums before the run, and the hash guard rejects any lockfile mutation.
rust-fuzz-lock:
	@set -eu; \
	test -f "$(RUST_FUZZ_MANIFEST)" || { echo "Missing $(RUST_FUZZ_MANIFEST)" >&2; exit 1; }; \
	test -f "$(RUST_FUZZ_LOCK)" || { echo "Missing $(RUST_FUZZ_LOCK)" >&2; exit 1; }; \
	test -f "$(RUST_FUZZ_DENY)" || { echo "Missing $(RUST_FUZZ_DENY)" >&2; exit 1; }; \
	$(CARGO) metadata --manifest-path "$(RUST_FUZZ_MANIFEST)" --locked --format-version 1 --no-deps >/dev/null \
		|| { echo "$(RUST_FUZZ_LOCK) is stale; run 'make rust-fuzz-lock-sync' and commit it." >&2; exit 1; }; \
	$(CARGO) check --manifest-path "$(RUST_FUZZ_MANIFEST)" --locked; \
	echo "Fuzz manifest and lockfile are present and locked."

# Re-resolve the fuzz lockfile after a root dependency bump. fuzz/ is its own
# workspace and Dependabot only watches the root, so a bump of a crate the
# fuzzed path crates require (zip, flate2, ...) leaves fuzz/Cargo.lock behind.
# Updating only the workspace members moves just what their new requirements
# need and leaves every other locked version alone.
rust-fuzz-lock-sync:
	$(CARGO) update --manifest-path "$(RUST_FUZZ_MANIFEST)" --workspace

# Bounded PR smoke over every target in RUST_FUZZ_TARGETS; each corpus is copied
# because libFuzzer may add files to it. RUST_FUZZ_MAX_TOTAL_TIME is per target.
rust-fuzz-smoke: rust-fuzz-lock
	@set -eu; \
	lock_before="$$(shasum -a 256 "$(RUST_FUZZ_LOCK)")"; \
	runs_arg=""; \
	if [ -n "$(RUST_FUZZ_RUNS)" ]; then runs_arg="-runs=$(RUST_FUZZ_RUNS)"; fi; \
	for target in $(RUST_FUZZ_TARGETS); do \
		test -d "$(RUST_FUZZ_DIR)/corpus/$$target" || { echo "Missing seed corpus for $$target" >&2; exit 1; }; \
		dict_arg=""; \
		if [ -f "$(RUST_FUZZ_DIR)/dictionaries/$$target.dict" ]; then dict_arg="-dict=$(CURDIR)/$(RUST_FUZZ_DIR)/dictionaries/$$target.dict"; fi; \
		corpus="$$(mktemp -d)"; \
		echo "== fuzz $$target =="; \
		cp -R "$(RUST_FUZZ_DIR)/corpus/$$target/." "$$corpus/"; \
		CARGOFLAGS=--locked $(CARGO) +$(RUST_FUZZ_TOOLCHAIN) fuzz run --fuzz-dir "$(RUST_FUZZ_DIR)" --sanitizer none "$$target" "$$corpus" -- \
			$$runs_arg -max_total_time=$(RUST_FUZZ_MAX_TOTAL_TIME) \
			-max_len=$(RUST_FUZZ_MAX_LEN) -timeout=$(RUST_FUZZ_TIMEOUT) \
			-rss_limit_mb=$(RUST_FUZZ_RSS_LIMIT_MB) -seed=992 -verbosity=0 \
			-print_final_stats=1 $$dict_arg || { rm -rf "$$corpus"; exit 1; }; \
		rm -rf "$$corpus"; \
	done; \
	lock_after="$$(shasum -a 256 "$(RUST_FUZZ_LOCK)")"; \
	test "$$lock_before" = "$$lock_after" || { echo "Fuzz run modified $(RUST_FUZZ_LOCK)" >&2; exit 1; }

# Main/scheduled coverage run; still has a hard wall-clock bound.
rust-fuzz:
	$(MAKE) rust-fuzz-smoke RUST_FUZZ_RUNS= RUST_FUZZ_MAX_TOTAL_TIME=60

# Everything CI will run that can run here, in fail-fast order: formatting and
# lint first because they are seconds, then the contract corpora, then the
# workspace.
#
# This exists because a CI round trip costs ten minutes and avoidable rounds
# add up.
#
# Not covered here, deliberately: the native macOS matrix. `rust-native`
# carries `if: github.event_name != 'pull_request'`, so it does not run on a PR
# at all and cannot be pre-empted locally -- waiting on a PR for native evidence
# is waiting for something that will not happen.
preflight: fmt-check lint
	$(CARGO) fmt --all -- --check
	$(CARGO) clippy --workspace --all-targets --all-features --locked -- -D warnings
	$(MAKE) port-contract
	$(CARGO) test --workspace --all-features --locked
	$(CARGO) test --workspace --doc --all-features --locked
	@echo "PASS preflight: every CI gate that can run on this host"

# The Go man pages and the Go help pages are replayed from the committed
# transcripts in testdata/port/cli-transcripts/ (recorded once from the pinned
# Go oracle; re-recording needs tag legacy/go-oracle); a missing recording fails.
manpages-differential:
	$(CARGO) test -p symvault-cli --test cli_generate_manpages --locked

.PHONY: cli-help-differential
cli-help-differential: manpages-differential
	$(CARGO) test -p symvault-cli --test cli_help --test cli_help_subcommand --test cli_get_list_help_differential --test cli_completion_args --test cli_dynamic_setup_help --test cli_update_help --locked

# SETUP-001: `symvault setup` through a real PTY, replayed against the committed
# Go recording (testdata/port/cli-observations; recorded from a no-cgo Go oracle,
# a no-cgo build cannot see Touch ID; see docs/rust-port/setup-wizard.md). Not
# part of port-contract: it needs a PTY and the recording is darwin's. The
# replay is part of `cargo test`; re-recording needs the archived oracle
# (docs/rust-port/go-oracle-archive.md).
.PHONY: setup-wizard-differential
setup-wizard-differential:
	$(CARGO) test -p symvault-cli --test setup_wizard_differential --locked

port-contract: timestamp-fixtures-check cfg-overrides-fixtures-check mcp-oauth-contract update-fixtures-check

UPDATE_FIXTURES := crates/symvault-cli/tests/fixtures/update-apply-nonrelease crates/symvault-cli/tests/fixtures/update-apply-stable crates/symvault-cli/tests/fixtures/update-apply-transaction crates/symvault-cli/tests/fixtures/update-apply-unsupported crates/symvault-cli/tests/fixtures/update-check-cache crates/symvault-cli/tests/fixtures/update-check-http crates/symvault-cli/tests/fixtures/update-check-nonrelease crates/symvault-cli/tests/fixtures/update-info
.PHONY: update-fixtures-check
update-fixtures-check:
	$(MAKE) --no-print-directory fixtures-verify FIXTURE="$(UPDATE_FIXTURES)"
	python3 scripts/rust-port/frozen_generator_replay.py replay update
# The suite's test environment (RUST_TEST_ENV) for every recipe port-contract
# runs. rust-pairing.yml strips CI and SYMVAULT_TEST_KEYRING so the documented
# entrypoint never depends on what the runner exports. Since the v1 value gate
# the gate-off fixtures (clipboard auto-clear, tui::) need the memory keyring:
# a hosted macOS runner otherwise reads its login keychain, cannot rule out
# gate material, keeps an unsealed `off` at `required` and waits 60 s for a
# sheet (rust-pairing run 47064821126). The target sets both itself.
port-contract: export CI := 1
port-contract: export SYMVAULT_TEST_KEYRING := memory
port-contract: fixtures-verify reencrypt-journal-differential export-cli-fixtures-check mcp-call-fixtures-check focus-differential desktop-differential get-clipboard-differential clipboard-linux-differential mcp-prompts-differential mcp-render-differential config-cli-differential config-rewrite-differential yaml-syntax-cli-differential error-taxonomy-cli-differential output-modes-cli-differential yaml-scalar-differential import-cli-differential mcp-list-fixtures-check oracle-reachability-check port-fixtures-check keyring-key-fixtures-check biometric-differential core-fixtures-check policy-fixtures-check mcp-init-fixtures-check mcp-http-init-differential mcp-stdio-fixtures-check git-winner-fixtures-check git-offline-fixtures-check git-io-differential cfg-fixtures-check cfg-precedence-fixtures-check cfg-bytes-fixtures-check cfg-sections-fixtures-check store-metadata-fixtures-check rust-007-fixtures-check sync-io-differential crypto-differential cli-help-differential token-lookup-fixtures-check tool-registry-hash-differential ffi-differential

# TOOLHASH-001: Go-recorded tool-registry hash + call-time drift refusal. The
# process-level Go/Rust/cross-binary check needs prebuilt binaries (see
# scripts/rust-port/toolhash_process_contract.py) and is run explicitly.
.PHONY: tool-registry-hash-fixtures-check tool-registry-hash-differential
tool-registry-hash-fixtures-check:
	$(MAKE) --no-print-directory fixtures-verify FIXTURE="testdata/port/mcp/tool-registry-hash.json"

tool-registry-hash-differential: tool-registry-hash-fixtures-check
	$(CARGO) test -p symvault-mcp --test tool_registry_hash_contract --locked

# HTTP-001 / HTTP-002 process contracts (mcp-http-replay-contract,
# mcp-http-token-contract): recipes in the area
# section below, where they are members of LOCAL_AREA_PROCESS_TARGETS. They
# are not part of port-contract. Set HTTP_CONTRACT_ARGS=--allow-dirty-for-development
# for an uncommitted candidate (the receipt check then rightly fails).
HTTP_CONTRACT_ARGS ?=

# Go-recorded RFC3339 acceptance + table display (953 acceptance cases and the display
# table). Frozen bytes only; the recorder (go_timestamp_fixtures.py) lives at tag
# legacy/go-oracle.
.PHONY: timestamp-fixtures-check
timestamp-fixtures-check:
	$(MAKE) --no-print-directory fixtures-verify FIXTURE="crates/symvault-store/tests/fixtures/go_timestamp_cases.json crates/symvault-store/tests/fixtures/go_timestamp_display_cases.json"

.PHONY: token-lookup-fixtures-check
token-lookup-fixtures-check:
	$(MAKE) --no-print-directory fixtures-verify FIXTURE="testdata/port/auth/token-lookup.json"

rust-build:
	$(CARGO) build --workspace --locked

rust-check:
	$(CARGO) check --workspace --all-targets --all-features --locked

rust-lint:
	$(CARGO) fmt --all --check
	$(CARGO) clippy --workspace --all-targets --all-features --locked -- -D warnings

rust-test:
	$(RUST_TEST_ENV) $(CARGO) nextest run --workspace --all-features --locked
	$(RUST_TEST_ENV) $(CARGO) test --workspace --doc --all-features --locked

rust-miri:
	# config/config_typed/config_secrets tests parse through yaml-edit, whose rowan 0.16 thin Arc
	# trips Miri under Stacked and Tree Borrows (rust-analyzer/rowan#108, open
	# upstream; symvault-core itself is #![deny(unsafe_code)]).
	# go_yaml_depth tests need documents past the 10000-level limit and run for
	# hours in the interpreter; the scanner is safe byte-indexing code.
	MIRIFLAGS=$(MIRI_FLAGS) CARGO_TARGET_DIR="$(MIRI_TARGET_DIR)" $(CARGO) +$(MIRI_TOOLCHAIN) miri test -p symvault-core --locked -- $(MIRI_TEST_ARGS)

rust-features:
	# Keep the committed lockfile usable while checking every feature combination.
	# cargo-hack mutates manifests for --no-dev-deps, which requires a different lockfile.
	$(CARGO) hack check --workspace --each-feature --locked

rust-coverage:
	$(RUST_TEST_ENV) LLVM_PROFILE_FILE_NAME='$(COVERAGE_PROFILE_FILE_NAME)' $(CARGO) llvm-cov nextest --workspace --all-features --locked --summary-only

# CI (rust-gates-core) and release.yml both run this target. A yanked crate is
# only a warning for plain `cargo audit`, so main stayed green while it locked
# the yanked serde 1.0.229 (#1732); `--deny yanked` fails on it for every
# lockfile, including the vendored argon2 workspace. The adjudicated
# unmaintained notices stay warnings (deny.toml, .cargo/audit.toml).
rust-security:
	$(CARGO) audit --deny yanked --file Cargo.lock
	$(CARGO) deny --locked check
	$(CARGO) audit --deny yanked --file $(RUST_FUZZ_LOCK)
	$(CARGO) deny --manifest-path $(RUST_FUZZ_MANIFEST) --config $(RUST_FUZZ_DENY) --locked check
	$(CARGO) audit --deny yanked --file third_party/argon2/Cargo.lock

store-differential:
	$(MAKE) --no-print-directory fixtures-verify FIXTURE="testdata/port/store/reopen.json testdata/port/store/store.json"
	$(CARGO) build -p symvault-store --example store-reopen --locked
	$(CARGO) test -p symvault-store --locked

# DIST-005 / RUST-014 (decision D1): the first mutation of a vault without a
# Rust marker is preceded by a verified backup. Runs the real Rust CLI and the
# recorded Go seed calls (frozen mobilebind seed, Go `init`, the Go zero-key
# identity) and exercises the negative controls. The Go reverse reads are
# attested (docs/rust-port/evidence/go-removal-attestations/data-safety-contract.<goos>.json).
.PHONY: data-safety-differential
data-safety-differential:
	$(CARGO) build -p symvault-cli --bin symvault --locked
	$(CARGO) build -p symvault-sync --example data_safety_probe --locked
	python3 -I scripts/rust-port/data_safety_contract.py --rust "$(RUST_BINARY)" --probe "$(CARGO_TARGET_DIR)/debug/examples/data_safety_probe"

audit-fixtures-check:
	$(MAKE) --no-print-directory fixtures-verify FIXTURE="testdata/port/audit/audit.json"
	python3 scripts/rust-port/go_observations_common.py replay-checked audit-fixture --file testdata/port/audit/audit.json

audit-differential: audit-fixtures-check
	$(CARGO) test -p symvault-store --test audit --locked
	# Go's auditverify checked a Rust-written audit log once; that verdict is the attestation verified below.
	python3 scripts/rust-port/go_observations_common.py verify-attestation audit-differential

# FFI-001: the Rust replacement for the gomobile pkg/mobilebind bridge.
#
#   ffi-fixtures-check     fixtures-verify the frozen testdata/port/ffi/mobilebind.json
#                          (sha256 + git-resolvable oracle pin; the generator lives at
#                          tag legacy/go-oracle)
#   ffi-differential       the Rust tests (fixture replay, recorded Go<->Rust
#                          interoperability, C ABI), then on macOS the Swift package test
#                          twice: the fixture replay against the `ffi-replay` staticlib
#                          (release codegen, debug assertions: the Rust replay's fixture
#                          seams), and ReleaseHostTests against the release-grade `ffi`
#                          staticlib, which must refuse init on this unsigned host
#                          (docs/access-approval.md row 22). Off macOS the Swift part
#                          prints a visible SKIP.
#   ffi-wrapper-drift-check
#                          the client copy of the wrapper
#                          (client/Sources/SymvaultFFI) still byte-matches the
#                          reviewed crate copy; #1676 dropped the tracked symlink
#                          that used to single-source it.
#   ffi-wrapper-sync       refresh that copy from the crate, then re-check.
SWIFT ?= swift
FFI_TARGET_ABS := $(abspath $(CARGO_TARGET_DIR))
ffi-fixtures-check ffi-differential: export SYMVAULT_TEST_KEYRING := memory

ffi-fixtures-check:
	$(MAKE) --no-print-directory fixtures-verify FIXTURE="testdata/port/ffi/mobilebind.json"
	python3 scripts/rust-port/go_observations_common.py replay-checked ffi-fixture --file testdata/port/ffi/mobilebind.json

# #1676: the reviewed Swift wrapper lives in
# crates/symvault-ffi/swift/Sources/SymvaultFFI, where the FFI package builds
# it and where `swift test` exercises it. client/Package.swift needs the same
# sources under its own package root; a tracked symlink is an unsafe checkout
# path, so the client carries a byte-identical copy. These two targets keep the
# copies honest: `ffi-wrapper-drift-check` is the gate (also run by `lint` in
# CI), `ffi-wrapper-sync` refreshes the copy from the crate after an edit.
ffi-wrapper-drift-check:
	bash scripts/rust-port/check-ffi-wrapper-drift.sh

ffi-wrapper-sync:
	rm -rf client/Sources/SymvaultFFI
	mkdir -p client/Sources/SymvaultFFI
	cp crates/symvault-ffi/swift/Sources/SymvaultFFI/*.swift client/Sources/SymvaultFFI/
	$(MAKE) --no-print-directory ffi-wrapper-drift-check

# interop.rs replays testdata/port/cli-observations/ffi_interop.json (Go-written data read by Rust). Go
# decrypting Rust-produced vault data is no longer tested: the `ffi-differential` attestation (a past live Go
# mobilebind driver run of the same test) is verified in the same target as static, historical evidence.
# A test that prints SKIP (c_abi under coverage instrumentation) is reported, not hidden.
FFI_LOG := $(CARGO_TARGET_DIR)/ffi-differential/cargo-test.txt
ffi-differential: ffi-fixtures-check ffi-wrapper-drift-check
	@set -eu; mkdir -p "$(CARGO_TARGET_DIR)/ffi-differential"; \
	$(CARGO) test -p symvault-ffi --locked -- --nocapture > "$(FFI_LOG)" 2>&1 || { cat "$(FFI_LOG)"; exit 1; }; \
	cat "$(FFI_LOG)"; \
	if grep -q 'SKIP' "$(FFI_LOG)"; then \
		echo "ffi-differential: a test printed SKIP (see the log above)"; \
	else \
		echo "ffi-differential: ran without SKIP"; \
	fi; \
	python3 scripts/rust-port/go_observations_common.py verify-attestation ffi-differential
	@if [ "$$(uname -s)" = "Darwin" ]; then \
		set -eu; \
		$(CARGO) build -p symvault-ffi --profile ffi-replay --locked; \
		$(CARGO) build -p symvault-ffi --profile ffi --locked; \
		cd crates/symvault-ffi/swift && \
		SYMVAULT_FFI_LIB_DIR=$(FFI_TARGET_ABS)/ffi-replay $(SWIFT) test --scratch-path $(FFI_TARGET_ABS)/ffi-swift-replay && \
		SYMVAULT_FFI_RELEASE_HOST=1 SYMVAULT_FFI_LIB_DIR=$(FFI_TARGET_ABS)/ffi $(SWIFT) test --scratch-path $(FFI_TARGET_ABS)/ffi-swift --filter ReleaseHostTests; \
	else \
		echo "SKIP ffi-differential: Swift package test needs macOS (host: $$(uname -s)); Rust tests passed"; \
	fi

# FFI-001 iOS: SymvaultFFI.xcframework (macOS arm64, iOS device arm64, iOS
# Simulator arm64; `ffi` profile) under $(CARGO_TARGET_DIR)/xcframework, never in
# the tracked tree. Prints per-slice and total sizes (recorded in ADR 0031).
# Needs `rustup target add aarch64-apple-ios aarch64-apple-ios-sim`.
ffi-xcframework:
	CARGO="$(CARGO)" CARGO_TARGET_DIR="$(FFI_TARGET_ABS)" \
		scripts/rust-port/build-ffi-xcframework.sh

# ABI v2 release probe (design §8.2 items 4 and 8): build the staticlib in
# release, then require the exported `symvault_*` set to equal
# testdata/ffi/release-symbols.txt (18 symbols) with no removed export and no
# test-double marker string. Same check the XCFramework script runs per slice.
ffi-release-symbols:
	$(CARGO) build --release --locked -p symvault-ffi --target-dir "$(FFI_TARGET_ABS)"
	python3 scripts/rust-port/ffi-symbols-check.py --no-build --target-dir "$(FFI_TARGET_ABS)"

# HK2b gates 12-14 (R5-M8): the same scripts the coordinator's run-gates.sh
# uses, now reachable from the repository. Evidence defaults to a directory in
# the external target tree so a local run never dirties the tracked tree;
# with the Makefile default above it is an absolute path (R6-M5).
HK2B_EVIDENCE ?= $(abspath $(CARGO_TARGET_DIR))/hk2b-release-evidence
.PHONY: release-hygiene legacy-keychain-check ffi-link-check
release-hygiene:
	EVIDENCE_DIR="$(HK2B_EVIDENCE)" CARGO="$(CARGO)" \
		bash scripts/rust-port/release-check.sh
legacy-keychain-check:
	EVIDENCE_DIR="$(HK2B_EVIDENCE)" CARGO="$(CARGO)" \
		bash scripts/rust-port/legacy-keychain-gate.sh
ffi-link-check:
	EVIDENCE_DIR="$(HK2B_EVIDENCE)" bash scripts/rust-port/ffi-link-gate.sh

# Type-check the iOS presence shim on a non-iOS host (design §7.5.2a). It
# compiles the same module for the macOS target; framework link attributes stay
# iOS-only, so nothing links UIKit. Not a substitute for an iOS build.
ios-shim-check:
	$(CARGO) check -p symvault-platform --features ios-shim-check --target-dir "$(FFI_TARGET_ABS)"

# FFI-001 iOS: replay the recorded fixture through the Swift package on an iOS
# Simulator (xcodebuild test) against the XCFramework's simulator slice. Needs a
# working CoreSimulator and an installed iOS runtime; see the script header for
# SIMCTL / IOS_SIM_UDID. Not part of `port-contract` (needs a simulator).
ffi-ios-simulator-test: ffi-xcframework
	CARGO_TARGET_DIR="$(FFI_TARGET_ABS)" scripts/rust-port/ffi-ios-simulator-test.sh

# Split from `rust-gates` so CI can run the interpreter-heavy Miri pass in its
# own parallel job: Miri accounts for roughly two thirds of the aggregate gate
# wall clock (see docs/rust-port/ci-runtime.md), and it needs a different
# toolchain and target directory than every other gate.
# Differential and fixture targets that neither ci.yml (rust-native,
# port-contract, rust-gates-core) nor an area workflow's make step reaches.
# The local gate runs them on both legs (docs/rust-port/local-first.md).
# The area targets run strictly one after the other: they share one cargo
# target directory, one set of evidence paths and (macOS) the real tree.
.NOTPARALLEL:
LOCAL_AREA_DIFFERENTIAL_TARGETS := mcp-init-differential mcp-stdio-differential mcp-list-differential \
	mcp-call-differential mcp-clipboard-signals-differential \
	mcp-execute-api-policy-differential mcp-http-ratelimit-differential mcp-oauth-contract api-templates-differential \
	config-profile-differential config-session-differential cfg-overrides-fixtures-check \
	device-list-differential device-session-differential pairing-differential \
	git-offline-differential git-winner-differential rust-007-differential \
	update-fixtures-check data-safety-differential

# Process contracts of the area workflows (.github/workflows/rust-http-*.yml,
# rust-mcp-*.yml, rust-broker-*.yml, rust-api-transport.yml,
# rust-cli-artifacts.yml, rust-intake-cli.yml, rust-serve-cli.yml,
# rust-signal-process.yml, rust-store*.yml, rust-sync-observations.yml,
# rust-pairing.yml, rust-tui.yml, kdf-resource-policy.yml,
# vault-read-resource-policy.yml, mcp-http-shutdown.yml). Each target runs the
# workflow's contract step plus the test_*_contract.py / *_mutation.py negative
# controls and the named cargo tests the workflow ran next to it, then
# gate_area_check.py with the workflow's own counts and names (profiles).
# Windows steps are out of scope. mcp-http-replay-contract,
# mcp-http-token-contract belong to no workflow step; they are local-only
# process contracts (HTTP-001, HTTP-002) and join the list so that their rows
# can carry a receipt of the full gate. Hosted CI ran the HTTP contracts
# on ubuntu (rust-http-*.yml) and macOS (rust-http-macos.yml); every other
# contract ran on both, so both lanes run all of them. Lane-only targets:
#   linux: tui-contract (the contract needs Xvfb/xclip; on macOS it drives the
#          real pasteboard and refuses to run outside a disposable CI host)
#   macos: tui-harness-check (the harness checks without the clipboard half)
LOCAL_AREA_PROCESS_TARGETS := area-check-selftest worktree-prune-check http-framing-contract http-head-contract \
	http-origin-contract http-slow-peer-contract http-timeout-contract \
	http-tls-contract http-write-contract http-oauth-contract \
	http-process-contract mcp-process-contract mcp-named-tests api-transport-contract \
	broker-connect-contract broker-egress-contract cli-artifacts-contract \
	intake-cli-contract serve-cli-contract kdf-resource-policy-contract \
	read-resource-policy-contract mcp-http-shutdown-contract \
	signal-process-contract store-live-contract \
	pairing-oracle-contract tui-named-tests \
	mcp-http-replay-contract mcp-http-token-contract toolhash-process-contract
LOCAL_AREA_LANE ?= $(if $(filter Darwin,$(shell uname -s)),macos,linux)
LOCAL_AREA_LANE_TARGETS_macos := tui-harness-check
LOCAL_AREA_LANE_TARGETS_linux := tui-contract
LOCAL_AREA_TARGETS := $(LOCAL_AREA_DIFFERENTIAL_TARGETS) $(LOCAL_AREA_PROCESS_TARGETS) \
	$(LOCAL_AREA_LANE_TARGETS_$(LOCAL_AREA_LANE))

.PHONY: local-area local-area-list $(LOCAL_AREA_PROCESS_TARGETS) tui-contract tui-harness-check
local-area: $(LOCAL_AREA_TARGETS)

# One target per word, for scripts/rust-port/local-gate-area.sh.
local-area-list:
	@echo $(LOCAL_AREA_TARGETS)

AREA_EVIDENCE ?= $(CARGO_TARGET_DIR)/area-evidence
AREA_ENV := TZ=UTC PYTHONDONTWRITEBYTECODE=1 SYMVAULT_TEST_KEYRING=memory
AREA_CHECK := python3 -B scripts/rust-port/gate_area_check.py
AREA_PROBES := $(CARGO_TARGET_DIR)/debug/examples
# The contracts hash the binary before and after a run, and another build in
# the shared cargo target dir (a concurrent gate lane) replaces it mid-run, so
# they run against a private copy under the evidence directory.
AREA_BIN := $(AREA_EVIDENCE)/bin
AREA_CLI := $(AREA_BIN)/symvault
AREA_BUILD_CLI := $(CARGO) build -p symvault-cli --bin symvault --locked && mkdir -p "$(AREA_BIN)" && cp -f "$(RUST_BINARY)" "$(AREA_CLI)"
# Python 3.13 is what the workflows pinned (setup-python); tui_contract.py
# asserts it, and a python.org 3.14 on macOS lacks the CA bundle the shell
# completion check needs for its one download.
AREA_PYTHON := $(or $(shell command -v python3.13),python3)
# One venv per interpreter version, so a stale one never outlives a switch.
AREA_VENV := $(AREA_EVIDENCE)/tui-venv-$(shell $(AREA_PYTHON) -c 'import sys; print("%d.%d" % sys.version_info[:2])')
# AREA_LOGGED: capture a command's stdout and stderr in separate files below the
# evidence directory (the named-test checks read stdout, so stderr noise cannot
# split a `test x ... ok` line), print stdout on success and both on failure.
define AREA_LOGGED
> "$(AREA_EVIDENCE)/$(1)" 2> "$(AREA_EVIDENCE)/$(1).stderr" || { cat "$(AREA_EVIDENCE)/$(1)" "$(AREA_EVIDENCE)/$(1).stderr"; exit 1; }; cat "$(AREA_EVIDENCE)/$(1)"
endef
# The number of `migrate_kdf_commands::tests` the kdf workflow asserted as "9
# passed"; a tenth (`policy_migration_wraps_config_failures_like_go`) was added
# since, so the gate asserts 10.
AREA_KDF_MIGRATION_TESTS := 10
# The unit-test count of `cargo test -p symvault-mcp --all-targets` (non-Windows)
# that the HTTP, MCP and API workflows assert exactly. The workflows read it with
# `make -s print-AREA_MCP_TEST_COUNT` (and the KDF one with
# `print-AREA_KDF_MIGRATION_TESTS`), so this file is the only place that holds it.
# They used to hard-code 246, which the tree outgrew (296 at the merge of
# local/rust-port 6ac34423, 304 at ca0f2300 after the MCP authz-order tests, 305 at ae6f8340 after the
# crate-local API template drift guard `apitemplate_assets_sync`, which stays a
# passing test, early return, once the Go copy is deleted), 339 at the
# local/integ2 merge (MCP audit ids, policy BuildContext, OAuth expiry, HTTP
# drain and token-registry overlay tests), 346 at fc806ff4 (approval proof window,
# scope boundary, sharing corpus and clipboard auto-clear replays), 354 on
# local/device-approvals (device-token approvals replay: 4 tests, plus 4 unit
# tests in approval.rs), 369 at local/integ5 after local/http-ratelimit (limiter
# unit tests and the 5 http_ratelimit tests; measured: 52 result lines, 0 failed),
# 385 on local/device-enroll (device enrollment routes: 11 unit tests in
# enroll.rs and the 5 device_enroll_replay tests; measured: 53 result lines,
# 385 passed, 0 failed); the
# gate asserts the real count, so a shrunken run still fails. Raise it together
# with the new tests.
# 386 after merging local/tls-write-deadline (+1 TLS write-deadline regression).
# 408 on local/anomaly (+22: 9 detector unit tests in anomaly.rs, 3
# anomaly_replay and 10 anomaly_dispatch tests; measured: 408 passed, 0 failed).
# 415 after the security review (+7: 5 anomaly.rs unit tests for the stderr
# write and the poisoned detector lock, 2 anomaly_dispatch sink-ordering tests;
# measured: 415 passed, 0 failed).
# +14 from local/pin-tests (302 redirect pin, duplicate/wrong-typed params, go_params
# walker, exact InitializeParams error text); measured at the integ6 merge.
# 438 from local/mcp-envelope (+9: 5 envelope.rs unit tests, 4 stdio_hygiene_contract
# tests for the Go-recorded envelope members, the duplicate probes and the HTTP
# replay; measured: 438 passed, 0 failed over 55 result lines).
# 441 from local/envelope-data (+2 of the +3 measured: 1 envelope.rs unit test, 1
# stdio_hygiene_contract test for the error.data float64 overflow; measured: 441
# passed, 0 failed over 56 result lines).
# 447 from local/args-raw (+6: 3 stdio_hygiene_contract tests for the tools/call
# `arguments` probes recorded from the oracle, 3 call.rs unit tests for the
# raw-text arguments decode; measured: 447 passed, 0 failed over 56 result lines).
# 448 after the coordinator's anomaly_dispatch order pin (decode before lookup/token scope).
# 449 from local/impl-residuals (+1: http.rs unit test
# head_to_an_unrouted_path_returns_404_with_a_suppressed_body; measured at the
# 95419793 gate: 449 passed, 0 failed).
# 451 from local/r-platform (+2: autotype_run_command_contract replays the Go
# autotype and run_command handler recording, ADR 0037 R13).
# 468 from local/r-http (+17, ADR 0037 R16 to R19: 7 oauth::expiry_replay and 1
# http::tests::access_token_expiry_matches_the_go_recording unit tests, 5
# store_adapter::tests R19 unit tests, 2 tests/http_budget_combinations.rs, 2
# tests/http_tls_lifecycle.rs; 466 on that branch alone + 2 from r-platform;
# confirmed by the integration gate).
# 472 from f2fba6b1 (+2: tests/tools_call_store.rs empty agent scope search
# access-error tests; the area gates first ran on it with the CoreKit v0.27.0
# lock change and measured 472 passed on every MCP/HTTP area).
# 579 on Linux, 581 on macOS from the v1 value gate (0.26.0): the S5 to S19
# gate, OAuth handoff and auth-guard tests were only gated locally until the
# first CI run of v1/release-0.26.0 measured 579 passed on every ubuntu area
# (7985751e). Two value_gate tests exist only on macOS (`#[cfg(target_os =
# "macos")]`, seal semantics), so macOS measures 581 with 0 ignored (local
# `cargo test -p symvault-mcp --all-targets --locked`, same commit).
# 584 on Linux, 586 on macOS from 11af4c34 (+5 symvault-mcp tests from commits
# pushed to main without a pull request, so no area gate had measured them).
# Measured on macOS with AREA_ENV (586 passed, 0 failed); Linux is that minus
# the same two macOS-only value_gate tests, as the pull request on top measured
# 593 on ubuntu and 595 on macOS.
# 593 on Linux, 595 on macOS with the hardened-vault MCP identity (#1649) and
# the locked-session plan tests: ubuntu measured 593 in this change's HTTP
# framing gate, macOS 595 with AREA_ENV (0 failed).
# 594 on Linux, 596 on macOS from 3a051acb (+1: the TLS listener's hybrid
# post-quantum key exchange test), again pushed to main without a pull request;
# #1731's area gates measured 594 on ubuntu and 596 on macOS, and the local
# macOS `make mcp-named-tests` with CI=1 SYMVAULT_TEST_KEYRING=memory measured
# 596 (0 failed). Without CI=1 the api_review tests reach the native macOS
# approver and fail with approval_denied, so run it like CI. Since #1733 the
# Linux area workflows also run on pushes to main.
# 596 on Linux, 598 on macOS from 89569b67 (+2: the loopback companion
# listener tests of #1740, not platform-gated): the push-to-main area runs of
# 89569b67 measured 596 on ubuntu; the macOS value is that plus the same two
# macOS-only value_gate tests and was not re-measured locally.
AREA_MCP_TEST_COUNT := $(if $(filter Darwin,$(shell uname -s)),598,596)

# `make -s print-<VARIABLE>` prints a variable's value, for the workflows that must
# not repeat the constants above.
print-%:
	@echo '$($*)'

# Negative controls of the checker every area target below ends with: shrunken,
# partial and malformed receipts and logs must all fail it; the gate receipt's
# area_complete (dirty/partial/short runs) and the pinned target list of each lane.
area-check-selftest:
	$(AREA_ENV) $(AREA_PYTHON) scripts/rust-port/test_gate_area_check.py
	$(AREA_ENV) $(AREA_PYTHON) scripts/rust-port/test_local_gate_receipt.py
	$(AREA_ENV) $(AREA_PYTHON) scripts/rust-port/test_local_area_list.py

# No gate script may prune worktrees globally (the Linux container deleted the
# host worktrees' admin dirs that way); the container git guards must stay.
worktree-prune-check:
	$(AREA_ENV) $(AREA_PYTHON) scripts/rust-port/test_check_worktree_prune.py
	$(AREA_ENV) $(AREA_PYTHON) scripts/rust-port/test_worktree_remove.py
	$(AREA_ENV) $(AREA_PYTHON) scripts/rust-port/check_worktree_prune.py

# Committed Go observations (scripts/rust-port/fixtures/go-observations/<contract>.<goos>.json).
# The http-*/mcp-* process contracts below replay them and run Rust only, with no Go on the PATH. There is no capture
# target in this tree: recording the Go half again means checking out tag legacy/go-oracle
# (docs/rust-port/go-oracle-archive.md).
http-framing-contract:
	@mkdir -p "$(AREA_EVIDENCE)"
	$(AREA_BUILD_CLI)
	$(AREA_ENV) $(AREA_PYTHON) scripts/rust-port/http_framing_contract.py \
		--rust "$(AREA_CLI)" --receipt "$(AREA_EVIDENCE)/native-http-framing.json"
	$(AREA_CHECK) receipt "$(AREA_EVIDENCE)/native-http-framing.json" --profile http-framing

http-head-contract:
	@mkdir -p "$(AREA_EVIDENCE)"
	$(AREA_BUILD_CLI)
	$(AREA_ENV) $(AREA_PYTHON) scripts/rust-port/http_head_contract.py \
		--rust "$(AREA_CLI)" --receipt "$(AREA_EVIDENCE)/native-http-head.json"
	$(AREA_CHECK) receipt "$(AREA_EVIDENCE)/native-http-head.json" --profile http-head

http-origin-contract:
	@mkdir -p "$(AREA_EVIDENCE)"
	$(AREA_BUILD_CLI)
	$(AREA_ENV) $(AREA_PYTHON) scripts/rust-port/http_origin_contract.py \
		--rust "$(AREA_CLI)" --receipt "$(AREA_EVIDENCE)/native-http-origin.json"
	$(AREA_CHECK) receipt "$(AREA_EVIDENCE)/native-http-origin.json" --profile http-origin

# rust-http-read-deadlines.yml
http-slow-peer-contract:
	@mkdir -p "$(AREA_EVIDENCE)"
	$(AREA_BUILD_CLI)
	$(AREA_ENV) $(AREA_PYTHON) scripts/rust-port/http_slow_peer_contract.py \
		--rust "$(AREA_CLI)" --receipt "$(AREA_EVIDENCE)/native-http-read-deadlines.json"
	$(AREA_CHECK) receipt "$(AREA_EVIDENCE)/native-http-read-deadlines.json" --profile http-read-deadlines

http-timeout-contract:
	@mkdir -p "$(AREA_EVIDENCE)"
	$(AREA_BUILD_CLI)
	$(AREA_ENV) $(AREA_PYTHON) scripts/rust-port/http_timeout_contract.py \
		--rust "$(AREA_CLI)" --receipt "$(AREA_EVIDENCE)/native-http-timeouts.json"
	$(AREA_CHECK) receipt "$(AREA_EVIDENCE)/native-http-timeouts.json" --profile http-timeouts

http-tls-contract:
	@mkdir -p "$(AREA_EVIDENCE)"
	$(AREA_ENV) $(AREA_PYTHON) scripts/rust-port/test_http_tls_contract.py
	$(AREA_BUILD_CLI)
	$(AREA_ENV) $(AREA_PYTHON) scripts/rust-port/http_tls_contract.py \
		--rust "$(AREA_CLI)" --receipt "$(AREA_EVIDENCE)/native-http-tls.json"
	$(AREA_CHECK) receipt "$(AREA_EVIDENCE)/native-http-tls.json" --profile http-tls

# rust-http-write.yml: negative controls, TLS backpressure probe and its
# mutation, then the full write contract. http_write_mutation.py edits
# crates/symvault-mcp/src/http.rs and rebuilds the CLI, and insists on the
# cargo output path of the tree it lives in. It therefore runs in a detached
# worktree of HEAD with its own CARGO_TARGET_DIR: the live tree, its sources and
# $(RUST_BINARY) are never mutated. The guards around it fail the target (and
# restore the file) should the live tree change anyway.
AREA_MUTATION_TREE := $(AREA_EVIDENCE)/mutation-tree
AREA_MUTATION_TARGET := $(AREA_EVIDENCE)/mutation-target
http-write-contract:
	$(AREA_ENV) $(AREA_PYTHON) scripts/rust-port/test_http_write_contract.py
	$(AREA_BUILD_CLI)
	$(AREA_ENV) $(AREA_PYTHON) -B scripts/rust-port/http_write_contract.py \
		--rust "$(AREA_CLI)" --receipt "$(AREA_EVIDENCE)/native-tls-output.json" --tls-output-probe-only
	rm -f "$(AREA_EVIDENCE)"/native-tls-output-mutation*.json
	scripts/rust-port/area_http_write_mutation.sh "$(CURDIR)" "$(AREA_MUTATION_TREE)" "$(AREA_MUTATION_TARGET)" "$(RUST_BINARY)" \
		"$(AREA_EVIDENCE)/native-tls-output-mutation.json" "$(AREA_ENV) $(AREA_PYTHON)"
	$(AREA_ENV) $(AREA_PYTHON) scripts/rust-port/http_write_contract.py \
		--rust "$(AREA_CLI)" --receipt "$(AREA_EVIDENCE)/native-http-write.json"
	$(AREA_CHECK) receipt "$(AREA_EVIDENCE)/native-http-write.json" --profile http-write

# rust-http-oauth.yml
http-oauth-contract:
	$(AREA_BUILD_CLI)
	$(AREA_ENV) $(AREA_PYTHON) scripts/rust-port/http_oauth_contract.py \
		--rust "$(AREA_CLI)" --receipt "$(AREA_EVIDENCE)/native-http-oauth.json"
	$(AREA_CHECK) receipt "$(AREA_EVIDENCE)/native-http-oauth.json" --profile http-oauth

# rust-mcp-http-process.yml
http-process-contract:
	@mkdir -p "$(AREA_EVIDENCE)"
	$(AREA_ENV) $(AREA_PYTHON) scripts/rust-port/test_http_process_contract.py
	$(AREA_BUILD_CLI)
	$(AREA_ENV) $(AREA_PYTHON) scripts/rust-port/http_process_contract.py \
		--rust "$(AREA_CLI)" --receipt "$(AREA_EVIDENCE)/native-http-process.json"
	$(AREA_CHECK) receipt "$(AREA_EVIDENCE)/native-http-process.json" --profile http-process

# HTTP-001 (no workflow step): SSE negotiation, replay, JSON-RPC envelope, route
# and request-framing corpus against the recorded Go oracle (276 cases, ADR 0032 declared
# differences); the Go half is the committed http-replay observation.
mcp-http-replay-contract:
	@mkdir -p "$(AREA_EVIDENCE)"
	$(AREA_ENV) $(AREA_PYTHON) scripts/rust-port/test_http_replay_contract.py
	$(AREA_BUILD_CLI)
	$(AREA_ENV) $(AREA_PYTHON) -B scripts/rust-port/http_replay_contract.py \
		--rust "$(AREA_CLI)" --receipt "$(AREA_EVIDENCE)/native-http-replay.json" $(HTTP_CONTRACT_ARGS)
	$(AREA_CHECK) receipt "$(AREA_EVIDENCE)/native-http-replay.json" --profile http-replay

# HTTP-002 (no workflow step): bearer-token state, clock and storage matrix; it
# waits several seconds on the registry poller (real clock). The prerequisite
# re-records the Go timestamp fixtures in memory (never writes).
mcp-http-token-contract: timestamp-fixtures-check
	@mkdir -p "$(AREA_EVIDENCE)"
	$(AREA_ENV) $(AREA_PYTHON) scripts/rust-port/test_http_replay_contract.py
	$(AREA_ENV) $(AREA_PYTHON) scripts/rust-port/test_http_token_contract.py
	$(AREA_BUILD_CLI)
	$(AREA_ENV) $(AREA_PYTHON) -B scripts/rust-port/http_token_contract.py \
		--rust "$(AREA_CLI)" --receipt "$(AREA_EVIDENCE)/native-http-token.json" $(HTTP_CONTRACT_ARGS)
	$(AREA_CHECK) receipt "$(AREA_EVIDENCE)/native-http-token.json" --profile http-token

# TOOLHASH-001 (no workflow step): the Go side (CLI issuance hash, 14 HTTP outcomes, audit rows) is the committed
# toolhash-process observation; the Rust CLI stamps the Go-recorded registry hash, its server answers the 14 HTTP
# outcomes identically and writes identical audit rows. Negative control: with the Rust audit ids dropped
# the comparison must fail on the audit rows, not on anything else.
toolhash-process-contract:
	@mkdir -p "$(AREA_EVIDENCE)"
	$(AREA_ENV) $(AREA_PYTHON) scripts/rust-port/test_toolhash_process_contract.py
	$(AREA_BUILD_CLI)
	$(AREA_ENV) $(AREA_PYTHON) scripts/rust-port/toolhash_process_contract.py \
		--rust "$(AREA_CLI)" --receipt "$(AREA_EVIDENCE)/native-toolhash.json"
	$(AREA_CHECK) receipt "$(AREA_EVIDENCE)/native-toolhash.json" --profile toolhash
	! $(AREA_ENV) $(AREA_PYTHON) scripts/rust-port/toolhash_process_contract.py \
		--rust "$(AREA_CLI)" --drop-audit-ids > "$(AREA_EVIDENCE)/native-toolhash-drop-ids.txt" 2>&1
	grep -q "Go/Rust audit rows differ" "$(AREA_EVIDENCE)/native-toolhash-drop-ids.txt"

# The cargo runs next to the HTTP, MCP-process and API-transport contracts of
# rust-http-*.yml, rust-mcp-http-process.yml, rust-mcp-process.yml and
# rust-api-transport.yml: one `symvault-mcp --all-targets` run whose log must
# contain every test name those workflows required, no ignored test and the
# workflow's total; the config, CLI-owner and API-template-fixture runs.
MCP_NAMED_TESTS := \
	loopback_listener_rejects_foreign_origin_before_authentication \
	browser_consent_page_names_the_flow_and_cannot_approve \
	keep_alive_idle_timeout_matches_go_source_and_closes_socket \
	mtls_listener_requires_valid_client_certificate \
	consent_pkce_access_and_refresh_are_connected_and_single_use \
	oversized_body_errors_follow_admission_without_creating_sessions \
	nonmcp_oversized_prefixes_preserve_accepted_main_wire_response \
	public_http_adapter_bounds_oversized_json_before_deserialization \
	tier_overrides_never_reach_handlers_or_storage \
	explicit_operator_allowlist_restricts_discovery_and_direct_calls \
	command_capability_denial_preserves_rpc_error_without_dispatch \
	oversized_stdio_frame_is_drained_with_bounded_storage \
	exact_frame_limit_is_accepted_and_next_request_recovers_after_oversize \
	oversized_unterminated_fragment_keeps_the_eof_contract \
	cancelled_stdio_answers_the_frame_it_was_blocked_on_then_stops \
	stdio_cancelled_before_the_first_read_answers_nothing \
	actual_dns_accepts_public_answers_and_rejects_mixed_private_and_oversize \
	cancelled_dns_releases_the_actual_owned_udp_socket \
	cancelling_pending_api_headers_closes_upstream_and_joins \
	progressing_api_body_still_reaches_absolute_deadline \
	execute_api_request_transport_returns_302_without_following_redirect \
	actual_dns_https_verifies_chain_hostname_and_redacts_positive_control \
	protocol_context_cancels_actual_encrypted_api_request
mcp-named-tests:
	@mkdir -p "$(AREA_EVIDENCE)"
	$(CARGO) test -p symvault-core --all-targets --locked $(call AREA_LOGGED,native-core-tests.txt)
	$(AREA_CHECK) log-ok "$(AREA_EVIDENCE)/native-core-tests.txt" mcp_tls_settings_survive_config_roundtrip --results-ok
	$(CARGO) test -p symvault-mcp --all-targets --locked $(call AREA_LOGGED,native-mcp-tests.txt)
	$(AREA_CHECK) log-ok "$(AREA_EVIDENCE)/native-mcp-tests.txt" $(MCP_NAMED_TESTS) --sum-passed $(AREA_MCP_TEST_COUNT)
	$(CARGO) test -p symvault-cli --bin symvault --locked mcp_commands::tests $(call AREA_LOGGED,native-mcp-cli-owner.txt)
	$(AREA_CHECK) log-ok "$(AREA_EVIDENCE)/native-mcp-cli-owner.txt" --results-ok
	$(CARGO) test -p symvault-cli --test mcp_commands_contract --locked api_template_fixture $(call AREA_LOGGED,native-mcp-cli-tests.txt)
	$(AREA_CHECK) log-ok "$(AREA_EVIDENCE)/native-mcp-cli-tests.txt" \
		cli_runtime_executes_source_bound_api_template_fixture api_template_fixture_slow_setup_preserves_serving_budget \
		--exact-prefix "" --contains "test result: ok. 2 passed; 0 failed; 0 ignored;"

# rust-mcp-process.yml (unit controls, ordered approval fixtures, contract).
# The inline diagnostic and receipt-finalization controls live in
# test_mcp_process_contract.py.
mcp-process-contract:
	@mkdir -p "$(AREA_EVIDENCE)"
	$(AREA_ENV) $(AREA_PYTHON) scripts/rust-port/test_mcp_oracle.py
	$(AREA_ENV) $(AREA_PYTHON) scripts/rust-port/test_mcp_process_contract.py
	$(MAKE) mcp-ordered-fixtures-check
	$(AREA_BUILD_CLI)
	$(AREA_ENV) $(AREA_PYTHON) scripts/rust-port/mcp_process_contract.py \
		--reference mcp-anomaly-ordered-v1 --rust "$(AREA_CLI)" \
		--receipt "$(AREA_EVIDENCE)/native-mcp-process.json"
	$(AREA_CHECK) receipt "$(AREA_EVIDENCE)/native-mcp-process.json" --profile mcp-process

# rust-api-transport.yml
api-transport-contract:
	@mkdir -p "$(AREA_EVIDENCE)"
	$(AREA_ENV) $(AREA_PYTHON) scripts/rust-port/test_api_transport_contract.py -v
	$(CARGO) build -p symvault-mcp --example api_transport_probe --locked
	mkdir -p "$(AREA_BIN)" && cp -f "$(AREA_PROBES)/api_transport_probe" "$(AREA_BIN)/"
	$(AREA_ENV) $(AREA_PYTHON) scripts/rust-port/api_transport_contract.py \
		--rust-probe "$(AREA_BIN)/api_transport_probe" \
		--receipt "$(AREA_EVIDENCE)/native-api-transport.json"
	$(AREA_CHECK) receipt "$(AREA_EVIDENCE)/native-api-transport.json" --profile api-transport

# rust-broker-connect.yml
broker-connect-contract:
	@mkdir -p "$(AREA_EVIDENCE)"
	$(CARGO) test -p symvault-mcp --lib --locked broker::connect::tests:: $(call AREA_LOGGED,native-connect-tests.txt)
	$(AREA_CHECK) log-ok "$(AREA_EVIDENCE)/native-connect-tests.txt" \
		accepted_socket_reset_preserves_delayed_payload connect_passthrough_tunnels_only_allowlisted_loopback_hosts \
		stopping_joins_idle_relay_and_closes_upstream private_and_unlisted_targets_do_not_connect_upstream \
		--contains "4 passed; 0 failed; 0 ignored"
	$(CARGO) build -p symvault-mcp --example connect_contract_probe --locked
	mkdir -p "$(AREA_BIN)" && cp -f "$(AREA_PROBES)/connect_contract_probe" "$(AREA_BIN)/"
	$(AREA_ENV) $(AREA_PYTHON) scripts/rust-port/connect_contract.py \
		--rust "$(AREA_BIN)/connect_contract_probe" \
		--receipt "$(AREA_EVIDENCE)/native-connect.json"
	$(AREA_CHECK) receipt "$(AREA_EVIDENCE)/native-connect.json" --profile connect

# rust-broker-egress.yml
broker-egress-contract:
	@mkdir -p "$(AREA_EVIDENCE)"
	$(CARGO) test -p symvault-core --test policy_contract --locked bounded_network_globs_match_captured_go_unicode_and_escape_cases \
		$(call AREA_LOGGED,native-egress-policy-tests.txt)
	$(AREA_CHECK) log-ok "$(AREA_EVIDENCE)/native-egress-policy-tests.txt" bounded_network_globs_match_captured_go_unicode_and_escape_cases --results-ok
	$(CARGO) test -p symvault-mcp --test egress_broker --locked $(call AREA_LOGGED,native-egress-tests.txt)
	$(AREA_CHECK) log-ok "$(AREA_EVIDENCE)/native-egress-tests.txt" \
		egress_preflight_denies_before_credential_read_or_upstream_contact \
		egress_decoded_path_acl_denies_before_entry_read_or_normalization \
		egress_verified_mitm_injects_and_masks_real_encrypted_credentials \
		egress_callback_error_joins_idle_clients_and_releases_listener \
		egress_stop_cancels_owned_upstream_request_without_waiting_for_network_timeout \
		egress_template_selection_limits_injection_to_the_named_templates \
		egress_template_selection_rejects_unknown_and_empty_names \
		--contains "7 passed; 0 failed; 0 ignored"
	$(CARGO) build -p symvault-cli --bin symvault -p symvault-mcp --example egress_contract_probe --locked
	mkdir -p "$(AREA_BIN)" && cp -f "$(RUST_BINARY)" "$(AREA_CLI)" && cp -f "$(AREA_PROBES)/egress_contract_probe" "$(AREA_BIN)/"
	$(AREA_ENV) $(AREA_PYTHON) scripts/rust-port/egress_contract.py \
		--rust-cli "$(AREA_CLI)" --rust-probe "$(AREA_BIN)/egress_contract_probe" \
		--receipt "$(AREA_EVIDENCE)/native-egress.json"
	$(AREA_CHECK) receipt "$(AREA_EVIDENCE)/native-egress.json" --profile egress
	$(AREA_ENV) $(AREA_PYTHON) scripts/rust-port/cligap.py --binary "$(AREA_CLI)" \
		--output "$(AREA_EVIDENCE)/native-broker-gaps.json"
	$(AREA_CHECK) gaps "$(AREA_EVIDENCE)/native-broker-gaps.json" \
		--exact-path "symvault broker" --exact-path "symvault run" --min-paths 134:100

# rust-cli-artifacts.yml. Native shells: bash (Homebrew bash on macOS, as in
# CI), zsh and fish must exist; the contract fails without them.
CLI_ARTIFACT_TEST_TARGETS := --test completions --test cli_generate_manpages --test cli_help \
	--test cli_help_subcommand --test cli_update_help --test cli_get_list_help_differential --test cli_completion_args --test cli_dynamic_setup_help
cli-artifacts-contract:
	@mkdir -p "$(AREA_EVIDENCE)"
	$(AREA_ENV) $(AREA_PYTHON) scripts/rust-port/test_cligap.py
	$(AREA_ENV) $(AREA_PYTHON) scripts/rust-port/go_observations_common.py replay-go-text cli-artifacts-go-manual \
		--output "$(AREA_EVIDENCE)/native-go-manual-tests.txt"
	$(AREA_CHECK) go-text-pass "$(AREA_EVIDENCE)/native-go-manual-tests.txt" \
		TestManpageLiteralText TestManualConfigPathIsLiteralAndDescriptionsAreRestored \
		TestManualLiteralPathDoesNotRewriteOtherDescriptions
	$(AREA_ENV) $(AREA_PYTHON) scripts/rust-port/go_observations_common.py replay-checked cli-artifacts-port-fixture --file $(PORT_CLI_FIXTURE)
	$(AREA_ENV) $(AREA_PYTHON) scripts/rust-port/manual_path_contract_test.py
	$(AREA_ENV) $(AREA_PYTHON) scripts/rust-port/test_cli_artifacts_contract.py
	$(AREA_ENV) $(CARGO) test -p symvault-cli --locked --bin symvault \
		actual_go_protocol_queries_replay_through_real_rust_sessions_and_store $(call AREA_LOGGED,native-cli-protocol-tests.txt)
	$(AREA_CHECK) log-ok "$(AREA_EVIDENCE)/native-cli-protocol-tests.txt" \
		actual_go_protocol_queries_replay_through_real_rust_sessions_and_store --results-ok
	$(AREA_ENV) $(CARGO) test -p symvault-cli --locked \
		$(CLI_ARTIFACT_TEST_TARGETS) $(call AREA_LOGGED,native-cli-help-tests.txt)
	$(AREA_CHECK) log-ok "$(AREA_EVIDENCE)/native-cli-help-tests.txt" --results-ok
	$(AREA_BUILD_CLI)
	$(AREA_ENV) $(if $(wildcard /opt/homebrew/bin/bash),CLI_ARTIFACTS_BASH=/opt/homebrew/bin/bash) \
		$(AREA_PYTHON) scripts/rust-port/cli_artifacts_contract.py \
		--rust "$(AREA_CLI)" --receipt "$(AREA_EVIDENCE)/native-cli-artifacts.json" --require-native-shells
	$(AREA_CHECK) receipt "$(AREA_EVIDENCE)/native-cli-artifacts.json" --profile cli-artifacts
	$(AREA_ENV) $(AREA_PYTHON) scripts/rust-port/cligap.py --binary "$(AREA_CLI)" \
		--output "$(AREA_EVIDENCE)/native-cli-artifact-gaps.json"
	$(AREA_CHECK) gaps "$(AREA_EVIDENCE)/native-cli-artifact-gaps.json" --no-missing-paths --min-paths 134:100

# rust-intake-cli.yml
intake-cli-contract:
	@mkdir -p "$(AREA_EVIDENCE)"
	$(AREA_ENV) $(CARGO) test -p symvault-sync --locked \
		--test intake_spool_security --test intake_scan_summary --test intake_watcher_contract --test intake_run_loop \
		$(call AREA_LOGGED,native-intake-tests.txt)
	$(AREA_CHECK) log-ok "$(AREA_EVIDENCE)/native-intake-tests.txt" --results-ok
	$(AREA_BUILD_CLI)
	$(AREA_ENV) $(AREA_PYTHON) scripts/rust-port/intake_watch_contract.py \
		--rust "$(AREA_CLI)" --receipt "$(AREA_EVIDENCE)/native-intake-cli.json"
	$(AREA_CHECK) receipt "$(AREA_EVIDENCE)/native-intake-cli.json" --profile intake
	$(AREA_ENV) $(AREA_PYTHON) scripts/rust-port/cligap.py --binary "$(AREA_CLI)" \
		--output "$(AREA_EVIDENCE)/native-intake-gaps.json"
	$(AREA_CHECK) gaps "$(AREA_EVIDENCE)/native-intake-gaps.json" --prefix "symvault intake"

# rust-serve-cli.yml
serve-cli-contract:
	@mkdir -p "$(AREA_EVIDENCE)"
	$(CARGO) test -p symvault-cli --locked --test cli_agent_setup_serve_stubs $(call AREA_LOGGED,native-serve-stubs-tests.txt)
	$(AREA_CHECK) log-ok "$(AREA_EVIDENCE)/native-serve-stubs-tests.txt" --results-ok
	$(CARGO) test -p symvault-cli --locked --test cli_mcp_http_flags $(call AREA_LOGGED,native-serve-flags-tests.txt)
	$(AREA_CHECK) log-ok "$(AREA_EVIDENCE)/native-serve-flags-tests.txt" --results-ok
	$(CARGO) test -p symvault-cli --bin symvault --locked daemon_commands::tests:: $(call AREA_LOGGED,native-serve-daemon-tests.txt)
	$(AREA_CHECK) log-ok "$(AREA_EVIDENCE)/native-serve-daemon-tests.txt" --results-ok
	$(AREA_BUILD_CLI)
	$(AREA_ENV) $(AREA_PYTHON) scripts/rust-port/serve_contract.py \
		--rust "$(AREA_CLI)" --receipt "$(AREA_EVIDENCE)/native-serve-cli.json"
	$(AREA_CHECK) receipt "$(AREA_EVIDENCE)/native-serve-cli.json" --profile serve
	$(AREA_ENV) $(AREA_PYTHON) scripts/rust-port/cligap.py --binary "$(AREA_CLI)" \
		--output "$(AREA_EVIDENCE)/native-serve-gaps.json"
	$(AREA_CHECK) gaps "$(AREA_EVIDENCE)/native-serve-gaps.json" --prefix "symvault serve"

# rust-signal-process.yml. signal-process-differential (Makefile, above) writes
# the receipt; the workflow's receipt assertions run here.
signal-process-contract:
	@mkdir -p "$(AREA_EVIDENCE)"
	$(CARGO) test -p symvault-cli --bin symvault --locked run_commands $(call AREA_LOGGED,native-signal-tests.txt)
	$(AREA_CHECK) log-ok "$(AREA_EVIDENCE)/native-signal-tests.txt" --results-ok
	$(CARGO) test -p symvault-cli --bin symvault --locked -- tui::tests mcp_shutdown::tests process_signals::tests $(call AREA_LOGGED,native-signal-clipboard-tests.txt)
	$(AREA_CHECK) log-ok "$(AREA_EVIDENCE)/native-signal-clipboard-tests.txt" ui_signal_with_held_copy_process_contract armed_signal_clear_follows_the_copy_lifetime sigquit_shutdown_clears_an_armed_clipboard http_signal_shutdown_clears_an_armed_clipboard http_sighup_follows_the_armed_clipboard_timer http_shutdown_bounds_a_hung_clipboard_backend sigquit_shutdown_bounds_a_hung_clipboard_backend armed_clipboard_guard_takes_over_an_inherited_sighup_ignore --results-ok
	$(CARGO) test -p symvault-mcp --test clipboard_http_signal_clear --locked $(call AREA_LOGGED,native-signal-http-clipboard-tests.txt)
	$(AREA_CHECK) log-ok "$(AREA_EVIDENCE)/native-signal-http-clipboard-tests.txt" http_shutdown_clears_the_clipboard_armed_by_copy_to_clipboard --results-ok
	$(CARGO) test -p symvault-platform --lib --locked text_clipboard::tests $(call AREA_LOGGED,native-signal-text-clipboard-tests.txt)
	$(AREA_CHECK) log-ok "$(AREA_EVIDENCE)/native-signal-text-clipboard-tests.txt" clear_before_exit_refuses_a_racing_copy failed_expiry_clear_is_retried_and_surfaced failed_explicit_clear_keeps_the_copy_and_schedules_a_retry --results-ok
	rm -f "$(CARGO_TARGET_DIR)/native-signals.json"
	$(MAKE) signal-process-differential
	$(AREA_CHECK) receipt "$(CARGO_TARGET_DIR)/native-signals.json" --profile signal

# rust-store.yml: Rust writers, manifests and indexes (the live Go writer
# acceptance tests are retired; see docs/adr/0036-go-removal.md).
store-live-contract:
	@mkdir -p "$(AREA_EVIDENCE)"
	$(CARGO) test -p symvault-store --all-targets --all-features --locked $(call AREA_LOGGED,rust-store-tests.txt)
	$(AREA_CHECK) log-ok "$(AREA_EVIDENCE)/rust-store-tests.txt" --results-ok
	$(AREA_ENV) $(AREA_PYTHON) scripts/rust-port/go_observations_common.py replay-go-json store-live --output "$(AREA_EVIDENCE)/storage-differential.jsonl"
	$(AREA_CHECK) go-json "$(AREA_EVIDENCE)/storage-differential.jsonl" \
		TestEntryWriterGoRustLiveAcceptance TestManifestSequenceGoRustDifferential \
		TestManifestSequenceJSONTransportControls TestEncryptedIndexGoRustLiveAcceptance TestEncryptedIndexBuildEmptyGoRust

# rust-store-observations.yml
store-observations-contract:
	@mkdir -p "$(AREA_EVIDENCE)"
	$(AREA_ENV) $(AREA_PYTHON) scripts/rust-port/go_observations_common.py replay-go-json store-observations --output "$(AREA_EVIDENCE)/store-observations.jsonl"
	$(AREA_CHECK) go-json "$(AREA_EVIDENCE)/store-observations.jsonl" \
		TestRepeatedPinnedStoreObservationsHaveStableProjection TestClockProjectionPreservesOtherJSONBytes
	$(AREA_ENV) $(AREA_PYTHON) scripts/rust-port/go_observations_common.py replay-checked store-observations-fixture --file testdata/port/store/store.json

# rust-sync-observations.yml (including the Git I/O observation step)
sync-observations-contract:
	@mkdir -p "$(AREA_EVIDENCE)"
	$(AREA_ENV) $(AREA_PYTHON) scripts/rust-port/go_observations_common.py replay-go-json sync-observations-syncgen --output "$(AREA_EVIDENCE)/sync-observations.jsonl"
	$(AREA_ENV) $(AREA_PYTHON) scripts/rust-port/go_observations_common.py replay-go-json sync-observations-backup --output "$(AREA_EVIDENCE)/sync-observations.jsonl" --append
	$(AREA_CHECK) go-json "$(AREA_EVIDENCE)/sync-observations.jsonl" \
		TestPinnedSyncOracleIsRepeatable TestPinnedSyncArchiveContract TestCreateBackup_NormalizesTarMemberSeparators
	$(AREA_ENV) $(AREA_PYTHON) scripts/rust-port/go_observations_common.py replay-checked sync-observations-fixtures --file testdata/port/sync/portable.json --file testdata/port/sync/git-io.json

# rust-pairing.yml: oracle-bound steps not covered by pairing-differential,
# config-profile-differential and device-list-differential.
# The macOS trusted-alias auth case allocates its fixture in the per-user temp
# dir itself; the TMPDIR export below only keeps the other fixtures on the same
# volume as the alias (the replay no longer depends on it).
AREA_PAIRING_TMP := $(if $(filter Darwin,$(shell uname -s)),TMPDIR="$(shell getconf DARWIN_USER_TEMP_DIR)")
pairing-oracle-contract:
	@mkdir -p "$(AREA_EVIDENCE)"
	# The cli/import/auth/startup differentials interleave the live Go CLI and the Rust CLI on shared
	# vaults: a reverse check, attested once (historical). The Go process-tree harness tests are
	# recorded observations.
	$(AREA_ENV) $(AREA_PYTHON) scripts/rust-port/go_observations_common.py verify-attestation pairing-oracle
	$(AREA_ENV) $(AREA_PYTHON) scripts/rust-port/go_observations_common.py replay-go-text pairing-process-tree --output "$(AREA_EVIDENCE)/pairing-process-tree.log"
	$(AREA_ENV) $(AREA_PYTHON) scripts/rust-port/gate_area_check.py go-text-pass "$(AREA_EVIDENCE)/pairing-process-tree.log" TestExecuteNativeObservations

# rust-tui.yml: the named browser tests of `cargo test -p symvault-cli
# -p symvault-platform --all-targets` (the whole run is rust-test).
tui-named-tests:
	@mkdir -p "$(AREA_EVIDENCE)"
	$(CARGO) test -p symvault-cli --bin symvault --locked tui::tests:: $(call AREA_LOGGED,tui-tests.txt)
	$(AREA_CHECK) log-ok "$(AREA_EVIDENCE)/tui-tests.txt" --exact-prefix "tui::tests::" --results-ok \
		encrypted_browser_masks_sensitive_values_until_explicit_reveal \
		browser_filters_navigation_and_canceled_delete_preserve_encrypted_entries \
		successful_copy_owns_ttl_and_quit_cleanup_even_with_disabled_timer \
		every_field_is_masked_until_an_approved_reveal \
		terminal_escape_surfaces_remain_stripped_and_copy_prefers_the_password \
		updated_sort_compares_instants_and_generator_does_not_write_entry

# kdf-resource-policy.yml (Rust legs; the four historical Go KDF envelopes are
# frozen in testdata/port/crypto/kdf-policy-v1.json).
kdf-resource-policy-contract:
	@mkdir -p "$(AREA_EVIDENCE)/kdf-policy"
	$(AREA_ENV) $(AREA_PYTHON) scripts/rust-port/check_argon2_upstream.py
	$(AREA_ENV) $(AREA_PYTHON) scripts/rust-port/frozen_generator_replay.py replay kdf-policy
	$(MAKE) --no-print-directory fixtures-verify FIXTURE="testdata/port/crypto/kdf-policy-v1.json"
	$(CARGO) test --manifest-path third_party/argon2/Cargo.toml --all-features --locked
	$(AREA_ENV) $(AREA_PYTHON) scripts/rust-port/go_observations_common.py replay-go-json kdf-go-crypto --output "$(AREA_EVIDENCE)/kdf-go.jsonl"
	$(AREA_ENV) $(AREA_PYTHON) scripts/rust-port/go_observations_common.py replay-go-json kdf-go-vault --output "$(AREA_EVIDENCE)/kdf-go.jsonl" --append
	$(AREA_CHECK) go-json "$(AREA_EVIDENCE)/kdf-go.jsonl" TestArgon2ResourcePolicyLimits \
		TestArgon2PreflightRejectsWholeEnvelopeBeforeKDF TestHistoricalGoKDFPolicyEnvelopes \
		TestArgon2BoundedAdmissionRunsRealDerivations TestArgon2LegacyAdmissionExcludesAutomaticDerivation \
		TestKDFPolicyMigrationVerifiesIdentityAndRetainsBothBackups \
		TestKDFPolicyMigrationWrongPassphraseAndExistingBackupLeaveFilesIntact \
		TestKDFPolicyMigrationRollsBackAfterConfigReplacementFailure TestKDFPolicyMigrationAcceptsNullVaultConfig
	$(CARGO) test -p symvault-crypto --all-features --locked
	$(CARGO) test -p symvault-cli --bin symvault --locked migrate_kdf_commands::tests $(call AREA_LOGGED,kdf-rust-migration.log)
	$(AREA_CHECK) log-ok "$(AREA_EVIDENCE)/kdf-rust-migration.log" --exact-prefix "migrate_kdf_commands::tests::" \
		policy_migration_retains_originals_and_rewrites_same_identity \
		policy_migration_wrong_passphrase_and_old_backup_do_not_mutate_files \
		policy_migration_restores_both_files_after_post_replacement_failure \
		policy_migration_accepts_null_vault_configuration \
		--contains "$(AREA_KDF_MIGRATION_TESTS) passed; 0 failed; 0 ignored"
	# Go<->Rust KDF migration integration drove the live Go CLI: attested once (historical).
	$(AREA_ENV) $(AREA_PYTHON) scripts/rust-port/go_observations_common.py verify-attestation kdf-go-rust-integration

# vault-read-resource-policy.yml
read-resource-policy-contract:
	@mkdir -p "$(AREA_EVIDENCE)"
	$(AREA_ENV) $(AREA_PYTHON) scripts/rust-port/go_observations_common.py replay-go-json read-policy-go --output "$(AREA_EVIDENCE)/go-read-policy.jsonl"
	$(AREA_CHECK) go-json "$(AREA_EVIDENCE)/go-read-policy.jsonl" \
		TestResourcePolicyAdmissionBoundsActualEntryReads \
		TestResourcePolicyFailedIndexPreservesFileAndFindFallsBack \
		TestResourcePolicyRecoveryRejectsOversizeBeforeMutation \
		TestResourcePolicyTemplateResolutionsShareOneAllowance \
		TestResourcePolicyCommandRefsShareOneAllowance
	$(AREA_ENV) $(AREA_PYTHON) scripts/rust-port/frozen_generator_replay.py replay read-policy \
		--receipt "$(AREA_EVIDENCE)/native-read-policy.json"
	$(MAKE) --no-print-directory fixtures-verify FIXTURE="testdata/port/store/read-resource-policy.json crates/symvault-cli/tests/fixtures/import-review"
	$(CARGO) test -p symvault-store --lib --all-features > "$(AREA_EVIDENCE)/rust-read-store.log" 2>&1 || { cat "$(AREA_EVIDENCE)/rust-read-store.log"; exit 1; }
	$(CARGO) test -p symvault-cli --bin symvault template_resolutions_share_the_operation_allowance \
		> "$(AREA_EVIDENCE)/rust-read-template.log" 2>&1 || { cat "$(AREA_EVIDENCE)/rust-read-template.log"; exit 1; }
	$(CARGO) test -p symvault-mcp --lib run_command_secret_refs_share_one_resource_allowance \
		> "$(AREA_EVIDENCE)/rust-read-mcp.log" 2>&1 || { cat "$(AREA_EVIDENCE)/rust-read-mcp.log"; exit 1; }
	$(AREA_CHECK) log-ok "$(AREA_EVIDENCE)/rust-read-store.log" \
		actual_go_resource_policy_observations_match_rust recovery_resource_failures_preserve_journal_and_originals
	$(AREA_CHECK) log-ok "$(AREA_EVIDENCE)/rust-read-template.log" template_resolutions_share_the_operation_allowance
	$(AREA_CHECK) log-ok "$(AREA_EVIDENCE)/rust-read-mcp.log" run_command_secret_refs_share_one_resource_allowance

# mcp-http-shutdown.yml (the Go -race tests of the frozen oracle are the committed
# mcp-http-shutdown-go-tests observation, replayed into the same jsonl), plus the
# Rust leg (MCP-003/HTTP-004/CLI-007): the real Go oracle and the Rust CLI each
# drain a real `mcp` HTTP server on SIGINT/SIGTERM/SIGQUIT with a request in
# flight (finishing inside the 5 s window and exceeding it); the unit tests
# are the HttpShutdown drain controls it relies on.
mcp-http-shutdown-contract:
	@mkdir -p "$(AREA_EVIDENCE)"
	$(AREA_ENV) $(AREA_PYTHON) scripts/rust-port/mcp_http_shutdown_go_tests.py --replay "$(AREA_EVIDENCE)/native-http-shutdown.jsonl"
	$(AREA_CHECK) go-json "$(AREA_EVIDENCE)/native-http-shutdown.jsonl" \
		TestHTTPShutdownActiveFactoryContract/drain TestHTTPShutdownActiveFactoryContract/deadline \
		TestHTTPShutdownIdleTransportContract TestHTTPShutdownPartialRequestDoesNotReachFactory \
		TestHTTPShutdownCleanupRetainsActiveOwnership TestApprovalUninterruptibleTerminalFailsClosed \
		TestSecurePromptContextCancelsActualProcess TestSecurePromptContextRejectsLateAffirmative \
		TestAuthorizationCancellationRetiresOwnPendingConsent/ordinary-approval \
		TestAuthorizationCancellationRetiresOwnPendingConsent/late-approval-after-cancel \
		TestApprovalCancellationDeniesPendingAndLateReply/blocked-read \
		TestApprovalCancellationDeniesPendingAndLateReply/late-yes
	$(AREA_ENV) $(AREA_PYTHON) scripts/rust-port/test_http_drain_contract.py
	$(CARGO) test -p symvault-mcp --lib --locked http::shutdown::tests::drain $(call AREA_LOGGED,native-http-drain-unit.txt)
	$(AREA_CHECK) log-ok "$(AREA_EVIDENCE)/native-http-drain-unit.txt" \
		drain_lets_the_request_in_flight_finish_cooperative_io drain_force_closes_at_the_deadline_cooperative_io \
		drain_without_connections_is_clean_and_immediate --results-ok
	$(AREA_BUILD_CLI)
	$(AREA_ENV) $(AREA_PYTHON) scripts/rust-port/http_drain_contract.py \
		--rust "$(AREA_CLI)" --receipt "$(AREA_EVIDENCE)/native-http-drain.json"
	$(AREA_CHECK) receipt "$(AREA_EVIDENCE)/native-http-drain.json" --profile http-drain

# rust-tui.yml. Validation tools (pyte) live in a venv under the evidence dir.
$(AREA_VENV)/.ready: scripts/rust-port/tui-validation-requirements.txt
	@mkdir -p "$(AREA_EVIDENCE)"
	$(AREA_PYTHON) -m venv "$(AREA_VENV)"
	"$(AREA_VENV)/bin/pip" install --quiet --disable-pip-version-check -r scripts/rust-port/tui-validation-requirements.txt
	@touch "$@"

# macOS: the harness checks only. tui_contract.py on Darwin reads and writes
# the real pasteboard and asserts GITHUB_ACTIONS=true plus a disposable host,
# so the local gate does not run it there (repository rule: never touch the
# real clipboard). The Linux lane runs the contract against a private Xvfb.
tui-harness-check: $(AREA_VENV)/.ready
	$(AREA_ENV) "$(AREA_VENV)/bin/python3" scripts/rust-port/tui_harness_test.py
	@if [ "$$(uname -s)" = "Darwin" ]; then python3 scripts/rust-port/go_observations_common.py verify-attestation tui-contract; fi

# tui_contract.py rebuilds the CLI from source with the acceptance profile
# below and compares bytes, so the binary under test is built the same way, in
# its own target dir (it would otherwise rebuild every crate of the shared
# target dir in a different profile).
#
# The contract is Go-free: the Rust browser runs live under tui_driver.py (a
# stdlib pty/termios console driver) and the symvault-store `tui-snapshot`
# example reads the encrypted store; the Go side is the committed observation
# fixtures/go-observations/tui-contract.<goos>.json, and the driver equivalence
# evidence proves the Python driver reproduces the Go helper's Rust-side rows.
# Both were recorded once on a Go capture host (tag legacy/go-oracle); there is no capture target here.
TUI_TARGET := $(AREA_EVIDENCE)/tui-candidate
TUI_BUILD_ENV := CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0
# Two builds: one combined `-p ... -p ...` build unifies features differently and the binary would no longer
# be the byte-identical source rebuild the contract checks.
TUI_CARGO_BUILD := CARGO_TARGET_DIR="$(TUI_TARGET)" $(TUI_BUILD_ENV) $(CARGO) build -p symvault-cli --bin symvault --locked
TUI_CARGO_SNAPSHOT := CARGO_TARGET_DIR="$(TUI_TARGET)" $(TUI_BUILD_ENV) $(CARGO) build -p symvault-store --example tui-snapshot --locked
TUI_SNAPSHOT := $(TUI_TARGET)/debug/examples/tui-snapshot

tui-contract: $(AREA_VENV)/.ready
	@rm -rf "$(AREA_EVIDENCE)/tui" && mkdir -p "$(AREA_EVIDENCE)/tui"
	$(TUI_CARGO_BUILD)
	$(TUI_CARGO_SNAPSHOT)
	$(AREA_ENV) "$(AREA_VENV)/bin/python3" scripts/rust-port/tui_harness_test.py
	$(AREA_ENV) "$(AREA_VENV)/bin/python3" scripts/rust-port/tui_driver_equivalence.py check
	$(AREA_ENV) "$(AREA_VENV)/bin/python3" scripts/rust-port/tui_contract.py \
		--rust-cli "$(TUI_TARGET)/debug/symvault" --snapshot-bin "$(TUI_SNAPSHOT)" --receipt "$(AREA_EVIDENCE)/tui/native-tui.json"
	$(AREA_ENV) "$(AREA_VENV)/bin/python3" scripts/rust-port/tui_contract.py \
		--rust-cli "$(TUI_TARGET)/debug/symvault" --snapshot-bin "$(TUI_SNAPSHOT)" --receipt "$(AREA_EVIDENCE)/tui/native-tui.json" --validate-receipt \
		--candidate "$$(git rev-parse HEAD)" \
		--expected-receipt-sha256 "$$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$(AREA_EVIDENCE)/tui/native-tui.json")"
	$(AREA_ENV) "$(AREA_VENV)/bin/python3" scripts/rust-port/tui_mutation_test.py \
		--rust-cli "$(TUI_TARGET)/debug/symvault" --snapshot-bin "$(TUI_SNAPSHOT)" --native-receipt "$(AREA_EVIDENCE)/tui/native-tui.json" \
		--receipt "$(AREA_EVIDENCE)/tui/native-mutation.json"

rust-gates-core: store-differential audit-differential
	$(MAKE) rust-lint
	$(MAKE) rust-check
	$(MAKE) rust-test
	$(MAKE) rust-security
	$(MAKE) rust-fuzz-smoke
	$(MAKE) rust-features
	$(MAKE) rust-coverage

rust-gates: rust-gates-core rust-miri

# Fetch the locked Rust dependencies
deps:
	$(CARGO) fetch --locked

# Help target
help:
	@echo "Available targets:"
	@echo "  build              - Build the release binary and copy it to ./symvault"
	@echo "  test               - Run all tests (nextest + doctests)"
	@echo "  test-fast          - Run all tests with the plain cargo harness"
	@echo "  test-coverage      - Run tests with coverage report"
	@echo "  cover              - Same as test-coverage"
	@echo "  test-coverage-html - Generate HTML coverage report"
	@echo "  test-core          - Run tests for the store, core and crypto crates"
	@echo "  test-vault         - Run symvault-store tests"
	@echo "  test-config        - Run symvault-core tests"
	@echo "  test-crypto        - Run symvault-crypto tests"
	@echo "  clean              - Clean local build outputs, coverage files, and scratch dirs"
	@echo "  lint               - Run rustfmt and Clippy with warnings denied"
	@echo "  fmt                - Format code (cargo fmt)"
	@echo "  fmt-check          - Check formatting (fails if rustfmt would change files)"
	@echo "  deps               - Fetch the locked dependencies"
	@echo "  completions        - Generate shell completions"
	@echo "  manpages           - Generate manual pages"
	@echo "  fixtures-verify    - Go-free check of all frozen oracle fixtures (FIXTURE=path limits it)"
	@echo "  port-fixtures-check    - Verify the frozen CLI fixtures"
	@echo "  core-fixtures-check    - Verify the frozen core fixtures have not drifted"
	@echo "  quota-fixtures-check    - Verify pure quota transition vectors have not drifted"
	@echo "  policy-fixtures-check    - Verify the frozen policy/tier fixtures have not drifted"
	@echo "  sync-io-differential - Verify the frozen sync/import/archive/intake contracts"
	@echo "  pass-gpg-differential - Verify the pass importer against real gpg"
	@echo "  crypto-differential - Verify the frozen age and KDF vectors against Rust"
	@echo "  store-differential - Verify the frozen storage reopen and read-only fixtures"
	@echo "  data-safety-differential - Verify the pre-Rust-mutation backup gate over Go-created vaults (Go-free replay of the recorded Go seed calls; needs only the Rust CLI and the data_safety_probe example)"
	@echo "  audit-fixtures-check - Verify audit fixture provenance and drift"
	@echo "  audit-differential - Verify the frozen audit chain, rotation, and export"
	@echo "  rust-fuzz-smoke   - Run the deterministic bounded Rust age/KDF fuzz smoke"
	@echo "  rust-fuzz         - Run the bounded main/scheduled Rust age/KDF fuzz pass"
	@echo "  port-contract      - Run all Rust-port contract preparation gates"
	@echo "  rust-007-differential - Check the frozen config/session/quota/platform contracts"
	@echo "  rust-build         - Build the staged Rust workspace"
	@echo "  rust-check         - Check all Rust targets and features"
	@echo "  rust-lint          - Run rustfmt and Clippy with warnings denied"
	@echo "  rust-test          - Run Rust nextest and doctests"
	@echo "  rust-miri          - Run symvault-core tests under Miri"
	@echo "  rust-gates-core    - Run every staged Rust gate except Miri"
	@echo "  rust-features      - Check each Rust feature independently"
	@echo "  rust-coverage      - Measure Rust workspace coverage"
	@echo "  rust-security      - Run Rust advisory and dependency-policy gates"
	@echo "  rust-fuzz-lock     - Verify the independent fuzz manifest and lockfile"
	@echo "  rust-fuzz-lock-sync - Re-resolve fuzz/Cargo.lock after a root dependency bump"
	@echo "  rust-gates         - Run every staged Rust gate"
	@echo "  docs-check         - Check documentation for deprecated terms and incorrect syntax"
	@echo "  editors-build      - Build all editor plugins (VS Code, Cursor, Neovim)"
	@echo "  editors-test       - Test all editor plugins"
	@echo "  editors-package    - Package editor plugins (.vsix, .tar.gz)"
	@echo "  editors-clean      - Clean editor build artifacts"
	@echo "  help               - Show this help message"

# Editor plugin targets
editors-build:
	@echo "Building editor plugins..."
	@bash scripts/build-editors.sh

editors-test:
	@echo "Testing editor plugins..."
	@cd editors/mcp-client && npm test
	@cd editors/vscode && npm test

editors-package:
	@echo "Packaging editor plugins..."
	@bash scripts/package-vscode.sh
	@bash scripts/package-cursor.sh
	@bash scripts/package-nvim.sh

editors-clean:
	@echo "Cleaning editor build artifacts..."
	@rm -rf editors/mcp-client/out editors/mcp-client/node_modules
	@rm -rf editors/vscode/out editors/vscode/node_modules
	@rm -rf editors/cursor/out editors/cursor/node_modules
	@rm -f editors/**/*.vsix editors/**/*.tar.gz

# Check documentation for deprecated terms and incorrect syntax
docs-check:
	@echo "Checking documentation for deprecated terms and incorrect syntax..."
	@errors=0; \
	for pattern in "brew install --cask openpass" "mcp-config --agent" "mcp_openpass_openpass" "X-Symaira Vault-Agent"; do \
		if grep -r "$$pattern" README.md docs homebrew .gitignore --exclude-dir=dist --exclude-dir=coverage --exclude-dir=node_modules 2>/dev/null; then \
			echo "Found deprecated pattern: $$pattern"; \
			errors=$$((errors + 1)); \
		fi; \
	done; \
	for pattern in "symvault mcp-config" "symvault mcp token" "symvault mcp-token-rotate"; do \
		if grep -r "$$pattern" README.md SECURITY.md .goreleaser.yml docs homebrew \
			--exclude="migration-v3-to-v4.md" \
			--exclude="MIGRATION-RENAME.md" \
			--exclude-dir=adr \
			--exclude-dir=man \
			--exclude-dir=skills \
			--exclude-dir=dist \
			--exclude-dir=coverage \
			--exclude-dir=node_modules 2>/dev/null; then \
			echo "Found deprecated active documentation command: $$pattern"; \
			errors=$$((errors + 1)); \
		fi; \
	done; \
	for pattern in 'symvault agent token [^[:space:]`]+ (new|list|revoke|rotate)' 'symvault agent profile [^[:space:]`]+ (show|edit|export)'; do \
		if grep -rE "$$pattern" README.md SECURITY.md .goreleaser.yml docs homebrew \
			--exclude-dir=man \
			--exclude-dir=dist \
			--exclude-dir=coverage \
			--exclude-dir=node_modules 2>/dev/null; then \
			echo "Found agent argument before its action; use action-first command order: $$pattern"; \
			errors=$$((errors + 1)); \
		fi; \
	done; \
	if grep -rE 'symvault agent token new [^[:space:]`]+ .*--expires' README.md SECURITY.md docs homebrew \
		--exclude="migration-v3-to-v4.md" \
		--exclude-dir=adr \
		--exclude-dir=man \
		--exclude-dir=skills \
		--exclude-dir=dist \
		--exclude-dir=coverage \
		--exclude-dir=node_modules 2>/dev/null; then \
		echo "Found deprecated --expires flag on agent token command; use --ttl"; \
		errors=$$((errors + 1)); \
	fi; \
	for tool in "openpass_list" "openpass_get" "openpass_generate" "openpass_health"; do \
		if grep -rE "\b$$tool\b" README.md docs homebrew .gitignore --exclude-dir=dist --exclude-dir=coverage --exclude-dir=node_modules 2>/dev/null; then \
			echo "Found deprecated tool name: $$tool"; \
			errors=$$((errors + 1)); \
		fi; \
	done; \
	for pattern in "./openpass" "cd Symaira Vault"; do \
		if grep -rF "$$pattern" CONTRIBUTING.md 2>/dev/null; then \
			echo "Found stale post-rename example in CONTRIBUTING.md: $$pattern"; \
			errors=$$((errors + 1)); \
		fi; \
	done; \
	echo "Checking README.md links..."; \
	for link in $$(grep -oE '\[([^]]+)\]\(([^)]+)\)' README.md | grep -v '^http' | grep -v '^#' | sed 's/.*](\([^)]*\)).*/\1/'); do \
		case "$$link" in \
			CODE_OF_CONDUCT.md|CONTRIBUTING.md|LICENSE|SECURITY.md|config.yaml.example) \
				if [ ! -f "$$link" ]; then \
					echo "Broken link in README.md: $$link"; \
					errors=$$((errors + 1)); \
				fi; \
				;; \
			docs/*) \
				if [ ! -f "$$link" ]; then \
					echo "Broken link in README.md: $$link"; \
					errors=$$((errors + 1)); \
				fi; \
				;; \
		esac; \
	done; \
	if [ $$errors -gt 0 ]; then \
		echo "Found $$errors documentation issues."; \
		exit 1; \
	fi; \
	echo "Documentation check passed."

.PHONY: mcp-list-fixtures-check mcp-list-differential mcp-call-fixtures-check mcp-call-differential
mcp-list-fixtures-check: mcp-ordered-fixtures-check

mcp-list-differential: mcp-list-fixtures-check
	$(CARGO) test -p symvault-mcp --test tool_list_contract --locked

.PHONY: csv-import-differential
csv-import-differential:
	$(MAKE) --no-print-directory fixtures-verify FIXTURE="testdata/port/sync/csv.json"
	$(CARGO) test -p symvault-sync --test csv_contract --locked

.PHONY: mcp-render-differential
mcp-render-differential:
	$(MAKE) --no-print-directory fixtures-verify FIXTURE="testdata/port/mcp_render.json"
	$(CARGO) test -p symvault-mcp --test render_contract --locked

.PHONY: onepass-import-differential
onepass-import-differential:
	$(MAKE) --no-print-directory fixtures-verify FIXTURE="testdata/port/sync/onepass.json"
	$(CARGO) test -p symvault-sync --test onepass_contract --locked

# IO-001: the pass importer against REAL gpg (disposable GNUPGHOME, test-only
# keys). fixtures-verify of the frozen corpus, then the Rust replay.
.PHONY: pass-gpg-differential
pass-gpg-differential:
	CARGO="$(CARGO)" ./scripts/rust-port/check_pass_gpg.sh

.PHONY: mcp-prompts-differential
mcp-prompts-differential: mcp-ordered-fixtures-check
	$(CARGO) test -p symvault-mcp --test prompts_contract --locked

# IO-001: every Go archive/zip and compress/flate failure of the 1PUX and CXF
# importers (hand-assembled and systematically damaged archives run through the
# REAL Go importers), replayed against the Rust zip reader port.
.PHONY: zip-errors-differential
zip-errors-differential:
	$(MAKE) --no-print-directory fixtures-verify FIXTURE="testdata/port/import/zip-errors.json testdata/port/import/zip-limit.json"
	$(CARGO) test -p symvault-sync --test zip_errors_contract --test zip_limit_contract --test zip_nonutf8_name_pin --locked

.PHONY: cxf-import-differential
cxf-import-differential:
	$(MAKE) --no-print-directory fixtures-verify FIXTURE="testdata/port/import/cxf.json"
	$(CARGO) test -p symvault-sync --test cxf_contract --locked

.PHONY: focus-differential
focus-differential:
	$(MAKE) --no-print-directory fixtures-verify FIXTURE="testdata/port/platform/focus.json"
	$(CARGO) test -p symvault-platform --lib focus_guard_matches_go_oracle --locked

# PLATFORM-001 (#1244): Linux desktop clipboard/autotype routing and the shared
# autotype escapers, frozen from the production Go code. The Linux fixture is
# recorded by driving the real GOOS=linux packages with fake desktop tools; the
# generator (needs a Linux host or container) is archived at tag legacy/go-oracle.
DESKTOP_LINUX_FIXTURE := testdata/port/platform/desktop_linux.json

.PHONY: autotype-escape-fixtures-check desktop-linux-fixtures-check desktop-linux-fixtures-ci desktop-differential
autotype-escape-fixtures-check:
	$(MAKE) --no-print-directory fixtures-verify FIXTURE="testdata/port/platform/autotype_escape.json"

desktop-linux-fixtures-check:
	$(MAKE) --no-print-directory fixtures-verify FIXTURE="$(DESKTOP_LINUX_FIXTURE)"

# The check is a Go-free replay verification and runs on every host.
desktop-linux-fixtures-ci: desktop-linux-fixtures-check

desktop-differential: autotype-escape-fixtures-check desktop-linux-fixtures-ci
	$(CARGO) test -p symvault-platform --test desktop_linux_contract --locked
	$(CARGO) test -p symvault-platform --lib desktop_commands --locked

# PLATFORM-001 slice 2 (#1244): the clipboard path of `symvault get` (routing,
# Countdown, VerifyCleared / ErrClipboardNotCleared). The fixture is recorded
# from the production Go command with an in-memory clipboard; no host clipboard
# or credential is touched. Rust replays it with injected clipboard/clock/stderr.
.PHONY: get-clipboard-fixtures-check get-clipboard-differential
get-clipboard-fixtures-check:
	$(MAKE) --no-print-directory fixtures-verify FIXTURE="testdata/port/platform/get_clipboard.json testdata/port/platform/tui_clipboard.json testdata/port/mcp/clipboard-auto-clear.json testdata/port/platform/get_clipboard_darwin.json"

get-clipboard-differential: get-clipboard-fixtures-check
	$(CARGO) test -p symvault-platform --test get_clipboard_contract --test get_clipboard_darwin_contract --locked
	$(CARGO) test -p symvault-mcp --test clipboard_auto_clear_contract --locked
	$(CARGO) test -p symvault-cli --bin symvault --locked -- get_clipboard_wiring_tests tui::

# PLATFORM-WIRE-001: the clipboard Go really uses on Linux (atotto command
# backend, tool choice fixed in that package's init() from PATH and
# WAYLAND_DISPLAY) behind MCP copy_to_clipboard, `symvault get` and the TUI.
# Two fixtures were recorded by the real Go commands on GOOS=linux with fake
# POSIX-shell tools on a disposable PATH (re-executed child per scenario) and are
# verified on every host by fixtures-verify. The Rust replays run on every Unix; the
# real-binary test (mcp --stdio and `get` on a pty) is Linux-only and, with
# SYMVAULT_GATE=1 (or CI), fails instead of skipping when python3/pty is missing.
MCP_CLIPBOARD_LINUX_FIXTURE := testdata/port/mcp/copy-clipboard-linux.json
GET_CLIPBOARD_LINUX_FIXTURE := testdata/port/platform/get_clipboard_linux.json

.PHONY: clipboard-linux-fixtures-check clipboard-linux-fixtures-ci clipboard-linux-differential
clipboard-linux-fixtures-check:
	$(MAKE) --no-print-directory fixtures-verify FIXTURE="$(MCP_CLIPBOARD_LINUX_FIXTURE) $(GET_CLIPBOARD_LINUX_FIXTURE)"

# The check is a Go-free replay verification and runs on every host.
clipboard-linux-fixtures-ci: clipboard-linux-fixtures-check

clipboard-linux-differential: clipboard-linux-fixtures-ci
	$(CARGO) test -p symvault-mcp --test tools_copy_to_clipboard_linux_contract --locked
	$(CARGO) test -p symvault-platform --test get_clipboard_linux_contract --test owned_clipboard_command_contract --locked
ifeq ($(shell uname -s),Linux)
	SYMVAULT_GATE=1 $(CARGO) test -p symvault-cli --test clipboard_linux_entrypoints --locked
endif

.PHONY: export-differential
export-differential:
	$(MAKE) --no-print-directory fixtures-verify FIXTURE="testdata/port/sync/export.json"
	$(CARGO) test -p symvault-sync --test export_contract --locked

# IO-002: production-Go RestoreBackup error text and side effects for hostile
# and malformed archives, replayed through the Rust restore path.
.PHONY: restore-errors-differential
restore-errors-differential:
	$(MAKE) --no-print-directory fixtures-verify FIXTURE="testdata/port/sync/restore-errors.json testdata/port/sync/restore-gzip-multistream.json"
	$(CARGO) test -p symvault-cli --test restore_errors_contract --locked
	$(CARGO) test -p symvault-cli --test restore_gzip_multistream_contract --locked
	$(CARGO) test -p symvault-sync --test restore_limits --test restore_gzip_multistream --locked

.PHONY: mcp-call-fixtures-check mcp-call-differential mcp-execute-with-secret-fixtures-check mcp-execute-with-secret-differential
mcp-execute-with-secret-fixtures-check: mcp-ordered-fixtures-check

mcp-execute-with-secret-differential: mcp-execute-with-secret-fixtures-check
	$(CARGO) test -p symvault-mcp --test execute_with_secret_contract --locked

.PHONY: mcp-execute-api-request-fixtures-check mcp-execute-api-request-differential
.PHONY: api-templates-fixtures-check api-templates-differential
api-templates-fixtures-check:
	$(MAKE) --no-print-directory fixtures-verify FIXTURE="testdata/port/mcp/api-templates.json"

api-templates-differential: api-templates-fixtures-check
	$(CARGO) test -p symvault-mcp --test api_templates_contract --locked

# MCP-003: Go-recorded request_share/approve_share/revoke_share/list_shares corpus
# (testdata/port/mcp/tools-sharing.json) driven through the real Go protocol
# handler over a seeded share store. The check is non-writing and needs the
# archived oracle; the frozen fixture is only verified here.
.PHONY: mcp-sharing-fixtures-check mcp-sharing-differential
mcp-sharing-fixtures-check:
	$(MAKE) --no-print-directory fixtures-verify FIXTURE="testdata/port/mcp/tools-sharing.json"

mcp-sharing-differential: mcp-sharing-fixtures-check
	$(CARGO) test -p symvault-mcp --test tools_sharing_contract --locked

mcp-execute-api-request-fixtures-check: mcp-ordered-fixtures-check

mcp-execute-api-request-differential: mcp-execute-api-request-fixtures-check mcp-execute-api-policy-differential
	$(CARGO) test -p symvault-cli --test mcp_commands_contract --locked -- cli_runtime_executes_source_bound_api_template_fixture --exact

.PHONY: mcp-execute-api-policy-fixtures-check mcp-execute-api-policy-differential
mcp-execute-api-policy-fixtures-check: mcp-ordered-fixtures-check

mcp-execute-api-policy-differential: mcp-execute-api-policy-fixtures-check
	$(CARGO) test -p symvault-mcp --lib --locked -- api_review_entry_policy_matches_corrected_go_observations

.PHONY: mcp-execute-api-https-fixtures-check mcp-execute-api-https-differential
mcp-execute-api-https-fixtures-check: mcp-ordered-fixtures-check

mcp-execute-api-https-differential: mcp-execute-api-https-fixtures-check
	$(CARGO) test -p symvault-mcp --lib --locked -- broker::tests::https_is_verified_for_local_targets_and_public_dns_remains_blocked --exact
	$(CARGO) test -p symvault-mcp --lib --locked -- broker::tests::local_https_contract_matches_the_source_bound_go_handler_fixture --exact

# CLI-007 (#1242): real SIGINT/SIGTERM/SIGHUP/SIGQUIT delivery to the actual Go
# oracle (pinned in the driver, built from `git archive`) and the Rust CLI for
# broker, run, run --broker and intake watch: ending status, output, listener,
# orphaned child and on-disk state. Windows is out of scope (#1550).
# Set SIGNAL_PROCESS_ARGS=--allow-dirty-for-development for an uncommitted candidate.
SIGNAL_PROCESS_ARGS ?=
.PHONY: signal-process-differential
signal-process-differential:
	python3 -B scripts/rust-port/test_signal_process_contract.py
	$(CARGO) build -p symvault-cli --bin symvault --locked
	python3 -B scripts/rust-port/signal_process_contract.py \
		--rust "$(RUST_BINARY)" \
		--receipt "$(CARGO_TARGET_DIR)/native-signals.json" $(SIGNAL_PROCESS_ARGS)

.PHONY: mcp-copy-clipboard-fixtures-check mcp-copy-clipboard-differential mcp-clipboard-signals-differential
mcp-clipboard-signals-differential:
	$(CARGO) test -p symvault-platform --lib --locked -- approval::tests::stdio_clipboard_signal_router_process_contract --exact

mcp-copy-clipboard-fixtures-check: mcp-ordered-fixtures-check

mcp-copy-clipboard-differential: mcp-copy-clipboard-fixtures-check mcp-clipboard-signals-differential
	$(CARGO) test -p symvault-mcp --test tools_copy_to_clipboard_contract --locked

.PHONY: mcp-secure-input-fixtures-check mcp-secure-input-differential
mcp-secure-input-fixtures-check: mcp-ordered-fixtures-check
	$(MAKE) --no-print-directory fixtures-verify FIXTURE="testdata/port/mcp/secure-input.json"
	# The Go IsPrint table check ran a Go program once; Go is not needed any more: the table
	# still has the bytes the Go check accepted (committed observation).
	python3 scripts/rust-port/go_observations_common.py replay-checked secure-input-unicode --file crates/symvault-core/src/go_unicode_print_15.rs

mcp-secure-input-differential: mcp-secure-input-fixtures-check
	$(CARGO) test -p symvault-mcp --test secure_input_contract --locked
	$(CARGO) test -p symvault-platform --lib --locked -- approval::tests::secure_input_
	# Go's TestPrompt_TTYBackend_SignalCancel is covered by this Rust test, which the prefix above does not match.
	$(CARGO) test -p symvault-platform --lib --locked -- approval::tests::stdio_prompt_signal_cancel_maps_to_go_context_canceled --exact

.PHONY: mcp-approval-pty-acceptance
# The acceptance vault declares the documented gate-off fixture state. Like
# port-contract, the target sets the suite's test environment itself: Actions
# exports CI=true, not CI=1, so without it a macOS runner asks its keychain for
# DP gate material, a keychain-less runner session fails closed, the unsealed
# `off` stays `required` and `execute_with_secret` is refused (PR run
# 47211708129).
mcp-approval-pty-acceptance: export CI := 1
mcp-approval-pty-acceptance: export SYMVAULT_TEST_KEYRING := memory
mcp-approval-pty-acceptance:
	python3 scripts/rust-port/mcp-approval-pty.py -- $(CARGO) test -p symvault-cli --test mcp_commands_contract --locked -- --ignored --exact unix_platform_approval_pty_acceptance --nocapture

.PHONY: mcp-write-tty-approval-fixtures-check mcp-write-tty-approval-differential
mcp-write-tty-approval-fixtures-check: mcp-ordered-fixtures-check

mcp-write-tty-approval-differential: mcp-write-tty-approval-fixtures-check
	$(CARGO) test -p symvault-mcp --test write_tty_approval_contract --locked

mcp-call-fixtures-check: mcp-copy-clipboard-fixtures-check mcp-secure-input-fixtures-check mcp-execute-api-https-fixtures-check mcp-execute-with-secret-fixtures-check mcp-write-tty-approval-fixtures-check mcp-execute-api-request-fixtures-check api-templates-fixtures-check mcp-sharing-fixtures-check

# Historical fixtures stay immutable. Replay the recorded executions of the reviewed approval lifetime
# generator on both source references (mcp_fixture_contract.py, no Go, no git worktree): the recorded Go step
# verdicts, the historical bytes against the independent anchor, and every behavior field of the corrected and
# product-source captures against the historical fixtures.
.PHONY: mcp-ordered-fixtures-check mcp-oracle-controls
MCP_FIXTURE_EVIDENCE ?= $(CARGO_TARGET_DIR)/mcp-fixture-evidence
mcp-oracle-controls:
	PYTHONDONTWRITEBYTECODE=1 python3 scripts/rust-port/test_mcp_oracle.py

mcp-ordered-fixtures-check: mcp-oracle-controls
	PYTHONDONTWRITEBYTECODE=1 python3 scripts/rust-port/mcp_fixture_contract.py --approval-generator approval-lifetime-v1 --output-root "$(MCP_FIXTURE_EVIDENCE)"

mcp-call-differential: mcp-call-fixtures-check mcp-authz-differential policy-context-differential mcp-copy-clipboard-differential mcp-secure-input-differential mcp-execute-api-https-differential mcp-execute-with-secret-differential mcp-write-tty-approval-differential mcp-execute-api-request-differential api-templates-differential
	$(CARGO) test -p symvault-mcp --test tools_call_contract --test tools_call_fixture --test tools_call_store --test tools_get_value --test tools_list_entries --test tools_generate_password --test tools_generate_totp --test tools_set_entry --test tools_delete_entry --test tools_auth_status --test tools_audit_self --test tools_sanitize_output --test tools_symaira_search --test tools_generate_template --test tools_search_fetch --test tools_secret_unseal --test tools_sharing_contract --locked

# MCP-002/MCP-003: Go-recorded tools/call outcome of every tool under 22 agent
# profiles and three token scopes, replayed through the production CLI assembly.
# Go-recorded policy.BuildContext field mapping and the policy outcomes it yields
# (allowed_tools matches every tool, ~/ expansion, working_dir, HOME/GIT_BRANCH
# env). Rust must build every evaluation context the same way, so no
# deny/prompt/biometry rule that Go applies is skipped.
.PHONY: policy-context-fixtures-check policy-context-differential
policy-context-fixtures-check:
	$(MAKE) --no-print-directory fixtures-verify FIXTURE="testdata/port/mcp/policy-build-context.json"

policy-context-differential: policy-context-fixtures-check
	$(CARGO) test -p symvault-mcp --test policy_build_context_contract --test policy_context_authorize --locked
	$(CARGO) test -p symvault-mcp --lib --locked -- policy_context::

.PHONY: mcp-authz-fixtures-check mcp-authz-differential
mcp-authz-fixtures-check:
	python3 -B scripts/rust-port/test_mcp_authz_matrix.py
	PYTHONDONTWRITEBYTECODE=1 python3 scripts/rust-port/mcp_authz_matrix.py --check

mcp-authz-differential: mcp-authz-fixtures-check
	SYMVAULT_SECUREUI=none $(CARGO) test -p symvault-cli --test mcp_authz_matrix --locked authorization_matrix -- --nocapture

.PHONY: export-cli-fixtures-check
export-cli-fixtures-check:
	$(MAKE) --no-print-directory fixtures-verify FIXTURE="testdata/port/cli/export-backup-restore.json"

# Go->Rust crash recovery used the live Go test. It is now three Go-free checks plus one attestation:
#   1. the frozen Go-written journal states (testdata/port/store/reencrypt-journal.json, recorded once from
#      the Go production journal functions; the capture script lives at tag legacy/go-oracle) are
#      recovered by Store::open to the tree Go's own recovery left;
#   2. the existing journal recovery unit tests, selected by exact name (the old `cargo test ... reencrypt`
#      filter matched one trivial test);
#   3. every one of those tests must be listed as `ok` in the log (their names are printed);
#   4. Rust-written journals recovered by Go (the reverse direction) stay an attestation (historical).
# The state "replacement staged, backup not yet journaled" is rolled back by Go and, with the fixture test
# asserting Go's tree, by Rust too; a changed target without staged-replacement provenance stays refused.
REENCRYPT_FIXTURE_TESTS := go_written_crash_states_recover_to_the_tree_go_recovery_leaves the_comparison_notices_a_wrong_tree
REENCRYPT_UNIT_TESTS := reencrypt_journal::tests::lexical_root_alias_is_normalized_but_symlinked_ancestor_is_rejected tests::recovery_resource_failures_preserve_journal_and_originals tests::recovery_without_backup_rolls_back_only_with_staged_provenance
.PHONY: reencrypt-journal-differential
reencrypt-journal-differential:
	@set -eu; mkdir -p "$(CARGO_TARGET_DIR)/reencrypt-journal"; log="$(CARGO_TARGET_DIR)/reencrypt-journal/fixture.txt"; units="$(CARGO_TARGET_DIR)/reencrypt-journal/units.txt"; \
	$(CARGO) test -p symvault-store --locked --test reencrypt_journal_go_fixture -- --exact $(REENCRYPT_FIXTURE_TESTS) --nocapture > "$$log" 2>&1 || { cat "$$log"; exit 1; }; \
	$(CARGO) test -p symvault-store --locked --lib -- --exact $(REENCRYPT_UNIT_TESTS) --nocapture > "$$units" 2>&1 || { cat "$$units"; exit 1; }; \
	$(AREA_CHECK) log-ok "$$log" --exact-prefix "" $(REENCRYPT_FIXTURE_TESTS) --sum-passed $(words $(REENCRYPT_FIXTURE_TESTS)); \
	$(AREA_CHECK) log-ok "$$units" --exact-prefix "" $(REENCRYPT_UNIT_TESTS) --sum-passed $(words $(REENCRYPT_UNIT_TESTS)); \
	echo "matched tests:"; grep -h '^test .* \.\.\. ok$$' "$$log" "$$units" | sed 's/^/  /'
	python3 scripts/rust-port/go_observations_common.py verify-attestation reencrypt-journal-differential

# Committed Go observations: every contract target replays
# scripts/rust-port/fixtures/go-observations/<contract>.<goos>.json (and the reverse-check
# attestations under docs/rust-port/evidence/go-removal-attestations/) and runs Rust only. A missing
# observation fails the target. This tree has no capture or attest mode and no Go toolchain
# requirement: re-recording means checking out tag legacy/go-oracle (docs/rust-port/go-oracle-archive.md).
.PHONY: go-observations-selftest
go-observations-selftest:
	$(AREA_ENV) $(AREA_PYTHON) scripts/rust-port/test_go_observations_common.py
	$(AREA_ENV) $(AREA_PYTHON) -B scripts/rust-port/test_intake_watch_contract.py
	$(AREA_ENV) $(AREA_PYTHON) -B scripts/rust-port/test_device_list_differential.py
	$(AREA_ENV) $(AREA_PYTHON) -B scripts/rust-port/test_native_closeout.py
