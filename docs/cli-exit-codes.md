# CLI Exit Code Contract

This document is the public contract for the process exit codes emitted by
`symvault`. Script authors depend on these codes to distinguish between
categories of failure, so they are **stable**: new categories are added at
the end of the numeric range and existing values are never repurposed.

## Categories

| Code | Variant                      | Meaning                                                                          |
| ---- | ---------------------------- | -------------------------------------------------------------------------------- |
| 0    | `ExitCode::Success`          | Command completed successfully.                                                  |
| 1    | `ExitCode::General`          | General error. Reserved for failures that do not match a more specific category. |
| 2    | `ExitCode::NotFound`         | The requested entry, field, or resource was not found.                           |
| 3    | `ExitCode::NotInitialized`   | The vault has not been initialized.                                              |
| 4    | `ExitCode::Locked`           | The vault is locked or the passphrase is missing.                                |
| 5    | `ExitCode::PermissionDenied` | The agent or user is not permitted to perform the operation.                     |
| 6    | `ExitCode::Config`           | The on-disk configuration is malformed or invalid.                               |
| 7    | `ExitCode::DoctorWarn`       | `symvault doctor` found warnings.                                                |
| 8    | `ExitCode::DoctorFail`       | `symvault doctor` found failures.                                                |
| 9    | `ExitCode::InvalidInput`     | User input failed validation (empty argument, malformed value, parse failure).   |
| 10   | `ExitCode::UpdateAvailable`  | A new version is available for download.                                         |

Codes 11+ are reserved for future use. New categories are added at the next
free number and documented here.

## Hidden `helper` command codes

The hidden `symvault helper` group uses the existing categories; it does not
allocate or repurpose a numeric class:

| JSON code | Exit | Meaning |
| --- | ---: | --- |
| `helper_unsupported` | 5 | Debug or non-macOS build; SMAppService is not callable in this build. The HK reason is `Code::HelperUnsupported`, not `Locked` (4). |
| `helper_unavailable` | 5 | A signed macOS build, but no wrapper bundle was found or SMAppService refused the operation. |
| `invalid_value` | 9 | A missing `--confirm` on `helper register`/`unregister`; the message names the flag and no SMAppService call is made. |

Both unavailability failures are (5), never a locked-vault failure
(4). See `docs/man/symvault-helper.1`.

## Hidden `hardening` command codes

The hidden `symvault hardening` group also reuses the existing categories:

| JSON code | Exit | Meaning |
| --- | ---: | --- |
| `vault_kind_mismatch` | 9 | `hardening migrate` would relabel a canonical vault path, or would change the kind already recorded in the HK state. The refusal precedes the preflight, passphrase prompt and keychain or state write. |

This covers the record-less first write as well: `init` and `hardening
migrate` share the same canonical realpath decision, so `--vault-kind agent`
cannot turn `$HOME/.symvault` (including a symlink or `..` spelling) into an
agent vault.

## Authoring rules

- The numeric values live in one place: the `ExitCode` enum in
  `crates/symvault-core/src/error.rs`. Command handlers return a `CliError` whose
  `code()` is one of its variants (see `error.rs`); do not
  hard-code the numbers in `crates/symvault-cli`. An error without a category
  maps to `ExitCode::General`, which hides the failure class from scripts, so
  pick the specific variant.
- `crates/symvault-cli/tests/error_taxonomy.rs` replays the frozen Go-recorded
  error taxonomy (message, stream and exit code per failure) against the Rust CLI
  and is the regression gate for the table above.

## Adding a new category

1. Add a new variant at the end of the `ExitCode` enum in
   `crates/symvault-core/src/error.rs` (next free number).
2. Add a row to the table above.
3. Add a test in `crates/symvault-core` covering the numeric mapping.
4. Use the new variant in the CLI paths that should report it and add a CLI test
   for the exit code.
