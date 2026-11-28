# ADR 0057 — HK1 macOS wrapper identifier

Status: accepted 2026-11-26 (HK1). Supersedes the conditional wording of design
§4.2.9 and D5's bare CLI identifier for the shipped macOS program.

## Context

HK0 step 10 measured that bundle signing fixes the main executable's
codesigning identifier to `com.symaira.symvault`: a requirement for that string
validated (`errSecSuccess`), while `symvault` failed (`-67050`). A non-bundle
copy could still be signed as `symvault`, but that is not the shipped artefact.
Over the cask's binary link `Bundle.main` is `nil` (HK0 F3), so the wrapper
check must resolve `_NSGetExecutablePath` plus realpath. Daniel decided
(2026-11-26) that code requirements accept Developer ID only, using marker OIDs
`1.2.840.113635.100.6.2.6` and `1.2.840.113635.100.6.1.13`.

## Decision

- The main executable and main bundle identifier are exactly
  **`com.symaira.symvault`** (Info.plist, signing identifier, CLI bundle check,
  Desktop `SecCodeCheckValidity` requirement, helper XPC peer requirement).
- The helper is `com.symaira.symvault.helper`; its Mach service remains
  `com.symaira.symvault.helper.xpc` (HK2).
- `symvault` is retained only as the CLI command name and the cask's binary
  link target; it is not a code-signing identifier and is not accepted as an
  alternative by any component.
- Both entitlements request the concrete keychain group
  `M4744F3TAA.com.symaira.symvault` even though the Portal profiles use the
  wildcard `M4744F3TAA.*` (addendum r9.1 B1/F1).
- The release requirement pins Developer ID markers; Apple Development builds
  of the same team are not accepted for the release gate.

## Consequences

HK1 sets the identifiers in the plists, entitlements, probe and the
`symvault_platform::bundle_path::WRAPPER_IDENTIFIER` constant. HK2 must consume
that same string for the XPC peer requirement and the startup failure path;
HK5/T-HK15 verifies the Desktop→CLI→helper chain with it. No component may
accept either value as an alternative. The string is recorded in
`docs/access-approval.md` and in the HK1 evidence file.
