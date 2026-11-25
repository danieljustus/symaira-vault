# ADR 0056: Bind CLI and TUI releases to approved ciphertext

- Status: Accepted
- Scope: S11a review findings C1–C3
- Related: ADRs 0040 (CLI get/run), 0042 (CLI/TUI), 0045 (access), and 0048 (read admission)

## Decision

1. **Device pairing custody.** A `device join` response uses SHA-256 of the original pairing token as its locator, including in the artifact name. The digest is not an invitation: the accepting person still supplies the original token. `device accept` looks for a digest response first and can consume a legacy clear-token response. Old accepting binaries do not understand new response names; update the accepting side first. The join commit and instructions never include the token, errors do not echo token inputs, and remote diagnostics use the existing URL policy.
2. **TUI navigation.** Design §5.10, D10, says “Any other key is gated” after listing the allowed keys. Neither tags nor entry type is on that list. Tag input is disabled and the two type sort modes are removed. Name sorting remains path-only; updated sorting uses `MetadataView` and retains only timestamps. This applies also when approval is off, so the navigation contract does not change by platform or policy. A disabled tag prompt consumes legacy input until Enter or Escape; it cannot turn keystrokes into reveal or copy commands.
3. **Value reads.** Design §5.6 requires “decrypt each target once, from the hashed bytes.” `Store::release` / `ReadSession::release` compare each `ApprovedCall` token against the ciphertext snapshot before decrypting that snapshot. Entry disappearance and token mismatch are both `entry_changed`. `get`, editor, attachment retrieval, TUI reveal and copy use the capability directly. `run` binds both dotted-reference candidates, including absence, uses a cached snapshot per present path, and resolves the already parsed mappings without rereading an env file. Export and value search re-enumerate their bulk scope and check every entry token. Template generation loads each referenced path at most once. A refused batch produces no value output; export does not create or truncate its destination on approval drift.
4. **Non-release reads.** Masked/quiet get, path/name search and template prefix expansion use the store metadata projection. Ungated search matches top-level field names, not nested keys inside field values. No extra kind, raw tag, or type field is added to `MetadataView`; approved value rendering remains separate from navigation.

An approved snapshot does not lock the vault for the duration of a sink. A write after the approved bytes were read does not change those bytes. The guarantee is that a sink cannot receive replacement plaintext; it is not an assertion that all approved entries were read at a single instant. Store metadata may internally decrypt to project structure, but it never hands raw values to navigation. Caching a snapshot does not make its aliases unbounded: `run` and template generation charge projected bytes to the existing shared decoded-byte allowance.

The frozen Go oracle remains unchanged. The `output_modes` harness declares two exact diagnostic divergences (`device-accept-missing` and `device-join-missing-file`): Go prints the invitation token or an invitation-file path that can contain it. The harness still compares exit status, stdout, other stderr lines, and file effects.

## Verification

The CLI regression matrix uses synthetic entries in isolated vaults and replaces one entry after approval returns. It checks the `entry_changed` refusal and lack of results, release audit, and output/child/editor effects, with an unchanged control for each sink. TUI tests drive reveal and copy with an in-memory clipboard, and drive tag input and the full sort cycle under a required gate. Device custody tests inspect mismatch and successful join outputs, files, and the Git commit for an invitation canary. None of these tests requires the system keychain or pasteboard.
