# ADR 0051: V1 slice S6c — iOS vault identity upgrade and per-value approval

Status: **Accepted** — implementation of design §7.5.4–§7.5.6, based on
ABI v2 ([ADR 0050](0050-slice-s6b-ffi-abi-v2.md)). Device verification is HK7;
this decision does not imply a signed or distributed build.

## Decision

- Classify the install by a noninteractive Keychain attributes-only probe before
  reading identity data. The shipping `masterIdentity` account is still an
  unlock route. Slot resolution uses the pointer, then the other slot, then
  the legacy item. No missing-pointer or failed-read path deletes an identity.
- U0 reads the original item once through its original ACL. U1 creates a
  `.biometryCurrentSet` copy using add-only semantics. U2 verifies the bytes,
  U3 commits and verifies the pointer and reads the pointed item again, U4
  deletes only the legacy account, and U5 records a value-free marker. An
  equal pointed pair resumes through U4, an unpointed equal pair goes through
  U3 then U4, and a conflict leaves both items in place. A rollback deletes at
  most a candidate successfully created by the current operation.
- Enrolment can choose `.biometryCurrentSet` or `.userPresence`; both are
  `WhenPasscodeSetThisDeviceOnly`. Downgrading writes the spare slot, verifies
  the original bytes and flips before removing the old slot. Unreadable strong
  items cannot be copied to a weaker ACL; re-pairing generates, verifies, and
  selects a new key before removing the old one, and requires adding its
  public key as a vault recipient again. Only a typed `RESET` authorizes a
  destructive reset. The approval-device pairing for agent requests is separate.
- An identity reader owns a serial worker queue and an exclusive, fresh
  `LAContext` per read. The same context is passed through
  `kSecUseAuthenticationContext` and invalidated by the 60-second deadline,
  background notification or task cancellation. No identity context is shared
  with F23. An unlocked identity stays in memory until backgrounding; it is
  neither displayed nor shared with the clipboard.
- List entries with F22 metadata and no field values. F23 validates the F22
  ciphertext version and releases a single scalar or TOTP code only after its
  own approval. The Swift actor refuses overlapping requests rather than
  queuing new prompts; the blocking call, copy/free of the C buffers and
  decoding all run on its worker queue. Show and Copy call F23 separately.
  Inactive scenes mask revealed values immediately and invalidate pending UI
  delivery; only an active, unchanged generation can publish. Values mask at
  30 seconds; clipboard copies are local-only with the same expiry. The app
  retains a bounded, in-memory, value-free diagnostics ring; there is no iOS
  audit file sink. Settings display a synced `value_approval: off` as ignored;
  the YAML parser is only for the label, not policy enforcement.

## Build and verification

`client/Package.swift` consumes `client/.build/mobilecore/SymvaultFFI.xcframework`
with the framework links from ADR 0050. For an external build, call
`scripts/rust-port/build-ffi-xcframework.sh` and link that local package path to
`$SYMVAULT_XCFRAMEWORK_OUT/SymvaultFFI.xcframework`. Generated Xcode projects,
compiled slices and the local symlink are not source artifacts.

Use `xcodegen generate --spec client/project.yml`. Build `SymvaultIOSApp` for
`generic/platform=iOS` and `Symvault` for `platform=macOS,arch=arm64`.
`SymvaultIOSApp` runs the hosted `SymvaultIOSAppTests` target from
`client/Tests/SymvaultIOSTests`. Set `ARCHS=arm64` for a generic simulator
build-for-testing (the binary package has only an arm64 simulator slice).
Use an exclusively reserved iOS 27.2 simulator for `xcodebuild test`, with
parallel testing disabled so Xcode does not clone additional devices. Follow
[the HK7 checklist](../ios-s6c-hk7.md) for physical-device and distribution
checks; local fixture results are not evidence that system sheets or the
app-switcher snapshot behave as intended.

The trusted iOS host holds the device identity. As in ADR 0050, this change
provides a product-enforced per-value control, not a cryptographic boundary
against a modified host or a compromised OS.
