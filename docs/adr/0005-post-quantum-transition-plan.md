# ADR 0005: Post-Quantum Transition Plan for Vault Crypto Envelope

**Date:** 2026-06-18 (accepted 2026-12-06)
**Status:** Accepted
**Author:** Symaira Vault Team
**Supersedes:** the Go-`age`-based draft of this ADR (2026-06-18)

## Context

Symaira Vault uses [age](https://age-encryption.org/) for all encryption
operations. Since the Rust cutover (ADR 0036) the implementation is the Rust
crate `age = 0.13.0` (feature `legacy`, which enables the classic X25519 key
type), not `filippo.io/age` for Go. The cryptographic baseline is:

- **Key exchange**: X25519 (Curve25519 ECDH) for vaults created before this ADR
- **Symmetric encryption**: ChaCha20-Poly1305 (AEAD)
- **Key derivation**: Argon2id for the identity envelope (ADR 0047), scrypt only
  for historical files (see SECURITY.md KDF Migration Path)

X25519 is strong classically, but a cryptographically-relevant quantum computer
(CRQC) would break it via Shor's algorithm. NIST standardised Module-Lattice Key
Encapsulation Mechanism (ML-KEM, FIPS 203); BSI TR-02102 recommends ML-KEM-768
for government and regulated procurement. age ships a hybrid
ML-KEM-768 + X25519 recipient that keeps the classical guarantee while adding
the post-quantum one, so no bespoke crypto is needed.

The 2026-12-02 NSA advisory and the age author's guidance both recommend moving
new keys to the hybrid type now and migrating existing data at the operator's
pace. This ADR records that decision for Symaira Vault and the shape of the
migration that implements it.

## Cryptographic Baseline in Detail

| Layer | Mechanism | Standard / Source |
|-------|-----------|-------------------|
| Public-key encryption (pre-hybrid vaults) | X25519 (Curve25519 ECDH) | RFC 7748 |
| Public-key encryption (new and migrated vaults) | ML-KEM-768 + X25519 hybrid | FIPS 203 + RFC 7748, C2SP age `mlkem768x25519` |
| Authenticated symmetric encryption | ChaCha20-Poly1305 | RFC 8439 |
| Identity passphrase KDF | Argon2id | RFC 9106 |
| Historical identity KDF | scrypt (N=262144, r=8, p=1) | RFC 7914 |
| Search index encryption | HKDF-SHA256 + ChaCha20-Poly1305 | RFC 5869, RFC 8439 |
| Key encoding | Bech32 (`age1…`, `age1pq1…`, `AGE-SECRET-KEY-1…`, `AGE-SECRET-KEY-PQ-1…`) | age specification |

All vault entries are individually encrypted `.age` files. The vault identity is
an age identity string wrapped by the Argon2id passphrase envelope and stored in
`identity.age`.

The hybrid type in the Rust `age` crate is `age::pq::Identity` /
`age::pq::Recipient`; it is not feature-gated, exactly like the Go oracle's
`age.HybridIdentity` / `age.HybridRecipient`. `age::x25519` remains available
behind the `legacy` feature and is what keeps existing vaults readable.

## Upstream Availability: the Rust age Crate Already Supports Hybrid Keys

| Type | Public key prefix | Secret key prefix | Stanza |
|------|-------------------|-------------------|--------|
| X25519 (pre-hybrid) | `age1…` | `AGE-SECRET-KEY-1…` | `X25519` |
| Hybrid ML-KEM-768 + X25519 | `age1pq1…` | `AGE-SECRET-KEY-PQ-1…` | `mlkem768x25519` |

The hybrid stanza carries one argument: the 1120-byte HPKE encapsulated key
(1494 base64 characters, unpadded) and a 32-byte encrypted file key (43
characters). Its opening header line is 1512 bytes, so the vault's linear entry
header validator admits lines up to 2048 bytes instead of 1024; every other
shape limit (1024 stanzas, 2 MiB header, 64-column body lines) is unchanged.

### Critical Constraint: Recipient Label Isolation

age enforces a label-based isolation rule: the hybrid recipient returns the
`postquantum` label, the classic recipient an empty set, and `Encryptor`
refuses recipients whose label sets differ. Therefore:

- A single `.age` file cannot be encrypted to both an X25519 and a hybrid
  recipient.
- Moving an entry from X25519 to hybrid means **re-encrypting** it.
- A per-file "dual recipient" grace period is impossible; migration is
  whole-vault (principle 3 below).

`symvault_crypto::encrypt` checks the family itself and returns
`cannot encrypt to both X25519 and mlkem768x25519 recipients` instead of the
crate's opaque label mismatch; the crate's own check stays as the second line of
defence.

### Decryption-Only Legacy Key

The hybrid identity becomes the primary (encryption) key. The old X25519
identity is kept for decryption only:

- `symvault_crypto::Identity` holds one primary key plus zero or more legacy
  keys; `age::Decryptor` is handed all of them in one pass, so an entry written
  before the migration still opens.
- After `symvault migrate pq` the old key is stored in `identity-legacy.age`,
  wrapped with the same Argon2id passphrase envelope as `identity.age`. It is
  loaded on unlock and never used for encryption.
- Rotating or deleting `identity-legacy.age` is the operator's final step once
  no backup written before the migration is needed any more.

## Migration Risks and Constraints for Existing Vaults

### 1. Identity Format Change

`identity.age` decrypts to `AGE-SECRET-KEY-PQ-1…` after migration. Anything that
pinned the classic prefix must read the identity through
`symvault_crypto::parse_identity`, which accepts both families. The CLI, the C
ABI and the sync layer already do; a tool that greps for the literal prefix
does not.

### 2. Recipient Management Format Change

`recipients.txt`, `device pair`/`join`/`accept`, and the FFI recipient plumbing
now accept `age1pq1…` recipients. Validation is family-aware: a recipient is
parsed by its prefix, and a vault's recipient set must be single-family.

### 3. File Format Migration (All Entries)

Every entry, and the manifest, must be re-encrypted. This is what
`symvault migrate pq` does, with the established re-encryption journal.

### 4. Multi-User Vaults

Every participant must publish a hybrid recipient before the vault operator runs
the migration. The command refuses to proceed while `recipients.txt` still holds
an X25519 recipient, because the resulting set could not be encrypted to.

### 5. Backup and Recovery Compatibility

A backup taken before the migration contains X25519 entries and the X25519
identity. Restoring it restores the old identity as well, so the restored vault
opens with the old key. Backups taken after the migration are hybrid. Mixing
them is safe as long as the pre-migration backup's `identity.age` is restored
with its entries.

### 6. Pseudonymized Storage Layout

With `vault.pseudonymize_paths`, entry file names are HMACs keyed by the
identity, so replacing the identity would rename every entry. `symvault migrate
pq` therefore refuses on a vault with the pseudonymized layout; run `symvault
migrate paths`-style re-encryption only after deciding to keep or drop the
layout. This is a documented limitation, not a silent behaviour change.

### 7. Third-Party Tool Interoperability

Vault entries are standard `.age` files. A tool that consumes them needs
support for the `mlkem768x25519` stanza; age v1.3 and later, `rage` with a
current age crate, and the Symaira Vault C ABI do. The migration command prints
this warning before it writes.

## Migration Principles

1. **User-initiated, not silent.** No automatic re-encryption. The operator runs
   `symvault migrate pq`.
2. **Backward compatibility window.** The old X25519 identity stays available
   for decryption until the operator removes `identity-legacy.age`.
3. **Whole-vault migration.** Entries, manifest and search index move together;
   a partially migrated vault is a crash state the journal recovers, never a
   supported steady state.
4. **Single recipient family per entry.** Every `.age` file is encrypted to
   either all-X25519 or all-hybrid recipients.
5. **Multi-user coordination.** All stored recipients must be hybrid before the
   migration starts.
6. **Documented toolchain compatibility.** The command warns about third-party
   readers before it proceeds.

## `symvault init`: Hybrid by Default

A new vault generates a hybrid identity (`age::pq::Identity`) and stores it in
`identity.age` exactly as before; every entry written by that vault carries only
`mlkem768x25519` stanzas plus age's grease stanza. Reading an existing X25519
vault is unchanged: `parse_identity` accepts both families, and decryption is
family-agnostic.

`init --recipient-type x25519` is a hidden, documented compatibility switch for
frozen Go-oracle replays and for tooling that cannot read hybrid stanzas yet. It
is not part of the normal product surface and does not appear in the frozen
`--help` page.

## `symvault migrate pq`

Opt-in, whole-vault migration:

```
symvault migrate pq [--dry-run] [--yes]
```

Steps, in the order the implementation performs them:

1. Unlock the vault with the passphrase (no session cache is trusted for the
   identity that is about to change).
2. Refuse if the vault is already hybrid, if the storage layout is
   pseudonymized, or if `recipients.txt` mixes recipient families.
3. **Verified backup first**: write a private `.tar.gz` archive next to the
   vault (`<vault>-pq-migration-<UTC>.tar.gz`), then re-read it with the archive
   scanner and confirm every created member and its digest before touching the
   vault.
4. Generate the hybrid identity and encrypt the old X25519 identity into
   `identity-legacy.age` first, then replace `identity.age` with the hybrid
   envelope. Both are verified by decrypting them again before use. In this
   state the vault still reads: the new primary decrypts new files, the legacy
   key decrypts old ones.
5. Re-encrypt every entry and the manifest to the hybrid recipient set with the
   existing `.reencrypt.journal` crash-recovery protocol, rebuild the manifest,
   then rebuild the encrypted search index (its key derives from the identity).
6. Print the migrated entry count, the backup path and the legacy-key warning.

`--dry-run` performs steps 1 and 2 plus every fallible preflight (backup path,
recipient families, identity envelope shape) and prints what would change
without writing anything.

The command does not remove `identity-legacy.age`; that is a deliberate operator
step once pre-migration backups are retired.

## `symvault doctor`

`doctor` never decrypts entries, so it classifies the vault from the manifest's
stanza family and from `recipients.txt`:

- `crypto.pq.readiness` warns (never fails) when the manifest or any stored
  recipient is X25519-only, with the next step `symvault migrate pq`.
- The row is silent when the vault is already hybrid or has no encrypted
  material yet, so a healthy post-migration vault reports nothing extra.

## Documentation and Residual Risk

`docs/migration-pq.md` documents the operator flow, the compatibility switch and
the following residual risks:

- Re-encryption **does not** remove old X25519 ciphertexts from Git history,
  rsync snapshots or backups. Only compaction of the sync remote (rewrite
  history and force-push, or re-create the remote from a fresh clone) removes
  them, and that is an operator decision outside this command.
- If a practical X25519 break is ever published, rotate high-value secrets
  rather than relying on the migration alone: the old key and old ciphertext may
  still be recoverable from history.
- Hybrid entries are ~1.4 KB larger; encryption costs roughly 100-200 µs more
  per entry. Neither matters for a CLI password manager.

## Timeline and Triggers

| Phase | Trigger | Action |
|-------|---------|--------|
| **Monitor** | None | Done: this ADR, no code change |
| **Implement** | Rust `age` ships `mlkem768x25519`; NSA/age guidance (2026-12-02) | Done: `symvault migrate pq`, doctor row, docs |
| **Default** | Hybrid interoperable with Go age v1.3 and the C ABI | Done: `symvault init` generates hybrid |
| **Mandate** | Regulatory requirement for PQC-only encryption | Deprecate `init --recipient-type x25519` and warn on unmigrated vaults more loudly |

## Consequences

- New vaults are post-quantum hybrid from the first entry.
- Existing vaults keep working unchanged until the operator migrates; doctor
  points at the migration.
- The decryption-only legacy key widens the key material an attacker needs
  (both keys, same passphrase envelope) but does not weaken the hybrid
  guarantee: entry encryption is hybrid-only.
- The C ABI, sync/device pairing and `recipients.txt` accept both families, so
  a migrated vault stays usable from iOS and from paired devices that run a
  current build.
- ~~**Pro consumption.**~~ *(Obsolete as of 2026-08-20: there is no Pro edition
  and no hosted service.)*

## References

- `age` crate 0.13.0: `age::pq::{Identity, Recipient}`, `mlkem768x25519` stanza
- [C2SP age specification](https://c2sp.org/age) — `mlkem768x25519` recipient
- [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) — ML-KEM
- [BSI TR-02102](https://www.bsi.bund.de/EN/Themen/Unternehmen-und-Organisationen/Standards-und-Zertifizierung/Technische-Richtlinien/TR-nach-Thema-sortiert/tr02102/tr02102.html)
- `docs/migration-pq.md` — operator flow, compatibility switch, residual risk
- `docs/adr/0003-memory-wipe-for-sensitive-data.md` — crypto memory safety
- `SECURITY.md` — crypto documentation and KDF migration plan
