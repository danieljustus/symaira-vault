# Migrating a vault to post-quantum recipients

ADR 0005 (`docs/adr/0005-post-quantum-transition-plan.md`) moves new vaults to
hybrid `mlkem768x25519` age recipients. A vault created before that change is
still encrypted to X25519. It keeps working, but an attacker who records the
ciphertext today and later builds a quantum computer could decrypt it — the
"harvest now, decrypt later" risk.

`symvault migrate pq` re-encrypts an existing vault to the hybrid recipient set.
New vaults from `symvault init` are already hybrid; the command reports that and
writes nothing.

## What changes

| | before | after |
|---|---|---|
| Entry stanzas | `X25519` | `mlkem768x25519` |
| Primary identity | `AGE-SECRET-KEY-1…` | `AGE-SECRET-KEY-PQ-1…` |
| Recipient | `age1…` | `age1pq1…` |
| Previous key | `identity.age` | `identity-legacy.age` (decrypt only) |

The old key is not deleted. It is wrapped with the same passphrase and attached
to the identity when the vault unlocks, so entries written before the migration
and every backup taken before it stay readable. `identity.age` holds only the
new hybrid key.

`identity-legacy.age` is a private key and never travels: `symvault git` refuses
it at staging time, the same class as `identity.age.prev`/`identity.age.new`.
Keep it with the vault; without it, only the verified backup taken by the
migration can read pre-migration ciphertexts.

## Before you migrate

1. **Update Symaira Vault.** The command ships with the release that switched
   `init` to hybrid recipients; an older binary refuses `migrate pq`.
2. **Read `symvault doctor`.** The `Post-quantum readiness` row warns while the
   vault or its `recipients.txt` is X25519-only and names this command.
3. **Check the vault layout.** `migrate pq` refuses a vault with
   `vault.pseudonymize_paths: true`: storage names are derived from the identity
   key, so a new key would rename every entry. Move that vault to plain paths
   before migrating.
4. **Check device recipients.** `migrate pq` refuses a `recipients.txt` that
   still lists `age1…` (X25519) recipients, because a mixed-family vault cannot
   be re-encrypted without silently locking those devices out. Re-pair each
   device with a hybrid key first (see "Devices and recipients").
5. **Have room for a backup.** The migration writes an archive next to the
   vault, named `<vault>-pq-migration-<unix time>.tar.gz`, excluding `.git`.

## Migrate

Preview first; `--dry-run` reads the vault, plans the recipient set and writes
nothing — it does not even take the backup:

```bash
symvault migrate pq --dry-run
```

Then run it. The command prompts for the vault passphrase and for confirmation:

```bash
symvault migrate pq
```

`--yes` skips the confirmation prompt for scripted use (the passphrase is still
read from the terminal or `SYMVAULT_PASSPHRASE`, as for every other command).

The command runs these steps in order, and stops at the first failure:

1. **Verified backup.** Writes the archive beside the vault, then restores it
   into a scratch directory and compares every member with the vault byte for
   byte. A backup that does not verify aborts the migration before any write.
2. **Identity files.** Writes `identity-legacy.age` first, then `identity.age`
   with the new hybrid key. A crash between the two leaves the old key in place
   plus an unused legacy file — the vault still opens.
3. **Re-encrypt.** Every file under `entries/` is decrypted with the old key and
   written to the hybrid recipient set through the store's journal, and
   `manifest.age` is rebuilt in the same pass. An interrupted run recovers on
   the next open.
4. **Search index.** When the vault keeps `.search-index`, it is rebuilt from
   the new primary key; the old index could not be decrypted.
5. **Session.** Any cached session identity is revoked, because it holds the
   pre-migration key.

## After you migrate

- `symvault doctor` no longer prints `Post-quantum readiness`.
- `symvault list`, `symvault show` and `symvault verify` behave as before: the
  legacy key is attached on unlock.
- `symvault recipients add <age1pq1…>` accepts hybrid recipients; an `age1…`
  X25519 recipient is still a valid recipient for an X25519 vault but cannot be
  added to a hybrid one.

## Devices and recipients

A device pairs by writing its public recipient into `recipients.txt`. After the
main vault migrates, each device must be re-paired with a hybrid key:

1. On the new secondary device, create the vault with a current release:
   `symvault init`, the `symvault setup` wizard, `symvault device join` and
   `symvault device add --pair` all mint a hybrid identity and print an `age1pq1…`
   recipient. Copy that recipient.
2. On the primary vault, run `symvault recipients add <age1pq1…> --reencrypt`.
3. Remove the device's stale `age1…` line with `symvault recipients remove`, if
   one remains. `migrate pq` refuses a mixed `recipients.txt`, so do this before
   migrating if the device was paired earlier.

The family check is anchored on the vault's own identity, not only on the lines
already in `recipients.txt`. `recipients add` and `device accept` refuse a key of
the other family before writing anything, even when `recipients.txt` is empty:
an X25519 device cannot be added to a hybrid vault, and a hybrid device cannot be
added to an X25519 vault until it is migrated.

`symvault-sync` pairing carries the recipient string verbatim, so a hybrid
recipient pairs like any other; a peer that only knows X25519 keeps reading its
own vault until it is re-paired. A vault created before this release keeps its
X25519 identity and needs `symvault migrate pq` before it can take a hybrid
device.

### If the wizard or a paired device kept an X25519 identity

Only `init`, `setup`, `device join`, `device add --pair` and the FFI `InitVault`
decide at creation time; an identity created before this release is not
rewritten. The `Key type:` line that `device join`, `device add --pair` and
`device accept` print names the family the identity actually has, and
`symvault doctor` reports it: the post-quantum readiness
row warns while any entry or the manifest is still X25519, and stays silent on a
fully hybrid vault. Re-run `symvault migrate pq` to finish an interrupted run:
it decides from the ciphertext on disk, keeps the hybrid identity, and re-encrypts
whatever is still classic.

## What re-encryption does not do

- **It does not erase old ciphertexts.** Git history, the backup this command
  takes, and every earlier backup still contain X25519-encrypted entries, and
  `identity-legacy.age` still holds the old private key. Deleting
  `identity-legacy.age` removes your ability to read them; it does not remove
  them from history. Treat the pre-migration ciphertext as exposed.
- **It does not rotate secrets.** If a practical X25519 break is published,
  rotate high-value secrets — passwords, API tokens, recovery codes — in the
  vault. Re-encryption alone protects new writes, not values an attacker may
  already decrypt from the old ciphertext.

### Optional: compact the sync remote's history

This is optional and outside what `migrate pq` does. A sync remote keeps every
old commit, so pre-migration ciphertext there survives a migration. To drop it,
rewrite the remote history to a single current commit and force-push — for
example, on a throwaway mirror:

```bash
# On the machine that holds a freshly migrated vault:
git -C <vault> checkout --orphan pq-clean
git -C <vault> commit -m "vault after post-quantum migration"
git -C <vault> branch -D main && git -C <vault> branch -m main
git -C <vault> push --force origin main
```

Every other clone must then re-clone; a clone that still has the old history and
pushes it back restores the old ciphertext. Only do this when no device still
needs the old history, and never as a substitute for rotating exposed secrets.

## Rollback

The verified backup is a complete vault snapshot (it excludes `.git`). To go
back:

```bash
symvault backup restore <vault>-pq-migration-<timestamp>.tar.gz
```

The restored vault opens with its X25519 identity and its original
`identity.age`. Delete the new `identity-legacy.age` from the restored directory
if it was copied there — the pre-migration vault does not use it.
