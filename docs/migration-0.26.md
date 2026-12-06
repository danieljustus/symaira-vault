# Upgrading to Symaira Vault 0.26

This guide is for people upgrading an existing Symaira Vault install to the
0.26 release line. It describes the user steps for the macOS Apple-silicon
wrapper and the Linux CLI. iOS is updated through TestFlight and is still
pending device evidence (HK7). No Windows or macOS Intel artefact is published.

> **Status:** 0.26.2 is the first published build of the 0.26 line. The
> v0.26.0 and v0.26.1 tags have no published release because their release
> runs failed before publishing; 0.26.2 contains everything listed for both
> (see the [CHANGELOG](../CHANGELOG.md)). See also
> [the release note draft](release-notes-v0.26.0-draft.md) and
> [ADR 0060](adr/0060-hk2b-wiring-decisions.md).

## 1. Before you upgrade

1. **Back up the vault.** Run `symvault backup` and keep the archive somewhere
   outside the vault directory. A default backup excludes `config.yaml` and
   MCP tokens; add `--include-config` only when every secret in the config is
   already a `symvault://` reference, or run `symvault config migrate-secrets`
   first.
2. **Remove the passphrase from agent environments.** Unset
   `SYMVAULT_PASSPHRASE` and `SYMVAULT_ALLOW_ENV_PASSPHRASE`. `symvault doctor`
   prints `passphrase_env: present (FAIL)` while one is set; the gate cannot
   make a promise for a process that already holds the passphrase.
3. **Check for a second binary.** Run `which -a symvault`. On macOS the only
   supported `symvault` is the link inside the signed `Symaira Vault.app`
   bundle. A bare Homebrew formula binary or a self-built copy is refused by
   the release build, and `doctor` reports binaries outside the wrapper.
4. **Record the current state.** Run `symvault doctor` and
   `symvault hardening status`. Note any FAIL rows or a `rotation:` value
   other than `none` before changing anything.

## 2. macOS: replace the formula with the cask

The cask installs `Symaira Vault.app` and links its CLI into the Homebrew bin
directory. The formula that installed a bare binary is removed or replaced in
the same release; keeping both defeats the wrapper-only precondition.

```bash
# If a formula-installed symvault is present, remove it first.
brew uninstall --formula symvault        # only if it is installed

# Install the signed, notarised wrapper through the cask:
brew install --cask danieljustus/tap/symvault
which symvault                           # must resolve through the cask link
symvault doctor
```

The exact cask token and asset are checked when the tap entry is published;
do not substitute a locally built or unsigned binary. Gatekeeper requires the
app to be signed and notarised — an unsigned cask is refused on first launch.

After installation, register the helper once from the cask-linked CLI, then
approve it in System Settings:

```bash
symvault helper status                    # not_registered on a fresh install
symvault helper register                  # explicit; never done by init or migrate
symvault helper status --json             # requires_approval until a person allows it
```

The helper is a login agent (`SMAppService`) that publishes the
`com.symaira.symvault.helper.xpc` Mach service. When `helper status` reports
`requires_approval`, open **System Settings → General → Login Items &
Extensions** (the pane name varies by macOS version) and allow
`Symaira Vault Helper.app` to run in the background. Re-run `helper status`;
only `enabled` (raw value 1) is a registered helper. Registration and
reachability are separate answers: a registered helper also reports
`runnable: yes|no`, one never-prompting `status` request over the helper's
protocol, so a LaunchAgent that is enabled but not loaded is visible instead of
looking healthy. `runnable: not probed` means no vault path was resolved; pass
`--vault <path>` to have it checked. `runnable` is reported only for an
`enabled` helper; every other status leaves it `null`. Without a usable helper,
`init`,
`hardening migrate` and value reads fail closed: `init` names
`symvault helper register` in its refusal, other surfaces report
`keychain_hardening_unavailable` (exit 5), and a registered-but-not-loaded
helper reports `helper_unavailable` (exit 5) naming `symvault helper status`
and the re-registration command. The command group is hidden from
frozen help and completion output but has a manual page at
`docs/man/symvault-helper.1`. `--json` and `--output json` select the same
status document. Debug and non-macOS builds refuse all three verbs with exit 5
and `helper_unsupported`; a signed build without a wrapper reports exit 5 and
`helper_unavailable`.

## 3. macOS: migrate the vault

```bash
symvault hardening status --json         # terminal state and rotation marker
symvault hardening migrate               # add --passphrase-presence to keep a presence slot
symvault hardening verify-presence
symvault doctor
symvault --version
```

`hardening migrate` moves existing secrets into the data-protection Keychain
items, seals the gate state with a MAC and counter, and then retires the legacy
items. It refuses rather than guesses when the state record is corrupt or the
vault has not been fully cut over (`hardening_migration_required`, exit 5).
Every such refusal prints the next step as a second stderr line —
`run 'symvault hardening status' and 'symvault hardening migrate' (see
docs/migration-0.26.md)` — and `symvault doctor` reports the unfinished cutover
as a failed `hardening.state` check instead of an all-green score.

- `--passphrase-presence` stores the passphrase in a presence-bound slot
  (`.1` or `.2`, with a generation counter). If you omit it, the slot mode is
  `absent` and every unlock uses the typed passphrase.
- `symvault hardening migrate --vault-kind agent` selects the agent vault
  (default `main`). Migrate the main vault first; the agent vault has no
  presence item and is meant for unattended use. The canonical main vault
  (`$HOME/.symvault`, including symlinks and `..` spellings) cannot be
  relabelled as an agent vault: `hardening migrate` refuses with
  `vault_kind_mismatch` (exit 9) before any prompt or write, even when no
  state record exists yet. Use a separate path for the agent vault.
- `verify-presence [--recover]` re-checks the active slot. Use `--recover`
  only when `doctor` reports a repairable journal contradiction.
- `forget-passphrase` removes both presence slots and records `absent`.
  `purge-legacy --item <name> --confirm` removes one named legacy item after
  cutover.

## 4. Linux CLI

There is no helper, data-protection Keychain or macOS prompt on Linux, and
0.26 removes the bare `symvault` Homebrew formula on Linux too: install the
release tarball (or the deb/rpm/apk package) instead of `brew install symvault`.
For a tarball install:

```bash
VERSION=0.26.2
ARCH=amd64                                # or arm64
curl -fLO "https://github.com/danieljustus/symaira-vault/releases/download/v${VERSION}/symaira-vault_${VERSION}_linux_${ARCH}.tar.gz"
curl -fLO "https://github.com/danieljustus/symaira-vault/releases/download/v${VERSION}/symaira-vault_${VERSION}_checksums.txt"
sha256sum -c "symaira-vault_${VERSION}_checksums.txt" --ignore-missing
tar xzf "symaira-vault_${VERSION}_linux_${ARCH}.tar.gz"
```

Upgrade the CLI binary by your normal package route, then check
`symvault doctor` and `symvault hardening status`. Value approval under
`security.value_approval: required` uses the direct hidden `/dev/tty` prompt
(`passphrase_tty`); MCP has no Linux approval route. A service or SSH child
without a controlling terminal cannot approve a value.

## 5. What prompts to expect

| Moment | macOS prompt | Linux |
|---|---|---|
| `begin_unlock` / first value read after lock | Touch ID, or the macOS account password when biometrics cannot be used | hidden `/dev/tty` passphrase prompt, which verifies the typed answer against the vault identity |
| Every gated value operation | one OS prompt naming the entry, field, operation and caller; one per TOTP code | one `/dev/tty` prompt per operation |
| `config set` weakening the gate | `config_downgrade` approval | same, through the TTY route |
| `hardening migrate`, rotation | one presence prompt for the active slot; a typed passphrase prompt when no slot exists | typed passphrase only |
| Destructive approvals (`hardening purge-legacy`, sharing) | one approval, value-free | one TTY approval |

The account-password fallback is labelled `device_password` and is weaker than
Touch ID; `security.approval_fallback` can disallow it. A prompt that names an
`unverified process` means the caller's code signature did not match the Symaira
requirement — do not approve it just because it looks familiar. The session
lasts at most eight hours with **no idle timeout**; `symvault lock`, sleep,
screen lock, logout or a helper restart ends it. `begin_unlock` on an active
session does not extend the expiry.

## 6. Refusals and what to do

| Message | Meaning | Next step |
|---|---|---|
| `keychain_hardening_unavailable` (5) | Wrapper path, DP probe, helper approval or DP group unavailable | Install the cask, approve the helper, rerun `doctor` |
| `hardening_migration_required` (5) | Vault not fully cut over | Run `symvault hardening status`, then `symvault hardening migrate`; `doctor` shows the same pending cutover as a failed `hardening.state` row |
| `legacy_items_pending` (1) | Legacy items remain after cutover | Migrate or use `hardening purge-legacy --item … --confirm` |
| `rotation_in_progress` (5) | Rotation marker set; only `status` and `lock` are served (design §4.2.10b) | Wait for the rotator; do not force the vault open. `hardening verify-presence` stays reachable while a rotator holds the marker — it only reads the active slot and never prompts |
| `rotation_incomplete` (1) | Journal/state contradiction | Follow `doctor`; use `hardening verify-presence --recover` |
| `off (unauthenticated)` | Config says `off` without a valid MAC; effective state is `required` | Set `off` again with `config set`, not a hand edit |
| `init_vault refuses to overwrite an existing vault; migrate it first` | FFI caller asked to create over an existing vault on any platform, including iOS | Migrate or choose a fresh vault path |
| `init_vault refuses a symbolic link before '..' in <dir>` / `refuses to leave the filesystem root: <dir>` / `resolve: <reason>` | FFI target path was refused; the recorded `vaultDir` keeps your spelling but security checks use the resolved path | Use a plain path with no symlink before `..` |

The hidden `access` and `hardening` groups print a single JSON document with
empty stderr for refusals; `hardening` prints value-free answers only. Neither
group is advertised in the frozen main help, shell completion or manual pages.

## 7. Agent vault and unattended work

Move unattended callers to a separate vault that holds only agent credentials
and sets `security.value_approval: off`. It has its own data-protection items,
no presence item, and a sealed `off` state after cutover. The MCP HTTP server
uses the DP gate key and refuses value operations without it; there is no
runtime-keyring fallback in a release macOS build. `symvault access migrate`
copies one field at a time, byte-exact, with an approval per field. Do not move
the main passphrase into an agent environment to avoid a prompt — that removes
the protection entirely.

> **Pending (HK5 / H1)** — The Hermes launcher cutover, rotating the main
> passphrase and proving the unattended denial are not part of this source
> candidate.

## 8. Limits to keep in mind

- These controls protect Symaira Vault entry points, not a process that already
  holds the passphrase or the identity file.
- A same-user agent can run the real `symvault` during an unlocked session and
  request values; each one still needs a prompt, and a human who approves an
  agent-caused prompt releases that value. The helper checks a sealed state but
  cannot verify approval provenance.
- Values remain in process memory, terminal output, editors, children and the
  pasteboard after disclosure; no full zeroisation is promised beyond the
  identity/gate-key buffers and the XPC reply wrapper. Swap is a residual.
- A path-component swap can leave an empty directory outside the intended tree
  during `init`; vault files are still written only through the verified,
  locked root.
- See [the full limit list](access-approval.md#10-limits-and-accepted-residuals)
  and [SECURITY.md](../SECURITY.md) for the preconditions and accepted
  residuals.
