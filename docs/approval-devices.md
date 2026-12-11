# Approval Devices

An approval device is a phone paired with `symvault serve`/`symvault mcp`
that can approve or deny an agent's write requests in real time. It is the
human-in-the-loop control behind `approvalMode: prompt`: with no approval
device enrolled, `prompt` degrades to `deny` (see
[Configuration reference](configuration.md#agent-profile-options)); once a
device is paired, an agent write blocks until the device approves or denies
it, or the request expires after 5 minutes.

This is a different feature from `symvault device pair` (which pairs a
second computer for vault-content sync and re-encrypts every entry). An
approval device can approve or deny agent requests, but it never decrypts
vault entries and never touches vault content.

## How it works

1. `symvault device approval-pair` asks the already-running server, over its
   own loopback listener, to mint a short-lived pairing code. A server bound to
   a LAN or overlay address (for example Tailscale) also listens on
   `127.0.0.1` with the same port and TLS certificate for exactly this
   purpose; the phone itself only ever reaches the bound address. The server only
   answers this request when it also carries proof that the caller can read
   the vault directory — see [Security model](#security-model) below.
2. The command renders that code, the server's host/port, and the SHA-256
   fingerprint of the server's current TLS certificate as a QR code (and
   prints the values for manual entry).
3. The phone scans the QR code and calls the server's public enrollment
   endpoint, redeeming the code for a long-lived (90-day) bearer token. The
   phone pins its TLS connection to the exact fingerprint from the QR
   payload — it does **not** trust the system certificate authority store,
   since the server's certificate is self-signed. Any fingerprint mismatch
   must fail closed.
4. From then on, the phone polls the server's approvals endpoint using that
   bearer token, and can approve or deny each pending request.

## Pairing a phone

On the iPhone, **Pair Approval Device** shows the one command to run on the Mac
with a **Copy** button (Universal Clipboard carries it over in one paste). Run it
in Terminal:

```bash
symvault device approval-pair --start-server
```

`--start-server` makes that one command enough on a Mac that is not serving
anything yet. It:

- reuses the server that is already running for this vault, if one is
  reachable — it never restarts or stops a server you started yourself;
- otherwise starts `symvault serve --bind <lan-ip>` (the address it would put in
  the QR code, auto-detected or from `--host`) in the background, with its log
  in `<vault>/logs/serve.log`, waits until it publishes its port, and pairs
  against it. The command prints the started server's address, its pid and the
  log path:
  `Started 'symvault serve --bind 192.168.1.42' in the background (pid 4242); log: …/logs/serve.log. Stop it with 'kill 4242'; to keep it running after logout, set 'mcp.bind: 192.168.1.42' in the vault's config.yaml and run 'symvault mcp install'.`
- then mints the code and renders the QR code exactly as before.

A server bound to `127.0.0.1` (the `symvault mcp` default) is refused, unchanged:
`--start-server` never replaces a running server. Restart it with `--bind
<lan-ip>` or let the pairing command start its own.

Without `--start-server` the command still expects a running server, as before:

```bash
# Server must already be running with TLS. Bind a concrete LAN IP -- wildcard
# binds (0.0.0.0, ::) are refused. Find the Mac's Wi-Fi/Ethernet address first
# (en0 is Wi-Fi on most Macs; try en1 if it prints nothing):
LAN=$(ipconfig getifaddr en0)
symvault mcp --bind "$LAN" --port 8443

# In a separate terminal:
symvault device approval-pair
```

The alternative on a Mac that has the app installed is **Vault > Pair iPhone**
(⇧⌘P), which runs the same command for you (see below).

- `approval-pair` auto-detects a LAN IPv4 address to embed in the QR payload.
  If more than one is found, or the wrong one is picked, pass `--host
  <ip>` explicitly.
- Off loopback the server requires TLS. With no TLS flags it generates and
  reuses a self-signed vault certificate (the one whose fingerprint goes into
  the QR code), so the command above is enough. To serve your own certificate
  instead, add `--tls-cert <file> --tls-key <file>` (both are required
  together); `--tls-ca <file>` additionally enables client-certificate (mTLS)
  verification when `MCP.mtls_enabled` is set.
- The server must be reachable from the phone's network. If it is bound to
  `127.0.0.1`, `approval-pair` refuses with an actionable error instead of
  producing a QR code the phone can never reach:

  ```text
  Error: 'symvault serve' is bound to 127.0.0.1 (loopback-only) — a phone on
  the LAN cannot reach it. Restart the server with --bind <lan-ip> (wildcard
  binds such as 0.0.0.0 are refused), then run 'approval-pair' again
  ```

  Restart it with `--bind "$(ipconfig getifaddr en0)"` (the Mac's concrete LAN
  IP), then run `approval-pair` again.

### Pairing from the macOS app

The macOS app runs the same command: **Vault > Pair iPhone** (⇧⌘P). It starts
`symvault device approval-pair --json`, draws the payload as a QR code
(CoreImage `CIQRCodeGenerator`) and shows the identical text for manual entry,
so the iPhone can scan or paste either one.

`--json` prints one JSON document instead of the terminal block and QR art:

```json
{"host":"192.168.1.42","port":8443,"code":"…","fingerprint":"…","expires_at":"…"}
```

`--json` is the persistent flag every command already accepts; the payload, the
access grant and the enroll exchange are unchanged. A script can use the same
output. When the server is loopback-only the sheet shows the CLI's own refusal
plus the command that restarts the server on the LAN:

```bash
symvault mcp --bind "$(ipconfig getifaddr en0)" --port 8443
```

#### Finding the Mac instead of typing its address (optional)

While the "Pair iPhone" sheet is open, the Mac advertises `_symvault._tcp` over
Bonjour. The iPhone lists the Macs it discovers; picking one fills in **its host
and port only**. The one-time code and the certificate fingerprint still come
from the QR code or the pasted text, so discovery supplies no trust: the
connection is pinned to the fingerprint from the pairing payload exactly as
before. Only the open sheet advertises — a Mac that is not pairing anything
stays invisible on the network.

## Listing and revoking

```bash
symvault device approval-list
```

Shows every enrolled approval device: device ID, a short non-secret token
prefix (for telling devices apart — the full bearer token is never
displayed or stored on disk, see [Security model](#security-model)), name,
enrollment/expiry dates, and status (`active`, `revoked`, `expired`).

```bash
symvault device approval-revoke <device-id>
```

Revokes one device's ability to approve or deny requests. This does **not**
re-encrypt or otherwise touch vault entries — it only invalidates that
device's bearer token. Revocation takes effect against an already-running
server immediately (not just after a restart or the next periodic cleanup
tick), and a concurrent write from the server (e.g. its own periodic
session cleanup) cannot silently un-revoke a device behind an operator's
back.

`symvault device revoke <name>` is a different, more destructive command
for the unrelated vault-content sync device registry — it re-encrypts every
vault entry. Don't confuse the two.

## Running the approval server under launchd

Approval only works while the server is running, and the phone polls it — so on
a Mac that stays on, run it as a LaunchAgent instead of a terminal window.

```bash
# Bind and port are read from the `mcp` section of the config file the service
# installer uses (~/.symvault/config.yaml), not from flags:
#   mcp:
#     port: 8443
#     bind: 192.168.1.42      # or the overlay address
symvault mcp install
symvault mcp status
```

`mcp install` writes `~/Library/LaunchAgents/com.symvault.mcp.plist` with
`serve --port <port> --bind <bind>`, `RunAtLoad` and `KeepAlive`, so the server
survives logout and restarts after a crash. Re-run `mcp install` after changing
the bind, then pair again with `approval-pair --host <new-address>` (the phone
pins the certificate, which does not change, but its stored address does).

If the vault does not live at `~/.symvault` or you prefer to edit the job by
hand, `scripts/launchd/com.symvault.mcp.lan.plist.example` is the same shape
with a fixed vault path; copy it to `~/Library/LaunchAgents/` and load it with
`launchctl load`. Do not install it as part of a test run on a machine you do
not own.

## Security model

- **Enrollment requires proof of vault ownership.** Minting a pairing code
  is gated on loopback *and* an HMAC proof over a secret cached at
  `<vault>/mcp-server.enroll-secret` (0600, generated on first use — the
  same trust domain as the TLS private key and age identities). A local
  process that cannot read the vault directory cannot self-enroll as an
  approval device, even from loopback.
- **Bearer tokens are hashed at rest.** `<vault>/device-sessions.json`
  stores only `sha256(token)` plus a short display prefix, matching the
  pattern the MCP scoped-token registry already uses — a vault backup, a
  git sync of the vault directory, or any read of the 0600 file yields no
  usable credential.
- **TLS is pinned by fingerprint, not a CA.** The server presents a
  self-signed certificate; the phone trusts only the exact SHA-256
  fingerprint from the pairing QR code. There is no certificate authority
  to compromise.
- **Tokens expire after 90 days** and can be revoked at any time via
  `approval-revoke`.

## Approving from outside your LAN

A phone that is not on the same Wi-Fi (mobile data, another building) can still
approve — put both devices on one private overlay network first, for example
Tailscale, WireGuard or ZeroTier. The overlay gives the Mac and the phone
addresses that route to each other from anywhere; nothing else about pairing
changes.

1. Find the Mac's overlay address (`tailscale ip -4` for Tailscale; overlay
   networks typically hand out `100.64.0.0/10`).
2. Bind the running server to that address (a concrete IP, never a wildcard):

   ```bash
   symvault mcp --bind 100.100.100.100 --port 8443
   ```

3. Pair with the same address, because auto-detection deliberately ignores
   overlay ranges. The iPhone's pairing screen says the same in one line:
   append `--host <address>` to the command it shows.

   ```bash
   symvault device approval-pair --start-server --host 100.100.100.100
   ```

Both flags accept any concrete address, overlay ranges included. Auto-detection
does **not**: `100.64.0.0/10` (RFC 6598, the range these overlays allocate) is
excluded from the LAN-address candidates, so a Tailscale address can never end
up in a QR code by accident. Pass `--host` explicitly, or use the macOS app's
"Pair iPhone" sheet, which does the same.

- Bonjour is link-local and normally does not cross an overlay network, so the
  phone will not list the Mac in "Nearby Macs" there. Scan the QR code or paste
  the text instead.
- The phone must keep the overlay client active to approve; a request otherwise
  fails to reach the server and the app shows its unreachable state.
- The trust model is unchanged off the LAN: the code is still minted over the
  server's loopback listener against proof of vault ownership, and the phone
  still pins the certificate fingerprint from the pairing payload.

## LAN exposure implications

Binding to a LAN IP (wildcard binds such as `0.0.0.0` are refused) does not
expose only the approval endpoints — it exposes the **entire** MCP HTTP server to that
network, including the bearer-authenticated `/mcp` endpoint. Only bind
beyond loopback on a network you trust (e.g. a home LAN, not a shared
coworking or conference network). Because a concrete `--bind <lan-ip>` is
mandatory, only the chosen interface is exposed, even when the machine has
more than one network interface.

The same applies to an overlay network, and it is easy to underestimate: a
Tailscale or ZeroTier address is reachable by every device on that overlay, not
only by your phone. Use the overlay's own access control (for example tailnet
ACLs that allow the phone only) and keep in mind that "the overlay is private"
is a policy you configure, not a property of the bind.
