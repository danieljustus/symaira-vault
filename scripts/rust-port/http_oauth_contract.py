#!/usr/bin/env python3
"""Actual native v1 OAuth consent binding and approval refusal.

ADR 0049 (slice S19) replaced the pre-v1 browser passphrase form with a
persisted flow plus an out-of-band approval:

* `GET /mcp/oauth/authorize` seals the whole request into
  `<vault>/.oauth-pending/<flow_id>.json` under HMAC(K_gate) (row 3),
* the consent page names client/agent/redirect host/flow and can only **deny**;
  it polls `/mcp/oauth/authorize/poll` (row 4),
* a code is issued only from a `K_gate` handoff at `POST /mcp/oauth/approval`
  that only `symvault mcp oauth approve --flow <id>` behind a real OS presence
  dialog can produce (rows 5, 6, 18), and `/token` re-checks the persisted
  challenge and the approved redirect (row 8).

The recorded pre-v1 Go half drove the browser passphrase field, so none of its
rows can be compared byte-for-byte against this surface any more.  `SUPERSEDED`
names every retired case with its ADR row, and the script fails if the frozen
recording gains or loses one; the v1 refusals themselves are asserted exactly
(status line, complete header multiset, exact body bytes).

The approval itself cannot be produced here: its MAC needs the vault's K_gate,
which the contract's isolated environment keeps in an in-process memory keyring
(`SYMVAULT_TEST_KEYRING=memory`), and the only approving prompt is the macOS OS
dialog (ADR 0049 rows 5, 16, 18; the two processes can only agree on one key
through the feature-gated `SYMVAULT_TEST_GATE_KEY` seam).  This contract
therefore asserts the fail-closed v1 surface: no browser path can approve or
mint a code, and a handoff that is missing, malformed, names a non-OS method or
another digest, or arrives for a consumed flow is refused.  The approving half
(approve -> poll 302 -> redeem -> refresh lineage -> TTL expiry) is exercised by
the Rust tests that can share that key seam:
`crates/symvault-cli/tests/s19_oauth_approval.rs` and
`crates/symvault-mcp/src/oauth.rs` (`tests`).

Only disposable public fixture secrets are present in retained observations.
"""
import argparse
import base64
import hashlib
from html.parser import HTMLParser
import json
from pathlib import Path
import platform
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from urllib.parse import parse_qs, urlencode, urlsplit

sys.dont_write_bytecode = True
from http_process_contract import ProcessCapture, SECRET, exchange, request
from mcp_process_contract import add_replay_arguments, ORACLE, ROOT, checked, inventory, isolated, load_go_observations, provenance, replay_seed, vault_snapshot

CONTRACT = 'http-oauth'
PORT = 28108  # fixed so request bytes (Host header) are identical in capture and replay
NORMALIZATION = ['fixed loopback port', 'seed vaults and tokens (main and 2s-TTL profile) pinned in the file',
                 'Date header, log timestamps, peer ports',
                 'per-run entropy (client ids, flow ids, created/expiry times, persisted record bytes) is asserted by shape and '
                 'uniqueness, never by value: the pre-v1 recording could not contain a v1 flow id',
                 'the pre-v1 recorded rows drove a browser passphrase form that ADR 0049 rows 4 and 10 removed; every retired case '
                 'is declared in `declared_divergences` with the ADR row that supersedes it and is not compared byte-for-byte',
                 'the approving half needs the `test-gate-key` seam (ADR 0049 row 16) and is covered by the Rust S19 tests, not here']
PROBE = ROOT / 'scripts/rust-port/http_oauth_seed.go.txt'
PASSPHRASE = 'correct horse battery staple'
VERIFIER = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk'
CHALLENGE = base64.urlsafe_b64encode(hashlib.sha256(VERIFIER.encode()).digest()).decode().rstrip('=')
REDIRECT = 'http://127.0.0.1:48175/public-callback'
OTHER_REDIRECT = 'http://127.0.0.1:48176/other-callback'
STATE = 'public state & + / = <tag>'
HEX32 = re.compile(r'[0-9a-f]{32}')
HEX64 = re.compile(r'[0-9a-f]{64}')

# The v1 decision ledger carried in `semantic_controls`.  A token names one
# documented S19 property.  Every row is asserted semantically now (no row can be
# compared to the pre-v1 recording), so all 46 rows carry one and
# `gate_area_check.py --profile http-oauth` requires the set to be exactly
# `V1_DECISIONS`.
V1_DECISIONS = {
    'fresh-persisted-client',            # registration is not a grant (ADR 0049 row 11.7)
    'bound-browser-consent',             # the page is bound to the sealed request (row 4)
    'authorize-request-refused',         # /authorize validates before it seals anything (row 3/4)
    'pending-flow-poll',                 # 202 + no-store while the flow waits (row 4)
    'unknown-or-consumed-flow-refused',  # unknown/consumed/malformed flow is invalid_request (row 12)
    'browser-cannot-approve',            # the page can only deny, never approve (rows 4, 10, 11.4)
    'unapproved-flow-yields-no-code',    # no poll/code/token without a handoff (rows 2, 11)
    'handoff-mac-required',              # the approval POST is MAC-only and deny-unknown-keys (row 5)
    'handoff-flow-binding',              # the handoff names the sealed flow id only (rows 5, 12)
    'no-passphrase-or-tty-approval',     # only an OS dialog method approves (rows 18, 10)
    'tampered-flow-consumed',            # a digest that is not these bytes ends the flow (rows 5, 12)
    'server-side-consent-denial',        # deny authenticates the bytes, then redirects (row 12)
    'single-use-consumed-flow',          # one flow yields at most one answer (row 12)
    'pending-flow-persisted',            # the file, not process memory, is the authority (row 3)
    'persisted-client-usable',           # a registered client survives a restart (row 11.7)
    'token-endpoint-refuses-ungranted',  # no code/refresh is accepted without a grant (rows 8, 11.5-6)
}

# The exact text the deny-only page gives an approving POST (crates/symvault-mcp/src/oauth.rs `confirm`).
CANNOT_APPROVE = ('grant approval needs the Symaira Vault approval prompt; run '
                  '`symvault mcp oauth approve --flow <id>` in a terminal. This page can only deny.')

# Every pre-v1 recorded case and the ADR 0049 row that supersedes it.  The
# recording drove the browser passphrase form, which rows 4 and 10 removed; the
# table keeps the retirement explicit instead of silently dropping coverage.
SUPERSEDED = {
    'register-primary': 'row 11.7: a registration is a registration, still replayed as register-primary',
    'register-secondary': 'row 11.7: a registration is a registration, still replayed as register-secondary',
    'authorize-primary': 'row 4: the page no longer carries a passphrase form, still replayed as authorize-primary',
    'consent-wrong-passphrase': 'row 10: no passphrase field and no verifier, so a wrong passphrase cannot be submitted; '
                                'replaced by confirm-approve-refused + poll-after-approve-refused',
    'consent-approved': 'rows 2/11.4: a browser approval is inexpressible; replaced by confirm-approve-refused',
    'code-exchange': 'rows 2/11.5: only issue_code from a verified handoff mints a code, so an unissued code is '
                     'invalid_grant; replaced by token-unknown-code',
    'code-replay': 'rows 2/11.5: no code is ever minted here; replaced by token-unknown-code-no-redirect',
    'issued-token-initialize': 'row 11.5: no token exists without a handoff; replaced by token-unknown-code evidence',
    'issued-token-health': 'row 11.5: no token exists without a handoff',
    'issued-token-other-agent-denied': 'row 11.5: no token exists without a handoff; agent scoping stays covered by the '
                                       'mcp-process contract',
    'refresh-rotate': 'row 11.6: rotation continues an approved lineage, so an unknown refresh token is invalid_grant; '
                      'replaced by token-refresh-unknown',
    'old-access-after-rotation-denied': 'row 11.6: no rotation happens without an approved lineage',
    'refresh-replay': 'row 11.6: replaced by token-refresh-unknown, which pins the same refusal text',
    'rotated-token-initialize': 'row 11.6: no rotation happens without an approved lineage',
    'rotated-token-health': 'row 11.6: no rotation happens without an approved lineage',
    'authorize-bad-verifier': 'rows 4/8: the challenge is persisted and checked at /token, not by a page field',
    'consent-bad-verifier': 'rows 2/8: a code is bound to the persisted challenge; replaced by token-unknown-code',
    'wrong-pkce': 'row 8: PKCE mismatch is unreachable without an issued code; covered by the Rust S19 tests',
    'failed-pkce-code-replay': 'row 8: unreachable without an issued code',
    'consent-replay': 'row 12: confirm is deny-only and a consumed flow is invalid_request; replaced by confirm-after-deny',
    'authorize-tamper': 'row 4: the request is sealed server-side, so there is no consent metadata to tamper with; '
                        'replaced by approval-wrong-manifest',
    'consent-metadata-tamper': 'row 4: the page posts only flow_id, so client/redirect/state/challenge cannot be supplied; '
                               'replaced by approval-unknown-key',
    'tampered-consent-original-pkce': 'row 5: a digest that is not the sealed bytes is oauth_flow_changed; '
                                      'replaced by approval-wrong-manifest',
    'authorize-denial': 'row 4: still replayed as authorize-denial',
    'browser-denied': 'row 12: still replayed as confirm-deny',
    'authorize-before-restart': 'row 3: still replayed as authorize-before-restart',
    'consent-before-restart': 'rows 3/16: the persisted flow survives but its MAC needs one K_gate across processes '
                              '(SYMVAULT_TEST_GATE_KEY); replaced by pending-flow-persisted',
    'unpersisted-code-after-restart': 'rows 2/3: no code is minted before the restart; replaced by poll-after-deny',
    'persisted-client-after-restart': 'row 11.7: still replayed as persisted-client-after-restart',
    'persisted-token-initialize': 'row 11.5: no token exists without a handoff',
    'persisted-token-health': 'row 11.5: no token exists without a handoff',
    'persisted-refresh-rotate': 'row 11.6: no lineage exists without a handoff',
    'persisted-old-access-denied': 'row 11.6: no token exists without a handoff',
    'persisted-rotated-token-initialize': 'row 11.6: no token exists without a handoff',
    'persisted-rotated-token-health': 'row 11.6: no token exists without a handoff',
    'ttl-register': 'row 11.7: still replayed as ttl-register',
    'ttl-authorize': 'row 4: still replayed as ttl-authorize',
    'ttl-consent': 'rows 2/11.4: a browser approval is inexpressible; replaced by ttl-confirm-approve-refused',
    'ttl-code-exchange': 'row 11.5: configured token TTLs are unreachable without a handoff; replaced by ttl-token-without-code',
    'ttl-token-initialize': 'row 11.5: no token exists without a handoff',
    'ttl-token-health': 'row 11.5: no token exists without a handoff',
    'ttl-expired-access-denied': 'row 11.5: no token exists to expire; the TTL profile keeps the same consent refusals',
    'ttl-refresh-after-access-expiry': 'row 11.6: no lineage exists without a handoff',
    'ttl-renewed-token-initialize': 'row 11.6: no lineage exists without a handoff',
    'ttl-renewed-token-health': 'row 11.6: no lineage exists without a handoff',
    'ttl-old-access-still-denied': 'row 11.6: no token exists without a handoff; replaced by ttl-poll-after-denial',
}


class ConsentForm(HTMLParser):
    def __init__(self):
        super().__init__()
        self.forms = []
        self.hidden = {}
        self.passwords = []
        self.buttons = []

    def handle_starttag(self, tag, attributes):
        fields = dict(attributes)
        if tag == 'form':
            self.forms.append(fields)
        if tag == 'input' and fields.get('type') == 'hidden':
            name = fields['name']
            assert name not in self.hidden, 'duplicate consent binding'
            self.hidden[name] = fields.get('value', '')
        if tag == 'input' and fields.get('type') == 'password':
            self.passwords.append(fields)
        if tag == 'button' or (tag == 'input' and fields.get('type') == 'submit'):
            self.buttons.append(fields)


def status(response):
    return int(response['status_line'].split()[1])


def headers(response, **expected):
    actual = response['headers_without_date']
    fields = [('connection', 'close')]
    if any(name == 'transfer-encoding' for name, _ in actual):
        fields.append(('transfer-encoding', 'chunked'))
    else:
        fields.append(('content-length', str(len(base64.b64decode(response['body_base64'])))))
    fields += [(name.replace('_', '-'), value) for name, value in expected.items()]
    assert actual == sorted(fields), 'complete semantic-control header multiset'


def error_response(response, error, description=None, code=400, **extra):
    assert status(response) == code, (status(response), error)
    expected = {'error': error}
    if description is not None:
        expected['error_description'] = description
    assert json.loads(response['body_utf8']) == expected
    assert response['body_utf8'] == json.dumps(expected, sort_keys=True, separators=(',', ':')) + '\n'
    headers(response, content_type='application/json', **extra)


def pending(response):
    assert status(response) == 202
    assert response['body_utf8'] == '{"status":"pending"}\n'
    headers(response, content_type='application/json', cache_control='no-store')


def consent(response, implementation, client, redirect, state=STATE, challenge=CHALLENGE):
    """The v1 consent page (ADR 0049 rows 4 and 10).

    It names the request, binds one server-sealed flow, offers no approve path
    and no secret input, and never shows a redirect path, query or fragment.
    """
    assert status(response) == 200
    headers(response, content_type='text/html; charset=utf-8', cache_control='no-store')
    body = response['body_utf8']
    assert '<html' in body.lower()
    form = ConsentForm()
    form.feed(body)
    assert len(form.forms) == 1 and form.forms[0]['method'].upper() == 'POST'
    assert form.forms[0]['action'] == '/mcp/oauth/authorize/confirm'
    assert not form.passwords, 'the consent page must not offer a secret input (ADR 0049 row 10)'
    assert 'passphrase' not in body.lower()
    assert set(form.hidden) == {'flow_id'} and HEX64.fullmatch(form.hidden['flow_id']), \
        'the page binds exactly one server-sealed flow (ADR 0049 row 4)'
    flow = form.hidden['flow_id']
    buttons = {(button.get('name'), button.get('value')) for button in form.buttons}
    assert buttons == {('decision', 'deny')}, f'the page can only deny, got {buttons}'
    assert client in body and 'Agent: oauth' in body
    assert f'Redirect: {urlsplit(redirect).netloc}' in body, 'the page names the redirect host'
    assert redirect not in body and urlsplit(redirect).path not in body, \
        'the page must not show a redirect path or query (ADR 0049 row 4)'
    assert state not in body, 'the page must not echo the state'
    assert f'symvault mcp oauth approve --flow {flow}' in body
    assert f'/mcp/oauth/authorize/poll?flow_id={flow}' in body
    assert 'full access' in body
    return form.hidden


def deny_redirect(response, redirect, state, previous=None):
    assert response['status_line'] == 'HTTP/1.1 302 Found' and response['body_utf8'] == ''
    locations = [value for name, value in response['headers'] if name == 'location']
    assert len(locations) == 1
    parsed, expected = urlsplit(locations[0]), urlsplit(redirect)
    assert (parsed.scheme, parsed.netloc, parsed.path, parsed.fragment) == \
        (expected.scheme, expected.netloc, expected.path, '')
    assert parse_qs(parsed.query, keep_blank_values=True) == \
        dict(error=['access_denied'], state=[state]), 'deny answers the persisted redirect and state only'
    headers(response, location=locations[0])


# A debug-build CLI can need many seconds of CPU to start listening on a starved host; the wait ends at the first accepted connection.
LISTEN_DEADLINE=120


class Server:
    def __init__(self, binary, home, port, process_records, known):
        self.known, self.record = known, {}
        process_records.append(self.record)
        self.child = subprocess.Popen([str(binary), '--quiet', 'mcp', '--bind', '127.0.0.1', '--port', str(port)],
                                      cwd=home, env=isolated(home), stdin=subprocess.PIPE,
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.capture = ProcessCapture(self.child)
        self.child.stdin.write(b'y\n')
        self.child.stdin.close()
        self.child.stdin = None
        try:
            deadline = time.monotonic() + LISTEN_DEADLINE
            while True:
                assert self.child.poll() is None, 'native OAuth CLI exited before listening'
                try:
                    with socket.create_connection(('127.0.0.1', port), timeout=.2):
                        break
                except OSError:
                    assert time.monotonic() < deadline, 'native OAuth CLI never listened'
                    time.sleep(.05)
        except BaseException:
            self.close()
            raise

    def close(self):
        if self.child.poll() is None:
            self.child.kill()
        self.child.wait(timeout=15)
        stdout, stderr, complete = self.capture.finish()
        self.record.update(stdout_base64=base64.b64encode(stdout).decode(), stderr_base64=base64.b64encode(stderr).decode(),
                           exit=self.child.returncode, output_capture_complete=complete,
                           output_capture_errors=self.capture.errors, forced_cleanup_not_graceful_evidence=True)
        assert complete
        assert not any(value.encode() in stdout + stderr for value in [SECRET, PASSPHRASE, 'public-wrong-passphrase'] + self.known), 'secret/token in process output'


def observer(home, port, rows, known):
    """One request/record helper for both vault profiles."""
    def send(name, path, method='POST', body=b'', access=None, agent=None, form=None, semantic=None):
        fields = []
        if form is not None:
            body = urlencode(form).encode()
            fields = [('Content-Type', 'application/x-www-form-urlencoded')]
        data = request(path, port, {}, method=method, body=body, auth=access, agent=agent, headers=fields)
        row = {'case': name, 'semantic_control': semantic, 'request_base64': base64.b64encode(data).decode(),
               'request_sha256': hashlib.sha256(data).hexdigest(), 'response': {},
               'observed_at_start': time.time()}
        rows.append(row)
        row['response'].update(exchange(port, data, row['response']))
        row['observed_at_end'] = time.time()
        assert SECRET not in row['response']['body_utf8'] and PASSPHRASE not in row['response']['body_utf8']
        assert not any(value in row['response']['body_utf8'] for value in known), 'token leaked in response'
        return row['response']
    return send


def approval_post(send, name, flow: str | None = None, manifest: str | None = 'a' * 64,
                  mac: str | None = '0' * 64, method: str | None = 'touch_id', semantic=None, **extra):
    body = {}
    if flow is not None:
        body['flow_id'] = flow
    if manifest is not None:
        body['manifest_sha256'] = manifest
    if mac is not None:
        body['mac'] = mac
    if method is not None:
        body['method'] = method
    body.update(extra)
    return send(name, '/mcp/oauth/approval', body=json.dumps(body).encode(), semantic=semantic)


def observe(implementation, binary, home, port, seeded_tokens, result):
    known = list(seeded_tokens.values())
    rows, root = result['rows'], home / 'vault'
    tokens_before = (root / 'mcp-tokens.json').read_bytes()
    flows = []
    send = observer(home, port, rows, known)

    def authorize(name, client, redirect=REDIRECT, semantic='bound-browser-consent', **overrides):
        parameters = dict(response_type='code', client_id=client, redirect_uri=redirect,
                          code_challenge=CHALLENGE, code_challenge_method='S256', state=STATE)
        parameters.update(overrides)
        return send(name, '/mcp/oauth/authorize?' + urlencode(parameters), method='GET', semantic=semantic)

    def open_flow(name, client, redirect=REDIRECT, semantic='bound-browser-consent'):
        flow = consent(authorize(name, client, redirect, semantic), implementation, client, redirect)['flow_id']
        flows.append(flow)
        return flow

    initialize = dict(jsonrpc='2.0', id=1, method='initialize', params=dict(protocolVersion='2025-11-25',
                      clientInfo=dict(name='public-oauth-fixture', version='1'), capabilities={}))
    server = Server(binary, home, port, result['processes'], known)
    try:
        clients = []
        for name, redirect in [('register-primary', REDIRECT), ('register-secondary', OTHER_REDIRECT)]:
            response = send(name, '/oauth/register', body=json.dumps(dict(redirect_uris=[redirect])).encode(), semantic='fresh-persisted-client')
            assert status(response) == 201
            headers(response, content_type='application/json')
            client = json.loads(response['body_utf8'])
            assert set(client) == {'client_id', 'client_id_issued_at', 'client_secret_expires_at', 'token_endpoint_auth_method',
                                   'grant_types', 'response_types', 'redirect_uris'}
            assert HEX32.fullmatch(client['client_id']) and client['client_id'] not in clients
            clients.append(client['client_id'])
            assert client == dict(client_id=clients[-1], client_id_issued_at=client['client_id_issued_at'], client_secret_expires_at=0,
                                  token_endpoint_auth_method='none', grant_types=['authorization_code', 'refresh_token'], response_types=['code'], redirect_uris=[redirect])
            row = rows[-1]
            assert row['observed_at_start'] - 1 <= client['client_id_issued_at'] <= row['observed_at_end'] + 1
            persisted = json.loads((root / 'mcp-oauth-clients.json').read_bytes())
            assert persisted['version'] == 1 and persisted['clients'][clients[-1]]['client_id'] == clients[-1]
            assert persisted['clients'][clients[-1]]['redirect_uris'] == [redirect]
            result['client_snapshots'].append(persisted)
        primary, secondary = clients

        # /authorize validates the request before it seals anything (row 3/4).
        authorize('authorize-missing-pkce', primary, code_challenge='', semantic='authorize-request-refused')
        error_response(rows[-1]['response'], 'invalid_request',
                       'response_type=code, client_id, redirect_uri and code_challenge are required')
        authorize('authorize-plain-challenge', primary, code_challenge_method='plain', semantic='authorize-request-refused')
        error_response(rows[-1]['response'], 'invalid_request', 'only S256 code_challenge_method is supported')
        authorize('authorize-scope-rejected', primary, scope='vault:read', semantic='authorize-request-refused')
        error_response(rows[-1]['response'], 'invalid_scope')
        authorize('authorize-unknown-client', '0' * 32, semantic='authorize-request-refused')
        error_response(rows[-1]['response'], 'invalid_client',
                       'unknown client_id; register via POST /oauth/register first',
                       www_authenticate='Bearer realm="symaira",error="invalid_client",error_description="unknown client_id; register via POST /oauth/register first"')
        authorize('authorize-unregistered-redirect', primary, redirect=OTHER_REDIRECT, semantic='authorize-request-refused')
        error_response(rows[-1]['response'], 'invalid_redirect_uri', 'redirect_uri does not match registered redirect URIs')

        # One sealed flow: the page, the poll and every refusal that leaves it pending.
        page = authorize('authorize-primary', primary)
        flow = consent(page, implementation, primary, REDIRECT)['flow_id']
        flows.append(flow)
        record_path = root / '.oauth-pending' / f'{flow}.json'
        record = json.loads(record_path.read_bytes())
        assert set(record) == {'schema', 'flow_id', 'created_at', 'expires_at', 'request', 'request_mac'}, \
            'approval state never lives in the file (ADR 0049 row 3)'
        assert record['schema'] == 2 and record['flow_id'] == flow and HEX64.fullmatch(record['request_mac'])
        assert record['request'] == dict(client_id=primary, redirect_uri=REDIRECT, scopes=[], agent_name='oauth',
                                         state=STATE, code_challenge=CHALLENGE, code_challenge_method='S256')
        assert 240 <= record['expires_at'] - record['created_at'] <= 300, 'the flow carries its own approval deadline'
        assert oct((root / '.oauth-pending').stat().st_mode & 0o777) == '0o700'
        assert oct(record_path.stat().st_mode & 0o777) == '0o600'
        result['pending_record'] = dict(flow_id=flow, schema=record['schema'], request_mac=record['request_mac'],
                                        expires_in=record['expires_at'] - record['created_at'])

        pending(send('poll-primary-pending', f'/mcp/oauth/authorize/poll?flow_id={flow}', method='GET', semantic='pending-flow-poll'))
        for name, query in [('poll-unknown-flow', '?flow_id=' + 'a' * 64),
                            ('poll-malformed-flow', '?flow_id=public-not-a-flow'),
                            ('poll-missing-flow', '')]:
            error_response(send(name, '/mcp/oauth/authorize/poll' + query, method='GET', semantic='unknown-or-consumed-flow-refused'),
                           'invalid_request')

        response = send('confirm-approve-refused', '/mcp/oauth/authorize/confirm', form=dict(flow_id=flow, decision='approve'),
                        semantic='browser-cannot-approve')
        error_response(response, 'access_denied', CANNOT_APPROVE, 403)
        assert record_path.is_file(), 'a refused browser approval leaves the flow pending'
        pending(send('poll-after-approve-refused', f'/mcp/oauth/authorize/poll?flow_id={flow}', method='GET',
                     semantic='unapproved-flow-yields-no-code'))
        response = send('confirm-no-decision-refused', '/mcp/oauth/authorize/confirm', form=dict(flow_id=flow),
                        semantic='browser-cannot-approve')
        error_response(response, 'access_denied', CANNOT_APPROVE, 403)
        pending(send('poll-after-no-decision', f'/mcp/oauth/authorize/poll?flow_id={flow}', method='GET',
                     semantic='unapproved-flow-yields-no-code'))

        # The handoff is JSON-only, deny-unknown-keys and MAC-verified (row 5).
        error_response(approval_post(send, 'approval-missing-mac', flow=flow, mac=None, semantic='handoff-mac-required'),
                       'invalid_request')
        error_response(approval_post(send, 'approval-unknown-key', flow=flow, extra=1, semantic='handoff-mac-required'),
                       'invalid_request')
        error_response(approval_post(send, 'approval-malformed-flow', flow='not-a-flow-id', semantic='handoff-flow-binding'),
                       'oauth_flow_invalid')
        error_response(approval_post(send, 'approval-unknown-flow', flow='b' * 64, semantic='handoff-flow-binding'),
                       'oauth_flow_invalid')
        error_response(approval_post(send, 'approval-passphrase-method', flow=flow, method='passphrase_tty',
                                     semantic='no-passphrase-or-tty-approval'), 'approval_unavailable', code=403)
        assert record_path.is_file(), 'a non-OS approval method leaves the flow pending (ADR 0049 row 18)'
        pending(send('poll-after-passphrase-method', f'/mcp/oauth/authorize/poll?flow_id={flow}', method='GET',
                     semantic='no-passphrase-or-tty-approval'))
        error_response(approval_post(send, 'approval-wrong-manifest', flow=flow, semantic='tampered-flow-consumed'),
                       'oauth_flow_changed', code=409)
        assert not record_path.exists(), 'a digest that is not these bytes consumes the flow'
        error_response(send('poll-after-wrong-manifest', f'/mcp/oauth/authorize/poll?flow_id={flow}', method='GET',
                            semantic='single-use-consumed-flow'), 'invalid_request')

        # /token refuses every code it did not issue and every lineage it never granted (rows 8, 11.5-6).
        for name, form in [('token-unknown-code', dict(grant_type='authorization_code', code='a' * 32, code_verifier=VERIFIER, redirect_uri=REDIRECT)),
                           ('token-unknown-code-no-redirect', dict(grant_type='authorization_code', code='a' * 32, code_verifier=VERIFIER)),
                           ('token-refresh-unknown', dict(grant_type='refresh_token', refresh_token='b' * 64)),
                           ('token-missing-grant-type', dict(code='a' * 32, code_verifier=VERIFIER)),
                           ('token-refresh-missing', dict(grant_type='refresh_token'))]:
            response = send(name, '/mcp/oauth/token', form=form, semantic='token-endpoint-refuses-ungranted')
            if name == 'token-refresh-unknown':
                error_response(response, 'invalid_grant', 'invalid or expired refresh token')
            elif name == 'token-missing-grant-type':
                error_response(response, 'unsupported_grant_type')
            elif name == 'token-refresh-missing':
                error_response(response, 'invalid_request', 'refresh_token is required')
            else:
                error_response(response, 'invalid_grant')
        assert (root / 'mcp-tokens.json').read_bytes() == tokens_before, 'the refusal path minted a token'

        # Deny authenticates the bytes, redirects once and consumes the flow (row 12).
        denial = authorize('authorize-denial', primary, semantic='bound-browser-consent')
        denial_flow = consent(denial, implementation, primary, REDIRECT)['flow_id']
        flows.append(denial_flow)
        deny_redirect(send('confirm-deny', '/mcp/oauth/authorize/confirm', form=dict(flow_id=denial_flow, decision='deny'),
                           semantic='server-side-consent-denial'), REDIRECT, STATE)
        assert not (root / '.oauth-pending' / f'{denial_flow}.json').exists()
        error_response(send('poll-after-deny', f'/mcp/oauth/authorize/poll?flow_id={denial_flow}', method='GET',
                            semantic='single-use-consumed-flow'), 'invalid_request')
        error_response(send('confirm-after-deny', '/mcp/oauth/authorize/confirm', form=dict(flow_id=denial_flow, decision='deny'),
                            semantic='single-use-consumed-flow'), 'invalid_request')
        assert (root / 'mcp-tokens.json').read_bytes() == tokens_before, 'denial minted tokens'

        # The file, not process memory, is the flow's authority (row 3): the
        # record bytes and the registered client are unchanged across a restart.
        restart = authorize('authorize-before-restart', primary, semantic='pending-flow-persisted')
        restart_flow = consent(restart, implementation, primary, REDIRECT)['flow_id']
        flows.append(restart_flow)
        restart_path = root / '.oauth-pending' / f'{restart_flow}.json'
        restart_bytes = restart_path.read_bytes()
        result['state_before_restart'] = vault_snapshot(root)
        server.close()
        assert vault_snapshot(root) == result['state_before_restart'], 'a stopped server rewrites its own vault'
        server = Server(binary, home, port, result['processes'], known)
        assert restart_path.read_bytes() == restart_bytes, 'the pending flow did not survive the restart byte-exactly'
        # Re-verifying that record's MAC needs one K_gate across both processes
        # (`SYMVAULT_TEST_GATE_KEY`, ADR 0049 row 16) and is asserted by
        # `s19_oauth_approval::the_flow_survives_a_restart_and_needs_the_handoff_before_any_code`.
        # What this process can assert is the persisted half: the new server
        # serves the same registry and seals a fresh flow for the same client.
        restart_poll = send('persisted-client-after-restart', '/mcp/oauth/authorize?' + urlencode(dict(
            response_type='code', client_id=primary, redirect_uri=REDIRECT, code_challenge=CHALLENGE,
            code_challenge_method='S256', state=STATE)), method='GET', semantic='persisted-client-usable')
        new_flow = consent(restart_poll, implementation, primary, REDIRECT)['flow_id']
        flows.append(new_flow)
        result['persisted'] = dict(flow_id=restart_flow, record_sha256=hashlib.sha256(restart_bytes).hexdigest(),
                                   survived_restart=True, client_id=primary)
        assert (root / 'mcp-tokens.json').read_bytes() == tokens_before, 'the consent surface minted a token'
        assert len(set(flows)) == len(flows) and all(HEX64.fullmatch(value) for value in flows), 'real flow entropy'
        assert len(set(clients)) == 2
        result.update(codes=[], token_sha256=[], final_snapshot=vault_snapshot(root))
    finally:
        server.close()


def observe_ttl(implementation, binary, home, port, seeded_tokens, result):
    """The 2-second-TTL profile keeps the same consent refusals.

    Its token TTLs are reachable only through an approved handoff (ADR 0049 rows
    5-8), so this profile observes that a configured short TTL grants nothing on
    its own: the identical denial path runs against it.
    """
    known = list(seeded_tokens.values())
    root, rows = home / 'vault', result['ttl_rows']
    tokens_before = (root / 'mcp-tokens.json').read_bytes()
    send = observer(home, port, rows, known)
    server = Server(binary, home, port, result['processes'], known)
    try:
        response = send('ttl-register', '/oauth/register', body=json.dumps(dict(redirect_uris=[REDIRECT])).encode(),
                        semantic='fresh-persisted-client')
        assert status(response) == 201
        headers(response, content_type='application/json')
        client = json.loads(response['body_utf8'])['client_id']
        assert HEX32.fullmatch(client)
        query = dict(response_type='code', client_id=client, redirect_uri=REDIRECT, state=STATE,
                     code_challenge=CHALLENGE, code_challenge_method='S256')
        flow = consent(send('ttl-authorize', '/mcp/oauth/authorize?' + urlencode(query), method='GET',
                            semantic='bound-browser-consent'), implementation, client, REDIRECT)['flow_id']
        pending(send('ttl-poll-pending', f'/mcp/oauth/authorize/poll?flow_id={flow}', method='GET',
                     semantic='pending-flow-poll'))
        error_response(send('ttl-confirm-approve-refused', '/mcp/oauth/authorize/confirm',
                            form=dict(flow_id=flow, decision='approve'), semantic='browser-cannot-approve'),
                       'access_denied', CANNOT_APPROVE, 403)
        pending(send('ttl-poll-after-approve', f'/mcp/oauth/authorize/poll?flow_id={flow}', method='GET',
                     semantic='unapproved-flow-yields-no-code'))
        error_response(approval_post(send, 'ttl-approval-passphrase', flow=flow, method='passphrase_tty',
                                     semantic='no-passphrase-or-tty-approval'), 'approval_unavailable', code=403)
        pending(send('ttl-poll-after-passphrase', f'/mcp/oauth/authorize/poll?flow_id={flow}', method='GET',
                     semantic='no-passphrase-or-tty-approval'))
        error_response(send('ttl-token-without-code', '/mcp/oauth/token',
                            form=dict(grant_type='authorization_code', code='a' * 32, code_verifier=VERIFIER,
                                      redirect_uri=REDIRECT), semantic='unapproved-flow-yields-no-code'), 'invalid_grant')
        error_response(send('ttl-token-refresh-unknown', '/mcp/oauth/token',
                            form=dict(grant_type='refresh_token', refresh_token='b' * 64),
                            semantic='token-endpoint-refuses-ungranted'), 'invalid_grant',
                       'invalid or expired refresh token')
        deny_redirect(send('ttl-confirm-deny', '/mcp/oauth/authorize/confirm', form=dict(flow_id=flow, decision='deny'),
                           semantic='server-side-consent-denial'), REDIRECT, STATE)
        error_response(send('ttl-poll-after-denial', f'/mcp/oauth/authorize/poll?flow_id={flow}', method='GET',
                            semantic='single-use-consumed-flow'), 'invalid_request')
        assert (root / 'mcp-tokens.json').read_bytes() == tokens_before, 'the TTL profile minted a token without a grant'
        result['ttl_final_snapshot'] = vault_snapshot(root)
    finally:
        server.close()


def main():
    parser = argparse.ArgumentParser()
    add_replay_arguments(parser)
    parser.add_argument('--allow-dirty-for-development', action='store_true')
    args = parser.parse_args()
    document = load_go_observations(CONTRACT, {})
    recorded = document['data']
    clean = not checked(['git', 'status', '--porcelain=v1']).strip()
    assert clean or args.allow_dirty_for_development
    rust = args.rust.resolve()
    paths = sorted(p for p in checked(['git', 'ls-files', '--cached', '--others', '--exclude-standard']).decode().splitlines()
                   if p.startswith(('crates/', 'third_party/', 'testdata/', 'scripts/rust-port/'))
                   or p in {'Cargo.toml', 'Cargo.lock', '.gitattributes', '.github/workflows/rust-http-oauth.yml'})
    recorded_cases = {row['case'] for row in recorded['go']['rows'] + recorded['go']['ttl_rows']}
    assert recorded_cases == set(SUPERSEDED), ('the frozen recording changed: every retired case must be declared',
                                               sorted(recorded_cases ^ set(SUPERSEDED)))
    result: dict = dict(passed=False, candidate_commit=checked(['git', 'rev-parse', 'HEAD']).decode().strip(), candidate_worktree_clean=clean,
                  candidate_source_files=paths, candidate_source_digest=inventory(paths, ROOT), oracle_commit=ORACLE,
                  native_os=platform.system(), architecture=platform.machine(), rust_binary_sha256=hashlib.sha256(rust.read_bytes()).hexdigest(),
                  driver_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                  go=recorded['go'],
                  rust=dict(rows=[], ttl_rows=[], processes=[], client_snapshots=[], token_snapshots=[], ttl_token_snapshots=[]),
                  differences=[], semantic_controls=[], declared_divergences=[dict(case=case, superseded_by=reason) for case, reason in SUPERSEDED.items()],
                  go_observations=provenance(document), port=recorded['port'], fixture_snapshot=recorded['fixture_snapshot'],
                  ttl_fixture_snapshot=recorded['ttl_fixture_snapshot'], **recorded['info'])
    port = result['port']
    try:
        with tempfile.TemporaryDirectory(prefix='symvault-http-oauth-') as raw:
            base = Path(raw)
            seed_home = base / 'seed'
            tokens = replay_seed(recorded, 'main', seed_home)
            assert vault_snapshot(seed_home / 'vault') == result['fixture_snapshot'], 'recorded seed vault bytes changed'
            home = base / 'rust'
            home.mkdir()
            shutil.copytree(seed_home / 'vault', home / 'vault')
            observe('rust', rust, home, port, tokens, result['rust'])
            ttl_seed = base / 'ttl-seed'
            ttl_tokens = replay_seed(recorded, 'ttl', ttl_seed)
            assert vault_snapshot(ttl_seed / 'vault') == result['ttl_fixture_snapshot'], 'recorded ttl seed vault bytes changed'
            home = base / 'rust-ttl'
            home.mkdir()
            shutil.copytree(ttl_seed / 'vault', home / 'vault')
            observe_ttl('rust', rust, home, port, ttl_tokens, result['rust'])
            for implementation in ['go', 'rust']:
                assert len(result[implementation]['rows']) == 35 and len(result[implementation]['ttl_rows']) == 11
                assert len(result[implementation]['processes']) == 3 and all(p['output_capture_complete'] for p in result[implementation]['processes'])
            for row in result['rust']['rows'] + result['rust']['ttl_rows']:
                assert row['semantic_control'] in V1_DECISIONS, (row['case'], row['semantic_control'])
                result['semantic_controls'].append(dict(case=row['case'], decision=row['semantic_control']))
            assert len(result['semantic_controls']) == 46
            assert {control['decision'] for control in result['semantic_controls']} == V1_DECISIONS
            assert len({row['case'] for row in result['rust']['rows'] + result['rust']['ttl_rows']}) == 46
            assert len(result['rust']['client_snapshots'][-1]['clients']) == 2, 'real client entropy'
            assert inventory(paths, ROOT) == result['candidate_source_digest']
            assert checked(['git', 'rev-parse', 'HEAD']).decode().strip() == result['candidate_commit']
            assert hashlib.sha256(rust.read_bytes()).hexdigest() == result['rust_binary_sha256']
            result['candidate_worktree_clean_at_end'] = not checked(['git', 'status', '--porcelain=v1']).strip()
            assert result['candidate_worktree_clean_at_end'] or args.allow_dirty_for_development
            result['passed'] = True
    except BaseException as error:
        result['passed'] = False
        result.setdefault('primary_failure', {'type': type(error).__name__, 'message': str(error)[-2000:]})
        raise
    finally:
        args.receipt.write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    print(f"PASS: {len(result['rust']['rows']) + len(result['rust']['ttl_rows'])} actual v1 OAuth consent/approval-refusal cases "
          f"and three owned process lifetimes on {platform.system()} (pre-v1 rows replayed from {result['go_observations']['path']})")


if __name__ == '__main__':
    main()
