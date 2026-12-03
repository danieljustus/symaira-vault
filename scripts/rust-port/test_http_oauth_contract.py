#!/usr/bin/env python3
"""Unit controls for the v1 OAuth consent contract helpers.

Synthetic HTTP responses only (algorithm unit state, never native process
observations): the v1 page must pass, the pre-v1 passphrase page and an
approving page must be refused, and every case of the frozen pre-v1 recording
must stay declared as superseded.
"""
import base64
import json
import sys
import unittest

sys.dont_write_bytecode = True
from urllib.parse import urlsplit

from http_oauth_contract import (CANNOT_APPROVE, CHALLENGE, REDIRECT, STATE, SUPERSEDED,
                                 V1_DECISIONS, consent, error_response, pending)
from mcp_process_contract import load_go_observations

CLIENT = '6a05f93b80918eb3fe60965daa8db73c'
FLOW = 'c6751e7c689360e3a37312c9f1c4885c4a777ba5257bcc65c5e46319cd6dd5bf'


def response(body, status_line='HTTP/1.1 200 OK', content_type='text/html; charset=utf-8', cache=True):
    headers = [('connection', 'close'), ('content-length', str(len(body.encode()))), ('content-type', content_type)]
    if cache:
        headers.append(('cache-control', 'no-store'))
    return dict(status_line=status_line, headers=headers, headers_without_date=sorted(headers),
                body_utf8=body, body_base64=base64.b64encode(body.encode()).decode())


def v1_page(client=CLIENT, flow=FLOW, redirect=REDIRECT, extra_input='', buttons=None):
    buttons = buttons if buttons is not None else '<button type="submit" name="decision" value="deny">Deny</button>'
    host = redirect.split('://', 1)[1].split('/', 1)[0]
    return ('<!doctype html><html><head><meta charset="utf-8"><title>Symaira Vault consent</title></head><body><main>'
            '<h1>Authorize MCP client</h1>'
            f'<p>Client: {client}</p><p>Agent: oauth</p><p>Redirect: {host}</p><p>Flow: {flow}</p>'
            "<p>This client requests full access to this agent's tools.</p><p></p>"
            '<p>Approving needs the Symaira Vault approval prompt (Touch ID or your account password), which this '
            f'server cannot show. In a terminal on this Mac, run:</p><pre>symvault mcp oauth approve --flow {flow}</pre>'
            '<p>This page continues on its own once the request is approved.</p>'
            f'<form method="POST" action="/mcp/oauth/authorize/confirm">'
            f'<input type="hidden" name="flow_id" value="{flow}">{extra_input}{buttons}</form>'
            f"<script>(function(){{var u='/mcp/oauth/authorize/poll?flow_id={flow}';}})();</script>"
            '</main></body></html>')


PRE_V1_PAGE = ('<!doctype html><html><body><h1>Authorize MCP client</h1>'
               f'<p>Client: {CLIENT}</p><p>Redirect: {REDIRECT}</p>'
               '<form method="POST" action="/mcp/oauth/authorize/confirm">'
               f'<input type="hidden" name="client_id" value="{CLIENT}">'
               f'<input type="hidden" name="redirect_uri" value="{REDIRECT}">'
               f'<input type="hidden" name="state" value="{STATE}">'
               f'<input type="hidden" name="code_challenge" value="{CHALLENGE}">'
               '<input type="hidden" name="code_challenge_method" value="S256">'
               '<input type="password" name="passphrase" value="">'
               '<button type="submit" name="decision" value="approve">Approve</button></form></body></html>')


class ConsentPageTest(unittest.TestCase):
    def test_v1_page_is_accepted_and_its_flow_returned(self):
        self.assertEqual(consent(response(v1_page()), 'rust', CLIENT, REDIRECT), {'flow_id': FLOW})

    def test_pre_v1_passphrase_page_is_refused(self):
        with self.assertRaises(AssertionError):
            consent(response(PRE_V1_PAGE), 'rust', CLIENT, REDIRECT)

    def test_page_with_an_approve_control_is_refused(self):
        approve = '<button type="submit" name="decision" value="approve">Approve</button>'
        with self.assertRaises(AssertionError):
            consent(response(v1_page(buttons=approve)), 'rust', CLIENT, REDIRECT)

    def test_page_may_not_show_the_redirect_path(self):
        with self.assertRaises(AssertionError):
            consent(response(v1_page(redirect=REDIRECT).replace(f'Redirect: {urlsplit(REDIRECT).netloc}', f'Redirect: {REDIRECT}')),
                    'rust', CLIENT, REDIRECT)

    def test_page_without_no_store_is_refused(self):
        with self.assertRaises(AssertionError):
            consent(response(v1_page(), cache=False), 'rust', CLIENT, REDIRECT)


class ErrorShapeTest(unittest.TestCase):
    def test_exact_error_body_and_headers(self):
        body = '{"error":"access_denied","error_description":%s}\n' % json.dumps(CANNOT_APPROVE)
        error_response(response(body, 'HTTP/1.1 403 Forbidden', 'application/json', cache=False),
                       'access_denied', CANNOT_APPROVE, 403)

    def test_pending_response_is_no_store_202(self):
        pending(response('{"status":"pending"}\n', 'HTTP/1.1 202 Accepted', 'application/json'))


class FrozenRecordingTest(unittest.TestCase):
    def test_every_pre_v1_case_is_declared_superseded(self):
        recorded = load_go_observations('http-oauth', {})['data']
        cases = {row['case'] for row in recorded['go']['rows'] + recorded['go']['ttl_rows']}
        self.assertEqual(cases, set(SUPERSEDED))
        self.assertEqual(len(cases), 46)
        self.assertEqual(len(SUPERSEDED), 46)

    def test_decisions_are_documented_tokens(self):
        self.assertEqual(len(V1_DECISIONS), 16)
        self.assertTrue(all(token.islower() and '-' in token for token in V1_DECISIONS))


if __name__ == '__main__':
    unittest.main()
