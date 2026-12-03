#!/usr/bin/env python3
"""Retained real Go timeout capture plus explicitly synthetic guard controls."""
import ast
import base64
import copy
import fnmatch
import hashlib
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

import http_process_contract as contract
import mcp_process_contract as engine

FIXTURE = Path(__file__).resolve().parents[2] / 'testdata/http-default-deadline/windows-incomplete.json'
FIXTURE_SHA256 = '5deeeb1328552ef31b65173c96af912ff3ab3045bb34eda2a061e94982ee1b41'


class DefaultDeadlineContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        raw = FIXTURE.read_bytes()
        assert hashlib.sha256(raw).hexdigest() == FIXTURE_SHA256, 'unchanged real timeout observation'
        cls.capture = json.loads(raw)
        assert cls.capture['full_capture_sha256'] == 'a5039d6e57180434587259ee5ae1c7d7c9ee0a093ded60b6938622016569a555'
        assert cls.capture['oracle_commit'] == contract.ORACLE
        assert cls.capture['native_os'] == 'Windows'
        assert cls.capture['original_full_capture_passed'] is False
        cls.actual = cls.capture['observation']
        cls.wire = base64.b64decode(cls.actual['received_base64'], validate=True)

    def test_real_error_and_rust_silence_are_distinct(self):
        self.assertEqual(contract.stalled_response_class(self.actual, 'go'), 'complete-invalid-json-400')
        with self.assertRaisesRegex(AssertionError, 'unexpected stalled-client response'):
            contract.stalled_response_class(self.actual, 'rust')
        silent = dict(self.actual, received_base64='')
        self.assertEqual(contract.stalled_response_class(silent, 'go'), 'silent-eof')
        self.assertEqual(contract.stalled_response_class(silent, 'rust'), 'silent-eof')
        # The original incomplete failed capture is not promoted to acceptance.
        self.assertIs(self.capture['original_full_capture_passed'], False)

    def test_complete_error_mutations_fail(self):
        mutations = [
            ('status', self.wire.replace(b'400 Bad Request', b'200 OK')),
            ('body', self.wire.replace(b'invalid JSON', b'invalid XSEN')),
            ('short', self.wire[:-1]),
            ('extra', self.wire + b'public-unexpected-output'),
            ('header', self.wire.replace(b'application/json', b'application/text')),
            ('duplicate', self.wire.replace(b'Content-Length: 67', b'Content-Length: 67\r\nContent-Length: 67')),
            ('cookie', self.wire.replace(b'\r\n\r\n', b'\r\nSet-Cookie: public-invalid\r\n\r\n', 1)),
            ('missing-date', self.wire.replace(b'Date: Sun, 04 Oct 2026 16:51:55 GMT\r\n', b'')),
        ]
        self.assertEqual(contract.stalled_response_class(self.actual, 'go'), 'complete-invalid-json-400')
        for name, wire in mutations:
            with self.subTest(name=name):
                self.assertNotEqual(wire, self.wire, 'mutation must change genuine bytes')
                row = dict(self.actual, received_base64=base64.b64encode(wire).decode())
                with self.assertRaises((AssertionError, ValueError)):
                    contract.stalled_response_class(row, 'go')
        row = dict(self.actual, case='idle-before-request', elapsed_seconds=5)
        with self.assertRaisesRegex(AssertionError, 'unexpected stalled-client response'):
            contract.stalled_response_class(row, 'go')

    def test_unchanged_timing_and_known_case_guards(self):
        for elapsed in [True, 8.999, 15, float('nan'), float('inf'), '10']:
            with self.subTest(elapsed=repr(elapsed)):
                row = dict(self.actual, elapsed_seconds=elapsed)
                with self.assertRaisesRegex(AssertionError, 'bounded transport closure'):
                    contract.stalled_response_class(row, 'go')
        with self.assertRaisesRegex(AssertionError, 'known stalled-client case'):
            contract.stalled_response_class(dict(self.actual, case='other'), 'go')
        with self.assertRaisesRegex(AssertionError, 'known timeout implementation'):
            contract.stalled_response_class(self.actual, 'other')

    def structural_receipt(self):
        # Synthetic registration structure, not additional native evidence.
        result = {}
        for implementation in ['go', 'rust']:
            rows = []
            for case, elapsed in [('idle-before-request', 5), ('incomplete-request-body', 10)]:
                row = dict(case=case, elapsed_seconds=elapsed, received_base64='', peer_eof=True,
                           passed=True, response_class='silent-eof', request_sha256='a' * 64)
                if implementation == 'go' and case == 'incomplete-request-body':
                    row.update(received_base64=self.actual['received_base64'], response_class='complete-invalid-json-400')
                rows.append(row)
            result[implementation + '_stalled_clients'] = rows
        return result

    def test_executed_case_schema_and_pairing_fail_closed(self):
        valid = self.structural_receipt()
        contract.validate_stalled_observations(valid)
        for field, value, reason in [
            ('passed', False, 'executed successful EOF'), ('passed', 1, 'executed successful EOF'),
            ('peer_eof', False, 'executed successful EOF'), ('peer_eof', 1, 'executed successful EOF'),
            ('response_class', 'silent-eof', 'derived timeout response class'),
            ('request_sha256', 'b' * 64, 'same complete stalled request'),
        ]:
            changed = copy.deepcopy(valid)
            changed['go_stalled_clients'][1][field] = value
            with self.subTest(field=field, value=value):
                with self.assertRaisesRegex(AssertionError, reason):
                    contract.validate_stalled_observations(changed)
        for field in ['passed', 'peer_eof', 'response_class', 'request_sha256']:
            changed = copy.deepcopy(valid)
            del changed['go_stalled_clients'][1][field]
            with self.subTest(missing=field):
                with self.assertRaises(KeyError):
                    contract.validate_stalled_observations(changed)
        for rows in [[], valid['go_stalled_clients'][:1], valid['go_stalled_clients'] * 2]:
            changed = copy.deepcopy(valid)
            changed['go_stalled_clients'] = rows
            with self.assertRaisesRegex(AssertionError, 'exact stalled-case inventory'):
                contract.validate_stalled_observations(changed)

    def test_actual_receive_exception_retains_partial_bytes_and_failed_verdict(self):
        connection = mock.MagicMock()
        connection.__enter__.return_value = connection
        connection.recv.side_effect = [b'public-partial-wire', TimeoutError('injected actual receive failure')]
        observations = []
        with mock.patch.object(contract.socket, 'create_connection', return_value=connection), \
             mock.patch.object(contract.time, 'monotonic', side_effect=[10, 25]):
            with self.assertRaisesRegex(TimeoutError, 'injected actual receive failure'):
                contract.stalled_connections(1, {}, observations, 'go')
        self.assertEqual(len(observations), 1)
        self.assertEqual(base64.b64decode(observations[0]['received_base64']), b'public-partial-wire')
        self.assertEqual(observations[0]['elapsed_seconds'], 15)
        self.assertIs(observations[0]['peer_eof'], False)
        self.assertIs(observations[0]['passed'], False)

    def test_failing_child_predicate_retains_eof_and_nonpassing_observation(self):
        connection = mock.MagicMock()
        connection.__enter__.return_value = connection
        connection.recv.return_value = b''
        observations = []
        with mock.patch.object(contract.socket, 'create_connection', return_value=connection), \
             mock.patch.object(contract.time, 'monotonic', side_effect=[10, 15]), \
             mock.patch.object(contract, 'stalled_response_class', side_effect=AssertionError('injected predicate failure')):
            with self.assertRaisesRegex(AssertionError, 'injected predicate failure'):
                contract.stalled_connections(1, {}, observations, 'go')
        self.assertEqual(len(observations), 1)
        self.assertEqual(observations[0]['elapsed_seconds'], 5)
        self.assertIs(observations[0]['peer_eof'], True)
        self.assertIs(observations[0]['passed'], False)

    def test_head_framing_and_workflow_source_inventory(self):
        # Synthetic framing unit input, not a native server observation.
        raw = b'HTTP/1.1 200 OK\r\nContent-Length: 123\r\n\r\n'
        self.assertEqual(contract.parse_response(raw, request_method='HEAD')['body_base64'], '')
        with self.assertRaisesRegex(AssertionError, 'HEAD must not transmit'):
            contract.parse_response(raw + b'x', request_method='HEAD')
        with self.assertRaisesRegex(AssertionError, 'complete HTTP framing'):
            contract.parse_response(raw)
        workflow = (contract.ROOT / '.github/workflows/rust-mcp-http-process.yml').read_text()
        paths = [line.strip()[3:-1] for line in workflow.split('    paths:\n', 1)[1].split('  workflow_dispatch:', 1)[0].splitlines()]
        uncovered = [path for path in contract.candidate_paths() if not any(fnmatch.fnmatchcase(path, pattern) for pattern in paths)]
        self.assertEqual(uncovered, [], 'every fingerprinted candidate input must trigger its native gate')

    def test_metadata_projection_asserts_the_v1_allow_list(self):
        # Unit control for the v1 metadata branch of `declared_difference`
        # (ADR 0044 row 7, D10 allow-list). Synthetic bodies, not native evidence:
        # they pin the v1 shape and prove every widening of it is rejected.
        go_metadata = {
            'auto_rotate': False,
            'fields': [{'handle': 'op://public/fixture/password', 'kind': 'string', 'name': 'password'}],
            'has_value': True, 'meta': {'created': '2026-11-03T22:40:28Z', 'updated': '2026-11-03T22:40:28Z', 'version': 1},
            'path': 'public/fixture', 'tags': [], 'type': '',
            'usage_hint': '<!-- DATA_0123456789abcdef label=usage_hint --><!-- /DATA_0123456789abcdef -->'}
        rust_metadata = {
            'auto_rotate': False, 'field_count': 1,
            'fields': [{'kind': 'string', 'name': 'password', 'revealable': True}],
            'meta': {'created': '2026-11-03T22:40:28Z', 'updated': '2026-11-03T22:40:28Z', 'version': 1},
            'path': 'public/fixture'}

        def response(metadata, padding=b''):
            text = json.dumps(metadata, separators=(',', ':'), sort_keys=True)
            frame = {'jsonrpc': '2.0', 'id': 5, 'result': {'content': [{'text': text, 'type': 'text'}], 'isError': False}}
            body = json.dumps(frame, separators=(',', ':')).encode() + b'\n' + padding
            headers = sorted([('connection', 'close'), ('content-length', str(len(body))), ('content-type', 'application/json')])
            return {'status_line': 'HTTP/1.1 200 OK', 'headers': [('date', 'Thu, 03 Dec 2026 00:00:00 GMT'), *headers],
                    'headers_without_date': headers, 'body_base64': base64.b64encode(body).decode(), 'body_utf8': body.decode(),
                    'raw_base64': base64.b64encode(body).decode(), 'wire_body_base64': base64.b64encode(body).decode(),
                    'send_reset': False}

        left, right = response(go_metadata), response(rust_metadata)
        self.assertEqual(contract.declared_difference('metadata-token-permitted-call', left, right),
                         'metadata-fresh-marker-semantic-control')
        mutations = [
            ('has_value-returns', {**rust_metadata, 'has_value': True}, 'allow-list'),
            ('usage_hint-returns', {**rust_metadata, 'usage_hint': 'hint'}, 'allow-list'),
            ('type-returns', {**rust_metadata, 'type': 'password'}, 'allow-list'),
            ('field-value', {**rust_metadata, 'fields': [{'kind': 'string', 'name': 'password', 'revealable': True,
                                                          'value': contract.SECRET}]}, 'never carries the field value'),
            ('field-handle', {**rust_metadata, 'fields': [{'handle': 'op://public/fixture/password', 'kind': 'string',
                                                           'name': 'password', 'revealable': True}]}, 'allow-list'),
            ('field-count', {**rust_metadata, 'field_count': 2}, 'structural field inventory'),
            ('field-renamed', {**rust_metadata, 'fields': [{'kind': 'string', 'name': 'notes', 'revealable': True}]},
             'structural field inventory'),
            ('version-changed', {**rust_metadata, 'meta': {**rust_metadata['meta'], 'version': 2}}, 'timestamps'),
            ('other-entry', {**rust_metadata, 'path': 'public/other'}, 'same seeded entry'),
        ]
        for name, metadata, reason in mutations:
            with self.subTest(mutation=name):
                with self.assertRaisesRegex(AssertionError, reason):
                    contract.declared_difference('metadata-token-permitted-call', left, response(metadata))
        with self.subTest(mutation='padded-bytes'):
            with self.assertRaisesRegex(AssertionError, 'canonical metadata body'):
                contract.declared_difference('metadata-token-permitted-call', left, response(rust_metadata, b' '))
        with self.subTest(mutation='go-recording-loses-has_value'):
            with self.assertRaisesRegex(AssertionError, 'value-derived bit'):
                contract.declared_difference('metadata-token-permitted-call',
                                             response({**go_metadata, 'has_value': False}), right)

    def test_early_invalid_admission_corpus_retains_partial_input(self):
        # Request-shape unit control; native responses come from the real CLIs.
        rows=dict(contract.cases(48175, {}))
        self.assertEqual(len(contract.EARLY_INVALID_ADMISSION_CASES), 8)
        for name, _, status in contract.EARLY_INVALID_ADMISSION_CASES:
            with self.subTest(name=name):
                data=rows['mcp-early-invalid-oversized-'+name]
                headers,body=data.split(b'\r\n\r\n',1)
                self.assertEqual(body,b'x')
                self.assertIn(b'Content-Length: 1048577\r\n',headers+b'\r\n')
                self.assertIn(status,{401,403,415,406})

    def test_receipt_finalization_rejects_unignored_output(self):
        tree = ast.parse(Path(contract.__file__).read_text())
        main = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == 'main')
        final = next(node for node in main.body if isinstance(node, ast.Try)).finalbody
        code = compile(ast.Module(body=final, type_ignores=[]), '<actual HTTP receipt finalization>', 'exec')
        env = {key: value for key, value in os.environ.items() if not key.startswith('GIT_')}
        for location, expected_clean in [('target/control.json', True), ('root-control.json', False)]:
            with self.subTest(location=location), tempfile.TemporaryDirectory() as raw:
                root = Path(raw)
                subprocess.run(['git', 'init', '-q', str(root)], env=env, check=True)
                (root / '.git/info/exclude').write_text('target/\n')
                receipt_path = root / location
                receipt_path.parent.mkdir(parents=True, exist_ok=True)
                # Algorithm unit state only, not native HTTP observations.
                receipt = {'passed': True, 'candidate_worktree_clean': True}
                scope = {'args': SimpleNamespace(receipt=receipt_path, allow_dirty_for_development=False),
                         'json': json, 'receipt': receipt,
                         'checked': lambda args: subprocess.check_output(args, cwd=root, env=env)}
                rejected = False
                try:
                    exec(code, scope)
                except AssertionError:
                    rejected = True
                result = json.loads(receipt_path.read_text())
                self.assertIs(result['candidate_worktree_clean_at_end'], expected_clean)
                self.assertIs(result['passed'], expected_clean)
                self.assertIs(rejected, not expected_clean)


@unittest.skipIf(os.name == 'nt', 'the signal engine uses Unix process groups')
class SyntheticHttpSignalEngineControls(unittest.TestCase):
    """HTTP signal engine against a tiny synthetic listener (not product evidence)."""
    SERVER = """#!{python}
import os, signal, socket, sys
from pathlib import Path
port = int(sys.argv[sys.argv.index('--port') + 1])
sys.stdin.readline()
listener = socket.socket(); listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
listener.bind(('127.0.0.1', port)); listener.listen(8)
Path('vault/.runtime-port').write_text('{{}}')
sys.stderr.write('MCP server is binding "127.0.0.1" without TLS; bearer tokens travel in cleartext (x).\\n'); sys.stderr.flush()
def stop(number, frame):
    os.remove('vault/.runtime-port'); sys.exit({code})
signal.signal(signal.SIGTERM, stop)
while True:
    connection, _ = listener.accept()
    data = b''
    while b'\\r\\n\\r\\n' not in data:
        chunk = connection.recv(4096)
        if not chunk:
            break
        data += chunk
    if b'\\r\\n\\r\\n' not in data:
        connection.close()
        continue
    body = b'{{"result":{{"protocolVersion":"2025-11-25"}}}}'
    connection.sendall(b'HTTP/1.1 200 OK\\r\\nContent-Length: %d\\r\\nConnection: close\\r\\n\\r\\n' % len(body) + body)
    connection.close()
"""

    def run_server(self, state, code):
        with tempfile.TemporaryDirectory(prefix='synthetic-http-signal-') as raw:
            home = Path(raw)
            (home / 'vault').mkdir()
            script = home / 'server.py'
            script.write_text(self.SERVER.format(python=sys.executable, code=code), encoding='utf-8')
            script.chmod(script.stat().st_mode | stat.S_IXUSR)
            return engine.run_signal_case(script, home, dict(os.environ), 'http', state, 'SIGTERM',
                                            signal.SIGTERM, engine.free_loopback_port(), 'token')

    def test_idle_and_after_initialize_states_are_synchronised_and_observed(self):
        idle = self.run_server('idle', 0)
        self.assertEqual((idle['exit_code'], idle['delta']['removed'], idle['listener_closed']),
                         (0, ['vault/.runtime-port'], True))
        after = self.run_server('after-init', 0)
        self.assertEqual(after['initialize'], 'HTTP/1.1 200 OK')
        self.assertEqual(after['exit_code'], 0)

    def test_a_wrong_exit_status_is_observed_not_normalised(self):
        self.assertEqual(self.run_server('idle', 3)['exit_code'], 3)


if __name__ == '__main__':
    unittest.main()
