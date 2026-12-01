"""Real bounded HTTP/JSON/SSE parsing with simulated Google DNS/socket/TLS.

No Google account, token, callback, owner document or network is used. Fake TLS
proves hostname/pin plumbing, not a real certificate handshake or live schema.
"""
from contextlib import ExitStack, redirect_stderr, redirect_stdout
import base64
from io import StringIO
import json
import os
import socket
import ssl
import time
import unittest
from unittest.mock import patch

from integrations.chatgpt.memento_events import drive_transport as drive
from test_source_https import FakeRaw, FakeTLS


FILE = 'selected-file-fixture-01'
TOKEN = 'FAKE_ACCESS_TOKEN_FOR_OFFLINE_TEST_ONLY'
TEXT = b'Check the current context against this exact source.'


def metadata(*, mime='text/plain', size=None, **changes):
    value = {'id': FILE, 'title': 'Selected context', 'mimeType': mime,
             'fileSize': str(len(TEXT) if size is None else size),
             'etag': 'fixture-version-1', 'modifiedTime': '2026-11-26T00:00:00Z'}
    value.update(changes)
    return value


def downloaded(raw=TEXT, *, mime='text/plain', **changes):
    value = {'id': FILE, 'title': 'Selected context', 'mimeType': mime,
             'content': base64.b64encode(raw).decode('ascii')}
    value.update(changes)
    return value


def rpc(value, request_id=1, *, rendered=False):
    result = {'resultType': 'complete', 'content': [], 'structuredContent': value}
    if rendered:
        result['content'] = [{'type': 'text', 'text': json.dumps(value)}]
    return {'jsonrpc': '2.0', 'id': request_id, 'result': result}


def wire(body=b'', *, status='200 OK', media='application/json', headers=None):
    if not isinstance(body, bytes):
        body = json.dumps(body).encode('utf-8')
    headers = [('Content-Type', media), ('Content-Length', str(len(body)))] if headers is None else headers
    return (f'HTTP/1.1 {status}\r\n' + ''.join(k + ': ' + v + '\r\n' for k, v in headers)
            + '\r\n').encode('ascii') + body


class DriveTransportTests(unittest.TestCase):
    def invoke(self, wires, action=None, *, addresses=('8.8.8.8',), peer='8.8.8.8', resolver_action=None, clock=None):
        self.raws, self.secured, self.resolved, self.wraps = [], [], [], []
        queue = list(wires)
        test = self
        class Context:
            minimum_version = None
            def wrap_socket(self, raw, *, server_hostname):
                test.wraps.append((raw, server_hostname))
                secured = FakeTLS(queue.pop(0), peer)
                test.secured.append(secured)
                return secured
        self.context = Context()
        def socket_factory(*args, **kwargs):
            raw = FakeRaw()
            self.raws.append(raw)
            return raw
        def resolver(host, *, timeout):
            self.resolved.append((host, timeout))
            if resolver_action:
                resolver_action()
            return addresses
        with ExitStack() as stack:
            stack.enter_context(patch.object(drive.socket, 'socket', side_effect=socket_factory))
            stack.enter_context(patch.object(drive.socket, 'getaddrinfo', side_effect=AssertionError('NO_SECOND_DNS')))
            stack.enter_context(patch.object(drive.ssl, 'create_default_context', return_value=self.context))
            if clock is not None:
                stack.enter_context(patch.object(drive.time, 'monotonic', side_effect=lambda: clock[0]))
            https = drive.GoogleHTTPS(resolver=resolver)
            return (action or (lambda h: drive.DriveMCP(h).download(FILE, TOKEN)))(https)

    def denied(self, code, wires, action=None, **kwargs):
        with self.assertRaises(drive.DriveError) as caught:
            self.invoke(wires, action, **kwargs)
        self.assertEqual(caught.exception.code, code)
        self.assertEqual(str(caught.exception), code)
        self.assertNotIn(TOKEN, str(caught.exception))
        return caught.exception

    def test_real_consumer_joins_metadata_and_exact_file_bytes_readonly(self):
        result = self.invoke([wire(rpc(metadata(), rendered=True)), wire(rpc(downloaded(), 2, rendered=True))])
        self.assertEqual(result, {'id': FILE, 'title': 'Selected context', 'media_type': 'text/plain',
            'raw': TEXT, 'source_mime_type': 'text/plain', 'metadata_etag_before': 'fixture-version-1',
            'metadata_modified_time_before': '2026-11-26T00:00:00Z'})
        self.assertEqual([host for host, _ in self.resolved], ['drivemcp.googleapis.com'] * 2)
        self.assertEqual([host for _, host in self.wraps], ['drivemcp.googleapis.com'] * 2)
        self.assertTrue(all(raw.connected == [('8.8.8.8', 443)] and raw.closed for raw in self.raws))
        calls = []
        for secured in self.secured:
            self.assertTrue(secured.closed)
            request = secured.sent[0]
            head, body = request.split(b'\r\n\r\n', 1)
            self.assertTrue(head.startswith(b'POST /mcp/v1 HTTP/1.1\r\nHost: drivemcp.googleapis.com\r\n'))
            self.assertIn(b'Authorization: Bearer ' + TOKEN.encode(), head)
            self.assertNotIn(TOKEN.encode(), body)
            self.assertIn(b'MCP-Protocol-Version: 2026-07-28', head)
            self.assertIn(b'Mcp-Method: tools/call', head)
            self.assertNotIn(b'Cookie:', head)
            self.assertNotIn(b'Proxy-', head)
            value = json.loads(body)
            self.assertEqual(value['method'], 'tools/call')
            self.assertEqual(value['params']['_meta']['io.modelcontextprotocol/protocolVersion'], '2026-07-28')
            self.assertEqual(value['params']['_meta']['io.modelcontextprotocol/clientCapabilities'], {})
            calls.append(value['params'])
        self.assertEqual(calls[0]['name'], 'get_file_metadata')
        self.assertEqual(calls[0]['arguments'], {'fileId': FILE, 'excludeContentSnippets': True,
            'includeRichMetadata': False, 'includeExternalityState': False})
        self.assertEqual(calls[1]['name'], 'download_file_content')
        self.assertEqual(calls[1]['arguments'], {'fileId': FILE})

    def test_google_doc_requests_explicit_text_export_without_native_size_comparison(self):
        result = self.invoke([wire(rpc(metadata(mime=drive._DOC, size=999999999))), wire(rpc(downloaded(), 2))])
        self.assertEqual(result['media_type'], 'text/plain')
        self.assertEqual(result['source_mime_type'], drive._DOC)
        payload = json.loads(self.secured[1].sent[0].split(b'\r\n\r\n', 1)[1])
        self.assertEqual(payload['params']['arguments'], {'fileId': FILE, 'exportMimeType': 'text/plain'})

    def test_pdf_and_text_have_separate_raw_bounds_without_truncation(self):
        raw = b'%PDF-fixture' + b'x' * drive.MAX_TEXT_RAW
        result = self.invoke([wire(rpc(metadata(mime='application/pdf', size=len(raw)))), wire(rpc(downloaded(raw, mime='application/pdf'), 2))])
        self.assertEqual(result['raw'], raw)
        self.denied('DRIVE_TOO_LARGE', [wire(rpc(metadata(size=drive.MAX_TEXT_RAW + 1)))])
        self.assertEqual(len(self.secured), 1)
        self.denied('DRIVE_TOO_LARGE', [wire(rpc(metadata(mime='application/pdf', size=drive.MAX_PDF_RAW + 1)))])

    def test_metadata_wrong_identity_unsupported_shortcut_trashed_and_invalid_size_stop_download(self):
        cases = [('DRIVE_FILE_CHANGED', {'id': 'another-file'}),
                 ('DRIVE_FORMAT_UNSUPPORTED', {'mimeType': 'application/vnd.google-apps.shortcut'}),
                 ('DRIVE_PERMISSION_DENIED', {'trashed': True}),
                 ('DRIVE_PERMISSION_DENIED', {'shortcutDetails': {'targetId': 'elsewhere'}}),
                 ('DRIVE_CONTENT_INVALID', {'fileSize': '-1'}),
                 ('DRIVE_CONTENT_INVALID', {'fileSize': 123}),
                 ('DRIVE_CONTENT_INVALID', {'title': '\ud800'}),
                 ('DRIVE_FORMAT_UNSUPPORTED', {'mimeType': []})]
        for code, changes in cases:
            with self.subTest(changes=changes):
                self.denied(code, [wire(rpc(metadata(**changes)))])
                self.assertEqual(len(self.secured), 1)

    def test_download_id_type_title_size_and_base64_must_match_no_partial_unknown_fields(self):
        cases = [('DRIVE_FILE_CHANGED', {'id': 'other'}),
                 ('DRIVE_FILE_CHANGED', {'mimeType': 'text/html'}),
                 ('DRIVE_FILE_CHANGED', {'title': 'Changed during read'}),
                 ('DRIVE_CONTENT_INVALID', {'content': 'not!base64'}),
                 ('DRIVE_CONTENT_INVALID', {'content': 'Zh=='}),
                 ('DRIVE_FILE_CHANGED', {'content': base64.b64encode(b'short').decode()}),
                 ('DRIVE_CONTENT_INVALID', {'truncated': True}),
                 ('DRIVE_TOO_LARGE', {'content': 'A' * (((drive.MAX_TEXT_RAW + 2) // 3) * 4 + 1)})]
        for code, changes in cases:
            with self.subTest(changes=list(changes)):
                self.denied(code, [wire(rpc(metadata())), wire(rpc(downloaded(**changes), 2))])
                self.assertEqual(len(self.secured), 2)

    def test_denied_scope_or_token_reference_does_not_connect_or_select_replacement(self):
        for file_id, token, code in [('https://other/FILE', TOKEN, 'DRIVE_REFERENCE_INVALID'),
                                     (FILE, 'bad\r\nInjected: token', 'AUTH_REQUIRED'),
                                     (FILE, '', 'AUTH_REQUIRED')]:
            with self.subTest(code=code):
                self.denied(code, [], lambda h: drive.DriveMCP(h).download(file_id, token))
                self.assertEqual(self.raws, [])
        for method in ('search_files', 'create_file', 'copy_file', 'read_file_content', 'initialize', []):
            with self.subTest(method=method):
                self.denied('DRIVE_CONTENT_INVALID', [], lambda h: h.post_mcp(method, {'fileId': FILE}, TOKEN))
                self.assertEqual(self.raws, [])

    def test_json_or_sse_response_with_ignored_bounded_progress(self):
        progress = {'jsonrpc': '2.0', 'method': 'notifications/progress', 'params': {'progress': 1}}
        body = ('\ufeff: keepalive\n\ndata: ' + json.dumps(progress) + '\n\n'
                + 'event: message\nid: ignored-no-resume\ndata: ' + json.dumps(rpc(metadata())) + '\n\n').encode()
        result = self.invoke([wire(body, media='text/event-stream')], lambda h: drive.DriveMCP(h).metadata(FILE, TOKEN))
        self.assertEqual(result['id'], FILE)
        self.assertNotIn(b'Last-Event-ID', self.secured[0].sent[0])

    def test_sse_unknown_requests_missing_final_or_truncation_fail_closed(self):
        cases = [b'data: {"jsonrpc":"2.0","id":7,"method":"sampling/createMessage"}\n\n',
                 b': keepalive\n\n', b'data: {"unfinished":true}',
                 b'data: ' + json.dumps(rpc(metadata())).encode() + b'\n\n']
        for i, body in enumerate(cases):
            headers = [('Content-Type', 'text/event-stream'), ('Content-Length', str(len(body) + (1 if i == 3 else 0)))]
            with self.subTest(case=i):
                self.denied('DRIVE_CONTENT_INVALID', [wire(body, headers=headers)], lambda h: drive.DriveMCP(h).metadata(FILE, TOKEN))

    def test_provider_approval_or_missing_capability_stops_without_retry_or_autoconsent(self):
        input_required = {'jsonrpc': '2.0', 'id': 1, 'result': {'resultType': 'input_required',
            'requestState': 'OPAQUE_NOT_FOR_LOGS', 'inputRequests': {'approval_choice': {'method': 'elicitation/create'}}}}
        missing = {'jsonrpc': '2.0', 'id': 1, 'error': {'code': -32021,
            'message': 'PRIVATE_PROVIDER_MESSAGE', 'data': {'requiredCapabilities': {'elicitation': {'form': {}}}}}}
        for payload, status in ((input_required, '200 OK'), (missing, '400 Bad Request')):
            with self.subTest(status=status):
                self.denied('DRIVE_APPROVAL_REQUIRED', [wire(payload, status=status)], lambda h: drive.DriveMCP(h).metadata(FILE, TOKEN))
                self.assertEqual(len(self.secured), 1)

    def test_structured_provider_auth_quota_and_policy_errors_are_finite_without_messages(self):
        for status, code in (('UNAUTHENTICATED', 'AUTH_REQUIRED'),
                             ('RESOURCE_EXHAUSTED', 'DRIVE_QUOTA'),
                             ('PERMISSION_DENIED', 'DRIVE_PERMISSION_DENIED'),
                             ('UNKNOWN_PROVIDER_FAILURE', 'DRIVE_UNAVAILABLE')):
            value = rpc({})
            value['result'].update({'isError': True, '_meta': {'google.com/error': {
                'status': status, 'message': TOKEN}}})
            with self.subTest(status=status):
                self.denied(code, [wire(value)], lambda h: drive.DriveMCP(h).metadata(FILE, TOKEN))
                self.assertEqual(len(self.secured), 1)

    def test_protocol_wrong_id_duplicate_keys_depth_unknown_and_disagreeing_content_fail_closed(self):
        wrong = rpc(metadata(), request_id=7)
        legacy = rpc(metadata()); legacy['result'].pop('resultType')
        mismatch = rpc(metadata(), rendered=True); mismatch['result']['content'][0]['text'] = '{}'
        unknown = rpc(metadata()); unknown['result']['truncated'] = True
        for value in (wrong, legacy, mismatch, unknown, {'jsonrpc': '2.0', 'id': 1, 'result': []},
                      b'{"jsonrpc":"2.0","id":1,"id":1,"result":{}}', b'[' * 2000 + b'0' + b']' * 2000):
            with self.subTest(kind=type(value).__name__):
                self.denied('DRIVE_CONTENT_INVALID', [wire(value)], lambda h: drive.DriveMCP(h).metadata(FILE, TOKEN))

    def test_http_authorization_quota_redirect_server_failures_never_retry(self):
        for status, code in [('401 Unauthorized', 'AUTH_REQUIRED'), ('403 Forbidden', 'DRIVE_PERMISSION_DENIED'),
                             ('429 Too Many Requests', 'DRIVE_QUOTA'), ('302 Found', 'DRIVE_UNAVAILABLE'),
                             ('500 Error', 'DRIVE_UNAVAILABLE')]:
            with self.subTest(status=status):
                output, errors = StringIO(), StringIO()
                with redirect_stdout(output), redirect_stderr(errors):
                    self.denied(code, [wire({'PRIVATE_PROVIDER_MESSAGE': TOKEN}, status=status)], lambda h: drive.DriveMCP(h).metadata(FILE, TOKEN))
                self.assertEqual(output.getvalue(), '')
                self.assertEqual(errors.getvalue(), '')
                self.assertEqual(len(self.secured), 1)

    def test_http_framing_duplicates_encoding_and_incomplete_body_are_rejected(self):
        body = json.dumps(rpc(metadata())).encode()
        cases = [([('Content-Type', 'application/json'), ('Content-Length', str(len(body))), ('Content-Length', str(len(body)))], 'DRIVE_CONTENT_INVALID'),
                 ([('Content-Type', 'application/json'), ('Content-Length', str(len(body))), ('Transfer-Encoding', 'chunked')], 'DRIVE_CONTENT_INVALID'),
                 ([('Content-Type', 'application/json'), ('Content-Encoding', 'gzip')], 'DRIVE_CONTENT_INVALID'),
                 ([('Content-Type', 'text/html')], 'DRIVE_CONTENT_INVALID'),
                 ([('Content-Type', 'application/json'), ('Content-Length', str(len(body) + 1))], 'DRIVE_CONTENT_INVALID')]
        for headers, code in cases:
            with self.subTest(headers=headers):
                self.denied(code, [wire(body, headers=headers)], lambda h: drive.DriveMCP(h).metadata(FILE, TOKEN))

    def test_public_numeric_pin_and_private_mixed_dns_are_validated_before_connect(self):
        self.invoke([wire(rpc(metadata()))], lambda h: drive.DriveMCP(h).metadata(FILE, TOKEN),
                    addresses=('2606:4700:4700::1111',), peer='2606:4700:4700::1111')
        self.assertEqual(self.raws[0].connected, [('2606:4700:4700::1111', 443)])
        for addresses in ((), ('127.0.0.1',), ('8.8.8.8', '10.0.0.1'), ('8.8.8.8',) * 17):
            with self.subTest(addresses=addresses):
                self.denied('DRIVE_UNAVAILABLE', [], lambda h: drive.DriveMCP(h).metadata(FILE, TOKEN), addresses=addresses)
                self.assertEqual(self.raws, [])
        self.denied('DRIVE_UNAVAILABLE', [wire(rpc(metadata()))], lambda h: drive.DriveMCP(h).metadata(FILE, TOKEN), peer='1.1.1.1')
        self.assertEqual(self.secured[0].sent, [])

    def test_deadline_includes_dns_and_does_not_prompt_or_refresh(self):
        self.denied('DRIVE_TIMEOUT', [], lambda h: drive.DriveMCP(h).download(FILE, TOKEN, deadline=time.monotonic() - 1))
        self.assertEqual(self.resolved, [])
        clock = [100.0]
        self.denied('DRIVE_TIMEOUT', [], lambda h: drive.DriveMCP(h).metadata(FILE, TOKEN, deadline=101),
                    clock=clock, resolver_action=lambda: clock.__setitem__(0, 102))
        self.assertEqual(len(self.resolved), 1)
        self.assertEqual(self.raws, [])

    def test_oauth_form_fixed_endpoints_credentials_body_only_no_proxy(self):
        fields = {'client_id': 'FAKE_DESKTOP_CLIENT', 'grant_type': 'refresh_token', 'refresh_token': 'FAKE_REFRESH_TOKEN'}
        expected = {'access_token': TOKEN, 'expires_in': 3600, 'token_type': 'Bearer'}
        with patch.dict(os.environ, {'HTTPS_PROXY': 'https://private-proxy.invalid', 'HTTP_PROXY': 'https://private-proxy.invalid'}):
            result = self.invoke([wire(expected)], lambda h: h.post_form('token', fields))
        self.assertEqual(result, expected)
        request = self.secured[0].sent[0]
        head, body = request.split(b'\r\n\r\n', 1)
        self.assertTrue(head.startswith(b'POST /token HTTP/1.1\r\nHost: oauth2.googleapis.com\r\n'))
        self.assertIn(b'Content-Type: application/x-www-form-urlencoded', head)
        self.assertNotIn(b'FAKE_REFRESH_TOKEN', head)
        self.assertIn(b'refresh_token=FAKE_REFRESH_TOKEN', body)
        self.assertNotIn(b'Authorization:', head)
        self.assertEqual(self.resolved[0][0], 'oauth2.googleapis.com')
        self.assertEqual(self.wraps[0][1], 'oauth2.googleapis.com')

    def test_oauth_revoke_empty_and_error_sanitization_no_provider_message(self):
        result = self.invoke([wire(b'', headers=[])], lambda h: h.post_form('revoke', {'token': 'FAKE_REFRESH_TOKEN'}))
        self.assertEqual(result, {})
        self.assertTrue(self.secured[0].sent[0].startswith(b'POST /revoke '))
        result = self.invoke([wire({'error': 'invalid_grant', 'error_description': TOKEN}, status='400 Bad Request')],
                             lambda h: h.post_form('token', {'grant_type': 'refresh_token', 'refresh_token': 'FAKE_REFRESH_TOKEN'}))
        self.assertEqual(result, {'error': 'invalid_grant'})
        for endpoint, fields in [('https://attacker.invalid', {'token': TOKEN}), ('drive', {'token': TOKEN}),
                                 ('token', {'grant_type': 'password', 'password': 'not-supported'}),
                                 ('revoke', {'token': 'FAKE', 'redirect_uri': 'https://attacker.invalid'}), ([], {})]:
            with self.subTest(endpoint=endpoint):
                self.denied('DRIVE_CONTENT_INVALID', [], lambda h: h.post_form(endpoint, fields))
                self.assertEqual(self.raws, [])

    def test_real_default_tls_context_requires_certificates_and_hostname(self):
        https = drive.GoogleHTTPS(resolver=lambda *a, **k: ())
        self.assertEqual(https.context.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(https.context.check_hostname)
        self.assertEqual(https.context.minimum_version, ssl.TLSVersion.TLSv1_2)


if __name__ == '__main__':
    unittest.main()
