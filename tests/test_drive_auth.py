"""Desktop OAuth contract with fake Google/browser and real ephemeral loopback.

All tokens/codes/client identifiers are conspicuous test credentials. No Google
request, browser, account, grant, protected store or owner state is involved.
"""
from contextlib import redirect_stderr, redirect_stdout
import hashlib
import http.client
import io
import socket
import threading
import time
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlencode, urlsplit
from base64 import urlsafe_b64encode

from integrations.chatgpt.memento_events import drive_auth as auth


CLIENT = 'test-memento-desktop.apps.googleusercontent.com'
OWNER = 'test-owner-session-binding'
ACCESS = 'FAKE_ACCESS_TOKEN_ONLY'
REFRESH = 'FAKE_REFRESH_TOKEN_ONLY'
CODE = 'FAKE_AUTHORIZATION_CODE_ONLY'
SCOPE = auth.DRIVE_FILE_SCOPE


def tokens(**overrides):
    return {'access_token': ACCESS, 'refresh_token': REFRESH, 'scope': SCOPE,
            'token_type': 'Bearer', 'expires_in': 3600, **overrides}


class FakeHTTP:
    def __init__(self):
        self.calls = []
        self.reply = tokens()
        self.failure = None
        self.entered = None
        self.release = None

    def post_form(self, endpoint, fields):
        self.calls.append((endpoint, dict(fields)))
        if self.entered:
            self.entered.set()
            if not self.release.wait(3):
                raise TimeoutError('FAKE wait timed out')
        if self.failure:
            raise self.failure
        return dict(self.reply)


class DriveAuthTests(unittest.TestCase):
    def setUp(self):
        self.http, self.opened = FakeHTTP(), []
        self.clock = [100.0]
        self.manager = auth.DriveAuth(CLIENT, self.http, clock=lambda: self.clock[0],
                                      open_browser=self.opened.append)
        self.addCleanup(self.manager.close)

    def begin(self):
        self.start = self.manager.begin(OWNER)
        self.params = parse_qs(urlsplit(self.opened[-1]).query)
        self.redirect = self.params['redirect_uri'][0]
        return self.start

    def target(self, **overrides):
        values = {'state': self.params['state'][0], 'code': CODE,
                  'scope': SCOPE, 'picked_file_ids': 'test-file_1,test-file_2'}
        values.update(overrides)
        values = {key: value for key, value in values.items() if value is not None}
        return '/oauth2/callback?' + urlencode(values)

    def callback(self, target=None, *, method='GET', headers=None):
        parsed = urlsplit(self.redirect)
        connection = http.client.HTTPConnection('127.0.0.1', parsed.port, timeout=4)
        try:
            connection.request(method, self.target() if target is None else target, headers=headers or {})
            response = connection.getresponse()
            return response.status, dict(response.getheaders()), response.read()
        finally:
            connection.close()

    def result(self):
        return self.manager.take_result(self.start['attempt_id'], OWNER)

    def phase(self):
        return self.manager.status(self.start['attempt_id'], OWNER)['state']

    def error(self, code, function, *args, **kwargs):
        with self.assertRaises(auth.DriveAuthError) as caught:
            function(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)
        self.assertEqual(str(caught.exception), code)

    def test_picker_pkce_loopback_and_one_use_result(self):
        self.begin()
        self.assertEqual(urlsplit(self.opened[0])._replace(query='').geturl(), auth.AUTHORIZATION_ENDPOINT)
        self.assertEqual(urlsplit(self.redirect).hostname, '127.0.0.1')
        self.assertNotEqual(urlsplit(self.redirect).port, 8768)
        for key, value in {'scope': SCOPE, 'response_type': 'code', 'access_type': 'offline',
                           'prompt': 'consent', 'trigger_onepick': 'true', 'allow_multiple': 'true',
                           'include_granted_scopes': 'false', 'code_challenge_method': 'S256'}.items():
            self.assertEqual(self.params[key], [value])
        self.assertNotIn('client_secret', self.params)
        self.assertNotIn('code_verifier', self.params)
        self.assertIsNone(self.result())
        status, headers, body = self.callback()
        self.assertEqual(status, 200)
        self.assertEqual(headers['Cache-Control'], 'no-store')
        self.assertEqual(headers['Referrer-Policy'], 'no-referrer')
        self.assertNotIn(b'http', body)
        endpoint, fields = self.http.calls[0]
        self.assertEqual(endpoint, 'token')
        self.assertNotIn('client_secret', fields)
        self.assertEqual(fields['redirect_uri'], self.redirect)
        self.assertEqual(fields['code'], CODE)
        challenge = urlsafe_b64encode(hashlib.sha256(fields['code_verifier'].encode()).digest()).rstrip(b'=').decode()
        self.assertEqual(self.params['code_challenge'], [challenge])
        self.assertTrue(43 <= len(fields['code_verifier']) <= 128)
        result = self.result()
        self.assertEqual((result.access_token, result.refresh_token, result.file_ids),
                         (ACCESS, REFRESH, ('test-file_1', 'test-file_2')))
        self.assertNotIn(ACCESS, repr(result))
        self.assertNotIn(REFRESH, repr(result))
        self.assertNotIn('test-file_1', repr(result))
        self.assertEqual(self.phase(), 'TAKEN')
        self.error('DRIVE_AUTH_RESULT_ALREADY_TAKEN', self.result)
        self.assertEqual(self.manager._callback(self.manager._attempt, self.target()), 409)
        self.assertEqual(len(self.http.calls), 1)

    def test_wrong_owner_session_state_host_method_and_path_cannot_claim(self):
        self.begin()
        self.error('DRIVE_AUTH_ATTEMPT_UNAVAILABLE', self.manager.take_result, self.start['attempt_id'], 'changed-owner')
        self.error('DRIVE_AUTH_ATTEMPT_UNAVAILABLE', self.manager.status, self.start['attempt_id'], '\u00e9')
        self.assertEqual(self.callback(self.target(state='wrong'))[0], 400)
        self.assertEqual(self.callback(headers={'Host': 'evil.example'})[0], 400)
        self.assertEqual(self.callback(method='POST')[0], 400)
        self.assertEqual(self.callback('/other?' + urlencode({'state': self.params['state'][0]}))[0], 400)
        self.assertEqual(self.phase(), 'WAITING')
        self.assertEqual(self.http.calls, [])
        self.assertEqual(self.callback()[0], 200)

    def test_duplicate_query_and_malformed_state_do_not_claim(self):
        self.begin()
        for target in (self.target() + '&state=duplicate', self.target(state='\u00e9'),
                       '/oauth2/callback?state=%ZZ', 'http://evil.example' + self.target()):
            with self.subTest(target=target):
                self.assertEqual(self.callback(target)[0], 400)
                self.assertEqual(self.phase(), 'WAITING')
        self.assertEqual(self.http.calls, [])

    def test_denial_spends_attempt_without_exchange(self):
        self.begin()
        self.assertEqual(self.callback(self.target(code=None, error='access_denied'))[0], 200)
        self.assertEqual(self.phase(), 'DENIED')
        self.error('DRIVE_AUTH_DENIED', self.result)
        self.assertEqual(self.http.calls, [])
        self.assertEqual(self.manager._callback(self.manager._attempt, self.target()), 409)

    def test_cancel_and_expiry_drop_unadopted_grant_without_remote_claim(self):
        self.begin()
        self.assertEqual(self.callback()[0], 200)
        value = self.manager.cancel(self.start['attempt_id'], OWNER)
        self.assertEqual(value, {'state': 'CANCELLED', 'provider_grant': 'NOT_REVOKED'})
        self.error('DRIVE_AUTH_CANCELLED', self.result)
        self.begin()
        self.clock[0] += auth.AUTH_TTL_SECONDS
        self.assertEqual(self.phase(), 'EXPIRED')
        self.error('DRIVE_AUTH_EXPIRED', self.result)
        self.assertEqual(len(self.http.calls), 1)

    def test_expiry_closes_callback_port_and_reports_original_budget(self):
        self.begin()
        attempt = self.manager._attempt
        port = urlsplit(self.redirect).port
        self.assertEqual(self.manager.status(self.start['attempt_id'], OWNER), {
            'state': 'WAITING', 'error': None, 'callback_port': port,
            'expires_in': auth.AUTH_TTL_SECONDS})
        self.clock[0] += 25
        self.assertEqual(self.manager.status(self.start['attempt_id'], OWNER)['expires_in'],
                         auth.AUTH_TTL_SECONDS - 25)
        self.clock[0] += auth.AUTH_TTL_SECONDS - 25
        self.assertEqual(self.manager.status(self.start['attempt_id'], OWNER), {
            'state': 'EXPIRED', 'error': 'DRIVE_AUTH_EXPIRED', 'callback_port': port, 'expires_in': 0})
        attempt.thread.join(2)
        self.assertFalse(attempt.thread.is_alive())
        self.assertEqual(attempt.server.fileno(), -1)
        # Windows can time out a loopback SYN after the listener closes rather
        # than immediately return WSAECONNREFUSED. Neither can accept a callback.
        with self.assertRaises((ConnectionRefusedError, TimeoutError)):
            socket.create_connection(('127.0.0.1', port), timeout=1)
        self.error('DRIVE_AUTH_EXPIRED', self.result)
        self.assertEqual(self.http.calls, [])

    def test_ready_result_survives_closed_listener_or_unread_callback_response(self):
        for unread in (False, True):
            with self.subTest(unread_response=unread):
                self.begin()
                attempt = self.manager._attempt
                port = urlsplit(self.redirect).port
                output, errors = io.StringIO(), io.StringIO()
                with redirect_stdout(output), redirect_stderr(errors):
                    if unread:
                        with socket.create_connection(('127.0.0.1', port), timeout=1) as client:
                            client.sendall(('GET ' + self.target() + ' HTTP/1.1\r\nHost: '
                                            + f'127.0.0.1:{port}\r\nConnection: close\r\n\r\n').encode())
                        # The browser may lose the HTTP reply after the one-use
                        # exchange. A closed socket is not a failed OAuth result.
                    else:
                        self.assertEqual(self.callback()[0], 200)
                    attempt.thread.join(2)
                self.assertFalse(attempt.thread.is_alive())
                self.assertEqual(output.getvalue() + errors.getvalue(), '')
                self.assertEqual(self.manager.status(self.start['attempt_id'], OWNER), {
                    'state': 'READY', 'error': None, 'callback_port': port,
                    'expires_in': auth.AUTH_TTL_SECONDS})
                self.assertEqual(attempt.server.fileno(), -1)
                with self.assertRaises((ConnectionRefusedError, TimeoutError)):
                    socket.create_connection(('127.0.0.1', port), timeout=1)
                self.assertEqual(self.result().access_token, ACCESS)
                self.error('DRIVE_AUTH_RESULT_ALREADY_TAKEN', self.result)
                self.assertEqual(self.manager.status(self.start['attempt_id'], OWNER)['expires_in'], 0)
        self.assertEqual(len(self.http.calls), 2)

    def test_canceled_old_callback_cannot_spend_new_listener_attempt(self):
        self.begin()
        old, old_target = self.manager._attempt, self.target()
        old_port = urlsplit(self.redirect).port
        self.manager.cancel(self.start['attempt_id'], OWNER)
        old.thread.join(2)
        self.assertFalse(old.thread.is_alive())
        self.assertEqual(self.manager.status(self.start['attempt_id'], OWNER), {
            'state': 'CANCELLED', 'error': 'DRIVE_AUTH_CANCELLED',
            'callback_port': old_port, 'expires_in': 0})
        self.begin()
        self.assertEqual(self.callback(old_target)[0], 400)
        self.assertEqual(self.manager._callback(old, old_target), 409)
        self.assertEqual(self.phase(), 'WAITING')
        self.assertEqual(self.http.calls, [])
        self.assertEqual(self.callback()[0], 200)
        self.assertEqual(self.result().access_token, ACCESS)
        self.assertEqual(len(self.http.calls), 1)

    def test_unexpected_listener_failure_reports_finite_terminal_state_without_traceback(self):
        output, errors = io.StringIO(), io.StringIO()
        with redirect_stdout(output), redirect_stderr(errors), patch.object(
                auth._QuietServer, 'handle_request', side_effect=OSError('FAKE_PRIVATE_LISTENER_EXCEPTION')):
            self.begin()
            attempt = self.manager._attempt
            attempt.thread.join(2)
        self.assertFalse(attempt.thread.is_alive())
        port = urlsplit(self.redirect).port
        self.assertEqual(self.manager.status(self.start['attempt_id'], OWNER), {
            'state': 'FAILED', 'error': 'DRIVE_AUTH_LISTENER_UNAVAILABLE',
            'callback_port': port, 'expires_in': 0})
        self.assertEqual(output.getvalue() + errors.getvalue(), '')
        self.error('DRIVE_AUTH_LISTENER_UNAVAILABLE', self.result)
        self.assertEqual(attempt.server.fileno(), -1)
        with self.assertRaises((ConnectionRefusedError, TimeoutError)):
            socket.create_connection(('127.0.0.1', port), timeout=1)
        self.assertEqual(self.http.calls, [])
        self.assertEqual(len(self.opened), 1)

    def test_cancel_during_exchange_blocks_late_result_and_duplicate(self):
        self.begin()
        self.http.entered, self.http.release = threading.Event(), threading.Event()
        result = []
        thread = threading.Thread(target=lambda: result.append(self.callback()[0]))
        thread.start()
        self.assertTrue(self.http.entered.wait(2))
        self.assertEqual(self.phase(), 'CLAIMED')
        self.assertEqual(self.manager._callback(self.manager._attempt, self.target()), 409)
        self.manager.cancel(self.start['attempt_id'], OWNER)
        self.http.release.set()
        thread.join(4)
        self.assertFalse(thread.is_alive())
        self.assertEqual(result, [409])
        self.error('DRIVE_AUTH_CANCELLED', self.result)
        self.assertEqual(len(self.http.calls), 1)

    def test_invalid_file_selection_and_scope_spend_matching_attempt(self):
        cases = ({'picked_file_ids': ''}, {'picked_file_ids': 'one,one'},
                 {'picked_file_ids': '../unsafe'}, {'picked_file_ids': 'a/b'},
                 {'picked_file_ids': ','.join('file' + str(i) for i in range(17))},
                 {'scope': SCOPE + ' openid'}, {'scope': None}, {'code': None})
        for values in cases:
            with self.subTest(values=values):
                self.begin()
                self.assertEqual(self.callback(self.target(**values))[0], 400)
                self.assertEqual(self.phase(), 'FAILED')
                self.assertEqual(self.http.calls, [])

    def test_initial_token_requires_exact_scope_refresh_token_and_bearer(self):
        for changes in ({'scope': None}, {'scope': SCOPE + ' openid'}, {'refresh_token': ''},
                        {'token_type': 'Other'}, {'access_token': 'bad\nheader'},
                        {'expires_in': True}, {'refresh_token_expires_in': 0}):
            with self.subTest(changes=changes):
                self.begin()
                self.http.reply = tokens(**changes)
                self.assertEqual(self.callback()[0], 400)
                self.assertEqual(self.phase(), 'FAILED')
                expected = 'DRIVE_AUTH_SCOPE_REJECTED' if 'scope' in changes else 'DRIVE_AUTH_TOKEN_INVALID'
                self.error(expected, self.result)

    def test_provider_rejections_have_only_finite_diagnostics_and_stay_spent(self):
        cases = [('invalid_client', 'DRIVE_AUTH_CLIENT_REJECTED'),
                 ('unauthorized_client', 'DRIVE_AUTH_CLIENT_REJECTED'),
                 ('invalid_grant', 'DRIVE_AUTH_GRANT_REJECTED'),
                 ('invalid_request', 'DRIVE_AUTH_REQUEST_REJECTED'),
                 ('unsupported_grant_type', 'DRIVE_AUTH_REQUEST_REJECTED'),
                 ('invalid_scope', 'DRIVE_AUTH_REQUEST_REJECTED'),
                 ('invalid_token', 'DRIVE_AUTH_REQUEST_REJECTED'),
                 ('access_denied', 'DRIVE_AUTH_ACCESS_REJECTED'),
                 ('unknown-' + ACCESS, 'DRIVE_AUTH_TOKEN_REJECTED'),
                 ({'private': REFRESH}, 'DRIVE_AUTH_TOKEN_REJECTED'),
                 ([CODE], 'DRIVE_AUTH_TOKEN_REJECTED')]
        output, errors = io.StringIO(), io.StringIO()
        with redirect_stdout(output), redirect_stderr(errors):
            for provider_error, expected in cases:
                with self.subTest(expected=expected):
                    self.begin()
                    attempt, target, before = self.manager._attempt, self.target(), len(self.http.calls)
                    self.http.reply = {'error': provider_error, 'error_description': ACCESS + REFRESH + CODE,
                                       'access_token': ACCESS, 'refresh_token': REFRESH,
                                       'unknown_extra': {'private': CODE}}
                    status, _, body = self.callback()
                    self.assertEqual(status, 400)
                    self.error(expected, self.result)
                    diagnostic = self.manager.status(self.start['attempt_id'], OWNER)
                    self.assertEqual(diagnostic, {'state': 'FAILED', 'error': expected,
                        'callback_port': urlsplit(self.redirect).port, 'expires_in': 0})
                    for private in (ACCESS, REFRESH, CODE, 'error_description', 'unknown_extra'):
                        self.assertNotIn(private, repr(diagnostic))
                        self.assertNotIn(private.encode(), body)
                    self.assertEqual(self.manager._callback(attempt, target), 409)
                    self.assertEqual(len(self.http.calls), before + 1)
                    self.assertIsNone(attempt.result)
                    attempt.thread.join(2)
        self.assertEqual(output.getvalue() + errors.getvalue(), '')

    def test_missing_offline_token_is_distinct_from_empty_or_invalid_token(self):
        for absent, value, expected in ((True, None, 'DRIVE_AUTH_OFFLINE_ACCESS_MISSING'),
                                        (False, '', 'DRIVE_AUTH_TOKEN_INVALID'),
                                        (False, None, 'DRIVE_AUTH_TOKEN_INVALID')):
            with self.subTest(absent=absent, expected=expected):
                self.begin()
                self.http.reply = tokens(refresh_token=value)
                if absent:
                    del self.http.reply['refresh_token']
                before, target = len(self.http.calls), self.target()
                self.assertEqual(self.callback()[0], 400)
                self.error(expected, self.result)
                self.assertEqual(self.phase(), 'FAILED')
                self.assertEqual(self.manager._callback(self.manager._attempt, target), 409)
                self.assertEqual(len(self.http.calls), before + 1)
                self.assertIsNone(self.manager._attempt.result)

    def test_code_exchange_joins_real_form_transport_with_fake_google_wire(self):
        # The authorization callback uses its real local HTTP listener. Only
        # Google's numeric socket/TLS/DNS and replies are simulated inside the
        # maintained transport, after the loopback request has been accepted.
        import test_drive_transport as transport_fixture
        fixture = transport_fixture.DriveTransportTests('test_oauth_form_fixed_endpoints_credentials_body_only_no_proxy')
        responses = [(tokens(error_description='IGNORED_PRIVATE_EXTRA'), '200 OK', None),
                     ({'error': 'invalid_client', 'error_description': ACCESS + REFRESH,
                       'unknown_extra': CODE}, '400 Bad Request', 'DRIVE_AUTH_CLIENT_REJECTED')]
        for reply, response_status, expected in responses:
            with self.subTest(expected=expected):
                self.begin()
                class WireBoundary:
                    def post_form(boundary, endpoint, fields):
                        return fixture.invoke([transport_fixture.wire(reply, status=response_status)],
                                              lambda https: https.post_form(endpoint, fields))
                self.manager._http = WireBoundary()
                output, errors = io.StringIO(), io.StringIO()
                with redirect_stdout(output), redirect_stderr(errors):
                    code, _, body = self.callback()
                    if expected:
                        self.assertEqual(code, 400)
                        self.error(expected, self.result)
                        self.assertIsNone(self.manager._attempt.result)
                    else:
                        self.assertEqual(code, 200)
                        self.assertEqual(self.result().refresh_token, REFRESH)
                self.assertEqual(output.getvalue() + errors.getvalue(), '')
                request = fixture.secured[0].sent[0]
                head, raw = request.split(b'\r\n\r\n', 1)
                self.assertTrue(head.startswith(b'POST /token HTTP/1.1\r\nHost: oauth2.googleapis.com\r\n'))
                fields = parse_qs(raw.decode('ascii'), strict_parsing=True)
                self.assertEqual(set(fields), {'client_id', 'code', 'code_verifier', 'redirect_uri', 'grant_type'})
                self.assertEqual(fields['client_id'], [CLIENT])
                self.assertEqual(fields['code'], [CODE])
                self.assertEqual(fields['redirect_uri'], [self.redirect])
                self.assertEqual(fields['grant_type'], ['authorization_code'])
                challenge = urlsafe_b64encode(hashlib.sha256(fields['code_verifier'][0].encode()).digest()).rstrip(b'=').decode()
                self.assertEqual(self.params['code_challenge'], [challenge])
                self.assertNotIn(ACCESS.encode(), body)
                self.assertNotIn(REFRESH.encode(), body)
                self.assertEqual(len(fixture.secured), 1)

    def test_lost_exchange_reply_unknown_restart_never_replays(self):
        self.begin()
        self.http.failure = TimeoutError('FAKE private credential ' + ACCESS)
        self.assertEqual(self.callback()[0], 400)
        self.assertEqual(self.phase(), 'UNKNOWN')
        self.error('DRIVE_AUTH_EXCHANGE_UNKNOWN', self.result)
        self.assertEqual(self.manager._callback(self.manager._attempt, self.target()), 409)
        restarted = auth.DriveAuth(CLIENT, self.http, open_browser=self.opened.append)
        self.addCleanup(restarted.close)
        self.error('DRIVE_AUTH_ATTEMPT_UNAVAILABLE', restarted.take_result, self.start['attempt_id'], OWNER)
        self.assertEqual(len(self.http.calls), 1)

    def test_noninteractive_refresh_accepts_unchanged_scope_or_omission_only(self):
        self.http.reply.pop('scope')
        self.http.reply.pop('refresh_token')
        result = auth.refresh_access(self.http, CLIENT, REFRESH)
        self.assertEqual((result.access_token, result.refresh_token), (ACCESS, REFRESH))
        self.assertEqual(self.http.calls, [('token', {'client_id': CLIENT,
            'grant_type': 'refresh_token', 'refresh_token': REFRESH})])
        self.assertEqual(self.opened, [])
        self.http.reply = tokens(scope=SCOPE + ' openid')
        self.error('DRIVE_AUTH_REFRESH_UNAVAILABLE', auth.refresh_access, self.http, CLIENT, REFRESH)
        self.http.reply = {'error': 'invalid_grant'}
        self.error('DRIVE_AUTH_REFRESH_UNAVAILABLE', auth.refresh_access, self.http, CLIENT, REFRESH)
        self.http.failure = TimeoutError('fake credential ' + REFRESH)
        self.error('DRIVE_AUTH_REFRESH_UNAVAILABLE', auth.refresh_access, self.http, CLIENT, REFRESH)
        self.assertEqual(self.opened, [])

    def test_optional_client_secret_only_in_memory_form_and_no_diagnostics(self):
        self.manager.close()
        self.manager = auth.DriveAuth(CLIENT, self.http, client_secret='FAKE_CLIENT_VALUE',
                                     open_browser=self.opened.append)
        output, errors = io.StringIO(), io.StringIO()
        with redirect_stdout(output), redirect_stderr(errors):
            self.begin()
            self.assertNotIn('FAKE_CLIENT_VALUE', self.opened[-1])
            self.assertEqual(self.callback()[0], 200)
            self.assertEqual(self.http.calls[0][1]['client_secret'], 'FAKE_CLIENT_VALUE')
            self.result()
        self.assertEqual(output.getvalue() + errors.getvalue(), '')

    def test_browser_failure_and_missing_configuration_fail_closed(self):
        self.error('DRIVE_AUTH_CONFIGURATION_REQUIRED', auth.DriveAuth, 'not-a-client', self.http)
        manager = auth.DriveAuth(CLIENT, self.http, open_browser=lambda _: False)
        self.addCleanup(manager.close)
        self.error('DRIVE_AUTH_UNAVAILABLE', manager.begin, OWNER)
        self.assertEqual(manager._attempt.phase, 'FAILED')
        self.assertEqual(self.http.calls, [])

    def test_provider_revoke_explicit_one_attempt_and_lost_reply_unknown(self):
        self.http.reply = {}
        self.assertIsNone(auth.revoke_token(self.http, REFRESH))
        self.assertEqual(self.http.calls, [('revoke', {'token': REFRESH})])
        self.http.failure = TimeoutError('fake secret ' + REFRESH)
        self.error('DRIVE_AUTH_REVOKE_UNKNOWN', auth.revoke_token, self.http, REFRESH)
        self.assertEqual(len(self.http.calls), 2)

    def test_absolute_inbound_deadline_bounds_slow_headers_without_claim(self):
        self.begin()
        client = socket.create_connection(('127.0.0.1', urlsplit(self.redirect).port), timeout=2)
        try:
            with patch.object(auth, 'INBOUND_SECONDS', 0.2):
                client.sendall(('GET ' + self.target() + ' HTTP/1.1\r\nHost: ').encode())
                # Individual writes occur more often than the per-read timeout;
                # only the absolute timer can stop this incomplete header.
                started, closed = time.monotonic(), False
                while time.monotonic() - started < 1:
                    time.sleep(0.04)
                    try:
                        client.sendall(b'x')
                        client.settimeout(0.01)
                        if client.recv(1) == b'':
                            closed = True
                            break
                    except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                        closed = True
                        break
                    except socket.timeout:
                        pass
                self.assertTrue(closed)
                self.assertLess(time.monotonic() - started, 1)
            self.assertEqual(self.phase(), 'WAITING')
            self.assertEqual(self.http.calls, [])
            self.assertEqual(self.callback()[0], 200)
        finally:
            client.close()


if __name__ == '__main__':
    unittest.main()
