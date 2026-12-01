"""One-use desktop Google Picker authorization; tokens remain in memory here.

Only the selected-file drive.file scope is requested. That provider scope also
allows writes: Memento's separate fixed read transport must expose no write
operation. This module neither saves a credential nor approves source reading.
Its caller must bind the local owner/session, verify selected IDs with the
returned grant, then use the separate protected-store contract.

The browser callback's picked_file_ids are not signed identity assertions.
State plus S256 PKCE binds the flow; Google's read endpoint independently checks
the returned token's file authority. No email/account identity scope is sought.

References: developers.google.com/identity/protocols/oauth2/native-app and
developers.google.com/workspace/drive/picker/guides/desktop-mobile-picker.
"""
from base64 import urlsafe_b64encode
from dataclasses import dataclass, field
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import os
import re
import secrets
import socket
import threading
import time
from urllib.parse import parse_qsl, urlencode, urlsplit


DRIVE_FILE_SCOPE = 'https://www.googleapis.com/auth/drive.file'
AUTHORIZATION_ENDPOINT = 'https://accounts.google.com/o/oauth2/v2/auth'
AUTH_TTL_SECONDS = 600
INBOUND_SECONDS = 2
MAX_FILES = 16
_FILE_ID = re.compile(r'[A-Za-z0-9_-]{1,256}')
_CLIENT_ID = re.compile(r'[A-Za-z0-9._-]{1,240}\.apps\.googleusercontent\.com')
_CODES = frozenset({
    'DRIVE_AUTH_CONFIGURATION_REQUIRED', 'DRIVE_AUTH_BUSY', 'DRIVE_AUTH_UNAVAILABLE',
    'DRIVE_AUTH_ATTEMPT_UNAVAILABLE', 'DRIVE_AUTH_EXPIRED', 'DRIVE_AUTH_CANCELLED',
    'DRIVE_AUTH_DENIED', 'DRIVE_AUTH_INVALID_CALLBACK', 'DRIVE_AUTH_SCOPE_REJECTED',
    'DRIVE_AUTH_TOKEN_REJECTED', 'DRIVE_AUTH_EXCHANGE_UNKNOWN',
    'DRIVE_AUTH_CLIENT_REJECTED', 'DRIVE_AUTH_GRANT_REJECTED',
    'DRIVE_AUTH_REQUEST_REJECTED', 'DRIVE_AUTH_ACCESS_REJECTED',
    'DRIVE_AUTH_OFFLINE_ACCESS_MISSING', 'DRIVE_AUTH_TOKEN_INVALID',
    'DRIVE_AUTH_REFRESH_UNAVAILABLE', 'DRIVE_AUTH_REVOKE_UNKNOWN',
    'DRIVE_AUTH_RESULT_ALREADY_TAKEN', 'DRIVE_AUTH_LISTENER_UNAVAILABLE',
})
_TOKEN_ERRORS = {
    'invalid_client': 'DRIVE_AUTH_CLIENT_REJECTED',
    'unauthorized_client': 'DRIVE_AUTH_CLIENT_REJECTED',
    'invalid_grant': 'DRIVE_AUTH_GRANT_REJECTED',
    'invalid_request': 'DRIVE_AUTH_REQUEST_REJECTED',
    'unsupported_grant_type': 'DRIVE_AUTH_REQUEST_REJECTED',
    'invalid_scope': 'DRIVE_AUTH_REQUEST_REJECTED',
    'invalid_token': 'DRIVE_AUTH_REQUEST_REJECTED',
    'access_denied': 'DRIVE_AUTH_ACCESS_REJECTED',
}


class DriveAuthError(ValueError):
    """Finite diagnostic, never includes an OAuth response or credential."""
    def __init__(self, code):
        self.code = code if isinstance(code, str) and code in _CODES else 'DRIVE_AUTH_UNAVAILABLE'
        super().__init__(self.code)


@dataclass(frozen=True)
class Grant:
    access_token: str = field(repr=False)
    refresh_token: str = field(repr=False)
    expires_in: int
    file_ids: tuple = field(repr=False)
    scope: str = DRIVE_FILE_SCOPE
    refresh_token_expires_in: int | None = None


def _secret(value):
    # HTTP bodies are bounded separately by the fixed Google transport.
    return (type(value) is str and 1 <= len(value) <= 8192
            and all(33 <= ord(c) < 127 for c in value))


def _client_fields(client_id, client_secret):
    if type(client_id) is not str or not _CLIENT_ID.fullmatch(client_id):
        raise DriveAuthError('DRIVE_AUTH_CONFIGURATION_REQUIRED')
    fields = {'client_id': client_id}
    if client_secret is not None:
        if not _secret(client_secret):
            raise DriveAuthError('DRIVE_AUTH_CONFIGURATION_REQUIRED')
        fields['client_secret'] = client_secret
    return fields


def _scope(value):
    # Reject broader cumulative grants as well as insufficient/missing scope.
    if type(value) is not str or value.split() != [DRIVE_FILE_SCOPE]:
        raise DriveAuthError('DRIVE_AUTH_SCOPE_REJECTED')


def _tokens(value, *, require_refresh, allow_missing_scope=False):
    if type(value) is not dict:
        raise DriveAuthError('DRIVE_AUTH_TOKEN_REJECTED')
    if 'error' in value:
        # Only fixed OAuth error enums may select a diagnostic. Never retain
        # provider descriptions, unknown values, token data or response fields.
        error = value['error']
        code = (_TOKEN_ERRORS.get(error, 'DRIVE_AUTH_TOKEN_REJECTED')
                if type(error) is str else 'DRIVE_AUTH_TOKEN_REJECTED')
        raise DriveAuthError(code)
    if 'scope' in value or not allow_missing_scope:
        _scope(value.get('scope'))
    if (value.get('token_type') != 'Bearer' or not _secret(value.get('access_token'))
            or type(value.get('expires_in')) is not int or not 1 <= value['expires_in'] <= 86400):
        raise DriveAuthError('DRIVE_AUTH_TOKEN_INVALID')
    if require_refresh and 'refresh_token' not in value:
        raise DriveAuthError('DRIVE_AUTH_OFFLINE_ACCESS_MISSING')
    if 'refresh_token' in value and not _secret(value['refresh_token']):
        raise DriveAuthError('DRIVE_AUTH_TOKEN_INVALID')
    refresh_lifetime = value.get('refresh_token_expires_in')
    if refresh_lifetime is not None and (type(refresh_lifetime) is not int or refresh_lifetime < 1):
        raise DriveAuthError('DRIVE_AUTH_TOKEN_INVALID')
    return value


def refresh_access(http, client_id, refresh_token, *, client_secret=None):
    """One noninteractive refresh; no retries, browser, storage or scope fallback.

    The caller must retrieve and recheck its current protected grant before this
    operation and again before using/saving its result. Lost replies remain
    unavailable. This method does not renew any Memento delivery permission.
    """
    fields = _client_fields(client_id, client_secret)
    if not _secret(refresh_token):
        raise DriveAuthError('DRIVE_AUTH_REFRESH_UNAVAILABLE')
    fields.update(grant_type='refresh_token', refresh_token=refresh_token)
    try:
        value = _tokens(http.post_form('token', fields), require_refresh=False, allow_missing_scope=True)
    except Exception:
        raise DriveAuthError('DRIVE_AUTH_REFRESH_UNAVAILABLE') from None
    return Grant(value['access_token'], value.get('refresh_token', refresh_token),
                 value['expires_in'], (), refresh_token_expires_in=value.get('refresh_token_expires_in'))


def revoke_token(http, token):
    """Explicit provider revocation only; may affect other grants in a project.

    The caller must already block local use. A lost reply is unknown and must
    not be reported as confirmed remote revocation or trigger an automatic retry.
    """
    if not _secret(token):
        raise DriveAuthError('DRIVE_AUTH_REVOKE_UNKNOWN')
    try:
        value = http.post_form('revoke', {'token': token})
        if type(value) is not dict or value:
            raise ValueError()
    except Exception:
        raise DriveAuthError('DRIVE_AUTH_REVOKE_UNKNOWN') from None


def _system_browser(url):
    # Windows ShellExecute: no command interpreter or subprocess arguments.
    if os.name != 'nt' or not hasattr(os, 'startfile'):
        raise DriveAuthError('DRIVE_AUTH_UNAVAILABLE')
    os.startfile(url)


class _QuietServer(HTTPServer):
    allow_reuse_address = False
    def handle_error(self, request, client_address):
        # Base implementation prints traceback + client details to stderr.
        pass


@dataclass(repr=False)
class _Attempt:
    attempt_id: str
    owner: str
    state: str
    verifier: str
    deadline: float
    server: object
    redirect_uri: str
    phase: str = 'WAITING'
    error: str | None = None
    result: Grant | None = None
    thread: object = None


class DriveAuth:
    """Ephemeral listener for an explicit foreground Connect/Add sources action.

    owner_binding is a trusted local owner/session binding, not a browser form
    field or Google account assertion. Results are handed off exactly once.
    Process exit loses unclaimed codes/results; restarting never replays them.
    Cancellation blocks local adoption; it does not claim provider revocation.
    """
    def __init__(self, client_id, http, *, client_secret=None, clock=time.monotonic,
                 open_browser=_system_browser):
        self._client = _client_fields(client_id, client_secret)
        self._http, self._clock, self._open = http, clock, open_browser
        self._lock = threading.RLock()
        self._attempt = None

    def begin(self, owner_binding):
        if (type(owner_binding) is not str or not 1 <= len(owner_binding) <= 512
                or any(ord(c) < 33 or ord(c) > 126 for c in owner_binding)):
            raise DriveAuthError('DRIVE_AUTH_ATTEMPT_UNAVAILABLE')
        with self._lock:
            self._expire()
            if self._attempt is not None and self._attempt.phase in {'WAITING', 'CLAIMED', 'READY'}:
                raise DriveAuthError('DRIVE_AUTH_BUSY')
            manager = self

            class Handler(BaseHTTPRequestHandler):
                protocol_version = 'HTTP/1.0'
                server_version = 'Memento'
                sys_version = ''
                def setup(self):
                    self.request.settimeout(INBOUND_SECONDS)
                    # A socket timeout alone restarts on each read. Enforce an
                    # absolute header/request-line deadline against dribbling
                    # local clients, including after expiry or cancellation.
                    self._input_timer = threading.Timer(INBOUND_SECONDS, self._stop_input)
                    self._input_timer.daemon = True
                    self._input_timer.start()
                    super().setup()
                def _stop_input(self):
                    try:
                        self.request.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
                def parse_request(self):
                    try:
                        return super().parse_request()
                    finally:
                        # Provider code exchange has its own bounded transport
                        # deadline and must not inherit this inbound timer.
                        self._input_timer.cancel()
                def finish(self):
                    self._input_timer.cancel()
                    super().finish()
                def log_message(self, *args):
                    pass
                def send_error(self, code, message=None, explain=None):
                    self._respond(400)
                def _respond(self, code):
                    body = b'Memento connection check finished. Return to Memento to review its status.'
                    self.send_response(code)
                    self.send_header('Content-Type', 'text/plain; charset=utf-8')
                    self.send_header('Content-Length', str(len(body)))
                    self.send_header('Cache-Control', 'no-store')
                    self.send_header('Pragma', 'no-cache')
                    self.send_header('Referrer-Policy', 'no-referrer')
                    self.send_header('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none'")
                    self.send_header('Connection', 'close')
                    self.end_headers()
                    self.wfile.write(body)
                def do_GET(self):
                    if (self.client_address[0] != '127.0.0.1'
                            or self.headers.get_all('Host', []) != [self.server.expected_host]
                            or self.headers.get('Content-Length') not in (None, '0')
                            or self.headers.get('Transfer-Encoding') is not None):
                        return self._respond(400)
                    self._respond(manager._callback(self.server.attempt, self.path))

            try:
                server = _QuietServer(('127.0.0.1', 0), Handler)
            except OSError:
                raise DriveAuthError('DRIVE_AUTH_UNAVAILABLE') from None
            server.timeout = 0.2
            port = server.server_address[1]
            state, verifier = secrets.token_urlsafe(32), secrets.token_urlsafe(64)
            redirect = f'http://127.0.0.1:{port}/oauth2/callback'
            attempt = _Attempt(secrets.token_urlsafe(24), owner_binding, state, verifier,
                               self._clock() + AUTH_TTL_SECONDS, server, redirect)
            server.attempt, server.expected_host = attempt, f'127.0.0.1:{port}'
            self._attempt = attempt
            params = {'client_id': self._client['client_id'], 'redirect_uri': redirect,
                      'response_type': 'code', 'scope': DRIVE_FILE_SCOPE,
                      'access_type': 'offline', 'prompt': 'consent', 'trigger_onepick': 'true',
                      'allow_multiple': 'true', 'include_granted_scopes': 'false',
                      'state': state, 'code_challenge_method': 'S256',
                      'code_challenge': urlsafe_b64encode(hashlib.sha256(verifier.encode('ascii')).digest()).rstrip(b'=').decode('ascii')}
            attempt.thread = threading.Thread(target=self._serve, args=(attempt,), daemon=True,
                                              name='Memento Drive authorization')
            attempt.thread.start()
            try:
                if self._open(AUTHORIZATION_ENDPOINT + '?' + urlencode(params)) is False:
                    raise DriveAuthError('DRIVE_AUTH_UNAVAILABLE')
            except Exception:
                self._finish(attempt, 'FAILED', 'DRIVE_AUTH_UNAVAILABLE')
                raise DriveAuthError('DRIVE_AUTH_UNAVAILABLE') from None
            return {'attempt_id': attempt.attempt_id, 'state': 'WAITING', 'expires_in': AUTH_TTL_SECONDS}

    def _finish(self, attempt, phase, error=None):
        attempt.phase, attempt.error = phase, error
        attempt.state, attempt.verifier = '', ''
        if phase != 'READY':
            attempt.result = None

    def _expire(self):
        attempt = self._attempt
        if attempt and attempt.phase in {'WAITING', 'CLAIMED', 'READY'} and self._clock() >= attempt.deadline:
            self._finish(attempt, 'EXPIRED', 'DRIVE_AUTH_EXPIRED')

    def _owned(self, attempt_id, owner):
        self._expire()
        attempt = self._attempt
        if (attempt is None or type(attempt_id) is not str or type(owner) is not str
                or not attempt_id.isascii() or not owner.isascii()
                or not secrets.compare_digest(attempt_id, attempt.attempt_id)
                or not secrets.compare_digest(owner, attempt.owner)):
            raise DriveAuthError('DRIVE_AUTH_ATTEMPT_UNAVAILABLE')
        return attempt

    def status(self, attempt_id, owner_binding):
        with self._lock:
            attempt = self._owned(attempt_id, owner_binding)
            remaining = (max(0, int(attempt.deadline - self._clock()))
                         if attempt.phase in {'WAITING', 'CLAIMED', 'READY'} else 0)
            # Expose only the numeric local endpoint and original time budget.
            # A closed listener is normal after READY; its result remains usable
            # until the same deadline or one explicit take/cancel operation.
            return {'state': attempt.phase, 'error': attempt.error,
                    'callback_port': attempt.server.server_address[1], 'expires_in': remaining}

    def take_result(self, attempt_id, owner_binding):
        with self._lock:
            attempt = self._owned(attempt_id, owner_binding)
            if attempt.phase in {'WAITING', 'CLAIMED'}:
                return None
            if attempt.phase == 'TAKEN':
                raise DriveAuthError('DRIVE_AUTH_RESULT_ALREADY_TAKEN')
            if attempt.phase != 'READY':
                raise DriveAuthError(attempt.error)
            result, attempt.result = attempt.result, None
            self._finish(attempt, 'TAKEN')
            return result

    def cancel(self, attempt_id, owner_binding):
        with self._lock:
            attempt = self._owned(attempt_id, owner_binding)
            if attempt.phase in {'WAITING', 'CLAIMED', 'READY'}:
                self._finish(attempt, 'CANCELLED', 'DRIVE_AUTH_CANCELLED')
            return {'state': attempt.phase, 'provider_grant': 'NOT_REVOKED'}

    def close(self):
        with self._lock:
            attempt = self._attempt
            if attempt and attempt.phase in {'WAITING', 'CLAIMED', 'READY'}:
                self._finish(attempt, 'CANCELLED', 'DRIVE_AUTH_CANCELLED')
        if attempt:
            attempt.thread.join(timeout=3)

    def _serve(self, attempt):
        failed = False
        try:
            while True:
                with self._lock:
                    self._expire()
                    if attempt.phase != 'WAITING':
                        break
                attempt.server.handle_request()
        except Exception:
            # No raw listener exception reaches stderr or leaves a dead worker
            # advertised as WAITING. This does not retry or extend admission.
            failed = True
        finally:
            try:
                attempt.server.server_close()
            except Exception:
                failed = True
            if failed:
                with self._lock:
                    if attempt.phase in {'WAITING', 'CLAIMED'}:
                        self._finish(attempt, 'FAILED', 'DRIVE_AUTH_LISTENER_UNAVAILABLE')

    def _callback(self, attempt, target):
        with self._lock:
            self._expire()
            if self._attempt is not attempt or attempt.phase != 'WAITING':
                return 409
            try:
                if (type(target) is not str or len(target) > 8192
                        or any(ord(c) < 33 or ord(c) > 126 for c in target)
                        or re.search(r'%(?![0-9a-fA-F]{2})', target)):
                    return 400
                parsed = urlsplit(target)
                if parsed.scheme or parsed.netloc or parsed.path != '/oauth2/callback' or parsed.fragment:
                    return 400
                pairs = parse_qsl(parsed.query, keep_blank_values=True, strict_parsing=True,
                                  encoding='utf-8', errors='strict', max_num_fields=16)
                params = dict(pairs)
                if len(params) != len(pairs) or not secrets.compare_digest(params.get('state', ''), attempt.state):
                    return 400
                # A matching callback spends the attempt before validation or I/O.
                attempt.phase = 'CLAIMED'
                if 'error' in params:
                    self._finish(attempt, 'DENIED', 'DRIVE_AUTH_DENIED')
                    return 200
                if not {'state', 'code', 'scope', 'picked_file_ids'} <= params.keys():
                    raise DriveAuthError('DRIVE_AUTH_INVALID_CALLBACK')
                _scope(params['scope'])
                file_ids = tuple(params['picked_file_ids'].split(','))
                if (not 1 <= len(file_ids) <= MAX_FILES or len(set(file_ids)) != len(file_ids)
                        or any(not _FILE_ID.fullmatch(value) for value in file_ids)
                        or not _secret(params['code'])):
                    raise DriveAuthError('DRIVE_AUTH_INVALID_CALLBACK')
                fields = {**self._client, 'grant_type': 'authorization_code', 'code': params['code'],
                          'redirect_uri': attempt.redirect_uri, 'code_verifier': attempt.verifier}
                attempt.state, attempt.verifier = '', ''
            except DriveAuthError as error:
                self._finish(attempt, 'FAILED', error.code)
                return 400
            except (ValueError, UnicodeError, TypeError):
                if attempt.phase == 'CLAIMED':
                    self._finish(attempt, 'FAILED', 'DRIVE_AUTH_INVALID_CALLBACK')
                return 400
        try:
            value = _tokens(self._http.post_form('token', fields), require_refresh=True)
            result = Grant(value['access_token'], value['refresh_token'], value['expires_in'],
                           file_ids, refresh_token_expires_in=value.get('refresh_token_expires_in'))
        except DriveAuthError as error:
            with self._lock:
                if attempt.phase == 'CLAIMED':
                    self._finish(attempt, 'FAILED', error.code)
            return 400
        except Exception:
            with self._lock:
                if attempt.phase == 'CLAIMED':
                    self._finish(attempt, 'UNKNOWN', 'DRIVE_AUTH_EXCHANGE_UNKNOWN')
            return 400
        with self._lock:
            self._expire()
            if attempt.phase != 'CLAIMED':
                # Cancel/expiry wins. Tokens are not handed to storage; Google
                # may still retain its grant. No automatic provider revoke here.
                return 409
            attempt.result = result
            self._finish(attempt, 'READY')
            return 200
