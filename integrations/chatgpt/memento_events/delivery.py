"""Current-authority host boundary, durable dispatch and bounded pinned HTTPS.

This is not a deployed MCP server or a generic-webhook ChatGPT compatibility
claim. Only a trusted embedding host can supply a fenced, authenticated owner,
current verified subscription, fresh public DNS pins and memory-only signing
keys. The local synthetic editor has none of these and never constructs this
sender. The host lease must exclude revoke/refresh until dispatch completes.
"""
from copy import deepcopy
from contextlib import closing
from dataclasses import dataclass, field
from datetime import datetime, timezone
import ipaddress
import http.client
import io
import json
import re
import socket
import ssl
import time
from urllib.parse import urlsplit

from triadicbrain.assurance import control_authoring as authoring
from triadicbrain.assurance.canonical import canonical_bytes, sha256_bytes
from .cadence import DUE_KIND, SCHEDULE_KIND, parse, stamp, utc_now
from .principles import APPROVED
from .signing import sign_headers, validate_secret

OUTCOME_KIND = 'MEMENTO_DELIVERY_OUTCOME'


def public_ip(value):
    try:
        address = ipaddress.ip_address(value)
    except (TypeError, ValueError):
        raise ValueError('PUBLIC_IP_REQUIRED') from None
    extra = ('192.0.0.0/24', '192.88.99.0/24') if address.version == 4 else (
        '::/96', '::ffff:0:0/96', '64:ff9b::/96', '64:ff9b:1::/48',
        '2001::/23', '2002::/16', '3fff::/20')
    if (not address.is_global or address.is_multicast or address.is_reserved or
            '%' in str(value) or any(address in ipaddress.ip_network(n) for n in extra) or
            (address.version == 6 and address not in ipaddress.ip_network('2000::/3'))):
        raise ValueError('PUBLIC_IP_REQUIRED')
    return str(address)


def callback_parts(url):
    if (type(url) is not str or not 1 <= len(url) <= 2048 or
            any(ord(c) <= 32 or ord(c) >= 127 for c in url) or '\\' in url or
            re.search(r'%(?![0-9a-fA-F]{2})', url) or any(c in url for c in '<>"{}|^`')):
        raise ValueError('SAFE_HTTPS_CALLBACK_REQUIRED')
    try:
        p = urlsplit(url)
        if (p.scheme != 'https' or not url.startswith('https://') or not p.hostname or
                p.username is not None or p.password is not None or p.port not in (None, 443) or
                p.fragment or '#' in url or p.netloc.endswith(':') or '%' in p.hostname):
            raise ValueError('SAFE_HTTPS_CALLBACK_REQUIRED')
        try:
            public_ip(p.hostname)
        except ValueError:
            labels = p.hostname.split('.')
            if (len(labels) < 2 or len(p.hostname) > 253 or
                    any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', x) for x in labels) or
                    not re.fullmatch(r'[a-z]{2,63}', labels[-1]) or
                    p.hostname.endswith(('.localhost', '.local', '.internal', '.home', '.lan'))):
                raise ValueError('SAFE_HTTPS_CALLBACK_REQUIRED')
    except (ValueError, UnicodeError):
        raise ValueError('SAFE_HTTPS_CALLBACK_REQUIRED') from None
    return p


@dataclass(frozen=True)
class DeliveryBinding:
    """Trusted host output, never accepted from form/event/model arguments.

    resolve/verify must occur inside the host lease. All current ownership,
    token expiry, tenant, role, grant, subscription version and revocation
    checks belong to host.assert_current(binding), called again before bytes.
    Binding fields by themselves are not evidence of authentication.
    """
    principal: dict
    profile_id: str
    subscription_id: str
    callback_url: str = field(repr=False)
    public_addresses: tuple = field(repr=False)
    signing_keys: tuple = field(repr=False)
    expires_at: datetime
    callback_verified_until: datetime
    authority_version: str

    def validate(self, now):
        callback_parts(self.callback_url)
        if (type(self.public_addresses) is not tuple or not 1 <= len(self.public_addresses) <= 16 or
                type(self.signing_keys) is not tuple or not 1 <= len(self.signing_keys) <= 2 or
                type(self.authority_version) is not str or not self.authority_version or
                not re.fullmatch(r'sub_[A-Za-z0-9_-]{1,128}', self.subscription_id) or
                now >= self.expires_at or now >= self.callback_verified_until):
            raise PermissionError('CURRENT_VERIFIED_SUBSCRIPTION_REQUIRED')
        for value in self.public_addresses:
            public_ip(value)  # Reject the entire mixed-public/private answer set.
        for key in self.signing_keys:
            validate_secret(key)


class PinnedHTTPSExchange:
    """One POST, verified TLS hostname, numeric-IP dial, no redirects/proxies.

    Ten-second total I/O deadline, <=256 KiB request body, <=16 KiB response
    headers and <=32 KiB response wire bytes. send() observes status only;
    request() may retain <=4 KiB verification response transiently. Neither
    follows redirects. DNS/challenge verification are host duties within the
    revocation lease.
    """
    def __init__(self):
        self._context = ssl.create_default_context()
        self._context.minimum_version = ssl.TLSVersion.TLSv1_2

    def send(self, binding, body, headers, before_write):
        return self.request(binding, body, headers, before_write, max_response_bytes=0)[0]

    def request(self, binding, body, headers, before_write, *, max_response_bytes=4096):
        """Shared pinned POST path; bounded body for callback verification only.

        max_response_bytes=0 preserves send's status-only contract. HTTPResponse
        handles HTTP framing; the wrapper imposes an aggregate header/IO bound.
        """
        if type(max_response_bytes) is not int or not 0 <= max_response_bytes <= 4096:
            raise ValueError('INVALID_RESPONSE_BOUND')
        p = callback_parts(binding.callback_url)
        address = public_ip(binding.public_addresses[0])
        if type(body) is not bytes or not 1 <= len(body) <= 262144:
            raise ValueError('BOUNDED_BODY_REQUIRED')
        if set(headers) != {'webhook-id', 'webhook-timestamp', 'webhook-signature', 'X-MCP-Subscription-Id'}:
            raise ValueError('EXACT_SIGNED_HEADERS_REQUIRED')
        for value in headers.values():
            if type(value) is not str or not value or len(value) > 512 or any(ord(c) < 32 or ord(c) > 126 for c in value):
                raise ValueError('SAFE_HEADER_REQUIRED')
        target = (p.path or '/') + ('?' + p.query if p.query else '')
        wire = (f'POST {target} HTTP/1.1\r\nHost: {p.netloc}\r\nContent-Type: application/json\r\n'
                f'Content-Length: {len(body)}\r\nConnection: close\r\n' +
                ''.join(f'{key}: {value}\r\n' for key, value in headers.items()) + '\r\n').encode('ascii') + body
        deadline = time.monotonic() + 10
        def remaining():
            value = deadline - time.monotonic()
            if value <= 0:
                raise TimeoutError('DELIVERY_DEADLINE')
            return value
        raw = socket.socket(socket.AF_INET6 if ':' in address else socket.AF_INET, socket.SOCK_STREAM)
        try:
            raw.settimeout(remaining())
            before_write()  # Recheck before opening even a TLS connection.
            raw.settimeout(remaining())  # Authority checks consume the same deadline.
            raw.connect((address, 443))  # Numeric address: never a second DNS lookup.
            raw.settimeout(remaining())
            with self._context.wrap_socket(raw, server_hostname=p.hostname) as secured:
                if public_ip(secured.getpeername()[0]) != address:
                    raise PermissionError('PINNED_PEER_CHANGED')
                before_write()  # Immediate current-authority check before data.
                secured.settimeout(remaining())
                secured.sendall(wire)
                class DeadlineReader(io.RawIOBase):
                    def __init__(self):
                        self.received = 0
                    def readable(self):
                        return True
                    def readinto(self, buffer):
                        secured.settimeout(remaining())
                        allowance = 32768 - self.received
                        if allowance <= 0:
                            raise ValueError('RESPONSE_WIRE_TOO_LARGE')
                        chunk = secured.recv(min(len(buffer), allowance))
                        self.received += len(chunk)
                        buffer[:len(chunk)] = chunk
                        return len(chunk)
                class BoundedReader(io.BufferedReader):
                    header_bytes = 0
                    reading_headers = True
                    def readline(self, size=-1):
                        if self.reading_headers:
                            cap = 16385 - self.header_bytes
                            if cap <= 0:
                                raise ValueError('RESPONSE_HEADERS_TOO_LARGE')
                            line = super().readline(cap if size < 0 else min(size, cap))
                            self.header_bytes += len(line)
                            if self.header_bytes > 16384:
                                raise ValueError('RESPONSE_HEADERS_TOO_LARGE')
                            if line and not line.endswith(b'\r\n'):
                                raise ValueError('INVALID_HTTP_RECEIPT')
                            if line not in (b'', b'\r\n') and not line.startswith(b'HTTP/'):
                                if not re.fullmatch(rb'[!#$%&\x27*+.^_`|~0-9A-Za-z-]+:[\x09\x20-\x7e]*\r\n', line):
                                    raise ValueError('INVALID_HTTP_RECEIPT')
                            return line
                        return super().readline(size)
                reader = BoundedReader(DeadlineReader())
                class ResponseSocket:
                    def makefile(self, *args, **kwargs):
                        return reader
                response = http.client.HTTPResponse(ResponseSocket())
                try:
                    response.begin()
                    reader.reading_headers = False
                    if not 200 <= response.status <= 599:
                        raise ValueError('INVALID_HTTP_RECEIPT')
                    lengths = response.headers.get_all('Content-Length', [])
                    encodings = response.headers.get_all('Transfer-Encoding', [])
                    if (len(lengths) > 1 or len(encodings) > 1 or (lengths and encodings) or
                            (lengths and not re.fullmatch(r'[0-9]{1,12}', lengths[0])) or
                            (encodings and encodings[0].lower() != 'chunked')):
                        raise ValueError('AMBIGUOUS_HTTP_FRAMING')
                    if not max_response_bytes:
                        return response.status, b''
                    if lengths and int(lengths[0]) > max_response_bytes:
                        raise ValueError('RESPONSE_BODY_TOO_LARGE')
                    payload = response.read(max_response_bytes + 1)
                    if len(payload) > max_response_bytes:
                        raise ValueError('RESPONSE_BODY_TOO_LARGE')
                    if lengths and len(payload) != int(lengths[0]):
                        raise ValueError('INCOMPLETE_HTTP_BODY')
                    return response.status, payload
                finally:
                    response.close()
        finally:
            raw.close()


class DeliveryDispatcher:
    """Wires cadence occurrences to native approval, host auth and exact bytes.

    host.delivery_lease(owner_id, profile_id) is a context manager returning a
    DeliveryBinding; host.assert_current(binding) raises when any grant, owner,
    credential, subscription, callback or key changes. The lease must fence
    mutation, not merely take a snapshot. Live mode rejects synthetic custody.
    OFFLINE_FIXTURE is allowed only with a non-network fixture exchange and is
    always reported as simulated, never HTTP/live delivery qualification.
    """
    def __init__(self, store, principal, profile_id, content, *, host, exchange=None,
                 clock=utc_now, mode='LIVE'):
        if content.store is not store:
            raise ValueError('CONTENT_STORE_IDENTITY_REQUIRED')
        if mode not in ('LIVE', 'OFFLINE_FIXTURE'):
            raise ValueError('INVALID_DELIVERY_MODE')
        synthetic = store.config.get('provider_mode') == 'DETERMINISTIC_LOCAL_PROTOCOL_SIMULATOR'
        if mode == 'LIVE' and (synthetic or principal['id'].startswith('LOCAL-MEMENTO')):
            raise PermissionError('AUTHENTICATED_NATIVE_HOST_REQUIRED')
        if mode == 'OFFLINE_FIXTURE' and (exchange is None or isinstance(exchange, PinnedHTTPSExchange)):
            raise PermissionError('OFFLINE_EXCHANGE_REQUIRED')
        self.store, self.principal, self.profile_id, self.content = store, deepcopy(principal), profile_id, content
        self._principal_bytes = canonical_bytes(principal)
        self._credential_version = principal['credential_version']
        self._owner_id = principal['id']
        self.host, self.exchange, self.clock, self.mode = host, exchange or PinnedHTTPSExchange(), clock, mode

    def _outcome(self, db, occurrence_id):
        row = db.execute('SELECT * FROM events WHERE kind=? AND actor=? AND '
            "json_extract(details,'$.occurrence_id')=? ORDER BY seq DESC LIMIT 1",
            (OUTCOME_KIND, self.principal['id'], occurrence_id)).fetchone()
        return authoring._facts(authoring._event(row)) if row else None

    def latest(self, occurrence_id):
        with closing(self.store.connect()) as db:
            return self._outcome(db, occurrence_id)

    def recover_pending(self, limit=1):
        """Only recover known-unattempted work. Retained UNKNOWN is never retried."""
        if type(limit) is not int or not 1 <= limit <= 20:
            raise ValueError('BOUNDED_RECOVERY_REQUIRED')
        with closing(self.store.connect()) as db:
            rows = db.execute("SELECT * FROM events e WHERE kind=? AND actor=? AND "
                "json_extract(details,'$.profile_id')=? AND json_extract(details,'$.status')='PENDING_DISPATCH' "
                "AND NOT EXISTS (SELECT 1 FROM events o WHERE o.kind=? AND o.actor=e.actor AND "
                "json_extract(o.details,'$.occurrence_id')=json_extract(e.details,'$.occurrence_id')) "
                "ORDER BY seq LIMIT ?", (DUE_KIND, self.principal['id'], self.profile_id,
                OUTCOME_KIND, limit)).fetchall()
            ids = [authoring._facts(authoring._event(row))['occurrence_id'] for row in rows]
        return [self.process(identity) for identity in ids]

    def process(self, occurrence_id):
        # Commit intent before any connection. Crash/timeout is terminal UNKNOWN;
        # a restart cannot duplicate a request with an uncertain remote outcome.
        with self.store.write() as db:
            previous = self._outcome(db, occurrence_id)
            if previous:
                return previous
            row = db.execute('SELECT * FROM events WHERE kind=? AND actor=? AND '
                "json_extract(details,'$.occurrence_id')=? ORDER BY seq DESC LIMIT 1",
                (DUE_KIND, self.principal['id'], occurrence_id)).fetchone()
            if not row:
                raise ValueError('RETAINED_OCCURRENCE_REQUIRED')
            due = authoring._facts(authoring._event(row))
            if due['status'] != 'PENDING_DISPATCH':
                raise PermissionError('OCCURRENCE_NOT_ELIGIBLE_FOR_DISPATCH')
            if due['profile_id'] != self.profile_id:
                raise PermissionError('PROFILE_BINDING_CHANGED')
            result = {'occurrence_id': occurrence_id, 'profile_id': self.profile_id,
                'status': 'UNKNOWN', 'reason': 'DISPATCH_INTENT_RETAINED',
                'mode': self.mode, 'http_status': None, 'body_sha256': None,
                'automatic_retry': False, 'conversation_observation': 'NOT_ESTABLISHED',
                'source_retrieval': 'NOT_ATTEMPTED', 'send_state': 'PENDING_OR_UNCERTAIN',
                'acceptance_state': 'NOT_ESTABLISHED', 'dot_receipt': 'NOT_ESTABLISHED',
                'dot_action': 'NOT_ESTABLISHED'}
            self.store.event(db, None, OUTCOME_KIND, self.principal['id'], result)
        attempted = False
        try:
            with self.host.delivery_lease(self.principal['id'], self.profile_id) as binding:
                if type(binding) is not DeliveryBinding or binding.principal != self.principal or binding.profile_id != self.profile_id:
                    raise PermissionError('CURRENT_OWNER_BINDING_REQUIRED')
                # The native writer fence serializes approval/schedule revocation
                # against this bounded dispatch, including other local processes.
                with self.store.write() as db:
                    def check():
                        binding.validate(self.clock())
                        self.host.assert_current(binding)
                        schedule = db.execute('SELECT * FROM events WHERE kind=? AND actor=? AND '
                            "json_extract(details,'$.profile_id')=? ORDER BY seq DESC LIMIT 1",
                            (SCHEDULE_KIND, self.principal['id'], self.profile_id)).fetchone()
                        schedule = authoring._event(schedule) if schedule else None
                        head = self.content._head(db, self.principal, self.profile_id)
                        if (not schedule or schedule['digest'] != due['schedule_sha256'] or
                                schedule['details'].get('status') != 'SCHEDULED_LOCAL' or
                                schedule['details'].get('approval_sha256') != due['approval_sha256'] or
                                not head or head['kind'] != APPROVED or head['digest'] != due['approval_sha256']):
                            raise PermissionError('CURRENT_NATIVE_APPROVAL_OR_SCHEDULE_REQUIRED')
                        self.content._permission(self.principal, self.profile_id, 'deliver')
                        # Callback code must not mutate identity by reference. This
                        # pure check runs after ALL host/content callbacks.
                        if (canonical_bytes(self.principal) != self._principal_bytes or
                                canonical_bytes(binding.principal) != self._principal_bytes or
                                head['details']['owner_id'] != self._owner_id or
                                head['details']['credential_version'] != self._credential_version or
                                self.content.store is not self.store):
                            raise PermissionError('CURRENT_PRINCIPAL_IDENTITY_CHANGED')
                    check()
                    body = self.content.event(self.principal, self.profile_id,
                        occurrence_id=occurrence_id, occurred_at=due['due_at'])
                    envelope = json.loads(body)
                    data = envelope['data']
                    if (envelope['eventId'] != occurrence_id or envelope['timestamp'] != due['due_at'] or
                            data['profile_id'] != self.profile_id or data['approval_event_sha256'] != due['approval_sha256'] or
                            data['owner_id'] != self._owner_id or data['credential_version'] != self._credential_version):
                        raise PermissionError('EMITTED_EVENT_BINDING_CHANGED')
                    # PrincipleContent checks the current owner + credential and
                    # source ownership; the dispatcher also binds its exact store.
                    result['body_sha256'] = sha256_bytes(body)
                    headers = sign_headers(body, webhook_id=occurrence_id,
                        timestamp=int(self.clock().timestamp()), secrets=binding.signing_keys)
                    headers['X-MCP-Subscription-Id'] = binding.subscription_id
                    check()
                    result['subscription_id'] = binding.subscription_id
                    result['send_state'] = 'ATTEMPTED'
                    attempted = True
                    status = self.exchange.send(binding, body, headers, check)
                    if type(status) is not int or not 100 <= status <= 599:
                        raise ValueError('INVALID_HTTP_STATUS')
                    result.update(send_state='SENT_RECEIPT_OBSERVED',
                        acceptance_state='ACCEPTED' if 200 <= status < 300 else 'REJECTED')
                    result.update(status=('SIMULATED_HTTP_ACCEPTED' if self.mode == 'OFFLINE_FIXTURE' else 'HTTP_ACCEPTED')
                        if 200 <= status < 300 else 'HTTP_REJECTED', http_status=status, reason='RECEIPT_OBSERVED')
                    self.store.event(db, None, OUTCOME_KIND, self.principal['id'], result)
                    return result
        except Exception:
            result.update(send_state='UNKNOWN' if attempted else 'NOT_SENT',
                status='UNKNOWN' if attempted else 'BLOCKED',
                reason='TRANSPORT_OUTCOME_UNCERTAIN' if attempted else 'CURRENT_AUTHORITY_OR_CONFIGURATION_REQUIRED')
            # No exception text, URL, raw response, token, key or user text enters logs.
            with self.store.write() as db:
                self.store.event(db, None, OUTCOME_KIND, self.principal['id'], result)
            return result
