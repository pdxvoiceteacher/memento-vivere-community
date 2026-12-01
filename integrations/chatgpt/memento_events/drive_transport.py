"""Fixed Google OAuth and selected-file Drive MCP transport.

Only get_file_metadata and download_file_content can be called. No search,
write, redirect, proxy, cookie, retry, registration, generic model tool or
automatic provider-consent handling exists here. Access tokens are call-local
values supplied by the separate approved custody flow, never model input.
Memento's read-only allowlist does not make a drive.file token read-only.

Workspace's documented 2026-07-28 stateless wire contract is used; there is no
initialize session or fallback. Google policy may require form elicitation even
for reading: that fails closed for an explicit owner-facing prerequisite.
"""
import base64
import binascii
import http.client
import io
import itertools
import json
import math
import re
import socket
import ssl
import time
from urllib.parse import urlencode

from .delivery import public_ip
from .subscription_callbacks import bounded_resolve


MAX_TEXT_RAW = 131072
MAX_PDF_RAW = 8 * 1024 * 1024
MAX_RPC_WIRE = 2 * (((MAX_PDF_RAW + 2) // 3) * 4) + 262144
MAX_SMALL_WIRE = 65536
MAX_SECONDS = 8
PROTOCOL_VERSION = '2026-07-28'
_DOC = 'application/vnd.google-apps.document'
_TYPES = {'text/plain', 'text/markdown', 'text/x-markdown', 'text/html',
          'text/csv', 'application/json', 'application/pdf',
          'application/vnd.openxmlformats-officedocument.wordprocessingml.document'}
_ENDPOINTS = {'token': ('oauth2.googleapis.com', '/token'),
              'revoke': ('oauth2.googleapis.com', '/revoke'),
              'drive': ('drivemcp.googleapis.com', '/mcp/v1')}
_CODES = {'AUTH_REQUIRED', 'DRIVE_UNAVAILABLE', 'DRIVE_TIMEOUT',
          'DRIVE_PERMISSION_DENIED', 'DRIVE_QUOTA', 'DRIVE_APPROVAL_REQUIRED',
          'DRIVE_CONTENT_INVALID', 'DRIVE_FILE_CHANGED', 'DRIVE_FORMAT_UNSUPPORTED',
          'DRIVE_TOO_LARGE', 'DRIVE_REFERENCE_INVALID'}
_OAUTH_ERRORS = {'invalid_request', 'invalid_client', 'invalid_grant',
                 'unauthorized_client', 'unsupported_grant_type', 'invalid_scope',
                 'access_denied', 'invalid_token'}


class DriveError(ValueError):
    """Finite public code; no provider messages, token or document contents."""
    def __init__(self, code):
        self.code = code if isinstance(code, str) and code in _CODES else 'DRIVE_UNAVAILABLE'
        super().__init__(self.code)


def _file_id(value):
    if not isinstance(value, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,256}', value):
        raise DriveError('DRIVE_REFERENCE_INVALID')
    return value


def _token(value):
    if not isinstance(value, str) or not re.fullmatch(r'[A-Za-z0-9._~+/=-]{1,8192}', value):
        raise DriveError('AUTH_REQUIRED')
    return value


def _bounded_string(value, maximum, *, required=False):
    try:
        valid = (isinstance(value, str) and (not required or bool(value.strip()))
                 and len(value.encode('utf-8')) <= maximum
                 and not any(ord(c) < 32 or ord(c) == 127 for c in value))
    except UnicodeError:
        valid = False
    if not valid:
        raise DriveError('DRIVE_CONTENT_INVALID')
    return value


def _unique(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise DriveError('DRIVE_CONTENT_INVALID')
        value[key] = item
    return value


def _json(raw):
    try:
        return json.loads(raw.decode('utf-8'), object_pairs_hook=_unique,
                          parse_constant=lambda value: (_ for _ in ()).throw(ValueError()))
    except (ValueError, UnicodeError, RecursionError):
        raise DriveError('DRIVE_CONTENT_INVALID') from None


def _rpc_message(value, request_id):
    if not isinstance(value, dict) or value.get('jsonrpc') != '2.0':
        raise DriveError('DRIVE_CONTENT_INVALID')
    if 'method' in value:
        # Only bounded, ignored request-related notifications are admitted.
        if ('id' in value or value['method'] not in {'notifications/progress', 'notifications/message'}
                or set(value) - {'jsonrpc', 'method', 'params'}):
            raise DriveError('DRIVE_CONTENT_INVALID')
        return None
    if (type(value.get('id')) is not int or value['id'] != request_id
            or set(value) not in ({'jsonrpc', 'id', 'result'}, {'jsonrpc', 'id', 'error'})):
        raise DriveError('DRIVE_CONTENT_INVALID')
    if 'error' in value:
        error = value['error']
        if isinstance(error, dict) and error.get('code') == -32021:
            raise DriveError('DRIVE_APPROVAL_REQUIRED')
        raise DriveError('DRIVE_UNAVAILABLE')
    result = value['result']
    if not isinstance(result, dict):
        raise DriveError('DRIVE_CONTENT_INVALID')
    if result.get('resultType') == 'input_required' or 'inputRequests' in result or 'requestState' in result:
        raise DriveError('DRIVE_APPROVAL_REQUIRED')
    if result.get('isError') is True:
        meta = result.get('_meta')
        error = meta.get('google.com/error') if isinstance(meta, dict) else None
        status = error.get('status') if isinstance(error, dict) else None
        code = {'UNAUTHENTICATED': 'AUTH_REQUIRED', 'PERMISSION_DENIED': 'DRIVE_PERMISSION_DENIED',
                'RESOURCE_EXHAUSTED': 'DRIVE_QUOTA'}.get(status) if isinstance(status, str) else None
        raise DriveError(code or 'DRIVE_UNAVAILABLE')
    if (result.get('resultType') != 'complete' or result.get('isError', False) is not False
            or set(result) - {'resultType', 'content', 'structuredContent', 'isError', '_meta'}):
        raise DriveError('DRIVE_CONTENT_INVALID')
    structured = result.get('structuredContent')
    content = result.get('content', [])
    if not isinstance(content, list):
        raise DriveError('DRIVE_CONTENT_INVALID')
    rendered = None
    if content:
        if (len(content) != 1 or not isinstance(content[0], dict)
                or set(content[0]) != {'type', 'text'} or content[0]['type'] != 'text'
                or not isinstance(content[0]['text'], str)):
            raise DriveError('DRIVE_CONTENT_INVALID')
        rendered = _json(content[0]['text'].encode('utf-8'))
    if structured is None:
        structured = rendered
    elif rendered is not None and structured != rendered:
        raise DriveError('DRIVE_CONTENT_INVALID')
    if not isinstance(structured, dict):
        raise DriveError('DRIVE_CONTENT_INVALID')
    return structured


class GoogleHTTPS:
    """One bounded numeric-address-pinned, hostname-verified HTTPS POST."""
    def __init__(self, *, resolver=bounded_resolve):
        self.resolver = resolver
        self.context = ssl.create_default_context()
        self.context.minimum_version = ssl.TLSVersion.TLSv1_2
        self.ids = itertools.count(1)

    def post_form(self, endpoint_name, fields, *, deadline=None):
        if not isinstance(endpoint_name, str) or endpoint_name not in {'token', 'revoke'} or not isinstance(fields, dict):
            raise DriveError('DRIVE_CONTENT_INVALID')
        allowed = ({'token'} if endpoint_name == 'revoke' else
                   {'grant_type', 'client_id', 'client_secret', 'code', 'code_verifier', 'redirect_uri', 'refresh_token'})
        if (not fields or set(fields) - allowed or any(not isinstance(v, str) or not v
                or len(v) > 16384 or any(ord(c) < 32 or ord(c) > 126 for c in v) for v in fields.values())):
            raise DriveError('DRIVE_CONTENT_INVALID')
        if endpoint_name == 'token' and fields.get('grant_type') not in {'authorization_code', 'refresh_token'}:
            raise DriveError('DRIVE_CONTENT_INVALID')
        body = urlencode(fields).encode('ascii')
        if len(body) > MAX_SMALL_WIRE:
            raise DriveError('DRIVE_TOO_LARGE')
        status, raw = self._exchange(endpoint_name, body, 'application/x-www-form-urlencoded',
                                     deadline=deadline, limit=MAX_SMALL_WIRE)
        if endpoint_name == 'revoke' and status == 200 and not raw:
            return {}
        value = _json(raw)
        if not isinstance(value, dict):
            raise DriveError('DRIVE_CONTENT_INVALID')
        if status != 200 or 'error' in value:
            error = value.get('error')
            if isinstance(error, str) and error in _OAUTH_ERRORS:
                return {'error': error}
            raise DriveError('DRIVE_UNAVAILABLE')
        return value

    def post_mcp(self, tool, arguments, access_token, *, deadline=None):
        if not isinstance(tool, str) or tool not in {'get_file_metadata', 'download_file_content'} or not isinstance(arguments, dict):
            raise DriveError('DRIVE_CONTENT_INVALID')
        _file_id(arguments.get('fileId'))
        if tool == 'get_file_metadata':
            if arguments != {'fileId': arguments['fileId'], 'excludeContentSnippets': True,
                             'includeRichMetadata': False, 'includeExternalityState': False} or any(
                    type(arguments.get(name)) is not bool for name in ('excludeContentSnippets', 'includeRichMetadata', 'includeExternalityState')):
                raise DriveError('DRIVE_CONTENT_INVALID')
        elif (set(arguments) - {'fileId', 'exportMimeType'}
                or 'exportMimeType' in arguments and arguments['exportMimeType'] != 'text/plain'):
            raise DriveError('DRIVE_CONTENT_INVALID')
        request_id = next(self.ids)
        body = json.dumps({'jsonrpc': '2.0', 'id': request_id, 'method': 'tools/call',
            'params': {'name': tool, 'arguments': arguments, '_meta': {
                'io.modelcontextprotocol/protocolVersion': PROTOCOL_VERSION,
                'io.modelcontextprotocol/clientInfo': {'name': 'Memento Vivere', 'version': '1'},
                'io.modelcontextprotocol/clientCapabilities': {}}}}, separators=(',', ':')).encode('utf-8')
        _, value = self._exchange('drive', body, 'application/json', access_token=_token(access_token),
                                  deadline=deadline, limit=MAX_RPC_WIRE if tool == 'download_file_content' else MAX_SMALL_WIRE,
                                  request_id=request_id, tool=tool)
        return value

    def _exchange(self, endpoint, body, content_type, *, deadline, limit, access_token=None, request_id=None, tool=None):
        try:
            return self._read(endpoint, body, content_type, deadline, limit, access_token, request_id, tool)
        except DriveError:
            raise
        except (TimeoutError, socket.timeout):
            raise DriveError('DRIVE_TIMEOUT') from None
        except Exception:
            raise DriveError('DRIVE_UNAVAILABLE') from None

    def _read(self, endpoint, body, content_type, outer_deadline, limit, access_token, request_id, tool):
        deadline = time.monotonic() + MAX_SECONDS
        if outer_deadline is not None:
            if type(outer_deadline) not in (int, float) or not math.isfinite(outer_deadline):
                raise DriveError('DRIVE_TIMEOUT')
            deadline = min(deadline, outer_deadline)
        def remaining():
            left = deadline - time.monotonic()
            if left <= 0:
                raise DriveError('DRIVE_TIMEOUT')
            return left
        host, path = _ENDPOINTS[endpoint]
        addresses = tuple(self.resolver(host, timeout=min(3, remaining())))
        if not 1 <= len(addresses) <= 16:
            raise DriveError('DRIVE_UNAVAILABLE')
        addresses = tuple(public_ip(address) for address in addresses)
        address = addresses[0]
        remaining()  # A DNS reply after the deadline cannot open even a socket.
        headers = (f'POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: {content_type}\r\n'
                   f'Content-Length: {len(body)}\r\nAccept-Encoding: identity\r\nConnection: close\r\n')
        if endpoint == 'drive':
            headers += (f'Authorization: Bearer {access_token}\r\nAccept: application/json, text/event-stream\r\n'
                        f'MCP-Protocol-Version: {PROTOCOL_VERSION}\r\nMcp-Method: tools/call\r\nMcp-Name: {tool}\r\n')
        else:
            headers += 'Accept: application/json\r\n'
        wire = headers.encode('ascii') + b'\r\n' + body
        raw = socket.socket(socket.AF_INET6 if ':' in address else socket.AF_INET, socket.SOCK_STREAM)
        try:
            raw.settimeout(remaining())
            raw.connect((address, 443))
            raw.settimeout(remaining())
            with self.context.wrap_socket(raw, server_hostname=host) as secured:
                if public_ip(secured.getpeername()[0]) != address:
                    raise DriveError('DRIVE_UNAVAILABLE')
                secured.settimeout(remaining())
                secured.sendall(wire)
                class DeadlineReader(io.RawIOBase):
                    received = 0
                    def readable(self):
                        return True
                    def readinto(self, buffer):
                        secured.settimeout(remaining())
                        allowance = limit + 16384 - self.received
                        if allowance <= 0:
                            raise DriveError('DRIVE_TOO_LARGE')
                        chunk = secured.recv(min(len(buffer), allowance))
                        self.received += len(chunk)
                        buffer[:len(chunk)] = chunk
                        return len(chunk)
                class HeaderReader(io.BufferedReader):
                    header_bytes = 0
                    reading_headers = True
                    def readline(self, size=-1):
                        if not self.reading_headers:
                            return super().readline(size)
                        cap = 16385 - self.header_bytes
                        if cap <= 0:
                            raise DriveError('DRIVE_CONTENT_INVALID')
                        line = super().readline(cap if size < 0 else min(size, cap))
                        self.header_bytes += len(line)
                        if self.header_bytes > 16384 or line and not line.endswith(b'\r\n'):
                            raise DriveError('DRIVE_CONTENT_INVALID')
                        if line not in (b'', b'\r\n') and not line.startswith(b'HTTP/'):
                            if not re.fullmatch(rb'[!#$%&\x27*+.^_`|~0-9A-Za-z-]+:[\x09\x20-\x7e]*\r\n', line):
                                raise DriveError('DRIVE_CONTENT_INVALID')
                        return line
                reader = HeaderReader(DeadlineReader())
                class ResponseSocket:
                    def makefile(self, *args, **kwargs):
                        return reader
                response = http.client.HTTPResponse(ResponseSocket())
                try:
                    response.begin()
                    reader.reading_headers = False
                    if response.status == 401:
                        raise DriveError('AUTH_REQUIRED')
                    if response.status == 403:
                        raise DriveError('DRIVE_PERMISSION_DENIED')
                    if response.status == 429:
                        raise DriveError('DRIVE_QUOTA')
                    if response.status not in ({200, 400} if endpoint != 'drive' else {200, 400, 404}):
                        raise DriveError('DRIVE_UNAVAILABLE')
                    lengths = response.headers.get_all('Content-Length', [])
                    transfer = response.headers.get_all('Transfer-Encoding', [])
                    types = response.headers.get_all('Content-Type', [])
                    encoding = response.headers.get_all('Content-Encoding', [])
                    if (len(lengths) > 1 or len(transfer) > 1 or lengths and transfer
                            or lengths and not re.fullmatch('[0-9]{1,12}', lengths[0])
                            or transfer and transfer[0].lower() != 'chunked'
                            or len(types) > 1 or len(encoding) > 1
                            or encoding and encoding[0].lower() != 'identity'):
                        raise DriveError('DRIVE_CONTENT_INVALID')
                    if lengths and int(lengths[0]) > limit:
                        raise DriveError('DRIVE_TOO_LARGE')
                    media = types[0].split(';', 1)[0].strip().lower() if types else ''
                    if endpoint == 'drive' and media == 'text/event-stream':
                        value, received = self._sse(response, request_id, limit, remaining)
                        if lengths and received != int(lengths[0]):
                            raise DriveError('DRIVE_CONTENT_INVALID')
                        if response.status != 200:
                            raise DriveError('DRIVE_UNAVAILABLE')
                        return response.status, value
                    if media != 'application/json' and not (endpoint == 'revoke' and response.status == 200):
                        raise DriveError('DRIVE_CONTENT_INVALID')
                    payload = response.read(limit + 1)
                    remaining()
                    if len(payload) > limit:
                        raise DriveError('DRIVE_TOO_LARGE')
                    if lengths and len(payload) != int(lengths[0]):
                        raise DriveError('DRIVE_CONTENT_INVALID')
                    if endpoint != 'drive':
                        if payload and media != 'application/json':
                            raise DriveError('DRIVE_CONTENT_INVALID')
                        return response.status, payload
                    result = _rpc_message(_json(payload), request_id)
                    if result is None:
                        raise DriveError('DRIVE_CONTENT_INVALID')
                    if response.status != 200:
                        raise DriveError('DRIVE_UNAVAILABLE')
                    return response.status, result
                finally:
                    response.close()
        finally:
            raw.close()

    @staticmethod
    def _sse(response, request_id, limit, remaining):
        received, notifications, data = 0, 0, []
        first = True
        while True:
            line = response.readline(limit - received + 1)
            received += len(line)
            remaining()
            if received > limit:
                raise DriveError('DRIVE_TOO_LARGE')
            if not line:
                raise DriveError('DRIVE_CONTENT_INVALID')
            if first:
                line = line.removeprefix(b'\xef\xbb\xbf')
                first = False
            if line in (b'\n', b'\r\n'):
                if not data:
                    continue
                value = _rpc_message(_json(b'\n'.join(data)), request_id)
                data = []
                if value is not None:
                    return value, received  # Close the request-scoped stream; no resume/retry.
                notifications += 1
                if notifications > 32:
                    raise DriveError('DRIVE_CONTENT_INVALID')
                continue
            if not line.endswith(b'\n'):
                raise DriveError('DRIVE_CONTENT_INVALID')
            line = line.rstrip(b'\r\n')
            if line.startswith(b':'):
                continue
            name, separator, value = line.partition(b':')
            if value.startswith(b' '):
                value = value[1:]
            if name == b'data' and separator:
                data.append(value)
            elif name not in {b'event', b'id', b'retry'}:
                raise DriveError('DRIVE_CONTENT_INVALID')


class DriveMCP:
    """Read the current bytes of one exact file; approval/custody are separate."""
    def __init__(self, https=None):
        self.https = https if https is not None else GoogleHTTPS()

    def metadata(self, file_id, access_token, *, deadline=None):
        _file_id(file_id)
        value = self.https.post_mcp('get_file_metadata', {'fileId': file_id,
            'excludeContentSnippets': True, 'includeRichMetadata': False, 'includeExternalityState': False},
            _token(access_token), deadline=deadline)
        if not isinstance(value, dict) or value.get('id') != file_id:
            raise DriveError('DRIVE_FILE_CHANGED')
        mime = value.get('mimeType')
        if not isinstance(mime, str) or mime not in _TYPES | {_DOC}:
            raise DriveError('DRIVE_FORMAT_UNSUPPORTED')
        if value.get('trashed', False) is not False or value.get('shortcutDetails'):
            raise DriveError('DRIVE_PERMISSION_DENIED')
        title = _bounded_string(value.get('title'), 4096, required=True)
        size = value.get('fileSize')
        if mime != _DOC:
            if not isinstance(size, str) or not re.fullmatch('[0-9]{1,12}', size):
                raise DriveError('DRIVE_CONTENT_INVALID')
            size = int(size)
            if size > (MAX_PDF_RAW if mime == 'application/pdf' else MAX_TEXT_RAW):
                raise DriveError('DRIVE_TOO_LARGE')
        else:
            size = None  # A Google Doc's export length is not its native size.
        result = {'id': file_id, 'title': title, 'mime_type': mime, 'bytes': size}
        for source, target in (('etag', 'etag'), ('modifiedTime', 'modified_time')):
            field = value.get(source, '')
            result[target] = _bounded_string(field, 1024)
        return result

    def download(self, file_id, access_token, *, deadline=None):
        # One aggregate acquisition budget, shared across metadata and content.
        limit = time.monotonic() + 20
        if deadline is not None:
            if type(deadline) not in (int, float) or not math.isfinite(deadline):
                raise DriveError('DRIVE_TIMEOUT')
            limit = min(limit, deadline)
        before = self.metadata(file_id, access_token, deadline=limit)
        native = before['mime_type'] == _DOC
        arguments = {'fileId': file_id}
        expected_type = 'text/plain' if native else before['mime_type']
        if native:
            arguments['exportMimeType'] = 'text/plain'
        value = self.https.post_mcp('download_file_content', arguments, _token(access_token), deadline=limit)
        if not isinstance(value, dict) or set(value) != {'id', 'title', 'mimeType', 'content'}:
            raise DriveError('DRIVE_CONTENT_INVALID')
        if value['id'] != file_id or value['mimeType'] != expected_type or value['title'] != before['title']:
            raise DriveError('DRIVE_FILE_CHANGED')
        encoded = value['content']
        maximum = MAX_PDF_RAW if expected_type == 'application/pdf' else MAX_TEXT_RAW
        if not isinstance(encoded, str) or len(encoded) > ((maximum + 2) // 3) * 4:
            raise DriveError('DRIVE_TOO_LARGE')
        try:
            raw = base64.b64decode(encoded, validate=True)
            if base64.b64encode(raw).decode('ascii') != encoded:
                raise ValueError()
        except (ValueError, binascii.Error):
            raise DriveError('DRIVE_CONTENT_INVALID') from None
        if len(raw) > maximum:
            raise DriveError('DRIVE_TOO_LARGE')
        if not native and len(raw) != before['bytes']:
            raise DriveError('DRIVE_FILE_CHANGED')
        if time.monotonic() >= limit:
            raise DriveError('DRIVE_TIMEOUT')
        # These observations preceded the unpinned latest-byte download. They
        # are not its exact revision identity or an atomic change-detection fence.
        # The caller's raw/text hashes identify the bytes actually supplied.
        return {'id': file_id, 'title': before['title'], 'media_type': expected_type, 'raw': raw,
                'source_mime_type': before['mime_type'], 'metadata_etag_before': before['etag'],
                'metadata_modified_time_before': before['modified_time']}
