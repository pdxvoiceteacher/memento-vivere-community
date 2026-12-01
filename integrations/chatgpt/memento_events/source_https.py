"""Anonymous document GET using the maintained public-IP/DNS/TLS boundary.

No redirects, cookies, credentials, proxy lookup, subresources or retries.
This does not reuse a browser or a private Library connector's authorization.
"""
import http.client
import io
import re
import socket
import ssl
import time

from .delivery import callback_parts, public_ip
from .subscription_callbacks import bounded_resolve

MAX_BODY = 131072
MAX_PDF_BODY = 8 * 1024 * 1024
ALLOWED_TYPES = {'text/plain', 'text/markdown', 'text/x-markdown', 'text/html',
                 'text/csv', 'application/json', 'application/pdf',
                 'application/vnd.openxmlformats-officedocument.wordprocessingml.document'}


class PublicDocumentHTTPS:
    def __init__(self, *, resolver=bounded_resolve):
        self.resolver = resolver
        self.context = ssl.create_default_context()
        self.context.minimum_version = ssl.TLSVersion.TLSv1_2

    def __call__(self, reference, *, deadline=None):
        from .source_documents import SourceError
        try:
            return self._read(reference, deadline)
        except SourceError:
            raise
        except Exception:
            raise SourceError('SOURCE_HTTPS_UNAVAILABLE') from None

    def _read(self, reference, outer_deadline):
        from .source_documents import SourceError
        parsed = callback_parts(reference)
        # Fragments cannot be validated as a requested excerpt. Encoded secrets
        # or browser credentials are never obtained or added by this reader.
        deadline = min(time.monotonic() + 8, outer_deadline) if outer_deadline is not None else time.monotonic() + 8

        def remaining():
            value = deadline - time.monotonic()
            if value <= 0:
                raise SourceError('SOURCE_READ_TIMEOUT')
            return value

        addresses = tuple(self.resolver(parsed.hostname, timeout=min(3, remaining())))
        if not 1 <= len(addresses) <= 16:
            raise SourceError('SOURCE_HTTPS_UNAVAILABLE')
        addresses = tuple(public_ip(address) for address in addresses)
        address = addresses[0]
        target = (parsed.path or '/') + ('?' + parsed.query if parsed.query else '')
        wire = (f'GET {target} HTTP/1.1\r\nHost: {parsed.netloc}\r\n'
                'Accept: text/plain, text/markdown, text/html, text/csv, application/json, application/pdf, '
                'application/vnd.openxmlformats-officedocument.wordprocessingml.document\r\n'
                'Accept-Encoding: identity\r\nConnection: close\r\n\r\n').encode('ascii')
        raw = socket.socket(socket.AF_INET6 if ':' in address else socket.AF_INET, socket.SOCK_STREAM)
        try:
            raw.settimeout(remaining())
            raw.connect((address, 443))  # Numeric public pin, no second DNS lookup.
            raw.settimeout(remaining())
            with self.context.wrap_socket(raw, server_hostname=parsed.hostname) as secured:
                if public_ip(secured.getpeername()[0]) != address:
                    raise SourceError('SOURCE_HTTPS_UNAVAILABLE')
                secured.settimeout(remaining())
                secured.sendall(wire)

                class DeadlineReader(io.RawIOBase):
                    received = 0
                    def readable(self):
                        return True
                    def readinto(self, buffer):
                        secured.settimeout(remaining())
                        allowance = MAX_PDF_BODY + 16384 - self.received
                        if allowance <= 0:
                            raise SourceError('SOURCE_TOO_LARGE')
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
                            raise SourceError('SOURCE_HTTPS_UNAVAILABLE')
                        line = super().readline(cap if size < 0 else min(size, cap))
                        self.header_bytes += len(line)
                        if self.header_bytes > 16384 or line and not line.endswith(b'\r\n'):
                            raise SourceError('SOURCE_HTTPS_UNAVAILABLE')
                        if line not in (b'', b'\r\n') and not line.startswith(b'HTTP/'):
                            if not re.fullmatch(rb'[!#$%&\x27*+.^_`|~0-9A-Za-z-]+:[\x09\x20-\x7e]*\r\n', line):
                                raise SourceError('SOURCE_HTTPS_UNAVAILABLE')
                        return line

                reader = HeaderReader(DeadlineReader())
                class ResponseSocket:
                    def makefile(self, *args, **kwargs):
                        return reader
                response = http.client.HTTPResponse(ResponseSocket())
                try:
                    response.begin()
                    reader.reading_headers = False
                    if response.status in (401, 403):
                        raise SourceError('SOURCE_AUTH_REQUIRED')
                    if response.status != 200:
                        raise SourceError('SOURCE_HTTPS_UNAVAILABLE')
                    lengths = response.headers.get_all('Content-Length', [])
                    transfer = response.headers.get_all('Transfer-Encoding', [])
                    types = response.headers.get_all('Content-Type', [])
                    encodings = response.headers.get_all('Content-Encoding', [])
                    if (len(lengths) > 1 or len(transfer) > 1 or lengths and transfer
                            or lengths and not re.fullmatch('[0-9]{1,12}', lengths[0])
                            or transfer and transfer[0].lower() != 'chunked'
                            or len(types) != 1 or len(encodings) > 1
                            or encodings and encodings[0].lower() != 'identity'):
                        raise SourceError('SOURCE_HTTPS_UNAVAILABLE')
                    media_type = types[0].split(';', 1)[0].strip().lower()
                    if media_type not in ALLOWED_TYPES:
                        raise SourceError('SOURCE_FORMAT_UNSUPPORTED')
                    body_limit = MAX_PDF_BODY if media_type == 'application/pdf' else MAX_BODY
                    if lengths and int(lengths[0]) > body_limit:
                        raise SourceError('SOURCE_TOO_LARGE')
                    payload = response.read(body_limit + 1)
                    remaining()
                    if len(payload) > body_limit:
                        raise SourceError('SOURCE_TOO_LARGE')
                    if lengths and len(payload) != int(lengths[0]):
                        raise SourceError('SOURCE_HTTPS_UNAVAILABLE')
                    return payload, media_type
                finally:
                    response.close()
        finally:
            raw.close()
