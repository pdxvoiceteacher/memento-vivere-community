"""Real HTTP framing/parser with fake DNS, numeric socket and TLS boundaries.

No external connection, real document, credential or model is used. TLS mocks
test hostname/pin plumbing, not a real network certificate negotiation.
"""
from contextlib import ExitStack
import os
import socket
import ssl
import unittest
from unittest.mock import patch

from integrations.chatgpt.memento_events import source_https as https
from integrations.chatgpt.memento_events.source_documents import SourceError


class FakeRaw:
    def __init__(self):
        self.connected, self.timeouts, self.closed = [], [], False

    def settimeout(self, value):
        self.timeouts.append(value)

    def connect(self, destination):
        self.connected.append(destination)

    def close(self):
        self.closed = True


class FakeTLS:
    def __init__(self, response, peer='8.8.8.8'):
        self.response, self.peer, self.position = response, peer, 0
        self.sent, self.timeouts, self.closed = [], [], False

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.closed = True

    def getpeername(self):
        return self.peer, 443

    def settimeout(self, value):
        self.timeouts.append(value)

    def sendall(self, value):
        self.sent.append(value)

    def recv(self, size):
        chunk = self.response[self.position:self.position+size]
        self.position += len(chunk)
        return chunk


class FakeContext:
    def __init__(self, secured):
        self.secured = secured
        self.wraps, self.minimum_version = [], None

    def wrap_socket(self, raw, *, server_hostname):
        self.wraps.append((raw, server_hostname))
        return self.secured


def wire(body=b'Use cobalt.', headers=None, status='200 OK'):
    headers = [('Content-Type', 'text/plain'), ('Content-Length', str(len(body)))] if headers is None else headers
    return ('HTTP/1.1 ' + status + '\r\n' + ''.join(k+': '+v+'\r\n' for k, v in headers)
            + '\r\n').encode('ascii') + body


class SourceHTTPSTests(unittest.TestCase):
    def call(self, response=None, *, addresses=('8.8.8.8',), peer='8.8.8.8',
             url='https://docs.example.org/context.txt', deadline=None, resolver_action=None,
             clock=None):
        self.raw = FakeRaw()
        self.secured = FakeTLS(response if response is not None else wire(), peer)
        self.context = FakeContext(self.secured)
        self.resolved = []
        def resolver(host, *, timeout):
            self.resolved.append((host, timeout))
            if resolver_action:
                resolver_action()
            return addresses
        with ExitStack() as stack:
            self.socket_factory = stack.enter_context(patch.object(https.socket, 'socket', return_value=self.raw))
            stack.enter_context(patch.object(https.ssl, 'create_default_context', return_value=self.context))
            # Any implicit hostname redial/second DNS lookup is a test failure.
            stack.enter_context(patch.object(https.socket, 'getaddrinfo', side_effect=AssertionError('NO_SECOND_DNS')))
            if clock is not None:
                stack.enter_context(patch.object(https.time, 'monotonic', side_effect=clock))
            return https.PublicDocumentHTTPS(resolver=resolver)(url, deadline=deadline)

    def denied(self, code, *args, **kwargs):
        with self.assertRaises(SourceError) as caught:
            self.call(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)
        self.assertNotIn('context.txt', str(caught.exception))
        return caught.exception

    def test_public_numeric_pin_hostname_tls_and_anonymous_request(self):
        with patch.dict(os.environ, {'HTTPS_PROXY': 'http://127.0.0.1:9', 'HTTP_PROXY': 'http://127.0.0.1:9'}):
            result = self.call(url='https://docs.example.org/context.txt?edition=2')
        self.assertEqual(result, (b'Use cobalt.', 'text/plain'))
        self.assertEqual(self.raw.connected, [('8.8.8.8', 443)])
        self.socket_factory.assert_called_once_with(socket.AF_INET, socket.SOCK_STREAM)
        self.assertEqual(len(self.resolved), 1)
        self.assertEqual(self.resolved[0][0], 'docs.example.org')
        self.assertLessEqual(self.resolved[0][1], 3)
        self.assertEqual(self.context.wraps, [(self.raw, 'docs.example.org')])
        self.assertEqual(self.context.minimum_version, ssl.TLSVersion.TLSv1_2)
        self.assertEqual(len(self.secured.sent), 1)
        request = self.secured.sent[0]
        self.assertTrue(request.startswith(b'GET /context.txt?edition=2 HTTP/1.1\r\nHost: docs.example.org\r\n'))
        self.assertNotIn(b'Authorization:', request)
        self.assertNotIn(b'Cookie:', request)
        self.assertNotIn(b'Proxy-', request)
        self.assertTrue(request.endswith(b'Connection: close\r\n\r\n'))
        self.assertTrue(self.raw.closed and self.secured.closed)

    def test_default_tls_context_requires_certificate_and_hostname_validation(self):
        adapter = https.PublicDocumentHTTPS(resolver=lambda *a, **k: ())
        self.assertTrue(adapter.context.check_hostname)
        self.assertEqual(adapter.context.verify_mode, ssl.CERT_REQUIRED)
        self.assertEqual(adapter.context.minimum_version, ssl.TLSVersion.TLSv1_2)

    def test_private_mixed_empty_and_excess_dns_answers_refused_before_connect(self):
        for addresses in ((), ('127.0.0.1',), ('8.8.8.8', '10.0.0.1'), ('169.254.169.254',),
                          ('8.8.8.8',)*17, ('::1',), ('::ffff:8.8.8.8',)):
            with self.subTest(addresses=addresses):
                self.denied('SOURCE_HTTPS_UNAVAILABLE', addresses=addresses)
                self.socket_factory.assert_not_called()
                self.assertEqual(self.raw.connected, [])
                self.assertEqual(self.secured.sent, [])

    def test_ipv6_pin_and_changed_peer_refusal(self):
        address = '2606:4700:4700::1111'
        self.assertEqual(self.call(addresses=(address,), peer=address), (b'Use cobalt.', 'text/plain'))
        self.socket_factory.assert_called_once_with(socket.AF_INET6, socket.SOCK_STREAM)
        self.assertEqual(self.raw.connected, [(address, 443)])
        self.denied('SOURCE_HTTPS_UNAVAILABLE', peer='1.1.1.1')
        self.assertEqual(self.secured.sent, [])
        self.assertTrue(self.raw.closed)

    def test_unsafe_reference_is_not_resolved_or_connected(self):
        for url in ('http://docs.example.org/context.txt', 'https://user:password@docs.example.org/context.txt',
                    'https://127.0.0.1/context.txt', 'https://docs.example.org:8443/context.txt',
                    'https://docs.example.org/context.txt#part', 'https://docs.example.org/context\r\n.txt'):
            with self.subTest(url=url):
                self.denied('SOURCE_HTTPS_UNAVAILABLE', url=url)
                self.assertEqual(self.resolved, [])
                self.socket_factory.assert_not_called()

    def test_redirect_auth_and_other_status_are_not_retried_or_followed(self):
        for status, expected in (('301 Moved', 'SOURCE_HTTPS_UNAVAILABLE'),
                                 ('302 Found', 'SOURCE_HTTPS_UNAVAILABLE'),
                                 ('307 Temporary Redirect', 'SOURCE_HTTPS_UNAVAILABLE'),
                                 ('401 Unauthorized', 'SOURCE_AUTH_REQUIRED'),
                                 ('403 Forbidden', 'SOURCE_AUTH_REQUIRED'),
                                 ('404 Not Found', 'SOURCE_HTTPS_UNAVAILABLE'),
                                 ('500 Failed', 'SOURCE_HTTPS_UNAVAILABLE')):
            with self.subTest(status=status):
                self.denied(expected, wire(headers=[('Location', 'https://other.example.org/context.txt')], status=status))
                self.assertEqual(len(self.raw.connected), 1)
                self.assertEqual(len(self.resolved), 1)
                self.assertEqual(len(self.secured.sent), 1)
                self.assertTrue(self.raw.closed and self.secured.closed)

    def test_duplicate_ambiguous_framing_and_content_encoding_are_refused(self):
        base = [('Content-Type', 'text/plain')]
        variants = [base+[('Content-Length', '1'), ('Content-Length', '1')],
                    base+[('Content-Length', '1'), ('Transfer-Encoding', 'chunked')],
                    base+[('Content-Length', '-1')], base+[('Content-Length', '1, 1')],
                    base+[('Transfer-Encoding', 'gzip')],
                    base+[('Transfer-Encoding', 'chunked'), ('Transfer-Encoding', 'chunked')],
                    base+[('Content-Encoding', 'gzip')],
                    base+[('Content-Encoding', 'identity'), ('Content-Encoding', 'identity')],
                    [('Content-Length', '1')], base+[('Content-Type', 'text/plain')]]
        for headers in variants:
            with self.subTest(headers=headers):
                self.denied('SOURCE_HTTPS_UNAVAILABLE', wire(b'x', headers))
                self.assertEqual(len(self.secured.sent), 1)
        self.denied('SOURCE_FORMAT_UNSUPPORTED', wire(b'binary', [('Content-Type', 'application/octet-stream')]))

    def test_pdf_transport_has_separate_raw_cap_without_expanding_text_limit(self):
        # Transport only: parsing and native resource guards are exercised by
        # test_source_pdf and the composed PDF reminder journey.
        payload = b'%PDF-' + b'x' * https.MAX_BODY
        self.assertEqual(self.call(wire(payload, [('Content-Type', 'application/pdf'),
            ('Content-Length', str(len(payload)))])), (payload, 'application/pdf'))
        self.denied('SOURCE_TOO_LARGE', wire(b'', [('Content-Type', 'application/pdf'),
            ('Content-Length', str(https.MAX_PDF_BODY + 1))]))
        self.denied('SOURCE_TOO_LARGE', wire(payload))

    def test_truncated_declared_body_and_chunked_body_are_refused(self):
        self.denied('SOURCE_HTTPS_UNAVAILABLE', wire(b'short', [('Content-Type', 'text/plain'), ('Content-Length', '50')]))
        self.denied('SOURCE_HTTPS_UNAVAILABLE', wire(b'5\r\nabc', [('Content-Type', 'text/plain'), ('Transfer-Encoding', 'chunked')]))
        valid = wire(b'4\r\nRule\r\n0\r\n\r\n', [('Content-Type', 'text/markdown'), ('Transfer-Encoding', 'chunked')])
        self.assertEqual(self.call(valid), (b'Rule', 'text/markdown'))

    def test_raw_body_and_header_bounds_are_enforced_without_truncation(self):
        self.denied('SOURCE_TOO_LARGE', wire(b'', [('Content-Type', 'text/plain'), ('Content-Length', str(https.MAX_BODY+1))]))
        self.denied('SOURCE_TOO_LARGE', wire(b'x'*(https.MAX_BODY+1), [('Content-Type', 'text/plain')]))
        self.denied('SOURCE_HTTPS_UNAVAILABLE', wire(b'x', [('Content-Type', 'text/plain'), ('X-Large', 'x'*16384)]))
        payload = b'x'*https.MAX_BODY
        self.assertEqual(self.call(wire(payload)), (payload, 'text/plain'))

    def test_malformed_header_line_is_refused_by_real_parser_wrapper(self):
        for raw in (b'HTTP/1.1 200 OK\nContent-Type: text/plain\n\nx',
                    b'HTTP/1.1 200 OK\r\nBad Header: x\r\nContent-Type: text/plain\r\n\r\nx',
                    b'HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n folded\r\n\r\nx'):
            with self.subTest(raw=raw):
                self.denied('SOURCE_HTTPS_UNAVAILABLE', raw)

    def test_outer_deadline_and_resolver_time_consume_same_total_budget(self):
        self.denied('SOURCE_READ_TIMEOUT', deadline=9.0, clock=lambda: 10.0)
        self.assertEqual(self.resolved, [])
        self.socket_factory.assert_not_called()
        now = [100.0]
        def expired():
            now[0] = 109.0
        self.denied('SOURCE_READ_TIMEOUT', resolver_action=expired, clock=lambda: now[0])
        self.assertEqual(len(self.resolved), 1)
        self.assertEqual(self.raw.connected, [])
        self.assertEqual(self.secured.sent, [])
        self.assertTrue(self.raw.closed)


if __name__ == '__main__':
    unittest.main()
