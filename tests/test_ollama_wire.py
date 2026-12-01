"""Actual local HTTP against disposable simulated Ollama, never model inference.

Only this test remaps the fixed production port to its own ephemeral loopback
socket. No public listener, port 11434, key, download or real Ollama is used.
Run standalone, outside runners that deliberately prohibit all socket calls.
"""
from contextlib import contextmanager, nullcontext
from datetime import timedelta
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import socket
import sys
import threading
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if __name__ == '__main__':
    sys.path[:0] = [str(ROOT), str(ROOT/'src'), str(ROOT/'tests')]

from integrations.chatgpt.memento_events.ollama_local import LocalOllama, LoopbackOllama, OllamaUnavailable

REAL_CONNECTION = http.client.HTTPConnection


class QuietServer(ThreadingHTTPServer):
    daemon_threads = True
    def handle_error(self, request, client_address):
        # Fault modes intentionally close sockets. No body/error text is logged.
        pass


@contextmanager
def simulated_wire(mode='ok'):
    observations = []

    class Handler(BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'
        def log_message(self, *args):
            pass

        def handle_request(self):
            size = int(self.headers.get('Content-Length', '0'))
            if not 0 <= size <= 1048576:
                raise ValueError('fixture request bound')
            raw = self.rfile.read(size)
            body = json.loads(raw) if raw else None
            observations.append({'method': self.command, 'path': self.path, 'body': body,
                                 'headers': dict(self.headers)})
            if self.path == '/api/tags':
                value = {'models': [{'name': 'fixture:latest', 'digest': '3'*64, 'size': 4096}]}
            elif self.path == '/api/show':
                value = {'model_info': {'general.architecture': 'fixture'}, 'details': {'format': 'gguf'}}
            elif self.path == '/api/chat':
                if mode == 'lost':
                    self.connection.shutdown(socket.SHUT_RDWR)
                    self.connection.close()
                    return
                if mode == 'redirect':
                    self.send_response(307)
                    self.send_header('Location', 'https://must-not-be-followed.invalid/secret')
                    self.send_header('Content-Length', '0')
                    self.end_headers()
                    return
                if mode == 'error':
                    self.send_response(500)
                    self.send_header('Content-Length', '0')
                    self.end_headers()
                    return
                value = {'model': 'fixture:latest', 'done': True,
                         'message': {'role': 'assistant', 'content': 'Fixture model response, no source use.'}}
                if mode == 'remote':
                    value['remote_host'] = 'https://must-not-be-used.invalid'
            else:
                raise ValueError('unexpected fixture route')
            payload = json.dumps(value).encode()
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            truncated = mode == 'length-long' and self.path == '/api/chat'
            self.send_header('Content-Length', str(len(payload)+(17 if truncated else 0)))
            self.end_headers()
            self.wfile.write(payload)
            self.wfile.flush()
            if truncated:
                self.close_connection = True

        do_GET = handle_request
        do_POST = handle_request

    server = QuietServer(('127.0.0.1', 0), Handler)
    thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': .01}, daemon=True)
    thread.start()
    targets = []

    def remapped(host, port, *, timeout):
        # The production caller must remain fixed even in this test.
        if (host, port) != ('127.0.0.1', 11434):
            raise AssertionError('non-fixed production origin')
        targets.append((host, port))
        return REAL_CONNECTION('127.0.0.1', server.server_port, timeout=timeout)

    try:
        with patch('integrations.chatgpt.memento_events.ollama_local.http.client.HTTPConnection', remapped):
            yield observations, targets
    finally:
        server.shutdown()
        server.server_close()
        thread.join(2)
        if thread.is_alive():
            raise AssertionError('fixture listener did not stop')


class OllamaWireTests(unittest.TestCase):
    def test_real_http_inspect_and_chat_under_body_admission(self):
        transport = LoopbackOllama()
        admission = []
        @contextmanager
        def before_write():
            admission.append('admitted')
            yield
            admission.append('body-written')
        with simulated_wire() as (observations, targets):
            self.assertEqual(transport.inspect('fixture'), {'model': 'fixture:latest', 'digest': '3'*64})
            message = [{'role': 'user', 'content': 'Harmless exact fixture prompt 🎵'}]
            result = transport.chat('fixture:latest', message, before_write)
        self.assertEqual(result, 'Fixture model response, no source use.')
        self.assertEqual(admission, ['admitted', 'body-written'])
        self.assertEqual([row['path'] for row in observations], ['/api/tags', '/api/show', '/api/chat'])
        self.assertEqual(observations[2]['body']['messages'], message)
        self.assertFalse(observations[2]['body']['stream'])
        self.assertNotIn('tools', observations[2]['body'])
        for row in observations:
            self.assertFalse(any(key.lower() in ('authorization', 'cookie', 'oai-sites-authorization')
                                 for key in row['headers']))
        self.assertEqual(targets, [('127.0.0.1', 11434)] * 3)

    def test_redirect_error_lost_reply_and_remote_reply_do_not_retry(self):
        for mode in ('redirect', 'error', 'lost', 'remote', 'length-long'):
            with self.subTest(mode=mode), simulated_wire(mode) as (observations, targets):
                with self.assertRaises(OllamaUnavailable) as caught:
                    LoopbackOllama().chat('fixture:latest', [{'role': 'user', 'content': 'Harmless fixture'}], nullcontext)
                self.assertIn(str(caught.exception), ('OLLAMA_RESPONSE_REJECTED', 'OLLAMA_UNAVAILABLE', 'LOCAL_MODEL_ONLY'))
                self.assertEqual(len(observations), 1)
                self.assertEqual(targets, [('127.0.0.1', 11434)])


class OllamaWireComposedTests(unittest.IsolatedAsyncioTestCase):
    """Real UI approval/cadence/LocalPull/HTTP; only the model host is simulated."""
    async def asyncSetUp(self):
        from integrations.chatgpt.memento_events.test_local_ui import LocalUITests
        from test_cadence_delivery import Clock
        await LocalUITests.asyncSetUp(self)
        # Unlike the listener-free suites, this standalone file explicitly owns
        # one ephemeral loopback fixture. Never change production network guards.
        self.connect.stop()
        self.bind.stop()
        self.clock = Clock()
        self.editor.scheduler.clock = self.clock

    def hidden(self, *args, **kwargs):
        from integrations.chatgpt.memento_events.test_local_ui import LocalUITests
        return LocalUITests.hidden(self, *args, **kwargs)

    async def post(self, *args, **kwargs):
        from integrations.chatgpt.memento_events.test_local_ui import LocalUITests
        return await LocalUITests.post(self, *args, **kwargs)

    async def draft(self, *args, **kwargs):
        from integrations.chatgpt.memento_events.test_local_ui import LocalUITests
        return await LocalUITests.draft(self, *args, **kwargs)

    def approve_fields(self, *args, **kwargs):
        from integrations.chatgpt.memento_events.test_local_ui import LocalUITests
        return LocalUITests.approve_fields(self, *args, **kwargs)

    async def test_truncated_real_http_reply_is_spent_after_consumer_reopen(self):
        from integrations.chatgpt.memento_events.test_local_ui import LocalUITests
        from integrations.chatgpt.memento_events.local_ui import create_app
        await LocalUITests.approve(self, await self.draft('Harmless bounded wire qualification'))
        await LocalUITests.confirm_schedule(self, {'cadence': 'once', 'time': '', 'timezone': '',
            'once_at': (self.clock.now+timedelta(minutes=1)).isoformat(), 'schedule_sha256': ''})
        with simulated_wire('length-long') as (observations, targets):
            consumer = LocalOllama(self.editor)
            review = consumer.review('fixture')
            consumer.approve('fixture', review['confirmation_sha256'])
            self.clock.now += timedelta(minutes=1)
            self.assertEqual(consumer.run_due()['status'], 'UNKNOWN')
            item = consumer.status()['attempts'][0]
            self.assertEqual(item['receipt'], 'NOT_ESTABLISHED')
            self.assertIsNone(item['response'])
            # Reopen actual durable state with a new editor and consumer. The
            # separate fake-host test covers a genuinely fresh Python process.
            reopened = LocalOllama(create_app(self.root, clock=self.clock).state.editor)
            self.assertEqual(reopened.run_due()['status'], 'NOT_DUE_OR_ALREADY_ATTEMPTED')
            self.assertEqual(len([row for row in observations if row['path'] == '/api/chat']), 1)


if __name__ == '__main__':
    unittest.main()
