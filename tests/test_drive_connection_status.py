"""Composed Drive status with real ephemeral loopback and disposable editor.

DriveAuth, DriveManager, DriveUI and ASGI forms are maintained consumers. The
browser, clock, Google token/metadata endpoints and Windows protected storage
are explicitly simulated; no owner data, Google service or local model is used.
The native loopback listener is exercised, not a hand-created auth phase.
"""
import asyncio
from copy import deepcopy
import http.client
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from urllib.parse import parse_qs, urlencode, urlsplit

import httpx

import test_drive_ui as ui_fixture
import test_ollama_ui as editor_fixture
from integrations.chatgpt.memento_events.drive_auth import DriveAuth, DRIVE_FILE_SCOPE
from integrations.chatgpt.memento_events.drive_connection import DriveManager
from integrations.chatgpt.memento_events.local_ui import create_app


CLIENT = 'test-memento-desktop.apps.googleusercontent.com'
ACCESS = 'FAKE_STATUS_ACCESS_TOKEN_ONLY'
REFRESH = 'FAKE_STATUS_REFRESH_TOKEN_ONLY'
CODE = 'FAKE_STATUS_AUTHORIZATION_CODE_ONLY'
FILE_ID = 'FAKE_STATUS_SELECTED_FILE_ONLY'


class GoogleBoundary:
    """Fixed fake token and metadata endpoints; never an HTTP transport."""
    def __init__(self):
        self.calls = []
        self.lose_token_reply = False
        self.token_reply = None

    def post_form(self, endpoint, fields):
        if endpoint != 'token' or fields.get('code') != CODE:
            raise AssertionError('UNEXPECTED_SIMULATED_PROVIDER_ACTION')
        self.calls.append('token')
        if self.lose_token_reply:
            raise TimeoutError('FAKE_TOKEN_REPLY_LOST')
        if self.token_reply is not None:
            return deepcopy(self.token_reply)
        return {'access_token': ACCESS, 'refresh_token': REFRESH,
                'scope': DRIVE_FILE_SCOPE, 'token_type': 'Bearer', 'expires_in': 3600}

    def metadata(self, file_id, access_token):
        if file_id != FILE_ID or access_token != ACCESS:
            raise AssertionError('UNEXPECTED_SIMULATED_METADATA_AUTHORITY')
        self.calls.append('metadata')
        return {'id': FILE_ID, 'title': 'Fake selected document'}


class DriveConnectionStatusTests(unittest.IsolatedAsyncioTestCase):
    """Actual phase transitions and owner forms; simulated provider and custody."""
    post = editor_fixture.OllamaUITests.post

    async def assert_token_failure_stays_spent(self, reply, reason, message):
        self.google.token_reply = reply
        await self.begin()
        before = deepcopy(self.vault.values)
        self.assertEqual(await self.callback(), 400)
        await self.assert_listener_closed()
        pending = self.manager.status()['pending']
        self.assertEqual((pending['state'], pending['error']), ('FAILED', reason))
        for _ in range(2):
            page = await self.client.get('/sources/drive')
            self.assertIn(reason, page.text)
            self.assertIn(message, page.text)
            self.assertNotIn('action="/sources/drive/complete"', page.text)
            self.assertNotIn('FAKE_PRIVATE_PROVIDER_DESCRIPTION', page.text)
            self.assert_unchanged_notes_and_no_secret_ui(page)
        forced = await self.post('/sources/drive/complete', {'attempt_id': self.attempt_id})
        self.assertEqual(forced.status_code, 409, forced.text)
        self.assertEqual(self.google.calls, ['token'])
        self.assertEqual(before, self.vault.values)
        self.assert_no_saved_grant()

    async def test_publisher_rejection_is_specific_without_retry_or_secret_output(self):
        await self.assert_token_failure_stays_spent({
            'error': 'invalid_client', 'error_description': 'FAKE_PRIVATE_PROVIDER_DESCRIPTION',
            'access_token': ACCESS, 'refresh_token': REFRESH},
            'DRIVE_AUTH_CLIENT_REJECTED', 'publisher app configuration')

    async def test_missing_offline_grant_cannot_be_saved_or_retried_on_reopen(self):
        await self.assert_token_failure_stays_spent({
            'access_token': ACCESS, 'scope': DRIVE_FILE_SCOPE,
            'token_type': 'Bearer', 'expires_in': 3600},
            'DRIVE_AUTH_OFFLINE_ACCESS_MISSING', 'returned no refresh token')

    async def asyncSetUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / 'state'
        self.now, self.opened, self.authorizations = [100.0], [], []
        self.vault, self.google = ui_fixture.MemoryVault(), GoogleBoundary()

        def auth_factory(client_id, http, *, client_secret=None):
            authorization = DriveAuth(client_id, http, client_secret=client_secret,
                clock=lambda: self.now[0], open_browser=self.opened.append)
            self.authorizations.append(authorization)
            return authorization

        self.manager = DriveManager(self.root, vault=self.vault, http=self.google,
            transport=self.google, auth_factory=auth_factory,
            clock=lambda: self.now[0], monotonic=lambda: self.now[0])
        self.addCleanup(self.manager.close)
        self.app = create_app(self.root, clock=editor_fixture.Clock(), drive_manager=self.manager)
        self.editor = self.app.state.editor
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=self.app,
            client=('127.0.0.1', 9)), base_url=editor_fixture.BASE)
        self.addAsyncCleanup(self.client.aclose)
        await self.client.get('/')
        configured = await self.post('/sources/drive/configure', {
            'client_id': CLIENT, 'client_secret': '',
            'confirmation': 'CONFIGURE_DESKTOP_CLIENT'})
        self.assertEqual(configured.status_code, 303, configured.text)
        self.notes_before = deepcopy((self.editor.head(), self.editor.schedule()))

    async def begin(self):
        result = await self.post('/sources/drive/connect', {'confirmation': 'CONNECT_SELECTED_FILES'})
        self.assertEqual(result.status_code, 303, result.text)
        self.assertEqual(len(self.opened), 1)
        self.assertEqual(len(self.authorizations), 1)
        self.attempt_id = self.manager.status()['pending']['attempt_id']
        self.params = parse_qs(urlsplit(self.opened[0]).query)
        self.redirect = urlsplit(self.params['redirect_uri'][0])
        self.assertEqual(self.redirect.hostname, '127.0.0.1')
        self.assertNotEqual(self.redirect.port, 8768)
        self.assertEqual(self.manager.status()['pending']['state'], 'WAITING')

    async def callback(self):
        target = '/oauth2/callback?' + urlencode({'state': self.params['state'][0],
            'code': CODE, 'scope': DRIVE_FILE_SCOPE, 'picked_file_ids': FILE_ID})

        def request():
            connection = http.client.HTTPConnection('127.0.0.1', self.redirect.port, timeout=4)
            try:
                connection.request('GET', target)
                reply = connection.getresponse()
                reply.read()
                return reply.status
            finally:
                connection.close()

        return await asyncio.to_thread(request)

    async def assert_listener_closed(self):
        attempt = self.authorizations[0]._attempt
        await asyncio.to_thread(attempt.thread.join, 3)
        self.assertFalse(attempt.thread.is_alive(), 'Temporary callback worker did not stop')
        self.assertEqual(attempt.server.fileno(), -1)

    def assert_no_saved_grant(self):
        self.assertEqual(self.vault.list('grant-'), [])
        self.assertEqual(self.vault.list('source-'), [])

    def assert_unchanged_notes_and_no_secret_ui(self, page):
        self.assertEqual(self.notes_before, (self.editor.head(), self.editor.schedule()))
        for value in (ACCESS, REFRESH, CODE, self.params['state'][0]):
            self.assertNotIn(value, page.text)

    async def test_expiry_reaches_ui_closes_listener_and_never_stores_or_exchanges(self):
        await self.begin()
        before = deepcopy(self.vault.values)
        self.now[0] += 600
        page = await self.client.get('/sources/drive')
        self.assertEqual(page.status_code, 200, page.text)
        self.assertEqual(self.manager.status()['pending']['state'], 'EXPIRED')
        self.assertIn('Google connection attempt expired', page.text)
        self.assertIn('DRIVE_AUTH_EXPIRED', page.text)
        self.assertNotIn('action="/sources/drive/complete"', page.text)
        self.assertIn('Close this attempt', page.text)
        await self.assert_listener_closed()
        denied = await self.post('/sources/drive/complete', {'attempt_id': self.attempt_id})
        self.assertEqual(denied.status_code, 409, denied.text)
        reopened = await self.client.get('/sources/drive')
        self.assertIn('Google connection attempt expired', reopened.text)
        self.assertEqual(self.google.calls, [])
        self.assertEqual(before, self.vault.values)
        self.assertEqual(len(self.opened), 1)
        self.assert_no_saved_grant()
        self.assert_unchanged_notes_and_no_secret_ui(reopened)

    async def test_ready_survives_closed_listener_and_check_claims_exactly_once(self):
        await self.begin()
        self.assertEqual(await self.callback(), 200)
        await self.assert_listener_closed()
        self.assertEqual(self.manager.status()['pending']['state'], 'READY')
        page = await self.client.get('/sources/drive')
        self.assertIn('Google browser step finished; verify the connection', page.text)
        self.assertIn('action="/sources/drive/complete"', page.text)
        self.assertEqual(self.google.calls, ['token'])
        self.assert_no_saved_grant()
        completed = await self.post('/sources/drive/complete', {'attempt_id': self.attempt_id})
        self.assertEqual(completed.status_code, 303, completed.text)
        self.assertEqual(completed.headers['location'], '/sources/drive/review')
        status = self.manager.status()
        self.assertEqual(status['state'], 'CONNECTED')
        self.assertIsNone(status['pending'])
        self.assertEqual(len(status['documents']), 1)
        self.assertEqual(self.google.calls, ['token', 'metadata'])
        grants = self.vault.list('grant-')
        self.assertEqual(len(grants), 1)
        self.assertEqual(grants[0][1]['phase'], 'READY')
        self.assertEqual(len(self.vault.list('source-')), 1)
        before = deepcopy(self.vault.values)
        duplicate = await self.post('/sources/drive/complete', {'attempt_id': self.attempt_id})
        self.assertEqual(duplicate.status_code, 409, duplicate.text)
        reopened = await self.client.get('/sources/drive')
        self.assertIn('Selected Google Drive documents are connected', reopened.text)
        self.assertEqual(before, self.vault.values)
        self.assertEqual(self.google.calls, ['token', 'metadata'])
        self.assertEqual(len(self.opened), 1)
        self.assert_unchanged_notes_and_no_secret_ui(reopened)

    async def test_lost_token_reply_stays_unknown_on_reopen_until_explicit_cancel(self):
        self.google.lose_token_reply = True
        await self.begin()
        before = deepcopy(self.vault.values)
        self.assertEqual(await self.callback(), 400)
        await self.assert_listener_closed()
        self.assertEqual(self.manager.status()['pending']['state'], 'UNKNOWN')
        for path in ('/sources/drive', '/', '/sources/drive'):
            page = await self.client.get(path)
            self.assertEqual(page.status_code, 200, page.text)
            if path == '/sources/drive':
                self.assertIn('Google connection outcome is uncertain', page.text)
                self.assertIn('DRIVE_AUTH_EXCHANGE_UNKNOWN', page.text)
                self.assertNotIn('action="/sources/drive/complete"', page.text)
                self.assertIn('will not be replayed', page.text)
                self.assert_unchanged_notes_and_no_secret_ui(page)
        denied = await self.post('/sources/drive/complete', {'attempt_id': self.attempt_id})
        self.assertEqual(denied.status_code, 409, denied.text)
        self.assertEqual(self.manager.status()['pending']['state'], 'UNKNOWN')
        self.assertEqual(self.google.calls, ['token'])
        self.assertEqual(before, self.vault.values)
        self.assert_no_saved_grant()
        closed = await self.post('/sources/drive/cancel', {'attempt_id': self.attempt_id})
        self.assertEqual(closed.status_code, 303, closed.text)
        self.assertIsNone(self.manager.status()['pending'])
        self.assertEqual(self.manager.status()['state'], 'DISCONNECTED')
        reopened = await self.client.get('/sources/drive')
        self.assertIn('Google Drive is disconnected', reopened.text)
        self.assertEqual(self.google.calls, ['token'])
        self.assertEqual(before, self.vault.values)
        self.assertEqual(len(self.opened), 1)
        self.assert_no_saved_grant()
        self.assert_unchanged_notes_and_no_secret_ui(reopened)
