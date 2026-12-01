"""Drive UI joined to native drafts on disposable state, never real consent.

Selected references and model responses are fixtures. No Google client, token,
browser, source download, listener or installed owner data is used.
"""
from copy import deepcopy
from datetime import timedelta
import json
from pathlib import Path
import socket
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import httpx

import test_ollama_ui as fixture
import test_setup_assistant as setup_fixture
from integrations.chatgpt.memento_events.drive_auth import Grant
from integrations.chatgpt.memento_events.drive_connection import DriveManager
from integrations.chatgpt.memento_events.drive_ui import draft_fields
from integrations.chatgpt.memento_events.local_ui import create_app
from integrations.chatgpt.memento_events.ollama_local import LocalOllama
from integrations.chatgpt.memento_events.user_input import source_items
from integrations.chatgpt.memento_events.ollama_ui import _attempts, _source_evidence


class DriveDraftUITests(unittest.IsolatedAsyncioTestCase):
    asyncSetUp = fixture.OllamaUITests.asyncSetUp
    hidden = fixture.OllamaUITests.hidden
    post = fixture.OllamaUITests.post
    prepare_existing = fixture.OllamaUITests.prepare
    enable = fixture.OllamaUITests.enable
    connection_review = fixture.OllamaUITests.connection_review
    connection_fields = fixture.OllamaUITests.connection_fields

    def references(self):
        return [{'source_kind': 'Google Drive document',
                 'reference': 'gdrive://' + 'a' * 32}]

    async def prepare_hourly(self):
        await self.prepare_existing('\nKeep exact evidence. Café 🎵\nDo not invent source access.  ')
        previous = self.editor.schedule()
        fields = {'cadence': 'hourly_wall', 'hourly_minute': '00', 'time': '',
                  'timezone': 'America/Los_Angeles', 'interval_value': '',
                  'interval_unit': '', 'schedule_sha256': previous['digest']}
        review = await self.post('/schedule-preview', fields)
        self.assertEqual(review.status_code, 200, review.text)
        confirmed = await self.post('/schedule', {**fields,
            'review_sha256': self.hidden(review, 'review_sha256'), 'confirmation': 'CONFIRM'})
        self.assertEqual(confirmed.status_code, 303, confirmed.text)
        await self.enable()

    async def test_selected_sources_use_native_unapproved_draft_and_preserve_hourly_binding(self):
        await self.prepare_hourly()
        before = deepcopy((self.editor.head(), self.editor.schedule(), self.editor.ollama._config()))
        prior = self.editor.latest()
        prior_input = self.editor.inputs(prior)
        fields = draft_fields(self.editor, self.references())
        self.assertEqual(before, (self.editor.head(), self.editor.schedule(), self.editor.ollama._config()))
        self.assertEqual(fields['text'], prior['source']['text'])
        self.assertEqual(fields['text_origin'], prior['source']['origin']['kind'])
        saved = await self.post('/draft', fields)
        self.assertEqual(saved.status_code, 303, saved.text)
        latest = self.editor.latest()
        self.assertNotEqual(latest['draft_sha256'], prior['draft_sha256'])
        self.assertEqual(latest['source']['text'], prior['source']['text'])
        self.assertEqual(source_items(self.editor.inputs(latest)), source_items(prior_input) + self.references())
        self.assertEqual(before, (self.editor.head(), self.editor.schedule(), self.editor.ollama._config()))
        self.assertEqual(self.editor.ollama.status()['source_reading'], 'REFERENCES_ONLY')
        self.assertEqual(self.fake.sent, [])


    async def test_reselected_reference_keeps_exact_old_label_and_order(self):
        await self.prepare_existing()
        old = source_items(self.editor.inputs(self.editor.latest()))
        reference = self.references()[0]
        fields = draft_fields(self.editor, [reference, reference])
        context = json.loads(fields['context_fields'])
        self.assertEqual(context['sources'], old + self.references())
        self.assertEqual(self.fake.sent, [])

    async def test_stale_review_cannot_overwrite_edit_or_change_approval(self):
        await self.prepare_hourly()
        stale = draft_fields(self.editor, self.references())
        head, schedule = self.editor.head(), self.editor.schedule()
        changed = await self.post('/draft', {'text': 'The owner changed this draft.',
            'draft_sha256': self.editor.latest()['draft_sha256']})
        self.assertEqual(changed.status_code, 303, changed.text)
        latest = self.editor.latest()
        denied = await self.post('/draft', stale)
        self.assertEqual(denied.status_code, 409, denied.text)
        self.assertEqual(self.editor.latest()['draft_sha256'], latest['draft_sha256'])
        self.assertEqual((self.editor.head(), self.editor.schedule()), (head, schedule))
        self.assertEqual(self.fake.sent, [])

    async def test_source_bound_or_missing_note_refuses_without_saving(self):
        with self.assertRaisesRegex(ValueError, 'Write and save'):
            draft_fields(self.editor, self.references())
        self.assertIsNone(self.editor.latest())
        await self.prepare_existing()
        before = self.editor.latest()
        too_many = [{'source_kind': 'Google Drive document', 'reference': 'gdrive://' + format(i, '032x')} for i in range(16)]
        with self.assertRaises(ValueError):
            draft_fields(self.editor, too_many)
        self.assertEqual(self.editor.latest()['draft_sha256'], before['draft_sha256'])
        self.assertEqual(self.fake.sent, [])


class MemoryVault:
    """Explicit simulated Windows credential boundary; process memory only."""
    def __init__(self):
        self.values = {}
        self.failure = None

    def read(self, key):
        if self.failure:
            raise self.failure
        return deepcopy(self.values.get(key))

    def create(self, key, value):
        if key in self.values:
            raise ValueError('FAKE_CREATE_ALREADY_EXISTS')
        self.values[key] = deepcopy(value)

    def replace(self, key, expected, value):
        if self.values.get(key) != expected:
            raise ValueError('FAKE_COMPARE_FAILED')
        self.values[key] = deepcopy(value)

    def delete(self, key):
        self.values.pop(key, None)

    def list(self, prefix):
        return [(key, deepcopy(value)) for key, value in sorted(self.values.items()) if key.startswith(prefix)]


class PickerBoundary:
    """Fake consent/browser/Picker result, never an authorization implementation."""
    def __init__(self, client_id, http, *, client_secret=None):
        self.phase, self.calls = 'WAITING', []
        self.owner = None

    def begin(self, owner):
        self.owner = owner
        self.calls.append('begin')
        return {'attempt_id': 'FAKE_PICKER_ATTEMPT', 'state': self.phase}

    def status(self, attempt_id, owner):
        self.assert_owner(attempt_id, owner)
        return {'state': self.phase, 'error': getattr(self, 'error', None),
                'expires_in': getattr(self, 'expires_in', 600),
                'callback_port': getattr(self, 'callback_port', 12345)}

    def assert_owner(self, attempt_id, owner):
        if attempt_id != 'FAKE_PICKER_ATTEMPT' or owner != self.owner:
            raise ValueError('FAKE_WRONG_ATTEMPT')

    def take_result(self, attempt_id, owner):
        self.assert_owner(attempt_id, owner)
        self.calls.append('take_result')
        if self.phase == 'WAITING':
            return None
        if self.phase != 'READY':
            raise ValueError('FAKE_RESULT_ALREADY_SPENT')
        self.phase = 'SPENT'
        return Grant('FAKE_ACCESS_TOKEN_ONLY', 'FAKE_REFRESH_TOKEN_ONLY', 3600, ('FAKE_GOOGLE_FILE_ID',))

    def cancel(self, attempt_id, owner):
        self.assert_owner(attempt_id, owner)
        self.calls.append('cancel')
        self.phase = 'CANCELLED'
        return {'state': self.phase}

    def close(self):
        self.phase = 'CLOSED'


class DriveBoundary:
    """Simulated fixed Google metadata/revocation endpoints, no network."""
    title = '<script>FAKE_PROVIDER_TITLE</script>'

    def __init__(self):
        self.calls = []

    def metadata(self, file_id, access_token):
        self.calls.append(('metadata', file_id))
        return {'id': file_id, 'title': self.title}

    def post_form(self, endpoint, fields):
        self.calls.append(('post_form', endpoint))
        if endpoint != 'revoke':
            raise AssertionError('NO_REAL_OR_OTHER_GOOGLE_CALL')
        return {}


class DriveConnectionUITests(unittest.IsolatedAsyncioTestCase):
    """Actual manager, UI and native draft consumer; platform boundaries fake."""
    hidden = fixture.OllamaUITests.hidden
    post = fixture.OllamaUITests.post
    prepare_existing = fixture.OllamaUITests.prepare
    enable = fixture.OllamaUITests.enable
    connection_review = fixture.OllamaUITests.connection_review
    connection_fields = fixture.OllamaUITests.connection_fields
    form_fields = setup_fixture.SetupAssistantTests.form_fields

    async def asyncSetUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / 'state'
        self.clock = fixture.Clock()
        self.vault, self.google = MemoryVault(), DriveBoundary()
        self.manager = DriveManager(self.root, vault=self.vault, http=self.google,
            transport=self.google, auth_factory=PickerBoundary)
        self.app = create_app(self.root, clock=self.clock, drive_manager=self.manager)
        self.editor = self.app.state.editor
        self.fake = fixture.FakeOllama()
        self.editor._ollama = LocalOllama(self.editor, transport=self.fake)
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=self.app,
            client=('127.0.0.1', 9)), base_url=fixture.BASE)
        self.addAsyncCleanup(self.client.aclose)
        for name in ('connect', 'bind'):
            guard = patch.object(socket.socket, name, side_effect=AssertionError('NO_APP_NETWORK'))
            guard.start()
            self.addCleanup(guard.stop)
        await self.client.get('/')

    async def configure(self):
        result = await self.post('/sources/drive/configure', {
            'client_id': 'test-memento-desktop.apps.googleusercontent.com',
            'client_secret': 'FAKE_PUBLISHER_CONFIG_ONLY',
            'confirmation': 'CONFIGURE_DESKTOP_CLIENT'})
        self.assertEqual(result.status_code, 303, result.text)

    async def connect_documents(self):
        await self.configure()
        result = await self.post('/sources/drive/connect', {'confirmation': 'CONNECT_SELECTED_FILES'})
        self.assertEqual(result.status_code, 303, result.text)
        self.manager._auth.phase = 'READY'
        result = await self.post('/sources/drive/complete', {'attempt_id': 'FAKE_PICKER_ATTEMPT'})
        self.assertEqual(result.status_code, 303, result.text)
        return self.manager.status()['documents'][0]

    async def test_missing_publisher_config_has_honest_prerequisite_and_never_starts(self):
        before = deepcopy(self.vault.values)
        page = await self.client.get('/sources/drive')
        self.assertEqual(page.status_code, 200, page.text)
        self.assertIn('publisher', page.text)
        self.assertIn('App publisher setup', page.text)
        self.assertIn('<button type="button" disabled>Connect Google Drive</button>', page.text)
        self.assertIn('not your API key or Google', page.text)
        denied = await self.post('/sources/drive/connect', {'confirmation': 'CONNECT_SELECTED_FILES'})
        self.assertEqual(denied.status_code, 409, denied.text)
        self.assertEqual(before, self.vault.values)
        self.assertIsNone(self.manager._auth)

    async def test_publisher_setup_does_not_echo_secret_or_replace_client(self):
        await self.configure()
        page = await self.client.get('/sources/drive')
        self.assertNotIn('FAKE_PUBLISHER_CONFIG_ONLY', page.text)
        self.assertNotIn('App publisher setup', page.text)
        client = deepcopy(self.vault.read('client'))
        denied = await self.post('/sources/drive/configure', {
            'client_id': 'other.apps.googleusercontent.com', 'client_secret': 'DO_NOT_ECHO_THIS',
            'confirmation': 'CONFIGURE_DESKTOP_CLIENT'})
        self.assertEqual(denied.status_code, 409, denied.text)
        self.assertNotIn('DO_NOT_ECHO_THIS', denied.text)
        self.assertEqual(client, self.vault.read('client'))
        self.assertEqual(self.google.calls, [])

    async def test_blank_optional_secret_saves_id_only_without_google_request(self):
        result = await self.post('/sources/drive/configure', {
            'client_id': 'test-memento-desktop.apps.googleusercontent.com', 'client_secret': '',
            'confirmation': 'CONFIGURE_DESKTOP_CLIENT'})
        self.assertEqual(result.status_code, 303, result.text)
        self.assertEqual(self.vault.read('client'), {
            'client_id': 'test-memento-desktop.apps.googleusercontent.com', 'client_secret': None})
        page = await self.client.get('/sources/drive')
        self.assertIn('Google Drive is disconnected', page.text)
        self.assertEqual(self.google.calls, [])
        self.assertIsNone(self.manager._auth)

    async def test_terminal_authorization_status_is_specific_read_only_and_cannot_collect(self):
        await self.prepare_existing()
        await self.enable()
        await self.configure()
        await self.post('/sources/drive/connect', {'confirmation': 'CONNECT_SELECTED_FILES'})
        before = deepcopy((self.vault.values, self.editor.head(), self.editor.schedule(),
                           self.editor.ollama._config()))
        cases = [
            ('EXPIRED', 'DRIVE_AUTH_EXPIRED', 'Google connection attempt expired'),
            ('FAILED', 'DRIVE_AUTH_LISTENER_UNAVAILABLE', 'Google connection could not finish'),
            ('FAILED', 'DRIVE_AUTH_INVALID_CALLBACK', 'required selected-file format'),
            ('FAILED', 'DRIVE_AUTH_CLIENT_REJECTED', 'publisher app configuration'),
            ('FAILED', 'DRIVE_AUTH_GRANT_REJECTED', 'attempt is spent'),
            ('FAILED', 'DRIVE_AUTH_REQUEST_REJECTED', 'needs investigation before another sign-in'),
            ('FAILED', 'DRIVE_AUTH_ACCESS_REJECTED', 'refused authorization'),
            ('FAILED', 'DRIVE_AUTH_OFFLINE_ACCESS_MISSING', 'returned no refresh token'),
            ('FAILED', 'DRIVE_AUTH_TOKEN_INVALID', 'token format or lifetime'),
            ('DENIED', 'DRIVE_AUTH_DENIED', 'Google connection was not authorized'),
            ('UNKNOWN', 'DRIVE_AUTH_EXCHANGE_UNKNOWN', 'Google connection outcome is uncertain'),
            ('CANCELLED', 'DRIVE_AUTH_CANCELLED', 'Google connection attempt was canceled'),
            ('TAKEN', 'DRIVE_AUTH_RESULT_ALREADY_TAKEN', 'already collected'),
        ]
        for phase, reason, message in cases:
            with self.subTest(phase=phase, reason=reason):
                self.manager._auth.phase, self.manager._auth.error = phase, reason
                page = await self.client.get('/sources/drive')
                self.assertEqual(page.status_code, 200, page.text)
                self.assertIn(message, page.text)
                self.assertIn(reason, page.text)
                self.assertIn('127.0.0.1:12345', page.text)
                self.assertIn('Close this attempt', page.text)
                self.assertNotIn('action="/sources/drive/complete"', page.text)
                self.assertNotIn('>Finish connecting in your browser<', page.text)
                self.assertNotIn('action="/sources/drive/connect"', page.text)
                self.assertNotIn('Time remaining', page.text)
        self.assertEqual(before, (self.vault.values, self.editor.head(), self.editor.schedule(),
                                 self.editor.ollama._config()))
        self.assertNotIn('take_result', self.manager._auth.calls)
        self.assertEqual(self.google.calls, [])
        self.assertEqual(self.fake.sent, [])
        closed = await self.post('/sources/drive/cancel', {'attempt_id': 'FAKE_PICKER_ATTEMPT'})
        self.assertEqual(closed.status_code, 303, closed.text)
        page = await self.client.get('/sources/drive')
        self.assertIn('Google Drive is disconnected', page.text)
        self.assertEqual(self.google.calls, [])

    async def test_pending_deadline_is_visible_and_untrusted_diagnostics_are_never_echoed(self):
        await self.configure()
        await self.post('/sources/drive/connect', {'confirmation': 'CONNECT_SELECTED_FILES'})
        self.manager._auth.expires_in = 121
        page = await self.client.get('/sources/drive')
        self.assertIn('2 minutes 1 second', page.text)
        self.assertIn('not renewed automatically', page.text)
        self.assertIn('Check connection progress', page.text)
        self.manager._auth.phase = 'FAILED'
        self.manager._auth.error = 'FAKE_SECRET_IN_PROVIDER_REPLY<script>alert(1)</script>'
        self.manager._auth.expires_in = 'FAKE_SECRET_REMAINING'
        self.manager._auth.callback_port = 'FAKE_SECRET_PORT'
        page = await self.client.get('/sources/drive')
        self.assertIn('Google connection could not finish', page.text)
        self.assertNotIn('FAKE_SECRET', page.text)
        self.assertNotIn('alert(1)', page.text)
        self.assertNotIn('action="/sources/drive/complete"', page.text)
        self.assertEqual(self.google.calls, [])
        self.assertNotIn('take_result', self.manager._auth.calls)

    async def test_ready_picker_is_read_only_until_explicit_check_then_native_draft_review(self):
        await self.prepare_existing()
        await self.enable()
        original = deepcopy((self.editor.head(), self.editor.schedule(), self.editor.ollama._config()))
        await self.configure()
        connected = await self.post('/sources/drive/connect', {'confirmation': 'CONNECT_SELECTED_FILES'})
        self.assertEqual(connected.status_code, 303, connected.text)
        self.manager._auth.phase = 'READY'
        before = deepcopy(self.vault.values)
        page = await self.client.get('/sources/drive')
        self.assertIn('Check connection progress', page.text)
        self.assertEqual(before, self.vault.values)
        self.assertNotIn('take_result', self.manager._auth.calls)
        self.assertEqual(self.google.calls, [])
        complete = await self.post('/sources/drive/complete', {'attempt_id': 'FAKE_PICKER_ATTEMPT'})
        self.assertEqual(complete.status_code, 303, complete.text)
        spent = deepcopy(self.vault.values)
        calls = list(self.google.calls)
        duplicate = await self.post('/sources/drive/complete', {'attempt_id': 'FAKE_PICKER_ATTEMPT'})
        self.assertEqual(duplicate.status_code, 409, duplicate.text)
        self.assertEqual(spent, self.vault.values)
        self.assertEqual(calls, self.google.calls)
        document = self.manager.status()['documents'][0]
        review = await self.client.get('/sources/drive/review')
        self.assertIn('&lt;script&gt;FAKE_PROVIDER_TITLE&lt;/script&gt;', review.text)
        self.assertNotIn(self.google.title, review.text)
        fields = {'source_' + document['reference'].removeprefix('gdrive://'): 'SELECT'}
        prepared = await self.post('/sources/drive/review', fields)
        self.assertEqual(prepared.status_code, 200, prepared.text)
        native = self.form_fields(prepared, '/draft')
        self.assertNotIn('FAKE_PROVIDER_TITLE', prepared.text)
        self.assertNotIn('FAKE_GOOGLE_FILE_ID', json.dumps(native))
        self.assertIn(document['reference'], native['context_fields'])
        self.assertEqual(original, (self.editor.head(), self.editor.schedule(), self.editor.ollama._config()))
        saved = await self.post('/draft', native)
        self.assertEqual(saved.status_code, 303, saved.text)
        self.assertEqual(original, (self.editor.head(), self.editor.schedule(), self.editor.ollama._config()))
        value = self.editor.inputs(self.editor.latest())
        self.assertEqual(source_items(value)[-1], {'source_kind': 'Google Drive document', 'reference': document['reference']})
        self.assertEqual(self.fake.sent, [])

    async def test_cancel_and_disconnect_preserve_notes_and_clear_temporary_results(self):
        await self.prepare_existing()
        saved = deepcopy((self.editor.latest(), self.editor.head(), self.editor.schedule()))
        await self.configure()
        self.assertEqual((await self.post('/sources/drive/connect', {'confirmation': 'CONNECT_SELECTED_FILES'})).status_code, 303)
        pending = await self.client.get('/sources/drive')
        self.assertIn('does not revoke permission already granted at Google', pending.text)
        self.assertEqual((await self.post('/sources/drive/cancel', {'attempt_id': 'FAKE_PICKER_ATTEMPT'})).status_code, 303)
        self.assertEqual(saved, (self.editor.latest(), self.editor.head(), self.editor.schedule()))
        self.assertEqual((await self.post('/sources/drive/connect', {'confirmation': 'CONNECT_SELECTED_FILES'})).status_code, 303)
        self.manager._auth.phase = 'READY'
        self.assertEqual((await self.post('/sources/drive/complete', {'attempt_id': 'FAKE_PICKER_ATTEMPT'})).status_code, 303)
        self.manager.remember('fake-attempt', {'response': 'FAKE_DERIVED_TEXT'},
                              generation=self.manager.generation())
        page = await self.client.get('/sources/drive')
        self.assertIn('creating, changing and deleting', page.text)
        self.assertIn('another Google consent and file-selection', page.text)
        self.assertIn('Closing the browser alone does not stop Memento', page.text)
        self.assertIn('other clients or grants in the same Google project', page.text)
        disconnected = await self.post('/sources/drive/disconnect', {'confirmation': 'DISCONNECT'})
        self.assertEqual(disconnected.status_code, 303, disconnected.text)
        self.assertEqual(self.manager.status()['state'], 'DISCONNECTED')
        self.assertEqual(self.manager.recall('fake-attempt'), {})
        self.assertEqual(self.vault.list('source-'), [])
        self.assertEqual(self.vault.list('grant-'), [])
        self.assertEqual(saved, (self.editor.latest(), self.editor.head(), self.editor.schedule()))
        self.assertEqual(self.google.calls[-1], ('post_form', 'revoke'))

    async def test_guards_and_inaccessible_credentials_never_start_or_echo(self):
        await self.configure()
        before = deepcopy(self.vault.values)
        fields = {'confirmation': 'CONNECT_SELECTED_FILES'}
        bad = await self.client.post('/sources/drive/connect', data={'csrf': 'wrong', **fields}, headers={'Origin': fixture.BASE})
        self.assertEqual(bad.status_code, 403)
        bad = await self.client.post('/sources/drive/connect', data={'csrf': self.editor.csrf, **fields}, headers={'Origin': 'https://outside.invalid'})
        self.assertEqual(bad.status_code, 403)
        bad = await self.post('/sources/drive/connect', {'confirmation': 'on'})
        self.assertEqual(bad.status_code, 409)
        self.assertEqual(before, self.vault.values)
        self.assertIsNone(self.manager._auth)
        self.vault.failure = OSError('DO_NOT_ECHO_CREDENTIAL_OR_OS_DETAIL')
        page = await self.client.get('/sources/drive')
        self.assertEqual(page.status_code, 200, page.text)
        self.assertIn('cannot open the saved connection', page.text)
        self.assertNotIn('DO_NOT_ECHO', page.text)
        self.assertEqual(self.fake.sent, [])


    async def test_shared_manager_keeps_record_selection_and_closes_once_without_scheduler(self):
        self.assertIs(self.editor.drive, self.manager)
        self.assertIs(self.app.state.drive_manager, self.manager)
        created = await self.post('/records/new', {'title': 'Second note', 'purpose': 'Keep separate.'})
        self.assertEqual(created.status_code, 303, created.text)
        target = created.headers['location'].split('record=')[1]
        page = await self.client.get('/sources/drive?record=' + target)
        self.assertEqual(page.status_code, 200, page.text)
        self.assertIn('Google Drive sources', page.text)
        self.assertIn('action="/sources/drive/configure?record=' + target + '"', page.text)
        self.assertIs(self.app.state.record_editors[target].drive, self.manager)
        from integrations.chatgpt.memento_events.local_ui import create_editor_app
        bounded = create_editor_app(self.editor, manage_scheduler=False, drive_manager=self.manager)
        with patch.object(self.manager, 'close', wraps=self.manager.close) as close:
            async with bounded.router.lifespan_context(bounded):
                close.assert_not_called()
            close.assert_called_once_with()
        self.assertEqual(self.fake.sent, [])

    async def test_selection_is_explicit_and_rejects_forged_fields_without_draft_write(self):
        await self.prepare_existing()
        await self.connect_documents()
        before = deepcopy(self.editor.latest())
        review = await self.client.get('/sources/drive/review')
        self.assertEqual(review.status_code, 200, review.text)
        self.assertNotIn(' checked', review.text)
        for fields in ({}, {'source_' + 'b' * 32: 'SELECT'},
                       {'source_' + self.manager.status()['documents'][0]['reference'][9:]: 'on'}):
            result = await self.post('/sources/drive/review', fields)
            self.assertEqual(result.status_code, 409, result.text)
            self.assertEqual(before, self.editor.latest())
        self.assertEqual(self.fake.sent, [])

class DriveResponseUITests(unittest.IsolatedAsyncioTestCase):
    """Real Drive/source/Ollama/UI consumers; provider/native/model are fake."""
    asyncSetUp = DriveConnectionUITests.asyncSetUp
    hidden = DriveConnectionUITests.hidden
    post = DriveConnectionUITests.post
    configure = DriveConnectionUITests.configure
    connect_documents = DriveConnectionUITests.connect_documents

    async def prepare_reading(self, reference=None):
        if reference is None:
            document = await self.connect_documents()
            reference = document['reference']
        self.source_text = 'The selected calibration is 442 Hz. FAKE_PRIVATE_SOURCE_ONLY'
        self.google.download = lambda file_id, token, **kwargs: {
            'raw': self.source_text.encode(), 'media_type': 'text/plain', 'title': self.google.title}
        self.fake.source_context = lambda model: 32768
        self.fake.chat_sources = lambda model, messages, before_write, context_tokens: self.fake.chat(model, messages, before_write)
        saved = await self.post('/draft', {'text': 'Check the assumption that calibration is 440 Hz against the assigned source.',
            'draft_sha256': '', 'source_kind': 'Google Drive document', 'reference': reference, 'action': ''})
        self.assertEqual(saved.status_code, 303, saved.text)
        preview = await self.client.get('/preview')
        approved = await self.post('/approve', {**{key: self.hidden(preview, key) for key in
            ('draft_id', 'draft_sha256', 'preview_sha256')}, 'confirmation': 'CONFIRM'})
        self.assertEqual(approved.status_code, 303, approved.text)
        timing = {'cadence': 'interval', 'interval_value': '1', 'interval_unit': 'minutes',
            'time': '', 'timezone': '', 'schedule_sha256': ''}
        preview = await self.post('/schedule-preview', timing)
        self.assertEqual(preview.status_code, 200, preview.text)
        self.assertEqual((await self.post('/schedule', {**timing,
            'review_sha256': self.hidden(preview, 'review_sha256'), 'confirmation': 'CONFIRM'})).status_code, 303)

    async def run_reading(self):
        await self.prepare_reading()
        review = await self.post('/ollama/review', {'model': 'mistral', 'read_sources': 'READ_CURRENT'})
        self.assertEqual(review.status_code, 200, review.text)
        self.assertIn(self.source_text, review.text)
        self.assertIn('exact contents, source hashes, quotations and model responses', review.text)
        self.assertIn('temporary, for up to 30 minutes', review.text)
        approved = await self.post('/ollama/approve', {**{key: self.hidden(review, key) for key in
            ('model', 'confirmation_sha256')}, 'read_sources': 'READ_CURRENT', 'confirmation': 'CONFIRM'})
        self.assertEqual(approved.status_code, 303, approved.text)
        self.fake.reply = json.dumps({'context_check': 'The prior assumption differs.', 'correction': 'Use 442 Hz.',
            'sources': [{'id': 'S1', 'quote': 'The selected calibration is 442 Hz.'}], 'uncertainty': 'One assigned source.'})
        self.clock.now += timedelta(minutes=1)
        sent = await self.post('/ollama/check', {})
        self.assertEqual(sent.status_code, 200, sent.text)
        self.assertEqual(len(self.fake.sent), 1)
        return self.editor.ollama.status()['attempts'][0]

    async def test_connected_preview_response_then_disconnect_keeps_observed_result(self):
        row = await self.run_reading()
        self.assertEqual(row['retention'], 'SESSION_ONLY')
        page = await self.client.get('/connections')
        self.assertIn('Exact quote matches the supplied text.', page.text)
        self.assertIn('Drive-derived response text and source evidence', page.text)
        self.assertIn('not independently verified', page.text)
        self.assertIn('Use 442 Hz.', page.text)
        disconnected = await self.post('/sources/drive/disconnect', {'confirmation': 'DISCONNECT'})
        self.assertEqual(disconnected.status_code, 303, disconnected.text)
        after = self.editor.ollama.status()['attempts'][0]
        self.assertEqual(after['status'], 'MODEL_RESPONDED')
        self.assertEqual(after['source_evidence']['status'], 'SESSION_ONLY_NOT_RETAINED')
        self.assertIsNone(after['response'])
        page = await self.client.get('/connections')
        self.assertIn('A model response was observed for this attempt.', page.text)
        self.assertIn('Document delivery is blocked; review the Google Drive connection', page.text)
        self.assertIn('Your reminder approval is retained', page.text)
        self.assertIn('Its temporary text is no longer available', page.text)
        self.assertIn('Temporary citation evidence is no longer available', page.text)
        self.assertNotIn('No model response is established for this attempt.', page.text)
        self.assertNotIn(self.source_text, page.text)
        self.assertNotIn('Use 442 Hz.', page.text)
        self.assertEqual(len(self.fake.sent), 1)

    async def test_reopened_app_clears_response_text_without_resetting_spent_attempt(self):
        await self.run_reading()
        calls = len(self.google.calls)
        manager = DriveManager(self.root, vault=self.vault, http=self.google,
                               transport=self.google, auth_factory=PickerBoundary)
        reopened = create_app(self.root, clock=self.clock, drive_manager=manager)
        editor = reopened.state.editor
        editor._ollama = LocalOllama(editor, transport=self.fake)
        client = httpx.AsyncClient(transport=httpx.ASGITransport(app=reopened,
            client=('127.0.0.1', 9)), base_url=fixture.BASE)
        self.addAsyncCleanup(client.aclose)
        page = await client.get('/connections')
        self.assertEqual(page.status_code, 200, page.text)
        self.assertIn('A model response was observed for this attempt.', page.text)
        self.assertIn('process restart', page.text)
        self.assertNotIn('Use 442 Hz.', page.text)
        self.assertEqual(editor.ollama.status()['attempts'][0]['status'], 'MODEL_RESPONDED')
        self.assertEqual(editor.ollama.run_due()['status'], 'NOT_DUE_OR_ALREADY_ATTEMPTED')
        self.assertEqual(len(self.google.calls), calls)
        self.assertEqual(len(self.fake.sent), 1)

    async def test_pasted_google_link_guides_to_picker_without_authorizing_read(self):
        await self.prepare_reading('https://docs.google.com/document/d/FAKE_PRIVATE_ID/edit')
        self.assertEqual((await self.post('/ollama/save-model', {'model': 'mistral'})).status_code, 303)
        page = await self.client.get('/connections')
        self.assertIn('href="/sources/drive', page.text)
        self.assertIn('choose documents in Google', page.text)
        review = await self.post('/ollama/review', {'model': 'mistral', 'read_sources': 'READ_CURRENT'})
        self.assertEqual(review.status_code, 409, review.text)
        self.assertIn('Open Google Drive sources', review.text)
        self.assertNotIn('connections are not available yet', review.text)
        self.assertFalse(self.editor.ollama.status()['delivery_enabled'])
        self.assertEqual(self.google.calls, [])
        self.assertEqual(self.fake.sent, [])

    async def test_session_expiry_keeps_observed_status_and_does_not_read_or_resend(self):
        tick = [100.0]
        self.manager.monotonic = lambda: tick[0]
        await self.run_reading()
        before = deepcopy((self.editor.head(), self.editor.schedule(), self.editor.ollama._config()))
        calls = len(self.google.calls)
        tick[0] += 1801
        page = await self.client.get('/connections')
        self.assertEqual(page.status_code, 200, page.text)
        self.assertIn('A model response was observed for this attempt.', page.text)
        self.assertIn('Its temporary text is no longer available', page.text)
        self.assertNotIn('Use 442 Hz.', page.text)
        self.assertEqual(self.editor.ollama.run_due()['status'], 'NOT_DUE_OR_ALREADY_ATTEMPTED')
        self.assertEqual(before, (self.editor.head(), self.editor.schedule(), self.editor.ollama._config()))
        self.assertEqual(len(self.google.calls), calls)
        self.assertEqual(len(self.fake.sent), 1)


class DriveEvidenceRenderingTests(unittest.TestCase):
    def test_temporary_labels_never_turn_expiry_into_no_response_or_replay(self):
        for status in ('SESSION_ONLY', 'SESSION_ONLY_NOT_RETAINED'):
            row = {'status': 'MODEL_RESPONDED', 'retention': 'SESSION_ONLY', 'response': None,
                   'source_evidence': {'status': status, 'citations': []}}
            view = _attempts([row])
            self.assertIn('A model response was observed for this attempt.', view)
            self.assertIn('This does not authorize a replay', view)
            self.assertIn('Temporary citation evidence is no longer available', view)
            self.assertNotIn('No model response is established', view)

    def test_legacy_empty_source_evidence_and_nonprivate_response_render_unchanged(self):
        self.assertEqual(_source_evidence({'source_evidence': {}}), '')
        view = _attempts([{'status': 'MODEL_RESPONDED', 'response': '<legacy response>'}])
        self.assertIn('&lt;legacy response&gt;', view)
        self.assertNotIn('session-only', view)
        self.assertNotIn('temporary text', view)

