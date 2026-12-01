"""Real source/approval/cadence/LocalPull; fake Google and model boundaries.

Restart case uses disposable native Windows Credential Manager entries and a
fresh Python process, never the installed store, real credentials or network.
"""
from contextlib import closing, redirect_stdout, redirect_stderr
from copy import deepcopy
from datetime import timedelta
from io import StringIO
import json
from pathlib import Path
import subprocess
import sys
import threading
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if __name__ == '__main__':
    sys.path[:0] = [str(ROOT), str(ROOT/'src'), str(ROOT/'tests')]

from test_drive_ui import MemoryVault, PickerBoundary, DriveBoundary
from test_source_grounding import GroundedModel
import test_ollama_local as base_ollama
from test_cadence_delivery import Clock
from integrations.chatgpt.memento_events.local_ui import create_app
from integrations.chatgpt.memento_events.ollama_local import LocalOllama, OllamaUnavailable
from integrations.chatgpt.memento_events.drive_connection import DriveManager
from integrations.chatgpt.memento_events.drive_credentials import WindowsCredentials
from integrations.chatgpt.memento_events.drive_transport import DriveError
from integrations.chatgpt.memento_events.drive_auth import DRIVE_FILE_SCOPE
from integrations.chatgpt.memento_events.cadence import parse


class Google(DriveBoundary):
    text = 'Private calibration is 442 Hz. FAKE_PRIVATE_DOCUMENT_ONLY'
    denied = False
    lost = False
    after_read = None

    def post_form(self, operation, fields, **kwargs):
        self.calls.append((operation,))
        if self.lost:
            raise TimeoutError('FAKE_REFRESH_RESPONSE_LOST')
        if operation == 'revoke':
            return {}
        return {'access_token': 'FAKE_REFRESHED_ACCESS_ONLY', 'token_type': 'Bearer',
                'expires_in': 3600, 'scope': DRIVE_FILE_SCOPE}

    def download(self, file_id, token, **kwargs):
        self.calls.append(('download',))
        if self.denied:
            raise DriveError('DRIVE_PERMISSION_DENIED')
        if self.after_read:
            self.after_read()
        return {'raw': self.text.encode(), 'media_type': 'text/plain', 'title': self.title}


class DriveReminderTests(unittest.IsolatedAsyncioTestCase):
    hidden = base_ollama.LocalOllamaTests.hidden
    post = base_ollama.LocalOllamaTests.post
    confirm_schedule = base_ollama.LocalOllamaTests.confirm_schedule
    draft = base_ollama.LocalOllamaTests.draft
    approve = base_ollama.LocalOllamaTests.approve
    approve_fields = base_ollama.LocalOllamaTests.approve_fields

    async def asyncSetUp(self):
        await base_ollama.LocalOllamaTests.asyncSetUp(self)
        self.google, self.vault = Google(), MemoryVault()
        self.manager = self.make_manager(self.vault)
        self.editor.drive = self.manager
        self.fake = GroundedModel()
        self.ollama = LocalOllama(self.editor, self.fake)

    def make_manager(self, vault):
        return DriveManager(self.root, vault=vault, http=self.google, transport=self.google,
                            auth_factory=PickerBoundary, store=self.editor.store)

    def authorize_picker(self):
        self.manager.configure_client('test-memento-desktop.apps.googleusercontent.com')
        attempt = self.manager.begin()['attempt_id']
        self.manager._auth.phase = 'READY'
        self.assertTrue(self.manager.collect_result(attempt))
        return self.manager.status()['documents'][0]['reference']

    async def ready(self, *, enable=True):
        self.reference = self.authorize_picker()
        saved = await self.post('/draft', {'text': 'Check whether the approved calibration is 440 Hz. Correct drift with a quote.',
            'draft_sha256': '', 'source_kind': 'Google Drive document', 'reference': self.reference, 'action': ''})
        self.assertEqual(saved.status_code, 303, saved.text)
        await self.approve(await self.client.get('/preview'))
        await self.confirm_schedule({'cadence': 'interval', 'interval_value': '1', 'interval_unit': 'minutes',
                                     'time': '', 'timezone': '', 'schedule_sha256': ''})
        review = self.ollama.review('mistral', True)
        if enable:
            self.ollama.approve('mistral', review['confirmation_sha256'], True)
        return review

    def journal(self):
        with closing(self.editor.store.connect()) as db:
            return '\n'.join(row[0].decode() if type(row[0]) is bytes else row[0]
                             for row in db.execute('SELECT details FROM events'))

    async def test_connect_default_off_exact_review_dispatch_and_ephemeral_evidence(self):
        await self.ready(enable=False)
        self.assertEqual(self.ollama.run_due()['status'], 'OFF')
        review = self.ollama.review('mistral', True)
        self.ollama.approve('mistral', review['confirmation_sha256'], True)
        self.fake.reply = json.dumps({'context_check': 'The assumption differs.', 'correction': 'Use 442 Hz.',
            'sources': [{'id': 'S1', 'quote': 'Private calibration is 442 Hz.'}], 'uncertainty': 'One source.'})
        self.clock.now += timedelta(minutes=1)
        self.assertEqual(self.ollama.run_due()['status'], 'MODEL_RESPONDED')
        attempt = self.ollama.status()['attempts'][0]
        self.assertTrue(attempt['source_evidence']['all_citations_match'])
        self.assertEqual(attempt['response'], self.fake.reply)
        self.assertIn(self.google.text, self.fake.sent[0][-2]['content'])
        raw = self.journal()
        for forbidden in ('FAKE_ACCESS_TOKEN', 'FAKE_REFRESH_TOKEN', 'FAKE_GOOGLE_FILE_ID',
                          'FAKE_PROVIDER_TITLE', self.google.text, self.fake.reply,
                          review['source_review_manifest']['bundle_sha256'], review['confirmation_sha256'],
                          attempt['prompt_sha256'], attempt['sources'][0]['sha256']):
            self.assertNotIn(forbidden, raw)
        self.manager.close()
        self.assertIsNone(self.ollama.status()['attempts'][0]['response'])
        self.assertEqual(self.ollama.status()['attempts'][0]['status'], 'MODEL_RESPONDED')

    async def test_changed_source_snapshot_rejects_stale_connection_approval(self):
        review = await self.ready(enable=False)
        self.google.text = 'Private calibration is 443 Hz.'
        with self.assertRaises(OllamaUnavailable):
            self.ollama.approve('mistral', review['confirmation_sha256'], True)
        self.assertFalse(self.ollama.status()['delivery_enabled'])
        self.assertEqual(self.fake.sent, [])

    async def test_wrong_scope_missing_or_inaccessible_custody_fail_without_refresh_or_send(self):
        await self.ready()
        before = deepcopy(self.vault.values)
        for condition in ('missing', 'scope', 'inaccessible'):
            with self.subTest(condition=condition):
                self.vault.values = deepcopy(before)
                key = next(k for k in self.vault.values if k.startswith('grant-'))
                if condition == 'missing':
                    del self.vault.values[key]
                elif condition == 'scope':
                    self.vault.values[key]['scope'] = 'https://www.googleapis.com/auth/drive'
                else:
                    self.vault.failure = PermissionError('FAKE_INACCESSIBLE')
                manager = self.make_manager(self.vault)
                calls = len(self.google.calls)
                with self.assertRaises((ValueError, PermissionError)):
                    manager.read_source(self.reference)
                self.assertEqual(len(self.google.calls), calls)
                self.vault.failure = None
        self.assertEqual(self.fake.sent, [])

    async def test_revocation_during_acquisition_blocks_body_and_retains_spent_attempt(self):
        await self.ready()
        self.google.after_read = lambda: self.editor.content.revoke(self.editor.principal, self.editor.profile_id,
                    expected_approval_sha256=self.editor.head()['digest'])
        self.clock.now += timedelta(minutes=1)
        self.assertEqual(self.ollama.run_due()['status'], 'NOT_SENT')
        self.assertEqual(self.fake.sent, [])
        self.assertFalse(self.ollama.status()['delivery_enabled'])

    async def test_disconnect_before_body_or_after_response_never_recaches_old_data(self):
        await self.ready()
        self.clock.now += timedelta(minutes=1)
        self.fake.before_chat = self.manager.disconnect
        self.assertEqual(self.ollama.run_due()['status'], 'UNKNOWN')
        self.assertEqual(self.fake.sent, [])
        self.assertEqual(self.manager._evidence, {})
        self.assertEqual(self.ollama.status()['state'], 'SOURCE_CONNECTION_REQUIRED')
        self.assertEqual(self.ollama.run_due()['status'], 'BLOCKED')

    async def test_provider_revocation_disables_durably_and_no_automatic_refresh_retry(self):
        await self.ready()
        self.google.denied = True
        self.clock.now += timedelta(minutes=1)
        self.assertEqual(self.ollama.run_due()['status'], 'NOT_SENT')
        reopened = self.make_manager(self.vault)
        with self.assertRaises(DriveError):
            reopened.read_source(self.reference)
        self.assertFalse(reopened._authority()['enabled'])
        self.assertEqual(self.fake.sent, [])

    async def test_lost_refresh_response_remains_spent_after_manager_restart(self):
        await self.ready()
        self.manager._access.clear()
        self.google.lost = True
        with self.assertRaises(DriveError):
            self.manager.read_source(self.reference)
        calls = len(self.google.calls)
        reopened = self.make_manager(self.vault)
        with self.assertRaises(DriveError):
            reopened.read_source(self.reference)
        self.assertEqual(calls, len(self.google.calls))
        self.assertEqual(reopened.status()['state'], 'RECONNECT_REQUIRED')

    async def test_partial_disconnect_cleanup_stays_disabled_after_restart(self):
        await self.ready()
        with patch.object(self.vault, 'delete', side_effect=PermissionError('FAKE_DELETE_FAILED')):
            with self.assertRaises(PermissionError):
                self.manager.disconnect()
        reopened = self.make_manager(self.vault)
        with self.assertRaises(DriveError):
            reopened.read_source(self.reference)
        self.assertFalse(reopened._authority()['enabled'])
        self.assertTrue(any(k.startswith('source-') for k in self.vault.values))
        self.assertEqual(self.fake.sent, [])

    async def test_partial_selection_native_write_keeps_pending_grant_without_replay(self):
        self.manager.configure_client('test-memento-desktop.apps.googleusercontent.com')
        attempt = self.manager.begin()['attempt_id']
        self.manager._auth.phase = 'READY'
        create = self.vault.create
        def interrupted(key, value):
            if key.startswith('source-'):
                raise PermissionError('FAKE_PARTIAL_WRITE')
            return create(key, value)
        with patch.object(self.vault, 'create', side_effect=interrupted):
            with self.assertRaises(PermissionError):
                self.manager.collect_result(attempt)
        self.assertTrue(any(v.get('phase') == 'PENDING_VALIDATION' for v in self.vault.values.values()))
        with self.assertRaises(DriveError):
            self.manager.collect_result(attempt)
        self.assertEqual(self.manager.status()['state'], 'RECONNECT_REQUIRED')

    async def test_other_manager_disconnect_purges_response_and_blocks_late_recaching(self):
        await self.ready()
        generation = self.manager.generation()
        self.manager.remember('test', {'response': 'FAKE_PRIVATE_RESPONSE'}, generation=generation)
        self.assertTrue(self.manager.recall('test'))
        reopened = self.make_manager(self.vault)
        reopened.disconnect()
        self.assertEqual(self.manager.recall('test'), {})
        self.manager.remember('late', {'response': 'FAKE_PRIVATE_RESPONSE'}, generation=generation)
        self.assertEqual(self.manager.recall('late'), {})
        self.assertEqual(self.manager._evidence, {})

    async def test_disconnect_during_inference_drops_late_response_but_preserves_observed_status(self):
        await self.ready()
        chat = self.fake.chat_sources
        def late_reply(*args):
            response = chat(*args)
            self.make_manager(self.vault).disconnect()
            return response
        self.clock.now += timedelta(minutes=1)
        with patch.object(self.fake, 'chat_sources', side_effect=late_reply):
            self.assertEqual(self.ollama.run_due()['status'], 'MODEL_RESPONDED')
        attempt = self.ollama.status()['attempts'][0]
        self.assertEqual(attempt['status'], 'MODEL_RESPONDED')
        self.assertIsNone(attempt['response'])
        self.assertNotIn(self.fake.reply, self.journal())

    async def test_session_evidence_expires_without_erasing_spent_attempt(self):
        await self.ready()
        timer = [0.0]
        self.manager.monotonic = lambda: timer[0]
        self.clock.now += timedelta(minutes=1)
        self.assertEqual(self.ollama.run_due()['status'], 'MODEL_RESPONDED')
        self.assertIsNotNone(self.ollama.status()['attempts'][0]['response'])
        timer[0] = 1801.0
        attempt = self.ollama.status()['attempts'][0]
        self.assertIsNone(attempt['response'])
        self.assertEqual(attempt['status'], 'MODEL_RESPONDED')
        self.assertEqual(self.ollama.run_due()['status'], 'NOT_DUE_OR_ALREADY_ATTEMPTED')

    async def test_pending_oauth_cannot_undo_another_process_disconnect(self):
        await self.ready()
        pending = self.make_manager(self.vault)
        attempt = pending.begin()['attempt_id']
        self.manager.disconnect()
        pending._auth.phase = 'READY'
        calls = len(self.google.calls)
        with self.assertRaises(DriveError):
            pending.collect_result(attempt)
        self.assertEqual(len(self.google.calls), calls)
        self.assertFalse(pending._authority()['enabled'])
        self.assertTrue(any(v.get('phase') == 'PENDING_VALIDATION' for v in self.vault.values.values()))
        with self.assertRaises(DriveError):
            pending.collect_result(attempt)

    async def test_real_threads_body_write_then_disconnect_complete_without_deadlock(self):
        await self.ready()
        entered, release, disconnect_started, done = (threading.Event() for _ in range(4))
        failures, body = [], []
        config = self.ollama._config()
        def writing():
            try:
                with self.ollama._admit_write(config):
                    entered.set()
                    if not release.wait(3):
                        raise AssertionError('FAKE_BODY_RELEASE_TIMEOUT')
                    body.append('FAKE_MODEL_BODY')
            except BaseException as failure:
                failures.append(type(failure).__name__)
        def disconnecting():
            disconnect_started.set()
            try:
                self.manager.disconnect()
            except BaseException as failure:
                failures.append(type(failure).__name__)
            finally:
                done.set()
        writer = threading.Thread(target=writing)
        writer.start()
        self.assertTrue(entered.wait(3))
        disconnector = threading.Thread(target=disconnecting)
        disconnector.start()
        self.assertTrue(disconnect_started.wait(1))
        self.assertFalse(done.is_set())
        release.set()
        writer.join(3); disconnector.join(3)
        self.assertFalse(writer.is_alive() or disconnector.is_alive())
        self.assertEqual(failures, [])
        self.assertEqual(body, ['FAKE_MODEL_BODY'])
        with self.assertRaises(DriveError):
            with self.ollama._admit_write(config):
                self.fail('DISCONNECTED_BODY')

    async def test_refresh_deadline_can_shorten_but_never_extend_original_grant(self):
        await self.ready()
        key = next(k for k in self.vault.values if k.startswith('grant-'))
        self.vault.values[key]['expires_at'] = self.manager.clock() + 100
        deadline = self.vault.values[key]['expires_at']
        original = self.google.post_form
        for seconds in (1000, 10):
            self.manager._access.clear()
            def refresh(*args, **kwargs):
                return {**original(*args, **kwargs), 'refresh_token_expires_in': seconds}
            with patch.object(self.google, 'post_form', side_effect=refresh):
                self.manager.read_source(self.reference)
            self.assertLessEqual(self.vault.values[key]['expires_at'], deadline)
            if seconds == 10:
                self.assertLess(self.vault.values[key]['expires_at'], deadline)

    async def test_fresh_process_native_grant_unknown_no_replay_then_next_generated_occurrence(self):
        native = WindowsCredentials(self.manager.namespace)
        self.addCleanup(lambda: [native.delete(key) for key, _ in native.list()])
        self.vault = native
        self.manager = self.make_manager(native)
        self.editor.drive = self.manager
        await self.ready()
        self.clock.now += timedelta(minutes=1)
        self.fake.lost = True
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            self.assertEqual(self.ollama.run_due()['status'], 'UNKNOWN')
        self.assertEqual(out.getvalue()+err.getvalue(), '')
        for offset, expected in ((0, ('NOT_DUE_OR_ALREADY_ATTEMPTED', 0, 0)), (1, ('MODEL_RESPONDED', 1, 1))):
            when = (self.clock.now+timedelta(minutes=offset)).isoformat()
            child = subprocess.run([sys.executable, '-I', '-B', str(Path(__file__).resolve()),
                '--reopen', str(self.root), when], capture_output=True, timeout=30, check=True)
            self.assertEqual(child.stderr, b'')
            value = json.loads(child.stdout)
            self.assertEqual((value['status'], value['sent'], value['downloads']), expected)
            self.assertEqual(value['prompts'], 0)
            for token in ('FAKE_ACCESS_TOKEN_ONLY', 'FAKE_REFRESH_TOKEN_ONLY'):
                self.assertNotIn(token, child.stdout.decode())
        self.assertEqual(self.ollama.status()['attempts'][1]['status'], 'UNKNOWN')


if __name__ == '__main__':
    if len(sys.argv) == 4 and sys.argv[1] == '--reopen':
        clock = Clock(); clock.now = parse(sys.argv[3])
        editor = create_app(Path(sys.argv[2]), clock=clock).state.editor
        google = Google()
        editor.drive.http, editor.drive.transport = google, google
        # A browser attempt is a test failure. No input() path exists in manager.
        editor.drive.auth_factory = lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError('NO_PROMPTS'))
        model = GroundedModel()
        result = LocalOllama(editor, model).run_due()
        print(json.dumps({'status': result['status'], 'sent': len(model.sent),
            'downloads': sum(c[0] == 'download' for c in google.calls), 'prompts': 0}))
    else:
        unittest.main()
