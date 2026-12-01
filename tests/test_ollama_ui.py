"""Real editor/approval/LocalPull journey with fake model and synthetic custody.

No listener, source access, real model request, Echo receipt or native Windows
storage qualification is supplied by these ASGI form checks.
"""
from datetime import datetime, timedelta, timezone
from html import escape, unescape
from pathlib import Path
import re
import socket
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import httpx

from integrations.chatgpt.memento_events.local_ui import create_app
from integrations.chatgpt.memento_events.ollama_local import LocalOllama


BASE = 'http://127.0.0.1:8768'
TEXT = '\nKeep my chosen perspective. Café 🎵\n<script>data only</script>  '


class Clock:
    def __init__(self):
        self.now = datetime(2026, 11, 19, 12, tzinfo=timezone.utc)

    def __call__(self):
        return self.now


class FakeOllama:
    """Explicit simulated model boundary; the real adapter owns admission."""
    def __init__(self):
        self.inspections = []
        self.sent = []
        self.reply = '<script>model output is data</script> I have not opened the source.'
        self.error = None
        self.inspect_error = None
        self.digest = 'a' * 64

    def inspect(self, model):
        self.inspections.append(model)
        if self.inspect_error:
            raise self.inspect_error
        return {'model': model, 'digest': self.digest}

    def chat(self, model, messages, before_write):
        with before_write():
            self.sent.append((model, messages))
        if self.error:
            raise self.error
        return self.reply


class OllamaUITests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / 'state'
        self.clock = Clock()
        self.app = create_app(self.root, clock=self.clock)
        self.editor = self.app.state.editor
        self.fake = FakeOllama()
        self.editor._ollama = LocalOllama(self.editor, transport=self.fake)
        self.client = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=self.app, client=('127.0.0.1', 9)), base_url=BASE)
        self.addAsyncCleanup(self.client.aclose)
        for name in ('connect', 'bind'):
            guard = patch.object(socket.socket, name, side_effect=AssertionError('NO_APP_NETWORK'))
            guard.start()
            self.addCleanup(guard.stop)
        await self.client.get('/')

    def hidden(self, response, name):
        match = re.search(r'name="' + name + r'" value="([^"]*)"', response.text)
        self.assertIsNotNone(match, response.text)
        return unescape(match.group(1))

    async def post(self, path, fields, **kwargs):
        return await self.client.post(path, data={'csrf': self.editor.csrf, **fields},
            headers={'Origin': BASE}, **kwargs)

    async def prepare(self, text=TEXT):
        prior = self.editor.latest()
        response = await self.post('/draft', {'text': text,
            'draft_sha256': prior['draft_sha256'] if prior else '',
            'source_kind': 'Local teaching note', 'reference': 'approved-pedagogy.txt', 'action': ''})
        self.assertEqual(response.status_code, 303, response.text)
        preview = await self.client.get('/preview')
        fields = {key: self.hidden(preview, key) for key in ('draft_id', 'draft_sha256', 'preview_sha256')}
        response = await self.post('/approve', {**fields, 'confirmation': 'CONFIRM'})
        self.assertEqual(response.status_code, 303, response.text)
        schedule = self.editor.schedule()
        fields = {'cadence': 'interval', 'interval_value': '1', 'interval_unit': 'minutes',
            'time': '', 'timezone': '', 'schedule_sha256': schedule['digest'] if schedule else ''}
        preview = await self.post('/schedule-preview', fields)
        self.assertEqual(preview.status_code, 200, preview.text)
        response = await self.post('/schedule', {**fields,
            'review_sha256': self.hidden(preview, 'review_sha256'), 'confirmation': 'CONFIRM'})
        self.assertEqual(response.status_code, 303, response.text)

    async def connection_review(self):
        response = await self.post('/ollama/review', {'model': 'mistral:latest'})
        self.assertEqual(response.status_code, 200, response.text)
        return response

    def connection_fields(self, response):
        return {key: self.hidden(response, key) for key in ('model', 'confirmation_sha256')} | {'confirmation': 'CONFIRM'}

    async def enable(self):
        preview = await self.connection_review()
        response = await self.post('/ollama/approve', self.connection_fields(preview))
        self.assertEqual(response.status_code, 303, response.text)
        return preview

    async def test_saved_model_without_approval_reopens_without_contact_or_enable(self):
        self.fake.inspect_error = OSError('NO_MODEL_CONTACT_ALLOWED')
        response = await self.post('/ollama/save-model', {'model': 'mistral'})
        self.assertEqual(response.status_code, 303, response.text)
        page = await self.client.get(response.headers['location'])
        self.assertEqual(page.status_code, 200)
        self.assertIn('Model name saved. Saving did not enable reminders.', page.text)
        self.assertIn('Saved model choice: <strong>mistral:latest</strong>', page.text)
        self.assertIn('Review note approval', page.text)
        self.assertIn('value="mistral:latest"', page.text)
        self.assertEqual(self.editor.ollama.status()['state'], 'OFF')
        self.assertFalse(self.editor.ollama.status()['delivery_enabled'])
        reopened = create_app(self.root, clock=self.clock).state.editor
        reopened._ollama = LocalOllama(reopened, transport=self.fake)
        self.assertEqual(reopened.ollama.status()['saved_model'], 'mistral:latest')
        self.assertEqual(reopened.ollama.status()['state'], 'OFF')
        self.assertEqual(self.fake.inspections, [])
        self.assertEqual(self.fake.sent, [])

    async def test_review_error_preserves_candidate_without_saving_or_contacting_model(self):
        self.assertEqual((await self.post('/ollama/save-model', {'model': 'mistral'})).status_code, 303)
        response = await self.post('/ollama/review', {'model': 'another-model'})
        self.assertEqual(response.status_code, 409, response.text)
        self.assertIn('value="another-model:latest"', response.text)
        self.assertIn('Review and approve the note before reviewing delivery.', response.text)
        self.assertEqual(self.editor.ollama.status()['saved_model'], 'mistral:latest')
        self.assertEqual(self.editor.ollama.status()['state'], 'OFF')
        self.assertEqual(self.fake.inspections, [])
        self.assertEqual(self.fake.sent, [])

    async def test_model_choice_is_per_record_after_reopen(self):
        self.assertEqual((await self.post('/ollama/save-model', {'model': 'mistral'})).status_code, 303)
        other = await self.post('/records/new', {'title': 'Second note', 'purpose': 'A separate model choice'})
        self.assertEqual(other.status_code, 303, other.text)
        query = other.headers['location'].split('?', 1)[1]
        response = await self.post('/ollama/save-model?' + query, {'model': 'other-model:local'})
        self.assertEqual(response.status_code, 303, response.text)
        self.assertEqual(self.editor.ollama.status()['saved_model'], 'mistral:latest')
        reopened = create_app(self.root, clock=self.clock)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=reopened, client=('127.0.0.1', 9)), base_url=BASE) as client:
            original = await client.get('/connections')
            second = await client.get('/connections?' + query)
        self.assertIn('Saved model choice: <strong>mistral:latest</strong>', original.text)
        self.assertIn('Saved model choice: <strong>other-model:local</strong>', second.text)
        self.assertNotIn('value="mistral:latest"', second.text)
        self.assertEqual(self.fake.inspections, [])
        self.assertEqual(self.fake.sent, [])

    async def test_save_model_enforces_origin_csrf_and_bounded_name(self):
        self.assertEqual((await self.post('/ollama/save-model', {'model': 'mistral'})).status_code, 303)
        denied = await self.client.post('/ollama/save-model', data={'csrf': 'wrong', 'model': 'other'}, headers={'Origin': BASE})
        self.assertEqual(denied.status_code, 403)
        denied = await self.client.post('/ollama/save-model', data={'csrf': self.editor.csrf, 'model': 'other'}, headers={'Origin': 'https://outside.example'})
        self.assertEqual(denied.status_code, 403)
        for value in ('', ' mistral', 'two models', '<script>data</script>', 'x' * 200, 'x' * 201):
            invalid = await self.post('/ollama/save-model', {'model': value})
            self.assertEqual(invalid.status_code, 409, invalid.text)
            self.assertEqual(self.editor.ollama.status()['saved_model'], 'mistral:latest')
        missing = await self.post('/ollama/save-model?record=UNKNOWN-RECORD', {'model': 'other'})
        self.assertEqual(missing.status_code, 409)
        self.assertEqual(self.editor.ollama.status()['state'], 'OFF')
        self.assertEqual(self.fake.inspections, [])
        self.assertEqual(self.fake.sent, [])

    async def test_save_or_cancel_or_failed_review_keeps_existing_active_binding(self):
        await self.prepare()
        await self.enable()
        previous = self.editor.ollama._config()
        calls = len(self.fake.inspections)
        saved = await self.post('/ollama/save-model', {'model': 'different-model'})
        self.assertEqual(saved.status_code, 303, saved.text)
        page = await self.client.get('/connections')
        self.assertIn('Saved model choice: <strong>different-model:latest</strong>', page.text)
        self.assertIn('Approved connection model: <strong>mistral:latest</strong>', page.text)
        self.assertIn('Earlier approved reminders still use mistral:latest', page.text)
        self.assertEqual(len(self.fake.inspections), calls)
        self.assertEqual(self.editor.ollama._config(), previous)
        review = await self.post('/ollama/review', {'model': 'different-model'})
        self.assertEqual(review.status_code, 200, review.text)
        await self.client.get('/connections')  # Cancel without submitting approval.
        self.assertEqual(self.editor.ollama._config(), previous)
        self.fake.inspect_error = OSError('PRIVATE_MODEL_ERROR')
        failed = await self.post('/ollama/review', {'model': 'different-model'})
        self.assertEqual(failed.status_code, 409)
        self.assertNotIn('PRIVATE_MODEL_ERROR', failed.text)
        self.assertEqual(self.editor.ollama._config(), previous)
        self.assertEqual(self.editor.ollama.status()['saved_model'], 'different-model:latest')
        self.assertEqual(self.fake.sent, [])
        self.fake.inspect_error = None
        self.clock.now += timedelta(minutes=1)
        self.assertEqual((await self.post('/ollama/check', {})).status_code, 200)
        self.assertEqual(self.fake.sent[0][0], 'mistral:latest')

    async def test_default_off_and_unapproved_draft_cannot_enable(self):
        page = await self.client.get('/connections')
        self.assertEqual(page.status_code, 200)
        self.assertIn('Local model delivery is off', page.text)
        self.assertIn('does not start it, download models or select a cloud model', page.text)
        self.assertIn('unencrypted same-user store', page.text)
        self.assertEqual(self.fake.inspections, [])
        await self.post('/draft', {'text': TEXT, 'draft_sha256': ''})
        response = await self.post('/ollama/review', {'model': 'mistral:latest'})
        self.assertEqual(response.status_code, 409)
        self.assertEqual(self.editor.ollama.status()['state'], 'OFF')
        self.assertEqual(self.fake.sent, [])

    async def test_exact_review_cancel_and_explicit_confirmation(self):
        await self.prepare()
        page = await self.connection_review()
        self.assertIn('<pre>\n' + escape(TEXT) + '</pre>', page.text)
        self.assertIn('approved-pedagogy.txt', page.text)
        self.assertIn('Every 1 minute', page.text)
        self.assertIn('id="ollama-prompt-preview"', page.text)
        self.assertIn('Enable approved reminders to this local model while Memento is open.', page.text)
        self.assertIn('already due may run on the next check', page.text)
        self.assertIn('mutable model tag', page.text)
        self.assertIn('Do not retag or replace this model', page.text)
        self.assertIn('Each occurrence starts an independent Ollama chat request', page.text)
        self.assertIn('existing conversation or retain chat history', page.text)
        self.assertNotIn('<script>data only</script>', page.text)
        self.assertEqual(self.fake.sent, [])
        canceled = await self.client.get('/connections')
        self.assertIn('Local model delivery is off', canceled.text)
        fields = self.connection_fields(page)
        response = await self.post('/ollama/approve', {**fields, 'confirmation': 'no'})
        self.assertEqual(response.status_code, 409)
        self.assertEqual(self.editor.ollama.status()['state'], 'OFF')
        response = await self.post('/ollama/approve', fields)
        self.assertEqual(response.status_code, 303)
        self.assertEqual(self.editor.ollama.status()['state'], 'READY')
        self.assertEqual(self.fake.sent, [])

    async def test_due_occurrence_response_status_and_pause(self):
        await self.prepare()
        await self.enable()
        early = await self.post('/ollama/check', {})
        self.assertEqual(early.status_code, 200)
        self.assertEqual(self.fake.sent, [])
        self.clock.now += timedelta(minutes=1)
        sent = await self.post('/ollama/check', {})
        self.assertEqual(sent.status_code, 200, sent.text)
        self.assertEqual(len(self.fake.sent), 1)
        page = await self.client.get('/connections')
        self.assertIn(escape(self.fake.reply), page.text)
        self.assertNotIn('<script>model output is data</script>', page.text)
        self.assertIn('Assigned source use: not independently verified', page.text)
        self.assertIn('separate from Echo DOT delivery', page.text)
        self.assertEqual(self.editor.ollama.status()['attempts'][0]['status'], 'MODEL_RESPONDED')
        self.assertEqual((await self.post('/ollama/pause', {})).status_code, 303)
        self.clock.now += timedelta(minutes=1)
        await self.post('/ollama/check', {})
        self.assertEqual(len(self.fake.sent), 1)
        self.assertEqual(self.editor.ollama.status()['state'], 'PAUSED')

    async def test_configured_local_target_never_automatically_falls_back_to_manual_dot(self):
        await self.prepare()
        # A user who has not selected a local destination retains the manual
        # due-reminder fallback. Selecting one changes only that automatic UI.
        for path in ('/', '/connections'):
            page = await self.client.get(path)
            self.assertEqual(page.status_code, 200)
            self.assertIn('id="manual-due-dialog"', page.text)
        await self.enable()
        self.clock.now += timedelta(minutes=1)

        async def no_automatic_handoff(state):
            self.assertEqual(self.editor.ollama.status()['state'], state)
            for path in ('/', '/connections'):
                page = await self.client.get(path)
                self.assertEqual(page.status_code, 200)
                self.assertNotIn('id="manual-due-dialog"', page.text)
                if path == '/':
                    self.assertNotIn('ChatGPT delivery is not connected here.', page.text)
                    notice = {
                        'READY': 'Automatic local Ollama reminders are approved for this note.',
                        'PAUSED': 'Local Ollama delivery is paused.',
                        'APPROVAL_CHANGED': 'Local Ollama delivery is blocked by changed or revoked approval.',
                    }[state]
                    self.assertIn(notice, page.text)
            self.assertEqual(self.fake.sent, [])
            self.assertEqual(self.editor.ollama.status()['attempts'], [])

        await no_automatic_handoff('READY')
        paused = await self.post('/ollama/pause', {})
        self.assertEqual(paused.status_code, 303)
        await no_automatic_handoff('PAUSED')
        # Explicitly requesting a copy-paste prompt still works while paused;
        # preparing it is neither delivery nor a model receipt.
        manual = await self.post('/manual-handoff', {'approval_sha256': self.editor.head()['digest']})
        self.assertEqual(manual.status_code, 200, manual.text)
        self.assertIn('id="manual-handoff-prompt"', manual.text)
        self.assertIn('Not copied or sent.', manual.text)
        self.assertEqual(self.fake.sent, [])
        self.assertEqual(self.editor.ollama.status()['attempts'], [])
        revoked = await self.post('/revoke', {'approval_sha256': self.editor.head()['digest']})
        self.assertEqual(revoked.status_code, 303)
        await no_automatic_handoff('APPROVAL_CHANGED')

    async def test_lost_reply_is_visible_and_not_replayed_on_reopen(self):
        await self.prepare()
        await self.enable()
        self.fake.error = OSError('SIMULATED_LOST_REPLY_PRIVATE_TEXT')
        self.clock.now += timedelta(minutes=1)
        response = await self.post('/ollama/check', {})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertIn('uncertain', response.text)
        page = await self.client.get('/connections')
        self.assertIn('will not be replayed automatically', page.text)
        self.assertNotIn('SIMULATED_LOST_REPLY_PRIVATE_TEXT', page.text)
        self.assertEqual(len(self.fake.sent), 1)
        reopened = create_app(self.root, clock=self.clock).state.editor
        reopened._ollama = LocalOllama(reopened, transport=self.fake)
        self.assertEqual(reopened.ollama.run_due()['status'], 'NOT_DUE_OR_ALREADY_ATTEMPTED')
        self.assertEqual(len(self.fake.sent), 1)

    async def test_inaccessible_preflight_has_visible_health_without_attempt(self):
        await self.prepare()
        await self.enable()
        self.fake.inspect_error = OSError('PRIVATE_SIMULATED_CONNECTION_ERROR')
        self.clock.now += timedelta(minutes=1)
        response = await self.post('/ollama/check', {})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertIn('blocked', response.text)
        page = await self.client.get('/connections')
        self.assertIn('last local model check was blocked', page.text)
        self.assertNotIn('PRIVATE_SIMULATED_CONNECTION_ERROR', page.text)
        self.assertEqual(self.editor.ollama.status()['attempts'], [])
        self.assertEqual(self.fake.sent, [])

    async def test_history_keeps_prior_response_and_unknown_after_model_change(self):
        await self.prepare()
        await self.enable()
        self.fake.reply = '<prior-model-response>retained output</prior-model-response>'
        self.clock.now += timedelta(minutes=1)
        self.assertEqual((await self.post('/ollama/check', {})).status_code, 200)
        self.fake.error = OSError('PRIVATE_LOST_SECOND_REPLY')
        self.clock.now += timedelta(minutes=1)
        self.assertEqual((await self.post('/ollama/check', {})).status_code, 200)
        previous = self.editor.ollama.status()
        self.assertEqual(len(previous['attempts']), 2)
        self.assertEqual({row['status'] for row in previous['attempts']}, {'MODEL_RESPONDED', 'UNKNOWN'})
        previous_destinations = {row['destination'] for row in previous['history']}
        self.fake.error = None
        self.fake.digest = 'b' * 64
        review = await self.post('/ollama/review', {'model': 'replacement:latest'})
        self.assertEqual(review.status_code, 200, review.text)
        self.assertEqual((await self.post('/ollama/approve', self.connection_fields(review))).status_code, 303)
        current = self.editor.ollama.status()
        self.assertEqual(current['model'], 'replacement:latest')
        self.assertEqual(current['attempts'], [])
        self.assertEqual(len(current['history']), 2)
        self.assertEqual({row['destination'] for row in current['history']}, previous_destinations)
        before_inspections = len(self.fake.inspections)
        page = await self.client.get('/connections')
        self.assertEqual(page.status_code, 200)
        self.assertIn('Recent history across local model connections', page.text)
        self.assertIn('Recorded model: <strong>mistral:latest</strong>', page.text)
        self.assertIn(escape(self.fake.reply), page.text)
        self.assertNotIn(self.fake.reply, page.text)
        self.assertIn('uncertain and will not be replayed automatically', page.text)
        self.assertIn('Recent uncertain outcomes: 1.', page.text)
        self.assertIn('LOCAL_CONSUMER_ACKNOWLEDGED', page.text)
        self.assertIn('NOT_ESTABLISHED', page.text)
        self.assertNotIn('PRIVATE_LOST_SECOND_REPLY', page.text)
        self.assertEqual(len(self.fake.inspections), before_inspections)
        self.assertEqual(len(self.fake.sent), 2)

    async def test_replaced_approval_and_revocation_block_delivery(self):
        await self.prepare()
        old_review = await self.enable()
        await self.prepare('A separately approved correction')
        stale = await self.post('/ollama/approve', self.connection_fields(old_review))
        self.assertEqual(stale.status_code, 409)
        self.assertEqual(self.editor.ollama.status()['state'], 'APPROVAL_CHANGED')
        self.clock.now += timedelta(minutes=1)
        await self.post('/ollama/check', {})
        self.assertEqual(self.fake.sent, [])
        await self.enable()
        response = await self.post('/revoke', {'approval_sha256': self.editor.head()['digest']})
        self.assertEqual(response.status_code, 303)
        await self.post('/ollama/check', {})
        self.assertEqual(self.fake.sent, [])

    async def test_csrf_origin_and_foreign_record_cannot_approve(self):
        await self.prepare()
        review = await self.connection_review()
        fields = self.connection_fields(review)
        denied = await self.client.post('/ollama/approve', data={'csrf': 'wrong', **fields}, headers={'Origin': BASE})
        self.assertEqual(denied.status_code, 403)
        denied = await self.client.post('/ollama/approve', data={'csrf': self.editor.csrf, **fields}, headers={'Origin': 'https://outside.example'})
        self.assertEqual(denied.status_code, 403)
        other = await self.post('/records/new', {'title': 'Another record', 'purpose': 'Separate local guidance'})
        self.assertEqual(other.status_code, 303, other.text)
        query = other.headers['location'].split('?', 1)[1]
        denied = await self.post('/ollama/approve?' + query, fields)
        self.assertEqual(denied.status_code, 409, denied.text)
        self.assertEqual(self.editor.ollama.status()['state'], 'OFF')
        self.assertEqual(self.fake.sent, [])

    async def test_authenticated_owner_editor_cannot_select_local_route(self):
        # UI boundary simulation only; real hosted-owner authentication is
        # separately qualified by the maintained owner-host checks.
        self.editor.owner_bound = True
        page = await self.client.get('/connections')
        self.assertEqual(page.status_code, 409)
        self.assertIn('unavailable in authenticated owner mode', page.text)
        response = await self.post('/ollama/review', {'model': 'mistral:latest'})
        self.assertEqual(response.status_code, 409)
        response = await self.post('/ollama/save-model', {'model': 'mistral'})
        self.assertEqual(response.status_code, 409)
        self.assertEqual(self.fake.inspections, [])
        self.assertEqual(self.fake.sent, [])
