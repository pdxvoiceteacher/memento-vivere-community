"""Composed source-reading UI, disposable files and real consumers; model is fake.

No owner data, network, actual inference or installed application is used.
"""
from datetime import timedelta
from html import escape
import json
import unittest

import test_ollama_ui as ui_fixture
from integrations.chatgpt.memento_events.ollama_ui import _source_evidence


class SourceGroundingUITests(unittest.IsolatedAsyncioTestCase):
    hidden = ui_fixture.OllamaUITests.hidden
    post = ui_fixture.OllamaUITests.post

    async def asyncSetUp(self):
        await ui_fixture.OllamaUITests.asyncSetUp(self)
        # Simulated model capacity and inference only; real source reader,
        # approval, queue, admission, result and UI consumers remain joined.
        self.fake.source_context = lambda model: 32768
        self.fake.chat_sources = lambda model, messages, before_write, context_tokens: self.fake.chat(model, messages, before_write)
        self.source = self.root.parent / 'approved-context.md'
        self.source_text = 'Updated project fact: the calibration pitch is 442 Hz.\n<script>document data only</script>\n'
        self.source.write_text(self.source_text, encoding='utf-8', newline='\n')

    async def prepare_source(self, *, reference=None):
        response = await self.post('/draft', {'text': 'Compare the assigned source with the claim that calibration is 440 Hz. Cite the source and correct any mismatch.',
            'draft_sha256': '', 'source_kind': 'Current project context',
            'reference': str(self.source) if reference is None else reference, 'action': ''})
        self.assertEqual(response.status_code, 303, response.text)
        preview = await self.client.get('/preview')
        fields = {key: self.hidden(preview, key) for key in ('draft_id', 'draft_sha256', 'preview_sha256')}
        response = await self.post('/approve', {**fields, 'confirmation': 'CONFIRM'})
        self.assertEqual(response.status_code, 303, response.text)
        fields = {'cadence': 'interval', 'interval_value': '1', 'interval_unit': 'minutes',
            'time': '', 'timezone': '', 'schedule_sha256': ''}
        preview = await self.post('/schedule-preview', fields)
        self.assertEqual(preview.status_code, 200, preview.text)
        response = await self.post('/schedule', {**fields,
            'review_sha256': self.hidden(preview, 'review_sha256'), 'confirmation': 'CONFIRM'})
        self.assertEqual(response.status_code, 303, response.text)
        self.assertEqual((await self.post('/ollama/save-model', {'model': 'mistral'})).status_code, 303)

    async def source_review(self):
        return await self.post('/ollama/review', {'model': 'mistral:latest', 'read_sources': 'READ_CURRENT'})

    def approval_fields(self, response):
        return {key: self.hidden(response, key) for key in ('model', 'confirmation_sha256')} | {
            'read_sources': 'READ_CURRENT', 'confirmation': 'CONFIRM'}

    async def test_source_reading_is_optional_and_get_cannot_read_or_enable(self):
        self.assertEqual(_source_evidence({'source_evidence': {}}), '')
        self.assertEqual(_source_evidence({}), '')
        empty = await self.client.get('/connections')
        self.assertNotIn('name="read_sources"', empty.text)
        await self.prepare_source(reference=str(self.source.parent / 'not-present.md'))
        page = await self.client.get('/connections')
        self.assertEqual(page.status_code, 200, page.text)
        self.assertIn('Read assigned sources with each reminder', page.text)
        self.assertIn('DOCX headers, footnotes and comments are excluded.', page.text)
        self.assertIn('name="read_sources" value="READ_CURRENT">', page.text)
        self.assertNotIn('name="read_sources" value="READ_CURRENT" checked', page.text)
        review = await self.post('/ollama/review', {'model': 'mistral:latest'})
        self.assertEqual(review.status_code, 200, review.text)
        self.assertIn('Document reading is off for this connection review.', review.text)
        self.assertNotIn('type="hidden" name="read_sources"', review.text)
        fields = {key: self.hidden(review, key) for key in ('model', 'confirmation_sha256')}
        self.assertEqual((await self.post('/ollama/approve', {**fields, 'confirmation': 'CONFIRM'})).status_code, 303)
        self.assertEqual(self.editor.ollama.status()['source_reading'], 'REFERENCES_ONLY')
        self.assertEqual(self.fake.sent, [])

    async def test_review_shows_exact_escaped_source_and_cancel_does_not_activate(self):
        await self.prepare_source()
        review = await self.source_review()
        self.assertEqual(review.status_code, 200, review.text)
        self.assertIn('Source text in this review', review.text)
        self.assertIn(escape(self.source_text), review.text)
        self.assertNotIn('<script>document data only</script>', review.text)
        self.assertIn('Text SHA-256:', review.text)
        self.assertIn('the text may change after this preview', review.text)
        self.assertIn('type="hidden" name="read_sources" value="READ_CURRENT"', review.text)
        self.assertIn('I also authorize reading the current contents', review.text)
        self.assertIn('Each occurrence starts an independent Ollama chat request', review.text)
        self.assertEqual(self.editor.ollama.status()['state'], 'OFF')
        self.assertEqual((await self.client.get('/connections')).status_code, 200)
        self.assertEqual(self.editor.ollama.status()['state'], 'OFF')
        self.assertEqual(self.fake.sent, [])

    async def test_explicit_source_approval_dispatch_and_quote_evidence(self):
        await self.prepare_source()
        review = await self.source_review()
        self.assertEqual(review.status_code, 200, review.text)
        fields = self.approval_fields(review)
        missing_choice = {key: value for key, value in fields.items() if key != 'read_sources'}
        denied = await self.post('/ollama/approve', missing_choice)
        self.assertEqual(denied.status_code, 409, denied.text)
        self.assertEqual(self.editor.ollama.status()['state'], 'OFF')
        approved = await self.post('/ollama/approve', fields)
        self.assertEqual(approved.status_code, 303, approved.text)
        self.assertEqual(self.editor.ollama.status()['source_reading'], 'CURRENT_APPROVED_SOURCES')
        self.fake.reply = json.dumps({'context_check': 'The proposed 440 Hz claim differs from the assigned source.',
            'correction': 'Use 442 Hz for this project.',
            'sources': [{'id': 'S1', 'quote': 'Updated project fact: the calibration pitch is 442 Hz.'}],
            'uncertainty': 'Only this supplied source is checked.'})
        self.clock.now += timedelta(minutes=1)
        result = await self.post('/ollama/check', {})
        self.assertEqual(result.status_code, 200, result.text)
        self.assertEqual(len(self.fake.sent), 1)
        self.assertIn('Updated project fact: the calibration pitch is 442 Hz.', json.dumps(self.fake.sent[0][1], ensure_ascii=False))
        status = self.editor.ollama.status()
        self.assertEqual(status['attempts'][0]['status'], 'MODEL_RESPONDED')
        page = await self.client.get('/connections')
        self.assertIn('Memento supplied document text and recorded a model response.', page.text)
        self.assertIn('Exact quote matches the supplied text.', page.text)
        self.assertIn('does not verify that an answer is correct', page.text)
        self.assertIn('Assigned source use: not independently verified', page.text)
        self.assertIn('442 Hz', page.text)

    async def test_source_preview_change_blocks_approval_without_replacing_enabled_binding(self):
        await self.prepare_source()
        old = await self.post('/ollama/review', {'model': 'mistral:latest'})
        fields = {key: self.hidden(old, key) for key in ('model', 'confirmation_sha256')}
        self.assertEqual((await self.post('/ollama/approve', {**fields, 'confirmation': 'CONFIRM'})).status_code, 303)
        previous = self.editor.ollama._config()
        review = await self.source_review()
        self.assertEqual(review.status_code, 200, review.text)
        self.source.write_text('Changed after review: calibration is 443 Hz.', encoding='utf-8')
        denied = await self.post('/ollama/approve', self.approval_fields(review))
        self.assertEqual(denied.status_code, 409, denied.text)
        self.assertEqual(self.editor.ollama._config(), previous)
        self.assertEqual(self.fake.sent, [])

    async def test_missing_source_error_keeps_opt_in_and_hides_raw_diagnostics(self):
        await self.prepare_source(reference=str(self.source.parent / 'missing-source.md'))
        review = await self.source_review()
        self.assertEqual(review.status_code, 409, review.text)
        self.assertIn('An assigned source could not be read or its preview changed.', review.text)
        self.assertIn('name="read_sources" value="READ_CURRENT" checked', review.text)
        self.assertNotIn('FileNotFoundError', review.text)
        self.assertNotIn('Traceback', review.text)
        self.assertEqual(self.editor.ollama.status()['state'], 'OFF')
        self.assertEqual(self.fake.sent, [])

    async def test_source_opt_in_is_exact_and_origin_csrf_guarded(self):
        await self.prepare_source()
        for value in ('on', 'true', 'False', '', 'READ_ALL'):
            response = await self.post('/ollama/review', {'model': 'mistral:latest', 'read_sources': value})
            self.assertEqual(response.status_code, 409, response.text)
        fields = {'model': 'mistral:latest', 'read_sources': 'READ_CURRENT'}
        bad_csrf = await self.client.post('/ollama/review', data={'csrf': 'wrong', **fields}, headers={'Origin': 'http://127.0.0.1:8768'})
        self.assertEqual(bad_csrf.status_code, 403)
        bad_origin = await self.client.post('/ollama/review', data={'csrf': self.editor.csrf, **fields}, headers={'Origin': 'https://outside.example'})
        self.assertEqual(bad_origin.status_code, 403)
        self.assertEqual(self.fake.sent, [])
        self.assertEqual(self.editor.ollama.status()['state'], 'OFF')

    async def test_missing_source_after_approval_has_actionable_sanitized_outcome(self):
        await self.prepare_source()
        review = await self.source_review()
        self.assertEqual((await self.post('/ollama/approve', self.approval_fields(review))).status_code, 303)
        self.source.unlink()
        self.clock.now += timedelta(minutes=1)
        result = await self.post('/ollama/check', {})
        self.assertEqual(result.status_code, 200, result.text)
        self.assertEqual(self.fake.sent, [])
        page = await self.client.get('/connections')
        self.assertIn('missing, inaccessible or not an ordinary local file', page.text)
        self.assertIn('This spent attempt will not be replayed', page.text)
        self.assertNotIn('Traceback', page.text)

