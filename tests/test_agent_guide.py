"""External-agent form journey, real editor/consumer with disposable fake model.

These deterministic checks do not qualify an LLM's ability to navigate the UI.
No app listener, real model request, source retrieval or installed data is used.
"""
from contextlib import closing
from datetime import timedelta
from html import escape
from pathlib import Path

import test_ollama_ui as model_ui
from integrations.chatgpt.memento_events.local_ui import create_app


class AgentGuideTests(model_ui.OllamaUITests):
    def event_count(self):
        with closing(self.editor.store.connect()) as db:
            return db.execute('SELECT count(*) FROM events').fetchone()[0]

    async def test_discoverable_guide_is_read_only_and_contains_no_note_body(self):
        await self.prepare('Private fixture content must not enter static instructions.')
        await self.enable()
        before = self.event_count(), self.editor.head(), self.editor.schedule(), self.editor.ollama._config()
        inspections = len(self.fake.inspections)
        home = await self.client.get('/')
        self.assertIn('AI agent guide</a>', home.text)
        self.assertIn('type="text/plain" title="Memento AI agent instructions" href="/AGENTS.md"', home.text)
        raw = await self.client.get('/AGENTS.md')
        guide = await self.client.get('/agent-guide')
        expected = (Path(__file__).resolve().parents[1] / 'integrations/chatgpt/memento_events/AGENTS.md').read_text(encoding='utf-8')
        self.assertEqual(raw.status_code, 200)
        self.assertEqual(raw.text, expected)
        self.assertTrue(raw.headers['content-type'].startswith('text/plain'))
        self.assertEqual(raw.headers['cache-control'], 'no-store')
        self.assertIn(escape(expected), guide.text)
        self.assertNotIn('Private fixture content', raw.text)
        self.assertNotIn('Private fixture content', guide.text)
        self.assertEqual(before, (self.event_count(), self.editor.head(), self.editor.schedule(), self.editor.ollama._config()))
        self.assertEqual(len(self.fake.inspections), inspections)
        self.assertEqual(self.fake.sent, [])

    async def test_guide_keeps_loopback_origin_and_read_only_method_guards(self):
        before = self.event_count()
        for path in ('/AGENTS.md', '/agent-guide'):
            for headers in ({'Host': 'remote.example'}, {'Origin': 'https://remote.example'}, {'Sec-Fetch-Site': 'cross-site'}):
                self.assertEqual((await self.client.get(path, headers=headers)).status_code, 403)
            self.assertEqual((await self.post(path, {})).status_code, 405)
        self.assertEqual(self.event_count(), before)
        self.assertEqual(self.fake.sent, [])

    async def test_agent_can_fill_existing_forms_then_explicit_fixture_approval_runs_once(self):
        # Fixture owner request: this exact generated note/reference, every 7
        # minutes to mistral:latest. Confirmations below are explicit TEST opt-in.
        guide = await self.client.get('/AGENTS.md')
        self.assertIn('Save & preview', guide.text)
        text = '\nCheck evidence before answering. Preserve uncertainty. Café 🎵  '
        fields = {'text': text, 'draft_sha256': '', 'text_origin': 'MODEL_RECONSTRUCTED',
            'source_kind': 'Owner-selected teaching source', 'reference': 'UVLM/pinned-teaching-note.md',
            'purpose': 'Check for context drift', 'feedback_enabled': 'off',
            'feedback_request': 'Describe what was actually observed.', 'feedback_window_seconds': '86400'}
        saved = await self.post('/draft', fields)
        self.assertEqual(saved.status_code, 303, saved.text)
        self.assertIsNone(self.editor.head())
        self.assertIsNone(self.editor.schedule())
        self.assertFalse(self.editor.ollama.status()['delivery_enabled'])
        self.assertEqual(self.editor.latest()['source']['text'], text)
        self.assertEqual(self.editor.latest()['source']['origin']['kind'], 'MODEL_RECONSTRUCTED')
        preview = await self.client.get('/preview')
        self.assertIn('Model prepared or rephrased text</strong>', preview.text)
        self.assertIn(escape(text), preview.text)
        self.assertIn('UVLM/pinned-teaching-note.md', preview.text)
        approved = await self.post('/approve', {**{k: self.hidden(preview, k) for k in
            ('draft_id', 'draft_sha256', 'preview_sha256')}, 'confirmation': 'CONFIRM'})
        self.assertEqual(approved.status_code, 303, approved.text)
        timing = {'cadence': 'interval', 'interval_value': '7', 'interval_unit': 'minutes',
            'time': '', 'timezone': '', 'schedule_sha256': ''}
        review = await self.post('/schedule-preview', timing)
        self.assertEqual(review.status_code, 200, review.text)
        confirmed = await self.post('/schedule', {**timing,
            'review_sha256': self.hidden(review, 'review_sha256'), 'confirmation': 'CONFIRM'})
        self.assertEqual(confirmed.status_code, 303, confirmed.text)
        self.assertEqual((await self.post('/ollama/save-model', {'model': 'mistral:latest'})).status_code, 303)
        self.assertEqual(self.fake.inspections, [])
        self.assertEqual(self.fake.sent, [])
        await self.enable()
        self.clock.now += timedelta(minutes=7)
        await self.post('/ollama/check', {})
        await self.post('/ollama/check', {})
        self.assertEqual(len(self.fake.sent), 1)
        self.assertTrue(any(text in message['content'] for message in self.fake.sent[0][1]))
        reopened = create_app(self.root, clock=self.clock).state.editor
        self.assertEqual(reopened.latest()['source']['origin']['kind'], 'MODEL_RECONSTRUCTED')
        self.assertEqual(reopened.latest()['draft_sha256'], self.editor.latest()['draft_sha256'])
        self.assertEqual(self.editor.ollama.status()['attempts'][0]['status'], 'MODEL_RESPONDED')

    async def test_text_origin_changes_exact_draft_and_stale_approval_is_rejected(self):
        text = 'Same words; the declared preparation method changed.'
        self.assertEqual((await self.post('/draft', {'text': text, 'draft_sha256': ''})).status_code, 303)
        old = self.editor.latest()
        preview = await self.client.get('/preview')
        update = {'text': text, 'draft_sha256': old['draft_sha256'], 'text_origin': 'MODEL_RECONSTRUCTED'}
        self.assertEqual((await self.post('/draft', update)).status_code, 303)
        new = self.editor.latest()
        self.assertNotEqual(new['draft_sha256'], old['draft_sha256'])
        stale = await self.post('/approve', {**{k: self.hidden(preview, k) for k in
            ('draft_id', 'draft_sha256', 'preview_sha256')}, 'confirmation': 'CONFIRM'})
        self.assertEqual(stale.status_code, 409)
        self.assertIsNone(self.editor.head())
        self.assertEqual((await self.post('/draft', update)).status_code, 409)
        self.assertEqual(self.editor.latest()['draft_sha256'], new['draft_sha256'])
        self.assertEqual(self.fake.sent, [])

    async def test_model_origin_survives_validation_recovery_and_invalid_choice_cannot_save(self):
        fields = {'text': 'Generated draft for correction.', 'draft_sha256': '',
            'text_origin': 'MODEL_RECONSTRUCTED', 'feedback_enabled': 'on',
            'feedback_request': 'State what you observed.', 'feedback_window_seconds': 'invalid'}
        response = await self.post('/draft', fields)
        self.assertEqual(response.status_code, 409)
        self.assertIsNone(self.editor.latest())
        self.assertIn('value="MODEL_RECONSTRUCTED" selected', response.text)
        fixed = await self.post('/draft', {**fields, 'feedback_window_seconds': '60'})
        self.assertEqual(fixed.status_code, 303, fixed.text)
        draft = self.editor.latest()
        page = await self.client.get('/')
        self.assertIn('value="MODEL_RECONSTRUCTED" selected', page.text)
        denied = await self.post('/draft', {'text': 'Invalid origin must not save.',
            'draft_sha256': draft['draft_sha256'], 'text_origin': 'PUBLISHER_EXCERPT'})
        self.assertEqual(denied.status_code, 409)
        self.assertEqual(self.editor.latest()['draft_sha256'], draft['draft_sha256'])
        self.assertIsNone(self.editor.head())
        self.assertEqual(self.fake.sent, [])
