"""Guided local context setup through maintained authoring/delivery routes.

Disposable SQLite and fake Ollama under synthetic custody. No real model,
source retrieval, installed owner data or application network is exercised.
"""
from datetime import timedelta
from html import escape
from html.parser import HTMLParser
import json
import sqlite3
import unittest
from unittest.mock import patch

import httpx

from integrations.chatgpt.memento_events.local_ui import create_app
from integrations.chatgpt.memento_events.ollama_local import LocalOllama
from integrations.chatgpt.memento_events.setup_draft import LocalDraftBuilder
import test_ollama_ui as model_ui
import test_setup_assistant as journey
from test_setup_draft import FakeDraftTransport


INSTRUCTIONS = [
    'Separate observation from inference. Café 🎵',
    'Check uncertainty before changing a claim.\nKeep the quoted wording.',
]
SOURCES = [
    {'source_kind': 'UVLM pedagogy <label>', 'reference': r'C:\UVLM\Library\source A.md#voice'},
    {'source_kind': 'Research note', 'reference': 'https://example.invalid/study?q=é&part=2'},
]


class Buttons(HTMLParser):
    def __init__(self):
        super().__init__()
        self.buttons, self.current = [], None

    def handle_starttag(self, tag, attrs):
        if tag == 'button':
            self.current = {'attrs': dict(attrs), 'label': ''}
            self.buttons.append(self.current)

    def handle_data(self, value):
        if self.current is not None:
            self.current['label'] += value

    def handle_endtag(self, tag):
        if tag == 'button':
            self.current = None


class GuidedContextSetupTests(unittest.IsolatedAsyncioTestCase):
    # Delegate the maintained real-route fixture, not its test methods.
    asyncSetUp = model_ui.OllamaUITests.asyncSetUp
    hidden = model_ui.OllamaUITests.hidden
    post = model_ui.OllamaUITests.post
    prepare_existing = model_ui.OllamaUITests.prepare
    connection_review = model_ui.OllamaUITests.connection_review
    connection_fields = model_ui.OllamaUITests.connection_fields
    enable = model_ui.OllamaUITests.enable
    events = journey.SetupAssistantTests.events
    existing_hourly = journey.SetupAssistantTests.existing_hourly
    form_fields = journey.SetupAssistantTests.form_fields
    client_for = journey.SetupAssistantTests.client_for
    approve_record = journey.SetupAssistantTests.approve_record

    def original_state(self):
        return (self.editor.latest(), self.editor.head(), self.editor.schedule(),
                self.editor.ollama._config())

    def context(self, instructions=None, sources=None):
        return {'core_instructions': INSTRUCTIONS if instructions is None else instructions,
                'sources': SOURCES if sources is None else sources}

    async def guided_form(self, instructions=None, sources=None):
        page = await self.client.get('/guided-setup')
        self.assertEqual(page.status_code, 200, page.text)
        fields = self.form_fields(page, '/guided-setup/create')
        context = self.context(instructions, sources)
        # This is the browser serialization boundary, not model output or a
        # fabricated authoring event. Native tokens/CSRF come from the form.
        fields.update(title='Evidence and context — Café', purpose='Check and correct context drift.',
            text='\n\n'.join(context['core_instructions']), text_origin='USER_PASTED',
            context_fields=json.dumps(context, ensure_ascii=False), model='mistral:latest',
            cadence='interval', interval_value='6', interval_unit='minutes', time='', timezone='',
            once_at='', hourly_minute='', hourly_every='', hourly_start='')
        for key in ('source_kind', 'reference'):
            if key in fields:
                fields[key] = ''
        return page, fields

    async def create_guided(self, instructions=None, sources=None):
        _, fields = await self.guided_form(instructions, sources)
        response = await self.post('/guided-setup/create', fields)
        self.assertEqual(response.status_code, 303, response.text)
        location = response.headers['location']
        identifier = location.split('record=', 1)[1]
        return self.app.state.record_editors[identifier], location, fields

    async def connect_record(self, app, client, location):
        identifier = location.split('record=', 1)[1]
        query = '?record=' + identifier
        home = await client.get('/' + query)
        fields = self.form_fields(home, '/schedule-preview')
        self.assertEqual((fields['cadence'], fields['interval_value'], fields['interval_unit']),
                         ('interval', '6', 'minutes'))
        editor = app.state.record_editors[identifier]
        editor._ollama = LocalOllama(editor, self.fake)
        await self.approve_record(client, app, location)
        fields['csrf'] = app.state.editor.csrf
        preview = await client.post('/schedule-preview' + query, data=fields,
                                   headers={'Origin': model_ui.BASE})
        self.assertEqual(preview.status_code, 200, preview.text)
        for source in SOURCES:
            self.assertIn(escape(source['reference']), preview.text)
        confirmed = await client.post('/schedule' + query, data={**fields,
            'review_sha256': self.hidden(preview, 'review_sha256'), 'confirmation': 'CONFIRM'},
            headers={'Origin': model_ui.BASE})
        self.assertEqual(confirmed.status_code, 303, confirmed.text)
        review = await client.post('/ollama/review' + query,
            data={'csrf': app.state.editor.csrf, 'model': 'mistral:latest'},
            headers={'Origin': model_ui.BASE})
        self.assertEqual(review.status_code, 200, review.text)
        enabled = await client.post('/ollama/approve' + query,
            data={'csrf': app.state.editor.csrf, **self.connection_fields(review)},
            headers={'Origin': model_ui.BASE})
        self.assertEqual(enabled.status_code, 303, enabled.text)
        return editor, query

    def assert_prompt_context(self, sent, instructions=INSTRUCTIONS, sources=SOURCES):
        model, messages = sent
        self.assertEqual(model, 'mistral:latest')
        self.assertEqual([message['content'] for message in messages
                          if message['role'] == 'user' and not message['content'].startswith('Memento provenance (data):\n')],
                         ['\n\n'.join(instructions)])
        provenance = [message['content'].split('\n', 1)[1] for message in messages
                      if message['content'].startswith('Memento provenance (data):\n')]
        self.assertEqual(len(provenance), 1)
        metadata = json.loads(provenance[0])
        self.assertEqual(metadata['user_input']['core_instructions'], instructions)
        self.assertEqual(metadata['user_input']['sources'], sources)
        self.assertEqual(metadata['user_input']['source_kind'], '')
        self.assertEqual(metadata['user_input']['reference'], '')
        self.assertIn('No tools or source-reading capability', messages[0]['content'])

    async def test_guided_context_reaches_exact_approval_prompt_restart_and_no_replay(self):
        await self.existing_hourly('Keep my original hourly guidance and settings.')
        before, original = self.events(), self.original_state()
        new, location, submitted = await self.create_guided()
        identifier = location.split('record=', 1)[1]
        self.assertEqual(new.latest()['source']['text'], '\n\n'.join(INSTRUCTIONS))
        self.assertEqual(new.inputs(new.latest())['core_instructions'], INSTRUCTIONS)
        self.assertEqual(new.inputs(new.latest())['sources'], SOURCES)
        self.assertIsNone(new.head())
        self.assertIsNone(new.schedule())
        self.assertFalse(new.ollama.status()['delivery_enabled'])
        preview = await self.client.get(location)
        for value in INSTRUCTIONS + [source['reference'] for source in SOURCES]:
            self.assertIn(escape(value), preview.text)
        self.assertNotIn('UVLM pedagogy <label>', preview.text)
        self.assertIn('UVLM pedagogy &lt;label&gt;', preview.text)
        after_save = self.events()
        repeated = await self.post('/guided-setup/create', submitted)
        self.assertEqual(repeated.status_code, 303, repeated.text)
        self.assertEqual(repeated.headers['location'], location)
        self.assertEqual(self.events(), after_save)
        self.assertEqual(len(self.editor.catalog.list()), 2)
        new, query = await self.connect_record(self.app, self.client, location)
        self.assertEqual(self.fake.sent, [])
        self.fake.error = RuntimeError('SIMULATED_LOST_LOCAL_MODEL_REPLY')
        self.clock.now += timedelta(minutes=6)
        first = await self.post('/ollama/check' + query, {})
        self.assertEqual(first.status_code, 200, first.text)
        self.assertEqual(len(self.fake.sent), 1)
        self.assert_prompt_context(self.fake.sent[0])
        spent = new.ollama.status()['attempts']
        self.assertEqual(spent[0]['status'], 'UNKNOWN')

        # New consumers reopen durable structured data. A separate isolated
        # process restart is already qualified in test_setup_timing_intent.
        self.fake.error = None
        reopened = create_app(self.root, clock=self.clock)
        client = await self.client_for(reopened)
        await client.get('/' + query)
        current = reopened.state.record_editors[identifier]
        current._ollama = LocalOllama(current, self.fake)
        self.assertEqual(current.inputs(current.latest())['sources'], SOURCES)
        checked = await client.post('/ollama/check' + query,
            data={'csrf': reopened.state.editor.csrf}, headers={'Origin': model_ui.BASE})
        self.assertEqual(checked.status_code, 200, checked.text)
        self.assertEqual(current.ollama.status()['attempts'], spent)
        self.assertEqual(len(self.fake.sent), 1)
        self.clock.now += timedelta(minutes=6)
        for _ in range(2):
            checked = await client.post('/ollama/check' + query,
                data={'csrf': reopened.state.editor.csrf}, headers={'Origin': model_ui.BASE})
            self.assertEqual(checked.status_code, 200, checked.text)
        self.assertEqual(len(self.fake.sent), 2)
        self.assert_prompt_context(self.fake.sent[1])
        self.assertEqual(sorted(attempt['status'] for attempt in current.ollama.status()['attempts']),
                         ['MODEL_RESPONDED', 'UNKNOWN'])
        self.assertTrue(all(attempt['source_use'] == 'NOT_VERIFIED'
                            for attempt in current.ollama.status()['attempts']))
        self.assertEqual(self.original_state(), original)
        self.assertEqual(self.events()[:len(before)], before)

    async def test_replacement_approval_and_revocation_block_old_queued_context(self):
        await self.existing_hourly('Keep this different existing hourly binding.')
        original = self.original_state()
        new, location, _ = await self.create_guided()
        new, query = await self.connect_record(self.app, self.client, location)
        self.clock.now += timedelta(minutes=6)
        queued = new.scheduler.tick()
        self.assertIsNotNone(queued)
        prior_approval = new.head()['digest']
        home = await self.client.get('/' + query)
        fields = self.form_fields(home, '/draft')
        updated_instructions = INSTRUCTIONS + ['Name the evidence that would change your answer.']
        fields.update(text='\n\n'.join(updated_instructions),
            context_fields=json.dumps(self.context(updated_instructions), ensure_ascii=False))
        changed = await self.post('/draft' + query, fields)
        self.assertEqual(changed.status_code, 303, changed.text)
        # An unapproved draft alone does not revoke the retained approved note.
        self.assertEqual(new.head()['digest'], prior_approval)
        self.assertTrue(new.ollama.status()['delivery_enabled'])
        await self.approve_record(self.client, self.app, location)
        self.assertNotEqual(new.head()['digest'], prior_approval)
        self.assertFalse(new.ollama.status()['delivery_enabled'])
        blocked = await self.post('/ollama/check' + query, {})
        self.assertEqual(blocked.status_code, 200, blocked.text)
        self.assertEqual(self.fake.sent, [])
        revoked = await self.post('/revoke' + query, {'approval_sha256': new.head()['digest']})
        self.assertEqual(revoked.status_code, 303, revoked.text)
        self.clock.now += timedelta(minutes=6)
        denied = new.scheduler.tick()
        self.assertEqual(denied['status'], 'BLOCKED_NO_CURRENT_APPROVAL')
        self.assertEqual((await self.post('/ollama/check' + query, {})).status_code, 200)
        self.assertEqual(self.fake.sent, [])
        self.assertEqual(self.original_state(), original)

    async def test_guided_cancel_and_back_do_not_save_or_change_existing_hourly_reminder(self):
        await self.existing_hourly('Preserve this hourly note when a new setup is abandoned.')
        before = self.events(), self.original_state()
        page, _ = await self.guided_form()
        parser = Buttons()
        parser.feed(page.text)
        back = [button for button in parser.buttons if 'Back' in button['label']]
        self.assertTrue(back, page.text)
        self.assertTrue(all(button['attrs'].get('type') == 'button' for button in back))
        await self.client.get('/')  # Cancel is navigation, not a create action.
        self.assertEqual((self.events(), self.original_state()), before)
        self.assertEqual(len(self.editor.catalog.list()), 1)
        self.assertEqual(self.fake.sent, [])

    async def test_native_structured_draft_mismatch_and_stale_save_fail_without_overwrite(self):
        await self.existing_hourly('Preserve my original hourly reminder through errors.')
        original = self.original_state()
        new, location, _ = await self.create_guided()
        query = '?record=' + location.split('record=', 1)[1]
        home = await self.client.get('/' + query)
        fields = self.form_fields(home, '/draft')
        before = self.events(), new.latest()
        variants = (
            {**fields, 'text': 'This is not the joined approved-context instructions.'},
            {**fields, 'draft_sha256': '0' * 64},
            {**fields, 'context_fields': '{not valid JSON'},
            {**fields, 'source_kind': 'Conflicting legacy scalar source'},
        )
        for invalid in variants:
            with self.subTest(text=invalid['text'], context=invalid.get('context_fields', '')):
                rejected = await self.post('/draft' + query, invalid)
                self.assertEqual(rejected.status_code, 409, rejected.text)
                self.assertEqual((self.events(), new.latest()), before)
                self.assertIsNone(new.head())
                self.assertFalse(new.ollama.status()['delivery_enabled'])
                self.assertEqual(self.original_state(), original)
                self.assertEqual(self.fake.sent, [])

    async def test_actual_partial_save_is_visible_and_cannot_replay_after_reopen(self):
        await self.existing_hourly('Keep the original binding through a partial new setup.')
        original = self.original_state()
        _, fields = await self.guided_form()
        with patch.object(LocalOllama, 'save_model',
                          side_effect=sqlite3.OperationalError('PRIVATE_SQL_DETAIL must not be shown')):
            failed = await self.post('/guided-setup/create', fields)
        self.assertEqual(failed.status_code, 409, failed.text)
        self.assertNotIn('PRIVATE_SQL_DETAIL', failed.text)
        self.assertIn('will not be retried', failed.text)
        created = [record for record in self.editor.catalog.list()
                   if record['profile_id'] != self.editor.profile_id]
        self.assertEqual(len(created), 1)
        identifier = created[0]['profile_id']
        partial = self.app.state.record_editors[identifier]
        self.assertEqual(partial.latest()['source']['text'], '\n\n'.join(INSTRUCTIONS))
        self.assertEqual(partial.inputs(partial.latest())['sources'], SOURCES)
        self.assertIsNone(partial.head())
        self.assertIsNone(partial.schedule())
        self.assertFalse(partial.ollama.status()['delivery_enabled'])
        before_retry = self.events()
        duplicate = await self.post('/guided-setup/create', fields)
        self.assertEqual(duplicate.status_code, 409, duplicate.text)
        self.assertIn('uncertain', duplicate.text.lower())
        self.assertEqual(self.events(), before_retry)
        reopened = create_app(self.root, clock=self.clock)
        client = await self.client_for(reopened)
        reply = await client.post('/guided-setup/create',
            data={**fields, 'csrf': reopened.state.editor.csrf}, headers={'Origin': model_ui.BASE})
        self.assertEqual(reply.status_code, 409, reply.text)
        self.assertEqual(self.events(), before_retry)
        self.assertEqual(len(reopened.state.editor.catalog.list()), 2)
        self.assertEqual(self.original_state(), original)
        self.assertEqual(self.fake.sent, [])

    async def test_valid_large_unicode_form_survives_url_encoding_without_truncation(self):
        instructions = ['🎵' * 1024, 'é' * 2046]
        sources = [{'source_kind': '', 'reference': 'é' * 1020 + f'/{number:02}.md'}
                   for number in range(8)]
        self.assertEqual(len('\n\n'.join(instructions).encode('utf-8')), 8190)
        self.assertEqual(sum(len(row['reference'].encode('utf-8')) for row in sources), 16368)
        _, fields = await self.guided_form(instructions, sources)
        encoded = httpx.Request('POST', model_ui.BASE + '/guided-setup/create', data=fields).content
        self.assertGreater(len(encoded), 65536)
        self.assertLess(len(encoded), 196608)
        created = await self.post('/guided-setup/create', fields)
        self.assertEqual(created.status_code, 303, created.text)
        identifier = created.headers['location'].split('record=', 1)[1]
        new = self.app.state.record_editors[identifier]
        self.assertEqual(new.latest()['source']['text'].encode('utf-8'),
                         '\n\n'.join(instructions).encode('utf-8'))
        self.assertEqual(new.inputs(new.latest())['core_instructions'], instructions)
        self.assertEqual(new.inputs(new.latest())['sources'], sources)
        self.assertIsNone(new.head())
        self.assertIsNone(new.schedule())
        self.assertFalse(new.ollama.status()['delivery_enabled'])
        self.assertEqual(self.fake.sent, [])

    async def test_preflight_origin_counts_and_title_denials_leave_token_usable(self):
        _, fields = await self.guided_form()
        too_many_instructions = ['Rule ' + str(number) for number in range(33)]
        too_many_sources = [{'source_kind': '', 'reference': 'document-' + str(number)}
                            for number in range(17)]
        variants = (
            {**fields, 'text_origin': 'SYNTHETIC'},
            {**fields, 'text_origin': 'PUBLISHER_EXCERPT'},
            {**fields, 'title': 'x' * 257},
            {**fields, 'text': '\n\n'.join(too_many_instructions),
             'context_fields': json.dumps(self.context(too_many_instructions), ensure_ascii=False)},
            {**fields, 'context_fields': json.dumps(self.context(sources=too_many_sources), ensure_ascii=False)},
        )
        before = self.events()
        for invalid in variants:
            with self.subTest(origin=invalid['text_origin'], title_length=len(invalid['title']),
                              context_length=len(invalid['context_fields'])):
                rejected = await self.post('/guided-setup/create', invalid)
                self.assertEqual(rejected.status_code, 409, rejected.text)
                self.assertEqual(self.events(), before)
                self.assertEqual(len(self.editor.catalog.list()), 1)
                self.assertEqual(self.fake.sent, [])
        accepted = await self.post('/guided-setup/create', fields)
        self.assertEqual(accepted.status_code, 303, accepted.text)
        self.assertEqual(len(self.editor.catalog.list()), 2)

    async def test_ai_helper_mixed_context_denial_preserves_review_and_unspent_token(self):
        await self.existing_hourly('Keep the existing hourly note while reviewing a new AI draft.')
        original = self.original_state()
        wire = FakeDraftTransport(journey.proposal(text='\n\n'.join(INSTRUCTIONS),
            source_kind='Legacy model label', reference='legacy-model-source.md'))
        self.app.state.setup_assistant.builder = LocalDraftBuilder(wire)
        prepared = await self.post(journey.PREPARE, {
            'description': 'Every seven minutes, remind me to check evidence.',
            'model': 'mistral:latest', 'timezone': ''})
        self.assertEqual(prepared.status_code, 200, prepared.text)
        fields = self.form_fields(prepared, journey.USE)
        fields['context_fields'] = json.dumps(self.context(), ensure_ascii=False)
        before = self.events()
        rejected = await self.post(journey.USE, fields)
        self.assertEqual(rejected.status_code, 409, rejected.text)
        recovery = self.form_fields(rejected, journey.USE)
        self.assertEqual(recovery['context_fields'], fields['context_fields'])
        self.assertEqual(recovery['source_kind'], 'Legacy model label')
        self.assertEqual(recovery['reference'], 'legacy-model-source.md')
        self.assertEqual(self.events(), before)
        self.assertEqual(len(self.editor.catalog.list()), 1)
        self.assertFalse(self.app.state.setup_assistant.pending[
            fields['proposal_token']]['used'])
        self.assertEqual(self.original_state(), original)
        accepted = await self.post(journey.USE, {**recovery, 'source_kind': '', 'reference': ''})
        self.assertEqual(accepted.status_code, 303, accepted.text)
        identifier = accepted.headers['location'].split('record=', 1)[1]
        new = self.app.state.record_editors[identifier]
        self.assertEqual(new.latest()['source']['text'], '\n\n'.join(INSTRUCTIONS))
        self.assertEqual(new.inputs(new.latest())['core_instructions'], INSTRUCTIONS)
        self.assertEqual(new.inputs(new.latest())['sources'], SOURCES)
        self.assertEqual(new.latest()['source']['origin']['kind'], 'MODEL_RECONSTRUCTED')
        self.assertIsNone(new.head())
        self.assertIsNone(new.schedule())
        self.assertFalse(new.ollama.status()['delivery_enabled'])
        self.assertEqual(self.original_state(), original)
        self.assertEqual(len(wire.requests), 1)
        self.assertEqual(self.fake.sent, [])

    async def test_model_discovery_is_read_only_and_never_replaces_enabled_binding(self):
        await self.existing_hourly('Preserve the existing approved hourly model binding.')
        before = self.events(), self.original_state()
        inspections = list(self.fake.inspections)
        calls = []

        def catalog():
            calls.append('catalog')
            return [{'name': 'mistral:latest', 'digest': 'a' * 64},
                    {'name': 'gemma3:4b', 'digest': 'b' * 64}]

        self.fake.catalog = catalog
        for _ in range(2):
            response = await self.client.get('/ollama/models')
            self.assertEqual(response.status_code, 200, response.text)
            body = response.json()
            self.assertEqual(body['status'], 'AVAILABLE')
            self.assertEqual(body['models'], [
                {'name': 'mistral:latest', 'digest': 'a' * 64},
                {'name': 'gemma3:4b', 'digest': 'b' * 64}])
            self.assertEqual((self.events(), self.original_state()), before)
            self.assertEqual(self.fake.inspections, inspections)
            self.assertEqual(self.fake.sent, [])
        self.assertEqual(calls, ['catalog', 'catalog'])

    async def test_model_discovery_failure_is_sanitized_and_does_not_enable_or_save(self):
        before = self.events(), self.original_state()

        def unavailable():
            raise OSError('PRIVATE_CATALOG_DIAGNOSTIC must not be shown')

        self.fake.catalog = unavailable
        response = await self.client.get('/ollama/models')
        self.assertEqual(response.status_code, 503, response.text)
        self.assertEqual(response.json()['status'], 'UNAVAILABLE')
        self.assertEqual(response.json()['models'], [])
        self.assertNotIn('PRIVATE_CATALOG_DIAGNOSTIC', response.text)
        self.assertEqual((self.events(), self.original_state()), before)
        self.assertFalse(self.editor.ollama.status()['delivery_enabled'])
        self.assertEqual(self.fake.inspections, [])
        self.assertEqual(self.fake.sent, [])


if __name__ == '__main__':
    unittest.main()
