"""Real setup/form/approval consumers; fake draft model and fake delivery only.

Disposable SQLite and synthetic local custody, controlled clock, no application
network, listener, real model, source access or installed owner data.
"""
from contextlib import closing
from copy import deepcopy
from datetime import timedelta
from html import escape
from html.parser import HTMLParser
import sqlite3
from unittest.mock import patch
import unittest

import httpx

import test_ollama_ui as model_ui
from integrations.chatgpt.memento_events.local_ui import create_app
from integrations.chatgpt.memento_events.ollama_local import LocalOllama


BASE = model_ui.BASE
START = '/setup-assistant'
PREPARE = START + '/prepare'
USE = START + '/use'


def proposal(**changes):
    return {
        'status': 'draft', 'question': '',
        'title': 'Check evidence', 'purpose': 'Check for context drift',
        'text': '\nPreserve uncertainty. Check evidence before answering. Café 🎵  ',
        'source_kind': 'Owner-selected teaching note',
        'reference': 'UVLM/pinned-pedagogy-note.md',
        'cadence': 'interval', 'time': '', 'timezone': '',
        'interval_value': '7', 'interval_unit': 'minutes',
        'once_at': '', 'hourly_minute': '', 'hourly_every': '', 'hourly_start': '', **changes,
    }


class FormParser(HTMLParser):
    """Submit rendered successful fields rather than manufacture review tokens."""
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms = []
        self.current = None
        self.textarea = None
        self.select = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == 'form':
            self.current = {'action': attrs.get('action', ''), 'fields': {}}
            self.forms.append(self.current)
        if self.current is None:
            return
        name = attrs.get('name')
        if tag == 'input' and name and attrs.get('type') not in ('submit', 'button'):
            if attrs.get('type') not in ('checkbox', 'radio') or 'checked' in attrs:
                self.current['fields'][name] = attrs.get('value', '')
        if tag == 'textarea' and name:
            self.textarea = name
            self.current['fields'][name] = ''
        if tag == 'select' and name:
            self.select = name
        if tag == 'option' and self.select:
            fields = self.current['fields']
            if self.select not in fields or 'selected' in attrs:
                fields[self.select] = attrs.get('value', '')

    def handle_data(self, data):
        if self.current is not None and self.textarea:
            self.current['fields'][self.textarea] += data

    def handle_endtag(self, tag):
        if tag == 'textarea' and self.textarea:
            # HTML's textarea parser ignores the first immediately following LF.
            text = self.current['fields'][self.textarea]
            if text.startswith('\n'):
                self.current['fields'][self.textarea] = text[1:]
            self.textarea = None
        if tag == 'select':
            self.select = None
        if tag == 'form':
            self.current = None


class SetupAssistantTests(unittest.IsolatedAsyncioTestCase):
    """Reuse helper methods without inheriting and rerunning unrelated cases."""
    hidden = model_ui.OllamaUITests.hidden
    post = model_ui.OllamaUITests.post
    prepare_existing = model_ui.OllamaUITests.prepare
    connection_review = model_ui.OllamaUITests.connection_review
    connection_fields = model_ui.OllamaUITests.connection_fields
    enable = model_ui.OllamaUITests.enable

    async def asyncSetUp(self):
        await model_ui.OllamaUITests.asyncSetUp(self)
        from integrations.chatgpt.memento_events.setup_draft import LocalDraftBuilder
        self.generated = proposal()
        self.builder_calls = []
        self.builder_options = []
        self.builder_error = None
        self.builder_hook = None
        self.real_prepare = LocalDraftBuilder.prepare

        def fake_prepare(builder, description, model, *, clock=None, exact_text=None, timezone='', hourly_every='', hourly_start='', hourly_minute=''):
            self.builder_calls.append((description, model))
            self.builder_options.append({'exact_text': exact_text, 'timezone': timezone})
            if self.builder_error:
                raise self.builder_error
            if self.builder_hook:
                self.builder_hook()
            return deepcopy(self.generated)

        guard = patch.object(LocalDraftBuilder, 'prepare', fake_prepare)
        guard.start()
        self.addCleanup(guard.stop)

    def events(self):
        with closing(self.editor.store.connect()) as db:
            return [tuple(row) for row in db.execute('SELECT * FROM events ORDER BY seq')]

    def use_form(self, page):
        parser = FormParser()
        parser.feed(page.text)
        forms = [f for f in parser.forms if f['action'].split('?', 1)[0] == USE]
        self.assertEqual(len(forms), 1, page.text)
        return forms[0]

    async def draft_review(self, description='Every seven minutes, remind me to check evidence.', **fields):
        page = await self.post(PREPARE, {'description': description, 'model': 'mistral:latest', **fields})
        self.assertEqual(page.status_code, 200, page.text)
        return page

    async def use(self, page, **changes):
        form = self.use_form(page)
        return await self.post(form['action'], {**form['fields'], **changes})

    async def client_for(self, app):
        client = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app, client=('127.0.0.1', 9)), base_url=BASE)
        self.addAsyncCleanup(client.aclose)
        await client.get('/')
        return client

    async def approve_record(self, client, app, location):
        preview = await client.get(location)
        query = '?' + location.split('?', 1)[1]
        fields = {key: self.hidden(preview, key)
                  for key in ('draft_id', 'draft_sha256', 'preview_sha256')}
        response = await client.post('/approve' + query,
            data={'csrf': app.state.editor.csrf, **fields, 'confirmation': 'CONFIRM'},
            headers={'Origin': BASE})
        self.assertEqual(response.status_code, 303, response.text)
        return query

    def form_fields(self, page, action):
        parser = FormParser()
        parser.feed(page.text)
        forms = [f for f in parser.forms if f['action'].split('?', 1)[0] == action]
        self.assertEqual(len(forms), 1, page.text)
        return forms[0]['fields']

    async def existing_hourly(self, text):
        await self.prepare_existing(text)
        fields = {'cadence': 'hourly_wall', 'time': '', 'timezone': 'America/Los_Angeles',
            'hourly_minute': '00', 'schedule_sha256': self.editor.schedule()['digest']}
        review = await self.post('/schedule-preview', fields)
        self.assertEqual(review.status_code, 200, review.text)
        saved = await self.post('/schedule', {**fields,
            'review_sha256': self.hidden(review, 'review_sha256'), 'confirmation': 'CONFIRM'})
        self.assertEqual(saved.status_code, 303, saved.text)
        await self.enable()

    def selected_source_fields(self):
        return {'use_saved_guidance': 'USE',
                'source_draft_sha256': self.editor.latest()['draft_sha256']}

    def install_real_builder(self, wire):
        from integrations.chatgpt.memento_events.setup_draft import LocalDraftBuilder
        self.app.state.setup_assistant.builder = LocalDraftBuilder(wire)
        return patch.object(LocalDraftBuilder, 'prepare', self.real_prepare)

    async def test_vague_six_invariants_request_clarifies_without_inference_or_save(self):
        from test_setup_draft import FakeDraftTransport
        await self.existing_hourly('My saved guidance must not be selected automatically.')
        before = self.events(), self.editor.head(), self.editor.schedule(), self.editor.ollama._config()
        wire = FakeDraftTransport(proposal(text='Check email.'))
        request = 'The 6 behavioral invariants as a default. hourly on the halfhour.'
        with self.install_real_builder(wire):
            page = await self.post(PREPARE, {'description': request, 'model': 'mistral:latest'})
        self.assertEqual(page.status_code, 200, page.text)
        self.assertNotIn('action="' + USE, page.text)
        self.assertNotIn('Check email.', page.text)
        self.assertEqual(self.app.state.setup_assistant.pending, {})
        self.assertEqual(wire.inspections, [])
        self.assertEqual(wire.requests, [])
        self.assertEqual((self.events(), self.editor.head(), self.editor.schedule(), self.editor.ollama._config()), before)
        self.assertTrue(self.editor.ollama.status()['delivery_enabled'])

    async def test_explicit_saved_guidance_uses_exact_schema_and_preserves_hourly_binding(self):
        from test_setup_draft import FakeDraftTransport
        selected = '\nTruthfulness: use evidence. Preserve uncertainty. Café 🎵  \n'
        await self.existing_hourly(selected)
        before = self.events(), self.editor.head(), self.editor.schedule(), self.editor.ollama._config()
        value = proposal(text=selected, cadence='hourly_wall', interval_value='', interval_unit='',
                         timezone='America/Los_Angeles', hourly_minute='30')
        wire = FakeDraftTransport(value)
        with self.install_real_builder(wire):
            page = await self.post(PREPARE, {'description': 'Use the selected saved guidance hourly on the halfhour.',
                'model': 'mistral:latest', 'timezone': 'America/Los_Angeles', **self.selected_source_fields()})
        self.assertEqual(page.status_code, 200, page.text)
        form = self.use_form(page)
        self.assertEqual(form['fields']['text'].encode('utf-8'), selected.encode('utf-8'))
        self.assertEqual(form['fields']['hourly_minute'], '30')
        self.assertEqual(len(wire.requests), 1)
        for branch in wire.requests[0][2]['format']['anyOf']:
            if branch['properties']['status']['const'] == 'draft':
                self.assertEqual(branch['properties']['text']['const'], selected)
        self.assertEqual((self.events(), self.editor.head(), self.editor.schedule(), self.editor.ollama._config()), before)
        used = await self.use(page)
        self.assertEqual(used.status_code, 303, used.text)
        new = self.app.state.record_editors[used.headers['location'].split('record=', 1)[1]]
        self.assertEqual(new.latest()['source']['text'].encode('utf-8'), selected.encode('utf-8'))
        self.assertIsNone(new.head())
        self.assertIsNone(new.schedule())
        self.assertFalse(new.ollama.status()['delivery_enabled'])
        self.assertEqual((self.editor.head(), self.editor.schedule(), self.editor.ollama._config()), before[1:])
        self.assertTrue(self.editor.ollama.status()['delivery_enabled'])
        self.assertEqual(self.fake.sent, [])

    async def test_invented_instruction_cannot_replace_explicit_saved_guidance(self):
        from test_setup_draft import FakeDraftTransport
        await self.existing_hourly('Use evidence and preserve uncertainty.')
        before = self.events()
        wire = FakeDraftTransport(proposal(text='Check email.'))
        with self.install_real_builder(wire):
            page = await self.post(PREPARE, {'description': 'Use the selected saved guidance every7minutes.',
                'model': 'mistral:latest', **self.selected_source_fields()})
        self.assertEqual(page.status_code, 409, page.text)
        self.assertNotIn('action="' + USE, page.text)
        self.assertNotIn('Check email.', page.text)
        self.assertEqual(self.app.state.setup_assistant.pending, {})
        self.assertEqual(len(wire.requests), 1)
        self.assertEqual(self.events(), before)
        self.assertTrue(self.editor.ollama.status()['delivery_enabled'])

    async def test_selected_guidance_missing_zone_clarifies_instead_of_using_model_guess(self):
        from test_setup_draft import FakeDraftTransport
        selected = 'Use evidence and preserve uncertainty.'
        await self.existing_hourly(selected)
        before = self.events()
        wire = FakeDraftTransport(proposal(text=selected, cadence='hourly_wall',
            interval_value='', interval_unit='', hourly_minute='30', timezone='America/Los_Angeles'))
        with self.install_real_builder(wire):
            page = await self.post(PREPARE, {'description': 'Use my selected guidance hourly on the halfhour.',
                'model': 'mistral:latest', **self.selected_source_fields()})
        self.assertEqual(page.status_code, 200, page.text)
        self.assertIn('time zone', page.text)
        self.assertNotIn('action="' + USE, page.text)
        self.assertEqual(self.app.state.setup_assistant.pending, {})
        self.assertEqual(self.events(), before)
        self.assertEqual(self.editor.schedule()['details']['timezone'], 'America/Los_Angeles')
        self.assertTrue(self.editor.ollama.status()['delivery_enabled'])

    async def test_unchecked_source_does_not_send_saved_notes_or_autoselect(self):
        selected = 'PRIVATE_SAVED_GUIDANCE must require explicit selection.'
        await self.existing_hourly(selected)
        entry = await self.client.get(START)
        fields = self.form_fields(entry, PREPARE)
        self.assertNotIn('use_saved_guidance', fields)
        before = self.events()
        page = await self.draft_review('Prepare new guidance every7minutes.',
            source_draft_sha256=self.editor.latest()['draft_sha256'])
        self.assertEqual(self.builder_options[-1]['exact_text'], None)
        self.assertNotIn(selected, self.builder_calls[-1][0])
        self.assertEqual(self.events(), before)
        self.assertEqual(len(self.editor.catalog.list()), 1)
        self.assertTrue(self.editor.ollama.status()['delivery_enabled'])

    async def test_selected_source_missing_wrong_digest_or_invalid_choice_denies_before_model(self):
        await self.existing_hourly('Preserve exact source choice.')
        before = self.events()
        fields = {'description': 'Use selected guidance every7minutes.', 'model': 'mistral:latest'}
        variants = [{'use_saved_guidance': 'USE'},
            {'use_saved_guidance': 'USE', 'source_draft_sha256': '0' * 64},
            {'use_saved_guidance': 'YES', 'source_draft_sha256': self.editor.latest()['draft_sha256']}]
        for selected in variants:
            page = await self.post(PREPARE, {**fields, **selected})
            self.assertEqual(page.status_code, 409, page.text)
            self.assertNotIn('action="' + USE, page.text)
        self.assertEqual(self.builder_calls, [])
        self.assertEqual(self.events(), before)
        self.assertTrue(self.editor.ollama.status()['delivery_enabled'])

    async def test_original_request_is_escaped_and_visible_in_prepared_review(self):
        request = 'Every7minutes; keep <script>original request data</script> visible & unchanged.'
        page = await self.draft_review(request)
        self.use_form(page)
        self.assertIn(escape(request), page.text)
        self.assertNotIn('<script>original request data</script>', page.text)
        self.assertIsNone(self.editor.latest())
        self.assertEqual(len(self.editor.catalog.list()), 1)

    async def test_selected_source_edit_during_generation_blocks_review_without_save(self):
        selected = 'Exact source before generation.'
        await self.existing_hourly(selected)
        baseline = self.editor.head(), self.editor.schedule(), self.editor.ollama._config()
        self.generated = proposal(text=selected)
        expected_digest = self.editor.latest()['draft_sha256']
        def change_source():
            self.editor.save_draft_fields({'text': 'A newer unapproved owner edit.',
                'draft_sha256': expected_digest})
        self.builder_hook = change_source
        page = await self.post(PREPARE, {'description': 'Use saved guidance every7minutes.',
            'model': 'mistral:latest', **self.selected_source_fields()})
        self.assertEqual(page.status_code, 409, page.text)
        self.assertNotIn('action="' + USE, page.text)
        self.assertEqual(self.app.state.setup_assistant.pending, {})
        self.assertEqual(len(self.editor.catalog.list()), 1)
        self.assertEqual(self.editor.latest()['source']['text'], 'A newer unapproved owner edit.')
        self.assertEqual((self.editor.head(), self.editor.schedule(), self.editor.ollama._config()), baseline)
        self.assertEqual(self.fake.sent, [])

    async def test_selected_source_revocation_before_use_blocks_actual_save(self):
        selected = 'An approved source whose revocation must remain authoritative.'
        await self.existing_hourly(selected)
        self.generated = proposal(text=selected)
        page = await self.draft_review('Use saved guidance every7minutes.', **self.selected_source_fields())
        form = self.use_form(page)
        revoked = await self.post('/revoke', {'approval_sha256': self.editor.head()['digest']})
        self.assertEqual(revoked.status_code, 303, revoked.text)
        before = self.events()
        denied = await self.post(form['action'], form['fields'])
        self.assertEqual(denied.status_code, 409, denied.text)
        self.assertEqual(self.events(), before)
        self.assertEqual(len(self.editor.catalog.list()), 1)
        self.assertFalse(self.editor.ollama.status()['delivery_enabled'])
        self.assertEqual(self.fake.sent, [])

    async def test_prepare_and_cancel_preserve_existing_enabled_hourly_binding(self):
        await self.prepare_existing('Keep my original exact hourly guidance.')
        timing = {'cadence': 'hourly_wall', 'time': '', 'timezone': 'America/Los_Angeles',
            'hourly_minute': '00', 'schedule_sha256': self.editor.schedule()['digest']}
        reviewed = await self.post('/schedule-preview', timing)
        self.assertEqual(reviewed.status_code, 200, reviewed.text)
        result = await self.post('/schedule', {**timing,
            'review_sha256': self.hidden(reviewed, 'review_sha256'), 'confirmation': 'CONFIRM'})
        self.assertEqual(result.status_code, 303, result.text)
        await self.enable()
        baseline = self.events(), self.editor.latest(), self.editor.head(), self.editor.schedule(), self.editor.ollama._config()
        home = await self.client.get('/')
        self.assertIn('Help me set this up', home.text)
        start = await self.client.get(START)
        self.assertEqual(start.status_code, 200, start.text)
        page = await self.draft_review()
        self.assertIn('pinned-pedagogy-note.md', page.text)
        await self.client.get('/')  # Dismiss/cancel is read-only navigation.
        self.assertEqual((self.events(), self.editor.latest(), self.editor.head(),
                          self.editor.schedule(), self.editor.ollama._config()), baseline)
        self.assertEqual(len(self.builder_calls), 1)
        self.assertEqual(self.fake.sent, [])

    async def test_use_edited_draft_creates_new_unapproved_record_and_preserves_original(self):
        await self.prepare_existing('Existing approved reminder remains unchanged.')
        await self.enable()
        baseline = self.editor.latest(), self.editor.head(), self.editor.schedule(), self.editor.ollama._config()
        # The model must retain selected source words; the owner may still edit
        # this separate proposal before its normal unapproved draft save.
        self.generated['text'] = self.editor.latest()['source']['text']
        page = await self.draft_review(**self.selected_source_fields())
        edited = '\nOwner-reviewed edit: preserve uncertainty. Café 🎵  '
        used = await self.use(page, text=edited, purpose='My reviewed draft purpose')
        self.assertEqual(used.status_code, 303, used.text)
        self.assertIn('/preview?record=MEMENTO-RECORD-', used.headers['location'])
        identifier = used.headers['location'].split('record=', 1)[1]
        new = self.app.state.record_editors[identifier]
        self.assertEqual(new.latest()['source']['text'], edited)
        self.assertEqual(new.latest()['source']['origin']['kind'], 'MODEL_RECONSTRUCTED')
        self.assertEqual(new.inputs(new.latest())['reference'], self.generated['reference'])
        self.assertEqual(new.inputs(new.latest())['purpose'], 'My reviewed draft purpose')
        self.assertIsNone(new.head())
        self.assertIsNone(new.schedule())
        self.assertFalse(new.ollama.status()['delivery_enabled'])
        self.assertEqual(new.ollama.status()['saved_model'], 'mistral:latest')
        self.assertEqual((self.editor.latest(), self.editor.head(), self.editor.schedule(), self.editor.ollama._config()), baseline)
        self.assertEqual(self.fake.sent, [])

    async def test_durable_hints_reopen_then_existing_approval_and_consumer_dispatch_once(self):
        page = await self.draft_review()
        used = await self.use(page)
        self.assertEqual(used.status_code, 303, used.text)
        location = used.headers['location']
        identifier = location.split('record=', 1)[1]
        app = create_app(self.root, clock=self.clock)
        client = await self.client_for(app)
        home = await client.get('/?record=' + identifier)
        timing = self.form_fields(home, '/schedule-preview')
        self.assertEqual({k: timing[k] for k in ('cadence', 'interval_value', 'interval_unit')},
                         {'cadence': 'interval', 'interval_value': '7', 'interval_unit': 'minutes'})
        new = app.state.record_editors[identifier]
        self.assertIsNone(new.head())
        self.assertIsNone(new.schedule())
        self.assertFalse(new.ollama.status()['delivery_enabled'])
        new._ollama = LocalOllama(new, self.fake)
        query = await self.approve_record(client, app, location)
        timing['csrf'] = app.state.editor.csrf
        reviewed = await client.post('/schedule-preview' + query, data=timing, headers={'Origin': BASE})
        self.assertEqual(reviewed.status_code, 200, reviewed.text)
        confirmed = await client.post('/schedule' + query, data={**timing,
            'review_sha256': self.hidden(reviewed, 'review_sha256'), 'confirmation': 'CONFIRM'},
            headers={'Origin': BASE})
        self.assertEqual(confirmed.status_code, 303, confirmed.text)
        reviewed = await client.post('/ollama/review' + query,
            data={'csrf': app.state.editor.csrf, 'model': 'mistral:latest'}, headers={'Origin': BASE})
        self.assertEqual(reviewed.status_code, 200, reviewed.text)
        enabled = await client.post('/ollama/approve' + query,
            data={'csrf': app.state.editor.csrf, **self.connection_fields(reviewed)}, headers={'Origin': BASE})
        self.assertEqual(enabled.status_code, 303, enabled.text)
        self.assertEqual(self.fake.sent, [])
        self.clock.now += timedelta(minutes=7)
        for _ in range(2):
            checked = await client.post('/ollama/check' + query,
                data={'csrf': app.state.editor.csrf}, headers={'Origin': BASE})
            self.assertEqual(checked.status_code, 200, checked.text)
        self.assertEqual(len(self.fake.sent), 1)
        self.assertTrue(any(self.generated['text'] == msg['content'] for msg in self.fake.sent[0][1]))
        self.assertEqual(new.ollama.status()['attempts'][0]['status'], 'MODEL_RESPONDED')
        self.assertEqual(new.ollama.status()['attempts'][0]['source_use'], 'NOT_VERIFIED')

    async def test_guards_and_malformed_fields_never_contact_builder_or_save(self):
        baseline = self.events()
        fields = {'description': 'Prepare a harmless draft.', 'model': 'mistral:latest'}
        for headers in ({'Origin': 'https://remote.example'}, {}, {'Origin': BASE, 'Host': 'remote.example'}):
            rejected = await self.client.post(PREPARE, data={'csrf': self.editor.csrf, **fields}, headers=headers)
            self.assertEqual(rejected.status_code, 403, rejected.text)
        rejected = await self.client.post(PREPARE, data={'csrf': 'wrong-session', **fields}, headers={'Origin': BASE})
        self.assertEqual(rejected.status_code, 403, rejected.text)
        rejected = await self.post(PREPARE, {**fields, 'owner_id': 'different-owner'})
        self.assertEqual(rejected.status_code, 409, rejected.text)
        self.assertEqual((await self.client.get(PREPARE)).status_code, 405)
        self.assertEqual(self.events(), baseline)
        self.assertEqual(self.builder_calls, [])
        self.assertEqual(self.fake.sent, [])

    async def test_prepare_error_preserves_description_and_sanitizes_backend_error(self):
        self.builder_error = RuntimeError('PRIVATE_BACKEND_DETAIL do not render this')
        description = 'Keep my unsaved wording <script>data only</script>.'
        baseline = self.events()
        failed = await self.post(PREPARE, {'description': description, 'model': 'mistral:latest'})
        self.assertEqual(failed.status_code, 409, failed.text)
        self.assertIn('Keep my unsaved wording &lt;script&gt;data only&lt;/script&gt;.', failed.text)
        self.assertNotIn('PRIVATE_BACKEND_DETAIL', failed.text)
        self.assertNotIn('<script>data only</script>', failed.text)
        self.assertEqual(self.events(), baseline)
        self.assertEqual(self.fake.sent, [])

    async def test_clarification_has_no_use_action_and_no_state_change(self):
        self.generated = {key: '' for key in proposal()}
        self.generated.update(status='clarify', question='Which time zone should this reminder use?')
        baseline = self.events()
        page = await self.draft_review('Every day at nine, check evidence.')
        self.assertIn(self.generated['question'], page.text)
        self.assertNotIn('action="' + USE, page.text)
        self.assertEqual(self.events(), baseline)
        self.assertEqual(self.fake.sent, [])

    async def test_duplicate_completed_use_reopens_same_record_without_extra_writes(self):
        page = await self.draft_review()
        first = await self.use(page)
        self.assertEqual(first.status_code, 303, first.text)
        baseline = self.events()
        second = await self.use(page)
        self.assertEqual(second.status_code, 303, second.text)
        self.assertEqual(second.headers['location'], first.headers['location'])
        self.assertEqual(self.events(), baseline)
        self.assertEqual(len(self.editor.catalog.list()), 2)

    async def test_expired_unknown_and_ambiguous_use_do_not_create_or_retry(self):
        from integrations.chatgpt.memento_events.setup_ui import MAX_AGE
        page = await self.draft_review()
        form = self.use_form(page)
        token = form['fields']['proposal_token']
        pending = self.app.state.setup_assistant.pending
        baseline = self.events()
        pending[token]['created'] -= MAX_AGE + 1
        self.assertEqual((await self.use(page)).status_code, 409)
        self.assertEqual(self.events(), baseline)
        unknown = await self.post(USE, {**form['fields'], 'proposal_token': 'unrecognized-token'})
        self.assertEqual(unknown.status_code, 409, unknown.text)
        page = await self.draft_review()
        token = self.use_form(page)['fields']['proposal_token']
        pending = self.app.state.setup_assistant.pending
        pending[token]['used'] = True
        pending[token]['location'] = None
        uncertain = await self.use(page)
        self.assertEqual(uncertain.status_code, 409, uncertain.text)
        self.assertEqual(self.events(), baseline)
        self.assertEqual(len(self.editor.catalog.list()), 1)

    async def test_restart_rejects_old_unsaved_proposal_without_replay(self):
        page = await self.draft_review()
        form = self.use_form(page)
        baseline = self.events()
        app = create_app(self.root, clock=self.clock)
        client = await self.client_for(app)
        response = await client.post(USE,
            data={**form['fields'], 'csrf': app.state.editor.csrf}, headers={'Origin': BASE})
        self.assertEqual(response.status_code, 409, response.text)
        self.assertEqual(self.events(), baseline)
        self.assertEqual(len(app.state.editor.catalog.list()), 1)

    async def test_invalid_edited_schedule_or_unexpected_authority_field_cannot_save(self):
        page = await self.draft_review()
        baseline = self.events()
        for changes in ({'cadence': 'weekdays'}, {'cadence': 'daily', 'time': '09:00', 'timezone': 'not/a-zone'},
                        {'owner_id': 'different-owner'}, {'text_origin': 'USER_PASTED'}):
            rejected = await self.use(page, **changes)
            self.assertEqual(rejected.status_code, 409, rejected.text)
            self.assertEqual(self.events(), baseline)
        self.assertEqual(self.fake.sent, [])

    async def test_edit_or_revocation_invalidates_timing_hint_without_arming(self):
        page = await self.draft_review()
        used = await self.use(page)
        self.assertEqual(used.status_code, 303, used.text)
        location = used.headers['location']
        identifier = location.split('record=', 1)[1]
        new = self.app.state.record_editors[identifier]
        query = '?record=' + identifier
        changed = await self.post('/draft' + query, {'text': 'A different owner edit.',
            'draft_sha256': new.latest()['draft_sha256']})
        self.assertEqual(changed.status_code, 303, changed.text)
        home = await self.client.get('/' + query)
        self.assertEqual(self.form_fields(home, '/schedule-preview')['cadence'], '')
        self.assertFalse(new.ollama.status()['delivery_enabled'])
        page = await self.draft_review()
        used = await self.use(page)
        location = used.headers['location']
        identifier = location.split('record=', 1)[1]
        query = await self.approve_record(self.client, self.app, location)
        new = self.app.state.record_editors[identifier]
        revoked = await self.post('/revoke' + query, {'approval_sha256': new.head()['digest']})
        self.assertEqual(revoked.status_code, 303, revoked.text)
        home = await self.client.get('/' + query)
        self.assertEqual(self.form_fields(home, '/schedule-preview')['cadence'], '')
        self.assertFalse(new.ollama.status()['delivery_enabled'])
        self.assertEqual(self.fake.sent, [])

    async def test_existing_uncertain_send_survives_setup_and_reopen_without_replay(self):
        await self.prepare_existing('Keep uncertainty visible and spent.')
        await self.enable()
        self.fake.error = RuntimeError('Simulated lost model reply')
        self.clock.now += timedelta(minutes=1)
        await self.post('/ollama/check', {})
        attempts = self.editor.ollama.status()['attempts']
        self.assertEqual(attempts[0]['status'], 'UNKNOWN')
        self.assertEqual(len(self.fake.sent), 1)
        page = await self.draft_review()
        self.assertEqual((await self.use(page)).status_code, 303)
        app = create_app(self.root, clock=self.clock)
        app.state.editor._ollama = LocalOllama(app.state.editor, self.fake)
        client = await self.client_for(app)
        checked = await client.post('/ollama/check', data={'csrf': app.state.editor.csrf}, headers={'Origin': BASE})
        self.assertEqual(checked.status_code, 200, checked.text)
        self.assertEqual(app.state.editor.ollama.status()['attempts'], attempts)
        self.assertEqual(len(self.fake.sent), 1)

    async def test_actual_partial_save_stays_visible_and_duplicate_cannot_retry(self):
        await self.prepare_existing('Preserve this existing approved connection.')
        await self.enable()
        original = self.editor.latest(), self.editor.head(), self.editor.schedule(), self.editor.ollama._config()
        page = await self.draft_review()
        token = self.use_form(page)['fields']['proposal_token']
        before = self.events()
        # Real catalog creation and real native authoring have already completed
        # when this maintained next consumer fails. Do not invent partial rows.
        with patch.object(LocalOllama, 'save_model',
                side_effect=sqlite3.OperationalError('PRIVATE_SQL_DETAIL must not be rendered')) as failed_save:
            failed = await self.use(page)
        failed_save.assert_called_once_with('mistral:latest')
        self.assertEqual(failed.status_code, 409, failed.text)
        self.assertIn('Check saved notes', failed.text)
        self.assertIn('will not be retried', failed.text)
        self.assertNotIn('PRIVATE_SQL_DETAIL', failed.text)
        self.assertNotIn('OperationalError', failed.text)
        records = self.editor.catalog.list()
        self.assertEqual(len(records), 2)
        new = self.app.state.record_editors[records[-1]['profile_id']]
        self.assertEqual(new.latest()['source']['text'], self.generated['text'])
        self.assertEqual(new.latest()['source']['origin']['kind'], 'MODEL_RECONSTRUCTED')
        self.assertIsNone(new.head())
        self.assertIsNone(new.schedule())
        self.assertFalse(new.ollama.status()['delivery_enabled'])
        pending = self.app.state.setup_assistant.pending[token]
        self.assertTrue(pending['used'])
        self.assertIsNone(pending['location'])
        after = self.events()
        self.assertGreater(len(after), len(before))
        self.assertEqual((self.editor.latest(), self.editor.head(), self.editor.schedule(), self.editor.ollama._config()), original)
        self.assertTrue(self.editor.ollama.status()['delivery_enabled'])
        # The failed consumer is restored, but this same spent attempt stays
        # uncertain. It cannot complete the save or create another record.
        duplicate = await self.use(page)
        self.assertEqual(duplicate.status_code, 409, duplicate.text)
        self.assertIn('uncertain', duplicate.text)
        self.assertEqual(self.events(), after)
        self.assertEqual(self.editor.catalog.list(), records)
        self.assertEqual(self.fake.sent, [])


class SetupOwnerModeTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        from test_owner_editor import OwnerEditorTests
        await OwnerEditorTests.asyncSetUp(self)

    async def test_authenticated_owner_runtime_does_not_offer_or_run_local_setup(self):
        self.assertNotIn('Help me set this up', (await self.client.get('/')).text)
        self.assertEqual((await self.client.get(START)).status_code, 404)
        for path, fields in ((PREPARE, {'description': 'Do not run locally.', 'model': 'mistral:latest'}),
                             (USE, {'proposal_token': 'not-authority'})):
            response = await self.client.post(path,
                data={'csrf': self.editor.csrf, **fields}, headers={'Origin': BASE})
            self.assertEqual(response.status_code, 404, response.text)
        self.assertIsNone(self.editor._ollama)
