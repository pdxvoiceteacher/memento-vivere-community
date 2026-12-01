"""Principle-only authoring, explicit timed reminders and legacy preservation."""
from contextlib import closing
from html import escape, unescape
import json
import re

from integrations.chatgpt.memento_events.test_local_ui import LocalUITests, BASE
from integrations.chatgpt.memento_events.local_ui import _definition, create_app
from integrations.chatgpt.memento_events.user_input import retain_input
from triadicbrain.assurance import control_authoring as authoring
from triadicbrain.assurance.canonical import sha256_bytes


class PrincipleEditorTests(LocalUITests):
    def handoff_text(self, response):
        return unescape(re.search(r'<textarea id="manual-handoff-prompt"[^>]*>\n(.*?)</textarea>', response.text, re.S).group(1))

    async def test_manual_handoff_requires_current_approval_and_does_not_write(self):
        before = self.event_count()
        self.assertNotIn('Prepare copy-paste prompt for your DOT', self.home.text)
        denied = await self.post('/manual-handoff', {'approval_sha256': ''})
        self.assertEqual(denied.status_code, 409)
        self.assertEqual(self.event_count(), before)
        text = '\nApproved exact text.  \nCafé 🎵\n</textarea><script>data only</script>'
        head = await self.approve(await self.draft(text))
        await self.draft('Unapproved replacement, never copy this.')
        before = self.event_count()
        for _ in range(2):
            result = await self.post('/manual-handoff', {'approval_sha256': head['digest']})
            self.assertEqual(result.status_code, 200, result.text)
            self.assertIn('Copy and paste this to your DOT', result.text)
            self.assertNotIn('Echo', result.text)
            prompt = self.handoff_text(result)
            self.assertIn('APPROVED NOTE\n' + text, prompt)
            self.assertNotIn('Unapproved replacement', prompt)
            self.assertIn('human copy-paste handoff, not an automatic app event', prompt)
            self.assertIn(head['digest'], prompt)
            self.assertNotIn('<script>data only</script>', result.text)
            self.assertIn('readonly spellcheck="false"', result.text)
            self.assertEqual(result.headers['cache-control'], 'no-store')
            self.assertEqual(self.event_count(), before)
            self.assertIsNone(self.editor.schedule())
            self.assertEqual(self.editor.head(), head)

    async def test_manual_handoff_blocks_stale_replaced_and_revoked_approval(self):
        old = await self.approve(await self.draft('Old approved note.'))
        current = await self.approve(await self.draft('Current approved note.'))
        before = self.event_count()
        stale = await self.post('/manual-handoff', {'approval_sha256': old['digest']})
        self.assertEqual(stale.status_code, 409)
        self.assertNotIn('manual-handoff-prompt', stale.text)
        self.assertEqual(self.event_count(), before)
        result = await self.post('/manual-handoff', {'approval_sha256': current['digest']})
        self.assertIn('Current approved note.', self.handoff_text(result))
        await self.post('/revoke', {'approval_sha256': current['digest']})
        before = self.event_count()
        revoked = await self.post('/manual-handoff', {'approval_sha256': current['digest']})
        self.assertEqual(revoked.status_code, 409)
        self.assertNotIn('manual-handoff-prompt', revoked.text)
        self.assertNotIn('Prepare copy-paste prompt for your DOT', (await self.client.get('/')).text)
        self.assertEqual(self.event_count(), before)

    async def test_manual_handoff_carries_only_approved_optional_inputs(self):
        result = await self.post('/draft', {'text': 'Guidance.', 'draft_sha256': '',
            'reference': 'notes.md', 'source_kind': 'Local document',
            'feedback_enabled': 'off', 'feedback_request': 'Do not include disabled feedback.',
            'feedback_window_seconds': '60'})
        self.assertEqual(result.status_code, 303)
        head = await self.approve(await self.client.get('/preview'))
        result = await self.post('/manual-handoff', {'approval_sha256': head['digest']})
        prompt = self.handoff_text(result)
        self.assertIn('Source reference (not proof of access)\nnotes.md', prompt)
        self.assertNotIn('Do not include disabled feedback.', prompt)
        self.assertIn('It does not authorize new actions', prompt)

    async def test_manual_handoff_keeps_same_origin_and_csrf_guards(self):
        head = await self.approve(await self.draft('Approved.'))
        before = self.event_count()
        self.assertEqual((await self.client.get('/manual-handoff')).status_code, 405)
        result = await self.client.post('/manual-handoff', data={'approval_sha256': head['digest']},
            headers={'Origin': 'https://example.com'})
        self.assertEqual(result.status_code, 403)
        result = await self.post('/manual-handoff', {'approval_sha256': head['digest'], 'csrf': 'wrong'})
        self.assertEqual(result.status_code, 403)
        self.assertEqual(self.event_count(), before)

    async def test_source_locations_reach_receiver_without_memento_cloud_connection(self):
        text = 'Use the assigned source to check the current project decisions.'
        sources = [
            {'source_kind': 'Google Drive — project decisions',
             'reference': 'https://docs.google.com/document/d/FAKE_ASSIGNED_SOURCE/edit#heading=h.current'},
            {'source_kind': 'OneDrive — approved reference',
             'reference': 'https://example-my.sharepoint.com/personal/FAKE_OWNER/FAKE_DOCUMENT.docx'},
        ]
        saved = await self.post('/draft', {'text': text, 'draft_sha256': '',
            'context_fields': json.dumps({'core_instructions': [text], 'sources': sources}),
            'feedback_enabled': 'off', 'feedback_request': '', 'feedback_window_seconds': '60'})
        self.assertEqual(saved.status_code, 303, saved.text)
        head = await self.approve(await self.client.get('/preview'))
        before = self.event_count()
        result = await self.post('/manual-handoff', {'approval_sha256': head['digest']})
        self.assertEqual(result.status_code, 200, result.text)
        prompt = self.handoff_text(result)
        for index, source in enumerate(sources, 1):
            self.assertIn('Reference source ' + str(index) + ': ' + source['source_kind']
                          + '\n' + source['reference'], prompt)
        self.assertIn('own existing authorized source tools', prompt)
        self.assertIn('report it as inaccessible', prompt)
        self.assertEqual(self.event_count(), before)
        self.assertEqual(self.editor.head(), head)
        self.assertIsNone(self.editor.schedule())

    def event_count(self):
        with closing(self.editor.store.connect()) as db:
            return db.execute('SELECT COUNT(*) FROM events').fetchone()[0]

    def legacy_draft(self, action):
        # Retain an authentic historical schema through the underlying custody
        # API. New HTTP authoring must not provide this obsolete field.
        source = {'format': 'text/plain; charset=utf-8', 'text': 'Keep evidence and inference separate.',
            'selected_scope': 'All entered text', 'origin': {'kind': 'USER_PASTED',
            'label': 'Legacy fixture', 'edition': None, 'rights': 'User'}}
        retained = authoring.retain_authoring_source(self.editor.store, self.editor.principal, source)
        retain_input(self.editor.store, self.editor.principal, retained['source_ref'],
            {'source_kind': 'Legacy context', 'reference': 'notes.md', 'action': action})
        return authoring.save_authoring_draft(self.editor.store, self.editor.principal,
            _definition(), source_ref=retained['source_ref'], extraction={
                'method': 'DIRECT_UTF8_TEXT', 'version': 1,
                'source_sha256': sha256_bytes(source['text'].encode()),
                'clauses': [{'id': 'USER-TEXT', 'start_byte': 0,
                    'end_byte': len(source['text'].encode())}], 'unreadable': []},
            clause_dispositions=[{'clause_id': 'USER-TEXT', 'state': 'UNRESOLVED',
                'control_ids': [], 'note': 'Historical retained input'}])

    async def test_principle_form_has_document_references_not_action_input(self):
        page = self.home.text
        for wording in ('<label for="text">Your note</label>',
                        '<section data-core-section><h3>Core instructions</h3>',
                        'type="button" class="secondary" data-add-core>+ Add instruction</button>',
                        '<section data-source-section><h3>Reference sources',
                        'type="button" class="secondary" data-add-source>+ Add source</button>',
                        '<label>Document kind or label<input name="source_kind"',
                        '<label>Exact source URL or full local file path<input name="reference"',
                        'cannot reliably detect when it has forgotten',
                        'Reminder setup is incomplete or paused', 'Create note'):
            self.assertIn(wording, page)
        self.assertNotIn('name="action"', page)
        self.assertNotIn('name="remove_legacy_action"', page)
        timing = page.split('<select id="cadence"', 1)[1].split('</select>', 1)[0]
        self.assertNotIn('<option value="off"', timing)
        self.assertIn('<select id="cadence" name="cadence" required>', page)
        self.assertIn('<option value="" selected>Choose reminder timing</option>', page)
        for mode in ('hourly_wall', 'interval', 'once', 'daily'):
            self.assertIn('<option value="' + mode + '"', page)
        self.assertIsNone(self.editor.latest())
        self.assertIsNone(self.editor.head())
        self.assertIsNone(self.editor.schedule())

    async def test_principle_interface_is_literal_without_filtering_user_content(self):
        # Generated interface copy uses technical language. User-authored text
        # remains arbitrary and must not be rewritten by a vocabulary policy.
        for metaphor in ('tattoo', 'post-it', 'post it'):
            self.assertNotIn(metaphor, self.home.text.lower())
        text = 'My tattoos and post-it notes are personal reminders.'
        preview = await self.draft(text)
        self.assertEqual(self.editor.latest()['source']['text'], text)
        self.assertIn(text, preview.text)

    async def test_principle_new_action_and_invalid_removal_reject_without_writes(self):
        for extra in ({'action': 'Do something'}, {'action': ' '},
                      {'remove_legacy_action': ''}, {'remove_legacy_action': 'REMOVE'},
                      {'action': 'Execute', 'remove_legacy_action': 'REMOVE'}):
            before = self.event_count()
            result = await self.post('/draft', {'text': 'Keep evidence.', 'draft_sha256': '', **extra})
            self.assertEqual(result.status_code, 409, result.text)
            self.assertEqual(self.event_count(), before)
            self.assertIsNone(self.editor.latest())
        await self.approve(await self.draft('Retain approved principles.'))
        prior, head, before = self.editor.latest(), self.editor.head(), self.event_count()
        result = await self.post('/draft', {'text': 'Changed', 'draft_sha256': prior['draft_sha256'],
            'action': 'New action'})
        self.assertEqual(result.status_code, 409)
        self.assertEqual(self.event_count(), before)
        self.assertEqual(self.editor.latest(), prior)
        self.assertEqual(self.editor.head(), head)

    async def test_principle_legacy_action_is_visible_and_preserved_until_explicit_removal(self):
        action = '\nLegacy <action>  '
        legacy = self.legacy_draft(action)
        head = await self.approve(await self.client.get('/preview'))
        timing = {'cadence': 'daily', 'time': '09:00', 'timezone': 'UTC', 'schedule_sha256': ''}
        self.assertEqual((await self.confirm_schedule(timing)).status_code, 303)
        schedule = self.editor.schedule()
        before = self.event_count()
        page = (await self.client.get('/')).text
        self.assertIn('Legacy action data is retained read-only', page)
        self.assertIn('<pre>\n' + escape(action) + '</pre>', page)
        self.assertNotIn('name="action"', page)
        self.assertIn('name="remove_legacy_action" value="REMOVE"', page)
        self.assertEqual(self.event_count(), before)
        preview = await self.draft('Revised principles, same legacy data.')
        self.assertIn('Legacy action data (read-only; not execution authority)', preview.text)
        self.assertEqual(self.editor.inputs(self.editor.latest())['action'], action)
        self.assertEqual(self.editor.head(), head)
        prior = self.editor.latest()
        result = await self.post('/draft', {'text': prior['source']['text'],
            'draft_sha256': legacy['draft_sha256'], 'remove_legacy_action': 'REMOVE'})
        self.assertEqual(result.status_code, 409)
        self.assertEqual(self.editor.inputs(self.editor.latest())['action'], action)
        result = await self.post('/draft', {'text': prior['source']['text'],
            'draft_sha256': prior['draft_sha256'], 'remove_legacy_action': 'REMOVE'})
        self.assertEqual(result.status_code, 303, result.text)
        self.assertEqual(self.editor.inputs(self.editor.latest())['action'], '')
        self.assertEqual(self.editor.inputs(legacy)['action'], action)
        self.assertEqual(self.editor.head(), head)  # Removal from a draft is not approval.
        self.assertEqual(self.editor.schedule(), schedule)
        replacement = await self.approve(await self.client.get('/preview'))
        self.assertEqual(replacement['details']['user_input']['action'], '')
        self.assertNotEqual(replacement['digest'], head['digest'])
        self.assertEqual(self.editor.schedule(), schedule)  # No automatic timing reapproval.
        restarted = create_app(self.root).state.editor
        self.assertEqual(restarted.inputs(restarted.latest())['action'], '')
        self.assertEqual(restarted.inputs(legacy)['action'], action)

    async def test_principle_timing_requires_explicit_mode_and_pause_remains(self):
        await self.approve(await self.draft('Preserve continuity.'))
        self.assertIsNone(self.editor.schedule())
        before = self.event_count()
        for mode in ('', 'off'):
            fields = {'cadence': mode, 'time': '', 'timezone': '', 'schedule_sha256': ''}
            preview = await self.post('/schedule-preview', fields)
            self.assertEqual(preview.status_code, 409)
            result = await self.post('/schedule', {**fields, 'review_sha256': '0' * 64,
                'confirmation': 'CONFIRM'})
            self.assertEqual(result.status_code, 409)
            self.assertEqual(self.event_count(), before)
        result = await self.confirm_schedule({'cadence': 'daily', 'time': '09:00',
            'timezone': 'UTC', 'schedule_sha256': ''})
        self.assertEqual(result.status_code, 303)
        scheduled = self.editor.schedule()
        self.assertEqual((await self.post('/pause', {'schedule_sha256': scheduled['digest']})).status_code, 303)
        self.assertEqual(self.editor.schedule()['details']['cadence'], 'off')
        restarted = create_app(self.root).state.editor
        self.assertEqual(restarted.schedule(), self.editor.schedule())
        self.assertFalse(restarted.scheduler.status()['enabled'])

    async def test_principle_selected_record_does_not_inherit_legacy_action(self):
        self.legacy_draft('Original record only')
        result = await self.post('/records/new', {'title': 'Second principles', 'purpose': 'Distinct guidance'})
        location = result.headers['location']
        page = await self.client.get(location)
        self.assertNotIn('Original record only', page.text)
        self.assertNotIn('name="remove_legacy_action"', page.text)
        query = '?' + location.split('?', 1)[1]
        before = self.event_count()
        result = await self.client.post('/draft' + query, data={'csrf': self.editor.csrf,
            'text': 'Second principles', 'draft_sha256': '', 'remove_legacy_action': 'REMOVE'},
            headers={'Origin': BASE})
        self.assertEqual(result.status_code, 409)
        self.assertEqual(self.event_count(), before)
        self.assertIn('Second principles', result.text)
        self.assertEqual(self.editor.inputs(self.editor.latest())['action'], 'Original record only')
