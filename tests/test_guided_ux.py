"""Orientation through real editor state; fake model, disposable custody only."""
from contextlib import closing
from copy import deepcopy
from datetime import timedelta

import test_ollama_ui as model_ui
from integrations.chatgpt.memento_events import guided_ux
from integrations.chatgpt.memento_events.cadence import SCHEDULE_KIND


class GuidedUXTests(model_ui.OllamaUITests):
    def guide(self):
        return guided_ux.journey(self.editor, self.editor.ollama.status())

    def count_events(self):
        with closing(self.editor.store.connect()) as db:
            return db.execute('SELECT count(*) FROM events').fetchone()[0]

    async def test_guidance_read_only_and_progresses_from_saved_to_enabled(self):
        before = self.count_events()
        page = await self.client.get('/')
        self.assertIn('Start with one useful note', page.text)
        self.assertIn('aria-current="step"', page.text)
        self.assertEqual(self.count_events(), before)
        self.assertEqual(self.fake.inspections, [])
        self.assertEqual(self.guide()['index'], 0)
        await self.prepare('Use a precise example. Preserve uncertainty.')
        self.assertEqual(self.guide()['index'], 3)
        self.assertTrue(self.guide()['timing'])
        self.assertFalse(self.guide()['enabled'])
        await self.enable()
        before, inspections = self.count_events(), len(self.fake.inspections)
        for path in ('/', '/connections', '/preview', '/deliveries'):
            response = await self.client.get(path)
            self.assertEqual(response.status_code, 200)
        self.assertEqual(self.guide()['index'], 4)
        self.assertEqual(self.count_events(), before)
        self.assertEqual(len(self.fake.inspections), inspections)
        self.assertEqual(self.fake.sent, [])

    async def test_new_draft_does_not_mislabel_or_replace_running_approval(self):
        await self.prepare('Earlier exact approved note.')
        await self.enable()
        approved, config, schedule = self.editor.head(), self.editor.ollama._config(), self.editor.schedule()
        await self.post('/draft', {'text': 'A different unapproved edit.',
            'draft_sha256': self.editor.latest()['draft_sha256']})
        page = await self.client.get('/')
        self.assertIn('Earlier version approved', page.text)
        self.assertIn('the earlier approved version may continue', page.text)
        self.assertEqual(self.guide()['index'], 4)
        self.assertEqual(self.editor.head(), approved)
        self.assertEqual(self.editor.ollama._config(), config)
        self.assertEqual(self.editor.schedule(), schedule)
        self.assertEqual(self.fake.sent, [])

    async def test_retained_cadence_is_not_armed_and_stale_timing_is_not_complete(self):
        await self.prepare()
        previous = self.editor.schedule()
        retained = deepcopy(previous['details'])
        retained['status'] = 'OFF'  # populated-upgrade fixture, not live data
        with self.editor.store.write() as db:
            self.editor.store.event(db, None, SCHEDULE_KIND, self.editor.principal['id'], retained)
        self.assertEqual(self.guide()['index'], 2)
        self.assertFalse(self.guide()['timing'])
        self.assertIn('Needs timing', (await self.client.get('/')).text)
        retained['status'] = 'SCHEDULED_LOCAL'
        retained['approval_sha256'] = '0' * 64
        with self.editor.store.write() as db:
            self.editor.store.event(db, None, SCHEDULE_KIND, self.editor.principal['id'], retained)
        self.assertFalse(self.guide()['timing'])

    async def test_pause_and_revoke_show_the_next_actual_prerequisite(self):
        await self.prepare()
        await self.enable()
        await self.post('/ollama/pause', {})
        self.assertIn('Local reminders are paused', (await self.client.get('/')).text)
        self.assertEqual(self.guide()['index'], 3)
        await self.post('/revoke', {'approval_sha256': self.editor.head()['digest']})
        self.assertEqual(self.guide()['index'], 1)
        self.assertFalse(self.guide()['enabled'])
        self.assertEqual(self.fake.sent, [])

    async def test_completed_once_does_not_imply_another_future_reminder(self):
        await self.prepare()
        schedule = self.editor.schedule()
        due = self.clock.now + timedelta(minutes=1)
        fields = {'cadence': 'once', 'once_at': due.isoformat(), 'time': '', 'timezone': '',
                  'schedule_sha256': schedule['digest']}
        review = await self.post('/schedule-preview', fields)
        result = await self.post('/schedule', {**fields, 'review_sha256': self.hidden(review, 'review_sha256'), 'confirmation': 'CONFIRM'})
        self.assertEqual(result.status_code, 303)
        await self.enable()
        self.clock.now = due
        await self.post('/ollama/check', {})
        self.assertEqual(len(self.fake.sent), 1)
        self.assertIsNone(self.editor.scheduler.status()['next_due'])
        page = await self.client.get('/')
        self.assertIn('No future occurrence remains', page.text)
        self.assertNotIn('Next reminder: ready', page.text)

    async def test_validation_keeps_input_without_saving_or_changing_approval(self):
        await self.prepare('Approved words remain intact.')
        prior, head, schedule = self.editor.latest(), self.editor.head(), self.editor.schedule()
        text = '<script>Only my unsaved data</script> Café 🎵'
        fields = {'text': text, 'draft_sha256': prior['draft_sha256'],
            'feedback_enabled': 'on', 'feedback_request': 'Describe your response.', 'feedback_window_seconds': 'zero'}
        response = await self.post('/draft', fields)
        self.assertEqual(response.status_code, 409)
        self.assertIn('Keep your unsaved work', response.text)
        self.assertIn('Enter a feedback response window', response.text)
        self.assertIn('&lt;script&gt;Only my unsaved data&lt;/script&gt;', response.text)
        self.assertNotIn('<script>Only my unsaved data</script>', response.text)
        self.assertEqual(self.hidden(response, 'draft_sha256'), prior['draft_sha256'])
        self.assertEqual(self.editor.latest(), prior)
        self.assertEqual(self.editor.head(), head)
        self.assertEqual(self.editor.schedule(), schedule)
        fixed = await self.post('/draft', {**fields, 'feedback_window_seconds': '3600'})
        self.assertEqual(fixed.status_code, 303, fixed.text)
        self.assertEqual(self.editor.latest()['source']['text'], text)
        self.assertEqual(self.editor.head(), head)
        self.assertEqual(self.fake.sent, [])

    async def test_stale_input_can_be_read_but_cannot_overwrite_newer_draft(self):
        await self.prepare('Earlier approved words.')
        old = self.editor.latest()['draft_sha256']
        await self.post('/draft', {'text': 'Newer saved words.', 'draft_sha256': old})
        current = self.editor.latest()
        response = await self.post('/draft', {'text': 'Stale unsaved work.', 'draft_sha256': old})
        self.assertEqual(response.status_code, 409)
        self.assertIn('Stale unsaved work.', response.text)
        self.assertIn('Newer saved words.', response.text)
        self.assertIn('cannot overwrite it', response.text)
        self.assertNotIn('action="/draft"', response.text)
        self.assertEqual(self.editor.latest(), current)
        denied = await self.client.post('/draft', data={'csrf': 'expired', 'text': 'PRIVATE_UNTRUSTED_INPUT', 'draft_sha256': old}, headers={'Origin': model_ui.BASE})
        self.assertEqual(denied.status_code, 403)
        self.assertNotIn('PRIVATE_UNTRUSTED_INPUT', denied.text)
        self.assertEqual(self.fake.sent, [])

    async def test_saving_model_choice_does_not_offer_an_automatic_manual_fallback(self):
        await self.prepare()
        await self.post('/ollama/save-model', {'model': 'mistral'})
        page = await self.client.get('/')
        self.assertNotIn('id="manual-due-dialog"', page.text)
        self.assertIn('Delivery is off until', page.text)
        self.assertIn('Prepare copy-paste prompt for your DOT', page.text)
        self.assertFalse(self.editor.ollama.status()['delivery_enabled'])
        self.assertEqual(self.fake.sent, [])

    async def test_old_credential_approval_requires_review_without_host_contact(self):
        await self.prepare()
        await self.post('/ollama/save-model', {'model': 'mistral'})
        before = self.count_events()
        self.editor.principal['credential_version'] += 1  # simulated local runtime identity change
        page = await self.client.get('/connections')
        self.assertIn('Review note approval', page.text)
        self.assertNotIn('>Review local model connection</button>', page.text)
        result = await self.post('/ollama/review', {'model': 'mistral'})
        self.assertEqual(result.status_code, 409)
        self.assertIn('Review and approve the note before reviewing delivery.', result.text)
        self.assertEqual(self.guide()['index'], 1)
        self.assertEqual(self.count_events(), before)
        self.assertEqual(self.fake.inspections, [])
        self.assertEqual(self.fake.sent, [])

    async def test_reapproving_old_model_does_not_hide_newer_uncertain_attempt(self):
        await self.prepare()
        await self.enable()
        self.clock.now += timedelta(minutes=1)
        await self.post('/ollama/check', {})  # model A response
        model_b = 'other-model:local'
        review = await self.post('/ollama/review', {'model': model_b})
        await self.post('/ollama/approve', self.connection_fields(review))
        self.fake.error = OSError('SIMULATED_LOST_RESPONSE')
        self.clock.now += timedelta(minutes=1)
        await self.post('/ollama/check', {})  # model B's later UNKNOWN
        self.fake.error = None
        await self.enable()  # reapprove A, retaining its earlier spent attempt
        response = await self.client.get('/connections')
        summary = response.text.split('<h3>Latest local outcome</h3>', 1)[1].split('</section>', 1)[0]
        self.assertIn('The attempt is uncertain', summary)
        self.assertIn('Model for this attempt: <strong>other-model:local</strong>', summary)
        self.assertNotIn('model output is data', summary)
        self.assertIn('Approved connection model: <strong>mistral:latest</strong>', response.text)
        self.assertEqual(len(self.fake.sent), 2)

