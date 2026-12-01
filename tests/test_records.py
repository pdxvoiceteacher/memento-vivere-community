import asyncio
import json
import subprocess
import sys
from contextlib import closing
from copy import deepcopy
from pathlib import Path
from datetime import datetime, timezone, timedelta
from integrations.chatgpt.memento_events.test_local_ui import LocalUITests, BASE
from integrations.chatgpt.memento_events.local_ui import PROFILE, create_app
from integrations.chatgpt.memento_events.local_pull import LocalPull
from integrations.chatgpt.memento_events.cadence import next_due, latest_due, parse, stamp
from test_cadence_delivery import Clock
from triadicbrain.assurance import control_authoring as authoring
from integrations.chatgpt.memento_events.records import RecordCatalog, KIND as RECORD_KIND


class RecordTests(LocalUITests):
    async def test_manual_handoff_stays_on_the_selected_record(self):
        first = await self.new('First', 'First purpose')
        second = await self.new('Second', 'Second purpose')
        one = await self.save_approve(first, 'First exact note.', 'First approved purpose')
        two = await self.save_approve(second, 'Second exact note.', 'Second approved purpose')
        wrong = await self.record_post('/manual-handoff', second, {'approval_sha256': one.head()['digest']})
        self.assertEqual(wrong.status_code, 409)
        self.assertNotIn('manual-handoff-prompt', wrong.text)
        result = await self.record_post('/manual-handoff', second, {'approval_sha256': two.head()['digest']})
        self.assertEqual(result.status_code, 200, result.text)
        self.assertIn('APPROVED NOTE\nSecond exact note.', result.text)
        self.assertIn('Approved purpose\nSecond approved purpose', result.text)
        self.assertNotIn('First exact note.', result.text)
        self.assertIn('href="/?record=' + second + '">Back to editor</a>', result.text)

    def assert_selected_error(self, response, identifier, title, status):
        self.assertEqual(response.status_code, status, response.text)
        self.assertIn('data-record="' + identifier + '"', response.text)
        self.assertIn('<h2 tabindex="-1" data-page-focus>' + title + '</h2>', response.text)
        self.assertIn('aria-current="page" href="/?record=' + identifier + '"', response.text)
        self.assertIn('href="/?record=' + identifier + '">Return to editor</a>', response.text)
        self.assertEqual(response.headers['cache-control'], 'no-store')

    async def record_post(self, path, identifier, fields):
        return await self.client.post(path + '?record=' + identifier,
            data={'csrf': self.editor.csrf, **fields}, headers={'Origin': BASE})

    async def new(self, title, purpose):
        result = await self.post('/records/new', {'title': title, 'purpose': purpose})
        self.assertEqual(result.status_code, 303, result.text)
        identifier = result.headers['location'].split('record=')[1]
        page = await self.client.get(result.headers['location'])
        self.assertEqual(page.status_code, 200, page.text)
        self.assertIn(title, page.text)
        return identifier

    async def save_approve(self, identifier, text, purpose):
        editor = self.app.state.record_editors[identifier]
        prior = editor.latest()
        response = await self.record_post('/draft', identifier, {'text': text,
            'purpose': purpose, 'draft_sha256': prior['draft_sha256'] if prior else ''})
        self.assertEqual(response.status_code, 303, response.text)
        self.assertIn('record=' + identifier, response.headers['location'])
        preview = await self.client.get(response.headers['location'])
        response = await self.record_post('/approve', identifier, self.approve_fields(preview))
        self.assertEqual(response.status_code, 303, response.text)
        return editor

    async def schedule_record(self, identifier, cadence, **extra):
        editor = self.app.state.record_editors[identifier]
        prior = editor.schedule()
        fields = {'cadence': cadence, 'time': '', 'timezone': 'UTC',
                  'schedule_sha256': prior['digest'] if prior else '', **extra}
        review = await self.record_post('/schedule-preview', identifier, fields)
        self.assertEqual(review.status_code, 200, review.text)
        result = await self.record_post('/schedule', identifier, {**fields,
            'review_sha256': self.hidden(review, 'review_sha256'), 'confirmation': 'CONFIRM'})
        self.assertEqual(result.status_code, 303, result.text)

    async def test_every_catalog_record_can_save_at_capacity_and_revise_after_restart(self):
        catalog = self.editor.catalog
        self.assertEqual(catalog.max_records, 65)
        self.assertEqual(catalog.max_records, authoring.MAX_DRAFTS)
        identifiers = []
        for number in range(1, catalog.max_records):
            record = catalog.create('Record ' + str(number), 'Arbitrary user purpose')
            identifier = record['profile_id']
            identifiers.append(identifier)
            response = await self.record_post('/draft', identifier,
                {'text': 'Arbitrary guidance ' + str(number), 'draft_sha256': ''})
            self.assertEqual(response.status_code, 303, (number, response.text))
            if number in (32, 33, 64):
                self.assertEqual(len(authoring.list_authoring_drafts(self.editor.store,
                    self.editor.principal)['drafts']), number)

        # A different owner's draft does not consume this owner's last slot.
        other_principal = dict(self.editor.principal, id='OTHER-AUTHORING-OWNER')
        seed = self.app.state.record_editors[identifiers[-1]].latest()
        source = authoring.retain_authoring_source(self.editor.store, other_principal, seed['source'])
        foreign = authoring.save_authoring_draft(self.editor.store, other_principal,
            seed['definition'], source_ref=source['source_ref'], extraction=seed['extraction'],
            clause_dispositions=seed['clause_dispositions'])
        self.assertEqual([row['draft_id'] for row in authoring.list_authoring_drafts(
            self.editor.store, other_principal)['drafts']], [foreign['draft_id']])

        # Reserve the original's identity even if all additional records save first.
        await self.approve(await self.draft('Keep the original wording and approval.'))
        original_head = self.editor.head()['digest']
        self.assertEqual(len(authoring.list_authoring_drafts(self.editor.store,
            self.editor.principal)['drafts']), catalog.max_records)
        last = self.app.state.record_editors[identifiers[-1]]
        old = last.latest()
        page = await self.client.get('/?record=' + identifiers[-1])
        self.assertIn('65 of 65 saved notes.', page.text)
        self.assertIn('You can add 0 more.', page.text)
        self.assertNotIn('Create unscheduled record</button>', page.text)
        self.assertEqual(len(catalog.list()), 65)

        with closing(self.editor.store.connect()) as db:
            before = db.execute('SELECT COUNT(*) FROM events').fetchone()[0]
        rejected = await self.record_post('/records/new', identifiers[-1],
            {'title': 'One too many', 'purpose': 'No orphan metadata'})
        self.assert_selected_error(rejected, identifiers[-1], 'Record 64', 409)
        self.assertIn('LOCAL_RECORD_LIMIT_65_INCLUDING_ORIGINAL', rejected.text)
        with self.assertRaisesRegex(ValueError, 'CONTROL_AUTHORING_DRAFT_LIMIT_REVISE_EXISTING'):
            authoring.save_authoring_draft(self.editor.store, self.editor.principal,
                old['definition'], source_ref=old['source_ref'], extraction=old['extraction'],
                clause_dispositions=old['clause_dispositions'])
        with closing(self.editor.store.connect()) as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM events').fetchone()[0], before)

        changed = await self.record_post('/draft', identifiers[-1],
            {'text': 'Edited at full capacity.', 'draft_sha256': old['draft_sha256']})
        self.assertEqual(changed.status_code, 303, changed.text)
        self.assertEqual(last.latest()['draft_id'], old['draft_id'])
        self.assertEqual(last.latest()['draft_version'], old['draft_version'] + 1)
        self.assertEqual(self.editor.head()['digest'], original_head)
        self.assertEqual(authoring.get_authoring_draft(self.editor.store, self.editor.principal,
            old['draft_id'], draft_sha256=old['draft_sha256'])['source']['text'], 'Arbitrary guidance 64')
        restarted = create_app(self.root)
        self.assertEqual([r['profile_id'] for r in restarted.state.editor.catalog.list()], [PROFILE] + identifiers)
        self.assertEqual(restarted.state.editor.head()['digest'], original_head)
        self.assertEqual(len(authoring.list_authoring_drafts(restarted.state.editor.store,
            restarted.state.editor.principal)['drafts']), 65)

        # Corrupt/over-bound native populations fail closed rather than truncate.
        extra = {key: deepcopy(old[key]) for key in ('schema_id', 'draft_id', 'draft_version',
            'owner_id', 'prior_draft_sha256', 'definition', 'source_ref', 'extraction', 'clause_dispositions')}
        extra.update(draft_id='DRAFT-OVER-BOUND', draft_version=1, prior_draft_sha256=None)
        with self.editor.store.write() as db:
            self.editor.store.event(db, None, authoring.DRAFT_KIND, self.editor.principal['id'], extra)
        with self.assertRaisesRegex(ValueError, 'CONTROL_AUTHORING_DRAFT_LIST_BOUND'):
            authoring.list_authoring_drafts(self.editor.store, self.editor.principal)

    def test_catalog_population_bound_is_owner_scoped_and_never_truncates(self):
        catalog = self.editor.catalog
        other = RecordCatalog(self.editor.store,
            dict(self.editor.principal, id='OTHER-CATALOG-OWNER'), 'OTHER-DEFAULT')
        other.create('Foreign metadata', 'Does not consume local slots')
        for number in range(catalog.max_records - 1):
            catalog.create('Record ' + str(number), 'Arbitrary purpose')
        self.assertEqual(len(catalog.list()), catalog.max_records)
        self.assertEqual(len(other.list()), 2)
        with self.assertRaisesRegex(ValueError, 'LOCAL_RECORD_LIMIT_65_INCLUDING_ORIGINAL'):
            catalog.create('Overflow', 'No capacity')
        with self.editor.store.write() as db:
            self.editor.store.event(db, None, RECORD_KIND, self.editor.principal['id'],
                {'profile_id': 'MEMENTO-RECORD-OVER-BOUND', 'title': 'Overflow', 'purpose': 'Synthetic corruption'})
        with self.assertRaisesRegex(ValueError, 'LOCAL_RECORD_CATALOG_BOUND'):
            catalog.list()

    async def test_selected_record_errors_preserve_context_without_mutation(self):
        original = await self.approve(await self.draft('Original private retained text.'))
        identifier = await self.new('Selected rehearsal', 'Selected purpose')
        active = await self.save_approve(identifier, 'Selected retained text.', 'Selected purpose')
        retained = active.latest()
        approved = active.head()['digest']
        requests = [
            ('/draft', {'text': '', 'draft_sha256': retained['draft_sha256']}, 409),
            ('/draft', {'text': 'Stale overwrite attempt.', 'draft_sha256': ''}, 409),
            ('/draft', {'text': 'Expired session attempt.', 'draft_sha256': retained['draft_sha256'], 'csrf': 'expired'}, 403),
            ('/records/new', {'title': '', 'purpose': 'Invalid metadata'}, 409),
            ('/schedule-preview', {'cadence': 'invalid', 'time': '', 'timezone': '', 'schedule_sha256': ''}, 409),
        ]
        for path, fields, status in requests:
            with self.subTest(path=path, fields=fields):
                response = await self.record_post(path, identifier, fields)
                self.assert_selected_error(response, identifier, 'Selected rehearsal', status)
                self.assertNotIn('Original private retained text.', response.text)
                self.assertEqual(active.latest()['draft_sha256'], retained['draft_sha256'])
                self.assertEqual(active.head()['digest'], approved)
                self.assertEqual(self.editor.head()['digest'], original['digest'])
                self.assertIsNone(active.schedule())
        self.client.cookies.clear()
        response = await self.record_post('/draft', identifier,
            {'text': 'Missing session cookie.', 'draft_sha256': retained['draft_sha256']})
        self.assert_selected_error(response, identifier, 'Selected rehearsal', 403)
        reloaded = await self.client.get('/?record=' + identifier)
        self.assertIn('Selected retained text.', reloaded.text)

    async def test_failed_selection_never_reuses_prior_or_other_owner_context(self):
        identifier = await self.new('Current local record', 'Local purpose')
        other = RecordCatalog(self.editor.store,
            dict(self.editor.principal, id='OTHER-CATALOG-OWNER'), 'OTHER-DEFAULT')
        foreign = other.create('Other owner hidden title', 'Other owner hidden purpose')
        for selection in ('MEMENTO-RECORD-UNKNOWN', foreign['profile_id']):
            response = await self.client.get('/?record=' + selection)
            self.assertEqual(response.status_code, 409, response.text)
            self.assertIn('data-record="' + PROFILE + '"', response.text)
            self.assertNotIn('Other owner hidden', response.text)
            self.assertNotIn('data-record="' + identifier + '"', response.text)
            self.assertNotIn(selection, self.app.state.record_editors)
        response = await self.record_post('/records/new', foreign['profile_id'],
            {'title': 'Must not create', 'purpose': 'Unresolved selection'})
        self.assertEqual(response.status_code, 409)
        self.assertEqual(len(self.editor.catalog.list()), 2)
        self.assertEqual(len(other.list()), 2)
        denied = await self.client.get('/?record=' + identifier, headers={'Host': 'remote.example'})
        self.assertEqual(denied.status_code, 403)
        self.assertEqual(denied.text, 'Local same-origin access only.')

    async def test_concurrent_errors_keep_request_local_selection(self):
        first = await self.new('First selected record', 'First purpose')
        second = await self.new('Second selected record', 'Second purpose')
        responses = await asyncio.gather(*[self.record_post('/draft', identifier,
            {'text': '', 'draft_sha256': ''}) for identifier in (first, second)])
        for response, identifier, title in zip(responses, (first, second),
                ('First selected record', 'Second selected record')):
            self.assert_selected_error(response, identifier, title, 409)

    async def test_two_records_have_separate_content_purpose_approvals_and_timing(self):
        clock = Clock(); self.editor.scheduler.clock = clock
        original = await self.approve(await self.draft('Preserve original user record.'))
        first = await self.new('Rehearsal', 'Prepare for rehearsal')
        second = await self.new('Research', 'Question assumptions')
        a = await self.save_approve(first, 'My rehearsal guidance.', 'Prepare for rehearsal')
        b = await self.save_approve(second, 'My different research guidance.', 'Question assumptions')
        await self.schedule_record(first, 'hourly_wall', hourly_minute='15', timezone='Asia/Kathmandu')
        await self.schedule_record(second, 'interval', interval_value='7', interval_unit='minutes')
        self.assertIn('value="Asia/Kathmandu" selected', (await self.client.get('/?record=' + first)).text)
        first_schedule = a.schedule()['digest']; second_schedule = b.schedule()['digest']
        first_head = a.head()['digest']; second_head = b.head()['digest']
        self.assertEqual(self.editor.head()['digest'], original['digest'])
        self.assertIsNone(self.editor.schedule())
        response = await self.record_post('/draft', first, {'text': 'Unapproved rehearsal edit.',
            'draft_sha256': a.latest()['draft_sha256'], 'purpose': 'Changed draft purpose'})
        self.assertEqual(response.status_code, 303)
        self.assertEqual(a.head()['digest'], first_head)
        self.assertEqual(b.head()['digest'], second_head)
        self.assertEqual(b.latest()['source']['text'], 'My different research guidance.')
        await self.record_post('/pause', first, {'schedule_sha256': first_schedule})
        self.assertEqual(b.schedule()['digest'], second_schedule)
        restarted = create_app(self.root, clock=clock)
        self.assertEqual(len(restarted.state.editor.catalog.list()), 3)
        page = await self.client.get('/?record=' + second)
        self.assertIn('value="Asia/Kathmandu"', (await self.client.get('/?record=' + first)).text)
        self.assertIn('aria-current="page"', page.text)
        self.assertIn('Saved guidance records', page.text)
        with self.assertRaises(PermissionError):
            a.content.preview(a.principal, b.latest()['draft_id'], b.latest()['draft_sha256'])

    async def test_sidebar_theme_and_discard_warning_have_accessible_controls(self):
        page = (await self.client.get('/')).text
        self.assertIn('Appearance', page)
        self.assertIn('value="dark"', page)
        self.assertIn('aria-label="Saved guidance records"', page)
        script = (await self.client.get('/editor-help.js')).text
        self.assertIn('confirmDiscard', script)
        self.assertIn('Choose Cancel to keep editing', script)
        self.assertIn('beforeunload', script)
        self.assertIn('unsaved = true', script)
        css = (await self.client.get('/style.css')).text
        self.assertIn('max-width:900px', css)
        self.assertIn('html[data-theme=dark]', css)

    async def test_existing_custom_hourly_anchor_is_not_rounded_on_view(self):
        clock = Clock(); self.editor.scheduler.clock = clock
        await self.approve()
        self.editor.scheduler.configure(cadence='hourly', time='', timezone_name='', expected_digest='')
        prior = self.editor.schedule()
        page = (await self.client.get('/')).text
        self.assertIn('has not been rounded', page)
        self.assertIn('09:17:00Z', page)
        self.assertEqual(self.editor.schedule(), prior)
        self.assertEqual(stamp(next_due(prior['details'], clock())), '2026-11-05T10:17:00Z')

    def test_hourly_wall_dst_skip_and_first_fold_only(self):
        config = {'cadence': 'hourly_wall', 'hourly_minute': '30', 'timezone': 'America/New_York',
                  'effective_at': '2026-11-01T04:00:00Z'}
        self.assertEqual(stamp(next_due(config, parse('2026-11-01T05:30:00Z'))), '2026-11-01T07:30:00Z')
        self.assertIsNone(latest_due(config, parse('2026-11-01T05:30:00Z'), parse('2026-11-01T06:45:00Z')))
        config['effective_at'] = '2026-03-08T05:00:00Z'
        self.assertEqual(stamp(next_due(config, parse('2026-03-08T06:30:00Z'))), '2026-03-08T07:30:00Z')

    async def test_one_record_timer_failure_does_not_stop_another(self):
        clock = Clock(); self.editor.scheduler.clock = clock
        first = await self.new('Failing fixture', 'Failure isolation')
        second = await self.new('Independent fixture', 'Independent schedule')
        a = await self.save_approve(first, 'First guidance', 'First purpose')
        b = await self.save_approve(second, 'Second guidance', 'Second purpose')
        await self.schedule_record(second, 'interval', interval_value='1', interval_unit='minutes')
        def broken_tick(): raise ValueError('SYNTHETIC_TIMER_FAILURE')
        a.scheduler.tick = broken_tick
        clock.now += timedelta(minutes=1)
        async with self.app.router.lifespan_context(self.app):
            for _ in range(50):
                if b.scheduler.history(): break
                await asyncio.sleep(0.02)
            self.assertEqual(len(b.scheduler.history()), 1)
            self.assertEqual(a.scheduler.last_error, 'CADENCE_CHECK_FAILED')
            self.assertIsNone(b.scheduler.last_error)
        self.assertFalse(a.scheduler.running)
        self.assertFalse(b.scheduler.running)

    async def test_consumer_receives_only_selected_saved_record(self):
        clock = Clock(); clock.now = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=2)
        self.editor.scheduler.clock = clock
        first = await self.new('Selected receiver record', 'Scope the consumer')
        second = await self.new('Other receiver record', 'Keep separate')
        a = await self.save_approve(first, 'Receive this exact selected text.', 'First purpose')
        b = await self.save_approve(second, 'Do not receive this other text.', 'Second purpose')
        await self.schedule_record(first, 'once', once_at=(clock() + timedelta(minutes=1)).isoformat())
        local = LocalPull(a); review = local.review('record-consumer')
        local.approve_destination('record-consumer', review['confirmation_sha256'])
        root = Path(__file__).resolve().parents[1]
        response = subprocess.run([sys.executable, '-I', '-B', str(root/'examples/local_consumer.py'),
            '--checkout', str(root), '--state-dir', str(self.root), '--destination', 'record-consumer', '--record', first],
            capture_output=True, timeout=30, check=True)
        received = json.loads(response.stdout)
        self.assertEqual(received['text'], 'Receive this exact selected text.')
        self.assertEqual(received['approval_sha256'], a.head()['digest'])
        self.assertIsNone(b.schedule())
        self.assertEqual(LocalPull(b).status('record-consumer')['attempts'], [])
