"""Owner timing intent through real helper/native approval consumers.

Fake Ollama transport and disposable SQLite under synthetic local custody;
no application network, real model, installed owner data or live delivery.
"""
from datetime import datetime, timedelta, timezone
from html import unescape
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import types
import unittest

from integrations.chatgpt.memento_events.cadence import stamp
from integrations.chatgpt.memento_events.local_ui import create_app
from integrations.chatgpt.memento_events.ollama_local import LocalOllama
from integrations.chatgpt.memento_events.setup_ui import saved_hint
import test_setup_assistant as journey
from test_setup_draft import FakeDraftTransport


def proposal(**updates):
    value = journey.proposal()
    value.update(hourly_every='', hourly_start='')
    value.update(updates)
    return value


def run_restart_probe():
    """Run maintained consumers in a fresh, separately network-blocked process."""
    parameters = json.loads(sys.stdin.read())

    class RestartProbe(unittest.IsolatedAsyncioTestCase):
        async def test_reopen_no_replay_next_due_and_revocation(self):
            import httpx
            clock = journey.model_ui.Clock()
            clock.now = datetime.fromisoformat(parameters['now'].replace('Z', '+00:00'))
            app = create_app(Path(parameters['root']), clock=clock)
            fake = journey.model_ui.FakeOllama()
            query = '?record=' + parameters['record']
            async with httpx.AsyncClient(transport=httpx.ASGITransport(
                    app=app, client=('127.0.0.1', 9)), base_url=journey.BASE) as client:
                await client.get('/' + query)
                new = app.state.record_editors[parameters['record']]
                new._ollama = LocalOllama(new, fake)
                before = new.ollama.status()['attempts']
                self.assertEqual(len(before), 1)
                self.assertEqual(before[0]['status'], 'UNKNOWN')
                self.assertTrue(new.ollama.status()['delivery_enabled'])

                async def check():
                    checked = await client.post('/ollama/check' + query,
                        data={'csrf': app.state.editor.csrf}, headers={'Origin': journey.BASE})
                    self.assertEqual(checked.status_code, 200, checked.text)

                await check()
                self.assertEqual(new.ollama.status()['attempts'], before)
                self.assertEqual(fake.sent, [])
                clock.now += timedelta(hours=2)
                self.assertEqual(new.scheduler.status()['next_due'], stamp(clock.now))
                await check()
                await check()
                self.assertEqual(len(fake.sent), 1)
                attempts = new.ollama.status()['attempts']
                self.assertEqual(sorted(item['status'] for item in attempts),
                                 ['MODEL_RESPONDED', 'UNKNOWN'])
                for item in attempts:
                    self.assertEqual(item['source_use'], 'NOT_VERIFIED')
                history = new.scheduler.history()
                self.assertEqual(sorted(item['due_at'] for item in history),
                    [parameters['now'], stamp(clock.now)])

                # Use the actual cadence producer to queue the next occurrence,
                # then revoke before the local consumer can admit its body.
                clock.now += timedelta(hours=2)
                queued = new.scheduler.tick()
                self.assertEqual(queued['due_at'], stamp(clock.now))
                revoked = await client.post('/revoke' + query,
                    data={'csrf': app.state.editor.csrf, 'approval_sha256': new.head()['digest']},
                    headers={'Origin': journey.BASE})
                self.assertEqual(revoked.status_code, 303, revoked.text)
                await check()
                self.assertEqual(len(fake.sent), 1)
                self.assertEqual(new.ollama.status()['attempts'], attempts)
                clock.now += timedelta(hours=2)
                blocked = new.scheduler.tick()
                self.assertEqual(blocked['status'], 'BLOCKED_NO_CURRENT_APPROVAL')
                await check()
                self.assertEqual(len(fake.sent), 1)
                self.assertEqual(new.ollama.status()['attempts'], attempts)
                self.assertFalse(new.ollama.status()['delivery_enabled'])
                print('MEMENTO_RESTART_PROBE=' + json.dumps({
                    'pid': os.getpid(), 'attempt_statuses': sorted(item['status'] for item in attempts),
                    'due_times': sorted(item['due_at'] for item in history),
                    'fresh_process_sends': len(fake.sent), 'replay': False,
                    'queued_revocation_blocked': True, 'new_occurrence_status': blocked['status'],
                    'source_use': 'NOT_VERIFIED'}))

    module = types.ModuleType('memento_clock_restart_probe')
    module.RestartProbe = RestartProbe
    sys.modules[module.__name__] = module
    from run_journey_checks import worker
    return worker([module.__name__])


class SetupTimingIntentTests(unittest.IsolatedAsyncioTestCase):
    # Reuse the fixture/form helpers without inheriting any unrelated tests.
    asyncSetUp = journey.SetupAssistantTests.asyncSetUp
    hidden = journey.SetupAssistantTests.hidden
    post = journey.SetupAssistantTests.post
    prepare_existing = journey.SetupAssistantTests.prepare_existing
    connection_review = journey.SetupAssistantTests.connection_review
    connection_fields = journey.SetupAssistantTests.connection_fields
    enable = journey.SetupAssistantTests.enable
    events = journey.SetupAssistantTests.events
    existing_hourly = journey.SetupAssistantTests.existing_hourly
    selected_source_fields = journey.SetupAssistantTests.selected_source_fields
    install_real_builder = journey.SetupAssistantTests.install_real_builder
    use_form = journey.SetupAssistantTests.use_form
    use = journey.SetupAssistantTests.use
    client_for = journey.SetupAssistantTests.client_for
    approve_record = journey.SetupAssistantTests.approve_record
    form_fields = journey.SetupAssistantTests.form_fields

    def original_state(self):
        return (self.editor.latest(), self.editor.head(), self.editor.schedule(),
                self.editor.ollama._config())

    async def prepare_from_entry(self, description, value, *, zone='', selected=False, **choices):
        entry = await self.client.get(journey.START)
        fields = self.form_fields(entry, journey.PREPARE)
        fields.update(description=description, model='mistral:latest', timezone=zone)
        fields.update(choices)
        if selected:
            fields.update(self.selected_source_fields())
        wire = FakeDraftTransport(value)
        with self.install_real_builder(wire):
            page = await self.post(journey.PREPARE, fields)
        return page, wire

    async def test_multihour_clock_alignment_clarifies_before_model_or_state_change(self):
        selected = 'Preserve my approved exact guidance and existing hourly reminder.'
        await self.existing_hourly(selected)
        baseline = self.events(), self.original_state()
        requests = (
            'Deliver every two hours on the first quarter hour.',
            'Deliver every 2 hours at quarter past.',
            'Deliver every two hours at :15.',
            'Deliver every 2 hours at :30.',
            'Deliver every two hours on the half hour.',
        )
        for description in requests:
            with self.subTest(description=description):
                wrong = proposal(text=selected, cadence='daily', time='00:15',
                    timezone='America/Los_Angeles', interval_value='', interval_unit='')
                page, wire = await self.prepare_from_entry(description, wrong,
                    zone='America/Los_Angeles', selected=True)
                self.assertEqual(page.status_code, 200, page.text)
                self.form_fields(page, journey.PREPARE)
                self.assertNotIn('action="' + journey.USE, page.text)
                self.assertEqual(wire.inspections, [])
                self.assertEqual(wire.requests, [])
                self.assertEqual(self.app.state.setup_assistant.pending, {})
                self.assertEqual((self.events(), self.original_state()), baseline)
                self.assertTrue(self.editor.ollama.status()['delivery_enabled'])
                self.assertEqual(self.fake.sent, [])

    async def test_plain_two_hour_interval_reaches_reopen_and_native_timing_approval(self):
        selected = 'Keep my existing exact hourly reminder untouched.'
        await self.existing_hourly(selected)
        before, original = self.events(), self.original_state()
        page, wire = await self.prepare_from_entry('Deliver every two hours.',
            proposal(text=selected, interval_value='2', interval_unit='hours'), selected=True)
        self.assertEqual(page.status_code, 200, page.text)
        form = self.use_form(page)
        self.assertEqual(form['fields']['cadence'], 'interval')
        self.assertEqual(form['fields']['interval_value'], '2')
        self.assertEqual(form['fields']['interval_unit'], 'hours')
        self.assertEqual(form['fields']['timezone'], '')
        self.assertEqual(self.events(), before)
        used = await self.use(page)
        self.assertEqual(used.status_code, 303, used.text)
        location = used.headers['location']
        identifier = location.split('record=', 1)[1]
        new = self.app.state.record_editors[identifier]
        hint = saved_hint(new)['timing']
        self.assertEqual((hint['cadence'], hint['interval_value'], hint['interval_unit']),
                         ('interval', '2', 'hours'))
        self.assertEqual(new.latest()['source']['text'], selected)
        self.assertIsNone(new.head())
        self.assertIsNone(new.schedule())
        self.assertFalse(new.ollama.status()['delivery_enabled'])
        app = create_app(self.root, clock=self.clock)
        client = await self.client_for(app)
        home = await client.get('/?record=' + identifier)
        timing = self.form_fields(home, '/schedule-preview')
        self.assertEqual((timing['cadence'], timing['interval_value'], timing['interval_unit']),
                         ('interval', '2', 'hours'))
        new = app.state.record_editors[identifier]
        self.assertIsNone(new.schedule())
        query = await self.approve_record(client, app, location)
        timing['csrf'] = app.state.editor.csrf
        preview = await client.post('/schedule-preview' + query, data=timing,
                                   headers={'Origin': journey.BASE})
        self.assertEqual(preview.status_code, 200, preview.text)
        confirmed = await client.post('/schedule' + query, data={**timing,
            'review_sha256': self.hidden(preview, 'review_sha256'), 'confirmation': 'CONFIRM'},
            headers={'Origin': journey.BASE})
        self.assertEqual(confirmed.status_code, 303, confirmed.text)
        self.assertEqual(new.schedule()['details']['interval_seconds'], 7200)
        self.assertEqual(new.scheduler.status()['next_due'], stamp(self.clock.now + timedelta(hours=2)))
        self.assertFalse(new.ollama.status()['delivery_enabled'])
        self.assertEqual(len(wire.requests), 1)
        self.assertEqual(self.original_state(), original)
        self.assertEqual(self.events()[:len(before)], before)
        self.assertEqual(self.fake.sent, [])

    async def test_numeric_two_hours_accepts_an_exact_equivalent_elapsed_period(self):
        before = self.events()
        page, wire = await self.prepare_from_entry('Every 2 hours, remind me to check evidence.',
            proposal(interval_value='120', interval_unit='minutes'))
        self.assertEqual(page.status_code, 200, page.text)
        fields = self.use_form(page)['fields']
        self.assertEqual((fields['cadence'], fields['interval_value'], fields['interval_unit']),
                         ('interval', '120', 'minutes'))
        self.assertEqual(len(wire.requests), 1)
        self.assertEqual(self.events(), before)

    async def test_plain_interval_rejects_daily_or_wrong_elapsed_period_without_save(self):
        await self.existing_hourly('Keep the existing native hourly schedule.')
        baseline = self.events(), self.original_state()
        wrong_proposals = (
            proposal(cadence='daily', time='00:15', timezone='America/Los_Angeles',
                             interval_value='', interval_unit=''),
            proposal(interval_value='3', interval_unit='hours'),
        )
        for wrong in wrong_proposals:
            with self.subTest(cadence=wrong['cadence'], interval=wrong['interval_value']):
                page, wire = await self.prepare_from_entry('Deliver every two hours.', wrong,
                                                         zone='America/Los_Angeles')
                self.assertEqual(page.status_code, 409, page.text)
                self.assertNotIn('action="' + journey.USE, page.text)
                self.assertEqual(len(wire.inspections), 1)
                self.assertEqual(len(wire.requests), 1)
                self.assertEqual(self.app.state.setup_assistant.pending, {})
                self.assertEqual((self.events(), self.original_state()), baseline)
                self.assertEqual(self.fake.sent, [])

    async def test_hourly_at_fifteen_remains_supported_and_unapproved(self):
        page, wire = await self.prepare_from_entry('Every hour at :15, check evidence.',
            proposal(cadence='hourly_wall', hourly_minute='15',
                timezone='America/Los_Angeles', interval_value='', interval_unit=''),
            zone='America/Los_Angeles')
        self.assertEqual(page.status_code, 200, page.text)
        fields = self.use_form(page)['fields']
        self.assertEqual((fields['cadence'], fields['hourly_minute'], fields['timezone']),
                         ('hourly_wall', '15', 'America/Los_Angeles'))
        used = await self.use(page)
        self.assertEqual(used.status_code, 303, used.text)
        new = self.app.state.record_editors[used.headers['location'].split('record=', 1)[1]]
        hint = saved_hint(new)['timing']
        self.assertEqual((hint['cadence'], hint['hourly_minute'], hint['timezone']),
                         ('hourly_wall', '15', 'America/Los_Angeles'))
        self.assertIsNone(new.head())
        self.assertIsNone(new.schedule())
        self.assertFalse(new.ollama.status()['delivery_enabled'])
        self.assertEqual(len(wire.requests), 1)
        self.assertEqual(self.fake.sent, [])

    async def test_explicit_even_hour_grid_uses_real_consumers_across_process_restart(self):
        self.clock.now = datetime(2026, 11, 19, 7, 50, tzinfo=timezone.utc)
        selected = 'Use evidence to check drift; do not invent source access.'
        await self.existing_hourly(selected)
        before, original = self.events(), self.original_state()
        value = proposal(text=selected, cadence='hourly_wall', timezone='America/Los_Angeles',
            hourly_minute='15', hourly_every='2', hourly_start='00',
            interval_value='', interval_unit='')
        page, wire = await self.prepare_from_entry(
            'Deliver every two hours on the first quarter hour.', value,
            zone='America/Los_Angeles', selected=True,
            hourly_every='2', hourly_start='00', hourly_minute='15')
        self.assertEqual(page.status_code, 200, page.text)
        fields = self.use_form(page)['fields']
        self.assertEqual(tuple(fields[key] for key in ('cadence', 'hourly_every', 'hourly_start', 'hourly_minute')),
                         ('hourly_wall', '2', '00', '15'))
        summary = self.initial_summary(page)
        for choice in ('2', '00', ':15', 'America/Los_Angeles'):
            self.assertIn(choice, summary)
        used = await self.use(page)
        self.assertEqual(used.status_code, 303, used.text)
        location = used.headers['location']
        identifier = location.split('record=', 1)[1]
        new = self.app.state.record_editors[identifier]
        hint = saved_hint(new)['timing']
        self.assertEqual(tuple(hint[key] for key in ('hourly_every', 'hourly_start', 'hourly_minute')),
                         ('2', '00', '15'))
        self.assertIsNone(new.head())
        self.assertIsNone(new.schedule())
        self.assertFalse(new.ollama.status()['delivery_enabled'])

        app = create_app(self.root, clock=self.clock)
        client = await self.client_for(app)
        query = '?record=' + identifier
        home = await client.get('/' + query)
        timing = self.form_fields(home, '/schedule-preview')
        self.assertEqual(tuple(timing[key] for key in ('hourly_every', 'hourly_start', 'hourly_minute')),
                         ('2', '00', '15'))
        new = app.state.record_editors[identifier]
        new._ollama = LocalOllama(new, self.fake)
        await self.approve_record(client, app, location)
        timing['csrf'] = app.state.editor.csrf
        preview = await client.post('/schedule-preview' + query, data=timing,
                                   headers={'Origin': journey.BASE})
        self.assertEqual(preview.status_code, 200, preview.text)
        confirmed = await client.post('/schedule' + query, data={**timing,
            'review_sha256': self.hidden(preview, 'review_sha256'), 'confirmation': 'CONFIRM'},
            headers={'Origin': journey.BASE})
        self.assertEqual(confirmed.status_code, 303, confirmed.text)
        model_review = await client.post('/ollama/review' + query,
            data={'csrf': app.state.editor.csrf, 'model': 'mistral:latest'}, headers={'Origin': journey.BASE})
        self.assertEqual(model_review.status_code, 200, model_review.text)
        enabled = await client.post('/ollama/approve' + query,
            data={'csrf': app.state.editor.csrf, **self.connection_fields(model_review)},
            headers={'Origin': journey.BASE})
        self.assertEqual(enabled.status_code, 303, enabled.text)
        self.assertEqual(self.fake.sent, [])
        self.assertEqual(new.scheduler.status()['next_due'], '2026-11-19T08:15:00Z')
        self.fake.error = RuntimeError('SIMULATED_LOST_LOCAL_MODEL_REPLY')
        self.clock.now = datetime(2026, 11, 19, 8, 15, tzinfo=timezone.utc)
        checked = await client.post('/ollama/check' + query,
            data={'csrf': app.state.editor.csrf}, headers={'Origin': journey.BASE})
        self.assertEqual(checked.status_code, 200, checked.text)
        self.assertEqual(len(self.fake.sent), 1)
        self.assertEqual(new.ollama.status()['attempts'][0]['status'], 'UNKNOWN')

        # No retained application objects or fake transport are passed across
        # this boundary: a new isolated Python process reopens the same store.
        command = ('import sys; sys.path[:0] = [r".", r"src", r"tests"]; '
                   'from test_setup_timing_intent import run_restart_probe; '
                   'raise SystemExit(run_restart_probe())')
        child = subprocess.run([sys.executable, '-I', '-B', '-c', command],
            input=json.dumps({'root': str(self.root), 'record': identifier, 'now': stamp(self.clock.now)}),
            cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True,
            encoding='utf-8', timeout=40)
        self.assertEqual(child.returncode, 0, child.stdout + child.stderr)
        rows = [line.split('=', 1)[1] for line in child.stdout.splitlines()
                if line.startswith('MEMENTO_RESTART_PROBE=')]
        self.assertEqual(len(rows), 1, child.stdout)
        result = json.loads(rows[0])
        self.assertNotEqual(result['pid'], os.getpid())
        self.assertEqual(result['due_times'], ['2026-11-19T08:15:00Z', '2026-11-19T10:15:00Z'])
        self.assertEqual(result['fresh_process_sends'], 1)
        self.assertFalse(result['replay'])
        self.assertTrue(result['queued_revocation_blocked'])
        self.assertEqual(result['new_occurrence_status'], 'BLOCKED_NO_CURRENT_APPROVAL')
        self.assertEqual(len(wire.requests), 1)
        self.assertEqual(self.original_state(), original)
        self.assertEqual(self.events()[:len(before)], before)
        print('MEMENTO_CLOCK_RESTART_RESULT=' + json.dumps(result, sort_keys=True))

    async def test_variable_three_hour_phase_and_minute_survive_use_and_reopen(self):
        value = proposal(cadence='hourly_wall', timezone='America/Los_Angeles',
            hourly_minute='42', hourly_every='3', hourly_start='01',
            interval_value='', interval_unit='')
        page, wire = await self.prepare_from_entry('Every three hours at :42, check evidence.', value,
            zone='America/Los_Angeles', hourly_every='3', hourly_start='01', hourly_minute='42')
        self.assertEqual(page.status_code, 200, page.text)
        fields = self.use_form(page)['fields']
        self.assertEqual(tuple(fields[key] for key in ('hourly_every', 'hourly_start', 'hourly_minute')),
                         ('3', '01', '42'))
        summary = self.initial_summary(page)
        for choice in ('3', '01', ':42', 'America/Los_Angeles'):
            self.assertIn(choice, summary)
        used = await self.use(page)
        self.assertEqual(used.status_code, 303, used.text)
        identifier = used.headers['location'].split('record=', 1)[1]
        app = create_app(self.root, clock=self.clock)
        client = await self.client_for(app)
        home = await client.get('/?record=' + identifier)
        timing = self.form_fields(home, '/schedule-preview')
        self.assertEqual(tuple(timing[key] for key in ('hourly_every', 'hourly_start', 'hourly_minute')),
                         ('3', '01', '42'))
        self.assertIsNone(app.state.record_editors[identifier].head())
        self.assertIsNone(app.state.record_editors[identifier].schedule())
        self.assertFalse(app.state.record_editors[identifier].ollama.status()['delivery_enabled'])
        query = await self.approve_record(client, app, used.headers['location'])
        timing['csrf'] = app.state.editor.csrf
        preview = await client.post('/schedule-preview' + query, data=timing,
                                   headers={'Origin': journey.BASE})
        self.assertEqual(preview.status_code, 200, preview.text)
        self.assertNotIn('<p>Time of day:', preview.text)
        self.assertNotIn('<p>Unit:', preview.text)
        for visible in ('<p>Timing: <strong>Clock-hour pattern</strong>',
                        '<p>Hours between clock reminders: <strong>3</strong>',
                        '<p>First hour of the daily pattern: <strong>01</strong>',
                        '<p>Minute past the hour: <strong>42</strong>',
                        '<strong>Timing you are approving:</strong> Every 3 hours on the local clock: 01:42, 04:42'):
            self.assertIn(visible, preview.text)
        self.assertIsNone(app.state.record_editors[identifier].schedule())
        self.assertFalse(app.state.record_editors[identifier].ollama.status()['delivery_enabled'])
        self.assertEqual(len(wire.requests), 1)
        self.assertEqual(self.fake.sent, [])

    async def test_explicit_clock_choices_cannot_be_changed_by_model(self):
        correct = proposal(cadence='hourly_wall', timezone='America/Los_Angeles',
            hourly_minute='15', hourly_every='2', hourly_start='00',
            interval_value='', interval_unit='')
        wrong_outputs = (
            proposal(cadence='daily', time='00:15', timezone='America/Los_Angeles',
                     interval_value='', interval_unit=''),
            {**correct, 'hourly_every': '3'},
            {**correct, 'hourly_start': '01'},
            {**correct, 'hourly_minute': '30'},
        )
        before = self.events()
        for value in wrong_outputs:
            with self.subTest(cadence=value['cadence'], every=value['hourly_every'],
                              phase=value['hourly_start'], minute=value['hourly_minute']):
                page, wire = await self.prepare_from_entry('Every two hours at :15, check evidence.',
                    value, zone='America/Los_Angeles', hourly_every='2', hourly_start='00', hourly_minute='15')
                self.assertEqual(page.status_code, 409, page.text)
                self.assertNotIn('action="' + journey.USE, page.text)
                self.assertEqual(len(wire.inspections), 1)
                self.assertEqual(len(wire.requests), 1)
                self.assertEqual(self.app.state.setup_assistant.pending, {})
                self.assertEqual(self.events(), before)
                self.assertEqual(self.fake.sent, [])

    async def test_expanded_use_form_still_rejects_duplicate_and_unexpected_fields(self):
        page, wire = await self.prepare_from_entry('Deliver every two hours.',
            proposal(interval_value='2', interval_unit='hours'))
        self.assertEqual(page.status_code, 200, page.text)
        form = self.use_form(page)
        before = self.events()
        # Omit the optional blank pair so this duplicate stays below the field
        # cap and exercises exact single-value validation, not only the cap.
        duplicate = {key: value for key, value in form['fields'].items()
                     if key not in ('hourly_every', 'hourly_start')}
        duplicate['title'] = [form['fields']['title'], form['fields']['title']]
        for fields in (duplicate, {**form['fields'], 'owner_id': 'other-owner'}):
            with self.subTest(duplicate=isinstance(fields['title'], list)):
                rejected = await self.post(form['action'], fields)
                self.assertEqual(rejected.status_code, 409, rejected.text)
                self.assertEqual(self.events(), before)
                self.assertEqual(len(self.editor.catalog.list()), 1)
                self.assertFalse(self.app.state.setup_assistant.pending[
                    form['fields']['proposal_token']]['used'])
                self.assertEqual(len(wire.requests), 1)
                self.assertEqual(self.fake.sent, [])

    def initial_summary(self, page):
        match = re.search(r'<strong>Initial timing suggestion:</strong> ([^<]+)</p>', page.text)
        self.assertIsNotNone(match, page.text)
        self.assertIn('Edits below do not change this initial summary', page.text)
        return unescape(match.group(1))

    async def test_initial_summary_describes_actual_supported_fields_without_arming(self):
        instant = stamp(self.clock.now + timedelta(days=1))
        cases = (
            ('Deliver every two hours.', proposal(interval_value='2', interval_unit='hours'), '',
             'Every 2 hours, measured from when you confirm the timing. This is not aligned to a clock minute.'),
            ('Every day at 00:15, check evidence.', proposal(cadence='daily', time='00:15',
                timezone='America/Los_Angeles', interval_value='', interval_unit=''), 'America/Los_Angeles',
             'Every day at 00:15 in America/Los_Angeles.'),
            ('Every hour at :15, check evidence.', proposal(cadence='hourly_wall', hourly_minute='15',
                timezone='America/Los_Angeles', interval_value='', interval_unit=''), 'America/Los_Angeles',
             'Every hour at :15 in America/Los_Angeles.'),
            ('Once at ' + instant + ', check evidence.', proposal(cadence='once', once_at=instant,
                interval_value='', interval_unit=''), '',
             'One time at ' + instant + ' (including its UTC offset).'),
        )
        before = self.events()
        for description, value, zone, expected in cases:
            with self.subTest(cadence=value['cadence']):
                page, _ = await self.prepare_from_entry(description, value, zone=zone)
                self.assertEqual(page.status_code, 200, page.text)
                self.assertEqual(self.initial_summary(page), expected)
                fields = self.use_form(page)['fields']
                self.assertEqual(fields['cadence'], value['cadence'])
                for key in ('time', 'timezone', 'interval_value', 'interval_unit', 'once_at', 'hourly_minute'):
                    self.assertEqual(fields[key], value[key])
                self.assertEqual(self.events(), before)
                self.assertEqual(self.fake.sent, [])

    async def test_edited_redisplay_keeps_summary_labelled_as_initial_proposal(self):
        page, wire = await self.prepare_from_entry('Deliver every two hours.',
            proposal(interval_value='2', interval_unit='hours'))
        self.assertEqual(page.status_code, 200, page.text)
        original_summary = self.initial_summary(page)
        before = self.events()
        edited = await self.use(page, cadence='daily', time='00:15', timezone='invalid/zone',
                                interval_value='', interval_unit='')
        self.assertEqual(edited.status_code, 409, edited.text)
        self.assertEqual(self.initial_summary(edited), original_summary)
        fields = self.use_form(edited)['fields']
        self.assertEqual((fields['cadence'], fields['time']), ('daily', '00:15'))
        self.assertEqual(self.events(), before)
        self.assertEqual(len(wire.requests), 1)
        self.assertEqual(self.fake.sent, [])


if __name__ == '__main__':
    unittest.main()
