"""Native helper forms and real draft/timing consumers; fake local inference.

Disposable SQLite, synthetic custody and no application network. These checks
do not qualify owner storage, installed UI, model inference or live delivery.
"""
from datetime import datetime, timezone
from html import escape
import unittest

from integrations.chatgpt.memento_events.cadence import next_due
from integrations.chatgpt.memento_events.local_ui import create_app
from integrations.chatgpt.memento_events.setup_ui import saved_hint
import test_setup_assistant as journey
from test_setup_draft import FakeDraftTransport


class SelectForms(journey.FormParser):
    """Read the rendered native options, including human-readable labels."""
    def __init__(self):
        super().__init__()
        self.option = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        super().handle_starttag(tag, list(attrs.items()))
        if self.current is None:
            return
        if tag == 'select' and self.select:
            self.current.setdefault('selects', {})[self.select] = {
                'attrs': attrs, 'options': []}
        elif tag == 'option' and self.select:
            self.option = {'value': attrs.get('value', ''), 'label': '',
                           'selected': 'selected' in attrs}
            self.current['selects'][self.select]['options'].append(self.option)

    def handle_data(self, data):
        super().handle_data(data)
        if self.option is not None:
            self.option['label'] += data

    def handle_endtag(self, tag):
        if tag in ('option', 'select'):
            self.option = None
        super().handle_endtag(tag)


class SetupTimezoneTests(unittest.IsolatedAsyncioTestCase):
    # Delegate helpers, not test classes: unrelated cases are not inherited.
    asyncSetUp = journey.SetupAssistantTests.asyncSetUp
    hidden = journey.SetupAssistantTests.hidden
    post = journey.SetupAssistantTests.post
    prepare_existing = journey.SetupAssistantTests.prepare_existing
    connection_review = journey.SetupAssistantTests.connection_review
    connection_fields = journey.SetupAssistantTests.connection_fields
    enable = journey.SetupAssistantTests.enable
    events = journey.SetupAssistantTests.events
    existing_hourly = journey.SetupAssistantTests.existing_hourly
    install_real_builder = journey.SetupAssistantTests.install_real_builder
    use_form = journey.SetupAssistantTests.use_form
    use = journey.SetupAssistantTests.use
    client_for = journey.SetupAssistantTests.client_for
    form_fields = journey.SetupAssistantTests.form_fields

    def native_form(self, page, action):
        parser = SelectForms()
        parser.feed(page.text)
        forms = [form for form in parser.forms
                 if form['action'].split('?', 1)[0] == action]
        self.assertEqual(len(forms), 1, page.text)
        form = forms[0]
        self.assertIn('timezone', form.get('selects', {}), page.text)
        self.assertEqual(form['selects']['timezone']['attrs']['id'], 'setup-timezone')
        values = [option['value'] for option in form['selects']['timezone']['options']]
        self.assertEqual(len(values), len(set(values)), 'Timezone values must be unique')
        return form

    def chosen_zone(self, form):
        options = form['selects']['timezone']['options']
        chosen = [option for option in options if option['selected']]
        self.assertEqual(len(chosen), 1, options)
        self.assertEqual(form['fields']['timezone'], chosen[0]['value'])
        return chosen[0]

    def original_state(self):
        return (self.editor.latest(), self.editor.head(), self.editor.schedule(),
                self.editor.ollama._config())

    async def prepare_zone(self, zone, *, description='Every day at 09:00, check evidence.'):
        entry = await self.client.get(journey.START)
        form = self.native_form(entry, journey.PREPARE)
        self.assertIn(zone, [option['value'] for option
                           in form['selects']['timezone']['options']])
        wire = FakeDraftTransport(journey.proposal(cadence='daily', time='09:00',
            timezone=zone, interval_value='', interval_unit=''))
        with self.install_real_builder(wire):
            page = await self.post(form['action'], {**form['fields'],
                'description': description, 'model': 'mistral:latest', 'timezone': zone})
        self.assertEqual(page.status_code, 200, page.text)
        return page, wire

    async def test_entry_has_explicit_blank_and_distinct_daylight_and_fixed_choices(self):
        await self.existing_hourly('Keep the original approved hourly reminder.')
        before = self.events(), self.original_state()
        page = await self.client.get(journey.START)
        form = self.native_form(page, journey.PREPARE)
        self.assertEqual(self.chosen_zone(form)['value'], '')
        self.assertIn('Choose a time zone', self.chosen_zone(form)['label'])
        labels = {option['value']: option['label']
                  for option in form['selects']['timezone']['options']}
        self.assertIn('Los Angeles', labels['America/Los_Angeles'])
        self.assertIn('fixed', labels['Etc/GMT+8'].lower())
        self.assertIn('PST', labels['Etc/GMT+8'])
        self.assertIn('daylight', page.text.lower())
        self.assertIn('08:00', page.text)
        await self.client.get('/')  # Native Cancel is navigation, no write.
        self.assertEqual((self.events(), self.original_state()), before)
        self.assertEqual(self.builder_calls, [])
        self.assertEqual(self.fake.sent, [])

    async def test_rendered_choices_reach_review_and_durable_unapproved_hints(self):
        await self.existing_hourly('Preserve my enabled hourly note and history.')
        before, original = self.events(), self.original_state()
        for zone in ('America/Los_Angeles', 'Etc/GMT+8', 'Africa/Ouagadougou'):
            with self.subTest(zone=zone):
                page, wire = await self.prepare_zone(zone)
                review = self.native_form(page, journey.USE)
                self.assertEqual(self.chosen_zone(review)['value'], zone)
                self.assertEqual(self.original_state(), original)
                used = await self.use(page)
                self.assertEqual(used.status_code, 303, used.text)
                identifier = used.headers['location'].split('record=', 1)[1]
                new = self.app.state.record_editors[identifier]
                self.assertIsNone(new.head())
                self.assertIsNone(new.schedule())
                self.assertFalse(new.ollama.status()['delivery_enabled'])
                self.assertEqual(saved_hint(new)['timing']['timezone'], zone)
                self.assertEqual(saved_hint(new)['timing']['time'], '09:00')
                app = create_app(self.root, clock=self.clock)
                client = await self.client_for(app)
                home = await client.get('/?record=' + identifier)
                native_timing = self.form_fields(home, '/schedule-preview')
                self.assertEqual(native_timing['timezone'], zone)
                self.assertIsNone(app.state.record_editors[identifier].head())
                self.assertEqual(len(wire.requests), 1)
        self.assertEqual(self.original_state(), original)
        self.assertEqual(self.events()[:len(before)], before)
        self.assertTrue(self.editor.ollama.status()['delivery_enabled'])
        self.assertEqual(self.fake.sent, [])

    async def test_saved_daylight_and_fixed_hints_have_distinct_summer_due_times(self):
        hints = {}
        for zone in ('America/Los_Angeles', 'Etc/GMT+8'):
            page, _ = await self.prepare_zone(zone)
            used = await self.use(page)
            self.assertEqual(used.status_code, 303, used.text)
            new = self.app.state.record_editors[used.headers['location'].split('record=', 1)[1]]
            hints[zone] = {**saved_hint(new)['timing'], 'effective_at': '2026-01-01T00:00:00Z'}
        for month, hours in ((1, (17, 17)), (7, (16, 17))):
            after = datetime(2026, month, 15, tzinfo=timezone.utc)
            for (zone, config), hour in zip(hints.items(), hours):
                with self.subTest(month=month, zone=zone):
                    self.assertEqual(next_due(config, after),
                        datetime(2026, month, 15, hour, tzinfo=timezone.utc))
        self.assertEqual(self.fake.sent, [])

    async def test_invalid_legacy_zone_is_visible_escaped_and_never_inferred(self):
        await self.existing_hourly('Keep the original exact schedule.')
        baseline = self.events(), self.original_state()
        request = 'Use my guidance every two hours on the quarter hour PST.'
        invalid_zones = ('PST', 'Pacific standard time', 'PST <script>data & only</script>',
                         'x' * 1000, '🎵' * 33 + '<data>')
        self.assertLess(len(invalid_zones[-1]), 128)
        self.assertGreater(len(invalid_zones[-1].encode('utf-8')), 128)
        for invalid in invalid_zones:
            with self.subTest(invalid=invalid):
                entry = await self.client.get(journey.START)
                form = self.native_form(entry, journey.PREPARE)
                wire = FakeDraftTransport(journey.proposal())
                with self.install_real_builder(wire):
                    page = await self.post(form['action'], {**form['fields'],
                        'description': request, 'model': 'mistral:latest', 'timezone': invalid})
                self.assertIn(page.status_code, (200, 409), page.text)
                redisplayed = self.native_form(page, journey.PREPARE)
                self.assertEqual(self.chosen_zone(redisplayed)['value'], '')
                self.assertIn(escape(invalid), page.text)
                self.assertNotIn('<script>data & only</script>', page.text)
                self.assertEqual(redisplayed['fields']['description'], request)
                self.assertNotIn('action="' + journey.USE, page.text)
                self.assertEqual(wire.inspections, [])
                self.assertEqual(wire.requests, [])
                self.assertEqual(self.app.state.setup_assistant.pending, {})
                self.assertEqual((self.events(), self.original_state()), baseline)

    async def test_conflicting_inline_zone_and_native_choice_refuse_before_inference(self):
        before = self.events()
        entry = await self.client.get(journey.START)
        form = self.native_form(entry, journey.PREPARE)
        wire = FakeDraftTransport(journey.proposal())
        with self.install_real_builder(wire):
            page = await self.post(form['action'], {**form['fields'],
                'description': 'Every day at 09:00. Time zone: UTC.',
                'model': 'mistral:latest', 'timezone': 'America/Los_Angeles'})
        self.assertEqual(page.status_code, 200, page.text)
        self.assertEqual(self.chosen_zone(self.native_form(page, journey.PREPARE))['value'],
                         'America/Los_Angeles')
        self.assertNotIn('action="' + journey.USE, page.text)
        self.assertEqual(wire.inspections, [])
        self.assertEqual(wire.requests, [])
        self.assertEqual(self.events(), before)
        self.assertEqual(self.app.state.setup_assistant.pending, {})

    async def test_invalid_edited_review_zone_returns_blank_without_saving(self):
        page, wire = await self.prepare_zone('America/Los_Angeles')
        form = self.native_form(page, journey.USE)
        before = self.events()
        invalid_zones = ('PST <script>invalid owner edit</script>',
                         'x' * 1000, '🎵' * 33 + '<data>')
        for invalid in invalid_zones:
            with self.subTest(invalid=invalid):
                result = await self.post(form['action'], {**form['fields'], 'timezone': invalid})
                self.assertEqual(result.status_code, 409, result.text)
                review = self.native_form(result, journey.USE)
                self.assertEqual(self.chosen_zone(review)['value'], '')
                self.assertIn(escape(invalid), result.text)
                self.assertNotIn('<script>invalid owner edit</script>', result.text)
                self.assertNotIn('<data>', result.text)
                self.assertEqual(self.events(), before)
                self.assertEqual(len(self.editor.catalog.list()), 1)
                self.assertFalse(self.app.state.setup_assistant.pending[
                    form['fields']['proposal_token']]['used'])
                self.assertEqual(len(wire.requests), 1)
                self.assertEqual(self.fake.sent, [])


if __name__ == '__main__':
    unittest.main()
