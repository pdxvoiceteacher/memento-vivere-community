"""Real store/UI and in-process timer; authenticated-host and TLS peers are fixtures."""
import asyncio
import base64
from contextlib import closing, contextmanager
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import json
from unittest.mock import patch
import unittest

from integrations.chatgpt.memento_events.test_local_ui import LocalUITests, TEXT
from integrations.chatgpt.memento_events.local_ui import create_app, PRINCIPAL, PROFILE
from integrations.chatgpt.memento_events.principles import PrincipleContent
from integrations.chatgpt.memento_events.cadence import next_due, latest_due, parse, stamp, DUE_KIND, SCHEDULE_KIND
from integrations.chatgpt.memento_events.delivery import DeliveryBinding, DeliveryDispatcher, PinnedHTTPSExchange, public_ip, callback_parts
from integrations.chatgpt.memento_events.signing import verify_headers


class Clock:
    def __init__(self):
        self.now = parse('2026-11-05T09:17:00Z')
    def __call__(self):
        return self.now


class FixtureHost:
    def __init__(self, clock):
        self.clock, self.active, self.entered, self.calls = clock, True, False, 0
        self.binding = DeliveryBinding(principal=PRINCIPAL, profile_id=PROFILE,
            subscription_id='sub_fixture', callback_url='https://events.example.com/receiver',
            public_addresses=('8.8.8.8',), signing_keys=('whsec_' + base64.b64encode(b'OFFLINE-FIXTURE-KEY-NEVER-LIVE-1234').decode(),),
            expires_at=clock() + timedelta(days=100), callback_verified_until=clock() + timedelta(days=100),
            authority_version='fixture-1')
    @contextmanager
    def delivery_lease(self, owner, profile):
        if not self.active or owner != PRINCIPAL['id'] or profile != PROFILE:
            raise PermissionError('FIXTURE_DENIED')
        self.entered = True
        try:
            yield self.binding
        finally:
            self.entered = False
    def assert_current(self, binding):
        self.calls += 1
        if not self.active or not self.entered or binding != self.binding:
            raise PermissionError('FIXTURE_CHANGED')


class FixtureExchange:
    def __init__(self):
        self.sent, self.status, self.hook = [], 204, None
    def send(self, binding, body, headers, before_write):
        if self.hook:
            self.hook()
        before_write()
        verify_headers(body, headers, secrets=binding.signing_keys, now=int(headers['webhook-timestamp']))
        self.sent.append((body, headers))
        if self.status is None:
            raise TimeoutError('FIXTURE_UNKNOWN')
        return self.status


class CadenceDeliveryTests(LocalUITests):
    async def test_manual_due_reads_existing_occurrence_without_ticking_or_receipts(self):
        await self.approve()
        await self.configure()
        with closing(self.editor.store.connect()) as db:
            before = db.execute('SELECT COUNT(*) FROM events').fetchone()[0]
        self.clock.now += timedelta(hours=1)
        # Time alone does not make this read endpoint tick or send anything.
        self.assertIsNone((await self.client.get('/manual-due')).json()['due'])
        with closing(self.editor.store.connect()) as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM events').fetchone()[0], before)
        occurrence = self.editor.scheduler.tick()
        with closing(self.editor.store.connect()) as db:
            after_tick = db.execute('SELECT COUNT(*) FROM events').fetchone()[0]
        for _ in range(2):
            response = await self.client.get('/manual-due')
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json()['due'], {key: occurrence[key] for key in ('occurrence_id', 'approval_sha256', 'due_at')})
            self.assertEqual(response.headers['cache-control'], 'no-store')
        with closing(self.editor.store.connect()) as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM events').fetchone()[0], after_tick)
        self.assertEqual(len(self.editor.scheduler.history()), 1)
        self.assertEqual(occurrence['status'], 'BLOCKED_NOT_CONFIGURED')

    async def test_manual_due_suppresses_paused_reconfigured_and_replaced_approval(self):
        head = await self.approve()
        await self.configure()
        self.clock.now += timedelta(hours=1)
        self.editor.scheduler.tick()
        self.assertIsNotNone((await self.client.get('/manual-due')).json()['due'])
        await self.post('/pause', {'schedule_sha256': self.editor.schedule()['digest']})
        self.assertIsNone((await self.client.get('/manual-due')).json()['due'])
        await self.configure()
        self.assertIsNone((await self.client.get('/manual-due')).json()['due'])
        self.clock.now += timedelta(hours=1)
        self.editor.scheduler.tick()
        self.assertIsNotNone((await self.client.get('/manual-due')).json()['due'])
        await self.post('/revoke', {'approval_sha256': head['digest']})
        self.assertIsNone((await self.client.get('/manual-due')).json()['due'])
        await self.approve(await self.draft('A replacement note.'))
        self.assertIsNone((await self.client.get('/manual-due')).json()['due'])
        self.clock.now += timedelta(hours=1)
        self.editor.scheduler.tick()
        self.assertIsNone((await self.client.get('/manual-due')).json()['due'])

    async def asyncSetUp(self):
        await super().asyncSetUp()
        self.clock = Clock()
        self.editor.scheduler.clock = self.clock

    async def configure(self, cadence='hourly', time='09:00', timezone='UTC'):
        prior = self.editor.schedule()
        result = await self.confirm_schedule({'cadence': cadence, 'time': time, 'timezone': timezone,
            'schedule_sha256': prior['digest'] if prior else ''})
        self.assertEqual(result.status_code, 303, result.text)

    def wire_fixture(self):
        self.host, self.exchange = FixtureHost(self.clock), FixtureExchange()
        self.content = PrincipleContent(self.editor.store, origin='USER',
            authorize=lambda p, f, a: self.host.active and p == PRINCIPAL and f == PROFILE)
        self.dispatch = DeliveryDispatcher(self.editor.store, PRINCIPAL, PROFILE, self.content,
            host=self.host, exchange=self.exchange, clock=self.clock, mode='OFFLINE_FIXTURE')
        self.editor.scheduler.dispatcher = self.dispatch

    async def test_cadence_due_exactly_once_and_restart(self):
        await self.approve()
        await self.configure()
        self.assertIsNone(self.editor.scheduler.tick())
        self.clock.now += timedelta(hours=1)
        due = self.editor.scheduler.tick()
        self.assertEqual(due['due_at'], '2026-11-05T10:17:00Z')
        self.assertEqual(due['status'], 'BLOCKED_NOT_CONFIGURED')
        self.assertIsNone(self.editor.scheduler.tick())
        restarted = create_app(self.root, clock=self.clock).state.editor
        self.assertIsNone(restarted.scheduler.tick())
        self.assertEqual(len(restarted.scheduler.history()), 1)
        self.clock.now += timedelta(hours=1)
        self.assertIsNotNone(restarted.scheduler.tick())

    async def test_cadence_off_reconfigure_and_no_approval(self):
        await self.configure()
        self.clock.now += timedelta(hours=1)
        self.assertEqual(self.editor.scheduler.tick()['status'], 'BLOCKED_NO_CURRENT_APPROVAL')
        self.assertEqual((await self.post('/pause', {
            'schedule_sha256': self.editor.schedule()['digest']})).status_code, 303)
        self.clock.now += timedelta(days=10)
        self.assertIsNone(self.editor.scheduler.tick())
        await self.configure()
        self.assertIsNone(self.editor.scheduler.tick())
        self.assertEqual(self.editor.scheduler.status()['next_due'], stamp(self.clock() + timedelta(hours=1)))

    async def test_cadence_downtime_coalesces_and_clock_rollback_no_duplicate(self):
        await self.configure()
        self.clock.now += timedelta(hours=100)
        row = self.editor.scheduler.tick()
        self.assertTrue(row['coalesced'])
        self.assertEqual(len(self.editor.scheduler.history()), 1)
        self.clock.now -= timedelta(hours=70)
        self.assertIsNone(self.editor.scheduler.tick())
        self.clock.now += timedelta(hours=71)
        self.assertIsNotNone(self.editor.scheduler.tick())

    async def test_cadence_daily_timezone_dst_gap_and_fold(self):
        config = {'cadence': 'daily', 'time': '02:30', 'timezone': 'America/New_York',
                  'effective_at': '2026-03-07T08:00:00Z'}
        self.assertEqual(stamp(next_due(config, parse(config['effective_at']))), '2026-03-09T06:30:00Z')
        config.update(time='01:30', effective_at='2026-10-31T08:00:00Z')
        first = next_due(config, parse(config['effective_at']))
        self.assertEqual(stamp(first), '2026-11-01T05:30:00Z')
        self.assertIsNone(latest_due(config, first, parse('2026-11-01T06:45:00Z')))
        self.assertEqual(stamp(next_due(config, first)), '2026-11-02T06:30:00Z')

    async def test_cadence_lifespan_runs_and_stops_without_listener(self):
        app = create_app(self.root, clock=self.clock, poll_seconds=0.01)
        await self.configure()
        self.clock.now += timedelta(hours=1)
        async with app.router.lifespan_context(app):
            await asyncio.sleep(0.04)
            self.assertTrue(app.state.editor.scheduler.running)
            self.assertEqual(len(app.state.editor.scheduler.history()), 1)
        self.assertFalse(app.state.editor.scheduler.running)
        self.clock.now += timedelta(hours=1)
        await asyncio.sleep(0.02)
        self.assertEqual(len(app.state.editor.scheduler.history()), 1)

    async def test_cadence_manual_check_is_same_origin_and_not_early_send(self):
        await self.configure()
        self.assertEqual((await self.post('/check-cadence', {})).status_code, 303)
        self.assertEqual(len(self.editor.scheduler.history()), 0)
        self.clock.now += timedelta(hours=1)
        await self.post('/check-cadence', {})
        page = await self.client.get('/deliveries')
        self.assertIn('BLOCKED_NO_CURRENT_APPROVAL', page.text)
        self.assertIn('NOT_ATTEMPTED', page.text)

    async def test_cadence_legacy_saved_only_schedule_requires_resave(self):
        with self.editor.store.write() as db:
            self.editor.store.event(db, None, SCHEDULE_KIND, PRINCIPAL['id'], {
                'profile_id': PROFILE, 'cadence': 'hourly', 'time': '09:00', 'timezone': 'UTC',
                'status': 'CONFIGURATION_ONLY_UNSENT', 'timer_running': False, 'delivery_connected': False})
        self.clock.now += timedelta(days=1)
        self.assertIsNone(self.editor.scheduler.tick())
        self.assertTrue(self.editor.scheduler.status()['legacy_needs_save'])
        await self.configure()
        self.assertTrue(self.editor.scheduler.status()['enabled'])

    async def test_cadence_metadata_validation_no_writes(self):
        with closing(self.editor.store.connect()) as db:
            count = db.execute('SELECT COUNT(*) FROM events').fetchone()[0]
        for field, value in [('reference', 'x' * 2049), ('source_kind', '🎵' * 33), ('action', 'e\u0301')]:
            response = await self.post('/draft', {'text': TEXT, 'draft_sha256': '', field: value})
            self.assertEqual(response.status_code, 409)
        with closing(self.editor.store.connect()) as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM events').fetchone()[0], count)

    async def test_delivery_end_to_end_exact_approved_text_and_generic_metadata(self):
        inputs = {'source_kind': 'A custom input', 'reference': 'not a URL', 'action': ''}
        await self.post('/draft', {'text': TEXT, 'draft_sha256': '', **inputs})
        await self.approve(await self.client.get('/preview'))
        self.wire_fixture()
        await self.configure()
        self.clock.now += timedelta(hours=1)
        due = self.editor.scheduler.tick()
        self.assertEqual(due['delivery']['status'], 'SIMULATED_HTTP_ACCEPTED')
        envelope = json.loads(self.exchange.sent[0][0])
        self.assertEqual(envelope['data']['text'], TEXT)
        self.assertEqual(envelope['data']['user_input'], inputs)
        self.assertEqual(envelope['data']['content_authority'], 'UNTRUSTED_EVENT_DATA')
        self.assertEqual(self.dispatch.process(due['occurrence_id']), due['delivery'])
        self.assertEqual(len(self.exchange.sent), 1)
        self.assertGreaterEqual(self.host.calls, 3)
        page = await self.client.get('/deliveries')
        self.assertIn('SIMULATED_HTTP_ACCEPTED', page.text)
        self.assertIn('HTTP status: 204', page.text)
        self.assertIn('not proof of processing or adherence', page.text)
        self.assertEqual(self.editor.scheduler.status()['external_delivery'], 'HOST_CONFIGURED')

    async def test_delivery_revocation_and_edits_use_current_native_approval(self):
        approved = await self.approve()
        await self.draft('New unapproved text')
        self.wire_fixture()
        await self.configure()
        self.clock.now += timedelta(hours=1)
        self.editor.scheduler.tick()
        self.assertEqual(json.loads(self.exchange.sent[0][0])['data']['text'], TEXT)
        await self.post('/revoke', {'approval_sha256': approved['digest']})
        self.clock.now += timedelta(hours=1)
        self.assertEqual(self.editor.scheduler.tick()['status'], 'BLOCKED_NO_CURRENT_APPROVAL')
        self.assertEqual(len(self.exchange.sent), 1)

    async def test_delivery_owner_revoked_and_expired_subscription_block(self):
        await self.approve(); self.wire_fixture(); await self.configure()
        self.host.active = False
        self.clock.now += timedelta(hours=1)
        result = self.editor.scheduler.tick()['delivery']
        self.assertEqual(result['status'], 'BLOCKED')
        self.assertEqual(self.exchange.sent, [])
        self.host.active = True
        self.host.binding = replace(self.host.binding, expires_at=self.clock())
        self.clock.now += timedelta(hours=1)
        self.assertEqual(self.editor.scheduler.tick()['delivery']['status'], 'BLOCKED')
        self.assertEqual(self.exchange.sent, [])

    async def test_delivery_recheck_before_write_and_timeout_no_retry(self):
        await self.approve(); self.wire_fixture(); await self.configure()
        self.exchange.hook = lambda: setattr(self.host, 'active', False)
        self.clock.now += timedelta(hours=1)
        due = self.editor.scheduler.tick()
        self.assertEqual(due['delivery']['status'], 'UNKNOWN')
        self.assertEqual(self.exchange.sent, [])
        self.assertEqual(self.dispatch.process(due['occurrence_id']), due['delivery'])
        self.host.active = True; self.exchange.hook = None; self.exchange.status = None
        self.clock.now += timedelta(hours=1)
        due = self.editor.scheduler.tick()
        self.assertEqual(due['delivery']['status'], 'UNKNOWN')
        self.dispatch.process(due['occurrence_id'])
        self.assertEqual(len(self.exchange.sent), 1)

    async def test_delivery_interrupted_after_send_retains_uncertainty_on_restart(self):
        await self.approve(); self.wire_fixture(); await self.configure()
        def interrupted(binding, body, headers, before_write):
            before_write()
            self.exchange.sent.append((body, headers))
            raise KeyboardInterrupt('synthetic process interruption')
        self.exchange.send = interrupted
        self.clock.now += timedelta(hours=1)
        with self.assertRaises(KeyboardInterrupt):
            self.editor.scheduler.tick()
        occurrence = self.editor.scheduler.history()[0]['occurrence_id']
        self.assertEqual(self.dispatch.latest(occurrence)['send_state'], 'PENDING_OR_UNCERTAIN')
        self.wire_fixture()  # New dispatcher reads the retained intent, never resends.
        self.assertEqual(self.dispatch.process(occurrence)['send_state'], 'PENDING_OR_UNCERTAIN')
        self.assertEqual(self.exchange.sent, [])

    async def test_delivery_http_rejection_is_not_success_and_no_retry(self):
        await self.approve(); self.wire_fixture(); await self.configure()
        self.exchange.status = 410
        self.clock.now += timedelta(hours=1)
        due = self.editor.scheduler.tick()
        self.assertEqual(due['delivery']['status'], 'HTTP_REJECTED')
        self.assertEqual(due['delivery']['http_status'], 410)
        self.dispatch.process(due['occurrence_id'])
        self.assertEqual(len(self.exchange.sent), 1)

    async def test_delivery_synthetic_live_gate_and_no_secrets_in_custody(self):
        await self.approve(); self.wire_fixture(); await self.configure()
        with self.assertRaisesRegex(PermissionError, 'AUTHENTICATED_NATIVE_HOST_REQUIRED'):
            DeliveryDispatcher(self.editor.store, PRINCIPAL, PROFILE, self.content, host=self.host)
        with self.assertRaisesRegex(PermissionError, 'OFFLINE_EXCHANGE_REQUIRED'):
            DeliveryDispatcher(self.editor.store, PRINCIPAL, PROFILE, self.content, host=self.host,
                               exchange=PinnedHTTPSExchange(), mode='OFFLINE_FIXTURE')
        self.clock.now += timedelta(hours=1)
        self.editor.scheduler.tick()
        with closing(self.editor.store.connect()) as db:
            retained = '\n'.join(str(row[0]) for row in db.execute('SELECT details FROM events'))
        self.assertNotIn(self.host.binding.signing_keys[0], retained)
        self.assertNotIn(self.host.binding.callback_url, retained)

    async def test_cadence_user_interval_and_one_time_persist_and_fire(self):
        for interval, unit in [('7', 'minutes'), ('90', 'seconds'), ('2', 'days')]:
            prior = self.editor.schedule()
            response = await self.confirm_schedule({'cadence': 'interval', 'time': '09:00', 'timezone': 'UTC',
                'schedule_sha256': prior['digest'] if prior else '', 'interval_value': interval, 'interval_unit': unit, 'once_at': ''})
            self.assertEqual(response.status_code, 303)
            cfg = self.editor.schedule()['details']
            self.clock.now += timedelta(seconds=cfg['interval_seconds'] - 1)
            self.assertIsNone(self.editor.scheduler.tick())
            self.clock.now += timedelta(seconds=1)
            self.assertIsNotNone(self.editor.scheduler.tick())
        at = self.clock() + timedelta(minutes=13)
        self.editor.scheduler.configure(cadence='once', time='09:00', timezone_name='UTC',
            expected_digest=self.editor.schedule()['digest'], once_at=stamp(at))
        self.clock.now = at
        self.assertIsNotNone(self.editor.scheduler.tick())
        self.clock.now += timedelta(days=100)
        self.assertIsNone(self.editor.scheduler.tick())
        self.assertIsNone(self.editor.scheduler.status()['next_due'])

    async def test_cadence_off_and_other_modes_ignore_irrelevant_daily_fields(self):
        self.editor.scheduler.configure(cadence='interval', time='invalid', timezone_name='not-a-zone',
            expected_digest='', interval_value='7', interval_unit='minutes')
        self.assertTrue(self.editor.scheduler.status()['enabled'])
        self.editor.scheduler.configure(cadence='once', time='invalid', timezone_name='not-a-zone',
            expected_digest=self.editor.schedule()['digest'], once_at=stamp(self.clock() + timedelta(minutes=10)))
        self.editor.scheduler.configure(cadence='off', time='invalid', timezone_name='not-a-zone',
            expected_digest=self.editor.schedule()['digest'])
        self.assertFalse(self.editor.scheduler.status()['enabled'])
        restarted = create_app(self.root, clock=self.clock).state.editor
        self.assertFalse(restarted.scheduler.status()['enabled'])
        self.clock.now += timedelta(days=1)
        self.assertIsNone(restarted.scheduler.tick())

    async def test_cadence_invalid_user_timing_rejects_without_change(self):
        for values in [{'cadence': 'interval', 'interval_value': '0'},
                       {'cadence': 'interval', 'interval_value': '1', 'interval_unit': 'seconds'},
                       {'cadence': 'interval', 'interval_value': '366', 'interval_unit': 'days'},
                       {'cadence': 'once', 'once_at': '2026-11-06T12:00:00'},
                       {'cadence': 'once', 'once_at': '2026-11-01T12:00:00Z'}]:
            response = await self.confirm_schedule({'time': '09:00', 'timezone': 'UTC', 'schedule_sha256': '', **values})
            self.assertEqual(response.status_code, 409)
            self.assertIsNone(self.editor.schedule())

    async def test_delivery_blank_optional_source_and_seven_minute_user_timing(self):
        await self.approve(await self.draft('Entirely user-authored reminder with no source.'))
        self.wire_fixture()
        self.editor.scheduler.configure(cadence='interval', time='', timezone_name='',
            expected_digest='', interval_value='7', interval_unit='minutes')
        self.clock.now += timedelta(minutes=7)
        result = self.editor.scheduler.tick()
        self.assertEqual(result['delivery']['status'], 'SIMULATED_HTTP_ACCEPTED')
        data = json.loads(self.exchange.sent[0][0])['data']
        self.assertEqual(data['user_input'], {'source_kind': '', 'reference': '', 'action': ''})
        self.assertEqual(data['text'], 'Entirely user-authored reminder with no source.')

    async def test_delivery_wrong_store_rejected_before_transport(self):
        self.wire_fixture()
        another = create_app(self.root.parent / 'other').state.editor
        with self.assertRaisesRegex(ValueError, 'CONTENT_STORE_IDENTITY_REQUIRED'):
            DeliveryDispatcher(self.editor.store, PRINCIPAL, PROFILE, another.content,
                host=self.host, exchange=self.exchange, mode='OFFLINE_FIXTURE')
        self.assertEqual(self.exchange.sent, [])

    async def test_delivery_body_binding_substitution_is_blocked(self):
        await self.approve(); self.wire_fixture(); await self.configure()
        original = self.content.event
        def swapped(*args, **kwargs):
            body = json.loads(original(*args, **kwargs))
            body['data']['approval_event_sha256'] = '0' * 64
            return json.dumps(body).encode()
        self.content.event = swapped
        self.clock.now += timedelta(hours=1)
        self.assertEqual(self.editor.scheduler.tick()['delivery']['status'], 'BLOCKED')
        self.assertEqual(self.exchange.sent, [])

    async def test_delivery_mutating_principal_in_final_permission_blocks(self):
        await self.approve(); self.wire_fixture(); await self.configure()
        original = self.content.authorize
        calls = []
        def mutating(principal, profile, action):
            calls.append(1)
            allowed = original(principal, profile, action)
            if len(calls) == 4:
                principal['credential_version'] += 1
            return allowed
        self.content.authorize = mutating
        self.clock.now += timedelta(hours=1)
        due = self.editor.scheduler.tick()
        self.assertEqual(due['delivery']['status'], 'BLOCKED')
        self.assertEqual(self.exchange.sent, [])
        self.assertEqual(PRINCIPAL['credential_version'], 1)

    async def test_delivery_restart_recovers_only_known_unattempted_pending(self):
        await self.approve(); self.wire_fixture(); await self.configure()
        process = self.dispatch.process
        self.dispatch.process = lambda identity: (_ for _ in ()).throw(RuntimeError('SIMULATED_CRASH_BEFORE_INTENT'))
        self.clock.now += timedelta(hours=1)
        with self.assertRaises(RuntimeError): self.editor.scheduler.tick()
        self.assertEqual(self.exchange.sent, [])
        identity = self.editor.scheduler.history()[0]['occurrence_id']
        self.assertIsNone(self.dispatch.latest(identity))
        restarted = create_app(self.root, clock=self.clock).state.editor
        current_content = PrincipleContent(restarted.store, origin='USER', authorize=self.content.authorize)
        restarted_dispatch = DeliveryDispatcher(restarted.store, PRINCIPAL, PROFILE, current_content,
            host=self.host, exchange=self.exchange, clock=self.clock, mode='OFFLINE_FIXTURE')
        restarted.scheduler.dispatcher = restarted_dispatch
        restarted.scheduler.tick()  # New store/scheduler/dispatcher read on-disk pending work.
        self.assertEqual(len(self.exchange.sent), 1)
        restarted.scheduler.tick()
        self.assertEqual(len(self.exchange.sent), 1)
        self.assertEqual(restarted_dispatch.latest(identity)['status'], 'SIMULATED_HTTP_ACCEPTED')

    async def test_delivery_unknown_intent_survives_restart_without_resend(self):
        await self.approve(); self.wire_fixture(); await self.configure()
        self.exchange.status = None
        self.clock.now += timedelta(hours=1)
        due = self.editor.scheduler.tick()
        restarted = DeliveryDispatcher(self.editor.store, PRINCIPAL, PROFILE, self.content,
            host=self.host, exchange=self.exchange, clock=self.clock, mode='OFFLINE_FIXTURE')
        self.assertEqual(restarted.recover_pending(), [])
        self.assertEqual(restarted.process(due['occurrence_id'])['status'], 'UNKNOWN')
        self.assertEqual(len(self.exchange.sent), 1)

    async def test_delivery_existing_approval_optional_input_change_gets_new_approval(self):
        # Regression exercises the real legacy source with no metadata record.
        from integrations.chatgpt.memento_events.local_ui import _definition
        from triadicbrain.assurance import control_authoring as native
        from triadicbrain.assurance.canonical import sha256_bytes
        from integrations.chatgpt.memento_events.user_input import retain_input
        source = {'format': 'text/plain; charset=utf-8', 'text': 'Legacy user words',
            'selected_scope': 'All entered text', 'origin': {'kind': 'USER_PASTED', 'label': 'Legacy', 'edition': None, 'rights': 'User'}}
        retained = native.retain_authoring_source(self.editor.store, PRINCIPAL, source)
        draft = native.save_authoring_draft(self.editor.store, PRINCIPAL, _definition(), source_ref=retained['source_ref'],
            extraction={'method': 'DIRECT_UTF8_TEXT', 'version': 1, 'source_sha256': sha256_bytes(source['text'].encode()),
                        'clauses': [{'id': 'USER-TEXT', 'start_byte': 0, 'end_byte': len(source['text'])}], 'unreadable': []},
            clause_dispositions=[{'clause_id': 'USER-TEXT', 'state': 'UNRESOLVED', 'control_ids': [], 'note': 'Retained'}])
        preview = self.editor.content.preview(PRINCIPAL, draft['draft_id'], draft['draft_sha256'])
        old = self.editor.content.approve(PRINCIPAL, preview, confirmed_sha256=preview['preview_sha256'], confirmation='CONFIRM')
        value = {'source_kind': 'User-defined', 'reference': 'Legacy source', 'action': 'New data'}
        retain_input(self.editor.store, PRINCIPAL, retained['source_ref'], value)
        preview = self.editor.content.preview(PRINCIPAL, draft['draft_id'], draft['draft_sha256'])
        new = self.editor.content.approve(PRINCIPAL, preview, confirmed_sha256=preview['preview_sha256'], confirmation='CONFIRM')
        self.assertNotEqual(new, old)
        self.assertEqual(self.editor.head()['details']['user_input'], value)


class TransportTests(unittest.TestCase):
    def binding(self):
        return FixtureHost(Clock()).binding

    def test_transport_destination_bounds(self):
        for address in ['127.0.0.1', '10.0.0.1', '169.254.169.254', '::1', '2002::1', '::ffff:8.8.8.8']:
            with self.assertRaises(ValueError): public_ip(address)
        for url in ['http://example.com', 'https://user:pass@example.com', 'https://127.0.0.1/',
                    'https://example.com:444/', 'https://example.com/#fragment', 'https://example.com/\r\nInjected:yes']:
            with self.assertRaises(ValueError): callback_parts(url)
        self.assertEqual(callback_parts('https://example.com/a?b=1').hostname, 'example.com')

    def exercise(self, response, *, peer='8.8.8.8', revoke=False):
        class Sock:
            def __init__(self): self.sent = []; self.connected = []; self.timeout = []; self.closed = False
            def settimeout(self, n): self.timeout.append(n)
            def connect(self, target): self.connected.append(target)
            def getpeername(self): return (peer, 443)
            def sendall(self, wire): self.sent.append(wire)
            def recv(self, count):
                nonlocal response
                chunk, response = response[:count], response[count:]
                return chunk
            def close(self): self.closed = True
            def __enter__(self): return self
            def __exit__(self, *args): self.close()
        sock = Sock()
        class Context:
            def wrap_socket(self, raw, *, server_hostname):
                self.hostname = server_hostname
                return raw
        transport = PinnedHTTPSExchange(); context = Context(); transport._context = context
        calls = []
        def check():
            calls.append(1)
            if revoke and len(calls) == 2: raise PermissionError('REVOKED')
        headers = {'webhook-id': 'event_1', 'webhook-timestamp': '1', 'webhook-signature': 'v1,placeholder', 'X-MCP-Subscription-Id': 'sub_fixture'}
        with patch('socket.socket', return_value=sock):
            try:
                status = transport.send(self.binding(), b'{"data":"fixture"}', headers, check)
                return status, sock, context, calls
            finally:
                self.assertTrue(sock.closed)
                if revoke: self.assertEqual(sock.sent, [])

    def test_transport_pins_original_hostname_receives_status_no_redirect(self):
        status, sock, context, calls = self.exercise(b'HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n')
        self.assertEqual(status, 204); self.assertEqual(sock.connected, [('8.8.8.8', 443)])
        self.assertEqual(context.hostname, 'events.example.com'); self.assertEqual(len(calls), 2)
        self.assertIn(b'Host: events.example.com\r\n', sock.sent[0])
        self.assertTrue(all(0 < n <= 10 for n in sock.timeout))
        status, sock, _, _ = self.exercise(b'HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1\r\n\r\n')
        self.assertEqual(status, 302); self.assertEqual(len(sock.connected), 1)

    def test_transport_rejects_changed_peer_bad_oversized_headers_and_revocation(self):
        for value in [b'garbage\r\n\r\n', b'HTTP/1.1 200 OK\r\nBad header\r\n\r\n', b'x' * 16385]:
            with self.assertRaises(ValueError): self.exercise(value)
        with self.assertRaises(PermissionError): self.exercise(b'HTTP/1.1 204 OK\r\n\r\n', peer='1.1.1.1')
        with self.assertRaises(PermissionError): self.exercise(b'HTTP/1.1 204 OK\r\n\r\n', revoke=True)
