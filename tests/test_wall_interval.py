"""Civil-hour grids over native cadence; disposable synthetic custody only.

No listener, model, credentials, owner state or delivery is used. Reopening a
local app is durable-store evidence, not a logout/reboot or live-recipient test.
"""
from contextlib import closing
from copy import deepcopy
from datetime import datetime, timezone
import unittest

from integrations.chatgpt.memento_events import test_local_ui as native_ui
from integrations.chatgpt.memento_events.cadence import (
    latest_due, next_due, parse, stamp, validate_config)
from integrations.chatgpt.memento_events.local_ui import create_app
from triadicbrain.assurance.canonical import canonical_bytes


def grid(every='2', phase='00', minute='15', zone='UTC', *,
         effective_at='2026-11-20T00:00:00Z'):
    return {'cadence': 'hourly_wall', 'time': '', 'timezone': zone,
        'effective_at': effective_at, **validate_config('hourly_wall', '', zone,
            hourly_minute=minute, hourly_every=every, hourly_start=phase)}


class WallIntervalRulesTests(unittest.TestCase):
    def test_legacy_blank_pair_preserves_exact_validation_bytes_and_quarters(self):
        expected = {'interval_value': '', 'interval_unit': 'minutes',
            'interval_seconds': None, 'once_at': '', 'hourly_minute': '15'}
        old = validate_config('hourly_wall', '', 'UTC', hourly_minute='15')
        blank = validate_config('hourly_wall', '', 'UTC', hourly_minute='15',
            hourly_every='', hourly_start='')
        self.assertEqual(canonical_bytes(old), canonical_bytes(expected))
        self.assertEqual(canonical_bytes(blank), canonical_bytes(expected))
        config = {'cadence': 'hourly_wall', 'timezone': 'UTC',
            'effective_at': '2026-11-20T00:00:00Z', **old}
        self.assertEqual(stamp(next_due(config, parse(config['effective_at']))),
            '2026-11-20T00:15:00Z')
        with self.assertRaisesRegex(ValueError, 'QUARTER_HOUR_MINUTE_REQUIRED'):
            validate_config('hourly_wall', '', 'UTC', hourly_minute='07')

    def test_variable_divisors_phases_and_minutes_use_the_same_daily_grid(self):
        # Expected slots are generated from the public mathematical contract,
        # independently of native next_due/_hourly_slots implementation.
        cases = [(1, 0, 7), (2, 0, 15), (3, 1, 42), (4, 3, 7),
            (6, 5, 42), (8, 7, 15), (12, 11, 7), (24, 9, 42)]
        for every, phase, minute in cases:
            with self.subTest(every=every, phase=phase, minute=minute):
                config = grid(str(every), f'{phase:02}', f'{minute:02}')
                expected = [datetime(2026, 11, 20, hour, minute, tzinfo=timezone.utc)
                    for hour in range(24) if hour % every == phase]
                cursor = parse(config['effective_at'])
                actual = []
                for _ in expected:
                    cursor = next_due(config, cursor)
                    actual.append(cursor)
                self.assertEqual(actual, expected)
                self.assertEqual(latest_due(config, parse(config['effective_at']),
                    parse('2026-11-20T23:59:59Z')), expected[-1])

    def test_even_pacific_hours_are_not_an_elapsed_confirmation_interval(self):
        config = grid(zone='America/Los_Angeles',
            effective_at='2026-11-20T07:59:00Z')
        first = next_due(config, parse(config['effective_at']))
        self.assertEqual(stamp(first), '2026-11-20T08:15:00Z')
        self.assertEqual(stamp(next_due(config, first)), '2026-11-20T10:15:00Z')
        self.assertIsNone(latest_due(config, first, parse('2026-11-20T09:59:59Z')))

    def test_spring_gap_skips_missing_grid_hour(self):
        config = grid(minute='07', zone='America/Los_Angeles',
            effective_at='2026-03-08T08:07:00Z')
        cursor = parse(config['effective_at'])  # 00:07 PST; 02:07 is absent.
        self.assertEqual(stamp(next_due(config, cursor)), '2026-03-08T11:07:00Z')
        self.assertIsNone(latest_due(config, cursor, parse('2026-03-08T10:59:59Z')))

    def test_fall_fold_uses_only_the_first_repeated_grid_hour(self):
        config = grid(phase='01', minute='42', zone='America/Los_Angeles',
            effective_at='2026-11-01T07:00:00Z')
        first = next_due(config, parse(config['effective_at']))
        self.assertEqual(stamp(first), '2026-11-01T08:42:00Z')
        self.assertIsNone(latest_due(config, first, parse('2026-11-01T10:00:00Z')))
        self.assertEqual(stamp(next_due(config, first)), '2026-11-01T11:42:00Z')

    def test_twenty_four_hour_grid_retains_existing_daily_dst_rules(self):
        for phase, minute, anchor in [('02', '07', '2026-03-07T11:00:00Z'),
                                     ('01', '42', '2026-10-31T11:00:00Z')]:
            with self.subTest(phase=phase, anchor=anchor):
                config = grid('24', phase, minute, 'America/Los_Angeles',
                    effective_at=anchor)
                daily = {'cadence': 'daily', 'time': phase + ':' + minute,
                    'timezone': config['timezone'], 'effective_at': anchor}
                after = parse(anchor)
                for _ in range(3):
                    self.assertEqual(next_due(config, after), next_due(daily, after))
                    after = next_due(config, after)

    def test_downtime_coalesces_and_clock_rollback_does_not_replay(self):
        config = grid('3', '01', '42')
        cursor = parse(config['effective_at'])
        latest = latest_due(config, cursor, parse('2026-11-20T20:00:00Z'))
        self.assertEqual(stamp(latest), '2026-11-20T19:42:00Z')
        self.assertIsNone(latest_due(config, latest, parse('2026-11-20T12:00:00Z')))
        self.assertEqual(stamp(next_due(config, latest)), '2026-11-20T22:42:00Z')

    def test_missing_noncanonical_uneven_or_unused_grid_fields_are_rejected(self):
        invalid = [('', '00'), ('2', ''), ('0', '00'), ('5', '00'),
            ('7', '00'), ('9', '00'), ('25', '00'), ('02', '00'), ('2.0', '00'),
            ('2', '0'), ('2', '02'), ('24', '24'), ('2', '-1'),
            (None, '00'), ('2', None), (2, '00'), ('2', 0)]
        for every, phase in invalid:
            with self.subTest(every=every, phase=phase), self.assertRaises(ValueError):
                grid(every, phase)
        for minute in ('7', '60', '-1', '', None):
            with self.subTest(minute=minute), self.assertRaises(ValueError):
                grid(minute=minute)
        with self.assertRaisesRegex(ValueError, 'WALL_HOUR_RULE_REQUIRES_HOURLY_WALL'):
            validate_config('interval', '', '', interval_value='2', interval_unit='hours',
                hourly_every='2', hourly_start='00')


class WallIntervalDurabilityTests(unittest.IsolatedAsyncioTestCase):
    # Delegate the maintained native authoring helpers without inheriting tests.
    hidden = native_ui.LocalUITests.hidden
    post = native_ui.LocalUITests.post
    draft = native_ui.LocalUITests.draft
    approve = native_ui.LocalUITests.approve
    approve_fields = native_ui.LocalUITests.approve_fields

    async def asyncSetUp(self):
        await native_ui.LocalUITests.asyncSetUp(self)
        self.now = parse('2026-11-19T23:59:00Z')
        self.editor.scheduler.clock = lambda: self.now

    def count_events(self):
        with closing(self.editor.store.connect()) as db:
            return db.execute('SELECT COUNT(*) FROM events').fetchone()[0]

    def arguments(self, **updates):
        schedule = self.editor.schedule()
        args = {'cadence': 'hourly_wall', 'time': '', 'timezone_name': 'UTC',
            'hourly_minute': '15', 'hourly_every': '2', 'hourly_start': '00',
            'expected_digest': schedule['digest'] if schedule else ''}
        args.update(updates)
        return args

    async def test_explicit_rule_is_review_bound_and_legacy_blank_output_unchanged(self):
        head = await self.approve(await self.draft('Exact native source; no model invoked.'))
        scheduler = self.editor.scheduler
        old_args = self.arguments()
        old_args.pop('hourly_every'); old_args.pop('hourly_start')
        old = scheduler.review(**old_args)
        blank = scheduler.review(**old_args, hourly_every='', hourly_start='')
        self.assertEqual(canonical_bytes(old), canonical_bytes(blank))
        self.assertNotIn('hourly_every', old)
        self.assertNotIn('hourly_start', old)
        args = self.arguments(hourly_minute='07')
        review = scheduler.review(**args)
        before = self.count_events()
        with self.assertRaisesRegex(ValueError, 'CONFIGURATION_REVIEW_CHANGED'):
            scheduler.configure(**{**args, 'hourly_start': '01'},
                confirmed_review=review['review_sha256'])
        self.assertEqual(self.count_events(), before)
        scheduler.configure(**args, confirmed_review=review['review_sha256'])
        config = self.editor.schedule()['details']
        self.assertEqual((config['hourly_every'], config['hourly_start'],
            config['hourly_minute']), ('2', '00', '07'))
        self.assertEqual(self.editor.head(), head)
        self.assertEqual(scheduler.status()['external_delivery'], 'NOT_CONFIGURED')

    async def test_native_occurrences_reopen_coalesce_rollback_and_revoke(self):
        head = await self.approve(await self.draft('Approved grid guidance stays exact.'))
        args = self.arguments()
        review = self.editor.scheduler.review(**args)
        self.editor.scheduler.configure(**args, confirmed_review=review['review_sha256'])
        original = deepcopy(self.editor.schedule())
        self.assertIsNone(self.editor.scheduler.tick())
        self.now = parse('2026-11-20T00:15:00Z')
        first = self.editor.scheduler.tick()
        self.assertEqual(first['due_at'], stamp(self.now))
        self.assertEqual(first['status'], 'BLOCKED_NOT_CONFIGURED')
        reopened = create_app(self.root, clock=lambda: self.now).state.editor
        self.assertEqual(reopened.schedule(), original)
        self.assertIsNone(reopened.scheduler.tick())
        self.now = parse('2026-11-20T02:15:00Z')
        second = reopened.scheduler.tick()
        self.assertNotEqual(first['occurrence_id'], second['occurrence_id'])
        self.assertEqual(second['due_at'], stamp(self.now))
        self.now = parse('2026-11-20T08:20:00Z')
        coalesced = reopened.scheduler.tick()
        self.assertEqual(coalesced['due_at'], '2026-11-20T08:15:00Z')
        self.assertTrue(coalesced['coalesced'])
        self.now = parse('2026-11-20T06:00:00Z')
        self.assertIsNone(reopened.scheduler.tick())
        revoked = await self.post('/revoke', {'approval_sha256': head['digest']})
        self.assertEqual(revoked.status_code, 303, revoked.text)
        self.now = parse('2026-11-20T10:15:00Z')
        blocked = reopened.scheduler.tick()
        self.assertEqual(blocked['status'], 'BLOCKED_NO_CURRENT_APPROVAL')
        self.assertEqual(len(reopened.scheduler.history()), 4)
        self.assertIsNone(reopened.scheduler.tick())
        self.assertEqual(reopened.schedule(), original)


if __name__ == '__main__':
    unittest.main()
