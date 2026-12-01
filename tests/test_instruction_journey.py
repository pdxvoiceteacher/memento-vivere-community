from datetime import timedelta
from integrations.chatgpt.memento_events.test_local_ui import LocalUITests
from integrations.chatgpt.memento_events.local_ui import create_app
from integrations.chatgpt.memento_events.receipts import ObservationJournal
from test_cadence_delivery import Clock


class InstructionJourneyTests(LocalUITests):
    async def test_review_binding_pause_and_observation_survive_restart(self):
        clock = Clock()
        self.editor.scheduler.clock = clock
        await self.approve(await self.draft('My first instruction: review my notes.'))
        fields = {'cadence': 'interval', 'interval_value': '7', 'interval_unit': 'minutes',
                  'time': '', 'timezone': '', 'schedule_sha256': ''}
        review = await self.post('/schedule-preview', fields)
        self.assertEqual(review.status_code, 200)
        self.assertIsNone(self.editor.schedule())
        self.assertEqual((await self.post('/schedule', fields)).status_code, 409)
        await self.approve(await self.draft('Different words: summarize my rehearsal.'))
        stale = await self.post('/schedule', {**fields, 'review_sha256': self.hidden(review, 'review_sha256'), 'confirmation': 'CONFIRM'})
        self.assertEqual(stale.status_code, 409)
        self.assertEqual((await self.confirm_schedule(fields)).status_code, 303)
        clock.now += timedelta(minutes=7)
        due = self.editor.scheduler.tick()
        self.assertEqual(due['status'], 'BLOCKED_NOT_CONFIGURED')
        journal = ObservationJournal(self.editor.store, self.editor.principal, self.editor.profile_id)
        self.assertIsNone(journal.latest(due['occurrence_id']))
        journal.record(occurrence_id=due['occurrence_id'], observation='NOT_ESTABLISHED',
            dot_reference='Synthetic trial only', evidence='No real Dot was contacted.', confirmation='CONFIRM')
        restarted = create_app(self.root, clock=clock).state.editor
        self.assertEqual(restarted.schedule()['digest'], self.editor.schedule()['digest'])
        self.assertFalse(ObservationJournal(restarted.store, restarted.principal, restarted.profile_id).latest(due['occurrence_id'])['independently_verified'])
        response = await self.post('/pause', {'schedule_sha256': self.editor.schedule()['digest']})
        self.assertEqual(response.status_code, 303)
        clock.now += timedelta(days=2)
        self.assertIsNone(self.editor.scheduler.tick())

    async def test_reapproval_does_not_reuse_old_schedule_authority(self):
        clock = Clock()
        self.editor.scheduler.clock = clock
        await self.approve(await self.draft('Original user instruction'))
        fields = {'cadence': 'interval', 'interval_value': '2', 'interval_unit': 'minutes',
                  'time': '', 'timezone': '', 'schedule_sha256': ''}
        await self.confirm_schedule(fields)
        await self.approve(await self.draft('Replacement user instruction'))
        clock.now += timedelta(minutes=2)
        self.assertEqual(self.editor.scheduler.tick()['status'], 'BLOCKED_NO_CURRENT_APPROVAL')
        with self.assertRaises(ValueError):
            ObservationJournal(self.editor.store, self.editor.principal, self.editor.profile_id).record(
                occurrence_id='invented', observation='DOT_RECEIPT_REPORTED',
                dot_reference='not a real Dot', evidence='unbound', confirmation='CONFIRM')
