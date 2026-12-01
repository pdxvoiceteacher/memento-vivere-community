import json
from datetime import timedelta
from pathlib import Path
import subprocess
import sys
from integrations.chatgpt.memento_events.test_local_ui import LocalUITests
from integrations.chatgpt.memento_events.local_pull import LocalPull
from integrations.chatgpt.memento_events.feedback import DEFAULT_REQUEST
from integrations.chatgpt.memento_events.local_ui import create_app
from test_cadence_delivery import Clock

ROOT = Path(__file__).resolve().parents[1]


class FeedbackTests(LocalUITests):
    async def prepare(self, reference='', enabled='on'):
        self.clock = Clock()
        self.editor.scheduler.clock = self.clock
        response = await self.post('/draft', {'text': 'User-written guidance: distinguish claims from observations.',
            'draft_sha256': '', 'source_kind': 'User-selected context', 'reference': reference, 'action': '',
            'feedback_enabled': enabled, 'feedback_request': DEFAULT_REQUEST, 'feedback_window_seconds': '60'})
        self.assertEqual(response.status_code, 303, response.text)
        self.assertIsNone(self.editor.head())
        self.assertIsNone(self.editor.schedule())
        preview = await self.client.get('/preview')
        self.assertIn('Exact receiver reporting request', preview.text)
        await self.approve(preview)
        await self.confirm_schedule({'cadence': 'once', 'once_at': '2026-11-05T09:18:00Z',
            'time': '', 'timezone': '', 'schedule_sha256': ''})
        self.local = LocalPull(self.editor)
        review = self.local.review('chosen-receiver')
        self.local.approve_destination('chosen-receiver', review['confirmation_sha256'])

    async def test_console_feedback_reaches_output_without_claiming_agent_compliance(self):
        await self.prepare()
        result = subprocess.run([sys.executable, '-I', '-B', str(ROOT/'examples/local_consumer.py'),
            '--checkout', str(ROOT), '--state-dir', str(self.root), '--destination', 'chosen-receiver'],
            capture_output=True, timeout=30, check=True)
        value = json.loads(result.stdout)
        feedback = value['feedback']
        self.assertEqual(feedback['report']['received_guidance'], 'received')
        self.assertEqual(feedback['source_access_verification'], 'NO_SOURCES_ASSIGNED')
        self.assertEqual(feedback['independently_verified_action'], 'NOT_ESTABLISHED')
        self.assertEqual(value['model_response'], 'NOT_ATTEMPTED')
        self.assertIn('no agent or model was invoked', feedback['report']['application'])
        self.assertEqual(feedback['approval_sha256'], self.editor.head()['digest'])
        self.assertEqual(feedback['occurrence_id'], value['occurrence_id'])
        page = await self.client.get('/deliveries')
        self.assertIn('RECEIVER_SELF_REPORT_RETAINED', page.text)
        self.assertIn('NO_SOURCES_ASSIGNED', page.text)
        self.assertIn('not proof of compliance', page.text)

    async def test_missing_late_uncertain_and_inaccessible_reports_survive_restart(self):
        await self.prepare('user-supplied-source://notes')
        self.clock.now += timedelta(minutes=2)
        delivery = self.local.pull('chosen-receiver')
        self.assertEqual(delivery['event']['data']['feedback']['assigned_sources'], ['user-supplied-source://notes'])
        self.assertEqual(self.local.status('chosen-receiver')['attempts'][0]['feedback_status'], 'PENDING')
        self.clock.now += timedelta(minutes=2)
        restarted = LocalPull(create_app(self.root, clock=self.clock).state.editor)
        self.assertEqual(restarted.status('chosen-receiver')['attempts'][0]['feedback_status'], 'MISSING')
        self.assertEqual(restarted.pull('chosen-receiver')['status'], 'NOT_DUE_OR_ALREADY_ATTEMPTED')
        report = {'received_guidance': 'uncertain', 'sources': [{'reference': 'user-supplied-source://notes', 'status': 'inaccessible'}],
                  'application': 'Synthetic cooperating receiver: application uncertain; could not access source.'}
        feedback = restarted.submit_feedback('chosen-receiver', delivery['event']['eventId'], delivery['body_sha256'],
            self.editor.head()['digest'], report)
        self.assertTrue(feedback['late'])
        self.assertEqual(feedback['source_access_verification'], 'NOT_INDEPENDENTLY_VERIFIED')
        self.assertEqual(restarted.status('chosen-receiver')['attempts'][0]['receipt'], 'NOT_ESTABLISHED')
        self.assertEqual(restarted.status('chosen-receiver')['attempts'][0]['feedback']['basis'], 'RECEIVER_SELF_REPORT')
        with self.assertRaises(ValueError):
            restarted.submit_feedback('wrong-destination', delivery['event']['eventId'], delivery['body_sha256'],
                self.editor.head()['digest'], report)
        with self.assertRaises(ValueError):
            restarted.submit_feedback('chosen-receiver', delivery['event']['eventId'], delivery['body_sha256'], 'wrong-version', report)
        with self.assertRaises(ValueError):
            restarted.submit_feedback('chosen-receiver', delivery['event']['eventId'], delivery['body_sha256'],
                self.editor.head()['digest'], {**report, 'verified_action': True})

    async def test_feedback_off_and_legacy_approvals_do_not_acquire_reporting(self):
        await self.prepare(enabled='off')
        self.clock.now += timedelta(minutes=2)
        delivery = self.local.pull('chosen-receiver')
        self.assertNotIn('feedback', delivery['event']['data'])
        self.assertEqual(self.local.status('chosen-receiver')['attempts'][0]['feedback_status'], 'NOT_REQUESTED')
        with self.assertRaises(ValueError):
            self.local.submit_feedback('chosen-receiver', delivery['event']['eventId'], delivery['body_sha256'],
                self.editor.head()['digest'], {'received_guidance': 'received', 'sources': [], 'application': 'claimed'})

    async def test_feedback_wording_edits_require_fresh_content_and_timing_approval(self):
        await self.prepare()
        old_head = self.editor.head()['digest']
        prior = self.editor.latest()
        response = await self.post('/draft', {'text': prior['source']['text'], 'draft_sha256': prior['draft_sha256'],
            'source_kind': '', 'reference': '', 'action': '', 'feedback_enabled': 'on',
            'feedback_request': 'My own wording: tell me what remains uncertain.', 'feedback_window_seconds': '120'})
        self.assertEqual(response.status_code, 303)
        self.assertEqual(self.editor.head()['digest'], old_head)
        await self.approve(await self.client.get('/preview'))
        self.assertNotEqual(self.editor.head()['digest'], old_head)
        with self.assertRaises(ValueError): self.local.review('chosen-receiver')
        self.clock.now += timedelta(minutes=2)
        self.assertEqual(self.editor.scheduler.tick()['status'], 'BLOCKED_NO_CURRENT_APPROVAL')
