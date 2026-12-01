import json
from pathlib import Path
import subprocess
import sys
from datetime import datetime, timezone, timedelta
from html.parser import HTMLParser
from integrations.chatgpt.memento_events.test_local_ui import LocalUITests
from integrations.chatgpt.memento_events.local_pull import LocalPull
from test_cadence_delivery import Clock

ROOT = Path(__file__).resolve().parents[1]


class LocalIntegrationTests(LocalUITests):
    async def prepare(self, text):
        self.clock = Clock()
        self.clock.now = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=2)
        self.editor.scheduler.clock = self.clock
        await self.approve(await self.draft(text))
        await self.confirm_schedule({'cadence': 'once', 'once_at': (self.clock.now + timedelta(minutes=1)).isoformat(),
            'time': '', 'timezone': '', 'schedule_sha256': ''})
        self.local = LocalPull(self.editor)
        review = self.local.review('my-local-agent')
        self.local.approve_destination('my-local-agent', review['confirmation_sha256'])

    async def test_actual_subprocess_consumer_and_revocation(self):
        text = '\nUser choice: compare rehearsal notes.  \n'
        await self.prepare(text)
        # Consumer wall clock is later than the synthetic chosen instant.
        result = subprocess.run([sys.executable, '-I', '-B', str(ROOT/'examples/local_consumer.py'),
            '--checkout', str(ROOT), '--state-dir', str(self.root), '--destination', 'my-local-agent'],
            capture_output=True, timeout=30, check=True)
        receipt = json.loads(result.stdout)
        self.assertEqual(receipt['text'], text)
        self.assertEqual(receipt['receipt']['status'], 'LOCAL_CONSUMER_ACKNOWLEDGED')
        self.assertEqual(receipt['action'], 'NOT_ATTEMPTED')
        self.clock.now += timedelta(minutes=2)
        self.assertEqual(self.local.pull('my-local-agent')['status'], 'NOT_DUE_OR_ALREADY_ATTEMPTED')
        await self.post('/revoke', {'approval_sha256': self.editor.head()['digest']})
        with self.assertRaises(ValueError): self.local.pull('my-local-agent')

    async def test_attempt_is_not_replayed_after_missing_ack_and_restart(self):
        await self.prepare('Another user instruction')
        self.clock.now += timedelta(minutes=2)
        first = self.local.pull('my-local-agent')
        self.assertEqual(first['receipt'], 'NOT_ESTABLISHED')
        from integrations.chatgpt.memento_events.local_ui import create_app
        restarted = LocalPull(create_app(self.root, clock=self.clock).state.editor)
        self.assertEqual(restarted.pull('my-local-agent')['status'], 'NOT_DUE_OR_ALREADY_ATTEMPTED')
        with self.assertRaises(ValueError):
            restarted.acknowledge('my-local-agent', first['event']['eventId'], 'wrong-hash')

    async def test_schedule_preview_retains_leading_newline_in_html_pre(self):
        text = '\n\nExact user input  '
        await self.prepare(text)
        fields = {'cadence': 'daily', 'time': '09:00', 'timezone': 'UTC', 'schedule_sha256': self.editor.schedule()['digest']}
        response = await self.post('/schedule-preview', fields)
        # HTML strips precisely the first LF after a pre start tag.
        self.assertIn('<h3>Exact approved principles</h3><pre>\n' + text, response.text)

    async def test_delayed_receipt_matches_original_attempt_and_status_is_read_only(self):
        await self.prepare('Track my own chosen instruction')
        await self.confirm_schedule({'cadence': 'interval', 'interval_value': '1',
            'interval_unit': 'minutes', 'time': '', 'timezone': '',
            'schedule_sha256': self.editor.schedule()['digest']})
        review = self.local.review('my-local-agent')
        self.local.approve_destination('my-local-agent', review['confirmation_sha256'])
        self.clock.now += timedelta(minutes=1)
        first = self.local.pull('my-local-agent')
        self.clock.now += timedelta(minutes=1)
        second = self.local.pull('my-local-agent')
        self.local.acknowledge('my-local-agent', first['event']['eventId'], first['body_sha256'])
        before = self.editor.scheduler.history()
        attempts = self.local.status('my-local-agent')['attempts']
        self.assertEqual(self.editor.scheduler.history(), before)
        self.assertEqual(attempts[0]['receipt'], 'NOT_ESTABLISHED')
        self.assertEqual(attempts[1]['receipt'], 'LOCAL_CONSUMER_ACKNOWLEDGED')
        self.assertEqual(attempts[1]['action'], 'NOT_ESTABLISHED')
        with self.assertRaises(ValueError):
            self.local.acknowledge('different-destination', second['event']['eventId'], second['body_sha256'])
