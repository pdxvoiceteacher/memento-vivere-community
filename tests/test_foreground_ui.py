import json
from html import unescape
import re
import subprocess
import sys
from datetime import datetime, timezone, timedelta
from pathlib import Path
from integrations.chatgpt.memento_events.test_local_ui import LocalUITests
from integrations.chatgpt.memento_events.local_pull import LocalPull

ROOT = Path(__file__).resolve().parents[1]


class ForegroundTests(LocalUITests):
    async def test_foreground_receives_chosen_time_and_stops_on_control_input(self):
        text = '\nMy own rehearsal guidance: distinguish observation from inference.  '
        await self.approve(await self.draft(text))
        due = datetime.now(timezone.utc) + timedelta(seconds=3)
        await self.confirm_schedule({'cadence': 'once', 'once_at': due.isoformat(),
            'time': '', 'timezone': '', 'schedule_sha256': ''})
        local = LocalPull(self.editor)
        review = local.review('foreground-reviewer')
        local.approve_destination('foreground-reviewer', review['confirmation_sha256'])
        child = subprocess.Popen([sys.executable, '-I', '-B', str(ROOT/'examples/local_consumer.py'),
            '--checkout', str(ROOT), '--state-dir', str(self.root), '--destination', 'foreground-reviewer',
            '--foreground', '--poll-seconds', '0.2', '--max-polls', '50'],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            started = json.loads(child.stdout.readline())
            self.assertEqual(started['status'], 'FOREGROUND_STARTED')
            received = None
            for _ in range(52):
                line = child.stdout.readline()
                if not line: break
                value = json.loads(line)
                if value['status'] == 'LOCAL_CONSUMER_RECEIVED':
                    received = value
                    break
            self.assertIsNotNone(received)
            self.assertEqual(received['text'], text)
            self.assertEqual(received['approval_sha256'], self.editor.head()['digest'])
            self.assertEqual(received['action'], 'NOT_ATTEMPTED')
            self.assertEqual(received['model_response'], 'NOT_ATTEMPTED')
            child.stdin.write('stop\n'); child.stdin.flush()
            output, error = child.communicate(timeout=25)
            self.assertEqual(child.returncode, 0, error)
            self.assertIn('FOREGROUND_STOPPED', output)
            self.assertEqual(local.status('foreground-reviewer')['attempts'][0]['receipt'], 'LOCAL_CONSUMER_ACKNOWLEDGED')
        finally:
            if child.poll() is None: child.kill(); child.communicate()

    async def test_help_and_examples_are_optional_inert_and_keyboard_controls(self):
        page = (await self.client.get('/')).text
        for index, title in enumerate(('Truthfulness', 'Inquiry', 'Continuity', 'Agency', 'Accountability', 'Proportionality')):
            self.assertIn(f'<label for="example-{index}">{title} example</label>', page)
            self.assertIn(f'<textarea class="example-text" id="example-{index}">', page)
            self.assertIn(f'type="button" class="secondary copy-example" data-example="example-{index}"', page)
        # Native labels/details remain keyboard usable without the repeatable-row
        # enhancement. Example buttons cannot submit or approve a form.
        self.assertIn('<label for="text">Your note</label>', page)
        self.assertIn('<textarea id="text" name="text" required', page)
        self.assertIn('<details id="examples"><summary>Optional editable starting points</summary>', page)
        self.assertIn('<details class="context-help" id="guidance-help"><summary>', page)
        self.assertIn('href="#main-content">Skip to editor content</a>', page)
        self.assertIn('<main id="main-content"', page)
        self.assertIn('not guaranteed model behavior', page)
        self.assertIsNone(self.editor.latest())
        self.assertIsNone(self.editor.head())
        self.assertIsNone(self.editor.schedule())
        script = await self.client.get('/editor-help.js')
        self.assertIn("panel.querySelector('.close-help').addEventListener('click', close)", script.text)
        self.assertIn('function close() { panel.open = false; summary.focus(); }', script.text)
        self.assertIn("event.key === 'Escape'", script.text)
        # Help, examples and clipboard copying remain network-inert. Separate
        # model discovery/file-selection handlers have their own scoped calls.
        self.assertNotIn('fetch(', script.text.split('const dueDialog =')[0])
        self.assertEqual(script.text.count('fetch(dueDialog.dataset.statusUrl'), 1)
        self.assertIn("fetch(dueDialog.dataset.statusUrl, { cache: 'no-store', credentials: 'same-origin' })", script.text)
        self.assertIsNone(self.editor.latest())
        self.assertIsNone(self.editor.head())
        self.assertIsNone(self.editor.schedule())

    async def test_default_guidance_is_unsaved_and_never_replaces_arbitrary_text(self):
        from integrations.chatgpt.memento_events.editor_help import DEFAULT_GUIDANCE
        def seed(page):
            return json.loads(unescape(re.search(r'data-context-seed value="([^"]*)"', page).group(1)))
        def editable_text(page):
            return unescape(re.search(r'<textarea id="text"[^>]*>\n(.*?)</textarea>', page, re.S).group(1))
        initial = (await self.client.get('/')).text
        defaults = DEFAULT_GUIDANCE.splitlines()
        self.assertEqual(seed(initial), {'core_instructions': defaults, 'sources': []})
        self.assertEqual(editable_text(initial), '\n\n'.join(defaults))
        self.assertIn('type="button" class="secondary" data-clear-starting', initial)
        self.assertIsNone(self.editor.latest())
        self.assertIsNone(self.editor.head())
        self.assertIsNone(self.editor.schedule())
        custom = '\nMy entirely different user guidance, with no required principles.  \n<script>data only</script>'
        await self.draft(custom)
        page = (await self.client.get('/')).text
        self.assertEqual(editable_text(page), custom)
        self.assertEqual(seed(page), {'core_instructions': [custom], 'sources': []})
        self.assertEqual(self.editor.latest()['source']['text'], custom)
        self.assertNotIn('<script>data only</script>', page)
        self.assertNotIn('data-clear-starting', page)
        self.assertIsNone(self.editor.head())
        self.assertIsNone(self.editor.schedule())
