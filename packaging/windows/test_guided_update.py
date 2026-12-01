"""Offline canonical-state update preservation; fake Ollama, never owner state.

Uses the real adoption receipt, authoring/forms, cadence, model binding and reopen
routes. ASGI calls do not enter lifespan. Socket use and model contact are denied;
this is neither installed Windows qualification nor a live reminder test.
"""
import hashlib
import json
from pathlib import Path
import socket
import subprocess
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / 'src'), str(ROOT / 'tests'), str(Path(__file__).parent)]

import httpx
from packaging.windows.upgrade_state import ensure_updated_state, RECEIPT
import test_upgrade_state as upgrade_helpers
import test_ollama_local as helpers
from integrations.chatgpt.memento_events.local_ui import create_app
from integrations.chatgpt.memento_events.ollama_local import LocalOllama
from integrations.chatgpt.memento_events.cadence import parse

BASE = 'http://127.0.0.1:8768'


class NoModelContact(helpers.FakeOllama):
    def inspect(self, model):
        self.inspect_count += 1
        raise AssertionError('NO_MODEL_INSPECTION_DURING_REOPEN')

    def chat(self, *args):
        self.sent.append('FORBIDDEN_MODEL_CONTACT')
        raise AssertionError('NO_MODEL_SEND_DURING_REOPEN')


def snapshot(editor, state):
    # Retain every SQL value, including exact BLOB bytes, in a lossless form
    # shared with the fresh-process comparison; never decode/rewrite a BLOB.
    rows = [[{'sqlite_blob_hex': value.hex()} if isinstance(value, bytes) else value
        for value in row] for row in upgrade_helpers.events(state)]
    encoded = json.dumps(rows, ensure_ascii=True, separators=(',', ':')).encode('ascii')
    return {
        'event_rows': rows,
        'events_sha256': hashlib.sha256(encoded).hexdigest(),
        'approval_sha256': editor.head()['digest'],
        'schedule_sha256': editor.schedule()['digest'],
        'model_config': editor.ollama._config(),
        'next_due': editor.scheduler.status()['next_due'],
    }


async def reopen_without_execution(source, target, instant):
    """Real later-launch adoption path and GETs, with synthetic native/model edges."""
    with patch.object(socket.socket, 'connect', side_effect=AssertionError('NO_NETWORK')), \
            patch.object(socket.socket, 'bind', side_effect=AssertionError('NO_LISTENER')):
        if ensure_updated_state(source=source, target=target) != target:
            raise AssertionError('CANONICAL_TARGET_CHANGED')
        app = create_app(target, clock=lambda: instant)
        editor = app.state.editor
        fake = NoModelContact()
        editor._ollama = LocalOllama(editor, fake)
        before = snapshot(editor, target)
        with patch.object(editor.scheduler, 'tick', side_effect=AssertionError('NO_CADENCE_TICK')):
            async with httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=app, client=('127.0.0.1', 9)),
                    base_url=BASE) as client:
                codes = {path: (await client.get(path)).status_code
                    for path in ('/', '/AGENTS.md', '/agent-guide', '/connections')}
        after = snapshot(editor, target)
        if before != after:
            raise AssertionError('READ_ONLY_REOPEN_CHANGED_RECORDS')
        status = editor.ollama.status()
        return {'snapshot': after, 'routes': codes, 'state': status['state'],
            'delivery_enabled': status['delivery_enabled'],
            'inspections': fake.inspect_count, 'sends': len(fake.sent)}


class GuidedUpdateTests(unittest.IsolatedAsyncioTestCase):
    # Reuse the maintained disposable fixture/forms without inheriting its tests.
    asyncSetUp = helpers.LocalOllamaTests.asyncSetUp
    hidden = helpers.LocalOllamaTests.hidden
    post = helpers.LocalOllamaTests.post
    confirm_schedule = helpers.LocalOllamaTests.confirm_schedule
    draft = helpers.LocalOllamaTests.draft
    approve = helpers.LocalOllamaTests.approve
    approve_fields = helpers.LocalOllamaTests.approve_fields

    async def test_later_update_preserves_enabled_hourly_binding_and_read_only_reopen(self):
        source = self.root
        target = source.with_name('canonical')
        await self.client.aclose()
        # First use the real adoption path so this is an existing canonical
        # target with its real receipt, not a hand-written startup permission.
        self.assertEqual(ensure_updated_state(source=source, target=target), target)
        receipt_bytes = (target / RECEIPT).read_bytes()
        self.assertEqual(json.loads(receipt_bytes)['schema'], 1)
        self.app = create_app(target, clock=self.clock)
        self.editor = self.app.state.editor
        self.fake = helpers.FakeOllama()
        self.editor._ollama = LocalOllama(self.editor, self.fake)
        self.client = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=self.app, client=('127.0.0.1', 9)),
            base_url=BASE)
        self.addAsyncCleanup(self.client.aclose)
        await self.client.get('/')
        # Explicit scripted approval is solely for this fake disposable owner.
        await self.approve(await self.draft('Retain my approved hourly guidance.'))
        configured = await self.confirm_schedule({'cadence': 'hourly_wall',
            'hourly_minute': '00', 'time': '', 'timezone': 'America/Los_Angeles',
            'schedule_sha256': ''})
        self.assertEqual(configured.status_code, 303, configured.text)
        review = await self.post('/ollama/review', {'model': 'mistral'})
        self.assertEqual(review.status_code, 200, review.text)
        enabled = await self.post('/ollama/approve', {'model': 'mistral:latest',
            'confirmation_sha256': self.hidden(review, 'confirmation_sha256'),
            'confirmation': 'CONFIRM'})
        self.assertEqual(enabled.status_code, 303, enabled.text)
        self.assertEqual(self.editor.ollama.status()['state'], 'READY')
        self.assertTrue(self.editor.ollama.status()['delivery_enabled'])
        self.assertEqual(self.editor.scheduler.status()['next_due'], '2026-11-05T10:00:00Z')
        before = snapshot(self.editor, target)
        await self.client.aclose()

        result = await reopen_without_execution(source, target, self.clock.now)
        self.assertEqual(result['snapshot'], before)
        self.assertEqual(result['routes'], {path: 200
            for path in ('/', '/AGENTS.md', '/agent-guide', '/connections')})
        self.assertEqual((result['state'], result['delivery_enabled']), ('READY', True))
        self.assertEqual((result['inspections'], result['sends']), (0, 0))
        self.assertEqual((target / RECEIPT).read_bytes(), receipt_bytes)

        # A fresh interpreter repeats only the real later-launch/reopen path.
        # It never starts lifespan, a listener, the scheduler or a model.
        child = subprocess.run([sys.executable, '-I', '-B', str(Path(__file__).resolve()),
            '--reopen-only', str(source), str(target), self.clock.now.isoformat()],
            capture_output=True, text=True, timeout=30, check=True)
        self.assertEqual(child.stderr, '')
        self.assertEqual(json.loads(child.stdout), result)
        self.assertEqual(snapshot(self.editor, target), before)
        self.assertEqual((target / RECEIPT).read_bytes(), receipt_bytes)


if __name__ == '__main__':
    if len(sys.argv) == 5 and sys.argv[1] == '--reopen-only':
        import asyncio
        print(json.dumps(asyncio.run(reopen_without_execution(
            Path(sys.argv[2]), Path(sys.argv[3]), parse(sys.argv[4])))))
    else:
        unittest.main(verbosity=2)
