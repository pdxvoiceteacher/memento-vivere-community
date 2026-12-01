"""Populated local upgrade; fake Ollama only, never the installed store."""
import asyncio
from contextlib import closing
from datetime import timedelta
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / 'src'), str(ROOT / 'tests')]
from packaging.windows.upgrade_state import ensure_updated_state, inventory, disarm_copy
import packaging.windows.upgrade_state as upgrade
from integrations.chatgpt.memento_events.local_ui import create_app, LocalEditor
from integrations.chatgpt.memento_events.ollama_local import LocalOllama
import test_ollama_local as helpers
from test_ollama_local import FakeOllama
from integrations.chatgpt.memento_events.records import RecordCatalog


def events(state):
    with closing(sqlite3.connect((state / 'admission.sqlite3').as_uri() + '?mode=ro&immutable=1', uri=True)) as db:
        return db.execute('SELECT * FROM events ORDER BY seq').fetchall()


class UpgradeTests(unittest.IsolatedAsyncioTestCase):
    asyncSetUp = helpers.LocalOllamaTests.asyncSetUp
    hidden = helpers.LocalOllamaTests.hidden
    post = helpers.LocalOllamaTests.post
    confirm_schedule = helpers.LocalOllamaTests.confirm_schedule
    draft = helpers.LocalOllamaTests.draft
    approve = helpers.LocalOllamaTests.approve
    approve_fields = helpers.LocalOllamaTests.approve_fields
    prepared = helpers.LocalOllamaTests.prepared

    async def test_populated_copy_preserves_history_and_disarms_all_profiles_then_reopens(self):
        await self.prepared('Approved retained guidance', interval=True)
        self.clock.now += timedelta(minutes=1)
        self.assertEqual(self.ollama.run_due()['status'], 'MODEL_RESPONDED')
        self.fake.lost = True
        self.clock.now += timedelta(minutes=1)
        self.assertEqual(self.ollama.run_due()['status'], 'UNKNOWN')
        await self.draft('Unapproved retained newer draft')
        catalog = RecordCatalog(self.editor.store, self.editor.principal, self.editor.profile_id)
        second = catalog.create('Other note', 'Preserve independent timing')
        other = LocalEditor(self.editor.store, 8768, local_record_id=second['profile_id'], clock=self.clock)
        other.scheduler.configure(cadence='daily', time='11:00', timezone_name='America/Los_Angeles', expected_digest='')
        # Every source connection is closed before adoption; WAL isn't guessed.
        before_files = inventory(self.root)
        before_rows = events(self.root)
        target = self.root.with_name('updated')
        self.assertEqual(ensure_updated_state(source=self.root, target=target), target)
        self.assertEqual(inventory(self.root), before_files)
        self.assertEqual(events(target)[:len(before_rows)], before_rows)
        app = create_app(target, clock=self.clock, poll_seconds=.01)
        editor = app.state.editor
        fake = FakeOllama()
        editor._ollama = LocalOllama(editor, fake)
        self.assertEqual(editor.latest()['definition']['baseline']['profile']['id'], self.editor.profile_id)
        self.assertEqual(editor.ollama.status()['attempts'][0]['status'], 'UNKNOWN')
        self.assertEqual(editor.ollama.status()['attempts'][1]['receipt'], 'LOCAL_CONSUMER_ACKNOWLEDGED')
        self.assertEqual(editor.ollama.status()['attempts'][1]['response'], self.fake.reply)
        self.assertFalse(editor.ollama.status()['delivery_enabled'])
        self.assertEqual(editor.scheduler.status()['enabled'], False)
        self.assertEqual(editor.schedule()['details']['cadence'], 'interval')
        with closing(editor.store.connect()) as db:
            statuses = db.execute("SELECT json_extract(details,'$.status') FROM events WHERE kind='MEMENTO_LOCAL_SCHEDULE_CONFIGURED' ORDER BY seq DESC LIMIT 2").fetchall()
        self.assertEqual([r[0] for r in statuses], ['OFF', 'OFF'])
        self.clock.now += timedelta(days=3)
        async with app.router.lifespan_context(app):
            await asyncio.sleep(.05)
        self.assertEqual(fake.sent, [])
        self.assertEqual(fake.inspect_count, 0)
        self.assertEqual(ensure_updated_state(source=self.root, target=target), target)
        # Actual fresh interpreter, real state reopen and consumer. No inference.
        code = """import sys,json
from pathlib import Path
sys.path[:0]=[sys.argv[1],str(Path(sys.argv[1])/'src')]
from integrations.chatgpt.memento_events.local_ui import create_app
e=create_app(Path(sys.argv[2])).state.editor
print(json.dumps({'run':e.ollama.run_due(),'attempt':e.ollama.status()['attempts'][0]['status'],'schedule':e.scheduler.status()['enabled']}))
"""
        result = subprocess.run([sys.executable, '-I', '-B', '-c', code, str(ROOT), str(target)], capture_output=True, text=True, timeout=20, check=True)
        self.assertEqual(json.loads(result.stdout), {'run': {'status': 'OFF'}, 'attempt': 'UNKNOWN', 'schedule': False})
        self.assertEqual(inventory(self.root), before_files)
        # Explicit test-only reapproval: a NEW future occurrence can run, never
        # the retained unknown attempt. This is not a live owner approval.
        reopened = create_app(target, clock=self.clock).state.editor
        reopened_fake = FakeOllama()
        reopened._ollama = LocalOllama(reopened, reopened_fake)
        reopened.scheduler.configure(cadence='once', time='', timezone_name='',
            once_at=(self.clock.now + timedelta(minutes=1)).isoformat(),
            expected_digest=reopened.schedule()['digest'])
        review = reopened.ollama.review('mistral')
        reopened.ollama.approve('mistral', review['confirmation_sha256'])
        self.clock.now += timedelta(minutes=1)
        self.assertEqual(reopened.ollama.run_due()['status'], 'MODEL_RESPONDED')
        self.assertEqual(len(reopened_fake.sent), 1)
        history = reopened.ollama.status()['attempts']
        self.assertEqual([h['status'] for h in history], ['MODEL_RESPONDED', 'UNKNOWN', 'MODEL_RESPONDED'])
        self.assertEqual(len({h['occurrence_id'] for h in history}), 3)

    async def test_revoked_approval_and_draft_are_retained(self):
        await self.prepared('Text later revoked')
        head = self.editor.head()
        self.editor.content.revoke(self.editor.principal, self.editor.profile_id, expected_approval_sha256=head['digest'])
        before = events(self.root)
        target = self.root.with_name('revoked-copy')
        ensure_updated_state(source=self.root, target=target)
        after = create_app(target).state.editor
        self.assertEqual(after.head(), self.editor.head())
        self.assertEqual(events(target)[:len(before)], before)
        self.assertFalse(after.ollama.status()['delivery_enabled'])


class RefusalTests(unittest.TestCase):
    def test_source_sqlite_writers_are_excluded_through_publication(self):
        with tempfile.TemporaryDirectory() as d:
            source, target = Path(d) / 'source', Path(d) / 'target'
            create_app(source)
            before = inventory(source)
            checked = []
            def while_held(copy):
                with closing(sqlite3.connect(source / 'admission.sqlite3', timeout=0)) as db:
                    with self.assertRaisesRegex(sqlite3.OperationalError, 'locked'):
                        db.execute('BEGIN IMMEDIATE')
                checked.append(True)
                disarm_copy(copy)
            with patch.object(upgrade, 'disarm_copy', side_effect=while_held):
                ensure_updated_state(source=source, target=target)
            self.assertEqual(checked, [True])
            self.assertEqual(inventory(source), before)

    def test_interrupted_copy_is_retained_and_not_retried(self):
        with tempfile.TemporaryDirectory() as d:
            source, target = Path(d) / 'source', Path(d) / 'target'
            create_app(source)
            before = inventory(source)
            with patch.object(upgrade, 'disarm_copy', side_effect=OSError('simulated interruption')):
                with self.assertRaises(OSError):
                    ensure_updated_state(source=source, target=target)
            self.assertFalse(target.exists())
            self.assertTrue(target.with_name('target.upgrade-pending').is_dir())
            with self.assertRaisesRegex(ValueError, 'PARTIAL-COPY-RETAINED'):
                ensure_updated_state(source=source, target=target)
            self.assertEqual(inventory(source), before)

    def test_fresh_install_is_off_and_repeat_is_noop(self):
        with tempfile.TemporaryDirectory() as d:
            target = Path(d) / 'new'
            ensure_updated_state(source=Path(d) / 'absent', target=target)
            before = inventory(target)
            ensure_updated_state(source=Path(d) / 'absent', target=target)
            self.assertEqual(inventory(target), before)
            self.assertEqual(create_app(target).state.editor.scheduler.status()['enabled'], False)

    def test_partial_existing_or_live_source_refuses(self):
        for mode in ('partial', 'existing', 'live', 'incomplete'):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as d:
                source, target = Path(d) / 'source', Path(d) / 'target'
                if mode == 'partial': target.with_name('target.upgrade-pending').mkdir()
                if mode == 'existing': target.mkdir()
                if mode in ('live', 'incomplete'):
                    source.mkdir()
                    if mode == 'live': (source / 'admission.sqlite3-wal').write_bytes(b'uncertain')
                before = inventory(source) if source.exists() else None
                with self.assertRaises((ValueError, sqlite3.DatabaseError)):
                    ensure_updated_state(source=source, target=target)
                if before is not None: self.assertEqual(inventory(source), before)

    def test_configuration_mismatch_retains_partial_copy_without_identity_rewrite(self):
        with tempfile.TemporaryDirectory() as d:
            source, target = Path(d) / 'source', Path(d) / 'target'
            create_app(source)
            with closing(sqlite3.connect(source / 'admission.sqlite3')) as db:
                db.execute("UPDATE settings SET value='unsupported' WHERE key='config'")
                db.commit()
            before = inventory(source)
            with self.assertRaisesRegex(ValueError, 'STORE_CONFIG_IDENTITY_CHANGED'):
                ensure_updated_state(source=source, target=target)
            self.assertEqual(inventory(source), before)
            self.assertFalse(target.exists())
            with self.assertRaisesRegex(ValueError, 'PARTIAL-COPY-RETAINED'):
                ensure_updated_state(source=source, target=target)


if __name__ == '__main__':
    unittest.main(verbosity=2)
