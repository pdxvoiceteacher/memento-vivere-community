"""Actual editor lifetime and recurring LocalPull; only Ollama is simulated."""
import asyncio
from datetime import datetime, timedelta, timezone
from html import unescape
from pathlib import Path
import re
import threading
from tempfile import TemporaryDirectory
import unittest

import httpx

from integrations.chatgpt.memento_events.local_ui import create_app
from integrations.chatgpt.memento_events.ollama_local import LocalOllama


class Clock:
    def __init__(self):
        self.now = datetime(2026, 11, 19, 12, tzinfo=timezone.utc)

    def __call__(self):
        return self.now


class ModelBoundary:
    """Fake backend, not a local model or a source-use qualification."""
    def __init__(self):
        self.inspections = 0
        self.requests = []

    def inspect(self, model):
        self.inspections += 1
        return {'model': model, 'digest': 'a' * 64}

    def chat(self, model, messages, before_write):
        with before_write():
            self.requests.append((model, messages))
        return 'Simulated response; no assigned source was opened.'


class GatedModelBoundary(ModelBoundary):
    """Bounded fake body/inference gate; no socket or model is involved."""
    def __init__(self, phase='inference'):
        super().__init__()
        self.phase = phase
        self.admitted = threading.Event()
        self.release = threading.Event()

    def wait_at_gate(self):
        self.admitted.set()
        if not self.release.wait(5):
            raise RuntimeError('Simulated model gate exceeded its bounded wait')

    def chat(self, model, messages, before_write):
        with before_write():
            self.requests.append((model, messages))
            if self.phase == 'body':
                self.wait_at_gate()
        if self.phase == 'inference':
            self.wait_at_gate()
        return 'Simulated response; no assigned source was opened.'


class OllamaLifecycleTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.state = Path(self.tmp.name) / 'local'
        self.clock = Clock()
        self.app = create_app(self.state, clock=self.clock, poll_seconds=.01)
        self.editor = self.app.state.editor
        self.backend = ModelBoundary()
        self.editor._ollama = LocalOllama(self.editor, self.backend)

    async def prepare(self):
        origin = 'http://127.0.0.1:8768'
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=self.app), base_url=origin) as client:
            await client.get('/')
            async def post(path, fields):
                return await client.post(path, data={'csrf': self.editor.csrf, **fields}, headers={'Origin': origin})
            result = await post('/draft', {'text': 'Check this approved guidance before answering.', 'draft_sha256': ''})
            self.assertEqual(result.status_code, 303, result.text)
            preview = await client.get('/preview')
            def hidden(page, key):
                return unescape(re.search(r'name="' + key + r'" value="([^"]*)"', page.text).group(1))
            result = await post('/approve', {key: hidden(preview, key) for key in ('draft_id', 'draft_sha256', 'preview_sha256')} | {'confirmation': 'CONFIRM'})
            self.assertEqual(result.status_code, 303, result.text)
            fields = {'cadence': 'interval', 'interval_value': '1', 'interval_unit': 'minutes',
                      'time': '', 'timezone': '', 'schedule_sha256': ''}
            preview = await post('/schedule-preview', fields)
            self.assertEqual(preview.status_code, 200, preview.text)
            result = await post('/schedule', {**fields, 'review_sha256': hidden(preview, 'review_sha256'), 'confirmation': 'CONFIRM'})
            self.assertEqual(result.status_code, 303, result.text)
        review = self.editor.ollama.review('example')
        self.editor.ollama.approve('example', review['confirmation_sha256'])

    async def wait_for(self, predicate):
        for _ in range(300):
            if predicate():
                return
            await asyncio.sleep(.01)
        self.fail('Local editor worker did not reach the bounded expected state')

    async def test_default_editor_lifetime_never_contacts_model(self):
        async with self.app.router.lifespan_context(self.app):
            await asyncio.sleep(.04)
        self.assertEqual(self.backend.inspections, 0)
        self.assertEqual(self.backend.requests, [])
        self.assertFalse(self.editor.ollama.status()['delivery_enabled'])

    async def test_one_approved_interval_runs_second_occurrence_after_editor_reopen(self):
        await self.prepare()
        self.clock.now += timedelta(minutes=1)
        async with self.app.router.lifespan_context(self.app):
            await self.wait_for(lambda: self.editor.ollama.status()['attempts'] and
                                self.editor.ollama.status()['attempts'][0]['status'] == 'MODEL_RESPONDED')
        first = self.editor.ollama.status()['attempts'][0]['occurrence_id']
        self.assertEqual(len(self.backend.requests), 1)
        self.assertFalse(self.editor.ollama.status()['delivery_enabled'])

        reopened = create_app(self.state, clock=self.clock, poll_seconds=.01)
        reopened.state.editor._ollama = LocalOllama(reopened.state.editor, self.backend)
        async with reopened.router.lifespan_context(reopened):
            await asyncio.sleep(.04)
            self.assertEqual(len(self.backend.requests), 1)
            self.clock.now += timedelta(minutes=1)
            await self.wait_for(lambda: len(reopened.state.editor.ollama.status()['attempts']) == 2 and
                                reopened.state.editor.ollama.status()['attempts'][0]['status'] == 'MODEL_RESPONDED')
        attempts = reopened.state.editor.ollama.status()['attempts']
        self.assertEqual(len(self.backend.requests), 2)
        self.assertNotEqual(attempts[0]['occurrence_id'], first)
        self.assertEqual(attempts[1]['occurrence_id'], first)
        self.assertTrue(all(a['source_use'] == 'NOT_VERIFIED' for a in attempts))

    async def test_paused_binding_stays_paused_after_editor_reopen(self):
        await self.prepare()
        self.editor.ollama.pause()
        reopened = create_app(self.state, clock=self.clock, poll_seconds=.01)
        reopened.state.editor._ollama = LocalOllama(reopened.state.editor, self.backend)
        self.clock.now += timedelta(minutes=1)
        inspections_before = self.backend.inspections
        async with reopened.router.lifespan_context(reopened):
            await asyncio.sleep(.04)
        self.assertEqual(self.backend.inspections, inspections_before)
        self.assertEqual(self.backend.requests, [])
        self.assertEqual(reopened.state.editor.ollama.status()['state'], 'PAUSED')

    async def test_background_and_manual_check_share_one_busy_operation(self):
        await self.prepare()
        self.backend = GatedModelBoundary()
        service = self.editor._ollama = LocalOllama(self.editor, self.backend)
        self.clock.now += timedelta(minutes=1)
        async with self.app.router.lifespan_context(self.app):
            try:
                await self.wait_for(self.backend.admitted.is_set)
                origin = 'http://127.0.0.1:8768'
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app=self.app), base_url=origin) as client:
                    await client.get('/')
                    current = await client.get('/connections')
                    self.assertEqual(current.status_code, 200, current.text)
                    self.assertIn('Local model check is in progress. Final response is not yet established; do not resubmit.', current.text)
                    result = await client.post('/ollama/check', data={'csrf': self.editor.csrf},
                                               headers={'Origin': origin})
                self.assertEqual(result.status_code, 200, result.text)
                self.assertIn('A local model check is already in progress.', result.text)
                self.assertEqual(len(self.backend.requests), 1)
                self.assertTrue(service._operation.locked())
                self.assertTrue(service.status()['check_in_progress'])
            finally:
                self.backend.release.set()
            await self.wait_for(lambda: service.status()['attempts'] and
                                service.status()['attempts'][0]['status'] == 'MODEL_RESPONDED')
        self.assertEqual(len(self.backend.requests), 1)
        self.assertFalse(service._operation.locked())
        self.assertFalse(service.status()['check_in_progress'])
        self.assertFalse(service.status()['delivery_enabled'])

    async def assert_shutdown_drains(self, phase):
        await self.prepare()
        # Reopen real saved approval with one immediate cadence check. A long
        # interval isolates shutdown from another synchronous cadence DB tick
        # while this fixture deliberately holds the admitted body writer.
        self.app = create_app(self.state, clock=self.clock, poll_seconds=60)
        self.editor = self.app.state.editor
        self.backend = GatedModelBoundary(phase)
        service = self.editor._ollama = LocalOllama(self.editor, self.backend)
        self.clock.now += timedelta(minutes=1)
        lifetime = self.app.router.lifespan_context(self.app)
        await lifetime.__aenter__()
        shutdown = None
        try:
            await self.wait_for(self.backend.admitted.is_set)
            shutdown = asyncio.create_task(lifetime.__aexit__(None, None, None))
            # This flag must close without acquiring the writer lock held by
            # the body gate. Inference is also drained, never abandoned.
            await self.wait_for(self.editor._ollama_closed.is_set)
            self.assertTrue(service._closed.is_set())
            self.assertFalse(shutdown.done())
            self.assertTrue(service._operation.locked())
            self.assertEqual(await asyncio.to_thread(service.run_due), {'status': 'BUSY'})
            self.assertEqual(len(self.backend.requests), 1)
        finally:
            self.backend.release.set()
            if shutdown is None:
                shutdown = asyncio.create_task(lifetime.__aexit__(None, None, None))
            await asyncio.wait_for(shutdown, 3)
        self.assertFalse(service._operation.locked())
        self.assertFalse(self.editor.scheduler.running)
        status = service.status()
        self.assertFalse(status['delivery_enabled'])
        self.assertEqual(len(status['attempts']), 1)
        self.assertEqual(status['attempts'][0]['status'], 'MODEL_RESPONDED')
        self.assertEqual(status['attempts'][0]['receipt'], 'LOCAL_CONSUMER_ACKNOWLEDGED')
        self.assertEqual(await asyncio.to_thread(service.run_due), {'status': 'OFF'})
        self.assertEqual(len(self.backend.requests), 1)

    async def test_shutdown_closes_admission_during_body_and_drains_worker(self):
        await self.assert_shutdown_drains('body')

    async def test_shutdown_drains_admitted_inference_without_second_submission(self):
        await self.assert_shutdown_drains('inference')

    async def test_shutdown_before_lazy_adapter_creation_keeps_it_closed(self):
        self.editor._ollama = None
        self.editor.close_ollama()
        service = self.editor.ollama
        self.assertTrue(service._closed.is_set())
        self.assertEqual(await asyncio.to_thread(service.run_due), {'status': 'OFF'})
        self.assertFalse(service.status()['delivery_enabled'])
        self.assertEqual(self.backend.inspections, 0)
        self.assertEqual(self.backend.requests, [])
