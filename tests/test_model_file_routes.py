"""Real loopback ASGI consumers with fake file/dialog/model boundaries.

Disposable records and tiny text files stand in for models. No native picker,
runtime loading, owner data, application network, credentials or live send.
"""
import asyncio
from contextlib import closing, suppress
from datetime import timedelta
from pathlib import Path
import threading
import unittest
from unittest.mock import patch

import httpx

from integrations.chatgpt.memento_events import local_ui
from integrations.chatgpt.memento_events.ollama_local import CONNECTION
import test_ollama_ui as model_ui
from test_setup_assistant import FormParser


BASE = model_ui.BASE


class ModelFileRouteTests(unittest.IsolatedAsyncioTestCase):
    # Reuse fixture methods without inheriting/rerunning its existing tests.
    asyncSetUp = model_ui.OllamaUITests.asyncSetUp
    hidden = model_ui.OllamaUITests.hidden
    post = model_ui.OllamaUITests.post
    prepare = model_ui.OllamaUITests.prepare
    connection_review = model_ui.OllamaUITests.connection_review
    connection_fields = model_ui.OllamaUITests.connection_fields
    enable = model_ui.OllamaUITests.enable

    def snapshot(self):
        with closing(self.editor.store.connect()) as db:
            return '\n'.join(db.iterdump())

    def model_fixture(self, name='tiny fixture.gguf'):
        path = Path(self.tmp.name) / name
        path.write_bytes(b'NOT A MODEL')
        return str(path)

    def connection_events(self):
        with closing(self.editor.store.connect()) as db:
            return [tuple(row) for row in db.execute('SELECT * FROM events WHERE kind=? ORDER BY seq', (CONNECTION,))]

    async def test_rendered_csrf_posts_real_file_and_folder_metadata_without_writes(self):
        before = self.snapshot()
        page = await self.client.get('/guided-setup')
        self.assertEqual(page.status_code, 200, page.text)
        form = FormParser()
        form.feed(page.text)
        wizard = next(item for item in form.forms if item['action'] == '/guided-setup/create')
        self.assertEqual(wizard['fields']['csrf'], self.editor.csrf)
        self.assertIn('model_path', wizard['fields'])
        self.assertIn('data-model-file-browse', page.text)
        self.assertIn('data-model-file-check', page.text)
        # Derive the same successful CSRF field that browser code submits.
        token = wizard['fields']['csrf']
        for path, kind, format_name in ((self.model_fixture(), 'file', 'GGUF'),
                                      (self.tmp.name, 'directory', 'Model folder')):
            response = await self.client.post('/models/inspect',
                data={'csrf': token, 'model_path': path}, headers={'Origin': BASE})
            self.assertEqual(response.status_code, 200, response.text)
            self.assertEqual(response.json()['path'], path)
            self.assertEqual(response.json()['status'], 'RUNTIME_REQUIRED')
            self.assertEqual((response.json()['kind'], response.json()['format']), (kind, format_name))
            self.assertEqual(response.headers['cache-control'], 'no-store')
        script = await self.client.get('/editor-help.js')
        self.assertEqual(script.status_code, 200)
        # Link the served script's wire key to the rendered/accepted form key.
        self.assertIn("body.set('csrf',form.elements.csrf.value)", script.text)
        self.assertNotIn("body.set('csrf_token'", script.text)
        self.assertEqual(self.snapshot(), before)
        self.assertFalse(self.editor.ollama.status()['delivery_enabled'])
        self.assertEqual((self.fake.inspections, self.fake.sent), ([], []))

    async def test_picker_cancel_success_and_invalid_selection_never_save_or_enable(self):
        before = self.snapshot()
        path = self.model_fixture('fixture.onnx')
        with patch.object(local_ui, 'choose_model_file', side_effect=[None, path,
                str(Path(self.tmp.name) / 'private-missing.gguf'), None]) as picker:
            canceled = await self.post('/models/browse', {})
            self.assertEqual(canceled.status_code, 200, canceled.text)
            self.assertEqual(canceled.json(), {'status': 'CANCELED'})
            selected = await self.post('/models/browse', {})
            self.assertEqual(selected.status_code, 200, selected.text)
            self.assertEqual(selected.json()['path'], path)
            self.assertEqual(selected.json()['format'], 'ONNX')
            invalid = await self.post('/models/browse', {})
            self.assertEqual(invalid.status_code, 409, invalid.text)
            self.assertNotIn('private-missing', invalid.text)
            # Failed post-selection metadata checking releases the same lock.
            again = await self.post('/models/browse', {})
            self.assertEqual(again.json(), {'status': 'CANCELED'})
            self.assertEqual(picker.call_count, 4)
        self.assertEqual(self.snapshot(), before)
        self.assertFalse(self.editor.ollama.status()['delivery_enabled'])

    async def test_picker_busy_is_single_admission_and_lock_recovers_after_cancel(self):
        before = self.snapshot()
        entered, release = threading.Event(), threading.Event()
        def waiting_picker():
            entered.set()
            if not release.wait(5):
                raise AssertionError('FIXTURE_PICKER_NOT_RELEASED')
            return None
        pending = None
        try:
            with patch.object(local_ui, 'choose_model_file', side_effect=waiting_picker) as picker:
                pending = asyncio.create_task(self.post('/models/browse', {}))
                self.assertTrue(await asyncio.to_thread(entered.wait, 2))
                busy = await self.post('/models/browse', {})
                self.assertEqual(busy.status_code, 409, busy.text)
                self.assertEqual(busy.json()['status'], 'BUSY')
                self.assertEqual(picker.call_count, 1)
                # Metadata inspection is independent of the open native picker.
                checked = await self.post('/models/inspect', {'model_path': self.model_fixture()})
                self.assertEqual(checked.status_code, 200, checked.text)
                release.set()
                completed = await asyncio.wait_for(pending, 2)
                self.assertEqual(completed.json(), {'status': 'CANCELED'})
            with patch.object(local_ui, 'choose_model_file', return_value=None) as picker:
                response = await self.post('/models/browse', {})
                self.assertEqual(response.json(), {'status': 'CANCELED'})
                picker.assert_called_once_with()
        finally:
            release.set()
            if pending and not pending.done():
                await pending
        self.assertEqual(self.snapshot(), before)

    async def test_canceled_http_request_does_not_release_an_open_native_picker(self):
        before = self.snapshot()
        entered, release, finished = threading.Event(), threading.Event(), threading.Event()
        calls = []
        def waiting_picker():
            calls.append('picker')
            if len(calls) != 1:
                return None
            entered.set()
            try:
                if not release.wait(5):
                    raise AssertionError('FIXTURE_PICKER_NOT_RELEASED')
                return None
            finally:
                finished.set()
        pending = None
        try:
            with patch.object(local_ui, 'choose_model_file', side_effect=waiting_picker):
                pending = asyncio.create_task(self.post('/models/browse', {}))
                self.assertTrue(await asyncio.to_thread(entered.wait, 2))
                pending.cancel()
                with suppress(asyncio.CancelledError):
                    await pending
                # The native thread cannot be recalled by cancelling its HTTP
                # waiter. It still owns admission until its own dialog exits.
                self.assertFalse(finished.is_set())
                busy = await self.post('/models/browse', {})
                self.assertEqual(busy.status_code, 409, busy.text)
                self.assertEqual(busy.json()['status'], 'BUSY')
                self.assertEqual(len(calls), 1)
                release.set()
                self.assertTrue(await asyncio.to_thread(finished.wait, 2))
            with patch.object(local_ui, 'choose_model_file', return_value=None):
                recovered = await self.post('/models/browse', {})
                self.assertEqual(recovered.json(), {'status': 'CANCELED'})
        finally:
            release.set()
            if pending and not pending.done():
                with suppress(asyncio.CancelledError):
                    await pending
            await asyncio.to_thread(finished.wait, 2)
        self.assertEqual(self.snapshot(), before)

    async def test_csrf_origin_host_fetch_peer_owner_and_method_guards_precede_picker_or_stat(self):
        before = self.snapshot()
        with (patch.object(local_ui, 'choose_model_file', side_effect=AssertionError('UNAUTHORIZED_DIALOG')) as picker,
              patch.object(local_ui, 'inspect_model_path', side_effect=AssertionError('UNAUTHORIZED_STAT')) as inspect):
            for endpoint, fields in (('/models/browse', {}), ('/models/inspect', {'model_path': 'private-path'})):
                for headers in ({}, {'Origin': 'https://outside.invalid'},
                        {'Origin': BASE, 'Host': 'localhost:8768'},
                        {'Origin': BASE, 'Sec-Fetch-Site': 'cross-site'}):
                    response = await self.client.post(endpoint,
                        data={'csrf': self.editor.csrf, **fields}, headers=headers)
                    self.assertEqual(response.status_code, 403, response.text)
                wrong = await self.post(endpoint, {'csrf': 'wrong', **fields})
                self.assertEqual(wrong.status_code, 403, wrong.text)
                self.assertEqual((await self.client.get(endpoint)).status_code, 405)
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app=self.app,
                        client=('127.0.0.1', 9)), base_url=BASE) as no_cookie:
                    response = await no_cookie.post(endpoint,
                        data={'csrf': self.editor.csrf, **fields}, headers={'Origin': BASE})
                    self.assertEqual(response.status_code, 403, response.text)
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app=self.app,
                        client=('192.0.2.1', 9)), base_url=BASE) as external_peer:
                    response = await external_peer.post(endpoint,
                        data={'csrf': self.editor.csrf, **fields}, headers={'Origin': BASE})
                    self.assertEqual(response.status_code, 403, response.text)
                self.editor.owner_bound = True
                try:
                    response = await self.post(endpoint, fields)
                    self.assertEqual(response.status_code, 403, response.text)
                finally:
                    self.editor.owner_bound = False
            picker.assert_not_called()
            inspect.assert_not_called()
        self.assertEqual(self.snapshot(), before)

    async def test_duplicate_unexpected_json_and_missing_fields_cannot_reach_filesystem(self):
        before = self.snapshot()
        with (patch.object(local_ui, 'choose_model_file', side_effect=AssertionError('BAD_FORM_DIALOG')) as picker,
              patch.object(local_ui, 'inspect_model_path', side_effect=AssertionError('BAD_FORM_STAT')) as inspect):
            for endpoint, fields in (('/models/browse', {}), ('/models/inspect', {'model_path': 'private-path'})):
                unexpected = await self.post(endpoint, {**fields, 'extra': 'unexpected'})
                self.assertEqual(unexpected.status_code, 409, unexpected.text)
                duplicate = 'csrf=' + self.editor.csrf + '&csrf=' + self.editor.csrf
                if fields:
                    duplicate += '&model_path=private-path'
                repeated = await self.client.post(endpoint, content=duplicate,
                    headers={'Origin': BASE, 'Content-Type': 'application/x-www-form-urlencoded'})
                self.assertEqual(repeated.status_code, 409, repeated.text)
                as_json = await self.client.post(endpoint, json={'csrf': self.editor.csrf, **fields},
                    headers={'Origin': BASE})
                self.assertEqual(as_json.status_code, 409, as_json.text)
            missing = await self.post('/models/inspect', {})
            self.assertEqual(missing.status_code, 409, missing.text)
            picker.assert_not_called()
            inspect.assert_not_called()
        self.assertEqual(self.snapshot(), before)

    async def test_invalid_location_and_native_picker_failure_are_bounded_and_release_lock(self):
        before = self.snapshot()
        for path in ('relative.gguf', str(Path(self.tmp.name) / 'PRIVATE_MISSING.gguf'),
                     '\\\\server\\private\\file.gguf', 'C:\\' + 'x' * 2049):
            response = await self.post('/models/inspect', {'model_path': path})
            self.assertEqual(response.status_code, 409, response.text)
            self.assertNotIn('PRIVATE_MISSING', response.text)
        with patch.object(local_ui, 'choose_model_file', side_effect=ValueError(
                'The Windows file picker could not finish. Enter the file or folder path instead.')):
            failed = await self.post('/models/browse', {})
            self.assertEqual(failed.status_code, 409, failed.text)
        with patch.object(local_ui, 'choose_model_file', return_value=None):
            recovered = await self.post('/models/browse', {})
            self.assertEqual(recovered.json(), {'status': 'CANCELED'})
        self.assertEqual(self.snapshot(), before)

    async def approve_file_draft(self, path):
        prior = self.editor.latest()
        saved = await self.post('/draft', {'text': 'Use this exact local context.',
            'draft_sha256': prior['draft_sha256'] if prior else '', 'model_path': path})
        self.assertEqual(saved.status_code, 303, saved.text)
        preview = await self.client.get('/preview')
        response = await self.post('/approve', {**{key: self.hidden(preview, key)
            for key in ('draft_id', 'draft_sha256', 'preview_sha256')}, 'confirmation': 'CONFIRM'})
        self.assertEqual(response.status_code, 303, response.text)

    async def test_approved_file_assignment_blocks_ollama_review_and_prior_binding_body(self):
        await self.prepare()
        await self.enable()
        connection = self.editor.ollama._config()
        await self.approve_file_draft(self.model_fixture())
        inspected = list(self.fake.inspections)
        events = self.connection_events()
        response = await self.post('/ollama/review', {'model': 'mistral:latest'})
        self.assertEqual(response.status_code, 409, response.text)
        self.assertEqual(self.fake.inspections, inspected)
        self.assertEqual(self.connection_events(), events)
        self.assertEqual(self.editor.ollama._config(), connection)
        page = await self.client.get('/connections')
        self.assertEqual(page.status_code, 200, page.text)
        self.assertIn('Its runtime adapter is not connected', page.text)
        self.assertIn('There is no Ollama substitution', page.text)
        self.clock.now += timedelta(minutes=1)
        checked = await self.post('/ollama/check', {})
        self.assertEqual(checked.status_code, 200, checked.text)
        self.assertEqual(self.fake.sent, [])
        self.assertFalse(self.editor.ollama.status()['delivery_enabled'])

    async def test_file_approval_switch_during_model_inspection_cannot_admit_destination(self):
        await self.prepare()
        path = self.model_fixture('racing fixture.gguf')
        events = self.connection_events()
        def switch_approval(model):
            # Real save/approval/timing consumers emulate a concurrent owner
            # edit while the fake external runtime inspection is outstanding.
            prior = self.editor.latest()
            draft = self.editor.save_draft_fields({'text': 'Replacement file-bound context.',
                'draft_sha256': prior['draft_sha256'], 'model_path': path,
                'text_origin': 'USER_PASTED'})
            preview = self.editor.content.preview(self.editor.principal,
                draft['draft_id'], draft['draft_sha256'])
            self.editor.content.approve(self.editor.principal, preview,
                confirmed_sha256=preview['preview_sha256'], confirmation='CONFIRM')
            schedule = self.editor.schedule()
            kwargs = {'cadence': 'interval', 'time': '', 'timezone_name': '',
                'expected_digest': schedule['digest'], 'interval_value': '1', 'interval_unit': 'minutes'}
            review = self.editor.scheduler.review(**kwargs)
            self.editor.scheduler.configure(**kwargs, confirmed_review=review['review_sha256'])
            return {'model': model, 'digest': self.fake.digest}
        with patch.object(self.fake, 'inspect', side_effect=switch_approval) as inspection:
            response = await self.post('/ollama/review', {'model': 'mistral:latest'})
        self.assertEqual(response.status_code, 409, response.text)
        inspection.assert_called_once_with('mistral:latest')
        self.assertEqual(self.connection_events(), events)
        self.assertEqual(self.editor.inputs(self.editor.latest())['model_file'], path)
        self.assertFalse(self.editor.ollama.status()['delivery_enabled'])
        self.assertEqual(self.fake.sent, [])


if __name__ == '__main__':
    unittest.main()
