"""Scripted UI actions over real native custody; no browser, login or delivery proof."""
import asyncio
import os
from contextlib import closing
from html import unescape, escape
from pathlib import Path
import re
import socket
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import httpx

from .local_ui import create_app, PRINCIPAL, PROFILE, SCHEDULE_KIND
from .principles import APPROVED, REVOKED

BASE = 'http://127.0.0.1:8768'
TEXT = '\nMy chosen words.  \nCafé 🎵\n<script>alert("data only")</script>'


class LocalUITests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / 'state'
        self.app = create_app(self.root)
        self.editor = self.app.state.editor
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=self.app, client=('127.0.0.1', 9)), base_url=BASE)
        self.addAsyncCleanup(self.client.aclose)
        self.connect = patch.object(socket.socket, 'connect', side_effect=AssertionError('NO_NETWORK'))
        self.bind = patch.object(socket.socket, 'bind', side_effect=AssertionError('NO_LISTENER'))
        self.connect.start(); self.bind.start()
        self.addCleanup(self.connect.stop); self.addCleanup(self.bind.stop)
        self.home = await self.client.get('/')

    def hidden(self, response, name):
        return unescape(re.search(r'name="' + name + r'" value="([^"]*)"', response.text).group(1))

    async def post(self, path, fields, **kwargs):
        return await self.client.post(path, data={'csrf': self.editor.csrf, **fields}, headers={'Origin': BASE}, **kwargs)

    async def confirm_schedule(self, fields):
        preview = await self.post('/schedule-preview', fields)
        if preview.status_code != 200:
            return preview
        return await self.post('/schedule', {**fields,
            'review_sha256': self.hidden(preview, 'review_sha256'), 'confirmation': 'CONFIRM'})

    async def draft(self, text=TEXT):
        prior = self.editor.latest()
        response = await self.post('/draft', {'text': text, 'draft_sha256': prior['draft_sha256'] if prior else ''})
        self.assertEqual(response.status_code, 303, response.text)
        return await self.client.get('/preview')

    def approve_fields(self, preview):
        return {**{key: self.hidden(preview, key) for key in ('draft_id', 'draft_sha256', 'preview_sha256')}, 'confirmation': 'CONFIRM'}

    async def approve(self, preview=None):
        preview = preview or await self.draft()
        response = await self.post('/approve', self.approve_fields(preview))
        self.assertEqual(response.status_code, 303, response.text)
        return self.editor.head()

    async def test_blank_entry_security_headers_and_no_assets_outside_origin(self):
        self.assertEqual(self.home.status_code, 200)
        self.assertIn('Memento Vivere', self.home.text)
        from .editor_help import DEFAULT_GUIDANCE
        self.assertIn(escape('\n\n'.join(DEFAULT_GUIDANCE.splitlines())), self.home.text)
        self.assertIn('No account sign-in', self.home.text)
        self.assertIn('On this computer', self.home.text)
        self.assertIn('<script src="/editor-help.js" defer></script>', self.home.text)
        self.assertNotIn('<script>', self.home.text)
        self.assertIn("frame-ancestors 'none'", self.home.headers['content-security-policy'])
        self.assertEqual(self.home.headers['referrer-policy'], 'same-origin')
        self.assertEqual(self.home.headers['cache-control'], 'no-store')
        self.assertEqual((await self.client.get('/style.css')).status_code, 200)
        self.assertIsNone(self.editor.latest())

    async def test_shared_workspace_shell_keeps_local_capability_boundaries(self):
        page = self.home.text
        for fragment in ('class="topbar"', 'Memento <em>Vivere</em>',
                         'class="appearance-control"', 'Local workspace',
                         'Your workspace', 'Your saved guidance.',
                         '<h1>Guidance for your assistant</h1>',
                         'Saving or approving does not start delivery.',
                         'No account sign-in or connected ChatGPT delivery.',
                         'This editor checks reminder times only while it is open. A separately running receiver may keep checking after you close it.'):
            self.assertIn(fragment, page)
        self.assertEqual(page.count('<main '), 1)
        self.assertEqual(page.count('id="main-content"'), 1)
        self.assertIn('<nav class="primary-nav" aria-label="Editor navigation">', page)
        for target in ('href="/"', 'href="/#timing"', 'href="/deliveries"'):
            self.assertIn(target, page)
        self.assertNotIn('Sign in', page)
        self.assertIsNone(self.editor.latest())
        self.assertIsNone(self.editor.head())
        self.assertIsNone(self.editor.schedule())
        style = (await self.client.get('/style.css')).text
        self.assertIn('Georgia,serif', style)
        self.assertIn('html[data-theme=dark]', style)
        self.assertIn('@media(max-width:900px)', style)
        self.assertIn('.appearance-control select{width:auto}', style)
        self.assertIn('.grid{display:grid;grid-template-columns:minmax(0,1fr)', style)

    async def test_plain_workflow_retains_optional_inputs_and_timing_contract(self):
        page = self.home.text
        for text in ('Write your note', 'Preview and approve', 'Choose reminder timing',
                     'Check delivery status', '<label for="text">Your note</label>',
                     '<details id="feedback-settings">', '<details id="optional-input">',
                     '<details id="record-browser" open>', 'ChatGPT delivery is not connected here.'):
            self.assertIn(text, page)
        self.assertNotIn('Behavioral invariants', page)
        self.assertNotIn('data-help="guidance-help"', page)
        self.assertLess(page.index('Save &amp; preview'), page.index('id="optional-input"'))
        for field in ('hourly_minute', 'interval_value', 'interval_unit', 'once_at', 'time', 'timezone'):
            self.assertIn('name="' + field + '"', page)
        for modes in ('hourly_wall', 'interval', 'once', 'daily', 'daily hourly_wall'):
            self.assertIn('data-timing-modes="' + modes + '"', page)
        self.assertIn('<noscript>', page)
        self.assertIsNone(self.editor.latest())
        self.assertIsNone(self.editor.head())
        self.assertIsNone(self.editor.schedule())
        self.assertFalse(any(ord(c) < 32 and c not in '\n\r\t' for c in page))

    async def test_plain_status_distinguishes_saved_approved_and_edited(self):
        self.assertIn('Start by editing your note', self.home.text)
        preview = await self.draft('Ask before making commitments.')
        page = (await self.client.get('/')).text
        self.assertIn('Draft saved. Next: preview and approve it.', page)
        self.assertIn('href="/preview">Preview saved draft', page)
        await self.approve(preview)
        page = (await self.client.get('/')).text
        self.assertIn('This version is approved.', page)
        self.assertNotIn('Unsent', page)
        await self.draft('Check important decisions with me first.')
        page = (await self.client.get('/')).text
        self.assertIn('Your edited draft needs approval.', page)
        self.assertIn('The earlier approved version is unchanged.', page)

    async def test_delivery_page_explains_receipt_without_claiming_it(self):
        page = (await self.client.get('/deliveries')).text
        self.assertIn('<h2>Delivery status</h2>', page)
        self.assertIn('A scheduled time is not proof of receipt.', page)
        self.assertIn('No reminder check has been recorded yet.', page)
        self.assertNotIn('Delivered successfully', page)

    async def test_generic_input_help_never_promotes_or_prefills(self):
        response = await self.client.get('/continuity')
        self.assertEqual(response.status_code, 404)
        self.assertNotIn('CORE BEHAVIORAL INVARIANTS', self.home.text)
        for field in ('source_kind', 'reference'):
            self.assertRegex(self.home.text, 'name="' + field + '"[^>]*value=""')
        self.assertIsNone(self.editor.latest())
        self.assertIsNone(self.editor.head())

    async def test_optional_generic_inputs_share_exact_approval_and_revisions(self):
        inputs = {'source_kind': 'My own source type', 'reference': 'folder/document #17', 'action': ''}
        response = await self.post('/draft', {'text': TEXT, 'draft_sha256': '', **inputs})
        self.assertEqual(response.status_code, 303)
        preview = await self.client.get('/preview')
        self.assertIn('folder/document #17', preview.text)
        self.assertIsNone(self.editor.head())
        head = await self.approve(preview)
        self.assertEqual(head['details']['user_input'], inputs)
        self.assertEqual(self.editor.latest()['source']['text'], TEXT)
        prior = self.editor.latest()
        response = await self.post('/draft', {'text': TEXT, 'draft_sha256': prior['draft_sha256'], **{**inputs, 'reference': 'another non-URL source'}})
        self.assertEqual(response.status_code, 303)
        self.assertEqual(self.editor.head()['digest'], head['digest'])
        self.assertNotEqual(self.editor.latest()['draft_sha256'], prior['draft_sha256'])
        self.assertEqual((await self.post('/approve', self.approve_fields(preview))).status_code, 409)
        updated = await self.approve(await self.client.get('/preview'))
        self.assertNotEqual(updated['digest'], head['digest'])
        self.assertEqual(updated['details']['user_input']['reference'], 'another non-URL source')

    async def test_real_source_preview_explicit_approval_and_escaped_text(self):
        preview = await self.draft()
        self.assertIsNone(self.editor.head())
        self.assertIn('&lt;script&gt;', preview.text)
        self.assertNotIn('<script>', preview.text)
        # Extra first newline counteracts the HTML pre/textarea leading-LF rule.
        self.assertIn('<pre id="exact-preview">\n\nMy chosen words.', preview.text)
        head = await self.approve(preview)
        self.assertEqual(head['kind'], APPROVED)
        native = self.editor.latest()
        self.assertEqual(native['source']['text'], TEXT)
        self.assertEqual(native['source']['origin']['kind'], 'USER_PASTED')
        self.assertEqual(head['details']['approval_origin'], 'USER')
        home = await self.client.get('/')
        self.assertIn('Approved note', home.text)
        with closing(self.editor.store.connect()) as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM profiles').fetchone()[0], 0)
            self.assertEqual(db.execute('SELECT COUNT(*) FROM requests').fetchone()[0], 0)

    async def test_edit_keeps_old_approval_until_explicit_replacement(self):
        old = await self.approve()
        preview = await self.draft('Entirely different text.')
        self.assertEqual(self.editor.head()['digest'], old['digest'])
        self.assertIn('earlier version remains approved', (await self.client.get('/')).text)
        current = await self.approve(preview)
        self.assertNotEqual(old['digest'], current['digest'])
        self.assertEqual(current['details']['text_sha256'], self.editor.latest()['source_ref']['source_sha256'])

    async def test_revoke_and_repeat_do_not_reapprove_or_erase_history(self):
        head = await self.approve()
        fields = {'approval_sha256': head['digest']}
        self.assertEqual((await self.post('/revoke', fields)).status_code, 303)
        revoked = self.editor.head()
        self.assertEqual(revoked['kind'], REVOKED)
        self.assertEqual((await self.post('/revoke', fields)).status_code, 303)
        self.assertEqual(revoked['digest'], self.editor.head()['digest'])
        self.assertEqual(self.editor.latest()['source']['text'], TEXT)
        self.assertIn('No approved note yet.', (await self.client.get('/')).text)

    async def test_stale_preview_cannot_approve_edited_draft(self):
        stale = await self.draft()
        await self.draft('A changed draft')
        self.assertEqual((await self.post('/approve', self.approve_fields(stale))).status_code, 409)
        self.assertIsNone(self.editor.head())

    async def test_old_approval_form_cannot_reactivate_revoked_version(self):
        preview = await self.draft()
        head = await self.approve(preview)
        await self.post('/revoke', {'approval_sha256': head['digest']})
        self.assertEqual((await self.post('/approve', self.approve_fields(preview))).status_code, 409)
        self.assertEqual(self.editor.head()['kind'], REVOKED)

    async def test_no_implicit_confirmation_tampering_and_double_click(self):
        preview = await self.draft()
        fields = self.approve_fields(preview)
        self.assertEqual((await self.post('/approve', {**fields, 'confirmation': ''})).status_code, 409)
        self.assertEqual((await self.post('/approve', {**fields, 'preview_sha256': '0' * 64})).status_code, 409)
        first = await self.approve(preview)
        # Repeated submission is safely rejected; no second approval is retained.
        self.assertEqual((await self.post('/approve', fields)).status_code, 409)
        self.assertEqual(self.editor.head()['digest'], first['digest'])

    async def test_stale_editor_does_not_overwrite_newer_text(self):
        await self.draft('Newer text')
        response = await self.post('/draft', {'text': 'Stale overwrite', 'draft_sha256': ''})
        self.assertEqual(response.status_code, 409)
        self.assertEqual(self.editor.latest()['source']['text'], 'Newer text')

    async def test_schedule_is_durable_configuration_not_delivery(self):
        fields = {'cadence': 'daily', 'time': '17:45', 'timezone': 'UTC', 'schedule_sha256': ''}
        self.assertEqual((await self.confirm_schedule(fields)).status_code, 303)
        schedule = self.editor.schedule()
        self.assertEqual(schedule['kind'], SCHEDULE_KIND)
        self.assertEqual(schedule['details']['status'], 'SCHEDULED_LOCAL')
        self.assertFalse(self.editor.scheduler.running)
        self.assertFalse(schedule['details']['delivery_connected'])
        self.assertEqual((await self.confirm_schedule(fields)).status_code, 409)
        self.assertEqual(self.editor.schedule()['digest'], schedule['digest'])
        self.assertIn('Reminder checks: Stopped', (await self.client.get('/')).text)

    async def test_restart_retains_draft_approval_schedule_not_browser_session(self):
        head = await self.approve()
        await self.confirm_schedule({'cadence': 'hourly', 'time': '09:00', 'timezone': 'UTC', 'schedule_sha256': ''})
        second = create_app(self.root).state.editor
        self.assertEqual(second.latest()['source']['text'], TEXT)
        self.assertEqual(second.head()['digest'], head['digest'])
        self.assertEqual(second.schedule()['digest'], self.editor.schedule()['digest'])
        self.assertNotEqual(second.csrf, self.editor.csrf)

    async def test_csrf_origin_host_fetch_and_peer_guards(self):
        fields = {'csrf': self.editor.csrf, 'text': 'No', 'draft_sha256': ''}
        for headers in ({}, {'Origin': 'http://evil.example'}, {'Origin': BASE, 'Host': 'evil.example'}, {'Origin': BASE, 'Sec-Fetch-Site': 'cross-site'}):
            self.assertEqual((await self.client.post('/draft', data=fields, headers=headers)).status_code, 403)
        self.assertEqual((await self.post('/draft', {**fields, 'csrf': 'wrong'})).status_code, 403)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=self.app, client=('198.51.100.1', 9)), base_url=BASE) as other:
            self.assertEqual((await other.get('/')).status_code, 403)
        self.assertIsNone(self.editor.latest())

    async def test_missing_cookie_and_expired_session_reject(self):
        self.client.cookies.clear()
        self.assertEqual((await self.post('/draft', {'text': 'No', 'draft_sha256': ''})).status_code, 403)
        self.assertIsNone(self.editor.latest())

    async def test_invalid_unicode_empty_oversized_and_unknown_fields_reject(self):
        for text in ('', '   ', 'e\u0301', 'x' * 8193, '🎵' * 2049):
            self.assertEqual((await self.post('/draft', {'text': text, 'draft_sha256': ''})).status_code, 409)
        self.assertEqual((await self.post('/draft', {'text': 'No', 'draft_sha256': '', 'path': '/tmp/other'})).status_code, 409)
        self.assertIsNone(self.editor.latest())

    async def test_invalid_schedule_and_path_routes_reject(self):
        for change in ({'cadence': 'every-second'}, {'time': '25:00'}, {'timezone': '../../etc/passwd'}):
            fields = {'cadence': 'daily', 'time': '09:00', 'timezone': 'UTC', 'schedule_sha256': '', **change}
            self.assertEqual((await self.confirm_schedule(fields)).status_code, 409)
        self.assertIsNone(self.editor.schedule())
        self.assertEqual((await self.client.get('/admission.sqlite3')).status_code, 404)
        self.assertEqual((await self.client.get('/approve')).status_code, 405)

    async def test_private_directory_required_and_synthetic_gate_separate(self):
        self.assertEqual(PROFILE, 'MEMENTO-LOCAL-ONLY')
        shared = Path(self.tmp.name) / 'shared'; shared.mkdir(mode=0o755)
        if os.name != 'nt':  # POSIX mode bits; Windows host ACL admission has its own runner.
            with self.assertRaisesRegex(ValueError, 'private'):
                create_app(shared)
        with self.assertRaises(ValueError):
            create_app(self.root, port=80)
        with self.assertRaises(PermissionError):
            self.editor.content.event(PRINCIPAL, PROFILE, occurrence_id='test', occurred_at='2026-11-05T00:00:00Z')


if __name__ == '__main__':
    unittest.main()
