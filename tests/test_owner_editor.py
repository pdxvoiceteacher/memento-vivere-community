"""Owner injection uses actual editor/custody; authentication is tested by the host suite."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
import httpx

from integrations.chatgpt.memento_events.local_ui import LocalEditor, create_editor_app, open_store
from integrations.chatgpt.memento_events.principles import PrincipleContent
from integrations.chatgpt.memento_events.cadence import CadenceScheduler

BASE = 'http://127.0.0.1:8768'

class OwnerEditorTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = open_store(Path(self.tmp.name) / 'state')
        self.principal = {'id': 'OWNER-EDITOR-TEST', 'role': 'custodian', 'credential_version': 1}
        self.profile = 'USER-SELECTED-PROFILE'
        self.content = PrincipleContent(self.store, origin='USER', authorize=lambda p,f,a:
            p == self.principal and f == self.profile and a in ('approve', 'revoke'))
        self.scheduler = CadenceScheduler(self.store, self.principal, self.profile, self.content)
        self.editor = LocalEditor(self.store, 8768, principal=self.principal, profile_id=self.profile,
                                  content=self.content, scheduler=self.scheduler)
        self.app = create_editor_app(self.editor, manage_scheduler=False)
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=self.app, client=('127.0.0.1', 1)), base_url=BASE)
        self.addAsyncCleanup(self.client.aclose)
        await self.client.get('/')

    async def post(self, path, data):
        return await self.client.post(path, data={'csrf': self.editor.csrf, **data}, headers={'Origin':BASE})

    async def test_owner_bound_exact_variable_input_approval_and_revoke(self):
        text = '\n私の入力 🎵\n<specific user text>  '
        response = await self.post('/draft', {'text':text, 'draft_sha256':'', 'source_kind':'', 'reference':'', 'action':''})
        self.assertEqual(response.status_code,303,response.text)
        draft = self.editor.latest()
        self.assertEqual(draft['source']['text'], text)
        preview = self.content.preview(self.principal,draft['draft_id'],draft['draft_sha256'])
        self.assertEqual(preview['owner_id'],self.principal['id'])
        self.assertEqual(preview['profile_id'],self.profile)
        page = await self.client.get('/preview')
        self.assertIn('configured authenticated owner', page.text)
        self.assertNotIn('No account sign-in', page.text)
        response = await self.post('/approve', {k:preview[k] for k in ('draft_id','draft_sha256','preview_sha256')} | {'confirmation':'CONFIRM'})
        self.assertEqual(response.status_code,303,response.text)
        self.assertEqual(self.editor.head()['actor'],self.principal['id'])
        response = await self.post('/revoke', {'approval_sha256':self.editor.head()['digest']})
        self.assertEqual(response.status_code,303,response.text)
        self.assertEqual(self.editor.head()['kind'],'MEMENTO_PRINCIPLES_REVOKED')

    async def test_owner_cannot_be_selected_in_form_and_guards_preserved(self):
        response = await self.post('/draft', {'text':'arbitrary', 'draft_sha256':'', 'owner_id':'someone-else'})
        self.assertEqual(response.status_code,409)
        self.assertIsNone(self.editor.latest())
        response = await self.client.get('/',headers={'Host':'remote.example'})
        self.assertEqual(response.status_code,403)
        async with self.app.router.lifespan_context(self.app):
            self.assertFalse(self.scheduler.running)

    async def test_owner_mode_does_not_offer_local_only_setup(self):
        page = await self.client.get('/')
        self.assertIn('Write approved guidance for your authorized receiver.', page.text)
        self.assertNotIn('Let your local model respond.', page.text)
        self.assertNotIn('aria-label="Reminder setup"', page.text)
        self.assertNotIn('href="/connections"', page.text)
        self.assertNotIn('AI agent guide', page.text)
        for path in ('/AGENTS.md', '/agent-guide'):
            self.assertEqual((await self.client.get(path)).status_code, 404)
        self.assertIsNone(self.editor._ollama)

    async def test_partial_or_mismatched_host_binding_rejected(self):
        with self.assertRaisesRegex(ValueError,'COMPLETE_EDITOR_OWNER_BINDING_REQUIRED'):
            LocalEditor(self.store,8768,principal=self.principal)
        wrong = CadenceScheduler(self.store,dict(self.principal,id='OTHER'),self.profile,self.content)
        with self.assertRaisesRegex(ValueError,'EDITOR_RUNTIME_BINDING_MISMATCH'):
            LocalEditor(self.store,8768,principal=self.principal,profile_id=self.profile,content=self.content,scheduler=wrong)

    async def test_owner_tick_cancellation_drains_inflight_work(self):
        import asyncio
        import threading
        started, release, finished = threading.Event(), threading.Event(), threading.Event()
        def tick():
            started.set()
            if not release.wait(2):
                raise TimeoutError('TEST_WORKER_NOT_RELEASED')
            finished.set()
        self.scheduler.tick = tick
        task = asyncio.create_task(self.editor.tick_cadence())
        self.assertTrue(await asyncio.to_thread(started.wait, 1))
        task.cancel()
        await asyncio.sleep(0)
        self.assertFalse(task.done())
        task.cancel()
        await asyncio.sleep(0)
        self.assertFalse(task.done())
        self.assertFalse(finished.is_set())
        release.set()
        with self.assertRaises(asyncio.CancelledError):
            await task
        self.assertTrue(finished.is_set())

    async def test_same_owner_profiles_do_not_cross_select_or_mutate(self):
        self.assertEqual((await self.post('/draft', {'text':'First profile only', 'draft_sha256':''})).status_code,303)
        first = self.editor.latest()
        other_profile = 'OTHER-PROFILE'
        content = PrincipleContent(self.store, origin='USER', authorize=lambda p,f,a:
            p == self.principal and f == other_profile and a in ('approve','revoke'))
        scheduler = CadenceScheduler(self.store,self.principal,other_profile,content)
        other = LocalEditor(self.store,8768,principal=self.principal,profile_id=other_profile,content=content,scheduler=scheduler)
        app = create_editor_app(other,manage_scheduler=False)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app,client=('127.0.0.1',1)),base_url=BASE) as client:
            await client.get('/')
            response = await client.post('/draft',data={'csrf':other.csrf,'text':'Second profile private text','draft_sha256':''},headers={'Origin':BASE})
            self.assertEqual(response.status_code,303,response.text)
        second = other.latest()
        self.assertNotEqual(first['draft_id'],second['draft_id'])
        self.assertEqual(self.editor.latest()['draft_id'],first['draft_id'])
        self.assertNotIn('Second profile private text',(await self.client.get('/')).text)
        other_preview = content.preview(self.principal,second['draft_id'],second['draft_sha256'])
        response = await self.post('/approve',{k:other_preview[k] for k in ('draft_id','draft_sha256','preview_sha256')} | {'confirmation':'CONFIRM'})
        self.assertEqual(response.status_code,403)
        self.assertIsNone(self.editor.head())
        response = await self.post('/draft',{'text':'First profile updated','draft_sha256':first['draft_sha256']})
        self.assertEqual(response.status_code,303,response.text)
        self.assertEqual(self.editor.latest()['draft_id'],first['draft_id'])
        self.assertEqual(other.latest()['source']['text'],'Second profile private text')
