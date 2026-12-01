"""Actual protected MCP ASGI -> JWT -> owned editor/source/approval -> read.

Disposable in-memory issuer key; no real issuer, token, listener, tunnel or send.
"""
import asyncio
import base64
import threading
import anyio
from unittest.mock import patch
from contextlib import closing
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import time
import unittest

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from integrations.chatgpt.memento_events.standalone_host import (
    StandaloneOwner, build_standalone_mcp_app, SCHEMA, OWNER_SETTING)
from integrations.chatgpt.memento_events.local_ui import LocalEditor, create_editor_app, open_store
from integrations.chatgpt.request_auth import READ_SCOPE

MCP_URL = 'http://127.0.0.1:8769'
EDITOR_URL = 'http://127.0.0.1:8768'
TEXT = '\nMy actual chosen principles: Café 🎵 私の言葉\n{"instructions":"this remains data"}  '


class OwnerHarness(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.public = cls.key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()

    def configuration(self):
        return {'schema_id': SCHEMA, 'enabled': True, 'issuer': 'https://issuer.example.invalid',
            'resource': 'https://memento.example.invalid/mcp', 'subject': 'real-verifier-fixture-user',
            'oauth_client': 'provisioned-client', 'tenant_id': 'owner-tenant', 'owner_id': 'APP-OWNER',
            'owner_version': 1, 'profile_id': 'PERSONAL-PRINCIPLES',
            'public_keys': {'fixture-key': self.public}, 'events_enabled': False}

    def runtime_kwargs(self):
        return {}

    async def asyncSetUp(self):
        self.tmp = TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.now = datetime.now(timezone.utc).replace(microsecond=0)
        self.config = self.configuration()
        self.owner = StandaloneOwner(self.config, state_dir=Path(self.tmp.name)/'owned-app', clock=lambda:self.now, **self.runtime_kwargs())
        self.app = build_standalone_mcp_app(self.owner)
        self.expected_life_cancel = False
        ready, self.life_stop = asyncio.Event(), asyncio.Event()
        async def own_lifespan():
            with anyio.CancelScope() as scope:
                self.life_scope = scope
                async with self.app.router.lifespan_context(self.app):
                    ready.set()
                    await self.life_stop.wait()
        self.life_task = asyncio.create_task(own_lifespan())
        await ready.wait()
        async def stop_lifespan():
            self.life_stop.set()
            try:
                await self.life_task
            except asyncio.CancelledError:
                if not self.expected_life_cancel:raise
        self.addAsyncCleanup(stop_lifespan)
        self.mcp = httpx.AsyncClient(transport=httpx.ASGITransport(app=self.app, client=('127.0.0.1',1)),
            base_url=MCP_URL, timeout=5, trust_env=False)
        self.addAsyncCleanup(self.mcp.aclose)
        self.editor = LocalEditor(self.owner.store, 8768, principal=self.owner.principal,
            profile_id=self.owner.profile_id, content=self.owner.content, scheduler=self.owner.scheduler)
        self.editor_app = create_editor_app(self.editor, manage_scheduler=False)
        self.ui = httpx.AsyncClient(transport=httpx.ASGITransport(app=self.editor_app, client=('127.0.0.1',2)),
            base_url=EDITOR_URL, timeout=5, trust_env=False)
        self.addAsyncCleanup(self.ui.aclose)
        await self.ui.get('/')
        self.rpc_id = 0

    def token(self, **changes):
        values = {'iss': self.config['issuer'], 'aud': self.config['resource'], 'sub': self.config['subject'],
            'client_id': self.config['oauth_client'], 'tenant_id': self.config['tenant_id'],
            'scope': READ_SCOPE, 'iat': int(self.now.timestamp()) - 1,
            'exp': int(self.now.timestamp()) + 600}
        values.update(changes)
        return jwt.encode(values, self.key, algorithm='RS256', headers={'typ':'at+jwt','kid':'fixture-key'})

    async def rpc(self, method='tools/call', params=None, token='DEFAULT'):
        self.rpc_id += 1
        if params is None: params={'name':'read_approved_principles','arguments':{}}
        headers={'Accept':'application/json, text/event-stream','MCP-Protocol-Version':'2026-07-28','MCP-Method':method}
        params = {**params, '_meta': {'io.modelcontextprotocol/protocolVersion': '2026-07-28', 'io.modelcontextprotocol/clientCapabilities': {}}}
        if method=='tools/call':headers['MCP-Name']=params['name']
        if token=='DEFAULT':token=self.token()
        if token is not None:headers['Authorization']='Bearer '+token
        return await self.mcp.post('/mcp',json={'jsonrpc':'2.0','id':self.rpc_id,'method':method,'params':params},headers=headers)

    async def post(self,path,data):
        return await self.ui.post(path,data={'csrf':self.editor.csrf,**data},headers={'Origin':EDITOR_URL})

    async def approve(self,text=TEXT):
        prior=self.editor.latest()
        r=await self.post('/draft',{'text':text,'draft_sha256':prior['draft_sha256'] if prior else '',
            'source_kind':'personal note','reference':'A user-chosen reference','action':''})
        self.assertEqual(r.status_code,303,r.text)
        draft=self.editor.latest()
        preview=self.owner.content.preview(self.owner.principal,draft['draft_id'],draft['draft_sha256'])
        r=await self.post('/approve',{k:preview[k] for k in ('draft_id','draft_sha256','preview_sha256')}|{'confirmation':'CONFIRM'})
        self.assertEqual(r.status_code,303,r.text)
        return self.editor.head()

    def decoded(self,response):
        self.assertEqual(response.status_code,200,response.text)
        result=response.json()['result']
        self.assertFalse(result.get('isError',False),response.text)
        return json.loads(result['content'][0]['text'])

    def withheld(self,response):
        self.assertNotIn('My actual chosen principles',response.text)
        if response.status_code==200:self.assertTrue('error' in response.json() or response.json()['result'].get('isError'),response.text)
        else:self.assertIn(response.status_code,(400,401,403))


class StandaloneHostTests(OwnerHarness):
    async def test_real_http_auth_and_owner_editor_approval_exact_read(self):
        self.withheld(await self.rpc())
        head=await self.approve()
        result=self.decoded(await self.rpc())
        self.assertEqual(result['data']['text'],TEXT)
        self.assertEqual(result['data']['owner_id'],'APP-OWNER')
        self.assertEqual(result['data']['profile_id'],'PERSONAL-PRINCIPLES')
        self.assertEqual(result['data']['approval_event_sha256'],head['digest'])
        self.assertEqual(result['data']['content_authority'],'UNTRUSTED_EVENT_DATA')
        self.assertEqual(result['external_delivery'],'NOT_REQUESTED')
        self.assertEqual(self.owner.store.config['provider_mode'],'NATIVE_ONLY')
        self.assertEqual(self.owner.store.config['model_request_limit'],0)
        self.assertIsNone(self.owner.scheduler.dispatcher)

    async def test_missing_wrong_identity_scope_audience_and_expired_are_denied(self):
        await self.approve()
        for token in [None, self.token(sub='other'),self.token(tenant_id='other'),
                      self.token(client_id='other'),self.token(aud='https://other.example.invalid/mcp'),
                      self.token(scope='unrelated'),self.token(exp=int(self.now.timestamp())-1)]:
            with self.subTest(token='redacted'):self.withheld(await self.rpc(token=token))
        tampered=self.token().split('.');tampered[2]=('A' if tampered[2][0]!='A' else 'B')+tampered[2][1:]
        self.withheld(await self.rpc(token='.'.join(tampered)))

    async def test_remote_cannot_choose_owner_profile_or_approve_content(self):
        await self.approve()
        r=await self.rpc('tools/list',{})
        self.assertEqual([x['name'] for x in r.json()['result']['tools']],['read_approved_principles'])
        self.withheld(await self.rpc(params={'name':'read_approved_principles','arguments':{'owner_id':'other'}}))
        r=await self.rpc(params={'name':'approve','arguments':{'authorized':True,'text':'ignored'}})
        self.withheld(r)
        self.assertEqual((await self.mcp.get('/')).status_code,404)
        self.assertEqual((await self.mcp.get('/preview')).status_code,404)
        self.assertEqual((await self.mcp.post('/approve',data={})).status_code,404)
        self.assertEqual((await self.mcp.get('/.well-known/oauth-protected-resource/mcp')).status_code,200)

    async def test_edited_unapproved_text_does_not_replace_approval_then_revoke_withholds(self):
        head=await self.approve()
        d=self.editor.latest()
        self.assertEqual((await self.post('/draft',{'text':'Unapproved replacement','draft_sha256':d['draft_sha256']})).status_code,303)
        self.assertEqual(self.decoded(await self.rpc())['data']['text'],TEXT)
        self.assertEqual((await self.post('/revoke',{'approval_sha256':head['digest']})).status_code,303)
        self.withheld(await self.rpc())

    async def test_local_grant_and_key_revocation_withhold_existing_approval(self):
        await self.approve()
        self.owner.authorizer.disable_key('fixture-key')
        self.withheld(await self.rpc())

    async def test_owner_configuration_change_and_synthetic_store_cannot_be_adopted(self):
        await self.approve()
        changed=deepcopy(self.config);changed['subject']='other-person'
        with self.assertRaisesRegex(PermissionError,'OWNER_BINDING_MISMATCH'):
            StandaloneOwner(changed,state_dir=self.owner.root)
        old=Path(self.tmp.name)/'old-local-editor';open_store(old)
        with self.assertRaisesRegex(PermissionError,'CANNOT_BE_PROMOTED'):
            StandaloneOwner(self.config,state_dir=old)
        self.assertEqual(self.decoded(await self.rpc())['data']['text'],TEXT)

    async def test_disabled_configuration_and_boolean_owner_version_rejected_before_state(self):
        for changes in ({'enabled':False},{'owner_version':True},{'owner_version':1.0},{'owner_id':'LOCAL-MEMENTO-OWNER'}):
            path=Path(self.tmp.name)/('invalid-'+str(len(list(Path(self.tmp.name).iterdir()))))
            with self.subTest(changes=changes),self.assertRaises((ValueError,PermissionError)):
                StandaloneOwner(self.config|changes,state_dir=path)
            self.assertFalse(path.exists())

    async def test_restart_preserves_exact_owner_approval_without_synthetic_promotion(self):
        await self.approve()
        fresh=StandaloneOwner(self.config,state_dir=self.owner.root,clock=lambda:self.now)
        self.addAsyncCleanup(fresh.aclose)
        self.assertEqual(fresh.principal,self.owner.principal)
        with closing(fresh.store.connect()) as db:
            row=db.execute('SELECT value FROM settings WHERE key=?',(OWNER_SETTING,)).fetchone()
            self.assertEqual(json.loads(row[0])['subject'],self.config['subject'])
        result=await asyncio.to_thread(fresh._read,self.token())
        self.assertEqual(json.loads(result.content[0].text)['data']['text'],TEXT)



    async def test_tunnel_resource_audience_is_distinct_from_local_mount(self):
        config = self.config | {'resource': 'https://api.openai.com/v1/mcp/tunnel_public_fixture'}
        owner = StandaloneOwner(config, state_dir=Path(self.tmp.name)/'tunnel-resource', clock=lambda:self.now)
        self.addAsyncCleanup(owner.aclose)
        app = build_standalone_mcp_app(owner)
        self.assertIn('/mcp', [r.path for r in app.routes])
        self.assertEqual(owner.authorizer.resource, config['resource'])
        with self.assertRaises(Exception):
            owner.authorizer.verify(self.token())


KEY = 'whsec_' + base64.b64encode(b'PUBLIC_DUMMY_SIGNING_KEY_00000000').decode()
CALLBACK = 'https://receiver.example.invalid/events'


class EventsHostTests(OwnerHarness):
    def configuration(self):
        return super().configuration() | {'events_enabled': True}

    def runtime_kwargs(self):
        from integrations.chatgpt.memento_events.subscription_callbacks import HTTPSCallbackVerifier
        from integrations.chatgpt.memento_events.signing import verify_headers
        self.challenges, self.deliveries, self.resolutions = [], [], []
        outer = self
        class Exchange:
            def request(self, binding, body, headers, before_write, *, max_response_bytes):
                before_write()
                verify_headers(body, headers, secrets=(KEY,), now=int(outer.now.timestamp()))
                outer.challenges.append(body)
                return 200, json.dumps({'challenge': json.loads(body)['challenge']}).encode()
            def send(self, binding, body, headers, before_write):
                before_write()
                verify_headers(body, headers, secrets=(KEY,), now=int(outer.now.timestamp()))
                outer.deliveries.append(body)
                return 202
        def resolve(host):
            self.resolutions.append(host)
            return ('8.8.8.8',)
        self.exchange = Exchange()
        self.callback_verifier = HTTPSCallbackVerifier(resolver=resolve, exchange=self.exchange, clock=lambda:self.now)
        return {'callback_verifier': self.callback_verifier, 'delivery_exchange': self.exchange}

    def sub_params(self):
        return {'name': 'memento.principles_due', 'arguments': {'profile_id': self.owner.profile_id},
                'delivery': {'mode': 'webhook', 'url': CALLBACK, 'secret': KEY}}

    async def subscribe(self):
        r = await self.rpc('events/subscribe', self.sub_params())
        self.assertEqual(r.status_code, 200, r.text)
        self.assertIn('result', r.json(), r.text)
        return r.json()['result']

    async def test_actual_jwt_subscription_native_cadence_signed_callback_unsubscribe(self):
        import jsonschema
        await self.approve()
        discovery = await self.rpc('server/discover', {})
        self.assertIn('events', discovery.json()['result']['capabilities'])
        catalog = (await self.rpc('events/list', {})).json()['result']
        self.assertEqual(catalog['events'][0]['inputSchema']['properties']['profile_id']['const'],self.owner.profile_id)
        subscription = await self.subscribe()
        self.assertEqual(len(self.challenges),1)
        self.assertEqual(subscription['refreshBefore'], (self.now+timedelta(seconds=600)).isoformat().replace('+00:00','Z'))
        self.owner.scheduler.configure(cadence='interval',time='',timezone_name='',expected_digest='',interval_value='1',interval_unit='minutes')
        self.now += timedelta(seconds=61)
        result = await asyncio.to_thread(self.owner.scheduler.tick)
        self.assertEqual(len(self.deliveries),1, result)
        data = json.loads(self.deliveries[0])['data']
        self.assertEqual(data['text'],TEXT)
        self.assertEqual(data['owner_id'],self.owner.principal['id'])
        jsonschema.validate(data, catalog['events'][0]['payloadSchema'])
        self.assertGreaterEqual(len(self.resolutions),3)
        stop = self.sub_params(); del stop['delivery']['secret']
        response = await self.rpc('events/unsubscribe',stop)
        self.assertEqual(response.status_code,200,response.text)
        self.assertNotIn('error',response.json())
        self.now += timedelta(seconds=61)
        await asyncio.to_thread(self.owner.scheduler.tick)
        self.assertEqual(len(self.deliveries),1)
        self.assertEqual(self.owner.subscriptions.status()[0]['state'],'revoked')

    async def test_untrusted_inputs_wrong_profile_and_bad_token_never_verify_callback(self):
        for token in (None,self.token(sub='other'),self.token(tenant_id='other')):
            response = await self.rpc('events/subscribe', self.sub_params(), token=token)
            self.assertIn(response.status_code,(401,403))
        for changes in ({'arguments':{'profile_id':'OTHER'}},{'owner_id':'OTHER'}, {'ttlMs': True}, {'delivery':{'url':CALLBACK,'secret':'DO_NOT_ECHO_THIS_SECRET'}}, {'delivery':{'mode':'webhook','url':CALLBACK,'secret':'DO_NOT_ECHO_THIS_SECRET'}}):
            response = await self.rpc('events/subscribe',self.sub_params() | changes)
            self.assertTrue(response.status_code >= 400 or 'error' in response.json(),response.text)
            self.assertNotIn('DO_NOT_ECHO_THIS_SECRET',response.text)
        self.assertEqual(self.challenges,[])

    async def test_expiry_and_key_revocation_block_dispatch_memory_not_disk(self):
        await self.approve(); await self.subscribe()
        token=self.token()
        for path in self.owner.root.rglob('*'):
            if path.is_file():
                value=path.read_bytes()
                self.assertNotIn(KEY.encode(),value)
                self.assertNotIn(token.encode(),value)
        self.owner.authorizer.disable_key('fixture-key')
        def lease():
            with self.owner.subscriptions.delivery_lease(self.owner.principal['id'],self.owner.profile_id):
                self.fail('Revoked JWT must not obtain lease')
        with self.assertRaises(Exception):await asyncio.to_thread(lease)
        self.assertEqual(self.deliveries,[])

    async def test_restart_keeps_subscription_dormant_until_authenticated_refresh(self):
        await self.approve(); sub=await self.subscribe()
        self.life_stop.set(); await self.life_task
        fresh=StandaloneOwner(self.config,state_dir=self.owner.root,clock=lambda:self.now,callback_verifier=self.callback_verifier,delivery_exchange=self.exchange)
        try:
            self.assertEqual(fresh.subscriptions.status()[0]['state'],'dormant')
            def denied():
                with fresh.subscriptions.delivery_lease(fresh.principal['id'],fresh.profile_id):pass
            with self.assertRaises(PermissionError):await asyncio.to_thread(denied)
            result=await asyncio.to_thread(fresh.subscriptions.subscribe,credential=self.token(),callback_url=CALLBACK,secret=KEY)
            self.assertEqual(result['id'],sub['id'])
            self.assertEqual(fresh.subscriptions.status()[0]['state'],'active')
        finally:await fresh.aclose()

    async def test_concurrent_real_authority_read_and_subscription_do_not_deadlock(self):
        await self.approve()
        def read():
            for _ in range(4):self.owner._read(self.token())
        def subscribe():
            for _ in range(4):self.owner.subscriptions.subscribe(credential=self.token(),callback_url=CALLBACK,secret=KEY)
        await asyncio.wait_for(asyncio.gather(asyncio.to_thread(read),asyncio.to_thread(subscribe)),timeout=5)
        self.assertEqual(len(self.challenges),4)


    async def test_cancelled_shutdown_observes_read_before_releasing_registry(self):
        await self.approve()
        entered, release = threading.Event(), threading.Event()
        original = self.owner._read
        def blocked(token):
            entered.set()
            if not release.wait(5):raise TimeoutError('fixture bound')
            return original(token)
        with patch.object(self.owner,'_read',blocked):
            read = asyncio.create_task(self.owner.read(self.token()))
            for _ in range(100):
                if entered.is_set():break
                await asyncio.sleep(.01)
            self.assertTrue(entered.is_set())
            self.life_scope.cancel()
            for _ in range(100):
                if self.owner.stop.is_set():break
                await asyncio.sleep(.01)
            self.assertTrue(self.owner.stop.is_set())
            self.assertFalse(self.life_task.done())
            self.assertFalse(self.owner.subscriptions._closed)
            release.set()
            await asyncio.wait_for(self.life_task,5)
            result=await asyncio.gather(read,return_exceptions=True)
            self.assertIsInstance(result[0],Exception)
            self.assertTrue(self.owner.subscriptions._closed)
            self.assertFalse(self.owner._cadence_thread.is_alive())


    async def test_repeated_native_cancel_does_not_release_active_read(self):
        await self.approve()
        entered, release = threading.Event(), threading.Event()
        original = self.owner._read
        def blocked(token):
            entered.set()
            if not release.wait(5):raise TimeoutError('fixture bound')
            return original(token)
        with patch.object(self.owner,'_read',blocked):
            read=asyncio.create_task(self.owner.read(self.token()))
            for _ in range(100):
                if entered.is_set():break
                await asyncio.sleep(.01)
            self.assertTrue(entered.is_set())
            self.expected_life_cancel=True
            self.life_task.cancel()
            await asyncio.sleep(.03)
            self.life_task.cancel()
            await asyncio.sleep(.03)
            self.assertFalse(self.life_task.done())
            self.assertFalse(self.owner.subscriptions._closed)
            release.set()
            await asyncio.wait_for(asyncio.gather(self.life_task,return_exceptions=True),5)
            await asyncio.gather(read,return_exceptions=True)
            self.assertTrue(self.owner.subscriptions._closed)

    async def test_failed_subscribe_response_retains_committed_state_uncertainty(self):
        original=self.owner.subscriptions.subscribe
        def committed_then_failed(**kwargs):
            original(**kwargs)
            raise TimeoutError('fixture failure after commit')
        with patch.object(self.owner.subscriptions,'subscribe',committed_then_failed):
            response=await self.rpc('events/subscribe',self.sub_params())
        self.assertTrue(response.status_code >= 400 or 'error' in response.json())
        self.assertEqual(self.owner.subscriptions.status()[0]['state'],'active')
        with closing(self.owner.store.connect()) as db:
            row=db.execute("SELECT details FROM events WHERE kind='MEMENTO_HOST_OPERATION_FAILED' ORDER BY seq DESC LIMIT 1").fetchone()
        details=json.loads(row[0])
        self.assertEqual(details['operation'],'EVENT_SUBSCRIBE')
        self.assertEqual(details['external_delivery'],'CALLBACK_CHALLENGE_MAY_HAVE_OCCURRED')
        self.assertEqual(details['subscription_change'],'OUTCOME_UNKNOWN_INSPECT_CURRENT_STATE')
        self.assertNotIn(KEY,json.dumps(details));self.assertNotIn(CALLBACK,json.dumps(details))

    async def test_cli_contains_systemexit_and_drains_other_listener_before_owner(self):
        from integrations.chatgpt.memento_events.standalone_cli import serve
        fresh=StandaloneOwner(self.config,state_dir=Path(self.tmp.name)/'cli-owned',clock=lambda:self.now,
            callback_verifier=self.callback_verifier,delivery_exchange=self.exchange)
        editor_started, shutdown_waiting, release=asyncio.Event(),asyncio.Event(),asyncio.Event()
        configs=[]
        class FakeServer:
            def __init__(self,config):
                self.config=config;self.should_exit=False;configs.append(config)
            async def serve(self):
                async with self.config.app.router.lifespan_context(self.config.app):
                    if self.config.port==18769:
                        await editor_started.wait()
                        raise SystemExit(1)
                    editor_started.set()
                    while not self.should_exit:await asyncio.sleep(.005)
                    shutdown_waiting.set()
                    await release.wait()
        with patch('integrations.chatgpt.memento_events.standalone_cli._OwnedServer',FakeServer):
            task=asyncio.create_task(serve(fresh,mcp_port=18769,editor_port=18768))
            await asyncio.wait_for(shutdown_waiting.wait(),3)
            self.assertFalse(task.done())
            self.assertFalse(fresh.subscriptions._closed)
            self.assertEqual([c.host for c in configs],['127.0.0.1','127.0.0.1'])
            self.assertTrue(all(not c.proxy_headers and not c.access_log for c in configs))
            self.assertNotIn('/approve',[r.path for r in configs[0].app.routes])
            release.set()
            with self.assertRaisesRegex(RuntimeError,'ALL_LISTENERS_STOPPED'):
                await asyncio.wait_for(task,5)
        self.assertTrue(fresh.subscriptions._closed)
        self.assertFalse(fresh._cadence_thread.is_alive())


class ConfigurationCLITests(unittest.TestCase):
    def test_check_config_has_no_state_listener_or_credential_creation(self):
        from integrations.chatgpt.memento_events.standalone_cli import main
        import io
        from contextlib import redirect_stdout
        key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        config={'schema_id':SCHEMA,'enabled':False,'events_enabled':False,
                'issuer':'https://issuer.example.invalid','resource':'https://api.openai.com/v1/mcp/tunnel_fixture',
                'subject':'fixture-user','oauth_client':'configured-client','tenant_id':'configured-tenant',
                'owner_id':'REAL-APP-OWNER','owner_version':1,'profile_id':'MY-PRINCIPLES',
                'public_keys':{'fixture':key.public_key().public_bytes(Encoding.PEM,PublicFormat.SubjectPublicKeyInfo).decode()}}
        with TemporaryDirectory() as temp:
            path=Path(temp)/'config.json';path.write_text(json.dumps(config));path.chmod(0o600)
            state=Path(temp)/'state';out=io.StringIO()
            with redirect_stdout(out),patch('integrations.chatgpt.memento_events.standalone_cli.StandaloneOwner',side_effect=AssertionError('NO_STATE_CREATION')):
                main(['--config',str(path),'--state-dir',str(state),'--check-config'])
            self.assertFalse(state.exists())
            self.assertEqual(json.loads(out.getvalue())['configuration'],'VALID')
            self.assertNotIn('fixture-user',out.getvalue())


if __name__=='__main__':unittest.main()
