"""Offline-only live-host lifecycle qualification using public dummy credentials."""
import asyncio
import base64
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import socket
import tempfile
import threading
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from integrations.chatgpt.memento_events.live_subscriptions import SubscriptionRegistry
from integrations.chatgpt.memento_events.subscription_callbacks import HTTPSCallbackVerifier, CallbackEndpointError, bounded_resolve
from integrations.chatgpt.memento_events.delivery import PinnedHTTPSExchange
from integrations.chatgpt.memento_events.signing import verify_headers

KEY = 'whsec_' + base64.b64encode(b'PUBLIC_DUMMY_KEY_NOT_A_SECRET_000').decode()
KEY2 = 'whsec_' + base64.b64encode(b'PUBLIC_DUMMY_KEY_NOT_A_SECRET_111').decode()
TOKEN = 'public-dummy-token-never-valid'
URL = 'https://receiver.example.com/callback'
PRINCIPAL = {'id': 'owner-example', 'role': 'custodian', 'credential_version': 1}


class RegistryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name)/'subscriptions.sqlite'
        self.now = datetime(2026, 11, 5, tzinfo=timezone.utc)
        self.valid = True
        self.expires = int(self.now.timestamp()) + 7200
        self.fence = threading.RLock()
        self.resolutions = []
        self.sent = []
        self.hook = None
        self.response = None
        def resolve(host):
            self.resolutions.append(host)
            return ('8.8.8.8',)
        outer = self
        class Exchange:
            def request(self, binding, body, headers, before_write, *, max_response_bytes):
                before_write()
                if outer.hook:
                    outer.hook()
                before_write()
                outer.sent.append(body)
                verify_headers(body, headers, secrets=(KEY, KEY2), now=int(outer.now.timestamp()))
                if outer.response is not None:
                    return outer.response
                return 200, json.dumps({'challenge': json.loads(body)['challenge']}).encode()
        self.verifier = HTTPSCallbackVerifier(resolver=resolve, exchange=Exchange(), clock=lambda:self.now)
        self.registry = self.open()

    @contextmanager
    def authority(self, token):
        if not self.valid or token != TOKEN or self.now.timestamp() >= self.expires:
            raise PermissionError('DUMMY_CREDENTIAL_REVOKED')
        yield SimpleNamespace(expires_at=self.expires)

    def open(self):
        return SubscriptionRegistry(self.path, PRINCIPAL, 'PROFILE-EXAMPLE', self.authority,
                                    fence=self.fence, clock=lambda:self.now, verifier=self.verifier)

    def tearDown(self):
        self.registry.close()
        self.temp.cleanup()

    def subscribe(self, **kwargs):
        return self.registry.subscribe(**({'credential':TOKEN,'callback_url':URL,'secret':KEY,'ttl_ms':120000}|kwargs))

    def stop(self):
        return self.registry.unsubscribe(credential=TOKEN, callback_url=URL)

    def lease(self):
        return self.registry.delivery_lease(PRINCIPAL['id'], 'PROFILE-EXAMPLE')

    def test_live_idempotency_caps_and_signed_callback(self):
        first=self.subscribe(); second=self.subscribe()
        self.assertEqual(first, second)
        self.assertEqual(self.registry.db.execute('SELECT COUNT(*) FROM live_subscriptions').fetchone()[0],1)
        with self.lease() as binding:
            self.registry.assert_current(binding)
            self.assertEqual(binding.principal['id'],PRINCIPAL['id'])
            self.assertEqual(binding.signing_keys,(KEY,))
        with self.assertRaises(PermissionError):self.registry.assert_current(binding)
        self.assertGreaterEqual(len(self.resolutions),4)  # subscribe twice, challenge, fresh delivery pin
        self.assertEqual(first['cursor'],None)
        self.expires=int(self.now.timestamp())+25
        result=self.subscribe(ttl_ms=999999999)
        self.assertEqual(result['refreshBefore'],(self.now+timedelta(seconds=25)).isoformat().replace('+00:00','Z'))

    def test_live_default_hour_is_separate_from_user_cadence(self):
        kwargs={'credential':TOKEN,'callback_url':URL,'secret':KEY}
        expected=(self.now+timedelta(hours=1)).isoformat().replace('+00:00','Z')
        self.assertEqual(self.registry.subscribe(**kwargs)['refreshBefore'],expected)
        self.assertEqual(self.registry.subscribe(**kwargs,ttl_ms=None)['refreshBefore'],expected)
        shorter=(self.now+timedelta(seconds=5)).isoformat().replace('+00:00','Z')
        self.assertEqual(self.registry.subscribe(**kwargs,ttl_ms=5000)['refreshBefore'],shorter)

    def test_live_no_credentials_or_keys_persist_and_restart_dormant(self):
        record=self.subscribe()
        raw=self.path.read_bytes()
        for secret in (KEY,KEY2,TOKEN):self.assertNotIn(secret.encode(),raw)
        self.registry.close(); self.registry=self.open()
        self.assertEqual(self.registry.status()[0]['state'],'dormant')
        with self.assertRaises(PermissionError):
            with self.lease():pass
        self.assertEqual(self.subscribe()['id'],record['id'])
        with self.lease():pass

    def test_live_process_exclusivity_and_foreign_db(self):
        with self.assertRaises(PermissionError):self.open()
        import sqlite3
        foreign=Path(self.temp.name)/'foreign.sqlite'
        with sqlite3.connect(foreign) as db:db.execute('CREATE TABLE subscriptions (secret TEXT)')
        with self.assertRaisesRegex(ValueError,'FOREIGN'):
            SubscriptionRegistry(foreign,PRINCIPAL,'PROFILE-EXAMPLE',self.authority,clock=lambda:self.now,verifier=self.verifier)

    def test_live_revoke_grant_expiry_and_owner_binding(self):
        self.subscribe()
        self.valid=False
        with self.assertRaises(PermissionError):
            with self.lease():pass
        self.valid=True
        with self.assertRaises(PermissionError):
            with self.registry.delivery_lease('other','PROFILE-EXAMPLE'):pass
        self.stop();self.stop()
        with self.assertRaises(PermissionError):
            with self.lease():pass
        self.subscribe(ttl_ms=1000);self.now+=timedelta(seconds=1)
        with self.assertRaises(PermissionError):
            with self.lease():pass

    def test_live_callback_change_requires_unsubscribe(self):
        self.subscribe()
        with self.assertRaisesRegex(PermissionError,'UNSUBSCRIBE'):
            self.subscribe(callback_url='https://receiver.example.com/other')
        self.stop()
        self.subscribe(callback_url='https://receiver.example.com/other')
        with self.lease() as binding:self.assertTrue(binding.callback_url.endswith('/other'))

    def test_live_rotation_window_and_refresh_reentrancy(self):
        self.subscribe(); self.subscribe(secret=KEY2); self.subscribe(secret=KEY2)
        with self.assertRaisesRegex(ValueError,'ROTATION_WINDOW'):
            self.subscribe(secret=KEY)
        with self.lease() as binding:self.assertEqual(binding.signing_keys,(KEY2,KEY))
        self.now+=timedelta(seconds=60)
        with self.lease() as binding:self.assertEqual(binding.signing_keys,(KEY2,))
        self.hook=lambda:self.stop()
        with self.assertRaisesRegex(PermissionError,'CHANGED'):
            self.subscribe()
        self.assertEqual(self.registry.status()[0]['state'],'revoked')

    def test_live_delivery_reentrant_unsubscribe_fails_before_bytes(self):
        self.subscribe(); self.hook=lambda:self.stop()
        with self.assertRaises(PermissionError):
            with self.lease():pass
        self.assertEqual(len(self.sent),1)

    def test_live_dispatch_fence_blocks_cross_thread_unsubscribe(self):
        self.subscribe()
        entered=threading.Event(); done=threading.Event()
        def revoke():
            entered.set();self.stop();done.set()
        with self.lease() as binding:
            worker=threading.Thread(target=revoke);worker.start();entered.wait(1)
            self.assertFalse(done.wait(.02))
            self.registry.assert_current(binding)
        worker.join(1);self.assertTrue(done.is_set())

    def test_live_authority_then_fence_order_with_concurrent_read(self):
        self.subscribe()
        auth_lock=threading.RLock()
        attempted=threading.Event()
        @contextmanager
        def owner_authority(token):
            attempted.set()
            with auth_lock, self.fence, self.authority(token) as verified:
                yield verified
        self.registry.authority_lease=owner_authority
        def dispatch():
            with self.lease():pass
        for operation in (self.subscribe, dispatch):
            attempted.clear();errors=[]
            def work():
                try:operation()
                except Exception as exc:errors.append(exc)
            # Simulate an authenticated read holding authorizer before fence.
            with auth_lock:
                worker=threading.Thread(target=work,daemon=True);worker.start()
                self.assertTrue(attempted.wait(1))
                acquired=self.fence.acquire(timeout=.1)
                try:self.assertTrue(acquired,'Registry held fence while waiting for authority')
                finally:
                    if acquired:self.fence.release()
            worker.join(1)
            self.assertFalse(worker.is_alive());self.assertEqual(errors,[])

    def test_live_mutated_binding_and_new_credential_denied(self):
        self.subscribe()
        with self.lease() as binding:
            binding.principal['id']='other'
            with self.assertRaises(PermissionError):self.registry.assert_current(binding)
        with self.assertRaises(PermissionError):self.subscribe(credential='not-authorized')
        for bad in (0,-1,True,1.5):
            with self.assertRaises(ValueError):self.subscribe(ttl_ms=bad)

    def test_live_callback_failures_never_activate(self):
        for response in [(302,b'{}'),(200,b'{"challenge":"wrong"}'),(200,b'{"challenge":"a","challenge":"b"}')]:
            self.response=response
            with self.assertRaises(CallbackEndpointError):self.subscribe()
            self.assertEqual(self.registry.status(),[])
        self.response=None
        self.verifier.resolver=lambda host:['8.8.8.8','127.0.0.1']
        with self.assertRaisesRegex(CallbackEndpointError,'destination_rejected'):self.subscribe()
        self.assertEqual(self.registry.status(),[])


class CallbackTransportTests(unittest.TestCase):
    def exercise(self, wire):
        class Sock:
            def settimeout(self,n):pass
            def connect(self,target):self.target=target
            def getpeername(self):return ('8.8.8.8',443)
            def sendall(self,data):self.data=data
            def recv(self,n):
                nonlocal wire
                data,wire=wire[:n],wire[n:]
                return data
            def close(self):pass
            def __enter__(self):return self
            def __exit__(self,*args):pass
        sock=Sock()
        class Context:
            def wrap_socket(self,raw,server_hostname):
                self.hostname=server_hostname
                return raw
        exchange=PinnedHTTPSExchange();exchange._context=Context()
        headers={'webhook-id':'verification_test','webhook-timestamp':'1','webhook-signature':'v1,test','X-MCP-Subscription-Id':'sub_test'}
        with patch('socket.socket',return_value=sock):
            return exchange.request(SimpleNamespace(callback_url=URL,public_addresses=('8.8.8.8',)),b'{}',headers,lambda:None)

    def test_shared_transport_bounded_body_and_chunked(self):
        self.assertEqual(self.exercise(b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}'),(200,b'{}'))
        self.assertEqual(self.exercise(b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n'),(200,b'{}'))
        for raw in [b'Content-Length: 9999\r\n',b'Content-Length: 2\r\nContent-Length: 2\r\n',
                    b'Content-Length: 2\r\nTransfer-Encoding: chunked\r\n',b'Content-Length: 20\r\n']:
            with self.assertRaises(ValueError):self.exercise(b'HTTP/1.1 200 OK\r\n'+raw+b'\r\n{}')

    def test_bounded_dns_rejects_mixed_answers_and_times_out(self):
        with patch('socket.getaddrinfo',return_value=[(2,1,6,'',('8.8.8.8',443)),(2,1,6,'',('127.0.0.1',443))]):
            with self.assertRaises(CallbackEndpointError):bounded_resolve('example.com')
        release=threading.Event()
        def blocked(*args,**kwargs):
            release.wait(1)
            return [(2,1,6,'',('8.8.8.8',443))]
        with patch('socket.getaddrinfo',side_effect=blocked):
            try:
                with self.assertRaisesRegex(CallbackEndpointError,'timeout'):bounded_resolve('example.com',timeout=.01)
            finally:release.set()


if __name__=='__main__':unittest.main()
