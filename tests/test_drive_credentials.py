"""Native WinCred qualification using unique, disposable fake-only namespaces.

No existing/installed credential namespace is read. Native tests create, read,
compare-and-replace and delete only their own test entries. Fresh process checks
are not logout/reboot qualification or permission to install an unattended host.
"""
from contextlib import redirect_stderr, redirect_stdout
import ctypes
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import threading
import unittest
from unittest.mock import patch
import uuid

from integrations.chatgpt.memento_events import drive_credentials as credentials


class CredentialContractTests(unittest.TestCase):
    def error(self, code, function, *args):
        with self.assertRaises(credentials.CredentialError) as caught:
            function(*args)
        self.assertEqual(caught.exception.code, code)
        self.assertEqual(str(caught.exception), code)

    def test_invalid_json_size_and_platform_fail_closed(self):
        for value in ([], {'bad': float('nan')}, {'bad': object()}):
            self.error('CREDENTIAL_INVALID', credentials._encode, value)
        self.error('CREDENTIAL_LIMIT', credentials._encode, {'too_large': 'x' * 2560})
        self.error('CREDENTIAL_INVALID', credentials._decode, b'{"x":NaN}')
        self.error('CREDENTIAL_INVALID', credentials._decode, b'{"x":1,"x":2}')
        self.error('CREDENTIAL_INVALID', credentials._decode, b'{ "x":1}')
        with patch.object(credentials.os, 'name', 'posix'):
            self.error('CREDENTIAL_UNAVAILABLE', credentials.WindowsCredentials, 'test-only')

    def test_target_key_prefix_cannot_address_another_application(self):
        store = credentials.WindowsCredentials.__new__(credentials.WindowsCredentials)
        store._prefix = 'MementoVivere/Drive/v1/' + 'a' * 64 + '/'
        self.assertEqual(store._target('grant/example'), store._prefix + 'grant/example')
        self.assertEqual(store._target('grant/', prefix=True), store._prefix + 'grant/')
        for key in ('', '../other', '/other', '*', 'a*b', 'a//b', 'UPPER', 'a\\b', 'a\0b', 'a/'):
            self.error('CREDENTIAL_INVALID', store._target, key)


@unittest.skipUnless(os.name == 'nt', 'Native Windows Credential Manager required')
class NativeCredentialTests(unittest.TestCase):
    error = CredentialContractTests.error
    def setUp(self):
        self.namespace = 'memento-fake-qualification-' + uuid.uuid4().hex
        self.store = credentials.WindowsCredentials(self.namespace)
        self.expected_prefix = 'MementoVivere/Drive/v1/' + hashlib.sha256(
            (self.store._sid + '\0' + self.namespace).encode()).hexdigest() + '/'
        self.assertEqual(self.store._prefix, self.expected_prefix)
        self.addCleanup(self.cleanup)

    def cleanup(self):
        # A unique namespace is the exact target boundary, never broad deletion.
        self.assertEqual(self.store._prefix, self.expected_prefix)
        for key, _ in self.store.list():
            self.store.delete(key)
        self.assertEqual(self.store.list(), [])

    def test_native_create_read_same_user_no_overwrite_and_exact_cas(self):
        fake = {'refresh_token': 'FAKE_TOKEN_ONLY', 'scope': 'test-only', 'generation': 1}
        output, errors = io.StringIO(), io.StringIO()
        with redirect_stdout(output), redirect_stderr(errors):
            self.assertIsNone(self.store.read('grant/test'))
            self.store.create('grant/test', fake)
            self.assertEqual(self.store.read('grant/test'), fake)
            self.error('CREDENTIAL_EXISTS', self.store.create, 'grant/test', {'other': 'FAKE'})
            self.assertEqual(self.store.list('grant/'), [('grant/test', fake)])
            replacement = {**fake, 'generation': 2}
            self.store.replace('grant/test', fake, replacement)
            self.error('CREDENTIAL_CONFLICT', self.store.replace, 'grant/test', fake, {'generation': 3})
            self.assertEqual(self.store.read('grant/test'), replacement)
            self.store.create('grant/type', {'value': 1})
            self.error('CREDENTIAL_CONFLICT', self.store.replace, 'grant/type', {'value': True}, {'value': 2})
        self.assertEqual(output.getvalue() + errors.getvalue(), '')

    def test_native_fresh_process_recovery_without_prompt_and_wrong_namespace_absent(self):
        self.store.create('grant/restart', {'token': 'FAKE_RESTART_TOKEN_ONLY'})
        root = str(Path(__file__).resolve().parents[1])
        # Only source and the random nonsecret namespace are arguments. The fake
        # value is read from WinCred and never printed or passed to the child.
        script = (
            'import sys;sys.path.insert(0,sys.argv[1]);'
            'from integrations.chatgpt.memento_events.drive_credentials import WindowsCredentials;'
            's=WindowsCredentials(sys.argv[2]);'
            'v=s.read("grant/restart");'
            'other=WindowsCredentials(sys.argv[2]+"-absent");'
            'import json,hashlib;print(json.dumps({"retrieved_sha256":hashlib.sha256(v["token"].encode()).hexdigest(),'
            '"wrong_namespace_absent":other.read("grant/restart") is None}))'
        )
        child = subprocess.run([sys.executable, '-I', '-B', '-c', script, root, self.namespace],
                               capture_output=True, timeout=20, check=True)
        self.assertEqual(child.stderr, b'')
        self.assertNotIn('FAKE_RESTART_TOKEN_ONLY', script)
        self.assertEqual(json.loads(child.stdout), {'retrieved_sha256': hashlib.sha256(
            b'FAKE_RESTART_TOKEN_ONLY').hexdigest(), 'wrong_namespace_absent': True})
        self.assertNotIn(b'FAKE_RESTART_TOKEN_ONLY', child.stdout)

    def test_inaccessible_read_and_impersonated_identity_fail_without_prompt(self):
        self.store.create('grant/test', {'token': 'FAKE'})
        def denied(*args):
            ctypes.set_last_error(5)
            return False
        with patch.object(self.store, '_cred_read', side_effect=denied):
            self.error('CREDENTIAL_UNAVAILABLE', self.store.read, 'grant/test')
        with patch.object(self.store, '_current_sid', return_value='S-1-5-21-0-0-0-9999'):
            self.error('CREDENTIAL_UNAVAILABLE', self.store.read, 'grant/test')
        self.assertEqual(self.store.read('grant/test'), {'token': 'FAKE'})

    def test_write_lost_readback_is_unknown_and_preserves_native_entry(self):
        read = self.store._read
        calls = [0]
        def interrupted(target):
            calls[0] += 1
            if calls[0] == 2:
                raise credentials.CredentialError('CREDENTIAL_UNAVAILABLE')
            return read(target)
        with patch.object(self.store, '_read', side_effect=interrupted):
            self.error('CREDENTIAL_WRITE_UNKNOWN', self.store.create, 'grant/unknown', {'token': 'FAKE'})
        self.assertEqual(self.store.read('grant/unknown'), {'token': 'FAKE'})
        self.error('CREDENTIAL_EXISTS', self.store.create, 'grant/unknown', {'token': 'FAKE_RETRY'})

    def test_metadata_wrong_sid_is_refused_without_overwriting(self):
        target = self.store._target('grant/wrong-sid')
        raw = credentials._encode({'token': 'FAKE'})
        buffer = (ctypes.c_ubyte * len(raw)).from_buffer_copy(raw)
        native = credentials._Credential()
        native.Type, native.TargetName, native.UserName = 1, target, 'S-1-5-21-0-0-0-9999'
        native.Persist, native.CredentialBlobSize, native.CredentialBlob = 2, len(raw), buffer
        self.assertTrue(self.store._cred_write(ctypes.byref(native), 0))
        try:
            self.error('CREDENTIAL_INVALID', self.store.read, 'grant/wrong-sid')
            self.error('CREDENTIAL_INVALID', self.store.create, 'grant/wrong-sid', {'token': 'FAKE_NEW'})
        finally:
            # The intentionally malformed own test entry cannot pass the public
            # metadata gate. Delete only the exact target created above.
            self.assertEqual(target, self.expected_prefix + 'grant/wrong-sid')
            self.assertTrue(self.store._cred_delete(target, 1, 0))

    def test_native_mutex_serializes_two_competing_cas_writers(self):
        self.store.create('grant/cas', {'generation': 1})
        other = credentials.WindowsCredentials(self.namespace)
        barrier, results = threading.Barrier(2), []
        def change(store, number):
            barrier.wait(timeout=3)
            try:
                store.replace('grant/cas', {'generation': 1}, {'generation': number})
                results.append('changed')
            except credentials.CredentialError as error:
                results.append(error.code)
        workers = [threading.Thread(target=change, args=(store, number))
                   for store, number in ((self.store, 2), (other, 3))]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(10)
            self.assertFalse(worker.is_alive())
        self.assertCountEqual(results, ['changed', 'CREDENTIAL_CONFLICT'])
        self.assertIn(self.store.read('grant/cas'), ({'generation': 2}, {'generation': 3}))


if __name__ == '__main__':
    unittest.main()
