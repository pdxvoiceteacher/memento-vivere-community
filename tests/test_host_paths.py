"""Portable policy/lifecycle checks. Mocks are not Windows qualification."""
import asyncio
from contextlib import closing
import ctypes as c
from pathlib import Path
import signal
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from integrations.chatgpt.memento_events import host_paths
from integrations.chatgpt.memento_events.standalone_cli import _shutdown_signals
from triadicbrain.assurance import windows_security as security

USER = 'S-1-5-21-101-102-103-1001'
OTHER = 'S-1-1-0'


def descriptor(owner, rows):
    # Descriptor fixture encoding reused from upstream test_windows_security_backend.
    def sid(value):
        parts = [int(p) for p in value.split('-')[2:]]
        return bytes((1, len(parts) - 1)) + parts[0].to_bytes(6, 'big') + b''.join(
            p.to_bytes(4, 'little') for p in parts[1:])
    owner_raw, aces = sid(owner), []
    for who, mask, flags in rows:
        raw = sid(who)
        aces.append(bytes((0, flags)) + (8 + len(raw)).to_bytes(2, 'little') + mask.to_bytes(4, 'little') + raw)
    body = b''.join(aces)
    acl = b'\x02\x00' + (8 + len(body)).to_bytes(2, 'little') + len(aces).to_bytes(2, 'little') + b'\x00\x00' + body
    return (b'\x01\x00\x04\x90' + (20).to_bytes(4, 'little') + b'\x00' * 8 +
            (20 + len(owner_raw)).to_bytes(4, 'little') + owner_raw + acl)


class PolicyTests(unittest.TestCase):
    def test_inherit_only_is_visible_only_to_explicit_child_policy_reader(self):
        raw = descriptor(USER, [(USER, 0x1F01FF, 3), (OTHER, 0x120089, 9)])
        self.assertEqual(security.parse_namespace_directory_descriptor(raw)['grants'], ((USER, 0x1F01FF),))
        self.assertEqual(security.parse_namespace_directory_descriptor(raw, include_inherit_only=True)['grants'],
            ((USER, 0x1F01FF), (OTHER, 0x120089)))

    def test_inheritance_option_is_exact_boolean(self):
        with self.assertRaises(security.WindowsSecurityError):
            security.parse_namespace_directory_descriptor(descriptor(USER, [(USER, 1, 3)]), include_inherit_only=1)

    def test_unsupported_deny_ace_still_fails_closed(self):
        raw = bytearray(descriptor(USER, [(USER, 1, 3)]))
        acl = int.from_bytes(raw[16:20], 'little'); raw[acl + 8] = 1
        with self.assertRaisesRegex(security.WindowsSecurityError, 'ALLOW_ACE'):
            security.parse_namespace_directory_descriptor(bytes(raw), include_inherit_only=True)

    def paths(self, rows):
        obj = object.__new__(host_paths._WindowsPaths)
        obj.sid, obj.retained, obj.closed = USER, [], False
        obj.security = SimpleNamespace(_local_path=security._local_path,
            require_fixed_drive=lambda root, **k: root,
            read_namespace_directory_dacl=lambda *a, **k:
            security.parse_namespace_directory_descriptor(descriptor(USER, rows),
                include_inherit_only=k['include_inherit_only']))
        return obj

    def test_private_state_rejects_broad_read_and_inherit_only_read(self):
        for flags in (0, 9, 11, 19, 27):
            with self.subTest(flags=flags), self.assertRaisesRegex(PermissionError, 'PRIVATE_ACL'):
                self.paths([(USER, 0x1F01FF, 3), (OTHER, 1, flags)])._private(SimpleNamespace(pointer=1, directory=True), deadline=10)

    def test_private_state_accepts_only_current_user_system_and_administrators(self):
        self.paths([(USER, 0x1F01FF, 3), ('S-1-5-18', 0x1F01FF, 3),
                    ('S-1-5-32-544', 0x1F01FF, 3)])._private(SimpleNamespace(pointer=1, directory=True), deadline=10)

    def test_noninheriting_or_no_propagation_parent_is_rejected_before_creation(self):
        for flags in (0, 1, 2, 7, 11):
            with self.subTest(flags=flags), self.assertRaisesRegex(PermissionError, 'CHILD_INHERITANCE'):
                self.paths([(USER, 0x1F01FF, flags)])._private(
                    SimpleNamespace(pointer=1, directory=True), deadline=10)

    def test_existing_file_validation_closes_before_sqlite_and_on_rejection(self):
        for failure in (False, True):
            with self.subTest(failure=failure), TemporaryDirectory() as temp:
                path = Path(temp); (path/'admission.sqlite3-wal').write_bytes(b'fixture')
                closed, inspected = [], []
                held = SimpleNamespace(pointer=2, directory=False, close=lambda **k: closed.append(True))
                obj = self.paths([(USER, 0x1F01FF, 3)])
                obj.security.open_owned_file = lambda *a, **k: held
                obj._retain_directory = lambda *a, **k: SimpleNamespace(pointer=1, directory=True)
                def check(handle, **kwargs):
                    inspected.append(handle.pointer)
                    if failure and handle is held:
                        raise PermissionError('CHILD_DENIED')
                obj._private = check
                if failure:
                    with self.assertRaisesRegex(PermissionError, 'CHILD_DENIED'):
                        obj.validate_existing_tree(path)
                else:
                    obj.validate_existing_tree(path)
                self.assertEqual(closed, [True]); self.assertEqual(inspected, [1, 2])

    def test_existing_tree_reparse_is_rejected_before_target_stat_or_native_open(self):
        with TemporaryDirectory() as temp:
            root = Path(temp); (root/'junction-fixture').write_bytes(b'')
            obj = self.paths([(USER, 0x1F01FF, 3)])
            obj._retain_directory = lambda *a, **k: SimpleNamespace(pointer=1, directory=True)
            obj.security.open_owned_file = lambda *a, **k: self.fail('No native open after reparse observation')
            with patch.object(Path, 'is_dir', side_effect=AssertionError('NO_FOLLOWING_STAT')), patch.object(
                    Path, 'lstat', return_value=SimpleNamespace(st_mode=0o100600, st_file_attributes=0x400)):
                with self.assertRaisesRegex(PermissionError, 'REPARSE_REJECTED'):
                    obj.validate_existing_tree(root)

    def test_retained_directories_are_opened_root_first_without_blocking_other_child_writes(self):
        obj = self.paths([(USER, 0x1F01FF, 3)])
        calls = []
        def open_directory(path, **kwargs):
            calls.append((path, kwargs['share_child_writes']))
            return SimpleNamespace(path=path, pointer=len(calls), share_child_writes=kwargs['share_child_writes'])
        obj.security.open_owned_directory = open_directory
        obj.security.retain_operator_input_ancestry = lambda *a, **k: None
        obj._retain_directory('C:\\Users\\Owner\\private', deadline=10)
        self.assertEqual(calls, [('C:\\', True), ('C:\\Users', True),
            ('C:\\Users\\Owner', True), ('C:\\Users\\Owner\\private', True)])

    def test_intermediate_reparse_failure_stops_before_descendant_open(self):
        obj = self.paths([(USER, 0x1F01FF, 3)])
        calls = []
        def open_directory(path, **kwargs):
            calls.append(path)
            if path == 'C:\\junction':
                raise security.WindowsSecurityError('WINDOWS_SECURITY_FILE_REPARSE_LINK_OR_TYPE')
            return SimpleNamespace(path=path, pointer=1, share_child_writes=False)
        obj.security.open_owned_directory = open_directory
        obj.security.retain_operator_input_ancestry = lambda *a, **k: self.fail('No ancestry admission after rejected component')
        with self.assertRaisesRegex(security.WindowsSecurityError, 'REPARSE'):
            obj._retain_directory('C:\\junction\\remote\\private', deadline=10)
        self.assertEqual(calls, ['C:\\', 'C:\\junction'])

    def test_network_drive_rejected_before_any_root_open(self):
        obj = self.paths([(USER, 0x1F01FF, 3)])
        def fixed(root, **kwargs):
            return security.require_fixed_drive(root, deadline=10, clock=lambda:1,
                api=SimpleNamespace(GetDriveTypeW=lambda p:4))
        obj.security.require_fixed_drive = fixed
        obj.security.open_owned_directory = lambda *a, **k: self.fail('No filesystem open on remote drive')
        with self.assertRaisesRegex(security.WindowsSecurityError, 'FIXED_LOCAL_DRIVE'):
            obj._retain_directory('Z:\\private', deadline=10)

    def test_fixed_drive_classification_rejects_unknown_removable_and_network(self):
        for kind in (0, 1, 2, 4, 5, 6):
            with self.subTest(kind=kind), self.assertRaises(security.WindowsSecurityError):
                security.require_fixed_drive('C:\\', deadline=10, clock=lambda:1,
                    api=SimpleNamespace(GetDriveTypeW=lambda p:kind))
        self.assertEqual(security.require_fixed_drive('C:\\', deadline=10, clock=lambda:1,
            api=SimpleNamespace(GetDriveTypeW=lambda p:3)), 'C:\\')

    def test_cleanup_unknown_is_not_reported_closed(self):
        obj = self.paths([(USER, 0x1F01FF, 3)])
        def fail(**kwargs): raise OSError('injected')
        obj.retained.append(SimpleNamespace(close=fail))
        with self.assertRaisesRegex(RuntimeError, 'CLEANUP_UNRESOLVED'):
            obj.close()
        self.assertFalse(obj.closed)

    def test_console_handlers_stop_and_restore_without_loop_signal_api(self):
        callbacks, restored, saved = {}, [], {}
        def install(sig, handler):
            if callable(handler):
                callbacks[sig] = handler; saved[sig] = object(); return saved[sig]
            restored.append((sig, handler))
        stopped = SimpleNamespace(set=lambda: restored.append('STOP'))
        loop = SimpleNamespace(call_soon_threadsafe=lambda callback: callback())
        with patch.object(signal, 'signal', side_effect=install):
            with _shutdown_signals(loop, stopped):
                callbacks[signal.SIGINT](signal.SIGINT, None)
        self.assertIn('STOP', restored)
        self.assertEqual(dict(row for row in restored if isinstance(row, tuple)), saved)

    def test_partial_console_installation_restores_first_handler(self):
        calls, previous = [], object()
        def install(sig, handler):
            calls.append((sig, handler))
            if sig == signal.SIGTERM: raise ValueError('injected')
            return previous
        with patch.object(signal, 'signal', side_effect=install):
            with self.assertRaisesRegex(ValueError, 'injected'):
                with _shutdown_signals(None, None): pass
        self.assertEqual(calls[-1], (signal.SIGINT, previous))


class OwnerCleanupTests(unittest.IsolatedAsyncioTestCase):
    async def test_cli_construction_failure_closes_the_actual_unstarted_owner(self):
        from test_standalone_host import OwnerHarness
        from integrations.chatgpt.memento_events.standalone_host import StandaloneOwner
        from integrations.chatgpt.memento_events.standalone_cli import serve
        OwnerHarness.setUpClass()
        with TemporaryDirectory() as temp:
            fixture = OwnerHarness()
            owner = StandaloneOwner(fixture.configuration(), state_dir=Path(temp)/'owner')
            closed, original_close = [], owner._paths.close
            def close():
                closed.append(True); original_close()
            with patch.object(owner._paths, 'close', side_effect=close), patch(
                    'integrations.chatgpt.memento_events.standalone_cli.build_standalone_mcp_app',
                    side_effect=ValueError('CONSTRUCTION_FAILED')):
                with self.assertRaisesRegex(ValueError, 'CONSTRUCTION_FAILED'):
                    await serve(owner)
            self.assertTrue(owner._closed)
            self.assertEqual(closed, [True])
            self.assertEqual((await owner.lifecycle.shutdown())['admission'], 'CLOSED')


if __name__ == '__main__':
    unittest.main()
