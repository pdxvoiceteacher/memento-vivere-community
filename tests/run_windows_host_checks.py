"""Native, socket-free Windows filesystem/SQLite/process-lock qualification.

Run under an independently enforced outer process watchdog, at most 90 seconds.
This deliberately does not start asyncio: Windows event-loop socketpair wakeups
need a separate permitted lane, even without an application HTTP listener.
No ACL changes, elevation, credentials, network, bind or production state.
"""
import argparse
from contextlib import ExitStack, closing
import hashlib
import json
import os
from pathlib import Path
import platform
import signal
import subprocess
import socket
import sqlite3
import sys
import time
import uuid
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def native_worker(args):
    sys.path[:0] = [str(ROOT), str(ROOT / 'src')]
    started, outcomes = time.monotonic(), []
    with ExitStack() as stack:
        stack.enter_context(patch.object(socket.socket, 'connect', side_effect=AssertionError('NO_NETWORK')))
        stack.enter_context(patch.object(socket.socket, 'bind', side_effect=AssertionError('NO_LISTENER')))
        stack.enter_context(patch.object(socket.socket, 'connect_ex', side_effect=AssertionError('NO_NETWORK')))
        stack.enter_context(patch.object(socket, 'getaddrinfo', side_effect=AssertionError('NO_DNS')))
        from integrations.chatgpt.memento_events.host_paths import PrivateState, read_configuration_file
        from integrations.chatgpt.memento_events.live_subscriptions import _ProcessLock
        from integrations.chatgpt.memento_events.standalone_cli import _shutdown_signals
        paths = PrivateState()
        root = Path(args.private_parent).absolute() / ('memento-native-check-' + uuid.uuid4().hex)
        try:
            paths.directory(root)
            outcomes.append('CURRENT_UNELEVATED_TOKEN_PRIVATE_PARENT_AND_INHERITANCE')
            custody = paths.directory(root / 'custody')
            paths.directory(root / 'evaluation')
            outcomes.append('CREATED_PRIVATE_CHILDREN_WITHOUT_ACL_CHANGE')
            config = root / 'public-config.json'
            config.write_bytes(b'{"fixture":"public configuration only"}')
            assert read_configuration_file(config) == config.read_bytes()
            outcomes.append('RETAINED_CONFIGURATION_READ_AND_CLEANUP')
            # This sqlite join is native, not an injected Windows file observation.
            database = custody / 'admission.sqlite3'
            with closing(sqlite3.connect(database)) as db:
                assert db.execute('PRAGMA journal_mode=WAL').fetchone()[0] == 'wal'
                db.execute('CREATE TABLE fixture(value TEXT NOT NULL)')
                db.execute('INSERT INTO fixture VALUES (?)', ('synthetic native reopen check',))
                db.commit()
                assert (custody / 'admission.sqlite3-wal').exists()
                assert (custody / 'admission.sqlite3-shm').exists()
            paths.validate_existing_tree(root)
            with closing(sqlite3.connect(database.as_uri() + '?mode=rw', uri=True)) as db:
                assert db.execute('SELECT value FROM fixture').fetchone()[0] == 'synthetic native reopen check'
            outcomes.append('SQLITE_WAL_SHM_WRITE_DB_PRIVATE_ADMISSION_AND_REOPEN')
            lock_path = root / 'subscriptions.sqlite3.lock'
            lock = _ProcessLock(lock_path)
            try:
                try:
                    other = _ProcessLock(lock_path)
                except PermissionError:
                    pass
                else:
                    other.close()
                    raise AssertionError('SECOND_NATIVE_PROCESS_LOCK_WAS_NOT_REJECTED')
            finally:
                lock.close()
            _ProcessLock(lock_path).close()
            outcomes.append('MSVCRT_EXCLUSION_AND_RELEASE')
            try:
                root.rename(root.with_name(root.name + '-moved'))
            except PermissionError:
                pass
            else:
                raise AssertionError('RETAINED_DIRECTORY_ALLOWED_REPLACEMENT')
            outcomes.append('RETAINED_DIRECTORY_DENIES_RENAME')
            # Exercise actual signal.signal installation/restoration without
            # dispatching a signal or constructing an event loop/socketpair.
            before = {sig: signal.getsignal(sig) for sig in (signal.SIGINT, signal.SIGTERM)}
            with _shutdown_signals(None, None):
                assert all(callable(signal.getsignal(sig)) for sig in before)
            assert all(signal.getsignal(sig) is handler for sig, handler in before.items())
            outcomes.append('NATIVE_CONSOLE_HANDLER_INSTALL_AND_RESTORE')
        finally:
            paths.close()
        moved = root.with_name(root.name + '-closed')
        root.rename(moved)
        outcomes.append('ALL_RETAINED_HANDLES_CLOSED_RENAME_SUCCEEDED')
        # Retain this synthetic scratch for evidence; do not delete/reuse it.
        sources = {str(p.relative_to(ROOT)).replace('\\', '/'): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in ROOT.rglob('*.py')}
        for name, module in tuple(sys.modules.items()):
            if name.split('.')[0] in {'integrations', 'triadicbrain'}:
                path = getattr(module, '__file__', None)
                if path:
                    assert Path(path).resolve().is_relative_to(ROOT), 'OUTSIDE_TREE_PROJECT_IMPORT'
        print(json.dumps({'status': 'PASS', 'scope': 'NATIVE_FILESYSTEM_SQLITE_LOCK_AND_CONSOLE_ONLY',
            'outcomes': outcomes, 'elapsed_seconds': time.monotonic() - started,
            'python': platform.python_version(), 'platform': platform.platform(),
            'source_sha256': sources, 'scratch_name': moved.name,
            'network_and_listener_calls': 'BLOCKED', 'existing_acl_changes': False,
            'live_sidecar_acl_inspection': 'NOT_PERFORMED_INHERITANCE_POLICY_CHECKED',
            'async_owner_host_integration': 'NOT_RUN_WINDOWS_EVENT_LOOP_LANE_REQUIRED',
            'issuer_tunnel_callback_and_chatgpt': 'NOT_RUN'}, indent=2))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--private-parent', required=True)
    parser.add_argument('--worker', action='store_true', help=argparse.SUPPRESS)
    args = parser.parse_args()
    if not sys.flags.isolated or not sys.dont_write_bytecode:
        print(json.dumps({'status':'BLOCKED', 'reason':'ISOLATED_NO_BYTECODE_INTERPRETER_REQUIRED'}))
        return 2
    if os.name != 'nt':
        print(json.dumps({'status':'BLOCKED', 'reason':'NATIVE_WINDOWS_REQUIRED',
            'native_execution':'NOT_RUN'}))
        return 2
    if args.worker:
        try:
            native_worker(args)
            return 0
        except BaseException as error:
            import re
            reason = str(error)
            if not re.fullmatch(r'[A-Z][A-Z0-9_]{0,160}', reason):
                reason = 'NATIVE_CHECK_FAILED_' + type(error).__name__
            print(json.dumps({'status':'BLOCKED', 'reason':reason,
                'native_execution':'FAILED_OR_INCOMPLETE', 'scratch':'RETAINED_IF_CREATED',
                'no_automatic_retry':True}))
            return 2
    # This parent never loads WinDLL or project code. Its subprocess timeout
    # is independent of the native worker's GIL/Win32 deadline checks.
    command = [sys.executable, '-I', '-B', str(Path(__file__).resolve()),
        '--private-parent', args.private_parent, '--worker']
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=90, check=False)
    except subprocess.TimeoutExpired:
        print(json.dumps({'status':'BLOCKED', 'reason':'NATIVE_WORKER_EXCEEDED_90_SECONDS',
            'worker_stop':'DIRECT_CHILD_KILLED_AND_WAITED', 'scratch':'RETAINED_IF_CREATED',
            'no_automatic_retry':True}))
        return 2
    try:
        report = json.loads(result.stdout)
    except (ValueError, TypeError):
        report = {'status':'BLOCKED', 'reason':'NATIVE_WORKER_REPORT_UNAVAILABLE',
            'exit_code':result.returncode, 'scratch':'RETAINED_IF_CREATED'}
    if result.returncode != 0 and report.get('status') == 'PASS':
        report = {'status':'BLOCKED', 'reason':'NATIVE_WORKER_EXIT_MISMATCH', 'exit_code':result.returncode}
    report['outer_watchdog_seconds'] = 90
    report['worker_exit_code'] = result.returncode
    print(json.dumps(report, indent=2))
    return 0 if report.get('status') == 'PASS' and result.returncode == 0 else 2


if __name__ == '__main__':
    raise SystemExit(main())
