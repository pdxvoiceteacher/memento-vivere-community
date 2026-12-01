"""Offline controller/entry checks: no real window, socket, model or installation."""
import contextlib
import errno
import importlib.util
import io
from pathlib import Path
import sqlite3
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / 'src')]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'packaging/windows' / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


N = load('native_window')
D = load('desktop_app')


class ControllerTests(unittest.TestCase):
    def setUp(self):
        self.server = SimpleNamespace(started=False, should_exit=False)
        self.worker = SimpleNamespace(finished=threading.Event(), failed=False)
        self.browser = Mock(return_value=True)
        self.control = N.Controller(self.server, self.worker, 'http://127.0.0.1:8768/', browser=self.browser)

    def test_browser_waits_for_server_and_opens_once(self):
        self.assertEqual(self.control.poll(), 'STARTING')
        self.browser.assert_not_called()
        self.assertFalse(self.control.open_editor())
        self.server.started = True
        self.assertEqual(self.control.poll(), 'RUNNING')
        self.assertEqual(self.control.poll(), 'RUNNING')
        self.browser.assert_called_once_with('http://127.0.0.1:8768/', new=2)

    def test_stop_is_idempotent_and_waits_for_finished_worker(self):
        self.server.started = True
        self.control.stop()
        self.control.stop()
        self.assertTrue(self.server.should_exit)
        self.assertEqual(self.control.poll(), 'STOPPING')
        self.assertFalse(self.control.open_editor())
        self.browser.assert_not_called()
        self.worker.finished.set()
        self.assertEqual(self.control.poll(), 'STOPPED')

    def test_browser_failure_is_visible_and_never_retries_automatically(self):
        self.server.started = True
        self.browser.side_effect = OSError('PRIVATE_BROWSER_DIAGNOSTIC')
        self.assertEqual(self.control.poll(), 'BROWSER_FAILED')
        self.assertEqual(self.control.poll(), 'BROWSER_FAILED')
        self.assertEqual(self.browser.call_count, 1)
        self.assertNotIn('PRIVATE_BROWSER_DIAGNOSTIC', self.control.text('BROWSER_FAILED'))
        self.browser.side_effect = None
        self.assertTrue(self.control.open_editor())
        self.assertEqual(self.control.poll(), 'RUNNING')

    def test_no_browser_setting_retains_explicit_open(self):
        self.control.auto_open = False
        self.server.started = True
        self.assertEqual(self.control.poll(), 'RUNNING')
        self.browser.assert_not_called()
        self.assertTrue(self.control.open_editor())

    def test_unexpected_server_exit_is_failure_not_receipt(self):
        self.server.started = True
        self.worker.finished.set()
        self.assertEqual(self.control.poll(), 'FAILED')
        self.assertIn('uncertain attempt must not be retried', self.control.text('FAILED'))
        self.assertFalse(self.control.open_editor())

    def test_worker_drains_without_force_kill_or_second_run(self):
        entered, release = threading.Event(), threading.Event()
        server = SimpleNamespace(started=False, should_exit=False)
        calls = []
        def run(sockets):
            calls.append(sockets)
            server.started = True
            entered.set()
            if not release.wait(2):
                raise RuntimeError('BOUNDED_TEST_TIMEOUT')
        server.run = run
        worker = N.ServerWorker(server, 'simulated listener')
        control = N.Controller(server, worker, 'http://127.0.0.1:8768/', auto_open=False)
        worker.start()
        try:
            self.assertTrue(entered.wait(1))
            control.stop()
            self.assertEqual(control.poll(), 'STOPPING')
            self.assertFalse(worker.finished.is_set())
        finally:
            release.set()
            worker.join()
        self.assertEqual(control.poll(), 'STOPPED')
        self.assertEqual(calls, [['simulated listener']])

    def test_worker_failure_drops_private_exception_text(self):
        server = SimpleNamespace(started=False, run=Mock(side_effect=RuntimeError('PRIVATE_MODEL_OR_PATH')))
        worker = N.ServerWorker(server, 'simulated listener')
        worker.start()
        worker.join()
        self.assertTrue(worker.failed)
        self.assertTrue(worker.finished.is_set())
        self.assertNotIn('PRIVATE_MODEL_OR_PATH', N.error_text('MV-DESKTOP-SERVER'))
        self.assertNotIn('PRIVATE_MODEL_OR_PATH', repr(worker.__dict__))

    def test_unknown_error_text_is_not_rendered(self):
        self.assertEqual(N.error_text('PRIVATE_NOTE'), N.error_text('MV-DESKTOP-START'))


class EntryTests(unittest.TestCase):
    def test_check_is_nonmutating_without_console_streams(self):
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory) / 'never-created'
            with patch.object(D, 'check_dependencies'), patch.object(D, 'default_state', return_value=state), \
                    patch.object(D.socket, 'socket') as socket, \
                    patch.object(D.native_window, 'run') as window, \
                    patch('packaging.windows.upgrade_state.ensure_updated_state') as adoption, \
                    patch.object(D.sys, 'stdout', None), patch.object(D.sys, 'stderr', None):
                self.assertEqual(D.main(['--check']), 0)
            socket.assert_not_called()
            window.assert_not_called()
            adoption.assert_not_called()
            self.assertFalse(state.exists())
            self.assertFalse(state.with_name(state.name + '.lock').exists())

    def test_windowed_server_config_never_formats_or_writes_console(self):
        uvicorn = SimpleNamespace(Config=Mock(return_value='configuration'))
        with patch.object(D.sys, 'stdout', None), patch.object(D.sys, 'stderr', None):
            self.assertEqual(D.server_config(uvicorn, 'application', 8768), 'configuration')
        self.assertEqual(uvicorn.Config.call_args.kwargs, {
            'host': '127.0.0.1', 'port': 8768, 'proxy_headers': False,
            'access_log': False, 'log_config': None, 'use_colors': False})

    def test_actual_start_disarms_after_lock_and_binding_before_app(self):
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory) / 'state'
            order = []
            @contextlib.contextmanager
            def guard(path):
                self.assertEqual(path, state)
                order.append('lock')
                yield
            listener = Mock()
            listener.__enter__ = Mock(return_value=listener)
            listener.__exit__ = Mock(return_value=False)
            listener.bind.side_effect = lambda address: order.append(('bind', address))
            listener.getsockname.return_value = ('127.0.0.1', 8768)
            def adopt():
                order.append('disarm')
                return state
            def create(path, port):
                self.assertEqual((path, port), (state, 8768))
                order.append('create')
                return 'app'
            with patch.object(D, 'check_dependencies'), patch.object(D, 'default_state', return_value=state), \
                    patch.object(D, 'instance_guard', side_effect=guard), \
                    patch.object(D.socket, 'socket', return_value=listener), \
                    patch('packaging.windows.upgrade_state.ensure_updated_state', side_effect=adopt), \
                    patch('integrations.chatgpt.memento_events.local_ui.create_app', side_effect=create), \
                    patch.object(D.native_window, 'run', return_value=0) as window, \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(D.main([]), 0)
            self.assertEqual(order, ['lock', ('bind', ('127.0.0.1', 8768)), 'disarm', 'create'])
            self.assertEqual(window.call_args.args[2], 'http://127.0.0.1:8768/')

    def test_occupied_origin_never_adopts_falls_back_or_opens(self):
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory) / 'state'
            listener = Mock()
            listener.__enter__ = Mock(return_value=listener)
            listener.__exit__ = Mock(return_value=False)
            listener.bind.side_effect = OSError(errno.EADDRINUSE, 'PRIVATE_PATH')
            with patch.object(D, 'check_dependencies'), patch.object(D, 'default_state', return_value=state), \
                    patch.object(D, 'instance_guard', return_value=contextlib.nullcontext()), \
                    patch.object(D.socket, 'socket', return_value=listener), \
                    patch('packaging.windows.upgrade_state.ensure_updated_state') as adoption, \
                    patch.object(D.native_window, 'run') as window, \
                    patch.object(D.native_window, 'show_error') as error, \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(D.main([]), 1)
            listener.bind.assert_called_once_with(('127.0.0.1', 8768))
            adoption.assert_not_called()
            window.assert_not_called()
            error.assert_called_once_with('MV-DESKTOP-PORT')

    def test_dependency_and_lock_errors_are_visible_sanitized_codes(self):
        with patch.object(D, 'check_dependencies', side_effect=ValueError('PRIVATE_PATH')), \
                patch.object(D.native_window, 'show_error') as error:
            self.assertEqual(D.main([]), 1)
        error.assert_called_once_with('MV-DESKTOP-DEPENDENCIES')
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(D, 'check_dependencies'), \
                    patch.object(D, 'instance_guard', side_effect=D.StartError('MV-DESKTOP-LOCK')), \
                    patch.object(D.native_window, 'show_error') as error, \
                    patch.object(D.socket, 'socket') as socket, \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(D.main(['--state-dir', str(Path(directory) / 'state')]), 1)
            error.assert_called_once_with('MV-DESKTOP-LOCK')
            socket.assert_not_called()

    def test_corrupt_sqlite_startup_is_visible_and_never_resets_data(self):
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory) / 'state'
            state.mkdir()
            retained = state / 'admission.sqlite3'
            retained.write_bytes(b'corrupt disposable database bytes')
            listener = Mock()
            listener.__enter__ = Mock(return_value=listener)
            listener.__exit__ = Mock(return_value=False)
            listener.getsockname.return_value = ('127.0.0.1', 8768)
            def open_corrupt(*args, **kwargs):
                connection = sqlite3.connect(retained)
                try:
                    connection.execute('SELECT * FROM events').fetchall()
                finally:
                    connection.close()
            with patch.object(D, 'check_dependencies'), \
                    patch.object(D, 'instance_guard', return_value=contextlib.nullcontext()), \
                    patch.object(D.socket, 'socket', return_value=listener), \
                    patch('integrations.chatgpt.memento_events.local_ui.create_app', side_effect=open_corrupt), \
                    patch.object(D.native_window, 'run') as window, \
                    patch.object(D.native_window, 'show_error') as error, \
                    contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(D.main(['--state-dir', str(state)]), 1)
            error.assert_called_once_with('MV-DESKTOP-STATE')
            window.assert_not_called()
            self.assertEqual(retained.read_bytes(), b'corrupt disposable database bytes')
            self.assertNotIn(str(retained), output.getvalue())
            self.assertNotIn('not a database', output.getvalue())

    def test_interrupted_upgrade_and_unexpected_errors_are_visible_without_private_details(self):
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory) / 'state'
            listener = Mock()
            listener.__enter__ = Mock(return_value=listener)
            listener.__exit__ = Mock(return_value=False)
            listener.getsockname.return_value = ('127.0.0.1', 8768)
            with patch.object(D, 'check_dependencies'), patch.object(D, 'default_state', return_value=state), \
                    patch.object(D, 'instance_guard', return_value=contextlib.nullcontext()), \
                    patch.object(D.socket, 'socket', return_value=listener), \
                    patch('packaging.windows.upgrade_state.ensure_updated_state', side_effect=ValueError('PRIVATE_PENDING_PATH')), \
                    patch('integrations.chatgpt.memento_events.local_ui.create_app') as create, \
                    patch.object(D.native_window, 'show_error') as error, \
                    contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(D.main([]), 1)
            error.assert_called_once_with('MV-DESKTOP-UPGRADE')
            create.assert_not_called()
            self.assertNotIn('PRIVATE_PENDING_PATH', output.getvalue())
        with patch.object(D, 'check_dependencies', side_effect=RuntimeError('PRIVATE_UNEXPECTED')), \
                patch.object(D.native_window, 'show_error') as error:
            self.assertEqual(D.main([]), 1)
        error.assert_called_once_with('MV-DESKTOP-START')


class WindowVisibilityTests(unittest.TestCase):
    """Simulated Win32 visibility boundary; no actual desktop window is opened."""
    def window(self, visibility):
        window = N.NativeWindow.__new__(N.NativeWindow)
        window.hwnd = 123
        window.user = Mock()
        window.user.IsWindowVisible.side_effect = visibility
        window.user.SetTimer.return_value = 1
        window.control = SimpleNamespace(worker=Mock())
        return window

    def test_visible_control_is_required_before_start(self):
        window = self.window([True])
        window._show_and_start()
        window.user.ShowWindow.assert_called_once_with(123, 5)
        window.user.IsWindowVisible.assert_called_once_with(123)
        window.control.worker.start.assert_called_once_with()

    def test_startup_hidden_flag_gets_one_explicit_second_show_before_start(self):
        window = self.window([False, True])
        order = []
        window.user.ShowWindow.side_effect = lambda *args: order.append('show')
        def visible(*args):
            order.append('visible')
            return len([step for step in order if step == 'show']) == 2
        window.user.IsWindowVisible.side_effect = visible
        window.control.worker.start.side_effect = lambda: order.append('start')
        window._show_and_start()
        self.assertEqual(order, ['show', 'visible', 'show', 'visible', 'start'])

    def test_invisible_control_refuses_before_timer_or_worker(self):
        window = self.window([False, False])
        with self.assertRaisesRegex(OSError, '^WINDOW_VISIBILITY_REQUIRED$'):
            window._show_and_start()
        self.assertEqual(window.user.ShowWindow.call_count, 2)
        window.user.UpdateWindow.assert_not_called()
        window.user.SetTimer.assert_not_called()
        window.control.worker.start.assert_not_called()


if __name__ == '__main__':
    unittest.main(verbosity=2)
