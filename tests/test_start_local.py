"""Launcher-only checks; no application listener, approval, or delivery."""
import argparse
import contextlib
import importlib.util
import io
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('memento_start_local', ROOT / 'scripts' / 'start_local.py')
launcher = importlib.util.module_from_spec(spec)
spec.loader.exec_module(launcher)


class StartLocalTests(unittest.TestCase):
    def test_valid_port_bounds(self):
        self.assertEqual(launcher.port_number('1024'), 1024)
        self.assertEqual(launcher.port_number('65535'), 65535)

    def test_reject_invalid_port(self):
        for value in ('0', '1023', '65536', 'text'):
            with self.subTest(value=value), self.assertRaises(argparse.ArgumentTypeError):
                launcher.port_number(value)

    def test_reject_relative_state(self):
        with self.assertRaises(ValueError):
            launcher.state_path('relative-trial')

    def test_reject_missing_parent(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(ValueError):
                launcher.state_path(str(Path(directory) / 'missing' / 'state'))

    def test_check_does_not_create_state_or_launch(self):
        with tempfile.TemporaryDirectory(prefix='memento launcher ') as directory:
            state = Path(directory) / 'trial'
            with patch.object(launcher, 'check_dependencies'), patch.object(launcher.runpy, 'run_path') as run, contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(launcher.main(['--check', '--state-dir', str(state)]), 0)
            run.assert_not_called()
            self.assertFalse(state.exists())

    def test_failed_dependency_does_not_launch(self):
        with patch.object(launcher, 'check_dependencies', side_effect=ValueError('missing')), patch.object(launcher.runpy, 'run_path') as run, contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(launcher.main(['--check']), 1)
        run.assert_not_called()

    def test_missing_module_explains_setup(self):
        with patch.object(launcher.importlib, 'import_module', side_effect=ModuleNotFoundError('missing')):
            with self.assertRaisesRegex(ValueError, 'Local dependency jsonschema is unavailable'):
                launcher.check_dependencies()

    def test_launch_delegates_exact_state_port_without_shell(self):
        with tempfile.TemporaryDirectory(prefix='memento launcher ') as directory:
            state = Path(directory) / 'trial'
            with patch.object(launcher, 'check_dependencies'), patch.object(launcher.runpy, 'run_path') as run, patch.object(sys, 'argv', ['test']), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(launcher.main(['--state-dir', str(state), '--port', '18768']), 0)
                self.assertEqual(sys.argv, [str(ROOT / 'memento.py'), '--state-dir', str(state), '--port', '18768'])
                run.assert_called_once_with(str(ROOT / 'memento.py'), run_name='__main__')
            self.assertFalse(state.exists())

    def test_cmd_uses_venv_python_without_policy_change(self):
        text = (ROOT / 'Start Memento Vivere.cmd').read_text(encoding='utf-8')
        self.assertIn('"%~dp0.venv\\Scripts\\python.exe" -I -B "%~dp0scripts\\start_local.py"', text)
        self.assertNotIn('powershell', text.lower())
        self.assertNotIn('executionpolicy', text.lower())


if __name__ == '__main__':
    unittest.main(verbosity=2)
