"""Read-only location hints using tiny fake files and simulated native dialogs.

These files are not working models. No real picker, model loading, owner state,
inference, directory scan, network, credentials or delivery is exercised.
"""
import ctypes
from html.parser import HTMLParser
from pathlib import Path
import os
import stat
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from integrations.chatgpt.memento_events import local_model_files as files


class Capture(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags, self.text = [], []

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))

    def handle_data(self, data):
        self.text.append(data)


class ModelLocationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def fake_file(self, name):
        path = self.root / name
        # Explicit fixture bytes, not a model header or real model contents.
        path.write_bytes(b'NOT A MODEL')
        return path

    def test_extension_hints_and_folder_metadata_without_reading_contents(self):
        paths = [(self.fake_file(name), expected) for name, expected in (
            ('small.GGUF', 'GGUF'), ('weights.safetensors', 'Safetensors'),
            ('graph.onnx', 'ONNX'), ('unknown.bin', 'Other'))]
        folder = self.root / 'model folder'
        folder.mkdir()
        with (patch('builtins.open', side_effect=AssertionError('NO_FILE_CONTENTS')),
                patch.object(Path, 'open', side_effect=AssertionError('NO_FILE_CONTENTS')),
                patch.object(Path, 'read_bytes', side_effect=AssertionError('NO_FILE_CONTENTS')),
                patch.object(Path, 'iterdir', side_effect=AssertionError('NO_DIRECTORY_SCAN'))):
            for path, expected in paths:
                with self.subTest(extension=path.suffix):
                    self.assertEqual(files.inspect_model_path(str(path)), {
                        'path': str(path), 'name': path.name, 'kind': 'file',
                        'format': expected, 'status': 'RUNTIME_REQUIRED', 'size_bytes': 11})
            self.assertEqual(files.inspect_model_path(str(folder)), {
                'path': str(folder), 'name': folder.name, 'kind': 'directory',
                'format': 'Model folder', 'status': 'RUNTIME_REQUIRED'})

    def test_invalid_path_inputs_are_refused_before_filesystem_access(self):
        invalid = [None, True, 4, '', 'relative.gguf', '~/.models/model.gguf',
            '%USERPROFILE%\\model.gguf', '\\\\server\\share\\model.gguf',
            '//server/share/model.gguf', '\\\\?\\C:\\model.gguf',
            '\\\\.\\pipe\\model', '\\??\\C:\\model.gguf',
            str(self.root / '..' / 'private.gguf'), str(self.root / 'bad\x00.gguf'),
            str(self.root / ('x' * 2049)), str(self.root / ('漢' * 684)),
            str(self.root / 'e\u0301.gguf'), str(self.root / '\ud800.gguf'),
            'C:relative.gguf', 'C:\\NUL.gguf', 'C:\\CON', 'C:\\AUX.txt',
            'C:\\COM1.gguf', 'C:\\LPT9', 'C:\\model.gguf:stream']
        with patch.object(Path, 'lstat', side_effect=AssertionError('INVALID_PATH_MUST_NOT_STAT')):
            for value in invalid:
                with self.subTest(value_type=type(value).__name__):
                    with self.assertRaisesRegex(ValueError, '^Choose an existing ordinary local model'):
                        files.inspect_model_path(value)

    def test_missing_and_inaccessible_paths_are_sanitized_without_fallback(self):
        missing = self.root / 'private-missing.gguf'
        with self.assertRaises(ValueError) as absent:
            files.inspect_model_path(str(missing))
        self.assertNotIn('private-missing', str(absent.exception))
        path = self.fake_file('private-model.gguf')
        with patch.object(Path, 'lstat', side_effect=PermissionError('SECRET_NATIVE_DETAIL')):
            with self.assertRaises(ValueError) as denied:
                files.inspect_model_path(str(path))
        self.assertNotIn('SECRET_NATIVE_DETAIL', str(denied.exception))
        self.assertNotIn(str(path), str(denied.exception))

    def test_symlink_reparse_ancestor_and_special_file_boundaries_are_refused(self):
        folder = self.root / 'fixture-folder'
        folder.mkdir()
        path = folder / 'fixture.gguf'
        path.write_bytes(b'NOT A MODEL')
        original = Path.lstat
        # Simulated Windows reparse/native metadata: no symlink privilege needed.
        cases = [(path, stat.S_IFLNK | 0o600, 0),
                 (path, stat.S_IFREG | 0o600, 0x400),
                 (folder, stat.S_IFDIR | 0o700, 0x400),
                 (path, stat.S_IFCHR | 0o600, 0),
                 (folder, stat.S_IFREG | 0o600, 0)]
        for target, mode, attributes in cases:
            def synthetic(item, *, target=target, mode=mode, attributes=attributes):
                if item == target:
                    return SimpleNamespace(st_mode=mode, st_file_attributes=attributes, st_size=11)
                return original(item)
            with self.subTest(boundary=(target.name, mode, attributes)), patch.object(Path, 'lstat', synthetic):
                with self.assertRaises(ValueError):
                    files.inspect_model_path(str(path))

    def test_each_ancestor_is_observed_without_resolving_or_listing(self):
        folder = self.root / 'one' / 'two'
        folder.mkdir(parents=True)
        path = folder / 'fixture.gguf'
        path.write_bytes(b'NOT A MODEL')
        observed = []
        original = Path.lstat
        def track(item):
            observed.append(item)
            return original(item)
        with (patch.object(Path, 'lstat', track),
                patch.object(Path, 'resolve', side_effect=AssertionError('NO_LINK_RESOLUTION')),
                patch.object(Path, 'iterdir', side_effect=AssertionError('NO_DIRECTORY_SCAN'))):
            files.inspect_model_path(str(path))
        self.assertEqual(observed, list(reversed(path.parents)) + [path])


class PointerFieldsTests(unittest.TestCase):
    def test_optional_pointer_is_not_an_enable_or_submit_action(self):
        parsed = Capture()
        parsed.feed(files.file_fields())
        field = next(attrs for tag, attrs in parsed.tags if tag == 'input')
        self.assertEqual(field['name'], 'model_path')
        self.assertEqual(field['id'], 'model-path')
        self.assertEqual(field['value'], '')
        self.assertNotIn('required', field)
        buttons = [attrs for tag, attrs in parsed.tags if tag == 'button']
        self.assertEqual(len(buttons), 2)
        self.assertTrue(all(attrs['type'] == 'button' for attrs in buttons))
        self.assertTrue(any('data-model-file-browse' in attrs for attrs in buttons))
        self.assertTrue(any('data-model-file-check' in attrs for attrs in buttons))
        self.assertTrue(any('data-model-file-result' in attrs for _, attrs in parsed.tags))
        self.assertTrue(any(attrs.get('role') == 'status' and 'data-model-file-status' in attrs
                            for _, attrs in parsed.tags))
        text = ''.join(parsed.text)
        for message in ('compatible runtime is still required', 'does not load a model',
                        'not verified model content', 'or enable reminders'):
            self.assertIn(message, text)

    def test_saved_pointer_is_escaped_and_never_rendered_as_markup(self):
        value = 'C:\\Models\\"><script>not-executable</script>.gguf'
        html = files.file_fields(value)
        parsed = Capture()
        parsed.feed(html)
        self.assertNotIn('<script>', html)
        self.assertFalse(any(tag == 'script' for tag, _ in parsed.tags))
        self.assertEqual(next(attrs for tag, attrs in parsed.tags if tag == 'input')['value'], value)
        with self.assertRaises(ValueError):
            files.file_fields(None)


class FakeFunction:
    def __init__(self, callback):
        self.callback = callback
        self.calls = []

    def __call__(self, *args):
        self.calls.append(args)
        return self.callback(*args)


class WindowsDriveTypeTests(unittest.TestCase):
    """Fake GetDriveTypeW boundary; no mapped drive is connected or inspected."""
    def library(self, kind):
        return SimpleNamespace(GetDriveTypeW=FakeFunction(lambda root: kind))

    def test_remote_unknown_missing_and_unrecognized_drive_types_fail_closed(self):
        for kind in (0, 1, 4, 7, 0xFFFFFFFF):
            library = self.library(kind)
            with self.subTest(kind=kind), patch.object(files, '_drive_library', return_value=library):
                with self.assertRaisesRegex(ValueError, '^Choose an existing ordinary local model'):
                    files._require_local_windows_drive('Z:\\')
            self.assertEqual(library.GetDriveTypeW.calls, [('Z:\\',)])
            self.assertEqual(library.GetDriveTypeW.argtypes, [ctypes.c_wchar_p])
            self.assertEqual(library.GetDriveTypeW.restype, ctypes.c_uint32)

    def test_local_fixed_removable_optical_and_ram_drive_types_are_supported(self):
        for kind in (2, 3, 5, 6):
            library = self.library(kind)
            with self.subTest(kind=kind), patch.object(files, '_drive_library', return_value=library):
                files._require_local_windows_drive('C:\\')
            self.assertEqual(library.GetDriveTypeW.calls, [('C:\\',)])

    def test_unavailable_drive_api_is_sanitized_without_fallback(self):
        for failure in (OSError('SECRET_NATIVE_DETAIL'), AttributeError('SECRET_API_DETAIL')):
            with self.subTest(failure=type(failure).__name__), patch.object(files, '_drive_library', side_effect=failure):
                with self.assertRaises(ValueError) as denied:
                    files._require_local_windows_drive('Z:\\')
            self.assertNotIn('SECRET', str(denied.exception))

    @unittest.skipUnless(os.name == 'nt', 'Windows path-consumer boundary only; native API remains simulated.')
    def test_mapped_and_unavailable_drive_refused_before_any_path_metadata(self):
        for kind in (0, 1, 4):
            library = self.library(kind)
            with (self.subTest(kind=kind), patch.object(files, '_drive_library', return_value=library),
                    patch.object(Path, 'lstat', side_effect=AssertionError('REMOTE_MUST_NOT_STAT'))):
                with self.assertRaises(ValueError):
                    files.inspect_model_path('Z:\\not-inspected\\fixture.gguf')
            self.assertEqual(library.GetDriveTypeW.calls, [('Z:\\',)])

    @unittest.skipUnless(os.name == 'nt', 'Windows path-consumer boundary only; native API remains simulated.')
    def test_fixed_drive_allows_actual_tiny_fixture_metadata(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / 'tiny fixture.gguf'
            path.write_bytes(b'NOT A MODEL')
            library = self.library(3)
            with patch.object(files, '_drive_library', return_value=library):
                observed = files.inspect_model_path(str(path))
            self.assertEqual(observed['size_bytes'], 11)
            self.assertEqual(observed['status'], 'RUNTIME_REQUIRED')
            self.assertEqual(library.GetDriveTypeW.calls, [(path.drive + '\\',)])


class NativePickerTests(unittest.TestCase):
    """Native ABI/cancel/error simulated; no actual user dialog is opened."""
    def library(self, selected=None, error=0):
        def show(pointer):
            request = pointer._obj
            self.request = request
            if selected is not None:
                target = (ctypes.c_wchar * request.nMaxFile).from_address(request.lpstrFile)
                target.value = selected
                return 1
            return 0
        return SimpleNamespace(GetOpenFileNameW=FakeFunction(show),
            CommDlgExtendedError=FakeFunction(lambda: error))

    def test_selected_path_is_returned_without_reading_or_loading_it(self):
        selected = 'C:\\Models\\tiny fixture.gguf'
        library = self.library(selected)
        with (patch.object(files, '_dialog_library', return_value=library),
                patch.object(files.sys, 'platform', 'win32'),
                patch.object(Path, 'lstat', side_effect=AssertionError('CALLER_MUST_INSPECT')),
                patch('builtins.open', side_effect=AssertionError('NO_MODEL_CONTENTS'))):
            self.assertEqual(files.choose_model_file(), selected)
        self.assertEqual(len(library.GetOpenFileNameW.calls), 1)
        self.assertFalse(library.CommDlgExtendedError.calls)
        self.assertEqual(self.request.nMaxFile, 2049)
        self.assertIsNone(self.request.hwndOwner)
        self.assertIsNone(self.request.lpfnHook)
        self.assertEqual(self.request.Flags & (0x200 | 0x2000 | 0x100), 0)  # No multi-select/create/hook.
        self.assertTrue(self.request.Flags & 0x1000)  # Existing file only.
        self.assertTrue(self.request.Flags & 0x02000000)  # No Recent Documents entry.
        self.assertTrue(self.request.Flags & 0x00100000)  # No shortcut dereference.
        self.assertEqual(self.request.lStructSize, ctypes.sizeof(files._OPENFILENAMEW))
        self.assertEqual(ctypes.sizeof(files._OPENFILENAMEW), 152 if ctypes.sizeof(ctypes.c_void_p) == 8 else 88)

    def test_cancel_is_none_and_native_error_is_sanitized_without_retry(self):
        for error in (0, 0x3003):
            library = self.library(error=error)
            with (self.subTest(error=error), patch.object(files, '_dialog_library', return_value=library),
                    patch.object(files.sys, 'platform', 'win32')):
                if error:
                    with self.assertRaisesRegex(ValueError, '^The Windows file picker could not finish'):
                        files.choose_model_file()
                else:
                    self.assertIsNone(files.choose_model_file())
            self.assertEqual(len(library.GetOpenFileNameW.calls), 1)
            self.assertEqual(len(library.CommDlgExtendedError.calls), 1)

    def test_unavailable_platform_and_library_fail_closed_without_fallback(self):
        with (patch.object(files.sys, 'platform', 'linux'),
                patch.object(files, '_dialog_library', side_effect=AssertionError('NO_NATIVE_CALL'))):
            with self.assertRaisesRegex(ValueError, '^The file picker is available on Windows'):
                files.choose_model_file()
        with (patch.object(files.sys, 'platform', 'win32'),
                patch.object(files, '_dialog_library', side_effect=OSError('SECRET_DLL_DETAIL'))):
            with self.assertRaises(ValueError) as denied:
                files.choose_model_file()
        self.assertNotIn('SECRET_DLL_DETAIL', str(denied.exception))


if __name__ == '__main__':
    unittest.main()
