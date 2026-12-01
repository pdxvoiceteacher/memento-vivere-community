"""Bounded source tests for installer packaging; never executes Setup.exe."""
import contextlib
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import stat
import tempfile
import threading
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent

def load(name):
    spec = importlib.util.spec_from_file_location(name, HERE / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

B = load('build_installer')
D = load('desktop_app')


@unittest.skipUnless((HERE / 'input_manifest.json').is_file(), 'Private-profile manifest is absent from the public export.')
class PackagingTests(unittest.TestCase):
    def test_rejects_unsafe_relative_paths(self):
        for name in ('', 'C:/outside', 'C:relative', '/outside', '\\outside', '\\\\server\\share', '../a', 'a/../b', 'a:stream', 'a/b:stream', '.', 'a/../../b'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                B.safe_relative(name)

    def test_accepts_regular_relative_paths(self):
        for name in ('Lib/os.py', 'Lib/site-packages/a.dist-info/LICENSE', 'app/memento.py'):
            self.assertFalse(B.safe_relative(name).is_absolute())

    def test_pinned_byte_mismatch_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); (root / 'input').write_bytes(b'good')
            pins = {'input': hashlib.sha256(b'good').hexdigest()}
            B.verify_files(root, pins)
            (root / 'input').write_bytes(b'bad')
            with self.assertRaisesRegex(ValueError, 'Pinned input bytes differ'):
                B.verify_files(root, pins)

    def test_version_probe_uses_copied_runtime_without_site(self):
        text = (HERE / 'build_installer.py').read_text()
        self.assertIn("[str(runtime / 'python.exe'), '-I', '-S', '-B', '-c'", text)
        self.assertNotIn("[str(python_home / 'python.exe')", text)

    def test_source_identity_is_exact(self):
        inputs = B.input_manifest()
        required = {'memento.py', 'scripts/start_local.py',
                    'integrations/chatgpt/memento_events/local_ui.py',
                    'integrations/chatgpt/memento_events/ollama_local.py',
                    'integrations/chatgpt/memento_events/ollama_ui.py',
                    'integrations/chatgpt/memento_events/source_documents.py',
                    'integrations/chatgpt/memento_events/source_grounding.py',
                    'integrations/chatgpt/memento_events/source_https.py',
                    'integrations/chatgpt/memento_events/source_pdf.py',
                    'tests/test_source_documents.py', 'tests/test_source_https.py',
                    'tests/test_source_grounding.py', 'tests/test_source_grounding_ui.py',
                    'tests/test_source_ollama_transport.py',
                    'tests/test_source_pdf.py', 'tests/test_pdf_grounding.py',
                    'tests/test_pdf_source_ui.py', 'docs/GOOGLE_DRIVE_SOURCE_CONNECTION.md',
                    'integrations/chatgpt/memento_events/setup_draft.py',
                    'integrations/chatgpt/memento_events/setup_ui.py',
                    'tests/test_setup_draft.py', 'tests/test_setup_assistant.py',
                    'docs/LOCAL_OLLAMA.md'}
        self.assertTrue(required <= inputs['source_git_blobs'].keys())
        B.verify_files(B.ROOT, inputs['source_git_blobs'], git_blobs=True)

    def test_manifest_avoids_self_reference_and_stages_packaging(self):
        inputs = B.input_manifest()
        self.assertFalse(any(name.startswith('packaging/windows/') for name in inputs['source_git_blobs']))
        staged = B.source_paths(inputs)
        for name in ('build_installer.py', 'input_manifest.json', 'compiler_manifest.json',
                     'desktop_app.py', 'memento.iss', 'INSTALL_NOTES.txt'):
            self.assertIn('packaging/windows/' + name, staged)

    def test_all_pinned_inputs_are_relative(self):
        inputs = B.input_manifest()
        for category in ('source_git_blobs', 'runtime_sha256', 'dependency_sha256'):
            for name in inputs[category]:
                B.safe_relative(name)
        self.assertNotIn('pip/__init__.py', inputs['dependency_sha256'])
        self.assertEqual(len(inputs['runtime_sha256']), 782)
        self.assertEqual(len(inputs['dependency_sha256']), 1058)
        self.assertEqual(B.DEPENDENCIES['pypdf'], '7.2.0')
        self.assertIn('pypdf-7.2.0.dist-info/licenses/LICENSE', inputs['dependency_sha256'])
        self.assertFalse(any('__pycache__' in Path(name).parts or name.endswith(('.pyc', '.pyo'))
                             for name in inputs['dependency_sha256']))
        self.assertIn('pythonw.exe', inputs['runtime_sha256'])

    def test_reparse_ancestor_is_refused(self):
        class Info:
            st_mode = stat.S_IFDIR
            st_file_attributes = stat.FILE_ATTRIBUTE_REPARSE_POINT
        with patch.object(Path, 'lstat', return_value=Info()):
            with self.assertRaises(ValueError):
                B.no_link_ancestors(Path.cwd() / 'example')

    def test_installer_is_per_user_and_release_isolated(self):
        text = (HERE / 'memento.iss').read_text()
        self.assertIn('PrivilegesRequired=lowest', text)
        self.assertIn('DestDir: "{app}\\releases\\{#BuildTag}"', text)
        self.assertIn('Flags: nowait postinstall skipifsilent unchecked', text)
        self.assertIn('CloseApplications=no', text)
        for forbidden in ('[Registry]', '[InstallDelete]', '[UninstallDelete]', 'runascurrentuser', 'runasoriginaluser'):
            self.assertNotIn(forbidden, text)

    def test_shortcuts_need_no_terminal_and_preserve_stable_data_namespace(self):
        text = (HERE / 'memento.iss').read_text()
        sections = text.split('[Icons]', 1)[1]
        self.assertEqual(sections.count('runtime\\pythonw.exe'), 3)
        self.assertNotIn('runtime\\python.exe', sections)
        self.assertEqual(B.STATE_NAMESPACE, 'MementoVivere-local')
        self.assertNotIn('source_digest[:12]', (HERE / 'build_installer.py').read_text().split("'state_namespace':", 1)[1].split('\n', 1)[0])

    def test_check_does_not_create_state_lock_listener_or_browser(self):
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory) / 'trial'
            with patch.object(D, 'check_dependencies'), patch.object(D.socket, 'socket') as listener, patch.object(D.webbrowser, 'open') as browser, contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(D.main(['--check', '--state-dir', str(state)]), 0)
            listener.assert_not_called(); browser.assert_not_called()
            self.assertFalse(state.exists())
            self.assertFalse(state.with_name(state.name + '.lock').exists())

    def test_default_state_uses_read_only_stable_resolver(self):
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory) / B.STATE_NAMESPACE
            with patch('packaging.windows.upgrade_state.default_state_path', return_value=state) as resolver:
                self.assertEqual(D.default_state(), state)
            resolver.assert_called_once_with()
            self.assertFalse(state.exists())

    def test_browser_opens_only_after_server_started(self):
        class Server:
            started = True
        with patch.object(D.webbrowser, 'open', return_value=True) as browser:
            D.open_when_ready(Server(), 'http://127.0.0.1:12345/', threading.Event())
        browser.assert_called_once_with('http://127.0.0.1:12345/', new=2)

    def test_stopped_startup_never_opens_browser(self):
        stopped = threading.Event(); stopped.set()
        class Server:
            started = False
        with patch.object(D.webbrowser, 'open') as browser:
            D.open_when_ready(Server(), 'http://127.0.0.1:12345/', stopped)
        browser.assert_not_called()



class PublicPackagingTests(unittest.TestCase):
    """Public recipe and explicit-export custody; simulated version probe only."""
    def test_public_requires_explicit_reviewed_source_without_private_fallback(self):
        with self.assertRaisesRegex(ValueError, 'explicit public source manifest'):
            B.input_manifest(profile='public')
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'source.json'
            for value in ({'format': 1, 'integration_commit': None, 'source_git_blobs': {'a': 'a' * 40}},
                          {'format': 1, 'integration_commit': 'a' * 40, 'source_git_blobs': {}},
                          {'format': 1, 'integration_commit': 'a' * 40, 'source_git_blobs': {'a': 'BAD'}}):
                path.write_text(json.dumps(value), encoding='utf-8')
                with self.assertRaisesRegex(ValueError, 'Invalid reviewed public source identity'):
                    B.input_manifest(profile='public', source_manifest=path)

    def test_public_source_membership_never_adds_private_packaging_or_evidence(self):
        inputs = {'profile': 'PUBLIC_PSF_EMBEDDABLE',
                  'source_git_blobs': {'memento.py': 'a' * 40, 'packaging/windows/PUBLIC_BUILD.md': 'b' * 40}}
        self.assertEqual(B.source_paths(inputs), ['memento.py', 'packaging/windows/PUBLIC_BUILD.md'])
        self.assertNotIn('packaging/windows/input_manifest.json', B.source_paths(inputs))

    def test_source_identity_cannot_override_runtime_and_duplicate_keys_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'source.json'
            valid = {'format': 1, 'integration_commit': 'a' * 40, 'source_git_blobs': {'memento.py': 'b' * 40}}
            for key in ('runtime_sha256', 'dependency_sha256', 'profile', 'python', 'runtime_paths'):
                path.write_text(json.dumps({**valid, key: {}}), encoding='utf-8')
                with self.assertRaisesRegex(ValueError, 'Invalid reviewed public source identity'):
                    B.input_manifest(profile='public', source_manifest=path)
            path.write_text(json.dumps(valid)[:-1] + ',"format":1}', encoding='utf-8')
            with self.assertRaisesRegex(ValueError, 'Duplicate public manifest field'):
                B.input_manifest(profile='public', source_manifest=path)
            for name in ('../escape', 'NUL.txt', 'folder/trailing.', 'folder/control\x01.py'):
                path.write_text(json.dumps({**valid, 'source_git_blobs': {name: 'b' * 40}}), encoding='utf-8')
                with self.assertRaises(ValueError):
                    B.input_manifest(profile='public', source_manifest=path)

    def test_manifest_digest_binds_the_same_bytes_parsed_even_if_file_changes(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'source.json'
            original = json.dumps({'format': 1, 'integration_commit': 'a' * 40,
                                   'source_git_blobs': {'memento.py': 'b' * 40}}).encode()
            path.write_bytes(original)
            read_bytes = Path.read_bytes
            observed = []
            def changing(candidate):
                data = read_bytes(candidate)
                if candidate == path:
                    observed.append(candidate)
                    candidate.write_bytes(b'REPLACED AFTER THE ONE READ')
                return data
            with patch.object(Path, 'read_bytes', changing):
                result = B.input_manifest(profile='public', source_manifest=path)
            self.assertEqual(observed, [path])
            self.assertEqual(result['source_manifest_sha256'], hashlib.sha256(original).hexdigest())
            self.assertEqual(result['integration_commit'], 'a' * 40)

    def test_archive_paths_refuse_windows_devices_control_names_and_file_ancestors(self):
        preparation = load('prepare_public_inputs')
        for name in ('NUL', 'aux.txt', 'folder/file.', 'folder/file ', 'folder/a\x01.txt'):
            with self.assertRaises(ValueError):
                preparation.safe_member(name)
        import zipfile
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / 'collision.zip'
            with zipfile.ZipFile(archive, 'w') as writer:
                writer.writestr('ancestor', b'a file')
                writer.writestr('ancestor/child.txt', b'cannot be its child')
            with self.assertRaisesRegex(ValueError, 'file/directory collision'):
                preparation.extract(archive, Path(directory) / 'output')

    def test_download_metadata_cannot_escape_output_or_accept_http_redirect(self):
        preparation = load('prepare_public_inputs')
        for name in ('../package.whl', 'nested/package.whl', 'C:package.whl', 'NUL.whl', 'package.whl.', '.', ''):
            with self.subTest(name=name), self.assertRaises(ValueError):
                preparation.download_name(name)
        self.assertEqual(preparation.download_name('package-1.0-py3-none-any.whl'), 'package-1.0-py3-none-any.whl')
        class Downgrade:
            url = 'http://files.pythonhosted.org/package.whl'
            def __enter__(self): return self
            def __exit__(self, *_): pass
            def read(self, _): raise AssertionError('A downgraded body must not be read.')
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / 'package.whl'
            with patch.object(preparation, 'urlopen', return_value=Downgrade()):
                with self.assertRaisesRegex(ValueError, 'Unexpected artifact redirect'):
                    preparation.fetch('https://files.pythonhosted.org/package.whl', target)
            self.assertFalse(target.exists())

    def test_official_public_inputs_include_all_dependency_licenses_and_compatible_native_wheel(self):
        value = json.loads((HERE / 'public_inputs.json').read_text(encoding='utf-8'))
        self.assertEqual(value['dependencies'], B.DEPENDENCIES)
        self.assertEqual(value['runtime_paths'], ['python314.zip', '.', 'Lib/site-packages'])
        for required in ('python.exe', 'pythonw.exe', 'python314.zip', 'LICENSE.txt'):
            self.assertIn(required, value['runtime_sha256'])
        self.assertEqual(len(value['wheels']), len(B.DEPENDENCIES))
        for row in value['wheels']:
            self.assertTrue(row['url'].startswith('https://files.pythonhosted.org/'))
            self.assertEqual(len(row['sha256']), 64)
            prefix = row['filename'].split('-')[0].lower()
            self.assertTrue(any(name.lower().startswith(prefix + '-') for name in value['license_files']), row['name'])
        self.assertTrue(next(row for row in value['wheels'] if row['name'] == 'rpds-py')['filename'].endswith('-cp314-cp314-win_amd64.whl'))
        supplemental = next(row for row in value['wheels'] if row['name'] == 'standardwebhooks')['supplemental_license']
        self.assertEqual(supplemental['source_comparison'], 'ALL_WHEEL_PYTHON_FILES_BYTE_IDENTICAL')
        self.assertIn(supplemental['path'], value['dependency_sha256'])

    def test_public_stage_copies_only_reviewed_export_and_writes_isolated_embedded_path(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'source'; source.mkdir()
            packaging = source / 'packaging/windows'; packaging.mkdir(parents=True)
            (source / 'memento.py').write_text('# Fake export fixture; never executed.', encoding='utf-8')
            (packaging / 'PRIVATE-UNLISTED.txt').write_text('Must not be packaged.', encoding='utf-8')
            runtime = root / 'runtime'; runtime.mkdir()
            for name in ('python.exe', 'python314.zip', 'python314._pth', 'LICENSE.txt'):
                (runtime / name).write_bytes(b'Fake pinned input, not executable.')
            dependencies = root / 'dependencies'; dependencies.mkdir()
            (dependencies / 'fixture.py').write_text('# Fake package, never imported.', encoding='utf-8')
            public = json.loads((HERE / 'public_inputs.json').read_text(encoding='utf-8'))
            public.update(dependencies={}, runtime_sha256={row['path']: row['sha256'] for row in B.manifest(runtime)},
                          dependency_sha256={row['path']: row['sha256'] for row in B.manifest(dependencies)})
            (packaging / 'public_inputs.json').write_text(json.dumps(public), encoding='utf-8')
            (packaging / 'build_installer.py').write_text('# Fake builder fixture; never executed.', encoding='utf-8')
            pins = {}
            (packaging / 'compiler_manifest.json').write_text('{"files":[]}', encoding='utf-8')
            (packaging / 'memento.iss').write_text('; Fake compiler controls; never executed.', encoding='utf-8')
            for name in B.RUNTIME_NOTICE_SHA256:
                target = source / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes((B.ROOT / name).read_bytes())
            controls = tuple(sorted(B.PUBLIC_CONTROL_PATHS))
            for name in ('memento.py', *controls):
                body = (source / name).read_bytes()
                pins[name] = hashlib.sha1(b'blob ' + str(len(body)).encode() + b'\0' + body).hexdigest()
            source_manifest = root / 'reviewed.json'
            source_manifest.write_text(json.dumps({'format': 1, 'integration_commit': 'a' * 40,
                'source_git_blobs': pins}), encoding='utf-8')
            output = root / 'build'
            with (patch.object(B, 'ROOT', source), patch.object(B, 'DEPENDENCIES', {}),
                    patch.object(B.metadata, 'distributions', return_value=[]),
                    patch.object(B.subprocess, 'check_output', return_value='3.14.10\n') as probe):
                for required in controls:
                    source_manifest.write_text(json.dumps({'format': 1, 'integration_commit': 'a' * 40,
                        'source_git_blobs': {name: value for name, value in pins.items() if name != required}}), encoding='utf-8')
                    with self.assertRaisesRegex(ValueError, 'must pin the builder, official inputs and compiler controls'):
                        B.stage(output, runtime, dependencies, profile='public', source_manifest=source_manifest)
                    self.assertFalse(output.exists())
                    probe.assert_not_called()
                for name in B.RUNTIME_NOTICE_SHA256:
                    target = source / name
                    original = target.read_bytes()
                    for action in ('missing', 'tampered'):
                        with self.subTest(notice=name, action=action):
                            current_pins = dict(pins)
                            if action == 'missing':
                                target.unlink()
                            else:
                                target.write_bytes(original + b'CHANGED TERMS')
                                # Even a caller-supplied manifest which re-pins
                                # changed text cannot replace reviewed terms.
                                body = target.read_bytes()
                                current_pins[name] = hashlib.sha1(b'blob ' + str(len(body)).encode() + b'\0' + body).hexdigest()
                            source_manifest.write_text(json.dumps({'format': 1, 'integration_commit': 'a' * 40,
                                'source_git_blobs': current_pins}), encoding='utf-8')
                            try:
                                with self.assertRaisesRegex(ValueError, 'Missing regular input|Pinned input bytes differ'):
                                    B.stage(output, runtime, dependencies, profile='public', source_manifest=source_manifest)
                                self.assertFalse(output.exists())
                                probe.assert_not_called()
                            finally:
                                target.write_bytes(original)
                source_manifest.write_text(json.dumps({'format': 1, 'integration_commit': 'a' * 40,
                    'source_git_blobs': pins}), encoding='utf-8')
                payload, info = B.stage(output, runtime, dependencies, profile='public', source_manifest=source_manifest)
            self.assertEqual(sorted(row['path'] for row in B.manifest(payload / 'app')), sorted(pins))
            self.assertEqual((payload / 'runtime/python314._pth').read_text(), 'python314.zip\n.\nLib/site-packages\n')
            self.assertEqual(probe.call_args.args[0][0], str(payload / 'runtime/python.exe'))
            self.assertEqual(info['version'], '0.8.0a1')
            self.assertEqual(info['live_reminder'], 'OFF_UNTIL_EXPLICIT_LOCAL_APPROVAL')
            self.assertEqual(info['state_namespace'], B.STATE_NAMESPACE)

    def test_public_compile_uses_reviewed_staged_controls_and_refuses_payload_tampering(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            source = base / 'source'
            root_controls = source / 'packaging/windows'; root_controls.mkdir(parents=True)
            (root_controls / 'public_inputs.json').write_bytes((HERE / 'public_inputs.json').read_bytes())
            tool = base / 'compiler'; tool.mkdir()
            compiler = tool / 'ISCC.exe'; compiler.write_bytes(b'Fake compiler, never executed.')
            controls = {'compiler_manifest.json': json.dumps({'files': B.manifest(tool)}),
                        'memento.iss': '; Reviewed immutable script fixture.',
                        'build_installer.py': '# Fake builder fixture; never executed.',
                        'public_inputs.json': (HERE / 'public_inputs.json').read_text(encoding='utf-8')}
            output = base / 'output'; output.mkdir()
            payload = output / 'payload'
            staged = payload / 'app/packaging/windows'; staged.mkdir(parents=True)
            pins = {}
            for name, body in controls.items():
                (root_controls / name).write_text(body, encoding='utf-8')
                (staged / name).write_text(body, encoding='utf-8')
                data = (staged / name).read_bytes()
                pins['packaging/windows/' + name] = hashlib.sha1(b'blob ' + str(len(data)).encode() + b'\0' + data).hexdigest()
            for name in B.RUNTIME_NOTICE_SHA256:
                data = (B.ROOT / name).read_bytes()
                for destination in (source / name, payload / 'app' / name):
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    destination.write_bytes(data)
                pins[name] = hashlib.sha1(b'blob ' + str(len(data)).encode() + b'\0' + data).hexdigest()
            reviewed = base / 'source.json'
            reviewed.write_text(json.dumps({'format': 1, 'integration_commit': 'a' * 40,
                                            'source_git_blobs': pins}), encoding='utf-8')
            info = {'distribution_profile': 'PUBLIC_UNSIGNED_PREVIEW', 'source_manifest_sha256': B.digest(reviewed),
                    'integration_commit': 'a' * 40, 'source_sha256': 'b' * 64, 'version': B.PUBLIC_VERSION}
            info_path = payload / 'build-info.json'
            info_path.write_text(json.dumps(info), encoding='utf-8')
            runtime_file = payload / 'runtime/python.exe'; runtime_file.parent.mkdir()
            runtime_file.write_bytes(b'Fake staged runtime, never executed.')
            (payload / 'PAYLOAD_SHA256.json').write_text(json.dumps(B.manifest(payload)), encoding='utf-8')
            # Changing the original tree after staging cannot select new controls.
            for name in ('compiler_manifest.json', 'memento.iss'):
                (root_controls / name).write_text('MUTATED ROOT CONTROL', encoding='utf-8')
            def fake_compile(command, **kwargs):
                artifact = output / 'artifacts' / f'Memento-Vivere-Local-{B.PUBLIC_VERSION}-Windows-x64-Setup.exe'
                artifact.write_bytes(b'Fake test result, not an executable.')
                return SimpleNamespace(returncode=0, stdout='Simulated compiler.', stderr='')
            with (patch.object(B, 'ROOT', source), patch.object(B, 'COMPILER_SHA256', B.digest(compiler)),
                  patch.object(B.subprocess, 'run', side_effect=fake_compile) as invoke):
                info_path.write_text(json.dumps({**info, 'distribution_profile': 'PRIVATE_SAME_USER'}), encoding='utf-8')
                with self.assertRaisesRegex(ValueError, 'cannot downgrade'):
                    B.compile_installer(output, payload, compiler, source_manifest=reviewed)
                invoke.assert_not_called()
                info_path.write_text(json.dumps(info), encoding='utf-8')
                original = runtime_file.read_bytes()
                runtime_file.write_bytes(b'Changed runtime bytes.')
                with self.assertRaisesRegex(ValueError, 'payload membership, size or hash'):
                    B.compile_installer(output, payload, compiler, source_manifest=reviewed)
                invoke.assert_not_called()
                runtime_file.write_bytes(original)
                unexpected = runtime_file.with_name('UNREVIEWED.dll')
                unexpected.write_bytes(b'Unexpected additional runtime file.')
                with self.assertRaisesRegex(ValueError, 'payload membership, size or hash'):
                    B.compile_installer(output, payload, compiler, source_manifest=reviewed)
                invoke.assert_not_called()
                unexpected.unlink()
                for name in B.RUNTIME_NOTICE_SHA256:
                    target = payload / 'app' / name
                    original = target.read_bytes()
                    for action in ('missing', 'tampered'):
                        with self.subTest(notice=name, action=action):
                            if action == 'missing':
                                target.unlink()
                            else:
                                target.write_bytes(original + b'CHANGED NOTICE')
                            try:
                                with self.assertRaisesRegex(ValueError, 'payload membership, size or hash'):
                                    B.compile_installer(output, payload, compiler, source_manifest=reviewed)
                                invoke.assert_not_called()
                            finally:
                                target.write_bytes(original)
                B.compile_installer(output, payload, compiler, source_manifest=reviewed)
                self.assertEqual(invoke.call_args.args[0][-1], str(staged / 'memento.iss'))
                self.assertIn('/DRequireRuntimeTerms=1', invoke.call_args.args[0])
                invoke.assert_called_once()
                (staged / 'memento.iss').write_text('TAMPERED PAYLOAD SCRIPT', encoding='utf-8')
                with self.assertRaisesRegex(ValueError, 'payload membership, size or hash'):
                    B.compile_installer(output, payload, compiler, source_manifest=reviewed)
                invoke.assert_called_once()

if __name__ == '__main__':
    unittest.main(verbosity=2)
