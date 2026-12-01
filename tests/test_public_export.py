"""Disposable Git exports; never read a real application store or credentials."""
import ast
import importlib.util
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import zipfile

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('public_export', ROOT / 'tools/export_public_source.py')
E = importlib.util.module_from_spec(spec)
spec.loader.exec_module(E)


def selected_sources(root):
    policy_path = root / 'packaging/public_source_policy.json'
    if policy_path.is_file():
        return E.read_policy(policy_path)['files']
    # Reviewed public ZIPs/payloads omit private policy and Git metadata.
    # Inspect actual regular files, without executing imports.
    files = {}
    for path in root.rglob('*'):
        relative = path.relative_to(root)
        if any(part in E.FORBIDDEN_PARTS for part in relative.parts):
            continue
        E.no_links(path)
        if path.is_file():
            files[relative.as_posix()] = relative.as_posix()
    return files


class PublicExportTests(unittest.TestCase):
    def test_reviewed_policy_closes_unconditional_project_imports(self):
        """Check real admitted modules, including the three lost sibling imports.

        Parse only module-level imports. Function-local optional native features
        remain separately qualified; this does not claim to resolve arbitrary
        dynamic imports or install external authentication dependencies.
        """
        def missing(files, root):
            modules = {}
            for destination, source in files.items():
                if destination.endswith('.py'):
                    parts = destination.removeprefix('src/').removesuffix('.py').split('/')
                    if parts[-1] == '__init__':
                        parts.pop()
                    modules['.'.join(parts)] = source

            def present(name):
                return name in modules or any(module.startswith(name + '.') for module in modules)

            unresolved = set()
            for module, source in modules.items():
                tree = ast.parse((root / source).read_text(encoding='utf-8-sig'), filename=source)
                package = module if source.endswith('/__init__.py') else module.rpartition('.')[0]
                for node in tree.body:
                    if isinstance(node, ast.Import):
                        imports = [alias.name for alias in node.names]
                    elif isinstance(node, ast.ImportFrom):
                        name = '.' * node.level + (node.module or '')
                        imports = [importlib.util.resolve_name(name, package) if node.level else name]
                    else:
                        continue
                    for name in imports:
                        if name.split('.')[0] in {'integrations', 'triadicbrain'} and not present(name):
                            unresolved.add(name)
            return unresolved

        policy = selected_sources(ROOT)
        self.assertEqual(missing(policy, ROOT), set())
        # Reproduce each actual omission: dropping a file must break this guard,
        # rather than passing simply because the module exists in this checkout.
        for sibling in ('model_projection', 'request_auth', 'request_lifecycle'):
            path = 'integrations/chatgpt/' + sibling + '.py'
            with self.subTest(sibling=sibling):
                incomplete = {name: source for name, source in policy.items() if name != path}
                self.assertIn('integrations.chatgpt.' + sibling, missing(incomplete, ROOT))
        with tempfile.TemporaryDirectory() as directory:
            unpacked = Path(directory)
            for destination, source in policy.items():
                if destination.endswith('.py'):
                    target = unpacked / destination
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes((ROOT / source).read_bytes())
            self.assertFalse((unpacked / '.git').exists())
            self.assertEqual(missing(selected_sources(unpacked), unpacked), set())

    def test_selected_root_relative_file_assets_include_subprocess_consumers(self):
        """Check static ROOT/HERE file producers; user/generated paths are separate."""
        policy = selected_sources(ROOT)
        assets = set()
        for destination, source in policy.items():
            if not source.endswith('.py'):
                continue
            tree = ast.parse((ROOT / source).read_text(encoding='utf-8-sig'), filename=source)
            for node in ast.walk(tree):
                parts = []
                while isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
                    if not isinstance(node.right, ast.Constant) or not isinstance(node.right.value, str):
                        break
                    parts.insert(0, node.right.value)
                    node = node.left
                if not parts or not isinstance(node, ast.Name) or node.id not in {'ROOT', 'HERE'}:
                    continue
                base = Path() if node.id == 'ROOT' else Path(destination).parent
                asset = (base / Path(*parts)).as_posix()
                if Path(asset).suffix in {'.py', '.md', '.json', '.txt', '.iss', '.cmd', '.ps1'}:
                    assets.add(asset)
        # The legacy private builder and its canonical checks explicitly require
        # their private manifest; its absence is the public-profile boundary.
        optional_private = {'packaging/windows/input_manifest.json'}
        self.assertEqual(assets - policy.keys() - optional_private, set())
        example = 'examples/local_consumer.py'
        self.assertIn(example, assets)
        self.assertEqual(assets - (policy.keys() - {example}) - optional_private, {example})

    def fixture(self, root):
        repo = root / 'repo'
        repo.mkdir()
        subprocess.run(['git', 'init', '-q', str(repo)], check=True, capture_output=True)
        for name, data in {'app.py': b'print("example")\n',
                           'public.md': b'Public guide\n',
                           'private.txt': b'PRIVATE_FIXTURE_DO_NOT_EXPORT\n'}.items():
            (repo / name).write_bytes(data)
        E.git(repo, 'add', '.')
        E.git(repo, '-c', 'user.name=Export Test', '-c', 'user.email=export@example.invalid',
              '-c', 'core.autocrlf=false', 'commit', '-qm', 'Disposable fixture')
        revision = E.git(repo, 'rev-parse', 'HEAD').decode().strip()
        policy = root / 'policy.json'
        policy.write_text(json.dumps({'format': 1, 'scope': 'LOCAL_APP_PUBLIC_REVIEW_ONLY',
                                      'files': {'app.py': 'app.py', 'README.md': 'public.md'}}))
        return repo, revision, policy

    def test_git_bytes_only_and_explicit_selection(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            repo, revision, policy = self.fixture(root)
            (repo / 'app.py').write_bytes(b'UNCOMMITTED_PRIVATE_FIXTURE')
            (repo / 'owner.sqlite3').write_bytes(b'UNTRACKED_OWNER_FIXTURE')
            result = E.export(repo, revision, policy, root / 'export')
            self.assertEqual(result['files'], 2)
            self.assertEqual((root / 'export/source/app.py').read_bytes(), b'print("example")\n')
            self.assertEqual((root / 'export/source/README.md').read_bytes(), b'Public guide\n')
            with zipfile.ZipFile(root / 'export/Memento-Vivere-Public-Source-Review.zip') as archive:
                self.assertEqual(archive.namelist(), ['README.md', 'app.py'])
                self.assertNotIn(b'PRIVATE_FIXTURE', b''.join(archive.read(n) for n in archive.namelist()))
            self.assertFalse((root / 'export/source/.git').exists())

    def test_reproducible_archive(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            repo, revision, policy = self.fixture(root)
            a = E.export(repo, revision, policy, root / 'a')
            b = E.export(repo, revision, policy, root / 'b')
            self.assertEqual(a['archive_sha256'], b['archive_sha256'])

    def test_forbidden_paths(self):
        for path in ('../outside', '/outside', 'C:/outside', 'a\\b', '.git/config',
                     'data.sqlite3', 'secret.key', 'docs/papers/article.docx',
                     'integrations/evidence/owner.txt', '.env', 'a/../b', 'a:stream',
                     'a/CON.py', 'readme.md ', 'a\n.py', 'owner.sqlite3-wal'):
            with self.subTest(path=path), self.assertRaises(ValueError):
                E.relative(path)

    def test_refuses_untracked_missing_case_collision_and_symbolic_revision(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            repo, revision, policy = self.fixture(root)
            with self.assertRaises(ValueError):
                E.export(repo, 'HEAD', policy, root / 'symbolic')
            data = json.loads(policy.read_text())
            data['files']['readme.MD'] = 'public.md'
            policy.write_text(json.dumps(data))
            with self.assertRaises(ValueError):
                E.export(repo, revision, policy, root / 'collision')
            data['files'] = {'not-there.py': 'not-there.py'}
            policy.write_text(json.dumps(data))
            with self.assertRaises(ValueError):
                E.export(repo, revision, policy, root / 'missing')
            self.assertFalse((root / 'missing').exists())

    def test_never_overwrites_existing_output_or_writes_inside_source(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            repo, revision, policy = self.fixture(root)
            output = root / 'preserve'
            output.mkdir()
            sentinel = output / 'original'
            sentinel.write_bytes(b'PRESERVE')
            with self.assertRaises(ValueError):
                E.export(repo, revision, policy, output)
            self.assertEqual(sentinel.read_bytes(), b'PRESERVE')
            with self.assertRaises(ValueError):
                E.export(repo, revision, policy, repo / 'export')
            (root / 'sibling').mkdir()
            with self.assertRaises(ValueError):
                E.export(repo, revision, policy, root / 'sibling/../repo/alias')

    def test_duplicate_policy_keys_are_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            policy = Path(directory) / 'policy.json'
            policy.write_text('{"format":1,"scope":"LOCAL_APP_PUBLIC_REVIEW_ONLY",'
                              '"files":{"README.md":"a.md","README.md":"b.md"}}')
            with self.assertRaises(ValueError):
                E.read_policy(policy)

    def test_policy_change_after_capture_cannot_relabel_the_selected_content(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            repo, revision, policy = self.fixture(root)
            admitted_digest = hashlib.sha256(policy.read_bytes()).hexdigest()
            original_git = E.git

            def replace_policy(repo, *args):
                if args[0] == 'ls-tree':
                    policy.write_text(json.dumps({'format': 1,
                        'scope': 'LOCAL_APP_PUBLIC_REVIEW_ONLY',
                        'files': {'README.md': 'private.txt'}}))
                return original_git(repo, *args)

            with patch.object(E, 'git', side_effect=replace_policy):
                E.export(repo, revision, policy, root / 'export')
            manifest = json.loads((root / 'export/EXPORT_PROVENANCE.json').read_text())
            self.assertEqual(manifest['policy_sha256'], admitted_digest)
            self.assertEqual((root / 'export/source/README.md').read_bytes(), b'Public guide\n')

    def test_replacement_ref_cannot_change_the_reviewed_export_tree(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            repo, revision, policy = self.fixture(root)
            original = E.git(repo, 'rev-parse', revision + ':app.py').decode().strip()
            (repo / 'app.py').write_bytes(b'PRIVATE_REPLACEMENT_FIXTURE')
            E.git(repo, 'add', '.')
            E.git(repo, '-c', 'user.name=Export Test', '-c', 'user.email=export@example.invalid',
                  'commit', '-qm', 'Replacement fixture')
            replacement = E.git(repo, 'rev-parse', 'HEAD').decode().strip()
            E.git(repo, 'replace', revision, replacement)
            E.export(repo, revision, policy, root / 'export')
            self.assertEqual((root / 'export/source/app.py').read_bytes(), b'print("example")\n')
            provenance = json.loads((root / 'export/EXPORT_PROVENANCE.json').read_text())
            self.assertEqual(next(row['source_git_blob'] for row in provenance['files']
                                  if row['path'] == 'app.py'), original)

    def test_manifest_mode_reproduces_clean_tree_and_refuses_private_artifacts(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            repo, _, _ = self.fixture(root)
            names = ['LICENSE', 'packaging/windows/build_installer.py',
                     'packaging/windows/public_inputs.json', 'packaging/windows/desktop_app.py',
                     'memento.py', 'integrations/chatgpt/memento_events/local_ui.py']
            for name in names:
                target = repo / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(b'FIXTURE\n')
            E.git(repo, 'add', '.')
            E.git(repo, '-c', 'user.name=Export Test', '-c', 'user.email=export@example.invalid',
                  'commit', '-qm', 'Public fixture tree')
            revision = E.git(repo, 'rev-parse', 'HEAD').decode().strip()
            manifest = root / 'manifest.json'
            E.write_source_manifest(repo, revision, manifest)
            data = json.loads(manifest.read_text())
            self.assertEqual(data['integration_commit'], revision)
            self.assertEqual(data['source_git_blobs']['memento.py'],
                             E.git(repo, 'rev-parse', revision + ':memento.py').decode().strip())
            with self.assertRaises(ValueError):
                E.write_source_manifest(repo, revision, manifest)
            (repo / 'owner.sqlite3').write_bytes(b'PRIVATE_FIXTURE')
            E.git(repo, 'add', '.')
            E.git(repo, '-c', 'user.name=Export Test', '-c', 'user.email=export@example.invalid',
                  'commit', '-qm', 'Private fixture must block')
            private_revision = E.git(repo, 'rev-parse', 'HEAD').decode().strip()
            with self.assertRaises(ValueError):
                E.write_source_manifest(repo, private_revision, root / 'blocked.json')
            self.assertFalse((root / 'blocked.json').exists())


if __name__ == '__main__':
    unittest.main()
