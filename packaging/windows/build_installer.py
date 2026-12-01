"""Build a per-user Inno payload from pinned private or public inputs; never install it."""
import argparse
import hashlib
import importlib.metadata as metadata
import json
import re
from pathlib import Path, PureWindowsPath
import stat
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
BASE = '2473b31a3be015c0b3a089a02b2c153c9bd83208'
LAUNCHER = 'c10367ee45924fdbd6dec476119be6cece0d7464'
UI = '2eaad5cd9a371aa20dbf2881a8c1ceef563ea1e8'
INTEGRATION = '00e6aa4436de08246af834e5a42e2b504ea1ce96'
VERSION = '0.7.2'
PUBLIC_VERSION = '0.8.0a1'
RUNTIME_NOTICE_SHA256 = {
    'packaging/windows/RUST_COMPONENT_NOTICES.txt': '3716592bab1b21a4dc4e8c41db1feeffd37ed003a69328b372eda18157cd3619',
    'packaging/windows/rust-standard-library/COPYRIGHT': '172020dbfd5b53a226dfde77616190a48dcff519b0bc0e6deb91a8450782c4af',
    'packaging/windows/rust-standard-library/LICENSE-APACHE': '62c7a1e35f56406896d7aa7ca52d0cc0d272ac022b5d2796e7d6905db8a3636a',
    'packaging/windows/rust-standard-library/LICENSE-MIT': 'b71bd43a069ca0641a9ecfe585ca7b3c53b5cc1608f8b68321168698e28b5ea1',
    'packaging/windows/rust-standard-library/COPYRIGHT-library.html': '68129500b616d5838629e68f55ff3aed5e096dacf60ce9eb41bbe599a563afa6',
    'packaging/windows/MICROSOFT_WINDOWS_RUNTIME_CONDITIONS.txt': '45fdd4f1965a714c5f0c82d7fa96fe6855ee4037e401bb892f02a683950f2321',
    'packaging/windows/WINDOWS_DISTRIBUTION_TERMS.txt': '728ab67827934bb697ee1c5d9163a41cb8a28ae4ad210cf5e5f0d12025fbc8b9',
}
PUBLIC_CONTROL_PATHS = frozenset({
    'packaging/windows/build_installer.py', 'packaging/windows/public_inputs.json',
    'packaging/windows/compiler_manifest.json', 'packaging/windows/memento.iss',
    *RUNTIME_NOTICE_SHA256})
STATE_NAMESPACE = 'MementoVivere-local'
COMPILER_SHA256 = 'd06ebd38f38e3cee60a3c50cc45bd449d77e0bc6a5cabc607ea9886808e4de1a'
DEPENDENCIES = {
    'anyio': '4.16.0', 'attrs': '26.1.0', 'click': '8.5.1', 'h11': '0.16.0',
    'idna': '3.20', 'jsonschema': '4.26.0', 'jsonschema-specifications': '2025.9.1',
    'pypdf': '7.2.0',
    'referencing': '0.37.0', 'rpds-py': '2026.9.1', 'standardwebhooks': '1.1.0',
    'starlette': '1.6.0', 'typing-extensions': '4.16.0', 'tzdata': '2026.6',
    'uvicorn': '0.52.3',
}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def no_link_ancestors(path):
    # Check the leaf and every existing ancestor, including junctions and other
    # Windows reparse points. A regular leaf inside a junction is not safe.
    path = Path(path).absolute()
    for candidate in (path, *path.parents):
        try:
            details = candidate.lstat()
        except FileNotFoundError:
            continue
        if (stat.S_ISLNK(details.st_mode) or
                getattr(details, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
            raise ValueError(f'Linked or reparse input/output refused: {candidate.name}')


def safe_relative(name):
    value = str(name)
    path = PureWindowsPath(value)
    if (not value or path.drive or path.root or '..' in path.parts or
            any(':' in part or part.endswith((' ', '.')) or
                re.fullmatch(r'(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\..*)?', part, re.I)
                for part in path.parts) or not path.parts or any(ord(char) < 32 or ord(char) == 127 for char in value)):
        raise ValueError('Unsafe payload-relative path refused.')
    return Path(*path.parts)


def regular(path):
    no_link_ancestors(path)
    if not path.is_file():
        raise ValueError(f'Missing regular input: {path.name}')


def copy_file(source, target):
    regular(source)
    no_link_ancestors(target)
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, target)


def manifest(directory):
    return [{'path': path.relative_to(directory).as_posix(), 'size': path.stat().st_size,
             'sha256': digest(path)}
            for path in sorted(directory.rglob('*')) if path.is_file()]


def input_manifest(*, profile='private', source_manifest=None):
    if profile == 'public':
        if source_manifest is None:
            raise ValueError('Public builds require the reviewed explicit public source manifest.')
        regular(source_manifest)
        def unique(pairs):
            result = {}
            for name, value in pairs:
                if name in result:
                    raise ValueError('Duplicate public manifest field.')
                result[name] = value
            return result
        source_bytes = source_manifest.read_bytes()
        source = json.loads(source_bytes.decode('utf-8'), object_pairs_hook=unique)
        public = json.loads((ROOT / 'packaging/windows/public_inputs.json').read_text(encoding='utf-8'), object_pairs_hook=unique)
        if (type(source) is not dict or set(source) != {'format', 'integration_commit', 'source_git_blobs'}
                or type(source.get('format')) is not int or source['format'] != 1
                or type(source.get('integration_commit')) is not str
                or not re.fullmatch('[0-9a-f]{40}', source['integration_commit'])
                or type(source.get('source_git_blobs')) is not dict or not source['source_git_blobs']
                or any(type(value) is not str or not re.fullmatch('[0-9a-f]{40}', value)
                       for value in source['source_git_blobs'].values())):
            raise ValueError('Invalid reviewed public source identity.')
        for name in source['source_git_blobs']:
            if type(name) is not str:
                raise ValueError('Invalid public source path.')
            safe_relative(name)
        if (public.get('format') != 1 or public.get('profile') != 'PUBLIC_PSF_EMBEDDABLE'
                or public.get('python') != '3.14.10' or public.get('dependencies') != DEPENDENCIES
                or public.get('runtime_pth') != 'python314._pth'
                or public.get('runtime_paths') != ['python314.zip', '.', 'Lib/site-packages']
                or public.get('python_archive_sha256') != '90905e64a840557d8c1bc4f5b74db3d7ee85e3ffb217611cac1c7813acea4159'):
            raise ValueError('Public inputs differ from the reviewed official runtime recipe.')
        return {**public, **source, 'source_manifest_sha256': hashlib.sha256(source_bytes).hexdigest()}
    if profile != 'private' or source_manifest is not None:
        raise ValueError('Choose the explicit private or public build profile.')
    data = json.loads((ROOT / 'packaging/windows/input_manifest.json').read_text(encoding='utf-8'))
    if (data.get('base_commit'), data.get('launcher_commit'), data.get('ui_commit'),
            data.get('integration_commit')) != (BASE, LAUNCHER, UI, INTEGRATION):
        raise ValueError('Inherited source identity differs from the reviewed assembly.')
    return data


def verify_files(root, pins, git_blobs=False):
    for name, expected in pins.items():
        path = root / safe_relative(name)
        regular(path)
        data = path.read_bytes()
        actual = (hashlib.sha1(b'blob ' + str(len(data)).encode() + b'\0' + data).hexdigest()
                  if git_blobs else hashlib.sha256(data).hexdigest())
        if actual != expected:
            raise ValueError(f'Pinned input bytes differ: {name}')


def source_paths(inputs):
    paths = set(inputs['source_git_blobs'])
    if inputs.get('profile') != 'PUBLIC_PSF_EMBEDDABLE':
        paths.update(p.relative_to(ROOT).as_posix() for p in (ROOT / 'packaging/windows').iterdir()
                     if p.is_file() and p.suffix in ('.py', '.iss', '.txt', '.md', '.json'))
    for name in paths:
        safe_relative(name)
    return sorted(paths)


def stage(output, python_home, dependency_dir, *, profile='private', source_manifest=None):
    for path in (ROOT, output, python_home, dependency_dir):
        no_link_ancestors(path)
    if output.exists():
        raise ValueError('Output already exists; preserved. Select a fresh build directory.')
    if not output.is_absolute() or not output.parent.is_dir():
        raise ValueError('Choose an absolute build directory with an existing parent.')
    inputs = input_manifest(profile=profile, source_manifest=source_manifest)
    if profile == 'public' and not PUBLIC_CONTROL_PATHS.issubset(inputs['source_git_blobs']):
        raise ValueError('Public source review must pin the builder, official inputs and compiler controls, including runtime notices.')
    if profile == 'public':
        verify_files(ROOT, RUNTIME_NOTICE_SHA256)
    verify_files(ROOT, inputs['source_git_blobs'], git_blobs=True)
    verify_files(python_home, inputs['runtime_sha256'])
    verify_files(dependency_dir, inputs['dependency_sha256'])
    distributions = {d.metadata['Name'].lower().replace('_', '-'): d
                     for d in metadata.distributions(path=[str(dependency_dir)])}
    for name, version_pin in DEPENDENCIES.items():
        if name not in distributions or distributions[name].version != version_pin:
            raise ValueError(f'Required dependency differs: {name}=={version_pin}')
    output.mkdir()
    payload = output / 'payload'
    app = payload / 'app'
    runtime = payload / 'runtime'
    for name in source_paths(inputs):
        relative = safe_relative(name)
        copy_file(ROOT / relative, app / relative)
    verify_files(app, inputs['source_git_blobs'], git_blobs=True)
    source_manifest = manifest(app)
    source_digest = hashlib.sha256(json.dumps(source_manifest, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    for name in inputs['runtime_sha256']:
        relative = safe_relative(name)
        copy_file(python_home / relative, runtime / relative)
    verify_files(runtime, inputs['runtime_sha256'])
    for name in inputs['dependency_sha256']:
        relative = safe_relative(name)
        copy_file(dependency_dir / relative, runtime / 'Lib/site-packages' / relative)
    verify_files(runtime / 'Lib/site-packages', inputs['dependency_sha256'])
    # Explicit relative paths: no venv, registry Python home, PYTHONPATH or pip.
    public = profile == 'public'
    (runtime / (inputs['runtime_pth'] if public else 'python312._pth')).write_text(
        '\n'.join(inputs['runtime_paths']) + '\n' if public else 'Lib\nDLLs\nLib/site-packages\n', encoding='utf-8')
    # Probe only the newly copied, pinned and isolated runtime. Never execute
    # an original environment's unpinned sitecustomize, .pth or Python home.
    version = subprocess.check_output([str(runtime / 'python.exe'), '-I', '-S', '-B', '-c',
                                      'import sys; print(sys.version.split()[0])'], text=True,
                                     cwd=runtime).strip()
    if version != (inputs['python'] if public else '3.12.14'):
        raise ValueError('This reviewed build requires the exact pinned Python runtime.')
    info = {'format': 1, 'version': PUBLIC_VERSION if public else VERSION, 'base_commit': BASE,
            'launcher_pr_commit': LAUNCHER, 'ui_pr_commit': UI,
            'integration_commit': inputs['integration_commit'],
            'source_sha256': source_digest,
            'state_namespace': STATE_NAMESPACE,
            'python': version, 'python_provenance':
                inputs['python_url'] if public else 'Existing OpenAI-signed runtime; private same-user package',
            'distribution_profile': 'PUBLIC_UNSIGNED_PREVIEW' if public else 'PRIVATE_SAME_USER',
            'dependencies': DEPENDENCIES, 'scope': 'LOCAL_EDITOR_WITH_EXPLICIT_LOOPBACK_OLLAMA',
            'live_reminder': 'OFF_UNTIL_EXPLICIT_LOCAL_APPROVAL'}
    if public:
        info.update(python_archive_sha256=inputs['python_archive_sha256'],
                    source_manifest_sha256=inputs['source_manifest_sha256'],
                    python_changes='Only isolated _pth paths changed; vendored wheels added. No interpreter or standard-library binaries modified.')
    (payload / 'build-info.json').write_text(json.dumps(info, indent=2) + '\n', encoding='utf-8')
    (payload / 'PAYLOAD_SHA256.json').write_text(json.dumps(manifest(payload), indent=2) + '\n', encoding='utf-8')
    return payload, info


def verify_public_payload(payload):
    """Refuse changed, missing or additional staged files before compilation."""
    recorded = payload / 'PAYLOAD_SHA256.json'
    regular(recorded)
    expected = json.loads(recorded.read_text(encoding='utf-8'))
    observed = []
    for path in sorted(payload.rglob('*')):
        no_link_ancestors(path)
        if path.is_file() and path != recorded:
            observed.append({'path': path.relative_to(payload).as_posix(),
                             'size': path.stat().st_size, 'sha256': digest(path)})
    if observed != expected:
        raise ValueError('Public payload membership, size or hash differs from the staged manifest.')


def compile_installer(output, payload, compiler, *, source_manifest=None):
    regular(compiler)
    if digest(compiler) != COMPILER_SHA256:
        raise ValueError('Compiler differs from the independently verified Inno 7.1.0 input.')
    regular(payload / 'build-info.json')
    info = json.loads((payload / 'build-info.json').read_text(encoding='utf-8'))
    if source_manifest is not None and info.get('distribution_profile') != 'PUBLIC_UNSIGNED_PREVIEW':
        raise ValueError('A reviewed public compile cannot downgrade its distribution profile.')
    if info.get('distribution_profile') == 'PUBLIC_UNSIGNED_PREVIEW':
        verify_public_payload(payload)
        inputs = input_manifest(profile='public', source_manifest=source_manifest)
        if (inputs['source_manifest_sha256'] != info['source_manifest_sha256'] or
                inputs['integration_commit'] != info['integration_commit'] or
                not PUBLIC_CONTROL_PATHS.issubset(inputs['source_git_blobs'])):
            raise ValueError('Public compile source identity differs from the staged review.')
        verify_files(payload / 'app', inputs['source_git_blobs'], git_blobs=True)
        verify_files(payload / 'app', RUNTIME_NOTICE_SHA256)
        controls = payload / 'app/packaging/windows'
    else:
        controls = ROOT / 'packaging/windows'
    compiler_inputs = json.loads((controls / 'compiler_manifest.json').read_text(encoding='utf-8'))
    verify_files(compiler.parent, {row['path']: row['sha256'] for row in compiler_inputs['files']})
    observed = {p.relative_to(compiler.parent).as_posix() for p in compiler.parent.rglob('*') if p.is_file()}
    if observed != {row['path'] for row in compiler_inputs['files']}:
        raise ValueError('Compiler distribution membership differs from verified input.')
    artifact_dir = output / 'artifacts'
    artifact_dir.mkdir()
    command = [str(compiler), '/Qp', '/DPayloadRoot=' + str(payload),
               '/DBuildTag=' + info['source_sha256'][:12], '/DOutputRoot=' + str(artifact_dir),
               '/DAppVersion=' + info['version'],
               str(controls / 'memento.iss')]
    if info.get('distribution_profile') == 'PUBLIC_UNSIGNED_PREVIEW':
        command.insert(-1, '/DRequireRuntimeTerms=1')
    result = subprocess.run(command, capture_output=True, text=True, cwd=compiler.parent)
    (output / 'compiler.log').write_text(result.stdout + result.stderr, encoding='utf-8')
    if result.returncode:
        raise RuntimeError('Inno compilation failed; inspect retained compiler.log. No installer was run.')
    installer = artifact_dir / f'Memento-Vivere-Local-{info["version"]}-Windows-x64-Setup.exe'
    regular(installer)
    summary = {'filename': installer.name, 'size': installer.stat().st_size, 'sha256': digest(installer),
               'compiler_sha256': COMPILER_SHA256, 'installer_execution': 'NOT_RUN',
               'signature': 'UNSIGNED_PREVIEW', 'cost': '0 USD'}
    (artifact_dir / 'SHA256SUMS.txt').write_text(f'{summary["sha256"]}  {installer.name}\n', encoding='utf-8')
    (artifact_dir / 'BUILD_RESULT.json').write_text(json.dumps(summary, indent=2) + '\n', encoding='utf-8')
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--python-home', required=True, type=Path)
    parser.add_argument('--dependencies', required=True, type=Path)
    parser.add_argument('--compiler', type=Path, help='Compile only with the exact independently verified Inno distribution.')
    parser.add_argument('--profile', choices=('private', 'public'), default='private')
    parser.add_argument('--source-manifest', type=Path, help='Reviewed explicit public Git-tree manifest; no private-source fallback.')
    args = parser.parse_args()
    payload, info = stage(args.output, args.python_home, args.dependencies,
                          profile=args.profile, source_manifest=args.source_manifest)
    print(json.dumps({'payload': str(payload), 'build': info}, indent=2))
    if args.compiler:
        print(json.dumps(compile_installer(args.output, payload, args.compiler,
                                          source_manifest=args.source_manifest), indent=2))


if __name__ == '__main__':
    main()
