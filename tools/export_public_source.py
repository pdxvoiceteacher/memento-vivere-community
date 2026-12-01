"""Export only a reviewed Git-file allowlist, never private history or local state.

This prepares a review artifact. It never changes repository visibility, rewrites
history, creates a remote, installs software or clears a publication rights hold.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import re
import stat
import subprocess
import zipfile


FORBIDDEN_PARTS = {'.git', '.venv', '__pycache__', 'node_modules', 'evidence', 'papers'}
FORBIDDEN_SUFFIXES = {'.sqlite', '.sqlite3', '.db', '.pem', '.key', '.pfx', '.p12',
                      '.sqlite3-shm', '.sqlite3-wal', '.docx', '.pdf', '.jpg',
                      '.png', '.log', '.patch', '.diff', '.pyc'}
RESERVED_WINDOWS = {'CON', 'PRN', 'AUX', 'NUL'} | {
    prefix + str(number) for prefix in ('COM', 'LPT') for number in range(1, 10)}


def git(repo: Path, *args: str) -> bytes:
    permitted = {'PATH', 'SYSTEMROOT', 'WINDIR', 'SYSTEMDRIVE', 'COMSPEC',
                 'PATHEXT', 'TEMP', 'TMP'}
    environment = {key: value for key, value in os.environ.items() if key.upper() in permitted}
    environment.update(GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull,
                       GIT_TERMINAL_PROMPT='0')
    result = subprocess.run(['git', '--no-replace-objects', '-C', str(repo), *args],
                            capture_output=True, env=environment)
    if result.returncode:
        # Git diagnostics can contain file contents or private remote details.
        raise ValueError('Git export operation failed; no raw diagnostics retained.')
    return result.stdout


def relative(value: str) -> str:
    if (not isinstance(value, str) or not value or '\\' in value
            or any(ord(char) < 32 for char in value)):
        raise ValueError('Expected a canonical relative POSIX path.')
    path = PurePosixPath(value)
    if (path.is_absolute() or PureWindowsPath(value).drive or ':' in value
            or str(path) != value or any(p in {'', '.', '..'} for p in path.parts)
            or any(p.lower() in FORBIDDEN_PARTS for p in path.parts)
            or any(p.endswith((' ', '.')) or p.split('.')[0].upper() in RESERVED_WINDOWS
                   for p in path.parts)
            or path.suffix.lower() in FORBIDDEN_SUFFIXES
            or path.name.lower().startswith('.env')):
        raise ValueError('Forbidden or noncanonical public export path.')
    return value


def no_links(path: Path) -> None:
    for part in (path, *path.parents):
        try:
            info = part.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(info.st_mode) or getattr(info, 'st_file_attributes', 0) & 0x400:
            raise ValueError('Linked/reparse export input or output refused.')


def read_policy(path: Path, *, with_digest=False):
    no_links(path.absolute())
    def unique_object(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError('Duplicate public export policy key refused.')
            result[key] = value
        return result
    captured = path.read_bytes()
    policy = json.loads(captured.decode('utf-8'), object_pairs_hook=unique_object)
    if (set(policy) != {'format', 'scope', 'files'} or policy['format'] != 1
            or policy['scope'] != 'LOCAL_APP_PUBLIC_REVIEW_ONLY'
            or not isinstance(policy['files'], dict) or not policy['files']):
        raise ValueError('Unsupported public export policy.')
    destinations: set[str] = set()
    for destination, source in policy['files'].items():
        relative(destination)
        relative(source)
        if destination.casefold() in destinations:
            raise ValueError('Case-insensitive public path collision refused.')
        destinations.add(destination.casefold())
    return (policy, hashlib.sha256(captured).hexdigest()) if with_digest else policy


def export(repo: Path, revision: str, policy_path: Path, output: Path) -> dict:
    if not re.fullmatch(r'[0-9a-f]{40}', revision):
        raise ValueError('Supply the exact reviewed 40-character commit.')
    repo, output = repo.absolute(), output.absolute()
    no_links(repo)
    no_links(output)
    # Path.absolute() alone can retain '..'. Check link/reparse traversal before
    # lexical normalization, then compare canonical absolute lexical locations.
    repo, output = Path(os.path.abspath(repo)), Path(os.path.abspath(output))
    if output.exists() or not output.parent.is_dir():
        raise ValueError('Choose a new output under an existing parent.')
    if output.is_relative_to(repo):
        raise ValueError('Public export must be outside the source checkout.')
    if git(repo, 'rev-parse', '--verify', revision + '^{commit}').decode().strip() != revision:
        raise ValueError('The reviewed commit is unavailable.')
    policy, policy_digest = read_policy(policy_path, with_digest=True)
    entries = {}
    for raw in git(repo, 'ls-tree', '-r', '-z', revision).split(b'\0'):
        if raw:
            header, name = raw.split(b'\t', 1)
            mode, kind, blob = header.decode('ascii').split(' ')
            entries[name.decode('utf-8')] = (mode, kind, blob)
    prepared = {}
    provenance = []
    # Validate the entire selection before creating output. Read canonical Git
    # blobs only: an untracked/modified file, ignored DB or running app is never
    # an input to this operation.
    for destination, source in sorted(policy['files'].items()):
        entry = entries.get(source)
        if not entry or entry[0] not in {'100644', '100755'} or entry[1] != 'blob':
            raise ValueError('A selected source is absent or not a regular Git file.')
        data = git(repo, 'cat-file', 'blob', entry[2])
        prepared[destination] = data
        provenance.append({'path': destination, 'source_path': source,
                           'source_git_blob': entry[2],
                           'sha256': hashlib.sha256(data).hexdigest(), 'size': len(data)})
    output.mkdir()
    source_root = output / 'source'
    source_root.mkdir()
    for name, data in prepared.items():
        target = source_root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    manifest = {'format': 1, 'source_commit': revision,
                'policy_sha256': policy_digest,
                'scope': policy['scope'], 'files': provenance,
                'private_history_included': False,
                'publication_status': 'PRIVATE_REVIEW_PENDING_RIGHTS_AND_DISCLOSURE_REVIEW'}
    (output / 'EXPORT_PROVENANCE.json').write_text(json.dumps(manifest, indent=2) + '\n', encoding='utf-8')
    # Fixed metadata and canonical bytes give a reproducible inbound review ZIP.
    archive = output / 'Memento-Vivere-Public-Source-Review.zip'
    with zipfile.ZipFile(archive, 'x', compression=zipfile.ZIP_DEFLATED) as bundle:
        for name, data in sorted(prepared.items()):
            info = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o100644 << 16
            bundle.writestr(info, data)
    result = {'files': len(prepared), 'source_commit': revision,
              'archive_sha256': hashlib.sha256(archive.read_bytes()).hexdigest(),
              'rights_clearance': 'NOT_GRANTED', 'installed_app_touched': False}
    (output / 'EXPORT_RESULT.json').write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    return result


def write_source_manifest(repo: Path, revision: str, output: Path) -> dict:
    """Pin a clean source export for the maintained builder's public profile.

    No private-tree policy is needed to reproduce a build from the public tree.
    All tracked paths are checked; Git links/private artifact types are refused.
    The builder separately verifies working files against these canonical pins.
    """
    if not re.fullmatch(r'[0-9a-f]{40}', revision):
        raise ValueError('Supply an exact public source commit.')
    repo, output = repo.absolute(), output.absolute()
    no_links(repo)
    no_links(output)
    repo, output = Path(os.path.abspath(repo)), Path(os.path.abspath(output))
    if output.exists() or not output.parent.is_dir() or output.is_relative_to(repo):
        raise ValueError('Use a new manifest file outside the source checkout.')
    if git(repo, 'rev-parse', '--verify', revision + '^{commit}').decode().strip() != revision:
        raise ValueError('Public source commit unavailable.')
    pins = {}
    for raw in git(repo, 'ls-tree', '-r', '-z', revision).split(b'\0'):
        if not raw:
            continue
        header, name = raw.split(b'\t', 1)
        mode, kind, blob = header.decode('ascii').split(' ')
        path = relative(name.decode('utf-8'))
        if mode not in {'100644', '100755'} or kind != 'blob':
            raise ValueError('Public source must contain only regular Git files.')
        pins[path] = blob
    required = {'LICENSE', 'packaging/windows/build_installer.py',
                'packaging/windows/public_inputs.json', 'packaging/windows/desktop_app.py',
                'memento.py', 'integrations/chatgpt/memento_events/local_ui.py'}
    if not required <= pins.keys():
        raise ValueError('Incomplete public application source tree.')
    result = {'format': 1, 'integration_commit': revision, 'source_git_blobs': dict(sorted(pins.items()))}
    with output.open('x', encoding='utf-8') as stream:
        stream.write(json.dumps(result, indent=2) + '\n')
    return {'source_commit': revision, 'files': len(pins),
            'manifest_sha256': hashlib.sha256(output.read_bytes()).hexdigest()}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', required=True, type=Path)
    parser.add_argument('--revision', required=True)
    parser.add_argument('--policy', type=Path)
    parser.add_argument('--source-manifest-only', action='store_true',
                        help='Pin a clean public Git tree for an offline installer build.')
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    try:
        if args.source_manifest_only:
            if args.policy is not None:
                raise ValueError('Source manifest mode does not use a private export policy.')
            result = write_source_manifest(args.repo, args.revision, args.output)
        else:
            if args.policy is None:
                raise ValueError('An explicit export policy is required.')
            result = export(args.repo, args.revision, args.policy, args.output)
        print(json.dumps(result, indent=2))
        return 0
    except (ValueError, OSError, json.JSONDecodeError):
        print('PUBLIC_EXPORT_BLOCKED: review the policy, exact commit and new output path.')
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
