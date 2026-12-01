"""Fetch verified official public Windows inputs into a fresh isolated directory.

No downloaded executable, installer, package code or build hook is run. Wheels
are vendored as application files, without pip or global Python installation.
Review the resulting manifest and Authenticode before building/executing Python.
"""
import argparse
from base64 import urlsafe_b64encode
import csv
import hashlib
from io import StringIO
import json
import re
from pathlib import Path, PurePosixPath
import stat
import sys
import tarfile
from urllib.parse import urlsplit
from urllib.request import urlopen
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_installer import DEPENDENCIES, manifest, no_link_ancestors

PYTHON_VERSION = '3.14.10'
PYTHON_URL = 'https://www.python.org/ftp/python/3.14.10/python-3.14.10-embed-amd64.zip'
PYTHON_SHA256 = '90905e64a840557d8c1bc4f5b74db3d7ee85e3ffb217611cac1c7813acea4159'


def fetch(url, target, *, expected=None):
    parsed = urlsplit(url)
    if parsed.scheme != 'https' or parsed.hostname not in {'www.python.org', 'pypi.org', 'files.pythonhosted.org', 'raw.githubusercontent.com'}:
        raise ValueError('Official HTTPS artifact required.')
    with urlopen(url, timeout=60) as response:
        final = urlsplit(response.url)
        if final.scheme != 'https' or final.hostname != parsed.hostname:
            raise ValueError('Unexpected artifact redirect.')
        body = response.read(64 * 1024 * 1024 + 1)
    if len(body) > 64 * 1024 * 1024:
        raise ValueError('Artifact exceeds the bounded download limit.')
    actual = hashlib.sha256(body).hexdigest()
    if expected is not None and actual != expected:
        raise ValueError('Official artifact checksum mismatch.')
    target.write_bytes(body)
    return body, actual


def safe_member(name):
    path = PurePosixPath(name)
    if (not name or '\\' in name or path.is_absolute() or '..' in path.parts
            or any(':' in part or part.endswith((' ', '.')) or
                re.fullmatch(r'(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\..*)?', part, re.I)
                for part in path.parts) or any(ord(char) < 32 or ord(char) == 127 for char in name)):
        raise ValueError('Unsafe archive path.')
    return path


def download_name(name):
    """Provider metadata is untrusted; only a regular basename may be written."""
    if type(name) is not str or len(safe_member(name).parts) != 1 or name in {'.', '..'}:
        raise ValueError('Unsafe artifact download filename.')
    return name


def extract(archive_path, output, *, wheel=False):
    with zipfile.ZipFile(archive_path) as archive:
        members = [item for item in archive.infolist() if not item.is_dir()]
        names = [item.filename for item in members]
        if len(set(name.casefold() for name in names)) != len(names):
            raise ValueError('Conflicting archive paths.')
        lowered = {name.casefold() for name in names}
        if any(any(str(parent).casefold() in lowered for parent in safe_member(name).parents
                   if str(parent) != '.') for name in names):
            raise ValueError('Archive file/directory collision.')
        records = {}
        if wheel:
            record_names = [name for name in names if name.endswith('.dist-info/RECORD')]
            if len(record_names) != 1:
                raise ValueError('Wheel RECORD required.')
            records = {row[0]: row[1:] for row in csv.reader(StringIO(archive.read(record_names[0]).decode('utf-8')))}
        for item in members:
            relative = safe_member(item.filename)
            if (stat.S_ISLNK(item.external_attr >> 16) or item.flag_bits & 1
                    or item.file_size > 64 * 1024 * 1024
                    or any(part.endswith('.data') for part in relative.parts)):
                raise ValueError('Unsupported archive member.')
            data = archive.read(item)
            if wheel:
                record = records.get(item.filename)
                if record is None or len(record) != 2:
                    raise ValueError('Wheel member missing from RECORD.')
                if record[0]:
                    expected = 'sha256=' + urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b'=').decode('ascii')
                    if record != [expected, str(len(data))]:
                        raise ValueError('Wheel RECORD mismatch.')
                elif not item.filename.endswith('.dist-info/RECORD'):
                    raise ValueError('Unhashed wheel member refused.')
            target = output.joinpath(*relative.parts)
            if target.exists():
                raise ValueError('Input collision; no overwrite.')
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)


def supplement_license(metadata, downloads, dependencies, wheel):
    """Retain exact upstream terms when a wheel omitted its license text."""
    with zipfile.ZipFile(wheel) as archive:
        names = archive.namelist()
    if any(any(word in name.lower().split('/')[-1] for word in ('license', 'copying', 'notice'))
           for name in names):
        return None
    if metadata['info']['name'] == 'standardwebhooks' and metadata['info']['version'] == '1.1.0':
        # Both PyPI archives omit the license. Upstream's later license-addition
        # commit contains byte-identical copies of every Python file in this
        # wheel; verify that relationship instead of inventing copyright text.
        commit = '01d6eb75702229a0927c07d52fda7223e201c03d'
        base = f'https://raw.githubusercontent.com/standard-webhooks/standard-webhooks/{commit}/libraries/python/'
        with zipfile.ZipFile(wheel) as archive:
            for name in names:
                if name.startswith('standardwebhooks/') and name.endswith('.py'):
                    fetch(base + name, downloads / ('verified-upstream-' + name.rsplit('/', 1)[1]),
                          expected=hashlib.sha256(archive.read(name)).hexdigest())
        url = base + 'LICENSE'
        text, sha256 = fetch(url, downloads / 'standardwebhooks-1.1.0-upstream-LICENSE',
            expected='7fc0e108ffa3c85ff70f06077588445b16a564da88aa4f4905dc3b3636a75536')
        dist = next(name.split('/')[0] for name in names if '.dist-info/METADATA' in name)
        target = dependencies / dist / 'licenses' / 'LICENSE.from-upstream'
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(text)
        return {'url': url, 'commit': commit, 'license_sha256': sha256,
                'path': target.relative_to(dependencies).as_posix(),
                'source_comparison': 'ALL_WHEEL_PYTHON_FILES_BYTE_IDENTICAL'}
    sources = [row for row in metadata['urls'] if row['packagetype'] == 'sdist'
               and row['filename'].endswith('.tar.gz') and not row.get('yanked')]
    if len(sources) != 1:
        raise ValueError('A missing wheel license needs one verified official source archive.')
    source = sources[0]
    archive = downloads / download_name(source['filename'])
    _, sha256 = fetch(source['url'], archive, expected=source['digests']['sha256'])
    with tarfile.open(archive, 'r:gz') as bundle:
        candidates = [item for item in bundle.getmembers() if item.isfile()
            and PurePosixPath(item.name).name.upper() in {'LICENSE', 'LICENSE.TXT', 'LICENSE.MD', 'COPYING'}]
        if len(candidates) != 1 or candidates[0].size > 131072:
            raise ValueError('Missing unambiguous upstream license text.')
        member = candidates[0]
        with bundle.extractfile(member) as stream:
            text = stream.read(131073)
        text.decode('utf-8')
    dist = next(name.split('/')[0] for name in names if '.dist-info/METADATA' in name)
    target = dependencies / dist / 'licenses' / 'LICENSE.from-sdist'
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(text)
    return {'url': source['url'], 'sha256': sha256, 'member': member.name,
            'path': target.relative_to(dependencies).as_posix(),
            'license_sha256': hashlib.sha256(text).hexdigest()}


def prepare(output):
    no_link_ancestors(output)
    if not output.is_absolute() or output.exists() or not output.parent.is_dir():
        raise ValueError('Use a fresh absolute output directory with an existing parent.')
    output.mkdir()
    downloads = output / 'downloads'; downloads.mkdir()
    runtime = output / 'runtime'; runtime.mkdir()
    dependencies = output / 'site-packages'; dependencies.mkdir()
    runtime_archive = downloads / PYTHON_URL.rsplit('/', 1)[1]
    fetch(PYTHON_URL, runtime_archive, expected=PYTHON_SHA256)
    fetch(PYTHON_URL + '.spdx.json', downloads / 'python-sbom.json')
    extract(runtime_archive, runtime)
    wheels = []
    for name, version in DEPENDENCIES.items():
        metadata_url = f'https://pypi.org/pypi/{name}/{version}/json'
        body, _ = fetch(metadata_url, downloads / f'{name}-{version}.pypi.json')
        metadata = json.loads(body)
        candidates = [row for row in metadata['urls'] if not row.get('yanked') and
            (row['filename'].endswith(('-py3-none-any.whl', '-py2.py3-none-any.whl')) or
             row['filename'].endswith('-cp314-cp314-win_amd64.whl') or
             ('-abi3-win_amd64.whl' in row['filename'] and
              any('-cp3' + str(minor) + '-abi3-' in row['filename'] for minor in range(8, 15))))]
        if not candidates:
            raise ValueError(f'No supported official wheel: {name}=={version}')
        candidates.sort(key=lambda row: ('-cp314-cp314-' not in row['filename'], row['filename']))
        chosen = candidates[0]
        archive = downloads / download_name(chosen['filename'])
        _, sha256 = fetch(chosen['url'], archive, expected=chosen['digests']['sha256'])
        extract(archive, dependencies, wheel=True)
        supplemental = supplement_license(metadata, downloads, dependencies, archive)
        wheels.append({'name': name, 'version': version, 'filename': chosen['filename'],
            'url': chosen['url'], 'sha256': sha256, 'pypi_json': metadata_url,
            'license_expression': metadata['info'].get('license_expression'),
            'license': metadata['info'].get('license'), 'supplemental_license': supplemental})
        print(f'VERIFIED {name}=={version}', flush=True)
    result = {'format': 1, 'profile': 'PUBLIC_PSF_EMBEDDABLE', 'python': PYTHON_VERSION,
        'python_url': PYTHON_URL, 'python_archive_sha256': PYTHON_SHA256,
        'python_release': 'https://www.python.org/downloads/release/python-31410/',
        'runtime_pth': 'python314._pth', 'runtime_paths': ['python314.zip', '.', 'Lib/site-packages'],
        'runtime_sha256': {row['path']: row['sha256'] for row in manifest(runtime)},
        'dependency_sha256': {row['path']: row['sha256'] for row in manifest(dependencies)},
        'dependencies': DEPENDENCIES, 'wheels': wheels,
        'authenticode': 'MUST_VERIFY_BEFORE_FIRST_EXECUTION',
        'license_files': [row['path'] for row in manifest(dependencies)
                          if any(word in row['path'].lower() for word in ('license', 'copying', 'notice'))]}
    (output / 'public_inputs.json').write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    (output / 'requirements-public.txt').write_text('\n'.join(
        f'{row["name"]}=={row["version"]} --hash=sha256:{row["sha256"]}' for row in wheels) + '\n', encoding='utf-8')
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    result = prepare(args.output)
    print(json.dumps({'python': result['python'], 'runtime_files': len(result['runtime_sha256']),
        'dependency_files': len(result['dependency_sha256']), 'execution': 'NOT_RUN'}))
