"""Start the source-installed local editor; never install or activate a companion."""
import argparse
import importlib
import os
from pathlib import Path
import runpy
import sys
from zoneinfo import ZoneInfo

ROOT = Path(__file__).resolve().parents[1]


def port_number(value):
    try:
        port = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError('Port must be an integer from 1024 to 65535.') from exc
    if not 1024 <= port <= 65535:
        raise argparse.ArgumentTypeError('Port must be from 1024 to 65535.')
    return port


def state_path(value=None):
    if value is None:
        parent = Path(os.environ['LOCALAPPDATA']) if os.name == 'nt' and os.environ.get('LOCALAPPDATA') else Path.home()
        result = parent / 'MementoVivere-local-demo'
    else:
        result = Path(value)
    if not result.is_absolute():
        raise ValueError('Choose an absolute state directory.')
    if not result.parent.is_dir():
        raise ValueError('The state directory parent must already exist.')
    return result


def check_dependencies():
    if sys.version_info < (3, 12):
        raise ValueError('Python 3.12 or newer is required.')
    for name in ('jsonschema', 'starlette', 'uvicorn', 'standardwebhooks'):
        try:
            importlib.import_module(name)
        except ImportError as exc:
            raise ValueError(f'Local dependency {name} is unavailable. Review README.md and requirements.txt; existing environment preserved.') from exc
    try:
        ZoneInfo('UTC')
    except Exception as exc:
        raise ValueError('Time-zone data is unavailable. Review requirements.txt.') from exc


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--state-dir', help='Absolute nonsensitive local-trial state path; parent must exist.')
    parser.add_argument('--port', type=port_number, default=8768)
    parser.add_argument('--check', action='store_true', help='Check dependencies and paths without creating state or a listener.')
    args = parser.parse_args(argv)
    try:
        check_dependencies()
        state = state_path(args.state_dir)
    except ValueError as exc:
        print(f'Cannot start local editor: {exc}', file=sys.stderr)
        return 1
    print(f'Local editor: http://127.0.0.1:{args.port}/', flush=True)
    print(f'Trial state: {state}', flush=True)
    print('Use nonsensitive trial text only. Windows local storage is not native owner-host qualified.', flush=True)
    print('No AI-agent delivery, companion, authenticated host, or background service is configured.', flush=True)
    if args.check:
        print('Check complete. No listener or state was created.', flush=True)
        return 0
    print('Type the address directly in your browser. Keep this window open; Ctrl+C stops the editor.', flush=True)
    sys.argv = [str(ROOT / 'memento.py'), '--state-dir', str(state), '--port', str(args.port)]
    runpy.run_path(str(ROOT / 'memento.py'), run_name='__main__')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
