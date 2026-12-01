"""Terminal-free local-editor entry point for the private per-user installer."""
import argparse
from contextlib import contextmanager
import errno
import logging
import os
from pathlib import Path
import socket
import sqlite3
import sys
import threading
import webbrowser

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'src'), str(ROOT)]
from scripts.start_local import check_dependencies, port_number, state_path
from packaging.windows import native_window


def default_state():
    # This resolver is read-only. Adoption/disarming is an actual-start action.
    from packaging.windows.upgrade_state import default_state_path
    return state_path(str(default_state_path()))


class StartError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


def report(code, *, windowed=False):
    if windowed:
        native_window.show_error(code)
    elif sys.stderr is not None:
        print(native_window.error_text(code), file=sys.stderr, flush=True)


def say(message):
    if sys.stdout is not None:
        print(message, flush=True)


def server_config(uvicorn, app, port):
    # pythonw has no stdout/stderr. Do not invoke Uvicorn's stream formatter or
    # persist arbitrary exception/request strings to a file. Controller errors
    # use finite diagnostic text, and owner outcomes stay in the existing store.
    logger = logging.getLogger('uvicorn')
    logger.handlers = [logging.NullHandler()]
    logger.propagate = False
    return uvicorn.Config(app, host='127.0.0.1', port=port, proxy_headers=False,
        access_log=False, log_config=None, use_colors=False)


@contextmanager
def instance_guard(state):
    import msvcrt
    lock = state.with_name(state.name + '.lock')
    stream = lock.open('a+b')
    acquired = False
    try:
        if stream.tell() == 0:
            stream.write(b'0')
            stream.flush()
        stream.seek(0)
        try:
            msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError as exc:
            raise StartError('MV-DESKTOP-LOCK') from exc
        acquired = True
        yield
    finally:
        if acquired:
            stream.seek(0)
            msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
        stream.close()


def open_when_ready(server, address, stopped):
    while not stopped.wait(.1):
        if server.started:
            try:
                if not webbrowser.open(address, new=2):
                    say('Browser did not open. Type the local editor address in your browser.')
            except Exception:
                say('Browser did not open. Type the local editor address in your browser.')
            return


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true')
    parser.add_argument('--no-browser', action='store_true', help='Do not open a browser; useful for bounded checks.')
    parser.add_argument('--state-dir', help='Explicit absolute trial state, for local testing only.')
    parser.add_argument('--port', type=port_number, default=8768, help='Stable loopback port; an occupied port is never replaced automatically.')
    parser.add_argument('--console', action='store_true', help='Use the developer console instead of the visible Windows control window.')
    args = parser.parse_args(argv)
    windowed = os.name == 'nt' and not args.console and not args.check
    try:
        try:
            check_dependencies()
        except (ValueError, ImportError):
            raise StartError('MV-DESKTOP-DEPENDENCIES') from None
        state = state_path(args.state_dir) if args.state_dir else default_state()
        say('Memento Vivere Local Preview')
        say('Use nonsensitive trial text only. Local storage is not encrypted or native-owner qualified.')
        if args.check:
            say('CHECK PASSED: dependencies and paths only; no state, lock, window or listener created.')
            return 0
        import uvicorn
        from integrations.chatgpt.memento_events.local_ui import create_app
        with instance_guard(state), socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            if hasattr(socket, 'SO_EXCLUSIVEADDRUSE'):
                listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            try:
                listener.bind(('127.0.0.1', args.port))
            except OSError as exc:
                if exc.errno == errno.EADDRINUSE or getattr(exc, 'winerror', None) == 10048:
                    raise StartError('MV-DESKTOP-PORT') from None
                raise
            listener.listen(128)
            port = listener.getsockname()[1]
            address = f'http://127.0.0.1:{port}/'
            if not args.state_dir:
                from packaging.windows.upgrade_state import ensure_updated_state
                try:
                    updated = state_path(str(ensure_updated_state()))
                except sqlite3.Error:
                    raise StartError('MV-DESKTOP-STATE') from None
                except (ValueError, OSError, RuntimeError):
                    raise StartError('MV-DESKTOP-UPGRADE') from None
                if updated != state:
                    raise StartError('MV-DESKTOP-UPGRADE')
            app = create_app(state, port=port)
            server = uvicorn.Server(server_config(uvicorn, app, port))
            if windowed:
                try:
                    return native_window.run(server, listener, address, no_browser=args.no_browser)
                except Exception:
                    raise StartError('MV-DESKTOP-WINDOW') from None
            stopped = threading.Event()
            opener = None
            say(f'LOCAL_EDITOR_URL={address}')
            say('Keep this console open. Ctrl+C stops Memento; closing the browser alone does not stop it.')
            if not args.no_browser:
                opener = threading.Thread(target=open_when_ready, args=(server, address, stopped), daemon=True)
                opener.start()
            try:
                server.run(sockets=[listener])
            finally:
                stopped.set()
                if opener is not None:
                    opener.join(timeout=1)
        return 0
    except StartError as exc:
        report(exc.code, windowed=windowed)
        return 1
    except sqlite3.Error:
        report('MV-DESKTOP-STATE', windowed=windowed)
        return 1
    except Exception:
        report('MV-DESKTOP-START', windowed=windowed)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
