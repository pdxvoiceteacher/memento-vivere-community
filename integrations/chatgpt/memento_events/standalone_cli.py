"""Explicit two-listener launch: private editor and independent protected MCP.

The MCP listener never mounts editor routes. An authorized reverse proxy/tunnel
must target only MCP port /mcp, never the editor port. No OAuth issuer, credentials,
tunnel, paid service or periodic installation is provisioned by this module.
"""
import argparse
import asyncio
from contextlib import contextmanager
import json
import signal
import anyio
import uvicorn
from .host_paths import read_configuration_file
from .local_ui import LocalEditor, create_editor_app
from .standalone_host import StandaloneOwner, build_standalone_mcp_app, read_configuration


def load_configuration(path, *, require_enabled=True):
    raw = read_configuration_file(path)
    config, _, _ = read_configuration(raw, require_enabled=require_enabled)
    return config


@contextmanager
def _shutdown_signals(loop, stopped):
    """Main-thread console signals, including Windows Proactor event loops."""
    previous = {}
    def stop(signum, frame):
        loop.call_soon_threadsafe(stopped.set)
    signals = [signal.SIGINT, signal.SIGTERM]
    if hasattr(signal, 'SIGBREAK'):
        signals.append(signal.SIGBREAK)
    try:
        for sig in signals:
            previous[sig] = signal.signal(sig, stop)
        yield
    finally:
        for sig, handler in reversed(tuple(previous.items())):
            signal.signal(sig, handler)


class _OwnedServer(uvicorn.Server):
    @contextmanager
    def capture_signals(self):
        # One outer owner handles both listeners; neither can orphan the other.
        yield


async def serve(owner, *, mcp_port=8769, editor_port=8768, editor_enabled=True, poll_seconds=30):
    try:
        if (type(mcp_port) is not int or type(editor_port) is not int or
                not 1024 <= mcp_port <= 65535 or not 1024 <= editor_port <= 65535 or
                mcp_port == editor_port):
            raise ValueError('DISTINCT_NONPRIVILEGED_LOOPBACK_PORTS_REQUIRED')
        mcp = build_standalone_mcp_app(owner, port=mcp_port, manage_owner=False)
        apps = [(mcp, mcp_port)]
        if editor_enabled:
            editor = LocalEditor(owner.store, editor_port, principal=owner.principal,
                profile_id=owner.profile_id, content=owner.content, scheduler=owner.scheduler)
            apps.append((create_editor_app(editor, manage_scheduler=False), editor_port))
        servers = [_OwnedServer(uvicorn.Config(app, host='127.0.0.1', port=port,
            proxy_headers=False, access_log=False, log_level='warning', lifespan='on',
            limit_concurrency=32, timeout_graceful_shutdown=35)) for app, port in apps]
        stopped = asyncio.Event()
        loop = asyncio.get_running_loop()
        tasks = []
        with _shutdown_signals(loop, stopped):
            async with owner.lifespan(poll_seconds=poll_seconds):
                async def run_server(server):
                    try:
                        await server.serve()
                    except SystemExit:
                        # Uvicorn reports bind/startup failure this way. A child-task
                        # SystemExit must not escape the coordinated sibling drain.
                        raise RuntimeError('MEMENTO_LISTENER_STARTUP_FAILED') from None
                tasks = [asyncio.create_task(run_server(server)) for server in servers]
                waiter = asyncio.create_task(stopped.wait())
                try:
                    await asyncio.wait([waiter, *tasks], return_when=asyncio.FIRST_COMPLETED)
                finally:
                    for server in servers:
                        server.should_exit = True
                    # Finish editor requests (including owned cadence checks) before
                    # leaving owner lifespan and releasing its subscription process lock.
                    cancelled = False
                    with anyio.CancelScope(shield=True):
                        draining = asyncio.gather(*tasks, return_exceptions=True)
                        while not draining.done():
                            try:
                                await asyncio.shield(draining)
                            except asyncio.CancelledError:
                                cancelled = True
                        results = draining.result()
                        waiter.cancel()
                        await asyncio.gather(waiter, return_exceptions=True)
                    if cancelled:
                        raise asyncio.CancelledError()
                    if any(isinstance(result, BaseException) for result in results):
                        raise RuntimeError('MEMENTO_LISTENER_FAILED_AFTER_ALL_LISTENERS_STOPPED')
    finally:
        # Signal installation/startup can fail before lifespan acquires the
        # owner. Never leak retained native paths in that case.
        if not owner._closed:
            await owner.aclose()


def main(argv=None):
    parser = argparse.ArgumentParser(description='Opt-in owner-authenticated MCP host. Requires a compatible externally provisioned OAuth issuer; creates no credentials.')
    parser.add_argument('--config', required=True, help='Owner-controlled JSON configuration with supplied RSA public keys')
    parser.add_argument('--state-dir', help='Fresh private state directory under an owner-private parent; never the synthetic editor directory')
    parser.add_argument('--check-config', action='store_true', help='Validate public configuration only; no state, network or listeners')
    parser.add_argument('--mcp-port', type=int, default=8769)
    parser.add_argument('--editor-port', type=int, default=8768)
    parser.add_argument('--no-editor', action='store_true')
    args = parser.parse_args(argv)
    try:
        config = load_configuration(args.config, require_enabled=not args.check_config)
        if args.check_config:
            print(json.dumps({'configuration': 'VALID', 'enabled': config['enabled'],
                'events_enabled': config['events_enabled'], 'issuer_connectivity': 'NOT_CHECKED',
                'owner_identity_provisioning': 'EXTERNAL_REQUIREMENT', 'state_created': False,
                'listeners_started': False}))
            return
        if not args.state_dir:
            parser.error('--state-dir is required to run the host')
        if args.mcp_port == args.editor_port or not 1024 <= args.mcp_port <= 65535 or not 1024 <= args.editor_port <= 65535:
            raise ValueError('DISTINCT_NONPRIVILEGED_LOOPBACK_PORTS_REQUIRED')
        owner = StandaloneOwner(config, state_dir=args.state_dir)
        print('MCP uses its own loopback listener. Never forward the private editor port. OAuth issuer and tunnel provisioning are external requirements.')
        asyncio.run(serve(owner, mcp_port=args.mcp_port, editor_port=args.editor_port, editor_enabled=not args.no_editor))
    except (ValueError, PermissionError, OSError):
        # Configuration errors may contain arbitrary file input. Do not print it.
        raise SystemExit('Host configuration or private state rejected. Review owner-host.example.json and requirements-host.txt; no credentials were created.') from None
