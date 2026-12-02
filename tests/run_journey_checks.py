"""Offline UI journey checks; Windows permits only stdlib event-loop wakeups.

No native host admission retry, application listener, DNS, or outgoing network.
This lane uses synthetic local custody, not qualified Windows owner storage.
"""
from contextlib import ExitStack
from pathlib import Path
import asyncio
import json
import os
import socket
import subprocess
import sys
import threading
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def worker(names=None):
    sys.path[:0] = [str(ROOT), str(ROOT / 'src'), str(ROOT / 'tests')]
    original = {n: getattr(socket.socket, n) for n in ('bind', 'listen', 'connect', 'accept')}
    new_loop = asyncio.events.new_event_loop
    local = threading.local()

    def wakeup_pair(*args, **kwargs):
        if not getattr(local, 'creating_loop', False):
            raise AssertionError('ONLY_EVENT_LOOP_WAKEUP_PAIR_ALLOWED')
        # Deliberately ignore caller addresses: only a fresh IPv4 loopback pair.
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            original['bind'](listener, ('127.0.0.1', 0))
            original['listen'](listener, 1)
            listener.settimeout(2)
            right = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                right.settimeout(2)
                original['connect'](right, listener.getsockname())
                left, _ = original['accept'](listener)
                left.settimeout(None)
                right.settimeout(None)
                return left, right
            except BaseException:
                right.close()
                raise

    def loop_factory():
        local.creating_loop = True
        try:
            return new_loop()
        finally:
            local.creating_loop = False

    with ExitStack() as stack:
        for name in ('bind', 'listen', 'connect', 'connect_ex'):
            stack.enter_context(patch.object(socket.socket, name, side_effect=AssertionError('NO_APP_NETWORK')))
        stack.enter_context(patch.object(socket, 'getaddrinfo', side_effect=AssertionError('NO_DNS')))
        if os.name == 'nt':
            stack.enter_context(patch.object(socket, 'socketpair', wakeup_pair))
            stack.enter_context(patch.object(asyncio.events, 'new_event_loop', loop_factory))
        from journey_selection import select_suite
        suite = select_suite(names if names is not None else [
            'integrations.chatgpt.memento_events.test_local_ui',
            'test_variable_input', 'test_cadence_delivery', 'test_owner_editor',
            'test_instruction_journey', 'test_connection_plan', 'test_local_integration', 'test_foreground_ui', 'test_journey_selection', 'test_feedback', 'test_records', 'test_principle_editor',
            'test_ollama_local', 'test_ollama_ui', 'test_ollama_lifecycle',
            'test_context_fields', 'test_guided_context_setup', 'test_model_discovery',
            'test_guided_defaults_model_path', 'test_local_model_files', 'test_model_file_routes',
            'test_source_documents', 'test_source_https', 'test_source_pdf', 'test_pdf_grounding', 'test_pdf_source_ui', 'test_source_ollama_transport',
            'test_source_grounding', 'test_source_grounding_ui'])
        result = unittest.TextTestRunner(verbosity=2).run(suite)
    print(json.dumps({'passed': result.wasSuccessful(), 'tests_run': result.testsRun,
        'python': sys.version.split()[0], 'platform': sys.platform,
        'scope': 'SYNTHETIC_CUSTODY_UI_AND_DISPATCH_FIXTURES',
        'native_owner_admission': 'NOT_RUN', 'dot_delivery': 'NOT_RUN',
        'network': 'BLOCKED_EXCEPT_WINDOWS_STDLIB_LOOP_WAKEUP'}))
    return 0 if result.wasSuccessful() else 1


if __name__ == '__main__':
    if not sys.flags.isolated or not sys.dont_write_bytecode:
        raise SystemExit('Use python -I -B tests/run_journey_checks.py')
    if '--worker' in sys.argv:
        raise SystemExit(worker())
    # The first hosted Windows run reached the 180-second limit in the
    # record-capacity check. Keep the full selection and a finite deadline.
    deadline_seconds = 420 if os.name == 'nt' else 180
    started = time.monotonic()
    try:
        result = subprocess.run(
            [sys.executable, '-I', '-B', __file__, '--worker'],
            timeout=deadline_seconds,
        )
    except subprocess.TimeoutExpired:
        print(f'BLOCKED: OFFLINE_JOURNEY_EXCEEDED_{deadline_seconds}_SECONDS; no automatic retry', flush=True)
        raise SystemExit(2)
    finally:
        print(json.dumps({
            'journey_deadline_seconds': deadline_seconds,
            'journey_elapsed_seconds': round(time.monotonic() - started, 3),
        }), flush=True)
    raise SystemExit(result.returncode)
