"""Real local consumer example: pull, verify exact text bytes, acknowledge receipt.

Executes no requested action. Invokes only the explicitly chosen Memento checkout.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import signal
import os
import threading
import tempfile


def consume(checkout, state, destination, *, local=None, record=None):
    command = [sys.executable, '-I', '-B', str(Path(checkout) / 'memento_local.py'),
               '--state-dir', str(state), '--destination', destination]
    if record:
        command += ['--record', record]
    def invoke(arguments):
        result = subprocess.run(command + arguments, capture_output=True, check=True, timeout=20, stdin=subprocess.DEVNULL)
        return json.loads(result.stdout)
    delivery = local.pull(destination) if local is not None else invoke(['pull'])
    if delivery['status'] != 'DELIVERY_ATTEMPT':
        return delivery
    event_bytes = (json.dumps(delivery['event'], ensure_ascii=False, allow_nan=False,
        sort_keys=True, separators=(',', ':')) + '\n').encode('utf-8')
    if hashlib.sha256(event_bytes).hexdigest() != delivery['body_sha256']:
        raise ValueError('EVENT_DIGEST_MISMATCH')
    data = delivery['event']['data']
    if hashlib.sha256(data['text'].encode('utf-8')).hexdigest() != data['text_sha256']:
        raise ValueError('TEXT_DIGEST_MISMATCH')
    # Application-specific work would occur here under its own authorization.
    receipt = (local.acknowledge(destination, delivery['event']['eventId'], delivery['body_sha256'])
        if local is not None else invoke(['ack', '--occurrence-id', delivery['event']['eventId'],
                      '--body-sha256', delivery['body_sha256']]))
    request = data.get('feedback')
    feedback = None
    if request:
        report = {'received_guidance': 'received', 'sources': [
            {'reference': ref, 'status': 'not_consulted'} for ref in request['assigned_sources']],
            'application': 'Console receiver only: no agent or model was invoked, no source was fetched, and guidance application or compliance is not established.'}
        if local is not None:
            feedback = local.submit_feedback(destination, delivery['event']['eventId'],
                delivery['body_sha256'], data['approval_event_sha256'], report)
        else:
            with tempfile.TemporaryDirectory(prefix='memento-feedback-') as directory:
                path = Path(directory) / 'report.json'
                path.write_text(json.dumps(report, ensure_ascii=True), encoding='utf-8')
                feedback = invoke(['feedback', '--occurrence-id', delivery['event']['eventId'],
                    '--body-sha256', delivery['body_sha256'], '--approval-sha256', data['approval_event_sha256'],
                    '--report-file', str(path)])
    return {'status': 'LOCAL_CONSUMER_RECEIVED', 'receipt': receipt, 'text': data['text'],
            'occurrence_id': delivery['event']['eventId'], 'approval_sha256': data['approval_event_sha256'],
            'body_sha256': delivery['body_sha256'], 'feedback': feedback,
            'feedback_status': 'RECEIVER_SELF_REPORT_RETAINED' if feedback else 'NOT_REQUESTED', 'model_response': 'NOT_ATTEMPTED', 'action': 'NOT_ATTEMPTED'}


def foreground(checkout, state, destination, *, poll_seconds=5, max_polls=None, record=None):
    """Polling wakeups only: LocalPull owns every due decision and receipt."""
    if not 0.1 <= poll_seconds <= 300 or (max_polls is not None and max_polls < 1):
        raise ValueError('BOUNDED_POLL_INTERVAL_REQUIRED')
    root = Path(checkout).resolve()
    sys.path[:0] = [str(root), str(root / 'src')]
    from integrations.chatgpt.memento_events.local_ui import LocalEditor, open_store, PRINCIPAL, PROFILE
    from integrations.chatgpt.memento_events.records import RecordCatalog
    from integrations.chatgpt.memento_events.local_pull import LocalPull
    if not (Path(state) / 'admission.sqlite3').is_file():
        raise ValueError('EXISTING_LOCAL_EDITOR_STORE_REQUIRED')
    store = open_store(Path(state))
    RecordCatalog(store, PRINCIPAL, PROFILE).get(record or PROFILE)
    local = LocalPull(LocalEditor(store, 8768, local_record_id=record))
    stop = threading.Event()
    def request_stop(*unused):
        stop.set()
    def read_stop():
        # Raw reads avoid retaining Python's buffered-stdin lock in a daemon at
        # interpreter shutdown (Ctrl+C or a bounded run may leave input open).
        pending = b''
        try:
            while not stop.is_set():
                chunk = os.read(sys.stdin.fileno(), 256)
                if not chunk:
                    stop.set()
                    return
                pending += chunk
                while b'\n' in pending:
                    line, pending = pending.split(b'\n', 1)
                    if line.strip().lower() == b'stop':
                        stop.set()
                        return
                pending = pending[-256:]
        except (OSError, ValueError):
            stop.set()
    previous = {}
    for sig in (signal.SIGINT, signal.SIGTERM):
        previous[sig] = signal.signal(sig, request_stop)
    def emit(value):
        print(json.dumps(value, ensure_ascii=True), flush=True)
    emit({'status': 'FOREGROUND_STARTED', 'destination': destination,
          'stop': 'Type stop then Enter, or press Ctrl+C. In-flight receipt work drains first.'})
    threading.Thread(target=read_stop, daemon=True).start()
    polls = 0
    try:
        while not stop.is_set():
            try:
                emit(consume(checkout, state, destination, local=local))
            except (subprocess.SubprocessError, ValueError, PermissionError, OSError):
                emit({'status': 'BLOCKED_OR_UNCERTAIN', 'receipt': 'NOT_ESTABLISHED',
                      'action': 'NOT_ATTEMPTED', 'automatic_retry_of_attempt': False})
            polls += 1
            if max_polls is not None and polls >= max_polls:
                break
            stop.wait(poll_seconds)
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)
        emit({'status': 'FOREGROUND_STOPPED', 'polls': polls})


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--checkout', required=True, type=Path)
    parser.add_argument('--state-dir', required=True, type=Path)
    parser.add_argument('--destination', required=True)
    parser.add_argument('--record', help='Saved local record ID; omitted selects original record')
    parser.add_argument('--foreground', action='store_true', help='Poll visibly until stop + Enter or Ctrl+C')
    parser.add_argument('--poll-seconds', type=float, default=5)
    parser.add_argument('--max-polls', type=int, help='Optional explicit bounded run')
    args = parser.parse_args()
    if args.foreground:
        foreground(args.checkout, args.state_dir, args.destination, poll_seconds=args.poll_seconds, max_polls=args.max_polls, record=args.record)
    else:
        print(json.dumps(consume(args.checkout, args.state_dir, args.destination, record=args.record), ensure_ascii=True))
