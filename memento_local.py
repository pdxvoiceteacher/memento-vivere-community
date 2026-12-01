"""Local same-user CLI transport; JSON output, no listener or model execution."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent
sys.path[:0] = [str(ROOT), str(ROOT / 'src')]
from integrations.chatgpt.memento_events.local_ui import LocalEditor, open_store, PRINCIPAL, PROFILE
from integrations.chatgpt.memento_events.local_pull import LocalPull


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--state-dir', required=True, type=Path)
    parser.add_argument('--destination', required=True)
    parser.add_argument('--record', default=PROFILE, help='Saved local record ID; default preserves the original record')
    sub = parser.add_subparsers(dest='operation', required=True)
    sub.add_parser('review')
    approve = sub.add_parser('approve-destination')
    approve.add_argument('--confirm-sha256', required=True)
    sub.add_parser('pull')
    sub.add_parser('status')
    ack = sub.add_parser('ack')
    ack.add_argument('--occurrence-id', required=True)
    ack.add_argument('--body-sha256', required=True)
    feedback = sub.add_parser('feedback')
    feedback.add_argument('--occurrence-id', required=True)
    feedback.add_argument('--body-sha256', required=True)
    feedback.add_argument('--approval-sha256', required=True)
    feedback.add_argument('--report-file', required=True, type=Path)
    args = parser.parse_args()
    # Opening an existing synthetic local store never promotes it to native host.
    if not (args.state_dir / 'admission.sqlite3').is_file():
        parser.error('Use an existing local-editor store; do not select owner-host state.')
    try:
        from integrations.chatgpt.memento_events.records import RecordCatalog
        store = open_store(args.state_dir)
        RecordCatalog(store, PRINCIPAL, PROFILE).get(args.record)
        local = LocalPull(LocalEditor(store, 8768, local_record_id=args.record))
        if args.operation == 'review': result = local.review(args.destination)
        elif args.operation == 'approve-destination': result = local.approve_destination(args.destination, args.confirm_sha256)
        elif args.operation == 'status': result = local.status(args.destination)
        elif args.operation == 'feedback':
            from triadicbrain.assurance.linux_store import wire_object
            with args.report_file.open('rb') as stream:
                report = wire_object(stream.read(16385), maximum_bytes=16384)
            result = local.submit_feedback(args.destination, args.occurrence_id, args.body_sha256, args.approval_sha256, report)
        elif args.operation == 'pull': result = local.pull(args.destination)
        else: result = local.acknowledge(args.destination, args.occurrence_id, args.body_sha256)
        print(json.dumps(result, ensure_ascii=True))
        return 0
    except (ValueError, PermissionError, OSError):
        print(json.dumps({'status': 'BLOCKED', 'reason': 'CURRENT_LOCAL_APPROVAL_OR_CONFIGURATION_REQUIRED'}))
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
