"""Same-OS-user local pull transport. No listener, model, command execution or credentials.

Destination permission is explicitly confirmed against approval and schedule
digests. A committed attempt precedes output. Missing acknowledgements never retry.
"""
from contextlib import closing
from datetime import timedelta
from copy import deepcopy
from .feedback import FEEDBACK_KIND, validate_report
import json
from .principles import PrincipleContent
from .cadence import DUE_KIND, stamp, utc_now
from triadicbrain.assurance import control_authoring as authoring
from triadicbrain.assurance.canonical import canonical_bytes, sha256_bytes

GRANT = 'MEMENTO_LOCAL_DESTINATION_APPROVED'
ATTEMPT = 'MEMENTO_LOCAL_PULL_ATTEMPT'
RECEIPT = 'MEMENTO_LOCAL_PULL_RECEIPT'


class LocalPull:
    def __init__(self, editor):
        self.editor = editor
        self.store, self.principal, self.profile = editor.store, editor.principal, editor.profile_id
        # Explicit local-process adapter authority; default editor delivery remains denied.
        # pull() separately requires the exact user-confirmed destination grant.
        self.content = PrincipleContent(self.store, origin='USER', authorize=lambda p, f, a:
            p == self.principal and f == self.profile and a == 'deliver')

    def review(self, destination):
        if type(destination) is not str or not destination.strip() or len(destination.encode('utf-8')) > 256:
            raise ValueError('BOUNDED_DESTINATION_REQUIRED')
        schedule, head = self.editor.schedule(), self.editor.head()
        if not schedule or schedule['details'].get('status') != 'SCHEDULED_LOCAL' or not head or schedule['details'].get('approval_sha256') != head['digest']:
            raise ValueError('CURRENT_REVIEWED_SCHEDULE_REQUIRED')
        # event() validates the native approval/version/source, without sending.
        payload = json.loads(self.content.event(self.principal, self.profile,
            occurrence_id='local-review', occurred_at=stamp(utc_now())))
        value = {'destination': destination, 'schedule_sha256': schedule['digest'],
                 'approval_sha256': head['digest'], 'profile_id': self.profile,
                 'text': payload['data']['text'], 'user_input': payload['data']['user_input']}
        return {**value, 'confirmation_sha256': sha256_bytes(canonical_bytes(value))}

    def approve_destination(self, destination, confirmed):
        with self.store.write() as db:
            review = self.review(destination)
            if confirmed != review['confirmation_sha256']:
                raise ValueError('DESTINATION_REVIEW_CHANGED')
            self.store.event(db, None, GRANT, self.principal['id'], review)
        return {'status': 'LOCAL_DESTINATION_APPROVED', 'destination': destination}

    def _latest(self, db, kind, destination):
        row = db.execute('SELECT * FROM events WHERE kind=? AND actor=? AND '
            "json_extract(details,'$.profile_id')=? AND json_extract(details,'$.destination')=? "
            'ORDER BY seq DESC LIMIT 1', (kind, self.principal['id'], self.profile, destination)).fetchone()
        return authoring._facts(authoring._event(row)) if row else None

    def pull(self, destination):
        self.editor.scheduler.tick()  # Same authoritative timer; records due slots once.
        with self.store.write() as db:
            current = self.review(destination)
            grant = self._latest(db, GRANT, destination)
            if grant != current:
                raise PermissionError('CURRENT_DESTINATION_APPROVAL_REQUIRED')
            row = db.execute('SELECT * FROM events d WHERE kind=? AND actor=? AND '
                "json_extract(details,'$.profile_id')=? AND json_extract(details,'$.schedule_sha256')=? "
                "AND NOT EXISTS (SELECT 1 FROM events a WHERE a.kind=? AND a.actor=d.actor AND "
                "json_extract(a.details,'$.occurrence_id')=json_extract(d.details,'$.occurrence_id')) "
                'ORDER BY seq LIMIT 1', (DUE_KIND, self.principal['id'], self.profile,
                    current['schedule_sha256'], ATTEMPT)).fetchone()
            if not row:
                return {'status': 'NOT_DUE_OR_ALREADY_ATTEMPTED'}
            due = authoring._facts(authoring._event(row))
            if due['approval_sha256'] != current['approval_sha256'] or due['status'] != 'BLOCKED_NOT_CONFIGURED':
                raise PermissionError('LOCAL_ONLY_CURRENT_OCCURRENCE_REQUIRED')
            body = self.content.event(self.principal, self.profile,
                occurrence_id=due['occurrence_id'], occurred_at=due['due_at'])
            digest = sha256_bytes(body)
            feedback = json.loads(body)['data'].get('feedback')
            feedback_due = stamp(self.editor.scheduler.clock() + timedelta(seconds=feedback['window_seconds'])) if feedback else None
            self.store.event(db, None, ATTEMPT, self.principal['id'], {
                'profile_id': self.profile, 'destination': destination, 'occurrence_id': due['occurrence_id'],
                'body_sha256': digest, 'approval_sha256': current['approval_sha256'],
                'feedback_request': feedback, 'feedback_due_at': feedback_due, 'status': 'PENDING_OR_UNCERTAIN', 'action': 'NOT_ESTABLISHED'})
        return {'status': 'DELIVERY_ATTEMPT', 'destination': destination, 'body_sha256': digest,
                'event': json.loads(body), 'receipt': 'NOT_ESTABLISHED', 'action': 'NOT_ESTABLISHED'}

    def status(self, destination, occurrence_id=None):
        """Read retained attempts and receipts without checking or running cadence."""
        with closing(self.store.connect()) as db:
            db.execute('BEGIN')
            sql = ('SELECT * FROM events WHERE kind=? AND actor=? AND '
                "json_extract(details,'$.profile_id')=? AND json_extract(details,'$.destination')=? ")
            args = [ATTEMPT, self.principal['id'], self.profile, destination]
            if occurrence_id is not None:
                sql += "AND json_extract(details,'$.occurrence_id')=? "
                args.append(occurrence_id)
            rows = db.execute(sql + 'ORDER BY seq DESC LIMIT 20', args).fetchall()
            results = []
            for row in rows:
                attempt = authoring._facts(authoring._event(row))
                receipt = db.execute('SELECT 1 FROM events WHERE kind=? AND actor=? AND '
                    "json_extract(details,'$.profile_id')=? AND json_extract(details,'$.destination')=? "
                    "AND json_extract(details,'$.occurrence_id')=? AND json_extract(details,'$.body_sha256')=? LIMIT 1",
                    (RECEIPT, self.principal['id'], self.profile, destination,
                     attempt['occurrence_id'], attempt['body_sha256'])).fetchone()
                report = db.execute('SELECT * FROM events WHERE kind=? AND actor=? AND '
                    "json_extract(details,'$.profile_id')=? AND json_extract(details,'$.destination')=? "
                    "AND json_extract(details,'$.occurrence_id')=? ORDER BY seq DESC LIMIT 1",
                    (FEEDBACK_KIND, self.principal['id'], self.profile, destination, attempt['occurrence_id'])).fetchone()
                feedback_state = ('RECEIVER_SELF_REPORT_RETAINED' if report else
                    ('MISSING' if attempt.get('feedback_due_at') and stamp(self.editor.scheduler.clock()) > attempt['feedback_due_at'] else 'PENDING')
                    if attempt.get('feedback_request') else 'NOT_REQUESTED')
                results.append({**attempt, 'feedback_status': feedback_state,
                    'feedback': authoring._facts(authoring._event(report)) if report else None, 'receipt': 'LOCAL_CONSUMER_ACKNOWLEDGED' if receipt else 'NOT_ESTABLISHED'})
            return {'destination': destination, 'attempts': results, 'action': 'NOT_ESTABLISHED'}

    def submit_feedback(self, destination, occurrence_id, body_sha256, approval_sha256, report):
        report = deepcopy(report)
        with self.store.write() as db:
            row = db.execute('SELECT * FROM events WHERE kind=? AND actor=? AND '
                "json_extract(details,'$.profile_id')=? AND json_extract(details,'$.destination')=? "
                "AND json_extract(details,'$.occurrence_id')=? ORDER BY seq DESC LIMIT 1",
                (ATTEMPT, self.principal['id'], self.profile, destination, occurrence_id)).fetchone()
            attempt = authoring._facts(authoring._event(row)) if row else None
            if (not attempt or attempt['body_sha256'] != body_sha256 or
                    attempt.get('approval_sha256') != approval_sha256 or not attempt.get('feedback_request')):
                raise ValueError('EXACT_APPROVED_FEEDBACK_ATTEMPT_REQUIRED')
            request = attempt['feedback_request']
            validate_report(report, request['assigned_sources'])
            now = stamp(self.editor.scheduler.clock())
            value = {'profile_id': self.profile, 'destination': destination, 'occurrence_id': occurrence_id,
                'body_sha256': body_sha256, 'approval_sha256': approval_sha256, 'report': report,
                'received_at': now, 'late': now > attempt['feedback_due_at'],
                'basis': 'RECEIVER_SELF_REPORT', 'source_access_verification':
                    'NOT_INDEPENDENTLY_VERIFIED' if request['assigned_sources'] else 'NO_SOURCES_ASSIGNED',
                'independently_verified_action': 'NOT_ESTABLISHED'}
            self.store.event(db, None, FEEDBACK_KIND, self.principal['id'], value)
        return value

    def acknowledge(self, destination, occurrence_id, body_sha256):
        with self.store.write() as db:
            row = db.execute('SELECT * FROM events WHERE kind=? AND actor=? AND '
                "json_extract(details,'$.profile_id')=? AND json_extract(details,'$.destination')=? "
                "AND json_extract(details,'$.occurrence_id')=? ORDER BY seq DESC LIMIT 1",
                (ATTEMPT, self.principal['id'], self.profile, destination, occurrence_id)).fetchone()
            attempt = authoring._facts(authoring._event(row)) if row else None
            if not attempt or attempt['occurrence_id'] != occurrence_id or attempt['body_sha256'] != body_sha256:
                raise ValueError('EXACT_ATTEMPT_RECEIPT_REQUIRED')
            self.store.event(db, None, RECEIPT, self.principal['id'], {
                **attempt, 'status': 'LOCAL_CONSUMER_ACKNOWLEDGED', 'action': 'NOT_ESTABLISHED',
                'basis': 'SAME_OS_USER_CONSUMER_REPORT'})
        return {'status': 'LOCAL_CONSUMER_ACKNOWLEDGED', 'action': 'NOT_ESTABLISHED'}
