"""Append-only local human observations, never inferred from HTTP acceptance.

This journal shares custody with schedules and dispatch. No remote tool can write
it. Evidence references are inert text; reports confer no permission or retries.
"""
from contextlib import closing
from .cadence import DUE_KIND, stamp, utc_now
from triadicbrain.assurance import control_authoring as authoring

OBSERVATION_KIND = 'MEMENTO_LOCAL_OBSERVATION_REPORTED'
# Legacy DOT_* report labels remain readable for existing history.
STATES = {'CONSUMER_RECEIPT_REPORTED', 'MODEL_RESPONSE_REPORTED', 'AUTHORIZED_ACTION_REPORTED', 'NOT_ESTABLISHED', 'DOT_RECEIPT_REPORTED', 'DOT_RESPONSE_REPORTED', 'DOT_ACTION_REPORTED'}


class ObservationJournal:
    def __init__(self, store, principal, profile_id):
        self.store, self.principal, self.profile_id = store, principal, profile_id

    def latest(self, occurrence_id):
        with closing(self.store.connect()) as db:
            row = db.execute('SELECT * FROM events WHERE kind=? AND actor=? AND '
                "json_extract(details,'$.profile_id')=? AND json_extract(details,'$.occurrence_id')=? "
                'ORDER BY seq DESC LIMIT 1', (OBSERVATION_KIND, self.principal['id'],
                    self.profile_id, occurrence_id)).fetchone()
            return authoring._facts(authoring._event(row)) if row else None

    def record(self, *, occurrence_id, observation, dot_reference, evidence, confirmation):
        if confirmation != 'CONFIRM' or observation not in STATES:
            raise ValueError('EXPLICIT_LOCAL_OBSERVATION_REQUIRED')
        for value, maximum in ((occurrence_id, 128), (dot_reference, 2048), (evidence, 4096)):
            if type(value) is not str or not value.strip() or len(value.encode('utf-8')) > maximum or '\x00' in value:
                raise ValueError('BOUNDED_OBSERVATION_EVIDENCE_REQUIRED')
        with self.store.write() as db:
            row = db.execute('SELECT 1 FROM events WHERE kind=? AND actor=? AND '
                "json_extract(details,'$.profile_id')=? AND json_extract(details,'$.occurrence_id')=?",
                (DUE_KIND, self.principal['id'], self.profile_id, occurrence_id)).fetchone()
            if not row:
                raise ValueError('OWNED_RETAINED_OCCURRENCE_REQUIRED')
            self.store.event(db, None, OBSERVATION_KIND, self.principal['id'], {
                'profile_id': self.profile_id, 'occurrence_id': occurrence_id,
                'observation': observation, 'dot_reference': dot_reference, 'evidence': evidence,
                'reported_at': stamp(utc_now()), 'basis': 'LOCAL_USER_REPORT',
                'independently_verified': False})
