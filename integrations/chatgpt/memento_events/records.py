"""Local record catalog; same owner, custody journal and per-profile schedules."""
from contextlib import closing
import unicodedata
import uuid
from triadicbrain.assurance import control_authoring as authoring

KIND = 'MEMENTO_LOCAL_RECORD_CREATED'


class RecordCatalog:
    # Reserve one authoring identity for the original record, even if unsaved.
    max_records = authoring.MAX_DRAFTS

    def __init__(self, store, principal, default_profile):
        self.store, self.principal, self.default_profile = store, principal, default_profile

    def list(self):
        with closing(self.store.connect()) as db:
            rows = db.execute('SELECT * FROM events WHERE kind=? AND actor=? ORDER BY seq LIMIT ?',
                              (KIND, self.principal['id'], self.max_records)).fetchall()
        if len(rows) >= self.max_records:
            raise ValueError('LOCAL_RECORD_CATALOG_BOUND')
        return [{'profile_id': self.default_profile, 'title': 'Original guidance', 'purpose': 'Existing local record; approvals and timing preserved.'}] + [authoring._facts(authoring._event(row)) for row in rows]

    def get(self, identifier):
        for value in self.list():
            if value['profile_id'] == identifier:
                return value
        raise ValueError('LOCAL_RECORD_NOT_FOUND')

    def create(self, title, purpose):
        for text, limit in ((title, 256), (purpose, 1024)):
            if type(text) is not str or not text.strip() or len(text.encode('utf-8')) > limit or '\x00' in text or unicodedata.normalize('NFC', text) != text:
                raise ValueError('BOUNDED_RECORD_TITLE_AND_PURPOSE_REQUIRED')
        value = {'profile_id': 'MEMENTO-RECORD-' + uuid.uuid4().hex.upper(), 'title': title, 'purpose': purpose}
        with self.store.write() as db:
            if db.execute('SELECT COUNT(*) FROM events WHERE kind=? AND actor=?', (KIND, self.principal['id'])).fetchone()[0] >= self.max_records - 1:
                raise ValueError(f'LOCAL_RECORD_LIMIT_{self.max_records}_INCLUDING_ORIGINAL')
            self.store.event(db, None, KIND, self.principal['id'], value)
        return value
