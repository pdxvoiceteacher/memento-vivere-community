"""Selected-file Drive authority, protected custody and transient read evidence.

No document or model output is written here. Native credentials contain only
active OAuth authorization and the owner's Picker selection. Source records use
random local handles, never provider IDs. Google-fetched metadata, hashes,
quotations and responses are session-only, bounded and cleared on disconnect.
"""
from contextlib import contextmanager, closing
from copy import deepcopy
import hashlib
import json
import re
import secrets
import threading
import time

from .drive_auth import DriveAuth, DRIVE_FILE_SCOPE, refresh_access, revoke_token, _client_fields
from .drive_transport import DriveError, GoogleHTTPS, DriveMCP

MAX_DOCUMENTS = 64
SESSION_SECONDS = 1800
_HANDLE = re.compile(r'gdrive://([0-9a-f]{32})')


def is_drive_reference(reference):
    return type(reference) is str and _HANDLE.fullmatch(reference) is not None


class DriveManager:
    def __init__(self, workspace, *, vault=None, http=None, transport=None,
                 auth_factory=DriveAuth, clock=time.time, monotonic=time.monotonic, store=None):
        self.namespace = hashlib.sha256(str(workspace).encode('utf-8')).hexdigest()
        self.owner = self.namespace + ':' + secrets.token_hex(16)
        self._provided_vault = vault
        self._native_vault = None
        self.http = http or GoogleHTTPS()
        self.transport = transport or DriveMCP(self.http)
        self.auth_factory, self.clock, self.monotonic = auth_factory, clock, monotonic
        self._lock = threading.RLock()
        self._auth = None
        self._pending = None
        self._pending_authority = None
        self._access, self._titles, self._evidence = {}, {}, {}
        self._error = None
        self._closed = False
        self._generation = 0
        self.store = store

    def _authority(self):
        if self.store is None:
            raise DriveError('DRIVE_UNAVAILABLE')
        with closing(self.store.connect()) as db:
            row = db.execute("SELECT value FROM settings WHERE key='memento_drive_authority_v1'").fetchone()
        value = json.loads(row[0]) if row else None
        if value is not None and (type(value) is not dict or set(value) != {'enabled', 'epoch'}
                or type(value['enabled']) is not bool or not re.fullmatch('[a-f0-9]{32}', value['epoch'])):
            raise DriveError('DRIVE_UNAVAILABLE')
        return value

    def _set_authority(self, value, *, expected=None, compare=False):
        if self.store is None:
            raise DriveError('DRIVE_UNAVAILABLE')
        with self.store.write() as db:
            row = db.execute("SELECT value FROM settings WHERE key='memento_drive_authority_v1'").fetchone()
            if compare and (json.loads(row[0]) if row else None) != expected:
                raise DriveError('DRIVE_APPROVAL_REQUIRED')
            db.execute("INSERT OR REPLACE INTO settings VALUES('memento_drive_authority_v1',?)",
                       (json.dumps(value, sort_keys=True),))

    @property
    def vault(self):
        if self._provided_vault is not None:
            return self._provided_vault
        if self._native_vault is None:
            from .drive_credentials import WindowsCredentials
            self._native_vault = WindowsCredentials(self.namespace)
        return self._native_vault

    def _client(self):
        value = self.vault.read('client')
        if value is None:
            return None
        if type(value) is not dict or set(value) != {'client_id', 'client_secret'}:
            raise DriveError('AUTH_REQUIRED')
        _client_fields(value['client_id'], value['client_secret'])
        return value

    def configure_client(self, client_id, client_secret=None):
        """Explicit local publisher setup; never creates a Google OAuth client."""
        _client_fields(client_id, client_secret)
        value = {'client_id': client_id, 'client_secret': client_secret}
        with self._lock:
            prior = self.vault.read('client')
            if prior is not None:
                if prior != value:
                    raise DriveError('DRIVE_PERMISSION_DENIED')
                return self.status()
            self.vault.create('client', value)
            if self.vault.read('client') != value:
                raise DriveError('DRIVE_UNAVAILABLE')
            return self.status()

    def _source(self, reference):
        match = _HANDLE.fullmatch(reference) if type(reference) is str else None
        if not match:
            raise DriveError('DRIVE_REFERENCE_INVALID')
        value = self.vault.read('source-' + match[1])
        if (type(value) is not dict or set(value) != {'grant', 'file_id'}
                or not re.fullmatch('[a-f0-9]{32}', value.get('grant', ''))
                or not re.fullmatch('[A-Za-z0-9_-]{1,256}', value.get('file_id', ''))):
            raise DriveError('AUTH_REQUIRED')
        grant = self.vault.read('grant-' + value['grant'])
        authority = self._authority()
        if (type(grant) is not dict or grant.get('phase') != 'READY'
                or grant.get('scope') != DRIVE_FILE_SCOPE or grant.get('client') != self._client()
                or not authority or not authority['enabled'] or grant.get('epoch') != authority['epoch']):
            raise DriveError('AUTH_REQUIRED')
        if grant.get('expires_at') is not None and self.clock() >= grant['expires_at']:
            raise DriveError('AUTH_REQUIRED')
        return value, grant

    def status(self):
        """Local read only. No refresh, metadata call, authorization or cleanup."""
        with self._lock:
            base = {'state': 'DISCONNECTED', 'documents': [], 'pending': None,
                    'error': self._error, 'scope': DRIVE_FILE_SCOPE, 'retention': 'SESSION_ONLY'}
            try:
                client = self._client()
                if client is None:
                    base['state'] = 'APP_NOT_CONFIGURED'
                    return base
                entries = self.vault.list('source-')
                incomplete = any(value.get('phase') != 'READY' for _, value in self.vault.list('grant-'))
                if len(entries) > MAX_DOCUMENTS:
                    raise DriveError('DRIVE_TOO_LARGE')
                for key, _ in entries:
                    reference = 'gdrive://' + key.removeprefix('source-')
                    try:
                        self._source(reference)
                    except DriveError:
                        base['state'] = 'RECONNECT_REQUIRED'
                        continue
                    title = self._titles.get(reference)
                    base['documents'].append({'source_kind': 'Google Drive document',
                        'reference': reference, 'title': title[1] if title and self.monotonic() < title[0] else ''})
                if base['documents'] and base['state'] != 'RECONNECT_REQUIRED':
                    base['state'] = 'CONNECTED'
                if incomplete:
                    base.update(state='RECONNECT_REQUIRED', error='DRIVE_STORAGE_INCOMPLETE')
                if self._pending and self._auth:
                    base['pending'] = {'attempt_id': self._pending,
                                       **self._auth.status(self._pending, self.owner)}
                    base['state'] = 'PENDING'
                return base
            except Exception:
                base.update(state='CREDENTIALS_UNAVAILABLE', error='DRIVE_STORAGE_UNAVAILABLE')
                return base

    def begin(self):
        with self._lock:
            if self._closed:
                raise DriveError('DRIVE_UNAVAILABLE')
            client = self._client()
            if client is None:
                raise DriveError('AUTH_REQUIRED')
            if len(self.vault.list('source-')) >= MAX_DOCUMENTS:
                raise DriveError('DRIVE_TOO_LARGE')
            if self._pending:
                raise DriveError('DRIVE_APPROVAL_REQUIRED')
            self._pending_authority = self._authority()
            self._auth = self.auth_factory(client['client_id'], self.http, client_secret=client['client_secret'])
            begun = self._auth.begin(self.owner)
            self._pending = begun['attempt_id']
            self._error = None
            return begun

    def collect_result(self, attempt_id):
        with self._lock:
            if attempt_id != self._pending or self._auth is None or self._closed:
                raise DriveError('DRIVE_APPROVAL_REQUIRED')
            grant = self._auth.take_result(attempt_id, self.owner)
            if grant is None:
                return False
            # Claim is spent before provider reads or native writes. A failure
            # cannot retry the same code or silently replace another grant.
            self._pending = None
            client = self._client()
            if (grant.scope != DRIVE_FILE_SCOPE or client is None or not grant.file_ids
                    or len(self.vault.list('source-')) + len(grant.file_ids) > MAX_DOCUMENTS):
                raise DriveError('DRIVE_PERMISSION_DENIED')
            identifier = secrets.token_hex(16)
            prior_authority = self._pending_authority
            epoch = prior_authority['epoch'] if prior_authority and prior_authority['enabled'] else secrets.token_hex(16)
            value = {'phase': 'PENDING_VALIDATION', 'scope': DRIVE_FILE_SCOPE, 'client': client,
                     'epoch': epoch, 'refresh_token': grant.refresh_token, 'expires_at':
                         self.clock() + grant.refresh_token_expires_in if grant.refresh_token_expires_in else None}
            key = 'grant-' + identifier
            # Preserve an issued grant before attempting provider validation or
            # mappings. Interrupted/failed joins remain visible and revocable.
            self.vault.create(key, value)
            if self._authority() != prior_authority:
                raise DriveError('DRIVE_APPROVAL_REQUIRED')
            selected = []
            for file_id in grant.file_ids:
                info = self.transport.metadata(file_id, grant.access_token)
                if info['id'] != file_id:
                    raise DriveError('DRIVE_CONTENT_INVALID')
                selected.append((secrets.token_hex(16), file_id, info.get('title', '')))
            for handle, file_id, title in selected:
                binding = {'grant': identifier, 'file_id': file_id}
                self.vault.create('source-' + handle, binding)
                if self.vault.read('source-' + handle) != binding:
                    raise DriveError('DRIVE_UNAVAILABLE')
                self._titles['gdrive://' + handle] = (self.monotonic() + SESSION_SECONDS, title)
            ready = {**value, 'phase': 'READY'}
            self.vault.replace(key, value, ready)
            if self.vault.read(key) != ready:
                raise DriveError('DRIVE_UNAVAILABLE')
            self._set_authority({'enabled': True, 'epoch': epoch}, expected=prior_authority, compare=True)
            self._access[identifier] = (self.monotonic() + max(0, grant.expires_in - 60), grant.access_token)
            return True

    def cancel(self, attempt_id):
        with self._lock:
            if attempt_id != self._pending or self._auth is None:
                raise DriveError('DRIVE_APPROVAL_REQUIRED')
            value = self._auth.cancel(attempt_id, self.owner)
            self._pending = None
            return value

    def _token(self, source, grant):
        identifier = source['grant']
        cached = self._access.get(identifier)
        if cached and self.monotonic() < cached[0]:
            return cached[1]
        # Claim durably before the token request. A process death or lost reply
        # cannot replay refresh or overwrite a possibly rotated credential.
        claimed = {**grant, 'phase': 'REFRESH_CLAIMED'}
        self.vault.replace('grant-' + identifier, grant, claimed)
        try:
            token = refresh_access(self.http, grant['client']['client_id'], grant['refresh_token'],
                                   client_secret=grant['client']['client_secret'])
        except Exception:
            self._access.pop(identifier, None)
            self._evidence.clear()
            self._titles.clear()
            self.vault.replace('grant-' + identifier, claimed, {**grant, 'phase': 'REFRESH_UNCERTAIN'})
            raise DriveError('AUTH_REQUIRED') from None
        # A disconnect/edit during refresh must prevent use or persistence.
        if self.vault.read('grant-' + identifier) != claimed or self._closed:
            raise DriveError('AUTH_REQUIRED')
        current = {**grant, 'refresh_token': token.refresh_token}
        if token.refresh_token_expires_in is not None:
            refreshed_deadline = self.clock() + token.refresh_token_expires_in
            current['expires_at'] = min(grant['expires_at'], refreshed_deadline) if grant['expires_at'] is not None else refreshed_deadline
        self.vault.replace('grant-' + identifier, claimed, current)
        self._access[identifier] = (self.monotonic() + max(0, token.expires_in - 60), token.access_token)
        return token.access_token

    def read_source(self, reference, *, deadline=None):
        with self._lock:
            if self._closed:
                raise DriveError('AUTH_REQUIRED')
            source, grant = self._source(reference)
            token = self._token(source, grant)
            # Refresh rotation changes native state; capture that exact grant.
            source, grant = self._source(reference)
        try:
            result = self.transport.download(source['file_id'], token, deadline=deadline)
        except DriveError as failure:
            if failure.code in {'AUTH_REQUIRED', 'DRIVE_PERMISSION_DENIED'}:
                self._block_grant(source['grant'])
            raise
        with self._lock:
            if self._source(reference) != (source, grant) or self._closed:
                raise DriveError('AUTH_REQUIRED')
            self._titles[reference] = (self.monotonic() + SESSION_SECONDS, result.get('title', ''))
            return result['raw'], result['media_type']

    def _block_grant(self, identifier):
        with self._lock:
            self._generation += 1
            self._closed = True
            self._set_authority({'enabled': False, 'epoch': secrets.token_hex(16)})
            self._access.pop(identifier, None)
            self._evidence.clear()
            self._titles.clear()
            key = 'grant-' + identifier
            grant = self.vault.read(key)
            if grant:
                self.vault.replace(key, grant, {**grant, 'phase': 'REVOKED'})
            for source_key, source in self.vault.list('source-'):
                if source.get('grant') == identifier:
                    self.vault.delete(source_key)
            self.vault.delete(key)
            self._error = 'AUTH_REQUIRED'
            self._closed = False

    @contextmanager
    def admit(self, references):
        """Order ordinary app disconnect against the bounded model-body write.

        This is not a distributed Google revocation fence or an assurance about
        hostile same-user native credential modification or already-written data.
        """
        with self._lock:
            if self._closed:
                raise DriveError('AUTH_REQUIRED')
            with self.store.write():
                # Check inside the shared durable writer fence as well as the
                # manager lock; another Memento process may have disconnected.
                for item in references:
                    if is_drive_reference(item['reference']):
                        self._source(item['reference'])
                yield

    def check_sources(self, references):
        """Observe local custody/authorization only; never refresh or call Google."""
        with self._lock:
            if self._closed:
                raise DriveError('AUTH_REQUIRED')
            for item in references:
                if is_drive_reference(item['reference']):
                    self._source(item['reference'])
        return True

    def generation(self):
        with self._lock:
            authority = self._authority()
            return self._generation, authority['epoch'] if authority and authority['enabled'] else None

    def remember(self, occurrence_id, value, *, generation):
        with self._lock:
            self._prune()
            if not self._closed and generation[1] is not None and generation == self.generation():
                self._evidence[occurrence_id] = (self.monotonic() + SESSION_SECONDS, deepcopy(value), generation[1])
                while len(self._evidence) > 64:
                    del self._evidence[next(iter(self._evidence))]

    def recall(self, occurrence_id):
        with self._lock:
            self._prune()
            value = self._evidence.get(occurrence_id)
            if value and self.generation()[1] != value[2]:
                self._evidence.clear()
                self._titles.clear()
                return {}
            return deepcopy(value[1]) if value else {}

    def _prune(self):
        self._evidence = {k: v for k, v in self._evidence.items() if self.monotonic() < v[0]}
        self._titles = {k: v for k, v in self._titles.items() if self.monotonic() < v[0]}

    def disconnect(self):
        # First stop new local reads/writes. Keep tokens only in this stack for
        # the explicit revocation request, then remove app credential entries.
        with self._lock:
            self._closed = True
            self._generation += 1
            # Commit a source-free disabled epoch before cleanup. Partial native
            # cleanup cannot revive leftover grants after a fresh-process open.
            self._set_authority({'enabled': False, 'epoch': secrets.token_hex(16)})
            if self._auth:
                self._auth.close()
            self._pending = None
            self._access.clear()
            self._evidence.clear()
            self._titles.clear()
            grants = self.vault.list('grant-')
            for key, grant in grants:
                self.vault.replace(key, grant, {**grant, 'phase': 'DISCONNECTED'})
            for key, _ in self.vault.list('source-'):
                self.vault.delete(key)
            for key, _ in grants:
                self.vault.delete(key)
            self._error = None
        unknown = False
        for _, grant in grants:
            try:
                revoke_token(self.http, grant['refresh_token'])
            except Exception:
                unknown = True
        with self._lock:
            self._closed = False
            self._error = 'DRIVE_AUTH_REVOKE_UNKNOWN' if unknown else None
            return self.status()

    def close(self):
        with self._lock:
            self._closed = True
            self._generation += 1
            if self._auth:
                self._auth.close()
            self._access.clear()
            self._titles.clear()
            self._evidence.clear()
