"""Standalone authenticated subscription lifecycle, distinct from old fixtures.

Durable metadata contains NO bearer/signing keys. Restart deactivates every row;
an authenticated, freshly callback-verified subscribe is required to reactivate.
One configured owner/profile and at most one active callback, with an exclusive
process lock and shared in-process dispatch/revocation fence. Authority comes
only from the host's current authority_lease, never event content or DB fields.
Default/max lease is one hour, capped by current token expiry; requested shorter
leases are respected. This authorization lifetime is not the user's cadence.
"""
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import threading

from triadicbrain.assurance import control_admin
from .cadence import aware, utc_now, stamp
from .delivery import DeliveryBinding, callback_parts
from .signing import validate_secret
from .subscription_callbacks import HTTPSCallbackVerifier

EVENT_NAME = 'memento.principles_due'
_SCHEMA = 'memento-live-subscriptions-v1'


@dataclass(repr=False)
class _MemoryLease:
    credential: str = field(repr=False)
    current_key: str = field(repr=False)
    old_key: str | None = field(default=None, repr=False)
    rotation_until: object = None

    def keys(self, now):
        if self.old_key is not None and self.rotation_until is not None and now < self.rotation_until:
            return (self.current_key, self.old_key)
        self.old_key = None
        self.rotation_until = None
        return (self.current_key,)


class _ProcessLock:
    def __init__(self, path):
        if Path(path).is_symlink():
            raise PermissionError('ORDINARY_LOCK_FILE_REQUIRED')
        self.stream = open(path, 'a+b')
        try:
            if os.name == 'nt':
                import msvcrt
                if self.stream.seek(0, 2) == 0:
                    self.stream.write(b'0'); self.stream.flush()
                self.stream.seek(0)
                msvcrt.locking(self.stream.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(self.stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except Exception:
            self.stream.close()
            raise PermissionError('SUBSCRIPTION_STORE_ALREADY_OPEN') from None

    def close(self):
        self.stream.close()


class SubscriptionRegistry:
    def __init__(self, path, principal, profile_id, authority_lease, *, fence=None,
                 clock=utc_now, verifier=None):
        control_admin._principal(principal)
        self.principal = {key: principal[key] for key in ('id', 'role', 'credential_version')}
        control_admin._id(profile_id)
        if not callable(authority_lease):
            raise ValueError('CURRENT_AUTHORITY_LEASE_REQUIRED')
        self.profile_id, self.authority_lease = profile_id, authority_lease
        self.fence = fence if fence is not None else threading.RLock()
        self.clock = clock
        self.verifier = verifier if verifier is not None else HTTPSCallbackVerifier(clock=clock)
        self._memory, self._bindings = {}, {}
        self._epoch = 0
        self._closed = False
        path = Path(path)
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if path.is_symlink() or (path.exists() and not path.is_file()):
            raise PermissionError('ORDINARY_PRIVATE_DB_REQUIRED')
        self._lock = _ProcessLock(str(path) + '.lock')
        try:
            if not path.exists():
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                os.close(fd)
            self.db = sqlite3.connect(path, check_same_thread=False, timeout=5)
            self.db.row_factory = sqlite3.Row
            tables = {r[0] for r in self.db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if tables and tables != {'registry_meta', 'live_subscriptions'}:
                raise ValueError('FOREIGN_SUBSCRIPTION_DATABASE')
            with self.db:
                self.db.execute('CREATE TABLE IF NOT EXISTS registry_meta (singleton INTEGER PRIMARY KEY CHECK(singleton=1), schema_id TEXT NOT NULL, owner TEXT NOT NULL, profile TEXT NOT NULL)')
                self.db.execute('INSERT OR IGNORE INTO registry_meta VALUES (1,?,?,?)',
                                (_SCHEMA, self.principal['id'], profile_id))
                meta = self.db.execute('SELECT * FROM registry_meta').fetchone()
                if (meta['schema_id'], meta['owner'], meta['profile']) != (_SCHEMA, self.principal['id'], profile_id):
                    raise PermissionError('SUBSCRIPTION_OWNER_PROFILE_MISMATCH')
                self.db.execute('''CREATE TABLE IF NOT EXISTS live_subscriptions (
                    id TEXT PRIMARY KEY, owner TEXT NOT NULL, credential_version INTEGER NOT NULL,
                    profile TEXT NOT NULL, callback TEXT NOT NULL, expires REAL NOT NULL,
                    verified_until REAL NOT NULL, revision INTEGER NOT NULL, state TEXT NOT NULL)''')
                self.db.execute("UPDATE live_subscriptions SET state='dormant', revision=revision+1")
        except Exception:
            if hasattr(self, 'db'):
                self.db.close()
            self._lock.close()
            raise

    def close(self):
        with self.fence:
            if not self._closed:
                self._memory.clear(); self._bindings.clear()
                self.db.close(); self._lock.close(); self._closed = True

    def _now(self):
        return aware(self.clock())

    def _identity(self, callback):
        callback_parts(callback)
        raw = json.dumps([self.principal['id'], callback, EVENT_NAME,
                          {'profile_id': self.profile_id}], sort_keys=True, separators=(',', ':'))
        return 'sub_' + hashlib.sha256(raw.encode()).hexdigest()

    def _row(self, identity):
        row = self.db.execute('SELECT * FROM live_subscriptions WHERE id=?', (identity,)).fetchone()
        return dict(row) if row is not None else None

    def _unchanged(self, identity, row, epoch):
        if self._epoch != epoch or self._row(identity) != row:
            raise PermissionError('SUBSCRIPTION_CHANGED_DURING_OPERATION')

    def _credential(self, credential):
        if type(credential) is not str or not 1 <= len(credential) <= 16384:
            raise PermissionError('AUTHENTICATED_CREDENTIAL_REQUIRED')

    def _expires(self, verified):
        expires = verified.expires_at
        if type(expires) is not int or expires <= self._now().timestamp():
            raise PermissionError('CURRENT_CREDENTIAL_REQUIRED')
        return datetime.fromtimestamp(expires, timezone.utc)

    @contextmanager
    def _authority(self, credential):
        self._credential(credential)
        with self.authority_lease(credential) as verified:
            self._expires(verified)
            yield verified

    def _check_owner(self, owner_id, profile_id):
        if owner_id != self.principal['id'] or profile_id != self.profile_id:
            raise PermissionError('OWNER_PROFILE_BINDING_REQUIRED')

    def subscribe(self, *, credential, callback_url, secret, ttl_ms=3600000):
        validate_secret(secret)
        identity = self._identity(callback_url)
        if ttl_ms is None:
            ttl_ms = 3600000
        if type(ttl_ms) is not int or ttl_ms <= 0:
            raise ValueError('POSITIVE_FINITE_TTL_REQUIRED')
        with self._authority(credential) as verified, self.fence:
            row, epoch = self._row(identity), self._epoch
            now = self._now()
            others = self.db.execute("SELECT id FROM live_subscriptions WHERE state='active' AND expires>? AND id<>?",
                                     (now.timestamp(), identity)).fetchall()
            if others:
                raise PermissionError('UNSUBSCRIBE_EXISTING_CALLBACK_FIRST')
            if row is None and self.db.execute('SELECT COUNT(*) FROM live_subscriptions').fetchone()[0] >= 1000:
                raise ValueError('SUBSCRIPTION_CAPACITY')
            def check():
                with self._authority(credential):
                    self._unchanged(identity, row, epoch)
            previous = self._memory.get(identity)
            if previous:
                previous.keys(now)  # Drop an expired rotation key from memory.
                if previous.current_key != secret and previous.old_key is not None:
                    raise ValueError('SIGNING_ROTATION_WINDOW_ACTIVE')
            # A replacement key is verified before it replaces the memory lease.
            result = self.verifier.verify(subscription_id=identity, url=callback_url,
                                          keys=(secret,), before_write=check)
            check()
            now = self._now()
            expires = min(now + timedelta(milliseconds=min(ttl_ms, 3600000)), self._expires(verified))
            until = min(aware(result.verified_until), expires)
            if until <= now:
                raise PermissionError('CURRENT_CALLBACK_VERIFICATION_REQUIRED')
            if previous and previous.current_key == secret:
                old = previous.old_key
                rotation = min(previous.rotation_until, expires) if old else None
            else:
                old = previous.current_key if previous else None
                rotation = min(now + timedelta(seconds=60), expires) if old else None
            revision = row['revision'] + 1 if row else 1
            with self.db:
                self.db.execute('''INSERT INTO live_subscriptions VALUES (?,?,?,?,?,?,?,?, 'active')
                    ON CONFLICT(id) DO UPDATE SET credential_version=excluded.credential_version,
                    expires=excluded.expires, verified_until=excluded.verified_until,
                    revision=excluded.revision, state='active' ''',
                    (identity, self.principal['id'], self.principal['credential_version'], self.profile_id,
                     callback_url, expires.timestamp(), until.timestamp(), revision))
            self._memory[identity] = _MemoryLease(credential, secret, old, rotation)
            self._epoch += 1
            return {'id': identity, 'refreshBefore': stamp(expires), 'cursor': None, 'truncated': False}

    def unsubscribe(self, *, credential, callback_url):
        identity = self._identity(callback_url)
        with self._authority(credential), self.fence:
            with self.db:
                self.db.execute("UPDATE live_subscriptions SET state='revoked', revision=revision+1 WHERE id=?", (identity,))
            self._memory.pop(identity, None)
            self._epoch += 1  # Includes absent identities to fence reentrant create.
            return {}

    def status(self):
        """Host-local status only. No callback, credential or secret is returned."""
        with self.fence:
            rows = self.db.execute('SELECT id,state,expires FROM live_subscriptions ORDER BY id').fetchall()
            now = self._now().timestamp()
            return [{'id': r['id'], 'state': ('expired' if r['state']=='active' and r['expires']<=now else r['state']),
                     'refreshBefore': stamp(datetime.fromtimestamp(r['expires'], timezone.utc))} for r in rows]

    @contextmanager
    def delivery_lease(self, owner_id, profile_id):
        self._check_owner(owner_id, profile_id)
        with self.fence:
            now = self._now()
            rows = self.db.execute("SELECT * FROM live_subscriptions WHERE state='active' AND expires>?", (now.timestamp(),)).fetchall()
            if len(rows) != 1:
                raise PermissionError('ONE_ACTIVE_SUBSCRIPTION_REQUIRED')
            row = dict(rows[0]); identity = row['id']; epoch = self._epoch
            memory = self._memory.get(identity)
            if (memory is None or row['credential_version'] != self.principal['credential_version'] or
                    row['owner'] != self.principal['id'] or row['profile'] != self.profile_id or
                    self._identity(row['callback']) != identity):
                raise PermissionError('AUTHENTICATED_REFRESH_REQUIRED')
        # Never hold registry fence while waiting for the authority lock.
        # The host wrapper owns global lock order (shared fence -> authority);
        # this reenters its fence rather than introducing a reverse acquisition.
        with self._authority(memory.credential) as verified, self.fence:
            self._unchanged(identity, row, epoch)
            if self._memory.get(identity) is not memory:
                raise PermissionError('SUBSCRIPTION_CHANGED_DURING_OPERATION')
            def check():
                with self._authority(memory.credential):
                    self._unchanged(identity, row, epoch)
                    if self._memory.get(identity) is not memory or self._now().timestamp() >= row['expires']:
                        raise PermissionError('CURRENT_SUBSCRIPTION_REQUIRED')
            keys = memory.keys(now)
            verification = self.verifier.verify(subscription_id=identity, url=row['callback'], keys=keys, before_write=check)
            check()
            # Resolve again for application delivery; never reuse challenge pins.
            addresses = self.verifier.resolve(row['callback'])
            check()
            expires = min(datetime.fromtimestamp(row['expires'], timezone.utc), self._expires(verified))
            binding = DeliveryBinding(principal=deepcopy(self.principal), profile_id=self.profile_id,
                subscription_id=identity, callback_url=row['callback'], public_addresses=tuple(addresses),
                signing_keys=keys, expires_at=expires,
                callback_verified_until=min(aware(verification.verified_until), expires),
                authority_version=f"{row['revision']}:{epoch}:{self.principal['credential_version']}")
            binding.validate(self._now())
            expected = deepcopy(binding)
            slot = (threading.get_ident(), expected, memory, row, epoch)
            self._bindings[id(binding)] = slot
            try:
                self.assert_current(binding)
                yield binding
            finally:
                self._bindings.pop(id(binding), None)

    def assert_current(self, binding):
        """Only an object currently yielded by this thread's fenced lease works."""
        with self.fence:
            slot = self._bindings.get(id(binding))
            if slot is None or slot[0] != threading.get_ident() or binding != slot[1]:
                raise PermissionError('ACTIVE_DISPATCH_LEASE_REQUIRED')
            _, expected, memory, row, epoch = slot
            with self._authority(memory.credential):
                self._unchanged(binding.subscription_id, row, epoch)
                if self._memory.get(binding.subscription_id) is not memory:
                    raise PermissionError('SUBSCRIPTION_SECRET_CHANGED')
                binding.validate(self._now())
                if binding.signing_keys != memory.keys(self._now()):
                    raise PermissionError('SIGNING_ROTATION_WINDOW_CHANGED')
