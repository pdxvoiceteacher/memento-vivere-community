"""One-time local editor adoption. Originals and interrupted copies are retained.

This is a same-user local preview upgrade, not encrypted Windows custody.
No network, model inspection, inference or scheduler is started here.
"""
from contextlib import closing, contextmanager, nullcontext
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import stat

RECEIPT = 'local-upgrade.json'


def default_state_path():
    return Path(os.environ.get('LOCALAPPDATA', str(Path.home()))) / 'MementoVivere-local'


def ordinary(path):
    for item in (path, *path.parents):
        try:
            info = item.lstat()
        except FileNotFoundError:
            continue
        if (stat.S_ISLNK(info.st_mode) or
                getattr(info, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT or
                stat.S_ISREG(info.st_mode) and info.st_nlink != 1):
            raise ValueError('MV-UPGRADE-ORDINARY-PATH-REQUIRED')


def inventory(root):
    ordinary(root)
    result = {}
    for item in sorted(root.rglob('*')):
        ordinary(item)
        if item.name in ('admission.sqlite3-wal', 'admission.sqlite3-shm'):
            continue  # SQLite transient locks/journal; never user records.
        if item.is_file():
            result[item.relative_to(root).as_posix()] = hashlib.sha256(item.read_bytes()).hexdigest()
        elif not item.is_dir():
            raise ValueError('MV-UPGRADE-ORDINARY-FILE-REQUIRED')
    return result


def validate_database(state):
    """Read only: reject absent/partial databases instead of provisioning over them."""
    path = state / 'admission.sqlite3'
    ordinary(path)
    if not path.is_file() or not (state / 'core' / 'store_manifest.json').is_file():
        raise ValueError('MV-UPGRADE-INCOMPLETE-STORE')
    with closing(sqlite3.connect(path.as_uri() + '?mode=ro&immutable=1', uri=True)) as db:
        if db.execute('PRAGMA quick_check').fetchone() != ('ok',):
            raise ValueError('MV-UPGRADE-DATABASE-CHECK-FAILED')
        # Exact configuration/schema checks are additionally made by open_store
        # on the COPY before publication. Never rewrite the source identity.
        count = db.execute('SELECT COUNT(*) FROM events').fetchone()[0]
    return count


def disarm_copy(state):
    from integrations.chatgpt.memento_events.local_ui import open_store, PRINCIPAL, PROFILE
    from integrations.chatgpt.memento_events.records import RecordCatalog
    from integrations.chatgpt.memento_events.cadence import SCHEDULE_KIND
    from integrations.chatgpt.memento_events.ollama_local import CONNECTION
    from triadicbrain.assurance import control_authoring as authoring
    store = open_store(state)
    profiles = RecordCatalog(store, PRINCIPAL, PROFILE).list()
    with store.write() as db:
        for profile in profiles:
            for kind in (SCHEDULE_KIND, CONNECTION):
                row = db.execute('SELECT * FROM events WHERE kind=? AND actor=? AND '
                    "json_extract(details,'$.profile_id')=? ORDER BY seq DESC LIMIT 1",
                    (kind, PRINCIPAL['id'], profile['profile_id'])).fetchone()
                if row is None:
                    continue
                value = authoring._facts(authoring._event(row))
                # Timing inputs, approved content and every prior outcome remain
                # in place. A future explicit schedule review can rearm timing.
                changes = ({'status': 'OFF', 'delivery_connected': False}
                           if kind == SCHEDULE_KIND else {'enabled': False})
                store.event(db, None, kind, PRINCIPAL['id'],
                    {**value, **changes, 'upgrade_requires_schedule_review': True})


@contextmanager
def source_snapshot(source):
    """Order actual SQLite writers through publication without changing records.

    Caller must close the old foreground editor first (the desktop entry owns
    its exclusive loopback port). This does not fence arbitrary filesystem
    writers or prevent a person deliberately reopening the retained old app.
    """
    wal = source / 'admission.sqlite3-wal'
    if wal.exists() and wal.stat().st_size:
        raise ValueError('MV-UPGRADE-CLOSE-OLD-EDITOR-FIRST')
    validate_database(source)
    with closing(sqlite3.connect((source / 'admission.sqlite3').as_uri() + '?mode=rw', uri=True, timeout=0)) as db:
        try:
            db.execute('BEGIN IMMEDIATE')
            if wal.exists() and wal.stat().st_size:
                raise ValueError('MV-UPGRADE-CLOSE-OLD-EDITOR-FIRST')
            yield
        finally:
            db.rollback()  # No SQL records were modified.


def ensure_updated_state(*, source=None, target=None):
    """Publish only a validated, disarmed copy; fail closed on partial adoption.

    A fixed pending directory intentionally blocks automatic recovery/retry.
    Existing canonical state is never reset on later launches: later owner
    approvals are governed by the normal app, not a startup permission flag.
    """
    target = Path(target) if target is not None else default_state_path()
    source = Path(source) if source is not None else target.with_name('MementoVivere-local-demo')
    target, source = target.absolute(), source.absolute()
    ordinary(target); ordinary(source)
    if target == source or source in target.parents or target in source.parents:
        raise ValueError('MV-UPGRADE-SEPARATE-PATHS-REQUIRED')
    pending = target.with_name(target.name + '.upgrade-pending')
    ordinary(pending)
    if pending.exists():
        raise ValueError('MV-UPGRADE-PARTIAL-COPY-RETAINED')
    if target.exists():
        receipt = target / RECEIPT
        ordinary(receipt)
        if not receipt.is_file() or json.loads(receipt.read_text(encoding='utf-8')).get('schema') != 1:
            raise ValueError('MV-UPGRADE-EXISTING-STATE-REQUIRES-REVIEW')
        validate_database(target)
        return target
    if not target.parent.is_dir():
        raise ValueError('MV-UPGRADE-PARENT-MISSING')
    with source_snapshot(source) if source.exists() else nullcontext():
        before = inventory(source) if source.exists() else None
        if before is not None:
            shutil.copytree(source, pending,
                ignore=shutil.ignore_patterns('admission.sqlite3-wal', 'admission.sqlite3-shm'))
            if inventory(source) != before or inventory(pending) != before:
                raise ValueError('MV-UPGRADE-SOURCE-CHANGED-COPY-RETAINED')
        else:
            pending.mkdir(mode=0o700)
        # No lifespan or network boundary is constructed during adoption.
        disarm_copy(pending)
        events = validate_database(pending)
        if before is not None and inventory(source) != before:
            raise ValueError('MV-UPGRADE-SOURCE-CHANGED-COPY-RETAINED')
        receipt = {'schema': 1, 'source_files': before, 'events_after_disarm': events,
                   'delivery': 'OFF_AT_ADOPTION', 'original': 'RETAINED_UNCHANGED' if before is not None else 'NO_LEGACY_STORE'}
        with (pending / RECEIPT).open('x', encoding='utf-8') as stream:
            json.dump(receipt, stream, sort_keys=True, indent=2)
            stream.flush(); os.fsync(stream.fileno())
        # rename refuses an existing destination on Windows. No overwrite or replay.
        if target.exists():
            raise ValueError('MV-UPGRADE-TARGET-APPEARED-COPY-RETAINED')
        pending.rename(target)
    return target
