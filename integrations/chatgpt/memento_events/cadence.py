"""Durable, source-independent local cadence. No external sender or credentials.

Hourly is anchored at the explicit save time. Daily uses an IANA wall clock,
skips nonexistent local times and fires once at the first ambiguous wall time.
An explicit wall-hour step and phase filter that same civil-clock grid. Downtime
coalesces to the latest due slot; no burst or implicit retry occurs.
"""
from contextlib import closing
from datetime import datetime, timedelta, timezone
import hashlib
import re
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from triadicbrain.assurance import control_authoring as authoring
from .principles import APPROVED
from triadicbrain.assurance.canonical import canonical_bytes, sha256_bytes

SCHEDULE_KIND = 'MEMENTO_LOCAL_SCHEDULE_CONFIGURED'
DUE_KIND = 'MEMENTO_CADENCE_OCCURRENCE'
UTC = timezone.utc


def utc_now():
    return datetime.now(UTC)


def aware(value):
    if type(value) is not datetime or value.tzinfo is None or value.utcoffset() is None:
        raise ValueError('AWARE_CLOCK_REQUIRED')
    return value.astimezone(UTC).replace(microsecond=0)


def stamp(value):
    return aware(value).isoformat().replace('+00:00', 'Z')


def parse(value):
    return aware(datetime.fromisoformat(value.replace('Z', '+00:00')))


def _wall_hour_rule(hourly_every, hourly_start):
    """An explicit civil-hour phase, without rounding or modulo-normalization."""
    if hourly_every == '' and hourly_start == '':
        return 1, 0  # Preserve an existing every-hour wall-clock schedule.
    if (type(hourly_every) is not str
            or not re.fullmatch(r'(?:[1-9]|1[0-9]|2[0-4])', hourly_every)
            or 24 % int(hourly_every)
            or type(hourly_start) is not str
            or not re.fullmatch(r'(?:[01][0-9]|2[0-3])', hourly_start)
            or int(hourly_start) >= int(hourly_every)):
        raise ValueError('EXPLICIT_WALL_HOUR_STEP_AND_PHASE_REQUIRED')
    return int(hourly_every), int(hourly_start)


def validate_config(cadence, time, timezone_name, *, interval_value='', interval_unit='minutes', once_at='', hourly_minute='', hourly_every='', hourly_start=''):
    if cadence not in ('off', 'hourly', 'hourly_wall', 'daily', 'interval', 'once'):
        raise ValueError('INVALID_CADENCE')
    extra = {'interval_value': '', 'interval_unit': 'minutes', 'interval_seconds': None, 'once_at': '', 'hourly_minute': ''}
    _wall_hour_rule(hourly_every, hourly_start)
    explicit_wall_rule = (hourly_every, hourly_start) != ('', '')
    if explicit_wall_rule:
        if cadence != 'hourly_wall':
            raise ValueError('WALL_HOUR_RULE_REQUIRES_HOURLY_WALL')
        extra.update(hourly_every=hourly_every, hourly_start=hourly_start)
    if cadence in ('daily', 'hourly_wall'):
        if cadence == 'hourly_wall':
            if explicit_wall_rule:
                if type(hourly_minute) is not str or not re.fullmatch(r'[0-5][0-9]', hourly_minute):
                    raise ValueError('EXPLICIT_WALL_MINUTE_REQUIRED')
            elif hourly_minute not in ('00', '15', '30', '45'):
                raise ValueError('QUARTER_HOUR_MINUTE_REQUIRED')
            extra['hourly_minute'] = hourly_minute
        if cadence == 'daily' and (type(time) is not str or not re.fullmatch(r'(?:[01]\d|2[0-3]):[0-5]\d', time)):
            raise ValueError('INVALID_DAILY_TIME')
        if type(timezone_name) is not str or len(timezone_name) > 128:
            raise ValueError('INVALID_TIMEZONE')
        try:
            ZoneInfo(timezone_name)
        except (ValueError, ZoneInfoNotFoundError):
            raise ValueError('INVALID_TIMEZONE') from None
    else:
        # Unused fields cannot prevent disabling a schedule or choosing a mode.
        # They are discarded, never silently applied to the selected mode.
        extra.update(time='', timezone='')
    if cadence == 'interval':
        units = {'seconds': 1, 'minutes': 60, 'hours': 3600, 'days': 86400}
        if (type(interval_value) is not str or not re.fullmatch(r'[1-9][0-9]{0,7}', interval_value) or
                interval_unit not in units):
            raise ValueError('INVALID_USER_INTERVAL')
        seconds = int(interval_value) * units[interval_unit]
        if not 60 <= seconds <= 365 * 86400:
            raise ValueError('INTERVAL_MUST_BE_60_SECONDS_TO_365_DAYS')
        extra.update(interval_value=interval_value, interval_unit=interval_unit, interval_seconds=seconds)
    if cadence == 'once':
        if type(once_at) is not str or len(once_at) > 40:
            raise ValueError('AWARE_ONE_TIME_TIMESTAMP_REQUIRED')
        try:
            instant = parse(once_at)
        except (ValueError, TypeError):
            raise ValueError('AWARE_ONE_TIME_TIMESTAMP_REQUIRED') from None
        extra['once_at'] = stamp(instant)
    return extra


def _wall(day, config):
    hour, minute = map(int, config['time'].split(':'))
    naive = datetime(day.year, day.month, day.day, hour, minute)
    zone = ZoneInfo(config['timezone'])
    candidates = []
    for fold in (0, 1):
        local = naive.replace(tzinfo=zone, fold=fold)
        candidate = local.astimezone(UTC)
        if candidate.astimezone(zone).replace(tzinfo=None) == naive:
            candidates.append(candidate)
    return min(candidates) if candidates else None


def _hourly_slots(config, reference):
    # Generate civil hours, verify round-trips and use only the first fold.
    # No duplicate during fall-back; nonexistent spring-forward hours are skipped.
    zone = ZoneInfo(config['timezone'])
    every, start = _wall_hour_rule(config.get('hourly_every', ''), config.get('hourly_start', ''))
    center = aware(reference).astimezone(zone).replace(tzinfo=None, minute=0, second=0)
    candidates = set()
    for offset in range(-50, 51):
        naive = (center + timedelta(hours=offset)).replace(minute=int(config['hourly_minute']))
        if (naive.hour - start) % every:
            continue
        matches = []
        for fold in (0, 1):
            value = naive.replace(tzinfo=zone, fold=fold).astimezone(UTC)
            if value.astimezone(zone).replace(tzinfo=None) == naive:
                matches.append(value)
        if matches:
            candidates.add(min(matches))
    return sorted(candidates)


def next_due(config, after):
    after = aware(after)
    if config['cadence'] == 'off':
        return None
    anchor = parse(config['effective_at'])
    after = max(after, anchor)
    if config['cadence'] == 'hourly_wall':
        return next(value for value in _hourly_slots(config, after) if value > after)
    if config['cadence'] == 'once':
        value = parse(config['once_at'])
        return value if value > after else None
    if config['cadence'] in ('hourly', 'interval'):
        period = 3600 if config['cadence'] == 'hourly' else config['interval_seconds']
        return anchor + timedelta(seconds=(int((after - anchor).total_seconds() // period) + 1) * period)
    day = after.astimezone(ZoneInfo(config['timezone'])).date()
    for offset in range(4):
        value = _wall(day + timedelta(days=offset), config)
        if value and value > after:
            return value
    raise ValueError('NO_NEARBY_DAILY_SLOT')


def latest_due(config, cursor, now):
    cursor, now = aware(cursor), aware(now)
    if now <= cursor or config['cadence'] == 'off':
        return None
    anchor = parse(config['effective_at'])
    if config['cadence'] == 'hourly_wall':
        values = [value for value in _hourly_slots(config, now) if max(anchor, cursor) < value <= now]
        return max(values) if values else None
    if config['cadence'] == 'once':
        value = parse(config['once_at'])
        return value if cursor < value <= now else None
    if config['cadence'] in ('hourly', 'interval'):
        period = 3600 if config['cadence'] == 'hourly' else config['interval_seconds']
        periods = int((now - anchor).total_seconds() // period)
        value = anchor + timedelta(seconds=periods * period)
        return value if periods >= 1 and value > cursor else None
    day = now.astimezone(ZoneInfo(config['timezone'])).date()
    for offset in range(4):
        value = _wall(day - timedelta(days=offset), config)
        if value and anchor < value <= now and value > cursor:
            return value
    return None


class CadenceScheduler:
    def __init__(self, store, principal, profile_id, content, *, clock=utc_now, dispatcher=None):
        self.store, self.principal, self.profile_id = store, principal, profile_id
        self.content, self.clock, self.dispatcher = content, clock, dispatcher
        self.running = False
        self.last_error = None

    def _schedule(self, db):
        row = db.execute('SELECT * FROM events WHERE kind=? AND actor=? AND '
            "json_extract(details,'$.profile_id')=? ORDER BY seq DESC LIMIT 1",
            (SCHEDULE_KIND, self.principal['id'], self.profile_id)).fetchone()
        return authoring._event(row) if row else None

    def schedule(self):
        with closing(self.store.connect()) as db:
            return self._schedule(db)

    def review(self, *, cadence, time, timezone_name, expected_digest, interval_value='', interval_unit='minutes', once_at='', hourly_minute='', hourly_every='', hourly_start=''):
        """Preview timing together with the exact currently approved content.

        No second schedule store: the confirmed record remains SCHEDULE_KIND.
        A preview is inert and rejected if approval or the schedule changes.
        """
        extra = validate_config(cadence, time, timezone_name, interval_value=interval_value,
            interval_unit=interval_unit, once_at=once_at, hourly_minute=hourly_minute,
            hourly_every=hourly_every, hourly_start=hourly_start)
        with closing(self.store.connect()) as db:
            db.execute('BEGIN')
            prior = self._schedule(db)
            if expected_digest != (prior['digest'] if prior else ''):
                raise ValueError('Schedule settings changed. Reload before saving.')
            head = self.content._head(db, self.principal, self.profile_id)
            approved = bool(head and head['kind'] == APPROVED and
                head['details']['credential_version'] == self.principal['credential_version'])
            value = {'profile_id': self.profile_id, 'owner_id': self.principal['id'],
                'credential_version': self.principal['credential_version'],
                'expected_digest': expected_digest, 'cadence': cadence, 'time': time,
                'timezone': timezone_name, **extra,
                'approval_sha256': head['digest'] if approved else None}
            return {**value, 'review_sha256': sha256_bytes(canonical_bytes(value))}

    def configure(self, *, cadence, time, timezone_name, expected_digest, interval_value='', interval_unit='minutes', once_at='', hourly_minute='', hourly_every='', hourly_start='', confirmed_review=None):
        extra = validate_config(cadence, time, timezone_name, interval_value=interval_value,
            interval_unit=interval_unit, once_at=once_at, hourly_minute=hourly_minute,
            hourly_every=hourly_every, hourly_start=hourly_start)
        now = aware(self.clock())
        if cadence == 'once' and parse(extra['once_at']) <= now:
            raise ValueError('ONE_TIME_TIMESTAMP_MUST_BE_FUTURE')
        with self.store.write() as db:
            prior = self._schedule(db)
            if expected_digest != (prior['digest'] if prior else ''):
                raise ValueError('Schedule settings changed. Reload before saving.')
            head = self.content._head(db, self.principal, self.profile_id)
            approval = head['digest'] if (head and head['kind'] == APPROVED and
                head['details']['credential_version'] == self.principal['credential_version']) else None
            reviewed = {'profile_id': self.profile_id, 'owner_id': self.principal['id'],
                'credential_version': self.principal['credential_version'],
                'expected_digest': expected_digest, 'cadence': cadence, 'time': time,
                'timezone': timezone_name, **extra, 'approval_sha256': approval}
            review_sha = sha256_bytes(canonical_bytes(reviewed))
            if confirmed_review is not None and confirmed_review != review_sha:
                raise ValueError('CONFIGURATION_REVIEW_CHANGED')
            self.store.event(db, None, SCHEDULE_KIND, self.principal['id'], {
                'profile_id': self.profile_id, 'cadence': cadence, 'time': time,
                'timezone': timezone_name, 'effective_at': stamp(now),
                'status': 'OFF' if cadence == 'off' else 'SCHEDULED_LOCAL',
                'delivery_connected': False, 'approval_sha256': approval,
                'configuration_review_sha256': review_sha, **extra})

    def _latest(self, db, schedule_digest=None):
        sql = 'SELECT * FROM events WHERE kind=? AND actor=? AND ' + "json_extract(details,'$.profile_id')=?"
        args = [DUE_KIND, self.principal['id'], self.profile_id]
        if schedule_digest:
            sql += " AND json_extract(details,'$.schedule_sha256')=?"
            args.append(schedule_digest)
        row = db.execute(sql + ' ORDER BY seq DESC LIMIT 1', args).fetchone()
        return authoring._event(row) if row else None

    def tick(self):
        """Atomic due decision; dispatch only through an explicitly installed host.

        The native SQLite writer transaction serializes ticks across processes.
        A rolled-back tick leaves no partial occurrence. Old occurrences are
        never replayed merely because configuration or approval later changes.
        """
        now = aware(self.clock())
        if self.dispatcher:
            self.dispatcher.recover_pending(limit=1)
        with self.store.write() as db:
            schedule = self._schedule(db)
            if not schedule:
                return None
            config = authoring._facts(schedule)
            if config.get('status') != 'SCHEDULED_LOCAL':
                return None  # Legacy saved-only schedules need explicit re-save.
            last = self._latest(db, schedule['digest'])
            cursor = parse(last['details']['due_at'] if last else config['effective_at'])
            due = latest_due(config, cursor, now)
            if due is None:
                return None
            head = self.content._head(db, self.principal, self.profile_id)
            approved = bool(head and head['kind'] == APPROVED and
                head['details']['credential_version'] == self.principal['credential_version'] and
                config.get('approval_sha256') == head['digest'])
            identity = hashlib.sha256((schedule['digest'] + ':' + stamp(due)).encode()).hexdigest()
            result = {'profile_id': self.profile_id, 'occurrence_id': 'due_' + identity,
                'schedule_sha256': schedule['digest'], 'due_at': stamp(due),
                'checked_at': stamp(now), 'previous_cursor': stamp(cursor),
                'coalesced': next_due(config, cursor) != due,
                'approval_sha256': head['digest'] if approved else None,
                'status': ('PENDING_DISPATCH' if self.dispatcher else 'BLOCKED_NOT_CONFIGURED') if approved else 'BLOCKED_NO_CURRENT_APPROVAL',
                'transport': 'NOT_CONFIGURED', 'http_status': None,
                'source_retrieval': 'NOT_ATTEMPTED', 'conversation_observation': 'NOT_ESTABLISHED',
                'automatic_retry': False}
            self.store.event(db, None, DUE_KIND, self.principal['id'], result)
        if self.dispatcher and approved:
            return {**result, 'delivery': self.dispatcher.process(result['occurrence_id'])}
        return result

    def status(self):
        now = aware(self.clock())
        with closing(self.store.connect()) as db:
            db.execute('BEGIN')
            schedule = self._schedule(db)
            latest = self._latest(db)
            config = authoring._facts(schedule) if schedule else None
            enabled = bool(config and config.get('status') == 'SCHEDULED_LOCAL')
            # If overdue, expose the pending slot rather than implying it ran.
            last_for_schedule = self._latest(db, schedule['digest']) if enabled else None
            cursor = parse(last_for_schedule['details']['due_at'] if last_for_schedule else config['effective_at']) if enabled else None
            due = next_due(config, cursor) if enabled else None
            return {'timer_running': self.running, 'enabled': enabled,
                'next_due': stamp(due) if due else None, 'overdue': bool(due and due <= now),
                'external_delivery': 'HOST_CONFIGURED' if self.dispatcher else 'NOT_CONFIGURED', 'last_error': self.last_error,
                'latest': authoring._facts(latest) if latest else None,
                'legacy_needs_save': bool(config and 'configuration_review_sha256' not in config)}

    def history(self, limit=20):
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError('INVALID_HISTORY_BOUND')
        with closing(self.store.connect()) as db:
            rows = db.execute('SELECT * FROM events WHERE kind=? AND actor=? AND '
                "json_extract(details,'$.profile_id')=? ORDER BY seq DESC LIMIT ?",
                (DUE_KIND, self.principal['id'], self.profile_id, limit)).fetchall()
            return [authoring._facts(authoring._event(row)) for row in rows]
