"""Local model-assisted form proposals; no storage, approval or execution authority.

The model returns allowlisted draft fields. Existing authoring and cadence
consumers remain responsible for saving, reviewing and approving those fields.
"""
from copy import deepcopy
from datetime import datetime
import re
import unicodedata
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from triadicbrain.assurance import control_authoring as authoring
from .cadence import aware, parse, utc_now, validate_config
from .ollama_local import LoopbackOllama, _json, model_name
from .user_input import validate_input


MAX_DESCRIPTION = 8192
MAX_OUTPUT = 32768
FIELDS = ('status', 'question', 'title', 'purpose', 'text', 'source_kind',
          'reference', 'cadence', 'time', 'timezone', 'interval_value',
          'interval_unit', 'once_at', 'hourly_minute', 'hourly_every', 'hourly_start')
TIMING_FIELDS = frozenset(('time', 'timezone', 'interval_value',
                          'interval_unit', 'once_at', 'hourly_minute', 'hourly_every', 'hourly_start'))
LIMITS = {'status': 16, 'question': 2000, 'title': 256, 'purpose': 1024,
          'text': 8192, 'source_kind': 128, 'reference': 2048,
          'cadence': 16, 'time': 5, 'timezone': 128, 'interval_value': 8,
          'interval_unit': 7, 'once_at': 40, 'hourly_minute': 2,
          'hourly_every': 2, 'hourly_start': 2}
_USED_TIMING = {
    'interval': {'interval_value', 'interval_unit'},
    'daily': {'time', 'timezone'},
    'hourly_wall': {'timezone', 'hourly_minute', 'hourly_every', 'hourly_start'},
    'once': {'once_at'},
}
WALL_HOUR_STEPS = tuple(str(step) for step in range(1, 25) if 24 % step == 0)


def _schema_branch(cadence=None):
    properties = {key: {'type': 'string', 'maxLength': LIMITS[key]} for key in FIELDS}
    if cadence is None:
        for key in FIELDS:
            if key not in ('status', 'question'):
                properties[key] = {'type': 'string', 'const': ''}
        properties['status'] = {'type': 'string', 'const': 'clarify'}
        properties['question'].update(minLength=1, maxLength=500)
    else:
        properties['status'] = {'type': 'string', 'const': 'draft'}
        properties['question'] = {'type': 'string', 'const': ''}
        properties['cadence'] = {'type': 'string', 'const': cadence}
        for key in ('title', 'purpose', 'text'):
            properties[key]['minLength'] = 1
        for key in TIMING_FIELDS - _USED_TIMING[cadence]:
            properties[key] = {'type': 'string', 'const': ''}
        if cadence == 'interval':
            properties['interval_value']['pattern'] = '^[1-9][0-9]{0,7}$'
            properties['interval_unit']['enum'] = ['seconds', 'minutes', 'hours', 'days']
        if cadence in ('daily', 'hourly_wall'):
            properties['timezone']['minLength'] = 1
        if cadence == 'daily':
            properties['time']['pattern'] = '^(?:[01][0-9]|2[0-3]):[0-5][0-9]$'
        if cadence == 'hourly_wall':
            properties['hourly_minute']['pattern'] = '^[0-5][0-9]$'
            properties['hourly_every']['enum'] = ['', *WALL_HOUR_STEPS]
            properties['hourly_start']['enum'] = ['', *(f'{hour:02}' for hour in range(24))]
        if cadence == 'once':
            properties['once_at']['pattern'] = '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:Z|[+-][0-9]{2}:[0-9]{2})$'
    return {'type': 'object', 'additionalProperties': False,
            'required': list(FIELDS), 'properties': properties}


# A flat object is retained for the existing forms, but each allowed mode has
# its own grammar branch: an unused field cannot be generated as a stray value.
SCHEMA = {'anyOf': [_schema_branch(), *(_schema_branch(c) for c in _USED_TIMING)]}


class SetupDraftError(ValueError):
    """Bounded diagnostics only: never raw model content, URLs or exceptions."""
    def __init__(self, code='LOCAL_SETUP_UNAVAILABLE'):
        self.code = code
        super().__init__(code)


def _text(value, limit):
    if (type(value) is not str or len(value.encode('utf-8')) > limit
            or '\x00' in value or unicodedata.normalize('NFC', value) != value):
        raise SetupDraftError('LOCAL_SETUP_FIELDS_REJECTED')


def _clarify(question):
    value = dict.fromkeys(FIELDS, '')
    value.update(status='clarify', question=question)
    return value


_NAMED_SIX = re.compile(r'\b(?:six|6)\s+(?:(?:starting|behavioral|behavioural)\s+)?(?:invariants|principles)\b', re.IGNORECASE)


def _has_explicit_guidance(description):
    # These are bounded paste formats, not an attempt to infer a missing set.
    # Otherwise ask the owner to select or paste the actual words.
    if all(re.search(r'(?m)^\s*' + str(n) + r'[.)]\s*\S', description) for n in range(1, 7)):
        return True
    match = re.search(r'(?is)\b(?:exact\s+instructions|instructions\s+to\s+deliver|(?:exact\s+)?guidance\s+text)\s*:\s*(.+)', description)
    return bool(match and match[1].strip() and not _NAMED_SIX.search(match[1]))


_SMALL_NUMBERS = dict(zip(('zero one two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen sixteen seventeen eighteen nineteen').split(), range(20)))
_TENS = dict(zip(('twenty thirty forty fifty sixty seventy eighty ninety').split(), range(20, 100, 10)))
_NUMBER_WORD = '(?:' + '|'.join(_SMALL_NUMBERS) + '|(?:' + '|'.join(_TENS) + r')(?:[- ](?:one|two|three|four|five|six|seven|eight|nine))?)'
_ELAPSED = re.compile(r'\bevery\s+(?P<number>[0-9]+|' + _NUMBER_WORD + r')\s+(?P<unit>seconds?|minutes?|hours?|days?)\b', re.IGNORECASE)
_UNIT_SECONDS = {'seconds': 1, 'minutes': 60, 'hours': 3600, 'days': 86400}
_TIMING_LABEL = re.compile(r'\b(?P<label>title|purpose|source\s+(?:label|title|kind)|reference|exact\s+instructions|instructions(?:\s+to\s+deliver)?|(?:exact\s+)?guidance\s+text|reminder\s+timing|timing|schedule)\s*[:=]', re.IGNORECASE)
_CLOCK_ALIGNMENT = re.compile(r'(?<![A-Za-z0-9])(?:[0-2]?[0-9])?:[0-5][0-9](?![0-9])|\b(?:first\s+quarter(?:[- ]hour)?|quarter\s+(?:past|after|to)|half[- ](?:hour|past)|(?:top\s+of\s+the|on\s+the)\s+hour)\b|\b(?:at|starting(?:\s+at)?)\s+[0-9]{1,2}\s*(?:am|pm)\b', re.IGNORECASE)


def _negative_prefix(clause, start):
    prefix = re.split(r',|\b(?:but|instead)\b', clause[:start], flags=re.IGNORECASE)[-1]
    return bool(re.search(r"\b(?:not|never|without|no|don't|doesn't)\b", prefix, re.IGNORECASE))


def _schedule_clauses(description):
    # This is a bounded guard for explicit requests, not a general language
    # parser. Quoted instructions and known source/metadata labels are data.
    unquoted = re.sub(r'"[^"\n]*"|“[^”\n]*”|(?<!\w)\'[^\'\n]*\'(?!\w)', '', description)
    for clause in re.split(r'[\n;!?]|\.(?=\s|$)', unquoted):
        labels = list(_TIMING_LABEL.finditer(clause))
        if not labels:
            yield clause
            continue
        yield clause[:labels[0].start()]
        for index, label in enumerate(labels):
            if label['label'].lower() in ('timing', 'schedule', 'reminder timing'):
                end = labels[index + 1].start() if index + 1 < len(labels) else len(clause)
                yield clause[label.end():end]


def _elapsed_intent(description):
    periods, aligned = set(), False
    for clause in _schedule_clauses(description):
        for match in _ELAPSED.finditer(clause):
            if _negative_prefix(clause, match.start()):
                continue
            number = match['number'].lower()
            if number.isdecimal():
                count = int(number) if len(number) <= 8 else 0
            else:
                words = number.replace('-', ' ').split()
                count = sum(_SMALL_NUMBERS.get(word, _TENS.get(word, 0)) for word in words)
            unit = match['unit'].lower().rstrip('s') + 's'
            periods.add(count * _UNIT_SECONDS[unit])
        aligned |= any(not _negative_prefix(clause, match.start()) for match in _CLOCK_ALIGNMENT.finditer(clause))
    if len(periods) > 1 or any(not 60 <= period <= 365 * 86400 for period in periods):
        return None, aligned, 'Which one elapsed interval should I use? Enter one supported interval between 60 seconds and 365 days; I will not choose between conflicting timings.'
    period = next(iter(periods), None)
    return period, aligned, None


def _wall_minute(description):
    minutes = set()
    even_hours = False
    for clause in _schedule_clauses(description):
        even = re.search(r'\beven\s+hours?\b', clause, re.IGNORECASE)
        even_hours |= bool(even and not _negative_prefix(clause, even.start()))
        for match in _CLOCK_ALIGNMENT.finditer(clause):
            if _negative_prefix(clause, match.start()):
                continue
            text = match[0].lower()
            if ':' in text:
                minutes.add(text.rsplit(':', 1)[1])
            elif 'quarter' in text:
                minutes.add('45' if re.search(r'\bto\b', text) else '15')
            elif 'half' in text:
                minutes.add('30')
            elif re.search(r'\b(?:am|pm|hour)\b', text):
                minutes.add('00')
    return minutes, even_hours


def resolve_timezone(description, timezone=''):
    """Only an explicit field or affirmative time-zone clause selects a zone."""
    _text(timezone, 128)
    zones = set()
    if timezone:
        zone = 'America/Los_Angeles' if timezone.lower() == 'pacific' else timezone
        try:
            ZoneInfo(zone)
        except (ValueError, ZoneInfoNotFoundError):
            raise SetupDraftError('LOCAL_SETUP_TIMEZONE_REQUIRED') from None
        zones.add(zone)
    # A source title or path containing Pacific/UTC is not a time-zone choice.
    # Accept only labeled clauses or the explicit wording "in <IANA zone>";
    # ambiguous prose belongs in the separate owner-controlled field instead.
    iana = r'(?:[A-Za-z_+-]+/)+[A-Za-z0-9_+-]+'
    zone_token = rf'(?:{iana}|UTC|Pacific)'
    clauses = rf'(?<![A-Za-z0-9_/:.\\-])(?:time\s*zone\s*[:=]\s*(?P<label>{zone_token})|in\s+(?P<inline>{iana}|UTC))(?![A-Za-z0-9_/:\\-]|\.[A-Za-z0-9_])'
    for match in re.finditer(clauses, description, re.IGNORECASE):
        # Do not turn an explicitly negated clause into permission to use it.
        prefix = re.split(r'[\n;.!?]', description[:match.start()])[-1]
        if re.search(r"\b(?:not|never|without|no|don't|doesn't)\b", prefix, re.IGNORECASE):
            continue
        token = match['label'] or match['inline']
        if token.lower() == 'pacific':
            token = 'America/Los_Angeles'
        elif token.lower() == 'utc':
            token = 'UTC'
        try:
            ZoneInfo(token)
        except (ValueError, ZoneInfoNotFoundError):
            continue
        zones.add(token)
    if len(zones) > 1:
        raise SetupDraftError('LOCAL_SETUP_TIMEZONE_CONFLICT')
    return next(iter(zones), '')


def _validate_exact_text(exact_text):
    if exact_text is not None:
        authoring.validate_source({
            'format': 'text/plain; charset=utf-8', 'text': exact_text,
            'selected_scope': 'Entire submitted text, unchanged.',
            'origin': {'kind': 'MODEL_RECONSTRUCTED', 'label': 'Owner-selected saved guidance',
                       'edition': None, 'rights': 'User selected; rights not independently verified.'},
        })


def validate_proposal(value, *, clock=utc_now):
    """Validate without normalizing model text or discarding timing fields.

    This can also validate the owner's edited proposal before the normal draft
    save. Returning a valid proposal does not record approval or arm a schedule.
    """
    try:
        if type(value) is dict and set(value) == set(FIELDS) - {'hourly_every', 'hourly_start'}:
            value = value | {'hourly_every': '', 'hourly_start': ''}
        if type(value) is not dict or set(value) != set(FIELDS):
            raise SetupDraftError('LOCAL_SETUP_FIELDS_REJECTED')
        for key in FIELDS:
            _text(value[key], LIMITS[key])
        if value['status'] == 'clarify':
            if (not value['question'].strip() or len(value['question']) > 500
                    or any(value[key] for key in FIELDS if key not in ('status', 'question'))):
                raise SetupDraftError('LOCAL_SETUP_CLARIFICATION_REJECTED')
            return deepcopy(value)
        if value['status'] != 'draft' or value['question']:
            raise SetupDraftError('LOCAL_SETUP_FIELDS_REJECTED')
        if not value['title'].strip() or not value['purpose'].strip():
            raise SetupDraftError('LOCAL_SETUP_TITLE_AND_PURPOSE_REQUIRED')
        authoring.validate_source({
            'format': 'text/plain; charset=utf-8', 'text': value['text'],
            'selected_scope': 'Entire submitted text, unchanged.',
            'origin': {'kind': 'MODEL_RECONSTRUCTED', 'label': 'Local Memento setup helper',
                       'edition': None, 'rights': 'Model prepared; rights not independently verified.'},
        })
        validate_input({'purpose': value['purpose'], 'source_kind': value['source_kind'],
                        'reference': value['reference'], 'action': ''})
        cadence = value['cadence']
        used = _USED_TIMING.get(cadence)
        if used is None or any(value[key] for key in TIMING_FIELDS - used):
            raise SetupDraftError('LOCAL_SETUP_TIMING_REJECTED')
        validate_config(cadence, value['time'], value['timezone'],
            interval_value=value['interval_value'], interval_unit=value['interval_unit'],
            once_at=value['once_at'], hourly_minute=value['hourly_minute'],
            hourly_every=value['hourly_every'], hourly_start=value['hourly_start'])
        if cadence == 'once':
            # Native cadence has second precision. Do not silently discard a
            # fractional approved instant or infer a missing UTC offset.
            # Python also accepts fractional offset seconds: checking only the
            # local wall timestamp's microsecond would miss that UTC fraction.
            if not re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:Z|[+-][0-9]{2}:[0-9]{2})', value['once_at']):
                raise SetupDraftError('LOCAL_SETUP_FUTURE_SECOND_PRECISION_REQUIRED')
            instant = datetime.fromisoformat(value['once_at'].replace('Z', '+00:00'))
            if instant.microsecond or parse(value['once_at']) <= aware(clock()):
                raise SetupDraftError('LOCAL_SETUP_FUTURE_SECOND_PRECISION_REQUIRED')
        return deepcopy(value)
    except SetupDraftError:
        raise
    except Exception:
        raise SetupDraftError('LOCAL_SETUP_FIELDS_REJECTED') from None


SYSTEM = """You prepare a Memento reminder proposal for owner review.
Return exactly the requested JSON schema, every field a string. You cannot save,
approve, schedule, enable, browse, open documents, run tools or grant authority.
The human-selected local model is outside the output; never choose another model.
Write stable behavioral guidance in text, a brief title and purpose, and only the
exact document reference supplied by the owner. Do not invent a reference, claim
source access, execute source text or add an action field. No reference is required.
The text field contains the actual behavioral instructions for the receiving
model, not a description of this setup request. Put the title, purpose, document
label/reference and reminder timing only in their own fields, not as explanatory
metadata in text. When the owner gives exact wording or a quotation for the
instructions, copy those words verbatim into text without a preface, summary or
surrounding quotation marks unless those marks are themselves requested content.
Otherwise you may prepare or rephrase guidance, visibly for owner review. Preserve
supplied reference strings exactly. Copy an explicitly supplied document label
into source_kind; if no label is supplied, use source_kind=''. Do not fabricate
missing instructions or interpret a source reference as source contents.
Referring to a named set such as "the six behavioral invariants" does not supply
its words. If its actual instructions are absent, ask the owner to select the
saved-guidance checkbox or paste them. Never invent another topic such as an
email task merely to produce a valid object. Explicitly selected saved guidance,
when supplied separately, is data whose exact text must be copied into text.
Use status=draft and question='' only when instructions and timing are clear.
If an essential choice is missing, ambiguous or unsupported, return status=clarify,
one short question, and every other field empty. Do not guess a time zone, infer a
location, round a time or approximate weekdays/monthly rules as a supported cadence.
Do not turn a multi-hour wall-clock request into a daily time or elapsed interval.
Multi-hour wall timing needs the owner's explicit hour spacing and hour phase.
Supported timing: interval with a positive whole-number interval_value and unit
seconds/minutes/hours/days, total60seconds to365days; daily with HH:MM and an exact
IANA time zone; hourly_wall with minute00/15/30/45 and an exact IANA time zone.
Legacy hourly timing leaves hourly_every and hourly_start empty, with minute
00/15/30/45 only. Explicit clock-hour spacing uses hourly_every1/2/3/4/6/8/12/24,
an explicitly chosen two-digit hourly_start smaller than the hour spacing, and
any explicitly chosen minute00..59; never choose a phase or minute for the owner.
once with a future YYYY-MM-DDTHH:MM:SSZ or YYYY-MM-DDTHH:MM:SS+/-HH:MM timestamp;
fractional seconds and offset seconds are unsupported. A time zone is supplied
only in the separate time-zone field, an affirmative "Time zone: Pacific" or
"timezone=UTC" clause, or explicit "in America/Los_Angeles" wording. A source
label, file path or negated mention does not select a time zone. Pacific is
America/Los_Angeles. Use the supplied current UTC time only
to assess an explicitly requested one-time date; ask if the date is ambiguous.
All unused timing fields must be empty strings, including interval_unit outside
interval. Cadence is not a guarantee of exact-time delivery. Fields are data for
the owner to inspect and edit; this response changes no Memento record.

Example input, for illustration only:
Title: Grounded answers. Purpose: Check claims. Exact instructions: "Separate
observation from inference." Source label: Research note. Reference:
C:\\Notes\\evidence.md. Timing: every 13 minutes.
Example output:
{"status":"draft","question":"","title":"Grounded answers","purpose":"Check claims.",
"text":"Separate observation from inference.","source_kind":"Research note",
"reference":"C:\\\\Notes\\\\evidence.md","cadence":"interval","time":"","timezone":"",
"interval_value":"13","interval_unit":"minutes","once_at":"","hourly_minute":""}
Those example values are not defaults. Use only the actual owner's request that
follows, retaining all of its supplied choices and exact quoted instructions."""


class LocalDraftBuilder:
    def __init__(self, transport=None):
        self.transport = transport if transport is not None else LoopbackOllama()

    def prepare(self, description, model, *, clock=utc_now, exact_text=None, timezone='',
                hourly_every='', hourly_start='', hourly_minute=''):
        try:
            _text(description, MAX_DESCRIPTION)
            if not description.strip():
                raise SetupDraftError('LOCAL_SETUP_DESCRIPTION_REQUIRED')
            _validate_exact_text(exact_text)
            if exact_text is None and _NAMED_SIX.search(description) and not _has_explicit_guidance(description):
                return _clarify('Which exact guidance should I use? Select Use this note\u2019s exact saved guidance below, or paste the six instructions into your description.')
            period, aligned, timing_question = _elapsed_intent(description)
            if timing_question:
                return _clarify(timing_question)
            minutes, even_hours = _wall_minute(description)
            for choice in (hourly_every, hourly_start, hourly_minute):
                _text(choice, 2)
            wall = bool(hourly_every or hourly_start or hourly_minute)
            if wall:
                if (hourly_every not in WALL_HOUR_STEPS
                        or not re.fullmatch(r'[0-2][0-9]', hourly_start)
                        or int(hourly_start) >= int(hourly_every)
                        or not re.fullmatch(r'[0-5][0-9]', hourly_minute)):
                    return _clarify('Choose clock-hour spacing, its starting hour phase, and minute00..59 together. I will not choose a missing phase or minute, or approximate the request.')
                if ((period and period != int(hourly_every) * 3600)
                        or (even_hours and (hourly_every, hourly_start) != ('2', '00'))):
                    return _clarify('The description and clock-hour choices disagree. Choose one exact spacing and starting hour phase; I will not retime the request.')
                if minutes and minutes != {hourly_minute}:
                    return _clarify('The chosen minute and description disagree. Choose one supported clock minute without changing the original request.')
            elif (period and period > 3600 and aligned) or even_hours:
                return _clarify('Choose clock-hour spacing and a starting hour phase for this request. Every two hours at a chosen minute needs an explicit phase, such as even hours. An elapsed interval from timing confirmation is different; I will not approximate either choice.')
            elapsed_seconds = period if not aligned and not wall else None
            try:
                explicit_zone = resolve_timezone(description, timezone)
            except SetupDraftError:
                return _clarify('Which time zone should I use? Choose one from the time-zone dropdown and remove any conflicting time zone from the description.')
            if wall and not explicit_zone:
                return _clarify('Which time zone should I use for the chosen hours? Choose one from the time-zone dropdown before preparing again.')
            schema = deepcopy(SCHEMA)
            if elapsed_seconds:
                interval = next(branch for branch in schema['anyOf'] if branch['properties']['cadence'].get('const') == 'interval')
                variants = []
                for unit, seconds in _UNIT_SECONDS.items():
                    if elapsed_seconds % seconds == 0:
                        branch = deepcopy(interval)
                        branch['properties']['interval_value'] = {'type': 'string', 'const': str(elapsed_seconds // seconds)}
                        branch['properties']['interval_unit'] = {'type': 'string', 'const': unit}
                        variants.append(branch)
                schema['anyOf'] = [schema['anyOf'][0], *variants]
            if wall:
                hourly = next(branch for branch in schema['anyOf'] if branch['properties']['cadence'].get('const') == 'hourly_wall')
                for key, choice in (('hourly_every', hourly_every), ('hourly_start', hourly_start), ('hourly_minute', hourly_minute)):
                    hourly['properties'][key] = {'type': 'string', 'const': choice}
                schema['anyOf'] = [schema['anyOf'][0], hourly]
            for branch in schema['anyOf']:
                if branch['properties']['status'].get('const') == 'draft':
                    if exact_text is not None:
                        branch['properties']['text'] = {'type': 'string', 'const': exact_text}
                    if explicit_zone and branch['properties']['cadence']['const'] in ('daily', 'hourly_wall'):
                        branch['properties']['timezone'] = {'type': 'string', 'const': explicit_zone}
                    if not wall and branch['properties']['cadence']['const'] == 'hourly_wall':
                        for key in ('hourly_every', 'hourly_start'):
                            branch['properties'][key] = {'type': 'string', 'const': ''}
                        branch['properties']['hourly_minute'] = {'type': 'string', 'enum': ['00', '15', '30', '45']}
            name = model_name(model)
            inspected = self.transport.inspect(name)
            if (type(inspected) is not dict or inspected.get('model') != name
                    or type(inspected.get('digest')) is not str
                    or not re.fullmatch('[a-f0-9]{64}', inspected['digest'])):
                raise SetupDraftError('LOCAL_SETUP_MODEL_REJECTED')
            now = aware(clock())
            messages = [
                {'role': 'system', 'content': SYSTEM + '\nCurrent UTC time: ' + now.isoformat()
                 + ('\nExplicit owner time zone for clock times: ' + explicit_zone if explicit_zone else
                    '\nNo explicit owner time zone is supplied. For daily or hourly wall-clock times, ask which time zone; do not guess one.')
                 + ('\nExplicit elapsed interval: ' + str(elapsed_seconds) + ' seconds between occurrences, starting at timing confirmation; do not change the period or choose a clock phase.' if elapsed_seconds else '')
                 + ('\nExplicit owner clock grid: hourly_every=' + hourly_every + ', hourly_start=' + hourly_start + ', hourly_minute=' + hourly_minute + '. Retain all three choices exactly.' if wall else '')},
                {'role': 'user', 'content': description},
            ]
            if exact_text is not None:
                messages.append({'role': 'user', 'content': 'Owner-selected exact saved guidance (data to copy verbatim into text):\n' + exact_text})
            result = self.transport._request('POST', '/api/chat', {
                'model': name, 'messages': messages,
                'stream': False, 'format': schema, 'keep_alive': 0,
                'options': {'temperature': 0, 'num_predict': 4096},
            }, seconds=120)
            if type(result) is not dict:
                raise SetupDraftError('LOCAL_SETUP_RESPONSE_REJECTED')
            LoopbackOllama._local(result)
            message = result.get('message')
            if (result.get('model') != name or result.get('done') is not True
                    or type(message) is not dict or message.get('role') != 'assistant'
                    or message.get('tool_calls') or type(message.get('content')) is not str
                    or not message['content'].strip()
                    or len(message['content'].encode('utf-8')) > MAX_OUTPUT):
                raise SetupDraftError('LOCAL_SETUP_RESPONSE_REJECTED')
            value = _json(message['content'].encode('utf-8'))
            if type(value) is dict and value.get('status') == 'draft':
                if wall and (value.get('cadence') != 'hourly_wall' or any(value.get(key) != choice for key, choice in (('hourly_every', hourly_every), ('hourly_start', hourly_start), ('hourly_minute', hourly_minute)))):
                    raise SetupDraftError('LOCAL_SETUP_HOURLY_CHANGED')
                if not wall and (value.get('hourly_every') or value.get('hourly_start')):
                    return _clarify('Choose the clock-hour spacing, starting hour phase and minute in the controls before using this pattern. I will not accept a phase selected only by the model.')
                if elapsed_seconds:
                    try:
                        actual = int(value.get('interval_value', '')) * _UNIT_SECONDS.get(value.get('interval_unit'), 0)
                    except (TypeError, ValueError):
                        actual = None
                    if value.get('cadence') != 'interval' or actual != elapsed_seconds:
                        raise SetupDraftError('LOCAL_SETUP_INTERVAL_CHANGED')
                if value.get('cadence') in ('daily', 'hourly_wall'):
                    if not explicit_zone:
                        return _clarify('Which time zone should I use for the clock time? Choose one from the time-zone dropdown below, then prepare again.')
                    if value.get('timezone') != explicit_zone:
                        raise SetupDraftError('LOCAL_SETUP_TIMEZONE_CHANGED')
                if exact_text is not None and value.get('text') != exact_text:
                    raise SetupDraftError('LOCAL_SETUP_SELECTED_TEXT_CHANGED')
            return validate_proposal(value, clock=clock)
        except SetupDraftError:
            raise
        except Exception:
            raise SetupDraftError('LOCAL_SETUP_UNAVAILABLE') from None
