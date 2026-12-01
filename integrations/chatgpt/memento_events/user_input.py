"""Optional user data, retained alongside native source and approved once with it.

No connector, parser, command execution, source retrieval or authority lives here.
"""
from copy import deepcopy
import unicodedata

from triadicbrain.assurance import control_authoring as authoring

KIND = 'MEMENTO_USER_INPUT_RETAINED'
BASE_LIMITS = {'source_kind': 128, 'reference': 2048, 'action': 2048}
FEEDBACK_LIMITS = {'feedback_enabled': 3, 'feedback_request': 4096, 'feedback_window_seconds': 7}
LIMITS = {**BASE_LIMITS, **FEEDBACK_LIMITS, 'purpose': 1024, 'model_file': 2048}
CONTEXT_FIELDS = frozenset(('core_instructions', 'sources'))
MAX_CORE_ITEMS = 32
MAX_CORE_BYTES = 8192
MAX_SOURCES = 16
MAX_SOURCE_BYTES = 16384


def _text(text, limit):
    if (type(text) is not str or len(text.encode('utf-8')) > limit or
            unicodedata.normalize('NFC', text) != text or '\x00' in text):
        raise ValueError('INVALID_USER_INPUT_TEXT')


def validate_input(value):
    if type(value) is not dict:
        raise ValueError('INVALID_USER_INPUT_FIELDS')
    context = set(value) & CONTEXT_FIELDS
    if context and context != CONTEXT_FIELDS:
        raise ValueError('PAIRED_CONTEXT_FIELDS_REQUIRED')
    if (set(value) - {'purpose', 'model_file'} - CONTEXT_FIELDS) not in (set(BASE_LIMITS), set(BASE_LIMITS) | set(FEEDBACK_LIMITS)):
        raise ValueError('INVALID_USER_INPUT_FIELDS')
    for key in set(value) - CONTEXT_FIELDS:
        _text(value[key], LIMITS[key])
    if context:
        instructions, sources = value['core_instructions'], value['sources']
        if type(instructions) is not list or not 1 <= len(instructions) <= MAX_CORE_ITEMS:
            raise ValueError('BOUNDED_CORE_INSTRUCTIONS_REQUIRED')
        for text in instructions:
            _text(text, MAX_CORE_BYTES)
            if not text.strip():
                raise ValueError('NONEMPTY_CORE_INSTRUCTION_REQUIRED')
        if len('\n\n'.join(instructions).encode('utf-8')) > MAX_CORE_BYTES:
            raise ValueError('CORE_INSTRUCTIONS_BYTE_BOUND')
        if type(sources) is not list or len(sources) > MAX_SOURCES:
            raise ValueError('BOUNDED_SOURCE_LIST_REQUIRED')
        total = 0
        for source in sources:
            if type(source) is not dict or set(source) != {'source_kind', 'reference'}:
                raise ValueError('EXACT_SOURCE_FIELDS_REQUIRED')
            for key in ('source_kind', 'reference'):
                _text(source[key], BASE_LIMITS[key])
                total += len(source[key].encode('utf-8'))
            if not source['reference'].strip():
                raise ValueError('NONEMPTY_SOURCE_REFERENCE_REQUIRED')
        if total > MAX_SOURCE_BYTES:
            raise ValueError('SOURCE_LIST_BYTE_BOUND')
        if value['source_kind'] or value['reference']:
            raise ValueError('LEGACY_AND_STRUCTURED_SOURCES_CANNOT_MIX')
    if 'feedback_enabled' in value:
        if value['feedback_enabled'] not in ('on', 'off'):
            raise ValueError('EXPLICIT_FEEDBACK_SETTING_REQUIRED')
        window = value['feedback_window_seconds']
        if not window.isascii() or not window.isdecimal() or not 1 <= int(window) <= 2592000:
            raise ValueError('FEEDBACK_WINDOW_1_TO_2592000_SECONDS')
        if value['feedback_enabled'] == 'on' and not value['feedback_request'].strip():
            raise ValueError('FEEDBACK_REQUEST_REQUIRED')
    return deepcopy(value)


def ensure_context_text(text, value):
    """Bind the exact structured items to native text; legacy text is unchanged."""
    inputs = validate_input(value)
    if 'core_instructions' in inputs and text != '\n\n'.join(inputs['core_instructions']):
        raise ValueError('CORE_INSTRUCTIONS_SOURCE_TEXT_CHANGED')
    return text


def core_items(text, value):
    """Expose exact entered items; never infer item boundaries in old notes."""
    ensure_context_text(text, value)
    return deepcopy(value['core_instructions']) if 'core_instructions' in value else [text]


def source_items(value):
    """References only, in approved order; this does not read their contents."""
    inputs = validate_input(value)
    if 'sources' in inputs:
        return inputs['sources']
    return [{'source_kind': inputs['source_kind'], 'reference': inputs['reference']}] if inputs['reference'] else []


def empty_input():
    return {key: '' for key in BASE_LIMITS}


def retain_input(store, principal, source_ref, value):
    value = validate_input(value)
    with store.write() as db:
        # Verify the exact native owner/source before retaining associated data.
        source = authoring._source_event(db, source_ref, principal['id'])
        ensure_context_text(authoring._facts(source)['source']['text'], value)
        existing = db.execute('SELECT 1 FROM events WHERE kind=? AND '
            "json_extract(details,'$.source_event_sha256')=?", (KIND, source_ref['source_event_sha256'])).fetchone()
        if existing:
            raise ValueError('USER_INPUT_ALREADY_BOUND')
        store.event(db, None, KIND, principal['id'], {
            'source_event_sha256': source_ref['source_event_sha256'], 'user_input': value})


def read_input(db, principal, source_ref):
    rows = db.execute('SELECT * FROM events WHERE kind=? AND '
        "json_extract(details,'$.source_event_sha256')=? ORDER BY seq LIMIT 2",
        (KIND, source_ref['source_event_sha256'])).fetchall()
    if not rows:
        return empty_input()  # Existing native drafts contain no optional inputs.
    if len(rows) != 1:
        raise ValueError('USER_INPUT_BINDING_AMBIGUOUS')
    event = authoring._event(rows[0])
    if event['actor'] != principal['id']:
        raise ValueError('USER_INPUT_OWNER_CHANGED')
    return validate_input(authoring._facts(event)['user_input'])
