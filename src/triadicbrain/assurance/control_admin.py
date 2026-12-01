"""Local control-pack administration on the existing custody activation journal.

Packs and overlays are bounded data. Preview never persists or calls a provider.
Only an authenticated custodian application principal may confirm a revision.
The imported bytes, local overlay and effective profile have separate identities.
"""
from __future__ import annotations

import base64
from contextlib import closing
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import json
import re
import uuid

from .canonical import canonical_bytes, read_ordinary_bytes, sha256_bytes
from .linux_profiles import ACTIVE_PROFILE_SELECTOR, profile_digest, validate_profile

PACK_SCHEMA = 'control-anchor.control-pack.v1'
DEFINITION_SCHEMA = 'control-anchor.organization-controls.v1'
OVERLAY_SCHEMA = 'control-anchor.control-overlay.v1'
PREVIEW_SCHEMA = 'control-anchor.control-preview.v1'
PROFILE_SCHEMA = 'control-anchor.linux-profile.v4'
ACTIVE_SELECTOR = ACTIVE_PROFILE_SELECTOR
MAX_PACK_BYTES = 12288
MAX_DEFINITION_BYTES = 30000
MAX_PREVIEW_INPUTS = 4
MAX_PENDING_PREVIEWS = 8
MAX_PREVIEW_BYTES = 30000  # Within the maintained 65536-byte protected HTTP body.
MAX_HISTORY = 128
PREVIEW_SECONDS = 900
PROFILE_FIELDS = {'applicability', 'human_review_required'}
CONTROL_FIELDS = {'enabled', 'applicability', 'procedure', 'evidence_requirements',
                  'units', 'review_criteria', 'mappings', 'title'}
REVISION_KINDS = ('CONTROL_ADMIN_ACTIVATED', 'CONTROL_ADMIN_DEACTIVATED')

# Closed public validation labels; arbitrary exception text is never exposed.
PUBLIC_ERROR_CODES = frozenset({
    'CONTROL_ADMIN_ACTIVE_REVISION_REQUIRED',
    'CONTROL_ADMIN_ACTOR_REQUIRED',
    'CONTROL_ADMIN_APPLICATION_ROLE_REQUIRED',
    'CONTROL_ADMIN_AUTHENTICATED_CREDENTIAL_VERSION_REQUIRED',
    'CONTROL_ADMIN_AUTHENTICATION_FIELDS_INVALID',
    'CONTROL_ADMIN_AUTHENTICATION_METHOD_INVALID',
    'CONTROL_ADMIN_CLOCK_INVALID',
    'CONTROL_ADMIN_DEFINITION_NOT_FOUND',
    'CONTROL_ADMIN_DIGEST_INVALID',
    'CONTROL_ADMIN_EFFECTIVE_PROFILE_CHANGED',
    'CONTROL_ADMIN_EFFECTIVE_PROFILE_MISSING',
    'CONTROL_ADMIN_EXPLICIT_CONFIRMATION_REQUIRED',
    'CONTROL_ADMIN_HISTORY_BOUND',
    'CONTROL_ADMIN_HISTORY_PAGE_INVALID',
    'CONTROL_ADMIN_ID_INVALID',
    'CONTROL_ADMIN_OPERATION_INVALID',
    'CONTROL_ADMIN_RESTORE_BINDING_MISMATCH',
    'CONTROL_ADMIN_RESTORE_REVISION_NOT_FOUND',
    'CONTROL_ADMIN_UTC_REQUIRED',
    'CONTROL_BASELINE_DIGEST_MISMATCH',
    'CONTROL_CONFIRMATION_ALREADY_ATTEMPTED_RECONCILE_HISTORY',
    'CONTROL_DEFINITION_FIELDS_INVALID',
    'CONTROL_DEFINITION_SCHEMA_OR_BOUND_INVALID',
    'CONTROL_ORIGINAL_BASELINE_MISMATCH',
    'CONTROL_ORIGINAL_BYTES_BOUND',
    'CONTROL_ORIGINAL_BYTES_INVALID',
    'CONTROL_OVERLAY_BASELINE_MISMATCH',
    'CONTROL_OVERLAY_FIELDS_INVALID',
    'CONTROL_OVERLAY_FIELD_UNSUPPORTED',
    'CONTROL_OVERLAY_OBJECT_REQUIRED',
    'CONTROL_OVERLAY_PLATFORM_CHANGE_FORBIDDEN',
    'CONTROL_OVERLAY_RATIONALE_REQUIRED',
    'CONTROL_OVERLAY_UNKNOWN_CONTROL',
    'CONTROL_PACK_BYTE_BOUND',
    'CONTROL_PACK_DUPLICATE_KEY',
    'CONTROL_PACK_FIELDS_INVALID',
    'CONTROL_PACK_JSON_INVALID',
    'CONTROL_PACK_NONFINITE',
    'CONTROL_PACK_OBJECT_REQUIRED',
    'CONTROL_PACK_OBSERVATION_PROFILE_REQUIRED',
    'CONTROL_PACK_ORIGIN_FIELDS_INVALID',
    'CONTROL_PACK_ORIGIN_INVALID',
    'CONTROL_PACK_PROFILE_ID_OR_CONTROLS_INVALID',
    'CONTROL_PACK_PROVENANCE_REQUIRED',
    'CONTROL_PACK_RESERVED_ID',
    'CONTROL_PACK_SCHEMA_UNSUPPORTED',
    'CONTROL_PACK_TITLE_REQUIRED',
    'CONTROL_PACK_UPDATE_CONFLICT_EXPLICIT_VERSION_REQUIRED',
    'CONTROL_PACK_VERSION_INVALID',
    'CONTROL_PREVIEW_ASSESSMENT_CHANGED',
    'CONTROL_PREVIEW_COMPOSITION_CHANGED',
    'CONTROL_PREVIEW_CONFIRMATION_BINDING_MISMATCH',
    'CONTROL_PREVIEW_CONTEXT_BOUND',
    'CONTROL_PREVIEW_EXPIRED_OR_CLOCK_INVALID',
    'CONTROL_PREVIEW_FIELDS_INVALID',
    'CONTROL_PREVIEW_INPUT_BOUND',
    'CONTROL_PREVIEW_INPUT_FIELDS_INVALID',
    'CONTROL_PREVIEW_NOT_RETAINED_OR_ACTOR_CHANGED',
    'CONTROL_PREVIEW_NOT_RETAINED_OR_CHANGED',
    'CONTROL_PREVIEW_OUTPUT_BOUND',
    'CONTROL_PREVIEW_PENDING_BOUND',
    'CONTROL_PREVIEW_PROFILE_OR_OPERATION_MISMATCH',
    'CONTROL_PREVIEW_STALE_ACTIVATION',
    'CONTROL_PREVIEW_SYNTHETIC_INPUT_REQUIRED',
    'CONTROL_REVISION_EFFECTIVE_TIME_PRECEDES_SCHEDULED_HEAD',
    'CONTROL_REVISION_MUST_BE_PROSPECTIVE',
    'NO_ORGANIZATION_CONTROL_PROFILE_CONFLICT',
    'OBSERVATION_CONTROLS_INITIALIZATION_REQUIRED',
})


def _exact(value, fields, code):
    if type(value) is not dict or set(value) != set(fields):
        raise ValueError(code)


def _text(value, maximum, code):
    if (type(value) is not str or not value.strip() or len(value) > maximum or
            any(ord(c) < 32 or 0xD800 <= ord(c) <= 0xDFFF for c in value)):
        raise ValueError(code)


def _id(value):
    if type(value) is not str or not re.fullmatch('[A-Z][A-Z0-9_-]{0,63}', value):
        raise ValueError('CONTROL_ADMIN_ID_INVALID')
    return value


def _hash(value):
    if type(value) is not str or not re.fullmatch('[0-9a-f]{64}', value):
        raise ValueError('CONTROL_ADMIN_DIGEST_INVALID')
    return value


def _stamp(value):
    if type(value) is not str or not value.endswith('Z'):
        raise ValueError('CONTROL_ADMIN_UTC_REQUIRED')
    try:
        parsed = datetime.fromisoformat(value[:-1] + '+00:00')
    except ValueError as exc:
        raise ValueError('CONTROL_ADMIN_UTC_REQUIRED') from exc
    if parsed.utcoffset() != timedelta(0):
        raise ValueError('CONTROL_ADMIN_UTC_REQUIRED')
    return parsed


def _utc():
    return datetime.now(timezone.utc)


def _time_text(value):
    if not isinstance(value, datetime) or value.utcoffset() != timedelta(0):
        raise ValueError('CONTROL_ADMIN_CLOCK_INVALID')
    return value.isoformat().replace('+00:00', 'Z')


def _principal(value):
    if type(value) is not dict or value.get('role') != 'custodian':
        raise ValueError('CONTROL_ADMIN_APPLICATION_ROLE_REQUIRED')
    _text(value.get('id'), 128, 'CONTROL_ADMIN_ACTOR_REQUIRED')
    version = value.get('credential_version')
    if type(version) is not int or version < 1:
        raise ValueError('CONTROL_ADMIN_AUTHENTICATED_CREDENTIAL_VERSION_REQUIRED')
    result = {k: value[k] for k in ('id', 'role', 'credential_version')}
    authentication = value.get('authentication', {'method': 'AUTHENTICATED_APPLICATION_PRINCIPAL_TRANSPORT_NOT_OBSERVED',
                                                   'observation': None})
    _exact(authentication, {'method', 'observation'}, 'CONTROL_ADMIN_AUTHENTICATION_FIELDS_INVALID')
    _text(authentication['method'], 128, 'CONTROL_ADMIN_AUTHENTICATION_METHOD_INVALID')
    result['authentication'] = deepcopy(authentication)
    return result


def _data(raw, maximum):
    if type(raw) is not bytes or not raw or len(raw) > maximum:
        raise ValueError('CONTROL_PACK_BYTE_BOUND')
    def pairs(items):
        value = {}
        for key, item in items:
            if key in value:
                raise ValueError('CONTROL_PACK_DUPLICATE_KEY')
            value[key] = item
        return value
    def nonfinite(value):
        raise ValueError('CONTROL_PACK_NONFINITE')
    try:
        value = json.loads(raw.decode('utf-8'), object_pairs_hook=pairs, parse_constant=nonfinite)
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError('CONTROL_PACK_JSON_INVALID') from exc
    if type(value) is not dict:
        raise ValueError('CONTROL_PACK_OBJECT_REQUIRED')
    canonical_bytes(value)  # Reject non-normalized/non-JSON data as well.
    return value


def validate_pack(value):
    _exact(value, {'schema_id', 'id', 'version', 'title', 'origin', 'profile'},
           'CONTROL_PACK_FIELDS_INVALID')
    if value['schema_id'] != PACK_SCHEMA:
        raise ValueError('CONTROL_PACK_SCHEMA_UNSUPPORTED')
    _id(value['id'])
    if value['id'] in (ACTIVE_SELECTOR, 'NO-ORGANIZATION-CONTROLS'):
        raise ValueError('CONTROL_PACK_RESERVED_ID')
    if type(value['version']) is not int or not 1 <= value['version'] <= 1000000:
        raise ValueError('CONTROL_PACK_VERSION_INVALID')
    _text(value['title'], 512, 'CONTROL_PACK_TITLE_REQUIRED')
    origin = value['origin']
    _exact(origin, {'kind', 'publisher', 'rights'}, 'CONTROL_PACK_ORIGIN_FIELDS_INVALID')
    if origin['kind'] not in ('LOCAL_ORIGINAL', 'IMPORTED', 'INSTALLED_TEMPLATE'):
        raise ValueError('CONTROL_PACK_ORIGIN_INVALID')
    for key in ('publisher', 'rights'):
        _text(origin[key], 2048, 'CONTROL_PACK_PROVENANCE_REQUIRED')
    profile = validate_profile(value['profile'])
    if profile['schema_id'] != PROFILE_SCHEMA or profile['business_control_effect'] != 'OBSERVE_AND_REPORT_ONLY':
        raise ValueError('CONTROL_PACK_OBSERVATION_PROFILE_REQUIRED')
    if profile['id'] != value['id'] or not profile['controls']:
        raise ValueError('CONTROL_PACK_PROFILE_ID_OR_CONTROLS_INVALID')
    result = deepcopy(value)
    result['profile'] = profile
    if len(canonical_bytes(result)) > MAX_PACK_BYTES:
        raise ValueError('CONTROL_PACK_BYTE_BOUND')
    return result


def _empty_overlay(digest):
    return {'schema_id': OVERLAY_SCHEMA, 'baseline_sha256': digest,
            'profile_changes': {}, 'control_changes': {}, 'rationale': 'Imported baseline without local changes.'}


def import_pack(raw):
    """Validate local JSON bytes; unknown archives/code/schema loaders are rejected."""
    pack = validate_pack(_data(raw, MAX_PACK_BYTES))
    digest = sha256_bytes(canonical_bytes(pack))
    return {'schema_id': DEFINITION_SCHEMA, 'baseline': pack, 'baseline_sha256': digest,
            'original_bytes_b64': base64.b64encode(raw).decode('ascii'),
            'original_sha256': sha256_bytes(raw), 'overlay': _empty_overlay(digest)}


def import_local_pack(path):
    return import_pack(read_ordinary_bytes(path, maximum_bytes=MAX_PACK_BYTES))


def create_pack(*, identifier, version, title, publisher, rights, profile):
    pack = validate_pack({'schema_id': PACK_SCHEMA, 'id': identifier, 'version': version,
                          'title': title, 'origin': {'kind': 'LOCAL_ORIGINAL',
                          'publisher': publisher, 'rights': rights}, 'profile': profile})
    return import_pack(canonical_bytes(pack))


def validate_definition(value):
    _exact(value, {'schema_id', 'baseline', 'baseline_sha256', 'original_bytes_b64',
                  'original_sha256', 'overlay'}, 'CONTROL_DEFINITION_FIELDS_INVALID')
    if value['schema_id'] != DEFINITION_SCHEMA or len(canonical_bytes(value)) > MAX_DEFINITION_BYTES:
        raise ValueError('CONTROL_DEFINITION_SCHEMA_OR_BOUND_INVALID')
    pack = validate_pack(value['baseline'])
    digest = sha256_bytes(canonical_bytes(pack))
    if digest != value['baseline_sha256']:
        raise ValueError('CONTROL_BASELINE_DIGEST_MISMATCH')
    encoded = value['original_bytes_b64']
    if type(encoded) is not str or len(encoded) > (MAX_PACK_BYTES + 2) // 3 * 4:
        raise ValueError('CONTROL_ORIGINAL_BYTES_BOUND')
    try:
        raw = base64.b64decode(encoded, validate=True)
    except (ValueError, UnicodeError) as exc:
        raise ValueError('CONTROL_ORIGINAL_BYTES_INVALID') from exc
    if sha256_bytes(raw) != value['original_sha256'] or validate_pack(_data(raw, MAX_PACK_BYTES)) != pack:
        raise ValueError('CONTROL_ORIGINAL_BASELINE_MISMATCH')
    overlay = value['overlay']
    _exact(overlay, {'schema_id', 'baseline_sha256', 'profile_changes', 'control_changes', 'rationale'},
           'CONTROL_OVERLAY_FIELDS_INVALID')
    if overlay['schema_id'] != OVERLAY_SCHEMA or overlay['baseline_sha256'] != digest:
        raise ValueError('CONTROL_OVERLAY_BASELINE_MISMATCH')
    _text(overlay['rationale'], 2048, 'CONTROL_OVERLAY_RATIONALE_REQUIRED')
    if type(overlay['profile_changes']) is not dict or set(overlay['profile_changes']) - PROFILE_FIELDS:
        raise ValueError('CONTROL_OVERLAY_PLATFORM_CHANGE_FORBIDDEN')
    changes = overlay['control_changes']
    ids = {row['id'] for row in pack['profile']['controls']}
    if type(changes) is not dict or set(changes) - ids:
        raise ValueError('CONTROL_OVERLAY_UNKNOWN_CONTROL')
    for change in changes.values():
        if type(change) is not dict or not change or set(change) - CONTROL_FIELDS:
            raise ValueError('CONTROL_OVERLAY_FIELD_UNSUPPORTED')
    result = deepcopy(value)
    # Validate composition now, before any custody mutation.
    compose_definition(result)
    return result


def tailor(definition, *, profile_changes=None, control_changes=None, rationale):
    result = validate_definition(definition)
    for key, changes in (('profile_changes', profile_changes), ('control_changes', control_changes)):
        if changes is None:
            continue
        if type(changes) is not dict:
            raise ValueError('CONTROL_OVERLAY_OBJECT_REQUIRED')
        if key == 'profile_changes':
            result['overlay'][key].update(deepcopy(changes))
        else:
            for identifier, fields in changes.items():
                if type(fields) is not dict:
                    raise ValueError('CONTROL_OVERLAY_OBJECT_REQUIRED')
                result['overlay'][key].setdefault(identifier, {}).update(deepcopy(fields))
    result['overlay']['rationale'] = rationale
    return validate_definition(result)


def compose_definition(definition, *, version=None, effective_from=None, approved_by=None,
                       prior_profile=None, active=True):
    """Compose supported fields; no generic patch/eval/module or permission layer."""
    profile = deepcopy(definition['baseline']['profile'])
    overlay = definition['overlay']
    profile.update(deepcopy(overlay['profile_changes']))
    prior = {c['id']: c for c in prior_profile['controls']} if prior_profile else {}
    for control in profile['controls']:
        control.update(deepcopy(overlay['control_changes'].get(control['id'], {})))
        if not active:
            control['enabled'] = False
        before = prior.get(control['id'])
        if before:
            left, right = dict(before), dict(control)
            left.pop('version'); right.pop('version')
            control['version'] = before['version'] + (left != right)
        elif control['id'] in overlay['control_changes']:
            control['version'] += 1
    # The retained joined compatibility proof must describe the exact composed
    # criteria, including parameter changes. The immutable imported plan remains
    # in baseline; v4 applicability and findings still come from controls.
    from .linux_profiles import observation_compatibility_steps
    profile['ucc_plan']['steps'] = observation_compatibility_steps(profile['controls'])
    if version is not None:
        profile['version'] = version
        profile['ucc_plan']['version'] = version
    if effective_from is not None:
        profile['effective_from'] = effective_from
    if approved_by is not None:
        profile['approved_by'] = approved_by
    return validate_profile(profile)


def export_definition(definition):
    """Portable organization data only; excludes custody/runtime/credential records."""
    return canonical_bytes(validate_definition(definition))


def reimport_definition(raw):
    return validate_definition(_data(raw, MAX_DEFINITION_BYTES))


def describe_definition(definition):
    definition = validate_definition(definition)
    profile = compose_definition(definition)
    return {'id': profile['id'], 'title': definition['baseline']['title'],
            'pack_version': definition['baseline']['version'], 'schema_id': PACK_SCHEMA,
            'baseline_sha256': definition['baseline_sha256'],
            'original_sha256': definition['original_sha256'], 'origin': definition['baseline']['origin'],
            'format': 'VALIDATED', 'publisher_identity': 'DECLARED_NOT_INDEPENDENTLY_VERIFIED',
            'tested_build_compatibility': 'NOT_ESTABLISHED_BY_IMPORT',
            'local_tailoring': bool(definition['overlay']['profile_changes'] or definition['overlay']['control_changes']),
            'activation': 'NOT_ACTIVATED', 'business_control_effect': 'OBSERVE_AND_REPORT_ONLY',
            'procedures': [{'id': c['id'], 'title': c['title'], 'enabled': c['enabled'],
                'operation': c['procedure']['operation'], 'execution': 'SUPPORTED_DETERMINISTIC' if
                c['procedure']['kind'] == 'executable' else 'NOT_EXECUTED_HUMAN_OR_ADVISORY',
                'evidence_requirements': c['evidence_requirements'], 'units': c['units'],
                'review_criteria': c['review_criteria'], 'mappings': c['mappings']} for c in profile['controls']]}


def _head_key(identifier):
    return 'control_admin_head:' + _id(identifier)


def _binding(db, identifier):
    head = db.execute('SELECT value FROM settings WHERE key=?', (_head_key(identifier),)).fetchone()
    latest = db.execute('SELECT digest,version,body FROM profiles WHERE id=? ORDER BY version DESC LIMIT 1',
                        (identifier,)).fetchone()
    global_head = db.execute('SELECT seq,details FROM events WHERE kind IN (?,?) ORDER BY seq DESC LIMIT 1',
                             REVISION_KINDS).fetchone()
    return {'head_sha256': head[0] if head else None,
            'global_revision_sha256': json.loads(global_head['details'])['revision_sha256'] if global_head else None,
            'latest_profile_sha256': latest['digest'] if latest else None,
            'latest_profile_version': latest['version'] if latest else 0}, latest


def _revision_rows(db, identifier):
    rows = db.execute('SELECT seq,kind,actor,time,details,digest FROM events WHERE kind IN (?,?) ORDER BY seq',
                      REVISION_KINDS)
    selected = []
    for row in rows:
        details = json.loads(row['details'])
        if details['profile_id'] == identifier:
            selected.append({**dict(row), 'details': details})
            if len(selected) > MAX_HISTORY:
                raise ValueError('CONTROL_ADMIN_HISTORY_BOUND')
    return selected


def _check_revision(rows, definition, effective, restores_revision):
    if rows and _stamp(effective) < _stamp(rows[-1]['details']['effective_from']):
        raise ValueError('CONTROL_REVISION_EFFECTIVE_TIME_PRECEDES_SCHEDULED_HEAD')
    if restores_revision is not None:
        _hash(restores_revision)
        restored = next((r for r in rows if r['details']['revision_sha256'] == restores_revision), None)
        if restored is None or restored['details']['definition'] != definition:
            raise ValueError('CONTROL_ADMIN_RESTORE_BINDING_MISMATCH')
        return
    if rows and definition['baseline_sha256'] != rows[-1]['details']['definition']['baseline_sha256']:
        old_pack = rows[-1]['details']['definition']['baseline']
        new_pack = definition['baseline']
        if new_pack['id'] != old_pack['id'] or new_pack['version'] <= old_pack['version']:
            raise ValueError('CONTROL_PACK_UPDATE_CONFLICT_EXPLICIT_VERSION_REQUIRED')


def _diff(prior, candidate):
    before = {c['id']: c for c in prior['controls']} if prior and prior.get('controls') else {}
    after = {c['id']: c for c in candidate['controls']} if candidate else {}
    return [{'control_id': identifier, 'before': before.get(identifier), 'after': after.get(identifier)}
            for identifier in sorted(set(before) | set(after)) if before.get(identifier) != after.get(identifier)]


def _preview_inputs(value):
    if type(value) is not list or len(value) > MAX_PREVIEW_INPUTS:
        raise ValueError('CONTROL_PREVIEW_INPUT_BOUND')
    seen = set()
    for row in value:
        _exact(row, {'id', 'origin', 'context'}, 'CONTROL_PREVIEW_INPUT_FIELDS_INVALID')
        _id(row['id'])
        if row['id'] in seen or row['origin'] != 'SYNTHETIC_PREVIEW_ONLY' or type(row['context']) is not dict:
            raise ValueError('CONTROL_PREVIEW_SYNTHETIC_INPUT_REQUIRED')
        seen.add(row['id'])
        if len(canonical_bytes(row['context'])) > 4096:
            raise ValueError('CONTROL_PREVIEW_CONTEXT_BOUND')
    return deepcopy(value)


def _assess_preview(store, profile, inputs):
    from .linux_profiles import assess_observation
    assessor = {'id': 'CONTROL-ADMIN-PREVIEW', 'method': 'DETERMINISTIC_UCC',
                'source_commit': store.config['source_commit'],
                'build_identity_sha256': store.config['build_identity_sha256']}
    return [{'id': row['id'], 'origin': 'SYNTHETIC_PREVIEW_ONLY',
             'assessment': assess_observation(profile, row['context'], row['id'],
                 request_sha256=sha256_bytes(canonical_bytes(row['context'])),
                 response_sha256=(sha256_bytes(canonical_bytes(row['context']['response']))
                     if 'response' in row['context'] else None), assessor_identity=assessor)} for row in inputs]


def preview_controls(store, principal, definition, *, effective_from='NOW', preview_inputs=None,
                     operation='ACTIVATE', restores_revision=None, clock=_utc, authoring_context=None):
    principal = _principal(principal)
    definition = validate_definition(definition)
    if operation not in ('ACTIVATE', 'DEACTIVATE'):
        raise ValueError('CONTROL_ADMIN_OPERATION_INVALID')
    created = clock()
    stamp = _time_text(created)
    effective = stamp if effective_from == 'NOW' else effective_from
    if _stamp(effective) < created:
        raise ValueError('CONTROL_REVISION_MUST_BE_PROSPECTIVE')
    identifier = definition['baseline']['profile']['id']
    inputs = _preview_inputs(preview_inputs or [])
    with closing(store.connect()) as db:
        db.execute('BEGIN')  # One read-only snapshot for the displayed proposal.
        binding, latest = _binding(db, identifier)
        prior = json.loads(latest['body']) if latest else None
        rows = _revision_rows(db, identifier)
        if operation == 'DEACTIVATE' and (not rows or rows[-1]['kind'] == 'CONTROL_ADMIN_DEACTIVATED'):
            raise ValueError('CONTROL_ADMIN_ACTIVE_REVISION_REQUIRED')
        _check_revision(rows, definition, effective, restores_revision)
        if authoring_context is None and rows and 'authoring' in rows[-1]['details'] and restores_revision is None:
            if operation == 'DEACTIVATE' and rows[-1]['details']['definition'] == definition:
                authoring_context = deepcopy(rows[-1]['details']['authoring']['context'])
            else:
                raise ValueError('CONTROL_AUTHORING_SOURCE_BOUND_DRAFT_REQUIRED')
        authoring = None
        if authoring_context is not None:
            from .control_authoring import validate_context, preview_binding
            _, draft = validate_context(authoring_context)
            if draft['definition'] != definition:
                raise ValueError('CONTROL_AUTHORING_DEFINITION_CHANGED')
            authoring = preview_binding(store, db, authoring_context, principal['id'],
                require_current=restores_revision is None and operation != 'DEACTIVATE')
            if restores_revision is not None:
                restored = next(r for r in rows if r['details']['revision_sha256'] == restores_revision)
                if restored['details'].get('authoring',{}).get('context') != authoring_context:
                    raise ValueError('CONTROL_AUTHORING_RESTORE_CONTEXT_CHANGED')
    version = binding['latest_profile_version'] + 1
    candidate = compose_definition(definition, version=version, effective_from=effective,
        approved_by=principal['id'], prior_profile=prior if prior and prior.get('controls') is not None else None,
        active=operation == 'ACTIVATE')
    preview_id = uuid.uuid4().hex
    result = {'schema_id': PREVIEW_SCHEMA, 'operation': operation, 'principal': principal,
              'preview_id': preview_id,
              'created_at': stamp, 'expires_at': _time_text(created + timedelta(seconds=PREVIEW_SECONDS)),
              'effective_from': effective, 'profile_id': identifier,
              'definition_sha256': sha256_bytes(canonical_bytes(definition)),
              'expected_binding': binding,
              'restores_revision': restores_revision,
              'candidate_sha256': profile_digest(candidate), 'changes': _diff(prior, candidate),
              'preview_input_sha256': sha256_bytes(canonical_bytes(inputs)),
              'preview_results': _assess_preview(store, candidate, inputs),
              'prior_preview_results': _assess_preview(store, prior, inputs) if prior and prior.get('schema_id') == PROFILE_SCHEMA else [],
              'effect': 'OBSERVE_AND_REPORT_ONLY; no dispatch, response or business-action permission change',
              'persistence': 'NOT_PERSISTED', 'automatic_retry': False}
    if authoring is not None:
        result.update(schema_id='control-anchor.control-preview.v2', authoring_binding=authoring)
    result['preview_sha256'] = sha256_bytes(canonical_bytes(result))
    if len(canonical_bytes(result)) > MAX_PREVIEW_BYTES:
        raise ValueError('CONTROL_PREVIEW_OUTPUT_BOUND')
    with store.lock:
        cache = getattr(store, '_control_admin_previews', None)
        if cache is None:
            cache = store._control_admin_previews = {}
        for identifier in list(cache):
            if _stamp(cache[identifier]['public']['expires_at']) <= created:
                del cache[identifier]
        if len(cache) >= MAX_PENDING_PREVIEWS or preview_id in cache:
            raise ValueError('CONTROL_PREVIEW_PENDING_BOUND')
        cache[preview_id] = {'public': deepcopy(result), 'definition': definition,
                             'inputs': inputs, 'candidate': candidate, 'state': 'PREVIEW_ONLY',
                             **({'authoring_context': deepcopy(authoring_context)} if authoring is not None else {})}
    return deepcopy(result)


def cancel_controls(store, principal, preview):
    principal = _principal(principal)
    with store.lock:
        entry = getattr(store, '_control_admin_previews', {}).get(preview.get('preview_id'))
        if entry is None or entry['public'] != preview or preview['principal'] != principal:
            raise ValueError('CONTROL_PREVIEW_NOT_RETAINED_OR_ACTOR_CHANGED')
        if entry['state'] != 'PREVIEW_ONLY':
            raise ValueError('CONTROL_CONFIRMATION_ALREADY_ATTEMPTED_RECONCILE_HISTORY')
        del store._control_admin_previews[preview['preview_id']]
    return {'status': 'CANCELLED_NOT_PERSISTED', 'preview_sha256': _hash(preview['preview_sha256']),
            'automatic_retry': False}


def confirm_controls(store, principal, preview, *, confirmed_sha256, confirmation,
                     declared_origin, clock=_utc):
    principal = _principal(principal)
    if confirmation == 'CANCEL':
        return cancel_controls(store, principal, preview)
    if confirmation != 'CONFIRM' or declared_origin not in ('USER', 'SCRIPTED'):
        raise ValueError('CONTROL_ADMIN_EXPLICIT_CONFIRMATION_REQUIRED')
    _exact(preview, {'schema_id', 'operation', 'principal', 'preview_id', 'created_at', 'expires_at', 'effective_from',
        'definition_sha256', 'profile_id', 'expected_binding', 'candidate_sha256',
        'changes', 'preview_input_sha256', 'preview_results', 'prior_preview_results', 'effect', 'persistence',
        'automatic_retry', 'preview_sha256', 'restores_revision'} |
        ({'authoring_binding'} if preview.get('schema_id') == 'control-anchor.control-preview.v2' else set()),
        'CONTROL_PREVIEW_FIELDS_INVALID')
    body = dict(preview); body.pop('preview_sha256')
    if (preview['schema_id'] not in {PREVIEW_SCHEMA, 'control-anchor.control-preview.v2'} or preview['principal'] != principal or
            sha256_bytes(canonical_bytes(body)) != _hash(confirmed_sha256) or confirmed_sha256 != preview['preview_sha256']):
        raise ValueError('CONTROL_PREVIEW_CONFIRMATION_BINDING_MISMATCH')
    current = clock()
    created, expires = _stamp(preview['created_at']), _stamp(preview['expires_at'])
    if not created <= current < expires or expires - created != timedelta(seconds=PREVIEW_SECONDS):
        raise ValueError('CONTROL_PREVIEW_EXPIRED_OR_CLOCK_INVALID')
    if _stamp(preview['effective_from']) < created:
        raise ValueError('CONTROL_REVISION_MUST_BE_PROSPECTIVE')
    with store.write() as db:
        entry = getattr(store, '_control_admin_previews', {}).get(preview['preview_id'])
        if entry is None or entry['public'] != preview:
            raise ValueError('CONTROL_PREVIEW_NOT_RETAINED_OR_CHANGED')
        if entry['state'] != 'PREVIEW_ONLY':
            raise ValueError('CONTROL_CONFIRMATION_ALREADY_ATTEMPTED_RECONCILE_HISTORY')
        definition = validate_definition(entry['definition'])
        identifier = definition['baseline']['profile']['id']
        if identifier != preview['profile_id'] or preview['operation'] not in ('ACTIVATE', 'DEACTIVATE'):
            raise ValueError('CONTROL_PREVIEW_PROFILE_OR_OPERATION_MISMATCH')
        authoring_context = entry.get('authoring_context')
        if preview['schema_id'] == 'control-anchor.control-preview.v2':
            from .control_authoring import validate_context, preview_binding
            _, draft = validate_context(authoring_context)
            if (draft['definition'] != definition or
                    preview_binding(store, db, authoring_context, principal['id'],
                        require_current=preview['restores_revision'] is None and preview['operation'] != 'DEACTIVATE') != preview['authoring_binding']):
                raise ValueError('CONTROL_AUTHORING_PREVIEW_CHANGED')
        elif authoring_context is not None:
            raise ValueError('CONTROL_AUTHORING_PREVIEW_CHANGED')
        inputs = _preview_inputs(entry['inputs'])
        binding, latest = _binding(db, identifier)
        if binding != preview['expected_binding']:
            raise ValueError('CONTROL_PREVIEW_STALE_ACTIVATION')
        rows = _revision_rows(db, identifier)
        _check_revision(rows, definition, preview['effective_from'], preview['restores_revision'])
        if rows and 'authoring' in rows[-1]['details'] and authoring_context is None and preview['restores_revision'] is None:
            raise ValueError('CONTROL_AUTHORING_SOURCE_BOUND_DRAFT_REQUIRED')
        if authoring_context is not None and preview['restores_revision'] is not None:
            restored = next(r for r in rows if r['details']['revision_sha256'] == preview['restores_revision'])
            if restored['details'].get('authoring',{}).get('context') != authoring_context:
                raise ValueError('CONTROL_AUTHORING_RESTORE_CONTEXT_CHANGED')
        if preview['operation'] == 'DEACTIVATE' and (not rows or rows[-1]['kind'] == 'CONTROL_ADMIN_DEACTIVATED'):
            raise ValueError('CONTROL_ADMIN_ACTIVE_REVISION_REQUIRED')
        prior = json.loads(latest['body']) if latest else None
        candidate = compose_definition(definition, version=binding['latest_profile_version'] + 1,
            effective_from=preview['effective_from'], approved_by=principal['id'],
            prior_profile=prior if prior and prior.get('controls') is not None else None,
            active=preview['operation'] == 'ACTIVATE')
        if candidate != entry['candidate'] or profile_digest(candidate) != preview['candidate_sha256']:
            raise ValueError('CONTROL_PREVIEW_COMPOSITION_CHANGED')
        if (_diff(prior, candidate) != preview['changes'] or
                _assess_preview(store, candidate, inputs) != preview['preview_results'] or
                (_assess_preview(store, prior, inputs) if prior and
                 prior.get('schema_id') == PROFILE_SCHEMA else []) != preview['prior_preview_results']):
            raise ValueError('CONTROL_PREVIEW_ASSESSMENT_CHANGED')
        # The original activation mechanism and its append-only event remain in
        # this same transaction; failure rolls back both definition and head.
        entry['state'] = 'CONFIRMATION_ATTEMPTED'
        db.execute('INSERT INTO profiles VALUES(?,?,?,?,?,?)', (profile_digest(candidate), identifier,
            candidate['version'], canonical_bytes(candidate), _time_text(current), principal['id']))
        store.event(db, None, 'PROFILE_ACTIVATED', principal['id'],
            {'id': identifier, 'version': candidate['version'], 'sha256': profile_digest(candidate)})
        revision = {'profile_id': identifier, 'operation': preview['operation'],
                    'effective_from': preview['effective_from'], 'definition': definition,
                    'confirmed_at': _time_text(current),
                    'effective_at': _time_text(max(current, _stamp(preview['effective_from']))),
                    'effective_profile_sha256': profile_digest(candidate),
                    'profile_version': candidate['version'],
                    'prior_binding': binding, 'preview_sha256': confirmed_sha256,
                    'activator': principal, 'declared_origin': declared_origin,
                    'restores_revision': preview['restores_revision'],
                    'business_control_effect': 'OBSERVE_AND_REPORT_ONLY'}
        if authoring_context is not None:
            revision['authoring'] = {'context': deepcopy(authoring_context),
                                     'binding': deepcopy(preview['authoring_binding'])}
        revision_sha = sha256_bytes(canonical_bytes(revision))
        store.event(db, None, REVISION_KINDS[0 if preview['operation'] == 'ACTIVATE' else 1], principal['id'],
                    dict(revision, revision_sha256=revision_sha))
        db.execute('INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value',
                   (_head_key(identifier), revision_sha))
    # Retire only after the existing write/commit and custody journal have
    # acknowledged completion. Failed/uncertain attempts remain latched;
    # their retained state and the eight-preview/900-second bounds do not change.
    # A repeat of this retired preview rejects; callers reconcile durable history.
    with store.lock:
        cache = getattr(store, '_control_admin_previews', {})
        if cache.get(preview['preview_id']) is entry:
            del cache[preview['preview_id']]
    return {'status': 'ACTIVATED' if preview['operation'] == 'ACTIVATE' else 'DEACTIVATED',
            'profile_id': identifier, 'profile_sha256': revision['effective_profile_sha256'],
            'profile_version': revision['profile_version'], 'revision_sha256': revision_sha,
            'effective_from': preview['effective_from'], 'effective_at': revision['effective_at'],
            'declared_origin': declared_origin,
            'automatic_retry': False}


def history_controls(store, principal, identifier, *, before_sequence=None, limit=8):
    _principal(principal)
    _id(identifier)
    if type(limit) is not int or not 1 <= limit <= 8 or (before_sequence is not None and
            (type(before_sequence) is not int or before_sequence < 1)):
        raise ValueError('CONTROL_ADMIN_HISTORY_PAGE_INVALID')
    with closing(store.connect()) as db:
        rows = _revision_rows(db, identifier)
    if before_sequence is not None:
        rows = [r for r in rows if r['seq'] < before_sequence]
    has_more = len(rows) > limit
    rows = rows[-limit:]
    return {'profile_id': identifier, 'revisions': [{'sequence': r['seq'], 'event_sha256': r['digest'],
            'time': r['time'], 'actor': r['actor'], **{key:r['details'][key] for key in (
                'operation','effective_from','effective_at','confirmed_at','effective_profile_sha256','profile_version','revision_sha256','preview_sha256','declared_origin')},
              'baseline_sha256': r['details']['definition']['baseline_sha256'],
              'definition_sha256': sha256_bytes(canonical_bytes(r['details']['definition'])),
              'pack_version': r['details']['definition']['baseline']['version'],
            'rationale': r['details']['definition']['overlay']['rationale'],
              **({'authoring':deepcopy(r['details']['authoring']['binding'])} if 'authoring' in r['details'] else {})} for r in rows],
            'next_before_sequence': rows[0]['seq'] if has_more else None,
            'history_effect': 'APPEND_ONLY; previous assessments and definitions retained'}


def installed_definition(store, principal, identifier, *, revision_sha256=None):
    _principal(principal)
    if revision_sha256 is not None:
        _hash(revision_sha256)
    with closing(store.connect()) as db:
        rows = _revision_rows(db, _id(identifier))
    chosen = next((r for r in reversed(rows) if revision_sha256 is None or
                   r['details']['revision_sha256'] == revision_sha256), None)
    if chosen is None:
        raise ValueError('CONTROL_ADMIN_DEFINITION_NOT_FOUND')
    return validate_definition(chosen['details']['definition'])


def restore_controls(store, principal, identifier, revision_sha256, **preview_options):
    _hash(revision_sha256)
    _principal(principal)
    with closing(store.connect()) as db:
        rows = _revision_rows(db, _id(identifier))
    prior = next((r['details'] for r in rows if r['details']['revision_sha256'] == revision_sha256), None)
    if prior is None:
        raise ValueError('CONTROL_ADMIN_RESTORE_REVISION_NOT_FOUND')
    return preview_controls(store, principal, prior['definition'],
                            restores_revision=revision_sha256,
                            **({'authoring_context':prior['authoring']['context']} if 'authoring' in prior else {}),
                            **preview_options)


def resolve_control_profile(store, db, identifier, at):
    """Return (managed, body); admission freezes this exact event-time profile.

    Legacy IDs keep their existing resolver. Managed deactivation stores an exact
    disabled profile; delayed assessment uses requests.profile, never this lookup.
    """
    _id(identifier)
    stamp = _stamp(at) if type(at) is str else at
    _time_text(stamp)
    if identifier == ACTIVE_SELECTOR:
        chosen = default_control_profile(store, db=db, at=stamp)
        if not chosen['initialized']:
            raise ValueError('OBSERVATION_CONTROLS_INITIALIZATION_REQUIRED')
        return True, _stored_profile(db, chosen['profile_id'], chosen['profile_sha256'])
    rows = _revision_rows(db, identifier)
    if not rows:
        return False, None
    eligible = [r for r in rows if _stamp(r['details']['effective_at']) <= stamp]
    if not eligible:
        return True, None
    chosen = eligible[-1]
    digest = chosen['details']['effective_profile_sha256']
    row = db.execute('SELECT body FROM profiles WHERE digest=? AND id=?', (digest, identifier)).fetchone()
    if row is None:
        raise ValueError('CONTROL_ADMIN_EFFECTIVE_PROFILE_MISSING')
    profile = validate_profile(json.loads(row['body']))
    if profile_digest(profile) != digest:
        raise ValueError('CONTROL_ADMIN_EFFECTIVE_PROFILE_CHANGED')
    return True, profile


def _stored_profile(db, identifier, digest):
    row = db.execute('SELECT body FROM profiles WHERE digest=? AND id=?', (digest, identifier)).fetchone()
    if row is None:
        raise ValueError('CONTROL_ADMIN_EFFECTIVE_PROFILE_MISSING')
    profile = validate_profile(json.loads(row['body']))
    if profile_digest(profile) != digest:
        raise ValueError('CONTROL_ADMIN_EFFECTIVE_PROFILE_CHANGED')
    return profile


def default_control_profile(store, *, db=None, at=None):
    """Read the effective default; GET never registers or activates a profile."""
    if db is None:
        with closing(store.connect()) as connection:
            connection.execute('BEGIN')
            return default_control_profile(store, db=connection, at=at)
    stamp = _utc() if at is None else (_stamp(at) if type(at) is str else at)
    _time_text(stamp)
    chosen = None
    for row in db.execute('SELECT seq,kind,details FROM events WHERE kind IN (?,?) ORDER BY seq', REVISION_KINDS):
        details = json.loads(row['details'])
        if _stamp(details['effective_at']) <= stamp:
            chosen = row, details
    if chosen is not None:
        row, details = chosen
        profile = _stored_profile(db, details['profile_id'], details['effective_profile_sha256'])
        return {'initialized': True, 'selector': ACTIVE_SELECTOR, 'profile_id': profile['id'],
            'profile_sha256': profile_digest(profile), 'profile_version': profile['version'],
            'revision_sha256': details['revision_sha256'], 'effective_from': details['effective_at'],
            'state': 'ACTIVE' if row['kind'] == 'CONTROL_ADMIN_ACTIVATED' else 'DEACTIVATED_ALL_CONTROLS_DISABLED',
            'business_control_effect': 'OBSERVE_AND_REPORT_ONLY', 'automatic_retry': False}
    from .linux_profiles import no_controls_profile
    profile = no_controls_profile()
    digest = profile_digest(profile)
    row = db.execute('SELECT body FROM profiles WHERE digest=? AND id=?', (digest, profile['id'])).fetchone()
    if row is None:
        return {'initialized': False, 'selector': ACTIVE_SELECTOR,
            'state': 'NOT_INITIALIZED', 'automatic_retry': False}
    _stored_profile(db, profile['id'], digest)
    return {'initialized': True, 'selector': ACTIVE_SELECTOR, 'profile_id': profile['id'],
        'profile_sha256': digest, 'profile_version': profile['version'], 'revision_sha256': None,
        'effective_from': profile['effective_from'], 'state': 'NO_ORGANIZATION_CONTROLS_ACTIVATED',
        'business_control_effect': 'OBSERVE_AND_REPORT_ONLY', 'automatic_retry': False}


def initialize_observation_controls(store, principal):
    """Explicit technical preparation of the exact empty built-in definition.

    An uncertain mutation is reconciled using default_control_profile; no caller
    retries it automatically. Existing profiles and organization revisions stay
    intact, including an active organization definition.
    """
    principal = _principal(principal)
    from .linux_profiles import no_controls_profile
    profile = validate_profile(no_controls_profile())
    digest = profile_digest(profile)
    with store.write() as db:
        existing = db.execute('SELECT digest,body FROM profiles WHERE id=?', (profile['id'],)).fetchall()
        if existing:
            if len(existing) != 1 or existing[0]['digest'] != digest or json.loads(existing[0]['body']) != profile:
                raise ValueError('NO_ORGANIZATION_CONTROL_PROFILE_CONFLICT')
            return {'status': 'ALREADY_REGISTERED', 'initialized': True, 'registered_profile_sha256': digest,
                    'default': default_control_profile(store, db=db), 'automatic_retry': False}
        db.execute('INSERT INTO profiles VALUES(?,?,?,?,?,?)',
            (digest, profile['id'], profile['version'], canonical_bytes(profile).decode(),
             _time_text(_utc()), principal['id']))
        store.event(db, None, 'NO_ORGANIZATION_CONTROL_PROFILE_REGISTERED', principal['id'],
            {'profile_id': profile['id'], 'profile_sha256': digest, 'principal': principal,
             'effect': 'TECHNICAL_REGISTRATION_ONLY; NO_ORGANIZATION_ACTIVATION_OR_BUSINESS_PERMISSION'})
        result = default_control_profile(store, db=db)
    return {'status': 'REGISTERED', 'initialized': True, 'registered_profile_sha256': digest,
            'default': result, 'automatic_retry': False}


PUBLIC_ERROR_CODES = PUBLIC_ERROR_CODES | frozenset({
    'CONTROL_AUTHORING_ACTIVATION_BINDING_CHANGED',
    'CONTROL_AUTHORING_ACTIVATION_INVALID',
    'CONTROL_AUTHORING_ACTIVATION_MISSING',
    'CONTROL_AUTHORING_BINDING_CHANGED',
    'CONTROL_AUTHORING_BINDING_FIELDS',
    'CONTROL_AUTHORING_BINDING_SCHEMA',
    'CONTROL_AUTHORING_CLAUSE_BOUND',
    'CONTROL_AUTHORING_CLAUSE_COVERAGE_INCOMPLETE',
    'CONTROL_AUTHORING_CLAUSE_FIELDS',
    'CONTROL_AUTHORING_CONTEXT_BINDING_CHANGED',
    'CONTROL_AUTHORING_CONTEXT_FIELDS',
    'CONTROL_AUTHORING_DEFINITION_CHANGED',
    'CONTROL_AUTHORING_DISPOSITION_CONTROL_BINDING',
    'CONTROL_AUTHORING_DISPOSITION_COVERAGE_INCOMPLETE',
    'CONTROL_AUTHORING_DISPOSITION_FIELDS',
    'CONTROL_AUTHORING_DISPOSITION_NOTE_REQUIRED',
    'CONTROL_AUTHORING_DISPOSITION_STATE',
    'CONTROL_AUTHORING_DISTINCT_DRAFT_PURPOSE_REQUIRED',
    'CONTROL_AUTHORING_DRAFT_BOUND_OR_SCHEMA',
    'CONTROL_AUTHORING_DRAFT_CHANGED',
    'CONTROL_AUTHORING_DRAFT_FIELDS',
    'CONTROL_AUTHORING_DRAFT_LIMIT_REVISE_EXISTING',
    'CONTROL_AUTHORING_DRAFT_LIST_BOUND',
    'CONTROL_AUTHORING_DRAFT_NOT_FOUND_OR_OWNER_CHANGED',
    'CONTROL_AUTHORING_DRAFT_RETAINED',
    'CONTROL_AUTHORING_DRAFT_SCOPE_REQUIRED',
    'CONTROL_AUTHORING_DRAFT_VERSION',
    'CONTROL_AUTHORING_EDITION_INVALID',
    'CONTROL_AUTHORING_EVENT_BINDING_CHANGED',
    'CONTROL_AUTHORING_EVENT_SEQUENCE_INVALID',
    'CONTROL_AUTHORING_EXPLICIT_REVIEW_CONSENT_REQUIRED',
    'CONTROL_AUTHORING_EXPLICIT_SUCCESSOR_REQUIRED',
    'CONTROL_AUTHORING_EXPORT_CONTEXT_MISSING',
    'CONTROL_AUTHORING_EXPORT_SCOPE_CHANGED',
    'CONTROL_AUTHORING_EXTRACTION_FIELDS',
    'CONTROL_AUTHORING_EXTRACTION_IDENTITY_CHANGED',
    'CONTROL_AUTHORING_FORMAT_UNSUPPORTED_PASTE_SELECTED_TEXT',
    'CONTROL_AUTHORING_HISTORY_BOUND',
    'CONTROL_AUTHORING_ORIGINAL_AND_PROPOSAL_CITATIONS_REQUIRED',
    'CONTROL_AUTHORING_ORIGINAL_AND_PROPOSAL_REQUIRED',
    'CONTROL_AUTHORING_ORIGIN_FIELDS',
    'CONTROL_AUTHORING_ORIGIN_INVALID',
    'CONTROL_AUTHORING_ORIGIN_REQUIRED',
    'CONTROL_AUTHORING_POLICY_PURPOSE',
    'CONTROL_AUTHORING_POLICY_SCHEMA',
    'CONTROL_AUTHORING_POLICY_SCOPE_DENIED',
    'CONTROL_AUTHORING_POLICY_VIEW_MISMATCH',
    'CONTROL_AUTHORING_PREVIEW_CHANGED',
    'CONTROL_AUTHORING_PROFILE_BOUND',
    'CONTROL_AUTHORING_PROFILE_LINK_CHANGED',
    'CONTROL_AUTHORING_PROFILE_LINK_FIELDS',
    'CONTROL_AUTHORING_PROFILE_PURPOSE_INVALID',
    'CONTROL_AUTHORING_PUBLICATION_BOUND_NO_TRUNCATION',
    'CONTROL_AUTHORING_RECORD_SCOPE_CHANGED',
    'CONTROL_AUTHORING_RESTORE_CONTEXT_CHANGED',
    'CONTROL_AUTHORING_REVIEW',
    'CONTROL_AUTHORING_REVIEW_NOT_FOUND',
    'CONTROL_AUTHORING_REVIEW_POPULATION_BOUND',
    'CONTROL_AUTHORING_REVIEW_REQUEST_FIELDS',
    'CONTROL_AUTHORING_ROLE_SESSION_BINDING_CHANGED',
    'CONTROL_AUTHORING_SELECTED_SCOPE_REQUIRED',
    'CONTROL_AUTHORING_SOURCE_BOUND_DRAFT_REQUIRED',
    'CONTROL_AUTHORING_SOURCE_BYTE_BOUND_NO_TRUNCATION',
    'CONTROL_AUTHORING_SOURCE_NFC_REQUIRED_NO_NORMALIZATION',
    'CONTROL_AUTHORING_SOURCE_FIELDS',
    'CONTROL_AUTHORING_SOURCE_NOT_RETAINED',
    'CONTROL_AUTHORING_SOURCE_OWNER_OR_BYTES_CHANGED',
    'CONTROL_AUTHORING_SOURCE_REFERENCE_FIELDS',
    'CONTROL_AUTHORING_SOURCE_RETAINED',
    'CONTROL_AUTHORING_TEXT_REQUIRED',
    'CONTROL_AUTHORING_UNBOUND_EXPORT_CONTEXT',
    'CONTROL_AUTHORING_UNREADABLE_BOUND',
    'CONTROL_AUTHORING_UNREADABLE_FIELDS',
    'CONTROL_AUTHORING_UNREADABLE_LOCATION',
    'CONTROL_AUTHORING_UNREADABLE_REASON',
    'CONTROL_AUTHORING_VALIDATION_CONTEXT_REQUIRED',
    'CONTROL_AUTHORING_VIEW_CHANGED',
})


# The authoring seam is deliberately separate from compatible-pack import bytes.
# Lazy wrappers avoid an import cycle; the same activation journal remains owner.
def retain_authoring_source(store, principal, source):
    from .control_authoring import retain_authoring_source as call
    return call(store, principal, source)


def save_authoring_draft(store, principal, definition, *, source_ref, extraction,
                         clause_dispositions, expected_draft_sha256=None, draft_id=None):
    from .control_authoring import save_authoring_draft as call
    return call(store, principal, definition, source_ref=source_ref, extraction=extraction,
        clause_dispositions=clause_dispositions, expected_draft_sha256=expected_draft_sha256, draft_id=draft_id)


def get_authoring_draft(store, principal, draft_id, *, draft_sha256=None):
    from .control_authoring import get_authoring_draft as call
    return call(store, principal, draft_id, draft_sha256=draft_sha256)


def preview_authoring_controls(store, principal, draft_id, draft_sha256, **options):
    from .control_authoring import preview_authoring_controls as call
    return call(store, principal, draft_id, draft_sha256, **options)
