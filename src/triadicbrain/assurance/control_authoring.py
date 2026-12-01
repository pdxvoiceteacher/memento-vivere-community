"""Bounded control drafts in the existing custody and assistance lifecycle.

Source text is separate evidence, never compatible-pack original bytes. These
helpers neither activate a policy nor call a model. Explicit governed assistance
uses a distinct draft purpose; ordinary evaluated-parent checks remain intact.
"""
from __future__ import annotations

import base64
from contextlib import closing
from copy import deepcopy
import json
import re
import uuid

from .canonical import CanonicalError, canonical_bytes, sha256_bytes
from . import control_admin as admin
from . import assisted_contract as c

SOURCE_KIND = 'CONTROL_AUTHORING_SOURCE_RETAINED'
DRAFT_KIND = 'CONTROL_AUTHORING_DRAFT_RETAINED'
DRAFT_SCHEMA = 'control-anchor.control-authoring-draft.v1'
BINDING_SCHEMA = 'control-anchor.control-authoring-binding.v1'
POLICY = 'control-anchor.control-authoring-policy.v1'
REQUEST = 'control-anchor.control-authoring-request.v1'
VIEW = 'control-anchor.control-authoring-view.v1'
PACKET = 'control-anchor.control-authoring-validation.v1'
PURPOSE = 'CONTROL_INTERPRETATION'
MAX_SOURCE_BYTES = 8192
MAX_DRAFT_BYTES = 32768
# One owner can retain the original local record plus 64 additional records.
# Creation and enumeration must use the same bound; revisions use MAX_HISTORY.
MAX_DRAFTS = 65
_SOURCE_REF = {'source_id', 'source_sha256', 'source_event_sha256'}
_BINDING = {'schema_id', 'draft_id', 'draft_version', 'draft_sha256',
    'source_sha256', 'source_event_sha256', 'extraction_sha256',
    'definition_sha256', 'overlay_sha256', 'candidate_sha256'}
INPUT_FIELDS = {'schema_id', 'id', 'idempotency_key', 'period', 'business_id',
    'draft_id', 'draft_sha256', 'policy_sha256', 'source_commit', 'purpose', 'consent'}


def _facts(event):
    return {k: deepcopy(v) for k, v in event['details'].items() if k != 'event_runtime_sha256'}


def _event(row):
    value = dict(row)
    if type(value.get('seq')) is not int or value['seq'] < 1:
        raise ValueError('CONTROL_AUTHORING_EVENT_SEQUENCE_INVALID')
    if type(value['details']) is not dict:
        value['details'] = json.loads(value['details'])
    body = {key: value[key] for key in ('record_id', 'kind', 'actor', 'time', 'details', 'previous')}
    if sha256_bytes(canonical_bytes(body)) != value['digest']:
        raise ValueError('CONTROL_AUTHORING_EVENT_BINDING_CHANGED')
    return value


def validate_source(value):
    c.exact(value, {'format', 'text', 'origin', 'selected_scope'}, 'CONTROL_AUTHORING_SOURCE_FIELDS')
    if value['format'] != 'text/plain; charset=utf-8':
        raise ValueError('CONTROL_AUTHORING_FORMAT_UNSUPPORTED_PASTE_SELECTED_TEXT')
    c.text(value['text'], MAX_SOURCE_BYTES, 'CONTROL_AUTHORING_TEXT_REQUIRED')
    if len(value['text'].encode('utf-8')) > MAX_SOURCE_BYTES:
        raise ValueError('CONTROL_AUTHORING_SOURCE_BYTE_BOUND_NO_TRUNCATION')
    c.text(value['selected_scope'], 512, 'CONTROL_AUTHORING_SELECTED_SCOPE_REQUIRED')
    origin = value['origin']
    c.exact(origin, {'kind', 'label', 'edition', 'rights'}, 'CONTROL_AUTHORING_ORIGIN_FIELDS')
    if origin['kind'] not in {'USER_PASTED', 'PUBLISHER_EXCERPT', 'MODEL_RECONSTRUCTED', 'SYNTHETIC'}:
        raise ValueError('CONTROL_AUTHORING_ORIGIN_INVALID')
    for key in ('label', 'rights'):
        c.text(origin[key], 512, 'CONTROL_AUTHORING_ORIGIN_REQUIRED')
    if origin['edition'] is not None:
        c.text(origin['edition'], 128, 'CONTROL_AUTHORING_EDITION_INVALID')
    # Source is carried by the existing canonical JSON journal and API.
    # Reject unsupported representations before writing; never normalize the
    # purported original or change its byte digest to make it admissible.
    try:
        canonical_bytes(value)
    except CanonicalError as exc:
        if str(exc) == 'JSON_TEXT_NOT_NFC':
            raise ValueError('CONTROL_AUTHORING_SOURCE_NFC_REQUIRED_NO_NORMALIZATION') from exc
        raise
    return deepcopy(value)


def _source_ref(value):
    c.exact(value, _SOURCE_REF, 'CONTROL_AUTHORING_SOURCE_REFERENCE_FIELDS')
    admin._id(value['source_id'])
    for key in ('source_sha256', 'source_event_sha256'):
        c.digest(value[key])
    return value


def _source_event(db, ref, actor):
    _source_ref(ref)
    row = db.execute('SELECT * FROM events WHERE kind=? AND digest=?',
                     (SOURCE_KIND, ref['source_event_sha256'])).fetchone()
    if row is None:
        raise ValueError('CONTROL_AUTHORING_SOURCE_NOT_RETAINED')
    event = _event(row); facts = _facts(event)
    source = validate_source(facts['source'])
    if (event['actor'] != actor or facts['source_id'] != ref['source_id'] or
            sha256_bytes(source['text'].encode('utf-8')) != ref['source_sha256']):
        raise ValueError('CONTROL_AUTHORING_SOURCE_OWNER_OR_BYTES_CHANGED')
    return event


def retain_authoring_source(store, principal, source):
    principal = admin._principal(principal); source = validate_source(source)
    identifier = 'SOURCE-' + uuid.uuid4().hex.upper()
    digest = sha256_bytes(source['text'].encode('utf-8'))
    with store.write() as db:
        store.event(db, None, SOURCE_KIND, principal['id'], {
            'source_id': identifier, 'source': source, 'source_sha256': digest,
            'source_authenticity': 'DECLARED_NOT_INDEPENDENTLY_VERIFIED'})
        event = _event(db.execute('SELECT * FROM events WHERE seq=last_insert_rowid()').fetchone())
    return {'source_ref': {'source_id': identifier, 'source_sha256': digest,
                           'source_event_sha256': event['digest']}, 'source': source,
            'source_authenticity': 'DECLARED_NOT_INDEPENDENTLY_VERIFIED', 'automatic_retry': False}


def validate_extraction(value, source):
    c.exact(value, {'method', 'version', 'source_sha256', 'clauses', 'unreadable'},
            'CONTROL_AUTHORING_EXTRACTION_FIELDS')
    raw = source['text'].encode('utf-8')
    if (value['method'] != 'DIRECT_UTF8_TEXT' or type(value['version']) is not int or
            value['version'] != 1 or value['source_sha256'] != sha256_bytes(raw)):
        raise ValueError('CONTROL_AUTHORING_EXTRACTION_IDENTITY_CHANGED')
    clauses = value['clauses']
    if type(clauses) is not list or not 1 <= len(clauses) <= 32:
        raise ValueError('CONTROL_AUTHORING_CLAUSE_BOUND')
    cursor = 0; seen = set()
    for clause in clauses:
        c.exact(clause, {'id', 'start_byte', 'end_byte'}, 'CONTROL_AUTHORING_CLAUSE_FIELDS')
        admin._id(clause['id'])
        start, end = clause['start_byte'], clause['end_byte']
        if (clause['id'] in seen or type(start) is not int or type(end) is not int or
                start != cursor or not start < end <= len(raw)):
            raise ValueError('CONTROL_AUTHORING_CLAUSE_COVERAGE_INCOMPLETE')
        raw[:start].decode('utf-8'); raw[start:end].decode('utf-8'); raw[end:].decode('utf-8')
        seen.add(clause['id']); cursor = end
    if cursor != len(raw):
        raise ValueError('CONTROL_AUTHORING_CLAUSE_COVERAGE_INCOMPLETE')
    if type(value['unreadable']) is not list or len(value['unreadable']) > 16:
        raise ValueError('CONTROL_AUTHORING_UNREADABLE_BOUND')
    for row in value['unreadable']:
        c.exact(row, {'location', 'reason'}, 'CONTROL_AUTHORING_UNREADABLE_FIELDS')
        c.text(row['location'], 256, 'CONTROL_AUTHORING_UNREADABLE_LOCATION')
        c.text(row['reason'], 512, 'CONTROL_AUTHORING_UNREADABLE_REASON')
    return deepcopy(value)


def _dispositions(value, extraction, definition):
    if type(value) is not list or len(value) != len(extraction['clauses']):
        raise ValueError('CONTROL_AUTHORING_DISPOSITION_COVERAGE_INCOMPLETE')
    clauses = {row['id'] for row in extraction['clauses']}; seen = set()
    controls = {row['id'] for row in admin.compose_definition(definition)['controls']}
    for row in value:
        c.exact(row, {'clause_id', 'state', 'control_ids', 'note'}, 'CONTROL_AUTHORING_DISPOSITION_FIELDS')
        if row['clause_id'] not in clauses or row['clause_id'] in seen:
            raise ValueError('CONTROL_AUTHORING_DISPOSITION_COVERAGE_INCOMPLETE')
        seen.add(row['clause_id'])
        if row['state'] not in {'INTERPRETED', 'EXCLUDED', 'UNSUPPORTED', 'UNRESOLVED'}:
            raise ValueError('CONTROL_AUTHORING_DISPOSITION_STATE')
        ids = row['control_ids']
        if (type(ids) is not list or len(ids) > 32 or any(type(v) is not str for v in ids) or
                len(set(ids)) != len(ids) or set(ids) - controls or
                (row['state'] == 'INTERPRETED' and not ids)):
            raise ValueError('CONTROL_AUTHORING_DISPOSITION_CONTROL_BINDING')
        c.text(row['note'], 512, 'CONTROL_AUTHORING_DISPOSITION_NOTE_REQUIRED')
    return deepcopy(value)


def _draft_rows(db, draft_id):
    admin._id(draft_id)
    rows = db.execute('SELECT * FROM events WHERE kind=? AND json_extract(details,\'$.draft_id\')=? ORDER BY seq LIMIT ?',
                      (DRAFT_KIND, draft_id, admin.MAX_HISTORY + 1)).fetchall()
    if len(rows) > admin.MAX_HISTORY:
        raise ValueError('CONTROL_AUTHORING_HISTORY_BOUND')
    return [_event(row) for row in rows]


def validate_draft(value, source):
    c.exact(value, {'schema_id', 'draft_id', 'draft_version', 'owner_id', 'prior_draft_sha256',
        'definition', 'source_ref', 'extraction', 'clause_dispositions'}, 'CONTROL_AUTHORING_DRAFT_FIELDS')
    if value['schema_id'] != DRAFT_SCHEMA or len(canonical_bytes(value)) > MAX_DRAFT_BYTES:
        raise ValueError('CONTROL_AUTHORING_DRAFT_BOUND_OR_SCHEMA')
    admin._id(value['draft_id']); c.identifier(value['owner_id'])
    if type(value['draft_version']) is not int or not 1 <= value['draft_version'] <= admin.MAX_HISTORY:
        raise ValueError('CONTROL_AUTHORING_DRAFT_VERSION')
    if value['prior_draft_sha256'] is not None:
        c.digest(value['prior_draft_sha256'])
    _source_ref(value['source_ref'])
    if value['source_ref']['source_sha256'] != sha256_bytes(source['text'].encode('utf-8')):
        raise ValueError('CONTROL_AUTHORING_SOURCE_OWNER_OR_BYTES_CHANGED')
    admin.validate_definition(value['definition'])
    extraction = validate_extraction(value['extraction'], source)
    _dispositions(value['clause_dispositions'], extraction, value['definition'])
    return deepcopy(value)


def validate_context(context):
    """File-only authentication of scoped retained events, not whole-ledger replay."""
    c.exact(context, {'source_event', 'draft_event'}, 'CONTROL_AUTHORING_CONTEXT_FIELDS')
    source_event = _event(context['source_event']); draft_event = _event(context['draft_event'])
    source_facts, draft = _facts(source_event), _facts(draft_event)
    source = validate_source(source_facts['source'])
    if source_facts.get('source_sha256') != sha256_bytes(source['text'].encode('utf-8')):
        raise ValueError('CONTROL_AUTHORING_SOURCE_OWNER_OR_BYTES_CHANGED')
    validate_draft(draft, source)
    if (source_event['kind'] != SOURCE_KIND or draft_event['kind'] != DRAFT_KIND or
            source_event['record_id'] is not None or draft_event['record_id'] is not None or
            source_event['actor'] != draft['owner_id'] or draft_event['actor'] != draft['owner_id'] or
            source_event['seq'] >= draft_event['seq'] or
            draft['source_ref'] != {'source_id': source_facts['source_id'],
                'source_sha256': sha256_bytes(source['text'].encode('utf-8')),
                'source_event_sha256': source_event['digest']}):
        raise ValueError('CONTROL_AUTHORING_CONTEXT_BINDING_CHANGED')
    return source, draft


def context_for(store, db, draft_id, draft_sha256, actor, *, require_current=True):
    c.digest(draft_sha256); rows = _draft_rows(db, draft_id)
    matching = [row for row in rows if sha256_bytes(canonical_bytes(_facts(row))) == draft_sha256]
    if len(matching) != 1 or matching[0]['actor'] != actor:
        raise ValueError('CONTROL_AUTHORING_DRAFT_NOT_FOUND_OR_OWNER_CHANGED')
    if require_current and matching[0]['digest'] != rows[-1]['digest']:
        raise ValueError('CONTROL_AUTHORING_DRAFT_CHANGED')
    draft = _facts(matching[0])
    source_event = _source_event(db, draft['source_ref'], actor)
    context = {'source_event': source_event, 'draft_event': matching[0]}
    validate_context(context)
    return context


def binding(context):
    source, draft = validate_context(context)
    return {'schema_id': BINDING_SCHEMA, 'draft_id': draft['draft_id'],
        'draft_version': draft['draft_version'], 'draft_sha256': sha256_bytes(canonical_bytes(draft)),
        'source_sha256': sha256_bytes(source['text'].encode('utf-8')),
        'source_event_sha256': context['source_event']['digest'],
        'extraction_sha256': sha256_bytes(canonical_bytes(draft['extraction'])),
        'definition_sha256': sha256_bytes(canonical_bytes(draft['definition'])),
        'overlay_sha256': sha256_bytes(canonical_bytes(draft['definition']['overlay'])),
        'candidate_sha256': admin.profile_digest(admin.compose_definition(draft['definition']))}


def validate_binding(value):
    c.exact(value, _BINDING, 'CONTROL_AUTHORING_BINDING_FIELDS')
    if value['schema_id'] != BINDING_SCHEMA:
        raise ValueError('CONTROL_AUTHORING_BINDING_SCHEMA')
    admin._id(value['draft_id'])
    if type(value['draft_version']) is not int or value['draft_version'] < 1:
        raise ValueError('CONTROL_AUTHORING_DRAFT_VERSION')
    for key in _BINDING - {'schema_id', 'draft_id', 'draft_version'}:
        c.digest(value[key])
    return value


def _public(context, review=None):
    source, draft = validate_context(context)
    result = deepcopy(draft)
    result.update(draft_sha256=sha256_bytes(canonical_bytes(draft)),
        binding=binding(context), source=source,
        review_status=review['review_status'] if review else 'NOT_PERFORMED',
        reviews=deepcopy(review['reviews']) if review else [], automatic_retry=False)
    return result


def save_authoring_draft(store, principal, definition, *, source_ref, extraction,
                         clause_dispositions, expected_draft_sha256=None, draft_id=None):
    principal = admin._principal(principal); definition = admin.validate_definition(definition)
    if (draft_id is None) != (expected_draft_sha256 is None):
        raise ValueError('CONTROL_AUTHORING_EXPLICIT_SUCCESSOR_REQUIRED')
    identifier = 'DRAFT-' + uuid.uuid4().hex.upper() if draft_id is None else admin._id(draft_id)
    with store.write() as db:
        if draft_id is None:
            population = db.execute("SELECT COUNT(DISTINCT json_extract(details,'$.draft_id')) "
                "FROM events WHERE kind=? AND actor=?", (DRAFT_KIND, principal['id'])).fetchone()[0]
            if population >= MAX_DRAFTS:
                raise ValueError('CONTROL_AUTHORING_DRAFT_LIMIT_REVISE_EXISTING')
        source_event = _source_event(db, source_ref, principal['id'])
        rows = _draft_rows(db, identifier)
        if rows:
            prior = _facts(rows[-1])
            if (prior['owner_id'] != principal['id'] or
                    sha256_bytes(canonical_bytes(prior)) != expected_draft_sha256):
                raise ValueError('CONTROL_AUTHORING_DRAFT_CHANGED')
        elif draft_id is not None:
            raise ValueError('CONTROL_AUTHORING_DRAFT_NOT_FOUND_OR_OWNER_CHANGED')
        draft = {'schema_id': DRAFT_SCHEMA, 'draft_id': identifier, 'draft_version': len(rows) + 1,
            'owner_id': principal['id'], 'prior_draft_sha256': expected_draft_sha256,
            'definition': definition, 'source_ref': deepcopy(source_ref), 'extraction': deepcopy(extraction),
            'clause_dispositions': deepcopy(clause_dispositions)}
        validate_draft(draft, _facts(source_event)['source'])
        store.event(db, None, DRAFT_KIND, principal['id'], draft)
        draft_event = _event(db.execute('SELECT * FROM events WHERE seq=last_insert_rowid()').fetchone())
    return _public({'source_event': source_event, 'draft_event': draft_event})


def get_authoring_draft(store, principal, draft_id, *, draft_sha256=None):
    principal = admin._principal(principal)
    with closing(store.connect()) as db:
        db.execute('BEGIN')
        rows = _draft_rows(db, draft_id)
        if not rows:
            raise ValueError('CONTROL_AUTHORING_DRAFT_NOT_FOUND_OR_OWNER_CHANGED')
        selected = draft_sha256 or sha256_bytes(canonical_bytes(_facts(rows[-1])))
        context = context_for(store, db, draft_id, selected, principal['id'], require_current=draft_sha256 is None)
        review = preview_binding(store, db, context, principal['id'], require_current=False)
    return _public(context, review)


def preview_authoring_controls(store, principal, draft_id, draft_sha256, **options):
    principal = admin._principal(principal)
    with closing(store.connect()) as db:
        db.execute('BEGIN')
        context = context_for(store, db, draft_id, draft_sha256, principal['id'])
        _, draft = validate_context(context)
    return admin.preview_controls(store, principal, draft['definition'],
        authoring_context=context, **options)


def list_authoring_drafts(store, principal):
    principal = admin._principal(principal)
    with closing(store.connect()) as db:
        # Project one head per draft inside SQLite; do not load unbounded history.
        rows = db.execute("SELECT * FROM events WHERE seq IN (SELECT MAX(seq) FROM events "
            "WHERE kind=? AND actor=? GROUP BY json_extract(details,'$.draft_id')) "
            "ORDER BY seq DESC LIMIT ?", (DRAFT_KIND, principal['id'], MAX_DRAFTS + 1))
        selected = {}
        for row in rows:
            event = _event(row); draft = _facts(event)
            if draft['draft_id'] in selected:
                continue
            if len(selected) == MAX_DRAFTS:
                raise ValueError('CONTROL_AUTHORING_DRAFT_LIST_BOUND')
            selected[draft['draft_id']] = {'draft_id': draft['draft_id'],
                'draft_sha256': sha256_bytes(canonical_bytes(draft)),
                'draft_version': draft['draft_version'], 'title': draft['definition']['baseline']['title']}
    return {'drafts': list(selected.values()), 'automatic_retry': False}


def preview_binding(store, db, context, actor, *, require_current=True):
    result = binding(context)
    current = context_for(store, db, result['draft_id'], result['draft_sha256'], actor,
                          require_current=require_current)
    if current != context:
        raise ValueError('CONTROL_AUTHORING_DRAFT_CHANGED')
    reviews = []
    exists = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='assisted_jobs'").fetchone()
    if exists:
        rows = db.execute("SELECT * FROM assisted_jobs WHERE parent_id=? "
            "AND json_extract(input,'$.schema_id')=? AND json_extract(input,'$.draft_sha256')=? "
            "ORDER BY rowid LIMIT 33", (result['draft_id'], REQUEST, result['draft_sha256']))
        from .assisted_pipeline import scope_current
        for row in rows:
            value = json.loads(row['input'])
            if value.get('schema_id') != REQUEST or value.get('draft_sha256') != result['draft_sha256']:
                continue
            if len(reviews) == 32:
                raise ValueError('CONTROL_AUTHORING_REVIEW_POPULATION_BOUND')
            retained = json.loads(row['result']) if row['result'] else None
            policy = json.loads(row['policy']); current_scope = scope_current(store, db, row)
            reviews.append({'record_id': row['record_id'], 'state': row['state'],
                'role': policy['authoring_role'], 'policy_id': policy['id'],
                'policy_version': policy['version'], 'policy_sha256': sha256_bytes(row['policy']),
                'provider_profile_sha256': policy['provider_profile_sha256'],
                'draft_sha256': value['draft_sha256'], 'current_scope': current_scope,
                'result_sha256': sha256_bytes(row['result']) if row['result'] else None,
                'status': retained['status'] if retained else 'NOT_PERFORMED',
                'current_applicability': 'CURRENT' if current_scope else 'STALE_OR_REVOKED',
                'semantic_truth': 'NOT_ESTABLISHED', 'activation_authority': 'NONE'})
    result['reviews'] = reviews
    result['review_status'] = ('PERFORMED_WITH_LIMITS' if any(
        row['state'] == 'COMPLETE' and row['status'] == 'REFERENCE_BOUND_PROPOSAL' and row['current_scope'] for row in reviews)
        else 'NO_CURRENT_VALID_REVIEW' if reviews else 'NOT_PERFORMED')
    return result


def legacy_policy(policy):
    value = deepcopy(policy)
    value.pop('purpose', None); value.pop('authoring_role', None)
    value['parent_profiles'] = value.pop('draft_profiles', None)
    value['schema_id'] = 'control-anchor.cog02-policy.v2'
    return value


def validate_policy(policy):
    from . import assisted_fidelity as fidelity
    if type(policy) is not dict or policy.get('schema_id') != POLICY:
        raise ValueError('CONTROL_AUTHORING_POLICY_SCHEMA')
    if policy.get('purpose') != PURPOSE or policy.get('authoring_role') not in {'INTERPRETER', 'CHALLENGE'}:
        raise ValueError('CONTROL_AUTHORING_POLICY_PURPOSE')
    if 'parent_profiles' in policy or 'draft_profiles' not in policy:
        raise ValueError('CONTROL_AUTHORING_DRAFT_SCOPE_REQUIRED')
    fidelity.validate_policy(legacy_policy(policy))
    if set(policy['selectors']) != {'source', 'evidence', 'requirements'}:
        raise ValueError('CONTROL_AUTHORING_ORIGINAL_AND_PROPOSAL_REQUIRED')
    return deepcopy(policy)


def artifacts(context, policy):
    source, draft = validate_context(context); validate_policy(policy)
    profile = admin.compose_definition(draft['definition'])
    proposal = {'controls': profile['controls'], 'applicability': profile['applicability'],
        'local_refinement': draft['definition']['overlay'], 'selected_scope': source['selected_scope'],
        'extraction': draft['extraction'], 'clause_dispositions': draft['clause_dispositions'],
        'definition_sha256': sha256_bytes(canonical_bytes(draft['definition']))}
    return {'source': source['text'].encode('utf-8'), 'evidence': canonical_bytes(proposal),
            'requirements': canonical_bytes(policy['control_assertions'])}


def authorize(store, db, actor, value, *, required_consent=True, require_current=True):
    from .assisted_pipeline import enabled, current_policy
    from .feedback_pipeline import principal
    from .linux_store import ServiceError
    from .provider_contract import configured_profile
    enabled(store); principal(store, actor, {'custodian'})
    c.exact(value, INPUT_FIELDS, 'CONTROL_AUTHORING_REVIEW_REQUEST_FIELDS')
    if (value['schema_id'] != REQUEST or value['purpose'] != PURPOSE or
            value['consent'] is not required_consent):
        raise ServiceError('CONTROL_AUTHORING_EXPLICIT_REVIEW_CONSENT_REQUIRED', 403)
    for key in ('id', 'idempotency_key', 'period', 'business_id'):
        c.identifier(value[key])
    if value['source_commit'] != store.config['source_commit']:
        raise ServiceError('ASSISTED_SOURCE_BINDING_MISMATCH')
    context = context_for(store, db, value['draft_id'], value['draft_sha256'], actor,
                          require_current=require_current)
    _, draft = validate_context(context)
    population = db.execute("SELECT record_id FROM assisted_jobs WHERE parent_id=? "
        "AND json_extract(input,'$.schema_id')=? AND json_extract(input,'$.draft_sha256')=? "
        "ORDER BY rowid LIMIT 33", (value['draft_id'], REQUEST, value['draft_sha256'])).fetchall()
    if len(population) > 32 or len(population) == 32 and value['id'] not in {row[0] for row in population}:
        raise ServiceError('CONTROL_AUTHORING_REVIEW_POPULATION_BOUND', 413)
    policy = current_policy(db, value['policy_sha256']); validate_policy(policy)
    if actor not in policy['caller_ids'] or draft['definition']['baseline']['id'] not in policy['draft_profiles']:
        raise ServiceError('CONTROL_AUTHORING_POLICY_SCOPE_DENIED', 403)
    configured_profile(store.config, policy['provider_profile_sha256'])
    analytical = db.execute('SELECT body FROM profiles WHERE id=? ORDER BY version DESC LIMIT 1',
                            (policy['analytical_profile_id'],)).fetchone()
    if not analytical or json.loads(analytical['body']).get('ucc_plan') != policy['ucc_plan']:
        raise ServiceError('ASSISTED_ANALYTICAL_PROFILE_CHANGED')
    if value['period'] != 'CONTROL-AUTHORING' or value['business_id'] != draft['definition']['baseline']['id']:
        raise ServiceError('CONTROL_AUTHORING_RECORD_SCOPE_CHANGED')
    view = c.make_view(artifacts(context, policy), parent_binding=binding(context), policy=policy)
    c.verify_view(view)
    # This is a typed draft target, not a row in requests or a completed employee event.
    target = {'id': draft['draft_id'], 'period': value['period'], 'business_id': value['business_id']}
    return target, policy, view


def preview_review(store, principal, draft_id, draft_sha256, policy_sha256):
    principal = admin._principal(principal)
    with closing(store.connect()) as db:
        db.execute('BEGIN')
        context = context_for(store, db, draft_id, draft_sha256, principal['id'])
        _, draft = validate_context(context)
        identifier = 'CONTROL-REVIEW-' + uuid.uuid4().hex
        value = {'schema_id': REQUEST, 'id': identifier, 'idempotency_key': identifier,
            'period': 'CONTROL-AUTHORING', 'business_id': draft['definition']['baseline']['id'],
            'draft_id': draft_id, 'draft_sha256': draft_sha256, 'policy_sha256': policy_sha256,
            'source_commit': store.config['source_commit'], 'purpose': PURPOSE, 'consent': False}
        _, policy, view = authorize(store, db, principal['id'], value, required_consent=False)
        c.build_prompt(view, policy)
    return {'request': value, 'request_sha256': sha256_bytes(canonical_bytes(value)),
        'authoring_binding': binding(context), 'role': policy['authoring_role'],
        'authority_effect': 'NONE', 'dispatch_authorized': False, 'automatic_retry': False}


def retained_context(store, db, value, actor):
    return context_for(store, db, value['draft_id'], value['draft_sha256'], actor, require_current=False)


def verify_packet(packet):
    if packet.get('schema_id') != PACKET or 'authoring_context' not in packet:
        raise ValueError('CONTROL_AUTHORING_VALIDATION_CONTEXT_REQUIRED')
    context = packet['authoring_context']; expected = binding(context)
    if packet['parent_binding'] != expected:
        raise ValueError('CONTROL_AUTHORING_BINDING_CHANGED')
    if c.make_view(artifacts(context, packet['policy']), parent_binding=expected,
                   policy=packet['policy']) != packet['view']:
        raise ValueError('CONTROL_AUTHORING_VIEW_CHANGED')
    from .assisted_verification import PACKET as legacy
    result = dict(packet, schema_id=legacy); result.pop('authoring_context')
    return result


def role_session_binding(value, policy, view, request, runtime_identity, actor):
    from .provider_contract import validate_profile, validate_request_authorization
    validate_policy(policy); c.verify_view(view)
    provider = validate_profile(runtime_identity['provider_profile'])
    validate_request_authorization(provider, request.get('provider_authorization'))
    provider_sha = sha256_bytes(canonical_bytes(provider))
    if (runtime_identity['provider_mode'] != 'CONFIGURED_PROVIDER' or
            value['schema_id'] != REQUEST or value['purpose'] != PURPOSE or value['consent'] is not True or
            value['id'] != request['id'] or value['draft_id'] != view['parent_binding']['draft_id'] or
            value['draft_sha256'] != view['parent_binding']['draft_sha256'] or
            provider_sha != policy['provider_profile_sha256'] or actor not in policy['caller_ids'] or
            value['policy_sha256'] != sha256_bytes(canonical_bytes(policy)) or
            request['profile'] != policy['analytical_profile_id']):
        raise ValueError('CONTROL_AUTHORING_ROLE_SESSION_BINDING_CHANGED')
    return {'binding_version': 2, 'record_kind': 'CONTROL_AUTHORING_REVIEW',
        'session_id': value['id'], 'role': policy['authoring_role'], 'purpose': PURPOSE,
        'source_commit': runtime_identity['source_commit'], 'authoring_binding': deepcopy(view['parent_binding']),
        'requested_by': actor, 'policy_sha256': value['policy_sha256'], 'policy_version': policy['version'],
        'role_instruction_version': policy['schema_id'],
        'instructions_sha256': sha256_bytes(request['prompt'].encode('utf-8')),
        'permitted_input_sha256': sha256_bytes(request['source'].encode('utf-8')),
        'request_sha256': sha256_bytes(canonical_bytes(request)),
        'view_sha256': sha256_bytes(canonical_bytes(view)), 'provider_profile_sha256': provider_sha,
        'model_identity': {'adapter': provider['adapter'], 'model': provider['model'],
            'runtime': deepcopy(provider['runtime']), 'strength': 'CONFIGURED_PROFILE_IDENTITY_NOT_RUNTIME_ATTESTATION'},
        'input_selection': list(policy['selectors']), 'maximum_scope_bytes': policy['max_scope_bytes'],
        'configured_limits': deepcopy(provider['limits']), 'limits_are_not_measured_resource_use': True,
        'capabilities': ['SCOPED_TEXT_PROPOSAL'], 'authority_effect': 'NONE',
        'independence': 'Separate job and context; shared model weights are not independent-model corroboration.'}


def verify_export_scope(evidence, record, request):
    """No synthetic employee parent: independently rebuild the typed draft view."""
    context = evidence['authoring_context']; source, draft = validate_context(context)
    value, policy, view = evidence['input'], evidence['policy'], evidence['view']
    c.exact(value, INPUT_FIELDS, 'CONTROL_AUTHORING_REVIEW_REQUEST_FIELDS')
    validate_policy(policy); c.verify_view(view)
    bound = binding(context)
    if (value['schema_id'] != REQUEST or value['purpose'] != PURPOSE or value['consent'] is not True or
            value['draft_id'] != draft['draft_id'] or value['draft_sha256'] != bound['draft_sha256'] or
            evidence['parent_id'] != draft['draft_id'] or evidence['actor'] != draft['owner_id'] or
            record['actor'] != draft['owner_id'] or record['actor'] not in policy['caller_ids'] or
            value['id'] != record['id'] or value['idempotency_key'] != request['idempotency_key'] or
            value['period'] != record['period'] or value['period'] != 'CONTROL-AUTHORING' or
            value['business_id'] != record['business_id'] or value['business_id'] != draft['definition']['baseline']['id'] or
            value['business_id'] not in policy['draft_profiles'] or not policy['enabled'] or
            value['source_commit'] != record['runtime_identity']['source_commit'] or
            value['policy_sha256'] != sha256_bytes(canonical_bytes(policy)) or
            request['profile'] != policy['analytical_profile_id'] or record['profile'].get('ucc_plan') != policy['ucc_plan'] or
            policy['provider_profile_sha256'] != sha256_bytes(canonical_bytes(record['runtime_identity']['provider_profile'])) or
            view['parent_binding'] != bound or
            c.make_view(artifacts(context, policy), parent_binding=bound, policy=policy) != view):
        raise ValueError('CONTROL_AUTHORING_EXPORT_SCOPE_CHANGED')
    return {'id': draft['draft_id']}


def bind_record_profile(store, db, record_id, actor, profile, *, purpose='ADMISSION'):
    """Link the admitted profile to its actual activation, without copying source."""
    digest = admin.profile_digest(profile)
    rows = admin._revision_rows(db, profile['id'])
    revision = next((r for r in reversed(rows)
        if r['details']['effective_profile_sha256'] == digest), None)
    if revision is None or 'authoring' not in revision['details']:
        return
    if purpose not in {'ADMISSION', 'REASSESSMENT'}:
        raise ValueError('CONTROL_AUTHORING_PROFILE_PURPOSE_INVALID')
    store.event(db, record_id, 'CONTROL_AUTHORING_PROFILE_BOUND', actor, {
        'purpose': purpose, 'profile_sha256': digest,
        'revision_event_sha256': revision['digest'],
        'revision_sha256': revision['details']['revision_sha256'],
        'authoring_binding': deepcopy(revision['details']['authoring']['binding'])})


def collect_profile_contexts(db, record):
    links = [event for event in record['events'] if event['kind'] == 'CONTROL_AUTHORING_PROFILE_BOUND']
    if not links:
        return
    contexts = []
    for link in links:
        digest = _facts(link)['revision_event_sha256']
        if any(item['digest'] == digest for item in contexts):
            continue
        row = db.execute('SELECT * FROM events WHERE digest=?', (digest,)).fetchone()
        if row is None:
            raise ValueError('CONTROL_AUTHORING_ACTIVATION_MISSING')
        contexts.append(_event(row))
    record['control_authoring_contexts'] = contexts


def verify_profile_contexts(record):
    """Scoped activation/source evidence; historical exports keep their meaning."""
    links = [event for event in record['events'] if event['kind'] == 'CONTROL_AUTHORING_PROFILE_BOUND']
    if not links:
        if 'control_authoring_contexts' in record:
            raise ValueError('CONTROL_AUTHORING_UNBOUND_EXPORT_CONTEXT')
        return
    contexts = record.get('control_authoring_contexts')
    if type(contexts) is not list or not 1 <= len(contexts) <= len(links):
        raise ValueError('CONTROL_AUTHORING_EXPORT_CONTEXT_MISSING')
    by_digest = {}
    for row in contexts:
        event = _event(row); revision = _facts(event)
        if event['digest'] in by_digest or event['kind'] not in admin.REVISION_KINDS:
            raise ValueError('CONTROL_AUTHORING_ACTIVATION_INVALID')
        body = dict(revision); revision_sha = body.pop('revision_sha256')
        if sha256_bytes(canonical_bytes(body)) != revision_sha or 'authoring' not in revision:
            raise ValueError('CONTROL_AUTHORING_ACTIVATION_INVALID')
        context = revision['authoring']['context']; _, draft = validate_context(context)
        expected = binding(context); retained = revision['authoring']['binding']
        if (draft['definition'] != revision['definition'] or
                any(retained.get(key) != value for key, value in expected.items()) or
                event['actor'] != draft['owner_id'] or event['seq'] <= context['draft_event']['seq']):
            raise ValueError('CONTROL_AUTHORING_ACTIVATION_BINDING_CHANGED')
        by_digest[event['digest']] = event
    used = set()
    for link in links:
        value = _facts(link)
        c.exact(value, {'purpose', 'profile_sha256', 'revision_event_sha256',
                        'revision_sha256', 'authoring_binding'}, 'CONTROL_AUTHORING_PROFILE_LINK_FIELDS')
        event = by_digest.get(value['revision_event_sha256'])
        if event is None:
            raise ValueError('CONTROL_AUTHORING_ACTIVATION_MISSING')
        revision = _facts(event); used.add(event['digest'])
        profiles = ([record['profile']] if value['purpose'] == 'ADMISSION' else
            [e['details']['reassessment_profile'] for e in record['events']
             if e['kind'] == 'BUSINESS_REASSESSMENT_RECORDED'] if value['purpose'] == 'REASSESSMENT' else [])
        if (not any(admin.profile_digest(p) == value['profile_sha256'] for p in profiles) or
                value['profile_sha256'] != revision['effective_profile_sha256'] or
                value['revision_sha256'] != revision['revision_sha256'] or
                value['authoring_binding'] != revision['authoring']['binding'] or
                link['seq'] <= event['seq']):
            raise ValueError('CONTROL_AUTHORING_PROFILE_LINK_CHANGED')
    if used != set(by_digest):
        raise ValueError('CONTROL_AUTHORING_UNBOUND_EXPORT_CONTEXT')


def cancel_review(store, principal, record_id):
    principal = admin._principal(principal); c.identifier(record_id)
    from .feedback_pipeline import principal as current_principal
    from .linux_store import ServiceError
    current_principal(store, principal['id'], {'custodian'})
    with store.lock, closing(store.connect()) as db:
        job = db.execute('SELECT actor,input FROM assisted_jobs WHERE record_id=?', (record_id,)).fetchone()
        if not job or job['actor'] != principal['id'] or json.loads(job['input']).get('schema_id') != REQUEST:
            raise ServiceError('CONTROL_AUTHORING_REVIEW_NOT_FOUND', 404)
        # Existing owner/state check rejects dispatched/uncertain work, without resend.
        return store.cancel(principal['id'], record_id)


def review_policy_options(store, principal, draft_id, draft_sha256):
    """Current configured authoring choices; discovery grants no dispatch."""
    principal = admin._principal(principal)
    from .feedback_pipeline import principal as current_principal
    from .assisted_pipeline import enabled
    from .linux_store import ServiceError
    current_principal(store, principal['id'], {'custodian'})
    with closing(store.connect()) as db:
        context_for(store, db, draft_id, draft_sha256, principal['id'])
    enabled(store)
    with closing(store.connect()) as db:
        rows = db.execute('SELECT p.digest,p.body FROM assisted_policies p WHERE NOT EXISTS '
            '(SELECT 1 FROM assisted_policies newer WHERE newer.id=p.id AND newer.version>p.version) '
            'ORDER BY p.id LIMIT 33').fetchall()
    if len(rows) > 32:
        raise ServiceError('CONTROL_AUTHORING_POLICY_OPTIONS_BOUND', 422)
    options = []; unavailable = []
    for row in rows:
        policy = json.loads(row['body'])
        if policy.get('schema_id') != POLICY or principal['id'] not in policy.get('caller_ids', []):
            continue
        validate_policy(policy)
        try:
            # Use the actual non-consenting consumer, including current draft,
            # provider/plan, population and prompt bounds; never dispatch here.
            preview_review(store, principal, draft_id, draft_sha256, row['digest'])
        except (ValueError, ServiceError) as exc:
            code = str(exc)
            if re.fullmatch(r'FIDELITY_CONTEXT_UPPER_BOUND_EXCEEDED_NO_TRUNCATION:[0-9]+>4096',code):
                code = 'FIDELITY_CONTEXT_UPPER_BOUND_EXCEEDED_NO_TRUNCATION'
            if code not in {'ASSISTED_POLICY_DISABLED','ASSISTED_POLICY_EXPIRED',
                    'CONTROL_AUTHORING_POLICY_SCOPE_DENIED','CONFIGURED_PROVIDER_CHOICE_NOT_BOUND',
                    'ASSISTED_ANALYTICAL_PROFILE_CHANGED','CONTROL_AUTHORING_REVIEW_POPULATION_BOUND',
                    'ASSISTED_SCOPE_INCOMPLETE_OVERSIZED_NO_TRUNCATION',
                    'FIDELITY_CONTEXT_UPPER_BOUND_EXCEEDED_NO_TRUNCATION'}:
                raise
            unavailable.append({'id':policy['id'],'reason':code})
            continue
        options.append({'id':policy['id'],'version':policy['version'],
            'policy_sha256':row['digest'],'role':policy['authoring_role'],
            'provider_profile_sha256':policy['provider_profile_sha256'],
            'analytical_profile_id':policy['analytical_profile_id']})
    result = {'source_commit':store.config['source_commit'],'draft_id':draft_id,
        'draft_sha256':draft_sha256,'policies':options,'unavailable':unavailable,
        'dispatch_authorized':False,'automatic_retry':False}
    if len(canonical_bytes(result)) > 32768:
        raise ServiceError('CONTROL_AUTHORING_POLICY_OPTIONS_BOUND', 422)
    return result


def inspect_review(store, principal, record_id):
    """Inspect retained authoring intent even after policy revocation; no resend."""
    principal = admin._principal(principal); c.identifier(record_id)
    from .feedback_pipeline import principal as current_principal
    from .linux_store import ServiceError
    current_principal(store, principal['id'], {'custodian'})
    with closing(store.connect()) as db:
        job = db.execute('SELECT actor,input FROM assisted_jobs WHERE record_id=?',(record_id,)).fetchone()
        if not job or job['actor'] != principal['id'] or json.loads(job['input']).get('schema_id') != REQUEST:
            raise ServiceError('CONTROL_AUTHORING_REVIEW_NOT_FOUND',404)
    record = store.get(principal['id'],record_id,requester_only=True)
    review = record.get('assisted_review')
    if review is None:
        # Removing current model configuration must not erase retained review.
        from .assisted_pipeline import inspect as inspect_assisted
        with closing(store.connect()) as db:
            review = inspect_assisted(store,db,record_id)
    selected = {key:deepcopy(review[key]) for key in ('state','parent_id','advisory',
        'advisory_sha256','current_scope','error','role_session')}
    result = {'id':record_id,'state':record['state'],'error':record.get('error'),
              'assisted_review':selected,'advisory_display':'INLINE','automatic_retry':False}
    # Reuse audited Store.get but do not duplicate raw request/provider bytes in
    # the small native readback. Exact bytes remain in custody/export.
    if len(canonical_bytes(result)) > 32768:
        selected['advisory'] = None
        result['advisory_display'] = 'EXCEEDS_INLINE_BOUND_RETAINED'
    if len(canonical_bytes(result)) > 32768:
        raise ServiceError('CONTROL_AUTHORING_REVIEW_DISPLAY_BOUND',413)
    return result
