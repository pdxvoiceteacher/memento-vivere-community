"""Versioned, data-only business policies for the bounded Linux service.

These are synthetic workflow requirements, not sector compliance determinations.
No expression, plugin or code loader is accepted in a policy document.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from jsonschema import Draft202012Validator, FormatChecker
from jsonschema.exceptions import ValidationError
from .canonical import canonical_bytes, sha256_bytes

ACTIVE_PROFILE_SELECTOR = 'ACTIVE-ORGANIZATION-CONTROLS'


def request_matches_frozen_profile(requested, profile):
    """Selector compatibility after the caller authenticates frozen profile bytes.

    This never resolves the currently active definition or authenticates a hash.
    Literal IDs remain exact; only observation-v4 retains its reserved selector.
    """
    return (requested == profile['id'] or
            (profile['schema_id'] == 'control-anchor.linux-profile.v4' and
             requested == ACTIVE_PROFILE_SELECTOR))


PROFILE_SCHEMA = {
    "type": "object", "additionalProperties": False,
    "required": ["schema_id", "id", "version", "effective_from", "approved_by",
                 "applicability", "references", "responsible_roles", "requirements",
                 "retention_days", "coverage", "uncovered_requirements"],
    "properties": {
        "schema_id": {"const": "control-anchor.linux-profile.v1"},
        "id": {"type": "string", "pattern": "^[A-Z][A-Z0-9_-]{0,63}$"},
        "version": {"type": "integer", "minimum": 1},
        "effective_from": {"type": "string", "format": "date-time"},
        "approved_by": {"type": "string", "minLength": 1, "maxLength": 128},
        "applicability": {"type": "string", "minLength": 1, "maxLength": 2048},
        "references": {"type": "array", "maxItems": 20, "items": {"type": "string", "maxLength": 512}},
        "responsible_roles": {"const": ["reviewer", "custodian"]},
        "requirements": {"type": "array", "minItems": 1, "maxItems": 16,
            "items": {"type": "object", "additionalProperties": False,
                "required": ["id", "field", "procedure", "required_role"],
                "properties": {
                    "id": {"type": "string", "pattern": "^[A-Z][A-Z0-9_-]{0,63}$"},
                    "field": {"enum": ["substantiation", "source_version", "change_approval"]},
                    "procedure": {"type": "string", "minLength": 1, "maxLength": 1024},
                    "required_role": {"const": "reviewer"}}}},
        "retention_days": {"type": "integer", "minimum": 0, "maximum": 3650},
        "coverage": {"const": "DECLARED_APPLICATION_PATH_ONLY"},
        "uncovered_requirements": {"type": "array", "minItems": 1,
            "items": {"type": "string", "minLength": 1, "maxLength": 1024}}}}


def observation_compatibility_steps(controls):
    """Exact data-only compatibility definition; scoped assessment is separate.

    This plan authenticates the enabled definition for inherited consumers. It
    must not be mistaken for execution against every unscoped request action.
    """
    from .observation_assessment import validate_observation_controls
    checked = validate_observation_controls(controls)
    steps = [control['procedure'] for control in checked if control['enabled']]
    return steps or [{'id':'NO-CONTROLS-ACTIVE',
        'title':'No organization controls activated','kind':'advisory',
        'phase':'admission','operation':None,'arguments':{'procedure':
            'No business-control criterion is executed by this empty definition. Retain capture and explicit scope limitations.'}}]


def validate_profile(value: Any) -> dict:
    version = value.get('schema_id') if isinstance(value, dict) else None
    governed = version in {'control-anchor.linux-profile.v2', 'control-anchor.linux-profile.v3', 'control-anchor.linux-profile.v4'}
    checked = value
    if governed:
        from .ucc_plan import validate_plan
        extra = {'ucc_plan'} | ({'human_review_required', 'analysis_mode'} if version in {'control-anchor.linux-profile.v3', 'control-anchor.linux-profile.v4'} else set())
        if version == 'control-anchor.linux-profile.v4':extra |= {'business_control_effect', 'controls'}
        if set(value) != set(PROFILE_SCHEMA['required']) | extra:
            raise ValueError('GOVERNED_PROFILE_FIELDS_INVALID')
        validate_plan(value['ucc_plan'])
        if version in {'control-anchor.linux-profile.v3', 'control-anchor.linux-profile.v4'}:
            if type(value['human_review_required']) is not bool or value['analysis_mode'] not in {'CAPTURE_ONLY', 'JOINED'}:
                raise ValueError('PROFILE_REVIEW_OR_ANALYSIS_POLICY_INVALID')
            if version == 'control-anchor.linux-profile.v3' and not value['human_review_required'] and (value['requirements'] or any(s['kind']=='human_procedure' for s in value['ucc_plan']['steps'])):
                raise ValueError('LEGACY_HUMAN_PROCEDURE_REQUIRES_REVIEW')
        if version == 'control-anchor.linux-profile.v4':
            from .observation_assessment import EFFECT, validate_observation_controls
            if value['business_control_effect'] != EFFECT or value['requirements']:
                raise ValueError('OBSERVATION_MODE_OR_LEGACY_REQUIREMENTS_INVALID')
            validate_observation_controls(value['controls'])
            if (value['ucc_plan']['plan_id'] != value['id'] or
                    value['ucc_plan']['version'] != value['version'] or
                    value['ucc_plan']['steps'] != observation_compatibility_steps(value['controls'])):
                raise ValueError('OBSERVATION_COMPATIBILITY_PLAN_MISMATCH')
            # The active data-only definition fits the existing administration
            # import/pipe boundary; no transport limit is raised or truncated.
            if len(canonical_bytes(value))>12*1024:raise ValueError('OBSERVATION_PROFILE_TRANSPORT_BOUND')
        # Version 2 adds executable plans without changing historical v1 bytes.
        checked = dict(value, schema_id='control-anchor.linux-profile.v1')
        for key in extra: checked.pop(key)
        schema = __import__('copy').deepcopy(PROFILE_SCHEMA)
        schema['properties']['requirements']['minItems'] = 0
    else:
        schema = PROFILE_SCHEMA
    try: Draft202012Validator(schema, format_checker=FormatChecker()).validate(checked)
    except ValidationError as exc:
        raise ValueError('PROFILE_SCHEMA_INVALID:'+exc.json_path) from exc
    ids = [r['id'] for r in value['requirements']]
    fields = [r['field'] for r in value['requirements']]
    if len(ids) != len(set(ids)) or len(fields) != len(set(fields)):
        raise ValueError('DUPLICATE_POLICY_REQUIREMENT')
    if governed and set(ids)&{row['id'] for row in value['ucc_plan']['steps']}:
        raise ValueError('DUPLICATE_LEGACY_AND_UCC_CONTROL_ID')
    stamp = datetime.fromisoformat(value['effective_from'].replace('Z', '+00:00'))
    if stamp.utcoffset() != timezone.utc.utcoffset(stamp):
        raise ValueError('POLICY_UTC_REQUIRED')
    # A fresh JSON object prevents caller mutation after validation.
    import json
    return json.loads(canonical_bytes(value))


def profile_digest(value: dict) -> str:
    return sha256_bytes(canonical_bytes(validate_profile(value)))


def assess(profile: dict, evidence: dict, transaction_id: str, *, context=None) -> list[dict]:
    """Presence checks are explicit; a document's truth is a human procedure."""
    profile = validate_profile(profile)
    if profile['schema_id'] == 'control-anchor.linux-profile.v4':
        if type(context) is not dict or context.get('evidence') != evidence:
            raise ValueError('GOVERNED_POLICY_CONTEXT_REQUIRED')
        # The actual v4 assessor evaluates applicability for each retained
        # action and control. Running the compatibility plan here would ignore
        # those scopes and invent a second population of applied findings.
        return []
    governed = profile['schema_id'] in {'control-anchor.linux-profile.v2', 'control-anchor.linux-profile.v3', 'control-anchor.linux-profile.v4'}
    if not governed and set(evidence) - {'substantiation', 'source_version', 'change_approval'}:
        raise ValueError('UNKNOWN_POLICY_EVIDENCE')
    rows = []
    for requirement in profile['requirements']:
        value = evidence.get(requirement['field'])
        if value is not None and (type(value) is not str or not value.strip() or len(value) > 2048):
            raise ValueError('POLICY_EVIDENCE_INVALID')
        rows.append({'transaction_id': transaction_id, 'control_id': requirement['id'],
            'profile_sha256': profile_digest(profile), 'profile_version': profile['version'],
            'result': 'PASS' if value else 'HOLD', 'procedure': requirement['procedure'],
            'observation': 'REQUIRED_REFERENCE_PRESENT_NOT_SUBSTANTIVE_VERIFICATION' if value else 'REQUIRED_REFERENCE_MISSING',
            'evidence_sha256': sha256_bytes(value.encode()) if value else None,
            'human_procedure': 'NOT_EXECUTED', 'required_role': requirement['required_role']})
    if governed:
        from .ucc_plan import execute_plan
        if type(context) is not dict or context.get('evidence') != evidence:
            raise ValueError('GOVERNED_POLICY_CONTEXT_REQUIRED')
        for phase in ('admission','result'):
            for row in execute_plan(profile['ucc_plan'], context, phase=phase):
                rows.append({'transaction_id':transaction_id,'control_id':row['control_id'],
                    'profile_sha256':profile_digest(profile),'profile_version':profile['version'],
                    'result':row['result'],'procedure':row['title'],
                    'observation':row['observation'],'evidence_sha256':sha256_bytes(canonical_bytes(row['input_bindings'])),
                    'human_procedure':'NOT_EXECUTED','required_role':'reviewer',
                    'execution_kind':row['kind'],'ucc_result':row})
    return rows


def assess_observation(profile, context, transaction_id, *, request_sha256,
                       response_sha256, assessor_identity):
    """The same pure assessment is used by previews and persisted observations."""
    from .observation_assessment import assess_observation as implementation
    return implementation(profile, context, transaction_id, request_sha256=request_sha256,
        response_sha256=response_sha256, assessor_identity=assessor_identity)


def no_controls_profile():
    """Exact built-in absence definition, not an activated organization policy.

    The maintained observation startup registers these bytes prospectively in
    the existing profiles/events machinery; callers must not fabricate it after
    admission or substitute it for an older frozen effective profile.
    """
    return validate_profile({'schema_id':'control-anchor.linux-profile.v4',
        'id':'NO-ORGANIZATION-CONTROLS','version':1,'effective_from':'1970-01-01T00:00:00Z',
        'approved_by':'NO_ORGANIZATION_CONTROLS_ACTIVATED',
        'applicability':'Declared monitored channel with no activated organization-control catalog.',
        'references':[],'responsible_roles':['reviewer','custodian'],'requirements':[],
        'retention_days':30,'coverage':'DECLARED_APPLICATION_PATH_ONLY',
        'uncovered_requirements':['No organization business-control criteria have been activated; capture is not a compliance conclusion.'],
        'human_review_required':False,'analysis_mode':'JOINED','business_control_effect':'OBSERVE_AND_REPORT_ONLY',
        'controls':[],'ucc_plan':{'schema_id':'control-anchor.ucc-plan.v1',
            'plan_id':'NO-ORGANIZATION-CONTROLS','version':1,
            'steps':observation_compatibility_steps([])}})


def example_profiles() -> list[dict]:
    common = {'schema_id': 'control-anchor.linux-profile.v1', 'version': 1,
        'effective_from': '2026-01-01T00:00:00Z', 'approved_by': 'SCRIPTED-LOCAL-POLICY-OWNER',
        'references': ['Project policy v1; NIST AI RMF 1.0 mapping concept only; no normative text reproduced'],
        'responsible_roles': ['reviewer', 'custodian'], 'retention_days': 30,
        'coverage': 'DECLARED_APPLICATION_PATH_ONLY',
        'uncovered_requirements': ['Substantive human verification of source truth',
            'Customer-specific legal applicability', 'Other AI channels and independent administrator custody']}
    return [validate_profile(dict(common, id='RECONCILIATION',
        applicability='Synthetic reconciliation-exception draft for one declared application.',
        requirements=[{'id': 'RECON-SUBSTANTIATION', 'field': 'substantiation',
            'procedure': 'Record the substantiation reference and require authenticated review before business closure.', 'required_role': 'reviewer'}])),
        validate_profile(dict(common, id='MANUFACTURING',
        applicability='Synthetic manufacturing quality-document draft; not a validated sector program.',
        requirements=[{'id': 'MFG-SOURCE-VERSION', 'field': 'source_version',
            'procedure': 'Record the controlled source version for reviewer inspection.', 'required_role': 'reviewer'},
            {'id': 'MFG-CHANGE-APPROVAL', 'field': 'change_approval',
            'procedure': 'Record the change-approval reference before authenticated business closure.', 'required_role': 'reviewer'}]))]
