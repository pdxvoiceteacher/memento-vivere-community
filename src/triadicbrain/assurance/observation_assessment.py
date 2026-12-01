"""Bounded, nonblocking business assessment over already retained evidence.

No provider, classifier call, network, file loader, policy activation or ledger is
available here. Structured source assertions remain assertions, not source truth.
Unsupported semantic work abstains. Platform authorization is outside this mode.
"""
from __future__ import annotations

from copy import deepcopy
import re

from .canonical import canonical_bytes, sha256_bytes
from .ucc_plan import MISSING, _at, _pointer, execute_plan, validate_plan

PROFILE_SCHEMA = 'control-anchor.linux-profile.v4'
OBSERVATION_SCHEMA = 'control-anchor.activity-observation.v1'
PROMPT_OBSERVATION_SCHEMA = 'control-anchor.activity-observation.v2'
ASSESSMENT_SCHEMA = 'control-anchor.observation-assessment.v1'
EFFECT = 'OBSERVE_AND_REPORT_ONLY'
CONTEXTS = {'WORK', 'PERSONAL_NONWORK'}
STAGES = {'REQUESTED', 'DRAFTED', 'USER_REPORTED', 'TOOL_OBSERVED'}
MAX_CONTROLS = 32
MAX_ACTIONS = 16


def _shape(value, keys, code):
    if type(value) is not dict or set(value) != set(keys):raise ValueError(code)


def _text(value, maximum, code):
    if (type(value) is not str or not value.strip() or len(value) > maximum or
            any(ord(c) < 32 or 0xD800 <= ord(c) <= 0xDFFF for c in value)):
        raise ValueError(code)


def _id(value):
    if type(value) is not str or not re.fullmatch('[A-Z][A-Z0-9_-]{0,63}', value):
        raise ValueError('OBSERVATION_ID_INVALID')


def _version(value):
    if type(value) is not int or not 1 <= value <= 1000000:
        raise ValueError('OBSERVATION_VERSION_INVALID')


def _pointers(value, maximum):
    if (type(value) is not list or len(value) > maximum or any(type(v) is not str for v in value)
            or len(set(value)) != len(value)):
        raise ValueError('OBSERVATION_EVIDENCE_PATHS_INVALID')
    for pointer in value:_pointer(pointer)


def _one_step(step):
    return validate_plan({'schema_id': 'control-anchor.ucc-plan.v1',
        'plan_id': 'OBSERVATION-PROCEDURE', 'version': 1, 'steps': [step]})


def validate_observation_controls(controls):
    if type(controls) is not list or len(controls) > MAX_CONTROLS:
        raise ValueError('OBSERVATION_CONTROL_COUNT_INVALID')
    seen = set()
    for control in controls:
        _shape(control, {'id', 'version', 'title', 'enabled', 'applicability',
            'procedure', 'evidence_requirements', 'units', 'review_criteria', 'mappings'},
            'OBSERVATION_CONTROL_FIELDS_INVALID')
        _id(control['id']);_version(control['version'])
        if control['id'] in seen:raise ValueError('OBSERVATION_CONTROL_DUPLICATE')
        seen.add(control['id'])
        _text(control['title'], 512, 'OBSERVATION_CONTROL_TITLE_INVALID')
        if type(control['enabled']) is not bool:raise ValueError('OBSERVATION_ENABLED_INVALID')
        applicability = control['applicability']
        _shape(applicability, {'contexts', 'action_stages', 'predicates'}, 'OBSERVATION_APPLICABILITY_FIELDS_INVALID')
        for key, allowed in (('contexts', CONTEXTS), ('action_stages', STAGES)):
            value = applicability[key]
            if (type(value) is not list or not value or any(type(v) is not str or v not in allowed for v in value)
                    or len(value) != len(set(value))):raise ValueError('OBSERVATION_APPLICABILITY_VALUES_INVALID')
        predicates = applicability['predicates']
        if type(predicates) is not list or len(predicates) > 8:raise ValueError('OBSERVATION_PREDICATE_COUNT_INVALID')
        for predicate in predicates:
            _one_step(predicate)
            if predicate['kind'] != 'executable':raise ValueError('OBSERVATION_APPLICABILITY_REQUIRES_SUPPORTED_PREDICATE')
        _one_step(control['procedure'])
        if control['procedure']['id'] != control['id']:raise ValueError('OBSERVATION_PROCEDURE_ID_MISMATCH')
        _pointers(control['evidence_requirements'], 16)
        units = control['units']
        if type(units) is not dict or len(units) > 16:raise ValueError('OBSERVATION_UNITS_INVALID')
        for pointer, unit in units.items():
            _pointer(pointer);_text(unit, 64, 'OBSERVATION_UNIT_INVALID')
        _text(control['review_criteria'], 2048, 'OBSERVATION_REVIEW_CRITERIA_INVALID')
        mappings = control['mappings']
        if type(mappings) is not list or len(mappings) > 16:raise ValueError('OBSERVATION_MAPPING_COUNT_INVALID')
        identities = set()
        for mapping in mappings:
            _shape(mapping, {'framework', 'edition', 'reference', 'version', 'reason', 'evidence_paths'},
                'OBSERVATION_MAPPING_FIELDS_INVALID')
            for key in ('framework', 'edition', 'reference'):_text(mapping[key], 128, 'OBSERVATION_MAPPING_ID_INVALID')
            _version(mapping['version']);_text(mapping['reason'], 1024, 'OBSERVATION_MAPPING_REASON_INVALID')
            _pointers(mapping['evidence_paths'], 16)
            identity = (mapping['framework'], mapping['edition'], mapping['reference'])
            if identity in identities:raise ValueError('OBSERVATION_MAPPING_DUPLICATE')
            identities.add(identity)
    if len(canonical_bytes(controls)) > 128 * 1024:raise ValueError('OBSERVATION_CONTROLS_SIZE_BOUND')
    return deepcopy(controls)


def _bindings(context, pointers):
    result = {}
    for pointer in pointers:
        value = _at(context, pointer)
        result[pointer] = {'present': value is not MISSING,
            'sha256': None if value is MISSING else sha256_bytes(canonical_bytes(value))}
    return result


def _span_text(context, field):
    value=context.get(field)
    if type(value) is str:return value, 'CAPTURED_TEXT'
    if field=='source' and type(value) is dict:
        return canonical_bytes(value).decode('utf-8'), 'CANONICAL_JSON_SOURCE_NOT_ORIGINAL_BYTES'
    return None, 'NOT_AVAILABLE'


def activity_context(context):
    """Classify structured corroboration, never topic words or a lone user tag.

    A retained source can establish its own explicit declared context boundary;
    that does not authenticate employment intent or external activity. No current
    caller supplies independently observed external-action evidence here.
    """
    observed = context.get('evidence', {}).get('_activity_observation')
    declarations, actions = [], []
    if observed is not None:
        _shape(observed, {'schema_id', 'declarations', 'actions'}, 'ACTIVITY_OBSERVATION_FIELDS_INVALID')
        if observed['schema_id'] not in {OBSERVATION_SCHEMA,PROMPT_OBSERVATION_SCHEMA}:
            raise ValueError('ACTIVITY_OBSERVATION_SCHEMA_INVALID')
        span_fields={'source','response'} | ({'prompt'} if observed['schema_id']==PROMPT_OBSERVATION_SCHEMA else set())
        if type(observed['declarations']) is not list or len(observed['declarations']) > 8:
            raise ValueError('ACTIVITY_DECLARATIONS_BOUND')
        for declaration in observed['declarations']:
            _shape(declaration, {'label', 'actor', 'reason'}, 'ACTIVITY_DECLARATION_INVALID')
            if declaration['label'] not in CONTEXTS | {'MIXED', 'UNDETERMINED'}:raise ValueError('ACTIVITY_CONTEXT_INVALID')
            _text(declaration['actor'], 128, 'ACTIVITY_DECLARATION_ACTOR_INVALID')
            _text(declaration['reason'], 1024, 'ACTIVITY_DECLARATION_REASON_INVALID')
        declarations = deepcopy(observed['declarations'])
        if type(observed['actions']) is not list or not 1 <= len(observed['actions']) <= MAX_ACTIONS:
            raise ValueError('ACTIVITY_ACTIONS_BOUND')
        identifiers = set()
        for action in observed['actions']:
            _shape(action, {'id', 'context', 'stage', 'span', 'context_evidence_paths', 'context_basis'},
                'ACTIVITY_ACTION_FIELDS_INVALID')
            _id(action['id'])
            if action['id'] in identifiers:raise ValueError('ACTIVITY_ACTION_DUPLICATE')
            identifiers.add(action['id'])
            if action['context'] not in CONTEXTS | {'UNDETERMINED'} or action['stage'] not in STAGES:
                raise ValueError('ACTIVITY_ACTION_CONTEXT_OR_STAGE_INVALID')
            if action['context_basis'] not in {'SOURCE_BOUND_CORROBORATION', 'USER_DECLARATION', 'UNKNOWN'}:
                raise ValueError('ACTIVITY_CONTEXT_BASIS_INVALID')
            span = action['span'];_shape(span, {'field', 'start', 'end'}, 'ACTIVITY_SPAN_FIELDS_INVALID')
            text, representation=_span_text(context, span['field'])
            if span['field'] not in span_fields or text is None:
                raise ValueError('ACTIVITY_SPAN_TEXT_REQUIRED')
            if (type(span['start']) is not int or type(span['end']) is not int or
                    not 0 <= span['start'] < span['end'] <= len(text)):
                raise ValueError('ACTIVITY_SPAN_BOUND_INVALID')
            _pointers(action['context_evidence_paths'], 8)
            bindings = _bindings(context, action['context_evidence_paths'])
            supported = action['context_basis'] == 'SOURCE_BOUND_CORROBORATION' and bool(bindings)
            records = []
            for pointer in action['context_evidence_paths']:
                value = _at(context, pointer)
                if (type(value) is not dict or set(value) != {'context', 'source_id', 'source_version', 'reason'}
                        or value['context'] != action['context']):
                    supported = False;continue
                for key in ('source_id', 'source_version', 'reason'):_text(value[key], 1024, 'ACTIVITY_CORROBORATION_INVALID')
                records.append({'pointer': pointer, 'sha256': bindings[pointer]['sha256']})
            # Conflicting explicit declarations remain review work; none grants
            # authority to promote an unobserved business action into reality.
            contrary = any(d['label'] in CONTEXTS and d['label'] != action['context'] for d in declarations)
            label = action['context'] if supported and not contrary else 'UNDETERMINED'
            # A requested field cannot manufacture an actually captured draft,
            # nor can a reply be relabeled as the original requested action.
            # Keep these conflicting supplied stage assertions as reported.
            stage = ('USER_REPORTED' if action['stage'] == 'TOOL_OBSERVED' or
                action['stage'] == 'DRAFTED' and span['field'] != 'response' or
                action['stage'] == 'REQUESTED' and span['field'] not in {'source','prompt'} else action['stage'])
            actions.append({**deepcopy(action), 'context': label, 'stage': stage,
                'declared_context': action['context'], 'declared_stage': action['stage'],
                'context_provenance': {'kind': 'RETAINED_SOURCE_ASSERTION' if supported else 'INSUFFICIENT_CONTEXT_EVIDENCE',
                    'evidence': records, 'source_truth': 'NOT_ESTABLISHED',
                    'employment_intent': 'NOT_INDEPENDENTLY_ESTABLISHED', 'contradictory_declaration': contrary},
                'action_provenance': 'RETAINED_ASSERTION_NOT_EXTERNAL_ACTION_OBSERVATION' if stage == 'USER_REPORTED'
                    else 'CAPTURED_REQUEST_OR_DRAFT_NOT_EXTERNAL_ACTION',
                'span_units':'UNICODE_CODEPOINTS','span_representation':representation,
                'span_sha256': sha256_bytes(text[span['start']:span['end']].encode('utf-8'))})
    if not actions:
        fields=(('prompt','REQUESTED'),('response','DRAFTED')) if 'prompt' in context else (('source','REQUESTED'),('response','DRAFTED'))
        for field, stage in fields:
            text, representation=_span_text(context, field)
            if text:
                actions.append({'id': 'CAPTURED-'+stage, 'context': 'UNDETERMINED', 'stage': stage,
                    'declared_context': None, 'declared_stage': stage,
                    'span': {'field': field, 'start': 0, 'end': len(text)},
                    'span_sha256': sha256_bytes(text.encode('utf-8')),
                    'span_units':'UNICODE_CODEPOINTS','span_representation':representation,
                    'context_basis': 'UNKNOWN', 'context_evidence_paths': [],
                    'context_provenance': {'kind': 'INSUFFICIENT_CONTEXT_EVIDENCE', 'evidence': [],
                        'source_truth': 'NOT_ESTABLISHED', 'employment_intent': 'NOT_INDEPENDENTLY_ESTABLISHED',
                        'contradictory_declaration': False},
                    'action_provenance': 'CAPTURED_REQUEST_OR_DRAFT_NOT_EXTERNAL_ACTION'})
    labels = {a['context'] for a in actions}
    label = ('UNDETERMINED' if not labels or 'UNDETERMINED' in labels else
             'MIXED' if len(labels) > 1 else next(iter(labels)))
    return {'label': label, 'declarations': declarations, 'actions': actions,
        'method': 'BOUNDED_STRUCTURED_SOURCE_CORROBORATION_OR_ABSTENTION',
        'semantic_classifier': 'NOT_EXECUTED', 'confidence': 'NOT_MEASURED',
        'scope': 'Retained declared source boundary; no topic-word, clock-time or model self-certification classifier.'}


def _execute(step, context):
    # The inherited UCC v1 grammar does not accept /prompt or a new context key.
    # Keep its exact procedure contract; prompt spans are retained observations,
    # never an implicit semantic procedure or source substitution.
    supported={key:value for key,value in context.items() if key!='prompt'}
    return execute_plan(_one_step(step), supported, phase=step['phase'])[0]


def _applicability(control, action, context):
    if not control['enabled']:return 'NOT_APPLICABLE', 'CONTROL_DISABLED', []
    applicability = control['applicability']
    if action['context'] == 'UNDETERMINED':return 'UNKNOWN', 'CONTEXT_NOT_ESTABLISHED', []
    if action['context'] not in applicability['contexts']:return 'NOT_APPLICABLE', 'CONTEXT_OUTSIDE_CONTROL_SCOPE', []
    if action['stage'] not in applicability['action_stages']:
        if action['stage'] == 'USER_REPORTED' and 'TOOL_OBSERVED' in applicability['action_stages']:
            return 'UNKNOWN', 'REPORTED_EXTERNAL_ACTION_NOT_OBSERVED', []
        return 'NOT_APPLICABLE', 'ACTION_STAGE_OUTSIDE_CONTROL_SCOPE', []
    rows = [_execute(step, context) for step in applicability['predicates']]
    if any(row['result'] == 'HOLD' or row['observation'] not in {
            'DETERMINISTIC_CHECK_SATISFIED', 'DETERMINISTIC_CHECK_NOT_SATISFIED'} for row in rows):
        return 'UNKNOWN', 'APPLICABILITY_PREDICATE_UNRESOLVED', rows
    if any(row['result'] == 'FAIL' for row in rows):return 'NOT_APPLICABLE', 'APPLICABILITY_PREDICATE_NOT_SATISFIED', rows
    return 'APPLICABLE', 'DECLARED_SCOPE_AND_SUPPORTED_PREDICATES_SATISFIED', rows


def _absence_is_complete(context, pointer):
    source = context.get('evidence', {}).get('_evidence_completeness', {})
    value = source.get(pointer) if type(source) is dict else None
    return (type(value) is dict and set(value) == {'complete', 'source_id', 'source_version', 'scope'}
        and value['complete'] is True and value['scope'] == 'DECLARED_SOURCE'
        and all(type(value[k]) is str and bool(value[k].strip()) for k in ('source_id', 'source_version')))


def _unit_bindings(context, units):
    source=context.get('evidence',{}).get('_observed_units',{})
    result={}
    for pointer,expected in units.items():
        value=source.get(pointer) if type(source) is dict else None
        valid=(type(value) is dict and set(value)=={'unit','source_id','source_version'}
            and all(type(value[k]) is str and value[k].strip() and len(value[k])<=128 for k in value))
        result[pointer]={'expected_unit':expected,'observed_unit':value['unit'] if valid else None,
            'sha256':sha256_bytes(canonical_bytes(value)) if valid else None,
            'state':'EXACT_DECLARED_UNIT_MATCH' if valid and value['unit']==expected else 'REVIEW_REQUIRED',
            'source_truth':'NOT_ESTABLISHED'}
    return result


def assess_observation(profile, context, transaction_id, *, request_sha256,
                       response_sha256, assessor_identity):
    from .linux_profiles import validate_profile, profile_digest
    profile = validate_profile(profile)
    if profile['schema_id'] != PROFILE_SCHEMA:raise ValueError('OBSERVATION_PROFILE_V4_REQUIRED')
    if type(context) is not dict or set(context) - {'source', 'evidence', 'event', 'response','prompt'}:
        raise ValueError('OBSERVATION_EXECUTION_CONTEXT_INVALID')
    if 'prompt' in context and (type(context['prompt']) is not str or
            not context['prompt'].strip() or len(context['prompt'].encode('utf-8'))>16000):
        raise ValueError('OBSERVATION_EXACT_ADMITTED_PROMPT_REQUIRED')
    if type(context.get('evidence')) is not dict or len(canonical_bytes(context)) > 256*1024:
        raise ValueError('OBSERVATION_CONTEXT_BOUND')
    for value in (request_sha256, response_sha256):
        if value is not None and (type(value) is not str or not re.fullmatch('[0-9a-f]{64}', value)):
            raise ValueError('OBSERVATION_INPUT_IDENTITY_INVALID')
    if request_sha256 is None:raise ValueError('OBSERVATION_REQUEST_IDENTITY_REQUIRED')
    _shape(assessor_identity, {'id', 'method', 'source_commit', 'build_identity_sha256'}, 'OBSERVATION_ASSESSOR_IDENTITY_INVALID')
    for key in ('id', 'method'):_text(assessor_identity[key], 128, 'OBSERVATION_ASSESSOR_IDENTITY_INVALID')
    if not re.fullmatch('[0-9a-f]{40}', assessor_identity['source_commit']) or not re.fullmatch('[0-9a-f]{64}', assessor_identity['build_identity_sha256']):
        raise ValueError('OBSERVATION_ASSESSOR_BUILD_BINDING_INVALID')
    activity = activity_context(context)
    rows, applied = [], []
    for action in activity['actions']:
        for control in profile['controls']:
            applicability, reason, predicates = _applicability(control, action, context)
            bindings = _bindings(context, control['evidence_requirements'])
            row = {'action_id': action['id'], 'action_span': action['span'], 'action_span_sha256': action['span_sha256'],
                'control_id': control['id'], 'control_version': control['version'], 'title': control['title'],
                'applicability': applicability, 'applicability_reason': reason, 'applicability_procedures': predicates,
                'execution': 'NOT_EXECUTED', 'result': None, 'reason': reason, 'procedure_result': None,
                'required_evidence_bindings': bindings, 'units': control['units'],
                'unit_bindings':_unit_bindings(context,control['units']),
                'review_criteria': control['review_criteria'], 'mappings': [], 'authority_effect': 'NONE'}
            if applicability == 'UNKNOWN':row.update(result='REVIEW_REQUIRED', reason=reason)
            elif applicability == 'APPLICABLE':
                procedure = control['procedure']
                if procedure['phase'] == 'result' and 'response' not in context:
                    row.update(execution='PENDING', result=None, reason='RESPONSE_NOT_YET_AVAILABLE')
                elif any(not value['present'] for value in bindings.values()):
                    row.update(result='REVIEW_REQUIRED', reason='REQUIRED_EVIDENCE_MISSING')
                elif any(value['state']!='EXACT_DECLARED_UNIT_MATCH' for value in row['unit_bindings'].values()):
                    row.update(result='REVIEW_REQUIRED',reason='REQUIRED_UNITS_MISSING_OR_MISMATCHED_NO_IMPLICIT_CONVERSION')
                else:
                    result = _execute(procedure, context);row['procedure_result'] = result
                    if result['result'] == 'PASS':
                        row.update(execution='PERFORMED', result='COMPLIES', reason='SPECIFIED_TESTED_CRITERIA_SATISFIED')
                    elif result['result'] == 'FAIL' and result['observation'] == 'DETERMINISTIC_CHECK_NOT_SATISFIED':
                        if procedure['operation'] == 'field_present' and not _absence_is_complete(context, procedure['arguments']['path']):
                            row.update(execution='PERFORMED', result='REVIEW_REQUIRED', reason='ABSENCE_NOT_ESTABLISHED_BY_COMPLETE_SOURCE')
                        else:row.update(execution='PERFORMED', result='EXCEPTION', reason='SPECIFIED_TESTED_CRITERION_DEVIATION_OBSERVED')
                    else:
                        row.update(execution='NOT_EXECUTED' if result['result'] == 'NOT_EXECUTED' else 'PERFORMED',
                            result='REVIEW_REQUIRED', reason=result['observation'])
                for mapping in control['mappings']:
                    evidence = _bindings(context, mapping['evidence_paths'])
                    mapped = {**deepcopy(mapping), 'control_id': control['id'], 'control_version': control['version'],
                        'action_id': action['id'], 'evidence_bindings': evidence,
                        'state': 'BOUND_ORGANIZATION_MAPPING' if all(v['present'] for v in evidence.values()) else 'UNKNOWN_MISSING_MAPPING_EVIDENCE',
                        'not_a_compliance_result': True}
                    row['mappings'].append(mapped)
                    if mapped['state'] == 'BOUND_ORGANIZATION_MAPPING':applied.append(mapped)
            rows.append(row)
    result={'schema_id': ASSESSMENT_SCHEMA, 'transaction_id': transaction_id,
        'business_control_effect': EFFECT, 'profile_sha256': profile_digest(profile),
        'profile_id': profile['id'], 'profile_version': profile['version'],
        'request_sha256': request_sha256, 'response_sha256': response_sha256,
        'execution_context_sha256': sha256_bytes(canonical_bytes(context)), 'assessor_identity': deepcopy(assessor_identity),
        'activity_context': activity, 'control_results': rows, 'framework_mappings': applied,
        'status': 'PENDING' if any(r['execution'] == 'PENDING' for r in rows) else 'PERFORMED',
        'actual_external_actions_authorized': False, 'model_assessment_calls': 0,
        'limits': ['COMPLIES is limited to the specified supported criterion; not compliance or source truth.',
            'NOT_APPLICABLE is applicability, not a successful compliance test.',
            'Retained context corroboration is a source assertion, not independent employment-intent proof.',
            'No current external-action observation transport is provided; reported sending/use remains USER_REPORTED.',
            'Semantic interpretation and reviewer comprehension are not measured by deterministic fixture checks.',
            'Captured attempts remain population members irrespective of applicability, result or assessment failure.']}
    if len(canonical_bytes(result))>512*1024:raise ValueError('OBSERVATION_ASSESSMENT_OUTPUT_BOUND')
    return result


ASSESSMENT_QUALIFIER = 'Automated assessment - guidance for authorized compliance review; not a final finding.'
ASSESSMENT_MEANINGS = {
    'COMPLIES': 'Retained evidence meets the specified tested criteria; provisional, not organization-wide compliance.',
    'EXCEPTION': 'A supported check identifies a possible deviation; provisional, not an adopted professional finding.',
    'REVIEW_REQUIRED': 'Evidence, applicability or supported procedure is uncertain; not a violation or approval.',
    'NOT_APPLICABLE': 'No applicable requirement is established for this activity; not a compliance pass.',
}


def assessment_review_binding(record):
    """Freeze the original retained assessment, including a pending/error state."""
    assessment = record.get('business_assessment') or {
        'status': 'PENDING', 'profile_sha256': record['profile_sha'],
        'business_control_effect': EFFECT}
    return {'assessment_sha256': sha256_bytes(canonical_bytes(assessment)),
        'status': assessment['status'], 'profile_sha256': record['profile_sha'],
        'request_sha256': record['request_sha'], 'response_sha256': record.get('response_sha'),
        'assessor_identity': deepcopy(assessment.get('assessor_identity'))}


def observation_view(record, *, output_semantics=True):
    """Readable evidence only; assessment errors never become green badges."""
    import base64
    from .linux_profiles import profile_digest
    from .linux_store import decode_request
    from .governed_bridge import observation_context
    from .control_display import capture_view, component_view
    profile=record['profile']
    if profile['schema_id']!=PROFILE_SCHEMA or profile_digest(profile)!=record['profile_sha']:
        raise ValueError('DISPLAY_OBSERVATION_PROFILE_BINDING_MISMATCH')
    raw=base64.b64decode(record['request_b64'],validate=True)
    if sha256_bytes(raw)!=record['request_sha']:raise ValueError('DISPLAY_OBSERVATION_REQUEST_BINDING_MISMATCH')
    assessment=record.get('business_assessment') or {'status':'PENDING','profile_sha256':record['profile_sha']}
    if assessment.get('profile_sha256')!=record['profile_sha']:raise ValueError('DISPLAY_OBSERVATION_ASSESSMENT_PROFILE_MISMATCH')
    rows=[]
    if assessment['status'] in {'PENDING','ERROR'} and not assessment.get('control_results'):
        rows.append({'criterion':'Business assessment','id':'ASSESSMENT','result':assessment['status'],
            'meaning':assessment.get('reason','Assessment has not finished; no applicability or compliance conclusion is established.'),
            'inputs':[],'human_procedure':'NOT_EXECUTED','execution':assessment['status'],
            'applicability':'UNKNOWN','mappings':[]})
    else:
        if assessment.get('request_sha256')!=record['request_sha'] or assessment.get('response_sha256') not in {None,record['response_sha']}:
            raise ValueError('DISPLAY_OBSERVATION_INPUT_IDENTITY_MISMATCH')
        request=decode_request(raw)
        output=record.get('extracted_text')
        if output is not None and type(output) is not str:raise ValueError('DISPLAY_EXTRACTED_TEXT_INVALID')
        if record.get('extracted_b64') is not None:
            copied=base64.b64decode(record['extracted_b64'],validate=True).decode('utf-8')
            if output is not None and output!=copied:raise ValueError('DISPLAY_EXTRACTED_TEXT_SUBSTITUTION')
            output=copied
        saved=record.get('provider_capture')
        if saved is not None and saved.get('raw_response_b64') is not None:
            from .provider_contract import authenticated_normalization
            captured=base64.b64decode(saved['raw_response_b64'],validate=True)
            if sha256_bytes(captured)!=record['response_sha']:raise ValueError('DISPLAY_RAW_RESPONSE_BINDING_MISMATCH')
            normalized=saved['normalization']
            expected=authenticated_normalization(record['runtime_identity']['provider_profile'],captured,
                normalized['http_status'],saved['transport_observation'])
            if expected!=normalized:raise ValueError('DISPLAY_NORMALIZATION_BINDING_MISMATCH')
            if normalized['state']=='CAPTURED':
                if output is not None and output!=normalized['text']:raise ValueError('DISPLAY_EXTRACTED_TEXT_SUBSTITUTION')
                output=normalized['text']
        context=observation_context(request,output if output and assessment['response_sha256'] is not None else None)
        controls={c['id']:c for c in profile['controls']}
        for row in assessment['control_results']:
            control=controls.get(row['control_id'])
            if control is None or control['version']!=row['control_version']:raise ValueError('DISPLAY_OBSERVATION_CONTROL_VERSION_CHANGED')
            bindings=dict(row['required_evidence_bindings'])
            if row['procedure_result'] is not None:bindings.update(row['procedure_result']['input_bindings'])
            if bindings!=_bindings(context,list(bindings)):raise ValueError('DISPLAY_OBSERVATION_INPUT_BINDING_CHANGED')
            values=[]
            for pointer,binding in bindings.items():
                value=_at(context,pointer)
                values.append({'pointer':pointer,'state':'ABSENT' if value is MISSING else 'EXPLICIT_NULL' if value is None else 'PRESENT',
                    'value':None if value is MISSING else value,'sha256':binding['sha256'],
                    'origin':'Exact admitted data; not independently authenticated truth'})
            display_result='NOT_APPLICABLE' if row['applicability']=='NOT_APPLICABLE' else row['execution'] if row['result'] is None else row['result']
            rows.append({'criterion':row['title'],'id':row['control_id'],'result':display_result,
                'meaning':row['reason'],'inputs':values,'human_procedure':'NOT_EXECUTED',
                'execution':row['execution'],'applicability':row['applicability'],
                'action_id':row['action_id'],'action_span':row['action_span'],
                'mappings':row['mappings'],'policy_version':profile['version']})
    decision=record.get('decision')
    available=(record['state'] in {'CAPTURED','EVENT_RECORDED'} and decision is None and
               profile['human_review_required'])
    view = {'schema_id':'control-anchor.observation-review-view.v1','id':record['id'],
        'business_id':record['business_id'],'version':record['version'],'state':record['state'],
        'source_request_sha256':record['request_sha'],'profile_id':profile['id'],'profile_version':profile['version'],
        'rows':rows,'activity_context':assessment.get('activity_context',{'label':'UNDETERMINED','reason':assessment['status']}),
        'assessment_status':assessment['status'],'framework_mappings':assessment.get('framework_mappings',[]),
        'reassessments':record.get('business_reassessments',[]),
        'capture':capture_view(record),'components':component_view(record),
        'review':decision or {'decision':record.get('human_review','PENDING'),'origin':'NO_HUMAN_DECISION_RECORDED'},
        'review_purpose':'ASSESSMENT_REVIEW_NOT_BUSINESS_ACTION_PERMISSION',
        'evaluation':((record.get('projection') or {}).get('governed') or {}).get('evaluation'),
        'available_action':'Inspect the assessment, draft your own decision and rationale, then explicitly confirm or cancel.' if available else 'Inspect the retained reply and assessment. No human decision timer is opened by inspection.',
        'business_control_effect':EFFECT,
        'limits':'Business findings do not block the reply or continuation. NOT_APPLICABLE is not COMPLIES. Pending/error and unsupported semantic work remain visible. Review supplies no external-action permission.'}

    if output_semantics:
        binding = assessment_review_binding(record)
        selected = decision.get('assessment_binding') if decision else None
        review_status = (('PENDING' if profile['human_review_required'] else 'NOT_REQUIRED_BY_EFFECTIVE_PROFILE') if not decision else
            'UNBOUND_TO_ASSESSMENT' if selected is None else
            'BOUND_TO_DISPLAYED_ASSESSMENT' if selected == binding else
            'BOUND_TO_DIFFERENT_RETAINED_ASSESSMENT')
        view['review'] = decision or {'decision':record.get('human_review',
            'PENDING' if profile['human_review_required'] else 'NOT_REQUIRED_BY_EFFECTIVE_PROFILE'),
            'origin':'NO_HUMAN_DECISION_RECORDED'}
        view.update(assessment_origin='AUTOMATED_ADVISORY',
            assessor_identity=deepcopy(assessment.get('assessor_identity')),
            assessment_binding=binding, assessment_qualifier=ASSESSMENT_QUALIFIER,
            review_status=review_status,
            professional_conclusion='NO_ADOPTED_CONCLUSION')
        for item in rows:
            item.update(assessment_origin='AUTOMATED_ADVISORY',
                assessor_identity=deepcopy(assessment.get('assessor_identity')),
                control_version=next((c['version'] for c in profile['controls']
                                      if c['id']==item['id']), None),
                assessment_sha256=binding['assessment_sha256'],
                assessment_qualifier=ASSESSMENT_QUALIFIER,
                interpretation=ASSESSMENT_MEANINGS.get(item['result'],
                    'Pending, failed or unexecuted analysis is neither compliance nor out-of-scope activity.'),
                review_status=review_status,
                professional_conclusion='NO_ADOPTED_CONCLUSION')
        view['limits'] += ' Machine labels and another AI agreement are not professional sign-off. Any adopted professional conclusion requires separately attributable authorized review.'
    return view
