"""Connect Linux custody to the vendored canonical/evaluation implementations.

This module makes no model request. Provider execution has its own durable
custody receipt. The inherited captured adapter handles only the separately
bound semantic representation; its no-provider receipt is scoped to that step.
"""
from __future__ import annotations

import base64
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import unicodedata

from .canonical import canonical_bytes, sha256_bytes, read_ordinary_bytes
from .ucc_plan import validate_plan, plan_digest, execute_plan

SCHEMA = 'control-anchor.governed-admission.v1'
MAX_ANALYSIS_BYTES = 32 * 1024 * 1024


def _timestamp(value):
    if type(value) is not str or not value.endswith('Z'):
        raise ValueError('GOVERNED_UTC_EVENT_TIME_REQUIRED')
    stamp = datetime.fromisoformat(value.replace('Z', '+00:00'))
    if stamp.utcoffset() != timezone.utc.utcoffset(stamp):
        raise ValueError('GOVERNED_UTC_EVENT_TIME_REQUIRED')
    return value


def validate_governance(value, *, privacy_policy_id):
    fields = {'schema_id', 'task_consent', 'privacy_policy_id', 'source_event_time', 'processing_kind'}
    if type(value) is not dict:
        raise ValueError('EXPLICIT_TASK_GOVERNANCE_REQUIRED')
    version = value.get('schema_id')
    if version == 'control-anchor.task-governance.v2':
        fields = fields | {'analysis'}
    if set(value) != fields or version not in {'control-anchor.task-governance.v1', 'control-anchor.task-governance.v2'}:
        raise ValueError('EXPLICIT_TASK_GOVERNANCE_REQUIRED')
    if value['task_consent'] is not True or value['privacy_policy_id'] != privacy_policy_id:
        raise ValueError('GOVERNED_CONSENT_OR_POLICY_MISMATCH')
    if value['processing_kind'] not in {'MODEL_TASK', 'NON_MODEL_EVENT'}:
        raise ValueError('GOVERNED_PROCESSING_KIND_UNSUPPORTED')
    _timestamp(value['source_event_time'])
    if version == 'control-anchor.task-governance.v2':
        validate_analysis_options(value['analysis'])
    return value


def validate_analysis_options(value, *, bundle=None):
    """Expose the existing engines as bounded data, never an executable plugin.

    The population is a caller-declared hypothesis set, not measured probability.
    AHA must bind this request's actual grounding before durable admission.
    """
    if type(value) is not dict:
        raise ValueError('ANALYSIS_OPTIONS_CONTRACT_INVALID')
    fields = {'schema_id', 'aha_case', 'ucm_hypotheses'}
    if value.get('schema_id') == 'control-anchor.analysis-options.v2':
        fields.add('retrosynthesis')
    if (set(value) != fields or value.get('schema_id') not in {'control-anchor.analysis-options.v1', 'control-anchor.analysis-options.v2'}
            or len(canonical_bytes(value)) > 16000):
        raise ValueError('ANALYSIS_OPTIONS_CONTRACT_INVALID')
    hypotheses = value['ucm_hypotheses']
    if hypotheses is not None:
        if type(hypotheses) is not list or not 1 <= len(hypotheses) <= 32:
            raise ValueError('ANALYSIS_HYPOTHESIS_POPULATION_INVALID')
        from coherence.totality.ucm import AXES, CONTEXT_FIELDS, build_ucm_state
        build_ucm_state(run_id='VALIDATION', candidate_id='VALIDATION',
            expected_context={k: '0'*64 for k in CONTEXT_FIELDS},
            axes={k: 0.0 for k in AXES}, uncertainty=1.0, source_ref_count=0,
            unsupported_claim_ids=[], hypotheses=hypotheses)
    if value['aha_case'] is not None:
        from coherence.totality.aha import _exact_case_shape, evaluate_structural_aha
        _exact_case_shape(value['aha_case'])
        if bundle is not None:
            evaluate_structural_aha(value['aha_case'], grounding_bundle=bundle,
                run_id='VALIDATION', candidate_id='VALIDATION', candidate_sha256='0'*64)
    if value.get('retrosynthesis') is not None:
        from coherence.totality.retrosynthesis import validate_proposal
        validate_proposal(value['retrosynthesis'], grounding_bundle=bundle)
    return value


def source_context(request, response=None):
    source = request['source']
    try:
        from .linux_store import wire_object
        source = wire_object(source.encode('utf-8'))
    except (ValueError, UnicodeError):
        # Text remains text; malformed JSON is not repaired into a structured input.
        pass
    context = {'source': source, 'evidence': request['evidence']}
    if request.get('event') is not None:
        context['event'] = request['event']
    if response is not None:
        context['response'] = response
    return context


def observation_context(request, response=None):
    """V4-only context binds the actual current admitted prompt separately.

    The legacy source_context and its hashes are unchanged. Prior conversation
    remains the explicit Sonya effective request; it is not inferred here.
    """
    context=source_context(request,response)
    prompt=request.get('prompt')
    if type(prompt) is not str or not prompt.strip() or len(prompt.encode('utf-8'))>16000:
        raise ValueError('OBSERVATION_EXACT_ADMITTED_PROMPT_REQUIRED')
    return dict(context,prompt=prompt)


def _prepare_admission(request, *, privacy_policy_id, model_identity, plan, non_model_event,
                       business_control_effect=None):
    """Call the actual AEGIS input gate before custody admits model dispatch."""
    governance = validate_governance(request.get('governance'), privacy_policy_id=privacy_policy_id)
    if non_model_event:
        if governance['processing_kind']!='NON_MODEL_EVENT' or type(request.get('event')) is not dict:
            raise ValueError('NON_MODEL_EVENT_CONTEXT_REQUIRED')
        from .linux_store import wire_object
        if wire_object(request['source'].encode()) != request['event']:
            raise ValueError('NON_MODEL_EVENT_SOURCE_BINDING_MISMATCH')
    elif governance['processing_kind'] != 'MODEL_TASK' or request.get('event') is not None:
        raise ValueError('MODEL_TASK_CONTEXT_REQUIRED')
    from coherence.totality.grounding import build_grounding_bundle
    from coherence.totality.canonical import canonical_json_bytes
    from coherence.totality.request import validate_request_envelope
    from coherence.aegis.totality_admission import build_totality_admission_packet
    original = request['source'].encode('utf-8')
    normalized = unicodedata.normalize('NFC', request['source'].replace('\r\n', '\n').replace('\r', '\n')).strip()+'\n'
    normalized_bytes = normalized.encode('utf-8')
    bundle = build_grounding_bundle(normalized_bytes)
    analysis = governance.get('analysis')
    if analysis is not None:
        if non_model_event:
            raise ValueError('EVENT_ANALYSIS_OPTIONS_REQUIRE_CANDIDATE_ROUTE')
        validate_analysis_options(analysis, bundle=bundle)
        reconstruction = analysis.get('retrosynthesis')
        if reconstruction is not None:
            if (request.get('repair', {}).get('parent_id') != reconstruction['parent']['record_id']
                    or request.get('repair', {}).get('parent_binding') != reconstruction['parent']):
                raise ValueError('RETROSYNTHESIS_REQUIRES_EXACT_REPAIR_PARENT')
    source_sha = sha256_bytes(normalized_bytes)
    request_sha = sha256_bytes(canonical_bytes(request))
    native = {'schema_id':'uvlm.coherence.totality.request_envelope.v1',
        'request_id':'REQ-'+request_sha[:24], 'run_id':'RUN-'+request_sha[:24],
        'logical_time':governance['source_event_time'], 'kind':'document_qa',
        'user_input':unicodedata.normalize('NFC',request['prompt']),
        'grounding':[{'source_kind':'grounding_bundle','label':'Admitted application source',
            'media_type':'text/plain','source_id':'SRC-'+source_sha[:20],
            'bundle_manifest_path':'grounding/manifest.json',
            'bundle_manifest_sha256':sha256_bytes(canonical_json_bytes(bundle['manifest'])),
            'normalized_sha256':source_sha,'source_sha256':source_sha,
            'metadata':{'authority_effect':'NONE','network_used':False,'provenance':'explicit_admitted_source'}}],
        'task_consent':True,'retention_requested':False,'model':model_identity,
        'divergence_mode':'captured_adapter',
        'meta':{'preparation_profile':'control-anchor.governed-admission.v1',
            'source_label':'Admitted application source', 'privacy_policy_satisfied':True,
            'privacy_basis':'Explicit request matched operator privacy policy '+privacy_policy_id}}
    if analysis is not None:
        native['meta']['analysis_options_sha256'] = sha256_bytes(canonical_bytes(analysis))
        native['meta']['ucm_hypotheses'] = analysis['ucm_hypotheses']
        native['meta']['measurement_scope'] = {
            'hypothesis_scores': 'CALLER_DECLARED_LOGITS_NOT_CALIBRATED_PROBABILITIES',
            'uncertainty': 'NOT_MEASURED_CONSERVATIVE_MAXIMUM',
            'axis_basis': 'LEGACY_STRUCTURAL_PROXIES_NOT_EMPIRICAL_GUFT_MEASUREMENTS'}
        if analysis.get('retrosynthesis') is not None:
            from coherence.totality.retrosynthesis import evaluate_proposal
            native['meta']['retrosynthesis'] = evaluate_proposal(analysis['retrosynthesis'], grounding_bundle=bundle)
    # The native parser and AEGIS have independent structural/input checks.
    validate_request_envelope(native)
    native_raw = canonical_json_bytes(native)
    aegis = build_totality_admission_packet(native,bundle,request_sha256=sha256_bytes(native_raw))
    plan = validate_plan(plan)
    if business_control_effect not in {None, 'OBSERVE_AND_REPORT_ONLY'}:
        raise ValueError('BUSINESS_CONTROL_EFFECT_UNSUPPORTED')
    # Observation controls are definitions for later scoped assessment. Running
    # the compatibility plan here would assess unrelated or disabled business
    # actions before their context exists, even if its veto were ignored.
    controls = ([] if business_control_effect == 'OBSERVE_AND_REPORT_ONLY' else
        execute_plan(plan,source_context(request),phase='admission'))
    if business_control_effect is None and any(row['kind']=='executable' and row['result']!='PASS' for row in controls):
        raise ValueError('UCC_ADMISSION_REQUIRED_CHECK_NOT_SATISFIED')
    result={'schema_id':SCHEMA,'request_canonical_sha256':request_sha,
        'original_source_sha256':sha256_bytes(original),'normalized_source_sha256':source_sha,
        'source_normalization':'UTF8_NFC_LF_STRIP_AND_FINAL_LF; original retained in admission',
        'native_request':native,'native_request_sha256':sha256_bytes(native_raw),
        'aegis':aegis,'ucc_plan':plan,'ucc_plan_sha256':plan_digest(plan),'admission_controls':controls,
        'source_event_time':governance['source_event_time'],
        'logical_time_is_not_collection_time':True,'model_call_performed_by_this_gate':False,
        'cognitive_memory':'DISABLED_NO_PRIOR_REINJECTION','required_custody_retention_independent':True}
    if business_control_effect is not None:
        result['business_control_effect']=business_control_effect
        result['compatibility_plan_execution']='DEFINITION_ONLY_NOT_EXECUTED'
    return result


def prepare_model_admission(request, *, privacy_policy_id, model_identity, plan, business_control_effect=None):
    return _prepare_admission(request, privacy_policy_id=privacy_policy_id,
        model_identity=model_identity, plan=plan, non_model_event=False,
        business_control_effect=business_control_effect)


def prepare_event_admission(request, *, privacy_policy_id, plan, business_control_effect=None):
    result=_prepare_admission(request, privacy_policy_id=privacy_policy_id,
        model_identity='NOT_APPLICABLE_NON_MODEL_EVENT',plan=plan,non_model_event=True,
        business_control_effect=business_control_effect)
    result['native_request_scope']='Canonical source/input admissibility only; no candidate or model execution'
    return result


def _semantic_capture(text, bundle):
    """Reuse the workbench's exact paragraph/line and exact-quote semantics.

    Decimal points and abbreviations are not sentence boundaries. A source link
    is proposed only for a byte-bound exact substring in one source segment;
    Coherence and Sophia still evaluate it independently. It is not source truth.
    """
    answer=unicodedata.normalize('NFC',text.replace('\r\n','\n').replace('\r','\n'))
    if not answer.strip():
        raise ValueError('EMPTY_TERMINAL_TEXT_HAS_NO_ANALYSIS_CANDIDATE')
    parts=[part.strip() for part in answer.strip().split('\n\n') if part.strip()]
    if len(parts)==1 and '\n' in parts[0]:parts=[line.strip() for line in parts[0].splitlines() if line.strip()]
    claims=[];cursor=0
    for part in parts:
        start=answer.find(part,cursor)
        if start<0:raise ValueError('EXACT_CAPTURE_SPAN_NOT_FOUND')
        end=start+len(part);cursor=end;references=[]
        for segment in bundle['segments']:
            position=segment['text'].find(part)
            if position<0:continue
            source_start=segment['char_start']+position;source_end=source_start+len(part)
            source=bundle['normalized_source']
            references=[{'source_sha256':bundle['manifest']['source_sha256'],
                'segment_id':segment['segment_id'],'segment_sha256':segment['sha256'],
                'source_span':{'char_start':source_start,'char_end':source_end,
                    'byte_start':len(source[:source_start].encode()),'byte_end':len(source[:source_end].encode())},
                'exact_excerpt_sha256':sha256_bytes(part.encode()),'claim_text_sha256':sha256_bytes(part.encode()),
                'candidate_relation':'SUPPORTS'}]
            break
        claims.append({'claim_id':f'CLM-{len(claims)+1:04d}','text':part,
            'answer_start':start,'answer_end':end,'candidate_evidence_references':references})
    return {'schema_id':'uvlm.sonya.totality.captured_semantic.v1','answer':answer,
            'uncertainty':1.0,'claims':claims}


def build_model_analysis(request, admission, normalized, output):
    """Build the existing Coherence route after exact provider capture, before Sophia."""
    from coherence.totality.cli import build_core_from_inputs
    from coherence.totality.canonical import canonical_json_bytes
    if admission['request_canonical_sha256']!=sha256_bytes(canonical_bytes(request)):
        raise ValueError('GOVERNED_REQUEST_BINDING_CHANGED')
    if normalized['state']!='CAPTURED':
        raise ValueError('NO_COMPLETE_MODEL_CANDIDATE_TO_ANALYZE')
    source=unicodedata.normalize('NFC',request['source'].replace('\r\n','\n').replace('\r','\n')).strip()+'\n'
    if sha256_bytes(source.encode())!=admission['normalized_source_sha256']:
        raise ValueError('GOVERNED_SOURCE_BINDING_CHANGED')
    native_raw=canonical_json_bytes(admission['native_request'])
    if sha256_bytes(native_raw)!=admission['native_request_sha256']:
        raise ValueError('GOVERNED_NATIVE_REQUEST_CHANGED')
    from coherence.totality.grounding import build_grounding_bundle
    capture=_semantic_capture(normalized['text'],build_grounding_bundle(source.encode()))
    capture_raw=canonical_json_bytes(capture)
    analysis = request['governance'].get('analysis')
    if analysis is not None:
        validate_analysis_options(analysis, bundle=build_grounding_bundle(source.encode()))
        if (admission['native_request']['meta'].get('analysis_options_sha256') != sha256_bytes(canonical_bytes(analysis))
                or admission['native_request']['meta'].get('ucm_hypotheses') != analysis['ucm_hypotheses']):
            raise ValueError('GOVERNED_ANALYSIS_OPTIONS_CHANGED')
    result=build_core_from_inputs(request_bytes=native_raw,source_bytes=source.encode(),
        captured_bytes=capture_raw,output_dir=Path(output),
        aha_case=analysis['aha_case'] if analysis is not None else None,pmr_consent=None,top_k=8)
    return {'schema_id':'control-anchor.governed-analysis-binding.v1',
        'request_canonical_sha256':admission['request_canonical_sha256'],
        'native_request_sha256':admission['native_request_sha256'],
        'provider_raw_response_sha256':normalized['raw_response_sha256'],
        'provider_normalized_sha256':sha256_bytes(canonical_bytes(normalized)),
        'semantic_capture_sha256':sha256_bytes(capture_raw),
        'semantic_capture_scope':'Derived terminal text for the existing captured adapter; not original provider wire bytes',
        'reported_model':normalized['reported_model'],'requested_model':normalized['requested_model'],
        'uncertainty_basis':'UNMEASURED_CONSERVATIVE_MAXIMUM; not empirical probability',
        'claim_extraction':'Inherited exact paragraph/line spans and exact source-quote proposals; citation integrity is not source truth',
        'logical_tel_scope':'Deterministic analysis order; actual admission/dispatch/capture/evaluation times are custody events',
        'core_result':result,'model_call_performed_by_analysis':False}


def evaluator_input_inventory(root):
    """Publish exactly Sophia's raw-free file contract, never provider quarantine."""
    from sophia.triadic.totality_audit import INPUT_PATHS, OPTIONAL_INPUT_PATHS
    root=Path(root);rows=[];total=0
    for name in INPUT_PATHS:
        member=root/name
        if not member.exists() and name in OPTIONAL_INPUT_PATHS:continue
        raw=read_ordinary_bytes(member)
        total+=len(raw)
        if total>MAX_ANALYSIS_BYTES:raise ValueError('EVALUATOR_INPUT_BOUND_EXCEEDED')
        rows.append({'path':name,'bytes':len(raw),'sha256':sha256_bytes(raw)})
    return rows
