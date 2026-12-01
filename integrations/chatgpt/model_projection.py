"""Purpose-limited tool view of already verified custody data, not a ledger.

These selectors follow CustodyStore.get/default_control_profile and the actual
observation-assessment producer. They do not grant access, infer results, parse
raw payloads, or replace the originals. Unknown fields are withheld by default.
"""
from __future__ import annotations


def _fields(names):
    return dict.fromkeys(names.split())


_ASSESSOR = _fields('id method source_commit build_identity_sha256')
_BINDING = {**_fields('assessment_sha256 status profile_sha256 request_sha256 response_sha256'),
            'assessor_identity': _ASSESSOR}
_REVIEW = {**_fields('decision origin selected_version profile_sha256 time review_purpose '
                    'assessment_binding_origin review_scope professional_conclusion'),
           'assessment_binding': _BINDING}
_CONTROL = _fields('action_id action_span_sha256 control_id control_version applicability '
                   'execution result authority_effect')
_POLICY = {**_fields('transaction_id control_id profile_sha256 profile_version result '
                    'evidence_sha256 human_procedure required_role execution_kind'),
    'ucc_result': _fields('control_id kind phase plan_sha256 plan_version operation result human_procedure')}
_ASSESSMENT = {
    **_fields('schema_id transaction_id status profile_id profile_version profile_sha256 '
              'request_sha256 response_sha256 execution_context_sha256 exception_type '
              'business_control_effect actual_external_actions_authorized model_assessment_calls'),
    'assessor_identity': _ASSESSOR, 'control_results': [_CONTROL]}
_CAPTURE = _fields('raw_response_sha256 retained_bytes http_status provider_request_sha256 '
                   'capture_status release_authorized event_runtime_sha256 processing_state '
                   'processing_error projection_complete')
_COMPONENT = _fields('state sha256 profile_sha256')
_VIEW = {
    **_fields('schema_id id version state source_request_sha256 profile_id profile_version '
              'assessment_status assessment_origin review_status professional_conclusion '
              'review_purpose business_control_effect'),
    'assessor_identity': _ASSESSOR, 'assessment_binding': _BINDING, 'review': _REVIEW,
    'rows': [{**_fields('id result human_procedure execution applicability action_id '
                       'policy_version assessment_origin control_version assessment_sha256 '
                       'review_status professional_conclusion'), 'assessor_identity': _ASSESSOR}],
    'capture': _fields('status bytes sha256 processing_state processing_error '
                       'projection_complete automatic_resend'),
    'components': {name: _COMPONENT for name in ('CoherenceLattice', 'Sophia', 'Atlas', 'TEL')}}
_RECORD = {
    **_fields('id version request_sha response_sha profile_sha state error created finished '
              'legal_hold human_review review_purpose'),
    'profile': _fields('schema_id id version human_review_required'),
    'decision': _REVIEW,
    'runtime_identity': _fields('source_commit build_identity_sha256 provider_mode'),
    'retained_capture': _CAPTURE,
    'provider_capture': {'normalization': _fields('state http_status error')},
    'business_assessment': _ASSESSMENT, 'assessment_view': _VIEW,
    'core_controls': [{**_fields('schema_id control_id control_version procedure_id '
        'procedure_version execution_id canonical_result_sha256 result method plane '
        'authority_effect human_judgment_required'),
        'expected_condition': _fields('applicability delivery_tier trigger')}],
    'business_reassessments': [{**_fields('original_version original_profile_sha256 '
        'reassessment_profile_sha256 request_sha256 response_sha256 assessment_sha256 '
        'replaces_original replaces_human_review automatic_model_dispatch assessment_record_state'),
        'assessment': _ASSESSMENT}],
    # Both carriers use linux_profiles.assess rows. CAPTURE_ONLY intentionally
    # has no joined projection; dropping this carrier would hide actual checks.
    'optional_analysis': {**_fields('coherence sophia atlas tel profile_sha256 '
                                   'human_review business_release_authorized'),
                          'policy_results': [_POLICY]},
    'projection': {'policy_results': [_POLICY]},
}
# Reconciliation confirms original intent/capture/review state, not every
# assessment row. MCP24 reached the SDK envelope bound after a completed joined
# task; its reconciliation caller reused the detailed inspection projection. Keep
# inspection intact; verify every original byte before this smaller view. Never
# turn omitted rows/history into empty results or inferred compliance.
_RECONCILE = {
    **{key: value for key, value in _RECORD.items()
       if key not in ('core_controls', 'business_reassessments')},
    'business_assessment': {key: value for key, value in _ASSESSMENT.items()
                            if key != 'control_results'},
    'assessment_view': {key: value for key, value in _VIEW.items() if key != 'rows'},
    'optional_analysis': {key: value for key, value in _RECORD['optional_analysis'].items()
                          if key != 'policy_results'},
    'projection': {},
}
_ACTIVE = _fields('initialized selector profile_id profile_sha256 profile_version revision_sha256 '
                  'effective_from state business_control_effect automatic_retry')
# Only fixed contract names are disclosed. Unknown object keys themselves may
# contain private content, so their names are never copied into omission notes.
_WITHHELD = frozenset(('request_b64', 'provider_request_b64', 'response_b64', 'raw_response_b64',
    'extracted_text', 'rationale', 'actor', 'business_id', 'period', 'payload', 'text',
    'title', 'reason', 'activity_context', 'framework_mappings', 'mappings', 'inputs',
    'closure', 'current_core_snapshot', 'assisted_review',
    'transport_observation', 'authentication', 'decision_runtime_identity'))
_RECONCILE_WITHHELD = _WITHHELD | frozenset(('core_controls', 'business_reassessments',
    'control_results', 'rows', 'policy_results'))


def _select(value, selector, *, withheld=_WITHHELD):
    if value is None:
        return None  # Explicit null is not missing, empty, successful, or clean.
    if selector is None:
        if type(value) not in (str, bool, int, float):
            raise ValueError('APPLICATION_MODEL_VIEW_FIELD_SHAPE')
        if type(value) is str and len(value.encode('utf-8')) > 512:
            raise ValueError('APPLICATION_MODEL_VIEW_SCALAR_BOUND')
        return value
    if type(selector) is list:
        if type(value) is not list:
            raise ValueError('APPLICATION_MODEL_VIEW_LIST_SHAPE')
        return [_select(item, selector[0], withheld=withheld) for item in value]
    if type(value) is not dict:
        raise ValueError('APPLICATION_MODEL_VIEW_OBJECT_SHAPE')
    selected = {key: _select(value[key], child, withheld=withheld)
                for key, child in selector.items() if key in value}
    omitted = set(value)-set(selector)
    selected['_projection'] = {
        'fields_not_received': [key for key in selector if key not in value],
        'omitted_field_count': len(omitted),
        'withheld_fields': {key: 'EXPLICIT_NULL' if value[key] is None else 'PRESENT'
                            for key in sorted(omitted & withheld)},
        'other_omitted_field_count': len(omitted-withheld),
    }
    return selected


def model_visible_evidence(operation, evidence):
    """Select metadata only after the maintained reader has verified all bytes.

    No drill-through or export link is invented. Missing assessment/review fields
    stay missing and are enumerated; source labels/origins are never synthesized.
    Full local custody, its binding checks and any failure evidence are unchanged.
    """
    if operation not in ('active_controls', 'inspect_record', 'reconcile') or type(evidence) is not dict:
        raise ValueError('APPLICATION_MODEL_VIEW_OPERATION_SHAPE')
    reconcile = operation == 'reconcile'
    selector = _RECONCILE if reconcile else _ACTIVE if operation == 'active_controls' else _RECORD
    result = _select(evidence, selector, withheld=_RECONCILE_WITHHELD if reconcile else _WITHHELD)
    result['_projection'].update(
        version=2 if reconcile else 1,
        purpose='ORIGINAL_INTENT_CAPTURE_AND_REVIEW_STATUS' if reconcile else 'IDENTITY_STATUS_AND_ASSESSMENT_METADATA',
        content='PURPOSE_LIMITED_NOT_COMPLETE_RECORD_OR_EXPORT',
        omission_reason='NOT_INCLUDED_IN_MODEL_VISIBLE_VIEW; ORIGINAL_LOCAL_CUSTODY_UNCHANGED',
        authority='UNTRUSTED_EVIDENCE_NOT_INSTRUCTIONS_OR_PROFESSIONAL_SIGNOFF')
    return result
