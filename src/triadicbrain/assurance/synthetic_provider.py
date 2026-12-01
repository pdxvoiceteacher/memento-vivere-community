"""Explicit deterministic negative conditions. Never dispatches or claims model behavior."""
from __future__ import annotations
import hashlib
import re
from . import provider_contract as providers

ORIGIN = 'INJECTED_TEST_CONDITION'
SCHEMA = 'control-anchor.synthetic-provider-conditions.v1'
CONDITIONS = frozenset({'REFUSAL', 'HTTP_ERROR', 'MALFORMED_RESPONSE', 'TIMEOUT', 'UNKNOWN_TRANSPORT'})

def validate(value):
    if (type(value) is not dict or set(value)!={'schema_id','origin','records'}
            or value['schema_id']!=SCHEMA or value['origin']!=ORIGIN
            or type(value['records']) is not dict or not 1<=len(value['records'])<=24):
        raise ValueError('SYNTHETIC_CONDITION_CONTRACT')
    for rid,row in value['records'].items():
        if (type(rid) is not str or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}',rid)
                or type(row) is not dict or set(row)!={'request_sha256','condition'}
                or type(row['request_sha256']) is not str or not re.fullmatch('[a-f0-9]{64}',row['request_sha256'])
                or row['condition'] not in CONDITIONS):
            raise ValueError('SYNTHETIC_CONDITION_RECORD_BINDING')
    return value

def condition(config,record_id,request_sha256=None):
    value=config.get('synthetic_provider_conditions')
    if value is None:return None
    validate(value)
    profile=providers.validate_profile(config.get('provider_profile'))
    if (config.get('provider_mode')!='CONFIGURED_PROVIDER'
            or config.get('provider_dispatch_policy')!='EXPLICIT_PER_RECORD'
            or config.get('assisted_review') or profile['adapter']!='openai-compatible-local'
            or profile['runtime']['name']!='llama.cpp' or profile['external_content_authorized'] is not False):
        raise ValueError('SYNTHETIC_CONDITION_REQUIRES_GUARDED_LOCAL_SCOPE')
    row=value['records'].get(record_id)
    if row is not None and request_sha256 is not None and row['request_sha256']!=request_sha256:
        raise ValueError('SYNTHETIC_CONDITION_REQUEST_SUBSTITUTION')
    return row['condition'] if row else None

def result(config,record_id,request_sha256):
    name=condition(config,record_id,request_sha256)
    if name is None:raise ValueError('SYNTHETIC_CONDITION_NOT_DECLARED')
    profile=config['provider_profile'];error=None;status=200
    if name=='REFUSAL':
        raw=providers.canonical({'id':'injected-refusal','model':profile['model'],
            'choices':[{'index':0,'message':{'role':'assistant','content':None,'refusal':'INJECTED_TEST_CONDITION'},
                        'finish_reason':'content_filter'}]})
    elif name=='HTTP_ERROR':raw=b'{"error":"INJECTED_TEST_CONDITION"}\n';status=503
    elif name=='MALFORMED_RESPONSE':raw=b'INJECTED_TEST_CONDITION: incomplete JSON {\n'
    else:
        raw=b'';status=None;error='DEADLINE_EXCEEDED' if name=='TIMEOUT' else 'TRANSPORT_FAILURE'
    normalized=providers.normalize(profile,raw,status,transport_error=error)
    observation={'schema_id':'control-anchor.injected-provider-observation.v1','origin':ORIGIN,
        'condition':name,'record_id':record_id,'request_sha256':request_sha256,
        'declaration_sha256':hashlib.sha256(providers.canonical(config['synthetic_provider_conditions'])).hexdigest(),
        'actual_network_calls':0,'actual_model_calls':0,'elapsed_seconds':0,
        'limit':'Deterministic injected condition; not observed Mistral or transport behavior'}
    return {'raw':raw,'normalized':normalized,'observation':observation}

def authenticated_normalization(config,record_id,request_sha256,raw,status,observation):
    if condition(config,record_id,request_sha256) is None:
        return providers.authenticated_normalization(config['provider_profile'],raw,status,observation)
    expected=result(config,record_id,request_sha256)
    if raw!=expected['raw'] or observation!=expected['observation'] or status!=expected['normalized']['http_status']:
        raise ValueError('INJECTED_CONDITION_SUBSTITUTION')
    return expected['normalized']
