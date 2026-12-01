"""Data-only operating modes and limits, separate from study allowances."""
import json
import re
from .canonical import canonical_bytes

BOUNDS={'dispatch_window_seconds':(60,604800),'max_queue':(1,4096),'max_records':(1,100000),
    'max_events':(100,10000000),'max_access_events':(100,10000000),
    'max_archive_bytes':(1048576,10737418240),'max_archive_files':(2,10000)}


def validate_native_config(config):
    """Shared pure mode predicates; packaging must not import the custody service."""
    if config.get('provider_dispatch_policy') not in (None,'EXPLICIT_PER_RECORD'):
        raise ValueError('PROVIDER_DISPATCH_POLICY_INVALID')
    if config.get('provider_dispatch_policy') and config['provider_mode']!='CONFIGURED_PROVIDER':
        raise ValueError('EXPLICIT_DISPATCH_REQUIRES_CONFIGURED_PROVIDER')
    if config.get('provider_mode')!='CONFIGURED_PROVIDER' and (
            'provider_profile' in config or 'provider_profiles' in config):
        raise ValueError('PROVIDER_PROFILE_MODE_MISMATCH')
    if config.get('provider_mode') != 'NATIVE_ONLY':return
    if (not config.get('governed') or not config.get('operating_policy') or
            any(config.get(k) is not None for k in ('model_name','model_digest','model_server_version','work_deadline_utc','assisted_review')) or
            type(config.get('model_request_limit')) is not int or config['model_request_limit'] != 0):
        raise ValueError('NATIVE_ONLY_CONFIGURATION_INVALID')


def validate_policy(value):
    if type(value) is not dict or set(value)!={'schema_id','id','version',*BOUNDS} or value['schema_id']!='control-anchor.operating-policy.v1':
        raise ValueError('OPERATING_POLICY_CONTRACT_INVALID')
    if type(value['id']) is not str or not re.fullmatch('[A-Z][A-Z0-9_-]{0,63}',value['id']):raise ValueError('OPERATING_POLICY_ID_INVALID')
    if type(value['version']) is not int or not 1<=value['version']<=1000000:raise ValueError('OPERATING_POLICY_VERSION_INVALID')
    for key,(low,high) in BOUNDS.items():
        if type(value[key]) is not int or not low<=value[key]<=high:raise ValueError('OPERATING_POLICY_LIMIT_INVALID:'+key)
    if value['max_events']<value['max_records']*32:raise ValueError('OPERATING_POLICY_EVENT_CAPACITY_TOO_SMALL')
    return json.loads(canonical_bytes(value))


def example_policy():
    return {'schema_id':'control-anchor.operating-policy.v1','id':'LOCAL-OPERATIONS','version':1,
        'dispatch_window_seconds':3600,'max_queue':128,'max_records':1000,'max_events':100000,
        'max_access_events':100000,'max_archive_bytes':1073741824,'max_archive_files':256}
