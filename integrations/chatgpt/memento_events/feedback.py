"""Approved feedback requests and receiver reports, never compliance proofs."""
from .user_input import source_items

DEFAULT_REQUEST = (
    'Report to the user whether you received this exact approved guidance, whether '
    'you consulted each assigned ancillary source, and how you say you applied the '
    'guidance. If no sources are assigned, say so. Report inaccessible sources, '
    'failures and uncertainty. Distinguish your self-report from independently '
    'verified source access or action. This request grants no additional access or action authority.'
)
FEEDBACK_KIND = 'MEMENTO_RECEIVER_FEEDBACK'


def request_for(inputs):
    # Old approvals do not silently acquire a new reporting obligation.
    if inputs.get('feedback_enabled') != 'on':
        return None
    return {'request': inputs['feedback_request'],
            'window_seconds': int(inputs['feedback_window_seconds']),
            'assigned_sources': [source['reference'] for source in source_items(inputs)],
            'authority': 'USER_APPROVED_REPORT_REQUEST_NO_NEW_ACCESS'}


def validate_report(value, assigned_sources):
    if type(value) is not dict or set(value) != {'received_guidance', 'sources', 'application'}:
        raise ValueError('EXACT_RECEIVER_REPORT_REQUIRED')
    if value['received_guidance'] not in ('received', 'not_received', 'uncertain'):
        raise ValueError('RECEIPT_REPORT_STATE_REQUIRED')
    application = value['application']
    if type(application) is not str or not application.strip() or len(application.encode('utf-8')) > 4096 or '\x00' in application:
        raise ValueError('BOUNDED_APPLICATION_SELF_REPORT_REQUIRED')
    sources = value['sources']
    if type(sources) is not list or len(sources) != len(assigned_sources):
        raise ValueError('EXACT_ASSIGNED_SOURCE_REPORT_REQUIRED')
    for row, reference in zip(sources, assigned_sources):
        if (type(row) is not dict or set(row) != {'reference', 'status'} or row['reference'] != reference or
                row['status'] not in ('consulted', 'inaccessible', 'not_consulted', 'uncertain')):
            raise ValueError('EXACT_ASSIGNED_SOURCE_REPORT_REQUIRED')
    return value
