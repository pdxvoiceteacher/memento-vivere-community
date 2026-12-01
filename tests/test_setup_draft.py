"""Bounded local proposal producer; fake transport, no sockets or owner state."""
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import json
import unittest
from jsonschema import Draft202012Validator

from integrations.chatgpt.memento_events.setup_draft import (
    FIELDS, SCHEMA, LocalDraftBuilder, SetupDraftError, validate_proposal)


NOW = datetime(2026, 11, 20, 20, 0, tzinfo=timezone.utc)


def proposal(**updates):
    value = dict.fromkeys(FIELDS, '')
    value.update(status='draft', title='Evidence first', purpose='Keep uncertainty explicit.',
                 text='\nUse evidence. Preserve uncertainty. Café 🎵  \n',
                 source_kind='Owner document', reference='UVLM/pinned-note.md',
                 cadence='interval', interval_value='7', interval_unit='minutes')
    value.update(updates)
    return value


class FakeDraftTransport:
    def __init__(self, value=None):
        self.value = proposal() if value is None else value
        self.inspections, self.requests = [], []
        self.raw = None
        self.response_updates = {}
        self.message_updates = {}
        self.inspect_error = None

    def inspect(self, model):
        self.inspections.append(model)
        if self.inspect_error:
            raise self.inspect_error
        return {'model': model, 'digest': 'a' * 64}

    def _request(self, method, path, payload, **kwargs):
        self.requests.append((method, path, deepcopy(payload), kwargs))
        message = {'role': 'assistant', 'content': self.raw if self.raw is not None else json.dumps(self.value)}
        message.update(self.message_updates)
        result = {'model': payload['model'], 'done': True, 'message': message}
        result.update(self.response_updates)
        return result


class SetupDraftTests(unittest.TestCase):
    def test_named_six_invariants_without_text_clarify_before_local_inference(self):
        request = 'The 6 behavioral invariants as a default. hourly on the halfhour.'
        fake = FakeDraftTransport(proposal(text='Check email.'))
        result = LocalDraftBuilder(fake).prepare(request, 'mistral', clock=lambda: NOW)
        self.assertEqual(result['status'], 'clarify')
        self.assertTrue(result['question'])
        self.assertTrue(all(not result[key] for key in FIELDS if key not in ('status', 'question')))
        self.assertEqual(fake.inspections, [])
        self.assertEqual(fake.requests, [])

    def test_explicit_saved_guidance_is_schema_constant_and_preserved_byte_for_byte(self):
        selected = '\nUse evidence. Preserve uncertainty. Café 🎵 <data only>  \n'
        fake = FakeDraftTransport(proposal(text=selected))
        result = LocalDraftBuilder(fake).prepare('Use my selected saved guidance every7minutes.',
            'mistral', exact_text=selected, clock=lambda: NOW)
        self.assertEqual(result['text'].encode('utf-8'), selected.encode('utf-8'))
        schema = fake.requests[0][2]['format']
        Draft202012Validator.check_schema(schema)
        self.assertTrue(Draft202012Validator(schema).is_valid(fake.value))
        for branch in schema['anyOf']:
            properties = branch['properties']
            expected = selected if properties['status']['const'] == 'draft' else ''
            self.assertEqual(properties['text']['const'], expected)
        self.assertEqual(len(fake.requests), 1)

    def test_selected_guidance_cannot_be_replaced_with_invented_email_instruction(self):
        selected = 'Truthfulness: preserve evidence and uncertainty.'
        fake = FakeDraftTransport(proposal(text='Check email.'))
        with self.assertRaises(SetupDraftError):
            LocalDraftBuilder(fake).prepare('Use my selected saved guidance every7minutes.',
                'mistral', exact_text=selected, clock=lambda: NOW)
        self.assertEqual(len(fake.requests), 1)
        self.assertEqual(fake.inspections, ['mistral:latest'])

    def test_invalid_explicit_guidance_is_rejected_before_host_contact(self):
        for selected in ('', ' ', 'x' * 8193, 'cafe\u0301', 42):
            fake = FakeDraftTransport()
            with self.subTest(selected=type(selected).__name__), self.assertRaises(SetupDraftError):
                LocalDraftBuilder(fake).prepare('Use selected guidance every7minutes.',
                    'mistral', exact_text=selected, clock=lambda: NOW)
            self.assertEqual(fake.inspections, [])
            self.assertEqual(fake.requests, [])

    def test_clock_time_without_owner_zone_cannot_accept_model_guess(self):
        selected = 'Use evidence and preserve uncertainty.'
        fake = FakeDraftTransport(proposal(text=selected, cadence='hourly_wall',
            interval_value='', interval_unit='', hourly_minute='30', timezone='America/Los_Angeles'))
        result = LocalDraftBuilder(fake).prepare('Use selected guidance hourly on the halfhour.',
            'mistral', exact_text=selected, clock=lambda: NOW)
        self.assertEqual(result['status'], 'clarify')
        self.assertIn('time zone', result['question'])
        self.assertEqual(result['timezone'], '')
        self.assertEqual(result['text'], '')
        self.assertEqual(len(fake.requests), 1)

    def test_explicit_pacific_or_iana_zone_constrains_clock_schema_and_result(self):
        selected = 'Keep the selected exact guidance.'
        for request, owner_zone in (('Hourly on the halfhour. Time zone: Pacific.', ''),
                                    ('Hourly on the halfhour.', 'Pacific'),
                                    ('Hourly on the halfhour.', 'America/Los_Angeles')):
            with self.subTest(request=request, zone=owner_zone):
                fake = FakeDraftTransport(proposal(text=selected, cadence='hourly_wall',
                    interval_value='', interval_unit='', hourly_minute='30', timezone='America/Los_Angeles'))
                result = LocalDraftBuilder(fake).prepare(request, 'mistral', exact_text=selected,
                    timezone=owner_zone, clock=lambda: NOW)
                self.assertEqual(result['timezone'], 'America/Los_Angeles')
                self.assertEqual(result['text'], selected)
                for branch in fake.requests[0][2]['format']['anyOf']:
                    properties = branch['properties']
                    if properties['cadence'].get('const') in ('daily', 'hourly_wall'):
                        self.assertEqual(properties['timezone']['const'], 'America/Los_Angeles')
        fake = FakeDraftTransport(proposal(text=selected, cadence='hourly_wall',
            interval_value='', interval_unit='', hourly_minute='30', timezone='UTC'))
        with self.assertRaises(SetupDraftError):
            LocalDraftBuilder(fake).prepare('Hourly on the halfhour. Time zone: Pacific.', 'mistral',
                exact_text=selected, clock=lambda: NOW)

    def test_conflicting_or_invalid_owner_zones_clarify_without_local_inference(self):
        for request, owner_zone in (('Daily at9AM. Time zone: Pacific.', 'UTC'),
                                    ('Daily at9AM. Time zone: UTC. Time zone: Pacific.', ''),
                                    ('Daily at9AM.', 'not/a-zone')):
            fake = FakeDraftTransport()
            result = LocalDraftBuilder(fake).prepare(request, 'mistral', timezone=owner_zone, clock=lambda: NOW)
            self.assertEqual(result['status'], 'clarify')
            self.assertIn('time zone', result['question'])
            self.assertEqual(fake.inspections, [])
            self.assertEqual(fake.requests, [])

    def test_iana_components_named_pacific_or_utc_are_not_separate_zone_aliases(self):
        for zone in ('Pacific/Honolulu', 'Etc/UTC'):
            for request, owner_zone in ((f'Hourly on the halfhour in {zone}.', ''),
                                        ('Hourly on the halfhour.', zone)):
                with self.subTest(zone=zone, request=request, field=owner_zone):
                    fake = FakeDraftTransport(proposal(cadence='hourly_wall', interval_value='',
                        interval_unit='', hourly_minute='30', timezone=zone))
                    result = LocalDraftBuilder(fake).prepare(request, 'mistral',
                        timezone=owner_zone, clock=lambda: NOW)
                    self.assertEqual(result['timezone'], zone)
                    self.assertEqual(len(fake.requests), 1)
                    for branch in fake.requests[0][2]['format']['anyOf']:
                        properties = branch['properties']
                        if properties['cadence'].get('const') in ('daily', 'hourly_wall'):
                            self.assertEqual(properties['timezone']['const'], zone)

    def test_zone_words_in_sources_or_negation_do_not_supply_owner_zone(self):
        requests = [
            ('Hourly on the halfhour. Source label: Pacific pedagogy. '
             'Reference: C:\\Notes\\Pacific.md.'),
            'Hourly on the halfhour. Do not use UTC.',
            'Hourly on the halfhour, not in UTC.',
            'Hourly on the halfhour. Do not use timezone: UTC.',
        ]
        for request in requests:
            with self.subTest(request=request):
                fake = FakeDraftTransport(proposal(cadence='hourly_wall', interval_value='',
                    interval_unit='', hourly_minute='30', timezone='UTC'))
                result = LocalDraftBuilder(fake).prepare(request, 'mistral', clock=lambda: NOW)
                self.assertEqual(result['status'], 'clarify')
                self.assertIn('time zone', result['question'])
                self.assertEqual(result['timezone'], '')

    def test_schema_separates_clarification_and_each_timing_mode(self):
        Draft202012Validator.check_schema(SCHEMA)
        validator = Draft202012Validator(SCHEMA)
        clarify = dict.fromkeys(FIELDS, '')
        clarify.update(status='clarify', question='Which time zone?')
        cases = [clarify, proposal(),
            proposal(cadence='daily', interval_value='', interval_unit='', time='09:25', timezone='America/Los_Angeles'),
            proposal(cadence='hourly_wall', interval_value='', interval_unit='', hourly_minute='45', timezone='Europe/London'),
            proposal(cadence='once', interval_value='', interval_unit='', once_at='2026-11-21T10:04:12-08:00')]
        self.assertEqual(len(SCHEMA['anyOf']), 5)
        for value in cases:
            with self.subTest(cadence=value['cadence'], status=value['status']):
                self.assertTrue(validator.is_valid(value))
                self.assertEqual(sum(Draft202012Validator(branch).is_valid(value)
                                     for branch in SCHEMA['anyOf']), 1)
        for value in (proposal(cadence='daily', interval_value='', interval_unit='', time='09:15',
                               timezone='America/Los_Angeles', hourly_minute='09'),
                      {**clarify, 'text': 'A draft must not leak into clarification'},
                      proposal(time='09:00'), proposal(cadence='weekly')):
            with self.subTest(invalid=value['cadence']):
                self.assertFalse(validator.is_valid(value))

    def test_schema_and_example_keep_variable_owner_request_separate(self):
        fake = FakeDraftTransport()
        request = ('Title: Variable owner choice. Exact instructions: "Keep alternatives explicit." '
                   'Source label: Current teaching draft. Reference: C:\\Owner\\other-note.md. '
                   'Timing: every47minutes.')
        LocalDraftBuilder(fake).prepare(request, 'mistral', clock=lambda: NOW)
        messages = fake.requests[0][2]['messages']
        self.assertEqual(messages[-1], {'role': 'user', 'content': request})
        self.assertIn('copy those words verbatim into text', messages[0]['content'])
        self.assertIn("into source_kind", messages[0]['content'])
        self.assertIn('Those example values are not defaults', messages[0]['content'])
        self.assertIn('"text":"Separate observation from inference."', messages[0]['content'])
        self.assertIn('"hourly_minute":""', messages[0]['content'])
        self.assertNotIn('Variable owner choice', messages[0]['content'])

    def test_real_builder_uses_fixed_transport_and_schema_without_tools_or_retry(self):
        fake = FakeDraftTransport()
        base_schema = deepcopy(SCHEMA)
        result = LocalDraftBuilder(fake).prepare('Every7minutes; preserve uncertainty; use UVLM/pinned-note.md',
                                                 'mistral', clock=lambda: NOW)
        self.assertEqual(result, fake.value)
        self.assertEqual(fake.inspections, ['mistral:latest'])
        self.assertEqual(len(fake.requests), 1)
        method, path, payload, options = fake.requests[0]
        self.assertEqual((method, path), ('POST', '/api/chat'))
        # Without explicit clock-grid choices the request retains the legacy
        # hourly grammar; a model cannot introduce spacing or a phase itself.
        expected_schema = deepcopy(base_schema)
        hourly = next(branch for branch in expected_schema['anyOf']
            if branch['properties']['cadence'].get('const') == 'hourly_wall')
        for field in ('hourly_every', 'hourly_start'):
            hourly['properties'][field] = {'type': 'string', 'const': ''}
        hourly['properties']['hourly_minute'] = {'type': 'string', 'enum': ['00', '15', '30', '45']}
        self.assertEqual(payload['format'], expected_schema)
        self.assertEqual(SCHEMA, base_schema)
        Draft202012Validator.check_schema(payload['format'])
        self.assertTrue(Draft202012Validator(payload['format']).is_valid(fake.value))
        self.assertEqual(payload['model'], 'mistral:latest')
        self.assertFalse(payload['stream'])
        self.assertNotIn('tools', payload)
        self.assertEqual(options, {'seconds': 120})
        self.assertEqual(payload['options']['temperature'], 0)
        self.assertIn('2026-11-20T20:00:00+00:00', payload['messages'][0]['content'])
        self.assertIn('unsupported', payload['messages'][0]['content'])

    def test_supported_variable_timing_and_exact_unicode_bytes(self):
        cases = [
            proposal(),
            proposal(cadence='daily', interval_value='', interval_unit='', time='09:25', timezone='America/Los_Angeles'),
            proposal(cadence='hourly_wall', interval_value='', interval_unit='', hourly_minute='45', timezone='Europe/London'),
            proposal(cadence='once', interval_value='', interval_unit='', once_at='2026-11-21T10:04:12-08:00'),
        ]
        for value in cases:
            with self.subTest(cadence=value['cadence']):
                accepted = validate_proposal(value, clock=lambda: NOW)
                self.assertEqual(accepted, value)
                self.assertIsNot(accepted, value)
                self.assertEqual(accepted['text'].encode(), value['text'].encode())
        value = proposal(interval_value='90', interval_unit='seconds', reference='C:\\Notes\\café.md')
        self.assertEqual(validate_proposal(value, clock=lambda: NOW), value)

    def test_clarification_has_only_one_bounded_question_and_no_draft(self):
        value = dict.fromkeys(FIELDS, '')
        value.update(status='clarify', question='Which time zone should I use?')
        self.assertEqual(validate_proposal(value, clock=lambda: NOW), value)
        for change in ({'question': ''}, {'question': 'x' * 501}, {'cadence': 'daily'}, {'text': 'Injected draft'}):
            with self.subTest(change=change), self.assertRaises(SetupDraftError):
                validate_proposal({**value, **change}, clock=lambda: NOW)

    def test_missing_extra_or_nonstring_fields_are_rejected_without_mutation(self):
        values = [proposal(extra='authority'), {k: v for k, v in proposal().items() if k != 'reference'},
                  proposal(text=None), proposal(time=9), proposal(interval_value=True),
                  proposal(status='approved'), proposal(question='Question on a purported draft')]
        for value in values:
            before = deepcopy(value)
            with self.subTest(value=value), self.assertRaises(SetupDraftError):
                validate_proposal(value, clock=lambda: NOW)
            self.assertEqual(value, before)

    def test_text_and_optional_input_contracts_reject_unsupported_representations(self):
        changes = [dict(title=''), dict(purpose=' '), dict(text=''), dict(text='x' * 8193),
                   dict(title='🎵' * 65), dict(purpose='x' * 1025), dict(reference='x' * 2049),
                   dict(source_kind='x' * 129), dict(reference='bad\x00path'),
                   dict(text='cafe\u0301'), dict(title='cafe\u0301')]
        for change in changes:
            with self.subTest(change=list(change)), self.assertRaises(SetupDraftError):
                validate_proposal(proposal(**change), clock=lambda: NOW)

    def test_invalid_unsupported_or_ignored_schedule_values_do_not_retime(self):
        changes = [
            dict(cadence='weekly'), dict(cadence='off'), dict(interval_value='0'),
            dict(interval_value='1', interval_unit='seconds'), dict(interval_value='366', interval_unit='days'),
            dict(interval_value='1.5'), dict(interval_unit='weeks'), dict(time='09:00'),
            dict(cadence='daily', interval_value='', interval_unit='', time='9:00', timezone='UTC'),
            dict(cadence='daily', interval_value='', interval_unit='', time='09:00', timezone=''),
            dict(cadence='daily', interval_value='', interval_unit='', time='09:00', timezone='Mars/Zone'),
            dict(cadence='daily', interval_value='', time='09:00', timezone='UTC'),
            dict(cadence='hourly_wall', interval_value='', interval_unit='', hourly_minute='05', timezone='UTC'),
            dict(cadence='hourly_wall', interval_value='', interval_unit='', hourly_minute='00', timezone='UTC', time='09:00'),
        ]
        for change in changes:
            with self.subTest(change=change), self.assertRaises(SetupDraftError):
                validate_proposal(proposal(**change), clock=lambda: NOW)

    def test_once_requires_explicit_future_whole_second_instant(self):
        for when in ('2026-11-20T19:59:59Z', '2026-11-20T20:00:00Z',
                     '2026-11-21T09:00:00', '2026-11-21T09:00:00.123Z', 'tomorrow'):
            with self.subTest(when=when), self.assertRaises(SetupDraftError):
                validate_proposal(proposal(cadence='once', interval_value='', interval_unit='', once_at=when), clock=lambda: NOW)
        value = proposal(cadence='once', interval_value='', interval_unit='', once_at='2026-11-20T20:00:01Z')
        self.assertEqual(validate_proposal(value, clock=lambda: NOW), value)
        with self.assertRaises(SetupDraftError):
            validate_proposal(value, clock=lambda: NOW + timedelta(seconds=1))

    def test_description_and_model_validation_happen_before_host_contact(self):
        for description, model in [('', 'mistral'), ('x' * 8193, 'mistral'), ('x', 'bad model'),
                                   (None, 'mistral'), ('bad\x00input', 'mistral'), ('cafe\u0301', 'mistral')]:
            fake = FakeDraftTransport()
            with self.subTest(description=type(description).__name__, model=model), self.assertRaises(SetupDraftError):
                LocalDraftBuilder(fake).prepare(description, model, clock=lambda: NOW)
            self.assertEqual(fake.inspections, [])
            self.assertEqual(fake.requests, [])

    def test_once_rejects_offset_seconds_and_fractions_instead_of_truncating_utc(self):
        # In particular, the local wall microsecond can be zero while a
        # fractional UTC offset creates a subsecond UTC instant.
        for offset in ('+00:01:00.5', '+00:00:00.5', '-08:00:00.5', '+01:02:03', '+00:00:00'):
            value = proposal(cadence='once', interval_value='', interval_unit='',
                             once_at='2026-12-01T09:00:00' + offset)
            with self.subTest(offset=offset), self.assertRaisesRegex(
                    SetupDraftError, 'LOCAL_SETUP_FUTURE_SECOND_PRECISION_REQUIRED'):
                validate_proposal(value, clock=lambda: NOW)
        value = proposal(cadence='once', interval_value='', interval_unit='',
                         once_at='2026-12-01T09:00:00+05:45')
        self.assertEqual(validate_proposal(value, clock=lambda: NOW), value)

    def test_transport_unavailable_is_sanitized_and_never_retried(self):
        fake = FakeDraftTransport()
        fake.inspect_error = RuntimeError('SECRET internal device path')
        with self.assertRaises(SetupDraftError) as caught:
            LocalDraftBuilder(fake).prepare('Clear request', 'mistral', clock=lambda: NOW)
        self.assertEqual(str(caught.exception), 'LOCAL_SETUP_UNAVAILABLE')
        self.assertNotIn('SECRET', str(caught.exception))
        self.assertEqual(fake.requests, [])
        self.assertEqual(len(fake.inspections), 1)

    def test_once_that_expires_during_generation_is_not_offered_as_future(self):
        value = proposal(cadence='once', interval_value='', interval_unit='', once_at='2026-11-20T20:00:30Z')
        fake = FakeDraftTransport(value)
        clock_values = iter((NOW, NOW + timedelta(seconds=31)))
        with self.assertRaises(SetupDraftError):
            LocalDraftBuilder(fake).prepare('One time at20:00:30UTC', 'mistral', clock=lambda: next(clock_values))
        self.assertEqual(len(fake.requests), 1)

    def test_response_identity_cloud_tools_and_wire_shape_are_rejected(self):
        cases = [({'model': 'other:latest'}, {}), ({'done': False}, {}),
                 ({'remote_host': 'remote.invalid'}, {}), ({'remote_model': 'cloud-model'}, {}),
                 ({}, {'role': 'user'}), ({}, {'tool_calls': [{'function': {'name': 'save'}}]}),
                 ({}, {'content': None}), ({}, {'content': ' '}), ({}, {'content': 'x' * 32769})]
        for result, message in cases:
            fake = FakeDraftTransport()
            fake.response_updates, fake.message_updates = result, message
            with self.subTest(result=result, message=list(message)), self.assertRaises(SetupDraftError):
                LocalDraftBuilder(fake).prepare('Clear request', 'mistral', clock=lambda: NOW)
            self.assertEqual(len(fake.requests), 1)

    def test_malformed_duplicate_or_nonobject_json_is_not_accepted(self):
        for raw in ('not JSON', '```json\n{}\n```', '[]', '{"status":"draft","status":"clarify"}',
                    '{"value":NaN}', json.dumps(proposal(extra='do not save'))):
            fake = FakeDraftTransport()
            fake.raw = raw
            with self.subTest(raw=raw[:32]), self.assertRaises(SetupDraftError):
                LocalDraftBuilder(fake).prepare('Clear request', 'mistral', clock=lambda: NOW)
            self.assertEqual(len(fake.requests), 1)
