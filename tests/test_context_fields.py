"""Repeated user data through real custody; simulated local owner boundary.

No owner store, model, listener, credential, document fetch or delivery is used.
The native authoring/approval/event producers run over disposable local storage.
"""
from contextlib import closing
from copy import deepcopy
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from integrations.chatgpt.memento_events.feedback import request_for, validate_report
from integrations.chatgpt.memento_events.local_ui import _definition, open_store
from integrations.chatgpt.memento_events.principles import APPROVED, PrincipleContent
from integrations.chatgpt.memento_events.user_input import (
    KIND, core_items, empty_input, ensure_context_text, read_input, retain_input,
    source_items, validate_input)
from triadicbrain.assurance import control_authoring as authoring
from triadicbrain.assurance.canonical import canonical_bytes, sha256_bytes


def structured(**updates):
    value = {**empty_input(), 'purpose': 'Keep approved context explicit.',
        'core_instructions': [' Preserve uncertainty.  ', 'Use evidence. Café 🎵\nKeep this line.'],
        'sources': [
            {'source_kind': 'Pinned chapter', 'reference': 'Library/first-source.md'},
            {'source_kind': 'Owner notes', 'reference': 'C:\\Notes\\second-source.md'}],
        'feedback_enabled': 'on', 'feedback_request': 'Report each assigned source honestly.',
        'feedback_window_seconds': '60'}
    value.update(updates)
    return value


class ContextValidationTests(unittest.TestCase):
    def test_exact_items_and_sources_are_copied_without_splitting_or_normalization(self):
        value = structured()
        text = '\n\n'.join(value['core_instructions'])
        snapshot = canonical_bytes(value)
        accepted = validate_input(value)
        self.assertEqual(canonical_bytes(accepted), snapshot)
        self.assertEqual(ensure_context_text(text, accepted), text)
        items, sources = core_items(text, accepted), source_items(accepted)
        self.assertEqual(items, value['core_instructions'])
        self.assertEqual(sources, value['sources'])
        items[0] = 'Local copy changed.'
        sources[0]['reference'] = 'Different local copy.'
        self.assertEqual(canonical_bytes(value), snapshot)
        with self.assertRaisesRegex(ValueError, 'CORE_INSTRUCTIONS_SOURCE_TEXT_CHANGED'):
            ensure_context_text(text + '\n', value)

    def test_legacy_input_hash_output_and_unsplit_text_remain_exact(self):
        value = {**empty_input(), 'source_kind': 'Legacy source', 'reference': 'same.md',
            'feedback_enabled': 'on', 'feedback_request': 'Exact old report request.',
            'feedback_window_seconds': '60'}
        before = canonical_bytes(value)
        accepted = validate_input(value)
        self.assertEqual(canonical_bytes(accepted), before)
        self.assertEqual(sha256_bytes(canonical_bytes(accepted)), sha256_bytes(before))
        text = '\nOne old text block.\n\nA second paragraph is not another item.  '
        self.assertEqual(core_items(text, value), [text])
        self.assertEqual(ensure_context_text(text, value), text)
        self.assertEqual(source_items(value), [{'source_kind': 'Legacy source', 'reference': 'same.md'}])
        self.assertEqual(request_for(value), {'request': 'Exact old report request.',
            'window_seconds': 60, 'assigned_sources': ['same.md'],
            'authority': 'USER_APPROVED_REPORT_REQUEST_NO_NEW_ACCESS'})
        self.assertEqual(empty_input(), {'source_kind': '', 'reference': '', 'action': ''})
        self.assertIsNone(request_for(empty_input()))

    def test_instruction_count_and_joined_utf8_bounds_include_separators(self):
        for items in (['x'] * 32, ['x' * 4095, 'y' * 4095], ['é' * 2047, 'x' * 4096]):
            with self.subTest(length=len(items)):
                self.assertEqual(validate_input(structured(core_instructions=items))['core_instructions'], items)
        for items in ([], ['x'] * 33, [''], [' \n\t'], ['e\u0301'], ['x\x00'], [42],
                      ['x' * 4096, 'y' * 4095], ['é' * 2048, 'x' * 4096], ('tuple',)):
            with self.subTest(type=type(items).__name__), self.assertRaises(ValueError):
                validate_input(structured(core_instructions=items))

    def test_sources_are_bounded_exact_rows_and_cannot_mix_legacy_values(self):
        self.assertEqual(source_items(structured(sources=[])), [])
        maximal = [{'source_kind': '', 'reference': 'r' * 2048} for _ in range(8)]
        self.assertEqual(source_items(structured(sources=maximal)), maximal)
        short = [{'source_kind': '', 'reference': str(index)} for index in range(16)]
        self.assertEqual(len(source_items(structured(sources=short))), 16)
        invalid = [short + [{'source_kind': '', 'reference': 'seventeenth'}],
            [{'source_kind': '', 'reference': ''}], [{'source_kind': '', 'reference': '  '}],
            [{'source_kind': 'x' * 129, 'reference': 'ref'}],
            [{'source_kind': '', 'reference': 'é' * 1025}],
            [{'source_kind': '', 'reference': 'e\u0301'}],
            [{'source_kind': '', 'reference': 'r', 'fetch': True}],
            [{'reference': 'r'}], [None], (),
            [{**row, 'source_kind': 'x' if index == 0 else ''} for index, row in enumerate(maximal)]]
        for sources in invalid:
            with self.subTest(type=type(sources).__name__), self.assertRaises(ValueError):
                validate_input(structured(sources=sources))
        for update in ({'source_kind': 'Ambiguous'}, {'reference': 'legacy.md'}):
            with self.assertRaisesRegex(ValueError, 'LEGACY_AND_STRUCTURED_SOURCES_CANNOT_MIX'):
                validate_input(structured(**update))
        for missing in ('core_instructions', 'sources'):
            value = structured(); del value[missing]
            with self.assertRaisesRegex(ValueError, 'PAIRED_CONTEXT_FIELDS_REQUIRED'):
                validate_input(value)

    def test_feedback_enumerates_exact_references_including_repetition(self):
        sources = [{'source_kind': 'First', 'reference': 'same.md'},
                   {'source_kind': 'Second', 'reference': 'C:\\Notes\\café.md'},
                   {'source_kind': 'Again', 'reference': 'same.md'}]
        feedback = request_for(structured(sources=sources))
        expected = [row['reference'] for row in sources]
        self.assertEqual(feedback['assigned_sources'], expected)
        report = {'received_guidance': 'uncertain', 'application': 'No source access independently verified.',
            'sources': [{'reference': ref, 'status': 'not_consulted'} for ref in expected]}
        self.assertEqual(validate_report(report, expected), report)
        with self.assertRaises(ValueError):
            validate_report({**report, 'sources': list(reversed(report['sources'][:2]))}, expected)


class ContextCustodyTests(unittest.TestCase):
    def setUp(self):
        self.temporary = TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.store = open_store(Path(self.temporary.name) / 'state')
        self.principal = {'id': 'CONTEXT-TEST-OWNER', 'role': 'custodian', 'credential_version': 1}
        self.profile_id = 'CONTEXT-TEST-PROFILE'
        self.content = self.reopen_content()

    def reopen_content(self):
        # Synthetic authority injection; native Windows custody is not claimed.
        return PrincipleContent(self.store, origin='SCRIPTED', authorize=lambda p, f, a:
            p == self.principal and f == self.profile_id and a in ('approve', 'deliver', 'revoke'))

    def count(self):
        with closing(self.store.connect()) as db:
            return db.execute('SELECT COUNT(*) FROM events').fetchone()[0]

    def source(self, text):
        return authoring.retain_authoring_source(self.store, self.principal, {
            'format': 'text/plain; charset=utf-8', 'text': text,
            'selected_scope': 'Exact disposable test source.', 'origin': {'kind': 'SYNTHETIC',
                'label': 'Context backend fixture', 'edition': None, 'rights': 'Test data'}})

    def draft(self, text, inputs, *, bypass_retention_check=False):
        retained = self.source(text)
        if bypass_retention_check:
            # Simulate malformed historical associated data; current producer
            # cannot create this association. Real consumers must still refuse.
            with self.store.write() as db:
                self.store.event(db, None, KIND, self.principal['id'], {
                    'source_event_sha256': retained['source_ref']['source_event_sha256'],
                    'user_input': inputs})
        else:
            retain_input(self.store, self.principal, retained['source_ref'], inputs)
        result = authoring.save_authoring_draft(self.store, self.principal, _definition(self.profile_id),
            source_ref=retained['source_ref'], extraction={'method': 'DIRECT_UTF8_TEXT', 'version': 1,
                'source_sha256': sha256_bytes(text.encode('utf-8')),
                'clauses': [{'id': 'USER-TEXT', 'start_byte': 0, 'end_byte': len(text.encode('utf-8'))}],
                'unreadable': []}, clause_dispositions=[{'clause_id': 'USER-TEXT',
                    'state': 'UNRESOLVED', 'control_ids': [], 'note': 'Disposable exact context'}])
        return retained, result

    def approve(self, draft):
        preview = self.content.preview(self.principal, draft['draft_id'], draft['draft_sha256'])
        digest = self.content.approve(self.principal, preview,
            confirmed_sha256=preview['preview_sha256'], confirmation='CONFIRM')
        return preview, digest

    def event(self):
        return self.content.event(self.principal, self.profile_id,
            occurrence_id='CONTEXT-ONLY-NO-DELIVERY', occurred_at='2026-11-21T20:00:00Z')

    def test_real_approval_event_reopen_and_revocation_preserve_exact_context(self):
        inputs = structured()
        text = '\n\n'.join(inputs['core_instructions'])
        retained, draft = self.draft(text, inputs)
        with closing(self.store.connect()) as db:
            self.assertEqual(read_input(db, self.principal, retained['source_ref']), inputs)
        preview, digest = self.approve(draft)
        self.assertEqual(preview['text'], text)
        self.assertEqual(preview['user_input'], inputs)
        before = self.count()
        body = self.event()
        data = json.loads(body)['data']
        self.assertEqual(data['text'], text)
        self.assertEqual(data['user_input'], inputs)
        self.assertEqual(data['feedback']['assigned_sources'], [row['reference'] for row in inputs['sources']])
        self.assertEqual(data['adherence'], 'NOT_ESTABLISHED')
        self.content = self.reopen_content()
        self.assertEqual(self.event(), body)
        self.assertEqual(self.count(), before)  # Producing a body is not a send/receipt.
        self.content.revoke(self.principal, self.profile_id, expected_approval_sha256=digest)
        with self.assertRaisesRegex(ValueError, 'CURRENT_PRINCIPLE_APPROVAL_REQUIRED'):
            self.event()

    def test_join_mismatch_is_refused_at_retention_preview_approval_and_event(self):
        inputs = structured(core_instructions=['Different exact words.'])
        source = self.source('Native source remains unchanged.')
        before = self.count()
        with self.assertRaisesRegex(ValueError, 'CORE_INSTRUCTIONS_SOURCE_TEXT_CHANGED'):
            retain_input(self.store, self.principal, source['source_ref'], inputs)
        self.assertEqual(self.count(), before)
        retained, draft = self.draft('Malformed historical native source.', inputs, bypass_retention_check=True)
        with self.assertRaisesRegex(ValueError, 'CORE_INSTRUCTIONS_SOURCE_TEXT_CHANGED'):
            self.content.preview(self.principal, draft['draft_id'], draft['draft_sha256'])
        with self.assertRaisesRegex(ValueError, 'CORE_INSTRUCTIONS_SOURCE_TEXT_CHANGED'):
            self.content.approve(self.principal, {'draft_id': draft['draft_id'],
                'draft_sha256': draft['draft_sha256'], 'preview_sha256': '0' * 64},
                confirmed_sha256='0' * 64, confirmation='CONFIRM')
        with self.store.write() as db:
            self.store.event(db, None, APPROVED, self.principal['id'], {'profile_id': self.profile_id,
                'owner_id': self.principal['id'], 'credential_version': 1, 'draft_id': draft['draft_id'],
                'draft_sha256': draft['draft_sha256'], 'source_ref': retained['source_ref'],
                'text_sha256': sha256_bytes(retained['source']['text'].encode('utf-8')),
                'approval_origin': 'SCRIPTED', 'user_input': inputs})
        with self.assertRaisesRegex(ValueError, 'CORE_INSTRUCTIONS_SOURCE_TEXT_CHANGED'):
            self.event()

    def test_item_boundaries_and_source_order_are_part_of_exact_approval_digest(self):
        first = structured(core_instructions=['A\n\nB', 'C'])
        text = '\n\n'.join(first['core_instructions'])
        _, draft = self.draft(text, first)
        original_preview, original_digest = self.approve(draft)
        second = structured(core_instructions=['A', 'B\n\nC'], sources=list(reversed(first['sources'])))
        self.assertEqual('\n\n'.join(second['core_instructions']), text)
        _, revised = self.draft(text, second)
        revised_preview = self.content.preview(self.principal, revised['draft_id'], revised['draft_sha256'])
        self.assertEqual(original_preview['text_sha256'], revised_preview['text_sha256'])
        self.assertNotEqual(original_preview['preview_sha256'], revised_preview['preview_sha256'])
        forged = deepcopy(revised_preview)
        forged['user_input']['sources'] = first['sources']
        before = self.count()
        with self.assertRaises(ValueError):
            self.content.approve(self.principal, forged,
                confirmed_sha256=forged['preview_sha256'], confirmation='CONFIRM')
        self.assertEqual(self.count(), before)
        _, revised_digest = self.approve(revised)
        self.assertNotEqual(revised_digest, original_digest)
        self.assertEqual(json.loads(self.event())['data']['user_input'], second)

    def test_legacy_native_approval_event_has_no_new_fields_or_reporting_obligation(self):
        text = 'Legacy paragraph one.\n\nLegacy paragraph two remains one text.'
        inputs = {**empty_input(), 'source_kind': 'Legacy', 'reference': 'old.md'}
        _, draft = self.draft(text, inputs)
        preview, _ = self.approve(draft)
        self.assertEqual(canonical_bytes(preview['user_input']), canonical_bytes(inputs))
        data = json.loads(self.event())['data']
        self.assertEqual(data['text'], text)
        self.assertEqual(data['user_input'], inputs)
        self.assertNotIn('core_instructions', data['user_input'])
        self.assertNotIn('sources', data['user_input'])
        self.assertNotIn('feedback', data)
        self.assertEqual(core_items(data['text'], data['user_input']), [text])


if __name__ == '__main__':
    unittest.main()
