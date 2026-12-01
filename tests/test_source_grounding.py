"""Real authoring, scheduler, source I/O and journal; simulated local inference."""
from contextlib import redirect_stderr, redirect_stdout
from datetime import timedelta
from io import StringIO
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if __name__ == '__main__':
    sys.path[:0] = [str(ROOT), str(ROOT/'src'), str(ROOT/'tests')]

import test_ollama_local as base_ollama
from test_cadence_delivery import Clock
from integrations.chatgpt.memento_events.local_ui import create_app
from integrations.chatgpt.memento_events.ollama_local import LocalOllama, LoopbackOllama, OllamaUnavailable, SOURCE_BUNDLE
from integrations.chatgpt.memento_events.source_documents import SourceReader, SourceError
from integrations.chatgpt.memento_events.source_grounding import check_budget, citations
from integrations.chatgpt.memento_events.cadence import parse


class GroundedModel(base_ollama.FakeOllama):
    """Fake model only; actual source/schedule/custody consumers run unchanged."""
    def source_context(self, model):
        return 32768

    def chat_sources(self, model, messages, before_write, context_tokens):
        check_budget(messages, context_tokens)
        return self.chat(model, messages, before_write)


class SourceGroundingTests(unittest.IsolatedAsyncioTestCase):
    hidden = base_ollama.LocalOllamaTests.hidden
    post = base_ollama.LocalOllamaTests.post
    confirm_schedule = base_ollama.LocalOllamaTests.confirm_schedule
    draft = base_ollama.LocalOllamaTests.draft
    approve = base_ollama.LocalOllamaTests.approve
    approve_fields = base_ollama.LocalOllamaTests.approve_fields

    async def asyncSetUp(self):
        await base_ollama.LocalOllamaTests.asyncSetUp(self)
        self.fake = GroundedModel()
        self.ollama = LocalOllama(self.editor, self.fake)
        self.document = self.root.parent / 'current-context.md'
        self.document.write_text('Project calibration is 442 Hz.\n', encoding='utf-8')

    async def ready(self, *, enable=True):
        text = 'Check the prior assumption that calibration is 440 Hz against the assigned source. Correct it with a source quote.'
        saved = await self.post('/draft', {'text': text, 'draft_sha256': '',
            'source_kind': 'Project calibration', 'reference': str(self.document), 'action': ''})
        self.assertEqual(saved.status_code, 303, saved.text)
        await self.approve(await self.client.get('/preview'))
        await self.confirm_schedule({'cadence': 'interval', 'interval_value': '1', 'interval_unit': 'minutes',
                                     'time': '', 'timezone': '', 'schedule_sha256': ''})
        review = self.ollama.review('mistral', True)
        if enable:
            self.ollama.approve('mistral', review['confirmation_sha256'], True)
        return review

    async def test_no_source_permission_keeps_legacy_connection_and_never_reads(self):
        await self.ready(enable=False)
        with patch.object(self.ollama, '_read_sources', side_effect=AssertionError('NO_SOURCE_PERMISSION')):
            review = self.ollama.review('mistral')
            self.ollama.approve('mistral', review['confirmation_sha256'])
            self.clock.now += timedelta(minutes=1)
            self.assertEqual(self.ollama.run_due()['status'], 'MODEL_RESPONDED')
        self.assertEqual(self.ollama.status()['source_reading'], 'REFERENCES_ONLY')
        self.assertNotIn('Assigned source text', json.dumps(self.fake.sent))

    async def test_review_exact_snapshot_change_and_stripped_opt_in_are_denied(self):
        review = await self.ready(enable=False)
        with self.assertRaises(OllamaUnavailable):
            self.ollama.approve('mistral', review['confirmation_sha256'])
        self.document.write_text('Project calibration is 443 Hz.\n', encoding='utf-8')
        with self.assertRaises(OllamaUnavailable):
            self.ollama.approve('mistral', review['confirmation_sha256'], True)
        self.assertEqual(self.ollama.status()['state'], 'OFF')
        self.assertEqual(self.fake.sent, [])

    async def second_inspection_failure(self, read_sources):
        await self.ready(enable=read_sources)
        if not read_sources:
            review = self.ollama.review('mistral')
            self.ollama.approve('mistral', review['confirmation_sha256'])
        self.clock.now += timedelta(minutes=1)
        inspected, count = self.fake.inspect, 0
        def fail_second(model):
            nonlocal count
            count += 1
            if count == 2:
                raise OllamaUnavailable('APPROVED_MODEL_CHANGED')
            return inspected(model)
        with patch.object(self.fake, 'inspect', side_effect=fail_second):
            self.assertEqual(self.ollama.run_due()['status'], 'NOT_SENT')
            self.assertEqual(self.ollama.run_due()['status'], 'NOT_DUE_OR_ALREADY_ATTEMPTED')
        self.assertEqual(self.fake.sent, [])

        row = self.ollama.status()['attempts'][0]
        self.assertEqual(bool(row['source_evidence']), read_sources)
        self.assertEqual(row['diagnostic'], 'MV-SOURCE-NOT-SUPPLIED' if read_sources else 'MV-OLLAMA-NOT-SENT')

    async def test_second_inspection_failure_legacy_spends_claim_without_exception_or_replay(self):
        await self.second_inspection_failure(False)

    async def test_second_inspection_failure_source_spends_claim_without_exception_or_replay(self):
        await self.second_inspection_failure(True)

    async def test_current_source_reread_two_generated_occurrences_and_exact_quote_checks(self):
        await self.ready()
        hashes = []
        for pitch in (442, 443):
            quote = f'Project calibration is {pitch} Hz.'
            self.document.write_text(quote+'\n', encoding='utf-8')
            self.fake.reply = json.dumps({'context_check': 'The earlier assumption differs.',
                'correction': f'Use {pitch} Hz.', 'sources': [{'id': 'S1', 'quote': quote}], 'uncertainty': 'One source.'})
            self.clock.now += timedelta(minutes=1)
            self.assertEqual(self.ollama.run_due()['status'], 'MODEL_RESPONDED')
            item = self.ollama.status()['attempts'][0]
            self.assertTrue(item['source_evidence']['all_citations_match'])
            self.assertEqual(item['source_evidence']['status'], 'TEXT_SUPPLIED_WITH_RESPONSE')
            self.assertEqual(item['source_use'], 'NOT_VERIFIED')
            self.assertEqual(item['receipt'], 'LOCAL_CONSUMER_ACKNOWLEDGED')
            self.assertIn(quote, self.fake.sent[-1][-2]['content'])
            hashes.append(item['sources'][0]['sha256'])
            self.assertEqual(self.ollama.run_due()['status'], 'NOT_DUE_OR_ALREADY_ATTEMPTED')
        self.assertNotEqual(*hashes)
        self.assertEqual(len(self.fake.sent), 2)

    async def test_missing_source_spends_attempt_without_partial_body_or_replay(self):
        await self.ready()
        self.document.unlink()
        self.clock.now += timedelta(minutes=1)
        self.assertEqual(self.ollama.run_due()['status'], 'NOT_SENT')
        self.assertEqual(self.fake.sent, [])
        failed = self.ollama.status()['attempts'][0]['source_evidence']
        self.assertEqual(failed['error'], 'SOURCE_LOCAL_UNAVAILABLE')
        self.document.write_text('Restored project calibration is 443 Hz.', encoding='utf-8')
        self.assertEqual(self.ollama.run_due()['status'], 'NOT_DUE_OR_ALREADY_ATTEMPTED')
        self.assertEqual(self.ollama.status()['attempts'][0]['source_evidence']['status'], 'NOT_SUPPLIED')

    async def test_revoke_during_source_acquisition_and_pause_before_write_block_body(self):
        await self.ready()
        read = self.ollama._read_sources
        def revoke(references):
            result = read(references)
            self.editor.content.revoke(self.editor.principal, self.editor.profile_id,
                expected_approval_sha256=self.editor.head()['digest'])
            return result
        self.clock.now += timedelta(minutes=1)
        with patch.object(self.ollama, '_read_sources', side_effect=revoke):
            self.assertEqual(self.ollama.run_due()['status'], 'NOT_SENT')
        self.assertEqual(self.fake.sent, [])
        self.assertFalse(self.ollama.status()['delivery_enabled'])

    async def test_pause_at_grounded_body_boundary_stays_uncertain_and_unwritten(self):
        await self.ready()
        self.clock.now += timedelta(minutes=1)
        self.fake.before_chat = self.ollama.pause
        self.assertEqual(self.ollama.run_due()['status'], 'UNKNOWN')
        self.assertEqual(self.fake.sent, [])
        item = self.ollama.status()['attempts'][0]
        self.assertEqual(item['source_evidence']['status'], 'PREPARED_WRITE_UNCERTAIN')
        self.assertTrue(item['prompt_sha256'])

    async def test_bundle_journal_failure_prevents_model_body(self):
        await self.ready()
        self.clock.now += timedelta(minutes=1)
        append = self.editor.store.event
        def fail_bundle(db, record, kind, actor, details):
            if kind == SOURCE_BUNDLE:
                raise RuntimeError('no source bundle committed')
            return append(db, record, kind, actor, details)
        with patch.object(self.editor.store, 'event', side_effect=fail_bundle):
            self.assertEqual(self.ollama.run_due()['status'], 'NOT_SENT')
        self.assertEqual(self.fake.sent, [])

    async def test_uncertain_source_send_fresh_process_no_reread_then_next_due_runs(self):
        await self.ready()
        self.clock.now += timedelta(minutes=1)
        self.fake.lost = True
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            self.assertEqual(self.ollama.run_due()['status'], 'UNKNOWN')
        self.assertEqual(out.getvalue()+err.getvalue(), '')
        for offset, expected in ((0, ('NOT_DUE_OR_ALREADY_ATTEMPTED', 0)), (1, ('MODEL_RESPONDED', 1))):
            when = (self.clock.now+timedelta(minutes=offset)).isoformat()
            child = subprocess.run([sys.executable, '-I', '-B', str(Path(__file__).resolve()),
                '--reopen', str(self.root), when], capture_output=True, timeout=30, check=True)
            self.assertEqual(child.stderr, b'')
            value = json.loads(child.stdout)
            self.assertEqual((value['status'], value['sent']), expected)
            self.assertEqual(value['reads'], expected[1])
        self.assertEqual(self.ollama.status()['attempts'][1]['status'], 'UNKNOWN')

    def test_quote_and_context_checks_do_not_promote_bad_or_trivial_model_claims(self):
        docs = [{'id': 'S1', 'text': 'Calibration is 442 Hz.'}]
        for reply in ('received', '{', '['*4000, json.dumps({'sources': [{'id': 'S1', 'quote': ' '}]})):
            self.assertEqual(citations(reply, docs), [])
        bad = citations(json.dumps({'sources': [{'id': 'S1', 'quote': 'Calibration is 440 Hz.'}]}), docs)
        self.assertFalse(bad[0]['quote_matches'])
        with self.assertRaises(SourceError) as denied:
            check_budget([{'content': 'x'*32768}], 32768)
        self.assertEqual(denied.exception.code, 'SOURCE_CONTEXT_TOO_LARGE')


if __name__ == '__main__':
    if len(sys.argv) == 4 and sys.argv[1] == '--reopen':
        clock = Clock(); clock.now = parse(sys.argv[3])
        editor = create_app(Path(sys.argv[2]), clock=clock).state.editor
        model = GroundedModel()
        class CountingReader(SourceReader):
            reads = 0
            def collect(self, references):
                self.reads += 1
                return super().collect(references)
        reader = CountingReader()
        result = LocalOllama(editor, model, source_reader=reader).run_due()
        print(json.dumps({'status': result['status'], 'sent': len(model.sent), 'reads': reader.reads}))
    else:
        unittest.main()
