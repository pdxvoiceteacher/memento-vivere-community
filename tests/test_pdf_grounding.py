"""PDF -> real editor/approval/cadence/LocalPull; only inference is simulated.

Disposable local files, real pypdf and Windows resource guard. No owner state,
Google account, external HTTPS or cloud credentials are involved.
"""
from datetime import timedelta
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if __name__ == '__main__':
    sys.path[:0] = [str(ROOT), str(ROOT / 'src'), str(ROOT / 'tests')]

import test_source_grounding as grounded
import test_source_pdf as pdf_fixture
from integrations.chatgpt.memento_events.source_documents import SourceReader
from integrations.chatgpt.memento_events.ollama_local import LocalOllama


def pdf_bytes(*texts):
    return pdf_fixture.document(texts)


class PDFGroundingTests(unittest.IsolatedAsyncioTestCase):
    hidden = grounded.SourceGroundingTests.hidden
    post = grounded.SourceGroundingTests.post
    confirm_schedule = grounded.SourceGroundingTests.confirm_schedule
    draft = grounded.SourceGroundingTests.draft
    approve = grounded.SourceGroundingTests.approve
    approve_fields = grounded.SourceGroundingTests.approve_fields
    ready = grounded.SourceGroundingTests.ready

    async def asyncSetUp(self):
        await grounded.SourceGroundingTests.asyncSetUp(self)
        self.document = self.root.parent / 'assigned-context.pdf'
        self.document.write_bytes(pdf_bytes('Project calibration is 442 Hz.', 'Use the current project value.'))

    async def test_approved_pdf_pages_and_manifest_reach_real_queue_and_result(self):
        review = await self.ready()
        self.assertEqual(review['source_preview'][0]['media_type'], 'application/pdf')
        self.fake.reply = json.dumps({'context_check': 'Old value differs.', 'correction': 'Use 442 Hz.',
            'sources': [{'id': 'S1', 'quote': 'Project calibration is 442 Hz.'}], 'uncertainty': 'One document.'})
        self.clock.now += timedelta(minutes=1)
        self.assertEqual(self.ollama.run_due()['status'], 'MODEL_RESPONDED')
        item = self.ollama.status()['attempts'][0]
        self.assertEqual([p['page'] for p in item['sources'][0]['pages']], [1, 2])
        self.assertIn('pypdf-7.2.0', item['sources'][0]['parser'])
        self.assertIn('[PDF page 2]', self.fake.sent[-1][-2]['content'])
        self.assertTrue(item['source_evidence']['all_citations_match'])
        self.assertEqual(item['source_use'], 'NOT_VERIFIED')
        self.assertEqual(self.ollama.run_due()['status'], 'NOT_DUE_OR_ALREADY_ATTEMPTED')

    async def test_pdf_changed_after_review_cannot_approve_old_snapshot(self):
        review = await self.ready(enable=False)
        self.document.write_bytes(pdf_bytes('Project calibration is 443 Hz.'))
        with self.assertRaises(grounded.OllamaUnavailable):
            self.ollama.approve('mistral', review['confirmation_sha256'], True)
        self.assertEqual(self.fake.sent, [])
        self.assertEqual(self.ollama.status()['state'], 'OFF')

    async def test_revoke_during_pdf_acquisition_blocks_model_body(self):
        await self.ready()
        read = self.ollama._read_sources
        def revoke(refs):
            result = read(refs)
            self.editor.content.revoke(self.editor.principal, self.editor.profile_id,
                expected_approval_sha256=self.editor.head()['digest'])
            return result
        self.clock.now += timedelta(minutes=1)
        with patch.object(self.ollama, '_read_sources', side_effect=revoke):
            self.assertEqual(self.ollama.run_due()['status'], 'NOT_SENT')
        self.assertEqual(self.fake.sent, [])

    async def test_invalid_pdf_after_approval_is_spent_without_partial_prompt(self):
        await self.ready()
        self.document.write_bytes(b'%PDF-1.7\ninvalid-private-marker')
        self.clock.now += timedelta(minutes=1)
        self.assertEqual(self.ollama.run_due()['status'], 'NOT_SENT')
        self.assertEqual(self.fake.sent, [])
        self.assertEqual(self.ollama.status()['attempts'][0]['source_evidence']['error'], 'SOURCE_PDF_INVALID')
        self.document.write_bytes(pdf_bytes('Restored complete source.'))
        self.assertEqual(self.ollama.run_due()['status'], 'NOT_DUE_OR_ALREADY_ATTEMPTED')

    async def test_pdf_ambiguous_send_fresh_process_no_replay_then_next_due(self):
        await self.ready()
        self.clock.now += timedelta(minutes=1)
        self.fake.lost = True
        self.assertEqual(self.ollama.run_due()['status'], 'UNKNOWN')
        # Trusted test dependency directory only; no source bytes, credentials
        # or owner data in arguments, environment variables or test output.
        dependency = str(Path(importlib.util.find_spec('pypdf').origin).parent.parent)
        bootstrap = ('import runpy,sys;sys.path.insert(0,' + repr(dependency) +
                     ');runpy.run_path(' + repr(str(Path(grounded.__file__))) + ',run_name="__main__")')
        for offset, expected in ((0, ('NOT_DUE_OR_ALREADY_ATTEMPTED', 0)), (1, ('MODEL_RESPONDED', 1))):
            child = subprocess.run([sys.executable, '-I', '-B', '-c', bootstrap,
                '--reopen', str(self.root), (self.clock.now + timedelta(minutes=offset)).isoformat()],
                capture_output=True, timeout=30, check=True)
            self.assertEqual(child.stderr, b'')
            value = json.loads(child.stdout)
            self.assertEqual((value['status'], value['sent']), expected)
            self.assertEqual(value['reads'], expected[1])
        self.assertEqual(self.ollama.status()['attempts'][1]['status'], 'UNKNOWN')


if __name__ == '__main__':
    unittest.main()
