"""Real source-review forms and PDF worker; disposable state and fake inference."""
from datetime import timedelta
from contextlib import closing
import json
import unittest
from unittest.mock import patch

from integrations.chatgpt.memento_events.source_https import PublicDocumentHTTPS

import test_source_grounding_ui as grounded_ui
import test_source_pdf as fixture


class PDFSourceUITests(unittest.IsolatedAsyncioTestCase):
    hidden = grounded_ui.SourceGroundingUITests.hidden
    post = grounded_ui.SourceGroundingUITests.post
    prepare_source = grounded_ui.SourceGroundingUITests.prepare_source
    source_review = grounded_ui.SourceGroundingUITests.source_review
    approval_fields = grounded_ui.SourceGroundingUITests.approval_fields

    async def asyncSetUp(self):
        await grounded_ui.SourceGroundingUITests.asyncSetUp(self)
        self.source = self.root.parent / 'assigned-source.pdf'
        self.source.write_bytes(fixture.document(['Current calibration is 442 Hz.',
            '<script>source text is data</script>']))

    async def test_pdf_review_escape_explicit_approval_dispatch_and_separate_evidence(self):
        await self.prepare_source()
        review = await self.source_review()
        self.assertEqual(review.status_code, 200, review.text)
        self.assertIn('[PDF page 1]', review.text)
        self.assertIn('[PDF page 2]', review.text)
        self.assertIn('&lt;script&gt;source text is data&lt;/script&gt;', review.text)
        self.assertNotIn('<script>source text is data</script>', review.text)
        self.assertFalse(self.editor.ollama.status()['delivery_enabled'])
        fields = self.approval_fields(review)
        self.assertEqual((await self.post('/ollama/approve', fields)).status_code, 303)
        self.fake.reply = json.dumps({'context_check': 'Compare current value.', 'correction': 'Use 442 Hz.',
            'sources': [{'id': 'S1', 'quote': 'Current calibration is 442 Hz.'}], 'uncertainty': 'One PDF.'})
        self.clock.now += timedelta(minutes=1)
        result = self.editor.ollama.run_due()
        self.assertEqual(result['status'], 'MODEL_RESPONDED')
        page = await self.client.get('/connections')
        self.assertIn('Current calibration is 442 Hz.', page.text)
        attempt = self.editor.ollama.status()['attempts'][0]
        self.assertEqual(len(attempt['sources'][0]['pages']), 2)
        self.assertEqual(attempt['source_use'], 'NOT_VERIFIED')

    async def test_private_drive_link_blocks_review_without_replacing_connection(self):
        await self.prepare_source(reference='https://docs.google.com/document/d/private-fixture/edit')
        before = (self.editor.latest(), self.editor.head(), self.editor.schedule(), self.editor.drive.status())
        with closing(self.editor.store.connect()) as db:
            event_count = db.execute('SELECT COUNT(*) FROM events').fetchone()[0]
        with (patch.object(PublicDocumentHTTPS, '__call__', side_effect=AssertionError('NO_PUBLIC_FETCH')) as fetch,
              patch.object(self.editor.drive, 'begin', side_effect=AssertionError('NO_AUTOMATIC_CONSENT')) as connect):
            review = await self.source_review()
        fetch.assert_not_called()
        connect.assert_not_called()
        self.assertEqual(review.status_code, 409, review.text)
        self.assertIn('Open Google Drive sources', review.text)
        self.assertIn('choose the exact documents in its picker', review.text)
        self.assertIn('A pasted Drive or ordinary Docs link and a browser sign-in do not connect Memento.', review.text)
        self.assertNotIn('Sign in with Google', review.text)
        self.assertNotIn('name="confirmation_sha256"', review.text)
        self.assertEqual(self.editor.ollama.status()['state'], 'OFF')
        self.assertEqual(self.editor.ollama.status()['attempts'], [])
        self.assertEqual((self.editor.latest(), self.editor.head(), self.editor.schedule(), self.editor.drive.status()), before)
        with closing(self.editor.store.connect()) as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM events').fetchone()[0], event_count)
        self.assertEqual(self.fake.sent, [])
