"""Disposable real PDF parsing and native child limits; no owner documents/I/O.

PDF fixtures are generated in memory using the pinned pypdf dependency. Native
Windows job tests are distinct from the finite-protocol and timeout tests.
"""
import hashlib
from io import BytesIO
import json
import os
import subprocess
import sys
import time
import unittest
from unittest.mock import patch

from pypdf import PdfWriter
from pypdf.generic import (DecodedStreamObject, DictionaryObject,
                           NameObject, NumberObject)

from integrations.chatgpt.memento_events import source_pdf as pdf


def document(pages, *, encrypted=False, compressed=False):
    """Produce pages: None blank, IMAGE raster-only, MIXED text plus raster."""
    writer = PdfWriter()
    font = writer._add_object(DictionaryObject({
        NameObject('/Type'): NameObject('/Font'),
        NameObject('/Subtype'): NameObject('/Type1'),
        NameObject('/BaseFont'): NameObject('/Helvetica')}))
    for text in pages:
        page = writer.add_blank_page(width=612, height=792)
        resources = DictionaryObject({NameObject('/Font'): DictionaryObject({NameObject('/F1'): font})})
        page[NameObject('/Resources')] = resources
        if text is None:
            continue
        stream = DecodedStreamObject()
        if text in {'IMAGE', 'MIXED'}:
            image = DecodedStreamObject()
            image.set_data(b'\xff\xff\xff')
            image.update({NameObject('/Type'): NameObject('/XObject'),
                          NameObject('/Subtype'): NameObject('/Image'),
                          NameObject('/Width'): NumberObject(1),
                          NameObject('/Height'): NumberObject(1),
                          NameObject('/ColorSpace'): NameObject('/DeviceRGB'),
                          NameObject('/BitsPerComponent'): NumberObject(8)})
            resources[NameObject('/XObject')] = DictionaryObject({NameObject('/Im1'): writer._add_object(image)})
            stream.set_data((b'BT /F1 12 Tf 50 700 Td (Extractable header.) Tj ET ' if text == 'MIXED' else b'')
                            + b'q 10 0 0 10 0 0 cm /Im1 Do Q')
        else:
            escaped = text.replace('\\', '\\\\').replace('(', '\\(').replace(')', '\\)')
            stream.set_data(('BT /F1 12 Tf 50 700 Td (' + escaped + ') Tj ET').encode('ascii'))
        page[NameObject('/Contents')] = writer._add_object(stream.flate_encode() if compressed else stream)
    if encrypted:
        writer.encrypt('fixture-only-password', algorithm='RC4-128')
    buffer = BytesIO()
    writer.write(buffer)
    return buffer.getvalue()


def expansion_document(size):
    writer = PdfWriter()
    page = writer.add_blank_page(width=100, height=100)
    stream = DecodedStreamObject()
    stream.set_data(b' ' * size)
    page[NameObject('/Contents')] = writer._add_object(stream.flate_encode())
    buffer = BytesIO()
    writer.write(buffer)
    return buffer.getvalue()


class SourcePDFTests(unittest.TestCase):
    def assert_error(self, code, raw, **kwargs):
        with self.assertRaises(pdf.PDFError) as caught:
            pdf.extract_pdf(raw, **kwargs)
        self.assertEqual(caught.exception.code, code)
        self.assertEqual(str(caught.exception), code)

    def test_real_two_page_text_and_page_provenance(self):
        raw = document(['Current correction: cobalt.', 'Second page: use the named source.'])
        result = pdf.extract_pdf(raw)
        self.assertEqual(result['text'], '[PDF page 1]\nCurrent correction: cobalt.\n\n[PDF page 2]\nSecond page: use the named source.')
        self.assertEqual(result['parser'], 'memento-pdf-v1/pypdf-7.2.0')
        for i, text in enumerate(['Current correction: cobalt.', 'Second page: use the named source.'], 1):
            self.assertEqual(result['pages'][i - 1], {'page': i,
                'text_sha256': hashlib.sha256(text.encode()).hexdigest(), 'characters': len(text)})

    def test_real_compressed_pdf_and_complete_reread(self):
        first = pdf.extract_pdf(document(['Use cobalt.'], compressed=True))
        changed = pdf.extract_pdf(document(['Correction: use indigo.'], compressed=True))
        self.assertNotEqual(first['pages'][0]['text_sha256'], changed['pages'][0]['text_sha256'])
        self.assertIn('Correction: use indigo.', changed['text'])

    def test_real_blank_image_only_or_partially_readable_refused(self):
        for pages in ([None], ['IMAGE'], ['First page readable.', None], ['First page readable.', 'IMAGE']):
            with self.subTest(pages=pages):
                self.assert_error('SOURCE_PDF_INVALID', document(pages))

    def test_real_mixed_image_page_supplies_only_extractable_text_not_visual_content(self):
        result = pdf.extract_pdf(document(['MIXED']))
        self.assertEqual(result['text'], '[PDF page 1]\nExtractable header.')
        self.assertEqual(result['pages'][0]['characters'], len('Extractable header.'))
        # A text-bearing page may still contain unread images/diagrams. This
        # result establishes page text extraction, never full visual reading.

    def test_real_encrypted_and_malformed_refused_without_password(self):
        self.assert_error('SOURCE_PDF_INVALID', document(['Private fixture body.'], encrypted=True))
        for raw in (b'', b'not a PDF', b'%PDF-1.7\nmalformed PRIVATE FIXTURE', document(['Text.'])[:200]):
            with self.subTest(size=len(raw)):
                self.assert_error('SOURCE_PDF_INVALID', raw)

    def test_real_page_count_and_extracted_text_bounds_no_partial_result(self):
        self.assert_error('SOURCE_PDF_INVALID', document(['One.'] * (pdf.MAX_PAGES + 1)))
        self.assert_error('SOURCE_TOO_LARGE', document(['A' * pdf.MAX_TEXT_BYTES], compressed=True))
        self.assert_error('SOURCE_TOO_LARGE', document(['A' * 9000, 'B' * 9000], compressed=True))

    def test_real_compressed_expansion_stops_at_decoding_budget(self):
        raw = expansion_document(pdf.MAX_CONTENT_BYTES * 2)
        self.assertLess(len(raw), 4000)
        self.assert_error('SOURCE_TOO_LARGE', raw)

    def test_input_bound_and_expired_deadline_do_not_spawn(self):
        with patch.object(pdf.subprocess, 'Popen') as spawn:
            self.assert_error('SOURCE_TOO_LARGE', b'%PDF-' + b'x' * pdf.MAX_RAW_BYTES)
            self.assert_error('SOURCE_READ_TIMEOUT', b'%PDF-fixture', deadline=time.monotonic() - 1)
            for invalid in (float('nan'), float('inf'), 'later'):
                self.assert_error('SOURCE_READ_TIMEOUT', b'%PDF-fixture', deadline=invalid)
            spawn.assert_not_called()

    def test_missing_dependency_fails_closed_without_spawning(self):
        with patch.object(pdf.importlib.util, 'find_spec', return_value=None), patch.object(pdf.subprocess, 'Popen') as spawn:
            self.assert_error('SOURCE_PDF_UNAVAILABLE', b'%PDF-fixture')
            spawn.assert_not_called()

    def test_document_text_is_not_in_child_arguments_or_environment(self):
        marker = 'DOCUMENT_PRIVATE_FIXTURE_NOT_A_PROCESS_ARGUMENT'
        raw = document([marker])
        actual = subprocess.Popen
        calls = []
        def spawn(command, **kwargs):
            calls.append((command, kwargs))
            return actual(command, **kwargs)
        with patch.dict(os.environ, {'MEMENTO_FIXTURE_SECRET': 'not-inherited'}), patch.object(pdf.subprocess, 'Popen', side_effect=spawn):
            self.assertIn(marker, pdf.extract_pdf(raw)['text'])
        self.assertEqual(len(calls), 1)
        command, kwargs = calls[0]
        self.assertNotIn(marker, repr(command))
        self.assertNotIn(marker, repr(kwargs))
        self.assertNotIn('MEMENTO_FIXTURE_SECRET', kwargs['env'])
        self.assertTrue(set(key.upper() for key in kwargs['env']) <= {'SYSTEMROOT', 'WINDIR'})
        self.assertEqual(kwargs['stdin'], subprocess.PIPE)
        self.assertEqual(kwargs['stdout'], subprocess.PIPE)
        self.assertEqual(kwargs['stderr'], subprocess.PIPE)

    def fake_worker(self, source):
        return patch.object(pdf, '_worker_command', return_value=[pdf._python_executable(), '-I', '-S', '-B', '-c',
            'import sys,time;sys.stdin.buffer.read();' + source])

    def test_actual_child_deadline_kills_and_reaps_without_partial_result(self):
        actual = subprocess.Popen
        processes = []
        def spawn(*args, **kwargs):
            process = actual(*args, **kwargs)
            processes.append(process)
            return process
        with self.fake_worker('time.sleep(30)'), patch.object(pdf.subprocess, 'Popen', side_effect=spawn):
            self.assert_error('SOURCE_READ_TIMEOUT', b'%PDF-fixture', deadline=time.monotonic() + 0.4)
        self.assertEqual(len(processes), 1)
        self.assertIsNotNone(processes[0].poll())

    def test_actual_child_output_and_stderr_are_bounded_and_not_reported(self):
        for target, size in (('stdout', pdf.MAX_OUTPUT_BYTES + 1), ('stderr', pdf.MAX_STDERR_BYTES + 1)):
            with self.subTest(target=target), self.fake_worker(f'sys.{target}.buffer.write(b"X"*{size});sys.{target}.flush()'):
                self.assert_error('SOURCE_TOO_LARGE', b'%PDF-fixture')

    @unittest.skipUnless(os.name == 'nt', 'Native Windows Job Object boundary')
    def test_native_windows_guard_failure_sends_no_document(self):
        with patch.object(pdf, '_WindowsJob', side_effect=pdf.PDFError('SOURCE_PDF_UNAVAILABLE')):
            self.assert_error('SOURCE_PDF_UNAVAILABLE', document(['Never parsed.']))

    @unittest.skipUnless(os.name == 'nt', 'Native Windows Job Object memory boundary')
    def test_native_windows_memory_limit_is_enforced(self):
        source = ('\ntry:\n data=bytearray(512*1024*1024)\n sys.stdout.write("UNBOUNDED")'
                  '\nexcept MemoryError:\n sys.stdout.write("MEMORY_LIMIT_ENFORCED")')
        with self.fake_worker(source):
            result = pdf._run_worker(b'%PDF-fixture', time.monotonic() + 5)
        self.assertEqual(result, b'MEMORY_LIMIT_ENFORCED')

    @unittest.skipUnless(os.name == 'nt', 'Native Windows Job Object CPU boundary')
    def test_native_windows_cpu_limit_terminates_parser(self):
        # Qualify the separate user-CPU limit with wall-time headroom for a busy
        # machine. Public extract_pdf still has its independent five-second cap.
        with self.fake_worker('\nwhile True: pass'):
            start = time.monotonic()
            with self.assertRaises(pdf.PDFError) as caught:
                pdf._run_worker(b'%PDF-fixture', start + 20)
        self.assertEqual(caught.exception.code, 'SOURCE_PDF_INVALID')
        self.assertLess(time.monotonic() - start, 20)

    def test_child_protocol_rejects_partial_or_inconsistent_page_evidence(self):
        good = {'text': '[PDF page 1]\nText.', 'pages': [{'page': 1,
                'text_sha256': hashlib.sha256(b'Text.').hexdigest(), 'characters': 5}], 'parser': pdf.PARSER}
        values = [dict(good, text=good['text'] + 'extra'), dict(good, pages=[]),
                  dict(good, parser='other'), dict(good, text='[PDF page 1]\nOther')]
        for value in values:
            with self.subTest(value=value), patch.object(pdf, '_run_worker', return_value=json.dumps(value).encode()):
                self.assert_error('SOURCE_PDF_INVALID', b'%PDF-fixture')
        with patch.object(pdf, '_run_worker', return_value=b'{"error":[]}'):
            self.assert_error('SOURCE_PDF_INVALID', b'%PDF-fixture')
        with patch.object(pdf, '_run_worker', return_value=b'[' * 2000 + b'0' + b']' * 2000):
            self.assert_error('SOURCE_PDF_INVALID', b'%PDF-fixture')


if __name__ == '__main__':
    unittest.main()
