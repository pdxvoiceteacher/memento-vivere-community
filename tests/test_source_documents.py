"""Real disposable document I/O; no owner files, network, callback or model."""
from contextlib import ExitStack
import hashlib
from io import BytesIO
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from integrations.chatgpt.memento_events.source_documents import (
    SourceReader, SourceError, MAX_RAW_BYTES, MAX_TEXT_BYTES, MAX_TOTAL_TEXT_BYTES)
from integrations.chatgpt.memento_events import source_documents as documents


class SourceDocumentTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='memento-source-reader-')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.reader = SourceReader()

    def source(self, name='context.md', content='The correction is cobalt, not amber.\n'):
        path = self.root / name
        if isinstance(content, str):
            path.write_bytes(content.encode('utf-8'))
        else:
            path.write_bytes(content)
        return {'source_kind': 'Project reference', 'reference': str(path)}

    def error(self, code, sources, reader=None):
        with self.assertRaises(SourceError) as caught:
            (reader or self.reader).collect(sources)
        self.assertEqual(caught.exception.code, code)
        return caught.exception

    def docx(self, xml, *, additional=()):
        buffer = BytesIO()
        with zipfile.ZipFile(buffer, 'w', compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr('word/document.xml', xml)
            for name, content in additional:
                archive.writestr(name, content)
        return buffer.getvalue()

    def test_real_text_snapshot_exact_hashes_order_and_current_reread(self):
        text = 'Café 🎵\nCurrent rule: answer cobalt.\n'
        one, two = self.source('one.md', text), self.source('two.txt', 'Second source')
        before = (self.root / 'one.md').read_bytes()
        snapshots = self.reader.collect([one, two])
        self.assertEqual([v['id'] for v in snapshots], ['S1', 'S2'])
        self.assertEqual(snapshots[0]['text'], text)
        self.assertEqual(snapshots[0]['reference'], one['reference'])
        self.assertEqual(snapshots[0]['sha256'], hashlib.sha256(before).hexdigest())
        self.assertEqual(snapshots[0]['raw_sha256'], hashlib.sha256(before).hexdigest())
        self.assertEqual(snapshots[0]['bytes'], len(before))
        self.assertEqual((self.root/'one.md').read_bytes(), before)
        (self.root/'one.md').write_text('Updated: answer indigo.', encoding='utf-8')
        changed = self.reader.collect([one])[0]
        self.assertNotEqual(changed['sha256'], snapshots[0]['sha256'])
        self.assertEqual(changed['text'], 'Updated: answer indigo.')

    def test_missing_member_fails_whole_set_and_has_bounded_public_error(self):
        good = self.source()
        missing = {'source_kind': '', 'reference': str(self.root/'PRIVATE-missing.txt')}
        error = self.error('SOURCE_LOCAL_UNAVAILABLE', [good, missing])
        self.assertNotIn('PRIVATE', str(error))
        self.assertNotIn(str(self.root), str(error))

    def test_list_shape_duplicates_bounds_and_invalid_unicode(self):
        source = self.source()
        for invalid in (None, {}, [], [source]*17):
            self.error('SOURCE_LIST_REQUIRED', invalid)
        for invalid in ({}, {'source_kind': '', 'reference': '', 'extra': ''},
                        {'source_kind': '', 'reference': '\ud800'},
                        {'source_kind': '\ud800', 'reference': 'https://example.test/a.txt'},
                        {'source_kind': '', 'reference': 'https://example.test/a\n.txt'},
                        {'source_kind': '', 'reference': 'x'*2049}):
            self.error('SOURCE_REFERENCE_REQUIRED', [invalid])
        self.error('SOURCE_REFERENCE_REQUIRED', [source, source])

    def test_no_relative_network_device_or_url_fallback(self):
        for value in ('context.md', '../context.md', r'\\server\share\context.md',
                      r'\\?\C:\context.md', r'\??\C:\context.md'):
            self.error('SOURCE_LOCAL_UNAVAILABLE', [{'source_kind': '', 'reference': value}])
        for value in ('http://example.test/context.txt', 'file:///tmp/context.txt'):
            self.error('SOURCE_REFERENCE_UNSUPPORTED', [{'source_kind': '', 'reference': value}])

    def test_mapped_drive_refused_before_open_on_windows(self):
        if os.name != 'nt':
            self.skipTest('Native Windows drive classification boundary')
        source = self.source()
        with patch('integrations.chatgpt.memento_events.local_model_files._require_local_windows_drive',
                   side_effect=ValueError('simulated mapped remote drive')), patch.object(documents.os, 'open') as opened:
            self.error('SOURCE_LOCAL_UNAVAILABLE', [source])
        opened.assert_not_called()

    def test_reparse_ancestor_and_symlink_member_refused_before_open(self):
        source = self.source()
        actual = Path.lstat
        def marked(path):
            info = actual(path)
            if path == self.root:
                class Reparse:
                    st_mode = info.st_mode
                    st_file_attributes = 0x400
                return Reparse()
            return info
        with patch.object(Path, 'lstat', marked), patch.object(documents.os, 'open') as opened:
            self.error('SOURCE_LOCAL_UNAVAILABLE', [source])
        opened.assert_not_called()
        def linked(path):
            info = actual(path)
            if path == Path(source['reference']):
                class Link:
                    st_mode = stat.S_IFLNK
                    st_file_attributes = 0
                return Link()
            return info
        with patch.object(Path, 'lstat', linked), patch.object(documents.os, 'open') as opened:
            self.error('SOURCE_LOCAL_UNAVAILABLE', [source])
        opened.assert_not_called()

    def test_directory_and_secret_or_unsupported_extensions_are_not_opened(self):
        for name in ('source.pem', 'source.key', '.env', 'source.exe', 'source.docm'):
            self.error('SOURCE_FORMAT_UNSUPPORTED', [self.source(name, 'private')])
        directory = self.root/'directory.txt'
        directory.mkdir()
        self.error('SOURCE_LOCAL_UNAVAILABLE', [{'source_kind': '', 'reference': str(directory)}])

    def test_raw_text_and_complete_set_bounds_never_truncate(self):
        self.error('SOURCE_TOO_LARGE', [self.source('raw.html', b' '*(MAX_RAW_BYTES+1))])
        self.error('SOURCE_TOO_LARGE', [self.source('text.txt', 'x'*(MAX_TEXT_BYTES+1))])
        at_limit = self.source('one.txt', 'x'*MAX_TEXT_BYTES)
        two = self.source('two.txt', 'y'*MAX_TEXT_BYTES)
        self.assertEqual(sum(len(s['text'].encode()) for s in self.reader.collect([at_limit, two])), MAX_TOTAL_TEXT_BYTES)
        self.error('SOURCE_TOTAL_TOO_LARGE', [at_limit, two, self.source('three.txt', 'z')])

    def test_invalid_empty_binary_control_and_utf8_sources_refused(self):
        for raw in (b'', b' \n\t', b'\xff', b'Text\x00hidden', b'text\x1bcommand', b'text\x7fdelete'):
            self.error('SOURCE_TEXT_INVALID', [self.source('invalid.txt', raw)])
        snapshot = self.reader.collect([self.source('bom.txt', b'\xef\xbb\xbfText\r\n')])[0]
        self.assertEqual(snapshot['text'], 'Text\r\n')
        self.assertNotEqual(snapshot['sha256'], snapshot['raw_sha256'])

    def test_current_read_detects_mutation_and_closes_descriptor(self):
        source = self.source()
        original_read, original_close = os.read, os.close
        descriptors = []
        def changed(descriptor, count):
            raw = original_read(descriptor, count)
            if raw:
                Path(source['reference']).write_text('A different replacement document with a different size.', encoding='utf-8')
            return raw
        def closed(descriptor):
            descriptors.append(descriptor)
            return original_close(descriptor)
        with patch.object(documents.os, 'read', changed), patch.object(documents.os, 'close', closed):
            self.error('SOURCE_CHANGED_DURING_READ', [source])
        self.assertEqual(len(descriptors), 1)

    def test_html_reads_visible_text_without_script_style_or_asset_fetch(self):
        markup = ('<html><head><title>Not body</title><script>bad()</script></head>'
                  '<body><h1>Correction &amp; evidence</h1><style>body{}</style>'
                  '<p>Use cobalt.</p><img src="http://127.0.0.1/private">'
                  '<script>fetch("https://example.test/leak")</script></body></html>')
        result = self.reader.collect([self.source('source.html', markup)])[0]
        self.assertEqual(result['text'], 'Correction & evidence\n\nUse cobalt.')
        self.assertEqual(result['media_type'], 'text/html')
        self.assertNotEqual(result['sha256'], result['raw_sha256'])
        self.assertNotIn('fetch', result['text'])

    def test_docx_main_text_paragraphs_tables_and_no_external_relationship(self):
        xml = ('<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
               '<w:body><w:p><w:r><w:t>Use cobalt.</w:t><w:tab/><w:t>Evidence.</w:t></w:r></w:p>'
               '<w:tbl><w:tr><w:tc><w:p><w:r><w:t>Table correction.</w:t></w:r></w:p></w:tc></w:tr></w:tbl>'
               '</w:body></w:document>')
        raw = self.docx(xml, additional=[('word/_rels/document.xml.rels',
            '<Relationships><Relationship Target="https://example.test/private" TargetMode="External"/></Relationships>')])
        result = self.reader.collect([self.source('source.docx', raw)])[0]
        self.assertEqual(result['text'], 'Use cobalt.\tEvidence.\nTable correction.')
        self.assertNotIn('https://', result['text'])

    def test_docx_zip_bomb_dtd_duplicate_and_malformed_refused(self):
        for raw in (b'not zip', self.docx('<wrong/>'), self.docx('<!DOCTYPE x [<!ENTITY y "x">]><x/>'),
                    self.docx('x'*262145), self.docx('<x/>', additional=[('word/document.xml', '<x/>')])):
            self.error('SOURCE_DOCX_INVALID', [self.source('bad.docx', raw)])

    def test_utf16_docx_dtd_cannot_bypass_entity_rejection(self):
        xml = ('<?xml version="1.0" encoding="UTF-16"?>'
               '<!DOCTYPE x [<!ENTITY hidden "expanded">]>'
               '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
               '<w:body><w:p><w:r><w:t>&hidden;</w:t></w:r></w:p></w:body></w:document>')
        raw = self.docx(xml.encode('utf-16'))
        self.error('SOURCE_DOCX_INVALID', [self.source('utf16.docx', raw)])

    def test_https_default_is_lazy_bounded_and_never_local_fallback(self):
        with patch.object(documents, '_local_bytes') as local, patch(
                'integrations.chatgpt.memento_events.source_https.PublicDocumentHTTPS') as transport:
            reader = SourceReader()
            transport.assert_not_called()
            transport.return_value.side_effect = SourceError('SOURCE_HTTPS_UNAVAILABLE')
            self.error('SOURCE_HTTPS_UNAVAILABLE', [{'source_kind': '', 'reference': 'https://example.test/source.txt'}], reader)
            transport.assert_called_once_with()
            args, kwargs = transport.return_value.call_args
            self.assertEqual(args, ('https://example.test/source.txt',))
            self.assertIsInstance(kwargs['deadline'], float)
        local.assert_not_called()

    def test_trusted_https_transport_hook_uses_same_parser_and_bounds(self):
        calls = []
        def fetched(reference, *, deadline):
            calls.append(reference)
            self.assertIsInstance(deadline, float)
            return b'<p>Use indigo.</p>', 'text/html; charset=utf-8'
        source = {'source_kind': 'Reference', 'reference': 'https://example.test/context'}
        result = SourceReader(fetched).collect([source])[0]
        self.assertEqual(calls, [source['reference']])
        self.assertEqual(result['text'], 'Use indigo.')
        self.assertEqual(result['media_type'], 'text/html')
        self.error('SOURCE_FORMAT_UNSUPPORTED', [source], SourceReader(lambda _, **kw: (b'binary', 'application/octet-stream')))
        self.error('SOURCE_TOO_LARGE', [source], SourceReader(lambda _, **kw: (b'x'*(MAX_RAW_BYTES+1), 'text/plain')))
        self.error('SOURCE_HTTPS_UNAVAILABLE', [source], SourceReader(lambda _, **kw: (_ for _ in ()).throw(RuntimeError('private backend'))))

    def test_drive_editor_and_share_links_cannot_supply_signin_html_as_source(self):
        urls = ('https://docs.google.com/document/d/example/edit',
                'https://docs.google.com/spreadsheets/d/example/edit',
                'https://drive.google.com/file/d/example/view',
                'https://drive.google.com/open?id=example')
        for url in urls:
            with self.subTest(url=url), patch.object(documents, '_local_bytes') as local:
                fetch = unittest.mock.Mock(return_value=(b'<p>Sign in</p>', 'text/html'))
                self.error('SOURCE_GOOGLE_DRIVE_CONNECTION_REQUIRED',
                           [{'source_kind': 'Google document', 'reference': url}], SourceReader(fetch))
                fetch.assert_not_called()
                local.assert_not_called()
        # A document explicitly published to the web is anonymous HTML, not
        # a private Drive connection or a promise of cloud freshness.
        source = {'source_kind': 'Published document',
                  'reference': 'https://docs.google.com/document/d/e/example/pub'}
        read = SourceReader(lambda _, **kw: (b'<p>Published correction.</p>', 'text/html'))
        self.assertEqual(read.collect([source])[0]['text'], 'Published correction.')

    def test_global_deadline_fails_entire_collection_without_second_fetch(self):
        clock = [1.0]
        fetched = []
        def fetch(reference, *, deadline):
            fetched.append(reference)
            self.assertEqual(deadline, 21.0)
            clock[0] += 21.0
            return b'Complete first source.', 'text/plain'
        sources = [{'source_kind': '', 'reference': 'https://example.test/one.txt'},
                   {'source_kind': '', 'reference': 'https://example.test/two.txt'}]
        self.error('SOURCE_READ_TIMEOUT', sources, SourceReader(fetch, clock=lambda: clock[0]))
        self.assertEqual(fetched, [sources[0]['reference']])

    def test_drive_handles_need_exact_authorized_internal_reader_no_url_or_local_fallback(self):
        reference = 'gdrive://' + 'a' * 32
        source = {'source_kind': 'Selected Drive source', 'reference': reference}
        with patch.object(documents, '_local_bytes') as local:
            https = unittest.mock.Mock()
            self.error('SOURCE_GOOGLE_DRIVE_CONNECTION_REQUIRED', [source], SourceReader(https))
            read = unittest.mock.Mock(return_value=(b'Authorized current text.', 'text/plain'))
            for invalid in ('gdrive://provider-file-id', 'gdrive://' + 'A' * 32,
                            reference + '/extra', reference + '?token=private',
                            'GDRIVE://' + 'a' * 32, 'gdrive:malformed'):
                with self.subTest(reference=invalid):
                    self.error('SOURCE_REFERENCE_UNSUPPORTED', [{'source_kind': '', 'reference': invalid}],
                               SourceReader(https, drive_reader=read))
            self.error('SOURCE_GOOGLE_DRIVE_CONNECTION_REQUIRED',
                [{'source_kind': '', 'reference': 'https://drive.google.com/file/d/private/view'}],
                SourceReader(https, drive_reader=read))
            local.assert_not_called()
            https.assert_not_called()
            read.assert_not_called()

    def test_drive_current_text_uses_same_parser_hashes_and_private_marker(self):
        source = {'source_kind': 'Current context', 'reference': 'gdrive://' + 'b' * 32}
        calls, current = [], [b'Current correction: cobalt.']
        def read(reference, *, deadline):
            calls.append((reference, deadline))
            return current[0], 'text/plain; charset=utf-8'
        reader = SourceReader(drive_reader=read)
        one = reader.collect([self.source(), source])
        self.assertNotIn('private_google', one[0])
        item = one[1]
        self.assertTrue(item['private_google'])
        self.assertEqual(item['id'], 'S2')
        self.assertEqual(item['text'], current[0].decode())
        self.assertEqual(item['raw_sha256'], hashlib.sha256(current[0]).hexdigest())
        self.assertEqual(item['sha256'], item['raw_sha256'])
        self.assertEqual(item['reference'], source['reference'])
        current[0] = b'Current correction: indigo.'
        two = reader.collect([source])[0]
        self.assertNotEqual(item['sha256'], two['sha256'])
        self.assertEqual(len(calls), 2)
        self.assertTrue(all(isinstance(deadline, float) for _, deadline in calls))

    def test_drive_metadata_download_consumer_joins_common_parser(self):
        # Real DriveMCP validates the producer's typed metadata/base64 output;
        # only the authorized Google exchange itself is simulated here.
        import base64
        from integrations.chatgpt.memento_events.drive_transport import DriveMCP
        raw, calls = b'<p>Use the pinned correction: cobalt.</p>', []
        class Exchange:
            def post_mcp(self, name, arguments, access_token, *, deadline):
                calls.append((name, dict(arguments)))
                if name == 'get_file_metadata':
                    return {'id': 'selected-provider-file', 'title': 'Context', 'mimeType': 'text/html',
                            'fileSize': str(len(raw))}
                return {'id': 'selected-provider-file', 'title': 'Context', 'mimeType': 'text/html',
                        'content': base64.b64encode(raw).decode()}
        transport = DriveMCP(Exchange())
        def read(reference, *, deadline):
            value = transport.download('selected-provider-file', 'FAKE_ACCESS_TOKEN', deadline=deadline)
            return value['raw'], value['media_type']
        item = SourceReader(drive_reader=read).collect([
            {'source_kind': '', 'reference': 'gdrive://' + 'c' * 32}])[0]
        self.assertEqual(item['text'], 'Use the pinned correction: cobalt.')
        self.assertTrue(item['private_google'])
        self.assertEqual([name for name, _ in calls], ['get_file_metadata', 'download_file_content'])

    def test_drive_real_pdf_parser_preserves_page_evidence_and_private_marker(self):
        from test_source_pdf import document
        raw = document(['Pinned project correction: cobalt.', 'Second page evidence.'])
        source = {'source_kind': 'Selected PDF', 'reference': 'gdrive://' + 'd' * 32}
        item = SourceReader(drive_reader=lambda _, **kw: (raw, 'application/pdf')).collect([source])[0]
        self.assertTrue(item['private_google'])
        self.assertEqual(item['raw_sha256'], hashlib.sha256(raw).hexdigest())
        self.assertEqual([page['page'] for page in item['pages']], [1, 2])
        self.assertIn('[PDF page 2]\nSecond page evidence.', item['text'])
        self.assertEqual(item['parser'], 'memento-pdf-v1/pypdf-7.2.0')

    def test_drive_finite_errors_and_revocation_fail_entire_set_without_partial_return(self):
        from integrations.chatgpt.memento_events.drive_transport import DriveError
        sources = [{'source_kind': '', 'reference': 'gdrive://' + char * 32} for char in 'abc']
        mapping = {
            'AUTH_REQUIRED': 'SOURCE_GOOGLE_DRIVE_AUTH_REQUIRED',
            'DRIVE_PERMISSION_DENIED': 'SOURCE_GOOGLE_DRIVE_PERMISSION_DENIED',
            'DRIVE_APPROVAL_REQUIRED': 'SOURCE_GOOGLE_DRIVE_APPROVAL_REQUIRED',
            'DRIVE_QUOTA': 'SOURCE_GOOGLE_DRIVE_QUOTA',
            'DRIVE_FILE_CHANGED': 'SOURCE_GOOGLE_DRIVE_CHANGED',
            'DRIVE_UNAVAILABLE': 'SOURCE_GOOGLE_DRIVE_UNAVAILABLE',
            'DRIVE_CONTENT_INVALID': 'SOURCE_GOOGLE_DRIVE_UNAVAILABLE',
            'DRIVE_TOO_LARGE': 'SOURCE_TOO_LARGE', 'DRIVE_TIMEOUT': 'SOURCE_READ_TIMEOUT',
            'DRIVE_FORMAT_UNSUPPORTED': 'SOURCE_FORMAT_UNSUPPORTED',
            'DRIVE_REFERENCE_INVALID': 'SOURCE_REFERENCE_UNSUPPORTED'}
        for code, expected in mapping.items():
            calls = []
            def read(reference, *, deadline):
                calls.append(reference)
                if len(calls) == 1:
                    return b'First source is complete.', 'text/plain'
                raise DriveError(code)
            with self.subTest(code=code):
                failure = self.error(expected, sources, SourceReader(drive_reader=read))
                self.assertEqual(calls, [source['reference'] for source in sources[:2]])
                self.assertNotIn('gdrive:', str(failure))
        def failed(*args, **kwargs):
            raise RuntimeError('PRIVATE_TOKEN_AND_PROVIDER_MESSAGE')
        failure = self.error('SOURCE_GOOGLE_DRIVE_UNAVAILABLE', sources, SourceReader(drive_reader=failed))
        self.assertNotIn('PRIVATE_TOKEN', str(failure))

    def test_drive_bounds_invalid_output_and_deadline_apply_to_whole_source_set(self):
        source = {'source_kind': '', 'reference': 'gdrive://' + 'e' * 32}
        for raw, media, code in ((b'x' * (MAX_RAW_BYTES + 1), 'text/plain', 'SOURCE_TOO_LARGE'),
                                  (b'x' * (MAX_TEXT_BYTES + 1), 'text/plain', 'SOURCE_TOO_LARGE'),
                                  (b'unknown', 'application/octet-stream', 'SOURCE_FORMAT_UNSUPPORTED'),
                                  ('not bytes', 'text/plain', 'SOURCE_GOOGLE_DRIVE_UNAVAILABLE'),
                                  (b'raw', None, 'SOURCE_GOOGLE_DRIVE_UNAVAILABLE')):
            with self.subTest(code=code):
                self.error(code, [source], SourceReader(drive_reader=lambda _, **kw: (raw, media)))
        clock, calls = [1.0], []
        def late(reference, *, deadline):
            self.assertEqual(deadline, 21.0)
            calls.append(reference)
            clock[0] = 22.0
            return b'Complete text returned too late.', 'text/plain'
        self.error('SOURCE_READ_TIMEOUT', [source], SourceReader(drive_reader=late, clock=lambda: clock[0]))
        self.assertEqual(calls, [source['reference']])
        three = [{'source_kind': '', 'reference': 'gdrive://' + char * 32} for char in 'abc']
        self.error('SOURCE_TOTAL_TOO_LARGE', three,
                   SourceReader(drive_reader=lambda _, **kw: (b'x' * MAX_TEXT_BYTES, 'text/plain')))


if __name__ == '__main__':
    unittest.main()
