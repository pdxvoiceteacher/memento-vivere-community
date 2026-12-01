"""Bounded, explicitly selected document snapshots for a local reminder.

This reader grants no access by itself. The caller must have approved the exact
reference list and current-read policy, recheck that grant around collection,
and retain the snapshot digest actually supplied to the model. No source text
is executed, followed as instructions, or used to discover additional files.
The local same-user process/filesystem remain trusted; pre/post checks detect
ordinary replacement and changes, not an atomic hostile same-user path fence.
"""
from html.parser import HTMLParser
import hashlib
from io import BytesIO
import os
from pathlib import Path
import stat
import time
from urllib.parse import urlsplit
from xml.etree import ElementTree
import zipfile

from .local_model_files import _checked_path


MAX_RAW_BYTES = 131072
MAX_PDF_RAW_BYTES = 8 * 1024 * 1024
MAX_TEXT_BYTES = 16384
MAX_TOTAL_TEXT_BYTES = 32768
MAX_SOURCES = 16
MAX_COLLECTION_SECONDS = 20
_TEXT_TYPES = {'.txt': 'text/plain', '.text': 'text/plain', '.md': 'text/markdown',
               '.markdown': 'text/markdown', '.csv': 'text/csv', '.json': 'application/json'}
_DOCX_TYPE = 'application/vnd.openxmlformats-officedocument.wordprocessingml.document'
_EXTENSIONS = {*_TEXT_TYPES, '.html', '.htm', '.docx', '.pdf'}
_MESSAGES = {
    'SOURCE_REFERENCE_REQUIRED': 'Add a full local document path or supported HTTPS document URL.',
    'SOURCE_LIST_REQUIRED': 'Choose one to sixteen source documents.',
    'SOURCE_REFERENCE_UNSUPPORTED': 'Use an ordinary local document path or an HTTPS document URL.',
    'SOURCE_FORMAT_UNSUPPORTED': 'Use UTF-8 text, Markdown, CSV, JSON, HTML, DOCX main-document text or a text-based PDF.',
    'SOURCE_PDF_UNAVAILABLE': 'The PDF reader or its required resource limits are unavailable. No PDF text was supplied.',
    'SOURCE_PDF_INVALID': 'This PDF could not be read completely as page text. Encrypted, scanned, empty or unsupported pages need a readable text source; OCR, images, annotations and attachments are not read.',
    'SOURCE_GOOGLE_DRIVE_CONNECTION_REQUIRED': 'Connect Google Drive in Memento and choose the exact source file. A browser login or pasted Drive link does not grant this app access.',
    'SOURCE_GOOGLE_DRIVE_AUTH_REQUIRED': 'This Google Drive connection is unavailable or revoked. Reconnect explicitly before another eligible reminder; no document context was supplied.',
    'SOURCE_GOOGLE_DRIVE_PERMISSION_DENIED': 'Google blocked access to this selected file. Review the connection and file permissions; no document context was supplied.',
    'SOURCE_GOOGLE_DRIVE_APPROVAL_REQUIRED': 'Google requires an additional approval that Memento cannot grant automatically. No document context was supplied.',
    'SOURCE_GOOGLE_DRIVE_QUOTA': 'Google Drive reached a request limit. No automatic retry or partial document context was supplied.',
    'SOURCE_GOOGLE_DRIVE_UNAVAILABLE': 'The selected Google Drive source could not be read safely. No partial document context was supplied.',
    'SOURCE_GOOGLE_DRIVE_CHANGED': 'The selected Google Drive file changed during acquisition. No partial document context was supplied.',
    'SOURCE_LOCAL_UNAVAILABLE': 'The selected local document is missing, inaccessible or not an ordinary local file.',
    'SOURCE_CHANGED_DURING_READ': 'The selected document changed while being read. No partial source was supplied.',
    'SOURCE_HTTPS_UNAVAILABLE': 'The HTTPS document request could not complete. Redirects and private endpoints are unsupported. Save an authorized copy as a supported local document.',
    'SOURCE_AUTH_REQUIRED': 'This source requires authentication. Export an authorized copy as a supported local document; browser credentials are not used.',
    'SOURCE_TOO_LARGE': 'A source exceeds the supported document size. Choose a smaller, complete source document.',
    'SOURCE_TOTAL_TOO_LARGE': 'The complete source set exceeds the reminder context limit. Choose fewer or smaller documents.',
    'SOURCE_TEXT_INVALID': 'The document is empty or is not supported, readable UTF-8 text.',
    'SOURCE_DOCX_INVALID': 'The DOCX main-document text is encrypted, malformed, not UTF-8 XML or exceeds supported bounds. Headers, footnotes and comments are not extracted.',
    'SOURCE_READ_TIMEOUT': 'Document collection exceeded its time budget. No partial source set was supplied.',
    'SOURCE_CONTEXT_CHANGED': 'The model context limit changed after review. Review the connection and complete source set again.',
    'SOURCE_CONTEXT_UNAVAILABLE': 'The source context could not be read. No partial document context was supplied.',
    'SOURCE_CONTEXT_TOO_LARGE': 'The complete source context exceeds the supported reminder limit. Choose fewer or smaller complete documents.',
}


class SourceError(ValueError):
    """Finite public diagnostic; never includes a path, document or OS error."""
    def __init__(self, code):
        self.code = code if code in _MESSAGES else 'SOURCE_LOCAL_UNAVAILABLE'
        super().__init__(_MESSAGES[self.code])


_DRIVE_ERRORS = {
    'AUTH_REQUIRED': 'SOURCE_GOOGLE_DRIVE_AUTH_REQUIRED',
    'DRIVE_PERMISSION_DENIED': 'SOURCE_GOOGLE_DRIVE_PERMISSION_DENIED',
    'DRIVE_APPROVAL_REQUIRED': 'SOURCE_GOOGLE_DRIVE_APPROVAL_REQUIRED',
    'DRIVE_QUOTA': 'SOURCE_GOOGLE_DRIVE_QUOTA',
    'DRIVE_UNAVAILABLE': 'SOURCE_GOOGLE_DRIVE_UNAVAILABLE',
    'DRIVE_CONTENT_INVALID': 'SOURCE_GOOGLE_DRIVE_UNAVAILABLE',
    'DRIVE_FILE_CHANGED': 'SOURCE_GOOGLE_DRIVE_CHANGED',
    'DRIVE_TOO_LARGE': 'SOURCE_TOO_LARGE',
    'DRIVE_TIMEOUT': 'SOURCE_READ_TIMEOUT',
    'DRIVE_FORMAT_UNSUPPORTED': 'SOURCE_FORMAT_UNSUPPORTED',
    'DRIVE_REFERENCE_INVALID': 'SOURCE_REFERENCE_UNSUPPORTED',
}


def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _text(raw):
    try:
        value = raw.decode('utf-8-sig')
    except (UnicodeError, AttributeError):
        raise SourceError('SOURCE_TEXT_INVALID') from None
    return _validate_text(value)


def _validate_text(value):
    if (not value.strip() or any(ord(c) < 32 and c not in '\t\r\n' for c in value)
            or '\x7f' in value):
        raise SourceError('SOURCE_TEXT_INVALID')
    try:
        if len(value.encode('utf-8')) > MAX_TEXT_BYTES:
            raise SourceError('SOURCE_TOO_LARGE')
    except UnicodeError:
        raise SourceError('SOURCE_TEXT_INVALID') from None
    return value


class _HTMLText(HTMLParser):
    """Extract text, without rendering HTML, fetching assets or following links."""
    _BLOCK = {'p', 'div', 'section', 'article', 'br', 'li', 'tr', 'h1', 'h2', 'h3',
              'h4', 'h5', 'h6', 'header', 'footer', 'blockquote', 'pre'}
    _SKIP = {'script', 'style', 'head', 'template'}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts, self.stack = [], []

    def handle_starttag(self, tag, attrs):
        if tag in self._SKIP:
            self.stack.append(tag)
        elif not self.stack and tag in self._BLOCK:
            self.parts.append('\n')

    def handle_startendtag(self, tag, attrs):
        if not self.stack and tag in self._BLOCK:
            self.parts.append('\n')

    def handle_endtag(self, tag):
        if self.stack:
            if tag == self.stack[-1]:
                self.stack.pop()
        elif tag in self._BLOCK:
            self.parts.append('\n')

    def handle_data(self, value):
        if not self.stack:
            self.parts.append(value)


def _html(raw):
    # The raw source may contain markup larger than the extracted text bound.
    try:
        markup = raw.decode('utf-8-sig')
        parser = _HTMLText()
        parser.feed(markup)
        parser.close()
    except (UnicodeError, ValueError):
        raise SourceError('SOURCE_TEXT_INVALID') from None
    return _validate_text(''.join(parser.parts).strip())


def _docx(raw):
    """Read only the main XML document, never relationships or embedded media."""
    try:
        with zipfile.ZipFile(BytesIO(raw)) as archive:
            entries = archive.infolist()
            if (not 1 <= len(entries) <= 128 or len({e.filename for e in entries}) != len(entries)
                    or any(e.flag_bits & 1 or e.file_size > 262144 for e in entries)
                    or sum(e.file_size for e in entries) > 1048576):
                raise SourceError('SOURCE_DOCX_INVALID')
            document = archive.getinfo('word/document.xml')
            if document.is_dir():
                raise SourceError('SOURCE_DOCX_INVALID')
            with archive.open(document) as stream:
                xml = stream.read(262145)
            if len(xml) != document.file_size or len(xml) > 262144:
                raise SourceError('SOURCE_DOCX_INVALID')
        # DOCX main-document XML is accepted only as UTF-8. Decode before
        # checking declarations, so UTF-16/32 NUL-byte spellings cannot bypass
        # the explicit DTD/entity denial. The parser never resolves relations.
        xml_text = xml.decode('utf-8-sig')
        if '<!DOCTYPE' in xml_text.upper() or '<!ENTITY' in xml_text.upper():
            raise SourceError('SOURCE_DOCX_INVALID')
        root = ElementTree.fromstring(xml_text)
        ns = '{http://schemas.openxmlformats.org/wordprocessingml/2006/main}'
        if root.tag != ns + 'document':
            raise SourceError('SOURCE_DOCX_INVALID')
        parts = []
        for node in root.iter():
            if node.tag == ns + 't':
                parts.append(node.text or '')
            elif node.tag in (ns + 'br', ns + 'cr'):
                parts.append('\n')
            elif node.tag == ns + 'tab':
                parts.append('\t')
            elif node.tag == ns + 'p':
                parts.append('\n')
        return _validate_text(''.join(parts).strip())
    except SourceError:
        raise
    except Exception:
        raise SourceError('SOURCE_DOCX_INVALID') from None


def _chain(path):
    observed = None
    for item in (*reversed(path.parents), path):
        observed = item.lstat()
        if (stat.S_ISLNK(observed.st_mode) or getattr(observed, 'st_file_attributes', 0)
                & getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0x400)):
            raise SourceError('SOURCE_LOCAL_UNAVAILABLE')
        if item != path and not stat.S_ISDIR(observed.st_mode):
            raise SourceError('SOURCE_LOCAL_UNAVAILABLE')
    if not stat.S_ISREG(observed.st_mode):
        raise SourceError('SOURCE_LOCAL_UNAVAILABLE')
    return observed


def _identity(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns


def _local_bytes(reference):
    try:
        path = _checked_path(reference)
        if path.suffix.lower() not in _EXTENSIONS:
            raise SourceError('SOURCE_FORMAT_UNSUPPORTED')
        before = _chain(path)
        raw_limit = MAX_PDF_RAW_BYTES if path.suffix.lower() == '.pdf' else MAX_RAW_BYTES
        if before.st_size > raw_limit:
            raise SourceError('SOURCE_TOO_LARGE')
        flags = os.O_RDONLY | getattr(os, 'O_BINARY', 0) | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
        descriptor = os.open(path, flags)
        try:
            opened = os.fstat(descriptor)
            current = _chain(path)
            if (not stat.S_ISREG(opened.st_mode) or _identity(before) != _identity(opened)
                    or _identity(current) != _identity(opened)):
                raise SourceError('SOURCE_CHANGED_DURING_READ')
            parts, size = [], 0
            while True:
                chunk = os.read(descriptor, min(16384, raw_limit + 1 - size))
                if not chunk:
                    break
                parts.append(chunk)
                size += len(chunk)
                if size > raw_limit:
                    raise SourceError('SOURCE_TOO_LARGE')
            after = os.fstat(descriptor)
            current = _chain(path)
            if (size != opened.st_size or _identity(after) != _identity(opened)
                    or _identity(current) != _identity(opened)):
                raise SourceError('SOURCE_CHANGED_DURING_READ')
            return b''.join(parts), path.suffix.lower()
        finally:
            os.close(descriptor)
    except SourceError:
        raise
    except (OSError, ValueError, OverflowError):
        raise SourceError('SOURCE_LOCAL_UNAVAILABLE') from None


class SourceReader:
    """Read approved exact references, with lazy anonymous public HTTPS reads.

    ``https_reader(reference, deadline=deadline) -> (raw_bytes, content_type)`` is an internal
    transport seam, not a browser/model-provided callback or source authority.
    The maintained adapter must enforce safe public DNS/TLS, no redirects,
    no credentials/proxies and bounded I/O before invoking this common parser.
    ``drive_reader(reference, deadline=deadline)`` is a separate internal seam
    for an already authorized local gdrive handle. No pasted provider URL,
    token, document authority or credential is inferred by this reader.
    """
    def __init__(self, https_reader=None, *, drive_reader=None, clock=time.monotonic):
        self.https_reader = https_reader
        self.drive_reader = drive_reader
        self.clock = clock

    def collect(self, sources):
        if type(sources) is not list or not 1 <= len(sources) <= MAX_SOURCES:
            raise SourceError('SOURCE_LIST_REQUIRED')
        result, total, seen = [], 0, set()
        deadline = self.clock() + MAX_COLLECTION_SECONDS
        for index, source in enumerate(sources, 1):
            if self.clock() >= deadline:
                raise SourceError('SOURCE_READ_TIMEOUT')
            if (type(source) is not dict or set(source) != {'source_kind', 'reference'}
                    or type(source['source_kind']) is not str or type(source['reference']) is not str
                    or not source['reference'].strip()):
                raise SourceError('SOURCE_REFERENCE_REQUIRED')
            try:
                if (len(source['reference'].encode('utf-8')) > 2048
                        or len(source['source_kind'].encode('utf-8')) > 128
                        or any(ord(c) < 32 or ord(c) == 127 for c in source['reference'])):
                    raise SourceError('SOURCE_REFERENCE_REQUIRED')
            except UnicodeError:
                raise SourceError('SOURCE_REFERENCE_REQUIRED') from None
            reference = source['reference']
            if reference in seen:
                raise SourceError('SOURCE_REFERENCE_REQUIRED')
            seen.add(reference)
            private_google = False
            if reference.lower().startswith('gdrive:'):
                from .drive_connection import is_drive_reference
                from .drive_transport import DriveError
                if not is_drive_reference(reference):
                    raise SourceError('SOURCE_REFERENCE_UNSUPPORTED')
                if self.drive_reader is None:
                    raise SourceError('SOURCE_GOOGLE_DRIVE_CONNECTION_REQUIRED')
                try:
                    raw, media = self.drive_reader(reference, deadline=deadline)
                    if type(raw) is not bytes or type(media) is not str:
                        raise SourceError('SOURCE_GOOGLE_DRIVE_UNAVAILABLE')
                    media = media.split(';', 1)[0].strip().lower()
                except DriveError as error:
                    raise SourceError(_DRIVE_ERRORS.get(error.code, 'SOURCE_GOOGLE_DRIVE_UNAVAILABLE')) from None
                except SourceError:
                    raise
                except Exception:
                    raise SourceError('SOURCE_GOOGLE_DRIVE_UNAVAILABLE') from None
                suffix = ''
                private_google = True
            elif reference.startswith('https://'):
                try:
                    parsed = urlsplit(reference)
                except ValueError:
                    raise SourceError('SOURCE_HTTPS_UNAVAILABLE') from None
                # Never mistake a Google sign-in/editor HTML response for the
                # assigned document. Publicly *published* Docs remain ordinary
                # anonymous HTML; sharing links need a separate app grant.
                if (parsed.hostname == 'drive.google.com'
                        or parsed.hostname == 'docs.google.com' and not (
                            parsed.path.startswith('/document/d/e/')
                            and parsed.path.endswith('/pub'))):
                    raise SourceError('SOURCE_GOOGLE_DRIVE_CONNECTION_REQUIRED')
                try:
                    reader = self.https_reader
                    if reader is None:
                        from .source_https import PublicDocumentHTTPS
                        reader = PublicDocumentHTTPS()
                    raw, media = reader(reference, deadline=deadline)
                    media = media.split(';', 1)[0].strip().lower()
                    suffix = Path(urlsplit(reference).path).suffix.lower()
                except SourceError:
                    raise
                except Exception:
                    raise SourceError('SOURCE_HTTPS_UNAVAILABLE') from None
            else:
                if '://' in reference:
                    raise SourceError('SOURCE_REFERENCE_UNSUPPORTED')
                raw, suffix = _local_bytes(reference)
                media = _TEXT_TYPES.get(suffix, _DOCX_TYPE if suffix == '.docx' else
                                        'application/pdf' if suffix == '.pdf' else 'text/html')
            if self.clock() >= deadline:
                raise SourceError('SOURCE_READ_TIMEOUT')
            raw_limit = MAX_PDF_RAW_BYTES if media == 'application/pdf' else MAX_RAW_BYTES
            if type(raw) is not bytes or len(raw) > raw_limit:
                raise SourceError('SOURCE_TOO_LARGE')
            metadata = {'private_google': True} if private_google else {}
            if media in ('text/html', 'application/xhtml+xml'):
                value = _html(raw)
            elif media == _DOCX_TYPE:
                value = _docx(raw)
            elif media == 'application/pdf':
                from .source_pdf import extract_pdf, PDFError
                try:
                    pdf = extract_pdf(raw, deadline=deadline)
                except PDFError as error:
                    raise SourceError(error.code) from None
                value = _validate_text(pdf['text'])
                metadata.update({'parser': pdf['parser'], 'pages': pdf['pages']})
            elif media in {*_TEXT_TYPES.values(), 'application/markdown', 'text/x-markdown'}:
                value = _text(raw)
            else:
                raise SourceError('SOURCE_FORMAT_UNSUPPORTED')
            total += len(value.encode('utf-8'))
            if total > MAX_TOTAL_TEXT_BYTES:
                raise SourceError('SOURCE_TOTAL_TOO_LARGE')
            result.append({'id': 'S' + str(index), 'source_kind': source['source_kind'],
                           'reference': reference, 'text': value,
                           'sha256': _digest(value.encode('utf-8')), 'raw_sha256': _digest(raw),
                           'media_type': media, 'bytes': len(raw), 'parser': 'memento-source-v1', **metadata})
            if self.clock() >= deadline:
                raise SourceError('SOURCE_READ_TIMEOUT')
        return result
