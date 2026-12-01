"""Bounded PDF page-text extraction in a resource-limited child process.

This is a parser resource boundary, not a sandbox. The trusted same-user Python
installation and this module remain trusted. No OCR, rendering, attachment,
annotation, action or external resource processing is supplied. Every page must
have extractable text, and that text is never truncated. A mixed text/image page
can pass while its image content remains unread: this is not a complete visual
document read. Blank or image-only pages are refused.
PDF bytes and extracted text cross anonymous pipes only, never command arguments,
environment variables or temporary files. Failed children emit finite codes.
"""
import hashlib
import importlib.util
from io import BytesIO
import json
import os
from pathlib import Path
import subprocess
import sys
import threading
import time


MAX_RAW_BYTES = 8 * 1024 * 1024
MAX_TEXT_BYTES = 16384
MAX_CONTENT_BYTES = 1048576
MAX_PAGES = 64
MAX_OUTPUT_BYTES = 131072
MAX_STDERR_BYTES = 4096
MAX_SECONDS = 5
MAX_CPU_SECONDS = 3
MAX_MEMORY_BYTES = 256 * 1024 * 1024
PYPDF_VERSION = '7.2.0'
PARSER = 'memento-pdf-v1/pypdf-' + PYPDF_VERSION
_ERRORS = {'SOURCE_PDF_UNAVAILABLE', 'SOURCE_PDF_INVALID',
           'SOURCE_TOO_LARGE', 'SOURCE_READ_TIMEOUT'}


class PDFError(ValueError):
    """A finite diagnostic with no PDF text, filename or library exception."""
    def __init__(self, code):
        self.code = code if isinstance(code, str) and code in _ERRORS else 'SOURCE_PDF_INVALID'
        super().__init__(self.code)


class _WindowsJob:
    """A native resource limit, assigned before any document input is sent."""
    def __init__(self, process):
        import ctypes
        from ctypes import wintypes

        class Basic(ctypes.Structure):
            _fields_ = [('PerProcessUserTimeLimit', ctypes.c_longlong),
                        ('PerJobUserTimeLimit', ctypes.c_longlong),
                        ('LimitFlags', wintypes.DWORD),
                        ('MinimumWorkingSetSize', ctypes.c_size_t),
                        ('MaximumWorkingSetSize', ctypes.c_size_t),
                        ('ActiveProcessLimit', wintypes.DWORD),
                        ('Affinity', ctypes.c_size_t),
                        ('PriorityClass', wintypes.DWORD),
                        ('SchedulingClass', wintypes.DWORD)]

        class IO(ctypes.Structure):
            _fields_ = [(name, ctypes.c_ulonglong) for name in
                        ('ReadOperationCount', 'WriteOperationCount',
                         'OtherOperationCount', 'ReadTransferCount',
                         'WriteTransferCount', 'OtherTransferCount')]

        class Extended(ctypes.Structure):
            _fields_ = [('BasicLimitInformation', Basic), ('IoInfo', IO),
                        ('ProcessMemoryLimit', ctypes.c_size_t),
                        ('JobMemoryLimit', ctypes.c_size_t),
                        ('PeakProcessMemoryUsed', ctypes.c_size_t),
                        ('PeakJobMemoryUsed', ctypes.c_size_t)]

        api = ctypes.WinDLL('kernel32', use_last_error=True)
        api.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
        api.CreateJobObjectW.restype = wintypes.HANDLE
        api.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int,
                                               ctypes.c_void_p, wintypes.DWORD]
        api.SetInformationJobObject.restype = wintypes.BOOL
        api.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
        api.AssignProcessToJobObject.restype = wintypes.BOOL
        api.CloseHandle.argtypes = [wintypes.HANDLE]
        api.CloseHandle.restype = wintypes.BOOL
        self.api, self.handle = api, api.CreateJobObjectW(None, None)
        if not self.handle:
            raise PDFError('SOURCE_PDF_UNAVAILABLE')
        try:
            limits = Extended()
            limits.BasicLimitInformation.LimitFlags = 0x2 | 0x8 | 0x100 | 0x2000
            limits.BasicLimitInformation.PerProcessUserTimeLimit = MAX_CPU_SECONDS * 10_000_000
            limits.BasicLimitInformation.ActiveProcessLimit = 1
            limits.ProcessMemoryLimit = MAX_MEMORY_BYTES
            if (not api.SetInformationJobObject(self.handle, 9,
                                                ctypes.byref(limits), ctypes.sizeof(limits))
                    or not api.AssignProcessToJobObject(self.handle, int(process._handle))):
                raise PDFError('SOURCE_PDF_UNAVAILABLE')
        except BaseException:
            self.close()
            raise

    def close(self):
        if self.handle:
            self.api.CloseHandle(self.handle)
            self.handle = None


def _python_executable():
    # Windows venv python.exe is a redirector that may create a second process.
    # Launch its trusted base interpreter directly so the one-process job stays
    # enforceable. Dependencies below are resolved from this application's env.
    value = getattr(sys, '_base_executable', None) if os.name == 'nt' else sys.executable
    if not value or not Path(value).is_absolute() or not Path(value).is_file():
        raise PDFError('SOURCE_PDF_UNAVAILABLE')
    return value


def _worker_command():
    # Resolve only a trusted installed dependency. The UI supplies neither code
    # nor search paths. This also supports a separately verified task dependency
    # directory during qualification, without environment-variable injection.
    try:
        spec = importlib.util.find_spec('pypdf')
    except (ImportError, ValueError):
        raise PDFError('SOURCE_PDF_UNAVAILABLE') from None
    if spec is None or not spec.origin or not spec.submodule_search_locations:
        raise PDFError('SOURCE_PDF_UNAVAILABLE')
    package = Path(spec.origin).resolve()
    if package.name != '__init__.py' or package.parent.name != 'pypdf':
        raise PDFError('SOURCE_PDF_UNAVAILABLE')
    bootstrap = ('import runpy,sys;sys.path.insert(0,' + repr(str(package.parent.parent))
                 + ');runpy.run_path(' + repr(str(Path(__file__).resolve()))
                 + ',run_name="__main__")')
    return [_python_executable(), '-I', '-S', '-B', '-c', bootstrap, '--worker']


def _run_worker(raw, deadline):
    # Do not inherit provider credentials or proxy variables into the parser.
    child_env = {key: value for key, value in os.environ.items()
                 if key.upper() in {'SYSTEMROOT', 'WINDIR'}}
    process = None
    guard = None
    readers = []
    output = bytearray()
    overflow = threading.Event()
    io_failed = threading.Event()

    def stop():
        if process is not None:
            try:
                process.kill()
            except OSError:
                pass

    def drain(pipe, cap, retain=False):
        count = 0
        try:
            while chunk := pipe.read(4096):
                count += len(chunk)
                if count > cap:
                    overflow.set()
                    stop()
                    return
                if retain:
                    output.extend(chunk)
        except (OSError, ValueError):
            io_failed.set()

    def feed():
        try:
            process.stdin.write(raw)
            process.stdin.close()
        except (OSError, ValueError):
            io_failed.set()

    try:
        if time.monotonic() >= deadline:
            raise PDFError('SOURCE_READ_TIMEOUT')
        process = subprocess.Popen(_worker_command(), stdin=subprocess.PIPE,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   env=child_env, close_fds=True,
                                   creationflags=0x08000000 if os.name == 'nt' else 0)
        if os.name == 'nt':
            guard = _WindowsJob(process)
        elif os.name != 'posix':
            raise PDFError('SOURCE_PDF_UNAVAILABLE')
        readers = [threading.Thread(target=drain, args=(process.stdout, MAX_OUTPUT_BYTES, True), daemon=True),
                   threading.Thread(target=drain, args=(process.stderr, MAX_STDERR_BYTES), daemon=True),
                   threading.Thread(target=feed, daemon=True)]
        for thread in readers:
            thread.start()
        try:
            process.wait(timeout=max(0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            raise PDFError('SOURCE_READ_TIMEOUT') from None
        for thread in readers:
            thread.join(timeout=max(0, deadline - time.monotonic()))
        if any(thread.is_alive() for thread in readers) or time.monotonic() >= deadline:
            raise PDFError('SOURCE_READ_TIMEOUT')
        if overflow.is_set():
            raise PDFError('SOURCE_TOO_LARGE')
        if io_failed.is_set() or process.returncode != 0:
            raise PDFError('SOURCE_PDF_INVALID')
        return bytes(output)
    except (OSError, RuntimeError):
        raise PDFError('SOURCE_PDF_UNAVAILABLE') from None
    finally:
        stop()
        if guard is not None:
            guard.close()
        if process is not None:
            try:
                process.wait(timeout=1)
            except (OSError, subprocess.TimeoutExpired):
                pass
            for thread in readers:
                thread.join(timeout=0.2)
            for pipe in (process.stdin, process.stdout, process.stderr):
                if pipe is not None:
                    pipe.close()


def _validate_result(value):
    if not isinstance(value, dict) or set(value) != {'text', 'pages', 'parser'}:
        raise PDFError('SOURCE_PDF_INVALID')
    text, pages = value['text'], value['pages']
    if (not isinstance(text, str) or not text.strip()
            or not isinstance(pages, list) or not 1 <= len(pages) <= MAX_PAGES
            or value['parser'] != PARSER):
        raise PDFError('SOURCE_PDF_INVALID')
    try:
        if len(text.encode('utf-8')) > MAX_TEXT_BYTES:
            raise PDFError('SOURCE_TOO_LARGE')
    except UnicodeError:
        raise PDFError('SOURCE_PDF_INVALID') from None
    expected = []
    for number, page in enumerate(pages, 1):
        if (not isinstance(page, dict) or set(page) != {'page', 'text_sha256', 'characters'}
                or type(page['page']) is not int or page['page'] != number or type(page['characters']) is not int
                or page['characters'] <= 0 or not isinstance(page['text_sha256'], str)
                or len(page['text_sha256']) != 64
                or any(c not in '0123456789abcdef' for c in page['text_sha256'])):
            raise PDFError('SOURCE_PDF_INVALID')
        expected.append(f'[PDF page {number}]\n')
    # Per-page text is included once; boundaries are page headers in reading order.
    position = 0
    for page, label in zip(pages, expected):
        if text[position:position + len(label)] != label:
            raise PDFError('SOURCE_PDF_INVALID')
        start = position + len(label)
        end = start + page['characters']
        body = text[start:end]
        if (not body.strip() or hashlib.sha256(body.encode('utf-8')).hexdigest() != page['text_sha256']
                or any(ord(c) < 32 and c not in '\t\r\n' for c in body) or '\x7f' in body):
            raise PDFError('SOURCE_PDF_INVALID')
        position = end
        if page['page'] < len(pages):
            if text[position:position + 2] != '\n\n':
                raise PDFError('SOURCE_PDF_INVALID')
            position += 2
    if position != len(text):
        raise PDFError('SOURCE_PDF_INVALID')
    return value


def extract_pdf(raw, *, deadline=None):
    """Return bounded extracted page text/hashes, or a finite PDFError; no OCR."""
    if not isinstance(raw, bytes) or not raw.startswith(b'%PDF-'):
        raise PDFError('SOURCE_PDF_INVALID')
    if len(raw) > MAX_RAW_BYTES:
        raise PDFError('SOURCE_TOO_LARGE')
    limit = time.monotonic() + MAX_SECONDS
    if deadline is not None:
        if not isinstance(deadline, (float, int)) or not float('-inf') < deadline < float('inf'):
            raise PDFError('SOURCE_READ_TIMEOUT')
        limit = min(limit, deadline)
    response = _run_worker(raw, limit)
    try:
        value = json.loads(response.decode('utf-8'))
    except (ValueError, UnicodeError, RecursionError):
        raise PDFError('SOURCE_PDF_INVALID') from None
    if isinstance(value, dict) and set(value) == {'error'}:
        raise PDFError(value['error'])
    return _validate_result(value)


def _parse(raw):
    try:
        from pypdf import PdfReader, __version__, overwrite_configuration
        from pypdf.errors import LimitReachedError
    except ImportError:
        raise PDFError('SOURCE_PDF_UNAVAILABLE') from None
    if __version__ != PYPDF_VERSION:
        raise PDFError('SOURCE_PDF_UNAVAILABLE')
    # pypdf 7.2's public configuration limits stream decoding before text parsing.
    # The OS limits remain necessary: parsing itself can multiply memory use.
    overwrite_configuration(
        maximum_declared_stream_length=MAX_RAW_BYTES,
        array_based_stream_maximum_output_length=MAX_CONTENT_BYTES,
        zlib_maximum_output_length=MAX_CONTENT_BYTES,
        zlib_maximum_recovery_input_length=MAX_RAW_BYTES,
        lzw_maximum_output_length=MAX_CONTENT_BYTES,
        run_length_maximum_output_length=MAX_CONTENT_BYTES,
        jbig2_maximum_output_length=MAX_CONTENT_BYTES,
        brotli_maximum_output_length=MAX_CONTENT_BYTES,
        image_maximum_buffer_size=MAX_CONTENT_BYTES,
        stream_decoding_work_maximum_length=MAX_CONTENT_BYTES * 2,
        stream_parsing_work_maximum_count=100000,
        page_tree_maximum_entries=MAX_PAGES * 4,
        page_tree_maximum_depth=16,
        xform_maximum_invocations_per_extraction=128,
        jbig2dec_binary=None)
    try:
        return _parse_pages(PdfReader, raw)
    except LimitReachedError:
        raise PDFError('SOURCE_TOO_LARGE') from None


def _parse_pages(PdfReader, raw):
    reader = PdfReader(BytesIO(raw), strict=True)
    if reader.is_encrypted or not 1 <= len(reader.pages) <= MAX_PAGES:
        raise PDFError('SOURCE_PDF_INVALID')
    parts, pages, total_content = [], [], 0
    for number, page in enumerate(reader.pages, 1):
        contents = page.get_contents()
        data = contents.get_data() if contents is not None else b''
        total_content += len(data)
        if total_content > MAX_CONTENT_BYTES:
            raise PDFError('SOURCE_TOO_LARGE')
        body = page.extract_text(extraction_mode='plain').strip()
        if (not body or any(ord(c) < 32 and c not in '\t\r\n' for c in body)
                or '\x7f' in body):
            raise PDFError('SOURCE_PDF_INVALID')
        parts.append(f'[PDF page {number}]\n{body}')
        if len('\n\n'.join(parts).encode('utf-8')) > MAX_TEXT_BYTES:
            raise PDFError('SOURCE_TOO_LARGE')
        pages.append({'page': number, 'text_sha256': hashlib.sha256(body.encode('utf-8')).hexdigest(),
                      'characters': len(body)})
    return {'text': '\n\n'.join(parts), 'pages': pages, 'parser': PARSER}


def _worker():
    # On Windows the parent assigns a job while this process waits for stdin.
    # On POSIX install hard limits before accepting input or importing pypdf.
    if os.name == 'posix':
        try:
            import resource
            resource.setrlimit(resource.RLIMIT_AS, (MAX_MEMORY_BYTES, MAX_MEMORY_BYTES))
            resource.setrlimit(resource.RLIMIT_CPU, (MAX_CPU_SECONDS, MAX_CPU_SECONDS))
        except (ImportError, OSError, ValueError):
            return {'error': 'SOURCE_PDF_UNAVAILABLE'}
    raw = sys.stdin.buffer.read(MAX_RAW_BYTES + 1)
    if len(raw) > MAX_RAW_BYTES:
        return {'error': 'SOURCE_TOO_LARGE'}
    try:
        import logging
        import warnings
        logging.disable(logging.CRITICAL)
        warnings.filterwarnings('ignore')
        # Defense in depth for this Python parser, not a native-code sandbox.
        def audit(event, args):
            if event.startswith(('socket.', 'subprocess.')) or event in {'os.system', 'os.exec', 'os.posix_spawn'}:
                raise PermissionError('PARSER_EXTERNAL_IO_DISABLED')
        sys.addaudithook(audit)
        return _parse(raw)
    except PDFError as error:
        return {'error': error.code}
    except (MemoryError, RecursionError):
        return {'error': 'SOURCE_TOO_LARGE'}
    except Exception:
        return {'error': 'SOURCE_PDF_INVALID'}


if __name__ == '__main__':
    if sys.argv[1:] != ['--worker'] or not sys.flags.isolated or not sys.dont_write_bytecode:
        raise SystemExit(2)
    response = json.dumps(_worker(), ensure_ascii=True, separators=(',', ':')).encode('ascii')
    if len(response) > MAX_OUTPUT_BYTES:
        response = b'{"error":"SOURCE_TOO_LARGE"}'
    sys.stdout.buffer.write(response)
