"""Read-only model-location hints; no runtime, file content or model execution.

A successful check observes ordinary local path metadata at this moment only.
It is not a format validation, continuing custody guarantee, or permission to
load the model. A future runtime must recheck the location before using it.
"""
import ctypes
from html import escape
import os
from pathlib import Path
import re
import stat
import sys
import unicodedata


MAX_PATH_BYTES = 2048
_INVALID = 'Choose an existing ordinary local model file or folder using its full path.'
_PICKER_ERROR = 'The Windows file picker could not finish. Enter the file or folder path instead.'
_RESERVED = re.compile(r'^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\..*)?$', re.IGNORECASE)


def _drive_library():
    return ctypes.WinDLL('kernel32', use_last_error=True)


def _require_local_windows_drive(root):
    """Reject mapped network/unknown roots before observing path metadata.

    GetDriveTypeW requires an explicit root with its trailing backslash. No
    null/current-drive lookup, enumeration, reconnect or alternate path occurs.
    """
    try:
        classify = _drive_library().GetDriveTypeW
        classify.argtypes = [ctypes.c_wchar_p]
        classify.restype = ctypes.c_uint32
        # Removable, fixed, optical and RAM media are local. UNKNOWN,
        # NO_ROOT_DIR, REMOTE and unrecognized results all fail closed.
        if classify(root) not in (2, 3, 5, 6):
            raise ValueError(_INVALID)
    except (OSError, AttributeError):
        raise ValueError(_INVALID) from None


def _checked_path(raw):
    if (type(raw) is not str or not raw or '\x00' in raw
            or unicodedata.normalize('NFC', raw) != raw):
        raise ValueError(_INVALID)
    try:
        if len(raw.encode('utf-8')) > MAX_PATH_BYTES:
            raise ValueError(_INVALID)
    except UnicodeError:
        raise ValueError(_INVALID) from None
    # No network, device namespace, environment expansion or relative lookup.
    if raw.startswith(('\\\\', '//', '\\??\\')):
        raise ValueError(_INVALID)
    path = Path(raw)
    if not path.is_absolute() or '..' in path.parts:
        raise ValueError(_INVALID)
    if os.name == 'nt':
        drive, tail = os.path.splitdrive(raw)
        if (len(drive) != 2 or drive[1] != ':' or ':' in tail
                or any(part.endswith((' ', '.')) or _RESERVED.fullmatch(part)
                       for part in path.parts[1:])):
            raise ValueError(_INVALID)
        _require_local_windows_drive(drive + '\\')
    return path


def inspect_model_path(raw):
    """Observe only lstat metadata for an explicit local path and ancestors.

    No file is opened and no directory is listed. Links/reparse points are
    refused rather than followed; there is no recursive drive/model search.
    """
    path = _checked_path(raw)
    try:
        chain = list(reversed(path.parents)) + [path]
        for index, item in enumerate(chain):
            observed = item.lstat()
            if (stat.S_ISLNK(observed.st_mode)
                    or getattr(observed, 'st_file_attributes', 0)
                    & getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0x400)):
                raise ValueError(_INVALID)
            if index != len(chain) - 1 and not stat.S_ISDIR(observed.st_mode):
                raise ValueError(_INVALID)
        if stat.S_ISDIR(observed.st_mode):
            return {'path': raw, 'name': path.name or str(path), 'kind': 'directory',
                    'format': 'Model folder', 'status': 'RUNTIME_REQUIRED'}
        if not stat.S_ISREG(observed.st_mode):
            raise ValueError(_INVALID)
        formats = {'.gguf': 'GGUF', '.safetensors': 'Safetensors', '.onnx': 'ONNX'}
        return {'path': raw, 'name': path.name, 'kind': 'file',
                'format': formats.get(path.suffix.lower(), 'Other'),
                'status': 'RUNTIME_REQUIRED', 'size_bytes': observed.st_size}
    except (OSError, OverflowError):
        raise ValueError(_INVALID) from None


def file_fields(value=''):
    """Optional pointer controls; these do not choose a runtime or enable it."""
    if type(value) is not str:
        raise ValueError('MODEL_PATH_TEXT_REQUIRED')
    return ('<div class="model-file-picker" data-model-file-picker>'
        '<label for="model-path">Model file or folder (optional)</label>'
        '<input type="text" name="model_path" id="model-path" value="'
        + escape(value, quote=True)
        + '" maxlength="2048" placeholder="C:\\Models\\assistant.gguf" '
        'aria-describedby="model-file-status" autocomplete="off" spellcheck="false">'
        '<button type="button" class="secondary" data-model-file-browse>Browse for a model file</button>'
        '<button type="button" class="secondary" data-model-file-check>Check location</button>'
        '<small id="model-file-status" data-model-file-status role="status" aria-live="polite">'
        'Enter a full local path, or browse for a file on this computer. '
        'A folder can be entered directly. This checks only the location; '
        'the file extension is a hint, not verified model content. '
        'A compatible runtime is still required. Choosing a location does not load a model '
        'or enable reminders. Choose an Ollama model separately if you want to use Ollama.'
        '</small><output data-model-file-result></output></div>')


class _OPENFILENAMEW(ctypes.Structure):
    # Windows SDK commdlg.h packs this structure to one byte only on x86.
    if ctypes.sizeof(ctypes.c_void_p) == 4:
        _pack_ = 1
    _fields_ = [
        ('lStructSize', ctypes.c_uint32), ('hwndOwner', ctypes.c_void_p),
        ('hInstance', ctypes.c_void_p), ('lpstrFilter', ctypes.c_wchar_p),
        ('lpstrCustomFilter', ctypes.c_void_p), ('nMaxCustFilter', ctypes.c_uint32),
        ('nFilterIndex', ctypes.c_uint32), ('lpstrFile', ctypes.c_void_p),
        ('nMaxFile', ctypes.c_uint32), ('lpstrFileTitle', ctypes.c_void_p),
        ('nMaxFileTitle', ctypes.c_uint32), ('lpstrInitialDir', ctypes.c_wchar_p),
        ('lpstrTitle', ctypes.c_wchar_p), ('Flags', ctypes.c_uint32),
        ('nFileOffset', ctypes.c_uint16), ('nFileExtension', ctypes.c_uint16),
        ('lpstrDefExt', ctypes.c_wchar_p), ('lCustData', ctypes.c_ssize_t),
        ('lpfnHook', ctypes.c_void_p), ('lpTemplateName', ctypes.c_wchar_p),
        ('pvReserved', ctypes.c_void_p), ('dwReserved', ctypes.c_uint32),
        ('FlagsEx', ctypes.c_uint32),
    ]


def _dialog_library():
    return ctypes.WinDLL('comdlg32', use_last_error=True)


def _choose_windows_file():
    library = _dialog_library()
    show = library.GetOpenFileNameW
    show.argtypes = [ctypes.POINTER(_OPENFILENAMEW)]
    show.restype = ctypes.c_int
    error = library.CommDlgExtendedError
    error.argtypes = []
    error.restype = ctypes.c_uint32
    filename = ctypes.create_unicode_buffer(MAX_PATH_BYTES + 1)
    request = _OPENFILENAMEW()
    request.lStructSize = ctypes.sizeof(_OPENFILENAMEW)
    request.lpstrFilter = ('Model files\x00*.gguf;*.safetensors;*.onnx\x00'
                          'All files\x00*.*\x00\x00')
    request.nFilterIndex = 1
    request.lpstrFile = ctypes.cast(filename, ctypes.c_void_p)
    request.nMaxFile = len(filename)
    request.lpstrTitle = 'Choose a local model file (runtime still required)'
    # Ordinary existing file, no multiselect, create prompt, hooks or network
    # button. Do not add a shortcut to Windows Recent Documents. NOCHANGEDIR is
    # advisory for this legacy dialog; application paths must stay absolute.
    request.Flags = (0x00000004 | 0x00000008 | 0x00000800 | 0x00001000
                     | 0x00020000 | 0x00080000 | 0x00100000 | 0x02000000)
    if show(ctypes.byref(request)):
        if not filename.value:
            raise ValueError(_PICKER_ERROR)
        return filename.value
    if error():
        raise ValueError(_PICKER_ERROR)
    return None


def choose_model_file():
    """Open a foreground Windows picker; caller must inspect its result.

    Cancellation returns None. No model file is opened by this Python code.
    The caller serializes picker requests and runs the blocking dialog outside
    the ASGI event loop. This is not an unattended model-runtime capability.
    """
    if sys.platform != 'win32':
        raise ValueError('The file picker is available on Windows. Enter a full local path instead.')
    try:
        return _choose_windows_file()
    except (OSError, AttributeError):
        raise ValueError(_PICKER_ERROR) from None
