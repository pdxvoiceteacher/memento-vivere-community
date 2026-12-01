"""Device-local, current-Windows-user Google credential storage.

Generic Windows Credential Manager entries persist on this PC across logons
(CRED_PERSIST_LOCAL_MACHINE), not enterprise roaming. Only this application's
SID/workspace namespace can be addressed or enumerated. No plaintext fallback,
credential UI or prompts exist. Same-user software/admin access remains trusted.

Create/CAS/delete operations coordinate cooperating Memento processes using a
SID-only-DACL named mutex across Windows sessions. This is storage coordination,
not a distributed cancellation fence or isolation from hostile same-user code.
Process restart tests do not qualify actual logout, reboot or service startup.
"""
from contextlib import contextmanager
import ctypes
from ctypes import wintypes
import hashlib
import json
import os
import re


MAX_BLOB_BYTES = 2560
MAX_ENTRIES = 512
_BASE = 'MementoVivere/Drive/v1/'
_ERRORS = frozenset({'CREDENTIAL_UNAVAILABLE', 'CREDENTIAL_INVALID', 'CREDENTIAL_EXISTS',
                     'CREDENTIAL_CONFLICT', 'CREDENTIAL_LIMIT', 'CREDENTIAL_WRITE_UNKNOWN'})


class CredentialError(ValueError):
    def __init__(self, code):
        self.code = code if isinstance(code, str) and code in _ERRORS else 'CREDENTIAL_UNAVAILABLE'
        super().__init__(self.code)


class _Credential(ctypes.Structure):
    _fields_ = [('Flags', wintypes.DWORD), ('Type', wintypes.DWORD),
                ('TargetName', wintypes.LPWSTR), ('Comment', wintypes.LPWSTR),
                ('LastWritten', wintypes.FILETIME), ('CredentialBlobSize', wintypes.DWORD),
                ('CredentialBlob', ctypes.POINTER(ctypes.c_ubyte)), ('Persist', wintypes.DWORD),
                ('AttributeCount', wintypes.DWORD), ('Attributes', ctypes.c_void_p),
                ('TargetAlias', wintypes.LPWSTR), ('UserName', wintypes.LPWSTR)]


class _SecurityAttributes(ctypes.Structure):
    _fields_ = [('nLength', wintypes.DWORD), ('lpSecurityDescriptor', ctypes.c_void_p),
                ('bInheritHandle', wintypes.BOOL)]


_PCredential = ctypes.POINTER(_Credential)


def _encode(value):
    if type(value) is not dict:
        raise CredentialError('CREDENTIAL_INVALID')
    try:
        data = json.dumps(value, ensure_ascii=True, allow_nan=False, sort_keys=True,
                          separators=(',', ':')).encode('ascii')
    except (TypeError, ValueError, RecursionError, OverflowError):
        raise CredentialError('CREDENTIAL_INVALID') from None
    if len(data) > MAX_BLOB_BYTES:
        raise CredentialError('CREDENTIAL_LIMIT')
    return data


def _decode(raw):
    try:
        value = json.loads(raw.decode('ascii'), parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
    except (ValueError, UnicodeError, RecursionError):
        raise CredentialError('CREDENTIAL_INVALID') from None
    if type(value) is not dict or _encode(value) != raw:
        raise CredentialError('CREDENTIAL_INVALID')
    return value


class WindowsCredentials:
    def __init__(self, namespace):
        if (type(namespace) is not str or not 1 <= len(namespace) <= 512
                or any(ord(c) < 32 for c in namespace)):
            raise CredentialError('CREDENTIAL_INVALID')
        if os.name != 'nt':
            raise CredentialError('CREDENTIAL_UNAVAILABLE')
        try:
            self._a = ctypes.WinDLL('advapi32', use_last_error=True)
            self._k = ctypes.WinDLL('kernel32', use_last_error=True)
            self._bind()
            self._sid = self._current_sid()
            digest = hashlib.sha256((self._sid + '\0' + namespace).encode('utf-8')).hexdigest()
        except CredentialError:
            raise
        except (OSError, AttributeError, UnicodeError):
            raise CredentialError('CREDENTIAL_UNAVAILABLE') from None
        self._prefix = _BASE + digest + '/'
        self._mutex_name = 'Global\\MementoVivere-Drive-v1-' + digest

    def _bind(self):
        def bind(library, name, arguments, result):
            method = getattr(library, name)
            method.argtypes, method.restype = arguments, result
            return method
        P, D, H, B, W = ctypes.c_void_p, wintypes.DWORD, wintypes.HANDLE, wintypes.BOOL, wintypes.LPCWSTR
        self._open_process = bind(self._a, 'OpenProcessToken', [H, D, ctypes.POINTER(H)], B)
        self._open_thread = bind(self._a, 'OpenThreadToken', [H, D, B, ctypes.POINTER(H)], B)
        self._token_info = bind(self._a, 'GetTokenInformation', [H, ctypes.c_int, P, D, ctypes.POINTER(D)], B)
        self._sid_string = bind(self._a, 'ConvertSidToStringSidW', [P, ctypes.POINTER(P)], B)
        self._valid_sid = bind(self._a, 'IsValidSid', [P], B)
        self._current_process = bind(self._k, 'GetCurrentProcess', [], H)
        self._current_thread = bind(self._k, 'GetCurrentThread', [], H)
        self._close = bind(self._k, 'CloseHandle', [H], B)
        self._local_free = bind(self._k, 'LocalFree', [P], P)
        self._cred_read = bind(self._a, 'CredReadW', [W, D, D, ctypes.POINTER(_PCredential)], B)
        self._cred_write = bind(self._a, 'CredWriteW', [_PCredential, D], B)
        self._cred_delete = bind(self._a, 'CredDeleteW', [W, D, D], B)
        self._cred_list = bind(self._a, 'CredEnumerateW', [W, D, ctypes.POINTER(D),
            ctypes.POINTER(ctypes.POINTER(_PCredential))], B)
        self._cred_free = bind(self._a, 'CredFree', [P], None)
        self._sddl = bind(self._a, 'ConvertStringSecurityDescriptorToSecurityDescriptorW',
                          [W, D, ctypes.POINTER(P), ctypes.POINTER(D)], B)
        self._create_mutex = bind(self._k, 'CreateMutexW', [ctypes.POINTER(_SecurityAttributes), B, W], H)
        self._wait = bind(self._k, 'WaitForSingleObject', [H, D], D)
        self._release = bind(self._k, 'ReleaseMutex', [H], B)

    def _current_sid(self):
        # WinCred uses the current token. Refuse impersonation instead of
        # accidentally binding a process SID to a different thread's vault.
        thread = wintypes.HANDLE()
        if self._open_thread(self._current_thread(), 0x0008, True, ctypes.byref(thread)):
            self._close(thread)
            raise CredentialError('CREDENTIAL_UNAVAILABLE')
        if ctypes.get_last_error() != 1008:  # ERROR_NO_TOKEN
            raise CredentialError('CREDENTIAL_UNAVAILABLE')
        handle = wintypes.HANDLE()
        if not self._open_process(self._current_process(), 0x0008, ctypes.byref(handle)):
            raise CredentialError('CREDENTIAL_UNAVAILABLE')
        try:
            size = wintypes.DWORD()
            self._token_info(handle, 1, None, 0, ctypes.byref(size))
            if not 8 <= size.value <= 65536:
                raise CredentialError('CREDENTIAL_UNAVAILABLE')
            buffer = ctypes.create_string_buffer(size.value)
            if not self._token_info(handle, 1, buffer, len(buffer), ctypes.byref(size)):
                raise CredentialError('CREDENTIAL_UNAVAILABLE')
            sid = ctypes.c_void_p.from_buffer(buffer).value
            text = ctypes.c_void_p()
            if not self._valid_sid(sid) or not self._sid_string(sid, ctypes.byref(text)):
                raise CredentialError('CREDENTIAL_UNAVAILABLE')
            try:
                value = ctypes.wstring_at(text)
            finally:
                self._local_free(text)
            if not re.fullmatch(r'S-1-[0-9-]{3,180}', value) or value in {'S-1-5-18', 'S-1-5-19', 'S-1-5-20'}:
                raise CredentialError('CREDENTIAL_UNAVAILABLE')
            return value
        finally:
            self._close(handle)

    def _identity(self):
        if self._current_sid() != self._sid:
            raise CredentialError('CREDENTIAL_UNAVAILABLE')

    def _target(self, key, *, prefix=False):
        if type(key) is not str or len(key) > 128:
            raise CredentialError('CREDENTIAL_INVALID')
        if prefix and key == '':
            return self._prefix
        if (not re.fullmatch(r'[a-z0-9][a-z0-9/_-]*', key)
                or '//' in key or not prefix and key.endswith('/')):
            raise CredentialError('CREDENTIAL_INVALID')
        return self._prefix + key

    @contextmanager
    def _locked(self):
        self._identity()
        descriptor = ctypes.c_void_p()
        # Protected DACL: only this SID receives MUTEX_ALL_ACCESS.
        if not self._sddl('D:P(A;;0x001F0001;;;' + self._sid + ')', 1,
                          ctypes.byref(descriptor), None):
            raise CredentialError('CREDENTIAL_UNAVAILABLE')
        handle = None
        acquired = False
        try:
            security = _SecurityAttributes(ctypes.sizeof(_SecurityAttributes), descriptor, False)
            handle = self._create_mutex(ctypes.byref(security), False, self._mutex_name)
            if not handle:
                raise CredentialError('CREDENTIAL_UNAVAILABLE')
            wait = self._wait(handle, 5000)
            if wait not in (0, 0x80):  # WAIT_OBJECT_0 / WAIT_ABANDONED
                raise CredentialError('CREDENTIAL_UNAVAILABLE')
            acquired = True
            # After an abandoned operation, exact readback/CAS still determines
            # current state; no previous write is inferred or replayed.
            self._identity()
            yield
        finally:
            if acquired:
                self._release(handle)
            if handle:
                self._close(handle)
            self._local_free(descriptor)

    def _value(self, native, target):
        if (native.Type != 1 or native.TargetName != target or native.UserName != self._sid
                or native.Persist != 2 or native.Flags != 0 or native.AttributeCount != 0
                or not 2 <= native.CredentialBlobSize <= MAX_BLOB_BYTES
                or not native.CredentialBlob):
            raise CredentialError('CREDENTIAL_INVALID')
        return _decode(ctypes.string_at(native.CredentialBlob, native.CredentialBlobSize))

    def _read(self, target):
        pointer = _PCredential()
        if not self._cred_read(target, 1, 0, ctypes.byref(pointer)):
            if ctypes.get_last_error() == 1168:
                return None
            raise CredentialError('CREDENTIAL_UNAVAILABLE')
        try:
            return self._value(pointer.contents, target)
        finally:
            self._cred_free(pointer)

    def read(self, key):
        target = self._target(key)
        with self._locked():
            return self._read(target)

    def list(self, prefix=''):
        target = self._target(prefix, prefix=True)
        with self._locked():
            count, pointer = wintypes.DWORD(), ctypes.POINTER(_PCredential)()
            # Never NULL and never CRED_ENUMERATE_ALL_CREDENTIALS.
            if not self._cred_list(target + '*', 0, ctypes.byref(count), ctypes.byref(pointer)):
                if ctypes.get_last_error() == 1168:
                    return []
                raise CredentialError('CREDENTIAL_UNAVAILABLE')
            try:
                if count.value > MAX_ENTRIES:
                    raise CredentialError('CREDENTIAL_LIMIT')
                result = []
                for index in range(count.value):
                    native = pointer[index].contents
                    name = native.TargetName
                    if not isinstance(name, str) or not name.startswith(target):
                        raise CredentialError('CREDENTIAL_INVALID')
                    key = name[len(self._prefix):]
                    if self._target(key) != name:
                        raise CredentialError('CREDENTIAL_INVALID')
                    result.append((key, self._value(native, name)))
                return sorted(result, key=lambda row: row[0])
            finally:
                self._cred_free(pointer)

    def _write(self, target, value):
        raw = _encode(value)
        buffer = (ctypes.c_ubyte * len(raw)).from_buffer_copy(raw)
        native = _Credential()
        native.Type, native.TargetName, native.UserName = 1, target, self._sid
        native.Persist, native.CredentialBlobSize, native.CredentialBlob = 2, len(raw), buffer
        try:
            if not self._cred_write(ctypes.byref(native), 0):
                raise CredentialError('CREDENTIAL_WRITE_UNKNOWN')
            # A failed readback leaves unknown native state, never overwrite or
            # delete automatically. The caller must preserve that uncertainty.
            if _encode(self._read(target)) != raw:
                raise CredentialError('CREDENTIAL_WRITE_UNKNOWN')
        except CredentialError:
            raise CredentialError('CREDENTIAL_WRITE_UNKNOWN') from None
        finally:
            ctypes.memset(buffer, 0, len(raw))

    def create(self, key, value):
        target = self._target(key)
        _encode(value)
        with self._locked():
            if self._read(target) is not None:
                raise CredentialError('CREDENTIAL_EXISTS')
            self._write(target, value)

    def replace(self, key, expected, replacement):
        target = self._target(key)
        _encode(expected)
        _encode(replacement)
        with self._locked():
            current = self._read(target)
            if current is None or _encode(current) != _encode(expected):
                raise CredentialError('CREDENTIAL_CONFLICT')
            self._write(target, replacement)

    def delete(self, key):
        target = self._target(key)
        with self._locked():
            # Verify metadata before touching even an own-prefix entry.
            if self._read(target) is None:
                return
            if not self._cred_delete(target, 1, 0):
                raise CredentialError('CREDENTIAL_WRITE_UNKNOWN')
            if self._read(target) is not None:
                raise CredentialError('CREDENTIAL_WRITE_UNKNOWN')
