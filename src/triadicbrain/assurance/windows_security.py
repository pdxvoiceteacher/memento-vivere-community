"""Bounded Windows SID/DACL primitives for the maintained role backend.

Importing performs no WinDLL load or security mutation. Native callers require
the separately bound operation/installer plan and independent outer watchdog.
Only caller-owned handles and exact explicit protected DACLs are accepted; this
module never elevates, changes token privileges or takes ownership. Mocked API
results are fixtures, never installed security proof.

Contracts: Microsoft ConvertStringSecurityDescriptorToSecurityDescriptorW,
GetSecurityInfo, SetSecurityInfo, GetTokenInformation and LocalFree documentation.
"""
from __future__ import annotations

import ctypes as c
from dataclasses import dataclass
import math
import ntpath
import os
import re
import threading
import time
from types import SimpleNamespace

DWORD, BOOL, HANDLE = c.c_uint32, c.c_int32, c.c_void_p
MAX_SECURITY_BYTES = 65536
MAX_ACES = 32
ROLES = ("analyst", "application", "custodian", "custody", "evaluator",
         "gateway", "guard", "ingress", "model", "reviewer")
_BROAD = frozenset(("S-1-1-0", "S-1-5-7", "S-1-5-11", "S-1-5-32-545", "S-1-5-80-0"))


class SECURITY_ATTRIBUTES(c.Structure):
    _fields_ = [('nLength', DWORD), ('lpSecurityDescriptor', HANDLE), ('bInheritHandle', BOOL)]


class WindowsSecurityError(RuntimeError):
    def __init__(self, code, *, winerror=None):
        super().__init__(code)
        self.winerror = winerror
        self.cleanup_errors = ()


def _guard(deadline, clock=time.monotonic):
    if (type(deadline) not in (int, float) or not math.isfinite(deadline) or
            clock() >= deadline):
        raise WindowsSecurityError("WINDOWS_SECURITY_DEADLINE")


def _handle(value):
    if type(value) is not int or not 0 < value < (1 << (8 * c.sizeof(HANDLE))) - 16:
        raise WindowsSecurityError("WINDOWS_SECURITY_OWNED_HANDLE_REQUIRED")
    return value


def validate_sid(value):
    if (type(value) is not str or len(value) > 184 or
            not re.fullmatch(r"S-1-(?:0|[1-9]\d*)(?:-(?:0|[1-9]\d*)){1,15}", value)):
        raise WindowsSecurityError("WINDOWS_SECURITY_CANONICAL_SID_REQUIRED")
    parts = [int(part) for part in value.split("-")[2:]]
    if parts[0] >= 1 << 48 or any(part >= 1 << 32 for part in parts[1:]):
        raise WindowsSecurityError("WINDOWS_SECURITY_SID_INTEGER_BOUND")
    return value


def sid_from_bytes(raw):
    if type(raw) is not bytes or len(raw) < 12:
        raise WindowsSecurityError("WINDOWS_SECURITY_SID_BYTES_REQUIRED")
    count = raw[1]
    if raw[0] != 1 or not 1 <= count <= 15 or len(raw) != 8 + count * 4:
        raise WindowsSecurityError("WINDOWS_SECURITY_SID_BYTES_BOUND")
    value = "S-1-" + str(int.from_bytes(raw[2:8], "big"))
    value += "".join("-" + str(int.from_bytes(raw[i:i + 4], "little"))
                     for i in range(8, len(raw), 4))
    return validate_sid(value)


def _grants(grants):
    if type(grants) not in (tuple, list) or not 1 <= len(grants) <= MAX_ACES:
        raise WindowsSecurityError("WINDOWS_SECURITY_FINITE_GRANTS_REQUIRED")
    result, seen = [], set()
    for row in grants:
        if type(row) not in (tuple, list) or len(row) != 2:
            raise WindowsSecurityError("WINDOWS_SECURITY_GRANT_SHAPE")
        sid, mask = row
        validate_sid(sid)
        if sid in _BROAD or sid in seen:
            raise WindowsSecurityError("WINDOWS_SECURITY_BROAD_OR_DUPLICATE_SID")
        if type(mask) is not int or not 0 < mask < 1 << 32:
            raise WindowsSecurityError("WINDOWS_SECURITY_EXACT_ACCESS_MASK_REQUIRED")
        seen.add(sid)
        result.append((sid, mask))
    return tuple(result)


def protected_transfer_grants(operator_sid: str) -> tuple[tuple[str, int], ...]:
    """Canonical ordered ACL for administrator-owned, operator-readable metadata."""
    return _grants((("S-1-5-32-544", 0x1F01FF), ("S-1-5-18", 0x1F01FF),
                    (operator_sid, 0x120089)))


def dacl_sddl(grants):
    return "D:P" + "".join(f"(A;;0x{mask:x};;;{sid})" for sid, mask in _grants(grants))


def protected_directory_dacl(grants):
    """Exact protected allow DACL; children inherit these OI|CI grants."""
    return "D:P" + "".join(f"(A;OICI;0x{mask:x};;;{sid})" for sid, mask in _grants(grants))


def load_system_dll(name):
    """Load one fixed system DLL and verify its actual module origin."""
    if os.name != "nt" or name not in ("kernel32.dll", "advapi32.dll", "fwpuclnt.dll", "shell32.dll", "ole32.dll", "iphlpapi.dll", "user32.dll"):
        raise WindowsSecurityError("WINDOWS_SECURITY_FIXED_SYSTEM_DLL_REQUIRED")
    kernel = c.WinDLL("kernel32.dll", use_last_error=True, winmode=0x800)
    directory = kernel.GetSystemDirectoryW
    directory.argtypes, directory.restype = [c.c_wchar_p, DWORD], DWORD
    module_path = kernel.GetModuleFileNameW
    module_path.argtypes, module_path.restype = [HANDLE, c.c_wchar_p, DWORD], DWORD
    system, actual = c.create_unicode_buffer(32768), c.create_unicode_buffer(32768)
    size = directory(system, len(system))
    if not 0 < size < len(system):
        raise WindowsSecurityError("WINDOWS_SECURITY_SYSTEM_DIRECTORY_UNKNOWN")
    dll = kernel if name == "kernel32.dll" else c.WinDLL(ntpath.join(system.value, name),
        use_last_error=True, winmode=0x800)
    size = module_path(dll._handle, actual, len(actual))
    if not 0 < size < len(actual) or ntpath.normcase(actual.value) != ntpath.normcase(ntpath.join(system.value, name)):
        raise WindowsSecurityError("WINDOWS_SECURITY_SYSTEM_DLL_ORIGIN_MISMATCH")
    return dll


def _load_api():
    if os.name != "nt":
        raise WindowsSecurityError("WINDOWS_SECURITY_PLATFORM_REQUIRED")
    kernel = load_system_dll("kernel32.dll")
    security = load_system_dll("advapi32.dll")
    signatures = {
        "LocalFree": (kernel, [HANDLE], HANDLE),
        "CloseHandle": (kernel, [HANDLE], BOOL),
        "GetCurrentProcess": (kernel, [], HANDLE),
        "GetCurrentThread": (kernel, [], HANDLE),
        "OpenThreadToken": (security, [HANDLE, DWORD, BOOL, c.POINTER(HANDLE)], BOOL),
        "GetDriveTypeW": (kernel, [c.c_wchar_p], DWORD),
        "GetCurrentProcessId": (kernel, [], DWORD),
        "OpenProcess": (kernel, [DWORD, BOOL, DWORD], HANDLE),
        "OpenProcessToken": (security, [HANDLE, DWORD, c.POINTER(HANDLE)], BOOL),
        "GetTokenInformation": (security, [HANDLE, c.c_int32, HANDLE, DWORD, c.POINTER(DWORD)], BOOL),
        "LookupPrivilegeNameW": (security, [c.c_wchar_p, HANDLE, c.c_wchar_p, c.POINTER(DWORD)], BOOL),
        "LookupAccountNameW": (security, [c.c_wchar_p, c.c_wchar_p, HANDLE,
            c.POINTER(DWORD), c.c_wchar_p, c.POINTER(DWORD), c.POINTER(c.c_int32)], BOOL),
        "ConvertStringSecurityDescriptorToSecurityDescriptorW": (security,
            [c.c_wchar_p, DWORD, c.POINTER(HANDLE), c.POINTER(DWORD)], BOOL),
        "GetSecurityDescriptorDacl": (security,
            [HANDLE, c.POINTER(BOOL), c.POINTER(HANDLE), c.POINTER(BOOL)], BOOL),
        "GetSecurityDescriptorOwner": (security,
            [HANDLE, c.POINTER(HANDLE), c.POINTER(BOOL)], BOOL),
        "GetSecurityDescriptorControl": (security,
            [HANDLE, c.POINTER(c.c_uint16), c.POINTER(DWORD)], BOOL),
        "GetSecurityDescriptorLength": (security, [HANDLE], DWORD),
        "GetSecurityInfo": (security, [HANDLE, c.c_int32, DWORD,
            c.POINTER(HANDLE), c.POINTER(HANDLE), c.POINTER(HANDLE),
            c.POINTER(HANDLE), c.POINTER(HANDLE)], DWORD),
        "SetSecurityInfo": (security,
            [HANDLE, c.c_int32, DWORD, HANDLE, HANDLE, HANDLE, HANDLE], DWORD),
        "CreateFileW": (kernel, [c.c_wchar_p, DWORD, DWORD, HANDLE, DWORD, DWORD, HANDLE], HANDLE),
        "CreateDirectoryW": (kernel, [c.c_wchar_p, c.POINTER(SECURITY_ATTRIBUTES)], BOOL),
        "GetFileInformationByHandle": (kernel, [HANDLE, HANDLE], BOOL),
        "GetFinalPathNameByHandleW": (kernel, [HANDLE, c.c_wchar_p, DWORD, DWORD], DWORD),
    }
    api = SimpleNamespace(get_last_error=c.get_last_error)
    for name, (dll, arguments, result) in signatures.items():
        function = getattr(dll, name)
        function.argtypes, function.restype = arguments, result
        setattr(api, name, function)
    return api


def _failure(api, code):
    return WindowsSecurityError(code, winerror=api.get_last_error())


def _free(api, pointer):
    if api.LocalFree(pointer):
        raise _failure(api, "WINDOWS_SECURITY_LOCALFREE_UNKNOWN")


class SecurityDescriptor:
    """One LocalAlloc descriptor; keep alive while its pointer is borrowed.

    The caller serializes native use with close. No implicit destructor or native
    call from garbage collection is used. A failed close latches UNKNOWN.
    """
    def __init__(self, api, pointer, size, clock):
        self._api, self._pointer, self.size, self._clock = api, pointer, size, clock
        self._closed = self._unknown = False
        self._lock = threading.RLock()

    @classmethod
    def from_grants(cls, grants, *, deadline, api=None, clock=time.monotonic,
                    directory=False, owner_sid=None):
        if type(directory) is not bool or owner_sid not in (None, "S-1-5-18", "S-1-5-32-544"):
            raise WindowsSecurityError("WINDOWS_SECURITY_DESCRIPTOR_POLICY")
        sddl = (protected_directory_dacl(grants) if directory else dacl_sddl(grants))
        if owner_sid is not None:
            sddl = "O:" + owner_sid + sddl
        _guard(deadline, clock)
        api = _load_api() if api is None else api
        pointer, size = HANDLE(), DWORD()
        if not api.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl, 1, c.byref(pointer), c.byref(size)):
            raise _failure(api, "WINDOWS_SECURITY_SDDL_CONVERSION_FAILED")
        value = pointer.value
        try:
            _handle(value)
            if not 20 <= size.value <= MAX_SECURITY_BYTES:
                raise WindowsSecurityError("WINDOWS_SECURITY_DESCRIPTOR_SIZE_BOUND")
            _guard(deadline, clock)
            return cls(api, value, size.value, clock)
        except BaseException as exc:
            if value:
                try:
                    _free(api, value)
                except BaseException as cleanup:
                    exc.cleanup_errors = (str(cleanup),)
            raise

    @property
    def pointer(self):
        with self._lock:
            if self._closed or self._unknown:
                raise WindowsSecurityError("WINDOWS_SECURITY_DESCRIPTOR_UNAVAILABLE")
            return self._pointer

    def close(self, *, deadline):
        with self._lock:
            if self._closed:
                return
            if self._unknown:
                raise WindowsSecurityError("WINDOWS_SECURITY_DESCRIPTOR_CLOSE_UNKNOWN")
            _guard(deadline, self._clock)
            try:
                _free(self._api, self._pointer)
                self._closed = True
                _guard(deadline, self._clock)
            except BaseException:
                self._unknown = True
                raise


def _bounded_sid(pointer, base, size):
    if type(pointer) is not int or not base <= pointer <= base + size - 8:
        raise WindowsSecurityError("WINDOWS_SECURITY_SID_POINTER_BOUND")
    head = c.string_at(pointer, 8)
    count = head[1]
    length = 8 + count * 4
    if head[0] != 1 or not 1 <= count <= 15 or pointer + length > base + size:
        raise WindowsSecurityError("WINDOWS_SECURITY_SID_BUFFER_BOUND")
    return sid_from_bytes(c.string_at(pointer, length))


def parse_security_descriptor(raw, *, directory=False):
    """Pure bounded readback of the exact supported self-relative owner/DACL."""
    if type(raw) is not bytes or not 20 <= len(raw) <= MAX_SECURITY_BYTES or type(directory) is not bool:
        raise WindowsSecurityError("WINDOWS_SECURITY_DESCRIPTOR_BYTES_BOUND")
    if raw[0] != 1 or int.from_bytes(raw[2:4], "little") & 0x9004 != 0x9004:
        raise WindowsSecurityError("WINDOWS_SECURITY_PROTECTED_RELATIVE_DACL_REQUIRED")
    owner = int.from_bytes(raw[4:8], "little")
    acl = int.from_bytes(raw[16:20], "little")
    if not 20 <= owner <= len(raw) - 8 or not 20 <= acl <= len(raw) - 8:
        raise WindowsSecurityError("WINDOWS_SECURITY_DESCRIPTOR_OFFSET_BOUND")
    owner_size = 8 + raw[owner + 1] * 4
    if owner + owner_size > len(raw):
        raise WindowsSecurityError("WINDOWS_SECURITY_OWNER_SID_BOUND")
    owner_sid = sid_from_bytes(raw[owner:owner + owner_size])
    size = int.from_bytes(raw[acl + 2:acl + 4], "little")
    count = int.from_bytes(raw[acl + 4:acl + 6], "little")
    if raw[acl] != 2 or not 8 <= size <= len(raw) - acl or not 1 <= count <= MAX_ACES:
        raise WindowsSecurityError("WINDOWS_SECURITY_DACL_HEADER_BOUND")
    offset, rows = acl + 8, []
    for _ in range(count):
        if offset + 8 > acl + size:
            raise WindowsSecurityError("WINDOWS_SECURITY_ACE_HEADER_BOUND")
        length = int.from_bytes(raw[offset + 2:offset + 4], "little")
        if raw[offset] != 0 or raw[offset + 1] != (3 if directory else 0) or not 20 <= length <= 76 or offset + length > acl + size:
            raise WindowsSecurityError("WINDOWS_SECURITY_EXPLICIT_ALLOW_ACE_REQUIRED")
        rows.append((sid_from_bytes(raw[offset + 8:offset + length]), int.from_bytes(raw[offset + 4:offset + 8], "little")))
        offset += length
    if offset != acl + size:
        raise WindowsSecurityError("WINDOWS_SECURITY_DACL_TRAILING_BYTES")
    return {"owner_sid": owner_sid, "grants": _grants(rows), "protected": True,
            "ace_flags": 3 if directory else 0}


@dataclass(frozen=True)
class TokenObservation:
    sid: str
    elevated: bool
    elevation_type: str
    service_details: dict | None = None


def virtual_role_token_observation(token, expected_sid):
    """Retain the existing predicate inputs; elevation type grants no authority."""
    value = {"sid_matches": token.sid == expected_sid, "elevated": token.elevated,
             "elevation_type": token.elevation_type}
    if token.service_details is not None:
        value["service_details"] = token.service_details
    return value


def _service_token_details(api, token, deadline, clock):
    """Diagnostics on the already-owned primary token; never an admission rule."""
    def read(kind, minimum):
        _guard(deadline, clock)
        needed = DWORD()
        ok = api.GetTokenInformation(token, kind, None, 0, c.byref(needed))
        error = api.get_last_error()
        _guard(deadline, clock)
        if ok or error != 122 or not minimum <= needed.value <= MAX_SECURITY_BYTES:
            raise WindowsSecurityError("WINDOWS_SECURITY_SERVICE_TOKEN_SIZE", winerror=error)
        buffer, received = c.create_string_buffer(needed.value), DWORD()
        if not api.GetTokenInformation(token, kind, buffer, len(buffer), c.byref(received)):
            raise _failure(api, "WINDOWS_SECURITY_SERVICE_TOKEN_QUERY_FAILED")
        _guard(deadline, clock)
        if not minimum <= received.value <= len(buffer):
            raise WindowsSecurityError("WINDOWS_SECURITY_SERVICE_TOKEN_BOUND")
        return buffer, received.value

    # Same enabled/non-deny-only rule used by windows_pipe's token reader.
    buffer, size = read(2, 8)
    count, stride = DWORD.from_buffer(buffer).value, 2 * c.sizeof(HANDLE)
    if count > 256 or 8 + count * stride > size:
        raise WindowsSecurityError("WINDOWS_SECURITY_SERVICE_GROUP_BOUND")
    administrator, integrity = False, None
    for index in range(count):
        offset = 8 + index * stride
        pointer = HANDLE.from_buffer(buffer, offset).value or 0
        attributes = DWORD.from_buffer(buffer, offset + c.sizeof(HANDLE)).value
        if pointer < c.addressof(buffer) + 8 + count * stride:
            raise WindowsSecurityError("WINDOWS_SECURITY_SERVICE_GROUP_POINTER")
        sid = _bounded_sid(pointer, c.addressof(buffer), size)
        if sid == "S-1-5-32-544" and attributes & 4 and not attributes & 0x10:
            administrator = True
        if attributes & 0x20:
            if integrity is not None or re.fullmatch(r"S-1-16-\d+", sid) is None:
                raise WindowsSecurityError("WINDOWS_SECURITY_SERVICE_INTEGRITY_BOUND")
            integrity = sid
    buffer, size = read(3, 4)
    count = DWORD.from_buffer(buffer).value
    if count > 64 or 4 + count * 12 > size:  # LUID_AND_ATTRIBUTES: DWORD, LONG, DWORD
        raise WindowsSecurityError("WINDOWS_SECURITY_SERVICE_PRIVILEGE_BOUND")
    privileges, seen = [], set()
    for index in range(count):
        _guard(deadline, clock)
        offset = 4 + index * 12
        name, length = c.create_unicode_buffer(128), DWORD(128)
        if not api.LookupPrivilegeNameW(None, c.byref(buffer, offset), name, c.byref(length)):
            raise _failure(api, "WINDOWS_SECURITY_SERVICE_PRIVILEGE_NAME_FAILED")
        _guard(deadline, clock)
        if not 1 <= length.value < len(name):
            raise WindowsSecurityError("WINDOWS_SECURITY_SERVICE_PRIVILEGE_NAME_BOUND")
        value = name[:length.value]
        if re.fullmatch(r"Se[A-Za-z]{1,110}Privilege", value) is None or value in seen:
            raise WindowsSecurityError("WINDOWS_SECURITY_SERVICE_PRIVILEGE_NAME_BOUND")
        seen.add(value)
        privileges.append({"name": value, "attributes": DWORD.from_buffer(buffer, offset + 8).value})
    return {"status": "OBSERVED", "administrator_enabled": administrator,
            "integrity_sid": integrity, "privileges": privileges}


def bounded_service_token_details(value):
    """Whitelist the small native diagnostic before it enters lifecycle evidence."""
    if type(value) is not dict:
        return None
    if (set(value) == {"status", "code"} and value["status"] == "UNKNOWN" and
            type(value["code"]) is str and re.fullmatch(r"WINDOWS_SECURITY_[A-Z0-9_]{1,100}", value["code"])):
        return dict(value)
    if (set(value) != {"status", "administrator_enabled", "integrity_sid", "privileges"} or
            value["status"] != "OBSERVED" or type(value["administrator_enabled"]) is not bool or
            value["integrity_sid"] is not None and (type(value["integrity_sid"]) is not str or
                re.fullmatch(r"S-1-16-\d{1,10}", value["integrity_sid"]) is None) or
            type(value["privileges"]) is not list or len(value["privileges"]) > 64):
        return None
    for row in value["privileges"]:
        if (type(row) is not dict or set(row) != {"name", "attributes"} or
                type(row["name"]) is not str or re.fullmatch(r"Se[A-Za-z]{1,110}Privilege", row["name"]) is None or
                type(row["attributes"]) is not int or not 0 <= row["attributes"] <= 0xffffffff):
            return None
    return dict(value, privileges=[dict(row) for row in value["privileges"]])


def query_current_token(*, deadline, api=None, clock=time.monotonic, service_diagnostics=False):
    """Read TOKEN_QUERY only. Optional failed-role details never change eligibility."""
    if type(service_diagnostics) is not bool:
        raise WindowsSecurityError("WINDOWS_SECURITY_DIAGNOSTIC_OPTION_REQUIRED")
    _guard(deadline, clock)
    api = _load_api() if api is None else api
    token = HANDLE()
    if not api.OpenProcessToken(api.GetCurrentProcess(), 8, c.byref(token)):
        raise _failure(api, "WINDOWS_SECURITY_CURRENT_TOKEN_OPEN_FAILED")
    handle = _handle(token.value)
    original = None
    try:
        _guard(deadline, clock)
        values = []
        for kind in (20, 18):
            value, received = DWORD(), DWORD()
            if not api.GetTokenInformation(handle, kind, c.byref(value), 4, c.byref(received)):
                raise _failure(api, "WINDOWS_SECURITY_ELEVATION_QUERY_FAILED")
            _guard(deadline, clock)
            if received.value != 4:
                raise WindowsSecurityError("WINDOWS_SECURITY_ELEVATION_SIZE")
            values.append(value.value)
        if values[0] not in (0, 1) or values[1] not in (1, 2, 3):
            raise WindowsSecurityError("WINDOWS_SECURITY_ELEVATION_VALUE")
        required = DWORD()
        ok = api.GetTokenInformation(handle, 1, None, 0, c.byref(required))
        error = api.get_last_error()
        _guard(deadline, clock)
        if ok or error != 122 or not 24 <= required.value <= 4096:
            raise WindowsSecurityError("WINDOWS_SECURITY_TOKEN_USER_SIZE", winerror=error)
        buffer, received = c.create_string_buffer(required.value), DWORD()
        if not api.GetTokenInformation(handle, 1, buffer, len(buffer), c.byref(received)):
            raise _failure(api, "WINDOWS_SECURITY_TOKEN_USER_QUERY_FAILED")
        _guard(deadline, clock)
        if not 24 <= received.value <= len(buffer):
            raise WindowsSecurityError("WINDOWS_SECURITY_TOKEN_USER_BOUND")
        pointer = HANDLE.from_buffer(buffer).value or 0
        base = c.addressof(buffer)
        if pointer < base + 16:
            raise WindowsSecurityError("WINDOWS_SECURITY_TOKEN_SID_POINTER")
        sid = _bounded_sid(pointer, base, received.value)
        details = None
        if service_diagnostics and values[0]:
            try:
                details = _service_token_details(api, handle, deadline, clock)
            except WindowsSecurityError as exc:
                # Diagnostic failure must not erase the original observed token denial.
                details = {"status": "UNKNOWN", "code": str(exc)}
            except Exception:
                details = {"status": "UNKNOWN", "code": "WINDOWS_SECURITY_SERVICE_DIAGNOSTIC_UNKNOWN"}
        return TokenObservation(sid, bool(values[0]),
            {1: "Default", 2: "Full", 3: "Limited"}[values[1]], details)
    except BaseException as exc:
        original = exc
        raise
    finally:
        if not api.CloseHandle(handle):
            failure = _failure(api, "WINDOWS_SECURITY_TOKEN_CLOSE_UNKNOWN")
            if original is not None:
                original.cleanup_errors = (str(failure),)
            else:
                raise failure


def service_name(installation_id, role):
    if type(installation_id) is not str or not re.fullmatch(r"[a-f0-9]{16}", installation_id):
        raise WindowsSecurityError("WINDOWS_SECURITY_INSTALLATION_ID_REQUIRED")
    if role not in ROLES:
        raise WindowsSecurityError("WINDOWS_SECURITY_FIXED_ROLE_REQUIRED")
    return "ControlAnchor-" + installation_id + "-" + role


def virtual_service_sid(name):
    """Pure MS-LSAT 3.1.1.1.2 service-name mapping, before SCM registration.

    Fixed ASCII names avoid locale-dependent uppercasing. This is an identifier,
    not an account-existence claim: install/host still require native lookup and
    actual TokenUser SID equality after fresh SCM registration.
    """
    if (type(name) is not str or not re.fullmatch(r"ControlAnchor-[a-f0-9]{16}-(?:" +
            "|".join(ROLES) + ")", name)):
        raise WindowsSecurityError("WINDOWS_SECURITY_OWNED_SERVICE_NAME_REQUIRED")
    return _service_sid_from_name(name)


def _service_sid_from_name(name):
    # Service SID derivation occurs only after the maintained host's early TLS
    # environment admission; importing these file/ACL primitives loads no
    # OpenSSL-backed hashlib provider.
    import hashlib
    raw = hashlib.sha1(name.upper().encode("utf-16-le"), usedforsecurity=False).digest()
    return "S-1-5-80" + "".join("-" + str(int.from_bytes(raw[index:index + 4], "little"))
                               for index in range(0, 20, 4))


def lookup_service_sid(name, *, deadline, api=None, clock=time.monotonic):
    if (type(name) is not str or not re.fullmatch(r"ControlAnchor-[a-f0-9]{16}-(?:" +
            "|".join(ROLES) + ")", name)):
        raise WindowsSecurityError("WINDOWS_SECURITY_OWNED_SERVICE_NAME_REQUIRED")
    _guard(deadline, clock)
    api = _load_api() if api is None else api
    size, domain_size, kind = DWORD(), DWORD(), c.c_int32()
    account = "NT SERVICE\\" + name
    ok = api.LookupAccountNameW(None, account, None, c.byref(size), None,
                                c.byref(domain_size), c.byref(kind))
    error = api.get_last_error()
    _guard(deadline, clock)
    if ok or error != 122 or not 12 <= size.value <= 68 or not 1 <= domain_size.value <= 256:
        raise WindowsSecurityError("WINDOWS_SECURITY_SERVICE_SID_SIZE", winerror=error)
    sid, domain = c.create_string_buffer(size.value), c.create_unicode_buffer(domain_size.value)
    if not api.LookupAccountNameW(None, account, sid, c.byref(size), domain,
                                  c.byref(domain_size), c.byref(kind)):
        raise _failure(api, "WINDOWS_SECURITY_SERVICE_SID_LOOKUP_FAILED")
    _guard(deadline, clock)
    if not 12 <= size.value <= len(sid) or not 0 < domain_size.value < len(domain):
        raise WindowsSecurityError("WINDOWS_SECURITY_SERVICE_SID_RETURN_BOUND")
    value = sid_from_bytes(bytes(sid)[:size.value])
    if not value.startswith("S-1-5-80-") or domain.value.upper() != "NT SERVICE":
        raise WindowsSecurityError("WINDOWS_SECURITY_VIRTUAL_SERVICE_SID_REQUIRED")
    return value


def read_handle_dacl(handle, *, deadline, api=None, clock=time.monotonic, object_type=1,
                     directory=False):
    """Read exact explicit allow ACEs from OS-allocated self-relative descriptor."""
    _handle(handle)
    if object_type not in (1, 2, 6) or type(directory) is not bool or directory and object_type != 1:
        raise WindowsSecurityError("WINDOWS_SECURITY_FILE_OR_SERVICE_OBJECT_REQUIRED")
    _guard(deadline, clock)
    api = _load_api() if api is None else api
    owner, dacl, sd = HANDLE(), HANDLE(), HANDLE()
    code = api.GetSecurityInfo(handle, object_type, 5, c.byref(owner), None, c.byref(dacl), None, c.byref(sd))
    if code:
        raise WindowsSecurityError("WINDOWS_SECURITY_GET_DACL_FAILED", winerror=code)
    pointer = _handle(sd.value)
    original = None
    try:
        _guard(deadline, clock)
        size = api.GetSecurityDescriptorLength(pointer)
        if not 20 <= size <= MAX_SECURITY_BYTES:
            raise WindowsSecurityError("WINDOWS_SECURITY_READ_DESCRIPTOR_BOUND")
        control, revision = c.c_uint16(), DWORD()
        if not api.GetSecurityDescriptorControl(pointer, c.byref(control), c.byref(revision)):
            raise _failure(api, "WINDOWS_SECURITY_READ_CONTROL_FAILED")
        if revision.value != 1 or control.value & 0x9004 != 0x9004:
            raise WindowsSecurityError("WINDOWS_SECURITY_PROTECTED_RELATIVE_DACL_REQUIRED")
        owner_sid = _bounded_sid(owner.value or 0, pointer, size)
        acl = dacl.value or 0
        if not pointer + 20 <= acl <= pointer + size - 8:
            raise WindowsSecurityError("WINDOWS_SECURITY_DACL_POINTER_BOUND")
        header = c.string_at(acl, 8)
        acl_size = int.from_bytes(header[2:4], "little")
        count = int.from_bytes(header[4:6], "little")
        if header[0] != 2 or not 8 <= acl_size <= size or acl + acl_size > pointer + size or not 1 <= count <= MAX_ACES:
            raise WindowsSecurityError("WINDOWS_SECURITY_DACL_HEADER_BOUND")
        raw = c.string_at(acl, acl_size)
        rows, offset = [], 8
        for _ in range(count):
            if offset + 8 > len(raw):
                raise WindowsSecurityError("WINDOWS_SECURITY_ACE_HEADER_BOUND")
            length = int.from_bytes(raw[offset + 2:offset + 4], "little")
            expected_flags = 3 if directory else 0
            if raw[offset] != 0 or raw[offset + 1] != expected_flags or not 20 <= length <= 76 or offset + length > len(raw):
                raise WindowsSecurityError("WINDOWS_SECURITY_EXPLICIT_ALLOW_ACE_REQUIRED")
            mask = int.from_bytes(raw[offset + 4:offset + 8], "little")
            rows.append((sid_from_bytes(raw[offset + 8:offset + length]), mask))
            offset += length
        _guard(deadline, clock)
        return {"owner_sid": owner_sid, "grants": _grants(rows), "protected": True,
                "ace_flags": 3 if directory else 0}
    except BaseException as exc:
        original = exc
        raise
    finally:
        try:
            _free(api, pointer)
        except BaseException as cleanup:
            if original is not None:
                original.cleanup_errors = (str(cleanup),)
            else:
                raise


def apply_handle_dacl(handle, grants, *, deadline, api=None, clock=time.monotonic, object_type=1,
                       owner_sid=None):
    """Set/read back DACL on one exact owned file/pipe handle; no owner/SACL."""
    _handle(handle)
    if object_type not in (1, 2, 6):
        raise WindowsSecurityError("WINDOWS_SECURITY_FILE_OR_SERVICE_OBJECT_REQUIRED")
    expected = _grants(grants)
    if owner_sid is not None:
        if object_type not in (1, 2):
            raise WindowsSecurityError("WINDOWS_SECURITY_FILE_OR_SERVICE_OWNER_REQUIRED")
        return apply_owned_handle_security(handle, expected, deadline=deadline, owner_sid=owner_sid,
            object_type=object_type, api=api, clock=clock)
    _guard(deadline, clock)
    api = _load_api() if api is None else api
    descriptor = SecurityDescriptor.from_grants(expected, deadline=deadline, api=api, clock=clock)
    original = None
    try:
        present, dacl, defaulted = BOOL(), HANDLE(), BOOL()
        if not api.GetSecurityDescriptorDacl(descriptor.pointer, c.byref(present), c.byref(dacl), c.byref(defaulted)):
            raise _failure(api, "WINDOWS_SECURITY_DESCRIPTOR_DACL_FAILED")
        if not present.value or not dacl.value or defaulted.value:
            raise WindowsSecurityError("WINDOWS_SECURITY_NONNULL_EXPLICIT_DACL_REQUIRED")
        _guard(deadline, clock)
        code = api.SetSecurityInfo(handle, object_type, 0x80000004, None, None, dacl, None)
        if code:
            raise WindowsSecurityError("WINDOWS_SECURITY_SET_DACL_FAILED", winerror=code)
        _guard(deadline, clock)
        observed = read_handle_dacl(handle, deadline=deadline, api=api, clock=clock, object_type=object_type)
        if observed["grants"] != expected:
            raise WindowsSecurityError("WINDOWS_SECURITY_DACL_READBACK_MISMATCH")
        return observed
    except BaseException as exc:
        original = exc
        raise
    finally:
        try:
            descriptor.close(deadline=deadline)
        except BaseException as cleanup:
            if original is not None:
                original.cleanup_errors = tuple(getattr(original, "cleanup_errors", ())) + (str(cleanup),)
            else:
                raise


def grant_guard_on_current_process(guard_sid, *, deadline, api=None, clock=time.monotonic):
    """Let one protected guard query/duplicate from this virtual role host.

    The caller supplies its installation's authenticated guard SID. The opened
    object is the current live process, never a foreign PID. This grants no token
    rights, privilege, termination, VM access, or process creation authority.
    """
    validate_sid(guard_sid)
    if not guard_sid.startswith("S-1-5-80-"):
        raise WindowsSecurityError("WINDOWS_SECURITY_VIRTUAL_GUARD_SID_REQUIRED")
    _guard(deadline, clock)
    api = _load_api() if api is None else api
    token = query_current_token(deadline=deadline, api=api, clock=clock)
    if not token.sid.startswith("S-1-5-80-") or token.sid == guard_sid or token.elevated:
        raise WindowsSecurityError("WINDOWS_SECURITY_DISTINCT_VIRTUAL_ROLE_REQUIRED")
    process = _handle(api.OpenProcess(0x00061000, False, api.GetCurrentProcessId()))
    original = None
    try:
        grants = (("S-1-5-18", 0x001FFFFF), ("S-1-5-32-544", 0x001FFFFF),
                  (token.sid, 0x001FFFFF), (guard_sid, 0x00101040))
        observed = apply_handle_dacl(process, grants, object_type=6, deadline=deadline,
                                     api=api, clock=clock)
        return {"guard_sid": guard_sid, "guard_process_rights": 0x00101040,
                "actual_self_process": True, "protected_dacl": observed["protected"]}
    except BaseException as exc:
        original = exc
        raise
    finally:
        if not api.CloseHandle(process):
            failure = _failure(api, "WINDOWS_SECURITY_SELF_PROCESS_CLOSE_UNKNOWN")
            if original is None:
                raise failure
            original.cleanup_errors = tuple(getattr(original, "cleanup_errors", ())) + (str(failure),)


def _token_sid(handle, *, deadline, api, clock):
    required = DWORD()
    _guard(deadline, clock)
    ok = api.GetTokenInformation(handle, 1, None, 0, c.byref(required))
    error = api.get_last_error()
    if ok or error != 122 or not 24 <= required.value <= 4096:
        raise WindowsSecurityError("WINDOWS_SECURITY_PEER_TOKEN_USER_SIZE", winerror=error)
    buffer, received = c.create_string_buffer(required.value), DWORD()
    _guard(deadline, clock)
    if not api.GetTokenInformation(handle, 1, buffer, len(buffer), c.byref(received)):
        raise _failure(api, "WINDOWS_SECURITY_PEER_TOKEN_USER_QUERY_FAILED")
    _guard(deadline, clock)
    base = c.addressof(buffer)
    pointer = HANDLE.from_buffer(buffer).value or 0
    if not 24 <= received.value <= len(buffer) or pointer < base + 16:
        raise WindowsSecurityError("WINDOWS_SECURITY_PEER_TOKEN_USER_BOUND")
    return _bounded_sid(pointer, base, received.value)


def _grant_peer_handles(process, own_sid, peer_sids, guard_sid, *, deadline, api, clock):
    if type(peer_sids) is not tuple or not 1 <= len(peer_sids) <= 16 or len(set(peer_sids)) != len(peer_sids):
        raise WindowsSecurityError("WINDOWS_SECURITY_FINITE_AUTHENTICATED_PEERS_REQUIRED")
    for sid in peer_sids:
        validate_sid(sid)
        if sid in _BROAD or sid in ("S-1-5-18", "S-1-5-32-544", own_sid):
            raise WindowsSecurityError("WINDOWS_SECURITY_DISTINCT_EXACT_PEER_REQUIRED")
    if guard_sid is not None:
        validate_sid(guard_sid)
        if not guard_sid.startswith("S-1-5-80-") or guard_sid not in peer_sids:
            raise WindowsSecurityError("WINDOWS_SECURITY_BOUND_GUARD_PEER_REQUIRED")
    token = HANDLE()
    _guard(deadline, clock)
    if not api.OpenProcessToken(process, 0x60008, c.byref(token)):
        raise _failure(api, "WINDOWS_SECURITY_OWNED_TOKEN_DACL_ACCESS_NOT_QUALIFIED")
    handle, original = _handle(token.value), None
    try:
        if _token_sid(handle, deadline=deadline, api=api, clock=clock) != own_sid:
            raise WindowsSecurityError("WINDOWS_SECURITY_OWNED_PRIMARY_TOKEN_MISMATCH")
        trusted = (("S-1-5-18", 0x1FFFFF), ("S-1-5-32-544", 0x1FFFFF), (own_sid, 0x1FFFFF))
        process_grants = trusted + tuple((sid, 0x101040 if sid == guard_sid else 0x101000) for sid in peer_sids)
        token_grants = (("S-1-5-18", 0xF01FF), ("S-1-5-32-544", 0xF01FF),
                        (own_sid, 0xF01FF)) + tuple((sid, 8) for sid in peer_sids)
        token_receipt = apply_handle_dacl(handle, token_grants, object_type=6,
            deadline=deadline, api=api, clock=clock)
        process_receipt = apply_handle_dacl(process, process_grants, object_type=6,
            deadline=deadline, api=api, clock=clock)
        return {"process_grants": process_receipt["grants"], "token_grants": token_receipt["grants"],
                "guard_duplicate_only": guard_sid, "query_only_other_peers": True}
    except BaseException as exc:
        original = exc
        raise
    finally:
        if not api.CloseHandle(handle):
            failure = _failure(api, "WINDOWS_SECURITY_OWNED_TOKEN_CLOSE_UNKNOWN")
            if original is None:
                raise failure
            original.cleanup_errors = tuple(getattr(original, "cleanup_errors", ())) + (str(failure),)


def grant_current_process_peer_access(peer_sids, *, deadline, guard_sid=None, api=None,
                                      clock=time.monotonic):
    _guard(deadline, clock)
    api = _load_api() if api is None else api
    observation = query_current_token(deadline=deadline, api=api, clock=clock)
    if observation.elevated or not observation.sid.startswith("S-1-5-80-"):
        raise WindowsSecurityError("WINDOWS_SECURITY_VIRTUAL_PEER_HOST_REQUIRED")
    return _grant_current_process_peer_handles(observation.sid, peer_sids, guard_sid,
        deadline=deadline, api=api, clock=clock)


def grant_current_operator_guard_query_access(operator_sid: str, guard_sid: str, *,
        deadline, expected_elevation: bool = True, query_peer_sids: tuple[str, ...] = (),
        api=None, clock=time.monotonic):
    """Let the authenticated guard and selected service peers query this operator.

    The caller supplies identities from its freshly authenticated installation.
    Elevated installation keeps the default; ordinary session commands explicitly
    bind their previously observed elevation and recheck it before any DACL write.
    Selected desktop peers are supplied by the authenticated local caller.
    Only query/synchronize and TOKEN_QUERY are granted; never DUP_HANDLE.
    """
    _guard(deadline, clock)
    if type(expected_elevation) is not bool:
        raise WindowsSecurityError("WINDOWS_SECURITY_EXPLICIT_OPERATOR_ELEVATION_REQUIRED")
    validate_sid(operator_sid)
    validate_sid(guard_sid)
    if (operator_sid in _BROAD or operator_sid in ("S-1-5-18", "S-1-5-32-544")
            or operator_sid.startswith("S-1-5-80-")):
        raise WindowsSecurityError("WINDOWS_SECURITY_EXACT_OPERATOR_REQUIRED")
    if not guard_sid.startswith("S-1-5-80-"):
        raise WindowsSecurityError("WINDOWS_SECURITY_VIRTUAL_GUARD_SID_REQUIRED")
    if type(query_peer_sids) is not tuple:
        raise WindowsSecurityError("WINDOWS_SECURITY_FINITE_AUTHENTICATED_PEERS_REQUIRED")
    for sid in query_peer_sids:
        validate_sid(sid)
        if not sid.startswith("S-1-5-80-") or sid == guard_sid:
            raise WindowsSecurityError("WINDOWS_SECURITY_DISTINCT_VIRTUAL_QUERY_PEER_REQUIRED")
    api = _load_api() if api is None else api
    observation = query_current_token(deadline=deadline, api=api, clock=clock)
    if observation.elevated is not expected_elevation or observation.sid != operator_sid:
        raise WindowsSecurityError("WINDOWS_SECURITY_ELEVATED_BOUND_OPERATOR_REQUIRED"
            if expected_elevation else "WINDOWS_SECURITY_UNELEVATED_BOUND_OPERATOR_REQUIRED")
    return _grant_current_process_peer_handles(operator_sid, (guard_sid, *query_peer_sids), None,
        deadline=deadline, api=api, clock=clock)


def _grant_current_process_peer_handles(own_sid, peer_sids, guard_sid, *, deadline, api, clock):
    _guard(deadline, clock)
    process = _handle(api.OpenProcess(0x61000, False, api.GetCurrentProcessId()))
    original = None
    try:
        return _grant_peer_handles(process, own_sid, peer_sids, guard_sid,
            deadline=deadline, api=api, clock=clock)
    except BaseException as exc:
        original = exc
        raise
    finally:
        if not api.CloseHandle(process):
            failure = _failure(api, "WINDOWS_SECURITY_PEER_SELF_PROCESS_CLOSE_UNKNOWN")
            if original is None:
                raise failure
            original.cleanup_errors = tuple(getattr(original, "cleanup_errors", ())) + (str(failure),)


def grant_owned_child_peer_access(child, peer_sids, *, deadline, guard_sid=None, api=None,
                                  clock=time.monotonic):
    from .windows_owned_process import NativeOwnedProcess
    if type(child) is not NativeOwnedProcess or child.closed or child.resumed or child.resume_attempted:
        raise WindowsSecurityError("WINDOWS_SECURITY_UNRESUMED_OWNED_CREATION_HANDLE_REQUIRED")
    _guard(deadline, clock)
    api = _load_api() if api is None else api
    observation = query_current_token(deadline=deadline, api=api, clock=clock)
    child.observe(deadline)
    if observation.elevated or not observation.sid.startswith("S-1-5-80-") or child.expected.sid != observation.sid:
        raise WindowsSecurityError("WINDOWS_SECURITY_OWN_TOKEN_CHILD_REQUIRED")
    result = _grant_peer_handles(_handle(child.process), observation.sid, peer_sids, guard_sid,
        deadline=deadline, api=api, clock=clock)
    child.observe(deadline)
    return result


class _FILETIME(c.Structure):
    _fields_ = [("low", DWORD), ("high", DWORD)]


class _FILE_INFORMATION(c.Structure):
    _fields_ = [("attributes", DWORD), ("creation", _FILETIME), ("access", _FILETIME),
        ("write", _FILETIME), ("volume", DWORD), ("size_high", DWORD),
        ("size_low", DWORD), ("links", DWORD), ("index_high", DWORD), ("index_low", DWORD)]


def _local_path(path):
    if (type(path) is not str or not 3 <= len(path) <= 32000 or
            not re.match(r"^[A-Za-z]:\\", path) or ntpath.normpath(path) != path or
            any(char in path for char in '\x00*?"<>|') or ":" in path[2:] or
            any(part.endswith((".", " ")) for part in path.split("\\"))):
        raise WindowsSecurityError("WINDOWS_SECURITY_EXACT_LOCAL_PATH_REQUIRED")
    return path


def require_fixed_drive(root, *, deadline, api=None, clock=time.monotonic):
    """Classify a drive root before filesystem traversal; never mount/map it."""
    if type(root) is not str or re.fullmatch(r"[A-Za-z]:\\", root) is None:
        raise WindowsSecurityError("WINDOWS_SECURITY_EXACT_DRIVE_ROOT_REQUIRED")
    _guard(deadline, clock)
    api = _load_api() if api is None else api
    kind = api.GetDriveTypeW(root)
    _guard(deadline, clock)
    if kind != 3:  # DRIVE_FIXED only; remote/removable/unknown are not admitted.
        raise WindowsSecurityError("WINDOWS_SECURITY_FIXED_LOCAL_DRIVE_REQUIRED")
    return root


class OwnedFileHandle:
    """Retained exact identity with no delete sharing; file writes also excluded.

    A fresh installer-owned path is a caller prerequisite. This class does not
    create, adopt, delete, recursively enumerate, or alter an ancestor.
    """
    def __init__(self, api, pointer, path, identity, directory, clock, share_child_writes=False):
        self._api, self._pointer, self.path = api, pointer, path
        self.identity, self.directory, self._clock = identity, directory, clock
        self.share_child_writes = share_child_writes
        self._closed = self._unknown = False

    @property
    def pointer(self):
        if self._closed or self._unknown:
            raise WindowsSecurityError("WINDOWS_SECURITY_FILE_HANDLE_UNAVAILABLE")
        return self._pointer

    def close(self, *, deadline):
        if self._closed:
            return
        if self._unknown:
            raise WindowsSecurityError("WINDOWS_SECURITY_FILE_CLOSE_UNKNOWN")
        _guard(deadline, self._clock)
        if not self._api.CloseHandle(self._pointer):
            self._unknown = True
            raise _failure(self._api, "WINDOWS_SECURITY_FILE_CLOSE_UNKNOWN")
        self._closed = True
        _guard(deadline, self._clock)


def _open_owned(path, directory, write_security, write_owner, *, deadline, api, clock, share_child_writes=False):
    _local_path(path)
    if (type(write_security) is not bool or type(write_owner) is not bool or
            write_owner and not write_security or type(share_child_writes) is not bool or
            share_child_writes and not directory):
        raise WindowsSecurityError("WINDOWS_SECURITY_EXACT_ACCESS_REQUIRED")
    _guard(deadline, clock)
    api = _load_api() if api is None else api
    access = 0x20080 | (0x40000 if write_security else 0) | (0x80000 if write_owner else 0)
    if directory:
        # FILE_TRAVERSE is FILE_EXECUTE for share/delete accounting; descriptor
        # and attribute access alone do not activate deny-delete sharing.
        access |= 0x20
    else:
        access |= 0x80000000
    # Mutable delivery directories must permit FILE_ADD_FILE for child rename.
    # Never share DELETE: the retained directory itself cannot be replaced.
    sharing = 1 | (2 if share_child_writes else 0)
    pointer = api.CreateFileW(path, access, sharing, None, 3,
        0x00200000 | (0x02000000 if directory else 0), None)
    if type(pointer) is not int or not 0 < pointer < (1 << (8 * c.sizeof(HANDLE))) - 16:
        # Preserve the immediate native error; the invalid handle is never
        # closed, adopted, or mistaken for an ownership observation.
        raise _failure(api, "WINDOWS_SECURITY_OWNED_FILE_OPEN_FAILED")
    pointer = _handle(pointer)
    try:
        _guard(deadline, clock)
        info = _FILE_INFORMATION()
        if not api.GetFileInformationByHandle(pointer, c.byref(info)):
            raise _failure(api, "WINDOWS_SECURITY_FILE_IDENTITY_FAILED")
        if info.attributes & 0x400 or bool(info.attributes & 0x10) != directory or info.links != 1:
            raise WindowsSecurityError("WINDOWS_SECURITY_FILE_REPARSE_LINK_OR_TYPE")
        path_buffer = c.create_unicode_buffer(32768)
        length = api.GetFinalPathNameByHandleW(pointer, path_buffer, len(path_buffer), 0)
        _guard(deadline, clock)
        if not 0 < length < len(path_buffer) or path_buffer.value.removeprefix("\\\\?\\").casefold() != path.casefold():
            raise WindowsSecurityError("WINDOWS_SECURITY_FILE_FINAL_PATH_MISMATCH")
        identity = {"volume_serial": info.volume, "file_index": (info.index_high << 32) | info.index_low,
                    "bytes": (info.size_high << 32) | info.size_low, "no_reparse": True,
                    "links": info.links, "held_without_write_delete_sharing": True}
        if share_child_writes:
            identity.update(held_without_write_delete_sharing=False, held_without_delete_sharing=True)
        return OwnedFileHandle(api, pointer, path, identity, directory, clock, share_child_writes)
    except BaseException as exc:
        if not api.CloseHandle(pointer):
            exc.cleanup_errors = ("WINDOWS_SECURITY_FILE_CLOSE_UNKNOWN",)
        raise


def open_owned_file(path, *, deadline, write_security=False, write_owner=False, api=None, clock=time.monotonic):
    return _open_owned(path, False, write_security, write_owner, deadline=deadline, api=api, clock=clock)


def open_owned_directory(path, *, deadline, write_security=False, write_owner=False, api=None, clock=time.monotonic,
                         share_child_writes=False):
    return _open_owned(path, True, write_security, write_owner, deadline=deadline, api=api, clock=clock,
        share_child_writes=share_child_writes)


def apply_owned_handle_security(handle, grants, *, deadline, owner_sid="S-1-5-32-544",
                                 directory=False, api=None, clock=time.monotonic, object_type=1):
    """Set BA/SYSTEM owner plus protected DACL on one fresh owned copy.

    No privilege is enabled. Setting an owner unavailable to the current token
    fails. Only the approved caller establishes the new-copy path boundary.
    """
    _handle(handle)
    if object_type not in (1, 2) or directory and object_type != 1:
        raise WindowsSecurityError("WINDOWS_SECURITY_FILE_OR_SERVICE_OBJECT_REQUIRED")
    expected = _grants(grants)
    _guard(deadline, clock)
    api = _load_api() if api is None else api
    descriptor = SecurityDescriptor.from_grants(expected, deadline=deadline, api=api,
        clock=clock, directory=directory, owner_sid=owner_sid)
    original = None
    try:
        owner, dacl, defaulted, present = HANDLE(), HANDLE(), BOOL(), BOOL()
        if not api.GetSecurityDescriptorOwner(descriptor.pointer, c.byref(owner), c.byref(defaulted)) or not owner.value or defaulted.value:
            raise WindowsSecurityError("WINDOWS_SECURITY_OWNER_DESCRIPTOR_REQUIRED")
        if not api.GetSecurityDescriptorDacl(descriptor.pointer, c.byref(present), c.byref(dacl), c.byref(defaulted)) or not present.value or not dacl.value or defaulted.value:
            raise WindowsSecurityError("WINDOWS_SECURITY_DACL_DESCRIPTOR_REQUIRED")
        _guard(deadline, clock)
        code = api.SetSecurityInfo(handle, object_type, 0x80000005, owner, None, dacl, None)
        if code:
            raise WindowsSecurityError("WINDOWS_SECURITY_OWNER_AND_DACL_SET_FAILED", winerror=code)
        observed = read_handle_dacl(handle, deadline=deadline, api=api, clock=clock,
            directory=directory, object_type=object_type)
        if observed["owner_sid"] != owner_sid or observed["grants"] != expected:
            raise WindowsSecurityError("WINDOWS_SECURITY_OWNER_AND_DACL_READBACK_MISMATCH")
        return observed
    except BaseException as exc:
        original = exc
        raise
    finally:
        try:
            descriptor.close(deadline=deadline)
        except BaseException as cleanup:
            if original is not None:
                original.cleanup_errors = tuple(getattr(original, "cleanup_errors", ())) + (str(cleanup),)
            else:
                raise



def parse_namespace_directory_descriptor(raw, *, include_inherit_only=False):
    """Read effective allow ACEs of existing namespace; never grant/adopt it.

    Inherited and inherit-only allow ACEs are observed without applying the
    strict new-owned-directory format. Unsupported deny/object/audit ACEs fail
    closed. Broad read/create-child entries are facts, not qualified permission.
    """
    if type(include_inherit_only) is not bool:
        raise WindowsSecurityError("WINDOWS_NAMESPACE_EXACT_INHERITANCE_OPTION_REQUIRED")
    if (type(raw) is not bytes or not 20 <= len(raw) <= MAX_SECURITY_BYTES or raw[0] != 1 or
            int.from_bytes(raw[2:4], 'little') & 0x8004 != 0x8004):
        raise WindowsSecurityError('WINDOWS_NAMESPACE_DESCRIPTOR_BOUND')
    owner, acl = (int.from_bytes(raw[start:start + 4], 'little') for start in (4, 16))
    if not 20 <= owner <= len(raw) - 8 or not 20 <= acl <= len(raw) - 8:
        raise WindowsSecurityError('WINDOWS_NAMESPACE_DESCRIPTOR_OFFSETS')
    owner_size = 8 + raw[owner + 1] * 4
    if owner + owner_size > len(raw):
        raise WindowsSecurityError('WINDOWS_NAMESPACE_OWNER_SID_BOUND')
    owner_sid = sid_from_bytes(raw[owner:owner + owner_size])
    size, count = int.from_bytes(raw[acl + 2:acl + 4], 'little'), int.from_bytes(raw[acl + 4:acl + 6], 'little')
    if raw[acl] != 2 or not 8 <= size <= len(raw) - acl or not 1 <= count <= MAX_ACES:
        raise WindowsSecurityError('WINDOWS_NAMESPACE_DACL_BOUND')
    offset, rows, inheritance = acl + 8, [], []
    for _ in range(count):
        if offset + 8 > acl + size:
            raise WindowsSecurityError('WINDOWS_NAMESPACE_ACE_BOUND')
        kind, flags = raw[offset], raw[offset + 1]
        length = int.from_bytes(raw[offset + 2:offset + 4], 'little')
        if kind != 0 or flags & ~0x1F or not 20 <= length <= 76 or offset + length > acl + size:
            raise WindowsSecurityError('WINDOWS_NAMESPACE_ALLOW_ACE_REQUIRED')
        sid, mask = sid_from_bytes(raw[offset + 8:offset + length]), int.from_bytes(raw[offset + 4:offset + 8], 'little')
        inheritance.append((sid, mask, flags))
        if include_inherit_only or not flags & 8:  # IO can still govern future children.
            rows.append((sid, mask))
        offset += length
    if offset != acl + size:
        raise WindowsSecurityError('WINDOWS_NAMESPACE_DACL_TRAILING_BYTES')
    result = {'owner_sid': owner_sid, 'grants': tuple(rows),
        'protected': bool(int.from_bytes(raw[2:4], 'little') & 0x1000)}
    if include_inherit_only:
        result['inheritance'] = tuple(inheritance)
    return result


def read_namespace_directory_dacl(handle, *, deadline, api=None, clock=time.monotonic,
                                  include_inherit_only=False):
    """Bounded read-only namespace observation, not an owned-object receipt."""
    _handle(handle); _guard(deadline, clock)
    api = _load_api() if api is None else api
    owner, dacl, descriptor = HANDLE(), HANDLE(), HANDLE()
    code = api.GetSecurityInfo(handle, 1, 5, c.byref(owner), None, c.byref(dacl), None, c.byref(descriptor))
    if code:
        raise WindowsSecurityError('WINDOWS_NAMESPACE_GET_SECURITY_FAILED', winerror=code)
    pointer, initiating = _handle(descriptor.value), None
    try:
        _guard(deadline, clock)
        size = api.GetSecurityDescriptorLength(pointer)
        if not 20 <= size <= MAX_SECURITY_BYTES:
            raise WindowsSecurityError('WINDOWS_NAMESPACE_DESCRIPTOR_BOUND')
        raw = c.string_at(pointer, size)
        if (owner.value != pointer + int.from_bytes(raw[4:8], 'little') or
                dacl.value != pointer + int.from_bytes(raw[16:20], 'little')):
            raise WindowsSecurityError('WINDOWS_NAMESPACE_DESCRIPTOR_POINTER_MISMATCH')
        result = parse_namespace_directory_descriptor(raw, include_inherit_only=include_inherit_only)
        _guard(deadline, clock)
        return result
    except BaseException as error:
        initiating = error
        raise
    finally:
        try:
            _free(api, pointer)
        except BaseException:
            if initiating is None:
                raise WindowsSecurityError('WINDOWS_NAMESPACE_DESCRIPTOR_FREE_UNKNOWN')
            initiating.cleanup_errors = tuple(getattr(initiating, 'cleanup_errors', ())) + (
                'WINDOWS_NAMESPACE_DESCRIPTOR_FREE_UNKNOWN',)


FILE_INPUT_MUTATION_ACCESS = 0x500D0116
DIRECTORY_INPUT_MUTATION_ACCESS = FILE_INPUT_MUTATION_ACCESS | 0x40  # FILE_DELETE_CHILD


def read_operator_input_dacl(held, operator_sid, *, deadline, api=None, clock=time.monotonic):
    """Observe an existing operator input, without applying installed ACL format.

    Inheritance is not authority: the actual owner and every effective mutating
    grant must still belong to SYSTEM, Administrators or the bound operator.
    The caller retains the no-reparse handle and owns its eventual cleanup.
    """
    validate_sid(operator_sid)
    if (operator_sid in _BROAD or operator_sid in ('S-1-5-18', 'S-1-5-32-544') or
            operator_sid.startswith('S-1-5-80-')):
        raise WindowsSecurityError('WINDOWS_SECURITY_EXACT_OPERATOR_REQUIRED')
    observed = read_namespace_directory_dacl(held.pointer, deadline=deadline, api=api, clock=clock)
    permitted = {'S-1-5-18', 'S-1-5-32-544', operator_sid}
    mutation = DIRECTORY_INPUT_MUTATION_ACCESS if held.directory else FILE_INPUT_MUTATION_ACCESS
    if (observed['owner_sid'] not in permitted or
            any(sid not in permitted and mask & mutation for sid, mask in observed['grants'])):
        raise WindowsSecurityError('WINDOWS_OPERATOR_INPUT_ACL_REQUIRED')
    return observed


def retain_operator_input_ancestry(held, operator_sid, retained, *, deadline,
                                   api=None, clock=time.monotonic, share_child_writes=False):
    """Hold the finite inheritance chain through a trusted protected boundary.

    A held file does not prove its DACL cannot inherit a later ancestor change.
    Inspect existing parents, never enumerate children or change permissions.
    Append each acquired handle before its first fallible check so the original
    caller owns cleanup even when admission fails partway through the chain.
    """
    if held not in retained:
        raise WindowsSecurityError('WINDOWS_OPERATOR_INPUT_RETAINED_OWNER_REQUIRED')
    current, first = held, None
    while True:
        observed = read_operator_input_dacl(current, operator_sid, deadline=deadline, api=api, clock=clock)
        if first is None:
            first = observed
        if observed['protected']:
            return first
        path = _local_path(current.path)
        parent = ntpath.dirname(path)
        if parent == path:
            raise WindowsSecurityError('WINDOWS_OPERATOR_INPUT_PROTECTED_ANCESTRY_REQUIRED')
        existing = next((owner for owner in retained if owner.path.casefold() == parent.casefold()), None)
        if existing is None:
            existing = open_owned_directory(parent, deadline=deadline, api=api, clock=clock,
                share_child_writes=share_child_writes)
            retained.append(existing)
        current = existing


def create_owned_directory(path, grants, *, deadline, cleanup_deadline, api=None, clock=time.monotonic,
                           share_child_writes=False):
    """Create one unused directory with owner/protection atomic in Win32.

    Caller retains the returned exact query handle and closes it within the
    original cleanup deadline. Existing paths are never adopted/mutated/deleted.
    No token privilege is enabled; native qualification remains separate.
    """
    _local_path(path); _guard(deadline, clock); _guard(cleanup_deadline, clock)
    expected = _grants(grants)
    privileged = {'S-1-5-18', 'S-1-5-32-544'}
    if (type(share_child_writes) is not bool or cleanup_deadline < deadline or
            dict(expected).get('S-1-5-18') != 0x1F01FF or
            dict(expected).get('S-1-5-32-544') != 0x1F01FF or
            any(sid not in privileged and mask != 0x1200A0 for sid, mask in expected)):
        raise WindowsSecurityError('WINDOWS_ATOMIC_DIRECTORY_FIXED_SECURITY_REQUIRED')
    api = _load_api() if api is None else api
    if not query_current_token(deadline=deadline, api=api, clock=clock).elevated:
        raise WindowsSecurityError('WINDOWS_ATOMIC_DIRECTORY_ELEVATED_CALLER_REQUIRED')
    descriptor = SecurityDescriptor.from_grants(expected, owner_sid='S-1-5-32-544', directory=True,
        deadline=deadline, api=api, clock=clock)
    owner = None
    observation = {'path': path, 'creation': 'NOT_OBSERVED', 'native_qualification': 'NOT_QUALIFIED'}
    try:
        attributes = SECURITY_ATTRIBUTES(c.sizeof(SECURITY_ATTRIBUTES), descriptor.pointer, False)
        _guard(deadline, clock)
        created = api.CreateDirectoryW(path, c.byref(attributes))
        error = api.get_last_error() if not created else None
        if not created:
            raise WindowsSecurityError('WINDOWS_ATOMIC_DIRECTORY_FRESH_CREATE_FAILED', winerror=error)
        # Retain actual success before a post-call timeout or handle failure.
        observation['creation'] = 'CREATED_BY_THIS_CALL_IDENTITY_UNKNOWN'
        _guard(deadline, clock)
        owner = open_owned_directory(path, deadline=deadline, api=api, clock=clock,
            share_child_writes=share_child_writes)
        acl = read_handle_dacl(owner.pointer, deadline=deadline, directory=True, api=api, clock=clock)
        if (acl['owner_sid'] != 'S-1-5-32-544' or not acl['protected'] or
                acl['grants'] != expected or acl['ace_flags'] != 3):
            raise WindowsSecurityError('WINDOWS_ATOMIC_DIRECTORY_READBACK_MISMATCH')
        observation.update(creation='CREATED_RETAINED_EXACT_IDENTITY', identity=dict(owner.identity), security=acl)
        descriptor.close(deadline=cleanup_deadline)
        owner.creation_observation = dict(observation)
        return owner
    except BaseException as initiating:
        errors = []
        if owner is not None:
            try:
                owner.close(deadline=cleanup_deadline)
            except BaseException:
                errors.append('WINDOWS_ATOMIC_DIRECTORY_HANDLE_CLOSE_UNKNOWN')
        try:
            descriptor.close(deadline=cleanup_deadline)
        except BaseException:
            errors.append('WINDOWS_ATOMIC_DIRECTORY_DESCRIPTOR_CLOSE_UNKNOWN')
        initiating.created_directory_observation = dict(observation)
        if errors:
            initiating.cleanup_errors = tuple(getattr(initiating, 'cleanup_errors', ())) + tuple(errors)
        raise


def trusted_namespace_sids():
    """Fixed OS namespace owners, never new-owned installation record owners.

    MS-LSAT service-name SID derivation binds only the Windows Modules Installer
    TrustedInstaller identity; this grants no access and observes no token.
    """
    return frozenset(('S-1-5-18', 'S-1-5-32-544', _service_sid_from_name('TrustedInstaller')))


def query_current_token_owner(*, deadline, api=None, clock=time.monotonic):
    """Read primary TokenOwner class4; unknown/thread impersonation fails closed.

    TokenUser is not the default object owner. Only TOKEN_QUERY is requested;
    no token privilege, owner or impersonation state is changed.
    """
    _guard(deadline, clock)
    api = _load_api() if api is None else api
    token = HANDLE()
    thread_open = api.OpenThreadToken(api.GetCurrentThread(), 8, True, c.byref(token))
    error = api.get_last_error() if not thread_open else None
    if not thread_open and error != 1008:  # ERROR_NO_TOKEN only permits primary fallback.
        raise WindowsSecurityError('WINDOWS_SECURITY_THREAD_TOKEN_STATE_UNKNOWN', winerror=error)
    if not thread_open:
        _guard(deadline, clock)
        if not api.OpenProcessToken(api.GetCurrentProcess(), 8, c.byref(token)):
            raise _failure(api, 'WINDOWS_SECURITY_OWNER_TOKEN_OPEN_FAILED')
    handle, initiating = _handle(token.value), None
    try:
        _guard(deadline, clock)
        if thread_open:
            raise WindowsSecurityError('WINDOWS_SECURITY_INSTALLER_THREAD_TOKEN_NOT_ADMITTED')
        required = DWORD()
        ok = api.GetTokenInformation(handle, 4, None, 0, c.byref(required))
        error = api.get_last_error()
        _guard(deadline, clock)
        minimum = c.sizeof(HANDLE) + 12
        if ok or error != 122 or not minimum <= required.value <= 4096:
            raise WindowsSecurityError('WINDOWS_SECURITY_TOKEN_OWNER_SIZE', winerror=error)
        buffer, received = c.create_string_buffer(required.value), DWORD()
        if not api.GetTokenInformation(handle, 4, buffer, len(buffer), c.byref(received)):
            raise _failure(api, 'WINDOWS_SECURITY_TOKEN_OWNER_QUERY_FAILED')
        _guard(deadline, clock)
        if not minimum <= received.value <= len(buffer):
            raise WindowsSecurityError('WINDOWS_SECURITY_TOKEN_OWNER_BOUND')
        base, pointer = c.addressof(buffer), HANDLE.from_buffer(buffer).value or 0
        if pointer < base + c.sizeof(HANDLE):
            raise WindowsSecurityError('WINDOWS_SECURITY_TOKEN_OWNER_POINTER')
        sid = _bounded_sid(pointer, base, received.value)
        _guard(deadline, clock)
        return sid
    except BaseException as original:
        initiating = original
        raise
    finally:
        if not api.CloseHandle(handle):
            error = api.get_last_error()
            if initiating is None:
                raise WindowsSecurityError('WINDOWS_SECURITY_OWNER_TOKEN_CLOSE_UNKNOWN', winerror=error)
            initiating.cleanup_errors = tuple(getattr(initiating, 'cleanup_errors', ())) + (
                'WINDOWS_SECURITY_OWNER_TOKEN_CLOSE_UNKNOWN',)


class _KNOWN_FOLDER_GUID(c.Structure):
    _fields_ = [('Data1', DWORD), ('Data2', c.c_uint16), ('Data3', c.c_uint16), ('Data4', c.c_uint8 * 8)]


def query_namespace_locations(*, deadline, api=None, clock=time.monotonic):
    """Actual machine Windows/ProgramData locations; never environment defaults.

    Paths are configuration observations, not filesystem/security qualification.
    The shared reader owns the calling thread's COM and returned string lifetime.
    """
    _guard(deadline, clock)
    folder_api = api
    if api is None:
        kernel = load_system_dll('kernel32.dll')
        windows = kernel.GetSystemWindowsDirectoryW
        windows.argtypes, windows.restype = [c.c_wchar_p, DWORD], DWORD
        api = SimpleNamespace(GetSystemWindowsDirectoryW=windows, get_last_error=c.get_last_error)
    windows = c.create_unicode_buffer(32768)
    size = api.GetSystemWindowsDirectoryW(windows, len(windows))
    error = api.get_last_error() if not 0 < size < len(windows) else None
    _guard(deadline, clock)
    if not 0 < size < len(windows):
        raise WindowsSecurityError('WINDOWS_NAMESPACE_SYSTEM_LOCATION_UNKNOWN', winerror=error)
    _local_path(windows.value)
    program_data = _query_known_folder('program_data', deadline=deadline, api=folder_api, clock=clock)
    return {'windows': windows.value, 'program_data': program_data}


# Fixed Windows protocol identities, not configurable paths or authority.
_KNOWN_FOLDERS = {
    'program_data': (0x62AB5D82, 0xFDC1, 0x4DC3, (0xA9,0xDD,0x07,0x0D,0x1D,0x49,0x5D,0x97)),
    'programs': (0xA77F5D77, 0x2E2B, 0x44C3, (0xA6,0xA2,0xAB,0xA6,0x01,0x05,0x4A,0x51)),
}


def query_operator_programs(*, deadline, api=None, clock=time.monotonic):
    """Current operator's existing Programs folder; do not create or redirect it.

    The caller separately authenticates the current token against the admitted
    operator. Elevation does not justify selecting another user's profile.
    """
    return _query_known_folder('programs', deadline=deadline, api=api, clock=clock)


def _query_known_folder(purpose, *, deadline, api=None, clock=time.monotonic):
    _guard(deadline, clock)
    if api is None:
        shell, ole = (load_system_dll(name) for name in ('shell32.dll', 'ole32.dll'))
        folder, free = shell.SHGetKnownFolderPath, ole.CoTaskMemFree
        folder.argtypes, folder.restype = [c.POINTER(_KNOWN_FOLDER_GUID), DWORD, HANDLE, c.POINTER(HANDLE)], c.c_int32
        free.argtypes, free.restype = [HANDLE], None
        initialize, uninitialize = ole.CoInitializeEx, ole.CoUninitialize
        initialize.argtypes, initialize.restype = [HANDLE, DWORD], c.c_int32
        uninitialize.argtypes, uninitialize.restype = [], None
        api = SimpleNamespace(SHGetKnownFolderPath=folder, CoTaskMemFree=free,
            CoInitializeEx=initialize, CoUninitialize=uninitialize)
    first, second, third, rest = _KNOWN_FOLDERS[purpose]
    guid = _KNOWN_FOLDER_GUID(first, second, third, (c.c_uint8 * 8)(*rest))
    pointer = HANDLE()
    initiating, initialized = None, False
    try:
        result = api.CoInitializeEx(None, 2)  # COINIT_APARTMENTTHREADED
        initialized = result in (0, 1)  # S_OK and S_FALSE both acquire a reference.
        # RPC_E_CHANGED_MODE means the caller already owns a different apartment.
        # Use it without changing its mode or releasing its reference.
        if not initialized and result != -2147417850:
            raise WindowsSecurityError('WINDOWS_NAMESPACE_COM_INITIALIZE_UNKNOWN', winerror=result)
        _guard(deadline, clock)
        result = api.SHGetKnownFolderPath(c.byref(guid), 0, None, c.byref(pointer))
        _guard(deadline, clock)
        if result != 0 or not pointer.value:
            code = 'WINDOWS_NAMESPACE_PROGRAM_DATA_UNKNOWN' if purpose == 'program_data' else 'WINDOWS_OPERATOR_PROGRAMS_UNKNOWN'
            raise WindowsSecurityError(code, winerror=result)
        chars = []
        for index in range(32768):
            char = c.wstring_at(pointer.value + index * c.sizeof(c.c_wchar), 1)
            if char == chr(0): break
            chars.append(char)
        else:
            raise WindowsSecurityError('WINDOWS_NAMESPACE_KNOWN_FOLDER_PATH_BOUND')
        path = ''.join(chars)
        _local_path(path)
        _guard(deadline, clock)
        return path
    except BaseException as original:
        initiating = original
        raise
    finally:
        errors = []
        if pointer.value:
            try:
                api.CoTaskMemFree(pointer.value)
            except BaseException:
                errors.append('WINDOWS_NAMESPACE_KNOWN_FOLDER_FREE_UNKNOWN')
        if initialized:
            try:
                api.CoUninitialize()
            except BaseException:
                errors.append('WINDOWS_NAMESPACE_COM_UNINITIALIZE_UNKNOWN')
        if errors:
            if initiating is None:
                initiating = WindowsSecurityError(errors[0])
                initiating.cleanup_errors = tuple(errors)
                raise initiating
            initiating.cleanup_errors = tuple(getattr(initiating, 'cleanup_errors', ())) + tuple(errors)
