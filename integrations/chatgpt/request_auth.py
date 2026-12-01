"""Offline resource-token verification and explicit application/organization grants.

No credential files, discovery URL, JWKS fetch, token issuance or listener. The
operator supplies already authenticated public keys and application grants.
This is an RS256/at+jwt access-token profile, not a general identity provider.
"""
from __future__ import annotations

from dataclasses import dataclass
from contextlib import contextmanager
import math
import hashlib
import json
import re
import threading
import time
from types import MappingProxyType
from urllib.parse import urlsplit

import jwt
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey

READ_SCOPE = "control-anchor:read"
REVIEW_SCOPE = "control-anchor:review"
ADMIN_SCOPE = "control-anchor:controls-admin"
ASSIST_SCOPE = "control-anchor:assistance"
TASK_SCOPE = "control-anchor:tasks"
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:@/-]{0,255}\Z")
_SUBJECT = re.compile(r"[\x21-\x7e]{1,255}\Z")


class AuthenticationDenied(ValueError):
    """Public fixed code; never include claims, token or backend secrets."""


class AuthenticationExpired(AuthenticationDenied):
    """An otherwise eligible verified credential expired; never a grant denial.

    The retained verified request lets the caller apply its operation/connection
    authority before offering relinking. It contains no raw bearer credential.
    """

    def __init__(self, request):
        super().__init__("APPLICATION_ACCESS_DENIED")
        self._verified_request = request


def _text(value):
    if type(value) is not str or not _ID.fullmatch(value):
        raise ValueError("INVALID_CONFIGURED_ID")
    return value


def _subject(value):
    # Opaque, case-sensitive identity within the issuer, not a native ID.
    # This access-token profile admits visible ASCII only, up to the OIDC
    # subject bound; it never strips whitespace or normalizes provider spelling.
    if type(value) is not str or not _SUBJECT.fullmatch(value):
        raise ValueError("INVALID_CONFIGURED_SUBJECT")
    return value


def _https(value):
    if type(value) is not str or len(value) > 2048:
        raise ValueError("EXACT_HTTPS_RESOURCE_REQUIRED")
    parsed = urlsplit(value)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username
            or parsed.password or parsed.query or parsed.fragment
            or any(ord(c) <= 32 or ord(c) > 126 for c in value)):
        raise ValueError("EXACT_HTTPS_RESOURCE_REQUIRED")
    return value  # No issuer/audience string normalization.


@dataclass(frozen=True)
class ApplicationGrant:
    issuer: str
    subject: str
    oauth_client: str
    organization: str
    application: str
    role: str = "application"

    def __post_init__(self):
        _https(self.issuer)
        if self.role not in ("application", "reviewer", "control_admin", "analyst"):
            raise ValueError("SUPPORTED_PROVISIONED_ROLE_REQUIRED")
        _subject(self.subject)
        for value in (self.organization, self.application):
            _text(value)
        # OAuth client IDs can be metadata-document HTTPS URLs.
        if type(self.oauth_client) is not str or not 1 <= len(self.oauth_client) <= 2048:
            raise ValueError("INVALID_OAUTH_CLIENT_ID")
        if any(ord(c) <= 32 or ord(c) > 126 for c in self.oauth_client):
            raise ValueError("INVALID_OAUTH_CLIENT_ID")

    @property
    def profile_subject(self):
        """SDK session identity includes tenant/application, not just shared OAuth client."""
        raw = json.dumps([*self.key, self.application, self.role], ensure_ascii=True, separators=(",", ":"))
        return "ca-profile:" + hashlib.sha256(raw.encode("ascii")).hexdigest()

    @property
    def key(self):
        return self.issuer, self.subject, self.oauth_client, self.organization


@dataclass(frozen=True)
class VerifiedRequest:
    grant: ApplicationGrant
    expires_at: int
    key_id: str
    scopes: frozenset[str]


class RequestAuthorizer:
    """A known issuer/key plus an explicit grant; a signed tenant claim is not a grant.

    One host grant owns each organization/native principal in this configuration.
    Shared-account attribution and historical reassignment are not inferred.
    Keys/grants are copied at construction. disable() is a server-owner operation,
    never a model tool. Existing backend authorization is still applied per read.
    Offline verification cannot detect unreported issuer revocation before expiry.
    """

    def __init__(self, *, issuer, resource, public_keys, grants, wall_clock=time.time):
        self.issuer, self.resource = _https(issuer), _https(resource)
        self._clock = wall_clock
        if not callable(wall_clock) or not public_keys or not grants:
            raise ValueError("PUBLIC_KEYS_AND_EXPLICIT_GRANTS_REQUIRED")
        keys = {}
        for name, key in public_keys.items():
            _text(name)
            if not isinstance(key, RSAPublicKey) or not 2048 <= key.key_size <= 8192:
                raise ValueError("RSA_PUBLIC_KEY_REQUIRED")
            keys[name] = key
        rows, owners = {}, set()
        for grant in grants:
            if type(grant) is not ApplicationGrant or grant.issuer != issuer or grant.key in rows:
                raise ValueError("UNIQUE_SAME_ISSUER_GRANTS_REQUIRED")
            # Role is authority attached to the native actor, not a new actor.
            # Different SDK sessions must not alias that actor's record ownership.
            owner = grant.organization, grant.application
            if owner in owners:
                raise ValueError("EXCLUSIVE_NATIVE_PRINCIPAL_GRANT_REQUIRED")
            owners.add(owner)
            rows[grant.key] = grant
        self._keys = MappingProxyType(keys)
        self._grants = MappingProxyType(rows)
        self._disabled = set()
        # The same lock fences local disable and bounded background use. An
        # RLock permits final remaining() checks and reentrant disable: such a
        # disable is visible to the next check instead of deadlocking.
        self._lock = threading.RLock()
        self._disabled_keys = set()

    def disable(self, grant):
        """Explicit local revocation; no token issuance or runtime renewal."""
        with self._lock:
            self._disabled.add(grant.key)

    def disable_key(self, key_id):
        """Fail closed for a locally retired issuer key; never fetch/rotate keys."""
        _text(key_id)
        with self._lock:
            self._disabled_keys.add(key_id)

    @contextmanager
    def authority_lease(self, token):
        """Verify actual bearer bytes and fence this instance's local revocation.

        Synchronous non-event-loop use only: never hold this lease across await.
        A threading RLock distinguishes threads, not asyncio tasks. Entry from
        a running event-loop thread is rejected; async callers must offload the
        whole bounded synchronous consumer, not just lease acquisition.
        The bounded consumer must call remaining() immediately before its
        effect. Token expiry is not frozen, and unreported issuer revocation
        is still unknowable. This is neither native credential authority nor
        a background-dispatch grant. It grants no transport by itself.
        Key/grant replacement requires a new authorizer and host rebinding;
        retired keys use disable_key(), which shares this fence.
        """
        import asyncio
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            pass
        else:
            raise AuthenticationDenied('SYNCHRONOUS_AUTHORITY_LEASE_REQUIRED')
        with self._lock:
            request = self.verify(token)
            yield request

    def remaining(self, request):
        if type(request) is not VerifiedRequest:
            raise AuthenticationDenied("APPLICATION_ACCESS_DENIED")
        now = self._clock()
        if type(now) not in (int, float) or not math.isfinite(now):
            raise AuthenticationDenied("APPLICATION_ACCESS_DENIED")
        with self._lock:
            if (self._grants.get(request.grant.key) != request.grant
                    or request.grant.key in self._disabled
                    or request.key_id not in self._keys
                    or request.key_id in self._disabled_keys):
                raise AuthenticationDenied("APPLICATION_ACCESS_DENIED")
            if request.expires_at <= now:
                raise AuthenticationExpired(request)
        return request.expires_at - now

    def verify(self, token):
        try:
            if (type(token) is not str or not 1 <= len(token) <= 16384
                    or re.fullmatch(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", token) is None):
                raise ValueError("token")
            header = jwt.get_unverified_header(token)
            # Never trust jku/x5u or header-provided algorithms/keys.
            if (set(header) - {"alg", "kid", "typ"} or header.get("alg") != "RS256"
                    or header.get("typ") != "at+jwt" or header.get("kid") not in self._keys):
                raise ValueError("header")
            payload = jwt.decode(token, self._keys[header["kid"]], algorithms=["RS256"],
                issuer=self.issuer, audience=self.resource,
                options={"require": ["iss", "sub", "aud", "exp", "iat", "client_id", "tenant_id", "scope"],
                         "verify_exp": False, "verify_iat": False, "verify_nbf": False})
            # Explicit integer NumericDate policy avoids bool/nonfinite/coercion.
            for name in ("iat", "exp", *(["nbf"] if "nbf" in payload else [])):
                if type(payload[name]) is not int:
                    raise ValueError("numeric date")
            now = self._clock()
            if (type(now) not in (int, float) or not math.isfinite(now)
                    or payload["iat"] > now or payload["iat"] >= payload["exp"]
                    or payload.get("nbf", payload["iat"]) > now
                    or payload.get("nbf", payload["iat"]) >= payload["exp"]):
                raise ValueError("time")
            if type(payload["scope"]) is not str or len(payload["scope"]) > 2048:
                raise ValueError("scope")
            scopes = frozenset(payload["scope"].split())
            if READ_SCOPE not in scopes:
                raise ValueError("scope")
            key = (payload["iss"], payload["sub"], payload["client_id"], payload["tenant_id"])
            if any(type(value) is not str for value in key):
                raise ValueError("principal")
            grant = self._grants.get(key)
            if grant is None:
                raise ValueError("unprovisioned principal")
            # Roles come from the server's grant, never a signed or model-supplied
            # role claim. Extra scopes cannot promote an application caller.
            if grant.role == "reviewer" and REVIEW_SCOPE not in scopes:
                raise ValueError("review scope")
            if grant.role == "control_admin" and ADMIN_SCOPE not in scopes:
                raise ValueError("control administration scope")
            if grant.role == "analyst" and ASSIST_SCOPE not in scopes:
                raise ValueError("assistance scope")
            result = VerifiedRequest(grant, payload["exp"], header["kid"], scopes)
            # Check signature, exact issuer/resource, scope and local authority
            # before distinguishing expiry. Relinking cannot repair a denial.
            self.remaining(result)
            return result
        except AuthenticationDenied:
            raise
        except (ValueError, TypeError, KeyError, jwt.PyJWTError):
            raise AuthenticationDenied("APPLICATION_ACCESS_DENIED") from None
