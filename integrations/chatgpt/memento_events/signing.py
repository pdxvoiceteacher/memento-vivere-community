"""Strict Standard Webhooks v1 adapter; not a live sender.

Sources (reviewed 2026-11-05):
https://developers.openai.com/plugins/build/mcp-events
https://github.com/standard-webhooks/standard-webhooks/blob/main/spec/standard-webhooks.md
Outbound signing uses the official standardwebhooks 1.1.0 public API.
The deterministic local verifier is retained for strict, clock-injected checks.
No key generation, persistence, network, logging, JSON reserialization or clock.
Callers own trusted key selection, short rotation windows, authorization,
subscription binding, eventId/body agreement, and persistent replay prevention.
"""
import base64
import binascii
import hashlib
import hmac
import re
from datetime import datetime, timezone

from standardwebhooks import Webhook

MAX_BODY_BYTES = 262144
MAX_KEYS = 2
MAX_SIGNATURES = 2
MAX_TIMESTAMP = 253402300799  # Local bound: last second of year 9999.
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}\Z")
_STAMP = re.compile(r"(?:0|[1-9][0-9]{0,11})\Z")
_SIGNATURE = re.compile(r"v1,[A-Za-z0-9+/]{43}=\Z")


def _decode_secret(secret):
    if type(secret) is not str or not secret.startswith("whsec_") or not 38 <= len(secret) <= 94:
        raise ValueError("INVALID_SIGNING_SECRET")
    encoded = secret[6:]
    try:
        key = base64.b64decode(encoded, validate=True)
    except (ValueError, binascii.Error):
        raise ValueError("INVALID_SIGNING_SECRET") from None
    if not 24 <= len(key) <= 64 or base64.b64encode(key).decode("ascii") != encoded:
        raise ValueError("INVALID_SIGNING_SECRET")
    return key


def validate_secret(secret):
    """Validate the strict MCP key format without retaining or returning it."""
    _decode_secret(secret)


def _keys(secrets):
    if type(secrets) not in (tuple, list) or not 1 <= len(secrets) <= MAX_KEYS:
        raise ValueError("INVALID_KEY_COUNT")
    return tuple(_decode_secret(secret) for secret in secrets)


def _time(value):
    if type(value) is not int or not 0 <= value <= MAX_TIMESTAMP:
        raise ValueError("INVALID_SIGNING_TIMESTAMP")
    return value


def _message(body, webhook_id, timestamp):
    if type(body) is not bytes or not 1 <= len(body) <= MAX_BODY_BYTES:
        raise ValueError("INVALID_BODY_BYTES")
    if type(webhook_id) is not str or not _ID.fullmatch(webhook_id):
        raise ValueError("INVALID_WEBHOOK_ID")
    _time(timestamp)
    return webhook_id.encode("ascii") + b"." + str(timestamp).encode("ascii") + b"." + body


def sign_headers(body, *, webhook_id, timestamp, secrets):
    """Sign immutable UTF-8 wire bytes; return three Standard Webhooks headers.

    Use the SAME body bytes for transport. Additional MCP headers are the
    caller's responsibility. Two keys support a caller-bounded rotation window.
    """
    _message(body, webhook_id, timestamp)  # Preserve all strict input bounds.
    keys = _keys(secrets)
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("INVALID_BODY_BYTES") from None
    # UTF-8 decode/encode preserves wire bytes exactly; never parse or rewrite JSON.
    at_utc = datetime.fromtimestamp(timestamp, timezone.utc)
    signatures = [Webhook(key).sign(webhook_id, at_utc, text) for key in keys]
    return {"webhook-id": webhook_id, "webhook-timestamp": str(timestamp),
            "webhook-signature": " ".join(signatures)}


def verify_headers(body, headers, *, secrets, now, tolerance=300):
    """Return True on valid v1 authentication, otherwise raise ValueError.

    Deliberately narrow profile: exact dict, canonical lower-case header names,
    at most two v1 signatures and trusted keys; unknown versions fail closed.
    A transport adapter must reject duplicate headers before constructing this
    dict. Extra headers are ignored and NOT authenticated by this scheme.
    Time tolerance is locally capped at 300 seconds; repeated valid deliveries
    within this window still require a caller-owned idempotency store.
    """
    _time(now)
    if type(tolerance) is not int or not 0 <= tolerance <= 300:
        raise ValueError("INVALID_TIMESTAMP_TOLERANCE")
    if type(headers) is not dict:
        raise ValueError("INVALID_WEBHOOK_HEADERS")
    stamp = headers.get("webhook-timestamp")
    if type(stamp) is not str or not _STAMP.fullmatch(stamp):
        raise ValueError("INVALID_SIGNING_TIMESTAMP")
    timestamp = _time(int(stamp))
    message = _message(body, headers.get("webhook-id"), timestamp)
    if abs(now - timestamp) > tolerance:
        raise ValueError("TIMESTAMP_OUTSIDE_TOLERANCE")
    signature_header = headers.get("webhook-signature")
    if type(signature_header) is not str or not 1 <= len(signature_header) <= 95:
        raise ValueError("INVALID_WEBHOOK_SIGNATURE")
    tokens = signature_header.split(" ")
    if not 1 <= len(tokens) <= MAX_SIGNATURES:
        raise ValueError("INVALID_WEBHOOK_SIGNATURE")
    signatures = []
    for token in tokens:
        if not _SIGNATURE.fullmatch(token):
            raise ValueError("INVALID_WEBHOOK_SIGNATURE")
        encoded = token[3:]
        decoded = base64.b64decode(encoded, validate=True)
        if base64.b64encode(decoded).decode("ascii") != encoded:
            raise ValueError("INVALID_WEBHOOK_SIGNATURE")
        signatures.append(decoded)
    # Do all bounded comparisons, without early exit on a matching key/token.
    matched = False
    for key in _keys(secrets):
        expected = hmac.digest(key, message, hashlib.sha256)
        for signature in signatures:
            matched |= hmac.compare_digest(expected, signature)
    if not matched:
        raise ValueError("SIGNATURE_MISMATCH")
    return True
