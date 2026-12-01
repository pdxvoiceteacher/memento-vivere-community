"""Offline MCP Events envelope prototype. No server, clock, network or credentials.

The embedding owner must obtain native data via the existing authenticated
active-controls reader. This module neither authenticates it nor calls it an
approved instruction. It cannot activate controls, mutate contextual records, or send anything.
"""
from datetime import datetime
import hashlib
import json
import re

from integrations.chatgpt.model_projection import model_visible_evidence

EVENT_NAME = "control_anchor.snapshot_due"
MAX_BODY_BYTES = 262144
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}\Z")
_PROFILE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
_HASH = re.compile(r"[a-f0-9]{64}\Z")


def _identifier(value):
    if type(value) is not str or not _ID.fullmatch(value):
        raise ValueError("INVALID_EVENT_IDENTITY")
    return value


def _timestamp(value):
    if (type(value) is not str or len(value) > 40 or not re.fullmatch(
            r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])", value)):
        raise ValueError("TIMEZONE_REQUIRED")
    try:
        stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise ValueError("TIMEZONE_REQUIRED") from None
    if stamp.tzinfo is None or stamp.utcoffset() is None:
        raise ValueError("TIMEZONE_REQUIRED")
    return value


def snapshot_event(native_active_controls, *, occurrence_id, occurred_at):
    """Project one externally scheduled occurrence. Repeat identity is caller-owned.

    Source is already-authorized native data, NOT event payload or model output.
    Receipt signing, delivery and authorization are intentionally outside scope.
    """
    _identifier(occurrence_id)
    _timestamp(occurred_at)
    view = model_visible_evidence("active_controls", native_active_controls)
    if view.get("initialized") is not True:
        raise ValueError("ACTIVE_CONTROL_SELECTION_REQUIRED")
    if type(view.get("profile_id")) is not str or not _PROFILE_ID.fullmatch(view["profile_id"]):
        raise ValueError("INVALID_PROFILE_IDENTITY")
    for field in ("profile_sha256", "revision_sha256"):
        if type(view.get(field)) is not str or not _HASH.fullmatch(view[field]):
            raise ValueError("EXACT_CONTROL_BINDING_REQUIRED")
    if type(view.get("profile_version")) is not int or view["profile_version"] < 1:
        raise ValueError("EXACT_CONTROL_VERSION_REQUIRED")
    # The envelope contains metadata only. No prose instruction or approval
    # assertion is synthesized from a native selection or its digest.
    return _encode_event({
        "eventId": occurrence_id,
        "name": EVENT_NAME,
        "timestamp": occurred_at,
        "data": {
            "kind": "CONTROL_SELECTION_METADATA",
            "controls": view,
            "approval_status": "NOT_ESTABLISHED_BY_THIS_PROJECTION",
            "principle_content": "NOT_INCLUDED",
        },
        "cursor": None,
    })


def _encode_event(event):
    """Freeze exact bytes once; an eventual signer/sender must use these bytes.

    Private helper called only by snapshot_event before returning immutable bytes.
    Not an ingress decoder, authentication boundary or MCP write tool.
    """
    if type(event) is not dict or set(event) != {"eventId", "name", "timestamp", "data", "cursor"}:
        raise ValueError("INVALID_EVENT_ENVELOPE")
    _identifier(event["eventId"])
    _timestamp(event["timestamp"])
    if event["name"] != EVENT_NAME or event["cursor"] is not None:
        raise ValueError("UNSUPPORTED_EVENT")
    data = event["data"]
    if (type(data) is not dict or set(data) != {"kind", "controls", "approval_status", "principle_content"}
            or data["kind"] != "CONTROL_SELECTION_METADATA"
            or data["approval_status"] != "NOT_ESTABLISHED_BY_THIS_PROJECTION"
            or data["principle_content"] != "NOT_INCLUDED"):
        raise ValueError("INVALID_EVENT_DATA")
    body = json.dumps(event, ensure_ascii=False, allow_nan=False,
                      separators=(",", ":"), sort_keys=True).encode("utf-8")
    if len(body) > MAX_BODY_BYTES:
        raise ValueError("EVENT_BODY_TOO_LARGE")
    return body


def delivery_observation(*, event_id, body, status=None):
    """Describe a supplied transport observation; never send or infer adherence.

    status=None means no response status was observed, not a safe retry decision.
    A caller must retain the original observation using its existing custody.
    """
    _identifier(event_id)
    if type(body) is not bytes or not body or len(body) > MAX_BODY_BYTES:
        raise ValueError("INVALID_EVENT_BODY")
    try:
        decoded = json.loads(body)
    except (ValueError, UnicodeError):
        raise ValueError("INVALID_EVENT_BODY") from None
    if type(decoded) is not dict or decoded.get("eventId") != event_id:
        raise ValueError("EVENT_ID_BODY_MISMATCH")
    if status is not None and (type(status) is not int or not 100 <= status <= 599):
        raise ValueError("INVALID_HTTP_STATUS")
    return {
        "event_id": event_id,
        "body_sha256": hashlib.sha256(body).hexdigest(),
        "http_status": status,
        "webhook_receipt": "ACKNOWLEDGED" if status is not None and 200 <= status < 300 else "NOT_ACKNOWLEDGED" if status is not None else "UNKNOWN",
        "conversation_observation": "NOT_ESTABLISHED",
        "adherence": "NOT_ESTABLISHED",
        "automatic_retry": False,
        "terminal_http_rejection": status in (410, 413),
    }
