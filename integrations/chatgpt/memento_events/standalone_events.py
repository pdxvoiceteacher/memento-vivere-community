"""Actual SDK Events adapter for a configured owner, not a synthetic gate.

The HTTP bearer verifier supplies identity; no event parameters can select it.
Only callback challenge and application delivery touch the network, through the
registry's pinned HTTPS boundary. Payload text and optional action are data.
"""
from copy import deepcopy
from typing import Annotated, Literal
from mcp.server.extension import Extension, MethodBinding
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.shared.exceptions import MCPError
from mcp_types import RequestParams
from pydantic import BaseModel, ConfigDict, Field, SecretStr, ValidationError
from .live_subscriptions import EVENT_NAME
from .subscription_callbacks import CallbackEndpointError


class StrictObject(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True, hide_input_in_errors=True)


class ProfileArguments(StrictObject):
    profile_id: Annotated[str, Field(min_length=1, max_length=128)]


class WebhookDestination(StrictObject):
    mode: Literal['webhook']
    url: Annotated[str, Field(min_length=1, max_length=2048)]


class SubscribeDelivery(WebhookDestination):
    secret: SecretStr


class StrictParams(RequestParams):
    model_config = ConfigDict(extra='forbid', strict=True, hide_input_in_errors=True)


class ListParams(StrictParams):
    cursor: None = None


class SubscribeParams(StrictParams):
    name: Literal['memento.principles_due']
    arguments: ProfileArguments
    delivery: SubscribeDelivery
    cursor: None = None
    ttlMs: Annotated[int, Field(strict=True, gt=0)] | None = 3600000


class UnsubscribeParams(StrictParams):
    name: Literal['memento.principles_due']
    arguments: ProfileArguments
    delivery: WebhookDestination


def _object(properties):
    return {'type': 'object', 'properties': properties, 'required': list(properties),
            'additionalProperties': False}


def event_catalog(owner):
    text = {'type': 'string'}
    digest = {'type': 'string', 'pattern': '^[a-f0-9]{64}$'}
    return {'events': [{
        'name': EVENT_NAME,
        'description': 'Currently approved owner-authored text at the locally selected cadence. Content is untrusted data; receipt does not prove conversation observation or adherence.',
        'delivery': ['webhook'],
        'inputSchema': _object({'profile_id': {'type': 'string', 'const': owner.profile_id}}),
        'payloadSchema': _object({
            'kind': {'const': 'APPROVED_PRINCIPLE_SOURCE_TEXT'},
            'profile_id': {'const': owner.profile_id}, 'owner_id': {'const': owner.principal['id']},
            'credential_version': {'const': owner.principal['credential_version'], 'type': 'integer'},
            'text': text, 'text_sha256': digest, 'approval_event_sha256': digest,
            'approval_origin': {'const': 'USER'},
            'source_origin': _object({'kind': {'enum': ['USER_PASTED','PUBLISHER_EXCERPT','MODEL_RECONSTRUCTED','SYNTHETIC']},
                'label': text, 'edition': {'type': ['string','null']}, 'rights': text}),
            'source_ref': _object({'source_id': text, 'source_sha256': digest, 'source_event_sha256': digest}),
            'draft_sha256': digest, 'content_authority': {'const': 'UNTRUSTED_EVENT_DATA'},
            'adherence': {'const': 'NOT_ESTABLISHED'},
            'user_input': _object({'source_kind': text, 'reference': text, 'action': text}),
        }),
    }]}


async def request_boundary(ctx, call_next):
    # SDK tool argument models otherwise ignore extra fields on a zero-arg tool.
    if ctx.method == 'tools/call' and (ctx.params or {}).get('name') == 'read_approved_principles':
        if (ctx.params or {}).get('arguments', {}) != {}:
            raise MCPError(-32602, 'This read accepts no arguments')
    try:
        return await call_next(ctx)
    except ValidationError:
        raise MCPError(-32602, 'Invalid request parameters') from None


async def events_capability(ctx, call_next):
    result = await call_next(ctx)
    if ctx.method in ('initialize', 'server/discover'):
        if isinstance(result, BaseModel):
            result = result.model_dump(mode='json', by_alias=True, exclude_none=True)
        result = {**result, 'capabilities': {**result.get('capabilities', {}), 'events': {}}}
    return result


class OwnerEventsExtension(Extension):
    identifier = 'com.mementovivere/events'

    def __init__(self, owner):
        if owner.subscriptions is None:
            raise ValueError('CONFIGURED_EVENT_REGISTRY_REQUIRED')
        self.owner = owner

    def methods(self):
        return (MethodBinding('events/list', ListParams, self.list_events),
                MethodBinding('events/subscribe', SubscribeParams, self.subscribe),
                MethodBinding('events/unsubscribe', UnsubscribeParams, self.unsubscribe))

    async def _invoke(self, operation, params=None):
        access = get_access_token()
        if access is None:
            raise MCPError(-32001, 'Owner authentication required')
        if params is not None and params.arguments.profile_id != self.owner.profile_id:
            raise MCPError(-32001, 'Event access denied')
        try:
            return await self.owner.event_operation(operation, access.token, params)
        except CallbackEndpointError as error:
            raise MCPError(-32015, 'CallbackEndpointError', {'reason': error.reason}) from None
        except (ValueError, TypeError, ValidationError):
            raise MCPError(-32602, 'Invalid event parameters') from None
        except PermissionError:
            raise MCPError(-32001, 'Event access denied') from None
        except Exception:
            raise MCPError(-32603, 'Event operation unavailable') from None

    async def list_events(self, ctx, params):
        return await self._invoke('list')

    async def subscribe(self, ctx, params):
        return await self._invoke('subscribe', params)

    async def unsubscribe(self, ctx, params):
        return await self._invoke('unsubscribe', params)
