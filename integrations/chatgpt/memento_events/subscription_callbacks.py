"""Bounded signed callback challenge over the shared pinned HTTPS transport.

No listeners or background sends. Network occurs only on explicit verify().
Tests inject resolver/exchange; passing tests is not live callback qualification.
"""
from dataclasses import dataclass
from datetime import timedelta
import hmac
import json
import queue
import secrets
import socket
import threading
from types import SimpleNamespace

from .cadence import aware, utc_now
from .delivery import PinnedHTTPSExchange, callback_parts, public_ip
from .signing import sign_headers, validate_secret

_DNS_SLOTS = threading.BoundedSemaphore(2)


class CallbackEndpointError(ValueError):
    code = -32015
    def __init__(self, reason):
        self.reason = reason if reason in ('timeout', 'destination_rejected', 'challenge_failed') else 'challenge_failed'
        super().__init__(self.reason)


def bounded_resolve(hostname, timeout=3):
    """At most two outstanding OS lookups; daemon workers never block shutdown.

    getaddrinfo cannot be cancelled portably. Timed-out lookups retain their slot
    until the OS returns, so stalled DNS cannot accumulate unbounded workers.
    """
    if not _DNS_SLOTS.acquire(blocking=False):
        raise CallbackEndpointError('timeout')
    results = queue.Queue(maxsize=1)
    def resolve():
        try:
            results.put((True, socket.getaddrinfo(hostname, 443, type=socket.SOCK_STREAM)))
        except Exception:
            results.put((False, None))
        finally:
            _DNS_SLOTS.release()
    try:
        threading.Thread(target=resolve, daemon=True, name='memento-dns').start()
    except Exception:
        _DNS_SLOTS.release()
        raise CallbackEndpointError('timeout') from None
    try:
        okay, answer = results.get(timeout=timeout)
    except queue.Empty:
        raise CallbackEndpointError('timeout') from None
    if not okay:
        raise CallbackEndpointError('destination_rejected')
    # Validate EVERY answer, including duplicates, before choosing any address.
    try:
        addresses = tuple(dict.fromkeys(public_ip(item[4][0]) for item in answer))
        if not 1 <= len(addresses) <= 16:
            raise ValueError()
        return addresses
    except (ValueError, IndexError, TypeError):
        raise CallbackEndpointError('destination_rejected') from None


@dataclass(frozen=True)
class Verification:
    public_addresses: tuple
    verified_until: object


class HTTPSCallbackVerifier:
    def __init__(self, *, resolver=bounded_resolve, exchange=None, clock=utc_now,
                 nonce=None):
        self.resolver = resolver
        self.exchange = exchange if exchange is not None else PinnedHTTPSExchange()
        self.clock = clock
        self.nonce = nonce if nonce is not None else lambda: secrets.token_urlsafe(32)

    def resolve(self, url):
        try:
            parsed = callback_parts(url)
            addresses = tuple(self.resolver(parsed.hostname))
            if not 1 <= len(addresses) <= 16:
                raise ValueError()
            return tuple(public_ip(value) for value in addresses)
        except CallbackEndpointError:
            raise
        except Exception:
            raise CallbackEndpointError('destination_rejected') from None

    def verify(self, *, subscription_id, url, keys, before_write):
        """Fresh signed challenge; caller holds authority/revocation fence."""
        try:
            for key in keys:
                validate_secret(key)
            started = aware(self.clock())
            before_write()
            addresses = self.resolve(url)
            challenge = self.nonce()
            if type(challenge) is not str or not 32 <= len(challenge) <= 128 or not challenge.isascii():
                raise ValueError()
            body = json.dumps({'type': 'verification', 'challenge': challenge},
                              separators=(',', ':')).encode()
            event_id = 'verification_' + secrets.token_hex(16)
            headers = sign_headers(body, webhook_id=event_id,
                                   timestamp=int(started.timestamp()), secrets=keys)
            headers['X-MCP-Subscription-Id'] = subscription_id
            binding = SimpleNamespace(callback_url=url, public_addresses=addresses)
            status, payload = self.exchange.request(binding, body, headers, before_write,
                                                    max_response_bytes=4096)
            if (type(status) is not int or not 200 <= status < 300 or
                    type(payload) is not bytes or len(payload) > 4096):
                raise ValueError()
            def exact_pairs(pairs):
                result = {}
                for key, value in pairs:
                    if key in result:
                        raise ValueError()
                    result[key] = value
                return result
            response = json.loads(payload, object_pairs_hook=exact_pairs)
            now = aware(self.clock())
            if (type(response) is not dict or set(response) != {'challenge'} or
                    type(response['challenge']) is not str or
                    not hmac.compare_digest(response['challenge'], challenge) or
                    not started <= now < started + timedelta(seconds=30)):
                raise ValueError()
            before_write()
            return Verification(addresses, now + timedelta(seconds=60))
        except PermissionError:
            raise
        except CallbackEndpointError:
            raise
        except TimeoutError:
            raise CallbackEndpointError('timeout') from None
        except Exception:
            raise CallbackEndpointError('challenge_failed') from None
