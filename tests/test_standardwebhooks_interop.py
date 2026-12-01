"""Offline interoperability with the pinned PyPI standardwebhooks 1.1.0 wheel.

Clock patching is test-only. Production code does not patch library internals.
All credentials below are public synthetic fixtures and must never be live.
"""
import base64
import hmac
import json
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import standardwebhooks
from standardwebhooks import Webhook, WebhookVerificationError
from integrations.chatgpt.memento_events import signing as local

NOW = 1793836800
KEY_A = b"SYNTHETIC-TEST-ONLY-KEY-A-00000000"
KEY_B = b"SYNTHETIC-TEST-ONLY-KEY-B-00000000"
SECRET_A = "whsec_" + base64.b64encode(KEY_A).decode("ascii")
SECRET_B = "whsec_" + base64.b64encode(KEY_B).decode("ascii")
BODY = b'{"eventId":"evt_synthetic_1","text":"caf\\u00e9"}'
EVENT_ID = "evt_synthetic_1"


class FrozenDateTime(datetime):
    @classmethod
    def now(cls, tz=None):
        value = datetime.fromtimestamp(NOW, timezone.utc)
        return value if tz is not None else value.replace(tzinfo=None)


class StandardWebhooksInteropTests(unittest.TestCase):
    def setUp(self):
        self.assertEqual(standardwebhooks.__version__, "1.1.0")
        self.clock = patch("standardwebhooks.webhooks.datetime", FrozenDateTime)
        self.clock.start()
        self.addCleanup(self.clock.stop)

    def local_headers(self, body=BODY, timestamp=NOW, secrets=(SECRET_A,)):
        return local.sign_headers(body, webhook_id=EVENT_ID, timestamp=timestamp, secrets=secrets)

    def official_headers(self, body=BODY, timestamp=NOW, secret=SECRET_A):
        return {
            "webhook-id": EVENT_ID,
            "webhook-timestamp": str(timestamp),
            "webhook-signature": Webhook(secret).sign(
                EVENT_ID, datetime.fromtimestamp(timestamp, timezone.utc), body.decode("utf-8")
            ),
        }

    def official_verify(self, body=BODY, headers=None, secret=SECRET_A):
        return Webhook(secret).verify(body, self.local_headers(body) if headers is None else headers,
                                     json_parse=False)

    def test_bidirectional_utf8_exact_bytes_and_signature_equality(self):
        bodies = [BODY, BODY + b"\r\n ", BODY.replace(b"\\u00e9", "é".encode()),
                  b'{"x":1,"x":2}', b'{ "x" : 1 }', b'\xef\xbb\xbf{}', b'\x00',
                  "{\"emoji\":\"🧠\",\"text\":\"é é\"}".encode(),
                  b"X" * local.MAX_BODY_BYTES]
        for body in bodies:
            with self.subTest(body_length=len(body), prefix=body[:30]):
                official = self.official_headers(body)
                ours = self.local_headers(body)
                self.assertEqual(ours, official)
                self.assertIsNone(self.official_verify(body, ours))
                self.assertTrue(local.verify_headers(body, official, secrets=(SECRET_A,), now=NOW))

    def test_key_size_boundaries_bidirectional(self):
        for size in (24, 32, 64):
            secret = "whsec_" + base64.b64encode(b"X" * size).decode()
            ours = self.local_headers(secrets=(secret,))
            self.assertEqual(ours, self.official_headers(secret=secret))
            self.assertIsNone(self.official_verify(headers=ours, secret=secret))
            self.assertTrue(local.verify_headers(BODY, self.official_headers(secret=secret),
                                                 secrets=(secret,), now=NOW))

    def test_timestamp_full_local_range_signing(self):
        for timestamp in (0, 1, NOW, local.MAX_TIMESTAMP):
            with self.subTest(timestamp=timestamp):
                self.assertEqual(self.local_headers(timestamp=timestamp),
                                 self.official_headers(timestamp=timestamp))

    def test_rotation_both_directions_and_untrusted_key(self):
        ours = self.local_headers(secrets=(SECRET_A, SECRET_B))
        for secret in (SECRET_A, SECRET_B):
            self.assertIsNone(self.official_verify(headers=ours, secret=secret))
            theirs = self.official_headers(secret=secret)
            self.assertTrue(local.verify_headers(BODY, theirs, secrets=(SECRET_A, SECRET_B), now=NOW))
        with self.assertRaises(WebhookVerificationError):
            self.official_verify(secret=SECRET_B)
        with self.assertRaisesRegex(ValueError, "SIGNATURE_MISMATCH"):
            local.verify_headers(BODY, self.official_headers(secret=SECRET_B), secrets=(SECRET_A,), now=NOW)

    def test_ttl_boundaries_both_directions(self):
        for delta in (-300, -299, 0, 299, 300):
            with self.subTest(delta=delta):
                self.assertIsNone(self.official_verify(headers=self.local_headers(timestamp=NOW+delta)))
                self.assertTrue(local.verify_headers(BODY, self.official_headers(timestamp=NOW+delta),
                                                     secrets=(SECRET_A,), now=NOW))
        for delta in (-301, 301):
            with self.subTest(delta=delta), self.assertRaises(WebhookVerificationError):
                self.official_verify(headers=self.local_headers(timestamp=NOW+delta))
            with self.subTest(delta=delta), self.assertRaisesRegex(ValueError, "TIMESTAMP_OUTSIDE_TOLERANCE"):
                local.verify_headers(BODY, self.official_headers(timestamp=NOW+delta), secrets=(SECRET_A,), now=NOW)

    def test_tampered_body_id_timestamp_and_signature_rejected(self):
        for body in (BODY+b" ", BODY.replace(b"\\u00e9", "é".encode()), BODY.replace(b"text", b"test")):
            with self.subTest(body=body), self.assertRaises(WebhookVerificationError):
                self.official_verify(body, self.local_headers())
            with self.subTest(body=body), self.assertRaisesRegex(ValueError, "SIGNATURE_MISMATCH"):
                local.verify_headers(body, self.official_headers(), secrets=(SECRET_A,), now=NOW)
        for field, value in (("webhook-id", "evt_other"), ("webhook-timestamp", str(NOW+1)),
                             ("webhook-signature", "v1,"+base64.b64encode(b"X"*32).decode())):
            headers = self.local_headers(); headers[field] = value
            with self.subTest(field=field), self.assertRaises(WebhookVerificationError):
                self.official_verify(headers=headers)
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "SIGNATURE_MISMATCH"):
                local.verify_headers(BODY, headers, secrets=(SECRET_A,), now=NOW)

    def test_official_default_json_parse_is_optional(self):
        headers = self.local_headers(b"not JSON")
        self.assertIsNone(self.official_verify(b"not JSON", headers))
        with self.assertRaises(json.JSONDecodeError):
            Webhook(SECRET_A).verify(b"not JSON", headers)

    def test_outbound_adapter_uses_only_public_sign_api(self):
        with patch.object(local, "Webhook", wraps=Webhook) as constructor:
            headers = self.local_headers(secrets=(SECRET_A, SECRET_B))
            self.assertEqual([call.args for call in constructor.call_args_list], [(KEY_A,), (KEY_B,)])
        self.assertTrue(local.verify_headers(BODY, headers, secrets=(SECRET_A,), now=NOW))
        self.assertTrue(local.verify_headers(BODY, headers, secrets=(SECRET_B,), now=NOW))

    def test_invalid_input_is_rejected_before_library_constructor(self):
        cases = [dict(body=b"\xff"), dict(body=b""), dict(timestamp=True),
                 dict(secrets=(SECRET_A + "!",)), dict(secrets=())]
        for changes in cases:
            with self.subTest(changes=tuple(changes)), patch.object(local, "Webhook") as constructor:
                with self.assertRaises(ValueError):
                    self.local_headers(**changes)
                constructor.assert_not_called()

    def test_non_utf8_signing_rejects_without_echoing_payload(self):
        # Actual MCP payloads are UTF-8 JSON. The adapter rejects invalid UTF-8
        # rather than falling back to a second signing implementation.
        for body in (b"\xff", b"\xc0\xaf", b"\xed\xa0\x80"):
            with self.assertRaisesRegex(ValueError, "^INVALID_BODY_BYTES$"):
                self.local_headers(body)
        # Passing bytes directly to 1.1.0 signs their repr, so the adapter must
        # decode UTF-8 first while retaining the original body for transport.
        actual = Webhook(SECRET_A).sign(EVENT_ID, datetime.fromtimestamp(NOW, timezone.utc), BODY)
        self.assertNotEqual(actual, self.local_headers()["webhook-signature"])

    def test_naive_replacement_accepts_noncanonical_timestamps(self):
        for value in (f"0{NOW}", f"+{NOW}", f"{NOW}.0", f"{NOW}.9", f" {NOW}"):
            headers = self.local_headers(); headers["webhook-timestamp"] = value
            with self.subTest(value=value):
                self.assertIsNone(self.official_verify(headers=headers))
                with self.assertRaisesRegex(ValueError, "INVALID_SIGNING_TIMESTAMP"):
                    local.verify_headers(BODY, headers, secrets=(SECRET_A,), now=NOW)

    def test_naive_replacement_accepts_unbounded_and_unknown_signature_tokens(self):
        good = self.local_headers()["webhook-signature"]
        for value in (good+" ", " ".join([good]*3), "v2,AAAA "+good, good+" garbage"):
            headers = self.local_headers(); headers["webhook-signature"] = value
            with self.subTest(value=value):
                self.assertIsNone(self.official_verify(headers=headers))
                with self.assertRaisesRegex(ValueError, "INVALID_WEBHOOK_SIGNATURE"):
                    local.verify_headers(BODY, headers, secrets=(SECRET_A,), now=NOW)

    def test_naive_replacement_accepts_noncanonical_base64_signatures(self):
        good = self.local_headers()["webhook-signature"]
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        # SHA-256 has one unused pair of bits before its single '=' padding byte.
        noncanonical = good[:-2] + alphabet[alphabet.index(good[-2])+1] + "="
        self.assertEqual(base64.b64decode(good[3:]), base64.b64decode(noncanonical[3:]))
        for value in (noncanonical, good+"!", good+"="):
            headers = self.local_headers(); headers["webhook-signature"] = value
            with self.subTest(value=value):
                self.assertIsNone(self.official_verify(headers=headers))
                with self.assertRaisesRegex(ValueError, "INVALID_WEBHOOK_SIGNATURE"):
                    local.verify_headers(BODY, headers, secrets=(SECRET_A,), now=NOW)

    def test_naive_replacement_accepts_loose_secret_formats(self):
        for secret in (SECRET_A[6:], SECRET_A+"!", SECRET_A+"=", KEY_A,
                       "whsec_"+base64.b64encode(b"X").decode(),
                       "whsec_"+base64.b64encode(b"X"*65).decode()):
            with self.subTest(kind=type(secret).__name__):
                Webhook(secret)
                with self.assertRaisesRegex(ValueError, "INVALID_SIGNING_SECRET"):
                    local.validate_secret(secret)

    def test_case_normalization_differs_from_strict_adapter_contract(self):
        headers = {k.title(): v for k,v in self.local_headers().items()}
        self.assertIsNone(self.official_verify(headers=headers))
        with self.assertRaisesRegex(ValueError, "INVALID_SIGNING_TIMESTAMP"):
            local.verify_headers(BODY, headers, secrets=(SECRET_A,), now=NOW)

    def test_official_verifier_uses_early_exit_not_bounded_all_comparisons(self):
        headers = self.local_headers(secrets=(SECRET_A, SECRET_B))
        with patch("standardwebhooks.webhooks.hmac.compare_digest", wraps=hmac.compare_digest) as compare:
            self.assertIsNone(self.official_verify(headers=headers))
            self.assertEqual(compare.call_count, 1)
        with patch("integrations.chatgpt.memento_events.signing.hmac.compare_digest", wraps=hmac.compare_digest) as compare:
            self.assertTrue(local.verify_headers(BODY, headers, secrets=(SECRET_A,SECRET_B), now=NOW))
            self.assertEqual(compare.call_count, 4)

    def test_narrower_local_ttl_has_no_public_official_equivalent(self):
        headers = self.local_headers(timestamp=NOW-1)
        self.assertIsNone(self.official_verify(headers=headers))
        with self.assertRaisesRegex(ValueError, "TIMESTAMP_OUTSIDE_TOLERANCE"):
            local.verify_headers(BODY, headers, secrets=(SECRET_A,), now=NOW, tolerance=0)
        with self.assertRaises(TypeError):
            Webhook(SECRET_A).verify(BODY, headers, now=NOW, tolerance=0, json_parse=False)

    def test_offset_datetime_is_not_normalized_by_official_1_1_0(self):
        at_utc = datetime.fromtimestamp(NOW, timezone.utc)
        at_offset = at_utc.astimezone(timezone(timedelta(hours=1)))
        self.assertEqual(at_utc.timestamp(), at_offset.timestamp())
        self.assertNotEqual(Webhook(SECRET_A).sign(EVENT_ID, at_utc, BODY.decode()),
                            Webhook(SECRET_A).sign(EVENT_ID, at_offset, BODY.decode()))


if __name__ == "__main__":
    unittest.main()
