"""Synthetic local tests only; not official-library interoperability evidence."""
import base64
import hashlib
import hmac
import unittest
from unittest.mock import patch

from integrations.chatgpt.memento_events.signing import sign_headers, verify_headers, validate_secret, MAX_BODY_BYTES

# Fixed, intentionally public fixture material: never use these as credentials.
KEY_A = b"SYNTHETIC-TEST-ONLY-KEY-A-00000000"
KEY_B = b"SYNTHETIC-TEST-ONLY-KEY-B-00000000"
SECRET_A = "whsec_" + base64.b64encode(KEY_A).decode("ascii")
SECRET_B = "whsec_" + base64.b64encode(KEY_B).decode("ascii")
BODY = b'{"eventId":"evt_synthetic_1","data":{"text":"caf\\u00e9"}}'
NOW = 1793836800


class SigningTests(unittest.TestCase):
    def headers(self, body=BODY, **changes):
        args = dict(webhook_id="evt_synthetic_1", timestamp=NOW, secrets=(SECRET_A,))
        args.update(changes)
        return sign_headers(body, **args)

    def verify(self, headers=None, body=BODY, **changes):
        args = dict(secrets=(SECRET_A,), now=NOW)
        args.update(changes)
        return verify_headers(body, self.headers() if headers is None else headers, **args)

    def test_explicit_wire_recipe(self):
        # Independent literal message composition, not an official test vector.
        expected = hmac.new(KEY_A, b"evt_synthetic_1.1793836800." + BODY, hashlib.sha256).digest()
        self.assertEqual(self.headers()["webhook-signature"], "v1," + base64.b64encode(expected).decode())
        self.assertTrue(self.verify())

    def test_exact_body_bytes(self):
        for altered in (BODY + b" ", BODY.replace(b"\\u00e9", b"\xc3\xa9"), BODY.replace(b"data", b"date")):
            with self.subTest(body=altered), self.assertRaises(ValueError):
                self.verify(body=altered)

    def test_metadata_is_signed(self):
        for name, value in (("webhook-id", "evt_synthetic_2"), ("webhook-timestamp", str(NOW + 1))):
            headers = self.headers(); headers[name] = value
            with self.assertRaisesRegex(ValueError, "SIGNATURE_MISMATCH"):
                self.verify(headers)

    def test_rotation_and_constant_time_comparisons(self):
        headers = self.headers(secrets=(SECRET_A, SECRET_B))
        self.assertTrue(self.verify(headers, secrets=(SECRET_B,)))
        with patch("integrations.chatgpt.memento_events.signing.hmac.compare_digest", wraps=hmac.compare_digest) as comparison:
            self.assertTrue(self.verify(headers, secrets=(SECRET_A, SECRET_B)))
            self.assertEqual(comparison.call_count, 4)
        with self.assertRaisesRegex(ValueError, "SIGNATURE_MISMATCH"):
            self.verify(secrets=(SECRET_B,))

    def test_timestamp_tolerance_both_directions(self):
        for offset in (-300, 0, 300):
            self.assertTrue(self.verify(now=NOW + offset))
        for offset in (-301, 301):
            with self.assertRaisesRegex(ValueError, "TIMESTAMP_OUTSIDE_TOLERANCE"):
                self.verify(now=NOW + offset)
        self.assertTrue(self.verify(tolerance=0))
        for tolerance in (-1, 301, True, 3.0, "300"):
            with self.assertRaises(ValueError):
                self.verify(tolerance=tolerance)

    def test_public_secret_validator(self):
        self.assertIsNone(validate_secret(SECRET_A))
        with self.assertRaisesRegex(ValueError, "INVALID_SIGNING_SECRET"):
            validate_secret("not-a-key")

    def test_strict_secrets_and_boundaries(self):
        for size in (24, 64):
            secret = "whsec_" + base64.b64encode(b"X" * size).decode()
            self.assertTrue(self.verify(self.headers(secrets=(secret,)), secrets=(secret,)))
        bad = [None, b"whsec_", "", SECRET_A[6:], SECRET_A + "\n", SECRET_A + "=", "whsec_!!!!"]
        bad += ["whsec_" + base64.b64encode(b"X" * size).decode() for size in (23, 65)]
        for secret in bad:
            with self.subTest(kind=type(secret).__name__), self.assertRaises(ValueError):
                self.headers(secrets=(secret,))
        for secrets in ((), (SECRET_A,) * 3, SECRET_A, None):
            with self.assertRaises(ValueError):
                self.headers(secrets=secrets)

    def test_header_injection_and_delimiter_ids(self):
        for value in ("", "evt.bad", "a\r\nInjected: x", "has space", "café", "a" * 129, None):
            with self.assertRaises(ValueError):
                self.headers(webhook_id=value)

    def test_invalid_times(self):
        for value in (True, -1, 1.0, "1", 253402300800, None):
            with self.assertRaises(ValueError):
                self.headers(timestamp=value)
            with self.assertRaises(ValueError):
                self.verify(now=value)
        for value in ("01", "+1", "1.0", "1\n", "١", "", "1" * 100, None):
            headers = self.headers(); headers["webhook-timestamp"] = value
            with self.assertRaises(ValueError):
                self.verify(headers)

    def test_signature_malformed_failures(self):
        good = self.headers()["webhook-signature"]
        for value in ("", good + " ", " " + good, good + "  " + good, " ".join([good] * 3),
                      good.replace("v1,", "v2,"), "v1,!!!!", good + "\n", None):
            headers = self.headers(); headers["webhook-signature"] = value
            with self.assertRaises(ValueError):
                self.verify(headers)
        # Base64 decoder otherwise accepts nonzero unused padding bits.
        headers = self.headers(); headers["webhook-signature"] = "v1," + "A" * 42 + "B="
        with self.assertRaises(ValueError):
            self.verify(headers)

    def test_missing_headers_and_wrong_container(self):
        for field in self.headers():
            headers = self.headers(); del headers[field]
            with self.assertRaises(ValueError):
                self.verify(headers)
        with self.assertRaises(ValueError):
            self.verify([])

    def test_body_bounds_and_immutable_type(self):
        for body in (b"", "{}", bytearray(BODY), memoryview(BODY), b"X" * (MAX_BODY_BYTES + 1)):
            with self.assertRaises(ValueError):
                self.headers(body=body)
        body = b"X" * MAX_BODY_BYTES
        self.assertTrue(self.verify(self.headers(body), body=body))

    def test_errors_do_not_echo_key_material(self):
        bad = SECRET_A + "!"
        try:
            self.headers(secrets=(bad,))
        except ValueError as error:
            self.assertEqual(str(error), "INVALID_SIGNING_SECRET")
            self.assertNotIn(bad, str(error))


if __name__ == "__main__":
    unittest.main()
