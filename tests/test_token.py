import json
import unittest

import jwtlite
from jwtlite import base64url
from jwtlite.errors import (
    ExpiredToken,
    InvalidClaim,
    InvalidSignature,
    MalformedToken,
    NotYetValid,
    UnsupportedAlgorithm,
)

KEY = "a-very-secret-key-for-tests-only"
NOW = 1_700_000_000


def make(payload, key=KEY, alg="HS256"):
    return jwtlite.encode(payload, key, alg=alg)


def b64(value):
    return base64url.encode(json.dumps(value, separators=(",", ":")).encode())


class TestRoundTrip(unittest.TestCase):
    def test_encode_then_decode(self):
        token = make({"sub": "42", "role": "admin"})
        self.assertEqual(token.count("."), 2)
        claims = jwtlite.decode(token, KEY)
        self.assertEqual(claims["sub"], "42")
        self.assertEqual(claims["role"], "admin")

    def test_all_three_algorithms(self):
        for alg in ("HS256", "HS384", "HS512"):
            with self.subTest(alg=alg):
                token = make({"sub": "x"}, alg=alg)
                self.assertEqual(jwtlite.decode(token, KEY)["sub"], "x")

    def test_bytes_key_and_str_key_agree(self):
        self.assertEqual(make({"a": 1}, KEY), make({"a": 1}, KEY.encode()))

    def test_payload_key_order_does_not_change_the_token(self):
        # Keys are sorted before signing, so the same claims always sign the same.
        self.assertEqual(make({"a": 1, "b": 2}), make({"b": 2, "a": 1}))

    def test_extra_headers_are_carried(self):
        token = jwtlite.encode({"a": 1}, KEY, headers={"kid": "key-1"})
        self.assertEqual(jwtlite.inspect(token)["header"]["kid"], "key-1")


class TestKnownAnswers(unittest.TestCase):
    """Fixed vectors, computed independently with `openssl dgst -hmac`.

    These are the tests that would catch a wrong HMAC construction. Everything
    else here checks this library against itself, which passes just as happily
    when both sides are wrong.
    """

    # openssl dgst -sha256 -hmac "a-very-secret-key-for-tests-only" -binary
    HS256_SIGNING_INPUT = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJleHAiOjE5MDAwMDAwMDAsInN1YiI6IjQyIn0"

    def test_hs256_matches_openssl(self):
        self.assertEqual(
            make({"sub": "42", "exp": 1900000000}),
            self.HS256_SIGNING_INPUT + ".avUg5yFqpJJFyVa4-bKfKFNGZkXWqR-pWqVxXSlmNz4",
        )

    def test_hs384_matches_openssl(self):
        header = b64({"alg": "HS384", "typ": "JWT"})
        payload = b64({"exp": 1900000000, "sub": "42"})
        sig = jwtlite.algorithms.sign("HS384", KEY.encode(), f"{header}.{payload}".encode())
        self.assertEqual(
            base64url.encode(sig),
            "EoB-5LpwE7H2N7hyH2sgIUeyLQUv0S3fABYTsZ02HhjSrxE1ZP2OzkdijlKJ28H7",
        )

    def test_hs512_matches_openssl(self):
        header = b64({"alg": "HS512", "typ": "JWT"})
        payload = b64({"exp": 1900000000, "sub": "42"})
        sig = jwtlite.algorithms.sign("HS512", KEY.encode(), f"{header}.{payload}".encode())
        self.assertEqual(
            base64url.encode(sig),
            "UyFczRDcZJhE6B1BqG2Cv4r9cUR5rWgxzY2vgFyO9DJM5rqYIpFFsEKwdrDo1DtjQ1SsRiowndNuMLOMZivmWA",
        )


class TestTampering(unittest.TestCase):
    def test_changed_payload_fails(self):
        token = make({"sub": "42", "role": "user"})
        header, _, signature = token.split(".")
        forged = f"{header}.{b64({'sub': '42', 'role': 'admin'})}.{signature}"
        with self.assertRaises(InvalidSignature):
            jwtlite.decode(forged, KEY)

    def test_changed_signature_fails(self):
        token = make({"sub": "42"})
        header, payload, signature = token.split(".")
        flipped = ("A" if signature[0] != "A" else "B") + signature[1:]
        with self.assertRaises(InvalidSignature):
            jwtlite.decode(f"{header}.{payload}.{flipped}", KEY)

    def test_wrong_key_fails(self):
        token = make({"sub": "42"}, key="one-key")
        with self.assertRaises(InvalidSignature):
            jwtlite.decode(token, "another-key")

    def test_empty_signature_fails(self):
        token = make({"sub": "42"})
        header, payload, _ = token.split(".")
        with self.assertRaises(InvalidSignature):
            jwtlite.decode(f"{header}.{payload}.", KEY)


class TestAlgorithmConfusion(unittest.TestCase):
    def test_alg_none_is_rejected(self):
        # The classic attack: alg=none, empty signature, claims taken on trust.
        header = b64({"alg": "none", "typ": "JWT"})
        payload = b64({"sub": "42", "role": "admin"})
        with self.assertRaises(UnsupportedAlgorithm):
            jwtlite.decode(f"{header}.{payload}.", KEY)

    def test_alg_none_rejected_even_when_allowed_list_is_generous(self):
        header = b64({"alg": "None", "typ": "JWT"})
        payload = b64({"sub": "42"})
        with self.assertRaises(UnsupportedAlgorithm):
            jwtlite.decode(f"{header}.{payload}.", KEY, algorithms_allowed=("none", "None"))

    def test_algorithm_outside_allowed_list_is_rejected(self):
        token = make({"sub": "42"}, alg="HS512")
        with self.assertRaises(UnsupportedAlgorithm):
            jwtlite.decode(token, KEY, algorithms_allowed=["HS256"])

    def test_unknown_algorithm_in_header_is_rejected(self):
        header = b64({"alg": "RS256", "typ": "JWT"})
        payload = b64({"sub": "42"})
        with self.assertRaises(UnsupportedAlgorithm):
            jwtlite.decode(f"{header}.{payload}.AAAA", KEY)

    def test_encoding_with_unknown_algorithm_is_refused(self):
        with self.assertRaises(ValueError):
            jwtlite.encode({"a": 1}, KEY, alg="RS256")

    def test_header_cannot_override_alg(self):
        with self.assertRaises(ValueError):
            jwtlite.encode({"a": 1}, KEY, headers={"alg": "none"})

    def test_empty_allowed_list_is_a_caller_bug(self):
        with self.assertRaises(ValueError):
            jwtlite.decode(make({"a": 1}), KEY, algorithms_allowed=[])


class TestTimeClaims(unittest.TestCase):
    def test_expired_token_is_rejected(self):
        token = make({"sub": "42", "exp": NOW - 10})
        with self.assertRaises(ExpiredToken):
            jwtlite.decode(token, KEY, now=NOW)

    def test_leeway_allows_small_clock_skew(self):
        token = make({"sub": "42", "exp": NOW - 10})
        self.assertEqual(jwtlite.decode(token, KEY, now=NOW, leeway=30)["sub"], "42")

    def test_exp_exactly_now_is_expired(self):
        token = make({"sub": "42", "exp": NOW})
        with self.assertRaises(ExpiredToken):
            jwtlite.decode(token, KEY, now=NOW)

    def test_token_from_the_future_is_not_yet_valid(self):
        token = make({"sub": "42", "nbf": NOW + 60})
        with self.assertRaises(NotYetValid):
            jwtlite.decode(token, KEY, now=NOW)
        self.assertEqual(jwtlite.decode(token, KEY, now=NOW, leeway=120)["sub"], "42")

    def test_iat_in_the_future_is_rejected(self):
        token = make({"sub": "42", "iat": NOW + 60})
        with self.assertRaises(InvalidClaim):
            jwtlite.decode(token, KEY, now=NOW)

    def test_expiry_can_be_switched_off_for_inspection(self):
        token = make({"sub": "42", "exp": NOW - 10})
        claims = jwtlite.decode(token, KEY, now=NOW, verify_exp=False)
        self.assertEqual(claims["sub"], "42")

    def test_exp_as_string_is_rejected(self):
        token = make({"sub": "42", "exp": str(NOW + 100)})
        with self.assertRaises(InvalidClaim):
            jwtlite.decode(token, KEY, now=NOW)

    def test_exp_as_fraction_is_rejected(self):
        token = make({"sub": "42", "exp": NOW + 0.5})
        with self.assertRaises(InvalidClaim):
            jwtlite.decode(token, KEY, now=NOW)


class TestAudienceAndIssuer(unittest.TestCase):
    def test_audience_matches(self):
        token = make({"sub": "42", "aud": "api://notes"})
        claims = jwtlite.decode(token, KEY, audience="api://notes")
        self.assertEqual(claims["aud"], "api://notes")

    def test_wrong_audience_is_rejected(self):
        token = make({"sub": "42", "aud": "api://notes"})
        with self.assertRaises(InvalidClaim):
            jwtlite.decode(token, KEY, audience="api://billing")

    def test_missing_audience_is_rejected_when_one_is_required(self):
        token = make({"sub": "42"})
        with self.assertRaises(InvalidClaim):
            jwtlite.decode(token, KEY, audience="api://notes")

    def test_audience_list_matches_any(self):
        token = make({"sub": "42", "aud": ["api://billing", "api://notes"]})
        claims = jwtlite.decode(token, KEY, audience=["api://notes", "api://reports"])
        self.assertIn("api://notes", claims["aud"])

    def test_issuer_matches_and_mismatches(self):
        token = make({"sub": "42", "iss": "auth.example"})
        self.assertEqual(jwtlite.decode(token, KEY, issuer="auth.example")["sub"], "42")
        with self.assertRaises(InvalidClaim):
            jwtlite.decode(token, KEY, issuer="other.example")


class TestMalformed(unittest.TestCase):
    def test_wrong_number_of_segments(self):
        for token in ("", "abc", "a.b", "a.b.c.d"):
            with self.subTest(token=token):
                with self.assertRaises(MalformedToken):
                    jwtlite.decode(token, KEY)

    def test_non_base64_header(self):
        with self.assertRaises(MalformedToken):
            jwtlite.decode("!!!.e30.AAAA", KEY)

    def test_header_not_json(self):
        with self.assertRaises(MalformedToken):
            jwtlite.decode(f"{base64url.encode(b'not json')}.{b64({'a': 1})}.AAAA", KEY)

    def test_header_not_an_object(self):
        with self.assertRaises(MalformedToken):
            jwtlite.decode(f"{b64([1, 2, 3])}.{b64({'a': 1})}.AAAA", KEY)

    def test_payload_not_an_object(self):
        with self.assertRaises(MalformedToken):
            jwtlite.decode(f"{b64({'alg': 'HS256'})}.{b64([1, 2])}.AAAA", KEY)

    def test_non_text_token(self):
        with self.assertRaises(MalformedToken):
            jwtlite.decode(12345, KEY)  # type: ignore[arg-type]


class TestInspect(unittest.TestCase):
    def test_inspect_does_not_verify(self):
        header = b64({"alg": "none"})
        payload = b64({"sub": "42", "admin": True})
        result = jwtlite.inspect(f"{header}.{payload}.garbage")
        self.assertEqual(result["payload"]["admin"], True)
        self.assertEqual(result["header"]["alg"], "none")

    def test_inspect_still_rejects_malformed(self):
        with self.assertRaises(MalformedToken):
            jwtlite.inspect("not-a-token")


if __name__ == "__main__":
    unittest.main()
