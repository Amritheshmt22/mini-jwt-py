# mini-jwt-py

JSON Web Tokens with HMAC, written from scratch on the Python standard library.
Sign, verify, inspect, with the security checks that matter done properly and
tested. 47 tests, no dependencies.

This is a small library on purpose: three HMAC algorithms, strict parsing,
constant-time comparison, and claim validation. The interesting part is not the
happy path, which is ten lines, but every way a token can be forged and why each
one is rejected.

## Real output

```
$ python3 -m jwtlite sign --key demo-secret --claim sub=42 --claim role=admin --expires-in 600
eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJleHAiOjE3OTc2NTc2NTksInJvbGUiOiJhZG1pbiIsInN1YiI6NDJ9.jW9ArSiW1CXAWa7IpyeIuYaKtX2e5heMRaRc-QxXzKs

$ python3 -m jwtlite verify --key demo-secret --token "$TOKEN"
{
  "exp": 1797657659,
  "role": "admin",
  "sub": 42
}
exit=0

$ python3 -m jwtlite verify --key wrong-secret --token "$TOKEN"
invalid: InvalidSignature: signature does not match
exit=1

$ python3 -m jwtlite verify --key demo-secret --token "$EXPIRED"
invalid: ExpiredToken: token expired at 1700000000, now is 1797657059
exit=1

$ python3 -m jwtlite inspect --token "$TOKEN"
{
  "header": { "alg": "HS256", "typ": "JWT" },
  "payload": { "exp": 1797657659, "role": "admin", "sub": 42 }
}
```

A tampered payload and an `alg: none` token, both rejected:

```
rejected: InvalidSignature - signature does not match
alg=none rejected: UnsupportedAlgorithm - alg 'none' is never accepted
```

## What it does

- **Signs** claims with HS256, HS384 or HS512 (RFC 7515 compact serialisation).
- **Verifies** the signature in constant time, then validates claims: `exp`,
  `nbf`, `iat`, `aud`, `iss`, with optional clock-skew leeway.
- **Rejects** the attacks this class of library is judged on: `alg: none`, an
  algorithm outside the caller's allowed list, a tampered payload, an empty
  signature, a wrong key, non-JSON segments, a payload that is not an object.
- **Parses strictly**: base64url alphabet only, no padding, no lenient repair.
- **Inspects** a token without verifying it, clearly separated from `decode`.
- **Explains failures** with a specific exception type, all subclasses of
  `InvalidToken`, so a caller can catch one thing and log the detail.

## How it works

A token is three base64url segments joined by dots:

```
header . payload . signature
  {"alg":"HS256","typ":"JWT"}   {"sub":"42","exp":1900000000}   HMAC-SHA256
```

The signature is an HMAC over the **exact bytes of the first two segments as
they appear in the token**. That detail is the whole design: verification
re-encodes nothing. If you rebuild the header before checking, a token whose
header has different whitespace or key order fails when it should pass, and more
dangerously, code paths that build the header differently from the verifier are
where algorithm-confusion bugs live.

### The attacks, and where each one is stopped

**`alg: none`.** The oldest JWT attack: change the header to `{"alg":"none"}`,
delete the signature, and a naive verifier reads the claims and trusts them.
Stopped by name in `decode`, before the allowed list is even consulted, so no
configuration can enable it.

**Algorithm substitution.** A verifier that trusts the header's `alg` lets the
attacker choose the algorithm. `algorithms_allowed` is the caller's list, and a
token naming anything outside it is rejected.

**Signature comparison timing.** `==` on bytes returns at the first difference,
so the time it takes leaks how many leading bytes were right, which is enough to
forge a signature byte by byte. `hmac.compare_digest` runs in constant time.

**Claim confusion.** Claims are validated only *after* the signature, so an
attacker who cannot sign learns nothing about which claim would have passed. A
token with a valid signature but an expired `exp` is rejected as expired, not
silently accepted.

**Type confusion.** `exp` must be a number. A token with `"exp": "1700000000"`
is rejected rather than compared as a string, which in some languages silently
evaluates as "no expiry".

### Strict base64url

The standard library's `b64decode` ignores characters it does not recognise and
accepts missing padding. For a security primitive that is the wrong default: a
token with a stray character should be rejected, not repaired. `base64url.decode`
validates the alphabet and the length itself, then decodes.

## Key files

| File | What is inside |
| --- | --- |
| `jwtlite/token.py` | `encode`, `decode`, `inspect`, token splitting, claim validation. |
| `jwtlite/algorithms.py` | HS256/384/512, constant-time verify, recommended key lengths. |
| `jwtlite/base64url.py` | Unpadded base64url with a strict alphabet check. |
| `jwtlite/errors.py` | The exception hierarchy under `InvalidToken`. |
| `jwtlite/__main__.py` | `sign`, `verify`, `inspect` on the command line. |
| `tests/test_token.py` | 39 tests: round trips, known answers, tampering, algorithm confusion, time claims, audience, malformed input. |
| `tests/test_base64url.py` | 8 tests: padding, alphabet, impossible lengths, round trips. |

## How to run

Needs Python 3.10 or newer. No dependencies, no install step.

```bash
python3 -m unittest discover -s tests -v     # 47 tests
```

Command line:

```bash
python3 -m jwtlite sign --key demo-secret --claim sub=42 --expires-in 600
python3 -m jwtlite verify --key demo-secret --token "$TOKEN"
python3 -m jwtlite inspect --token "$TOKEN"
```

As a library:

```python
import jwtlite

token = jwtlite.encode({"sub": "42", "exp": 1900000000}, "secret")
claims = jwtlite.decode(token, "secret", algorithms_allowed=["HS256"])

try:
    jwtlite.decode(token, "other-secret")
except jwtlite.InvalidSignature:
    ...  # the token was not signed with this key
```

## What I learned

- **The signature must cover the received bytes, not a re-encoding of them.**
  Every implementation that rebuilds the header before verifying has a class of
  bug where the verifier and the signer disagree about the bytes, and that
  disagreement is exploitable.
- **`alg: none` has to be rejected by name.** Filtering by an allowed list is
  not enough on its own, because the failure mode is a configuration where the
  list is empty or permissive, and the check has to hold in that case too.
- **Known-answer tests are the only ones that catch a wrong primitive.**
  Everything else here tests this library against itself. The three fixed
  vectors were computed independently with `openssl dgst -hmac`, and they are
  the tests that would fail if the HMAC construction were wrong. Writing them
  also caught a real mistake in my own first attempt: I computed the expected
  values with the wrong key, and the test failed for the right reason.
- **Validation order is a security property.** Signature first, claims second.
  Doing claims first means an unauthenticated caller can probe which claims
  would have been accepted.
- **A lenient base64 decoder is a bug in a security library.** Accepting `+`,
  `/` or stray padding means two different strings can decode to the same bytes,
  which breaks the "signature covers these bytes" assumption.
- **Type checks on claims are not pedantry.** `exp` as a string, or as a
  fraction, is a sign of a hand-built token, and accepting it silently is how
  "no expiry" bugs happen.

## Limits and next steps

- HMAC only. No RS256/ES256, no JWKS fetching, no key rotation by `kid`. Those
  need key parsing and a big-integer library, and a half-correct version is
  worse than none.
- No `jti` replay tracking, no `crit` header handling, no JWE (encryption).
- No support for the JSON serialisation (multiple signatures); compact only.
- Clock skew is a fixed leeway in seconds, not adaptive.
- No minimum key length enforcement on sign; `minimum_key_length` reports the
  RFC recommendation but the caller decides.
- Next steps: `crit` handling, JWKS with `kid` selection, a `jti` seen-set, and
  an RS256 implementation once key parsing is in place.

## AI assistance

Built with an AI pair programmer (Instinct) writing code, tests and this README
alongside me. The design decisions (validate signature before claims, reject
`alg: none` by name, strict base64url, type checks on numeric claims), the
independent known-answer vectors from `openssl`, and running the test suite and
the CLI session were done in the same session. Treat it as AI-assisted work, not
purely hand-written code.
