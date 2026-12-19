"""Signing and verifying JSON Web Tokens (RFC 7519), HMAC only.

A token is three base64url segments joined by dots::

    header.payload.signature

The signature covers ``header.payload`` exactly as it appears in the token, so
verification never re-encodes the header before checking. Re-encoding is where
real implementations have gone wrong: a header with different whitespace or key
order still verifies if you check the received bytes, and stops verifying if you
rebuild it.
"""

import json
import time
from typing import Any, Iterable, Mapping

from . import algorithms, base64url
from .errors import (
    ExpiredToken,
    InvalidClaim,
    InvalidSignature,
    InvalidToken,
    MalformedToken,
    NotYetValid,
    UnsupportedAlgorithm,
)

#: Claims that must be numbers when present. A string "1700000000" is a sign of
#: a caller building a token by hand, and comparing it with a number silently
#: does the wrong thing in some languages. Reject it.
_NUMERIC_CLAIMS = ("exp", "nbf", "iat")


def _b64e(raw: bytes) -> str:
    return base64url.encode(raw)


def _json_bytes(value: Any) -> bytes:
    """Compact JSON with sorted keys, so the same input always signs the same."""
    return json.dumps(value, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")


def encode(
    payload: Mapping[str, Any],
    key: str | bytes,
    alg: str = "HS256",
    headers: Mapping[str, Any] | None = None,
) -> str:
    """Signs ``payload`` and returns the token text.

    Args:
        payload: claims to carry. Values must be JSON serialisable.
        key: the shared secret.
        alg: one of HS256, HS384, HS512.
        headers: extra header fields to merge in, for example a kid.

    Raises:
        ValueError: for an unknown algorithm or a payload that is not JSON.
    """
    if alg not in algorithms.SUPPORTED:
        raise ValueError(f"unsupported algorithm: {alg!r}; use one of {algorithms.SUPPORTED}")

    header: dict[str, Any] = {"alg": alg, "typ": "JWT"}
    if headers:
        for name, value in headers.items():
            if name.lower() == "alg":
                raise ValueError("alg is set by the alg argument, not headers")
            header[name] = value

    signing_input = f"{_b64e(_json_bytes(header))}.{_b64e(_json_bytes(payload))}"
    signature = algorithms.sign(alg, _as_bytes(key), signing_input.encode("ascii"))
    return f"{signing_input}.{_b64e(signature)}"


def decode(
    token: str,
    key: str | bytes,
    algorithms_allowed: Iterable[str] = algorithms.SUPPORTED,
    *,
    audience: str | Iterable[str] | None = None,
    issuer: str | None = None,
    leeway: int = 0,
    now: int | None = None,
    verify_exp: bool = True,
    verify_nbf: bool = True,
) -> dict[str, Any]:
    """Verifies ``token`` and returns its claims.

    Args:
        token: the compact serialisation.
        key: the shared secret.
        algorithms_allowed: which header algorithms are acceptable. A token
            naming anything else is rejected, which is what stops an attacker
            choosing the algorithm for you.
        audience: required audience, or list of acceptable audiences.
        issuer: required issuer.
        leeway: seconds of clock skew to tolerate on exp, nbf and iat.
        now: override the current time, for tests.
        verify_exp: set False to accept expired tokens (for inspection only).
        verify_nbf: set False to ignore not-before.

    Raises:
        InvalidToken: on any failure; the subclass says which.
    """
    allowed = tuple(algorithms_allowed)
    if not allowed:
        raise ValueError("algorithms_allowed must not be empty")

    header, payload, signing_input, signature = _split(token)

    alg = header.get("alg")
    if not isinstance(alg, str):
        raise UnsupportedAlgorithm("token header has no alg")
    if alg.lower() == "none":
        # The classic attack: set alg to none and drop the signature. Rejecting
        # it by name means an empty allowed list cannot let it through.
        raise UnsupportedAlgorithm("alg 'none' is never accepted")
    if alg not in allowed:
        raise UnsupportedAlgorithm(f"algorithm {alg!r} is not in the allowed list")

    if not algorithms.verify(alg, _as_bytes(key), signing_input, signature):
        raise InvalidSignature("signature does not match")

    # Signature first, claims second: never act on claims from an unverified
    # token, and never leak whether a claim was valid to someone who cannot sign.
    _check_claims(
        payload,
        audience=audience,
        issuer=issuer,
        leeway=leeway,
        now=int(time.time()) if now is None else now,
        verify_exp=verify_exp,
        verify_nbf=verify_nbf,
    )
    return payload


def inspect(token: str) -> dict[str, Any]:
    """Decodes a token WITHOUT verifying it.

    Useful for looking at a token you already trust, such as one you just
    signed, or for showing what a suspicious token claims. Never use the result
    to make an access decision.
    """
    header, payload, _, _ = _split(token)
    return {"header": header, "payload": payload}


def _split(token: str) -> tuple[dict[str, Any], dict[str, Any], bytes, bytes]:
    if not isinstance(token, str):
        raise MalformedToken("token must be text")
    parts = token.split(".")
    if len(parts) != 3:
        raise MalformedToken(f"token has {len(parts)} segments, expected 3")
    header_b64, payload_b64, signature_b64 = parts
    try:
        header = _load_json(base64url.decode(header_b64), "header")
        payload = _load_json(base64url.decode(payload_b64), "payload")
        signature = base64url.decode(signature_b64)
    except ValueError as exc:
        raise MalformedToken(str(exc)) from exc
    if not isinstance(header, dict):
        raise MalformedToken("header is not a JSON object")
    if not isinstance(payload, dict):
        raise MalformedToken("payload is not a JSON object")
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    return header, payload, signing_input, signature


def _load_json(raw: bytes, what: str) -> Any:
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise MalformedToken(f"{what} is not valid JSON: {exc}") from exc


def _as_bytes(key: str | bytes) -> bytes:
    if isinstance(key, str):
        return key.encode("utf-8")
    if isinstance(key, bytes):
        return key
    raise TypeError("key must be str or bytes")


def _check_claims(
    payload: Mapping[str, Any],
    *,
    audience: str | Iterable[str] | None,
    issuer: str | None,
    leeway: int,
    now: int,
    verify_exp: bool,
    verify_nbf: bool,
) -> None:
    for name in _NUMERIC_CLAIMS:
        if name in payload and not isinstance(payload[name], (int, float)):
            raise InvalidClaim(f"{name} must be a number, got {type(payload[name]).__name__}")
        if isinstance(payload.get(name), float) and payload[name] != int(payload[name]):
            raise InvalidClaim(f"{name} must be a whole number of seconds")

    if verify_exp and "exp" in payload:
        if now >= int(payload["exp"]) + leeway:
            raise ExpiredToken(f"token expired at {int(payload['exp'])}, now is {now}")

    if verify_nbf and "nbf" in payload:
        if now + leeway < int(payload["nbf"]):
            raise NotYetValid(f"token not valid until {int(payload['nbf'])}, now is {now}")

    if "iat" in payload and now + leeway < int(payload["iat"]):
        # A token issued in the future is not a clock skew problem to tolerate
        # silently; it usually means a wrong clock or a replayed token.
        raise InvalidClaim(f"iat is in the future: {int(payload['iat'])}, now is {now}")

    if issuer is not None:
        if payload.get("iss") != issuer:
            raise InvalidClaim(f"issuer {payload.get('iss')!r} does not match {issuer!r}")

    if audience is not None:
        want = [audience] if isinstance(audience, str) else list(audience)
        got = payload.get("aud")
        got_list = [got] if isinstance(got, str) else got
        if not isinstance(got_list, list) or not any(a in want for a in got_list):
            raise InvalidClaim(f"audience {got!r} does not include any of {want!r}")
