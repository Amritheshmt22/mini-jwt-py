"""The HMAC algorithms JWS defines, and constant-time signature comparison.

Only the HMAC family is implemented, deliberately. RSA and ECDSA signatures need
key parsing and a big-integer library, and a half-correct implementation of
either is worse than not having it. ``none`` is not implemented either, and is
rejected by name in ``token.decode``.
"""

import hashlib
import hmac

# name -> (hashlib constructor, HMAC key length in bytes)
ALGORITHMS = {
    "HS256": (hashlib.sha256, 32),
    "HS384": (hashlib.sha384, 48),
    "HS512": (hashlib.sha512, 64),
}

SUPPORTED = tuple(ALGORITHMS)


def sign(alg: str, key: bytes, signing_input: bytes) -> bytes:
    """Returns the raw signature bytes for ``signing_input``.

    Raises:
        ValueError: for an unknown algorithm.
    """
    if alg not in ALGORITHMS:
        raise ValueError(f"unsupported algorithm: {alg!r}")
    digest, _ = ALGORITHMS[alg]
    return hmac.new(key, signing_input, digest).digest()


def verify(alg: str, key: bytes, signing_input: bytes, signature: bytes) -> bool:
    """Checks a signature in constant time.

    ``hmac.compare_digest`` is used rather than ``==`` because a byte-by-byte
    comparison returns as soon as two bytes differ, and the time it takes leaks
    how many leading bytes were correct. With enough attempts that leak is enough
    to forge a signature one byte at a time.
    """
    if alg not in ALGORITHMS:
        return False
    expected = sign(alg, key, signing_input)
    return hmac.compare_digest(expected, signature)


def minimum_key_length(alg: str) -> int:
    """The key length RFC 7518 recommends for an algorithm, in bytes."""
    if alg not in ALGORITHMS:
        raise ValueError(f"unsupported algorithm: {alg!r}")
    return ALGORITHMS[alg][1]
