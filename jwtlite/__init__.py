"""jwtlite: JSON Web Tokens with HMAC, written from scratch on the standard library.

    >>> import jwtlite
    >>> token = jwtlite.encode({"sub": "42", "exp": 1900000000}, "secret")
    >>> jwtlite.decode(token, "secret")["sub"]
    '42'
"""

from .errors import (
    ExpiredToken,
    InvalidClaim,
    InvalidSignature,
    InvalidToken,
    MalformedToken,
    NotYetValid,
    UnsupportedAlgorithm,
)
from .token import decode, encode, inspect

__all__ = [
    "encode",
    "decode",
    "inspect",
    "InvalidToken",
    "MalformedToken",
    "InvalidSignature",
    "UnsupportedAlgorithm",
    "ExpiredToken",
    "NotYetValid",
    "InvalidClaim",
]

__version__ = "1.0.0"
