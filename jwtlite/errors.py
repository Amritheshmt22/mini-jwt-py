"""The exception types this library raises.

Every failure is a subclass of InvalidToken so a caller can write one
``except InvalidToken`` and still inspect the specific reason when it matters.
"""


class InvalidToken(Exception):
    """Base class for every rejection. Never raised directly."""


class MalformedToken(InvalidToken):
    """The token is not three base64url segments, or a segment is not JSON."""


class InvalidSignature(InvalidToken):
    """The signature does not match the header and payload."""


class UnsupportedAlgorithm(InvalidToken):
    """The header names an algorithm this library will not use."""


class ExpiredToken(InvalidToken):
    """The exp claim is in the past."""


class NotYetValid(InvalidToken):
    """The nbf claim is in the future."""


class InvalidClaim(InvalidToken):
    """A claim is present but wrong: wrong audience, issuer, or type."""
