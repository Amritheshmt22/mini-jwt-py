"""base64url encoding without padding, as RFC 7515 requires.

The standard library's b64decode is lenient in ways that matter for a security
primitive: it ignores characters it does not recognise and accepts missing
padding. A token with a stray character should be rejected, not silently
repaired, so decoding here validates the alphabet and the length itself.
"""

import base64
import re

# base64url alphabet only: A-Z a-z 0-9 - _ , with no padding.
_VALID = re.compile(r"\A[A-Za-z0-9_-]*\Z")


def encode(raw: bytes) -> str:
    """Encodes bytes as unpadded base64url text."""
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def decode(text: str) -> bytes:
    """Decodes unpadded base64url text, rejecting anything outside the alphabet.

    Raises:
        ValueError: if the text contains a character outside the base64url
            alphabet, or has a length that cannot come from base64.
    """
    if not isinstance(text, str):
        raise ValueError("base64url input must be text")
    if not _VALID.match(text):
        raise ValueError("base64url input contains characters outside the alphabet")
    # A base64 string of length 1 mod 4 is impossible; padding is restored below.
    if len(text) % 4 == 1:
        raise ValueError("base64url input has an impossible length")
    padded = text + "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))
