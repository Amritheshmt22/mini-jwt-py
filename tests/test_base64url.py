import unittest

from jwtlite import base64url


class TestEncode(unittest.TestCase):
    def test_no_padding_is_emitted(self):
        for raw in (b"", b"a", b"ab", b"abc", b"abcd"):
            self.assertNotIn("=", base64url.encode(raw))

    def test_uses_url_safe_alphabet(self):
        # 0xfb 0xff produce + and / in standard base64.
        self.assertEqual(base64url.encode(b"\xfb\xff"), "-_8")

    def test_known_values(self):
        self.assertEqual(base64url.encode(b"hello"), "aGVsbG8")
        self.assertEqual(base64url.encode(b"\x00\x00\x00"), "AAAA")


class TestDecode(unittest.TestCase):
    def test_round_trip(self):
        for raw in (b"", b"a", b"ab", b"abc", b"\x00\xff\x10", bytes(range(256))):
            self.assertEqual(base64url.decode(base64url.encode(raw)), raw)

    def test_rejects_standard_base64_characters(self):
        # '+' and '/' belong to standard base64 and must not be accepted here.
        with self.assertRaises(ValueError):
            base64url.decode("a+b/")
        with self.assertRaises(ValueError):
            base64url.decode("aGVsbG8=")

    def test_rejects_impossible_length(self):
        with self.assertRaises(ValueError):
            base64url.decode("a")

    def test_rejects_non_text(self):
        with self.assertRaises(ValueError):
            base64url.decode(b"aGVsbG8")  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
