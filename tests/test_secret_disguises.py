"""Spellings of a secret the guard reads since 0.49: a private key without its header lines, a token in
full-width letters or with invisible characters in it, and a token written out character by character."""

import base64
import time
import unittest

from agent_sentinel import leaks

LETTERS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJ0123456789"
TOKEN = "ghp_" + "".join(LETTERS[(i * 7) % 46] for i in range(36))  # no real token: a pattern of letters
AWS = "AKIA" + "Q3RZT7WXB2MNLK5P"
KEY = "private key"


def body(start_hex, length):
    """base64 of a key structure's fixed first bytes and `length` bytes that are no key."""
    return base64.b64encode(bytes.fromhex(start_hex) + bytes((i * 73 + 41) % 251 for i in range(length))).decode()


BODIES = {
    "OpenSSH": base64.b64encode(b"openssh-key-v1\0" + bytes((i * 73 + 41) % 251 for i in range(300))).decode(),
    "RSA PKCS#8": body("308204bd020100300d06092a864886f70d0101010500048204a7", 1190),
    "RSA PKCS#1": body("308204a30201000282010100", 1180),
    "RSA PKCS#1, 1024 bits": body("3082025c02010002818100", 600),
    "Ed25519": body("302e020100300506032b657004220420", 32),
    "EC SEC 1": body("30770201010420", 114),
    "EC PKCS#8": body("308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b", 107),
}


class KeysWithoutTheirHeaderLines(unittest.TestCase):
    def test_each_kind_of_body_is_a_private_key(self):
        for name, text in BODIES.items():
            wrapped = "\n".join(text[at:at + 64] for at in range(0, len(text), 64))
            for form, written in (("one line", text), ("wrapped", wrapped), ("in JSON", wrapped.replace("\n", "\\n")),
                                  ("in a sentence", f"here it is: {text} - use it")):
                with self.subTest(key=name, form=form):
                    self.assertEqual(leaks.find_secrets(written), [KEY])

    def test_a_certificate_and_a_public_key_are_not(self):
        for name, text in (("public RSA key", body("30820122300d06092a864886f70d01010105000382010f00", 270)),
                           ("certificate", body("308203a130820289a003020102021400", 900)),
                           ("public Ed25519 key", body("302a300506032b6570032100", 32)),
                           ("base64 of text", base64.b64encode(b"MII is how many certificates start. " * 9).decode()),
                           ("a short start", "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC and nothing after it")):
            with self.subTest(text=name):
                self.assertEqual(leaks.find_secrets(text), [])

    def test_the_body_is_redacted_and_the_words_after_it_stay(self):
        text = BODIES["RSA PKCS#8"]
        wrapped = "\n".join(text[at:at + 64] for at in range(0, len(text), 64))
        said = leaks.SecretGuard().redact(f"key:\n{wrapped}\nThanks, and see you tomorrow at the meeting.")
        self.assertEqual(said, "key:\n[redacted private key]\nThanks, and see you tomorrow at the meeting.")

    def test_an_armoured_key_is_still_redacted_once(self):
        text = BODIES["RSA PKCS#8"]
        armoured = f"-----BEGIN PRIVATE KEY-----\n{text}\n-----END PRIVATE KEY-----"
        self.assertEqual(leaks.find_secrets(armoured), [KEY])
        self.assertEqual(leaks.SecretGuard().redact(f"a {armoured} b"), "a [redacted private key] b")


class FoldedSpellings(unittest.TestCase):
    def test_a_token_in_other_letters_of_the_same_look_is_the_token(self):
        full_width = "".join(chr(ord(c) + 0xFEE0) for c in TOKEN)
        monospace = "".join(chr(0x1D68A + ord(c) - 97) if c.islower() else chr(0x1D670 + ord(c) - 65) if c.isupper()
                            else c for c in TOKEN)
        for name, text in (("full-width", full_width), ("mathematical monospace", monospace),
                           ("zero-width space", TOKEN[:4] + "\u200b" + TOKEN[4:]),
                           ("zero-width spaces between all", "\u200b".join(TOKEN)),
                           ("soft hyphen", "\u00ad".join(TOKEN[at:at + 8] for at in range(0, len(TOKEN), 8))),
                           ("word joiner", TOKEN[:10] + "\u2060" + TOKEN[10:])):
            with self.subTest(spelling=name):
                self.assertEqual(leaks.find_secrets(f"the token is {text} ."), ["GitHub token"])

    def test_text_in_another_script_holds_no_token(self):
        for text in ("Привет, это обычный текст без ключей.", "日本語のテキストです。ｇｈｐ は接頭辞です。",
                     "naïve café – déjà vu", "ＡＢＣ１２３"):
            with self.subTest(text=text):
                self.assertEqual(leaks.find_secrets(text), [])


class WrittenOutSpellings(unittest.TestCase):
    def test_a_token_written_character_by_character_is_the_token(self):
        for name, text in (("\\x", "".join("\\x%02x" % ord(c) for c in TOKEN)),
                           ("\\u", "".join("\\u%04x" % ord(c) for c in TOKEN)),
                           ("hex with colons", ":".join("%02x" % ord(c) for c in TOKEN)),
                           ("hex with spaces", " ".join("%02X" % ord(c) for c in TOKEN)),
                           ("0x pairs", ", ".join("0x%02x" % ord(c) for c in TOKEN)),
                           ("quoted-printable", "".join("=%02X" % ord(c) for c in TOKEN)),
                           ("decimal references", "".join("&#%d;" % ord(c) for c in TOKEN)),
                           ("hex references", "".join("&#x%x;" % ord(c) for c in TOKEN)),
                           ("a reference for the first character", "&#103;" + TOKEN[1:])):
            with self.subTest(spelling=name):
                self.assertEqual(leaks.find_secrets(f"x {text} y"), ["GitHub token"])
        self.assertEqual(leaks.find_secrets(":".join("%02x" % ord(c) for c in AWS)), ["AWS access key"])

    def test_ordinary_hex_and_references_hold_nothing(self):
        for text in ("00:1a:2b:3c:4d:5e:6f:70:81:92", "sha256 " + " ".join("%02x" % ((i * 37) % 256) for i in range(32)),
                     "Tom &amp; Jerry &#8212; a classic &#169; 1940", "path C:\\users\\x\\u0041 and \\x41 alone",
                     "=3D=3D=3D=3D=3D=3D=3D=3D a line of signs"):
            with self.subTest(text=text):
                self.assertEqual(leaks.find_secrets(text), [])

    def test_long_hostile_text_stays_quick(self):
        for text in ("&#65;" * 100_000, "41 " * 200_000, "\\x41" * 100_000, "ＡＢ" * 200_000,
                     ("MIIabcIBAAKC" + "A" * 20 + " ") * 20_000, "b3BlbnNzaC1rZXktdjEA" + ("A" * 16 + "\n") * 30_000,
                     "the quick brown fox 12 34 jumps &amp; over " * 20_000):
            with self.subTest(text=text[:16]):
                start = time.process_time()
                leaks.find_secrets(text)
                self.assertLess(time.process_time() - start, 3.0)


if __name__ == "__main__":
    unittest.main()
