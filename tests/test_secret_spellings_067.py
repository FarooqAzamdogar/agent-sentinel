"""The secret guard's spellings of 0.62 and 0.63, made harder to slip past (0.67).

Each case below was a way past the guard that a review reproduced on 0.66: a PuTTY key shown by a tool
(a diff, `cat -n`, trailing blanks) of which only the first line was redacted; decimal codes with another
separator than ","; a token cut into more than two pieces, or after 256 ordinary breaks; a reversed token
after 64 KiB of padding, or with a short start; a Docker config's long "auth" and its tokens. And one false
refusal: a hex digest followed by "ipad" read as a reversed Databricks token.

Fake keys are built from two halves, so that no whole one stands in the repository.
"""

from __future__ import annotations

import base64
import hashlib
import json
import random
import string
import textwrap
import time
import unittest

import support  # noqa: F401  (sets up the import path, and time_limit)

from agent_sentinel import leaks, textutil

RANDOM = random.Random(67)


def generated(size: int, alphabet: str = string.ascii_letters + string.digits) -> str:
    return "".join(RANDOM.choice(alphabet) for _ in range(size))


GITHUB = "gh" + "p_" + generated(36)
FINE_GRAINED = "github" + "_pat_" + generated(22) + "_" + generated(59)


def found(text: str) -> list[str]:
    return leaks.find_secrets(text)


class APuTTYKeyAsToolsShowIt(unittest.TestCase):
    PRIVATE = [generated(64, string.ascii_letters + string.digits + "+/") for _ in range(5)] + [generated(40)]
    KEY = ("PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nComment: key\nPublic-Lines: 2\n"
           + generated(64) + "\n" + generated(20) + "\nPrivate-Lines: 6\n" + "\n".join(PRIVATE)
           + "\nPrivate-MAC: " + "ab" * 32 + "\n")

    def readable(self, text: str) -> int:
        return sum(1 for line in self.PRIVATE if line[8:40] in text)

    def test_every_private_line_is_redacted_however_a_tool_showed_the_file(self):
        lines = self.KEY.splitlines()
        shown = {
            "as it is": self.KEY,
            "added in a diff": "\n".join("+" + line for line in lines),
            "a diff's context": "\n".join(" " + line for line in lines),
            "blanks at each end": " \n".join(lines),
            "cat -n": "\n".join(f"{number:6}\t{line}" for number, line in enumerate(lines, 1)),
            "grep -n": "\n".join(f"{number}:{line}" for number, line in enumerate(lines, 1)),
            "indented": "\n".join("    " + line for line in lines),
            "quoted": "\n".join("> " + line for line in lines),
        }
        guard = leaks.SecretGuard()
        for name, text in shown.items():
            with self.subTest(shown=name):
                self.assertEqual(found(text), ["PuTTY private key"])
                redacted, kinds = guard.redact_result(text)
                self.assertIn("PuTTY private key", kinds)
                self.assertEqual(self.readable(redacted), 0, redacted)

    def test_a_long_private_part_is_redacted_whole(self):
        lines = [generated(64) for _ in range(200)]
        text = "Private-Lines: 200\n" + "\n".join(lines) + "\nPrivate-MAC: " + "cd" * 32
        redacted, _ = leaks.SecretGuard().redact_result(text)
        self.assertFalse(any(line[8:40] in redacted for line in lines))

    def test_a_first_line_longer_than_a_key_line_is_no_key(self):
        text = "Private-Lines: 1\n" + generated(80) + "\n"
        self.assertEqual(found(text), [])


class DecimalCodesWithAnySeparator(unittest.TestCase):
    CODES = [str(ord(char)) for char in GITHUB]

    def test_the_separators_a_program_or_a_person_writes(self):
        for name, separator in {"comma": ",", "comma and blank": ", ", "comma and line break": ",\n  ",
                                "blank": " ", "semicolon": ";", "tab": "\t", "line break": "\n",
                                "comma and tab": ",\t"}.items():
            with self.subTest(separator=name):
                self.assertEqual(found("codes = [" + separator.join(self.CODES) + "]"), ["GitHub token"])
        self.assertEqual(found(json.dumps([int(code) for code in self.CODES], indent=2)), ["GitHub token"])

    def test_quotes_leading_zeros_and_a_full_stop_around_the_run(self):
        self.assertEqual(found(",".join(f'"{code}"' for code in self.CODES)), ["GitHub token"])
        self.assertEqual(found(",".join(code.zfill(3) for code in self.CODES)), ["GitHub token"])
        self.assertEqual(found("The codes are " + ",".join(self.CODES) + "."), ["GitHub token"])
        self.assertEqual(found("v." + ",".join(self.CODES)), ["GitHub token"])

    def test_decimal_fractions_are_not_codes(self):
        self.assertEqual(found(",".join(code + ".0" for code in self.CODES)), [])
        self.assertEqual(textutil.written_out("1.5, 2.5, 3.5, 4.5, 5.5, 6.5, 7.5, 8.5, 9.5"), [])

    def test_ordinary_rows_of_numbers_before_the_token_do_not_use_up_the_reading(self):
        decoys = "45,46,47,48,49,50,51,52\n" * 1000
        self.assertEqual(found(decoys + ",".join(self.CODES)), ["GitHub token"])


class ATokenCutIntoPieces(unittest.TestCase):
    @staticmethod
    def wrapped(token: str, width: int) -> str:
        return "\n".join(textwrap.wrap(token, width, break_on_hyphens=False))

    def test_a_token_wrapped_in_many_pieces(self):
        for token, width in ((GITHUB, 20), (GITHUB, 14), (FINE_GRAINED, 20), (FINE_GRAINED, 64)):
            with self.subTest(width=width, token=token[:6]):
                self.assertEqual(found(self.wrapped(token, width)), ["GitHub token"])

    def test_the_breaks_a_cut_may_use(self):
        head, tail = GITHUB[:20], GITHUB[20:]
        for name, text in {"two blanks": f"{head}  {tail}", "a blank line": f"{head}\n\n{tail}",
                           "a carriage return": f"{head}\r{tail}", "a backslash at the end": f"{head}\\\n{tail}",
                           "a quote": f"> {head}\n> {tail}", "strings added": f'"{head}" + "{tail}"',
                           "in a sentence": f"the token is {head}\n{tail} and more words"}.items():
            with self.subTest(cut=name):
                self.assertEqual(found(text), ["GitHub token"])

    def test_short_first_and_last_pieces(self):
        self.assertEqual(found(GITHUB[:11] + "\n" + GITHUB[11:]), ["GitHub token"])
        self.assertEqual(found(GITHUB[:-7] + "\n" + GITHUB[-7:]), ["GitHub token"])

    def test_ordinary_breaks_before_the_token_do_not_use_up_the_reading(self):
        for rows in (256, 5000):
            with self.subTest(rows=rows):
                decoys = "abcdef012345 abcdef012345\n" * rows
                self.assertEqual(found(decoys + GITHUB[:20] + "\n" + GITHUB[20:]), ["GitHub token"])

    def test_a_long_list_of_hashes_and_ids_stays_quick_and_a_token_cut_after_it_is_found(self):
        hashes = " ".join(hashlib.sha256(str(number).encode()).hexdigest() for number in range(20_000))
        ids = "\n".join(f"item{n:08d} value{n * 7:010d} note{n:06d}" for n in range(30_000))
        for name, text in (("hashes", hashes), ("ids", ids)):
            with self.subTest(text=name):
                started = time.perf_counter()
                self.assertEqual(found(text + "\n" + self.wrapped(GITHUB, 14)), ["GitHub token"])
                self.assertLess(time.perf_counter() - started, support.time_limit(10))

    def test_words_are_not_joined_into_a_token(self):
        self.assertEqual(found("internationalization documentation " * 50), [])


class ATokenWrittenBackwards(unittest.TestCase):
    def test_padding_before_it_does_not_hide_it(self):
        self.assertEqual(found("a " * 35_000 + GITHUB[::-1]), ["GitHub token"])

    def test_formats_with_a_short_start(self):
        slack = "xox" + "b-" + "1234567890-1234567890123-" + generated(24)
        hugging_face = "hf" + "_" + generated(34, string.ascii_letters)
        self.assertEqual(found(slack[::-1]), ["Slack token"])
        self.assertEqual(found("x " + hugging_face[::-1] + " y"), ["Hugging Face token"])

    def test_two_reversed_starts_close_together(self):
        self.assertEqual(found(GITHUB[::-1] + " _phg " + GITHUB[::-1]), ["GitHub token"])

    def test_a_digest_before_ipad_is_no_token(self):
        digest = hashlib.md5(b"picture").hexdigest()
        self.assertEqual(found(f"thumbnails/{digest}ipad.png"), [])


class ADockerConfig(unittest.TestCase):
    def test_a_long_auth_value_and_one_on_its_own_line(self):
        long_auth = base64.b64encode(b"AWS:" + b"x" * 600 + b"Q9z" * 400).decode()
        self.assertEqual(found('{"auths": {"x": {"auth": "%s"}}}' % long_auth), ["Docker registry password"])
        short_auth = base64.b64encode(b"user:pa55word9").decode()
        self.assertEqual(found('{"auth":\n  "%s"}' % short_auth), ["Docker registry password"])

    def test_identity_and_registry_tokens(self):
        token = "eyJ" + generated(40)
        for key in ("identitytoken", "registrytoken"):
            with self.subTest(key=key):
                self.assertEqual(found('{"auths": {"x": {"%s": "%s"}}}' % (key, token)), ["Docker registry token"])
        self.assertEqual(found('{"identitytoken": "xxxxxxxxxxxxxxxxxxxxxxxx"}'), [])


if __name__ == "__main__":
    unittest.main()
