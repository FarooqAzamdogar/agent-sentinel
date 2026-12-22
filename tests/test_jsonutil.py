"""Strict JSON reading shared by the library and the commands (agent_sentinel/jsonutil.py)."""

import json
import subprocess
import sys
import unittest
from pathlib import Path

import support  # noqa: F401
from cli_support import TempFolderTest
from agent_sentinel import Firewall, Policy, PolicyError, jsonutil
from agent_sentinel.cli_common import CommandError, strict_json

ROOT = Path(__file__).resolve().parent.parent

LOOSE = {
    "a repeated key": '{"a": 1, "a": 2}',
    "NaN": '{"a": NaN}',
    "Infinity": '{"a": -Infinity}',
    "a number too large to be one": '{"a": 1e999}',
    "an integer of thousands of digits": '{"a": ' + "9" * 5000 + "}",
}


class NestingBound(unittest.TestCase):
    """The bound on nesting is jsonutil's own (0.61), so it holds where a Python reads deeper (3.14 on Linux)."""

    def test_a_text_nested_past_the_bound_is_refused_as_absurd_nesting(self):
        from unittest import mock

        with mock.patch.object(jsonutil, "MAX_JSON_DEPTH", 5):
            self.assertEqual(jsonutil.loads("[[[[[1]]]]]"), [[[[[1]]]]])
            self.assertEqual(jsonutil.loads(b'{"a":[{"b":[{"c":1}]}]}'), {"a": [{"b": [{"c": 1}]}]})
            for text in ("[[[[[[1]]]]]]", b'{"a":[{"b":[{"c":[]}]}]}'):
                with self.subTest(text=text), self.assertRaises(RecursionError):
                    jsonutil.loads(text)
            with self.assertRaises(CommandError) as caught:
                strict_json("[[[[[[1]]]]]]", "f.json")
            self.assertIn("not valid JSON", str(caught.exception))

    def test_many_brackets_side_by_side_are_not_nesting(self):
        from unittest import mock

        with mock.patch.object(jsonutil, "MAX_JSON_DEPTH", 5):
            self.assertEqual(len(jsonutil.loads("[" + ",".join(["[[1]]"] * 50) + "]")), 50)


class Reading(unittest.TestCase):
    def test_what_python_reads_but_json_does_not_mean_is_refused_everywhere(self):
        for name, text in LOOSE.items():
            with self.subTest(name):
                with self.assertRaises(ValueError):
                    jsonutil.loads(text)
                with self.assertRaises(CommandError):
                    strict_json(text, "x.json")

    def test_plain_json_is_read(self):
        self.assertEqual(jsonutil.loads('{"a": [1, 2.5, -1e2, true, null, "x"]}'),
                         {"a": [1, 2.5, -100.0, True, None, "x"]})

    def test_the_digit_limit_is_the_same_with_or_without_a_sign_and_whatever_the_interpreter_allows(self):
        limit = jsonutil.MAX_INT_DIGITS
        # Python before 3.10.7 has no limit of its own, and it can be turned off; the count here must not need it.
        previous = sys.get_int_max_str_digits() if hasattr(sys, "get_int_max_str_digits") else None
        if previous is not None:
            sys.set_int_max_str_digits(0)
        try:
            for sign in ("", "-"):
                with self.subTest(sign=sign):
                    self.assertEqual(jsonutil.loads(sign + "7" * limit), int(sign + "7" * limit))
                    for digits in (limit + 1, limit + 2):
                        with self.assertRaisesRegex(ValueError, f"a number with more than {limit} digits"):
                            jsonutil.loads(sign + "7" * digits)
        finally:
            if previous is not None:
                sys.set_int_max_str_digits(previous)

    def test_a_repeated_key_names_the_key(self):
        with self.assertRaises(jsonutil.RepeatedKeyError) as caught:
            jsonutil.loads('{"run_shell": "block", "run_shell": "allow"}')
        self.assertEqual(caught.exception.key, "run_shell")
        self.assertIn("appears twice", str(caught.exception))


def loads_with_comments(text):
    """What config_file and repo_scan do with a file that may have comments."""
    return jsonutil.loads(jsonutil.without_comments(text))


class JsonWithComments(unittest.TestCase):
    """without_comments, as config_file and repo_scan use it: JSONC as VS Code writes it, and nothing more."""

    def test_comments_and_trailing_commas_are_read_and_the_text_keeps_its_length_and_lines(self):
        text = '{\r\n  // one\n  "a": [1, 2, /* two\n lines */ ], // three\n  "b": {"c": null,},\n}\n'
        plain = jsonutil.without_comments(text)
        self.assertEqual(len(plain), len(text))
        self.assertEqual([at for at, char in enumerate(plain) if char in "\r\n"],
                         [at for at, char in enumerate(text) if char in "\r\n"])
        self.assertEqual(plain.index('"b"'), text.index('"b"'))
        self.assertEqual(loads_with_comments(text), {"a": [1, 2], "b": {"c": None}})

    def test_plain_json_is_left_as_it_is(self):
        for text in ('{"a": [1, 2.5, true, null, "x"]}', "[]", "", '"a // b /* c */ d,]"', '{"a\\"//": "\\\\"}'):
            with self.subTest(text=text):
                self.assertEqual(jsonutil.without_comments(text), text)

    def test_nothing_else_is_forgiven(self):
        for text in ('{"a": 1, "a": 2}', '{"a": NaN}', "[,]", "[1,,]", "{,}", '{"a":,}', "[1 2]", "{'a': 1}",
                     "[1] # x", "[1] /* open", "[1] /", "/ / x\n[1]", '{"a": 1e999}', '["open]', "// only"):
            with self.subTest(text=text):
                with self.assertRaises(ValueError):
                    loads_with_comments(text)

    def test_a_line_comment_with_a_doubtful_line_end_in_it_is_not_read(self):
        # Readers do not agree whether these end a line. One that ends the comment at U+2028 reads "b";
        # this one read it as comment, so the same file held a server for a client and none for doctor.
        texts = [text for end in ("\u2028", "\u2029", "\x85", "\x0b", "\x0c")  # separators, NEL, VT, FF
                 for text in ('{"a": 1, // note' + end + '"b": 2\n}', '{"a": 1 // note' + end + '\n}',
                              '{"a": 1} // note' + end, "//" + end + "\n[1]")]
        # A carriage return with no line feed after it: the line end of old Mac files, and of nothing else.
        texts += ['{"a": 1, // note\r"b": 2\n}', '{"a": 1} // note\r', "// x\r[1]", '{"a": 1 // x\r\r\n}']
        for text in texts:
            with self.subTest(text=text):
                with self.assertRaises(ValueError):
                    jsonutil.without_comments(text)
                with self.assertRaises(ValueError):
                    loads_with_comments(text)

    def test_the_line_ends_every_reader_agrees_on_end_a_line_comment(self):
        self.assertEqual(loads_with_comments('{"a": 1, // x\n"b": 2 // y\r\n} // z'), {"a": 1, "b": 2})
        self.assertEqual(loads_with_comments('{"a": 1 // x\r\n}\r\n'), {"a": 1})

    def test_a_doubtful_line_end_elsewhere_is_what_it_was(self):
        # In a string and in a block comment nothing is in doubt; between values it is no white space of JSON.
        self.assertEqual(loads_with_comments('{"a": "x\u2028y" /* a\u2028b\x0c\rc */}'), {"a": "x\u2028y"})
        for text in ('{"a": 1,\u2028"b": 2}', '[1]\x0c', '[1,\x85 2]'):
            with self.subTest(text=text):
                with self.assertRaises(ValueError):
                    loads_with_comments(text)

    def test_a_megabyte_of_doubtful_line_ends_is_refused_fast(self):
        import time

        started = time.monotonic()
        for text in ("// " + "\u2028" * 1_000_000 + "\n{}", "[" + "//\r\n" * 250_000 + "1]"):
            try:
                loads_with_comments(text)
            except ValueError:
                pass
        self.assertLess(time.monotonic() - started, support.time_limit(10))

    def test_a_comment_inside_a_string_is_text(self):
        self.assertEqual(loads_with_comments('["a // b", "/* c */", "d\\\\", "e\\",]"] // f'),
                         ["a // b", "/* c */", "d\\", 'e",]'])


class EveryReaderIsStrict(TempFolderTest):
    def test_a_policy_with_nan_or_a_huge_number_does_not_load(self):
        for name, text in LOOSE.items():
            path = self.write("policy.json", '{"default": "block", "limits": ' + text + "}")
            with self.subTest(name), self.assertRaises(PolicyError):
                Policy.from_file(path)


class TheAuditLogIsAlwaysJson(TempFolderTest):
    def test_nan_or_infinity_in_a_call_never_makes_a_line_that_is_not_json(self):
        audit = self.folder / "audit.jsonl"
        firewall = Firewall(Policy.from_dict({"default": "allow"}), audit_path=audit)
        firewall.check_call("measure", {"value": float("nan"), "limit": float("inf"), "unit": "cm"})

        def refuse(name):
            raise ValueError(name)

        start, line = audit.read_text(encoding="utf-8").splitlines()  # the new log's chain_start, then the call
        self.assertEqual(json.loads(start, parse_constant=refuse)["event"], "chain_start")
        record = json.loads(line, parse_constant=refuse)  # strict: NaN or Infinity would raise
        self.assertEqual(record["args"], "[arguments not logged: they hold NaN or Infinity, which JSON cannot hold]")
        self.assertEqual(record["tool"], "measure")


class TheLibraryDoesNotLoadTheCommandLine(unittest.TestCase):
    def loaded_by_importing_the_package(self):
        """Every module `import agent_sentinel` adds, in an interpreter of its own."""
        code = ("import sys; sys.path.insert(0, sys.argv[1]); before = set(sys.modules); import agent_sentinel; "
                "print(' '.join(sorted(set(sys.modules) - before)))")
        return subprocess.run([sys.executable, "-I", "-c", code, str(ROOT)], capture_output=True, text=True,
                              timeout=60, check=True).stdout.split()

    def test_importing_the_package_loads_no_command_module(self):
        loaded = self.loaded_by_importing_the_package()
        for module in ("agent_sentinel.cli_common", "argparse", "subprocess", "shlex", "textwrap"):
            with self.subTest(module=module):
                self.assertNotIn(module, loaded)

    def test_importing_the_package_loads_nothing_that_reaches_a_command_module(self):
        """The modules above are not imported on this system; these two would import them on another.

        On Linux with Python 3.10, uuid imports platform (the fast path for a
        known system came later) and platform of that version imports
        subprocess at its top, so a library that imports uuid pays for the
        command-line machinery there while this system shows nothing. Keeping
        both of them out holds the rule wherever the tests run.
        """
        loaded = self.loaded_by_importing_the_package()
        for module in ("uuid", "platform"):
            with self.subTest(module=module):
                self.assertNotIn(module, loaded)

    def test_a_uuid_argument_is_still_read_as_text_although_the_package_imports_no_uuid(self):
        """Leaving uuid out must not stop the firewall from reading a UUID a caller sends.

        Run where the package is imported first and uuid afterwards, as a
        program that embeds the library does: the type is found where that
        program's own import left it.
        """
        code = ("import sys; sys.path.insert(0, sys.argv[1]);"
                "from agent_sentinel.textutil import normalised_arguments;"
                "import uuid;"
                "print(normalised_arguments({'id': uuid.UUID(int=1)})['id'])")
        written = subprocess.run([sys.executable, "-I", "-c", code, str(ROOT)], capture_output=True, text=True,
                                 timeout=60, check=True).stdout.strip()
        self.assertEqual(written, "00000000-0000-0000-0000-000000000001")

    def test_a_decimal_argument_is_still_read_as_text_although_the_package_imports_no_decimal(self):
        """decimal is left out for the hook's start; a Decimal a caller sends is read as its text all the same."""
        self.assertNotIn("decimal", self.loaded_by_importing_the_package())
        code = ("import sys; sys.path.insert(0, sys.argv[1]);"
                "from agent_sentinel.textutil import normalised_arguments;"
                "import decimal;"
                "print(normalised_arguments({'money': decimal.Decimal('12.50')})['money'])")
        written = subprocess.run([sys.executable, "-I", "-c", code, str(ROOT)], capture_output=True, text=True,
                                 timeout=60, check=True).stdout.strip()
        self.assertEqual(written, "12.50")


if __name__ == "__main__":
    unittest.main()
