"""tests/run_local.py: the runner that runs the test files several at a time, on this machine."""

from __future__ import annotations

import contextlib
import io
import tempfile
import unittest
from pathlib import Path

import support  # noqa: F401  (sets up the import path)
import run_local
from run_local import Result


def result(name, passed, tests=3, skipped=0, output="the output"):
    return Result(name, passed, tests, skipped, 1.0, output)


def run_main(*arguments):
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        try:
            code = run_local.main(list(arguments))
        except SystemExit as stop:
            code = stop.code
    return code, out.getvalue()


class WhichFilesRun(unittest.TestCase):
    def test_the_files_are_the_test_files_of_the_folder_in_order(self):
        with tempfile.TemporaryDirectory() as folder:
            for name in ("test_b.py", "test_a.py", "support.py", "test_notes.txt", "run_local.py"):
                Path(folder, name).write_text("", encoding="ascii")
            Path(folder, "test_folder.py").mkdir()
            self.assertEqual(run_local.test_files(Path(folder)), ["test_a.py", "test_b.py"])

    def test_this_file_is_one_of_them(self):
        self.assertIn("test_run_local.py", run_local.test_files())

    def test_words_choose_files_by_a_part_of_the_name(self):
        names = ["test_cli.py", "test_policy.py", "test_policy_sections.py"]
        self.assertEqual(run_local.chosen(names, []), names)
        self.assertEqual(run_local.chosen(names, ["POLICY"]), names[1:])
        self.assertEqual(run_local.chosen(names, ["cli", "sections"]), [names[0], names[2]])
        self.assertEqual(run_local.chosen(names, ["nothing"]), [])

    def test_half_of_the_processors_and_at_least_one(self):
        self.assertEqual([run_local.default_jobs(count) for count in (None, 1, 2, 8, 9)], [1, 1, 1, 4, 4])


class WhatARunSays(unittest.TestCase):
    def test_the_counts_are_read_from_the_last_lines(self):
        self.assertEqual(run_local.read_counts("...\nRan 12 tests in 0.5s\n\nOK\n"), (12, 0))
        self.assertEqual(run_local.read_counts("Ran 1 test in 0.5s\n\nOK (skipped=1)\n"), (1, 1))
        self.assertEqual(run_local.read_counts("Ran 9 tests in 2s\n\nFAILED (failures=1, errors=2, skipped=4)\n"),
                         (9, 4))
        self.assertEqual(run_local.read_counts("Traceback (most recent call last):\n"), (0, 0))

    def test_long_output_keeps_its_end(self):
        text = "\n".join(f"line {number}" for number in range(100))
        shown = run_local.last_lines(text, limit=10)
        self.assertEqual(shown.splitlines()[0], "... 90 lines left out ...")
        self.assertEqual(shown.splitlines()[-1], "line 99")
        self.assertEqual(run_local.last_lines("one\ntwo\n", limit=10), "one\ntwo")

    def test_every_file_passed(self):
        lines, status = run_local.summary([result("test_a.py", True), result("test_b.py", True, skipped=2)], {}, 9.4)
        self.assertEqual(status, 0)
        self.assertEqual(lines[-2:], ["2 files, 6 tests, 2 skipped, in 9 seconds.", "Every file passed."])

    def test_a_file_that_passes_alone_is_named_and_does_not_fail_the_run(self):
        first = [result("test_a.py", True), result("test_b.py", False, tests=3, output="it was slow")]
        lines, status = run_local.summary(first, {"test_b.py": result("test_b.py", True, tests=4)}, 5)
        self.assertEqual(status, 0)
        text = "\n".join(lines)
        self.assertIn("test_b.py: failed with the others, passed alone", text)
        self.assertIn("it was slow", text)
        self.assertIn("2 files, 7 tests, 0 skipped", text)
        self.assertIn("Passed only alone: test_b.py", text)
        self.assertIn("Every file passed.", text)

    def test_a_file_that_fails_alone_fails_the_run_and_its_output_is_shown(self):
        first = [result("test_a.py", False, output="first output")]
        lines, status = run_local.summary(first, {"test_a.py": result("test_a.py", False, output="second output")}, 5)
        self.assertEqual(status, 1)
        text = "\n".join(lines)
        self.assertIn("test_a.py: FAILED, also alone", text)
        self.assertIn("second output", text)
        self.assertNotIn("first output", text)
        self.assertEqual(lines[-1], "FAILED: test_a.py")
        self.assertNotIn("Every file passed.", text)


class TheCommand(unittest.TestCase):
    def test_list_names_the_chosen_files_and_runs_nothing(self):
        code, out = run_main("--list", "run_local")
        self.assertEqual((code, out), (0, "test_run_local.py\n"))

    def test_no_file_chosen_is_an_error(self):
        code, out = run_main("no_such_test_file_name")
        self.assertEqual(code, 2)
        self.assertIn("no test file has a name with: no_such_test_file_name", out)

    def test_wrong_numbers_are_refused(self):
        self.assertEqual(run_main("--jobs", "0", "--list")[0], 2)
        self.assertEqual(run_main("--timeout", "0", "--list")[0], 2)

    def test_one_file_runs_in_a_process_of_its_own_and_passes(self):
        ran = run_local.run_file("test_stderr_lines.py", timeout=600)
        self.assertTrue(ran.passed, ran.output)
        self.assertGreater(ran.tests, 0)

    def test_a_file_that_matches_nothing_did_not_pass(self):
        ran = run_local.run_file("test_no_such_file_at_all.py", timeout=600)
        self.assertFalse(ran.passed)
        self.assertEqual(ran.tests, 0)

    def test_a_file_that_takes_too_long_is_stopped_and_did_not_pass(self):
        ran = run_local.run_file("test_stderr_lines.py", timeout=0.01)
        self.assertFalse(ran.passed)
        self.assertIn("stopped after", ran.output)


if __name__ == "__main__":
    unittest.main()
