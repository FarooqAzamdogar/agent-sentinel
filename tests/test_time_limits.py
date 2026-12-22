"""support.time_limit: the time limits of the tests, stretched for a slow or a busy machine and no further."""

import os
import re
import unittest
from pathlib import Path
from unittest import mock

import support
from support import MAX_TIME_FACTOR, REFERENCE_SECONDS, TIME_FACTOR_VARIABLE, time_factor, time_limit

TESTS = Path(__file__).resolve().parent
# A time limit written as a bare number: `assertLess(time.perf_counter() - started, 5)`.
BARE_LIMIT = re.compile(r"assertLess(?:Equal)?\(time\.(?:perf_counter|monotonic|time)\(\) - \w+, "
                        r"(?:\d+(?:\.\d+)?|[A-Za-z_.]*LIMIT_SECONDS)\)")


class TheFactor(unittest.TestCase):
    def test_a_machine_as_fast_as_the_reference_or_faster_keeps_the_written_limits(self):
        for seconds in (REFERENCE_SECONDS, REFERENCE_SECONDS / 10, 0.0):
            with self.subTest(seconds=seconds):
                self.assertEqual(time_factor(lambda: seconds, given=""), 1.0)

    def test_a_slower_machine_gets_as_much_more_time_as_it_is_slower(self):
        self.assertAlmostEqual(time_factor(lambda: REFERENCE_SECONDS * 2.5, given=""), 2.5)

    def test_no_machine_gets_more_than_the_most(self):
        self.assertEqual(time_factor(lambda: REFERENCE_SECONDS * 1_000, given=""), MAX_TIME_FACTOR)
        self.assertEqual(time_factor(lambda: float("inf"), given=""), MAX_TIME_FACTOR)

    def test_the_least_of_three_runs_counts(self):
        runs = iter([REFERENCE_SECONDS * 3, REFERENCE_SECONDS * 1.5, REFERENCE_SECONDS * 9])
        self.assertAlmostEqual(time_factor(lambda: next(runs), given=""), 1.5)
        self.assertEqual(list(runs), [])

    def test_a_number_in_the_variable_is_used_within_the_same_bounds_and_nothing_is_measured(self):
        def measured():
            raise AssertionError("measured")

        for text, factor in (("2", 2.0), (" 1.5 ", 1.5), ("0.1", 1.0), ("-3", 1.0), ("100", MAX_TIME_FACTOR),
                             ("inf", MAX_TIME_FACTOR), ("nan", 1.0)):
            with self.subTest(text=text):
                self.assertEqual(time_factor(measured, given=text), factor)

    def test_anything_else_in_the_variable_is_passed_over(self):
        for text in ("", "fast", "2x", "1,5"):
            with self.subTest(text=text):
                self.assertEqual(time_factor(lambda: REFERENCE_SECONDS * 2, given=text), 2.0)

    def test_the_variable_is_read_from_the_environment(self):
        with mock.patch.dict(os.environ, {TIME_FACTOR_VARIABLE: "3"}):
            self.assertEqual(time_factor(), 3.0)

    def test_the_piece_of_work_is_small(self):
        self.assertLess(support._piece_of_work(), 2.0)


class TheLimit(unittest.TestCase):
    def setUp(self):
        saved = list(support._MEASURED)
        self.addCleanup(lambda: support._MEASURED.__setitem__(slice(None), saved))
        support._MEASURED[:] = [0.0, 0.0]

    def test_a_limit_is_the_written_one_times_the_factor(self):
        with mock.patch.dict(os.environ, {TIME_FACTOR_VARIABLE: "2"}):
            self.assertEqual(time_limit(5), 10.0)
            self.assertEqual(time_limit(0.5), 1.0)

    def test_the_machine_is_not_measured_again_for_every_limit(self):
        with mock.patch.object(support, "time_factor", side_effect=[2.0, 3.0]) as measured:
            self.assertEqual([time_limit(1), time_limit(1), time_limit(4)], [2.0, 2.0, 8.0])
            self.assertEqual(measured.call_count, 1)
            support._MEASURED[1] -= support.MEASURE_EVERY + 1  # as if that was a while ago
            self.assertEqual(time_limit(1), 3.0)

    def test_it_is_never_less_than_the_written_limit(self):
        with mock.patch.dict(os.environ, {TIME_FACTOR_VARIABLE: ""}):
            self.assertGreaterEqual(time_limit(5), 5)
            self.assertLessEqual(time_limit(5), 5 * MAX_TIME_FACTOR)


class TheTestsUseIt(unittest.TestCase):
    def test_no_test_holds_work_to_a_bare_number_of_seconds(self):
        bare = [f"{path.name}:{number}" for path in sorted(TESTS.glob("test_*.py")) if path.name != Path(__file__).name
                for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1)
                if BARE_LIMIT.search(line)]
        self.assertEqual(bare, [], "write the limit as support.time_limit(SECONDS)")


if __name__ == "__main__":
    unittest.main()
