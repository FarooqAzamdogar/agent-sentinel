"""The requirements in ARCHITECTURE.md (sections 9 and 10) are traceable to the tests (0.72).

Every row of a requirements table starts with "| FR-n" or "| NFR-n", and its last column names the test
modules that verify it, in backticks. This test checks that every ID is unique and that the FR numbers have no
gap, that every requirement names at least one test module, that every module named exists, and that every
tests/test_*.py module is named by some requirement, so a new test module comes with the requirement it
verifies. "CI matrix" (NFR-8: the full suite on Linux, Windows and macOS) is the one name that is not a module.
"""

import re
import unittest

from support import ROOT

ARCHITECTURE = ROOT / "ARCHITECTURE.md"
NOT_A_MODULE = {"CI matrix"}
ROW = re.compile(r"^\| (N?FR-\d+)\b")


def requirements():
    """{id: [the names in the row's last column]}, and the IDs in the order they appear."""
    found, order = {}, []
    for line in ARCHITECTURE.read_text(encoding="utf-8").splitlines():
        match = ROW.match(line)
        if not match:
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        order.append(match.group(1))
        found[match.group(1)] = re.findall(r"`([^`]+)`", cells[-1])
    return found, order


class Traceability(unittest.TestCase):
    def setUp(self):
        self.found, self.order = requirements()

    def test_ids_are_unique_and_the_numbers_have_no_gap(self):
        self.assertEqual(len(self.order), len(set(self.order)), "an ID is used twice")
        for prefix in ("FR", "NFR"):
            numbers = sorted(int(name.split("-")[1]) for name in self.order if name.split("-")[0] == prefix)
            self.assertTrue(numbers, prefix)
            self.assertEqual(numbers, list(range(1, len(numbers) + 1)), f"the {prefix} numbers have a gap")

    def test_every_row_of_the_requirement_tables_is_read(self):
        """A row written slightly wrong ("|FR-79", "| FR79") would be skipped by the others: none may be."""
        text = ARCHITECTURE.read_text(encoding="utf-8")
        start, end = text.index("\n## 9. "), text.index("\n## 11. ")
        rows = [line for line in text[start:end].splitlines() if line.startswith("|")]
        self.assertTrue(rows)
        for line in rows:
            if line.startswith(("| ID |", "|---")):
                continue
            with self.subTest(row=line[:60]):
                self.assertRegex(line, ROW)
        self.assertEqual(sum(1 for line in rows if ROW.match(line)), len(self.order))

    def test_every_requirement_names_a_test(self):
        for name, tests in self.found.items():
            with self.subTest(requirement=name):
                self.assertTrue(tests, f"{name} names no test module")

    def test_every_named_module_exists(self):
        for name, tests in self.found.items():
            for test in tests:
                if test in NOT_A_MODULE:
                    continue
                with self.subTest(requirement=name, test=test):
                    self.assertRegex(test, r"\Atest_[a-z0-9_]+\Z")
                    self.assertTrue((ROOT / "tests" / f"{test}.py").is_file(), f"{name}: no tests/{test}.py")

    def test_every_test_module_verifies_a_requirement(self):
        named = {test for tests in self.found.values() for test in tests}
        for path in sorted((ROOT / "tests").glob("test_*.py")):
            with self.subTest(module=path.stem):
                self.assertIn(path.stem, named, f"tests/{path.name} is named by no requirement in ARCHITECTURE.md")


if __name__ == "__main__":
    unittest.main()
