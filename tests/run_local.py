"""Run the test suite on this machine, several test files at a time.

    python tests/run_local.py                  every test file, on half of the machine's processors
    python tests/run_local.py -j 4             on four at a time
    python tests/run_local.py policy detector  only the files whose name holds one of these words
    python tests/run_local.py --list           name the files that would run, and run nothing

`python -m unittest discover tests` runs the files one after another, in one process. This starts one process
for each file (`python -m unittest discover -s tests -p FILE`, as CONTRIBUTING.md gives it for one file), so
the result of a file is what that command gives for it. Nothing is sent anywhere and nothing is written but
what the tests themselves write.

Some tests hold a piece of work to a time limit, and a machine that runs many files at once is slower at each.
So a file that fails is run once more at the end, alone, and only a file that fails alone counts as failed.
A file that passed only the second time is named as such: its failure came with the load, or the test does not
always pass, and the first output is shown so that it can be told which.

Exit status: 0 when every file passed (the first time or alone), 1 when one failed alone, 2 for a wrong
argument or when no file was chosen.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

TESTS = Path(__file__).resolve().parent
PROJECT = TESTS.parent
# What unittest's last lines say: "Ran 12 tests in 0.5s", then "OK", "OK (skipped=1)" or "FAILED (failures=1)".
_RAN = re.compile(r"^Ran (\d+) tests? in ", re.MULTILINE)
_SKIPPED = re.compile(r"^(?:OK|FAILED) \((?:[a-z ]+=\d+, )*skipped=(\d+)", re.MULTILINE)
MAX_SHOWN_LINES = 60  # of one failed file's output; the rest is left out, from the top


@dataclass(frozen=True)
class Result:
    name: str
    passed: bool
    tests: int
    skipped: int
    seconds: float
    output: str


def test_files(folder: Path = TESTS) -> list[str]:
    """The names of the test files in `folder`, in order: what `unittest discover` would load from it."""
    return sorted(path.name for path in folder.glob("test_*.py") if path.is_file())


def chosen(names: list[str], words: list[str]) -> list[str]:
    """The names that hold one of `words` (all of them when there are no words), in their order."""
    if not words:
        return list(names)
    lowered = [word.lower() for word in words]
    return [name for name in names if any(word in name.lower() for word in lowered)]


def default_jobs(processors: int | None) -> int:
    """Half of the processors, and at least one: the timed tests need the rest."""
    return max(1, (processors or 1) // 2)


def read_counts(output: str) -> tuple[int, int]:
    """(tests run, tests skipped) from the output of one unittest run; zeros when it does not say."""
    ran = _RAN.findall(output)
    skipped = _SKIPPED.findall(output)
    return (int(ran[-1]) if ran else 0, int(skipped[-1]) if skipped else 0)


def run_file(name: str, timeout: float) -> Result:
    """Run one test file in a process of its own."""
    started = time.perf_counter()
    command = [sys.executable, "-m", "unittest", "discover", "-s", str(TESTS), "-p", name]
    try:
        done = subprocess.run(command, cwd=PROJECT, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, timeout=timeout)
        output = done.stdout.decode("utf-8", errors="replace")
        passed = done.returncode == 0
    except subprocess.TimeoutExpired as late:
        output = (late.stdout or b"").decode("utf-8", errors="replace") + f"\nstopped after {timeout:.0f} seconds\n"
        passed = False
    tests, skipped = read_counts(output)
    # A file in which nothing ran did not pass: a file that cannot be imported is one of those.
    return Result(name, passed and tests > 0, tests, skipped, time.perf_counter() - started, output)


def last_lines(output: str, limit: int = MAX_SHOWN_LINES) -> str:
    lines = output.rstrip().splitlines()
    if len(lines) <= limit:
        return "\n".join(lines)
    return f"... {len(lines) - limit} lines left out ...\n" + "\n".join(lines[-limit:])


def summary(first: list[Result], alone: dict[str, Result], seconds: float) -> tuple[list[str], int]:
    """The lines to print after a run, and the exit status."""
    failed = [result for result in first if not result.passed and not alone[result.name].passed]
    second_time = [result for result in first if not result.passed and alone[result.name].passed]
    final = [result if result.passed else alone[result.name] for result in first]
    lines = []
    for result in second_time:
        lines += ["", f"=== {result.name}: failed with the others, passed alone. Its first output:",
                  last_lines(result.output)]
    for result in failed:
        lines += ["", f"=== {result.name}: FAILED, also alone. Its output alone:",
                  last_lines(alone[result.name].output)]
    lines += ["", f"{len(first)} files, {sum(result.tests for result in final)} tests, "
                  f"{sum(result.skipped for result in final)} skipped, in {seconds:.0f} seconds."]
    if second_time:
        lines.append("Passed only alone: " + ", ".join(result.name for result in second_time))
    if failed:
        lines.append("FAILED: " + ", ".join(result.name for result in failed))
    else:
        lines.append("Every file passed.")
    return lines, 1 if failed else 0


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="run_local.py", description="Run the tests here, several files at a time.")
    parser.add_argument("words", nargs="*", metavar="WORD", help="run only the files whose name holds a WORD")
    parser.add_argument("-j", "--jobs", type=int, default=default_jobs(os.cpu_count()),
                        help="how many files run at once (default: half of the processors)")
    parser.add_argument("--timeout", type=float, default=3600.0, metavar="SECONDS",
                        help="stop a file that runs longer than this (default: 3600)")
    parser.add_argument("--list", action="store_true", help="name the files that would run, and run nothing")
    options = parser.parse_args(arguments)
    # A test's output can hold any character, and a console may not have it: it is then shown as an escape.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")
    if options.jobs < 1 or options.timeout <= 0:
        parser.error("--jobs and --timeout take a number above zero")
    names = chosen(test_files(), options.words)
    if not names:
        print("no test file has a name with: " + ", ".join(options.words))
        return 2
    if options.list:
        print("\n".join(names))
        return 0

    started = time.perf_counter()
    print(f"{len(names)} files, {options.jobs} at a time", flush=True)
    first = []
    with ThreadPoolExecutor(max_workers=options.jobs) as workers:
        for result in workers.map(lambda name: run_file(name, options.timeout), names):
            first.append(result)
            word = "ok    " if result.passed else "FAILED"
            print(f"{word} {result.name}  ({result.tests} tests, {result.seconds:.0f}s)", flush=True)
    alone = {}
    for result in first:
        if not result.passed:
            print(f"again, alone: {result.name}", flush=True)
            alone[result.name] = run_file(result.name, options.timeout)
    lines, status = summary(first, alone, time.perf_counter() - started)
    print("\n".join(lines))
    return status


if __name__ == "__main__":
    raise SystemExit(main())
