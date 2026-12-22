"""Tests for stderr_lines.py: a line for stderr is never written to stdout instead, never raises, and with a
writer thread never waits for a reader.

The streams here are stand-ins: one that fails, one whose writes wait until
the test "reads" them, as a full pipe does. The real proxy and the real hook
with a stderr that is missing, broken or never read are in
test_proxy_report.py, test_claude_hooks.py and test_cli.py.
"""

import ast
import contextlib
import io
import sys
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

import support  # noqa: F401  (puts the project folder on sys.path)
import agent_sentinel
from agent_sentinel import stderr_lines
from agent_sentinel.stderr_lines import LineWriter, Nowhere


def lost(count):
    """The notice the tests give a writer: easy to find among the lines."""
    return f"LOST {count}"


def wait_until(condition, timeout=10.0):
    deadline = time.monotonic() + timeout
    while not condition():
        if time.monotonic() > deadline:
            raise AssertionError("timed out waiting for the writer")
        time.sleep(0.005)


class Failing(io.TextIOBase):
    """A stderr that cannot be written: every write raises `error`, until `error` is set to None."""

    def __init__(self, error):
        self.error = error
        self.lines = []

    def write(self, text):
        if self.error is not None:
            raise self.error
        self.lines.append(text)
        return len(text)


class NeverRead(io.TextIOBase):
    """A stderr nobody reads: a write waits, as on a full pipe, until the test reads (`read`)."""

    def __init__(self):
        self._everything = threading.Event()
        self._some = threading.Semaphore(0)
        self.waiting = False  # whether a write is waiting for a reader now
        self.lines = []

    def read(self, count=None):
        """Let `count` writes through, or from now on all of them."""
        if count is None:
            self._everything.set()
        else:
            self._some.release(count)

    def write(self, text):
        self.waiting = True
        give_up = time.monotonic() + 60  # a test that fails must not leave the thread waiting for ever
        while not self._everything.is_set() and time.monotonic() < give_up:
            if self._some.acquire(timeout=0.005):
                break
        self.waiting = False
        self.lines.append(text)
        return len(text)


class StderrTest(unittest.TestCase):
    def stderr(self, stream):
        """Make `stream` the process's stderr for the rest of the test."""
        patch = mock.patch("sys.stderr", stream)
        patch.start()
        self.addCleanup(patch.stop)
        return stream

    def stdout(self):
        """Collect what is written to stdout for the rest of the test: nothing ever should be."""
        collected = io.StringIO()
        redirect = contextlib.redirect_stdout(collected)
        redirect.__enter__()
        self.addCleanup(redirect.__exit__, None, None, None)
        return collected


# ---- one line, now ------------------------------------------------------------------------------------

class WritingALine(StderrTest):
    def test_the_line_is_written_whole_with_its_line_end(self):
        stream = self.stderr(io.StringIO())
        self.assertIs(stderr_lines.write("agent-sentinel: blocked"), True)
        stderr_lines.say("agent-sentinel: again")
        self.assertEqual(stream.getvalue(), "agent-sentinel: blocked\nagent-sentinel: again\n")

    def test_without_a_stderr_the_line_is_dropped_and_never_goes_to_stdout(self):
        stdout = self.stdout()
        self.stderr(None)  # as Python starts with file descriptor 2 closed: print(file=None) would print to stdout
        self.assertIs(stderr_lines.write("blocked [rule tools.delete_*]"), False)
        stderr_lines.say("blocked [rule tools.delete_*]")
        self.assertEqual(stdout.getvalue(), "")

    def test_a_stderr_that_fails_loses_the_line_and_raises_nothing(self):
        stdout = self.stdout()
        for error in (BrokenPipeError(32, "Broken pipe"), OSError(22, "Invalid argument"),
                      ValueError("I/O operation on closed file"), RuntimeError("reentrant call")):
            with self.subTest(error=error):
                self.stderr(Failing(error))
                self.assertIs(stderr_lines.write("a line"), False)
                stderr_lines.say("a line")
        self.assertEqual(stdout.getvalue(), "")

    def test_a_stderr_that_cannot_be_flushed_counts_as_not_written(self):
        class NoFlush(io.StringIO):
            def flush(self):
                raise BrokenPipeError(32, "Broken pipe")

        self.stderr(NoFlush())
        self.assertIs(stderr_lines.write("a line"), False)

    def test_a_character_the_stream_cannot_encode_is_written_as_an_escape(self):
        data = io.BytesIO()
        self.stderr(io.TextIOWrapper(data, encoding="ascii", errors="strict"))
        self.assertIs(stderr_lines.write("cannot write audit log C:\\Users\\Zo\xeb\\\u2603.jsonl"), True)
        self.assertEqual(data.getvalue().decode("ascii").rstrip("\r\n"),
                         "cannot write audit log C:\\Users\\Zo\\xeb\\\\u2603.jsonl")

    def test_stderr_is_looked_up_at_each_line_so_a_redirection_is_respected(self):
        self.stderr(io.StringIO())
        with contextlib.redirect_stderr(io.StringIO()) as first:
            stderr_lines.say("one")
        with contextlib.redirect_stderr(io.StringIO()) as second:
            stderr_lines.say("two")
        self.assertEqual((first.getvalue(), second.getvalue()), ("one\n", "two\n"))


class AProcessWithoutAStderr(StderrTest):
    def test_a_missing_stderr_gets_a_stand_in_that_keeps_nothing(self):
        stdout = self.stdout()
        self.stderr(None)
        stderr_lines.replace_missing()
        self.assertIsInstance(sys.stderr, Nowhere)
        print("usage: agent-sentinel proxy ...", file=sys.stderr)  # what argparse and others do, without asking
        sys.stderr.write("more")
        sys.stderr.flush()
        self.assertEqual(stdout.getvalue(), "")
        self.assertIs(stderr_lines.write("a line"), False)  # still counted as a line that was not written

    def test_a_stderr_that_is_there_is_left_alone(self):
        stream = self.stderr(io.StringIO())
        stderr_lines.replace_missing()
        self.assertIs(sys.stderr, stream)


# ---- a thread of its own ------------------------------------------------------------------------------

class WriterTest(StderrTest):
    unread = None  # the test's stderr, when it is one nobody reads

    def never_read(self):
        """Give the test a stderr nobody reads. Before its writer is made, so that the writer is finished first."""
        self.unread = self.stderr(NeverRead())
        return self.unread

    def writer(self, **bounds):
        writer = LineWriter(lost, **bounds)
        self.addCleanup(self.finish, writer)
        return writer

    def finish(self, writer):
        """When the test ends: have the writer's thread write what it still holds, to this test's stderr, and end.

        A thread left waiting would write its lines to the stderr of whichever test runs when it gets on.
        """
        if self.unread is not None:
            self.unread.read()
        stderr_lines.stop(writer, 10)


class TheWriterThread(WriterTest):
    def test_lines_are_written_in_the_order_they_were_given(self):
        stream = self.stderr(io.StringIO())
        writer = self.writer()
        for number in range(300):
            self.assertIs(writer.put(f"line {number}"), True)
        self.assertIs(writer.close(10), True)
        self.assertEqual(stream.getvalue().splitlines(), [f"line {number}" for number in range(300)])
        self.assertEqual(writer.lost(), 0)

    def test_lines_from_many_threads_all_arrive_each_thread_s_in_its_order(self):
        stream = self.stderr(io.StringIO())
        writer = self.writer()
        threads = [threading.Thread(target=lambda name=name: [writer.put(f"{name} {n}") for n in range(100)])
                   for name in "abcdefgh"]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertIs(writer.close(10), True)
        lines = stream.getvalue().splitlines()
        self.assertEqual(len(lines), 800)
        for name in "abcdefgh":
            self.assertEqual([line for line in lines if line.startswith(name)], [f"{name} {n}" for n in range(100)])

    def test_giving_a_line_never_waits_for_a_stderr_nobody_reads(self):
        stream = self.never_read()
        writer = self.writer()
        started = time.monotonic()
        for number in range(200):
            writer.put(f"line {number}")
        self.assertLess(time.monotonic() - started, support.time_limit(2))
        wait_until(lambda: stream.waiting)
        self.assertEqual(stream.lines, [])  # the thread waits; nobody else does
        stream.read()
        self.assertIs(writer.close(10), True)
        self.assertEqual(stream.lines, [f"line {number}\n" for number in range(200)])

    def test_lines_there_is_no_room_for_are_dropped_and_counted_and_the_count_is_written_in_their_place(self):
        stream = self.never_read()
        writer = self.writer(max_lines=5)
        for number in range(12):
            self.assertIs(writer.put(f"line {number}"), True)  # taken or dropped: never an error, never a wait
        self.assertEqual(writer.lost(), 7)
        stream.read()  # somebody reads stderr at last
        wait_until(lambda: writer.lost() == 0)
        writer.put("line 12")
        self.assertIs(writer.close(10), True)
        self.assertEqual(stream.lines, ["line 0\n", "line 1\n", "line 2\n", "line 3\n", "line 4\n", "LOST 7\n",
                                        "line 12\n"])

    def test_a_line_taken_after_others_were_dropped_comes_after_their_count(self):
        stream = self.never_read()
        writer = self.writer(max_lines=4)
        for number in range(8):
            writer.put(f"line {number}")  # 0 to 3 wait; 4 to 7 find no room
        self.assertEqual(writer.lost(), 4)
        stream.read(2)  # two lines are read, and then nobody reads again
        wait_until(lambda: len(stream.lines) == 2 and stream.waiting)
        writer.put("line 8")  # there is room now: it is taken, behind the count of those that were not
        stream.read()
        self.assertIs(writer.close(10), True)
        self.assertEqual(stream.lines, ["line 0\n", "line 1\n", "line 2\n", "line 3\n", "LOST 4\n", "line 8\n"])

    def test_the_lines_that_wait_are_bounded_in_characters_too(self):
        stream = self.never_read()
        writer = self.writer(max_chars=100)
        for number in range(5):
            writer.put(f"{number}" * 40)
        self.assertEqual(writer.lost(), 3)  # 80 characters wait; a third line would make 120
        stream.read()
        self.assertIs(writer.close(10), True)
        self.assertEqual(stream.lines, ["0" * 40 + "\n", "1" * 40 + "\n", "LOST 3\n"])

    def test_closing_gives_the_queued_lines_a_moment_and_then_lets_go(self):
        self.never_read()
        writer = self.writer()
        for number in range(50):
            writer.put(f"line {number}")
        started = time.monotonic()
        self.assertIs(writer.close(0.3), False)
        self.assertLess(time.monotonic() - started, support.time_limit(5))
        self.assertIs(writer.put("too late"), False)  # a closed writer takes no more

    def test_lines_that_could_not_be_written_are_counted_and_said_once_stderr_works_again(self):
        stream = self.stderr(Failing(BrokenPipeError(32, "Broken pipe")))
        writer = self.writer()
        for number in range(3):
            writer.put(f"line {number}")
        wait_until(lambda: writer.lost() == 3)
        stream.error = None
        writer.put("line 3")
        self.assertIs(writer.close(10), True)
        self.assertEqual(stream.lines, ["LOST 3\n", "line 3\n"])
        self.assertEqual(writer.lost(), 0)

    def test_without_a_stderr_every_line_is_counted_and_nothing_is_written_anywhere(self):
        stdout = self.stdout()
        self.stderr(None)
        writer = self.writer()
        for number in range(25):
            writer.put(f"line {number}")
        self.assertIs(writer.close(10), True)
        self.assertEqual(writer.lost(), 25)
        self.assertEqual(stdout.getvalue(), "")


class StartingAndStopping(WriterTest):
    def test_while_started_say_hands_its_lines_to_the_thread_and_afterwards_writes_for_itself(self):
        stream = self.stderr(io.StringIO())
        writer = stderr_lines.start(lost)
        self.addCleanup(self.finish, writer)
        self.assertIsNotNone(writer)
        self.assertIsNone(stderr_lines.start(lost))  # one at a time: the first stays in charge
        for number in range(50):
            stderr_lines.say(f"line {number}")
        self.assertIs(stderr_lines.stop(writer), True)
        stderr_lines.say("after")
        self.assertEqual(stream.getvalue().splitlines(), [*(f"line {number}" for number in range(50)), "after"])
        self.assertIs(stderr_lines.stop(None), True)

    def test_a_writer_started_without_a_thread_has_none_until_it_is_told_to(self):
        """On Linux and macOS a contained server is refused while the proxy has a thread of its own, and the
        proxy says its start-up lines before it starts the server. The writer began its thread with the
        first of them, so every contained server was refused."""
        stream = self.stderr(io.StringIO())
        names = lambda: sorted(thread.name for thread in threading.enumerate())  # noqa: E731
        before = names()
        writer = stderr_lines.start(lost, threaded=False)
        self.addCleanup(self.finish, writer)
        for number in range(3):
            stderr_lines.say(f"early {number}")
        self.assertEqual(names(), before)
        self.assertEqual(stream.getvalue().splitlines(), ["early 0", "early 1", "early 2"])  # written at once
        stderr_lines.use_thread()
        self.assertEqual(names(), before)  # the thread begins with the next line
        stderr_lines.say("late")
        self.assertIn("agent-sentinel stderr writer", names())
        self.assertIs(stderr_lines.stop(writer), True)
        self.assertEqual(stream.getvalue().splitlines(), ["early 0", "early 1", "early 2", "late"])
        stderr_lines.use_thread()  # with no writer at work: nothing

    def test_say_does_not_wait_for_a_stderr_nobody_reads_and_stopping_is_bounded(self):
        self.never_read()
        writer = stderr_lines.start(lost)
        self.addCleanup(self.finish, writer)
        started = time.monotonic()
        for number in range(100):
            stderr_lines.say(f"line {number}")
        self.assertIs(stderr_lines.stop(writer, 0.3), False)
        self.assertLess(time.monotonic() - started, support.time_limit(5))

    def test_a_writer_that_cannot_finish_lets_go_of_stderr_so_that_nothing_else_waits_for_it(self):
        # What is written to stderr after the proxy stops would wait behind the line the thread is stuck on:
        # the traceback of an error that ends the process, and Python's own flush as the process ends.
        stream = self.never_read()
        writer = stderr_lines.start(lost)
        self.addCleanup(self.finish, writer)
        stderr_lines.say("a line nobody reads")
        wait_until(lambda: stream.waiting)
        self.assertIs(stderr_lines.stop(writer, 0.3), False)
        self.assertIsInstance(sys.stderr, Nowhere)
        started = time.monotonic()
        print("Traceback (most recent call last):", file=sys.stderr)
        sys.stderr.flush()
        self.assertLess(time.monotonic() - started, support.time_limit(5))
        self.assertEqual(stream.lines, [])


# ---- nobody else writes there ---------------------------------------------------------------------------

# The places where a module of the package names sys.stderr itself. None of them writes to it: they set
# how it encodes (which a stream that is None, or the stand-in, does not have).
NAMES_SYS_STDERR = {
    ("__main__.py", "for stream in (sys.stdout, sys.stderr):"),
    ("mcp_proxy.py", 'if hasattr(sys.stderr, "reconfigure"):  # warnings must never crash on an odd character'),
    ("mcp_proxy.py", 'sys.stderr.reconfigure(errors="backslashreplace")'),
    # The hook's deadline keeps the real streams and puts them back before it writes its refusal (with stderr_lines),
    # since the check it stops had them redirected; it writes nothing to them itself.
    ("cli_hook.py", "self._stdout, self._stderr = sys.stdout, sys.stderr  # the real ones: the check redirects both"),
    ("cli_hook.py", "sys.stdout, sys.stderr = self._stdout, self._stderr  # the check's held-back output is not sent"),
}


class NobodyElseWritesToStderr(unittest.TestCase):
    def test_no_module_of_the_package_uses_sys_stderr_itself(self):
        """print(..., file=sys.stderr) prints to stdout when Python was started without a stderr, raises when
        stderr's reader has gone, and waits when nobody reads it. So every line goes through stderr_lines."""
        package = Path(agent_sentinel.__file__).parent
        found = set()
        for path in sorted(package.glob("*.py")):
            if path.name == "stderr_lines.py":
                continue
            source = path.read_text(encoding="utf-8")
            lines = source.splitlines()
            for node in ast.walk(ast.parse(source)):
                if (isinstance(node, ast.Attribute) and node.attr in ("stderr", "__stderr__")
                        and isinstance(node.value, ast.Name) and node.value.id == "sys"):
                    found.add((path.name, lines[node.lineno - 1].strip()))
        self.assertEqual(sorted(found - NAMES_SYS_STDERR), [],
                         "say a line on stderr with stderr_lines.say(), never with sys.stderr itself")
        self.assertEqual(sorted(NAMES_SYS_STDERR - found), [], "no longer in the code: take it out of the list")


if __name__ == "__main__":
    unittest.main()
