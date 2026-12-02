"""Writing a line to stderr: never to stdout instead, never failing, and in the proxy never waiting.

agent-sentinel says what it does on stderr: the proxy's startup summary and
its line for each block (proxy_report.py), the firewall's warning that the
audit log cannot be written, a command's error message. stderr can let it
down in three ways. None of them may change a decision, hold up a message
or put a line where it does not belong:

* There is none. Python starts with sys.stderr set to None when file
  descriptor 2 is closed (a client that starts the proxy with "2>&-") and
  under pythonw. print(..., file=sys.stderr) is then print(..., file=None),
  which writes to stdout: for the proxy that is the MCP stream, where the
  client would read "blocked ... [rule tools.delete_*, ref ...]", and for the
  Claude Code hook it is the answer. So no module prints to sys.stderr
  itself (a test reads them all for it): a line goes through `say` or
  `write`, which drop it when there is no stderr. The command line also
  puts a stand-in in a missing stderr's place (replace_missing), for the
  code that writes there without asking: argparse, which would otherwise
  print its usage to stdout and, on Python 3.10, fail where it means to exit.
* It cannot be written: a pipe whose reader has gone, a closed file, a full
  disk. The line is dropped and the error goes no further, so a refusal
  does not turn into an internal error and the proxy does not stop.
* Nobody reads it. A write to a full pipe waits until someone reads, which
  may be never, and it would wait in the thread that carries the client's
  messages. So the proxy has its lines written by a thread of their own
  (start, LineWriter): `say` then only queues a line. The queue is bounded;
  a line it has no room for is dropped and counted, and the count is
  written, in that place, once there is room again. When the proxy stops,
  the lines still queued get a moment (stop), and no more.

The lines are text the caller has already made printable (textutil.printable).
"""

from __future__ import annotations

import io
import sys
import threading
import time
from collections import deque
from typing import Callable

# The lines that may wait for a stderr nobody reads (LineWriter): at most this many, and this many
# characters in all. A line there is no room for is dropped and counted.
MAX_QUEUED_LINES = 1_000
MAX_QUEUED_CHARS = 1_000_000
# When the proxy stops: how long the lines still queued are given to be written (stop). Kept short: by
# then the server has been stopped and the session's end recorded, and a host application that closes the
# proxy's input waits only a couple of seconds before it kills it.
STOP_SECONDS = 1.0


class Nowhere(io.TextIOBase):
    """A stream that takes text and keeps none of it: what stands in for a stderr that is not there."""

    def writable(self) -> bool:
        return True

    def write(self, text: str) -> int:
        return len(text)


def replace_missing() -> None:
    """Give the process a stderr when Python started it without one: a stand-in that keeps nothing.

    For the command line's entry points. Code that writes to sys.stderr
    without asking whether there is one would otherwise write to stdout
    (print, and argparse's usage line) or fail (argparse on Python 3.10 ends
    with AttributeError where it means to exit with code 2, and the Claude
    Code hook must exit with 0 or 2 and nothing else).
    """
    if sys.stderr is None:
        sys.stderr = Nowhere()


def write(text: str) -> bool:
    """Write one line to stderr now; whether it was written. Never raises, and never writes anywhere else.

    False when there is no stderr (sys.stderr is None, or the stand-in for a
    missing one) and when the write fails. sys.stderr is looked up at each
    call, so output redirected around a call (contextlib.redirect_stderr) is
    respected. A character the stream cannot encode is written as an escape.
    """
    stream = sys.stderr
    if stream is None or isinstance(stream, Nowhere):
        return False
    line = text + "\n"
    try:
        try:
            stream.write(line)
        except UnicodeEncodeError:  # a console that cannot show a character: an escape is better than no line
            stream.write(line.encode("ascii", "backslashreplace").decode("ascii"))
        stream.flush()
    except Exception:  # whatever stderr is and however it fails, a line there is never worth an error
        return False
    return True


class LineWriter:
    """Writes lines to stderr from a thread of its own, in the order they were given.

    put() queues a line and returns at once, whatever becomes of stderr: the
    write happens in the thread, and when nobody reads stderr only the
    thread waits. At most `max_lines` lines and `max_chars` characters wait.
    A line there is no room for is dropped and counted, like a line that
    could not be written, and one line that says how many were lost
    (`lost_notice`: the count -> that line) is written before the next line
    that is taken, or at once when nothing waits any more. close() gives the
    queued lines a moment and then lets go of them.

    The thread starts with the first line and ends once the writer is closed
    and nothing is left to write. A writer made with `threaded=False` starts
    none, and takes no line, until use_thread() is called: the proxy must
    have no thread of its own when it starts a contained server (see
    containment.PosixContainment), so until then its lines are written by
    whoever says them.
    """

    def __init__(
        self, lost_notice: Callable[[int], str], max_lines: int = MAX_QUEUED_LINES, max_chars: int = MAX_QUEUED_CHARS,
        threaded: bool = True,
    ) -> None:
        self._threaded = threaded
        self._lost_notice = lost_notice
        self._max_lines = max_lines
        self._max_chars = max_chars
        self._changed = threading.Condition()  # guards everything below
        # What waits to be written, oldest first: a line, or how many lines were lost in that place.
        self._queue: deque[str | int] = deque()
        self._queued_chars = 0
        self._lost = 0  # lines dropped or not written that nothing queued tells of yet
        # Whether the last write worked. Only then is a count of lost lines written unasked: never over
        # and over, to a stderr that takes nothing.
        self._writable = True
        self._running = False
        self._closed = False

    def put(self, text: str) -> bool:
        """Take one line to write; False when the writer takes no more (it was closed, or has no thread).

        Never waits for stderr. A line there is no room for counts as taken: it is dropped and counted.
        """
        with self._changed:
            if self._closed or not self._threaded:
                return False
            needed = 2 if self._lost else 1  # the line and, before it, how many were lost
            if len(self._queue) + needed > self._max_lines or self._queued_chars + len(text) > self._max_chars:
                self._lost += 1
                return True
            if not self._running:
                try:
                    threading.Thread(target=self._run, name="agent-sentinel stderr writer", daemon=True).start()
                except RuntimeError:  # no more threads can be started
                    return False
                self._running = True
            if self._lost:
                self._queue.append(self._lost)
                self._lost = 0
            self._queue.append(text)
            self._queued_chars += len(text)
            self._changed.notify_all()
            return True

    def use_thread(self) -> None:
        """From now on lines are taken and written by the thread (for a writer made with `threaded=False`)."""
        with self._changed:
            self._threaded = True

    def lost(self) -> int:
        """How many lines were dropped or could not be written, and no line that was written tells of."""
        with self._changed:
            return self._lost + sum(item for item in self._queue if isinstance(item, int))

    def close(self, timeout: float) -> bool:
        """Take no more lines, and give the queued ones `timeout` seconds to be written; whether all were.

        False when stderr is not being read: the thread goes on waiting for
        it, and what is still queued is lost when the process ends.
        """
        deadline = time.monotonic() + timeout
        with self._changed:
            self._closed = True
            self._changed.notify_all()
            while self._running:
                left = deadline - time.monotonic()
                if left <= 0:
                    return False
                self._changed.wait(left)
            return True

    def _run(self) -> None:
        while True:
            with self._changed:
                if not self._queue and self._lost and self._writable:
                    # Caught up, with lines lost on the way: said now, in the place they would have had.
                    self._queue.append(self._lost)
                    self._lost = 0
                if not self._queue:
                    if self._closed:
                        self._running = False
                        self._changed.notify_all()
                        return
                    self._changed.wait()
                    continue
                item = self._queue[0]
            # Outside the lock: this waits for as long as stderr is full and nobody reads it.
            written = write(item if isinstance(item, str) else self._lost_notice(item))
            with self._changed:
                self._queue.popleft()
                if isinstance(item, str):
                    self._queued_chars -= len(item)
                if not written:
                    self._lost += 1 if isinstance(item, str) else item
                self._writable = written
                self._changed.notify_all()


# The proxy's writer while it runs (start, stop). None otherwise: `say` then writes for itself.
_writer: LineWriter | None = None


def say(text: str) -> None:
    """Have one line written to stderr: by the thread for it when one is at work (start), and else now (write)."""
    writer = _writer
    if writer is None or not writer.put(text):
        write(text)


def start(lost_notice: Callable[[int], str], threaded: bool = True) -> LineWriter | None:
    """From now on `say` hands its lines to a thread, and no caller of it waits for stderr (the proxy, while it runs).

    lost_notice: the line that says how many lines were lost (LineWriter).
    threaded: False to start no thread yet. `say` then writes for itself
    until use_thread() is called.
    Returns the writer, for `stop`; None when one is at work already, which
    stays in charge.
    """
    global _writer
    if _writer is not None:
        return None
    _writer = LineWriter(lost_notice, threaded=threaded)
    return _writer


def use_thread() -> None:
    """Let the writer `start` made with `threaded=False` begin its thread with the next line. Nothing otherwise."""
    writer = _writer
    if writer is not None:
        writer.use_thread()


def stop(writer: LineWriter | None, timeout: float = STOP_SECONDS) -> bool:
    """End what `start` began: `say` writes for itself again, and the queued lines get `timeout` seconds.

    Returns whether everything queued was written (LineWriter.close). Never
    waits longer, so a stderr nobody reads cannot keep the proxy from ending.
    When not everything was written, the process lets go of stderr: a
    stand-in that keeps nothing takes its place (Nowhere). Whatever would be
    written there next, such as the traceback of an error that ends the
    process, or Python's own flush as it exits, would otherwise wait behind
    the line the thread may be stuck on.
    """
    global _writer
    if writer is None:
        return True
    if _writer is writer:
        _writer = None
    if writer.close(timeout):
        return True
    sys.stderr = Nowhere()
    return False
