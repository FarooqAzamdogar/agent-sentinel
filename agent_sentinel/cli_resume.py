"""`agent-sentinel resume`: lift `agent-sentinel stop`, typed by a person in a terminal.

    agent-sentinel resume

It shows why agent-sentinel was stopped and asks for the word "resume",
then removes the stop file. Like allow-once, it refuses to run when its
standard input or output is not a terminal, and the command reader classes
it as config_write, so that the hook templates refuse it to the agent: an
agent that was stopped must not be able to start itself again.
"""

from __future__ import annotations

import argparse
import sys
from typing import Any

from . import filelock, home
from .cli_common import EXIT_FAIL, EXIT_OK, CommandError
from .textutil import printable

HELP = "lift agent-sentinel stop (in a terminal: you type \"resume\")"
DESCRIPTION = (
    "Lift agent-sentinel stop: the hooks and the proxies check calls again by their policies. It runs only in a "
    "terminal, shows why agent-sentinel was stopped and asks you to type \"resume\"."
)
EPILOG = """\
example:
  agent-sentinel resume

It runs only in a terminal: never let the agent run it, or answer it for you.

exit codes:
  0  resumed, or it was not stopped    1  not resumed (you did not type "resume")
  2  a usage error: not a terminal, or a stop file that cannot be removed
"""
CONFIRMATION = "resume"
# How much of the stop file is read to show why.
_SHOWN_BYTES = 1024


def add_arguments(parser: argparse.ArgumentParser) -> None:
    del parser  # no options: what it does is always the same


def _is_terminal(stream: Any) -> bool:
    """Whether a stream is a terminal (tests put a stand-in here)."""
    try:
        return bool(stream.isatty())
    except (AttributeError, ValueError, OSError):
        return False


def run(args: argparse.Namespace) -> int:
    del args
    if not (_is_terminal(sys.stdin) and _is_terminal(sys.stdout)):
        raise CommandError("resume runs only in a terminal a person types in: it cannot be answered through a pipe, "
                           "a file or another program. Run it yourself, in a terminal")
    path = home.stop_file(home.home_folder())
    try:
        written = filelock.read_regular_file(path, _SHOWN_BYTES)
    except FileNotFoundError:
        print("agent-sentinel is not stopped: there is nothing to resume.")
        return EXIT_OK
    except OSError as exc:
        raise CommandError(f"cannot read the stop file {path}: {exc.strerror or exc}") from None
    lines = [printable(line.strip(), limit=200) for line in written.decode("utf-8", "replace").splitlines()
             if line.strip()]
    print(f"agent-sentinel is stopped ({path}):")
    for line in lines[:2]:
        print(f"  {line}")
    try:
        answer = input(f'Type "{CONFIRMATION}" to let the hooks and the proxies check calls again; anything else '
                       "keeps it stopped: ")
    except EOFError:
        answer = ""
    if answer.strip() != CONFIRMATION:
        print("Still stopped.")
        return EXIT_FAIL
    try:
        path.unlink()
    except FileNotFoundError:
        pass
    except OSError as exc:
        raise CommandError(f"cannot remove the stop file {path}: {exc.strerror or exc}") from None
    print("Resumed: calls are checked by their policies again.")
    return EXIT_OK
