"""`agent-sentinel stop`: refuse every tool call, everywhere, until a person resumes.

    agent-sentinel stop [--reason TEXT]

It writes the stop file (home.stop_file: STOP in the agent-sentinel home
folder). While it is there, every hook and every proxy refuses every call
with rule "stop", in monitor mode too, and refuses to approve a call that
was waiting; the proxy fetches no prompt either. Nothing is changed in any
policy, and nothing is undone: a call already made stays made.

It only tightens, so the command reader lets an agent run it. Lifting it is
`agent-sentinel resume`, which only a person in a terminal can run.
"""

from __future__ import annotations

import argparse
import datetime

from . import filelock, home
from .cli_common import EXIT_OK, CommandError
from .textutil import printable

HELP = "refuse every tool call in every hook and proxy until you run resume (an emergency stop)"
DESCRIPTION = (
    "Refuse every tool call, in every hook and every proxy that uses this agent-sentinel home folder, until a "
    "person runs agent-sentinel resume in a terminal. For when something looks wrong: a server that changed, a "
    "repository that looks poisoned, an agent doing what you did not ask. No policy is changed."
)
EPILOG = """\
example:
  agent-sentinel stop --reason "the docs server changed its tools"
  agent-sentinel resume

exit codes:
  0  stopped    2  the stop file could not be written
"""
MAX_REASON_CHARS = 200


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--reason", default="", metavar="TEXT",
                        help=f"why, shown to whoever looks at the refusals (at most {MAX_REASON_CHARS} characters)")


def run(args: argparse.Namespace) -> int:
    reason = " ".join(str(args.reason).split())
    if len(reason) > MAX_REASON_CHARS:
        raise CommandError(f"--reason is longer than {MAX_REASON_CHARS} characters")
    folder = home.home_folder()
    path = home.stop_file(folder)
    was_stopped = path.exists()
    when = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    text = f"{reason or 'stopped with agent-sentinel stop'}\nsince {when}\n"
    try:
        filelock.make_private_folder(folder)
        filelock.replace_file(path, text.encode("utf-8"))
    except OSError as exc:
        raise CommandError(f"cannot write the stop file {path}: {exc.strerror or exc}") from None
    print(f"agent-sentinel is stopped{' (it was already; the reason is updated)' if was_stopped else ''}: every hook "
          f"and every proxy that uses {folder} now refuses every tool call.")
    if reason:
        print(f"Reason: {printable(reason, limit=MAX_REASON_CHARS)}")
    print("A call already made is not undone. To lift the stop, run agent-sentinel resume yourself, in a terminal.")
    return EXIT_OK
