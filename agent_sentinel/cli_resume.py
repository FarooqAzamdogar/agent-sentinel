"""`agent-sentinel resume`: lift `agent-sentinel stop`, typed by a person in a terminal.

    agent-sentinel resume
    agent-sentinel resume --session ID [--state-dir DIR]

With --session it unlocks one hook session that limits.lock_session_after
locked (0.37): the session file in the hooks' state folder keeps the lock,
and this forgets it and the blocks counted toward it. A proxy keeps its
session in memory, so its lock ends with the proxy.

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
from .cli_common import EXIT_FAIL, EXIT_OK, CommandError, full_path
from .session import FileSessionStore, SessionStateError, unlock
from .textutil import printable

HELP = "lift agent-sentinel stop (in a terminal: you type \"resume\")"
DESCRIPTION = (
    "Lift agent-sentinel stop: the hooks and the proxies check calls again by their policies. It runs only in a "
    "terminal, shows why agent-sentinel was stopped and asks you to type \"resume\"."
)
EPILOG = """\
examples:
  agent-sentinel resume
  agent-sentinel resume --session 6f1c...   (the id the refusal and the audit record name)

It runs only in a terminal: never let the agent run it, or answer it for you.

exit codes:
  0  resumed, or it was not stopped    1  not resumed (you did not type "resume")
  2  a usage error: not a terminal, or a stop file that cannot be removed
"""
CONFIRMATION = "resume"
# How much of the stop file is read to show why.
_SHOWN_BYTES = 1024


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--session", metavar="ID",
                        help="unlock this hook session, which limits.lock_session_after locked, instead of lifting "
                             "agent-sentinel stop")
    parser.add_argument("--state-dir", metavar="DIR",
                        help="the hooks' state folder, as the hook entries name it (default: hook-state in the "
                             "agent-sentinel home folder)")


def _is_terminal(stream: Any) -> bool:
    """Whether a stream is a terminal (tests put a stand-in here)."""
    try:
        return bool(stream.isatty())
    except (AttributeError, ValueError, OSError):
        return False


def _ask(question: str) -> bool:
    try:
        answer = input(question)
    except EOFError:
        answer = ""
    return answer.strip() == CONFIRMATION


def _unlock_session(session_id: str, state_dir: str | None) -> int:
    folder = full_path(state_dir) if state_dir else str(home.hook_state_folder(home.home_folder()))
    try:
        store = FileSessionStore(folder, session_id)
    except ValueError as exc:
        raise CommandError(f"--session: {exc}") from None
    if not store.path.is_file():
        print(f"No session {printable(session_id, limit=200)} is kept in {folder}: there is nothing to unlock.")
        return EXIT_OK
    try:
        state = store.read_state()
    except SessionStateError as exc:
        raise CommandError(f"the session file cannot be read: {exc}") from None
    if not state.locked:
        print(f"The session {printable(session_id, limit=200)} is not locked: there is nothing to unlock.")
        return EXIT_OK
    print(f"The session {printable(session_id, limit=200)} is locked: a call of it was refused by "
          f"{printable(state.locked, limit=200)} ({state.strikes} refusal(s) counted).")
    if not _ask(f'Type "{CONFIRMATION}" to unlock it; anything else keeps it locked: '):
        print("Still locked.")
        return EXIT_FAIL
    try:
        store.update_state(unlock)
    except SessionStateError as exc:
        raise CommandError(f"the session could not be unlocked: {exc}") from None
    print("Unlocked: the session's calls are checked by the policy again.")
    return EXIT_OK


def run(args: argparse.Namespace) -> int:
    if not (_is_terminal(sys.stdin) and _is_terminal(sys.stdout)):
        raise CommandError("resume runs only in a terminal a person types in: it cannot be answered through a pipe, "
                           "a file or another program. Run it yourself, in a terminal")
    if getattr(args, "session", None) is not None:
        return _unlock_session(args.session, getattr(args, "state_dir", None))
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
