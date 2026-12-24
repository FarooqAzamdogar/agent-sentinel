"""`agent-sentinel release [CODE]`: read a tool result the proxy withheld and kept, and release it to the agent.

    agent-sentinel release              list the results that are kept
    agent-sentinel release K7QM-2XPD    show one, and release it

With `approvals.keep_withheld_results` true in its policy, the proxy keeps the result of a tool call it
withholds, and the refusal the agent gets gives a code. This command, run by a person in a terminal, shows the
call and the kept result as text, says which rule withheld it, and asks for the word "release". When the agent
then makes exactly that call again, the proxy answers it from the kept result and does not send the call to
the server: a tool that sent a mail or made a payment does not do so a second time. A released result answers
one call, within an hour, and is not checked again: see withheld_results.py.

It refuses to run when its standard input or output is not a terminal, so that it cannot be answered through a
pipe or by a program, and the command reader classes it as config_write, so that the hook templates refuse it
to the agent. Without a code it only lists, which needs no terminal.
"""

from __future__ import annotations

import argparse
import datetime
import json
import sys
from typing import Any

from . import home, withheld_results
from .cli_common import EXIT_FAIL, EXIT_OK, CommandError
from .textutil import printable, printable_ends

HELP = "read a tool result the proxy withheld and kept, and release it to the agent (the code its refusal gave)"
DESCRIPTION = (
    "Read a tool result that the proxy withheld and kept (approvals.keep_withheld_results in the policy), and "
    "release it. The refusal the agent got gives a code. Run this in a terminal: it shows the call and the whole "
    "result and asks you to type \"release\". The same call made again is then answered from the kept result, "
    "without the tool running a second time. Without a code, it lists what is kept."
)
EPILOG = f"""\
example:
  agent-sentinel release
  agent-sentinel release K7QM-2XPD

With a code it runs only in a terminal: never let the agent run it, or answer it for you. Read the result it
shows as what it is, text from a tool that a rule stopped: release it only if you want the agent to read it.

A result is kept for {withheld_results.KEEP_SECONDS // 3600} hours, and a released one waits
{withheld_results.RELEASE_SECONDS // 60} minutes for the agent's call. The kept file holds the result as the
server sent it, in agent-sentinel's own folder.

exit codes:
  0  released, or the list was printed    1  not released (you did not type "release")
  2  a usage error: not a terminal, a code that is unknown, used or too old
"""
CONFIRMATION = "release"
MAX_SHOWN_CHARS = 20_000  # of the result, as text; the rest is said to be left out and nothing is released


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("code", nargs="?",
                        help="the code the refusal gave (K7QM-2XPD; the '-' and the case do not matter); leave it "
                             "out to list what is kept")


def _is_terminal(stream: Any) -> bool:
    """Whether a stream is a terminal (tests put a stand-in here)."""
    try:
        return bool(stream.isatty())
    except (AttributeError, ValueError, OSError):
        return False


def _when(moment: float) -> str:
    return datetime.datetime.fromtimestamp(moment).strftime("%Y-%m-%d %H:%M:%S")


def _listed(folder: Any) -> int:
    kept = withheld_results.entries(folder)
    if not kept:
        print("No withheld result is kept. The proxy keeps one only when its policy has "
              "approvals.keep_withheld_results true.")
        return EXIT_OK
    print(f"{len(kept)} withheld result(s) kept:")
    for entry in kept:
        state = f"released at {_when(entry.released)}" if entry.released is not None else "not released"
        print(f"  {withheld_results.shown_code(entry.code)}  {_when(entry.created)}  "
              f"{printable(entry.tool, limit=60)} of {printable(entry.server or '(no name)', limit=40)}  "
              f"[{printable(entry.rule or 'no rule', limit=60)}]  {state}")
    print("Read and release one: agent-sentinel release CODE")
    return EXIT_OK


def shown(kept: withheld_results.Kept) -> tuple[str, bool]:
    """(what the person reads, whether all of the result is in it): the call, why its result was withheld,
    and the result as text."""
    arguments = printable_ends(json.dumps(kept.arguments, ensure_ascii=False, indent=1), limit=4_000)
    result = json.dumps(kept.result, ensure_ascii=False, indent=1)
    whole = len(result) <= MAX_SHOWN_CHARS
    lines = [
        f"A result that agent-sentinel withheld at {_when(kept.created)} (ref {printable(kept.ref or '-', limit=20)}):",
        "",
        f"The agent called the tool {printable(json.dumps(kept.tool, ensure_ascii=False), limit=120)} of the "
        f"server {printable(kept.server or '(no name)', limit=80)}, with these arguments:",
        arguments,
        "",
        f"Withheld by the rule {printable(kept.rule or '(none named)', limit=120)}: "
        f"{printable(kept.reason, limit=600)}",
        "",
        "What the tool returned (text from the tool; hidden and control characters are shown as escapes):",
        printable(result, limit=MAX_SHOWN_CHARS),
    ]
    if not whole:
        lines += ["", f"The result is longer than the {MAX_SHOWN_CHARS} characters shown here: it cannot be read "
                      "whole in a terminal, so it is not released."]
    else:
        lines += ["", "If you release it, the next time the agent makes exactly this call the proxy answers with "
                      "this result, as it is, without checking it again and without sending the call to the server. "
                      "It answers one call. Nothing else changes."]
    return "\n".join(lines), whole


def run(args: argparse.Namespace) -> int:
    folder = home.home_folder()
    if args.code is None:
        return _listed(folder)
    if not (_is_terminal(sys.stdin) and _is_terminal(sys.stdout)):
        raise CommandError("release runs only in a terminal a person types in: its question cannot be answered "
                           "through a pipe, a file or another program. Run it yourself, in a terminal")
    code = withheld_results.normal_code(args.code)
    if code is None:
        raise CommandError(f"{printable(args.code, limit=40)} is not a code: {withheld_results.CODE_CHARS} letters "
                           "and digits, as the refusal gave it (K7QM-2XPD)")
    try:
        kept = withheld_results.read(folder, code)
    except withheld_results.WithheldError as exc:
        raise CommandError(str(exc)) from None
    text, whole = shown(kept)
    print(text)
    if not whole:
        return EXIT_FAIL
    try:
        answer = input(f'Type "{CONFIRMATION}" to give this result to the agent at its next such call; anything '
                       "else leaves it withheld: ")
    except EOFError:
        answer = ""
    if answer.strip() != CONFIRMATION:
        print("Nothing was released.")
        return EXIT_FAIL
    try:
        until = withheld_results.release(folder, kept)
    except withheld_results.WithheldError as exc:
        raise CommandError(str(exc)) from None
    print(f"Released until {datetime.datetime.fromtimestamp(until).strftime('%H:%M:%S')}: have the agent make the "
          "same call again, and the proxy answers it from this result without running the tool.")
    return EXIT_OK
