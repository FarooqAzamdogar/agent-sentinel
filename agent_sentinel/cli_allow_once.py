"""`agent-sentinel allow-once CODE`: allow, once, a call that a hook refused because nobody could be asked.

    agent-sentinel allow-once K7QM-2XPD [--ttl SECONDS] [--state-dir DIR]

A hook that cannot show a person the question an "ask" rule puts (Claude
Code in bypassPermissions mode, auto mode under
hook.treat_auto_as_non_prompting, a host that cannot ask) refuses the call,
and its refusal gives a code. This command, run by a person in a terminal,
shows that call as an approval question shows it (every argument, the start
and the end of a long one, and the digest of the exact call) and asks for
the word "allow". It then writes a grant: the same call, in the same
session, under the same policy file, may run once within --ttl seconds (600
by default, at most 3600). Nothing else changes, and nothing is learnt:
see allow_once.py.

It refuses to run when its standard input or output is not a terminal, so
that it cannot be answered through a pipe or by a program, and the command
reader classes it as config_write, so that the hook templates refuse it to
the agent.
"""

from __future__ import annotations

import argparse
import datetime
import json
import sys
from typing import Any

from . import allow_once, home
from .cli_common import EXIT_ERROR, EXIT_FAIL, EXIT_OK, CommandError, full_path
from .textutil import printable, printable_ends

HELP = "allow once a call a hook refused because nobody could be asked (the code its refusal gave)"
DESCRIPTION = (
    "Allow, once, a call that a hook refused because the host would have shown nobody the question (bypass "
    "mode, hook.treat_auto_as_non_prompting, a host that cannot ask). The refusal gives a code. Run this in a "
    "terminal: it shows the whole call and asks you to type \"allow\". The same call, in the same session, under "
    "the same policy, may then run once."
)
EPILOG = f"""\
example:
  agent-sentinel allow-once K7QM-2XPD
  agent-sentinel allow-once K7QM-2XPD --ttl 120

It runs only in a terminal: never let the agent run it, or answer it for you. Read the call it shows: allow it
only if you expected exactly that call.

exit codes:
  0  allowed once    1  not allowed (you did not type "allow")
  2  a usage error: not a terminal, a code that is unknown, used or expired, a --ttl outside 1 to
     {allow_once.MAX_TTL_SECONDS}
"""
CONFIRMATION = "allow"


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("code", help="the code the refusal gave (K7QM-2XPD; the '-' and the case do not matter)")
    parser.add_argument("--ttl", type=_ttl, default=allow_once.DEFAULT_TTL_SECONDS, metavar="SECONDS",
                        help=f"how long the grant lasts if the call is not made first (default "
                             f"{allow_once.DEFAULT_TTL_SECONDS}, at most {allow_once.MAX_TTL_SECONDS})")
    parser.add_argument("--state-dir", metavar="DIR",
                        help="the hook's state folder, when its hook entry gives one (default: hook-state in the "
                             "agent-sentinel home folder)")


def _ttl(text: str) -> int:
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"must be a whole number of seconds, got {printable(text, limit=40)}")
    if not 0 < value <= allow_once.MAX_TTL_SECONDS:
        raise argparse.ArgumentTypeError(f"must be 1 to {allow_once.MAX_TTL_SECONDS} seconds, got {value}")
    return value


def _is_terminal(stream: Any) -> bool:
    """Whether a stream is a terminal (tests put a stand-in here)."""
    try:
        return bool(stream.isatty())
    except (AttributeError, ValueError, OSError):
        return False


def run(args: argparse.Namespace) -> int:
    if not (_is_terminal(sys.stdin) and _is_terminal(sys.stdout)):
        raise CommandError("allow-once runs only in a terminal a person types in: its question cannot be answered "
                           "through a pipe, a file or another program. Run it yourself, in a terminal")
    code = allow_once.normal_code(args.code)
    if code is None:
        raise CommandError(f"{printable(args.code, limit=40)} is not an allow-once code: {allow_once.CODE_CHARS} "
                           "letters and digits, as the refusal gave it (K7QM-2XPD)")
    state_dir = full_path(args.state_dir) if args.state_dir else str(home.hook_state_folder(home.home_folder()))
    try:
        refused = allow_once.read_offer(state_dir, code)
    except allow_once.AllowOnceError as exc:
        raise CommandError(str(exc)) from None
    print(question(refused, args.ttl))
    try:
        answer = input(f'Type "{CONFIRMATION}" to let this call run once; anything else refuses it: ')
    except EOFError:
        answer = ""
    if answer.strip() != CONFIRMATION:
        print("Nothing was allowed.")
        return EXIT_FAIL
    try:
        path, expires = allow_once.grant(state_dir, refused, args.ttl)
    except allow_once.AllowOnceError as exc:
        raise CommandError(str(exc)) from None
    until = datetime.datetime.fromtimestamp(expires).strftime("%H:%M:%S")
    print(f"Allowed once, until {until}: the next time the agent makes exactly this call in that session, it runs. "
          f"The grant is {path}; delete it to take it back.")
    return EXIT_OK


def question(refused: allow_once.Offer, ttl: int) -> str:
    """What the person reads: the call as an approval question shows it, and what allowing it does."""
    from .approvers import NotShowable, argument_lines
    from .session_limits import APPROVAL_DIGEST_CHARS

    try:
        arguments = "\n".join(argument_lines(refused.arguments))
    except NotShowable as exc:
        raise CommandError(f"the call cannot be shown whole, so it cannot be allowed here: {exc}") from None
    tool = printable_ends(json.dumps(refused.tool, ensure_ascii=False), limit=80)
    when = datetime.datetime.fromtimestamp(refused.created).strftime("%Y-%m-%d %H:%M:%S")
    lines = [
        f"A call that agent-sentinel refused at {when} (ref {printable(refused.ref, limit=20)}), because nobody "
        "could be asked about it:",
        "",
        f"The agent wants to call the tool {tool} (host {printable(refused.host, limit=40)}, session "
        f"{printable_ends(refused.session, limit=60)}).",
        "",
        "Arguments, as the agent wrote them (of a long value, only the start and the end are shown):",
        arguments,
        "",
        f"Why it was to be asked about: {printable(refused.reason, limit=300)}",
        f"Digest of this call: {refused.call_sha256[:APPROVAL_DIGEST_CHARS]}",
        f"Policy file: SHA-256 {refused.policy_sha256}",
        "",
        f"If you allow it, exactly this call (the same tool and arguments, in the same session, under the same policy "
        f"file) may run once within {ttl} seconds. Nothing else changes.",
    ]
    return "\n".join(lines)
