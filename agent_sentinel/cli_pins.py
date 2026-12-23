"""`agent-sentinel pins`: look at a proxy's pins file, and accept or forget a pinned definition.

    agent-sentinel pins list   --pins FILE [--older-than DAYS]
    agent-sentinel pins show   --pins FILE [--kind KIND] [NAME]
    agent-sentinel pins diff   --pins FILE [--kind KIND] [--policy POLICY] [NAME ...]
    agent-sentinel pins accept --pins FILE [--kind KIND] [--policy POLICY] [--force] [NAME ...]
    agent-sentinel pins forget --pins FILE [--kind KIND] [NAME ...]
    agent-sentinel pins renew  --pins FILE [--kind KIND] [--policy POLICY] [--force] [NAME ...]
    agent-sentinel pins export --pins FILE --out LOCK
    agent-sentinel pins diff|accept|forget --pins FILE --server

KIND is tool (the default), prompt, template or instructions (which takes no NAME).

--server is about the server itself, pinned by proxy --pin-server (pins.py,
"The server itself"): how it is launched and the name and version it
reports. diff shows what differs, accept makes what the proxy last saw the
pin, forget removes the pin (the proxy pins the server again at its next start).

The proxy pins each tool, prompt, resource template and the server's
instructions the first time it sees them (pins.py). When a pinned
definition changes, the proxy removes that entry for as long as it runs, and
keeps the new definition beside the pins file, in "<pins file>.pending".

    list    every pin: when it was first seen and last verified, its fingerprint, and whether a
            change waits. With --older-than DAYS only the pins taken more than DAYS ago, or of
            an unknown age (pins.py, "Ages"); exit code 1 when there is one
    show    one pinned definition, as the server sent it
    diff    what changed: the pinned definition beside the new one, line by line, and what
            the scanner finds in the new one. Exit code 1 when a change waits, else 0
    accept  make the new definition the pinned one, after showing the change and asking
    forget  remove a pin, so that the proxy pins the next definition it sees
    renew   take a pinned definition again, after showing it: its first_seen becomes now, so
            that proxy --pin-max-age counts its age afresh
    export  write the lists and the instructions as a reviewed lock (pins.lock_bytes: sorted,
            indented, no machine's own stamps or paths) to LOCK, a file that must not exist yet.
            Commit it and review it; proxy --pins-seed and inspect --lock read it. Nothing signs
            it: it is as trustworthy as the review of the commit that changed it

accept, forget and renew are for the operator only: they ask for a yes on a
terminal and refuse to run without one, so neither an agent nor a script can
accept a change. accept scans the new definition again (the pending file is
a plain file, which anything that can write there could have edited) and
refuses one in which the scanner finds what the policy blocks
(injection.block_severity; "high" without --policy) unless --force is given.
Both copy the pins file to a backup first, write it atomically, and refuse
if the file changed while the person was deciding. They write under the
lock every writer of the pins file takes (pins.pins_lock), so a proxy that
saves at the same moment waits, and they take what was accepted or forgotten
out of the changes that wait as those are then: a change the proxy noted
while the person was deciding still waits afterwards. A running proxy keeps
the pins it started with: restart it afterwards.

Everything the server wrote (names, definitions) is printed through
`printable`, and definitions as JSON with every character outside ASCII
escaped, so a look-alike letter or a hidden character shows as \\uXXXX.
"""

from __future__ import annotations

import argparse
import difflib
import json
import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from . import definition_change, stderr_lines
from .cli_common import EXIT_FAIL, EXIT_OK, CommandError, load_policy, shell_line, shown_path
from .firewall import Firewall
from .launch import masked, unhashed_code
from .pins import (
    INFO_FIELDS,
    INSTRUCTIONS,
    KIND_WORDS,
    LAUNCH_FIELDS,
    PINNED_LISTS,
    Pin,
    PinsFile,
    PinsFileError,
    ServerPin,
    fingerprint,
    launch_changes,
    now,
    pending_path,
    pins_file_bytes,
    pins_in,
    PinsFileNotWritten,
    age_text,
    lock_bytes,
    pins_lock,
    read_pins_file,
    server_changes,
    write_pins_file,
)
from .pins import older_than as older_than_days
from .policy import Policy
from .textutil import printable

HELP = ("look at a proxy's pins, accept, forget or renew a pinned definition, and export a reviewed lock "
        "(pins list, show, diff, accept, forget, renew, export)")
DESCRIPTION = (
    "Look at the definitions a proxy has pinned (--pins FILE), see what changed in one it removed, and, on a "
    "terminal, accept the new definition, forget the pin or renew it. Export the pins as a reviewed lock."
)
EPILOG = """\
examples:
  agent-sentinel pins list --pins ~/.agent-sentinel/pins/claude-desktop-github.json
  agent-sentinel pins diff --pins PINS                      every change that waits
  agent-sentinel pins accept --pins PINS create_issue       on a terminal: look, then answer y
  agent-sentinel pins accept --pins PINS --kind instructions
  agent-sentinel pins forget --pins PINS --kind prompt summarize
  agent-sentinel pins diff --pins PINS --server                how the server changed (proxy --pin-server)
  agent-sentinel pins list --pins PINS --older-than 90         pins taken more than 90 days ago (exit code 1)
  agent-sentinel pins export --pins PINS --out mcp-lock.json   a lock to commit (proxy --pins-seed, inspect --lock)

After accept, forget or renew, restart the proxy (restart the MCP client): a running proxy keeps its pins.
"""

ACTIONS = ("list", "show", "diff", "accept", "forget", "renew", "export")
# --kind words, and the section of the pins file each one names.
SECTIONS = {word: section for section, word in KIND_WORDS.items()}
# The longest definition (in lines of indented JSON) compared line by line; longer ones are
# compared member by member only, so that a hostile definition cannot make the comparison slow.
MAX_DIFF_LINES = 2_000
# What a finding's excerpt is cut to when it is printed.
MAX_EXCERPT_CHARS = 160
# The most days --older-than takes (a hundred years, as proxy --pin-max-age).
MAX_DAYS = 36_500


def add_arguments(parser: argparse.ArgumentParser) -> None:
    actions = parser.add_subparsers(dest="pins_action", required=True, metavar="{" + ",".join(ACTIONS) + "}")
    helps = {
        "list": "every pin, and the changes that wait",
        "show": "one pinned definition",
        "diff": "what changed in a definition the proxy removed (exit code 1 when a change waits)",
        "accept": "on a terminal: make the new definition the pinned one",
        "forget": "on a terminal: remove a pin, so the next definition seen is pinned",
        "renew": "on a terminal: take a pinned definition again, so that its age is counted from now",
        "export": "write the pins as a reviewed lock, for proxy --pins-seed and inspect --lock",
    }
    for action in ACTIONS:
        sub = actions.add_parser(action, help=helps[action], description=helps[action].capitalize() + ".")
        sub.add_argument("--pins", required=True, metavar="FILE", help="the pins file (proxy --pins)")
        if action == "list":
            sub.add_argument("--older-than", type=days, default=None, metavar="DAYS",
                             help="only the pins taken more than DAYS ago, or of an unknown age (exit code 1 when "
                                  "there is one)")
            continue
        if action == "export":
            sub.add_argument("--out", required=True, metavar="LOCK",
                             help="the lock file to write; it must not exist yet")
            continue
        sub.add_argument("--kind", choices=tuple(SECTIONS), default=None,
                         help="what NAME is: tool (the default), prompt, template, or instructions (no NAME)")
        if action in ("diff", "accept", "renew"):
            sub.add_argument("--policy", metavar="POLICY",
                             help="judge the new definition by this policy's injection.block_severity, and its tool "
                                  "names for shadowing (default: block at high)")
        if action in ("accept", "renew"):
            sub.add_argument("--force", action="store_true",
                             help=f"{action} a definition even if the scanner finds what the policy would block")
        if action in ("diff", "accept", "forget"):
            sub.add_argument("--server", action="store_true",
                             help="the server itself (pinned by proxy --pin-server): how it is launched and what it "
                                  "says it is; takes no NAME")
        many = "*" if action in ("diff", "accept", "forget", "renew") else "?"
        sub.add_argument("names", nargs=many, metavar="NAME", help="the name of the tool, prompt or template")


def days(text: str) -> float:
    """An argparse type: a number of days, from 0 to MAX_DAYS."""
    try:
        value = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"must be a number of days, got {printable(text, limit=40)!r}") from None
    if not 0 <= value <= MAX_DAYS:  # not NaN either
        raise argparse.ArgumentTypeError(f"must be from 0 to {MAX_DAYS} days")
    return value


def run(args: argparse.Namespace) -> int:
    path = Path(args.pins)
    if args.pins_action == "list":
        return _list(path, args.older_than)
    if args.pins_action == "export":
        return _export(path, Path(args.out))
    if getattr(args, "server", False):
        return _server_command(path, args)
    targets = _targets(args)
    if args.pins_action == "show":
        return _show(path, targets)
    if args.pins_action == "diff":
        return _diff(path, targets, _judge(args, path))
    if not on_a_terminal():
        raise CommandError(
            f"pins {args.pins_action} asks a person for a yes, so it runs only on a terminal "
            "(an agent or a script cannot change pins)"
        )
    if args.pins_action == "accept":
        return _accept(path, targets, _judge(args, path), args.force)
    if args.pins_action == "renew":
        return _renew(path, targets, _judge(args, path), args.force)
    return _forget(path, targets)


def on_a_terminal() -> bool:
    """Whether a person can be asked: stdin and stdout are both a terminal."""
    try:
        return sys.stdin.isatty() and sys.stdout.isatty()
    except (AttributeError, ValueError):
        return False


# ---- what the command line names ----------------------------------------------------------------

@dataclass(frozen=True)
class Target:
    """One entry of a pins file: its section (PINNED_LISTS or INSTRUCTIONS), and its name (None for instructions)."""

    section: str
    name: str | None

    def __str__(self) -> str:
        if self.section == INSTRUCTIONS:
            return "the server's instructions"
        return f"{KIND_WORDS[self.section]} '{printable(self.name, limit=100)}'"


def _targets(args: argparse.Namespace) -> list[Target] | None:
    """The entries the command line names; None for "every entry" (diff without names)."""
    names = args.names if isinstance(args.names, list) else ([args.names] if args.names else [])
    section = SECTIONS[args.kind] if args.kind else None
    if section == INSTRUCTIONS:
        if names:
            raise CommandError("--kind instructions takes no NAME: a server has one set of instructions")
        return [Target(INSTRUCTIONS, None)]
    if not names:
        if args.pins_action == "diff":
            return None if section is None else [Target(section, None)]  # every change of that kind
        raise CommandError(f"pins {args.pins_action} needs the NAME of a tool, prompt or template "
                           "(or --kind instructions)")
    return [Target(section or "tools", name) for name in dict.fromkeys(names)]


# ---- reading the files --------------------------------------------------------------------------

def _read_pins(path: Path) -> tuple[PinsFile, bytes]:
    """The pins file, and its bytes as read (to see later whether it changed meanwhile)."""
    try:
        data = pins_file_bytes(path)
        return pins_in(data), data
    except FileNotFoundError:
        raise CommandError(f"there is no pins file at {os.path.abspath(path)}") from None
    except PinsFileError as exc:
        raise CommandError(f"cannot use the pins file: {path}: {exc}") from None
    except OSError as exc:
        raise CommandError(f"cannot read the pins file {path}: {exc.strerror or type(exc).__name__}") from None


def _read_pending(path: Path) -> PinsFile:
    """The changes that wait beside a pins file (none if there is no pending file)."""
    waiting = pending_path(path)
    try:
        return read_pins_file(waiting)
    except FileNotFoundError:
        return PinsFile()
    except PinsFileError as exc:
        raise CommandError(f"cannot use the file of changes that wait: {exc}") from None
    except OSError as exc:
        raise CommandError(f"cannot read {waiting}: {exc.strerror or type(exc).__name__}") from None


def _pin_of(pins: PinsFile, target: Target) -> Pin | None:
    if target.section == INSTRUCTIONS:
        return pins.instructions
    return pins.lists[target.section].get(target.name or "")


def _entries(pins: PinsFile) -> list[tuple[Target, Pin]]:
    """Every pin of a file, section by section, in the order they were pinned."""
    entries = [(Target(section, name), pin) for section in PINNED_LISTS for name, pin in pins.lists[section].items()]
    if pins.instructions is not None:
        entries.append((Target(INSTRUCTIONS, None), pins.instructions))
    return entries


def _waiting(pins: PinsFile, pending: PinsFile, targets: list[Target] | None) -> list[tuple[Target, Pin]]:
    """The changes that wait and are not yet the pinned definition, of the entries named (None: all)."""
    found = []
    for target, new in _entries(pending):
        if targets is not None and not any(
            wanted.section == target.section and wanted.name in (None, target.name) for wanted in targets
        ):
            continue
        old = _pin_of(pins, target)
        if old is not None and old.sha256 == new.sha256:
            continue  # accepted already
        found.append((target, new))
    return found


# ---- list and show --------------------------------------------------------------------------------

def _list(path: Path, older_than: float | None = None) -> int:
    if older_than is not None:
        return _list_old(path, older_than)
    pins, _ = _read_pins(path)
    pending = _read_pending(path)
    waiting = {(target.section, target.name) for target, _ in _waiting(pins, pending, None)}
    print(f"Pins file: {shown_path(os.path.abspath(path))} (version {pins.version} on disk)")
    for section in PINNED_LISTS:
        entries = pins.lists[section]
        print(f"\n{KIND_WORDS[section]}s ({len(entries)})")
        for name, pin in entries.items():
            print(f"  {_pin_line(name, pin, (section, name) in waiting)}")
        for target, _ in _waiting(pins, pending, [Target(section, None)]):
            if target.name not in entries:
                print(f"  {printable(target.name, limit=100)}  not pinned; a definition waits (pins diff)")
    if pins.instructions is not None:
        print(f"\ninstructions\n  {_pin_line(None, pins.instructions, (INSTRUCTIONS, None) in waiting)}")
    else:
        print("\ninstructions: none pinned")
    server_waits = _server_waiting(pins, pending) is not None
    if pins.server is not None or server_waits:
        _print_server_summary(pins.server, server_waits)
    if waiting:
        print(f"\n{len(waiting)} change(s) wait: {shell_line(['agent-sentinel', 'pins', 'diff', '--pins', str(path)])}")
    if server_waits:
        command = shell_line(["agent-sentinel", "pins", "diff", "--server", "--pins", str(path)])
        print(f"\nThe server changed: {command}")
    return EXIT_OK


def _list_old(path: Path, older_than: float) -> int:
    """pins list --older-than: the pins taken more than `older_than` days ago, or of unknown age (pins.py, "Ages")."""
    pins, _ = _read_pins(path)
    at = now()
    old = [(target, pin) for target, pin in _entries(pins) if older_than_days(pin, older_than, at)]
    print(f"Pins file: {shown_path(os.path.abspath(path))}: {len(old)} of {len(_entries(pins))} pin(s) were taken "
          f"more than {older_than:g} day(s) ago, or have no known age")
    for target, pin in old:
        print(f"  {target}: {age_text(pin, at)}  ({_pin_line(None, pin, False)})")
    if old:
        print("Review each, and take it again on a terminal with: agent-sentinel pins renew --pins "
              f"{shown_path(path)} [--kind KIND] NAME")
    return EXIT_FAIL if old else EXIT_OK


def _pin_line(name: str | None, pin: Pin, changed: bool) -> str:
    parts = [] if name is None else [printable(name, limit=100)]
    if pin.sha256_v1 is not None:
        parts.append(f"pinned by agent-sentinel 0.4 (sha256 {pin.sha256_v1[:12]}); its definition is not known")
    else:
        verified = f", last verified {printable(pin.last_verified, limit=40)}" if pin.last_verified else ""
        parts.append(f"first seen {printable(pin.first_seen or '?', limit=40)}{verified}, "
                     f"sha256 {(pin.sha256 or '?')[:12]}")
        if pin.definition is None:
            parts.append("(too large to keep: fingerprint only)")
    if changed:
        parts.append("CHANGED: a new definition waits (pins diff)")
    return "  ".join(parts)


def _show(path: Path, targets: list[Target] | None) -> int:
    pins, _ = _read_pins(path)
    assert targets is not None
    target = targets[0]
    pin = _pin_of(pins, target)
    if pin is None:
        raise CommandError(f"{target} is not pinned in {path}")
    print(f"{target}: {_pin_line(None, pin, False)}")
    if pin.definition is None:
        print("The definition is not stored, only its fingerprint.")
        return EXIT_OK
    print("Definition, as the server sent it (characters outside ASCII written as \\uXXXX):")
    for line in definition_lines(pin.definition):
        print(f"  {printable(line, limit=100_000)}")
    return EXIT_OK


def definition_lines(definition: dict[str, Any]) -> list[str]:
    """A definition as indented JSON lines, keys sorted, every character outside ASCII escaped."""
    return json.dumps(definition, indent=2, sort_keys=True, ensure_ascii=True).splitlines()


# ---- diff --------------------------------------------------------------------------------------

@dataclass(frozen=True)
class _Judge:
    """How a new definition is judged: the policy's threshold, and the tool names of other servers."""

    firewall: Firewall
    foreign_tools: frozenset[str]

    @property
    def threshold(self) -> str | None:
        return self.firewall.policy.block_severity


def _judge(args: argparse.Namespace, path: Path) -> _Judge:
    policy = Policy()
    if getattr(args, "policy", None):
        loaded = load_policy(args.policy)
        if loaded is None:
            raise CommandError("the policy cannot be loaded (see above)")
        policy = loaded
    firewall = Firewall(policy)  # no audit log: nothing here is a decision about traffic
    try:
        own = set(read_pins_file(path).lists["tools"])
    except (OSError, ValueError):
        own = set()
    return _Judge(firewall, firewall.foreign_tool_names(own))


def _diff(path: Path, targets: list[Target] | None, judge: _Judge) -> int:
    pins, _ = _read_pins(path)
    waiting = _waiting(pins, _read_pending(path), targets)
    if targets is not None and any(target.name is not None for target in targets):
        missing = [target for target in targets if not any(found == target for found, _ in waiting)]
        for target in missing:
            print(f"{target}: no change waits")
    if not waiting:
        if targets is None:
            print("No change waits: every definition the proxy saw matches its pin.")
        return EXIT_OK
    for number, (target, new) in enumerate(waiting):
        if number:
            print()
        _print_change(target, _pin_of(pins, target), new, judge)
    print(f"\n{len(waiting)} change(s) wait. To accept one, on a terminal: agent-sentinel pins accept --pins "
          f"{shown_path(path)} [--kind KIND] NAME")
    return EXIT_FAIL


def _print_change(target: Target, old: Pin | None, new: Pin, judge: _Judge) -> None:
    """Print one change: the pinned definition beside the new one, then what the scanner finds in the new one."""
    seen = printable(new.first_seen or "?", limit=40)
    print(f"{target}: changed (the new definition was seen {seen})")
    if new.definition is None:
        print("  The new definition was too large to keep, so it cannot be shown or accepted. To pin it, forget the")
        print("  old pin (pins forget) and restart the proxy: the next definition it sees is pinned as it is.")
        return
    if old is None:
        print("  It is not pinned now: the proxy pins the next definition it sees, or with --new-entries withhold "
              "holds it back until it is accepted. The new one:")
        _print_lines("+", definition_lines(new.definition))
    elif old.definition is None:
        why = "it was pinned by agent-sentinel 0.4" if old.sha256_v1 is not None else "it was too large to keep"
        print(f"  The pinned definition is not stored ({why}). The new one:")
        _print_lines("+", definition_lines(new.definition))
    else:
        _print_comparison(old.definition, new.definition)
    _print_findings(target, new.definition, judge)


def _print_comparison(old: dict[str, Any], new: dict[str, Any]) -> None:
    changed = sorted(key for key in set(old) | set(new) if old.get(key, _MISSING) != new.get(key, _MISSING))
    print(f"  Changed: {', '.join(printable(key, limit=60) for key in changed)}")
    # In words first (definition_change.py): whether it takes more than it did. It decides nothing.
    found = definition_change.changes(old, new)
    print(f"  What the change does: {definition_change.verdict(found)}.")
    for change in found:
        print(f"    [{change.kind}] {printable(change.text, limit=400)}")
    before, after = definition_lines(old), definition_lines(new)
    if len(before) > MAX_DIFF_LINES or len(after) > MAX_DIFF_LINES:
        print(f"  (too long to compare line by line: {len(before)} and {len(after)} lines; use pins show)")
        return
    for line in list(difflib.unified_diff(before, after, "pinned", "new", lineterm="", n=2)):
        print(f"  {printable(line, limit=100_000)}")


_MISSING = object()


def _print_lines(mark: str, lines: list[str]) -> None:
    for line in lines[:MAX_DIFF_LINES]:
        print(f"  {mark}{printable(line, limit=100_000)}")
    if len(lines) > MAX_DIFF_LINES:
        print(f"  ... {len(lines) - MAX_DIFF_LINES} more line(s): use pins show after accepting, or the pending file")


def _findings(target: Target, definition: dict[str, Any], judge: _Judge) -> tuple[list[Any], bool]:
    """What the scanner finds in a definition, read as the proxy reads it, and whether it reaches the threshold."""
    if target.section == INSTRUCTIONS:
        decision = judge.firewall.scan_result("instructions", definition.get(INSTRUCTIONS, ""),
                                              event="server_instructions", log_clean=False)
    else:
        event = "tool_description" if target.section == "tools" else "list_item"
        foreign = judge.foreign_tools if target.section == "tools" else frozenset()
        decision = judge.firewall.scan_result(target.name or "?", definition, event=event, log_clean=False,
                                              foreign_tools=foreign)
    return decision.findings, not decision.allowed


def _print_findings(target: Target, definition: dict[str, Any], judge: _Judge) -> None:
    findings, blocks = _findings(target, definition, judge)
    if not findings:
        print("  Scanner: nothing found in the new definition.")
        return
    threshold = judge.threshold or "nothing (block_severity is null)"
    print(f"  Scanner, on the new definition (the policy blocks from {threshold}):")
    for finding in findings:
        excerpt = printable(judge.firewall.shown_excerpt(finding.excerpt), limit=MAX_EXCERPT_CHARS)
        print(f"    {finding.severity:6}  {printable(finding.rule, limit=60)}: {excerpt}")
    if blocks:
        print("  The proxy would remove it for these findings even if it were accepted.")


# ---- accept and forget ------------------------------------------------------------------------

def _accept(path: Path, targets: list[Target] | None, judge: _Judge, force: bool) -> int:
    assert targets is not None
    pins, original = _read_pins(path)
    pending = _read_pending(path)
    waiting = dict(_waiting(pins, pending, targets))
    for target in targets:
        if target not in waiting:
            raise CommandError(f"no new definition of {target} waits in {pending_path(path)}. The proxy keeps one "
                               "there when a pinned definition changes, or with --new-entries withhold when a new "
                               "entry appears (it needs --pins)")
    accepted = []
    for target in targets:
        new = waiting[target]
        _print_change(target, _pin_of(pins, target), new, judge)
        if new.definition is None:
            continue
        _, blocks = _findings(target, new.definition, judge)
        if blocks and not force:
            print(f"  Not accepted: the scanner finds what the policy blocks. Read it closely; to accept it anyway, "
                  "add --force (the proxy would still remove it, unless the policy's block_severity allows it).")
            continue
        if not _yes(f"Accept this as the pinned definition of {target}?"):
            print("  Not accepted.")
            continue
        accepted.append((target, Pin(sha256=fingerprint(new.definition), first_seen=now(), definition=new.definition)))
    if not accepted:
        return EXIT_FAIL
    for target, pin in accepted:
        _set_pin(pins, target, pin)

    def settle(waiting: PinsFile) -> None:
        # What was accepted waits no longer. A newer change of the same entry, noted meanwhile, still does.
        for target, pin in accepted:
            newest = _pin_of(waiting, target)
            if newest is not None and newest.sha256 == pin.sha256:
                _set_pin(waiting, target, None)

    backup = _save(path, pins, original, settle)
    for target, _ in accepted:
        print(f"Accepted {target}.")
    _print_after(path, backup)
    return EXIT_OK if len(accepted) == len(targets) else EXIT_FAIL


def _forget(path: Path, targets: list[Target] | None) -> int:
    assert targets is not None
    pins, original = _read_pins(path)
    _read_pending(path)  # said now, before anything is asked, if what waits cannot be read
    for target in targets:
        if _pin_of(pins, target) is None:
            raise CommandError(f"{target} is not pinned in {path}")
    forgotten = []
    for target in targets:
        question = (f"Forget the pin of {target}? The next definition the proxy sees is pinned as it is, "
                    "compared with nothing.")
        if _yes(question):
            forgotten.append(target)
        else:
            print("  Kept.")
    if not forgotten:
        return EXIT_FAIL
    for target in forgotten:
        _set_pin(pins, target, None)

    def settle(waiting: PinsFile) -> None:
        for target in forgotten:
            _set_pin(waiting, target, None)

    backup = _save(path, pins, original, settle)
    for target in forgotten:
        print(f"Forgot {target}.")
    _print_after(path, backup)
    return EXIT_OK if len(forgotten) == len(targets) else EXIT_FAIL


def _renew(path: Path, targets: list[Target] | None, judge: _Judge, force: bool) -> int:
    """pins renew: show each pinned definition named, and on a yes take it again (first_seen now)."""
    assert targets is not None
    pins, original = _read_pins(path)
    _read_pending(path)  # said now, before anything is asked, if what waits cannot be read
    for target in targets:
        pin = _pin_of(pins, target)
        if pin is None:
            raise CommandError(f"{target} is not pinned in {path}")
        if pin.definition is None:
            raise CommandError(f"the definition of {target} is not stored (it was too large to keep, or pinned by "
                               "agent-sentinel 0.4), so it cannot be looked at before it is taken again. Forget the "
                               "pin instead: the proxy pins what it sees next, or with --new-entries withhold holds "
                               "it back for pins accept")
    renewed = []
    for target in targets:
        pin = _pin_of(pins, target)
        assert pin is not None and pin.definition is not None
        print(f"{target}: {age_text(pin)} ({_pin_line(None, pin, False)}). The pinned definition:")
        _print_lines(" ", definition_lines(pin.definition))
        _print_findings(target, pin.definition, judge)
        _, blocks = _findings(target, pin.definition, judge)
        if blocks and not force:
            print("  Not renewed: the scanner finds what the policy blocks. Read it closely; to renew it anyway, add "
                  "--force (the proxy would still remove it, unless the policy's block_severity allows it).")
            continue
        if not _yes(f"Take this definition of {target} again, as of now?"):
            print("  Not renewed.")
            continue
        renewed.append((target, Pin(sha256=pin.sha256, first_seen=now(), definition=pin.definition)))
    if not renewed:
        return EXIT_FAIL
    for target, pin in renewed:
        _set_pin(pins, target, pin)
    backup = _save(path, pins, original, lambda waiting: None)
    for target, _ in renewed:
        print(f"Renewed {target}.")
    _print_after(path, backup)
    return EXIT_OK if len(renewed) == len(targets) else EXIT_FAIL


def _export(path: Path, out: Path) -> int:
    """pins export: write the pins file's lists and instructions as a reviewed lock (pins.lock_bytes)."""
    pins, _ = _read_pins(path)
    try:
        data = lock_bytes(pins)
    except PinsFileNotWritten as exc:
        raise CommandError(str(exc)) from None
    try:
        with open(out, "xb") as handle:
            handle.write(data)
    except FileExistsError:
        raise CommandError(f"{out} exists already, and export never writes over a file. Remove it first (it is in "
                           "git, so the review shows what changed), or name another file") from None
    except OSError as exc:
        raise CommandError(f"cannot write the lock {out}: {_said(exc)}") from None
    entries = _entries(pins)
    unseen = sum(1 for _, pin in entries if pin.definition is None)
    print(f"Wrote the lock {shown_path(os.path.abspath(out))}: " + ", ".join(
        f"{len(pins.lists[section])} {KIND_WORDS[section]}(s)" for section in PINNED_LISTS)
        + (", the instructions" if pins.instructions is not None else ""))
    if unseen:
        print(f"{unseen} of them are a fingerprint alone (too large to keep, or pinned by agent-sentinel 0.4): a "
              "reviewer cannot read those definitions in the lock.")
    waiting = _waiting(pins, _read_pending(path), None)
    if waiting:
        print(f"{len(waiting)} change(s) wait beside the pins file and are not in the lock (pins diff).")
    print("Review it and commit it. A proxy holds a server to it with --pins-seed LOCK, and inspect --lock LOCK "
          "-- <server command> compares a server with it. Nothing signs the file: it is as trustworthy as the "
          "review of the commit that changed it.")
    return EXIT_OK


def _yes(question: str) -> bool:
    try:
        answer = input(f"{question} [y/N] ")
    except EOFError:
        return False
    return answer.strip().lower() in ("y", "yes")


def _set_pin(pins: PinsFile, target: Target, pin: Pin | None) -> None:
    if target.section == INSTRUCTIONS:
        pins.instructions = pin
    elif pin is None:
        pins.lists[target.section].pop(target.name or "", None)
    else:
        pins.lists[target.section][target.name or ""] = pin


def _save(path: Path, pins: PinsFile, original: bytes, settle: Callable[[PinsFile], None]) -> Path:
    """Write the pins file as the person left it, and what still waits beside it; return the backup of the old file.

    All of it under the pins file's lock (pins.pins_lock), so that a proxy
    saving at that moment waits for this and this for it: neither writes
    over what the other wrote. With the lock held, the pins file must still
    be the one that was read (`original`); it is backed up and written
    (_write). The changes that wait are read again, as they are now, and
    `settle` takes out of them what the person dealt with, so that a change
    a proxy noted while the person was deciding still waits afterwards.
    CommandError, with nothing written, when the lock cannot be had.
    """
    try:
        with pins_lock(path):
            waiting = _read_pending(path)
            backup = _write(path, pins, original)
            settle(waiting)
            _write_pending(path, waiting)
    except OSError as exc:
        raise CommandError(f"cannot write the pins file {path}: {_said(exc)}") from None
    return backup


def _write(path: Path, pins: PinsFile, original: bytes) -> Path:
    """Back up the pins file, then write it atomically; refuse if it changed since it was read. Returns the backup.

    Called with the pins file's lock held (_save).
    """
    try:
        try:
            unchanged = pins_file_bytes(path) == original
        except PinsFileError:  # no longer a file that is read: it is not the one that was
            unchanged = False
        if not unchanged:
            raise CommandError("the pins file changed while you were deciding (a proxy pinned something new); "
                               "nothing was written. Run the command again")
        backup = _backup(path, original)
        write_pins_file(path, pins)
    except OSError as exc:
        raise CommandError(f"cannot write the pins file {path}: {_said(exc)}") from None
    return backup


def _said(error: OSError) -> str:
    """What an error of the system, or of the pins writer, says went wrong (the writer's own have no strerror)."""
    return error.strerror or str(error) or type(error).__name__


def _backup(path: Path, data: bytes) -> Path:
    """Copy the pins file's bytes to <file>.<time>.bak, never over an existing file."""
    stamp = now().replace(":", "").replace("-", "")
    for number in range(100):
        backup = path.with_name(f"{path.name}.{stamp}{f'-{number}' if number else ''}.bak")
        try:
            with open(backup, "xb") as handle:
                handle.write(data)
            return backup
        except FileExistsError:
            continue
    raise CommandError(f"cannot find a free name for a backup of {path}")


def _write_pending(path: Path, pending: PinsFile) -> None:
    """Write what still waits, or remove the pending file when nothing does."""
    waiting = pending_path(path)
    try:
        if _entries(pending) or pending.server is not None:
            write_pins_file(waiting, pending)
        elif waiting.exists():
            waiting.unlink()
    except OSError as exc:
        stderr_lines.say(f"agent-sentinel: could not update {printable(str(waiting), limit=300)}: "
                         f"{printable(_said(exc), limit=500)}")


# ---- the server itself (--server) ----------------------------------------------------------------

def _server_command(path: Path, args: argparse.Namespace) -> int:
    """pins diff|accept|forget --server: the server's own pin (proxy --pin-server)."""
    if args.names or args.kind:
        raise CommandError("--server is about the server itself: it takes no NAME and no --kind")
    if args.pins_action == "diff":
        return _diff_server(path)
    if not on_a_terminal():
        raise CommandError(f"pins {args.pins_action} asks a person for a yes, so it runs only on a terminal "
                           "(an agent or a script cannot change pins)")
    if args.pins_action == "accept":
        return _accept_server(path)
    return _forget_server(path)


def _server_waiting(pins: PinsFile, pending: PinsFile) -> ServerPin | None:
    """The server identity that waits in the pending file and is not the pin already; None when none does."""
    new = pending.server
    if new is None:
        return None
    old = pins.server
    if old is not None and not launch_changes(old.launch, new.launch, masked) and (
            new.info is None or (old.info is not None and not server_changes(old.info, new.info))):
        return None  # accepted already
    return new


def _shown_value(value: str | None) -> str:
    """A pinned value to print. A pin written before credentials were masked may hold one: it is masked here."""
    return "(none)" if value is None else repr(printable(masked(value), limit=1000))


def _print_server_summary(pin: ServerPin | None, changed: bool) -> None:
    print("\nserver (proxy --pin-server)")
    if pin is None:
        print("  not pinned; a new identity waits (pins diff --server)")
        return
    launch = pin.launch.get("package") or pin.launch.get("script") or pin.launch.get("executable")
    says = (f", reports {_shown_value(pin.info.get('name'))} {_shown_value(pin.info.get('version'))}"
            if pin.info is not None else ", has not answered a handshake yet")
    print(f"  first seen {printable(pin.first_seen or '?', limit=40)}: launched as {_shown_value(launch)}{says}"
          + ("  CHANGED: a new identity waits (pins diff --server)" if changed else ""))
    unhashed = unhashed_code(pin.launch)
    if unhashed:
        print(f"  note: {unhashed}")
    if pin.launch.get("command_sha256") is None:
        print("  note: pinned before the whole command line was; the proxy completes the pin at its next start")


def _print_server_change(old: ServerPin | None, new: ServerPin) -> None:
    """The pinned identity beside the one seen, field by field (names and values printable)."""
    print(f"the server: changed (seen {printable(new.first_seen or '?', limit=40)})")
    for section, fields, pinned, seen in (("launch", LAUNCH_FIELDS, old.launch if old else None, new.launch),
                                          ("info", INFO_FIELDS, old.info if old else None, new.info)):
        if seen is None:
            print(f"  {section}: not seen yet (the proxy pins it at the next start once this is accepted)")
            continue
        changed = set(fields) if pinned is None else set(
            launch_changes(pinned, seen, masked) if section == "launch" else server_changes(pinned, seen))
        for name in fields:
            after = _shown_value(seen.get(name))
            if name in changed:
                before = _shown_value(pinned.get(name)) if pinned is not None else "(not pinned)"
                print(f"  {section}.{name}: CHANGED  pinned {before}  now {after}")
            else:
                print(f"  {section}.{name}: {after}")


def _diff_server(path: Path) -> int:
    pins, _ = _read_pins(path)
    new = _server_waiting(pins, _read_pending(path))
    if new is None:
        print("No change of the server waits." + ("" if pins.server is not None else
                                                  " (The server is not pinned: the proxy pins it with --pin-server.)"))
        return EXIT_OK
    _print_server_change(pins.server, new)
    print(f"\nTo accept it, on a terminal: agent-sentinel pins accept --server --pins {shown_path(path)}")
    return EXIT_FAIL


def _accept_server(path: Path) -> int:
    pins, original = _read_pins(path)
    pending = _read_pending(path)
    new = _server_waiting(pins, pending)
    if new is None:
        raise CommandError(f"no new identity of the server waits in {pending_path(path)}. The proxy keeps one there "
                           "when a server pinned with --pin-server changes")
    _print_server_change(pins.server, new)
    if not _yes("Accept this as the pinned server?"):
        print("  Not accepted.")
        return EXIT_FAIL
    pins.server = ServerPin(launch=dict(new.launch), info=dict(new.info) if new.info is not None else None,
                            first_seen=now())

    def settle(waiting: PinsFile) -> None:
        # The identity that was accepted waits no longer. Another one, noted meanwhile, still does.
        if _server_waiting(pins, waiting) is None:
            waiting.server = None

    backup = _save(path, pins, original, settle)
    print("Accepted the server as it is now.")
    _print_after(path, backup)
    return EXIT_OK


def _forget_server(path: Path) -> int:
    pins, original = _read_pins(path)
    _read_pending(path)  # said now, before anything is asked, if what waits cannot be read
    if pins.server is None:
        raise CommandError(f"the server is not pinned in {path}")
    if not _yes("Forget the server's pin? The proxy pins the server as it finds it at its next start."):
        print("  Kept.")
        return EXIT_FAIL
    pins.server = None

    def settle(waiting: PinsFile) -> None:
        waiting.server = None

    backup = _save(path, pins, original, settle)
    print("Forgot the server's pin.")
    _print_after(path, backup)
    return EXIT_OK


def _print_after(path: Path, backup: Path) -> None:
    print(f"Pins file: {shown_path(os.path.abspath(path))} (the old one is in {shown_path(backup)})")
    print("Next: restart the proxy (restart the MCP client). A running proxy keeps the pins it started with, and "
          "an entry it removed stays removed until it restarts.")
