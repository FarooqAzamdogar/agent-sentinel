"""`agent-sentinel explain AUDIT_LOG`: why calls were blocked, and what would allow them.

    agent-sentinel explain audit.jsonl --ref 7f3a9c21
    agent-sentinel explain audit.jsonl --last 5 --policy policy.json
    agent-sentinel explain audit.jsonl --ref 7f3a9c21 --policy policy.json --draft

The agent is told only a short sentence and a reference, "(ref 7f3a9c21)",
which the user can paste here. The audit record with that reference names
the rule that decided; this command shows it with the call, what in the call
the rule matched, the reason, and a "to allow" hint for that kind of rule.
With --policy it also describes the rule as the policy has it now, says on
which line of the file it is written, and checks the logged call against
that policy again, to show whether a change already allows it.

With --draft (and --policy) it prints the narrowest change to the policy
that would have let that one call through, as JSON to paste, with what else
the change lets through (fix_hints.draft_exception). It only prints: no
policy file is ever written. For a protective rule, and for a call that
names a file agent-sentinel protects, it says why no exception is drafted.

A draft is made only from a record the log's hash chain vouches for: none
from a log whose chain is broken, from a rotated file (whose chain is not
checked here), or from a line without chain fields. Every version since
0.6 chains every record it writes, so such a line is one 0.5 wrote, or one
that someone else wrote or took the chain fields from; those cannot be told
apart, and what cannot be verified is not trusted. The block is explained
all the same. Nor is one made, or the call checked against the policy
again, from a record with more arguments than the firewall writes into a
log (firewall.MAX_LOGGED_ARGS_CHARS): that bounds the work one line can ask
for.

A reference is 32 random bits, so in a very long log two records can share
one: every record with it is shown. A call that waited for approval and was
refused has two records with the same reference (the "ask" and the answer).

A reference that is not in the log is looked for in the files the log was
rotated to (proxy --audit-max-bytes: FILE.1, FILE.2, ...), the newest
MAX_ROTATED_SEARCHED of them, newest first: just after a rotation the record
is there. The line that says where it was found also says that the chain of
that file is not checked here.

Exit codes: 0 something was explained, 1 nothing matched, 2 an error.

--format json prints one JSON document: the log's integrity, the notes the
text prints before the records (or in place of them), and for each record its
fields and the lines the text output gives it. The exit codes are the same.
"""

from __future__ import annotations

import argparse
import os
import re
import stat
import json
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from . import auditlog, fix_hints
from .audit_chain import BROKEN, MAX_MAX_BYTES, ChainChecker, ChainReport, rotated_files
from .auditlog import field_text, text_of
from .cli_common import (
    EXIT_ERROR,
    EXIT_FAIL,
    EXIT_OK,
    CommandError,
    add_format_option,
    captured_lines,
    json_document,
    load_policy,
    positive_int,
    print_field,
    shown_args,
    shown_path,
    shown_value,
)
from .cli_report import integrity_line
from .cli_suggest import read_policy
from .firewall import MAX_LOGGED_ARGS_CHARS
from .firewall import shown_excerpt
from .policy import Policy, source_of_call
from .policy_errors import quoted
from .textutil import printable

HELP = "explain blocks from an audit log (by --ref, or the last few), with how to allow them"
DESCRIPTION = (
    "Explain why calls were blocked, from the audit log: the rule that decided, what in the call it matched, the "
    "reason, and what the operator could change to allow the call. Give the reference the agent was shown, or let "
    "it explain the last blocks. With --policy and --draft it prints the narrowest change to the policy that would "
    "have let the call through; it never writes a policy file."
)
EPILOG = """\
examples:
  agent-sentinel explain audit.jsonl --ref 7f3a9c21
  agent-sentinel explain audit.jsonl --last 5 --policy policy.json
  agent-sentinel explain audit.jsonl --ref 7f3a9c21 --policy policy.json --draft

exit codes:
  0  something was explained    1  no record matched    2  an error
"""

DEFAULT_LAST = 3
# A reference is random, so a few records can share one; more than this is a log someone filled on purpose.
MAX_REF_MATCHES = 20
# A reference that is not in the log is looked for in the files the log was rotated to (FILE.N), newest
# first: a block is usually explained soon after it happened. At most this many of them are read.
MAX_ROTATED_SEARCHED = 5
# A file larger than this is not one rotation wrote (a log is rotated before it passes --audit-max-bytes, give
# or take a few records), and is not read in that search.
MAX_ROTATED_FILE_BYTES = 2 * MAX_MAX_BYTES
MAX_FINDINGS_SHOWN = 10
_REF = re.compile(r"\(?\s*(?:ref\s+)?([0-9a-f]{8})\s*\)?")

# Kinds of rule whose answer depends only on the policy and the call's arguments, so the
# logged call can be checked again. Not flows (they depend on the session), not rate
# limits (on the time), not the secret guard (secrets are redacted in the log).
_POLICY_KINDS = frozenset({"default", "tool", "deny_global", "deny_tool", "allow_tool", "other_args", "command",
                           "source"})

_HEADINGS = {
    "block": "BLOCKED",
    "would_block": "WOULD BE BLOCKED (monitor mode let it through)",
    "ask": "WAITING FOR APPROVAL",
}
# The answer to an "ask" that did not let the call through, by the record's "approval". Without one,
# a person approved the call and a flow rule blocked it as the session had changed while it waited.
_REFUSED_HEADINGS = {
    "refused": "REFUSED when a person was asked",
    "unavailable": "REFUSED: nobody could be asked",
    "refused (repeat)": "REFUSED without asking: a person refused it, or its tool, a short while ago",
}
_BLOCKED_AFTER_APPROVAL = "BLOCKED after it was approved"
# The lines of a drafted change's JSON start a little inside the text of their field.
_JSON_INDENT = " " * 19
# Why --draft drafts nothing from a log it cannot vouch for. The explanation itself is still printed.
_BROKEN_NO_DRAFT = (
    "The log's hash chain is broken (the Integrity line above), so its records may not be what the firewall "
    "wrote, and no exception is drafted from them. agent-sentinel audit verify says where it breaks."
)
_ROTATED_NO_DRAFT = (
    "The record is in a rotated file whose hash chain was not checked here, so no exception is drafted from it. "
    "Run explain --draft on that file itself."
)
_UNCHAINED_NO_DRAFT = (
    "The line this record is on has no chain fields, so nothing vouches that the firewall wrote it: agent-sentinel "
    "0.5 or earlier did, or another program, or the fields were taken away. No exception is drafted from it. The "
    "hint above says what kind of change would allow the call, and agent-sentinel check tries a call against a "
    "policy."
)
_OVERSIZED = (f"its arguments are longer than the firewall writes into a log ({MAX_LOGGED_ARGS_CHARS} characters "
              "of JSON), so this is no record of the firewall's")
_OVERSIZED_NO_DRAFT = (
    f"The record's arguments are longer than the firewall writes into a log ({MAX_LOGGED_ARGS_CHARS} characters of "
    "JSON), so it is no record of the firewall's, and no exception is drafted from it."
)
# The fewest characters one argument takes in that JSON ('"a": 1, '): more arguments than this cannot fit.
_MAX_LOGGED_ARGS = MAX_LOGGED_ARGS_CHARS // 8


class _Unchained(dict[str, Any]):
    """A record read from a line without chain fields: the log's chain says nothing about it."""


def _more_than_is_logged(args: dict[str, Any]) -> bool:
    """Whether these arguments are more than the firewall writes into a log, measured as it measures them.

    The count is looked at first, so that a line of very many arguments
    costs no more than its reading did.
    """
    if len(args) > _MAX_LOGGED_ARGS:
        return True
    try:
        return len(json.dumps(args, ensure_ascii=False, default=str)) > MAX_LOGGED_ARGS_CHARS
    except (ValueError, TypeError, RecursionError):
        return True  # what cannot be measured is not what the firewall wrote


@dataclass(frozen=True)
class PolicyFile:
    """The policy file --policy names, as it was read: for the line a rule is on, and for a draft."""

    shown: str  # its name, printable
    text: str
    raw: Any


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("audit", help="the audit log (JSON lines)")
    parser.add_argument("--policy", metavar="POLICY",
                        help="the policy as it is now: describe each rule, say where it is in the file, and check "
                             "each logged call against it again")
    parser.add_argument("--draft", action="store_true",
                        help="with --policy: print the narrowest change to the policy that would have let the call "
                             "through, as JSON to paste (nothing is written; none for a protective rule)")
    which = parser.add_mutually_exclusive_group()
    which.add_argument("--ref", help="the reference from the refusal, such as 7f3a9c21 (or '(ref 7f3a9c21)')")
    which.add_argument("--last", type=positive_int, metavar="N",
                       help=f"explain the last N blocks (the default, with N={DEFAULT_LAST})")
    add_format_option(parser)


def run(args: argparse.Namespace) -> int:
    policy = source = None
    if args.draft and args.policy is None:
        raise CommandError("--draft needs --policy POLICY: an exception is drafted as a change to that file "
                           "(which is only read)")
    if args.policy is not None:
        if load_policy(args.policy) is None:
            return EXIT_ERROR
        text, raw, policy = read_policy(args.policy)
        source = PolicyFile(shown_path(args.policy), text, raw)
    ref = parse_ref(args.ref) if args.ref is not None else None
    (records, unreadable, more), integrity = _read_checked(args.audit, ref, args.last or DEFAULT_LAST)
    notes: list[str] = []  # what is said before the records, or in their place, in the order the text says it
    if unreadable:
        notes.append(f"WARNING: {unreadable} line(s) of the log could not be read; a record there cannot be "
                     "explained.")
    if integrity.lines:
        notes.append(integrity_line(args.audit, integrity))
    # A record of a log that was tampered with may be one someone wrote to have an exception drafted.
    distrusted = _BROKEN_NO_DRAFT if integrity.state == BROKEN else None
    if not records and ref is not None:
        # Just after a rotation (--audit-max-bytes) the record is in the file the log was copied to.
        records, more, where = _find_in_rotated(args.audit, ref)
        if not records:
            notes.append(f"No record in the log has ref {ref}{where}.")
        else:
            notes.append(f"Found in {where}, a file this log was rotated to. Its chain is not checked here: "
                         "agent-sentinel audit verify takes every file of the log, oldest first.")
            distrusted = _ROTATED_NO_DRAFT
    elif not records:
        rotated = rotated_files(args.audit)
        older = (f" Older records are in the {len(rotated)} file(s) it was rotated to (the newest is "
                 f"{shown_path(rotated[-1])}): run explain on one of them.") if rotated else ""
        notes.append(f"The log has no blocked calls.{older}")
    if ref is not None and len(records) > 1:
        shown = f"; the first {len(records)} are shown" if more else ""
        notes.append(f"{len(records) + more} records have ref {ref}{shown}.")

    def explain(record: dict[str, Any]) -> None:
        # The chain vouches for the lines that are part of it only (_read_checked marks the others).
        unverified = _UNCHAINED_NO_DRAFT if isinstance(record, _Unchained) else None
        explain_record(record, policy, source, draft=args.draft, distrusted=distrusted or unverified)

    if args.format == "json":
        print(json_document({
            "log": printable(args.audit, limit=500), "integrity": _integrity_json(args.audit, integrity),
            "unreadable_lines": unreadable, "notes": notes,
            "records": [dict(_record_json(record), text=captured_lines(lambda: explain(record)))
                        for record in records],
        }))
    else:
        for note in notes:
            print(note)
        for number, record in enumerate(records):
            if number:
                print()
            explain(record)
    return EXIT_OK if records else EXIT_FAIL


# The fields of a record that explain's JSON gives, each printable and shortened (they come from the log).
_JSON_FIELDS = ("ref", "time", "server", "session", "call_id", "event", "tool", "action", "approval", "rule",
                "matched_arg", "reason")


def _record_json(record: dict[str, Any]) -> dict[str, Any]:
    """A record's fields for explain --format json: text as the log has it, made printable; None when absent."""
    return {name: field_text(record, name, 1000) if name in record else None for name in _JSON_FIELDS}


def _integrity_json(path: str, report: ChainReport) -> dict[str, Any] | None:
    """The state of the log's hash chain, as report --format json gives it; None for an empty log."""
    if not report.lines:
        return None
    return {"state": report.state, "text": printable(integrity_line(path, report), limit=1000),
            "chained_records": report.chained, "first_seq": report.first_seq, "last_seq": report.last_seq,
            "problems": report.problem_count}


def _read_checked(path: str, ref: str | None, last: int) -> tuple[tuple[list[dict[str, Any]], int, int], ChainReport]:
    """find_records with a check of the log's chain in the same pass: (what it found, the chain's state).

    A log that a writer rotates during the read is read again from its start
    (auditlog.read_again_if_changed), each time with a check of its own.
    A record from a line without chain fields comes back as an _Unchained:
    the state of the chain is about the other lines.
    """
    def read() -> tuple[tuple[list[dict[str, Any]], int, int], ChainReport]:
        checker = ChainChecker()
        checker.start_file()

        def add(raw: bytes | None) -> dict[str, Any] | None:
            chained = checker.report.chained
            record = checker.add(raw)
            if record is not None and checker.report.chained == chained:
                return _Unchained(record)
            return record

        found = find_records(path, ref, last, on_line=add)
        return found, checker.finish()

    return auditlog.read_again_if_changed(read)


def _find_in_rotated(path: str, ref: str) -> tuple[list[dict[str, Any]], int, str]:
    """Look for a reference in the files the log was rotated to (FILE.1, FILE.2, ...).

    The newest MAX_ROTATED_SEARCHED of them are read, newest first, and the
    search stops at the first that has the reference. Returns (the records,
    how many more matched, words): the words are the file they were found in,
    or, when there are none, what to add to "No record in the log has ref X":
    which rotated files were read as well, and how many older ones were not.
    A file that cannot be read, or that rotation cannot have written
    (_rotation_wrote), is passed over.
    """
    rotated = rotated_files(path)
    newest = rotated[::-1][:MAX_ROTATED_SEARCHED]
    read = []
    for file in newest:
        try:
            if not _rotation_wrote(file):
                continue
            records, _, more = auditlog.read_again_if_changed(lambda: find_records(str(file), ref, 1))
        except OSError:
            continue
        if records:
            return records, more, shown_path(file)
        read.append(printable(file.name, limit=80))
    words = f", nor do the rotated files that were read ({', '.join(read)})" if read else ""
    older = len(rotated) - len(newest)
    if older > 0:
        words += (f"; {older} older rotated file(s) were not read: run explain on them (the oldest is "
                  f"{shown_path(rotated[0])})")
    return [], 0, words


def _rotation_wrote(file: Path) -> bool:
    """Whether a file named like a rotated one can be what rotation wrote: a regular file of a plausible size.

    These files are found, not named by the user, and the log's folder may be
    writable by the agent: a named pipe put there would never end, and a
    device or a huge file would take for ever. Raises OSError.
    """
    info = os.stat(file)
    return stat.S_ISREG(info.st_mode) and info.st_size <= MAX_ROTATED_FILE_BYTES


def parse_ref(text: str) -> str:
    """The reference in what the user typed or pasted ("7f3a9c21", "(ref 7f3a9c21)"). CommandError otherwise."""
    found = _REF.fullmatch(text.strip().lower())
    if found is None:
        raise CommandError(
            f"{quoted(text, limit=60)} is not a reference: it is 8 characters from 0-9 and a-f, "
            "as in '(ref 7f3a9c21)'"
        )
    return found.group(1)


def find_records(
    path: str, ref: str | None, last: int, on_line: Callable[[bytes | None], dict[str, Any] | None] | None = None,
) -> tuple[list[dict[str, Any]], int, int]:
    """(the records to explain, unreadable lines, how many more matched than are returned).

    on_line: called with each raw line (see auditlog.iter_records), for the chain check.
    Raises OSError; auditlog.LogChangedError when the log was cut or rotated
    during the read (what was found is then of no use: read again).
    """
    unreadable = more = 0
    if ref is not None:
        matches: list[dict[str, Any]] = []
        for record in auditlog.iter_records(path, on_line=on_line):
            if record is None:
                unreadable += 1
            elif record.get("ref") == ref:
                if len(matches) < MAX_REF_MATCHES:
                    matches.append(record)
                else:
                    more += 1
        return matches, unreadable, more
    blocks: deque[dict[str, Any]] = deque(maxlen=last)
    for record in auditlog.iter_records(path, on_line=on_line):
        if record is None:
            unreadable += 1
        elif auditlog.is_block(record):
            blocks.append(record)
    return list(blocks), unreadable, 0


# ---- one record -------------------------------------------------------------------------------

def explain_record(record: dict[str, Any], policy: Policy | None, source: PolicyFile | None = None,
                   draft: bool = False, distrusted: str | None = None) -> None:
    """Print what one audit record says, the rule behind it, and how to allow the call.

    source:     the file `policy` was read from; then the line the rule is written on is shown.
    draft:      with `source`, print the narrowest change that would have let the call through.
    distrusted: why nothing is drafted from this record (its log's chain is broken, or does not cover it);
                printed in place of a draft.
    """
    # A line can hold far more arguments than a call the firewall logged: those are shown, and not worked on.
    logged_args = record.get("args")
    oversized = isinstance(logged_args, dict) and _more_than_is_logged(logged_args)
    action = text_of(record, "action") or "?"
    approval = text_of(record, "approval")
    heading = _HEADINGS.get(action, printable(action, limit=20).upper())
    if record.get("event") == "approval":
        heading = "APPROVED" if action == "allow" else _REFUSED_HEADINGS.get(approval or "", _BLOCKED_AFTER_APPROVAL)
    elif action == "block" and approval == "refused (repeat)":
        heading = _REFUSED_HEADINGS[approval]
    ref = f"ref {field_text(record, 'ref', 20)}  " if "ref" in record else ""
    print(f"{ref}{field_text(record, 'time', 40)}  {heading}  {field_text(record, 'event', 40)} "
          f"{field_text(record, 'tool', 120)}")

    origin = [f"{name} {field_text(record, name, 64)}" for name in ("server", "session", "call_id") if name in record]
    if origin:
        print_field("from", ", ".join(origin))
    if "args" in record:
        args = record["args"]
        shown = shown_args(args, most=12, limit=120) if isinstance(args, dict) else field_text(record, "args")
        print_field("arguments", shown)
    rule = record.get("rule")
    decided = field_text(record, "rule", 200) if "rule" in record else "(not named: a log written before 0.5)"
    if isinstance(record.get("matched_arg"), str):
        decided += f", argument '{field_text(record, 'matched_arg', 80)}'"
    print_field("decided by", decided)
    matched = _what_matched(record, policy)
    if matched is not None:
        print_field("matched", matched)
    if policy is not None and isinstance(rule, str):
        # An id far longer than any the firewall writes comes from an edited log: not worth looking up.
        described = policy.describe_rule(rule) if len(rule) <= fix_hints.MAX_RULE_ID_CHARS else None
        if described is None:
            described = "this policy has no such rule now (it was changed, or it is another policy)"
        print_field("rule now", printable(described, limit=1000))
        if source is not None:
            print_field("in the file", _where_written(rule, policy, source))
    print_field("reason", field_text(record, "reason", 1000))
    _print_findings(record)
    if policy is not None:
        _print_policy_now(record, policy, oversized)
    # Not for an "ask" record: the call was still waiting; the answer has a record of its own.
    if action in ("block", "would_block"):
        hint = fix_hints.fix_hint(
            rule, tool=text_of(record, "tool"), matched_arg=text_of(record, "matched_arg"),
            args=record.get("args"), policy=policy, approval=approval,
        )
        print_field("to allow", hint)
        if draft and source is not None and (distrusted is not None or oversized):
            print_field("no draft", distrusted or _OVERSIZED_NO_DRAFT)
        elif draft and source is not None:
            _print_draft(record, source)


def _what_matched(record: dict[str, Any], policy: Policy | None) -> str | None:
    """What in the call the rule matched, in plain words: an argument and its value, or the tool's name."""
    tool, args, matched = text_of(record, "tool"), record.get("args"), text_of(record, "matched_arg")
    if matched is not None:
        name = printable(matched, limit=80)
        if not isinstance(args, dict):
            return f"argument '{name}' (its value is not in the log)"
        if matched not in args:
            return f"argument '{name}', which the call did not have"
        return f"the value of argument '{name}': {shown_value(args[matched], 300)}"
    rule = record.get("rule")
    if tool is None or record.get("event") != "call" or not isinstance(rule, str):
        return None
    if len(rule) > fix_hints.MAX_RULE_ID_CHARS:
        return None
    place = fix_hints.policy_place(rule, policy)
    if place == ("default",):
        return f"nothing: no tool rule is for '{printable(tool, limit=80)}', so the default decided"
    if place is not None and len(place) == 2 and place[0] == "tools":
        return (f"the tool's name: the rule '{printable(place[1], limit=80)}' is the one for "
                f"'{printable(tool, limit=80)}'")
    return None


def _where_written(rule: str, policy: Policy, source: PolicyFile) -> str:
    """Where the rule is in the policy file: its line and its place, or why it has none."""
    place = fix_hints.policy_place(rule, policy) if len(rule) <= fix_hints.MAX_RULE_ID_CHARS else None
    if place is None:
        return "nowhere: this check is built in, and no policy file writes it"
    line = fix_hints.line_of(source.text, place)
    if line is None:
        return (f"{fix_hints.shown_place(place)} is not written in {source.shown}: the policy was changed, or it "
                "leaves this setting to its built-in value")
    return f"{fix_hints.shown_place(place)}, line {line} of {source.shown}"


def _print_draft(record: dict[str, Any], source: PolicyFile) -> None:
    """Print the drafted exception for one blocked call, or why none is drafted. Never writes a file."""
    draft = fix_hints.draft_exception(record, source.raw)
    if draft.refused is not None:
        print_field("no draft", draft.refused)
        return
    if not draft.changes:
        print_field("draft", draft.note or "There is nothing to draft.")
        return
    # No file name in these sentences: where they wrap must not depend on how long a path is.
    print_field("draft", "The narrowest change to the policy after which it no longer refuses this call. Each "
                         "change says what else it lets through. Nothing was written: explain never changes a "
                         "policy file.")
    for number, change in enumerate(draft.changes, 1):
        _print_change(number, change, source)
    if draft.note is not None:
        print_field("", draft.note)
    print_field("", "It was drafted from the arguments as the log has them, and tried against the rules that judge "
                    "a call by itself: a flow rule, a limit or the secret guard may still refuse the call. Paste "
                    "what you accept, then run agent-sentinel validate on the file.")


def _print_change(number: int, change: fix_hints.Change, source: PolicyFile) -> None:
    """One change of a draft: where it goes, the JSON to paste there, and what else it lets through."""
    key = None
    place = change.place
    if change.how == "add":
        place, key = change.place[:-1], change.place[-1]
        where = f"In {fix_hints.shown_place(place)}" if place else "At the top level of the file"
        does = ", add the key:"
    elif change.how == "append":
        where, does = f"In the list {fix_hints.shown_place(place)}", ", add one more entry at the end:"
    else:
        where, does = f"Replace {fix_hints.shown_place(place)}", " with:"
    line = fix_hints.line_of(source.text, place) if place else None
    if line is not None:
        where += f" (line {line})"
    elif place:
        where += " (which change 1 writes)" if number > 1 else " (not in the file yet)"
    print_field("", f"{number}. {where}{does}")
    # ensure_ascii: a name or a value from the log is written with JSON's own escapes, which is both
    # printable and what a policy file may hold.
    lines = json.dumps(change.value, indent=2, ensure_ascii=True).splitlines()
    if key is not None:
        lines[0] = f"{json.dumps(key, ensure_ascii=True)}: {lines[0]}"
    for text in lines:
        print(f"{_JSON_INDENT}{text}")
    print_field("", f"What else it lets through: {change.lets_through}")


def _print_findings(record: dict[str, Any]) -> None:
    findings = record.get("findings")
    if not isinstance(findings, list):
        return
    readable = [finding for finding in findings[:MAX_FINDINGS_SHOWN] if isinstance(finding, dict)]
    for number, finding in enumerate(readable):
        severity = printable(finding.get("severity", "?"), limit=10).upper()
        excerpt = printable(shown_excerpt(str(finding.get("excerpt", ""))), limit=200)
        rule = printable(finding.get("rule", "?"), limit=60)
        print_field("findings" if number == 0 else "", f"[{severity:6}] {rule}: {excerpt}")
    if len(findings) > MAX_FINDINGS_SHOWN:
        print_field("", f"... and {len(findings) - MAX_FINDINGS_SHOWN} more")


def _print_policy_now(record: dict[str, Any], policy: Policy, oversized: bool = False) -> None:
    """Check the logged call against the policy as it is now, when the answer depends only on the policy.

    oversized: the record has more arguments than the firewall logs (_more_than_is_logged); it is not checked.
    """
    tool, args = text_of(record, "tool"), record.get("args")
    kind = fix_hints.classify(record.get("rule")).kind
    if record.get("event") != "call" or tool is None or kind not in _POLICY_KINDS:
        return
    if not isinstance(args, dict):
        print_field("policy now", "cannot check the call again: its arguments were not logged")
        return
    if oversized:
        print_field("policy now", f"cannot check the call again: {_OVERSIZED}")
        return
    # A rule's "sources" is judged by where the call's MCP server came from, which the record kept.
    verdict = policy.evaluate(tool, args, source=source_of_call(record.get("mcp_source")))
    rule = f" ({printable(verdict.rule, limit=200)})" if verdict.rule else ""
    print_field("policy now", f"{verdict.action.upper()}{rule}, for the arguments as logged")
    from_command = policy.command_labels(tool, args)
    if from_command:
        # labels_by_class: what the logged command does adds flow labels to this call.
        labels = ", ".join(sorted(policy.tool_labels(tool) | from_command))
        print_field("flow labels", f"{labels} (from what its command does: {', '.join(sorted(from_command))})")
