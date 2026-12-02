"""`agent-sentinel explain AUDIT_LOG`: why calls were blocked, and what would allow them.

    agent-sentinel explain audit.jsonl --ref 7f3a9c21
    agent-sentinel explain audit.jsonl --last 5 --policy policy.json

The agent is told only a short sentence and a reference, "(ref 7f3a9c21)",
which the user can paste here. The audit record with that reference names
the rule that decided; this command shows it with the call, the reason, and
a "to allow" hint for that kind of rule. With --policy it also describes the
rule as the policy has it now and checks the logged call against that policy
again, to show whether a change already allows it.

A reference is 32 random bits, so in a very long log two records can share
one: every record with it is shown. A call that waited for approval and was
refused has two records with the same reference (the "ask" and the answer).

A reference that is not in the log is looked for in the files the log was
rotated to (proxy --audit-max-bytes: FILE.1, FILE.2, ...), the newest
MAX_ROTATED_SEARCHED of them, newest first: just after a rotation the record
is there. The line that says where it was found also says that the chain of
that file is not checked here.

Exit codes: 0 something was explained, 1 nothing matched, 2 an error.
"""

from __future__ import annotations

import argparse
import os
import re
import stat
from collections import deque
from pathlib import Path
from typing import Any, Callable

from . import auditlog, fix_hints
from .audit_chain import MAX_MAX_BYTES, ChainChecker, ChainReport, rotated_files
from .auditlog import field_text, text_of
from .cli_common import (
    EXIT_ERROR,
    EXIT_FAIL,
    EXIT_OK,
    CommandError,
    load_policy,
    positive_int,
    print_field,
    shown_args,
    shown_path,
)
from .cli_report import integrity_line
from .firewall import shown_excerpt
from .policy import Policy, source_of_call
from .policy_errors import quoted
from .textutil import printable

HELP = "explain blocks from an audit log (by --ref, or the last few), with how to allow them"
DESCRIPTION = (
    "Explain why calls were blocked, from the audit log: the rule that decided, the reason, and what the "
    "operator could change to allow the call. Give the reference the agent was shown, or let it explain the "
    "last blocks."
)
EPILOG = """\
examples:
  agent-sentinel explain audit.jsonl --ref 7f3a9c21
  agent-sentinel explain audit.jsonl --last 5 --policy policy.json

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


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("audit", help="the audit log (JSON lines)")
    parser.add_argument("--policy", metavar="POLICY",
                        help="the policy as it is now: describe each rule and check each logged call against it again")
    which = parser.add_mutually_exclusive_group()
    which.add_argument("--ref", help="the reference from the refusal, such as 7f3a9c21 (or '(ref 7f3a9c21)')")
    which.add_argument("--last", type=positive_int, metavar="N",
                       help=f"explain the last N blocks (the default, with N={DEFAULT_LAST})")


def run(args: argparse.Namespace) -> int:
    policy = None
    if args.policy is not None:
        policy = load_policy(args.policy)
        if policy is None:
            return EXIT_ERROR
    ref = parse_ref(args.ref) if args.ref is not None else None
    (records, unreadable, more), integrity = _read_checked(args.audit, ref, args.last or DEFAULT_LAST)
    if unreadable:
        print(f"WARNING: {unreadable} line(s) of the log could not be read; a record there cannot be explained.")
    if integrity.lines:
        print(integrity_line(args.audit, integrity))
    if not records and ref is not None:
        # Just after a rotation (--audit-max-bytes) the record is in the file the log was copied to.
        records, more, where = _find_in_rotated(args.audit, ref)
        if not records:
            print(f"No record in the log has ref {ref}{where}.")
            return EXIT_FAIL
        print(f"Found in {where}, a file this log was rotated to. Its chain is not checked here: agent-sentinel "
              "audit verify takes every file of the log, oldest first.")
    if not records:
        rotated = rotated_files(args.audit)
        older = (f" Older records are in the {len(rotated)} file(s) it was rotated to (the newest is "
                 f"{shown_path(rotated[-1])}): run explain on one of them.") if rotated else ""
        print(f"The log has no blocked calls.{older}")
        return EXIT_FAIL
    if ref is not None and len(records) > 1:
        shown = f"; the first {len(records)} are shown" if more else ""
        print(f"{len(records) + more} records have ref {ref}{shown}.")
    for number, record in enumerate(records):
        if number:
            print()
        explain_record(record, policy)
    return EXIT_OK


def _read_checked(path: str, ref: str | None, last: int) -> tuple[tuple[list[dict[str, Any]], int, int], ChainReport]:
    """find_records with a check of the log's chain in the same pass: (what it found, the chain's state).

    A log that a writer rotates during the read is read again from its start
    (auditlog.read_again_if_changed), each time with a check of its own.
    """
    def read() -> tuple[tuple[list[dict[str, Any]], int, int], ChainReport]:
        checker = ChainChecker()
        checker.start_file()
        found = find_records(path, ref, last, on_line=checker.add)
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

def explain_record(record: dict[str, Any], policy: Policy | None) -> None:
    """Print what one audit record says, the rule behind it, and how to allow the call."""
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
    if policy is not None and isinstance(rule, str):
        # An id far longer than any the firewall writes comes from an edited log: not worth looking up.
        described = policy.describe_rule(rule) if len(rule) <= fix_hints.MAX_RULE_ID_CHARS else None
        if described is None:
            described = "this policy has no such rule now (it was changed, or it is another policy)"
        print_field("rule now", printable(described, limit=1000))
    print_field("reason", field_text(record, "reason", 1000))
    _print_findings(record)
    if policy is not None:
        _print_policy_now(record, policy)
    # Not for an "ask" record: the call was still waiting; the answer has a record of its own.
    if action in ("block", "would_block"):
        hint = fix_hints.fix_hint(
            rule, tool=text_of(record, "tool"), matched_arg=text_of(record, "matched_arg"),
            args=record.get("args"), policy=policy, approval=approval,
        )
        print_field("to allow", hint)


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


def _print_policy_now(record: dict[str, Any], policy: Policy) -> None:
    """Check the logged call against the policy as it is now, when the answer depends only on the policy."""
    tool, args = text_of(record, "tool"), record.get("args")
    kind = fix_hints.classify(record.get("rule")).kind
    if record.get("event") != "call" or tool is None or kind not in _POLICY_KINDS:
        return
    if not isinstance(args, dict):
        print_field("policy now", "cannot check the call again: its arguments were not logged")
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
