"""`agent-sentinel audit coverage AUDIT_LOG --transcript FILE [...]`: did the hooks see every tool call?

    agent-sentinel audit coverage ~/.agent-sentinel/hook-audit.jsonl --transcript session.jsonl
    agent-sentinel audit coverage audit.jsonl --transcript a.jsonl --transcript b.jsonl --format json

A Claude Code transcript (the session's JSON lines file) holds every tool call
the model made, each as a "tool_use" block with its id ("toolu_..."). The
Claude Code hook writes that id into each record it makes about the call, as
the record's "call_id". So every tool call of the transcript should have a
record in the audit log; one that has none was never shown to agent-sentinel:
a hook that was switched off, removed, not installed for that tool or that
session, or that wrote to another log. This command lists those calls.

It reads only the files it is given, never Claude Code's own folders. A
transcript line that cannot be read (not JSON, or longer than
MAX_TRANSCRIPT_LINE_BYTES) may hold calls that are then not checked: it is
counted, and the command fails for it, since coverage cannot be shown. The
log's own records are read as `report` reads them, without checking the
chain: run `audit verify` for that. A record proves that the hook saw the
call, not what it decided; `report` and `explain` say that.

Exit codes: 0 every call has a record, 1 a call has none or a transcript line
could not be read, 2 a usage error or a file that cannot be read.
"""

from __future__ import annotations

import argparse
import json
import os
from dataclasses import dataclass, field
from typing import Any

from . import auditlog
from .cli_common import (
    EXIT_FAIL,
    EXIT_OK,
    CommandError,
    add_format_option,
    captured_lines,
    full_path,
    json_document,
    shown_path,
)
from .firewall import MAX_CALL_ID_CHARS
from .textutil import printable

HELP = "list the tool calls of a Claude Code transcript that the audit log has no record of"
DESCRIPTION = (
    "Check that the hooks saw every tool call of a Claude Code session: each tool_use in the transcript must "
    "have a record in the audit log with its id as the call_id."
)
EPILOG = """\
examples:
  agent-sentinel audit coverage ~/.agent-sentinel/hook-audit.jsonl --transcript session.jsonl
  agent-sentinel audit coverage audit.jsonl --transcript a.jsonl --transcript b.jsonl --format json

exit codes:
  0  every tool call has a record    1  a call has none, or a transcript line could not be read
  2  a usage error, or a file that cannot be read

A Claude Code transcript is the session's .jsonl file (Claude Code keeps them under its projects folder; copy
the one you want). A subagent's calls may be in a file of their own: give it too. --ignore-tool names a tool
the hooks are not installed for on purpose. The log's chain is not checked here: run audit verify for that.
"""
# The largest transcript file read, and the longest line: a Write call holds the whole file it writes.
MAX_TRANSCRIPT_BYTES = 1024 * 1024 * 1024
MAX_TRANSCRIPT_LINE_BYTES = 64 * 1024 * 1024
MAX_TRANSCRIPTS = 100
# The most tool calls kept from the transcripts; past it the command stops (exit code 2).
MAX_CALLS = 1_000_000
# How many calls without a record the text lists (the JSON lists every one).
SHOWN_UNSEEN = 50


@dataclass
class _Call:
    call_id: str
    tool: str
    time: str
    session: str
    transcript: str


@dataclass
class _Coverage:
    calls: list[_Call] = field(default_factory=list)
    unreadable_lines: int = 0
    records: int = 0
    call_ids: set[str] = field(default_factory=set)
    ignored: int = 0

    def unseen(self) -> list[_Call]:
        return [call for call in self.calls if call.call_id not in self.call_ids]


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("audit", metavar="AUDIT_LOG", help="the audit log the hooks wrote (JSON lines)")
    parser.add_argument("--transcript", action="append", required=True, metavar="FILE",
                        help="a Claude Code transcript (.jsonl); give it again for more files, such as a "
                             "subagent's")
    parser.add_argument("--ignore-tool", action="append", default=[], metavar="NAME",
                        help="a tool the hooks are not installed for on purpose: its calls are not counted")
    add_format_option(parser)


def run(args: argparse.Namespace) -> int:
    transcripts = [full_path(path) for path in args.transcript]
    if len(transcripts) > MAX_TRANSCRIPTS:
        raise CommandError(f"at most {MAX_TRANSCRIPTS} transcripts at once")
    audit = full_path(args.audit)
    for path in (*transcripts, audit):
        if os.path.isdir(path):
            raise CommandError(f"{shown_path(path)} is a folder, not a file")
    ignored = frozenset(args.ignore_tool)
    coverage = _Coverage()
    for path in transcripts:
        _read_transcript(path, ignored, coverage)
    wanted = {call.call_id for call in coverage.calls}
    try:
        coverage.records, coverage.call_ids = auditlog.read_again_if_changed(lambda: _read_log(audit, wanted))
    except OSError as exc:
        raise CommandError(f"cannot read {shown_path(exc.filename or audit)}: "
                           f"{exc.strerror or type(exc).__name__}") from exc
    unseen = coverage.unseen()
    passed = not unseen and not coverage.unreadable_lines

    def show() -> None:
        _print(coverage, unseen, len(transcripts))

    if args.format == "json":
        print(json_document(_as_json(coverage, unseen, passed, captured_lines(show))))
    else:
        show()
    return EXIT_OK if passed else EXIT_FAIL


def _read_transcript(path: str, ignored: frozenset[str], coverage: _Coverage) -> None:
    name = printable(path, limit=300)
    try:
        size = os.path.getsize(path)
        if size > MAX_TRANSCRIPT_BYTES:
            raise CommandError(f"{shown_path(path)} is larger than {MAX_TRANSCRIPT_BYTES} bytes")
        with open(path, "rb") as handle:
            for line in auditlog.iter_lines(handle, MAX_TRANSCRIPT_LINE_BYTES):
                if line is None:
                    coverage.unreadable_lines += 1
                    continue
                if not line.strip():
                    continue
                try:
                    entry = json.loads(line.decode("utf-8", errors="replace"))
                except (ValueError, RecursionError):
                    if line.endswith(b"\n"):  # the last line of a live session may be half written
                        coverage.unreadable_lines += 1
                    continue
                for call in _tool_uses(entry, name):
                    if call.tool in ignored:
                        coverage.ignored += 1
                        continue
                    coverage.calls.append(call)
                    if len(coverage.calls) > MAX_CALLS:
                        raise CommandError(f"the transcripts hold more than {MAX_CALLS} tool calls")
    except OSError as exc:
        raise CommandError(f"cannot read {shown_path(path)}: {exc.strerror or type(exc).__name__}") from exc


def _tool_uses(entry: Any, transcript: str) -> list[_Call]:
    """The tool calls on one transcript line: the "tool_use" blocks of an assistant message."""
    if not isinstance(entry, dict) or entry.get("type") != "assistant":
        return []
    message = entry.get("message")
    content = message.get("content") if isinstance(message, dict) else None
    if not isinstance(content, list):
        return []
    time = entry.get("timestamp") if isinstance(entry.get("timestamp"), str) else ""
    session = entry.get("sessionId") if isinstance(entry.get("sessionId"), str) else ""
    found = []
    for block in content:
        if not isinstance(block, dict) or block.get("type") != "tool_use":
            continue
        call_id, tool = block.get("id"), block.get("name")
        if isinstance(call_id, str) and 0 < len(call_id) <= MAX_CALL_ID_CHARS and isinstance(tool, str):
            found.append(_Call(call_id, tool, time, session, transcript))
    return found


def _read_log(path: str, wanted: set[str]) -> tuple[int, set[str]]:
    """How many records the log holds, and which of the wanted call ids one of them names."""
    records, seen = 0, set()
    for record in auditlog.iter_records(path):
        if record is None or auditlog.is_meta(record):
            continue
        records += 1
        call_id = record.get("call_id")
        if isinstance(call_id, str) and call_id in wanted:
            seen.add(call_id)
    return records, seen


def _print(coverage: _Coverage, unseen: list[_Call], files: int) -> None:
    sessions = {call.session for call in coverage.calls if call.session}
    ignored = f", {coverage.ignored} of ignored tools left out" if coverage.ignored else ""
    print(f"Transcripts: {files} file(s), {len(coverage.calls)} tool call(s) in {len(sessions)} session(s)"
          f"{ignored}.")
    print(f"Audit log: {coverage.records} record(s); {len(coverage.call_ids)} of the calls have one.")
    if coverage.unreadable_lines:
        print(f"[fail] {coverage.unreadable_lines} transcript line(s) could not be read (not JSON, or longer than "
              f"{MAX_TRANSCRIPT_LINE_BYTES} bytes): their calls, if any, are not checked.")
    if not unseen:
        if coverage.calls:
            print("[ok] every tool call in the transcripts has a record in the audit log.")
        else:
            print("[info] the transcripts hold no tool call.")
        return
    print(f"[fail] {len(unseen)} tool call(s) the audit log has no record of: the hooks did not see them "
          "(switched off, removed, not installed for the tool or the session, or writing another log).")
    for call in unseen[:SHOWN_UNSEEN]:
        session = f"  session {printable(call.session, limit=40)}" if call.session else ""
        print(f"  {printable(call.time, limit=40) or '?'}  {printable(call.tool, limit=80)}  "
              f"{printable(call.call_id, limit=80)}{session}")
    if len(unseen) > SHOWN_UNSEEN:
        print(f"  ... and {len(unseen) - SHOWN_UNSEEN} more (--format json lists every one)")


def _as_json(coverage: _Coverage, unseen: list[_Call], passed: bool, text: list[str]) -> dict[str, Any]:
    return {
        "passed": passed,
        "calls": len(coverage.calls),
        "with_record": len(coverage.call_ids),
        "ignored": coverage.ignored,
        "records": coverage.records,
        "unreadable_lines": coverage.unreadable_lines,
        "unseen": [{"call_id": call.call_id, "tool": call.tool, "time": call.time, "session": call.session,
                    "transcript": call.transcript} for call in unseen],
        "lines": text,
    }
