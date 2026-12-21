"""`agent-sentinel report AUDIT_LOG`: summarize an audit log.

    agent-sentinel report audit.jsonl
    agent-sentinel report audit.jsonl --tool 'read_*' --since 2h --show-args
    agent-sentinel report audit.jsonl --by server --format json
    agent-sentinel report audit.jsonl --follow

The summary has a table of tool calls (by tool, or by server), a table of the
content checks (results, tool descriptions, ...), the most common reasons for
blocks with a hint on how to fix each, and the last blocks. Filters choose
which records count. --follow instead watches the log and prints one line
for each new block, until Ctrl+C. A line at the top says whether the log's
hash chain is intact (audit_chain.py; `audit verify` gives the detail), and
the chain_start and session records are left out of the counts. A line
counts the calls an approver approved (records that carry "answer_seconds",
which the proxy writes since 0.8.0), and how many of those answers came
sooner than a person reads a question (QUICK_APPROVAL_SECONDS, the time
below which the dialog refuses an approval): a command approver has no such
floor, since it may be an automated check. A block's line ends with its
reference and server and, on a proxy's record since 0.15.0, its MCP method
("mcp_method") and the client's trace ("trace"); in JSON a block also has
the "policy" that decided it.

The log is read line by line with a size limit (see auditlog.py), and every
field from it is passed through `printable` before it is shown, in the JSON
output too: the log holds text chosen by the agent and by the server.
"""

from __future__ import annotations

import argparse
import math
import time
from collections import Counter, deque
from dataclasses import dataclass, field
from typing import Any, Callable

from . import auditlog, fix_hints
from .approvers import MIN_SECONDS_TO_APPROVE
from .audit_chain import BROKEN, ChainChecker, ChainReport
from .auditlog import BLOCK_ACTIONS, RECORD_ACTIONS, RecordFilter, field_text, text_of
from .cli_common import (EXIT_ERROR, EXIT_FAIL, EXIT_OK, CommandError, json_document, non_negative_int,
                         positive_int, print_field, shown_args, shown_path)
from .textutil import printable

HELP = "summarize an audit log (filters, top reasons with fixes, --follow, --format json)"
DESCRIPTION = (
    "Summarize an audit log: tool calls, content checks, the most common reasons for blocks with how to fix "
    "each, and the last blocks. --follow watches the log for new blocks instead."
)
EPILOG = """\
times for --since and --until:
  30m, 2h, 7d, 1w (that long ago), or a date or time such as 2026-11-18 or 2026-11-18T14:30 (local time)

examples:
  agent-sentinel report audit.jsonl --tool 'read_*' --since 2h --show-args
  agent-sentinel report audit.jsonl --by server --action block --format json
  agent-sentinel report audit.jsonl --session build-42 --method tools/call --fail-on block
  agent-sentinel report audit.jsonl --follow
"""

# The columns of the tables, as before 0.5. "ask" (a call waiting for approval, new in 0.5)
# gets a column of its own only when the log has such records, so older reports read the same.
_COLUMNS = ("allow", "block", "would_block")
TOP_REASONS = 5
# A log can name any number of tools (a server chooses the names). Past this many rows,
# a table counts the rest together, so that a hostile log cannot print millions of rows.
MAX_TABLE_ROWS = 1000
OTHER_NAMES = "(other names)"
MAX_FOLLOW_LINE_CHARS = 500
# A tool or argument name longer than this is not kept for a hint (the proxy's own limit is 256).
MAX_NAME_CHARS = 256
# An approval that came sooner than this after its question was put is counted as quick: the time below
# which the dialog refuses an approval, because nobody reads a call and decides about it that fast.
QUICK_APPROVAL_SECONDS = MIN_SECONDS_TO_APPROVE
# An approver's name comes from the log. The proxy writes three; past this many, the rest are counted together.
MAX_APPROVER_NAMES = 16


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("audit", nargs="?", help="the audit log (JSON lines)")
    parser.add_argument("--last", type=non_negative_int, default=None,
                        help=f"how many recent blocks to list (default 10, at most {MAX_LAST}); 0 shows the counts only, "
                             "without blocks or reasons")
    choose = parser.add_argument_group("which records count")
    choose.add_argument("--tool", metavar="GLOB", help="only these tools; '*' stands for anything ('read_*')")
    choose.add_argument("--server", action="append", default=[], metavar="NAME",
                        help="only records of this server (proxy --name); repeat for several")
    choose.add_argument("--action", action="append", default=[], choices=RECORD_ACTIONS,
                        help="only records with this action; repeat for several")
    choose.add_argument("--event", action="append", default=[], metavar="EVENT",
                        help="only records of this kind: call, result, tool_description, ...; repeat for several")
    choose.add_argument("--since", metavar="WHEN", help="only records from this time on")
    choose.add_argument("--until", metavar="WHEN", help="only records up to this time")
    for option, label in (("session", "session ID"), ("trace", "trace"), ("method", "MCP method")):
        choose.add_argument("--" + option, action="append", default=[], type=_identifier,
                            help=f"match the exact {label}; repeat for alternatives")
    parser.add_argument("--fail-on", action="append", choices=BLOCK_ACTIONS, default=[],
                        help="exit 1 on a matching action anywhere in the report, 2 on unreadable lines or "
                             "a broken chain; repeat to include both actions")
    show = parser.add_argument_group("what is shown")
    show.add_argument("--by", choices=("tool", "server"), default=None, help="group the calls table (default tool)")
    show.add_argument("--show-args", action="store_true", help="also show the arguments of the blocked calls")
    show.add_argument("--format", choices=("text", "json"), default="text", help="output format (default text)")
    show.add_argument("--timeline", type=_timeline_count, nargs="?", const=DEFAULT_TIMELINE, metavar="N",
                      help=f"list the last N matching records in the order they were written, one line each, "
                           f"instead of the counts (default {DEFAULT_TIMELINE}, at most {MAX_TIMELINE})")
    show.add_argument("--follow", action="store_true",
                      help="watch the log and print a line for each new block (or each new record with --action)")


# report --timeline (since 0.65): how many records it lists by default, and at most.
DEFAULT_TIMELINE = 100
MAX_TIMELINE = 10_000
DEFAULT_LAST = 10
MAX_LAST = 10_000
# Each display window holds parsed records. Limit the size of their original JSON
# as well as the row count, since a single audit record can be several MiB.
MAX_WINDOW_BYTES = 32 * 1024 * 1024


def _identifier(text: str) -> str:
    if not text.strip() or len(text) > 256 or not text.isprintable():
        raise argparse.ArgumentTypeError("expected a nonblank, printable identifier of at most 256 characters")
    return text


def _timeline_count(text: str) -> int | str:
    """--timeline's N; a value that is not a number is kept as text: `report --timeline audit.jsonl` names the log
    there (since 0.67), and run() reads it so."""
    return positive_int(text) if text.strip().isdigit() else text


def run(args: argparse.Namespace) -> int:
    chosen = record_filter(args)
    timeline = getattr(args, "timeline", None)
    if isinstance(timeline, str):  # "report --timeline audit.jsonl": the log, after an --timeline without N
        if args.audit is not None:
            raise CommandError(f"--timeline: must be a whole number, got {printable(timeline, limit=80)!r}")
        args.audit, timeline = timeline, DEFAULT_TIMELINE
    if args.audit is None:
        raise CommandError("report needs the audit log: agent-sentinel report AUDIT_LOG")
    if args.last is not None and args.last > MAX_LAST:
        raise CommandError(f"--last lists at most {MAX_LAST} blocks")
    if args.fail_on and args.follow:
        raise CommandError("--fail-on needs a completed report and cannot be used with --follow")
    if timeline is not None and args.format == "text" and (args.last is not None or args.by is not None):
        raise CommandError("--last and --by shape the counts and the blocks, which --timeline does not print: leave "
                           "them out, or add --format json")
    if timeline is not None and args.follow:
        raise CommandError("--timeline lists what the log holds and --follow watches it for more: give one of the two")
    if timeline is not None and timeline > MAX_TIMELINE:
        raise CommandError(f"--timeline lists at most {MAX_TIMELINE} records")
    if args.follow:
        return follow(args.audit, chosen, args.show_args, args.format, stop=lambda: False, sleep=time.sleep)
    summary = summarize(args.audit, chosen, args.by or "tool", DEFAULT_LAST if args.last is None else args.last,
                        timeline=timeline or 0)
    if args.format == "json":
        print(json_document(_as_json(summary, args.show_args)))
    elif timeline is not None:
        print_timeline(summary, args.show_args)
    else:
        print_summary(summary, args.show_args)
    if args.fail_on:
        if summary.unreadable or summary.integrity is None or summary.integrity.state == BROKEN:
            return EXIT_ERROR
        if summary.block_actions.intersection(args.fail_on):
            return EXIT_FAIL
    return EXIT_OK


def record_filter(args: argparse.Namespace) -> RecordFilter:
    """The filter the options describe. CommandError for a time that cannot be read."""
    try:
        since, until = auditlog.report_window(args.since, args.until)
    except ValueError as exc:
        raise CommandError(str(exc)) from exc
    return RecordFilter(
        tool=args.tool, servers=tuple(args.server), actions=tuple(args.action), events=tuple(args.event),
        sessions=tuple(args.session), traces=tuple(args.trace), methods=tuple(args.method),
        since=since, until=until,
    )


# ---- reading the log into a summary -----------------------------------------------------

class _Table:
    """Counts of records by (name, action), with at most MAX_TABLE_ROWS names."""

    def __init__(self) -> None:
        self.counts: Counter[tuple[str, str]] = Counter()
        self.names: set[str] = set()

    def add(self, name: str, action: str) -> None:
        if name not in self.names and len(self.names) >= MAX_TABLE_ROWS:
            name = OTHER_NAMES
        self.names.add(name)
        self.counts[(name, action)] += 1


class _OneOrSeveral:
    """Whether every record of a group names the same text (a tool, an argument), and which.

    Keeps one short text, so memory stays small whatever the log holds.
    """

    def __init__(self) -> None:
        self.value: str | None = None
        self.several = False

    def add(self, value: Any) -> None:
        if not isinstance(value, str) or len(value) > MAX_NAME_CHARS:
            self.several = True
        elif self.value is None:
            self.value = value
        elif value != self.value:
            self.several = True

    @property
    def only(self) -> str | None:
        """The one text every record had, or None."""
        return None if self.several else self.value


@dataclass
class _Reason:
    """The blocks that share one rule (or, in an older log, one reason)."""

    rule: str | None
    count: int = 0
    reasons: Counter[str] = field(default_factory=Counter)
    tools: _OneOrSeveral = field(default_factory=_OneOrSeveral)
    args: _OneOrSeveral = field(default_factory=_OneOrSeveral)  # the argument a rule matched


@dataclass
class Summary:
    path: str
    filter: RecordFilter
    by: str
    total: int = 0  # readable records in the log
    unreadable: int = 0
    matching: int = 0
    first: dict[str, Any] | None = None
    last: dict[str, Any] | None = None
    calls: _Table = field(default_factory=_Table)
    checks: _Table = field(default_factory=_Table)
    has_ask: bool = False
    reasons: dict[str, _Reason] = field(default_factory=dict)
    blocked: deque = field(default_factory=deque)
    block_actions: set[str] = field(default_factory=set)  # independent of --last and --timeline
    meta: int = 0  # chain_start and session records: not counted in the tables (auditlog.META_EVENTS)
    # Calls an approver approved, by approver, of the records that say how long the answer took; and those of
    # them whose answer came sooner than QUICK_APPROVAL_SECONDS.
    approved: Counter[str] = field(default_factory=Counter)
    quick: Counter[str] = field(default_factory=Counter)
    integrity: ChainReport | None = None
    timeline: deque | None = None  # the last matching records, in order, when --timeline asked for them


def summarize(path: str, chosen: RecordFilter, by: str, last: int, timeline: int = 0) -> Summary:
    """Read the log once and count what the report shows, checking its hash chain in the same pass.

    Memory stays bounded whatever the log holds. Only this file is read, not
    the files a rotated log was moved to (FILE.1, ...): `audit verify` checks those.
    Each line is read once, by the chain check (strict JSON and a SHA-256),
    and the record it read is counted. The check costs about as much again as
    the rest (about 6 s instead of 3 s for 100,000 records, 68 MB).

    A log that a writer rotates during the read is read again from its start
    (auditlog.read_again_if_changed): half of an older file is never reported
    on. OSError (auditlog.LogChangedError) when it keeps changing.
    """
    return auditlog.read_again_if_changed(lambda: _summarize_once(path, chosen, by, last, timeline))


class _WindowBudget:
    """Account for one bounded deque, including the record evicted on append."""

    def __init__(self, count: int, option: str) -> None:
        self.sizes: deque[int] = deque(maxlen=count)
        self.total = 0
        self.option = option

    def add(self, size: int) -> None:
        if len(self.sizes) == self.sizes.maxlen:
            self.total -= self.sizes.popleft()
        self.sizes.append(size)
        self.total += size
        if self.total > MAX_WINDOW_BYTES:
            raise CommandError(f"{self.option} window exceeds {MAX_WINDOW_BYTES} bytes of log data. "
                               f"Reduce {self.option} or narrow the filters.")


def _summarize_once(path: str, chosen: RecordFilter, by: str, last: int, timeline: int = 0) -> Summary:
    summary = Summary(path, chosen, by, blocked=deque(maxlen=last),
                      timeline=deque(maxlen=timeline) if timeline else None)
    checker = ChainChecker()
    checker.start_file()
    blocks = _WindowBudget(last, "--last") if last else None
    history = _WindowBudget(timeline, "--timeline") if timeline else None
    line_size = 0

    def check_line(line: bytes | None) -> dict[str, Any] | None:
        nonlocal line_size
        line_size = len(line) if line else 0
        return checker.add(line)

    for record in auditlog.iter_records(path, on_line=check_line):
        if record is None:
            summary.unreadable += 1
            continue
        if auditlog.is_meta(record):
            summary.meta += 1
            continue
        summary.total += 1
        if chosen.matches(record):
            if history:
                history.add(line_size)
            if blocks and auditlog.is_block(record):
                blocks.add(line_size)
            _count(summary, record)
    summary.integrity = checker.finish()
    return summary


def integrity_line(path: str, report: ChainReport) -> str:
    """The state of the log's hash chain in one line, for report and explain."""
    return report.one_line(f"agent-sentinel audit verify {shown_path(path)}")


def _action(record: dict[str, Any]) -> str:
    value = record.get("action")
    # Anything unexpected is still counted, as "other".
    return value if isinstance(value, str) and value in RECORD_ACTIONS else "other"


def _count(summary: Summary, record: dict[str, Any]) -> None:
    summary.matching += 1
    if summary.timeline is not None:
        summary.timeline.append(record)
    if summary.first is None:
        summary.first = record
    summary.last = record
    action = _action(record)
    summary.has_ask = summary.has_ask or action == "ask"
    # Only "call" records are tool calls. Scan records are labelled by text the
    # server chose, so mixing them in would let a server invent "allowed" rows.
    if record.get("event") == "call":
        missing = "(no server)" if summary.by == "server" else "?"
        summary.calls.add(field_text(record, summary.by, 40, missing=missing), action)
    else:
        summary.checks.add(field_text(record, "event", 40), action)
    if action in BLOCK_ACTIONS:
        summary.block_actions.add(action)
        if summary.blocked.maxlen:
            _count_reason(summary.reasons, record)
            summary.blocked.append(record)
    if action == "allow" and record.get("event") == "approval":
        _count_approval(summary, record)


def _count_approval(summary: Summary, record: dict[str, Any]) -> None:
    """Count an approved call under its approver when the record says how long the answer took, and as quick
    when that was less than QUICK_APPROVAL_SECONDS. A record without a time (written before 0.8.0, or by a
    caller that gave none) and one whose time is no time are left out: nothing is guessed about them."""
    seconds = record.get("answer_seconds")
    if isinstance(seconds, bool) or not isinstance(seconds, (int, float)):
        return
    try:
        known = math.isfinite(seconds) and seconds >= 0
    except OverflowError:  # a whole number too large to compare as a float
        return
    if not known:
        return
    name = field_text(record, "approver", 40)
    if name not in summary.approved and len(summary.approved) >= MAX_APPROVER_NAMES:
        name = OTHER_NAMES
    summary.approved[name] += 1
    if seconds < QUICK_APPROVAL_SECONDS:
        summary.quick[name] += 1


def _by_approver(counts: Counter[str]) -> str:
    """Counts by approver as text: "command 3, dialog 1"."""
    return ", ".join(f"{name} {counts[name]}" for name in sorted(counts))


def _count_reason(reasons: dict[str, _Reason], record: dict[str, Any]) -> None:
    """Count a block under its rule; a record that names no rule (or an absurd one) under its reason."""
    rule = text_of(record, "rule")
    if rule is not None and len(rule) > fix_hints.MAX_RULE_ID_CHARS:
        rule = None
    key = f"rule {rule}" if rule is not None else f"reason {field_text(record, 'reason', 200)}"
    if key not in reasons:
        if len(reasons) >= MAX_TABLE_ROWS:
            key, rule = OTHER_NAMES, None
        reasons.setdefault(key, _Reason(rule))
    entry = reasons[key]
    entry.count += 1
    if len(entry.reasons) < MAX_TABLE_ROWS:
        entry.reasons[field_text(record, "reason", 200)] += 1
    entry.tools.add(record.get("tool"))
    entry.args.add(record.get("matched_arg"))


def _top_reasons(summary: Summary) -> list[tuple[_Reason, str, str]]:
    """The most common reasons for blocks: (entry, the reason most often given, how to fix it).

    None with --last 0, which asks for the counts only (and has meant "no reasons shown" since 0.4).
    """
    if not summary.blocked.maxlen:
        return []
    found = []
    for entry in sorted(summary.reasons.values(), key=lambda entry: -entry.count)[:TOP_REASONS]:
        reason = entry.reasons.most_common(1)[0][0] if entry.reasons else "?"
        hint = fix_hints.fix_hint(entry.rule, tool=entry.tools.only, matched_arg=entry.args.only)
        found.append((entry, reason, hint))
    return found


# ---- text output ------------------------------------------------------------------------

def print_summary(summary: Summary, show_args: bool) -> None:
    """The text report: counts, the most common reasons for blocks with fixes, and the last blocks."""
    # Said first and plainly: a line that cannot be read may be a record someone wanted hidden.
    if summary.unreadable:
        print(f"WARNING: {summary.unreadable} line(s) of the log could not be read and are not counted below.")
    if summary.integrity is not None and summary.integrity.lines:
        print(integrity_line(summary.path, summary.integrity))
    if not summary.total:
        print("The audit log has no readable records.")
        return
    if summary.filter.active:
        print(f"Filter: {summary.filter.describe()}")
        if not summary.matching:
            print(f"None of the {summary.total} records matches the filter.")
            return
    first = field_text(summary.first or {}, "time")
    last = field_text(summary.last or {}, "time")
    of_total = f" (of {summary.total} in the log)" if summary.filter.active else ""
    print(f"{summary.matching} records{of_total} from {first} to {last}")

    columns = _COLUMNS + (("ask",) if summary.has_ask else ())
    if summary.calls.counts:
        title = "Tool calls" if summary.by == "tool" else "Tool calls, by server"
        _print_table(title, summary.calls, "allowed", columns)
    if summary.checks.counts:
        _print_table("Content checks, by kind", summary.checks, "passed", columns)
    if summary.approved:
        print(f"\nApprovals: {sum(summary.approved.values())} call(s) approved by an approver "
              f"({_by_approver(summary.approved)}).")
        if summary.quick:
            print(f"  {sum(summary.quick.values())} of them came less than {QUICK_APPROVAL_SECONDS:g} seconds after "
                  f"the question was put ({_by_approver(summary.quick)}): sooner than a person reads one. Expected "
                  "of a command: approver that is an automated check; otherwise look at what answers.")

    top = _top_reasons(summary)
    if top:
        print("\nTop reasons for blocks:")
        for entry, reason, hint in top:
            rule = f"{fix_hints.classify(entry.rule).text}: " if entry.rule else ""
            print(f"  {entry.count:>6}  {rule}{reason}")
            print_field("How to fix", hint, indent=10)

    if summary.blocked:
        print(f"\nLast {len(summary.blocked)} blocked:")
        for record in summary.blocked:
            print(f"  {_block_line(record)}")
            if show_args and "args" in record:
                print(f"      args: {_args_text(record)}")
        # 0.64: what to do next. The reference is on each line above (since 0.67, only when a line names one: a
        # record of an older version, or of another program, may have none).
        if any(record.get("ref") for record in summary.blocked):
            print(f"\nNext: explain one in full: agent-sentinel explain {shown_path(summary.path)} --ref REF (each "
                  "block above names its ref); with --policy POLICY --draft it prints the narrowest rule that would allow "
                  "it")


def _print_table(title: str, table: _Table, first_column: str, columns: tuple[str, ...]) -> None:
    header = f"\n{title:40} {first_column:>8} {'blocked':>8} {'would block':>12}"
    if "ask" in columns:
        header += f" {'asked':>6}"
    print(header + f" {'other':>6}")
    for name in sorted(table.names):
        row = [table.counts[(name, action)] for action in (*columns, "other")]
        line = f"{name:40} {row[0]:>8} {row[1]:>8} {row[2]:>12}"
        if "ask" in columns:
            line += f" {row[3]:>6}"
        print(line + f" {row[-1]:>6}")


def _block_line(record: dict[str, Any]) -> str:
    """One block as `time  event  tool: reason  [rule; ref; server]`, every part printable."""
    line = (
        f"{field_text(record, 'time')}  {field_text(record, 'event')}  {field_text(record, 'tool')}: "
        f"{field_text(record, 'reason')}"
    )
    if record.get("action") == "would_block":
        line += " (would block: monitor mode let it through)"
    details = [field_text(record, "rule", 200)] if "rule" in record else []
    if "ref" in record:
        details.append(f"ref {field_text(record, 'ref', 20)}")
    if "server" in record:
        details.append(f"server {field_text(record, 'server', 64)}")
    # Since 0.15.0: the MCP method of a proxy's record, and the W3C trace its client sent.
    for name, word, limit in (("mcp_method", "method", 128), ("trace", "trace", 55)):
        if name in record:
            details.append(f"{word} {field_text(record, name, limit)}")
    return line + (f"  [{'; '.join(details)}]" if details else "")


def print_timeline(summary: Summary, show_args: bool) -> None:
    """report --timeline: the last matching records, oldest first, one line each (since 0.65)."""
    if summary.unreadable:
        print(f"WARNING: {summary.unreadable} line(s) of the log could not be read and are not listed below.")
    if summary.integrity is not None:
        print(integrity_line(summary.path, summary.integrity))
    if summary.filter.describe():
        print(f"Filter: {summary.filter.describe()}")
    records = list(summary.timeline or ())
    if not records:
        print("No record matches." if summary.total else "The audit log has no readable records.")
        return
    shown = f"the last {len(records)} of {summary.matching}" if len(records) < summary.matching else \
        f"all {len(records)}"
    print(f"Timeline: {shown} matching records, oldest first")
    for record in records:
        print(f"  {_timeline_line(record)}")
        if show_args and "args" in record:
            print(f"      args: {_args_text(record)}")


def _timeline_line(record: dict[str, Any]) -> str:
    """One record as `time  action  event  tool: reason  [rule; ref; server]`, every part printable."""
    line = f"{field_text(record, 'time')}  {_action(record):<11} {field_text(record, 'event')}  " \
           f"{field_text(record, 'tool')}"
    if "reason" in record:
        line += f": {field_text(record, 'reason')}"
    details = [field_text(record, "rule", 200)] if "rule" in record else []
    for name, word, limit in (("ref", "ref", 20), ("server", "server", 64), ("session", "session", 40)):
        if name in record:
            details.append(f"{word} {field_text(record, name, limit)}")
    return line + (f"  [{'; '.join(details)}]" if details else "")


def _args_text(record: dict[str, Any]) -> str:
    """A record's arguments, each value shortened (they can be anything an agent sent)."""
    return shown_args(record.get("args"), most=8, limit=80)


# ---- JSON output -------------------------------------------------------------------------

def _as_json(summary: Summary, show_args: bool) -> dict[str, Any]:
    columns = _COLUMNS + ("ask", "other")

    def table(counts: _Table) -> dict[str, dict[str, int]]:
        return {name: {action: counts.counts[(name, action)] for action in columns} for name in sorted(counts.names)}

    chosen = summary.filter

    def entry_of(record: dict[str, Any]) -> dict[str, Any]:
        entry = {name: field_text(record, name, 500, missing="") for name in (
            "time", "server", "session", "event", "tool", "call_id", "action", "rule", "matched_arg", "ref", "reason",
            "policy", "mcp_method", "trace",
        ) if name in record}
        if show_args and "args" in record:
            entry["args"] = _args_text(record)
        return entry

    blocked = [entry_of(record) for record in summary.blocked]
    extra = {} if summary.timeline is None else {"timeline": [entry_of(record) for record in summary.timeline]}
    return {
        "log": printable(summary.path, limit=500),
        "records": summary.total,
        "unreadable_lines": summary.unreadable,
        "matching_records": summary.matching,
        "filter": {
            "tool": chosen.tool, "servers": list(chosen.servers), "actions": list(chosen.actions),
            "events": list(chosen.events),
            **{key: list(values) for key, values in (("sessions", chosen.sessions), ("traces", chosen.traces),
                                                     ("methods", chosen.methods)) if values},
            "since": chosen.since.isoformat() if chosen.since else None,
            "until": chosen.until.isoformat() if chosen.until else None,
        },
        "from": field_text(summary.first, "time", 64) if summary.first is not None else None,
        "to": field_text(summary.last, "time", 64) if summary.last is not None else None,
        "calls_by": summary.by,
        "calls": table(summary.calls),
        "content_checks": table(summary.checks),
        "integrity": _integrity_json(summary),
        "approvals": {
            "approved": sum(summary.approved.values()),
            "by_approver": {name: summary.approved[name] for name in sorted(summary.approved)},
            "quick": {"under_seconds": QUICK_APPROVAL_SECONDS, "count": sum(summary.quick.values()),
                      "by_approver": {name: summary.quick[name] for name in sorted(summary.quick)}},
        },
        "top_reasons": [
            {"rule": printable(entry.rule, limit=200) if entry.rule else None, "reason": reason,
             "count": entry.count, "how_to_fix": hint}
            for entry, reason, hint in _top_reasons(summary)
        ],
        "blocked": blocked,
        **extra,
    }


def _integrity_json(summary: Summary) -> dict[str, Any] | None:
    """The hash chain's state: intact, partial, broken, unchained or empty, with the line `report` prints."""
    report = summary.integrity
    if report is None:
        return None
    return {
        "state": report.state, "text": printable(integrity_line(summary.path, report), limit=1000),
        "chained_records": report.chained, "first_seq": report.first_seq, "last_seq": report.last_seq,
        "problems": report.problem_count, "unchained_prefix": report.unchained_prefix,
        "unlinked_restarts": report.unlinked, "chain_and_session_records": summary.meta,
    }


# ---- --follow ------------------------------------------------------------------------------

def follow(
    path: str, chosen: RecordFilter, show_args: bool, output: str,
    *, stop: Callable[[], bool], sleep: Callable[[float], None],
) -> int:
    """Print a line for each block added to the log from now on (each record with --action), until Ctrl+C."""
    print(f"Watching {printable(path, limit=500)} for new "
          f"{'records' if chosen.actions else 'blocks'}. Press Ctrl+C to stop.", flush=True)
    try:
        for record in auditlog.follow_records(path, stop=stop, sleep=sleep):
            if record is None:
                print("WARNING: a line of the log could not be read.", flush=True)
                continue
            if not chosen.matches(record) or (not chosen.actions and not auditlog.is_block(record)):
                continue
            print(_follow_line(record, show_args, output), flush=True)
    except KeyboardInterrupt:
        pass
    return EXIT_OK


def _follow_line(record: dict[str, Any], show_args: bool, output: str) -> str:
    """One record as one line: `20:46:26  BLOCK  call  read_file  [deny_args[0]]  ref 7f3a9c21`, or as JSON."""
    if output == "json":
        entry = {name: field_text(record, name, 300, missing="") for name in (
            "time", "server", "event", "tool", "action", "rule", "matched_arg", "ref", "reason",
        ) if name in record}
        if show_args and "args" in record:
            entry["args"] = _args_text(record)
        return json_document(entry, indent=None)
    action = field_text(record, "action", 20).upper()
    parts = [auditlog.clock_time(record), action, field_text(record, "event", 40), field_text(record, "tool", 80)]
    if show_args and "args" in record:
        parts.append(_args_text(record))
    if "rule" in record:
        parts.append(f"[{field_text(record, 'rule', 120)}]")
    if "ref" in record:
        parts.append(f"ref {field_text(record, 'ref', 20)}")
    if "server" in record:
        parts.append(f"server {field_text(record, 'server', 64)}")
    line = "  ".join(parts)
    return line if len(line) <= MAX_FOLLOW_LINE_CHARS else line[:MAX_FOLLOW_LINE_CHARS] + "..."
