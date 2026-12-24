"""`agent-sentinel replay AUDIT_LOG --policy NEW`: what a policy would have decided about the calls of a log.

    agent-sentinel replay audit.jsonl --policy new-policy.json
    agent-sentinel replay audit.jsonl --policy new-policy.json --since 7d --format json

Before a changed policy goes live, it is tried on what the agent really did:
every call in the log is decided again under the new policy, in the order
the log has it, and the calls whose verdict would change are listed (the
time, the server, the tool, the verdict then and now, the rule now and the
reference the agent was shown), with counts. Nothing is run: a call is only
checked, as `check` checks one, and no file is written.

The verdict is what the policy said: allow, ask or block. An "ask" stays an
ask whatever the person answered, and a block monitor mode let through is a
block. The session is replayed with each call, as `check --history` plays
one: a firewall per server and session of the log, its rate limits counted
in the times the log has, its flow marks set by the results of the calls
that ran then and still run under the new policy, an answer a person gave
in the log given again. A call the new policy refuses never ran, so its
result sets no marks.

Calls it cannot replay are counted, by why, and never guessed: arguments
that were not logged (`--no-log-args`), held a secret (the log has them
redacted) or were too long to log, and calls refused by a check that the
log holds too little to repeat (a quarantined tool, a tool's schema, a hook
that failed). Results are taken as the log has them: their text is not in
the log, so a result is never decided again. What the replay cannot know is
listed under "Limits" in GUIDE.md and in SECURITY.md.

A line says how many calls were decided then under the policy file being
replayed, under another, or naming none, by the "policy" each record names
(on every decision since 0.15.0; a record before names it on a block only).

The requests the client and the servers sent that the log has (those the
policy's client_requests or server_requests refused, and a server's that
the scan logged) are decided again by those sections alone, and listed and
counted apart from the calls; one refused by another check is counted as not
replayed. A request let through mostly leaves no record (the proxy logs a
server's only when the scan found something in it, the Claude Code hook
every elicitation), so one that the new policy would refuse may not be seen.

It fails closed: a log whose hash chain is broken, a line that cannot be
read, a call whose time cannot be read, or more than the bounds below is an
error, and nothing is listed. A log with no chain (agent-sentinel 0.5) or a
partly checked one is replayed with the integrity line `report` gives.

Exit codes: 0 every call and request was replayed and none would change,
1 a verdict would change or a call or request could not be replayed, 2 an
error.
"""

from __future__ import annotations

import argparse
import json
import os
import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from . import auditlog
from .audit_chain import BROKEN, ChainChecker, ChainReport
from .cli_check import deliver_server_marks
from .cli_common import (
    EXIT_ERROR,
    EXIT_FAIL,
    EXIT_OK,
    CommandError,
    add_format_option,
    full_path,
    json_document,
    load_policy,
    shown_path,
)
from .cli_report import integrity_line
from .cursor_hooks import SECOND_SIGHTINGS
from .detector import SEVERITY_ORDER
from .elicitation import ELICITATION_CREATE
from .firewall import APPROVAL_UNAVAILABLE, MAX_CALL_ID_CHARS, MAX_LOGGED_ARGS_CHARS, SERVER_NAME, Decision, Firewall
from .hosts import HOSTS
from .mcp_protocol import MAX_METHOD_CHARS
from .mcp_proxy import MAX_LABEL_CHARS
from .policy import (
    RULE_AUDIT,
    RULE_CALLER,
    RULE_HOOK_FAILED,
    RULE_STOP,
    RULE_INCLUDE_CONTEXT,
    RULE_MALFORMED,
    RULE_QUARANTINE,
    RULE_SECRETS_PARTS,
    RULE_SESSION,
    RULE_UNSCANNABLE,
    RESULT_BYTES_LIMIT,
    RESULT_SESSION_BYTES_LIMIT,
    OPAQUE_RESULT_BYTES_LIMIT,
    SAMPLING_REQUESTS_LIMIT,
    SAMPLING_TOKENS_LIMIT,
    Policy,
    source_of_call,
)
from .session import MemorySessionStore, SessionStateError
from .textutil import printable

HELP = "decide the calls of an audit log again under another policy, and list what would change"
DESCRIPTION = (
    "Try a policy on what the agent really did: every call in the audit log is decided again under it, in order, "
    "with the session's flow marks and rate limits replayed, and the calls whose verdict (allow, ask, block) would "
    "change are listed. Calls whose arguments the log does not hold are counted, never guessed. It runs nothing "
    "and writes nothing."
)
EPILOG = """\
examples:
  agent-sentinel replay audit.jsonl --policy new-policy.json
  agent-sentinel replay audit.jsonl --policy new-policy.json --since 7d --format json

exit codes:
  0  no verdict would change    1  one would change, or a call or request could not be replayed    2  an error
"""

# The bounds of one replay. A call is checked as the firewall checks it live, which takes time by the size of its
# arguments. Measured on one Windows machine with Python 3.13, idle and then busy with other work: 0.3 to 0.8 ms
# for a short call, and 125 to 240 ms for one of 100,000 characters of many small JSON values (the costliest kind
# found); a session's firewall takes 2 to 3 ms to set up. At the bounds a replay so takes about 15 to 40 s for
# the most calls, 10 to 15 s for the most sessions and 1.5 to 3 minutes for the most arguments, with under 100 MiB
# of memory in each: no call's arguments are kept once it is checked. --since replays the end of a longer log.
MAX_REPLAY_BYTES = 256 * 1024 * 1024  # the log file: its chain is checked whole, whatever --since says
MAX_REPLAYED_RECORDS = 50_000  # calls, answers, results and requests replayed
MAX_SESSIONS = 5_000  # servers and sessions of the log, each replayed by a firewall of its own
MAX_REPLAYED_ARGUMENT_CHARS = 64 * 1024 * 1024  # the arguments of the calls checked, as the log writes them (JSON)
SHOWN_CHANGES = 100  # the text lists the first ones; JSON lists every one

# Rules of checks that come before the policy or around it, which the log holds too little to repeat: the
# proxy's quarantine and schemas, the hooks' own refusals, what the program using the firewall decided.
_UNREPLAYABLE_RULES = frozenset({
    RULE_QUARANTINE, RULE_MALFORMED, RULE_UNSCANNABLE, RULE_CALLER, RULE_HOOK_FAILED, RULE_AUDIT, RULE_SESSION,
    RULE_INCLUDE_CONTEXT, RULE_STOP, SAMPLING_TOKENS_LIMIT, SAMPLING_REQUESTS_LIMIT, RESULT_BYTES_LIMIT,
    RESULT_SESSION_BYTES_LIMIT, OPAQUE_RESULT_BYTES_LIMIT, RULE_SECRETS_PARTS,
})
_UNREPLAYABLE_PREFIXES = ("schema.", "protocol.", "elicitation.", "hook.", "server_requests.")
NOT_LOGGED = "arguments not logged"
REDACTED = "arguments redacted"
TOO_LONG = "arguments too long to log"
OUTSIDE = "decided by a check the log cannot replay"
UNREADABLE = "not a call this version can read"
UNTOLD_METHOD = "a request whose method the log does not tell"
_REDACTION = "[redacted "  # how the log writes a secret it replaced (leaks.SecretGuard.redact)
_RESULT_EVENTS = ("result", "tool_error")
# A request or notification the client or a server sent, and the policy section that decided it then. Its verdict
# then is "block" when the section refused it, "allow" when it passed and the scan logged it (the proxy logs a
# server's request only when the scan found something in it, the Claude Code hook every elicitation it lets
# through, and a client's request let through leaves no record).
_REQUEST_SECTIONS = {"client_request": "client_requests", "server_request": "server_requests"}
_REQUEST_ACTIONS = {"allow": "allow", "block": "block", "would_block": "block"}  # a "note" decides nothing
_SERVER_LABEL = "server:"  # how the proxy names what a server sends in the log (mcp_proxy, _label(f"server:..."))
_CHANGE_FIELDS = (
    "event", "time", "server", "session", "tool", "call_id", "ref", "old", "new", "rule_then", "rule_now",
    "policy_then",
)
# Which policy decided a call then, as its record names it ("policy", on every record since 0.15.0): the policy
# replayed now, another one, or none named (a record of an older release, or a policy not read from a file).
SAME_POLICY, OTHER_POLICY, NO_POLICY = "same", "other", "none"
_POLICY_HASH = re.compile(r"[0-9a-f]{12}")
LIMITS_NOTE = (
    "Replayed from the log alone: the agent might have gone on differently after a changed verdict, and what the "
    "log does not hold (a hook's folder, MCP annotations, the marks a session group shares) is not replayed. "
    "See \"Limits\" under replay in GUIDE.md."
)


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("audit", help="the audit log (JSON lines); a rotated file (FILE.1, ...) is one too")
    parser.add_argument("--policy", required=True, metavar="FILE", help="the policy to decide the calls with")
    parser.add_argument("--since", metavar="WHEN",
                        help="replay only the records from this time on (2026-12-01, 2026-12-01T09:30, 7d, 12h)")
    add_format_option(parser)


def run(args: argparse.Namespace) -> int:
    path = full_path(args.audit)
    try:
        since = auditlog.parse_when(args.since) if args.since is not None else None
    except ValueError as exc:
        raise CommandError(str(exc)) from exc
    _check_size(path, args.audit)
    policy = load_policy(args.policy)
    if policy is None:
        return EXIT_ERROR
    replayed, integrity = replay(path, args.audit, policy, since)
    notes = [] if integrity.state == "intact" else [integrity_line(args.audit, integrity)]
    if args.format == "json":
        print(json_document(_as_json(args, replayed, integrity, notes)))
    else:
        _print_text(args, replayed, notes)
    requests = replayed.requests
    changed = replayed.changes or replayed.not_replayed or requests.changes or requests.not_replayed
    return EXIT_FAIL if changed else EXIT_OK


def _check_size(path: str, shown: str) -> None:
    if os.path.isdir(path):
        raise CommandError(f"{shown_path(shown)} is a folder, not an audit log")
    try:
        size = os.stat(path).st_size
    except OSError as exc:
        raise CommandError(f"cannot read {shown_path(shown)}: {exc.strerror or type(exc).__name__}") from exc
    if size > MAX_REPLAY_BYTES:
        raise CommandError(f"{shown_path(shown)} is larger than {MAX_REPLAY_BYTES // (1024 * 1024)} MiB, more "
                           "than one replay reads: replay a rotated file of it (FILE.1, FILE.2, ...)")


# ---- the replay ----------------------------------------------------------------------------------

@dataclass
class _Call:
    """A call of the log as the replay decided it: what a later answer or result of it needs, and no more.

    Its arguments are not kept: the marks its result gives the session (Firewall.marks_for, which a command's
    labels_by_class read the arguments for) are worked out when it is checked, as the proxy works them out.
    """

    tool: str
    old: str  # the verdict then: "allow", "ask" or "block"
    marks: frozenset[str]  # the marks a delivered result of it sets
    decision: Decision  # the decision now (a pending one until the log's answer is given again)


@dataclass
class _Session:
    """One server's session of the log: its firewall, and the calls whose results it has not had yet."""

    firewall: Firewall
    proxy: bool  # a proxy's session (not a hook's): what its server delivers sets the marks of server_labels
    last_time: float = float("-inf")
    calls: dict[str, _Call] = field(default_factory=dict)  # call id -> the call, for its answer and its result
    ran: dict[str, _Call] = field(default_factory=dict)  # calls that ran then and run now, results not delivered
    delivered: set[str] = field(default_factory=set)  # calls whose results were delivered


@dataclass
class _Counts:
    """The records of one kind a replay decided again, or counted as not replayed (from --since on)."""

    count: int = 0  # records replayed or counted as not replayed
    unchanged: int = 0
    changes: list[dict[str, str | None]] = field(default_factory=list)
    not_replayed: Counter[str] = field(default_factory=Counter)

    @property
    def replayed(self) -> int:
        return self.unchanged + len(self.changes)

    def kinds(self) -> Counter[str]:
        return Counter(f"{change['old']} -> {change['new']}" for change in self.changes)


@dataclass
class Replayed(_Counts):
    """What a replay found: of the calls (the counts it has of its own), and of the requests."""

    before_since: int = 0  # calls before --since
    results: int = 0  # result records, taken as the log has them
    # The calls from --since on, by the policy their records name (SAME_POLICY, OTHER_POLICY, NO_POLICY).
    policies_then: Counter[str] = field(default_factory=Counter)
    requests: _Counts = field(default_factory=_Counts)  # client_requests and server_requests, decided again

    @property
    def calls(self) -> int:
        return self.count


class _Replay:
    """Replays records one by one. CommandError for a record that cannot be replayed safely, or too many."""

    def __init__(self, policy: Policy, since: datetime | None) -> None:
        self.policy = policy
        self.since = since
        self.found = Replayed()
        # The start of the replayed policy file's SHA-256, as a record names its policy (None: not from a file).
        self.policy_hash = policy.source_sha256[:12] if isinstance(policy.source_sha256, str) else None
        self.sessions: dict[tuple[str, str], _Session] = {}
        self.records = 0
        self.argument_chars = 0  # of the calls checked

    def add(self, record: dict[str, Any], line: int) -> None:
        event = record.get("event")
        if auditlog.is_meta(record) or event not in ("call", "approval", *_RESULT_EVENTS, *_REQUEST_SECTIONS):
            return
        if event in _REQUEST_SECTIONS and record.get("action") not in _REQUEST_ACTIONS:
            return
        when = auditlog.record_time(record)
        if when is None:
            raise CommandError(f"line {line}: the time of a {event} record cannot be read, so the calls cannot be "
                               "replayed in their order")
        if self.since is not None and when < self.since:
            self.found.before_since += int(event == "call")
            return
        self.records += 1
        if self.records > MAX_REPLAYED_RECORDS:
            raise CommandError(f"the log holds more than {MAX_REPLAYED_RECORDS} calls, answers, results and requests, "
                               "more than one replay decides: replay its end with --since")
        if event in _REQUEST_SECTIONS:
            self._request(record, event)
            return
        session = self._session(record)
        # The firewall's clocks: approval memory's and the rate limits'. Never back in time within a session.
        session.last_time = max(session.last_time, when.timestamp())
        session.firewall._clock = session.firewall._rate_clock = lambda at=session.last_time: at
        if event == "call":
            self._call(session, record)
        elif event == "approval":
            self._answer(session, record)
        else:
            self._result(session, record)

    def _session(self, record: dict[str, Any]) -> _Session:
        server, session_id = auditlog.text_of(record, "server"), auditlog.text_of(record, "session")
        key = (server or "", session_id or "")
        found = self.sessions.get(key)
        if found is not None:
            return found
        if len(self.sessions) >= MAX_SESSIONS:
            raise CommandError(f"the log holds more than {MAX_SESSIONS} sessions, more than one replay decides: "
                               "replay its end with --since")
        name = server if server is not None and SERVER_NAME.fullmatch(server) else None
        firewall = Firewall(self.policy, session_store=MemorySessionStore(), server_name=name)  # no log, no approver
        found = _Session(firewall, proxy=name not in HOSTS)
        if found.proxy:
            _delivering(lambda: deliver_server_marks(firewall))
        self.sessions[key] = found
        return found

    def _call(self, session: _Session, record: dict[str, Any]) -> None:
        self.found.count += 1
        self.found.policies_then[_policy_then(record, self.policy_hash)] += 1
        old = _old_verdict(record)
        why, size = _why_not_replayed(record, old)
        if why is not None:
            self.found.not_replayed[why] += 1
            return
        assert old is not None
        self.argument_chars += size
        if self.argument_chars > MAX_REPLAYED_ARGUMENT_CHARS:
            raise CommandError(f"the calls of the log hold more than {MAX_REPLAYED_ARGUMENT_CHARS // (1024 * 1024)} "
                               "MiB of arguments, more than one replay checks: replay its end with --since")
        tool, args = record["tool"], record["args"]
        # What ran before this call reached the agent before it: a clean result leaves no record in a hook's log.
        for call_id in list(session.ran):
            self._deliver(session, call_id, None)
        firewall = session.firewall
        second_sighting = firewall.server_name == "cursor" and record.get("hook_event") in SECOND_SIGHTINGS
        with firewall.call_origin(source_of_call(record.get("mcp_source"))):
            decision = firewall.check_call(tool, args, defer_ask=True, call_id=_call_id(record),
                                           count=not second_sighting)
        may_run = decision.allowed or decision.pending
        marks = firewall.marks_for(tool, args) if may_run and self.policy.flows else frozenset()
        call = _Call(tool, old, marks, decision)
        if decision.call_id:
            session.calls[decision.call_id] = call
            if decision.allowed and record.get("action") in ("allow", "would_block"):
                session.ran[decision.call_id] = call
        if decision.pending and record.get("action") != "ask":
            approval = record.get("approval")
            if approval is not None:  # refused then without a wait (a proxy with no approver, approval memory)
                call.decision = firewall.finish_approval(decision, False, "the log",
                                                         asked=approval != APPROVAL_UNAVAILABLE)
        new = _new_verdict(decision)
        if new == old:
            self.found.unchanged += 1
        else:
            self.found.changes.append(_change(record, old, new, decision.rule))

    def _request(self, record: dict[str, Any], event: str) -> None:
        """A request the client or a server sent, decided again by the policy's client_requests or server_requests.

        Only that section's verdict is replayed: what the request carried is not in the log, so a check that
        decided it then on what it carried (the secret guard, an elicitation's or a sampling request's own checks,
        the scan, a quarantine) is not repeated, and a request one of them refused is counted as not replayed.
        """
        found = self.found.requests
        found.count += 1
        old = _REQUEST_ACTIONS[record["action"]]
        section = _REQUEST_SECTIONS[event]
        rule = record.get("rule")
        if old == "block" and not (isinstance(rule, str) and rule.startswith(f"{section}.")):
            found.not_replayed[OUTSIDE] += 1
            return
        method = _request_method(record, event)
        if method is None:
            found.not_replayed[UNTOLD_METHOD] += 1
            return
        if event == "client_request":
            verdict = self.policy.client_request_verdict(method)
        else:
            verdict = self.policy.server_request_verdict(method)
        new = "block" if verdict.action == "block" else "allow"
        if new == old:
            found.unchanged += 1
        else:
            found.changes.append(_change(record, old, new, verdict.rule, event=event))

    def _answer(self, session: _Session, record: dict[str, Any]) -> None:
        """A person's answer (or the hook's) to a call that asked: given again, so the session goes on as it did."""
        call_id = _call_id(record)
        call = session.calls.get(call_id or "")
        if call is None or call_id is None:
            return
        approved = record.get("action") == "allow"
        if call.decision.pending:
            call.decision = session.firewall.finish_approval(
                call.decision, approved, "the log", asked=record.get("approval") != APPROVAL_UNAVAILABLE,
            )
            if call.decision.allowed:
                session.ran[call_id] = call
        elif approved and call.decision.allowed:  # asked then, allowed now: it ran
            session.ran[call_id] = call

    def _result(self, session: _Session, record: dict[str, Any]) -> None:
        self.found.results += 1
        call_id = _call_id(record)
        call = session.calls.get(call_id or "")
        if call is None or call_id is None:
            return
        if call.decision.pending and call.old == "ask":
            # A host asked the person and logged no answer; the call has a result, so it was approved.
            call.decision = session.firewall.finish_approval(call.decision, True, "the log")
        if call.decision.allowed and call_id not in session.delivered:
            session.ran[call_id] = call  # it has a result, so it ran then; and it runs now
        if record.get("action") == "block":  # withheld: nothing reached the agent, so no marks
            session.ran.pop(call_id, None)
        elif call_id in session.ran:
            self._deliver(session, call_id, record)
        elif call_id in session.delivered:  # delivered before the session's next call: now its findings
            self._deliver_marks(session, call.tool, frozenset(), _worst(record))

    def _deliver(self, session: _Session, call_id: str, record: dict[str, Any] | None) -> None:
        call = session.ran.pop(call_id)
        session.delivered.add(call_id)
        self._deliver_marks(session, call.tool, call.marks, _worst(record) if record is not None else None)

    def _deliver_marks(self, session: _Session, tool: str, marks: frozenset[str], worst: str | None) -> None:
        """The marks a delivered result sets, as the firewall's mark_delivered sets them; the content's own
        (injection.mark_at) from the findings the log has."""
        mark_at = self.policy.mark_at
        content = (frozenset({self.policy.injection_mark})
                   if worst is not None and mark_at is not None and SEVERITY_ORDER[worst] >= SEVERITY_ORDER[mark_at]
                   else frozenset())
        decision = Decision(True, "replayed", marks=content)
        _delivering(lambda: session.firewall.mark_delivered(tool, marks, decision=decision,
                                                            server_marks=session.proxy))


def _delivering(deliver: Any) -> None:
    """Deliver, as the firewall's callers do; marks that cannot be recorded withhold the result, which sets none."""
    try:
        deliver()
    except SessionStateError:
        pass


def replay(path: str, shown: str, policy: Policy, since: datetime | None) -> tuple[Replayed, ChainReport]:
    """Replay the log at `path` under `policy`: what was found, and the state of the log's chain.

    The chain is checked in the same pass. A log a writer rotates meanwhile is
    read again from its start (auditlog.read_again_if_changed). CommandError
    when the chain is broken, a line cannot be read, or a bound is passed.
    """
    def read() -> tuple[Replayed, ChainReport, str | None]:
        checker = ChainChecker()
        checker.start_file()
        replaying = _Replay(policy, since)
        problem = None
        for record in auditlog.iter_records(path, on_line=checker.add):
            if problem is not None:
                continue  # read to the end all the same: a log rotated meanwhile is read again
            if record is None:
                problem = f"line {checker.report.lines} of the log cannot be read"
            elif checker.report.problem_count:
                problem = "its hash chain is broken"
            else:
                replaying.add(record, checker.report.lines)
        return replaying.found, checker.finish(), problem

    try:
        found, integrity, problem = auditlog.read_again_if_changed(read)
    except OSError as exc:
        raise CommandError(f"cannot read {shown_path(shown)}: {exc.strerror or type(exc).__name__}") from exc
    if problem is not None or integrity.state == BROKEN:
        raise CommandError(f"{shown_path(shown)} is not replayed: {problem or 'its hash chain is broken'}. "
                           f"{integrity_line(shown, integrity)}")
    return found, integrity


def _old_verdict(record: dict[str, Any]) -> str | None:
    """What the policy said then: "allow", "ask" or "block". An ask refused at once has the approval field."""
    action = record.get("action")
    if action == "ask":
        return "ask"
    if action in ("block", "would_block"):
        return "ask" if record.get("approval") is not None else "block"
    return "allow" if action == "allow" else None


def _new_verdict(decision: Decision) -> str:
    if decision.allowed:
        return "allow"
    return "ask" if decision.pending or decision.approval is not None else "block"


def _why_not_replayed(record: dict[str, Any], old: str | None) -> tuple[str | None, int]:
    """Why a call record cannot be replayed (None when it can), and the size of its arguments as JSON."""
    rule = record.get("rule")
    if isinstance(rule, str) and (rule in _UNREPLAYABLE_RULES or rule.startswith(_UNREPLAYABLE_PREFIXES)):
        return OUTSIDE, 0
    tool, args = record.get("tool"), record.get("args")
    if old is None or not isinstance(tool, str) or not tool:
        return UNREADABLE, 0
    if args is None:
        return NOT_LOGGED, 0
    if not isinstance(args, dict):  # what the log writes in place of arguments it leaves out
        return (TOO_LONG if isinstance(args, str) and "characters of arguments not logged" in args else NOT_LOGGED), 0
    text = json.dumps(args, ensure_ascii=False, default=str)
    if len(text) > MAX_LOGGED_ARGS_CHARS:  # more than the firewall writes: no line asks for more work than that
        return TOO_LONG, 0
    if _REDACTION in text or _REDACTION in tool:
        return REDACTED, 0
    return None, len(text)


def _policy_then(record: dict[str, Any], replayed: str | None) -> str:
    """Whether a call's record names the replayed policy, another one, or none (SAME_POLICY, ...)."""
    named = record.get("policy")
    if not isinstance(named, str) or not _POLICY_HASH.fullmatch(named):
        return NO_POLICY
    return SAME_POLICY if named == replayed else OTHER_POLICY


def _request_method(record: dict[str, Any], event: str) -> str | None:
    """The method of a request record, as the log names it; None when it cannot be told.

    Since 0.15.0 a proxy's record names it in "mcp_method", whole or not at all (mcp_proxy._message_fields).
    Before, only "tool" does: the proxy names a client's request by its method and a server's as
    "server:<method>", both shortened past MAX_LABEL_CHARS; the Claude Code hook names an elicitation
    "<MCP server>:elicitation/create".
    """
    method = record.get("mcp_method")
    if isinstance(method, str) and 0 < len(method) <= MAX_METHOD_CHARS:
        return method
    label = record.get("tool")
    if not isinstance(label, str) or not label or len(label) > MAX_LABEL_CHARS:
        return None
    if event == "client_request":
        return label
    if label.startswith(_SERVER_LABEL) and len(label) > len(_SERVER_LABEL):
        return label[len(_SERVER_LABEL):]
    return ELICITATION_CREATE if label.endswith(f":{ELICITATION_CREATE}") else None


def _call_id(record: dict[str, Any]) -> str | None:
    value = record.get("call_id")
    return value if isinstance(value, str) and 0 < len(value) <= MAX_CALL_ID_CHARS else None


def _worst(record: dict[str, Any]) -> str | None:
    """The worst severity among a record's findings, or None."""
    findings = record.get("findings")
    severities = [found.get("severity") for found in findings if isinstance(found, dict)] if isinstance(
        findings, list) else []
    known = [severity for severity in severities if isinstance(severity, str) and severity in SEVERITY_ORDER]
    return max(known, key=SEVERITY_ORDER.__getitem__) if known else None


def _change(record: dict[str, Any], old: str, new: str, rule_now: str | None,
            event: str = "call") -> dict[str, str | None]:
    """One changed verdict, every text printable and short."""
    def text(name: str, limit: int) -> str | None:
        value = auditlog.text_of(record, name)
        return printable(value, limit=limit) if value is not None else None

    return {
        "event": event, "time": text("time", 64), "server": text("server", 80), "session": text("session", 80),
        "tool": text("tool", 120), "call_id": text("call_id", 80), "ref": text("ref", 20), "old": old, "new": new,
        "rule_then": text("rule", 200),
        "rule_now": printable(rule_now, limit=200) if rule_now else None,
        "policy_then": text("policy", 12) if event == "call" else None,
    }


# ---- the output ----------------------------------------------------------------------------------

def _print_text(args: argparse.Namespace, found: Replayed, notes: list[str]) -> None:
    since = f", from {printable(args.since, limit=40)} on" if args.since else ""
    print(f"Replayed {shown_path(args.audit)} under {shown_path(args.policy)}{since}.")
    for note in notes:
        print(note)
    requests = found.requests
    if not found.calls and not requests.count:
        print("The log holds no calls or requests" + (" from then on." if args.since else "."))
        return
    changes = found.changes + requests.changes
    if changes:
        print(f"\nVerdicts that would change ({len(changes)}):")
        for change in changes[:SHOWN_CHANGES]:
            print("  " + _change_line(change))
        if len(changes) > SHOWN_CHANGES:
            print(f"  ... and {len(changes) - SHOWN_CHANGES} more (--format json lists every one)")
    else:
        print("\nNo verdict would change." if not found.not_replayed and not requests.not_replayed else
              "\nNo verdict of what was replayed would change.")
    print()
    if found.calls:
        _print_counts("Calls", found)
        print(_policies_then_line(found.policies_then))
    if requests.count:
        _print_counts("Requests (client_requests, server_requests)", requests)
    if found.results:
        print(f"Results: {found.results}, taken as the log has them (their text is not in the log).")
    if found.before_since:
        print(f"Before --since: {found.before_since} calls, not replayed (the sessions they began go on without "
              "them).")
    print(f"\n{LIMITS_NOTE}")


def _print_counts(what: str, counts: _Counts) -> None:
    kinds = ", ".join(f"{kind} {count}" for kind, count in sorted(counts.kinds().items()))
    changed = f"{len(counts.changes)} changed" + (f" ({kinds})" if kinds else "")
    print(f"{what}: {counts.count} in the log: {counts.unchanged} unchanged, {changed}, "
          f"{sum(counts.not_replayed.values())} not replayed.")
    if counts.not_replayed:
        reasons = "; ".join(f"{why}: {count}" for why, count in sorted(counts.not_replayed.items()))
        print(f"Not replayed (never guessed): {reasons}.")


def _policies_then_line(counts: Counter[str]) -> str:
    """Which policies decided the calls then, by what their records name."""
    line = (f"Decided then under this policy file: {counts[SAME_POLICY]}; under another: {counts[OTHER_POLICY]}; "
            f"naming no policy: {counts[NO_POLICY]}")
    if counts[NO_POLICY]:
        line += (" (a record of a release before 0.15.0 names the policy on a block only, and one decided by a "
                 "policy not read from a file names none)")
    return line + "."


_REQUEST_WORDS = {"client_request": "client request", "server_request": "server request"}


def _change_line(change: dict[str, str | None]) -> str:
    parts = [change["time"] or "?"]
    if change["server"]:
        parts.append(f"server {change['server']}")
    request = _REQUEST_WORDS.get(change["event"] or "")
    tool = change["tool"] or "?"
    parts += [f"{request} {tool}" if request else tool, f"{change['old']} -> {change['new']}"]
    if change["rule_now"] or change["rule_then"]:
        rule = change["rule_now"] or "(none)"
        parts.append(f"(now: {rule}; then: {change['rule_then'] or '(none)'})")
    if change["ref"]:
        parts.append(f"ref {change['ref']}")
    return "  ".join(parts)


def _as_json(args: argparse.Namespace, found: Replayed, integrity: ChainReport, notes: list[str]) -> dict[str, Any]:
    requests = found.requests
    return {
        "log": printable(args.audit, limit=500), "policy": printable(args.policy, limit=500),
        "since": printable(args.since, limit=40) if args.since else None,
        "integrity": {"state": integrity.state, "text": printable(integrity_line(args.audit, integrity), limit=1000)},
        "calls": found.calls, "replayed": found.replayed, "unchanged": found.unchanged,
        "changed": len(found.changes), "changes_by_kind": dict(sorted(found.kinds().items())),
        "not_replayed": sum(found.not_replayed.values()),
        "not_replayed_by_reason": dict(sorted(found.not_replayed.items())),
        "results": found.results, "before_since": found.before_since,
        "policies_then": {kind: found.policies_then[kind] for kind in (SAME_POLICY, OTHER_POLICY, NO_POLICY)},
        "changes": [{name: change[name] for name in _CHANGE_FIELDS} for change in found.changes],
        "requests": {
            "in_log": requests.count, "replayed": requests.replayed, "unchanged": requests.unchanged,
            "changed": len(requests.changes), "changes_by_kind": dict(sorted(requests.kinds().items())),
            "not_replayed": sum(requests.not_replayed.values()),
            "not_replayed_by_reason": dict(sorted(requests.not_replayed.items())),
            "changes": [{name: change[name] for name in _CHANGE_FIELDS} for change in requests.changes],
        },
        "notes": [printable(note, limit=1000) for note in notes] + [LIMITS_NOTE],
    }
