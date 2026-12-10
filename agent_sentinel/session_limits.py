"""What a session counts while it lasts: session limits, approval memory, and what an approval question shows.

Session limits
--------------
Rate limits (max_calls_per_minute) stop a burst. A slow or sharded leak stays
under them, so a policy can also limit a whole session:

    limits.max_calls_per_session         calls in one session, for all tools together
    tools.<name>.max_calls_per_session   calls to the tools that rule matches (a wildcard rule shares one count)
    limits.max_distinct, tools.<name>.max_distinct
                                         [{"arg": "to", "max": 5}]: different values of one argument
    limits.max_sink_bytes_per_session    bytes of arguments, written as JSON, sent to tools labelled "sink"
    limits.max_identical_calls           how often one call (the same tool, the same arguments) may be made

A call is counted when it is decided, after the policy, the flow rules and
the rate limits let it through or send it to a person, and only if no limit
is full: the call that a limit refuses is not counted (nor in the rate
limits), and an ask that a person then refuses stays counted. An ask that
nobody could be asked about (approval "unavailable") is given back (refund):
its calls, bytes and identical-call count, but not the values it added to a
max_distinct set, which another call may share. The counts live in the
session store (in memory for one proxy or Firewall, in the session file in
hook mode); state that cannot be read refuses the call (fail closed).

The arguments counted are the JSON copy the firewall checks
(textutil.normalised_arguments): a path, an Enum or a pydantic model is
counted as the text or object the policy read. max_distinct finds its
argument by name ignoring case, as deny_args do.

Values are compared after NFKC, case folding and trimming, and each entry of
a list (nested lists too) is a value of its own; every entry is read, and a
list of more than MAX_LIST_ENTRIES is refused. Values and calls are kept as
hashes (SHA-256, cut to 128 bits), never as text. Every count has a bound
(session.py); past it the call is refused, except that max_identical_calls
forgets the calls made longest ago once it counts MAX_IDENTICAL_KEYS
different ones. Arguments that cannot be written as JSON (UnwritableValue:
only a library caller can pass them) cannot be counted: the call is refused.
Arguments nested too deeply are refused the same way, by a bound of this
package's own (textutil.MAX_ARGUMENT_DEPTH, which the reader applies to every
call before anything is counted) and not by whatever depth the interpreter's
own JSON writer gives up at: that depth is not the same from one Python, or
one system, to the next.

Approval memory (POL-9)
-----------------------
A person who refuses the same call again and again may in the end approve
it, out of fatigue or by mistake. So an ask a person refused (or let time
out) is remembered by its tool and a hash of its arguments: the same call is
then refused without asking for approvals.refusal_window_seconds (600), and
after approvals.max_refusals_per_tool (3) refusals of one tool within that
time, every ask for that tool is refused until the oldest of them is that
old. Such a refusal is recorded with approval "refused (repeat)". A call that
differs by one character is a new call: the pause per tool is what stops
variations. A refusal is kept under the server's name and the policy file's
hash too, when the Firewall knows them, so it is never reused for another
server that shares the session, nor after the policy changed. Approval memory
never approves anything; when the session state cannot be read, the person is
asked as before. A new session forgets it.
"""

from __future__ import annotations

import json
import re
import unicodedata
from dataclasses import dataclass
from typing import Any, Iterable

from .digests import sha256
from .matchers import PathMatcher, destination, read_email_domain, read_url
from .policy import (
    ANY_ARG,
    IDENTICAL_CALLS_LIMIT,
    SESSION_CALLS_LIMIT,
    SINK_BYTES_LIMIT,
    ArgRule,
    Policy,
)
from .session import MAX_IDENTICAL_KEYS, MAX_REFUSALS, SINK, SessionState
from .textutil import ENDS_NOTE_CHARS, MAX_ARGUMENT_DEPTH, printable, printable_ends, texts_in

# The kinds of session limit.
CALLS = "calls"
DISTINCT = "distinct"
SINK_BYTES = "sink_bytes"
IDENTICAL = "identical"

# max_distinct reads every entry of a list argument (nested lists too); past this many entries and lists
# in all, the call is refused. A list as long is far beyond any real number of recipients or hosts.
MAX_LIST_ENTRIES = 10_000
# How deep canonical_json writes arguments. Past this the call is refused (UnwritableValue), whether or not
# this interpreter's own JSON writer could have followed them: CPython bounds the writer's recursion by a
# number that differs between 3.11 and 3.12, and between Windows and Linux, and nothing a caller sends may
# be counted on one system and refused on another.
#
# The depth a call may have is the argument reader's to decide (textutil.MAX_ARGUMENT_DEPTH: no part of the
# arguments inside more than that many containers), and every call has passed the reader before anything is
# counted. The deepest arguments it lets through are a part that many containers deep, written with one
# bracket more when that part is an empty object or array, so the bound here is that JSON: the counter
# refuses for depth only what the reader would never have passed on.
MAX_DEPTH = MAX_ARGUMENT_DEPTH + 1

# What an approval question lists of the call's destinations, and how much it reads to find them.
MAX_DESTINATIONS = 10
MAX_STRINGS_READ = 200
MAX_DESTINATION_CHARS = 160
MAX_DESTINATION_NAME_CHARS = 64  # of those, the most the name of the argument takes
# How many hex characters of a call's SHA-256 an approval question shows (approval_digest): 64 bits. Enough to
# tell one call from another and to find the record of an answer; too few to prove anything to someone who
# can search for two calls with the same digest.
APPROVAL_DIGEST_CHARS = 16


@dataclass(frozen=True)
class SessionLimit:
    """One session limit that applies to a call: its rule id, its kind, the number, and the argument (max_distinct)."""

    rule: str
    kind: str
    limit: int
    arg: str = ""

    def reason(self) -> str:
        """Why a call was refused by this limit, for the audit log."""
        if self.kind == CALLS:
            what = f"{self.limit} call(s) were already made"
        elif self.kind == DISTINCT:
            what = (
                f"the call would make more than {self.limit} different value(s) of argument '{self.arg}' (or the "
                f"argument holds more than {MAX_LIST_ENTRIES} entries)"
            )
        elif self.kind == SINK_BYTES:
            what = f"the call would send more than {self.limit} byte(s) of arguments to tools labelled 'sink'"
        else:
            what = f"this same call was already made {self.limit} time(s)"
        return f"session limit {self.rule} reached: {what} in this session"


def limits_for(policy: Policy, tool: str, labels: Iterable[str]) -> list[SessionLimit]:
    """The session limits that apply to a call of `tool`, whose flow labels are `labels`.

    Every tool rule that matches counts, an exact name and wildcards alike, as for rate limits.
    """
    found: list[SessionLimit] = []
    if policy.max_calls_per_session is not None:
        found.append(SessionLimit(SESSION_CALLS_LIMIT, CALLS, policy.max_calls_per_session))
    found.extend(
        SessionLimit(f"limits.max_distinct[{index}]", DISTINCT, entry.max, entry.arg)
        for index, entry in enumerate(policy.max_distinct)
    )
    if policy.max_sink_bytes_per_session is not None and SINK in frozenset(labels):
        found.append(SessionLimit(SINK_BYTES_LIMIT, SINK_BYTES, policy.max_sink_bytes_per_session))
    if policy.max_identical_calls is not None:
        found.append(SessionLimit(IDENTICAL_CALLS_LIMIT, IDENTICAL, policy.max_identical_calls))
    if isinstance(tool, str):
        for rule in policy.tools:
            if not rule.matches(tool):
                continue
            if rule.max_calls_per_session is not None:
                rule_id = f"tools.{rule.name}.max_calls_per_session"
                found.append(SessionLimit(rule_id, CALLS, rule.max_calls_per_session))
            found.extend(
                SessionLimit(f"tools.{rule.name}.max_distinct[{index}]", DISTINCT, entry.max, entry.arg)
                for index, entry in enumerate(rule.max_distinct)
            )
    return found


def charge(state: SessionState, limits: list[SessionLimit], tool: str, args: dict[str, Any]) -> SessionLimit | None:
    """Count the call in every limit, unless one is full: then return that limit and change nothing.

    `state` is changed in place (the store gives a copy and keeps it only if
    it stays within the bounds of session.py).
    """
    counts: dict[str, int] = {}
    sets: dict[str, list[str]] = {}
    identical = None
    for limit in limits:
        bucket = _digest("limit\x00" + limit.rule)
        if limit.kind in (CALLS, SINK_BYTES):
            amount = 1 if limit.kind == CALLS else _size(args)
            total = counts.get(bucket, state.counts.get(bucket, 0)) + amount
            if total > limit.limit:
                return limit
            counts[bucket] = total
        elif limit.kind == DISTINCT:
            given = _values_of(args, limit.arg)
            if not given:
                continue
            seen = sets.get(bucket, state.distinct.get(bucket, []))
            fresh = new_values(given[0] if len(given) == 1 else given, seen, limit.limit - len(seen))
            if fresh is None or len(seen) + len(fresh) > limit.limit:
                return limit
            if fresh:
                sets[bucket] = [*seen, *fresh]
        elif limit.kind == IDENTICAL:
            key = call_digest(tool, args)
            if state.identical.get(key, 0) >= limit.limit:
                return limit
            identical = key
    state.counts.update(counts)
    state.distinct.update(sets)
    if identical is not None:
        state.identical[identical] = state.identical.pop(identical, 0) + 1  # now the most recent
        while len(state.identical) > MAX_IDENTICAL_KEYS:
            del state.identical[next(iter(state.identical))]  # forget the call made longest ago
    return None


def refund(state: SessionState, limits: list[SessionLimit], tool: str, args: dict[str, Any]) -> None:
    """Take back what `charge` counted for a call that was not made after all: nobody could be asked about it.

    The calls, the bytes sent to sinks and the identical-call count are taken
    back exactly (never below nothing). The values the call added to a
    max_distinct set stay: another call with the same value may have been let
    through because it was counted already, and taking it out would let one
    value too many through later.
    """
    for limit in limits:
        if limit.kind in (CALLS, SINK_BYTES):
            bucket = _digest("limit\x00" + limit.rule)
            left = state.counts.get(bucket, 0) - (1 if limit.kind == CALLS else _size(args))
            if left > 0:
                state.counts[bucket] = left
            else:
                state.counts.pop(bucket, None)
        elif limit.kind == IDENTICAL:
            key = call_digest(tool, args)
            count = state.identical.get(key, 0)
            if count > 1:
                state.identical[key] = count - 1
            else:
                state.identical.pop(key, None)


def _values_of(args: dict[str, Any], arg: str) -> list[Any]:
    """The values of every top-level argument whose name is `arg` ignoring case, as deny_args read names.

    Some servers read argument names that way ("To" for "to"), so a value
    under another spelling of the name is counted too. (The policy refuses
    a call that has two such names at once.)
    """
    wanted = arg.casefold()
    return [value for name, value in args.items() if isinstance(name, str) and name.casefold() == wanted]


# ---- hashes ---------------------------------------------------------------------------

class UnwritableValue(ValueError):
    """Arguments that cannot be written as JSON (they hold themselves, or are nested too deeply)."""


_TOO_DEEP = ("the arguments cannot be written as JSON (they hold themselves, or are nested more than "
             f"{MAX_ARGUMENT_DEPTH} deep)")


def canonical_json(value: Any) -> str:
    """A value written as JSON in one fixed way: keys sorted, no spaces; anything else is named by its type.

    Only a library caller can pass a value json.dumps cannot write. Then keys
    that are not text (an int beside a str cannot be sorted, a tuple cannot be
    written at all) are written as text, "<int>1", and the value is written
    again; UnwritableValue if it still cannot be: it holds itself, or is
    nested deeper than the arguments of a call may be. The depth is read from
    the JSON written, so the same arguments are refused on every system, and
    the bound is the reader's own (see MAX_DEPTH), so arguments the reader
    passed on are never refused here for their depth.
    """
    try:
        text = _dumps(value)
    except (TypeError, ValueError, RecursionError):
        pass
    else:
        return _within_depth(text)
    try:
        return _within_depth(_dumps(_with_text_keys(value, MAX_DEPTH)))
    except (TypeError, ValueError, RecursionError):
        raise UnwritableValue(_TOO_DEEP) from None


def _dumps(value: Any) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=_unwritable)


# Everything in JSON text that is not a bracket of its own: a string (brackets inside it are text, not
# nesting), or a run of other characters. What is left of the text once these are gone is its shape.
_NOT_A_BRACKET = re.compile(r'"(?:[^"\\]|\\.)*"|[^\[\]{}"]+')


def _within_depth(text: str) -> str:
    """`text` itself, or UnwritableValue when it nests more than MAX_DEPTH deep.

    The depth is read from the JSON written, never walked through the Python
    objects, so this adds no recursion of its own and gives the same answer on
    every system. A text with no more than MAX_DEPTH brackets in all cannot be
    that deep, which is the usual case and costs two counts in C.
    """
    if text.count("[") + text.count("{") <= MAX_DEPTH:
        return text
    depth = 0
    for bracket in _NOT_A_BRACKET.sub("", text):
        if bracket in "[{":
            depth += 1
            if depth > MAX_DEPTH:
                raise UnwritableValue(_TOO_DEEP)
        else:
            depth -= 1
    return text


def _unwritable(value: Any) -> str:
    return f"<{type(value).__name__}>"


def _with_text_keys(value: Any, depth: int) -> Any:
    """A copy of `value` whose dict keys are all text, for canonical_json. ValueError past `depth` levels."""
    if isinstance(value, (dict, list, tuple)) and depth <= 0:
        raise ValueError("nested too deeply")
    if isinstance(value, dict):
        return {
            key if isinstance(key, str) else f"<{type(key).__name__}>{key!r}": _with_text_keys(child, depth - 1)
            for key, child in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_with_text_keys(child, depth - 1) for child in value]
    return value


def _digest(text: str) -> str:
    return sha256(text.encode("utf-8", errors="surrogatepass")).hexdigest()[:32]


def _size(args: dict[str, Any]) -> int:
    return len(canonical_json(args).encode("utf-8", errors="surrogatepass"))


def call_digest(tool: str, args: dict[str, Any]) -> str:
    """The hash that stands for one call: the tool's name and its arguments as canonical JSON."""
    return _digest("call\x00" + str(tool) + "\x00" + canonical_json(args))


def tool_digest(tool: str) -> str:
    return _digest("tool\x00" + str(tool))


def new_values(value: Any, seen: Iterable[str], room: int) -> list[str] | None:
    """The hashes of an argument's different values that are not in `seen`; None if there are more than `room`.

    Each entry of a list, at any depth of lists, is a value of its own;
    anything else (a string, a number, an object) is one value. A value is
    compared as text: a string as it is, anything else as canonical JSON;
    then NFKC, case folding and trimming. Every entry is read, so values
    already seen cannot hide new ones behind them. A value with more than
    MAX_LIST_ENTRIES entries and lists in all is None too (fail closed).
    """
    entries = _entries(value, MAX_LIST_ENTRIES)
    if entries is None:
        return None
    known = set(seen)
    fresh: dict[str, None] = {}
    for entry in entries:
        text = entry if isinstance(entry, str) else canonical_json(entry)
        digest = _digest("value\x00" + unicodedata.normalize("NFKC", text).casefold().strip())
        if digest not in known and digest not in fresh:
            fresh[digest] = None
            if len(fresh) > room:
                return None
    return list(fresh)


def _entries(value: Any, most: int) -> list[Any] | None:
    """The values in `value`: the entries of its lists, flattened, in order; or None past `most` entries and lists."""
    if not isinstance(value, (list, tuple)):
        return [value]
    found: list[Any] = []
    waiting: list[Any] = [value]
    opened = 0
    while waiting:
        item = waiting.pop()
        if isinstance(item, (list, tuple)):
            opened += 1
            if len(item) > most:
                return None
            waiting.extend(reversed(item))
        else:
            found.append(item)
        if opened - 1 + len(found) > most:  # the argument's own list is not counted
            return None
    return found


# ---- approval memory ------------------------------------------------------------------

def repeat_refusal(
    state: SessionState, tool: str, args: dict[str, Any], now: float, window: int, most_per_tool: int,
    scope: str = "",
) -> str | None:
    """Why this ask is refused without asking (approval memory), or None to ask the person.

    scope: what else a refusal is kept under (the Firewall's server name and policy hash), as remember_refusal had it.
    """
    if window <= 0:
        return None
    recent = _recent(state.refusals, now, window)
    tool = _scoped(tool, scope)
    call = call_digest(tool, args)
    same = [when for _, digest, when in recent if digest == call]
    if same:
        ago = max(0, int(now - max(same)))
        return (
            f"a person refused this same call {ago} second(s) ago, so it is refused without asking for "
            f"{window} seconds (approvals.refusal_window_seconds)"
        )
    if most_per_tool > 0:
        who = tool_digest(tool)
        count = sum(1 for digest, _, _ in recent if digest == who)
        if count >= most_per_tool:
            return (
                f"a person refused {count} asks for this tool in the last {window} seconds, so its asks are "
                "refused without asking for now (approvals.max_refusals_per_tool)"
            )
    return None


def remember_refusal(
    state: SessionState, tool: str, args: dict[str, Any], now: float, window: int, scope: str = ""
) -> None:
    """Remember that a person refused this call now, under `scope` too. Refusals older than the window are dropped."""
    if window <= 0:
        return
    kept = _recent(state.refusals, now, window)
    tool = _scoped(tool, scope)
    kept.append([tool_digest(tool), call_digest(tool, args), round(max(now, 0.0), 3)])
    state.refusals[:] = kept[-MAX_REFUSALS:]


def _scoped(tool: str, scope: str) -> str:
    """The name approval memory keys a tool by: the tool's own, after the scope when there is one."""
    return f"{scope}\x00{tool}" if scope else tool


def _recent(entries: list[list[Any]], now: float, window: int) -> list[list[Any]]:
    """The refusals made within the window. One from the future (the clock went back) counts as made now."""
    kept = []
    for tool, call, when in entries:
        when = min(when, now)
        if when > now - window:
            kept.append([tool, call, when])
    return kept


# ---- what an approval question shows -----------------------------------------------------

def approval_digest(tool: str, args: dict[str, Any]) -> str:
    """The digest of one call that a person is asked about: what the question shows and the answer is recorded with.

    The first APPROVAL_DIGEST_CHARS hex characters of the SHA-256 of the call
    written as JSON in one fixed way: an array of the tool's name and its
    arguments, the keys of every object sorted, no spaces, text outside
    ASCII as it is, encoded as UTF-8 -

        ["send_email",{"body":"See you at noon.","to":"bob@example.com"}]

    which is json.dumps([tool, args], sort_keys=True, ensure_ascii=False,
    separators=(",", ":")). So a person, or a program that reads the audit
    log, can work the digest out again from the call. Half a surrogate pair,
    which JSON can spell and UTF-8 cannot, is encoded as Python's
    "surrogatepass" does.

    The arguments are the JSON copy the firewall checked. UnwritableValue
    when they hold what JSON cannot write (bytes, which only a library
    caller can pass) or are nested deeper than the reader allows: a digest
    that named such a value only by its type would stand for other calls too.
    The array's own brackets are added here, so the deepest arguments the
    reader lets through are not refused for them.
    """
    return call_sha256(tool, args)[:APPROVAL_DIGEST_CHARS]


def call_sha256(tool: str, args: dict[str, Any]) -> str:
    """The whole SHA-256 (64 hex characters) of one call written as approval_digest writes it, whose start
    approval_digest is: what a grant that must stand for one call alone is bound to (allow_once.py), since
    two calls with the same 64-bit digest can be searched for. UnwritableValue as for approval_digest."""
    try:
        name, arguments = _dumps_strictly(str(tool)), _dumps_strictly(args)
    except (TypeError, ValueError, RecursionError):
        raise UnwritableValue("the arguments cannot be written as JSON") from None
    written = f"[{name},{_within_depth(arguments)}]"
    return sha256(written.encode("utf-8", errors="surrogatepass")).hexdigest()


def _dumps_strictly(value: Any) -> str:
    """canonical_json's way of writing, for a value that must be JSON as it is: TypeError for anything else."""
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def destinations(policy: Policy, tool: str, args: dict[str, Any]) -> tuple[str, ...]:
    """Where the call would send data, as the url, email and path matchers read its arguments.

    Every string in the arguments that reads as a URL or an e-mail address,
    and every value of an argument that a path rule of this tool (or a
    policy-wide one) judges, made absolute. At most MAX_DESTINATIONS, each
    printable and short (_shown_destination): "https://evil.example (argument 'url')".
    """
    paths = _path_matchers(policy, tool)
    found: dict[tuple[str, str], str] = {}  # (the destination, its argument) -> the entry shown for it
    read = 0
    for name, value in args.items():
        for text in texts_in(value, keys=False):
            if read >= MAX_STRINGS_READ or len(found) >= MAX_DESTINATIONS:
                break
            read += 1
            for where in _readings(text, name, paths):
                found.setdefault((where, str(name)), _shown_destination(where, name))
    return tuple(list(found.values())[:MAX_DESTINATIONS])


def _shown_destination(where: str, name: Any) -> str:
    """One destination and the argument it was read in, printable, in at most MAX_DESTINATION_CHARS characters.

    A destination too long for that keeps its end as well as its start
    (textutil.printable_ends): the end of a host's name says whose it is, and
    a cut there would leave only the labels its owner is free to choose
    ("accounts.example.com.aaaa..."). The argument's name gets
    MAX_DESTINATION_NAME_CHARS at most, escapes and all, so that a long or
    padded name cannot take the destination's room.
    """
    named = printable(repr(str(name)), limit=60)
    if len(named) > MAX_DESTINATION_NAME_CHARS:
        named = named[:MAX_DESTINATION_NAME_CHARS - 3] + "..."
    argument = f" (argument {named})"
    room = MAX_DESTINATION_CHARS - len(argument)
    if len(where) <= room:
        return printable(where, limit=room) + argument
    return printable_ends(where, limit=room - ENDS_NOTE_CHARS) + argument


def _readings(text: str, name: str, paths: list[tuple[str, PathMatcher]]) -> list[str]:
    readings = []
    if "://" in text:
        url = read_url(text)
        if url is not None:
            readings.append(f"{url.scheme}://{url.host}")
    if "@" in text:
        domain = read_email_domain(text)
        if domain is not None:
            readings.append(f"e-mail domain {domain}")
    for arg, matcher in paths:
        if arg in (name, ANY_ARG):
            path = destination(matcher, text)
            if path is not None:
                readings.append(path)
                break
    return readings


def _path_matchers(policy: Policy, tool: str) -> list[tuple[str, PathMatcher]]:
    entries: list[ArgRule] = list(policy.deny_args)
    for rule in policy.tools:
        if isinstance(tool, str) and rule.matches(tool):
            entries += [*rule.deny_args, *rule.allow_args]
    for flow in policy.flows:
        entries += list(flow.unless_args)
    return [(entry.arg, entry.matcher) for entry in entries if isinstance(entry.matcher, PathMatcher)]
