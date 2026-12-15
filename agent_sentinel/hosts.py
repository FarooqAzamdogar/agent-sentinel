"""What the hook adapters for agent hosts share: the table of hosts, and one judgement for all of them.

A host is a program that runs an agent and calls a hook command at fixed
points of its work: Claude Code, Codex CLI, GitHub Copilot, Cursor. Each has its own contract: the
names of its events, the JSON it hands the hook, the JSON and exit codes it
reads back, and the files its hooks are written in. An adapter is the module
that knows one host's contract and nothing else. Everything a host does NOT
decide lives here, once:

    HOSTS           the table: each host's name on the command line, its title, and the modules that
                    hold its adapter (answering an event) and its installation (the files, `doctor`).
                    The modules are named, not imported: a host's code is loaded only for that
                    host's calls.
    Adapter         what an adapter gives: its events, its reader of the input (read_event), and its
                    writers of the output (the handlers, and the answers when nothing could be judged).
    answer_event    the order every adapter answers in: read the event, load the policy, compare the
                    policy file with the one the session began with, run the handler, and refuse
                    whatever went wrong on the way. Never raises.
    judge_call      a call that has not been made: Firewall.check_call (the secret guard, the policy,
                    its command reader, the flow rules, the limits), a refusal where the host cannot
                    ask a person, and the flow marks of a call whose output no hook will see.
    judge_result    what a call returned: Firewall.check_result and the flow marks of what is let through.
    begin_session   a session's state files and its "session_start" audit record.
    Installation    what `hook install`, `hook uninstall` and `doctor` ask a host's installation module.

The events an adapter hands on are in ONE shape, whatever the host calls its
fields: a dict with "hook_event_name" (one of the adapter's events),
"session_id", and for an event about a tool "tool_name", "tool_input" (the
arguments the policy judges, a dict), "tool_use_id" (the call's id, or
absent) and "tool_response". The adapter's read_event builds it from the
host's own input and refuses (MalformedEvent) what it cannot read with
certainty: an unknown event, a field of the wrong type, arguments of another
shape than the host's contract records.

The judgement itself is the Claude Code adapter's (claude_hooks.py), which was
written first: the functions here call into it, so that a call from any host
passes the same policy, flow rules, secret guard, command reader, session
state and audit log, and no rule is implemented twice. This is the one module
that reaches for that module's own helpers; an adapter uses the names here.
The audit records of a host's calls carry the host's name as "server".

Claude Code's own adapter is older than this table and is not built on
Adapter: cli_hook.py and claude_hooks.py answer and install it as they always
did, and none of its calls loads this module.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Callable, Collection, Mapping
from dataclasses import dataclass
from typing import Any

from . import __version__, audit_chain, claude_hooks, commands
from .auditlog import SESSION_START as SESSION_START_RECORD
from .claude_hooks import HookAnswer, HookSettings, MalformedEvent
from .firewall import CheckedResult, Decision, Firewall, new_ref
from .firewall import with_ref as _with_ref
from .hook_state import PolicyRecordError
from .jsonutil import strict_loads
from .policy import RULE_HOOK_FAILED, RULE_HOOK_POLICY_CHANGES, RULE_MALFORMED, PolicyError
from .session import MAX_SESSION_ID_CHARS, FileSessionStore
from .textutil import printable

__all__ = [
    "HOSTS", "Adapter", "Host", "HookAnswer", "HookSettings", "Installation", "MalformedEvent", "answer_event",
    "begin_session", "host", "judge_call", "judge_result", "read_object", "text_field",
]

# The largest event an adapter reads, unless its host's contract names another bound.
MAX_EVENT_BYTES = claude_hooks.MAX_EVENT_BYTES
# What the agent may read when a call could not be judged. Generic on purpose (CONTRIBUTING rule 6).
UNCHECKED_CALL = claude_hooks._UNCHECKED_CALL
UNCHECKED_OUTPUT = claude_hooks._UNCHECKED_OUTPUT
# How long the hook may take over one event of a host whose adapter names no other deadline (Adapter): the
# rule for a host whose installation gives the hook 60 seconds, as Claude Code's (cli_hook.DEADLINE_SECONDS).
DEADLINE_SECONDS = 45.0


@dataclass(frozen=True)
class Host:
    """One row of the table of hosts.

    name:         the word after `agent-sentinel hook` and `hook install`, and the "server" of the
                  host's audit records. Letters, digits and "-".
    title:        the host's name as a person reads it.
    adapter:      the module (in this package) whose ADAPTER answers the host's events; None for
                  Claude Code, which cli_hook answers itself.
    installation: the module whose INSTALLATION writes and reads the host's hook files; None likewise.
    """

    name: str
    title: str
    adapter: str | None = None
    installation: str | None = None


# The hosts, in the order `--help` names them. To add one: a row here, and the two modules it names
# (CONTRIBUTING, "How to add a host").
HOSTS: dict[str, Host] = {
    row.name: row for row in (
        Host("claude-code", "Claude Code"),
        Host("codex", "Codex CLI", adapter="codex_hooks", installation="codex_config"),
        Host("copilot", "GitHub Copilot", adapter="copilot_hooks", installation="copilot_config"),
        Host("cursor", "Cursor", adapter="cursor_hooks", installation="cursor_config"),
        Host("gemini", "Gemini CLI", adapter="gemini_hooks", installation="gemini_config"),
        Host("qwen", "Qwen Code", adapter="qwen_hooks", installation="qwen_config"),
    )
}


def host(name: str) -> Host:
    """The row of a host, by its name on the command line. KeyError for a name that is not in the table."""
    return HOSTS[name]


def adapter_of(row: Host) -> "Adapter":
    """The adapter of a host, its module loaded now. ValueError for a host that has none here (Claude Code)."""
    if row.adapter is None:
        raise ValueError(f"{row.title} is not answered through hosts.py")
    return _loaded(row.adapter).ADAPTER


def installation_of(row: Host) -> "Installation":
    """The installation of a host, its module loaded now. ValueError for a host that has none here."""
    if row.installation is None:
        raise ValueError(f"{row.title} is not installed through hosts.py")
    return _loaded(row.installation).INSTALLATION


def _loaded(module: str) -> Any:
    import importlib

    return importlib.import_module(f"{__package__}.{module}")


@dataclass(frozen=True)
class Adapter:
    """What one host's adapter gives the shared code. Every function is the host's own contract.

    host:           the host's row.
    session_start:  the name of the event that begins a session, or None when the host has none.
    read_event:     the host's input, as bytes, to an event in the shared shape (module docstring);
                    MalformedEvent, with the event's name when that much could be read, for anything
                    that cannot be read with certainty. An event the adapter does not answer is
                    malformed: nothing passes because the hook did not know it.
    handlers:       event name -> the function that judges it (with judge_call, judge_result,
                    begin_session) and writes the host's output form. Its events are the adapter's.
    failed:         (event name or None, ref) -> the answer when the hook could not do its work: the
                    host's own way of refusing that event, with a generic text and the ref. With no
                    name, the answer that blocks whatever the event was.
    session_problem: (text) -> the answer to a session start the hook cannot serve; the text is for
                    the user.
    policy_changed: (event name, ref, text for the user) -> the refusal of an event because the
                    policy file changed during the session; None gives `failed`.
    origin:         (event) -> more fields for the audit records of the event's call (printable, short).
    exit_block:     the exit code that blocks on this host when not even an answer could be written.
    read_named_event: for a host whose input does not name its event (Copilot): (the input, the event the
                    hook entry names with --event, or None) -> the event, as read_event gives it. Used in
                    place of read_event. A host without it is given no --event.
    new_session_sources: for a host that names its session start or the start's sources otherwise than
                    Claude Code does (Copilot): the sources that begin a session with an empty context, so
                    that the policy such a session begins with is recorded anew. None: the event and its
                    sources are named as Claude Code's are.
    shell_readers:  for a host that does not say which shell runs its shell tool (Codex on Windows):
                    (event) -> the shells that may run the event's command, of commands.READERS. The
                    command is read by each of them, and the strictest reading holds (commands.run_as).
                    None: the tool's rule names the shell.
    deadline_seconds: how long the hook may take over one event before it refuses it, whatever the check
                    is doing (cli_hook.Deadline): below the timeout the host's installation writes, so that
                    a slow check ends in the host's refusal (failed) and never in a timeout, which some
                    hosts answer by letting the call run. event_deadlines: a shorter one for the events
                    the installation gives a shorter timeout (deadline_of).

    Every command of an event is read as run in the folder the event names ("cwd"), on every host.
    """

    host: Host
    read_event: Callable[[bytes], dict[str, Any]]
    handlers: Mapping[str, Callable[[Firewall, dict[str, Any]], HookAnswer]]
    failed: Callable[[str | None, str], HookAnswer]
    session_problem: Callable[[str], HookAnswer]
    session_start: str | None = None
    policy_changed: Callable[[str, str, str], HookAnswer] | None = None
    origin: Callable[[dict[str, Any]], dict[str, str]] | None = None
    exit_block: int = claude_hooks.EXIT_BLOCK
    read_named_event: Callable[[bytes, str | None], dict[str, Any]] | None = None
    new_session_sources: tuple[str, ...] | None = None
    shell_readers: Callable[[dict[str, Any]], tuple[str, ...]] | None = None
    deadline_seconds: float = DEADLINE_SECONDS
    event_deadlines: Mapping[str, float] | None = None

    @property
    def events(self) -> tuple[str, ...]:
        return tuple(self.handlers)


@dataclass(frozen=True)
class Installation:
    """What one host's installation module gives `hook install`, `hook uninstall` and `doctor`.

    host:        the host's row.
    install:     (the parsed command line of `hook install`) -> exit code. Prints the hooks, or with
                 --settings FILE shows the change to that file, and with --apply makes it.
    uninstall:   (the parsed command line of `hook uninstall`) -> exit code. Takes only
                 agent-sentinel's entries out of --settings FILE.
    is_ours:     (one hook entry of the host's file) -> whether it runs `agent-sentinel hook <host>`.
    doctor:      (the host's version when the operator gave it, or None) -> doctor's lines about the
                 host: ("ok" | "info" | "warn" | "fail", text). Empty when the host is not used here.
    files:       () -> the hook files of this account and this folder that the host reads, for the
                 help texts and for doctor. Read from the environment, never guessed.
    """

    host: Host
    install: Callable[[Any], int]
    uninstall: Callable[[Any], int]
    is_ours: Callable[[Any], bool]
    doctor: Callable[[tuple[int, int, int] | None], list[tuple[str, str]]]
    files: Callable[[], list[str]]


# ---- reading an event ------------------------------------------------------------------------------

def read_object(data: bytes, limit: int = MAX_EVENT_BYTES, events: Collection[str] = ()) -> dict[str, Any]:
    """The JSON object a host wrote to the hook's stdin; MalformedEvent for anything else.

    Strict JSON (jsonutil: no repeated keys, no NaN or Infinity), UTF-8, at
    most `limit` bytes. The adapter checks the fields. An event that cannot be
    read is named when its hook_event_name, one of `events`, comes early in it
    (claude_hooks.event_name_of): an after-call event too large to read must
    have its result withheld, not be answered as a call.
    """
    def named() -> str | None:
        return claude_hooks.event_name_of(data, events) if events else None

    if len(data) > limit:
        raise MalformedEvent(f"the event is larger than {limit} bytes", named())
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise MalformedEvent(f"the event is not UTF-8 text (at byte {exc.start})", named()) from exc
    try:
        event = strict_loads(text, "the hook event")
    except ValueError as exc:  # also NaN, Infinity and 1e999, and nesting deeper than the reader follows
        raise MalformedEvent(str(exc).splitlines()[0], named()) from exc
    if not isinstance(event, dict):
        raise MalformedEvent("the event is not a JSON object")
    return event


def text_field(event: Mapping[str, Any], key: str, longest: int, name: str | None = None, *,
               optional: bool = False) -> str | None:
    """A field of an event that must be text of 1 to `longest` characters; MalformedEvent otherwise.

    optional: the field may be missing or null, which gives None.
    name: the event's name, for the answer to the refusal.
    """
    value = event.get(key)
    if value is None and optional:
        return None
    if not isinstance(value, str) or not 0 < len(value) <= longest:
        raise MalformedEvent(f"{key} must be text of 1 to {longest} characters", name)
    return value


def session_field(event: Mapping[str, Any], key: str, name: str | None = None) -> str:
    """The session id of an event, under the host's own name for it; MalformedEvent when it is no usable id."""
    return text_field(event, key, MAX_SESSION_ID_CHARS, name) or ""


# ---- answering an event ----------------------------------------------------------------------------

def settings_for(row: Host, settings: HookSettings) -> HookSettings:
    """The hook's settings with the host's name, which every audit record of its calls then carries."""
    return dataclasses.replace(settings, server_name=row.name)


def deadline_of(adapter: Adapter, name: str | None) -> float:
    """The seconds the hook may take over an event of this name (None: not read yet) before it refuses it."""
    if name is not None and adapter.event_deadlines is not None and name in adapter.event_deadlines:
        return adapter.event_deadlines[name]
    return adapter.deadline_seconds


class PassedEvent(Exception):
    """An event the host documents and this hook does not judge (a prompt, a stop, a compaction): it passes
    with exit 0 and an audit note (PASSED_EVENT), since refusing it would block the host and protect nothing."""

    def __init__(self, event_name: str, session_id: str | None = None) -> None:
        super().__init__(event_name)
        self.event_name = event_name
        self.session_id = session_id


PASSED_EVENT = "event_passed"


def answer_event(adapter: Adapter, data: bytes, settings: HookSettings, named: str | None = None,
                 seen: Callable[[dict[str, Any]], None] | None = None) -> HookAnswer:
    """The answer to one event of a host: the raw bytes from stdin, judged, in the host's output form.

    The same steps, in the same order, as the Claude Code adapter takes
    (claude_hooks.answer_event). Whatever fails on the way is a refusal in
    the host's own form (adapter.failed), with an audit record that names
    the problem; the agent reads a generic text and the record's ref.

    named: the event the hook entry names (--event), for a host whose input
    does not say (Adapter.read_named_event). Refused for any other host.
    seen: given the event as soon as it has been read (the hook's deadline, cli_hook.Deadline).
    """
    settings = settings_for(adapter.host, settings)
    try:
        if adapter.read_named_event is not None:
            event = adapter.read_named_event(data, named)
        elif named is not None:
            raise MalformedEvent(f"hook {adapter.host.name} takes no --event: {adapter.host.title} names the event "
                                 "in its input")
        else:
            event = adapter.read_event(data)
    except MalformedEvent as exc:
        # Not decided by the policy file, as in the Claude Code adapter: an event that could not be read is
        # not trusted to say which session it belongs to.
        ref = log_failure(settings, None, f"the hook event could not be read: {exc}", RULE_MALFORMED)
        return adapter.failed(exc.event_name, ref)
    except PassedEvent as exc:
        name = printable(exc.event_name, limit=60)
        claude_hooks._log_note(settings.audit, f"{adapter.host.title}'s {name} event is not one this hook judges, so "
                               "it was let through; the hook entry for it can be removed", f"event:{name}",
                               PASSED_EVENT, settings, exc.session_id)
        return HookAnswer()
    if seen is not None:
        seen(event)
    name = event["hook_event_name"]
    try:
        firewall = claude_hooks.open_firewall(settings, event["session_id"])
    except (OSError, PolicyError) as exc:
        problem = claude_hooks._policy_problem(settings.policy, exc)
        if name == adapter.session_start:
            return adapter.session_problem(
                f"agent-sentinel: {problem}\nEvery tool call will be blocked until the policy loads. "
                f"Check it with: agent-sentinel validate {settings.policy}")
        return adapter.failed(name, log_failure(settings, event, problem.splitlines()[0], RULE_HOOK_FAILED))
    except Exception as exc:  # fail closed
        if name == adapter.session_start:
            return adapter.session_problem(f"agent-sentinel could not start: {printable(exc)}")
        return adapter.failed(name, log_failure(
            settings, event, f"the hook could not start: {type(exc).__name__}: {exc}", RULE_HOOK_FAILED))
    refusal = _policy_change_refusal(adapter, settings, firewall, event)
    if refusal is not None:
        return refusal
    return _answer_with(adapter, firewall, event)


def _policy_change_refusal(adapter: Adapter, settings: HookSettings, firewall: Firewall,
                           event: dict[str, Any]) -> HookAnswer | None:
    """Refuse an event of a session whose policy file is no longer the one it began with; None to go on.

    claude_hooks.policy_change decides; only the answers are the host's.
    """
    name, title = event["hook_event_name"], adapter.host.title
    try:
        change = claude_hooks.policy_change(settings, firewall, _in_claude_codes_names(adapter, event))
        if change is None:
            return None
    except (PolicyRecordError, ValueError) as exc:
        problem = f"the policy this session began with is not known: {exc}"
        if name == adapter.session_start:
            return adapter.session_problem(
                f"agent-sentinel: the session could not be started ({printable(problem, limit=500)}). Every tool "
                "call will be blocked until the state folder can be used.")
        return adapter.failed(name, log_failure(settings, event, problem, RULE_HOOK_FAILED))
    reason = f'{change}; refused (hook.policy_changes was "block" when the session began)'
    told = (f"agent-sentinel: the policy file {printable(settings.policy, limit=300)} changed during this {title} "
            f"session, so the session's tool calls are refused (hook.policy_changes). A new {title} session takes "
            "the new policy; putting the old file back lets this session go on.")
    if name == adapter.session_start:
        claude_hooks._log_note(settings.audit, reason, claude_hooks._POLICY_LABEL, claude_hooks.POLICY_CHANGE_EVENT,
                               settings, event["session_id"])
        return adapter.session_problem(told)
    ref = log_failure(settings, event, reason, RULE_HOOK_POLICY_CHANGES)
    if adapter.policy_changed is None:
        return adapter.failed(name, ref)
    return adapter.policy_changed(name, ref, told)


# Which agent a hook fired in, for the audit records of its calls (claude_hooks.agent_fields).
agent_fields = claude_hooks.agent_fields


def _in_claude_codes_names(adapter: Adapter, event: dict[str, Any]) -> dict[str, Any]:
    """An event as claude_hooks.policy_change reads one: a session start under Claude Code's name for it, with
    a source of Claude Code's that says whether the session begins anew. Any other event as it is."""
    if adapter.new_session_sources is None or event["hook_event_name"] != adapter.session_start:
        return event
    new = event.get("source") in adapter.new_session_sources
    return {**event, "hook_event_name": claude_hooks.SESSION_START,
            "source": claude_hooks.NEW_SESSION_SOURCES[0] if new else "resume"}


def _answer_with(adapter: Adapter, firewall: Firewall, event: dict[str, Any]) -> HookAnswer:
    """The handler's answer to an event that read_event passed. Never raises: an error is a refusal."""
    name = event["hook_event_name"]
    fields = adapter.origin(event) if adapter.origin is not None else {}
    # No host but Claude Code says where an MCP server comes from, so a call here has no source, and a
    # tool rule with "sources" refuses it (Policy.evaluate).
    readers = adapter.shell_readers(event) if adapter.shell_readers is not None else ()
    with firewall.call_origin(None, fields), commands.run_as(folder=event.get("cwd"), readers=readers):
        try:
            return adapter.handlers[name](firewall, event)
        except Exception as exc:  # fail closed: an error is a refusal, never a pass
            if name == adapter.session_start:
                return adapter.session_problem(
                    f"agent-sentinel: the session could not be started ({printable(exc, limit=500)}). Flow rules "
                    "will treat this session as if it had read everything.")
            reason = f"the hook could not finish: {type(exc).__name__}: {exc}"
            try:
                ref = firewall.refuse(
                    claude_hooks.event_label(event), reason, event=audit_event(name), rule=RULE_HOOK_FAILED,
                    call_id=event.get("tool_use_id"),
                ).ref or new_ref()
            except Exception:  # even the record could not be written: still refuse
                ref = new_ref()
            return adapter.failed(name, ref)


def audit_event(name: str | None) -> str:
    """The audit event of the record written when the hook fails on an event: "result" for an output, else "call"."""
    return claude_hooks._AUDIT_EVENTS.get(name, "call")


def log_failure(settings: HookSettings, event: dict[str, Any] | None, reason: str, rule: str) -> str:
    """Write the audit record of a refusal made without the policy; return its ref. Never raises."""
    return claude_hooks._log_failure(settings.audit, event, reason, rule, settings)


# ---- the judgements --------------------------------------------------------------------------------

def judge_call(firewall: Firewall, event: dict[str, Any], *, why_nobody_is_asked: str | None,
               count: bool = True) -> Decision:
    """The decision on the call an event carries, before it is made.

    Firewall.check_call on the event's tool_name and tool_input (count: False
    for a host's second sighting of a call another event counts in the rate
    and session limits). A call the
    policy asks a person about comes back pending when the host can show
    its own prompt for it (why_nobody_is_asked None), and is refused, with
    that reason in the audit record, when it cannot: a call that needs a
    person never goes ahead unseen, unless a person allowed that very call
    once with an allow-once code (claude_hooks.nobody_is_asked). A call that goes ahead to a tool whose
    output no hook may see sets its flow marks here, and is refused when
    they cannot be recorded.
    """
    tool = event["tool_name"]
    decision = claude_hooks._call_decision(firewall, event, count)
    if decision.pending and why_nobody_is_asked is not None:
        # At most 100 characters reach the record (finish_approval shortens who answered). A person may have
        # allowed this very call once (allow_once.py); a second sighting neither uses nor offers a code.
        decision = claude_hooks.nobody_is_asked(firewall, decision, tool, event["tool_input"], why_nobody_is_asked,
                                                codes=count)
    if decision.allowed or decision.pending:
        decision = claude_hooks._marked_before_the_call(firewall, tool, decision, event["tool_input"],
                                                        output_always_seen=False)
    return decision


def refuse_call(firewall: Firewall, event: dict[str, Any], reason: str, rule: str = RULE_MALFORMED) -> Decision:
    """Record and return the refusal of a call the adapter itself could not judge (monitor mode does not lift it)."""
    return firewall.refuse(event["tool_name"], reason, public_reason=UNCHECKED_CALL, rule=rule,
                           call_id=event.get("tool_use_id"))


def judge_result(firewall: Firewall, event: dict[str, Any]) -> CheckedResult:
    """The decision on what a call returned, and the content that was checked.

    Firewall.check_result on the event's tool_response, which knows the
    names of the call's arguments. What is let through sets the session's
    flow marks and keeps its end for the tail scan; when the marks cannot be
    recorded the result is refused. A host that can replace a result uses
    the checked content (redacted where the policy says so); one that
    cannot must withhold what it may not pass on as it is.
    """
    tool, call_id = event["tool_name"], event.get("tool_use_id")
    checked = firewall.check_result(tool, event["tool_response"], call_id=call_id,
                                    parameter_names=claude_hooks._argument_names(event))
    arguments = claude_hooks._call_arguments(event)
    decision = claude_hooks._delivered(firewall, tool, checked.decision, call_id, arguments)
    if decision.allowed and not claude_hooks.looks_failed(event["tool_response"]):
        firewall.note_done(tool, arguments)
    return CheckedResult(decision, checked.content)


def refuse_result(firewall: Firewall, event: dict[str, Any], reason: str, rule: str) -> Decision:
    """Record and return the refusal of an output the adapter cannot pass on (monitor mode does not lift it)."""
    return firewall.refuse(event["tool_name"], reason, event="result", public_reason=UNCHECKED_OUTPUT, rule=rule,
                           call_id=event.get("tool_use_id"))


def mark_as_read(firewall: Firewall, event: dict[str, Any], decision: Decision | None = None) -> None:
    """Set the flow marks of an output the agent may read although it was refused (best effort)."""
    claude_hooks._mark_as_read(firewall, event["tool_name"], decision, claude_hooks._call_arguments(event))


def begin_session(firewall: Firewall, event: dict[str, Any], title: str, new: bool) -> bool:
    """A session starts: its state files, and the "session_start" record. Whether the record was written.

    new: the session starts with an empty context (the host's own words for
    "startup" and "clear"), so it gets an empty session file, its rate-limit
    counts begin at nothing, and the state files of sessions long over are
    removed. Any other start keeps what is there; a missing file means every
    flow mark is set. SessionStateError when the file cannot be written.
    """
    store = firewall.session_store
    if new and isinstance(store, FileSessionStore):
        store.begin()
        claude_hooks._begin_rate_counts(firewall, store.directory, store.session_id)
        claude_hooks._prune_old_state(firewall, store)
    source = event.get("source")
    return firewall.provenance(SESSION_START_RECORD, f"a {title} session started", {
        "version": __version__,
        "policy_sha256": firewall.policy_sha256,
        "monitor": firewall.monitor,
        "source": printable(source, limit=40) if isinstance(source, str) else None,
        "signed": firewall.audit_signed,
        "user": audit_chain.os_user(),
        "host": audit_chain.host_name(),
    })


def blocked_text(public_reason: str) -> str:
    """What the agent reads for a block: the same words on every host and in the proxy (firewall.agent_text)."""
    return claude_hooks.blocked_text(public_reason)


def ask_text(decision: Decision) -> str:
    """What a host's own prompt shows for a call the policy asks a person about: no rule, and the ref."""
    return claude_hooks._ask_text(decision)


def with_ref(text: str, ref: str) -> str:
    """A generic text with the ref of its audit record, as the agent reads it."""
    return _with_ref(text, ref)


# ---- the hook entry --------------------------------------------------------------------------------

def hook_words(row: Host, isolated: bool, policy: str, audit: str, state: str, log_args: bool = True,
               audit_options: list[str] | None = None) -> list[str]:
    """The words after the Python that run `agent-sentinel hook <host>`: the same on every host.

    Full paths for the policy, the audit log and the state folder, as the
    Claude Code hooks have them. How the words are written into the host's
    file (a list, one shell line, a line per shell) is the installation's.
    """
    from .wrapping import ISOLATED_MODULE, PLAIN_MODULE

    words = [*(ISOLATED_MODULE if isolated else PLAIN_MODULE), "hook", row.name,
             "--policy", policy, "--audit", audit, "--state-dir", state]
    if not log_args:
        words.append("--no-log-args")
    return words + list(audit_options or [])


def runs_our_hook(words: list[str], row: Host) -> bool:
    """Whether a command, as words, STARTS agent-sentinel and the words right after that are "hook <host>".

    As cli_hook.is_our_handler tells Claude Code's entries: an entry that merely holds the words
    (`echo agent-sentinel hook codex`) is someone else's.
    """
    from .wrapping import command_start

    start = command_start(words)
    return start is not None and words[start:start + 2] == ["hook", row.name]
