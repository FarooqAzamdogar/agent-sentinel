"""The firewall inside GitHub Copilot (the CLI, the cloud agent, VS Code agent mode): its hook contract, read in
and written out. The judgement is hosts.py's.

Written from GitHub's hooks reference for Copilot, the Copilot CLI's
changelog up to 1.0.119 and VS Code's hooks page, as they were read on
2026-12-03; the hooks reference was read again on 2026-12-10. It has NOT been
run against Copilot: nothing here was tried with a real `copilot`.

Which of Copilot's two payloads this module reads, and why
---------------------------------------------------------
Copilot sends one of two payloads, chosen by how the event's name is spelled
in the hooks file: `preToolUse` gives camelCase fields and Copilot's own tool
names; `PreToolUse` gives the "VS Code compatible" fields (`tool_name`,
`tool_input`) and Claude Code's tool names. This module reads the FIRST and
refuses the second, because only the first can be read with certainty:

  * it names the shell. `bash` and `powershell` are two tools there; the other
    payload calls both `Bash`, and a command read by the wrong shell's rules is
    misjudged;
  * the one argument shape the documentation records, the shell tool's
    {"command": TEXT}, is recorded in it;
  * its names do not depend on the version: the other payload took Claude
    Code's names only from CLI 1.0.62 on, and its arguments stay Copilot's
    under those names, so a rule written for Claude Code's `Edit` would look for
    an argument that is not there.

What it lacks is the event's name: the camelCase payload does not carry one.
So each entry `hook install copilot` writes says which event it is written
under (`--event preToolUse`), and what the payload holds is held against that
(a `toolResult` under preToolUse, none under postToolUse: refused).

What Copilot sends (one JSON object on stdin) and what this module reads of it
------------------------------------------------------------------------------
Every event: `sessionId`, `cwd`. Fields this module does not read (`timestamp`,
the subagent's ids, `traceparent`) are left alone.

preToolUse    `toolName`, `toolArgs`. Judged before the call (hosts.judge_call). There is no call id.
postToolUse   those and `toolResult`: {"resultType": "success", "textResultForLlm": TEXT}, and nothing else.
              Copilot sends it only for a call that succeeded. The text is scanned (hosts.judge_result).
sessionStart  `source`: startup, resume or new.

Every other event is refused. permissionRequest: the reference documents no
input for it but one key, `requestSandboxBypass: true` in `toolInput` on a
request to escape the sandbox, for which "a hook `allow` does not pre-approve
the request or short-circuit the user prompt" (read 2026-12-10); the rest of
what it carries is not known, so it is refused still. postToolUseFailure:
nothing a hook answers to it changes what the model reads.

The arguments the policy judges, by tool (judged_arguments)
----------------------------------------------------------
`toolArgs` is an object, or the text of one (the reference types it as
unknown, and says of the other payload that it is "parsed from JSON string
when possible"): a text is read as strict JSON, and must hold an object.

bash, powershell  {"command": TEXT} and nothing else, which is all the documentation records. The policy's
                  rule for the tool and its command section judge the text, each by its own shell (the
                  tool's name says which), as run in the event's `cwd` (commands.run_as): a name relative
                  to it is judged as the path it is, and a command that starts inside a protected folder
                  as one that changed into it. That `cwd` is the folder the tool runs in is not documented.
anything else     the arguments as they are. Their names are NOT documented for any tool (view, create,
                  edit, glob, grep, web_fetch, task ...), so a rule can judge them only where it does not
                  need a name: "arg": "*". How Copilot names an MCP tool is not documented either: a name
                  that is none of its own tools is judged by the policy under the name it comes with, which
                  the policy's default refuses until a rule says otherwise. Where the event's `cwd` is
                  inside a folder that holds protected files, a rule that refuses a text also reads each
                  word of an argument as a name in that folder (commands.names_in_the_folder): which
                  argument names the file is not known, so every word that is no full path is taken for
                  one. That can only add refusals.

What this module answers
------------------------
One JSON object on stdout with exit code 0, in the reference's top-level
fields. Copilot takes stdout that is empty or no JSON as "no decision".

preToolUse    allow: nothing, so Copilot's own permission rules still apply (never "allow", which would
              take its prompt away). block: {"permissionDecision": "deny", "permissionDecisionReason": TEXT},
              the neutral reason and its ref. ask: {"permissionDecision": "ask", ...}, which shows Copilot's
              prompt in the CLI (1.0.4 and later); the cloud agent turns it into a deny, and so does the
              CLI's autopilot mode from 1.0.97 on (an older CLI in autopilot lets the call through).
              Nothing in the payload says which mode the session is in, so the answer stays "ask" and
              cannot be made a deny for autopilot alone; `doctor copilot --copilot-version` warns below
              1.0.97. `modifiedArgs` is never written: a call runs with the arguments that were judged.
postToolUse   a result that is let through: nothing, or {"additionalContext": the notice} for a finding at or
              above injection.warn_severity. A result with secrets replaced (secrets.in_results "redact"):
              {"modifiedResult": {"resultType": "success", "textResultForLlm": the copy}}. A blocked result:
              the same form with the neutral reason as its text, so the model reads that instead. A
              postToolUse hook that fails or exits with another code lets the result through: every refusal
              here is that JSON with exit code 0.
sessionStart  nothing on stdout (Copilot reads `additionalContext` there). A session that cannot be started
              says why on stderr; its calls are then refused one by one.
an event that exit code 2 with the generic text on stderr. Copilot denies a preToolUse call for it; for every
cannot be     other event it is a warning and nothing more.
named

Failing closed
--------------
Whatever goes wrong inside the hook is one of the refusals above. Outside it
Copilot decides: a hook that crashes or exits with another code denies a
preToolUse call (CLI 1.0.57 and later), but one that runs past its
`timeoutSec` lets the call run, and no setting changes that. This is a command
hook: an HTTP hook, which Copilot also runs, is "fail-open" for preToolUse on
a network error, a timeout or a non-2xx answer (the hooks reference, read
2026-12-10). See "GitHub Copilot hooks" in SECURITY.md.
"""

from __future__ import annotations

import json
from typing import Any

from . import hosts
from .firewall import Decision, Firewall
from .hosts import HookAnswer, MalformedEvent
from .jsonutil import strict_loads
from .policy import RULE_MALFORMED, RULE_SECRETS_IN_RESULTS
from .textutil import printable

HOST = hosts.HOSTS["copilot"]

# The events, as a hooks file must name them for Copilot to send the payload this module reads.
PRE_TOOL_USE = "preToolUse"
POST_TOOL_USE = "postToolUse"
SESSION_START = "sessionStart"
EVENTS = (PRE_TOOL_USE, POST_TOOL_USE, SESSION_START)
# The same events in the spelling that makes Copilot send its other payload, which is refused.
OTHER_PAYLOAD_EVENTS = ("PreToolUse", "PostToolUse", "SessionStart")
# Fields only that other payload has.
OTHER_PAYLOAD_FIELDS = ("hook_event_name", "session_id", "tool_name", "tool_input", "tool_result")

# Copilot's exit codes: 0 reads stdout as the answer; 2 denies a preToolUse call and is a warning for any
# other event. Another code denies a preToolUse call too (CLI 1.0.57 and later) and is ignored elsewhere.
EXIT_OK = 0
EXIT_BLOCK = 2
# How long the hook may take over one event before it refuses it (hosts.Adapter.deadline_seconds). Copilot lets the
# call run when its hook runs past the 120 seconds `hook install copilot` writes (copilot_config.HOOK_TIMEOUT_SECONDS).
DEADLINE_SECONDS = 100.0

# Copilot's shell tools as a hook's input names them, and the shell that reads each one's command.
SHELL_TOOLS = {"bash": "bash", "powershell": "powershell"}
# The one key of a shell tool's arguments.
COMMAND_KEY = "command"
# What a result is: the two keys of `toolResult`, and the one kind Copilot sends a postToolUse hook.
RESULT_TYPE_KEY = "resultType"
RESULT_TEXT_KEY = "textResultForLlm"
RESULT_SUCCESS = "success"

# sessionStart sources that start a session with an empty context, and all the sources Copilot documents.
NEW_SESSION_SOURCES = ("startup", "new")
SESSION_SOURCES = ("startup", "resume", "new")

MAX_TOOL_NAME_CHARS = 512
MAX_CWD_CHARS = 4096
MAX_SOURCE_CHARS = 64
MAX_EVENT_NAME_CHARS = 64
# Copilot reads at most 10 MiB of a hook's output. An answer is one line of ASCII JSON; a copy of a result
# that would not fit with room to spare is not sent, and the result is withheld whole instead.
MAX_OUTPUT_BYTES = 8 * 1024 * 1024


class Unjudgeable(ValueError):
    """A call whose arguments, or a result whose form, is not the one recorded for it."""


# ---- reading an event ------------------------------------------------------------------------------

def read_named_event(data: bytes, named: str | None) -> dict[str, Any]:
    """One Copilot hook event in the shared shape (hosts.py); MalformedEvent for what cannot be read with certainty.

    named: the event the hook entry is written under, which the entry itself
    says (`--event`): Copilot's camelCase payload does not. The fields are
    checked here; the tool's arguments and the result's form are read when
    they are judged, so that a refusal of them is recorded with the session
    and the tool it belongs to.
    """
    if named is None:
        raise MalformedEvent("the hook entry does not say which event it is written under (--event): Copilot's "
                             "payload does not name it. `hook install copilot` writes entries that do")
    if named in OTHER_PAYLOAD_EVENTS:
        raise MalformedEvent(f"the hook entry is written for {named}: under that spelling Copilot sends its other "
                             f"payload, which this hook does not read. `hook install copilot` writes "
                             f"{named[0].lower() + named[1:]}")
    if named not in EVENTS:
        # Nothing passes because this hook does not know it: the entry was written for an event it
        # does not answer, or a newer Copilot has an event this version has not read.
        raise MalformedEvent("this hook does not answer Copilot's "
                             f"{printable(named[:MAX_EVENT_NAME_CHARS], limit=MAX_EVENT_NAME_CHARS)} events")
    try:
        event = hosts.read_object(data, events=EVENTS)
    except MalformedEvent as exc:  # refused as the event the entry names: a result is replaced, not passed
        raise MalformedEvent(str(exc), named) from exc
    other = [key for key in OTHER_PAYLOAD_FIELDS if key in event]
    if other:
        raise MalformedEvent(f"the event has the fields of Copilot's other payload ({', '.join(other)}), which it "
                             "sends for an event named in PascalCase and which this hook does not read", named)
    carries_a_tool = "toolName" in event or "toolArgs" in event
    if ("toolResult" in event and named != POST_TOOL_USE) or (named == SESSION_START and carries_a_tool):
        # The entry says one event and the payload is another's: no name is given to the refusal, so that
        # it blocks whatever the event really was.
        raise MalformedEvent(f"the hook entry says {named}, and the event holds what another event carries: the "
                             "entry is written under a different event than its --event names")
    read: dict[str, Any] = {"hook_event_name": named, "session_id": hosts.session_field(event, "sessionId", named)}
    cwd = event.get("cwd")
    if not isinstance(cwd, str) or len(cwd) > MAX_CWD_CHARS or "\x00" in cwd:
        raise MalformedEvent(f"cwd must be text of at most {MAX_CWD_CHARS} characters", named)
    read["cwd"] = cwd
    if named == SESSION_START:
        read["source"] = hosts.text_field(event, "source", MAX_SOURCE_CHARS, named)
        return read
    read.update(hosts.agent_fields(event))  # which subagent the call was made in, for the audit record
    read["tool_name"] = hosts.text_field(event, "toolName", MAX_TOOL_NAME_CHARS, named)
    if "toolArgs" not in event:
        raise MalformedEvent("the event has no toolArgs", named)
    read["tool_input"] = event["toolArgs"]
    if named == POST_TOOL_USE:
        if "toolResult" not in event:
            raise MalformedEvent("the event has no toolResult", named)
        read["tool_response"] = event["toolResult"]
    return read


def read_event(data: bytes) -> dict[str, Any]:
    """An event with no word of which one it is: always refused (read_named_event says why)."""
    return read_named_event(data, None)


def judged_arguments(event: dict[str, Any]) -> dict[str, Any]:
    """The arguments the policy judges for the call of an event, by the tool's recorded shape. Unjudgeable otherwise."""
    tool, given = event["tool_name"], event["tool_input"]
    if isinstance(given, str):
        # The arguments as the text of a JSON object, which the reference allows for. Strict JSON, as the
        # event itself: no repeated key, nothing after the object.
        try:
            given = strict_loads(given, "toolArgs")
        except ValueError:
            raise Unjudgeable(f"the arguments of {printable(tool, limit=80)} are text that is not valid JSON") from None
    if not isinstance(given, dict):
        raise Unjudgeable(f"the arguments of {printable(tool, limit=80)} are no JSON object")
    if tool in SHELL_TOOLS:
        if not isinstance(given.get(COMMAND_KEY), str) or len(given) != 1:
            others = ", ".join(sorted(printable(key, limit=40) for key in given if key != COMMAND_KEY)[:10])
            raise Unjudgeable(f"the input of {tool} is not the one text \"{COMMAND_KEY}\" that Copilot is recorded to "
                              "send" + (f" (it also holds: {others})" if others else ""))
    # The folder the call runs in reaches the rules another way (hosts.py, commands.run_as): the arguments
    # are judged as Copilot sent them.
    return given


def result_text(event: dict[str, Any]) -> str:
    """The text of the result an event carries, when it is in the one form recorded. Unjudgeable otherwise."""
    result = event["tool_response"]
    if (not isinstance(result, dict) or set(result) != {RESULT_TYPE_KEY, RESULT_TEXT_KEY}
            or result[RESULT_TYPE_KEY] != RESULT_SUCCESS or not isinstance(result[RESULT_TEXT_KEY], str)):
        raise Unjudgeable(f"the result is not {{\"{RESULT_TYPE_KEY}\": \"{RESULT_SUCCESS}\", \"{RESULT_TEXT_KEY}\": "
                          "TEXT}, the one form Copilot is recorded to send: what else it holds could not be scanned")
    return result[RESULT_TEXT_KEY]


# ---- the events ------------------------------------------------------------------------------------

def _pre_tool_use(firewall: Firewall, event: dict[str, Any]) -> HookAnswer:
    try:
        event = {**event, "tool_input": judged_arguments(event)}
        decision: Decision | None = None
    except Unjudgeable as exc:
        event = {**event, "tool_input": {}}
        decision = hosts.refuse_call(firewall, event, f"the call could not be read with certainty: {exc}")
    if decision is None:  # a refusal is a Decision that is false: never `or`
        # An "ask" is answered with Copilot's own "ask" (why_nobody_is_asked None): the CLI shows its prompt,
        # and where nobody can be asked (the cloud agent, autopilot from 1.0.97) Copilot itself turns it
        # into a deny. The payload does not tell the mode, so this hook cannot do that itself.
        decision = hosts.judge_call(firewall, event, why_nobody_is_asked=None)
    if decision.allowed:
        return HookAnswer()  # nothing: Copilot's own permission rules decide the rest
    if decision.pending:
        return HookAnswer(_decided("ask", hosts.ask_text(decision)))
    return HookAnswer(_decided("deny", hosts.blocked_text(decision.public_reason)))


def _post_tool_use(firewall: Firewall, event: dict[str, Any]) -> HookAnswer:
    try:
        event = {**event, "tool_input": judged_arguments(event)}
    except Unjudgeable:
        # The call was refused before it ran, or its hook did not run: the output is scanned all the same,
        # as the output of a call with no arguments, which gives it every label its rule could give.
        event = {**event, "tool_input": {}}
    try:
        event = {**event, "tool_response": result_text(event)}
    except Unjudgeable as exc:
        return _withheld(firewall, event, hosts.refuse_result(firewall, event, str(exc), RULE_MALFORMED))
    checked = hosts.judge_result(firewall, event)
    decision = checked.decision
    if not decision.allowed:
        return _withheld(firewall, event, decision)
    output: dict[str, Any] = {}
    if decision.notice:
        output["additionalContext"] = decision.notice
    if decision.redacted:
        # The policy passes the result on with its secrets replaced: Copilot takes the copy in its place.
        if isinstance(checked.content, str):
            output["modifiedResult"] = _result(checked.content)
        if "modifiedResult" not in output or not _fits(output):
            return _withheld(firewall, event, hosts.refuse_result(
                firewall, event, "the result holds what looks like a secret, and the copy with it replaced is more "
                                 "than Copilot reads of a hook's answer, so the whole result was withheld",
                RULE_SECRETS_IN_RESULTS))
    return HookAnswer(output or None)


def _withheld(firewall: Firewall, event: dict[str, Any], decision: Decision) -> HookAnswer:
    """A result the model must not read: the neutral reason goes in its place.

    The session counts as having read it all the same: the reference says a
    hooks file's postToolUse hook may replace a result, and not from which
    version on, and an older Copilot would hand the model the original.
    """
    hosts.mark_as_read(firewall, event, decision)
    return HookAnswer({"modifiedResult": _result(hosts.blocked_text(decision.public_reason))})


def _session_start(firewall: Firewall, event: dict[str, Any]) -> HookAnswer:
    # A source Copilot does not document starts nothing anew: the session keeps what state it has (a missing
    # file means every flow mark is set), and the record says what was sent.
    written = hosts.begin_session(firewall, event, HOST.title, new=event["source"] in NEW_SESSION_SOURCES)
    if not written and firewall.audit_required:
        return _session_problem("agent-sentinel: the audit log cannot be written, and --audit-required is set: "
                                "every tool call will be blocked until it can be.")
    return HookAnswer()


# ---- the answers -----------------------------------------------------------------------------------

def _decided(decision: str, text: str) -> dict[str, Any]:
    """preToolUse: the reference's two top-level fields, and no other (never modifiedArgs)."""
    return {"permissionDecision": decision, "permissionDecisionReason": text}


def _result(text: str) -> dict[str, Any]:
    """A result in Copilot's own form, as a postToolUse hook hands one back."""
    return {RESULT_TYPE_KEY: RESULT_SUCCESS, RESULT_TEXT_KEY: text}


def _fits(output: dict[str, Any]) -> bool:
    """Whether an answer, as the one line it is written as (cli_hook._line), is within what Copilot reads."""
    return len(json.dumps(output, ensure_ascii=True)) <= MAX_OUTPUT_BYTES


def failed_answer(event_name: str | None, ref: str) -> HookAnswer:
    """The answer when the hook could not do its work: the refusal of that event, with a generic text and the ref.

    An event whose name is not known, or is none this hook answers, may be a
    call that has not been made: exit code 2 with the text on stderr, which
    Copilot reads as a deny for preToolUse (and for permissionRequest) and as
    a warning for anything else. A sessionStart cannot be refused.
    """
    if event_name == PRE_TOOL_USE:
        return HookAnswer(_decided("deny", hosts.blocked_text(hosts.with_ref(hosts.UNCHECKED_CALL, ref))))
    if event_name == POST_TOOL_USE:
        return HookAnswer({"modifiedResult": _result(hosts.blocked_text(hosts.with_ref(hosts.UNCHECKED_OUTPUT, ref)))})
    if event_name == SESSION_START:
        return _session_problem("agent-sentinel: the session could not be started "
                                f"(ref {ref}): see the audit log. Its tool calls will be refused.")
    return HookAnswer(None, EXIT_BLOCK, hosts.blocked_text(hosts.with_ref(hosts.UNCHECKED_CALL, ref)))


def _session_problem(text: str) -> HookAnswer:
    """A session start the hook cannot serve: said on stderr, with exit code 0 and nothing on stdout.

    Copilot adds a sessionStart hook's `additionalContext` to the model's
    context and takes any other exit code as a warning. The protection does
    not rest on this answer: every call of the session is refused when it comes.
    """
    return HookAnswer(None, EXIT_OK, text)


def _policy_changed(event_name: str, ref: str, told: str) -> HookAnswer:
    """The refusal of an event because the policy file changed: generic for the agent, plain on stderr."""
    answer = failed_answer(event_name, ref)
    return HookAnswer(answer.output, answer.exit_code, answer.message or told)


ADAPTER = hosts.Adapter(
    host=HOST,
    read_event=read_event,
    read_named_event=read_named_event,
    handlers={
        PRE_TOOL_USE: _pre_tool_use,
        POST_TOOL_USE: _post_tool_use,
        SESSION_START: _session_start,
    },
    failed=failed_answer,
    session_problem=_session_problem,
    session_start=SESSION_START,
    policy_changed=_policy_changed,
    exit_block=EXIT_BLOCK,
    new_session_sources=NEW_SESSION_SOURCES,
    deadline_seconds=DEADLINE_SECONDS,
    origin=hosts.agent_fields,
)


def answer_event(data: bytes, settings: hosts.HookSettings, named: str | None = None) -> HookAnswer:
    """The answer to one Copilot hook event: the raw bytes from stdin, and the event its entry names
    (hosts.answer_event with this adapter)."""
    return hosts.answer_event(ADAPTER, data, settings, named)
