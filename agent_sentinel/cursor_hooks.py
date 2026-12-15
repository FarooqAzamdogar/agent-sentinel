"""The firewall inside Cursor's Agents Window (EXPERIMENTAL): its hook contract, read in and written out.
The judgement is hosts.py's.

Written from the vendor's hooks reference (cursor.com/docs/hooks, which now
answers from docs.grok.com/build/agents-window/hooks), its third-party hooks
page and its pages on self-hosted workers and minimum versions, as they were
read on 2026-12-03 and 2026-12-04. It has NOT been run against Cursor:
nothing here was tried with a real Cursor.

What Cursor sends (one JSON object on stdin) and what this module reads of it
----------------------------------------------------------------------------
Every event: `hook_event_name`, `conversation_id` (the session), and the
other common fields, whose types are checked: `generation_id`, `model`,
`cursor_version` (kept in the audit record as "cursor_version"; nothing is
refused for its value), `workspace_roots`, `transcript_path`, `user_email`.
`user_email` is never read beyond its type, and never logged, printed or
kept; the CURSOR_USER_EMAIL variable is taken out of this process's
environment before anything else runs. Fields this module does not know are
left alone.

preToolUse            `tool_name`, `tool_input`, `tool_use_id`, `cwd`. Fires for every tool. Judged before the
                      call (hosts.judge_call), and the one event that counts the call (below).
beforeShellExecution  `command`, `cwd`, `sandbox`. Judged as the tool "Shell" with {"command": TEXT}.
beforeMCPExecution    `tool_name`, `tool_input` (the text of a JSON object), `mcp_server_name`, and the URL or
                      the launch command. Judged as `mcp__<server>__<tool>`, as Claude Code names it. A
                      missing server name, or one that is empty, too long, holds a control character or "__",
                      is refused, as the vendor's page advises.
beforeReadFile        `file_path`, `content`, `attachments`. Judged as the tool "Read" with {"file_path":
                      PATH}, and each attachment the same way. The content is not scanned here.
postToolUse           `tool_name`, `tool_input`, `tool_output` (the text of the JSON result), `tool_use_id`.
                      Scanned (hosts.judge_result).
sessionStart          `session_id` (the same as `conversation_id`), `is_background_agent`, `composer_mode`.
                      Begins the session's state files. Cursor does not wait for it.

Any other event is refused, and so is a payload of the vendor's Terminal UI
(`grok`), which reads the same hooks file and sends camelCase fields
(`hookEventName`, `toolName`): stderr says the Terminal UI is not supported.

The arguments the policy judges, by tool (judged_arguments)
----------------------------------------------------------
Shell        {"command": TEXT}, in preToolUse as in beforeShellExecution, so the two judge the same
             call alike. preToolUse's `tool_input` is {"command", "working_directory"} and nothing
             else; the folder is `working_directory` (else `cwd`), read as commands.run_as reads one.
             Which shell runs it is not recorded, so on Windows the command is read by every
             reader (shell_readers); elsewhere by the rule's own.
MCP:<tool>   preToolUse names the tool and not its server. It is judged under every name
             `mcp__<server>__<tool>` that a rule of the policy could give it, and under one that no
             rule names; the strictest verdict holds (mcp_candidates). Its arguments' shape is not
             recorded there: see the next row.
others       Read, Write, Delete, Grep, Task, WebFetch, WebSearch and every other tool: the shape of
             their `tool_input` is NOT recorded. They are judged by the tool's name, the policy's
             default and entries that read every argument ("arg": "*"). A call is refused when a
             rule that matches the tool, or the policy-wide deny_args, needs an argument by name
             (deny_args, allow_args, other_args, max_distinct or a command section): that name
             cannot be read with certainty.

One call, two events
--------------------
Cursor sends a shell command to preToolUse AND beforeShellExecution, an MCP
call to preToolUse AND beforeMCPExecution, and a read to preToolUse and
beforeReadFile; nothing in the payloads ties the two together with
certainty (the dedicated events carry no tool_use_id). So the dedicated
event is a second sighting that counts nothing: it is judged with
count=False (Firewall.check_call), which neither reads nor counts the rate
limits and the session limits, and preToolUse alone counts them. The flow
marks a sighting sets are a set of labels, not a count: setting them twice
is setting them once. A hosted cloud agent sends only preToolUse, which
judges and counts there.

What this module answers
------------------------
One line of JSON on stdout, snake_case keys only, those each event's schema
lists. Never `updated_input`: a call runs with the arguments that were judged.

permission events  allow: {"permission": "allow"} and exit code 0 (an empty answer is a failure, which
                   `"failClosed": true` turns into a block). block: {"permission": "deny", "user_message":
                   TEXT, "agent_message": TEXT} (beforeReadFile: no agent_message) and exit code 2, the one
                   deny every reader of the file honours. TEXT is the neutral reason and its ref.
                   ask: {"permission": "ask", ...} on beforeShellExecution and beforeMCPExecution only;
                   preToolUse does not enforce "ask" and beforeReadFile has none, so there it is a
                   refusal, and stderr says Cursor cannot ask there.
postToolUse        let through: {} or {"additional_context": the notice}. Refused, for an MCP tool:
                   {"updated_mcp_tool_output": {"content": [{"type": "text", "text": TEXT}]},
                   "additional_context": TEXT}; the form of updated_mcp_tool_output is not recorded, this
                   is the form of an MCP result. For any other tool Cursor takes no replacement: the
                   refusal is recorded, the session is marked as having read it, and additional_context
                   says it was refused. A result with a secret is never passed on as a redacted copy.
sessionStart       {}; a session that cannot be started says why on stderr.
anything else      the deny form and exit code 2.

Failing closed
--------------
Whatever goes wrong inside the hook is one of the refusals above. Outside it
Cursor decides: a hook that crashes, runs past its `timeout` or exits with
another code lets the call run unless its entry has `"failClosed": true`,
which `hook install cursor` writes on every entry. See "Cursor
(experimental)" in SECURITY.md.
"""

from __future__ import annotations

import os
import sys
from typing import Any

from . import commands, hosts
from .claude_hooks import NO_SOURCE
from .firewall import APPROVAL_UNAVAILABLE, MAX_CALL_ID_CHARS, Decision, Firewall
from .hosts import HookAnswer, MalformedEvent
from .jsonutil import strict_loads
from .policy import ANY_ARG, RULE_MALFORMED, RULE_SECRETS_IN_RESULTS, Policy
from .session import SessionStateError
from .textutil import printable

HOST = hosts.HOSTS["cursor"]

SESSION_START = "sessionStart"
PRE_TOOL_USE = "preToolUse"
POST_TOOL_USE = "postToolUse"
BEFORE_SHELL = "beforeShellExecution"
BEFORE_MCP = "beforeMCPExecution"
BEFORE_READ = "beforeReadFile"
EVENTS = (SESSION_START, PRE_TOOL_USE, POST_TOOL_USE, BEFORE_SHELL, BEFORE_MCP, BEFORE_READ)
# The events whose answer is a permission, and the two of them that may answer "ask".
PERMISSION_EVENTS = (PRE_TOOL_USE, BEFORE_SHELL, BEFORE_MCP, BEFORE_READ)
ASKING_EVENTS = (BEFORE_SHELL, BEFORE_MCP)
# The events that see a call preToolUse also sees: they count nothing (module docstring).
SECOND_SIGHTINGS = (BEFORE_SHELL, BEFORE_MCP, BEFORE_READ)

# Cursor's exit codes: 0 reads stdout as the answer; 2 denies. Any other code lets the call run unless the
# entry has "failClosed": true.
EXIT_OK = 0
EXIT_BLOCK = 2
# How long the hook may take over one event before it refuses it (hosts.Adapter.deadline_seconds): below the 4
# seconds `hook install cursor` gives every event but postToolUse, and the 30 it gives postToolUse
# (cursor_config.HOOK_TIMEOUT_SECONDS, RESULT_TIMEOUT_SECONDS). With "failClosed" Cursor refuses a hook that runs
# past its timeout too; the deadline adds the audit record, and holds for an entry without "failClosed". An event
# not read yet gets the longer one.
DEADLINE_SECONDS = 3.0
RESULT_DEADLINE_SECONDS = 25.0

# Cursor's tool names in preToolUse, as its reference and its third-party hooks page give them.
SHELL_TOOL = "Shell"
READ_TOOL = "Read"
MCP_PREFIX = "MCP:"
COMMAND_KEY = "command"
FOLDER_KEY = "working_directory"
FILE_PATH_KEY = "file_path"
# The name the policy gives an MCP tool, as Claude Code's hooks do: mcp__<server>__<tool>.
MCP_NAME_START = "mcp__"
MCP_NAME_JOIN = "__"
# A character that stands for a server no rule names (mcp_candidates): the first of these that no rule's
# name holds. None of them is "*", which is the only sign a rule's name gives a meaning to.
_FILLERS = ("?", "#", "%", "~", "^", "!", "$", "&")
# What the Terminal UI's payload has and the Agents Window's does not.
TERMINAL_UI_FIELDS = ("hookEventName", "toolName", "toolInput", "sessionId")
# The "event" a refusal of a Terminal UI payload is answered as (failed_answer).
TERMINAL_UI = "(Terminal UI)"
EMAIL_VARIABLE = "CURSOR_USER_EMAIL"

MAX_TOOL_NAME_CHARS = 512
MAX_CWD_CHARS = 4096
MAX_SERVER_NAME_CHARS = 200
MAX_VERSION_CHARS = 200
MAX_TEXT_FIELD_CHARS = 4096
MAX_LIST_ENTRIES = 1000
MAX_ATTACHMENTS = 100

# Why a call the policy asks about is refused (at most 100 characters reach the audit record).
NO_PROMPT = {
    PRE_TOOL_USE: "Cursor does not enforce \"ask\" in preToolUse, so the call was refused",
    BEFORE_READ: "Cursor cannot ask in beforeReadFile, so the read was refused",
}


class Unjudgeable(ValueError):
    """A call whose arguments are not in the shape recorded for its tool, or need a name that is not recorded."""


# ---- reading an event ------------------------------------------------------------------------------

def read_event(data: bytes) -> dict[str, Any]:
    """One Cursor hook event in the shared shape (hosts.py); MalformedEvent for what cannot be read with certainty.

    The fields are checked here; the tool's arguments are read when the call
    is judged (judged_arguments), so that a refusal of them is recorded with
    the session and the tool it belongs to.
    """
    # Cursor puts the user's e-mail address in the hook's environment: out of it before anything else runs.
    os.environ.pop(EMAIL_VARIABLE, None)
    event = hosts.read_object(data, events=EVENTS)
    if "hook_event_name" not in event and any(key in event for key in TERMINAL_UI_FIELDS):
        raise MalformedEvent("the event is in the Terminal UI's form (camelCase fields), which this hook does not "
                             "read: it answers Cursor's Agents Window only", TERMINAL_UI)
    name = event.get("hook_event_name")
    if not isinstance(name, str) or not name:
        raise MalformedEvent("the event has no hook_event_name")
    if name not in EVENTS:
        # Nothing passes because this hook does not know it: the entry was written for an event it
        # does not answer, or a newer Cursor has an event this version has not read.
        raise MalformedEvent(f"this hook does not answer Cursor's {printable(name, limit=60)} events")
    _check_common_fields(event, name)
    read: dict[str, Any] = {"hook_event_name": name,
                            "session_id": hosts.session_field(event, "conversation_id", name)}
    version = hosts.text_field(event, "cursor_version", MAX_VERSION_CHARS, name, optional=True)
    if version is not None:
        read["cursor_version"] = version
    if name == SESSION_START:
        return _session_start_fields(event, read)
    read["cwd"] = _folder(event, "cwd", name, optional=True) or ""
    if name == BEFORE_SHELL:
        if not isinstance(event.get(COMMAND_KEY), str):
            raise MalformedEvent("the event has no command text", name)
        _optional_type(event, "sandbox", bool, name)
        return {**read, "tool_name": SHELL_TOOL, "cursor_tool": SHELL_TOOL,
                "tool_input": {COMMAND_KEY: event[COMMAND_KEY]}}
    if name == BEFORE_READ:
        return {**read, "tool_name": READ_TOOL, "cursor_tool": READ_TOOL, "tool_input": _read_arguments(event)}
    tool = hosts.text_field(event, "tool_name", MAX_TOOL_NAME_CHARS, name) or ""
    if "tool_input" not in event:
        raise MalformedEvent("the event has no tool_input", name)
    read.update(cursor_tool=tool, tool_name=tool, tool_input=event["tool_input"])
    if name == BEFORE_MCP:
        server = _server_name(event)
        for key in ("url", "mcp_server_url", COMMAND_KEY):
            _optional_type(event, key, str, name)
        if not isinstance(event["tool_input"], str):
            raise MalformedEvent("the tool_input of beforeMCPExecution is not the text of a JSON object", name)
        if tool.startswith(MCP_PREFIX) or not tool.isprintable() or tool != tool.strip():
            raise MalformedEvent("the tool_name of beforeMCPExecution is not a bare tool name", name)
        read.update(tool_name=MCP_NAME_START + server + MCP_NAME_JOIN + tool, mcp_server=server)
        return read
    call_id = hosts.text_field(event, "tool_use_id", MAX_CALL_ID_CHARS, name, optional=True)
    if call_id is not None:
        read["tool_use_id"] = call_id
    given = event["tool_input"]
    if tool == SHELL_TOOL and isinstance(given, dict) and given.get(FOLDER_KEY) is not None:
        # The folder the command runs in, for commands.run_as; the input's shape is judged with the call.
        read["cwd"] = _folder(given, FOLDER_KEY, name) or read["cwd"]
    if name == POST_TOOL_USE:
        if "tool_output" not in event:
            raise MalformedEvent("the event has no tool_output", name)
        read["tool_response"] = event["tool_output"]
    return read


def _check_common_fields(event: dict[str, Any], name: str) -> None:
    """The types of the fields Cursor sends with every event. Their values are not kept (user_email least of all)."""
    for key in ("generation_id", "model", "model_id", "transcript_path"):
        if event.get(key) is not None and not isinstance(event[key], str):
            raise MalformedEvent(f"{key} is not text", name)
    if event.get("user_email") is not None and not isinstance(event["user_email"], str):
        raise MalformedEvent("user_email is not text", name)  # never the value
    roots = event.get("workspace_roots")
    if roots is not None and (not isinstance(roots, list) or len(roots) > MAX_LIST_ENTRIES
                              or not all(isinstance(root, str) for root in roots)):
        raise MalformedEvent("workspace_roots is not a list of texts", name)
    _optional_type(event, "model_params", list, name)


def _optional_type(event: dict[str, Any], key: str, kind: type, name: str) -> None:
    if event.get(key) is not None and not isinstance(event[key], kind):
        raise MalformedEvent(f"{key} is not of the type Cursor's reference gives it", name)


def _folder(event: dict[str, Any], key: str, name: str, *, optional: bool = False) -> str | None:
    value = event.get(key)
    if value is None and optional:
        return None
    if not isinstance(value, str) or len(value) > MAX_CWD_CHARS or "\x00" in value:
        raise MalformedEvent(f"{key} must be text of at most {MAX_CWD_CHARS} characters", name)
    return value


def _session_start_fields(event: dict[str, Any], read: dict[str, Any]) -> dict[str, Any]:
    named = event.get("session_id")
    if named is not None and named != read["session_id"]:
        raise MalformedEvent("session_id is not the conversation_id", SESSION_START)
    _optional_type(event, "is_background_agent", bool, SESSION_START)
    mode = hosts.text_field(event, "composer_mode", 64, SESSION_START, optional=True)
    # A session start names no source: every start keeps the session's state as it is (begin is idempotent).
    read["source"] = mode or "start"
    return read


def _server_name(event: dict[str, Any]) -> str:
    """The MCP server's name in beforeMCPExecution; refused when missing or not a name the policy can be given."""
    server = event.get("mcp_server_name")
    if (not isinstance(server, str) or not 0 < len(server) <= MAX_SERVER_NAME_CHARS or MCP_NAME_JOIN in server
            or not server.isprintable() or server != server.strip()):
        raise MalformedEvent("mcp_server_name is missing, or is no name a policy could give the server (text of 1 "
                             f"to {MAX_SERVER_NAME_CHARS} printable characters, no \"__\")", BEFORE_MCP)
    return server


def _read_arguments(event: dict[str, Any]) -> dict[str, Any]:
    """beforeReadFile: the file, and the files attached to the prompt, each as one path."""
    path = _folder(event, FILE_PATH_KEY, BEFORE_READ)
    if not path:
        raise MalformedEvent("file_path is empty", BEFORE_READ)
    _optional_type(event, "content", str, BEFORE_READ)
    attachments = event.get("attachments")
    paths: list[str] = []
    if attachments is not None:
        if not isinstance(attachments, list) or len(attachments) > MAX_ATTACHMENTS:
            raise MalformedEvent(f"attachments is not a list of at most {MAX_ATTACHMENTS} entries", BEFORE_READ)
        for attachment in attachments:
            if not isinstance(attachment, dict) or not isinstance(attachment.get("type"), str):
                raise MalformedEvent("an attachment is not {\"type\": TEXT, \"file_path\": TEXT}", BEFORE_READ)
            paths.append(_folder(attachment, FILE_PATH_KEY, BEFORE_READ) or "")
    return {FILE_PATH_KEY: path, "attachments": paths}


# ---- the arguments of a call -----------------------------------------------------------------------

def shell_arguments(event: dict[str, Any]) -> dict[str, Any]:
    """preToolUse's Shell input, {"command", "working_directory"}, as the {"command": TEXT} that is judged."""
    given = event["tool_input"]
    if (not isinstance(given, dict) or not isinstance(given.get(COMMAND_KEY), str)
            or set(given) - {COMMAND_KEY, FOLDER_KEY}):
        raise Unjudgeable("the input of Shell is not {\"command\": TEXT, \"working_directory\": TEXT} as Cursor's "
                          "reference records it")
    folder = given.get(FOLDER_KEY)
    if folder is not None and (not isinstance(folder, str) or len(folder) > MAX_CWD_CHARS or "\x00" in folder):
        raise Unjudgeable("the working_directory of Shell is not text of a usable length")
    return {COMMAND_KEY: given[COMMAND_KEY]}


def unrecorded_arguments(event: dict[str, Any]) -> dict[str, Any]:
    """The input of a tool whose shape Cursor does not record: a JSON object, or the text of one, as it is."""
    given = event["tool_input"]
    if isinstance(given, str):
        try:
            given = strict_loads(given, "tool_input")
        except ValueError:
            raise Unjudgeable("the tool_input is text that is not valid JSON") from None
    if not isinstance(given, dict):
        raise Unjudgeable("the tool_input is no JSON object")
    return given


def mcp_arguments(event: dict[str, Any]) -> dict[str, Any]:
    """beforeMCPExecution's tool_input, the text of the call's JSON object: strict JSON, and an object."""
    try:
        given = strict_loads(event["tool_input"], "tool_input")
    except ValueError:
        raise Unjudgeable("the tool_input is text that is not valid JSON") from None
    if not isinstance(given, dict):
        raise Unjudgeable("the tool_input is the text of no JSON object")
    return given


def named_arguments_needed(policy: Policy, tool: str) -> list[str]:
    """What in the policy reads an argument of `tool` by its name: a call whose names are not recorded is refused.

    Every rule whose name matches the tool counts, the exact one and every
    wildcard, and the policy-wide deny_args. Entries for "arg": "*" read
    every argument, whatever it is called, and need no name.
    """
    needs: list[str] = []
    needs += [f"deny_args \"{entry.arg}\"" for entry in policy.deny_args if entry.arg != ANY_ARG]
    for rule in policy.tools:
        if not rule.matches(tool):
            continue
        needs += [f"{rule.name}: \"{entry.arg}\"" for entry in (*rule.deny_args, *rule.allow_args)
                  if entry.arg != ANY_ARG]
        if rule.other_args != "allow":
            needs.append(f"{rule.name}: other_args")
        if rule.command is not None:
            needs.append(f"{rule.name}: command")
        needs += [f"{rule.name}: max_distinct \"{limit.arg}\"" for limit in rule.max_distinct]
    return needs


def _filler(policy: Policy) -> str | None:
    names = [rule.name for rule in policy.tools]
    return next((sign for sign in _FILLERS if not any(sign in name for name in names)), None)


def mcp_candidates(policy: Policy, tool: str) -> list[str]:
    """Every name `mcp__<server>__<tool>` that tells apart what the policy could say of an MCP tool of any server.

    preToolUse names an MCP tool "MCP:<tool>", without its server. The names:
    one whose server no rule names (a filler sign that no rule's name holds:
    the default, and the wildcards that match any server); each exact rule of
    that form; and for each wildcard rule that could match some server's
    name, a name it matches. The strictest verdict over them is the most the
    policy could say of the call, whichever server it goes to. Empty when no
    filler sign is free (then nothing can be told, and the call is refused).
    """
    filler = _filler(policy)
    if filler is None:
        return []
    start, end = MCP_NAME_START, MCP_NAME_JOIN + tool
    names = [start + filler + end]
    for rule in policy.tools:
        if not rule.is_glob:
            if len(rule.name) > len(start) + len(end) and rule.name.startswith(start) and rule.name.endswith(end):
                names.append(rule.name)
            continue
        pieces = rule.name.split("*")
        first, last = pieces[0], pieces[-1]
        if not (start.startswith(first) or first.startswith(start)) or not (end.endswith(last) or last.endswith(end)):
            continue
        head = first if len(first) > len(start) else start
        tail = last if len(last) > len(end) else end
        name = head + filler + filler.join(pieces[1:-1]) + (filler if len(pieces) > 2 else "") + tail
        if rule.matches(name) and name.startswith(start) and name.endswith(end):
            names.append(name)
    return list(dict.fromkeys(names))


_SEVERITY = {"allow": 0, "ask": 1}


def strictest_mcp_name(firewall: Firewall, tool: str, args: dict[str, Any]) -> str | None:
    """The candidate name (mcp_candidates) whose verdict is the strictest; on a tie, the one most rules match.

    Judged as check_call judges a call (the policy, its flow rules) but
    nothing is counted or recorded: only the name that is chosen is then
    checked for real. None when no name could be made.
    """
    policy = firewall.policy
    best: tuple[int, int, int] | None = None
    chosen = None
    for position, name in enumerate(mcp_candidates(policy, tool)):
        verdict = firewall._verdict(name, args)
        rank = (_SEVERITY.get(verdict.action, 2), sum(rule.matches(name) for rule in policy.tools), -position)
        if best is None or rank > best:
            best, chosen = rank, name
    return chosen


def judged_call(firewall: Firewall, event: dict[str, Any]) -> dict[str, Any]:
    """The event as the policy judges its call: the tool's name and arguments. Unjudgeable when they cannot be read.

    preToolUse and postToolUse name the tool as Cursor does; this gives it
    the name and the arguments the module docstring says.
    """
    name, tool = event["hook_event_name"], event["tool_name"]
    if name in (BEFORE_SHELL, BEFORE_READ):
        return event
    if name == BEFORE_MCP:
        return {**event, "tool_input": mcp_arguments(event)}
    if tool == SHELL_TOOL:  # its working_directory is the event's cwd already (read_event)
        return {**event, "tool_input": shell_arguments(event)}
    args = unrecorded_arguments(event)
    if tool.startswith(MCP_PREFIX):
        bare = tool[len(MCP_PREFIX):]
        if not bare or not bare.isprintable():
            raise Unjudgeable("the MCP tool has no name after \"MCP:\" that a policy could match")
        candidates = mcp_candidates(firewall.policy, bare)
        needs = [need for candidate in candidates for need in named_arguments_needed(firewall.policy, candidate)]
        if needs:
            raise Unjudgeable(_needs_text(tool, needs))
        chosen = strictest_mcp_name(firewall, bare, args)
        if chosen is None:
            raise Unjudgeable("every sign that stands for an unknown server is in a rule's name")
        return {**event, "tool_name": chosen, "tool_input": args, "mcp_candidates": candidates}
    needs = named_arguments_needed(firewall.policy, tool)
    if needs:
        raise Unjudgeable(_needs_text(tool, needs))
    return {**event, "tool_input": args}


def _needs_text(tool: str, needs: list[str]) -> str:
    shown = ", ".join(printable(need, limit=80) for need in needs[:5])
    return (f"the policy reads arguments of {printable(tool, limit=80)} by name ({shown}), and Cursor does not record "
            "the names of that tool's arguments")


def _platform() -> str:
    """The system the hook runs on, which is the one Cursor runs its shell on."""
    return sys.platform


def shell_readers(event: dict[str, Any]) -> tuple[str, ...]:
    """The shells that may run the command of an event: on Windows every one the reader knows.

    Cursor's reference does not say which shell runs its Shell tool. On
    Windows the command is read as Bash, PowerShell and cmd.exe would run it,
    and the strictest reading holds; elsewhere the rule's own reader is the one.
    """
    if event.get("tool_name") == SHELL_TOOL and _platform() == "win32":
        return commands.READERS
    return ()


def origin(event: dict[str, Any]) -> dict[str, str]:
    """What the audit records of an event's call carry: the event, Cursor's own tool name, its version."""
    fields = {"hook_event": event["hook_event_name"]}
    for key in ("cursor_tool", "cursor_version"):
        if isinstance(event.get(key), str):
            fields[key] = printable(event[key], limit=200)
    tool = event.get("cursor_tool")
    if event["hook_event_name"] == BEFORE_MCP or (isinstance(tool, str) and tool.startswith(MCP_PREFIX)):
        fields["mcp_source"] = NO_SOURCE  # Cursor names the server, not where it was configured
    return fields


# ---- the events ------------------------------------------------------------------------------------

def _permission(firewall: Firewall, event: dict[str, Any]) -> HookAnswer:
    """preToolUse, beforeShellExecution, beforeMCPExecution, beforeReadFile: judged, and answered in Cursor's form."""
    name = event["hook_event_name"]
    try:
        judged = judged_call(firewall, event)
    except Unjudgeable as exc:
        decision = hosts.refuse_call(firewall, {**event, "tool_input": {}},
                                     f"the call could not be read with certainty: {exc}")
        return _denied(name, decision)
    count = name not in SECOND_SIGHTINGS
    why = None if name in ASKING_EVENTS else NO_PROMPT[name]
    paths = judged["tool_input"].get("attachments") if name == BEFORE_READ else None
    if paths is not None:
        judged = {**judged, "tool_input": {FILE_PATH_KEY: judged["tool_input"][FILE_PATH_KEY]}}
    decision = hosts.judge_call(firewall, judged, why_nobody_is_asked=why, count=count)
    for path in paths or ():
        if not (decision.allowed or decision.pending):
            break
        attached = hosts.judge_call(firewall, {**judged, "tool_input": {FILE_PATH_KEY: path}},
                                    why_nobody_is_asked=why, count=False)
        if not attached.allowed:
            decision = attached
    if decision.allowed:
        return HookAnswer({"permission": "allow"})
    if decision.pending:
        return HookAnswer(_answer(name, "ask", hosts.ask_text(decision)))
    return _denied(name, decision)


def _denied(name: str, decision: Decision) -> HookAnswer:
    text = hosts.blocked_text(decision.public_reason)
    told = text
    if decision.approval == APPROVAL_UNAVAILABLE and name in NO_PROMPT:
        told = (f"agent-sentinel: the policy asks a person to approve this call, and Cursor cannot ask a person in "
                f"{name}, so the call was refused (ref {decision.ref}). To see which rule asked: agent-sentinel "
                f"explain <audit log> --ref {decision.ref}")
    return HookAnswer(_answer(name, "deny", text), EXIT_BLOCK, told)


def _answer(name: str, permission: str, text: str) -> dict[str, Any]:
    """A permission event's answer: the keys its schema lists (beforeReadFile has no agent_message)."""
    output = {"permission": permission, "user_message": text}
    if name != BEFORE_READ:
        output["agent_message"] = text
    return output


def _post_tool_use(firewall: Firewall, event: dict[str, Any]) -> HookAnswer:
    is_mcp = event["tool_name"].startswith(MCP_PREFIX)
    try:
        event = judged_call(firewall, event)
    except Unjudgeable:
        # The call was refused before it ran, or its hook did not run: the output is scanned all the same, as
        # the output of a call with no arguments, which gives it every label its rule could give.
        event = {**event, "tool_input": {}}
        if is_mcp:
            bare = event["tool_name"][len(MCP_PREFIX):]
            chosen = strictest_mcp_name(firewall, bare, {})
            event["mcp_candidates"] = mcp_candidates(firewall.policy, bare)
            event["tool_name"] = chosen or event["tool_name"]
    output = event["tool_response"]
    if not isinstance(output, str):
        return _withheld(firewall, event, is_mcp, hosts.refuse_result(
            firewall, event, "the tool_output is not the text Cursor's reference records", RULE_MALFORMED))
    try:
        value: Any = strict_loads(output, "tool_output")
    except ValueError:
        value = output  # text that is no JSON is scanned as the text it is
    if isinstance(value, dict) and value.get("redacted") is True:
        return _withheld(firewall, event, is_mcp, hosts.refuse_result(
            firewall, event, "Cursor sent the result redacted ({\"redacted\": true}), so it could not be scanned",
            RULE_MALFORMED))
    event = {**event, "tool_response": value}
    checked = hosts.judge_result(firewall, event)
    decision = checked.decision
    if decision.allowed and decision.redacted:
        # Cursor takes no copy of a result with its secrets replaced that is certain to be read: never passed on.
        decision = hosts.refuse_result(firewall, event, "the result holds what looks like a secret, and Cursor is "
                                                        "given no copy with it replaced", RULE_SECRETS_IN_RESULTS)
    if decision.allowed:
        try:  # an MCP result counts as read by every server's tool of that name
            for other in event.get("mcp_candidates", ()):
                if other != event["tool_name"]:
                    firewall.mark_delivered(other, args=event["tool_input"], decision=decision)
        except SessionStateError as exc:
            decision = firewall.withhold(event["tool_name"], exc, call_id=event.get("tool_use_id"))
    if not decision.allowed:
        return _withheld(firewall, event, is_mcp, decision)
    return HookAnswer({"additional_context": decision.notice} if decision.notice else {})


def _withheld(firewall: Firewall, event: dict[str, Any], is_mcp: bool, decision: Decision) -> HookAnswer:
    """A result the model must not read: for an MCP tool replaced by the neutral reason; for any other, only said.

    Either way the session counts as having read it: the form of
    updated_mcp_tool_output is not recorded, and nothing else can be withheld.
    """
    hosts.mark_as_read(firewall, event, decision)
    for other in event.get("mcp_candidates", ()):
        hosts.mark_as_read(firewall, {**event, "tool_name": other}, decision)
    return HookAnswer(_withheld_output(hosts.blocked_text(decision.public_reason), is_mcp))


def _withheld_output(text: str, is_mcp: bool) -> dict[str, Any]:
    output: dict[str, Any] = {}
    if is_mcp:
        output["updated_mcp_tool_output"] = {"content": [{"type": "text", "text": text}]}
    output["additional_context"] = text
    return output


def _session_start(firewall: Firewall, event: dict[str, Any]) -> HookAnswer:
    # Cursor's conversation id is the session; a second start of it keeps what it has (begin is idempotent).
    written = hosts.begin_session(firewall, event, HOST.title, new=True)
    if not written and firewall.audit_required:
        return _session_problem("agent-sentinel: the audit log cannot be written, and --audit-required is set: "
                                "every tool call will be blocked until it can be.")
    return HookAnswer({})


# ---- the answers -----------------------------------------------------------------------------------

def failed_answer(event_name: str | None, ref: str) -> HookAnswer:
    """The answer when the hook could not do its work: the refusal of that event, with a generic text and the ref.

    A permission event, an event that cannot be named and a Terminal UI
    payload: the deny form and exit code 2, which blocks on every surface
    that reads the file. A postToolUse: the result withheld as far as Cursor
    lets it be. A sessionStart cannot be refused.
    """
    if event_name == POST_TOOL_USE:
        return HookAnswer(_withheld_output(hosts.blocked_text(hosts.with_ref(hosts.UNCHECKED_OUTPUT, ref)), True))
    if event_name == SESSION_START:
        return _session_problem("agent-sentinel: the session could not be started "
                                f"(ref {ref}): see the audit log. Its tool calls will be refused.")
    text = hosts.blocked_text(hosts.with_ref(hosts.UNCHECKED_CALL, ref))
    told = text
    if event_name == TERMINAL_UI:
        told = (f"agent-sentinel: this hook answers Cursor's Agents Window only; the Terminal UI (grok) is not "
                f"supported, so the call was refused (ref {ref}). Switch its Cursor hooks off with "
                "GROK_CURSOR_HOOKS_ENABLED=0 or [compat.cursor] hooks = false.")
    return HookAnswer(_answer(event_name or PRE_TOOL_USE, "deny", text), EXIT_BLOCK, told)


def _session_problem(text: str) -> HookAnswer:
    """A session start the hook cannot serve: said on stderr, with {} and exit code 0 (Cursor does not wait for it).

    The protection does not rest on this answer: every call of the session is
    refused when it comes.
    """
    return HookAnswer({}, EXIT_OK, text)


def _policy_changed(event_name: str, ref: str, told: str) -> HookAnswer:
    """The refusal of an event because the policy file changed: generic for the agent, plain on stderr."""
    answer = failed_answer(event_name, ref)
    return HookAnswer(answer.output, answer.exit_code, told)


ADAPTER = hosts.Adapter(
    host=HOST,
    read_event=read_event,
    handlers={
        SESSION_START: _session_start,
        PRE_TOOL_USE: _permission,
        POST_TOOL_USE: _post_tool_use,
        BEFORE_SHELL: _permission,
        BEFORE_MCP: _permission,
        BEFORE_READ: _permission,
    },
    failed=failed_answer,
    session_problem=_session_problem,
    session_start=SESSION_START,
    policy_changed=_policy_changed,
    origin=origin,
    exit_block=EXIT_BLOCK,
    # No start says the context is new: the policy a conversation began with stays the one it is held to.
    new_session_sources=(),
    shell_readers=shell_readers,
    deadline_seconds=RESULT_DEADLINE_SECONDS,
    event_deadlines={name: DEADLINE_SECONDS for name in EVENTS if name != POST_TOOL_USE},
)


def answer_event(data: bytes, settings: hosts.HookSettings, named: str | None = None) -> HookAnswer:
    """The answer to one Cursor hook event: the raw bytes from stdin (hosts.answer_event with this adapter)."""
    return hosts.answer_event(ADAPTER, data, settings, named)
