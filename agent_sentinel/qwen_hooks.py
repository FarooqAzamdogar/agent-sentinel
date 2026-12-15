"""The firewall inside Qwen Code (EXPERIMENTAL): its hook contract, read in and written out. The judgement is
hosts.py's.

Written from Qwen Code's source at commit dc0f33085673b6a03c70bd045b5085ff4eeccecf of QwenLM/qwen-code (Apache-2.0),
read on 2026-12-07: docs/users/features/hooks.md, packages/core/src/hooks/{types,hookRunner,hookEventHandler,
hook-timeout,hook-on-failure}.ts, packages/core/src/utils/{shell-utils,tool-name-utils}.ts and
packages/core/src/tools/{tool-names,shell,mcp-tool}.ts, with the tools pages under docs/developers/tools. It has
NOT been run against Qwen Code: nothing here was tried with a real `qwen`.

What Qwen Code sends (one JSON object on stdin) and what this module reads of it
-------------------------------------------------------------------------------
Every event: `session_id` and `cwd` (text, required), `hook_event_name`, and `transcript_path`, `timestamp`,
`permission_mode`, `agent_id` (inside a subagent), `prompt_id`, `source_type` and `source_id`, which are checked
for their type. Fields this module does not know are ignored, as Qwen Code asks of a hook.

PreToolUse   `tool_name`, `tool_input` (an object: the model's input, not yet validated), `tool_use_id` and
             `tool_call_id`. Judged before the call (hosts.judge_call).
PostToolUse  the same, and `tool_response` (an object), `duration_ms`. Scanned (hosts.judge_result). Qwen Code
             sends it after a call that succeeded only.
SessionStart `source`: "startup", "resume", "clear" or "compact", and `model`. Begins the session's state files.

Any other event is refused.

The tools the policy judges
---------------------------
Built-in tools keep Qwen Code's names (run_shell_command, read_file, write_file, edit, web_fetch ...) and their
arguments as the model wrote them, except:

run_shell_command  {"command": TEXT}. Its other arguments are `is_background`, `timeout`, `description` and
                   `directory` (the folder the command runs in, read as commands.run_as reads one, relative to
                   `cwd`); anything else, or a command that is no text, is refused. Qwen Code runs it with
                   `bash -c` off Windows. On Windows the shell depends on Qwen Code's environment (cmd by
                   default, bash under Git Bash or MSYS, PowerShell when ComSpec names it: shell-utils.ts), which
                   the hook cannot see for certain, so the command is read by all three readers and the strictest
                   reading holds (shell_readers).
MCP tools          Qwen Code names them `mcp__<server>__<tool>`, as Claude Code does, when that name is at most
                   63 characters of letters, digits, "_" and "-". Any other name is cut, its other characters
                   become "_", and "_" and a 7-character hash ("0" or "1", then 6 lowercase letters or digits)
                   are added (tool-name-utils.ts), so neither the server nor the tool can be told from it.
                   A name that may be such a name
                   (POSSIBLY_RESHAPED) is judged under the strictest verdict the policy gives any MCP tool:
                   the name itself, a server no rule names, and a name each MCP rule matches (mcp_candidates).

What this module answers
------------------------
Every answer with exit code 0 is a JSON object on stdout: NOTHING ({}) where nothing is decided, so that a call
let through gets no decision of the hook's and Qwen Code's own permission check and prompt still apply. Never
"allow". With an empty stdout Qwen Code would read stderr instead (hookRunner.ts: `stdoutText ||
stderr.trim()`), where cli_hook writes the lines held back while the event was checked: as plain text it would
become `decision: "allow"` and a system message, and in SessionStart part of the model's context. With stdout
set, stderr is not read.

PreToolUse   let through: {}. Refused: exit code 2, the reason on stderr as plain text (Qwen Code ignores
             stdout then, and reads stderr as JSON only when it is a JSON object, which "Blocked by
             agent-sentinel: ..." is not), and on stdout {"hookSpecificOutput": {"hookEventName": "PreToolUse",
             "permissionDecision": "deny", "permissionDecisionReason": TEXT}} for a reader that takes stdout.
             A call the policy asks about is refused: Qwen Code turns "ask" into "deny" where it cannot
             prompt (headless runs), and no field tells the hook which run it is in. Over ACP it rejected an
             "ask" too until v0.29.7, whose release note (2026-12-08) says that "PreToolUse hooks that answer
             ask now trigger the permission prompt in the ACP tool executor" (#19419, "the ACP legacy tool
             executor"); an older Qwen Code, and a headless run, still cannot be told apart from it.
PostToolUse  let through: {}, or {"hookSpecificOutput": {"hookEventName": "PostToolUse", "additionalContext":
             the notice}}. Refused: {"decision": "block", "reason": TEXT, "continue": false, "stopReason": TEXT}
             with exit code 0, which replaces the result with an error that carries TEXT. A result with a
             secret is refused, never passed on as a redacted copy.
SessionStart {}. A session that cannot be started says why on stderr with exit code 1, a failure that does
             not block and that Qwen Code shows the user as a warning: with exit code 0 it would add the text to
             the model's context.

Failing closed, and where it cannot
-----------------------------------
Whatever goes wrong inside the hook is one of the refusals above (cli_hook.run_host never raises). Outside it
Qwen Code decides: with "onFailure": "block" on the entry (qwen_config.py writes it), a hook that times out,
cannot be started, exits with another code than 0 and 2, or prints JSON that does not parse denies the call.
Qwen Code reads that key from v0.29.4 on; an older one lets such a call run. See "Qwen Code hooks
(experimental)" in SECURITY.md.
"""

from __future__ import annotations

import ntpath
import posixpath
import re
import sys
from typing import Any

from . import hosts
from .claude_hooks import NO_SOURCE
from .firewall import Decision, Firewall
from .hosts import HookAnswer, MalformedEvent
from .policy import RULE_SECRETS_IN_RESULTS, Policy
from .session import SessionStateError
from .textutil import printable

HOST = hosts.HOSTS["qwen"]

SESSION_START = "SessionStart"
PRE_TOOL_USE = "PreToolUse"
POST_TOOL_USE = "PostToolUse"
EVENTS = (SESSION_START, PRE_TOOL_USE, POST_TOOL_USE)
# SessionStart's sources (the matcher table of hooks.md), and those that begin with an empty context.
SOURCES = ("startup", "resume", "clear", "compact")
NEW_SESSION_SOURCES = ("startup", "clear")

# Qwen Code's exit codes: 0 reads stdout as JSON; 2 blocks, with stderr as the reason; any other is a failure,
# which blocks only for an entry with "onFailure": "block" (never written for SessionStart).
EXIT_OK = 0
EXIT_FAILED = 1
EXIT_BLOCK = 2
# How long the hook may take over one event before it refuses it (hosts.Adapter.deadline_seconds): below the 30
# seconds `hook install qwen` writes (qwen_config.HOOK_TIMEOUT_SECONDS), with room for the refusal's record. Qwen
# Code 0.29.4 and later blocks a call whose hook times out ("onFailure": "block"); the deadline also writes the
# audit record, and refuses on an older version, which lets such a call run.
DEADLINE_SECONDS = 20.0

# The shell tool and its arguments (shell.ts: the schema's properties, "command" required).
SHELL_TOOL = "run_shell_command"
COMMAND_KEY = "command"
FOLDER_KEY = "directory"
SHELL_KEYS = frozenset({COMMAND_KEY, "is_background", "timeout", "description", FOLDER_KEY})
# The shells Qwen Code may run it with on Windows (shell-utils.ts getShellConfiguration), as commands.READERS
# names them.
WINDOWS_SHELLS = ("cmd", "powershell", "bash")
# How Qwen Code names an MCP tool, and the names its provider check passes unchanged (tool-name-utils.ts:
# PROVIDER_SAFE_TOOL_NAME, MAX_TOOL_NAME_LENGTH). A longer name, or one with another character, is cut and ends
# in "_" and stableToolNameHash: a 32-bit FNV-1a hash in base 36, padded to 7 characters, so that its first
# character is "0" or "1" (2**32 - 1 is "1z141z3"). A name of that shape may be one.
MCP_NAME_START = "mcp__"
MCP_NAME_JOIN = "__"
MAX_PROVIDER_NAME_CHARS = 63
PROVIDER_SAFE_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_-]*\Z")
POSSIBLY_RESHAPED = re.compile(r"_[01][0-9a-z]{6}\Z")
# A character that stands for a server or a tool no rule names (mcp_candidates): the first of these that no
# rule's name holds. None of them is "*", the only sign a rule's name gives a meaning to.
_FILLERS = ("?", "#", "%", "~", "^", "!", "$", "&")
# The most names an MCP call is judged under; a policy with more MCP rules refuses such a call.
MAX_MCP_CANDIDATES = 1000

MAX_TOOL_NAME_CHARS = 512
MAX_CWD_CHARS = 4096
MAX_TEXT_FIELD_CHARS = 4096
OPTIONAL_TEXT_FIELDS = ("transcript_path", "timestamp", "permission_mode", "agent_id", "prompt_id", "source_type",
                        "source_id")

# The answer with exit code 0 where nothing is decided: a JSON object, so that Qwen Code never reads stderr.
NOTHING: dict[str, Any] = {}

# Why a call the policy asks about is refused (at most 100 characters reach the audit record).
NO_PROMPT = "Qwen Code turns \"ask\" into a deny where it cannot prompt, so the call was refused"


class Unjudgeable(ValueError):
    """A call whose arguments are not in the shape Qwen Code's source records for its tool, or whose name cannot
    be told."""


# ---- reading an event ------------------------------------------------------------------------------

def read_event(data: bytes) -> dict[str, Any]:
    """One Qwen Code hook event in the shared shape (hosts.py); MalformedEvent for what cannot be read with
    certainty. The tool's arguments are read when the call is judged (judged_call)."""
    event = hosts.read_object(data, events=EVENTS)
    name = event.get("hook_event_name")
    if not isinstance(name, str) or not name:
        raise MalformedEvent("the event has no hook_event_name")
    if name not in EVENTS:
        # Nothing passes because this hook does not know it: the entry was written for an event it does not
        # answer, or a newer Qwen Code has an event this version has not read.
        raise MalformedEvent(f"this hook does not answer Qwen Code's {printable(name, limit=60)} events")
    read: dict[str, Any] = {"hook_event_name": name, "session_id": hosts.session_field(event, "session_id", name),
                            "cwd": _folder(event, "cwd", name)}
    for key in OPTIONAL_TEXT_FIELDS:
        value = hosts.text_field(event, key, MAX_TEXT_FIELD_CHARS, name, optional=True)
        if value is not None and key == "agent_id":
            read["agent_id"] = value
    if name == SESSION_START:
        source = event.get("source")
        if source is not None and source not in SOURCES:
            raise MalformedEvent(f"source must be one of {', '.join(SOURCES)}", name)
        read["source"] = source or "startup"
        return read
    tool = hosts.text_field(event, "tool_name", MAX_TOOL_NAME_CHARS, name) or ""
    if not isinstance(event.get("tool_input"), dict):
        raise MalformedEvent("tool_input must be a JSON object", name)
    read.update(tool_name=tool, qwen_tool=tool, tool_input=event["tool_input"])
    call_id = hosts.text_field(event, "tool_use_id", MAX_TEXT_FIELD_CHARS, name, optional=True)
    if call_id is not None:
        read["tool_use_id"] = call_id
    hosts.text_field(event, "tool_call_id", MAX_TEXT_FIELD_CHARS, name, optional=True)
    folder = event["tool_input"].get(FOLDER_KEY) if tool == SHELL_TOOL else None
    if folder is not None:
        # The folder the command runs in, relative to cwd, for commands.run_as; the input's shape is judged with
        # the call. Qwen Code refuses a relative one after the hook; joined, an absolute one stays as it is.
        if not isinstance(folder, str) or not 0 < len(folder) <= MAX_CWD_CHARS or "\x00" in folder:
            raise MalformedEvent(f"the {FOLDER_KEY} of {SHELL_TOOL} is not text of a usable length", name)
        read["cwd"] = (ntpath if _platform() == "win32" else posixpath).join(read["cwd"], folder)
    if name == POST_TOOL_USE:
        if not isinstance(event.get("tool_response"), dict):
            raise MalformedEvent("tool_response must be a JSON object", name)
        duration = event.get("duration_ms")
        if duration is not None and (isinstance(duration, bool) or not isinstance(duration, (int, float))):
            raise MalformedEvent("duration_ms must be a number", name)
        read["tool_response"] = event["tool_response"]
    return read


def _folder(event: dict[str, Any], key: str, name: str) -> str:
    value = event.get(key)
    if not isinstance(value, str) or not 0 < len(value) <= MAX_CWD_CHARS or "\x00" in value:
        raise MalformedEvent(f"{key} must be text of 1 to {MAX_CWD_CHARS} characters", name)
    return value


# ---- the name and the arguments of a call ----------------------------------------------------------

def possibly_reshaped(tool: str) -> bool:
    """Whether an MCP tool's name may be one Qwen Code cut and gave a hash, so that it does not name its server."""
    return (tool.startswith(MCP_NAME_START) and len(tool) <= MAX_PROVIDER_NAME_CHARS
            and PROVIDER_SAFE_NAME.match(tool) is not None and POSSIBLY_RESHAPED.search(tool) is not None)


def _filler(policy: Policy) -> str | None:
    names = [rule.name for rule in policy.tools]
    return next((sign for sign in _FILLERS if not any(sign in name for name in names)), None)


def mcp_candidates(policy: Policy, tool: str) -> list[str]:
    """The names an MCP call whose name may have been reshaped is judged under; empty when none can be made.

    The name as Qwen Code sent it; `mcp__?__?`, a tool of a server no rule
    names (with a filler sign no rule's name holds: the default, and the
    wildcards that match any MCP tool); and for each rule that could name an
    MCP tool, its name, or for a wildcard a name it matches. The strictest
    verdict over them is the most the policy could say of the call, whichever
    server and tool it goes to. Empty when no filler sign is free or the
    policy has more than MAX_MCP_CANDIDATES such rules.
    """
    filler = _filler(policy)
    if filler is None:
        return []
    names = [tool, MCP_NAME_START + filler + MCP_NAME_JOIN + filler]
    for rule in policy.tools:
        name = rule.name.replace("*", filler) if rule.is_glob else rule.name
        if name.startswith(MCP_NAME_START) and rule.matches(name):
            names.append(name)
            if len(names) > MAX_MCP_CANDIDATES:
                return []
    return list(dict.fromkeys(names))


_SEVERITY = {"allow": 0, "ask": 1}


def strictest_name(firewall: Firewall, names: list[str], args: dict[str, Any]) -> str:
    """The name whose verdict is the strictest; on a tie, the one most rules match, then the first.

    Judged as check_call judges a call (the policy, its flow rules), but
    nothing is counted or recorded: only the name chosen is then checked for
    real.
    """
    policy = firewall.policy
    best: tuple[int, int, int] | None = None
    chosen = names[0]
    for position, name in enumerate(names):
        verdict = firewall._verdict(name, args)
        rank = (_SEVERITY.get(verdict.action, 2), sum(rule.matches(name) for rule in policy.tools), -position)
        if best is None or rank > best:
            best, chosen = rank, name
    return chosen


def judged_call(firewall: Firewall, event: dict[str, Any]) -> dict[str, Any]:
    """The event as the policy judges its call (module docstring); Unjudgeable when its arguments or its name
    cannot be read."""
    tool, given = event["tool_name"], event["tool_input"]
    if tool == SHELL_TOOL:
        if not isinstance(given.get(COMMAND_KEY), str) or set(given) - SHELL_KEYS:
            raise Unjudgeable(f"the input of {SHELL_TOOL} is not {{\"command\": TEXT}} with the arguments Qwen Code's "
                              "source records (is_background, timeout, description, directory)")
        return {**event, "tool_input": {COMMAND_KEY: given[COMMAND_KEY]}}  # its directory is the event's cwd already
    if not possibly_reshaped(tool):
        return event
    candidates = mcp_candidates(firewall.policy, tool)
    if not candidates:
        raise Unjudgeable("the MCP tool's name may be one Qwen Code shortened, and the policy leaves no name to judge "
                          "it under (every filler sign is in a rule's name, or it has too many MCP rules)")
    chosen = strictest_name(firewall, candidates, given)
    return {**event, "tool_name": chosen, "mcp_candidates": candidates}


def _platform() -> str:
    """The system the hook runs on, which is the one Qwen Code runs its shell on."""
    return sys.platform


def shell_readers(event: dict[str, Any]) -> tuple[str, ...]:
    """The shells that may run the command of an event: on Windows each Qwen Code may pick, bash elsewhere."""
    if event.get("tool_name") != SHELL_TOOL:
        return ()
    return WINDOWS_SHELLS if _platform() == "win32" else ("bash",)


def origin(event: dict[str, Any]) -> dict[str, str]:
    """What the audit records of an event's call carry: the event, Qwen Code's own tool name, the subagent."""
    fields = {"hook_event": event["hook_event_name"]}
    for key in ("qwen_tool", "agent_id"):
        if isinstance(event.get(key), str):
            fields[key] = printable(event[key], limit=200)
    if str(event.get("tool_name", "")).startswith(MCP_NAME_START):
        fields["mcp_source"] = NO_SOURCE  # Qwen Code does not say where a server was configured
    return fields


# ---- the events ------------------------------------------------------------------------------------

def _pre_tool_use(firewall: Firewall, event: dict[str, Any]) -> HookAnswer:
    try:
        judged = judged_call(firewall, event)
    except Unjudgeable as exc:
        return _denied(hosts.refuse_call(firewall, {**event, "tool_input": {}},
                                         f"the call could not be read with certainty: {exc}"))
    decision = hosts.judge_call(firewall, judged, why_nobody_is_asked=NO_PROMPT)
    if decision.allowed:
        return HookAnswer(dict(NOTHING))
    return _denied(decision)


def _denied(decision: Decision) -> HookAnswer:
    return deny_call(hosts.blocked_text(decision.public_reason))


def deny_call(text: str) -> HookAnswer:
    """The refusal of a call: the reason as plain text on stderr with exit code 2, and the deny on stdout."""
    return HookAnswer({"hookSpecificOutput": {"hookEventName": PRE_TOOL_USE, "permissionDecision": "deny",
                                              "permissionDecisionReason": text}}, EXIT_BLOCK, text)


def withhold_result(text: str) -> HookAnswer:
    """The refusal of a result: Qwen Code replaces it with an error that carries the text, and the turn goes on."""
    return HookAnswer({"decision": "block", "reason": text, "continue": False, "stopReason": text}, EXIT_OK, text)


def _post_tool_use(firewall: Firewall, event: dict[str, Any]) -> HookAnswer:
    try:
        event = judged_call(firewall, event)
    except Unjudgeable:
        # The call was refused before it ran, or its hook did not run: the output is scanned all the same, as
        # the output of a call with no arguments, which gives it every label its rule could give.
        event = {**event, "tool_input": {}}
    checked = hosts.judge_result(firewall, event)
    decision = checked.decision
    if decision.allowed and decision.redacted:
        # A copy with the secret replaced cannot be handed back: never passed on.
        decision = hosts.refuse_result(firewall, event, "the result holds what looks like a secret, and Qwen Code "
                                                        "is given no copy with it replaced", RULE_SECRETS_IN_RESULTS)
    if decision.allowed:
        try:  # a result of a name that may have been reshaped counts as read by every name it was judged under
            for other in event.get("mcp_candidates", ()):
                if other != event["tool_name"]:
                    firewall.mark_delivered(other, args=event["tool_input"], decision=decision)
        except SessionStateError as exc:
            decision = firewall.withhold(event["tool_name"], exc, call_id=event.get("tool_use_id"))
    if not decision.allowed:
        hosts.mark_as_read(firewall, event, decision)
        for other in event.get("mcp_candidates", ()):
            hosts.mark_as_read(firewall, {**event, "tool_name": other}, decision)
        return withhold_result(hosts.blocked_text(decision.public_reason))
    if decision.notice:
        return HookAnswer({"hookSpecificOutput": {"hookEventName": POST_TOOL_USE,
                                                  "additionalContext": decision.notice}})
    return HookAnswer(dict(NOTHING))


def _session_start(firewall: Firewall, event: dict[str, Any]) -> HookAnswer:
    written = hosts.begin_session(firewall, event, HOST.title, new=event["source"] in NEW_SESSION_SOURCES)
    if not written and firewall.audit_required:
        return _session_problem("agent-sentinel: the audit log cannot be written, and --audit-required is set: "
                                "every tool call will be blocked until it can be.")
    return HookAnswer(dict(NOTHING))


# ---- the answers -----------------------------------------------------------------------------------

def failed_answer(event_name: str | None, ref: str) -> HookAnswer:
    """The answer when the hook could not do its work, with a generic text and the ref.

    PreToolUse and an event that cannot be named: the call is refused (exit
    code 2). PostToolUse: the result is replaced by the text. SessionStart
    cannot be refused: stderr says why, and the session's calls are refused
    when they come.
    """
    if event_name == SESSION_START:
        return _session_problem(f"agent-sentinel: the session could not be started (ref {ref}): see the audit log. "
                                "Its tool calls will be refused.")
    if event_name == POST_TOOL_USE:
        return withhold_result(hosts.blocked_text(hosts.with_ref(hosts.UNCHECKED_OUTPUT, ref)))
    return deny_call(hosts.blocked_text(hosts.with_ref(hosts.UNCHECKED_CALL, ref)))


def _session_problem(text: str) -> HookAnswer:
    """A session start the hook cannot serve: said on stderr with exit code 1, which Qwen Code does not block on
    and does not put in the model's context (exit code 0 would). The protection does not rest on this answer:
    every call of the session is refused when it comes."""
    return HookAnswer(None, EXIT_FAILED, text)


ADAPTER = hosts.Adapter(
    host=HOST,
    read_event=read_event,
    handlers={SESSION_START: _session_start, PRE_TOOL_USE: _pre_tool_use, POST_TOOL_USE: _post_tool_use},
    failed=failed_answer,
    session_problem=_session_problem,
    session_start=SESSION_START,
    # A policy change is refused as any other failure: on exit code 2 Qwen Code gives stderr to the model, which
    # must read only the generic text. The audit record says what changed.
    policy_changed=None,
    origin=origin,
    exit_block=EXIT_BLOCK,
    new_session_sources=NEW_SESSION_SOURCES,
    shell_readers=shell_readers,
    deadline_seconds=DEADLINE_SECONDS,
)


def answer_event(data: bytes, settings: hosts.HookSettings, named: str | None = None) -> HookAnswer:
    """The answer to one Qwen Code hook event: the raw bytes from stdin (hosts.answer_event with this adapter)."""
    return hosts.answer_event(ADAPTER, data, settings, named)
