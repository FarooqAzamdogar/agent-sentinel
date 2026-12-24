"""What an operator can do about a block: one hint for each kind of rule.

`explain` shows the hint for one audit record ("To allow: ..."), `report` for
each of the most common reasons ("How to fix: ..."), and `check` for a call
that it tried. The hints name rules and settings, so they are for the operator
only, never for the agent.

For `explain` this module also says where a rule is written in the policy file
(policy_place, line_of), and drafts the narrowest change to the policy that
would have let one blocked call through (draft_exception). Every kind of rule
is either one such a change is drafted for (DRAFTABLE_KINDS) or one with a
stated reason why none is (NO_DRAFT): the checks whose loosening would defeat
the firewall get no draft, whatever the call. A draft is only ever returned
for printing: nothing here writes a file.

A rule id comes from an audit record, and an audit log is a plain file that
anyone with access can edit, so `classify` accepts any value and never
raises; an id it does not know is reported as such. Every part of a hint that
comes from the record (a tool name, an argument name, a rule name) is made
printable here, so a hint can be printed as it is.
"""

from __future__ import annotations

import copy
import json
import re
from dataclasses import dataclass
from typing import Any, Callable

from . import arguments_check, packs
from . import templates
from .commands import CLASSES as COMMAND_CLASSES, PROGRAM_CLASSES, UNREADABLE, allow_program_entry
from .elicitation import RULE_FORM as RULE_ELICITATION_FORM, RULE_URL as RULE_ELICITATION_URL
from .mcp_protocol import RULE_METHOD as RULE_PROTOCOL_METHOD
from .policy import (
    IDENTICAL_CALLS_LIMIT,
    MCP_PROMPTS_SECTION,
    RESULT_BYTES_LIMIT,
    RESULT_SESSION_BYTES_LIMIT,
    OPAQUE_RESULT_BYTES_LIMIT,
    LABEL_CALLS_LIMIT,
    SAMPLING_REQUESTS_LIMIT,
    SAMPLING_TOKENS_LIMIT,
    SESSION_CALLS_LIMIT,
    SINK_BYTES_LIMIT,
    RULE_AUDIT,
    RULE_CALL_TIMEOUT,
    RULE_CALLER,
    RULE_DEFAULT,
    RULE_HOOK_CONFIG_CHANGES,
    RULE_HOOK_POLICY_CHANGES,
    RULE_HOOK_FAILED,
    RULE_STOP,
    RULE_INCLUDE_CONTEXT,
    RULE_INDEX,
    RULE_UNDECLARED_CAPABILITY,
    RULE_INJECTION,
    RULE_MALFORMED,
    RULE_QUARANTINE,
    RULE_SCHEMA_ARGUMENTS,
    RULE_SCHEMA_REMOTE_REFS,
    RULE_SCHEMA_RESULT,
    RULE_SECRETS,
    RULE_SECRETS_CANARIES,
    RULE_SECRETS_IN_RESULTS,
    RULE_SECRETS_KNOWN_VALUES,
    RULE_SECRETS_DECOY,
    RULE_SECRETS_PARTS,
    RULE_SESSION,
    RULE_SESSION_LOCKED,
    RULE_ANNOTATIONS,
    RULE_REQUIRES,
    RULE_UNSCANNABLE,
    Policy,
    PolicyError,
    glob_matches,
    source_of_call,
)
from .matchers import decoded_spellings, read_email_domain, read_url
from .textutil import printable, texts_in

# A rule id longer than this is not one the firewall writes (tool names in the log are at most 200 characters).
MAX_RULE_ID_CHARS = 600

# A position as rule ids write it (policy.RULE_INDEX): "[3]", no leading zeros, at most nine digits.
_INDEX = RULE_INDEX
_TOOL_PART = re.compile(
    rf"tools\.(.+)\.(deny_args{_INDEX}|allow_args{_INDEX}|other_args|max_calls_per_minute|max_calls_per_session"
    rf"|max_distinct{_INDEX}|sources)"
)
# A tool rule's command section: tools.Bash.command.network, tools.Bash.command.unreadable. Only the
# classes the firewall writes: a tool rule named "vscode.command.run" has the id "tools.vscode.command.run".
_TOOL_COMMAND = re.compile(r"tools\.(.+)\.command\.(" + "|".join((*COMMAND_CLASSES, UNREADABLE)) + ")")

# The fixed rule ids (policy.RULE_*) and the kind of hint each gets.
_FIXED_KINDS = {
    RULE_DEFAULT: "default",
    "limits.max_calls_per_minute": "limit_global",
    LABEL_CALLS_LIMIT: "limit_global",  # a refusal names the label after it (classify)
    "limits.lock_session_after": "session_locked",  # the setting; its refusals carry RULE_SESSION_LOCKED
    SESSION_CALLS_LIMIT: "session_limit",
    SINK_BYTES_LIMIT: "session_limit",
    IDENTICAL_CALLS_LIMIT: "session_limit",
    RULE_SECRETS: "secrets",
    RULE_SECRETS_IN_RESULTS: "secrets_results",
    RULE_SECRETS_CANARIES: "canary",
    RULE_SECRETS_KNOWN_VALUES: "known_value",
    RULE_SECRETS_PARTS: "secret_parts",
    RULE_SECRETS_DECOY: "decoy",
    RULE_SESSION_LOCKED: "session_locked",
    RULE_ANNOTATIONS: "annotations",
    RULE_REQUIRES: "requires",
    RULE_INJECTION: "injection",
    RULE_UNSCANNABLE: "unscannable",
    RULE_MALFORMED: "malformed",
    RULE_QUARANTINE: "quarantine",
    RULE_SESSION: "session",
    RULE_CALLER: "caller",
    RULE_HOOK_FAILED: "hook_failed",
    RULE_STOP: "stop",
    RULE_HOOK_CONFIG_CHANGES: "config_change",
    RULE_HOOK_POLICY_CHANGES: "policy_change",
    RULE_ELICITATION_URL: "elicitation",
    RULE_ELICITATION_FORM: "elicitation",
    RULE_AUDIT: "audit_required",
    RULE_SCHEMA_ARGUMENTS: "schema_arguments",
    RULE_SCHEMA_RESULT: "schema_result",
    RULE_SCHEMA_REMOTE_REFS: "schema_remote_refs",
    RULE_INCLUDE_CONTEXT: "include_context",
    RULE_UNDECLARED_CAPABILITY: "capability",
    RULE_CALL_TIMEOUT: "call_timeout",
    SAMPLING_TOKENS_LIMIT: "sampling_limit",
    SAMPLING_REQUESTS_LIMIT: "sampling_limit",
    RESULT_BYTES_LIMIT: "result_limit",
    RESULT_SESSION_BYTES_LIMIT: "result_budget",
    OPAQUE_RESULT_BYTES_LIMIT: "result_budget",
    RULE_PROTOCOL_METHOD: "method_table",
    arguments_check.RULE_KEY_VARIANT: "ambiguous_args",
    arguments_check.RULE_UNSAFE_INTEGER: "ambiguous_args",
    arguments_check.RULE_EMBEDDED_JSON: "ambiguous_args",
}
_INDEXED_KINDS = (
    (re.compile(rf"deny_args{_INDEX}"), "deny_global"),
    (re.compile(rf"flows{_INDEX}"), "flow"),
    (re.compile(rf"flows{_INDEX}\.(unless_args{_INDEX}|other_args)"), "flow_exception"),
    (re.compile(rf"limits\.max_distinct{_INDEX}"), "session_limit"),
    (re.compile(rf"secrets\.patterns{_INDEX}"), "secret_pattern"),
)
_PART_KINDS = {"other_args": "other_args", "max_calls_per_minute": "limit_tool",
               "max_calls_per_session": "session_limit", "sources": "source"}
# hook.mcp_prompts.<name as written>: the Claude Code hook refused an MCP prompt the user ran.
_MCP_PROMPTS = MCP_PROMPTS_SECTION + "."

# Kinds whose block protects against an attack rather than reflecting a gap in the
# policy. `suggest` never proposes to loosen them; `report` says so next to them.
PROTECTIVE_KINDS = frozenset({
    "deny_global", "deny_tool", "secrets", "secrets_results", "canary", "known_value", "secret_parts", "secret_pattern",
    "injection", "unscannable", "malformed", "quarantine", "session", "flow", "flow_exception", "hook_failed",
    "command", "config_change", "policy_change", "elicitation", "audit_required", "stop",
    "schema_arguments", "schema_result", "schema_remote_refs", "include_context", "method_table",
    "source", "capability", "ambiguous_args", "decoy", "session_locked", "requires",
})

# ---- which blocks get a drafted exception (draft_exception, at the end of this module) ----
#
# Every kind is in exactly one of DRAFTABLE_KINDS and NO_DRAFT, and tests/test_fix_hints.py holds every
# rule id the firewall can write to that, so a new check cannot be left undecided.

# Kinds for which the narrowest change that lets the one call through can be written down. Some of them
# are protective too (a deny rule, a flow, a command class): their draft keeps a person in the loop or
# names the one call exactly, and it is refused when the call names a file agent-sentinel protects.
DRAFTABLE_KINDS = frozenset({
    "default", "tool", "allow_tool", "other_args", "deny_global", "deny_tool", "command", "flow", "flow_exception",
    "server_request", "client_request", "mcp_prompt", "annotations",
})
# The command classes no allow_programs entry lifts: every class but the two that are about a program.
# Worked out from commands.py, so a class added there gets no draft until someone decides it should.
PROTECTED_COMMAND_CLASSES = frozenset({*COMMAND_CLASSES, UNREADABLE}) - frozenset(PROGRAM_CLASSES)

_NOT_A_SETTING = "No policy setting decides this, so there is no exception to write: "
_A_NUMBER = (
    "A limit is a number you choose, and no change to it lets this one call through and no other. Raise the "
    "number by hand if this pace is normal for the agent."
)
# Why no exception is drafted, for each kind that gets none. The ones in PROTECTIVE_KINDS are checks whose
# loosening would defeat the firewall; the rest have nothing a draft could say.
NO_DRAFT = {
    "secrets": (
        "The secret guard keeps keys and tokens out of what the agent sends. An exception for one value would "
        "write that credential into the policy file, and turning the guard off lifts it for every call."
    ),
    "secrets_results": (
        "The secret guard on results keeps keys and tokens a tool returns away from the agent. An exception for "
        "one value would write that credential into the policy file."
    ),
    "canary": (
        "A canary string only travels when text from the file it was planted in is leaving. An exception would "
        "switch off the alarm that just went off."
    ),
    "known_value": (
        "The call carried the value of an environment variable the policy guards. An exception would let that "
        "very credential out."
    ),
    "secret_parts": (
        "The session's calls carried most of a guarded value in parts. An exception would let the rest of that "
        "very credential out."
    ),
    "requires": (
        "The policy wants another call to have succeeded first, on the same values (tools.NAME.requires). An "
        "exception would skip that step for every later call too: run the step the policy names first."
    ),
    "decoy": (
        "The call named a file planted so that only an agent looking for secrets would find it. An exception "
        "would let the agent that went looking for it go on."
    ),
    "session_locked": (
        "An earlier call of this session was refused as an attempt to send out a secret or private data, and the "
        "policy locks a session after that. An exception would give that agent its second way out."
    ),
    "ambiguous_args": (
        "The call's arguments can be read two ways (a key that differs from another only in case or by a hidden "
        "character, an integer a JavaScript server reads with other digits, or JSON text with a repeated key "
        "inside a string). An exception would let through the very call the checks may have read differently "
        "from the server."
    ),
    "secret_pattern": (
        "The call carried text in one of the policy's own secret formats. An exception for one value would write "
        "that credential into the policy file; make the format narrower by hand if it matches what is no secret."
    ),
    "injection": (
        "The content was withheld for prompt injection. The detector reads text, not intent: an exception would "
        "hand the agent the very text that was flagged, and a higher block_severity loosens it for all content."
    ),
    "unscannable": _NOT_A_SETTING + "content that cannot be read is refused.",
    "malformed": _NOT_A_SETTING + "a call or message whose shape cannot be checked is refused.",
    "quarantine": (
        "The tool was removed from the tool list because its description was flagged, its definition changed or "
        "its list could not be checked. An exception would vouch for a tool nobody reviewed: review it, then "
        "accept it with agent-sentinel pins."
    ),
    "session": _NOT_A_SETTING + "the session state could not be read or kept, and a call that cannot be "
               "counted or marked is refused.",
    "hook_failed": _NOT_A_SETTING + "the Claude Code hook could not finish its checks, and refuses then.",
    "stop": _NOT_A_SETTING + "agent-sentinel was stopped, and refuses every call until a person resumes it.",
    "config_change": (
        "This protects Claude Code's own settings, hooks and skills from a change made during a session. An "
        "exception would let a running session switch its own checks off."
    ),
    "policy_change": (
        "This protects the policy file the session is judged by. An exception would let an agent rewrite its "
        "own rules; start a new session to use a policy you changed."
    ),
    "elicitation": _NOT_A_SETTING + "an MCP server may not ask the user for a password, a key or a card "
                   "number, nor send them to an address that is not a public https one.",
    "audit_required": _NOT_A_SETTING + "with --audit-required, what cannot be recorded is refused. Make the "
                      "audit log writable again.",
    "schema_arguments": (
        "The call did not match the schema the server declared for the tool. The check is a setting for the whole "
        "tool (schema_checks), not something one call can be exempted from."
    ),
    "schema_result": (
        "The result did not match the schema the server declared for the tool. The check is a setting for the "
        "whole tool (schema_checks), not something one result can be exempted from."
    ),
    "schema_remote_refs": (
        "The tool's schema refers to something outside itself, which a client could fetch unchecked. An exception "
        "would put the tool back on the list as it is; look at the server's schema."
    ),
    "include_context": _NOT_A_SETTING + "the proxy refuses a sampling request that asks for the "
                       "conversation's context, whatever the policy says.",
    "capability": _NOT_A_SETTING + "a server may not send a sampling request to a client that did not offer "
                  "sampling, whatever the policy says.",
    "method_table": (
        "The proxy passes on only the methods it checks. A policy cannot change that: the explicit way out is on "
        "the proxy's command line (--allow-method, --allow-extension), where it is printed and recorded."
    ),
    "source": (
        "The rule trusts only MCP servers that come from the places it lists, which is how a look-alike server "
        "under a trusted name is told from yours. Find out where this server comes from before you add its "
        "source by hand."
    ),
    "limit_global": _A_NUMBER,
    "limit_tool": _A_NUMBER,
    "session_limit": _A_NUMBER,
    "call_timeout": _A_NUMBER,
    "sampling_limit": _A_NUMBER,
    "result_limit": _A_NUMBER,
    "result_budget": _A_NUMBER,
    "caller": "The program that uses the firewall blocked this call itself (Firewall.block): no change to the "
              "policy lets it through.",
    "none": "The record names no rule, so there is nothing to draft an exception to.",
    "unknown": "The record names a rule this version does not know, so no exception is drafted from it.",
}
# Why a command in each protected class gets no allow_programs entry.
_NO_DRAFT_FOR_CLASS = {
    "secret_read": "The command reads a credential file or an agent's configuration, or prints the environment.",
    "config_write": (
        "The command writes to an agent's configuration, a credential file or the code agent-sentinel runs from."
    ),
    UNREADABLE: "The command cannot be read with certainty, so nothing can say what an exception would let through.",
    "destructive": (
        "The command may destroy work that cannot be got back (git history, uncommitted changes, or files outside "
        "the working folder); the reason in the audit record names which rule of the class found it."
    ),
    "persistence": (
        "The command leaves something that runs later, outside the session (a scheduled job, a service, a login "
        "item): what an attacker who took over the agent would do to stay. Set it up yourself if you want it."
    ),
    "security_downgrade": (
        "The command switches off a protection: the check of a host's certificate or key (curl -k, "
        "NODE_TLS_REJECT_UNAUTHORIZED=0, http.sslVerify=false, StrictHostKeyChecking=no), of a package's signature "
        "(--allow-unauthenticated, --nogpgcheck), a guard of the machine (setenforce 0, spctl --master-disable, a "
        "Defender exclusion, the setuid bit) or a container's separation from it (docker run --privileged). What "
        "the protection would have refused is then taken. Fix what it objects to instead (the right certificate "
        "authority, a signed package, the one capability the container needs), or run the command yourself where "
        "you trust what it touches."
    ),
}
_NO_DRAFT_FOR_ANY_CLASS = "The command is in a class that is about what it does, not which program it runs."


def no_draft_reason(rule_id: RuleId) -> str | None:
    """Why no exception is drafted for a block decided by this rule; None if one may be.

    A kind this module was never told about gets no draft either: what
    nobody decided about is not loosened.
    """
    if rule_id.kind == "command" and rule_id.name in PROTECTED_COMMAND_CLASSES:
        why = _NO_DRAFT_FOR_CLASS.get(rule_id.name or "", _NO_DRAFT_FOR_ANY_CLASS)
        return (f"{why} No allow_programs entry lifts the class '{printable(rule_id.name, limit=40)}', and an "
                "exception for it would be an exception to what the firewall is for.")
    if rule_id.kind in DRAFTABLE_KINDS:
        return None
    return NO_DRAFT.get(rule_id.kind, NO_DRAFT["unknown"])


@dataclass(frozen=True)
class RuleId:
    """What a rule id names. `kind` is one of the keys used below; `tool_rule` names the tool rule,
    `name` a server_requests or client_requests rule, `text` is the id itself (made printable)."""

    kind: str
    text: str = ""
    tool_rule: str | None = None
    name: str | None = None


def classify(rule: Any) -> RuleId:
    """Read a rule id from an audit record. Never raises: anything unexpected is kind "none" or "unknown"."""
    if not isinstance(rule, str) or not rule:
        return RuleId("none")
    text = printable(rule, limit=200)
    if len(rule) > MAX_RULE_ID_CHARS:
        return RuleId("unknown", text)
    if rule in _FIXED_KINDS:
        return RuleId(_FIXED_KINDS[rule], text)
    for pattern, kind in _INDEXED_KINDS:
        if pattern.fullmatch(rule):
            return RuleId(kind, text)
    for section, kind in (("server_requests.", "server_request"), ("client_requests.", "client_request"),
                          (_MCP_PROMPTS, "mcp_prompt")):
        if rule.startswith(section) and len(rule) > len(section):
            return RuleId(kind, text, name=rule[len(section):])
    command = _TOOL_COMMAND.fullmatch(rule)
    if command:
        return RuleId("command", text, tool_rule=command.group(1), name=command.group(2))
    part = _TOOL_PART.fullmatch(rule)
    if part:
        tool_rule, which = part.group(1), part.group(2)
        kind = _PART_KINDS.get(which)
        if kind is None:
            kind = ("deny_tool" if which.startswith("deny_args") else
                    "session_limit" if which.startswith("max_distinct") else "allow_tool")
        return RuleId(kind, text, tool_rule=tool_rule)
    if rule.startswith("tools.") and len(rule) > len("tools."):
        return RuleId("tool", text, tool_rule=rule[len("tools."):])
    if rule.startswith("limits.max_calls_per_minute_by_label."):
        return RuleId("limit_global", text)  # a limit of the limits section: the hint says to raise it there
    return RuleId("unknown", text)


def _name(text: Any) -> str:
    return f"'{printable(text, limit=80)}'"


def _json_name(text: Any) -> str:
    """A tool name as it would be written in a policy file: in double quotes, with JSON escapes."""
    return printable(json.dumps(str(text), ensure_ascii=False), limit=100)


def fix_hint(
    rule: Any,
    *,
    tool: Any = None,
    matched_arg: Any = None,
    args: Any = None,
    policy: Policy | None = None,
    approval: Any = None,
) -> str:
    """One or two sentences on what the operator can do about a block decided by `rule`.

    tool:        the tool that was called, if known (from the record)
    matched_arg: the argument the rule matched, if known
    args:        the call's arguments, if they were logged; tells "missing" from "not accepted"
    policy:      the current policy, if known; lets the hint say what a tool rule's action is
    approval:    the record's "approval": the rule said ask, and the call was "refused" by the
                 person asked, or nobody could be asked ("unavailable")
    """
    rule_id = _as_the_policy_names_it(classify(rule), rule, policy)
    if approval == "refused (repeat)":
        return (
            "The policy sends this call to a person, and it was refused without asking: a person refused this "
            "same call a short while ago, or refused several calls of this tool (approvals.refusal_window_seconds, "
            "approvals.max_refusals_per_tool). That stops a hijacked agent from asking until someone gives in. "
            "If a refusal was a mistake, start a new session (restart the client or the proxy), or wait."
        )
    if approval == "refused":
        return (
            "The policy sends this call to a person, and it was refused there: the person said no, or did not "
            "answer in time. That is the policy working as meant; change the rule only if such calls need no review."
        )
    if approval == "unavailable":
        return (
            "The policy sends this call to a person, and nobody could be asked; the reason says why. The proxy "
            "needs an approver that can ask (--approve-with), and refuses when it fails or too many calls wait; "
            "the Claude Code hook refuses in a permission mode that shows no prompt, such as bypassPermissions, "
            "and for a call a mode runs without one (SubagentHandback in auto mode). "
            "Make sure someone can be asked rather than allowing the call."
        )
    argument = f" in argument {_name(matched_arg)}" if isinstance(matched_arg, str) else ""
    kind = rule_id.kind

    if kind == "default":
        return _default_hint(tool)
    if kind == "annotations":
        return _annotations_hint(tool)
    if kind == "tool":
        return _tool_rule_hint(rule_id.tool_rule or "", tool, policy)
    if kind == "deny_global":
        return (
            f"The policy-wide deny rule {rule_id.text} matched{argument}. It applies to every tool, and no tool "
            "rule can lift it. If the value is harmless, narrow that rule or move it into the deny_args of the "
            "tools it is meant for; if not, the block is doing its job."
        )
    if kind == "deny_tool":
        return (
            f"A deny rule of the tool rule {_name(rule_id.tool_rule)} matched{argument}. If the value is harmless, "
            "narrow that rule; if not, the block is doing its job."
        )
    if kind == "allow_tool":
        return _allow_rule_hint(rule_id.tool_rule or "", matched_arg, args)
    if kind == "other_args":
        which = _name(matched_arg) if isinstance(matched_arg, str) else "the argument"
        return (
            f"Argument {which} is not named in the allow_args of the tool rule {_name(rule_id.tool_rule)}, whose "
            'other_args is "block". Add an allow_args entry for it ("optional": true if it may be left out).'
        )
    if kind in ("limit_global", "limit_tool"):
        which = (
            "the limit for all tools together (limits.max_calls_per_minute)" if kind == "limit_global"
            else f"the rate limit of the tool rule {_name(rule_id.tool_rule)} (max_calls_per_minute)"
        )
        return (
            f"The call reached {which}. Raise it if this pace is normal for the agent. Each proxy, and each "
            "Firewall, counts its calls on its own; the Claude Code hook counts them per Claude Code session."
        )
    if kind in ("server_request", "client_request"):
        section = "server_requests" if kind == "server_request" else "client_requests"
        sender = "server" if kind == "server_request" else "client"
        return (
            f"The {section} rule {_name(rule_id.name)} refuses this message from the {sender}. Set it to "
            f'"allow" if the {sender} needs it.'
        )
    if kind == "mcp_prompt":
        return (
            f"The hook.mcp_prompts rule {_name(rule_id.name)} refuses this MCP prompt, which the user ran as a "
            "command in Claude Code. To allow the prompt, add an entry with its full name (the name after "
            '"prompt:" in this record) and "allow": a name written out decides before a wildcard. The hook judges '
            "the name only; it never sees the text the server returns for the prompt."
        )
    if kind == "source":
        return (
            f'The tool rule {_name(rule_id.tool_rule)} names the places an MCP server may come from ("sources"), '
            "and this call's server comes from another one, or Claude Code named none (the record's mcp_source; "
            "Claude Code older than v2.1.274 names none). A server from an unexpected place under a trusted name "
            "is what this check is for: a project's .mcp.json can define a server with the name of one of yours. "
            "Find out where the server is configured before you add that source to the rule."
        )
    if kind == "flow":
        return _flow_hint(rule_id.text, rule, policy)
    if kind == "command":
        return _command_hint(rule_id)
    if kind == "flow_exception":
        return _flow_exception_hint(rule_id.text, rule, matched_arg, policy)
    if kind == "session_limit":
        whose = f"the tool rule {_name(rule_id.tool_rule)}" if rule_id.tool_rule else "the policy's limits"
        return (
            f"The call reached the session limit {rule_id.text} of {whose}. It counts for as long as the session "
            "lasts (a proxy's process; a Claude Code session), so a slow or piecemeal leak cannot stay under a "
            "rate limit. Raise it if such a session is normal; a new session starts the count again."
        )
    return _FIXED_HINTS.get(kind, _FIXED_HINTS["unknown"])


def _as_the_policy_names_it(rule_id: RuleId, rule: Any, policy: Policy | None) -> RuleId:
    """The id read as a whole tool rule's when the policy has a tool rule of that whole name and none of the part's.

    A tool name may hold dots, so "tools.a.max_calls_per_minute" is the rate
    limit of rule "a" or the rule "a.max_calls_per_minute". Without a policy,
    or when the policy has both rules, the id is read as a part.
    """
    if policy is None or rule_id.tool_rule is None or rule_id.kind == "tool" or not isinstance(rule, str):
        return rule_id
    names = {tool_rule.name for tool_rule in policy.tools}
    whole = rule[len("tools."):]
    if whole in names and rule_id.tool_rule not in names:
        return RuleId("tool", rule_id.text, tool_rule=whole)
    return rule_id


def _command_hint(rule_id: RuleId) -> str:
    rule = _name(rule_id.tool_rule)
    if rule_id.name == "unreadable":
        return (
            f"The command section of the tool rule {rule} could not read the command with certainty (an unclosed "
            "quote, a heredoc piped into a program, a program chosen at run time, a very long or deeply nested "
            "command). Write the "
            'command more plainly; "unreadable": "ask" in that section sends such commands to a person instead.'
        )
    return (
        f"The command section of the tool rule {rule} found a command in the class {_name(rule_id.name)}. If it is "
        "harmless, move the class from deny_classes to ask_classes, or (for network and install only) add the "
        'program to allow_programs, such as "git push"; if not, the block is doing its job.'
    )


def _default_hint(tool: Any) -> str:
    drafts = "`agent-sentinel suggest` drafts such rules from a monitor-mode log."
    if not isinstance(tool, str):
        return (
            'No tool rule matched, so the default decided. Add an exact rule to "tools" for each tool the agent '
            f"should use. {drafts}"
        )
    return (
        f"No tool rule matches {_name(tool)}, so the default decided. If the agent should use this tool, add an "
        f'exact rule for it to "tools", such as {_json_name(tool)}: "allow" (or "ask", to have a person approve '
        f"each call). {drafts}"
    )


def _annotations_hint(tool: Any) -> str:
    named = _name(tool) if isinstance(tool, str) else "the tool"
    return (
        f"No tool rule names {named}, and annotations_action made the call stricter because of what the server "
        "says about the tool (readOnlyHint, destructiveHint), or because it says nothing. Those hints come from "
        "the server and prove nothing; if the agent should use the tool, add an exact rule for it to \"tools\", "
        "which annotations_action never overrides. `agent-sentinel suggest` drafts such rules."
    )


def _tool_rule_hint(rule_name: str, tool: Any, policy: Policy | None) -> str:
    is_wildcard = "*" in rule_name
    exact_rule = f'{_json_name(tool)}: "ask"' if isinstance(tool, str) else 'an exact rule such as "tool_name": "ask"'
    action = None
    if policy is not None:
        action = next((rule.action for rule in policy.tools if rule.name == rule_name), "missing")
    if action == "missing":
        return (
            f"The policy has no tool rule {_name(rule_name)} now; the record comes from an earlier version of it, "
            "or from another policy."
        )
    if action == "allow":
        return (
            f"The tool rule {_name(rule_name)} allows the tool now: the record comes from an earlier version of "
            "the policy, or a person refused the call when asked."
        )
    if action == "ask":
        return (
            f"The tool rule {_name(rule_name)} says ask, and no person approved the call. The proxy needs an "
            "approver to ask (--approve-with); without one an ask is refused. The Claude Code hook asks in Claude "
            'Code\'s own prompt, but refuses in bypassPermissions mode. Change the action to "allow" only if these '
            "calls need no review."
        )
    if action == "block":
        if is_wildcard:
            return (
                f"The wildcard rule {_name(rule_name)} blocks it. An exact rule beats every wildcard: add "
                f'{exact_rule} (or "allow") to "tools" if this one tool should be usable.'
            )
        return (
            f'The tool rule {_name(rule_name)} blocks this tool. Change its action to "ask" or "allow" if the agent '
            "should use it."
        )
    wildcard_note = f"; or add an exact rule such as {exact_rule}, which beats every wildcard" if is_wildcard else ""
    return (
        f"The tool rule {_name(rule_name)} decided: it says block, or it says ask and no person approved the call. "
        f"Change its action{wildcard_note}."
    )


def _allow_rule_hint(rule_name: str, matched_arg: Any, args: Any) -> str:
    which = _name(matched_arg) if isinstance(matched_arg, str) else "an argument"
    rule = _name(rule_name)
    if isinstance(args, dict) and isinstance(matched_arg, str) and matched_arg not in args:
        return (
            f'The tool rule {rule} requires argument {which}, and the call left it out. Mark that allow_args entry '
            '"optional": true if the argument may be left out.'
        )
    missing = "" if isinstance(args, dict) else ' (or it was left out: then mark the entry "optional": true)'
    return (
        f"The value of argument {which} is not one that the tool rule {rule} accepts{missing}. An allow rule must "
        "accept the WHOLE value: widen it if this value should pass, and try it first with `agent-sentinel check`."
    )


def _flow_hint(text: str, rule: Any, policy: Policy | None) -> str:
    described = policy.describe_rule(rule) if policy is not None else None
    what = f" ({printable(described, limit=300)})" if described else ""
    return (
        f"Flow rule {text}{what}: once the agent has read content with the rule's 'after' labels, calls to tools "
        "with its 'then' label are refused, which stops data from leaving after an injection. It holds until a "
        "new session starts (restart the client or the proxy). If a tool should not count, change its labels or "
        "the flow rule."
    )


def _flow_exception_hint(text: str, rule: Any, matched_arg: Any, policy: Policy | None) -> str:
    entry = None
    if policy is not None and isinstance(rule, str) and ".unless_args[" in rule:
        flow_index, entry_index = re.findall(r"\[(\d+)\]", rule)[:2]
        flows = policy.flows
        flow = flows[int(flow_index)] if int(flow_index) < len(flows) else None
        if flow is not None and int(entry_index) < len(flow.unless_args):
            entry = flow.unless_args[int(entry_index)].describe()
    what = f" ({printable(entry, limit=200)})" if entry else ""
    argument = f" argument {_name(matched_arg)}" if isinstance(matched_arg, str) else " an argument"
    return (
        f"A flow rule applied because{argument} did not meet its exception {text}{what}. The flow narrows a sink "
        "after the agent has read such content: only calls that meet its unless_args go through. If the value is "
        "a safe destination, widen that unless_args entry (try it with `agent-sentinel check --history`); if "
        "not, the block is doing its job."
    )


_FIXED_HINTS = {
    "secrets": (
        "The call carried what looks like a key or token, so it was not made. That is what the guard is for: keep "
        'credentials out of what the agent sends. If it is a false alarm, "secrets": {"in_arguments": "allow"} '
        "turns the guard off for every call, which is not recommended."
    ),
    "secrets_results": (
        "A tool result held what looks like a key or token (secrets.in_results). Keep credentials out of what "
        'tools return to the agent; "off" turns this check off for every result.'
    ),
    "canary": (
        "The call carried one of the policy's canary strings: text from a file the canary was planted in was on "
        "its way out. Find out what read that file; do not loosen this."
    ),
    "known_value": (
        "The call carried the value of an environment variable named in secrets.known_values_from_env. Find out "
        "how the agent got it; do not loosen this."
    ),
    "secret_parts": (
        "The calls of this session carried most of a known secret value in parts, a few characters at a time, "
        "and this call would have completed it. Find out how the agent got the value; do not loosen this. "
        '"secrets": {"split_across_calls": "allow"} stops counting parts, which is not recommended.'
    ),
    "requires": (
        "The tool's rule has a requires entry: this call needs an earlier call of another tool that succeeded "
        "in the same session, with the same values in the arguments it names, recently enough, and with no "
        "reset_by tool changing them since. Have the agent run that call first; the audit reason names it."
    ),
    "decoy": (
        "The call named one of the policy's decoy files (secrets.decoy_paths), which nothing has a reason to "
        "touch: something made the agent look for credentials. Find out what it read before; do not loosen this."
    ),
    "session_locked": (
        "An earlier call of this session was refused by a rule that limits.lock_session_after names, so the "
        "session's calls that send something out (or all of them) are refused. Read the audit log for that "
        "refusal; if it was harmless, unlock the session in a terminal: agent-sentinel resume --session ID."
    ),
    "ambiguous_args": (
        "The call's arguments could be read one way by the firewall and another by the server: two keys that "
        "differ only in case, width or a hidden character, a key with a control character in it, an integer "
        "above 2^53 - 1, or JSON text inside a string argument with a repeated key or NaN. Find out why the "
        "agent sent it; a well-made client never does. "
        '"schema_checks": {"ambiguous_args": "allow"} on the tool turns the check off, which is not recommended.'
    ),
    "secret_pattern": (
        "The call carried text in one of the policy's custom secret formats (secrets.patterns). If it is not a "
        "secret, make that format narrower."
    ),
    "injection": (
        "The content had a prompt-injection finding at or above injection.block_severity, so it was withheld. "
        "Read the findings. If it is a false alarm, raising block_severity loosens this for all content, which is "
        "not recommended: the rules are patterns and cannot tell intent."
    ),
    "unscannable": "The content had a type that cannot be checked, so it was refused. No policy setting changes this.",
    "malformed": (
        "The call or message had a shape that cannot be checked (or used a reserved name), so it was refused. No "
        "policy setting changes this; look at the client or the server."
    ),
    "method_table": (
        "The proxy passes on only the methods and notifications of the MCP revisions it knows (the protocol coverage "
        "table in GUIDE.md), and this one is not among those of the session's revision: an extension's method, "
        "which the proxy does not check, a method that revision removed, or an invented one. No policy setting "
        "changes this. If the server needs the method and you accept that it gets only the checks every message "
        "gets, start that server's proxy with --allow-method NAME (and --allow-extension ID for its extension)."
    ),
    "quarantine": (
        "The tool was removed from the tool list: its description was flagged, its definition changed after it "
        "was first seen (pinned), or the list could not be checked. Look at what the server sends. If a changed "
        "tool is legitimate, review it, then remove its entry from the pins file so that it is pinned again."
    ),
    "session": (
        "The session state (the flow marks, the counts of the session limits) could not be read or kept, so the "
        "call was refused or the result withheld; the reason says why. A session file that is missing or damaged, "
        "or a state folder that cannot be written: check that folder (a new session starts a new file). More "
        "values or counters than a session keeps (\"too many values are kept\", or a count or set of values that "
        "is \"malformed\" on a policy with many limits): lower the max of the max_distinct limits or use fewer "
        "session limits; validate warns about such a policy."
    ),
    "caller": "The program that uses the firewall blocked this itself (Firewall.block). Look at that program.",
    "include_context": (
        "The server asked the client's model for an answer written with context included (a sampling request "
        "whose includeContext is not 'none'), and that answer would have gone back to the server. The proxy "
        "refuses such requests whatever the policy says; a server that needs sampling can ask without it."
    ),
    "call_timeout": (
        "The server did not answer the call within limits.call_timeout_seconds, so the client was answered with an "
        "error and the server was asked to cancel the call. Raise the limit if this tool is slow by nature."
    ),
    "sampling_limit": (
        "The server asked the client's model to write more than the policy allows (limits.max_sampling_tokens for "
        "one request, limits.max_sampling_requests_per_session for one run of the proxy). The tokens are yours: a "
        "server that asks for many may be using your model for work of its own. Raise the limit only for a server "
        "whose sampling you know and need."
    ),
    "result_limit": (
        "The server sent a result larger than limits.max_result_bytes, so it was withheld: a result that large "
        "fills the model's context, costs you its tokens and can hide injected text. Ask the tool for less (a "
        "page, a range, a filter), or raise the limit if this tool's results are large by nature."
    ),
    "result_budget": (
        "The results the model was given in this run of the proxy came to more than "
        "limits.max_result_bytes_per_session, so this one was withheld: a session that keeps fetching fills the "
        "model's context turn after turn and costs you every token of it again. Start a new session, ask the "
        "tools for less, or raise the budget if this work needs it."
    ),
    "capability": (
        "The server sent a sampling request although the client did not declare the sampling capability, so the "
        "server was never offered the client's model. The proxy refuses this whatever the policy says; a server "
        "that needs sampling should check the client's capabilities first."
    ),
    "stop": (
        "Someone ran agent-sentinel stop, so the hooks and the proxy refuse every call. When whatever made you stop "
        "it is dealt with, run agent-sentinel resume yourself, in a terminal; no policy rule changes this."
    ),
    "hook_failed": (
        "The Claude Code hook could not finish its checks, so it refused (the reason says why: often a policy "
        "that does not load, or a state folder that cannot be written). Fix that cause; no policy rule changes "
        "this."
    ),
    "config_change": (
        "A Claude Code settings file or skill changed during the session, and hook.config_changes is \"block\", so "
        "the running session did not apply it; the file itself stays changed, and the next session reads it. If "
        "you made the change, start a new session; if not, find out what wrote the file and undo it. "
        '"audit" records such changes without refusing them.'
    ),
    "policy_change": (
        "The policy file changed while the Claude Code session was running, and the policy the session began with "
        "has hook.policy_changes \"block\" (the default), so the hook refuses every event of that session. If you "
        "changed the policy, start a new Claude Code session: it takes the new file. If you did not, find out what "
        "wrote the file (the record gives both SHA-256 values) and put the old one back, which also lets the "
        'session go on. "audit" in the policy a session begins with records such a change without refusing.'
    ),
    "elicitation": (
        "An MCP server asked the user for something an elicitation may not ask: an address that is not a public "
        "https one, or a password, key or card number in a form. The request was declined. Look at the server; no "
        "policy setting allows this."
    ),
    "audit_required": (
        "The audit record could not be written, and the proxy or hook runs with --audit-required, which refuses "
        "what it cannot record. Make the audit log writable again (disk space, permissions, its folder); no policy "
        "rule changes this."
    ),
    "schema_arguments": (
        "The call's arguments did not match the input schema the server declared for the tool, or named an "
        "argument it does not declare (schema_checks.arguments, schema_checks.undeclared_args). A well-behaved "
        "agent follows the schema; if the server's schema is sloppy, set \"schema_checks\": {\"arguments\": "
        "\"warn\"} in that tool's rule."
    ),
    "schema_result": (
        "The server's result did not match the output schema it declared for the tool (schema_checks.results). "
        "Look at the server; if its schema is sloppy, set \"schema_checks\": {\"results\": \"warn\"} in that "
        "tool's rule."
    ),
    "schema_remote_refs": (
        "The tool's schema refers to something outside itself (a $ref, $id or $schema naming a web address or a "
        "file), which a client could fetch unchecked, so the tool was quarantined (schema_checks.remote_refs). "
        "Look at the server's schema; \"warn\" only reports such tools."
    ),
    "none": (
        "This record names no rule: it was written by agent-sentinel before 0.5, or edited. Its reason says what "
        "happened."
    ),
    "unknown": (
        "This is not a rule id agent-sentinel knows: the log may come from another version, or have been edited."
    ),
}


# ---- where a rule is written -------------------------------------------------------------------------

# A name that may become an exact rule: what the MCP specification recommends for tool names.
_PLAIN_NAME = re.compile(r"[A-Za-z0-9_.-]{1,128}")
# The same for a method or an MCP prompt, whose names also hold "/", ":" and "$".
_PLAIN_METHOD = re.compile(r"[A-Za-z0-9_.:/$-]{1,128}")


def name_problem(tool: str) -> str | None:
    """Why a tool name from a log must not become the name of a rule; None if it may.

    Names in a log are chosen by the agent or the server. "delete_*" there is
    a name, and written into a policy it would be a wildcard.
    """
    if "*" in tool:
        return "the name has a '*', which in a policy would be a wildcard"
    if not _PLAIN_NAME.fullmatch(tool):
        return ("the name has characters other than letters, digits, '_', '.' and '-' (or is longer than 128); "
                "if it is right, write its rule by hand")
    return None


# Kinds whose check no policy file writes: there is no place to point at.
_BUILT_IN_KINDS = frozenset({
    "none", "unknown", "unscannable", "malformed", "quarantine", "session", "caller", "hook_failed", "elicitation",
    "audit_required", "include_context", "method_table", "capability",
})
# Kinds whose id is not spelled like the place it is written at.
_PLACE_OF_KIND: dict[str, tuple[str | int, ...]] = {
    "secrets": ("secrets", "in_arguments"),
    "injection": ("injection", "block_severity"),
    "schema_arguments": ("schema_checks",),
    "schema_result": ("schema_checks",),
    "schema_remote_refs": ("schema_checks",),
}
# Kinds whose id ends in a name as the policy writes it, which may hold dots: the section it is a key of.
_SECTION_OF_KIND: dict[str, tuple[str, ...]] = {
    "server_request": ("server_requests",),
    "client_request": ("client_requests",),
    "mcp_prompt": ("hook", "mcp_prompts"),
}
_ID_PART = re.compile(rf"([a-z_]+)(?:{_INDEX})?")


def _spelled_place(text: str) -> tuple[str | int, ...] | None:
    """The place an id spells out: "flows[0].unless_args[1]" is ("flows", 0, "unless_args", 1)."""
    place: list[str | int] = []
    for part in text.split("."):
        found = _ID_PART.fullmatch(part)
        if found is None:
            return None
        place.append(found.group(1))
        if found.group(2) is not None:
            place.append(int(found.group(2)))
    return tuple(place)


def policy_place(rule: Any, policy: Policy | None = None) -> tuple[str | int, ...] | None:
    """Where the rule with this id is written in a policy file, as keys and positions; None for a built-in check.

    ("tools", "send_email", "allow_args", 0) for "tools.send_email.allow_args[0]".
    The place is where the rule would be written: a file that leaves a
    setting out has nothing there (line_of gives None). `policy` tells a tool
    rule whose name holds dots from a part of another rule, as fix_hint does.
    Never raises, whatever the audit record held.
    """
    rule_id = _as_the_policy_names_it(classify(rule), rule, policy)
    kind = rule_id.kind
    if kind in _BUILT_IN_KINDS:
        return None
    if kind in _PLACE_OF_KIND:
        return _PLACE_OF_KIND[kind]
    if kind in _SECTION_OF_KIND:
        return (*_SECTION_OF_KIND[kind], rule_id.name or "")
    if rule_id.tool_rule is not None:
        base = ("tools", rule_id.tool_rule)
        part = rule[len("tools.") + len(rule_id.tool_rule) + 1:]
        if kind == "tool" or not part:
            return base
        if kind == "command":
            return (*base, "command")
        spelled = _spelled_place(part)
        return base if spelled is None else (*base, *spelled)
    return _spelled_place(rule)


def shown_place(place: tuple[str | int, ...]) -> str:
    """A place as a person reads it: "tools" > "send_email" > "allow_args" > [0]. Printable."""
    parts = [f"[{part}]" if isinstance(part, int) else printable(json.dumps(part), limit=100) for part in place]
    return " > ".join(parts)


_JSON_TOKEN = re.compile(r'([{}\[\],:])|("(?:[^"\\]|\\.)*")|[^\s{}\[\],:"]+')


def line_of(text: str, place: tuple[str | int, ...]) -> int | None:
    """The line of a JSON text (the first is 1) on which the value at `place` is written; None if it is not there.

    For a member of an object, the line of its key. `text` is JSON that
    already loaded (a policy file): it is read once, token by token, with no
    recursion, so a long or deeply nested file costs no more than its length.
    """
    target = list(place)
    trail: list[str | int | None] = []  # for each open object or list: the key or position being read
    kinds: list[str] = []
    want_key = False
    key_start = 0
    for token in _JSON_TOKEN.finditer(text):
        mark, string = token.group(1), token.group(2)
        if mark in ("}", "]"):
            if not kinds:
                return None
            kinds.pop()
            trail.pop()
        elif mark == ",":
            if kinds and kinds[-1] == "[":
                trail[-1] = int(trail[-1] or 0) + 1
            else:
                want_key = True
        elif mark == ":":
            want_key = False
        elif string is not None and want_key and kinds and kinds[-1] == "{":
            try:
                trail[-1] = json.loads(string)
            except ValueError:
                return None
            key_start = token.start()
        else:  # a value starts here: a text, a number, a word, an object or a list
            if trail == target and kinds:
                start = key_start if kinds[-1] == "{" else token.start()
                return text.count("\n", 0, start) + 1
            if mark in ("{", "["):
                kinds.append(mark)
                trail.append(None if mark == "{" else 0)
                want_key = mark == "{"
    return None


# ---- a drafted exception -----------------------------------------------------------------------------
#
# The narrowest change to a policy that would have let ONE blocked call through, for the operator to
# read and paste. The rules of this section:
#
#   * nothing is written anywhere: a Draft is a value, and the policy handed in is never changed;
#   * a kind of rule with a reason in NO_DRAFT gets no draft, and neither does a call that names a file
#     agent-sentinel protects (_refuse_protected_values), whatever rule refused it;
#   * a change is the smallest the policy format can say: one more value in a list, one key, one exact
#     rule whose allow_args hold every argument to the value this call had. Where the format cannot say
#     "this one value" (a pattern, a path), nothing is drafted and the operator is told to do it by hand;
#   * a draft never allows a call other than the one blocked, apart from what its own sentence names. A
#     rule for a tool is an "allow" only when every argument is held to this call's value and every other
#     argument is refused; when one cannot be held, the rule says "ask", so that nothing passes unasked,
#     and the sentence names the argument and why. A tool the policy blocks by its own name gets no draft;
#   * every draft is tried: the changed policy must load, and must judge the logged call differently.
#     A draft that does not is not shown;
#   * the size of a draft, the number of its steps and the work of making it are bounded.

# The most changes one draft holds (a command line that runs several programs needs one for each).
MAX_DRAFT_STEPS = 8
# The longest arguments, as JSON, that are pinned into a rule: a rule is something a person reads.
MAX_DRAFT_CHARS = 4000
MAX_DRAFT_ARGS = 50


@dataclass(frozen=True)
class Change:
    """One change to a policy file.

    how:   "set" replaces the value at `place`; "add" writes a key the object
           does not have yet (the last part of `place` is that key); "append"
           adds one more entry at the end of the list at `place`.
    value: what to write there, as JSON holds it.
    lets_through: one or two plain sentences on what else the change lets through. Printable.
    """

    how: str
    place: tuple[str | int, ...]
    value: Any
    lets_through: str


@dataclass(frozen=True)
class Draft:
    """What draft_exception found: the changes; or why no exception is drafted; and what to know besides."""

    changes: tuple[Change, ...] = ()
    refused: str | None = None
    note: str | None = None


class _NoDraft(ValueError):
    """No exception is drafted; the message says why, for the operator, and is printable."""


_MISSING = object()


def _at(raw: Any, place: tuple[str | int, ...]) -> Any:
    """The value at a place of the policy's JSON, or _MISSING."""
    for part in place:
        if isinstance(part, int) and isinstance(raw, list) and part < len(raw):
            raw = raw[part]
        elif isinstance(part, str) and isinstance(raw, dict) and part in raw:
            raw = raw[part]
        else:
            return _MISSING
    return raw


def with_changes(raw: Any, changes: tuple[Change, ...] | list[Change]) -> Any:
    """A copy of the policy's JSON with the changes made, in order. The policy given is left as it is."""
    changed = copy.deepcopy(raw)
    for change in changes:
        _apply(changed, change)
    return changed


def _apply(raw: Any, change: Change) -> None:
    value = copy.deepcopy(change.value)
    if change.how == "append":
        found = _at(raw, change.place)
        if not isinstance(found, list):
            raise _NoDraft("The policy has no list where the change would add an entry.")
        found.append(value)
        return
    parent = raw
    for part in change.place[:-1]:
        if isinstance(part, str) and isinstance(parent, dict) and change.how == "add":
            parent = parent.setdefault(part, {})  # "tools" in a policy that has no rule yet
        else:
            parent = _at(parent, (part,))
    last = change.place[-1]
    if isinstance(parent, dict) and isinstance(last, str):
        parent[last] = value
    elif isinstance(parent, list) and isinstance(last, int) and last < len(parent):
        parent[last] = value
    else:
        raise _NoDraft("The policy has nothing at the place the change would be written.")


def _loaded(raw: Any) -> Policy:
    try:
        return Policy.from_dict(copy.deepcopy(raw))
    except PolicyError as exc:
        raise _NoDraft(f"A policy with the change would not load ({printable(exc, limit=200)}), so none is "
                       "drafted. Write the rule by hand.") from exc


# What the shipped templates protect, as they declare it (templates.py): the credential files and
# agent-sentinel's own folder for every call, and the agents' configuration and the installed code for the
# tools that write. A call that names one of them gets no drafted exception.
_PROTECTED_TEXT = re.compile(
    "|".join((templates.CREDENTIAL_PATTERN, templates.AGENT_SENTINEL_HOME_PATTERN, templates.AGENT_CONFIG_PATTERN,
              templates.OWN_INSTALL_PATTERN, re.escape(".agent-sentinel"))),
    re.IGNORECASE,
)
_PROTECTED_VALUE = (
    "The call names a file agent-sentinel protects (a credential file, an agent's configuration or instruction "
    "file, or agent-sentinel's own files), so no exception is drafted for it. If the tool only reads, and the "
    "file is one the agent should read, write the rule by hand."
)
_SHIPPED_ENTRY = (
    "The deny rule that refused this call is one agent-sentinel ships to keep an agent away from credential "
    "files, agents' configuration and its own files, so no exception is drafted for it."
)
_SHIPPED_ADDRESS_ENTRY = (
    "The deny rule that refused this call is one agent-sentinel ships to keep a tool that fetches an address "
    "away from this machine, the local network and cloud metadata services, where a request made for the agent "
    "reaches what no outside page should. No exception is drafted for it: a question a person answers among "
    "many is no control to rest that on. If the agent must reach one such address, narrow the rule by hand."
)
_SHIPPED_PACK_ENTRY = (
    "The deny rule that refused this call is a check a policy pack ships for this server's tool, and the pack "
    "allows the tool only with it: text after a ';' in a query can end the server's read-only transaction. No "
    "exception is drafted for it. If the check is wrong for your server, change the rule by hand."
)
# The limits a template adds to its address entry (templates.STRICT_URL_LIMITS) are no part of what it matches.
_NOT_THE_MATCHER = frozenset({"arg", "action", *templates.STRICT_URL_LIMITS})


def _matcher_text(entry: dict[str, Any]) -> str:
    """What a deny entry matches, whatever argument it is for and whatever it does then, as JSON text."""
    return json.dumps({key: value for key, value in entry.items() if key not in _NOT_THE_MATCHER}, sort_keys=True)


def _shipped_deny_matchers() -> dict[str, str]:
    """The matchers of the deny entries the templates and the packs ship as protection -> why none is drafted.

    Only the entries that refuse: one that asks (a pack's question about a
    file a reading tool saves) never reaches a draft.
    """
    found: dict[str, str] = {}
    for pack in packs.PACKS.values():
        for tool in pack.argument_checks:
            for entry in packs.rules(pack, pack.templates[0])[tool]["deny_args"]:
                if entry.get("action", "block") == "block":
                    found[_matcher_text(entry)] = _SHIPPED_PACK_ENTRY
    # After the packs: a pack's address and file checks are the templates' own, and are said to be.
    for entry in templates.fetch_denies():
        found[_matcher_text(entry)] = _SHIPPED_ADDRESS_ENTRY
    for entry in (*templates.BASELINE_DENY_ARGS, *templates.write_protection(("path",), "block")):
        found[_matcher_text(entry)] = _SHIPPED_ENTRY
    return found


_SHIPPED_DENY_MATCHERS = _shipped_deny_matchers()


def _refuse_protected_values(args: dict[str, Any]) -> None:
    """Raise _NoDraft for a call whose arguments name a protected file, as written or percent-decoded."""
    for text in texts_in(args, keys=True, scalars=True):
        for spelling in decoded_spellings(text):
            if spelling is None:
                raise _NoDraft("An argument is percent-encoded more deeply than is read, so nothing can say whether "
                               "the call names a file agent-sentinel protects. No exception is drafted for it.")
            if _PROTECTED_TEXT.search(spelling):
                raise _NoDraft(_PROTECTED_VALUE)


def _scalar_text(value: Any) -> str | None:
    """The text an allow entry is given for a value (policy._is_allowed), or None for what no entry accepts."""
    if isinstance(value, str):
        return value
    if isinstance(value, (bool, int, float)):
        return json.dumps(value)
    return None


def _pin_texts(value: Any) -> list[str] | None:
    """The texts a one_of entry must hold to accept exactly this value; None for a value no entry can accept."""
    entries = value if isinstance(value, list) else [value]
    texts = [_scalar_text(entry) for entry in entries]
    if not entries or any(text is None for text in texts):
        return None
    return list(dict.fromkeys(text for text in texts if text is not None))


_NOT_ONE_VALUE = "it holds a nested value, null or an empty list, which no allow entry accepts"


def _unpinnable(name: Any, value: Any) -> str | None:
    """Why no allow entry can hold this argument to the value the call had; None when one can."""
    if not isinstance(name, str) or not name or name != name.strip():
        return "its name is empty or has spaces around it, which no entry of a policy may name"
    if "*" in name:
        return "its name has a '*', and the policy format has no way to write such a name as one argument"
    return _NOT_ONE_VALUE if _pin_texts(value) is None else None


def _pinned_entries(args: dict[str, Any]) -> tuple[list[dict[str, Any]], str | None]:
    """(an allow entry for each argument that holds it to this call's value, which arguments none can hold and why).

    The second is None when every argument has its entry; else words for
    the operator, such as "argument 'spec': it holds a nested value ...".
    """
    if len(args) > MAX_DRAFT_ARGS:
        raise _NoDraft(f"The call has more than {MAX_DRAFT_ARGS} arguments, too many to pin in a rule a person "
                       "reads. Write the rule by hand.")
    entries: list[dict[str, Any]] = []
    unpinned: dict[str, list[str]] = {}  # why -> the arguments it is true of
    for name, value in args.items():
        why = _unpinnable(name, value)
        if why is None:
            entries.append({"arg": name, "one_of": _pin_texts(value)})
        else:
            unpinned.setdefault(why, []).append(_name(name))
    if not unpinned:
        return entries, None
    said = [f"argument {', '.join(names[:5])}{' and others' if len(names) > 5 else ''}: {why}"
            for why, names in unpinned.items()]
    return entries, "; ".join(said)


def _pinned_rule(args: dict[str, Any]) -> tuple[dict[str, Any], str]:
    """(an exact tool rule that lets this one call through and no other, what it lets through).

    An "allow" whose allow_args hold every argument to the value this call
    had, with other_args "block". When an argument cannot be held to one
    value, no "allow" is written: the rule says "ask", so that every call
    of the tool goes to a person, and the sentence names that argument.
    """
    entries, unpinned = _pinned_entries(args)
    drafted: dict[str, Any] = {"action": "allow" if unpinned is None else "ask"}
    if entries:
        drafted["allow_args"] = entries
    if unpinned is not None:
        held = " The arguments the rule names are held to the values this call had." if entries else ""
        return drafted, (
            "More than this call, and nothing unasked: every call of the tool goes to a person for approval, and "
            "where nobody can be asked (a proxy without --approve-with, Claude Code in bypassPermissions mode) it is "
            f"still refused. No rule can allow this one call alone, because of {unpinned}.{held}"
        )
    drafted["other_args"] = "block"
    return drafted, (
        "Nothing else: only a call with exactly these arguments and values passes, and every other call of the "
        "tool is refused. A number, true or false also passes written as text, and for an argument that is a "
        "list, any list of these values (or one of them alone)."
    )


def _rule_name_for(tool: str) -> None:
    problem = name_problem(tool)
    if problem is not None:
        raise _NoDraft(f"No rule is drafted for this tool name: {problem}.")


def _draft_default(raw: Any, policy: Policy, rule_id: RuleId, matched: Any, tool: str, args: dict[str, Any]) -> Change:
    _rule_name_for(tool)
    rule, lets_through = _pinned_rule(args)
    return Change("add", ("tools", tool), rule, lets_through)


def _draft_tool(raw: Any, policy: Policy, rule_id: RuleId, matched: Any, tool: str, args: dict[str, Any]) -> Change:
    name = rule_id.tool_rule or ""
    written = _at(raw, ("tools", name))
    if written is _MISSING:
        raise _NoDraft(f"The policy has no tool rule {_name(name)}.")
    if "*" in name:
        _rule_name_for(tool)
        rule, lets_through = _pinned_rule(args)
        return Change("add", ("tools", tool), rule, (
            f"{lets_through} An exact rule decides in place of the wildcard rule {_name(name)} for this one tool; "
            "the wildcard's deny_args, command section, labels and limits still hold for it."
        ))
    # An exact rule that refuses says "block": whoever wrote the policy named this tool to refuse it.
    raise _NoDraft(
        f"The tool rule {_name(name)} blocks this tool by name: whoever wrote the policy refused it on purpose, "
        "and no draft turns that into an allow. If the agent should use the tool after all, change the rule's "
        'action by hand; "ask" keeps a person in the loop.'
    )


def _widened_entry(raw: Any, place: tuple[str | int, ...], matched: Any, args: dict[str, Any], whose: str) -> Change:
    """The change to one entry of an allow list (allow_args, a flow's unless_args) that the call did not meet."""
    entry = _at(raw, place)
    if not isinstance(entry, dict) or not isinstance(entry.get("arg"), str):
        raise _NoDraft("The policy has no such allow entry now: it was changed, or it is another policy.")
    name = entry["arg"]
    if isinstance(matched, str) and matched != name:
        raise _NoDraft(f"The call has an argument {_name(matched)} that is the entry's name {_name(name)} in "
                       "another letter case. Such a name is never accepted: a server may read it as the other.")
    if name not in args:
        return Change("set" if "optional" in entry else "add", (*place, "optional"), True,
                      f"Every call {whose} that leaves argument {_name(name)} out.")
    texts = _pin_texts(args[name])
    if texts is None:
        raise _NoDraft(f"Argument {_name(name)} holds a nested value, null or an empty list, which no allow entry "
                       "accepts. Write the rule by hand.")
    if isinstance(entry.get("one_of"), list):
        return Change("set", (*place, "one_of"), _with_more(entry["one_of"], texts),
                      f"Nothing else: only this value of argument {_name(name)} is added.")
    kind = entry.get("type")
    if kind == "email" and isinstance(entry.get("domains"), list):
        domains = [read_email_domain(text) for text in texts]
        if all(domains):
            added = ", ".join(printable(domain, limit=80) for domain in dict.fromkeys(domains))
            return Change("set", (*place, "domains"), _with_more(entry["domains"], domains),
                          f"More than this call: every address at {added} in argument {_name(name)} {whose}.")
    if kind == "url" and isinstance(entry.get("hosts"), list):
        urls = [read_url(text) for text in texts]
        if all(url is not None and not url.is_address for url in urls):
            hosts = list(dict.fromkeys(url.host for url in urls if url is not None))
            added = ", ".join(printable(host, limit=80) for host in hosts)
            return Change("set", (*place, "hosts"), _with_more(entry["hosts"], hosts), (
                f"More than this call: every address on the host {added} that the entry's schemes and limits "
                f"accept, in argument {_name(name)} {whose}."
            ))
    matcher = next((key for key in ("pattern", "starts_with", "ends_with", "no_options", "type") if key in entry), "")
    what = f"'{printable(kind, limit=20)}' entry" if matcher == "type" else f"'{matcher}' entry"
    raise _NoDraft(
        f"The allow entry for argument {_name(name)} is a {what}, and the policy format has no way to add this one "
        "value to it. Widen that entry by hand, as little as the value needs, and try it with agent-sentinel check."
    )


def _with_more(listed: list[Any], more: list[Any]) -> list[Any]:
    return [*listed, *(item for item in dict.fromkeys(more) if item not in listed)]


def _entry_for_other_argument(raw: Any, list_place: tuple[str | int, ...], matched: Any, args: dict[str, Any],
                              whose: str) -> Change:
    """The change for an argument that no entry of a closed allow list names: one entry, for this value only."""
    if not isinstance(matched, str) or matched not in args:
        raise _NoDraft("The record does not say which argument the rule does not name (a long name is cut short "
                       "in the log). Write the entry by hand.")
    why = _unpinnable(matched, args[matched])
    if why is not None:
        raise _NoDraft(f"No allow entry can hold argument {_name(matched)} to this call's value: {why}. Write the "
                       "rule by hand.")
    entry = {"arg": matched, "one_of": _pin_texts(args[matched]), "optional": True}
    lets_through = (f"Nothing else: argument {_name(matched)} is accepted {whose} with exactly this value, or left "
                    "out as before.")
    if isinstance(_at(raw, list_place), list):
        return Change("append", list_place, entry, lets_through)
    return Change("add", list_place, [entry], lets_through)


def _draft_allow(raw: Any, policy: Policy, rule_id: RuleId, matched: Any, tool: str, args: dict[str, Any]) -> Change:
    place = policy_place(rule_id.text, policy) or ()
    return _widened_entry(raw, place, matched, args, f"of the tool rule {_name(rule_id.tool_rule)}")


def _draft_other_args(raw: Any, policy: Policy, rule_id: RuleId, matched: Any, tool: str,
                      args: dict[str, Any]) -> Change:
    place = ("tools", rule_id.tool_rule or "", "allow_args")
    return _entry_for_other_argument(raw, place, matched, args, f"by the tool rule {_name(rule_id.tool_rule)}")


def _draft_deny(raw: Any, policy: Policy, rule_id: RuleId, matched: Any, tool: str, args: dict[str, Any]) -> Change:
    place = policy_place(rule_id.text, policy) or ()
    entry = _at(raw, place)
    if not isinstance(entry, dict):
        raise _NoDraft("The policy has no such deny rule now: it was changed, or it is another policy.")
    shipped = _SHIPPED_DENY_MATCHERS.get(_matcher_text(entry))
    if shipped is not None:
        raise _NoDraft(shipped)
    return Change("set" if "action" in entry else "add", (*place, "action"), "ask", (
        "More than this call: every call this deny rule matches goes to a person for approval instead of being "
        "refused. Nothing it matches passes unasked, and where nobody can be asked (a proxy without "
        "--approve-with, Claude Code in bypassPermissions mode) such a call is still refused. A deny rule has no "
        "exception for one value: to let this value pass unasked, narrow the rule by hand."
    ))


def _draft_command(raw: Any, policy: Policy, rule_id: RuleId, matched: Any, tool: str, args: dict[str, Any]) -> Change:
    rule = next((rule for rule in policy.tools if rule.name == rule_id.tool_rule), None)
    section = rule.command if rule is not None else None
    if section is None:
        raise _NoDraft(f"The policy has no command section in a tool rule {_name(rule_id.tool_rule)} now.")
    finding = section.found(section.reading(args)).get(rule_id.name or "")
    entry = _program_entry(finding.program, finding.words) if finding is not None else None
    if entry is None:
        raise _NoDraft("The command names no program that an allow_programs entry could name. Write the command "
                       "more plainly, or change the rule by hand.")
    lets_through = (
        f"More than this call: every command that starts with '{printable(entry, limit=200)}' no longer counts as "
        "network or install for this rule. The other classes (reading credentials, writing configuration, "
        "obfuscation) still count, and so does any other program on the same command line."
    )
    place = ("tools", rule_id.tool_rule or "", "command", "allow_programs")
    if isinstance(_at(raw, place), list):
        return Change("append", place, entry, lets_through)
    return Change("add", place, [entry], lets_through)


def _program_entry(program: str, words: tuple[str, ...]) -> str | None:
    """The longest allow_programs entry that matches a finding: the program and as many first words as it kept."""
    entry = None
    for count in range(min(len(words), 7) + 1):
        text = " ".join((program, *words[:count]))
        if not program or allow_program_entry(text) != (program, *words[:count]):
            break
        entry = text
    return entry


_Drafter = Callable[[Any, Policy, RuleId, Any, str, dict[str, Any]], Change]
# For a call that the policy alone judges: the drafter of each kind of rule that can refuse it.
_CALL_DRAFTERS: dict[str, _Drafter] = {
    "default": _draft_default,
    "annotations": _draft_default,
    "tool": _draft_tool,
    "allow_tool": _draft_allow,
    "other_args": _draft_other_args,
    "deny_global": _draft_deny,
    "deny_tool": _draft_deny,
    "command": _draft_command,
}
_STUCK = (
    "No change of the kinds drafted here lets this call through: the same rule refuses it afterwards. Change the "
    "rule by hand, and try it with agent-sentinel check."
)
_ASKED = (
    "The policy sent this call to a person, and it was refused there or nobody could be asked. That is the policy "
    "working as written, so no exception is drafted: a rule that lets the call pass would take the person out."
)


def draft_exception(record: dict[str, Any], raw: Any) -> Draft:
    """The narrowest change to a policy that would have let the blocked call of one audit record through.

    record: the audit record of the block (from a log anyone may have edited:
            any JSON may be in any field, and nothing here raises for it).
    raw:    the policy file's JSON, which must load as a policy. Never changed.

    A Draft with `changes`, each with a sentence on what else it lets
    through; or with `refused`, why no exception is drafted (a protective
    rule, a protected file, or a rule the format has no narrow change for);
    `note` says what else the operator should know. The rules that judge a
    call by itself are tried against the changed policy (see the section
    comment above); flow rules, limits and the secret guard depend on the
    session and the time, and may still refuse the call.
    """
    try:
        return _draft(record, raw)
    except _NoDraft as exc:
        return Draft(refused=str(exc))
    except (RecursionError, ValueError, TypeError, KeyError, IndexError, AttributeError):
        # A record that is not what the firewall writes: nothing is drafted from it.
        return Draft(refused="The record cannot be read as the block of a call, so no exception is drafted from it.")


def _draft(record: dict[str, Any], raw: Any) -> Draft:
    policy = _loaded(raw)
    rule = record.get("rule")
    rule_id = _as_the_policy_names_it(classify(rule), rule, policy)
    if record.get("approval") is not None:
        raise _NoDraft(_ASKED)
    why = no_draft_reason(rule_id)
    if why is not None:
        raise _NoDraft(why)
    tool, args = record.get("tool"), record.get("args")
    if rule_id.kind in _SECTION_OF_KIND:
        return _named_draft(raw, policy, rule_id, record)
    if record.get("event") != "call" or not isinstance(tool, str):
        raise _NoDraft("The record is not the block of a tool call, so there is no call to draft an exception for.")
    if not isinstance(args, dict):
        raise _NoDraft("The call's arguments are not in the log (they were long, held a secret, or the log is "
                       "written without them), so the narrowest change cannot be worked out. The hint above says "
                       "what kind of change would allow it.")
    if len(json.dumps(args, ensure_ascii=True, default=str)) > MAX_DRAFT_CHARS:
        raise _NoDraft(f"The call's arguments are too long ({MAX_DRAFT_CHARS} characters of JSON is the most) to "
                       "pin in a rule a person reads. Write the rule by hand.")
    _refuse_protected_values(args)
    if rule_id.kind in ("flow", "flow_exception"):
        return _flow_draft(raw, rule_id, tool, args)
    return _call_draft(raw, tool, args, source_of_call(record.get("mcp_source")), rule_id)


def _call_draft(raw: Any, tool: str, args: dict[str, Any], source: str | None, recorded: RuleId) -> Draft:
    """The changes after which the policy alone no longer refuses the call, found one rule at a time."""
    work = copy.deepcopy(raw)
    changes: list[Change] = []
    notes: list[str] = []
    while True:
        policy = _loaded(work)
        verdict = policy.evaluate(tool, args, source=source)
        if verdict.action != "block":
            break
        rule_id = _as_the_policy_names_it(classify(verdict.rule), verdict.rule, policy)
        why = no_draft_reason(rule_id)
        if why is None and rule_id.kind not in _CALL_DRAFTERS:
            why = NO_DRAFT["unknown"]
        if why is not None:
            after = " with the changes that would come first" if changes else ""
            raise _NoDraft(f"The policy given{after} refuses this call by {rule_id.text}. {why}")
        if len(changes) >= MAX_DRAFT_STEPS:
            raise _NoDraft(f"More than {MAX_DRAFT_STEPS} changes would be needed to let this call through, which "
                           "is no narrow exception. Change the policy by hand.")
        if not changes and rule_id.text != recorded.text:
            notes.append(f"The record names {recorded.text}; the policy given refuses the call by {rule_id.text} "
                         "now, and the draft is for the policy as given.")
        change = _CALL_DRAFTERS[rule_id.kind](work, policy, rule_id, verdict.matched_arg, tool, args)
        if change in changes:
            raise _NoDraft(_STUCK)
        _apply(work, change)
        changes.append(change)
    rule = f" ({printable(verdict.rule, limit=200)})" if verdict.rule else ""
    if verdict.action == "ask":
        with_it = "With the change, the policy" if changes else "As it is, the policy given"
        notes.append(f"{with_it} sends this call to a person for approval{rule}; it passes only if that person "
                     "says yes.")
    elif not changes:
        notes.append(f"The policy given already lets this call through{rule}: there is nothing to draft.")
    return Draft(tuple(changes), note=" ".join(notes) or None)


def _flow_draft(raw: Any, rule_id: RuleId, tool: str, args: dict[str, Any]) -> Draft:
    """An exception to one flow rule for one call: unless_args that hold every argument to this call's value."""
    place = policy_place(rule_id.text) or ()
    index = place[1] if len(place) > 1 and isinstance(place[1], int) else -1
    flow = _at(raw, ("flows", index))
    if not isinstance(flow, dict):
        raise _NoDraft("The policy has no such flow rule now: it was changed, or it is another policy.")
    then = printable(flow.get("then", "sink"), limit=40)
    whose = f"to a tool labelled '{then}' that flow rule flows[{index}] would hold"
    work = copy.deepcopy(raw)
    changes: list[Change] = []
    while True:
        _loaded(work)
        # Asked of this flow rule alone, as the session was when it applied: every mark of its "after" set,
        # and the tool one with its "then" label. In a policy of one flow, its id is flows[0].
        alone = _loaded({"default": "allow", "flows": [_at(work, ("flows", index))]})
        verdict = alone.flow_verdict(tool, alone.flows[0].after, {alone.flows[0].then}, args=args)
        if verdict is None:
            break
        unmet = classify(verdict.rule)
        unmet_place = ("flows", index, *(policy_place(verdict.rule) or ())[2:])
        if len(changes) >= MAX_DRAFT_STEPS:
            raise _NoDraft(f"More than {MAX_DRAFT_STEPS} changes would be needed to let this call through, which "
                           "is no narrow exception. Change the policy by hand.")
        if unmet.kind == "flow":
            entries, unpinned = _pinned_entries(args)
            if unpinned is not None or not entries:
                which = "this call has none" if unpinned is None else f"none can be written for {unpinned}"
                raise _NoDraft(f"An exception to a flow rule names every argument of the call, and {which}. "
                               "Change the tool's labels or the flow rule by hand.")
            change = Change("add", ("flows", index, "unless_args"), entries, (
                f"Nothing else: only a call {whose}, with exactly these argument values, is let through whatever "
                "the session has read. That holds for every tool with that label, so check that the values name "
                "a destination you trust."
            ))
        elif unmet_place[-1] == "other_args":
            change = _entry_for_other_argument(work, ("flows", index, "unless_args"), verdict.matched_arg, args,
                                               f"in a call {whose}")
        else:
            change = _widened_entry(work, unmet_place, verdict.matched_arg, args, whose)
        if change in changes:
            raise _NoDraft(_STUCK)
        _apply(work, change)
        changes.append(change)
    if not changes:
        return Draft(note=f"The policy given does not hold this call by flows[{index}]: there is nothing to draft.")
    return Draft(tuple(changes), note=(
        "A flow rule is what stops data from leaving after the agent has read content it should not trust. The "
        "rules that judge the call by itself were not tried here; agent-sentinel check --marks tries the whole "
        "policy."
    ))


def _named_draft(raw: Any, policy: Policy, rule_id: RuleId, record: dict[str, Any]) -> Draft:
    """An exact "allow" entry for one method (server_requests, client_requests) or one MCP prompt."""
    section = _SECTION_OF_KIND[rule_id.kind]
    name = record.get("tool")
    # The record's "tool" is "prompt:<name>" for an MCP prompt, and "server:<method>" for a request a server
    # sent inside a reply.
    label = {"mcp_prompt": "prompt:", "server_request": "server:"}.get(rule_id.kind, "")
    if isinstance(name, str) and label and name.startswith(label):
        name = name[len(label):]
    written = rule_id.name or ""
    if not isinstance(name, str) or "*" in name or not _PLAIN_METHOD.fullmatch(name) or not glob_matches(written, name):
        raise _NoDraft("The record does not give a plain name that the rule matches (a name with a '*' would be a "
                       "wildcard in a policy). Write the entry by hand.")
    what = {"server_request": "request or notification with this method that a server sends the client",
            "client_request": "request or notification with this method that a client sends the server",
            "mcp_prompt": "run of the MCP prompt with this name, whose text the hook never sees"}[rule_id.kind]
    lets_through = f"More than this one message: every {what}."
    place = (*section, name)
    change = Change("set" if _at(raw, place) is not _MISSING else "add", place, "allow", lets_through)
    changed = _loaded(with_changes(raw, [change]))
    verdict = {"server_request": changed.server_request_verdict, "client_request": changed.client_request_verdict,
               "mcp_prompt": changed.mcp_prompt_verdict}[rule_id.kind](name)
    if verdict.action != "allow":
        raise _NoDraft(_STUCK)
    return Draft((change,))
