"""Permission policy: which tools an agent may call, and with what arguments.

A policy is loaded from JSON (see policy.example.json) and answers one main
question, `Policy.evaluate(tool, args)`, with a `Verdict` of allow, ask or
block. It also holds the settings the firewall and the proxy read: limits on
calls per minute, the secret guard's settings, flow rules (which look at what
the agent has read earlier in the session, see session.py), which requests
the server may send to the client and which the client may send to the
server, and whether tools the policy blocks are hidden from the tool list.

Loading is strict: an unknown key, a repeated key or a wrong type is an error,
because a slip that is silently ignored leaves a policy weaker than its author
thinks. The error says where the mistake is and, when it can tell, what was
meant (see policy_errors.py). How an argument's value is judged is in
matchers.py.

A verdict carries two texts. `reason` is the full detail, for the audit log
and the human approver. `public` is what the agent may be told. It never says
which rule, wildcard or default produced a refusal, because a hijacked model
would use that to map the policy. It names a refused argument only for a tool
the agent may call (so that it can fix the call), and in the same words
whichever list refused the value.

A verdict also names the rule that decided it, in `rule`, and for a rule
about one argument the argument it matched, in `matched_arg`. Both are for
the audit log and the operator only. A rule is named by where it is written
in the policy file:

    default                              the "default" action
    tools.send_email                     the action of that tool rule (a wildcard keeps its "*": tools.delete_*)
    deny_args[0]                         the first policy-wide deny rule
    tools.read_file.deny_args[1]         a tool rule's deny rule
    tools.send_email.allow_args[0]       a tool rule's allow rule
    tools.send_email.other_args          an argument no allow rule names
    tools.Bash.command.network           a tool rule's command section, by class (or "unreadable")
    tools.send_email.max_calls_per_minute, limits.max_calls_per_minute   rate limits
    tools.send_email.max_calls_per_session, limits.max_calls_per_session  session limits on calls
    tools.send_email.max_distinct[0], limits.max_distinct[0]             session limits on different values
    limits.max_sink_bytes_per_session, limits.max_identical_calls        the other session limits
    limits.max_sampling_tokens, limits.max_sampling_requests_per_session what a server's sampling may ask (proxy)
    limits.max_result_bytes              a result larger than the model should read at once (proxy)
    limits.max_result_bytes_per_session  results past what the model may read in one run (proxy, since 0.44)
    protocol.capability                  a server request for a feature the client did not declare (proxy)
    schema.arguments, schema.result, schema.remote_refs   the proxy's schema_checks (fixed ids, below)
    server_requests.sampling/createMessage
    client_requests.completion/complete
    flows[0]                             the first flow rule
    flows[0].unless_args[1]              the exception of a flow rule that the call did not meet
    flows[0].other_args                  an argument that no unless_args entry of the flow names
    secrets.patterns[0]                  the first custom secret format
    hook.config_changes                  the Claude Code hook refused a change to Claude Code's settings
    hook.policy_changes                  the Claude Code hook refused an event because the policy file
                                         changed during the session
    tools.mcp__github__*.sources         a tool rule's "sources": the call's MCP server does not come from one
                                         of the places the rule trusts (the Claude Code hook)
    hook.mcp_prompts.mcp__docs__*        the Claude Code hook refused an MCP prompt the user ran, by its name

Checks that are not written in the policy have the fixed names below (RULE_*).
"""

from __future__ import annotations

import dataclasses
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Sequence, TypeVar

from . import commands, jsonutil, matchers
from .commands import CommandRule
from .digests import sha256
from .detector import SEVERITY_ORDER
from .matchers import LiteralMatcher, Matcher, PathMatcher, PatternMatcher, decoded_spellings
from .policy_errors import (
    PolicyError,
    choice_message,
    did_you_mean,
    json_error_message,
    listed,
    quoted,
    type_name,
    unicode_error_message,
    unknown_keys_message,
)
from .session import BUILTIN_LABELS, PRIVATE, SINK, UNTRUSTED, Provenance, SessionMarks, argument_values, is_label
from .session import MAX_COUNTERS as SESSION_MAX_COUNTERS
from .session import MAX_DISTINCT_VALUES as SESSION_MAX_VALUES
from .textutil import folded_text, printable, texts_in

ACTIONS = ("allow", "ask", "block")

# In deny_args, this argument name means "any argument, at any depth".
ANY_ARG = "*"

# The one sentence an agent gets for a refusal that comes from a rule's action,
# from the default, or from an "ask". One constant for all three, so the agent
# cannot tell them apart and learns no rule name, wildcard or default.
NOT_PERMITTED = "this call is not permitted by the policy"

# What the agent is told about an argument whose value a deny_args or an
# allow_args entry refuses: the same words for both, and for a policy-wide
# entry as for a tool's own, so the agent cannot tell which list refused it.
VALUE_NOT_PERMITTED = "argument '{}' has a value the policy does not permit"

# The one text for anything that is let through, whichever rule, default or
# approval allowed it. Nothing shows it to the agent today; a program that
# does must not be able to leak a rule name ("rule 'search_*' says allow").
PERMITTED = "allowed"

# ---- names of checks that are not rules in the policy file ---------------------
RULE_DEFAULT = "default"
RULE_SECRETS = "secrets"  # the arguments hold what looks like a key or token
RULE_INJECTION = "injection"  # the detector found text at or above the blocking severity
RULE_UNSCANNABLE = "unscannable"  # content of a type that cannot be read
RULE_MALFORMED = "malformed"  # a call or message whose shape cannot be checked
RULE_QUARANTINE = "quarantine"  # a tool removed from the tool list, or one that cannot be vouched for yet
RULE_CALLER = "caller"  # Firewall.block() called by the program that uses the firewall
RULE_SESSION = "session"  # a result withheld because the session's marks could not be recorded (see session.py)
RULE_HOOK_FAILED = "hook_failed"  # the Claude Code hook could not finish its checks (claude_hooks.py)
RULE_AUDIT = "audit_required"  # the audit record could not be written, and audit_required refuses what is not recorded
RULE_STOP = "stop"  # `agent-sentinel stop` was run: every call is refused until a person runs `resume` (home.stop_file)
# A sampling request (sampling/createMessage) that asks the client to include context from the
# conversation or other servers (includeContext other than "none"); the proxy refuses it.
RULE_INCLUDE_CONTEXT = "include_context"
# limits.call_timeout_seconds: the server did not answer a call in time (the proxy).
RULE_CALL_TIMEOUT = "limits.call_timeout_seconds"
# A server's sampling request that asks for more tokens than limits.max_sampling_tokens (or names no
# number), and one past limits.max_sampling_requests_per_session (the proxy, per server).
SAMPLING_TOKENS_LIMIT = "limits.max_sampling_tokens"
SAMPLING_REQUESTS_LIMIT = "limits.max_sampling_requests_per_session"
MAX_SAMPLING_TOKENS = 10_000_000
MAX_SAMPLING_REQUESTS = 1_000_000
# A tools/call, resources/read or prompts/get result larger than limits.max_result_bytes, as JSON in UTF-8
# (the proxy). The highest it may be is the most --max-message-bytes may be.
RESULT_BYTES_LIMIT = "limits.max_result_bytes"
MAX_RESULT_BYTES = 1024 * 1024 * 1024
# Results of tools/call, resources/read and prompts/get past limits.max_result_bytes_per_session bytes in all,
# in one run of the proxy: a session that keeps fetching fills the model's context turn after turn.
RESULT_SESSION_BYTES_LIMIT = "limits.max_result_bytes_per_session"
MAX_RESULT_SESSION_BYTES = 1024 ** 4
# Text in those results that no check can read (textutil.opaque_chars: long runs of encoded characters), past
# limits.max_opaque_result_bytes_per_session characters in all, in one run of the proxy. The injection rules
# decode base64 and hex that holds text; what is packed or encrypted they cannot read, and nor can the person
# who reviews the log, so a server may only hand the model so much of it. Another proxy charges results of
# high entropy against a budget (McpVanguard's behavioral.py, as a research pass relayed it on 2026-12-23).
OPAQUE_RESULT_BYTES_LIMIT = "limits.max_opaque_result_bytes_per_session"
# limits.max_calls_per_minute_by_label: {label: calls a minute} for all the tools a rule gives that label,
# counted together. A limit on one tool is passed by taking the next tool of the same kind; the same proxy
# limits file reads and folder listings as classes, not by tool. At most MAX_LABEL_RATES labels.
LABEL_CALLS_LIMIT = "limits.max_calls_per_minute_by_label"
MAX_LABEL_RATES = 32
# A server's sampling request in a session whose client did not declare the sampling capability in
# initialize: the server may not send it, and a client that answered anyway would let it through.
RULE_UNDECLARED_CAPABILITY = "protocol.capability"
SAMPLING_CREATE = "sampling/createMessage"
# The longest limits.call_timeout_seconds may be: a day.
MAX_CALL_TIMEOUT_SECONDS = 86_400
# Fixed ids for the parts of the secret guard, for code that wants to say which part refused
# (RULE_SECRETS stays the id for the guard as a whole). A custom format is "secrets.patterns[<i>]".
RULE_SECRETS_IN_RESULTS = "secrets.in_results"
RULE_SECRETS_CANARIES = "secrets.canaries"
RULE_SECRETS_KNOWN_VALUES = "secrets.known_values_from_env"
# A call that brings what the session's calls carried of a known value, in parts, to most of it (0.27).
RULE_SECRETS_PARTS = "secrets.split_across_calls"
RULE_SECRETS_DECOY = "secrets.decoy"  # a call named a file of secrets.decoy_paths (0.37)
RULE_SESSION_LOCKED = "session.locked"  # limits.lock_session_after locked the session (0.37)
RULE_REQUIRES = "requires.missing"  # a tool rule's requires: the call's precondition was not met (0.40)
RULE_ANNOTATIONS = "annotations_action"  # a wildcard or the default reached a tool not annotated read-only (0.38)
RULE_HOOK_CONFIG_CHANGES = "hook.config_changes"  # the Claude Code hook refused a settings change (hook section)
# The Claude Code hook refused an event because the policy file is not the one the session began with.
RULE_HOOK_POLICY_CHANGES = "hook.policy_changes"
# The proxy's checks against the schemas a server declared (schema_checks; schema_check.py).
RULE_SCHEMA_ARGUMENTS = "schema.arguments"  # a call's arguments do not match the tool's inputSchema
RULE_SCHEMA_RESULT = "schema.result"  # a result's structuredContent does not match the tool's outputSchema
RULE_SCHEMA_REMOTE_REFS = "schema.remote_refs"  # a tool's schema refers outside itself (quarantined)

# An argument name is chosen by the agent; `matched_arg` keeps at most this much of it.
MAX_MATCHED_ARG_CHARS = 200

# ---- client methods -------------------------------------------------------------

# Client methods that the "tools" rules decide, as calls: "tools/call" by the tool's
# name, the two resource methods as tool "resources/read" with the argument "uri".
# The "client_requests" section cannot name them, and its wildcards do not cover them.
POLICY_CHECKED_METHODS = ("tools/call", "resources/read", "resources/subscribe")

# prompts/get is checked like a tool call of this name, once the policy opts in
# (see Policy.checks_prompts).
PROMPTS_GET = "prompts/get"

# ---- secret settings ----------------------------------------------------------------

# secrets.in_results: leave results as they are, replace the secrets in them, or withhold them.
SECRETS_IN_RESULTS = ("off", "redact", "block")

# The characters a custom secret format's body may use. A fixed set, compiled
# by the loader, so that no operator-written regular expression ever runs on
# the agent's text.
SECRET_CHARSETS = {
    "alnum": "A-Za-z0-9",
    "upper_alnum": "A-Z0-9",
    "alnum_dash": "A-Za-z0-9_-",
    "hex": "0-9a-fA-F",
    "base64": "A-Za-z0-9+/",
    "base64url": "A-Za-z0-9_-",  # the same characters as alnum_dash, under the name people know
}
# What a custom format's literal prefix may contain: no space, quote or backslash.
_SECRET_PREFIX = re.compile(r"[A-Za-z0-9_.:/+=@~-]{3,64}")
_SECRET_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9 _.()-]{0,59}")
_ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}")
MIN_SECRET_BODY = 8
MAX_SECRET_BODY = 1024
MAX_SECRET_PATTERNS = 50
MIN_CANARY_CHARS = 8
MAX_CANARY_CHARS = 200
MAX_CANARIES = 100
MAX_KNOWN_VALUE_NAMES = 100

# ---- hook mode -------------------------------------------------------------------------

# hook.config_changes: what the Claude Code hook does with a change to Claude Code's settings
# or skills made during a session. "audit" records it; "block" also refuses it.
CONFIG_CHANGES = ("audit", "block")
# hook.policy_changes: what the Claude Code hook does when the policy file is no longer the one a session
# began with. "block" refuses every event of that session; "audit" only records the change.
POLICY_CHANGES = ("block", "audit")
# A tool rule's "sources": where Claude Code says the MCP server of a call comes from (the hook input's
# mcp_server.source, Claude Code v2.1.274 or later). These are the values its documentation names. The
# set is open ("treat a value you don't recognize as a configured source, never as sdk"), so a policy may
# name any word of this shape, and one that is not here only gets a warning. A source is matched exactly.
KNOWN_SOURCES = ("sdk", "plugin", "user", "project", "local", "dynamic", "managed", "enterprise", "claudeai", "agent")
SOURCE_NAME = re.compile(r"[a-z][a-z0-9_-]{0,31}")
MAX_SOURCES = 32
# hook.mcp_prompts: the most entries, and the section's name in a rule id ("hook.mcp_prompts.<name as written>").
MAX_MCP_PROMPT_RULES = 1_000
MCP_PROMPTS_SECTION = "hook.mcp_prompts"
# What may stand before a prompt's name as the user typed it: white space and the slash of a command.
_BEFORE_A_PROMPT_NAME = re.compile(r"\A[\s/]+")
_MCP_NAME_START = "mcp__"  # how Claude Code names what an MCP server brings: mcp__<server>__<name>

# ---- session limits and approval memory (0.6) ---------------------------------------------

# The rule ids of the session limits that are not per tool rule.
SESSION_CALLS_LIMIT = "limits.max_calls_per_session"
SINK_BYTES_LIMIT = "limits.max_sink_bytes_per_session"
IDENTICAL_CALLS_LIMIT = "limits.max_identical_calls"
# Bounds on the settings (a session keeps hashes of the values max_distinct counts: see session.py).
MAX_SESSION_CALLS = 10**9
MAX_SINK_BYTES = 10**12
MAX_IDENTICAL_CALLS = 10**6
MAX_DISTINCT_ENTRIES = 20  # entries of one max_distinct list
MAX_DISTINCT_VALUES = 1_000  # the largest "max" of an entry
# approvals: how long a refused ask is remembered, and how many refusals of one tool pause its asks.
DEFAULT_REFUSAL_WINDOW_SECONDS = 600
DEFAULT_MAX_REFUSALS_PER_TOOL = 3
MAX_REFUSAL_WINDOW_SECONDS = 86_400
MAX_REFUSALS_SETTING = 1_000
MAX_SERVER_LABEL_RULES = 1_000
# A flow's args_from_marked (0.10): the most argument names, and how many a description shows.
MAX_ARGS_FROM_MARKED = 32
MAX_NAMES_SHOWN = 8
# A flow's user_values (0.15): a value the user typed in a prompt does not count as one from marked content.
# "exempt": any prompt of the session; "first_message": its first prompt only (see session.py, "Values the
# user typed"). Off when left out.
USER_VALUES_MODES = ("exempt", "first_message")

# Higher is stricter. When several wildcard rules match, the strictest verdict wins.
_STRICTNESS = {"allow": 0, "ask": 1, "block": 2}

# ---- schema checks (the proxy only) ------------------------------------------------------
#
# "schema_checks", at the top of a policy and in a tool rule: what the proxy does with a tool's
# arguments and results that do not match the schemas the server declared in its tool list, with
# arguments that schema does not declare, and with a schema that refers outside itself.
SCHEMA_CHECK_MODES = ("off", "warn", "enforce")
SCHEMA_CHECK_CHOICES = {
    "arguments": SCHEMA_CHECK_MODES,
    "results": SCHEMA_CHECK_MODES,
    "undeclared_args": ("allow", "block"),
    "remote_refs": ("warn", "quarantine"),
    "ambiguous_args": ("allow", "block"),
}
# What applies when neither the tool rule nor the top of the policy says. Remote references are reported, and
# arguments two readers may take differently (arguments_check) are refused.
SCHEMA_CHECK_DEFAULTS = {"arguments": "off", "results": "off", "undeclared_args": "allow", "remote_refs": "warn",
                         "ambiguous_args": "block"}

# The keys a policy file may have, at the top, in "secrets" and in "hook". "$schema" names the JSON Schema an
# editor checks the file with (agent-sentinel schema policy): text the loader takes and never reads.
# agent_sentinel/policy.schema.json names the same keys as these lists; tests/test_cli_schema.py holds them equal.
SCHEMA_KEY = "$schema"
_TOP_LEVEL_KEYS = (
    "default", "deny_args", "tools", "server_requests", "client_requests", "injection", "secrets", "limits",
    "flows", "classify_by_annotations", "hide_blocked_tools", "require_labels", "server_labels", "approvals", "hook",
    "schema_checks", "annotations_action", SCHEMA_KEY,
)
# The keys of a tool rule, and of its "command" section.
_TOOL_RULE_KEYS = (
    "action", "deny_args", "allow_args", "other_args", "max_calls_per_minute", "labels", "command",
    "max_calls_per_session", "max_distinct", "schema_checks", "sources", "requires",
)
_REQUIREMENT_KEYS = ("tool", "same_args", "within_seconds", "reset_by")
MAX_REQUIREMENTS = 8  # per tool rule
MAX_SAME_ARGS = 8
MAX_RESET_BY = 32
MAX_WITHIN_SECONDS = 7 * 24 * 3600
DEFAULT_WITHIN_SECONDS = 3600
_COMMAND_KEYS = ("arg", "shell", "deny_classes", "ask_classes", "allow_programs", "labels_by_class", "unreadable",
                 "scripts", "staging")
MAX_ALLOW_PROGRAMS = 100

# Tool names that suggest a tool sends something out (a request, a search query, a post): such a
# tool should be labelled "sink" once flow rules exist (a warning, see _sink_label_warnings).
_SENDS_OUT_NAME = re.compile(r"fetch|http|request|search|browse|webhook|post|upload", re.IGNORECASE)
# The most tool names a warning lists.
_NAMES_LISTED = 5
_SECRETS_KEYS = (
    "in_arguments", "in_results", "known_values_from_env", "known_values_ignore_case", "canaries", "patterns",
    "split_across_calls", "decoy_paths", "payment_numbers",
)
_INJECTION_KEYS = ("block_severity", "warn_severity", "mark_at", "mark", "mark_media")
_LIMITS_KEYS = (
    "max_calls_per_minute", "max_calls_per_session", "max_distinct", "max_sink_bytes_per_session",
    "max_identical_calls", "call_timeout_seconds", "max_sampling_tokens", "max_sampling_requests_per_session",
    "max_result_bytes", "max_result_bytes_per_session", "lock_session_after",
    "max_opaque_result_bytes_per_session", "max_calls_per_minute_by_label",
)
_APPROVALS_KEYS = ("refusal_window_seconds", "max_refusals_per_tool", "keep_withheld_results")
# The keys of a flow rule, of a max_distinct entry and of a custom secret format.
_FLOW_KEYS = ("after", "then", "action", "unless_args", "other_args", "args_from_marked", "user_values")
_DISTINCT_KEYS = ("arg", "max")
_SECRET_PATTERN_KEYS = ("name", "prefix", "charset", "min_len", "max_len")
_HOOK_KEYS = ("config_changes", "treat_auto_as_non_prompting", "policy_changes", "mcp_prompts")


def limit_rule(bucket: str) -> str:
    """The rule id for a bucket name from `Policy.call_limits` ("*" or "rule:<name>")."""
    if bucket.startswith("rule:"):
        return f"tools.{bucket[len('rule:'):]}.max_calls_per_minute"
    if bucket.startswith("label:"):
        return f"{LABEL_CALLS_LIMIT}.{bucket[len('label:'):]}"
    return "limits.max_calls_per_minute"


# ---- names with wildcards -----------------------------------------------------

def glob_matches(pattern: str, text: str) -> bool:
    """True if `text` matches `pattern`, in which only "*" is special (anything, or nothing). Case matters.

    The rule for tool names in a policy, for code that matches a name once
    (auditlog's --tool filter). A rule splits its name once instead and calls
    _glob_matches with the pieces.
    """
    return _glob_matches(tuple(pattern.split("*")), text)


def _glob_matches(pieces: tuple[str, ...], text: str) -> bool:
    """True if `text` is the pieces in order, with anything (or nothing) where each "*" stood.

    `pieces` is a rule name split at its stars. Only "*" is special, so "["
    and "?" in a name mean themselves, and case matters.

    Plain string search instead of a regular expression, on purpose: the text
    is a name chosen by the model, and "*_a_*_b_*" translated to ".*_a_.*_b_.*"
    takes quadratic time on a long hostile name. Taking the leftmost place for
    each piece never has to back up.
    """
    if len(pieces) == 1:
        return text == pieces[0]
    first, last = pieces[0], pieces[-1]
    if len(text) < len(first) + len(last) or not text.startswith(first) or not text.endswith(last):
        return False
    position, end = len(first), len(text) - len(last)
    for piece in pieces[1:-1]:
        found = text.find(piece, position, end)
        if found < 0:
            return False
        position = found + len(piece)
    return True


@dataclass(frozen=True)
class _NamedRule:
    """What tool rules and server-request rules share: a name that may hold "*", and an action."""

    name: str  # exact name, or a wildcard such as "delete_*"
    action: str
    _pieces: tuple[str, ...] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        # Split once, at load time, so that checking a call does no parsing.
        object.__setattr__(self, "_pieces", tuple(self.name.split("*")))

    @property
    def is_glob(self) -> bool:
        return len(self._pieces) > 1

    def matches(self, name: str) -> bool:
        return _glob_matches(self._pieces, name)


_Rule = TypeVar("_Rule", bound=_NamedRule)


def _deciding_rules(rules: Sequence[_Rule], name: str) -> list[_Rule]:
    """The rules that decide for `name`: the exact one if there is one, otherwise every wildcard that fits.

    An exact name wins outright. That is the documented way to make an
    exception to a wildcard, for example "delete_draft" next to "delete_*".
    """
    for rule in rules:
        if not rule.is_glob and rule.name == name:
            return [rule]
    return [rule for rule in rules if rule.is_glob and rule.matches(name)]


# ---- the parts of a policy ----------------------------------------------------

@dataclass(frozen=True)
class ArgRule:
    """One entry of deny_args or allow_args: an argument name and the matcher that judges its value.

    A named entry of deny_args checks every top-level argument whose name is
    the same ignoring case ("Command" for "command"), because some servers
    read argument names that way.
    """

    arg: str
    matcher: Matcher
    # allow_args only: the argument may be left out, but a value that is given must be acceptable.
    optional: bool = False
    # deny_args only: "block" (the default) refuses a call the entry matches; "ask" sends it to a person.
    action: str = "block"

    def __post_init__(self) -> None:
        # Code written before matchers existed passed a compiled pattern here.
        if isinstance(self.matcher, re.Pattern):
            object.__setattr__(self, "matcher", PatternMatcher(self.matcher))

    def describe(self) -> str:
        """What this entry checks, for the operator."""
        which = "every argument" if self.arg == ANY_ARG else f"argument {quoted(self.arg)}"
        asks = ", sent to a person for approval" if self.action == "ask" else ""
        return f"{which}: {self.matcher.describe()}" + (", or left out" if self.optional else "") + asks


@dataclass(frozen=True)
class DistinctLimit:
    """One entry of max_distinct: at most `max` different values of argument `arg` in one session.

    {"arg": "to", "max": 5}: the agent may write to at most five recipients.
    Values are compared as text after NFKC, case folding and trimming, so
    "Bob@Example.com " and "bob@example.com" are one value; each entry of a
    list counts as a value of its own.
    """

    arg: str
    max: int

    def describe(self) -> str:
        return f"at most {self.max} different value(s) of argument {quoted(self.arg)} in one session"


# limits.lock_session_after (0.37): after `count` blocks by a rule whose id matches one of `rules` (only "*" is
# special: "secrets*" is the secret guard's every rule, "flows*" every flow rule), the session is locked: every
# later call to a sink ("sinks") or every later call ("all") is refused, in monitor mode too, until a person runs
# `agent-sentinel resume --session ID`.
LOCK_SCOPES = ("sinks", "all")
LOCK_DEFAULT_RULES = ("secrets*", "flows*")
MAX_LOCK_RULES = 32
MAX_LOCK_RULE_CHARS = 100
MAX_LOCK_COUNT = 100
_LOCK_KEYS = ("rules", "count", "scope")
# secrets.decoy_paths (0.37): files planted to be found, matched by their file name in any argument word.
MAX_DECOY_PATHS = 64
MAX_DECOY_PATH_CHARS = 300
MIN_DECOY_NAME_CHARS = 6  # of the file name, without "*": a short one would match ordinary words


# annotations_action (0.38): for a tool that only a wildcard rule or the default reaches, the action its MCP
# annotations call for. "read_only": a tool annotated readOnlyHint true and not destructiveHint true; "other":
# every other tool, unannotated ones included. It only tightens: the stricter of it and the rule's verdict wins.
ANNOTATION_CHOICES = {"read_only": ("allow", "ask", "block"), "other": ("ask", "block", "allow")}
_ANNOTATIONS_KEYS = tuple(ANNOTATION_CHOICES)


@dataclass(frozen=True)
class AnnotationsAction:
    """annotations_action: what a tool's MCP annotations ask for, where no rule names the tool."""

    read_only: str = "allow"
    other: str = "ask"

    def __post_init__(self) -> None:
        for key, choices in ANNOTATION_CHOICES.items():
            _expect_choice(getattr(self, key), f"annotations_action.{key}", choices)

    def action_for(self, read_only: bool) -> str:
        return self.read_only if read_only else self.other


def _annotations_action(spec: Any) -> AnnotationsAction | None:
    if spec is None:
        return None
    _expect_object(spec, "annotations_action", allowed_keys=_ANNOTATIONS_KEYS)
    return AnnotationsAction(spec.get("read_only", "allow"), spec.get("other", "ask"))


@dataclass(frozen=True)
class LockRule:
    """limits.lock_session_after: which blocks count (`rules`, globs over rule ids), how many lock (`count`), and
    which calls the lock refuses (`scope`: "sinks" or "all")."""

    rules: tuple[str, ...] = LOCK_DEFAULT_RULES
    count: int = 1
    scope: str = "sinks"

    def __post_init__(self) -> None:
        _check_lock_rule(self.rules, self.count, self.scope)

    def counts(self, rule_id: str) -> bool:
        """Whether a block by this rule id counts toward the lock."""
        return isinstance(rule_id, str) and any(glob_matches(pattern, rule_id) for pattern in self.rules)


def _check_lock_rule(rules: Any, count: Any, scope: Any) -> None:
    where = "limits.lock_session_after"
    if not isinstance(rules, (tuple, list)) or not rules or len(rules) > MAX_LOCK_RULES:
        raise PolicyError(f"{where}.rules must be a list of 1 to {MAX_LOCK_RULES} rule ids (\"*\" matches anything)")
    for index, rule in enumerate(rules):
        if not isinstance(rule, str) or not 0 < len(rule) <= MAX_LOCK_RULE_CHARS or not rule.isprintable() \
                or rule.strip("*") == "":
            raise PolicyError(f"{where}.rules[{index}] must be a rule id of 1 to {MAX_LOCK_RULE_CHARS} printable "
                              "characters, not \"*\" alone (that would lock on every block)")
    _expect_whole(count, f"{where}.count", 1, MAX_LOCK_COUNT)
    _expect_choice(scope, f"{where}.scope", LOCK_SCOPES)


def _lock_rule(spec: Any) -> LockRule | None:
    """Read limits.lock_session_after: null or absent is off."""
    if spec is None:
        return None
    _expect_object(spec, "limits.lock_session_after", allowed_keys=_LOCK_KEYS)
    rules = spec.get("rules", list(LOCK_DEFAULT_RULES))
    return LockRule(tuple(rules) if isinstance(rules, list) else rules, spec.get("count", 1),
                    spec.get("scope", "sinks"))


def _decoy_paths(specs: Any) -> tuple[str, ...]:
    """Read secrets.decoy_paths. Error messages never repeat a decoy: an agent that learns one can avoid it."""
    where = "secrets.decoy_paths"
    if not isinstance(specs, (list, tuple)):
        raise PolicyError(f"{where} must be a list of paths ([ ... ]), got {type_name(specs)}")
    if len(specs) > MAX_DECOY_PATHS:
        raise PolicyError(f"{where} can hold at most {MAX_DECOY_PATHS} paths")
    for index, path in enumerate(specs):
        if not isinstance(path, str) or not 0 < len(path) <= MAX_DECOY_PATH_CHARS or not path.isprintable() \
                or path != path.strip():
            raise PolicyError(f"{where}[{index}] must be printable text of 1 to {MAX_DECOY_PATH_CHARS} characters "
                              "with no spaces at either end")
        name = decoy_name(path)
        if len(name.replace("*", "")) < MIN_DECOY_NAME_CHARS:
            raise PolicyError(f"{where}[{index}]: its file name must have at least {MIN_DECOY_NAME_CHARS} characters "
                              "besides \"*\", or it would match ordinary words")
    return tuple(specs)


def decoy_name(path: str) -> str:
    """The file name a decoy path is matched by, folded: what follows its last slash or backslash."""
    return path.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1].casefold()


@dataclass(frozen=True)
class SchemaChecks:
    """A "schema_checks" section, at the top of a policy or in a tool rule. None: not set here.

    arguments:       a call's arguments against the tool's inputSchema: "off", "warn" (reported and
                     recorded, let through) or "enforce" (refused, rule schema.arguments).
    results:         a tools/call result's structuredContent against the tool's outputSchema, the same
                     three choices (rule schema.result).
    undeclared_args: "block" refuses a call with a top-level argument the inputSchema's properties do
                     not name (rule schema.arguments); "allow" leaves that to `arguments`.
    remote_refs:     a tool whose schema refers outside itself: "warn" (reported) or "quarantine".
    ambiguous_args:  arguments two parsers may read differently (arguments_check: a key in two spellings, an
                     integer above 2^53, JSON text with either or a repeated key): "block" (the default,
                     rules args.*) or "allow". Needs no schema; the proxy only (mcp_proxy).
    Policy.schema_checks_for gives the settings that apply to one tool, with every value set.
    """

    arguments: str | None = None
    results: str | None = None
    undeclared_args: str | None = None
    remote_refs: str | None = None
    ambiguous_args: str | None = None

    def __post_init__(self) -> None:
        for key, choices in SCHEMA_CHECK_CHOICES.items():
            value = getattr(self, key)
            if value is not None:
                _expect_choice(value, f"schema_checks.{key}", choices)

    def enabled(self) -> bool:
        """Whether these settings ask the proxy to check calls or results against the schemas."""
        return self.arguments in ("warn", "enforce") or self.results in ("warn", "enforce") or (
            self.undeclared_args == "block")


@dataclass(frozen=True)
class ToolRule(_NamedRule):
    deny_args: tuple[ArgRule, ...] = ()
    allow_args: tuple[ArgRule, ...] = ()
    # "block" closes the argument list: a top-level argument that no allow_args entry names blocks the call.
    other_args: str = "allow"
    # Calls per minute for this rule. A wildcard rule has one count for all the tools it matches.
    max_calls_per_minute: int | None = None
    # Flow labels of the tools this rule matches, such as ("untrusted",) or ("private", "sink").
    labels: tuple[str, ...] = ()
    # The "command" section: how the classes of a shell command argument are treated (commands.py).
    command: CommandRule | None = None
    # True when the policy file has "labels" for this rule, even an empty list: "labels": [] says the
    # tool has no flow label on purpose (see Policy.require_labels and the warnings).
    labels_given: bool = False
    # Session limits (0.6): calls in one session, and different values of an argument.
    max_calls_per_session: int | None = None
    max_distinct: tuple[DistinctLimit, ...] = ()
    # The tool's own schema_checks (proxy only); None: the policy's top-level settings apply.
    schema_checks: SchemaChecks | None = None
    # "sources" (0.7): where the MCP server of a call may come from, as Claude Code names it in the hook
    # input (KNOWN_SOURCES). None: the rule says nothing about sources. A call whose source is not listed,
    # or that comes with none at all, is refused; see source_of_call and _source_refusal.
    sources: tuple[str, ...] | None = None
    # "requires" (0.40): calls that must have succeeded earlier in the session, on the same values.
    requires: tuple["Requirement", ...] = ()

    @property
    def labelled(self) -> bool:
        """True if the rule has labels, or says it has none on purpose."""
        return self.labels_given or bool(self.labels)


@dataclass(frozen=True)
class Requirement:
    """One entry of a tool rule's "requires": a call of `tool` must have succeeded earlier in the session.

    same_args:      arguments both calls have, whose values must be equal (text values only).
    within_seconds: how long ago that call may have been.
    reset_by:       tool names (with "*") whose later call, with one of those values in any argument,
                    makes the earlier call no longer count: what changed the resource after it was checked.
    """

    tool: str
    same_args: tuple[str, ...]
    within_seconds: int = DEFAULT_WITHIN_SECONDS
    reset_by: tuple[str, ...] = ()

    def describe(self) -> str:
        reset = f", unless {listed(self.reset_by)} changed it since" if self.reset_by else ""
        return (f"an earlier call of {quoted(self.tool)} that succeeded, with the same {listed(self.same_args)}, "
                f"in the last {self.within_seconds} seconds{reset}")


def _requirements(spec: Any, where: str) -> tuple[Requirement, ...]:
    if not isinstance(spec, list) or not 1 <= len(spec) <= MAX_REQUIREMENTS:
        raise PolicyError(f"{where} must be a list of 1 to {MAX_REQUIREMENTS} objects, got {type_name(spec)}")
    found = []
    for index, entry in enumerate(spec):
        place = f"{where}[{index}]"
        _expect_object(entry, place, allowed_keys=_REQUIREMENT_KEYS)
        if "tool" not in entry or "same_args" not in entry:
            raise PolicyError(f"{place} needs a 'tool' and its 'same_args'")
        _expect_name(entry["tool"], f"{place}.tool")
        if "*" in entry["tool"]:
            raise PolicyError(f"{place}.tool names one tool: {quoted(entry['tool'])} holds a '*'")
        same = entry["same_args"]
        if not isinstance(same, list) or not 1 <= len(same) <= MAX_SAME_ARGS:
            raise PolicyError(f"{place}.same_args must be a list of 1 to {MAX_SAME_ARGS} argument names")
        _expect_argument_names(same, f"{place}.same_args")
        reset_by = entry.get("reset_by", [])
        if not isinstance(reset_by, list) or len(reset_by) > MAX_RESET_BY:
            raise PolicyError(f"{place}.reset_by must be a list of at most {MAX_RESET_BY} tool names")
        for position, name in enumerate(reset_by):
            _expect_name(name, f"{place}.reset_by[{position}]")
        found.append(Requirement(
            entry["tool"], tuple(same),
            _whole_setting(entry, "within_seconds", place, 1, MAX_WITHIN_SECONDS, DEFAULT_WITHIN_SECONDS),
            tuple(reset_by),
        ))
    return tuple(found)


@dataclass(frozen=True)
class ServerLabelRule:
    """One entry of server_labels: everything the server of this name delivers sets these marks.

    The name is a server's name as `proxy --name` gives it, and may hold "*"
    as tool names do. A proxy started without --name matches only a rule
    named "*".
    """

    name: str
    labels: tuple[str, ...]
    _pieces: tuple[str, ...] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "_pieces", tuple(self.name.split("*")) if isinstance(self.name, str) else ("",))

    def matches(self, server: str | None) -> bool:
        if server is None:
            return isinstance(self.name, str) and self.name != "" and not self.name.strip("*")
        return _glob_matches(self._pieces, server)


@dataclass(frozen=True)
class ServerRequestRule(_NamedRule):
    """Whether the server may send the client a request with this method, such as "sampling/createMessage"."""


@dataclass(frozen=True)
class ClientRequestRule(_NamedRule):
    """Whether the client may send the server a request or notification with this method ("completion/complete")."""


@dataclass(frozen=True)
class McpPromptRule(_NamedRule):
    """One entry of hook.mcp_prompts: the name of an MCP prompt (may hold "*"), "allow" or "block"."""


@dataclass(frozen=True)
class FlowRule:
    """One entry of "flows": once the session has every mark in `after`, a call to a tool labelled `then` gets `action`.

    {"after": ["untrusted", "private"], "then": "sink", "action": "block"}
    reads: after the agent has read untrusted content and private data, it
    may not call a tool that sends data out.
    """

    after: tuple[str, ...]  # marks that must all be set; never "sink"
    then: str = SINK  # the label of the tool being called
    action: str = "block"  # "ask" or "block"
    # The exception (0.6): a call whose arguments pass these entries, read as allow_args are, is not
    # affected. other_args "block" (the default here, unlike a tool rule) also needs every argument
    # to be named by an entry. Without unless_args, the flow applies to every such call.
    unless_args: tuple[ArgRule, ...] = ()
    other_args: str = "block"
    # Argument provenance (0.10): the flow applies only to a call one of these arguments of which holds a
    # value (an address, URL, host or account-like word) that content with one of the `after` marks held
    # in this session (see session.py, "Where values came from"). Empty: to every call, as before.
    args_from_marked: tuple[str, ...] = ()
    # Values the user typed (0.15): with args_from_marked, a value that a prompt of the session ("exempt") or
    # its first prompt ("first_message") held does not count as one from marked content. "": off.
    user_values: str = ""

    def __post_init__(self) -> None:
        if isinstance(self.after, list):  # a list written in code; a text stays as it is and is refused
            object.__setattr__(self, "after", tuple(self.after))
        if isinstance(self.unless_args, list):
            object.__setattr__(self, "unless_args", tuple(self.unless_args))
        if isinstance(self.args_from_marked, list):
            object.__setattr__(self, "args_from_marked", tuple(self.args_from_marked))

    def describe(self) -> str:
        """What this rule does, for the operator."""
        does = "refused" if self.action == "block" else "sent to a human for approval"
        read = " and ".join(f"'{label}'" for label in self.after)
        text = f"after {read} content reached the agent, a call to a tool labelled '{self.then}' is {does}"
        if self.args_from_marked:
            names = " or ".join(quoted(name, limit=80) for name in self.args_from_marked[:MAX_NAMES_SHOWN])
            more = f" (or {len(self.args_from_marked) - MAX_NAMES_SHOWN} more)" \
                if len(self.args_from_marked) > MAX_NAMES_SHOWN else ""
            text += (f" when its argument {names}{more} holds an address, URL, host or account-like value that "
                     "such content held (args_from_marked)")
            if self.user_values:
                prompts = "any prompt" if self.user_values == "exempt" else "the first prompt"
                text += (f", and that the user did not type in {prompts} of the session (user_values "
                         f"\"{self.user_values}\")")
        if not self.unless_args:
            return text
        exception = "; ".join(entry.describe() for entry in self.unless_args)
        others = ", and no other argument" if self.other_args == "block" else ""
        return f"{text}, unless its arguments meet unless_args ({exception}{others})"


@dataclass(frozen=True)
class SecretPattern:
    """A custom secret format: a literal prefix, then `min_len` to `max_len` characters of one charset.

    {"name": "Internal token", "prefix": "itk_", "charset": "alnum", "min_len": 32, "max_len": 32}

    `regex` is the compiled form, prefix + "[chars]{min_len,max_len}". It is
    built here from fixed parts, never from an operator's regular expression,
    so it runs in linear time. It has no guard at either end: a longer run of
    the charset still matches its first `max_len` characters.
    """

    name: str  # shown in reasons and redaction markers ("[redacted Internal token]"); never the secret
    prefix: str
    charset: str  # a key of SECRET_CHARSETS
    min_len: int  # length of the body after the prefix
    max_len: int
    regex: re.Pattern[str] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        _check_secret_pattern(self, "secrets.patterns entry")
        body = f"[{SECRET_CHARSETS[self.charset]}]{{{self.min_len},{self.max_len}}}"
        object.__setattr__(self, "regex", re.compile(re.escape(self.prefix) + body))

    def describe(self) -> str:
        length = str(self.min_len) if self.min_len == self.max_len else f"{self.min_len} to {self.max_len}"
        return f"'{self.name}': '{self.prefix}' followed by {length} characters of {self.charset}"


@dataclass(frozen=True)
class HookOptions:
    """The "hook" section: settings that only the Claude Code hook reads (claude_hooks.py).

    {"config_changes": "block", "treat_auto_as_non_prompting": true, "policy_changes": "block",
     "mcp_prompts": {"mcp__docs__summarize": "allow", "*": "block"}}

    config_changes:               "audit" (the default): a change to Claude Code's settings files or
                                  skills during a session is recorded in the audit log, with the
                                  top-level keys that changed. "block": it is also refused, so the
                                  running session keeps the settings it had. The file stays changed
                                  either way, and the next session reads it.
    treat_auto_as_non_prompting:  true: in Claude Code's "auto" permission mode an "ask" is refused,
                                  as in a mode that shows no prompt. Default false: "auto" shows the
                                  prompt, except for the calls it never prompts for (claude_hooks.NEVER_PROMPTS).
    policy_changes:               "block" (the default): when the policy file is no longer the one a
                                  session began with, every later event of that session is refused,
                                  until a new session starts (which takes the new policy) or the old
                                  file is put back. "audit": the change is only recorded. What counts
                                  is the value in the policy the session began with, never the one in
                                  the changed file.
    mcp_prompts:                  which MCP prompts the user may run as a command (Claude Code's
                                  UserPromptExpansion event, expansion type "mcp_prompt"), by the
                                  command's name as Claude Code gives it: McpPromptRule entries. An exact
                                  name beats a wildcard, and among matching wildcards a block wins (so
                                  beside "*": "block" a prompt is allowed by its full name); a name no
                                  entry matches is allowed. Empty (the default): every prompt is
                                  allowed, and `hook install` does not install the event. The hook sees
                                  the name only, never the text the server returns for the prompt.
                                  How Claude Code spells that name is not confirmed, so a block also
                                  holds for the other spellings of a name (Policy.mcp_prompt_verdict),
                                  an allow only for the name as written, and the form to rely on is
                                  an allow-list with "*": "block".
    """

    config_changes: str = "audit"
    treat_auto_as_non_prompting: bool = False
    policy_changes: str = "block"
    mcp_prompts: tuple[McpPromptRule, ...] = ()

    def __post_init__(self) -> None:
        _expect_choice(self.config_changes, "hook.config_changes", CONFIG_CHANGES)
        _expect_bool(self.treat_auto_as_non_prompting, "hook.treat_auto_as_non_prompting")
        _expect_choice(self.policy_changes, "hook.policy_changes", POLICY_CHANGES)
        if not isinstance(self.mcp_prompts, tuple) or len(self.mcp_prompts) > MAX_MCP_PROMPT_RULES:
            raise PolicyError(f"{MCP_PROMPTS_SECTION} must be a tuple of at most {MAX_MCP_PROMPT_RULES} "
                              "McpPromptRule entries")
        for entry in self.mcp_prompts:
            if not isinstance(entry, McpPromptRule):
                raise PolicyError(f"{MCP_PROMPTS_SECTION} must hold McpPromptRule entries, got {type_name(entry)}")
            _expect_name(entry.name, f"{MCP_PROMPTS_SECTION}: prompt name")
            _expect_choice(entry.action, f"{MCP_PROMPTS_SECTION}.{entry.name}", ("allow", "block"))


@dataclass(frozen=True)
class Verdict:
    action: str  # "allow", "ask" or "block"
    reason: str  # full detail, for the audit log and the human approver; never includes a pattern
    public: str  # what the agent may be told
    rule: str | None = None  # operator only: the rule that decided (see the module docstring)
    matched_arg: str | None = None  # operator only: the argument an argument rule matched


def _rule_verdict(action: str, reason: str, rule: str) -> Verdict:
    """A verdict that comes from a rule's action or from the default.

    Anything but allow gets the same public sentence, so a blocked rule, a
    blocked default and a call waiting for approval look alike to the agent.
    An allow gets the neutral PERMITTED, never the reason, which names the rule.
    """
    return Verdict(action, reason, PERMITTED if action == "allow" else NOT_PERMITTED, rule)


def _argument_block(reason: str, rule: str, matched_arg: str) -> Verdict:
    """A block caused by one argument.

    The agent is told which argument, because a well-behaved agent can fix the
    call with that. It is never told the pattern or which list held the rule,
    and for a tool it may never call it is told nothing about the arguments
    (see Policy._verdict_without_flows).
    """
    return Verdict("block", reason, reason, rule, matched_arg)


def _bounded_name(name: Any) -> str:
    """An argument name to keep in `matched_arg`: as written, but not unboundedly long."""
    text = name if isinstance(name, str) else str(name)
    return text if len(text) <= MAX_MATCHED_ARG_CHARS else text[:MAX_MATCHED_ARG_CHARS] + "..."


@dataclass
class Policy:
    """A loaded policy. Build one with `Policy.from_file` or `Policy.from_dict`.

    The fields mirror the JSON keys. Those added in 0.5, for the code that acts on them:

    secrets_in_results               "off" (the default: results are left as they are), "redact" or "block":
                                     what to do with a recognisable secret in a tool's RESULT.
    secrets_known_values_from_env    names of environment variables whose VALUES must never leave in a
                                     call; the policy holds the names only, never a value.
    secrets_canaries                 strings the user planted in private files; a call carrying one is
                                     refused. Never print them: an agent that learns one can strip it.
    secrets_patterns                 custom secret formats (SecretPattern), with a compiled `regex` each.
    client_requests                  None when the section is absent; otherwise its rules (may be empty).
                                     See client_request_verdict and checks_prompts.
    flows                            flow rules (FlowRule); see flow_verdict and session.py.
    classify_by_annotations          whether MCP tool annotations may add flow labels (default true).
    hide_blocked_tools               whether the proxy hides tools that tool_level_action says "block"
                                     from tools/list (default false). Hiding is not enforcement:
                                     a call to a hidden tool is still checked and refused.

    Added in 0.6:

    secrets_known_values_ignore_case names from secrets_known_values_from_env whose values are also
                                     matched with case ignored (a value of hex digits and "-" always is).
    require_labels                   true: every rule that allows or asks must say its flow labels
                                     ("labels", an empty list when it has none on purpose), or the
                                     policy does not load (default false: a warning when flows exist).
    warn_severity                    injection.warn_severity: a result whose worst finding is at or above
                                     it, but below block_severity, reaches the agent with a notice
                                     (Decision.notice). None (the default): no notice.
    mark_at, injection_mark          injection.mark_at and injection.mark: delivered content with a
                                     finding at or above mark_at gives the session the mark
                                     `injection_mark` ("untrusted"). mark_at None (the default): never.
    server_labels                    ServerLabelRule entries: what a server delivers sets these marks.
    max_calls_per_session, max_sink_bytes_per_session, max_identical_calls, max_distinct
                                     the session limits in "limits" (ToolRule has max_calls_per_session
                                     and max_distinct too); see session_limits.py.
    refusal_window_seconds, max_refusals_per_tool
                                     "approvals": how long a call a person refused is refused again
                                     without asking (0: never), and after how many refusals of one tool
                                     within that time its asks are refused too (0: never).
    hook                             the "hook" section (HookOptions): settings only the Claude Code hook reads.
    schema_checks                    the top-level SchemaChecks (proxy only); see schema_checks_for.
    call_timeout_seconds             limits.call_timeout_seconds: how long the proxy waits for the server
                                     to answer a call (tools/call, resources/read, prompts/get) before it
                                     answers the client with an error and cancels the call; None (the
                                     default) waits as long as it takes.

    Added in 0.22 (the proxy only; None, the default, is no limit):

    max_sampling_tokens              limits.max_sampling_tokens: a server's sampling request whose
                                     maxTokens is above it, or not a whole number, is refused.
    max_sampling_requests_per_session
                                     limits.max_sampling_requests_per_session: how many sampling requests
                                     one server may have passed on to the client in one run of the proxy.

    Added in 0.25 (the proxy only; None, the default, is no limit):

    max_result_bytes                 limits.max_result_bytes: a result of tools/call, resources/read or
                                     prompts/get larger than this many bytes (as JSON, in UTF-8) is
                                     withheld, so that a server cannot fill the model's context.

    Added in 0.44 (the proxy only; None, the default, is no limit):

    max_result_bytes_per_session     limits.max_result_bytes_per_session: how many bytes of those results
                                     the model may be given in all in one run of the proxy; a result that
                                     would pass it is withheld.
    """

    default: str = "block"
    tools: list[ToolRule] = field(default_factory=list)
    # Text with a finding at or above this severity is blocked.
    # None disables blocking (findings are still logged).
    block_severity: str | None = "high"
    # Deny rules for every call, whatever the tool. No tool rule can switch them off.
    deny_args: tuple[ArgRule, ...] = ()
    # "block" refuses a call whose arguments hold what looks like a credential; "allow" lets it through.
    secrets_in_arguments: str = "block"
    # Calls per minute for all tools together. None means no limit.
    max_calls_per_minute: int | None = None
    server_requests: tuple[ServerRequestRule, ...] = ()
    # ---- added in 0.5; kept after the older fields so that positional construction still works
    secrets_in_results: str = "off"
    secrets_known_values_from_env: tuple[str, ...] = ()
    secrets_canaries: tuple[str, ...] = ()
    secrets_patterns: tuple[SecretPattern, ...] = ()
    client_requests: tuple[ClientRequestRule, ...] | None = None
    flows: tuple[FlowRule, ...] = ()
    classify_by_annotations: bool = True
    hide_blocked_tools: bool = False
    # ---- added in 0.6
    secrets_known_values_ignore_case: tuple[str, ...] = ()
    require_labels: bool = False
    warn_severity: str | None = None
    mark_at: str | None = None
    injection_mark: str = UNTRUSTED
    server_labels: tuple[ServerLabelRule, ...] = ()
    max_calls_per_session: int | None = None
    max_sink_bytes_per_session: int | None = None
    max_identical_calls: int | None = None
    max_distinct: tuple[DistinctLimit, ...] = ()
    refusal_window_seconds: int = DEFAULT_REFUSAL_WINDOW_SECONDS
    max_refusals_per_tool: int = DEFAULT_MAX_REFUSALS_PER_TOOL
    hook: HookOptions = field(default_factory=HookOptions)
    schema_checks: SchemaChecks = field(default_factory=SchemaChecks)
    # Not a field (no annotation): the SHA-256 of the file from_file read, for the audit
    # records; None for a policy built in code or with from_dict.
    source_sha256 = None
    call_timeout_seconds: int | float | None = None
    # ---- added in 0.22
    max_sampling_tokens: int | None = None
    max_sampling_requests_per_session: int | None = None
    # ---- added in 0.25
    max_result_bytes: int | None = None
    max_result_bytes_per_session: int | None = None
    # ---- added in 0.27
    # "block" (the default) refuses the call that brings what a session's calls carried of a known value, in
    # parts of leaks.PART_CHARS characters or more, to most of it; "allow" counts nothing.
    secrets_split_across_calls: str = "block"
    # ---- added in 0.28
    # True: delivered content that holds an image or audio block (which the detector cannot read) gives the
    # session the mark injection_mark, as content at or above mark_at does. Default false.
    mark_media: bool = False
    # ---- added in 0.37
    lock_session_after: LockRule | None = None
    secrets_decoy_paths: tuple[str, ...] = ()
    # ---- added in 0.38
    annotations_action: AnnotationsAction | None = None
    # ---- added in 0.39
    # True: the secret guard also looks for card numbers (Luhn) and IBANs (mod 97), under the rule "secrets".
    secrets_payment_numbers: bool = False
    # ---- added after 0.72
    # limits.max_opaque_result_bytes_per_session: how many characters of text that no check can read (long
    # encoded runs) the results of one run of the proxy may hold. None: no limit.
    max_opaque_result_bytes_per_session: int | None = None
    # limits.max_calls_per_minute_by_label: (label, calls a minute) for all the tools with that label together.
    max_calls_per_minute_by_label: tuple[tuple[str, int], ...] = ()
    # approvals.keep_withheld_results: True has the proxy keep a tool result it withholds, so that a person
    # can read it and release it to the agent without the tool running again (withheld_results.py).
    keep_withheld_results: bool = False

    def __post_init__(self) -> None:
        # A policy can also be built in code, without the loader. An action such
        # as "deny" or "Block" must not get through to mean "anything goes".
        _expect_choice(self.default, "default", ACTIONS)
        for rule in self.tools:
            where = f"tools.{rule.name}"
            _expect_choice(rule.action, f"{where}.action", ACTIONS)
            # Only exactly "block" closes the argument list: "Block" or "deny" would quietly leave it open.
            _expect_choice(rule.other_args, f"{where}.other_args", ("allow", "block"))
            if rule.max_calls_per_minute is not None:  # None: no limit
                _expect_calls_per_minute(rule.max_calls_per_minute, where)
            _check_code_arg_rules(rule.deny_args, f"{where}.deny_args", deny=True)
            _check_code_arg_rules(rule.allow_args, f"{where}.allow_args", deny=False)
            for label in rule.labels:
                _expect_label(label, f"{where}.labels")
            _check_session_limits(rule.max_calls_per_session, rule.max_distinct, where)
            if rule.sources is not None:
                _expect_sources(rule.sources, f"{where}.sources", (tuple,))
            if rule.schema_checks is not None and not isinstance(rule.schema_checks, SchemaChecks):
                raise PolicyError(f"{where}.schema_checks must be a SchemaChecks, got {type_name(rule.schema_checks)}")
        if not isinstance(self.schema_checks, SchemaChecks):
            raise PolicyError(f"schema_checks must be a SchemaChecks, got {type_name(self.schema_checks)}")
        _check_code_arg_rules(self.deny_args, "deny_args", deny=True)
        if self.max_calls_per_minute is not None:
            _expect_calls_per_minute(self.max_calls_per_minute, "limits")
        _check_session_limits(self.max_calls_per_session, self.max_distinct, "limits")
        for key, highest in (("max_sink_bytes_per_session", MAX_SINK_BYTES),
                             ("max_identical_calls", MAX_IDENTICAL_CALLS),
                             ("max_sampling_tokens", MAX_SAMPLING_TOKENS),
                             ("max_sampling_requests_per_session", MAX_SAMPLING_REQUESTS),
                             ("max_result_bytes", MAX_RESULT_BYTES),
                             ("max_result_bytes_per_session", MAX_RESULT_SESSION_BYTES)):
            if getattr(self, key) is not None:
                _expect_whole(getattr(self, key), f"limits.{key}", 1, highest)
        _expect_whole(self.refusal_window_seconds, "approvals.refusal_window_seconds", 0, MAX_REFUSAL_WINDOW_SECONDS)
        _expect_whole(self.max_refusals_per_tool, "approvals.max_refusals_per_tool", 0, MAX_REFUSALS_SETTING)
        for entry in self.server_labels:
            if not isinstance(entry, ServerLabelRule) or not entry.labels:
                raise PolicyError("server_labels must hold ServerLabelRule entries, each with at least one label")
            for label in entry.labels:
                _expect_mark_label(label, f"server_labels.{entry.name}")
        _expect_severity(self.warn_severity, "injection.warn_severity", "null gives no notice")
        _expect_severity(self.mark_at, "injection.mark_at", "null sets no mark")
        _expect_bool(self.mark_media, "injection.mark_media")
        _expect_mark_label(self.injection_mark, "injection.mark")
        if self.call_timeout_seconds is not None:
            _expect_call_timeout(self.call_timeout_seconds)
        for request in self.server_requests:
            _expect_choice(request.action, f"server_requests.{request.name}", ("allow", "block"))
        for request in self.client_requests or ():
            _expect_choice(request.action, f"client_requests.{request.name}", ("allow", "block"))
        for index, flow in enumerate(self.flows):
            _check_flow(flow, f"flows[{index}]")
        _expect_choice(self.secrets_in_arguments, "secrets.in_arguments", ("block", "allow"))
        _expect_choice(self.secrets_in_results, "secrets.in_results", SECRETS_IN_RESULTS)
        _expect_choice(self.secrets_split_across_calls, "secrets.split_across_calls", ("block", "allow"))
        _expect_bool(self.secrets_payment_numbers, "secrets.payment_numbers")
        if self.annotations_action is not None and not isinstance(self.annotations_action, AnnotationsAction):
            raise PolicyError(f"annotations_action must be an AnnotationsAction, got {type_name(self.annotations_action)}")
        if self.lock_session_after is not None and not isinstance(self.lock_session_after, LockRule):
            raise PolicyError(f"lock_session_after must be a LockRule, got {type_name(self.lock_session_after)}")
        self.secrets_decoy_paths = _decoy_paths(_as_list(self.secrets_decoy_paths))
        # The same checks as the loader. Without them, a text written where a
        # tuple belongs (secrets_canaries="my-canary-1") would be read one
        # character at a time by the code that acts on these settings.
        self.secrets_known_values_from_env = _env_names(_as_list(self.secrets_known_values_from_env))
        self.secrets_known_values_ignore_case = _ignore_case_names(
            _as_list(self.secrets_known_values_ignore_case), self.secrets_known_values_from_env
        )
        self.secrets_canaries = _canaries(_as_list(self.secrets_canaries))
        self.secrets_patterns = _code_secret_patterns(self.secrets_patterns)
        _expect_severity(self.block_severity)
        for name, value in (("classify_by_annotations", self.classify_by_annotations),
                            ("hide_blocked_tools", self.hide_blocked_tools),
                            ("require_labels", self.require_labels)):
            _expect_bool(value, name)
        rules = _RuleIndex(self.tools) if self.require_labels else None
        for rule in self.tools:
            if rule.command is not None and not isinstance(rule.command, CommandRule):
                raise PolicyError(f"tools.{rule.name}.command must be a CommandRule")
            if rules is not None and rule.action != "block" and not _labels_said(rules, rule):
                raise PolicyError(
                    f'tools.{rule.name}: "require_labels" is true, so a rule that allows or asks must say its flow '
                    'labels: add "labels" (["untrusted"], ["private"], ["sink"] ..., or [] for none)'
                )
        if not isinstance(self.hook, HookOptions):
            raise PolicyError(f"hook must be a HookOptions, got {type_name(self.hook)}")

    # ---- loading ------------------------------------------------------------

    @classmethod
    def from_file(cls, path: str | Path) -> "Policy":
        """Load a policy from a JSON file.

        Read as "utf-8-sig" because some Windows editors put a byte order mark
        at the start of the UTF-8 files they save. A file in another encoding
        (UTF-16, for example) is reported as not UTF-8. Every error starts with
        the file's name; a JSON syntax error also shows the line and a caret.

        A file that cannot be read raises OSError, as open() does;
        `policy_errors.file_error_message` words it for a person.

        The policy remembers the SHA-256 of the file's bytes, in `source_sha256`,
        so that each audit record can name the policy that decided it. A policy
        built any other way has None there.
        """
        label = str(path)
        try:
            raw = Path(path).read_bytes()
            text = raw.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise PolicyError(unicode_error_message(label, exc)) from exc
        try:
            data = jsonutil.loads(text)  # json.loads keeps the last of two equal keys without a word
        except jsonutil.RepeatedKeyError as exc:  # say so, instead of "not valid JSON"
            raise PolicyError(
                f"{label}: duplicate key {quoted(exc.key)}: a key may appear only once in an object"
            ) from exc
        except json.JSONDecodeError as exc:
            raise PolicyError(json_error_message(label, exc)) from exc
        except (ValueError, RecursionError) as exc:  # absurd nesting, a huge number, NaN or Infinity
            raise PolicyError(f"{label}: not valid JSON ({exc})") from exc
        try:
            policy = cls.from_dict(data)
        except PolicyError as exc:
            raise PolicyError(f"{label}: {exc}") from exc
        policy.source_sha256 = sha256(raw).hexdigest()
        return policy

    @classmethod
    def from_dict(cls, data: Any) -> "Policy":
        _expect_object(data, "the policy", allowed_keys=_TOP_LEVEL_KEYS)
        if SCHEMA_KEY in data and not isinstance(data[SCHEMA_KEY], str):
            raise PolicyError(f"{SCHEMA_KEY} must be text: where an editor finds the policy's JSON Schema "
                              f"(agent-sentinel never reads it), got {type_name(data[SCHEMA_KEY])}")

        default = data.get("default", "block")
        _expect_choice(default, "default", ACTIONS)

        tool_specs = data.get("tools", {})
        _expect_object(tool_specs, "tools")
        tools = [_tool_rule(name, spec) for name, spec in tool_specs.items()]

        injection = data.get("injection", {})
        _expect_object(injection, "injection", allowed_keys=_INJECTION_KEYS)
        severity = injection.get("block_severity", "high")
        _expect_severity(severity)
        warn_severity = injection.get("warn_severity")
        _expect_severity(warn_severity, "injection.warn_severity", "null gives no notice")
        mark_at = injection.get("mark_at")
        _expect_severity(mark_at, "injection.mark_at", "null sets no mark")
        injection_mark = injection.get("mark", UNTRUSTED)
        _expect_mark_label(injection_mark, "injection.mark")
        mark_media = injection.get("mark_media", False)
        _expect_bool(mark_media, "injection.mark_media")

        secrets = data.get("secrets", {})
        _expect_object(secrets, "secrets", allowed_keys=_SECRETS_KEYS)
        in_arguments = secrets.get("in_arguments", "block")
        _expect_choice(in_arguments, "secrets.in_arguments", ("block", "allow"))
        in_results = secrets.get("in_results", "off")
        _expect_in_results(in_results)
        split_across_calls = secrets.get("split_across_calls", "block")
        _expect_choice(split_across_calls, "secrets.split_across_calls", ("block", "allow"))
        payment_numbers = secrets.get("payment_numbers", False)
        _expect_bool(payment_numbers, "secrets.payment_numbers")

        limits = data.get("limits", {})
        _expect_object(limits, "limits", allowed_keys=_LIMITS_KEYS)
        call_timeout = limits.get("call_timeout_seconds")
        if "call_timeout_seconds" in limits:
            _expect_call_timeout(call_timeout)
        approvals = data.get("approvals", {})
        _expect_object(approvals, "approvals", allowed_keys=_APPROVALS_KEYS)

        classify = data.get("classify_by_annotations", True)
        _expect_bool(classify, "classify_by_annotations")
        hide = data.get("hide_blocked_tools", False)
        _expect_bool(hide, "hide_blocked_tools")
        require_labels = data.get("require_labels", False)
        _expect_bool(require_labels, "require_labels")

        client_requests = None
        if "client_requests" in data:
            client_requests = _client_request_rules(data["client_requests"])

        return cls(
            default=default,
            tools=tools,
            block_severity=severity,
            deny_args=_arg_rules(data.get("deny_args", []), "deny_args", deny=True),
            secrets_in_arguments=in_arguments,
            max_calls_per_minute=_calls_per_minute(limits, "limits"),
            server_requests=_server_request_rules(data.get("server_requests", {})),
            secrets_in_results=in_results,
            secrets_known_values_from_env=_env_names(secrets.get("known_values_from_env", [])),
            secrets_canaries=_canaries(secrets.get("canaries", [])),
            secrets_patterns=_secret_patterns(secrets.get("patterns", [])),
            client_requests=client_requests,
            flows=_flow_rules(data.get("flows", [])),
            classify_by_annotations=classify,
            hide_blocked_tools=hide,
            secrets_known_values_ignore_case=secrets.get("known_values_ignore_case", []),
            require_labels=require_labels,
            warn_severity=warn_severity,
            mark_at=mark_at,
            injection_mark=injection_mark,
            server_labels=_server_label_rules(data.get("server_labels", {})),
            max_calls_per_session=_whole_setting(limits, "max_calls_per_session", "limits", 1, MAX_SESSION_CALLS),
            max_sink_bytes_per_session=_whole_setting(limits, "max_sink_bytes_per_session", "limits", 1,
                                                      MAX_SINK_BYTES),
            max_identical_calls=_whole_setting(limits, "max_identical_calls", "limits", 1, MAX_IDENTICAL_CALLS),
            max_sampling_tokens=_whole_setting(limits, "max_sampling_tokens", "limits", 1, MAX_SAMPLING_TOKENS),
            max_sampling_requests_per_session=_whole_setting(
                limits, "max_sampling_requests_per_session", "limits", 1, MAX_SAMPLING_REQUESTS,
            ),
            max_result_bytes=_whole_setting(limits, "max_result_bytes", "limits", 1, MAX_RESULT_BYTES),
            max_result_bytes_per_session=_whole_setting(limits, "max_result_bytes_per_session", "limits", 1,
                                                        MAX_RESULT_SESSION_BYTES),
            secrets_split_across_calls=split_across_calls,
            secrets_payment_numbers=payment_numbers,
            mark_media=mark_media,
            lock_session_after=_lock_rule(limits.get("lock_session_after")),
            max_opaque_result_bytes_per_session=_whole_setting(
                limits, "max_opaque_result_bytes_per_session", "limits", 1, MAX_RESULT_SESSION_BYTES),
            max_calls_per_minute_by_label=_label_rates(limits.get("max_calls_per_minute_by_label")),
            keep_withheld_results=_true_or_false(approvals, "keep_withheld_results", "approvals"),
            secrets_decoy_paths=_decoy_paths(secrets.get("decoy_paths", [])),
            annotations_action=_annotations_action(data.get("annotations_action")),
            max_distinct=_distinct_limits(limits.get("max_distinct", []), "limits.max_distinct"),
            refusal_window_seconds=_whole_setting(
                approvals, "refusal_window_seconds", "approvals", 0, MAX_REFUSAL_WINDOW_SECONDS,
                DEFAULT_REFUSAL_WINDOW_SECONDS,
            ),
            max_refusals_per_tool=_whole_setting(
                approvals, "max_refusals_per_tool", "approvals", 0, MAX_REFUSALS_SETTING, DEFAULT_MAX_REFUSALS_PER_TOOL,
            ),
            hook=_hook_options(data.get("hook", {})),
            schema_checks=_schema_checks(data.get("schema_checks", {}), "schema_checks"),
            call_timeout_seconds=call_timeout,
        )

    # ---- evaluating ---------------------------------------------------------

    def evaluate(
        self,
        tool: str,
        args: dict[str, Any] | None,
        marks: SessionMarks | Iterable[str] | None = None,
        extra_labels: Iterable[str] = (),
        source: str | None = None,
        provenance: Provenance | None = None,
    ) -> Verdict:
        """Decide what should happen to a call of `tool` with `args`.

        In order: a call whose argument names differ only in case is refused;
        then the policy-wide deny_args, which hold for every call; then the
        sources, deny_args and command sections of every wildcard rule that matches
        (an exact rule does not lift them); then the rule with exactly this
        name, or otherwise every wildcard rule that matches, each checked in
        full, and the strictest result wins. With no rule at all, the default.
        A deny_args entry with "action": "ask" makes the call ask, unless
        something refuses it.

        marks:        what the session has read (a SessionMarks, or plain labels
                      such as {"untrusted"} to ask "what if"). When given, the
                      flow rules are applied too, and the stricter of the two
                      verdicts wins (see flow_verdict). None leaves flows out.
        extra_labels: labels the tool has besides those the policy gives it
                      (the firewall passes the ones its MCP annotations imply).
                      The labels its command sections give this call
                      (labels_by_class) are added here.
        source:       where the call's MCP server comes from, as Claude Code
                      names it (source_of_call makes it from a hook event).
                      None: the call comes with no source, which is the case
                      for the proxy, the library, a tool that is no MCP tool
                      and a Claude Code older than v2.1.274. Only a rule with
                      "sources" reads it, and such a rule refuses a call whose
                      source it does not list, None among them.
        provenance:   where the values of the session's marked content came
                      from (see flow_verdict), for the flows with args_from_marked.
        """
        verdict = self._verdict_without_flows(tool, args, source)
        if marks is None or verdict.action == "block":
            return verdict
        flow = self.flow_verdict(
            tool, marks, frozenset(extra_labels) | self.command_labels(tool, args),
            args=args if args is not None else {}, provenance=provenance,
        )
        # A flow that is at least as strict wins a tie: its reason says more (what was read, and where from).
        if flow is not None and _STRICTNESS[flow.action] >= _STRICTNESS[verdict.action]:
            return flow
        return verdict

    def _verdict_without_flows(self, tool: str, args: dict[str, Any] | None, source: str | None = None) -> Verdict:
        """The verdict of the deny rules, tool rules and default, without flows."""
        if args is None:
            args = {}
        if not isinstance(tool, str) or not isinstance(args, dict):
            # Nothing below can check such a call, and what cannot be checked is not let through.
            reason = "the tool name is not text or the arguments are not an object"
            return Verdict("block", reason, NOT_PERMITTED, RULE_MALFORMED)

        verdict = self._argument_and_rule_verdict(tool, args, source)
        if verdict.public != NOT_PERMITTED and self.tool_level_action(tool) == "block":
            # The agent can never call this tool, so naming the argument would help no honest agent fix its
            # call; it would only let one probe the argument rules (the policy-wide deny_args too, through a
            # name that is no tool). The operator still gets the rule that matched.
            verdict = dataclasses.replace(verdict, public=NOT_PERMITTED)
        return verdict

    def requirements_for(self, tool: str) -> tuple[Requirement, ...]:
        """The requires entries of every tool rule that matches `tool` (tools.NAME.requires).

        Since 0.56 a wildcard's entries apply next to an exact rule's, as its
        deny_args and labels do: a requirement only ever adds a refusal, and
        an exact rule written to change a tool's action must not drop it.
        """
        if not isinstance(tool, str):
            return ()
        return tuple(dict.fromkeys(req for rule in self.tools if rule.matches(tool) for req in rule.requires))

    def required_args(self, tool: str) -> frozenset[str]:
        """The arguments of `tool` that some requires entry compares: what a call of it that succeeded must keep."""
        return frozenset(name for rule in self.tools for req in rule.requires if req.tool == tool
                         for name in req.same_args)

    def resets_requirements(self, tool: str) -> bool:
        """Whether a call of `tool` makes earlier calls done stop counting (a requires entry's reset_by)."""
        return any(glob_matches(pattern, tool) for rule in self.tools for req in rule.requires
                   for pattern in req.reset_by)

    def named_by_a_rule(self, tool: str) -> bool:
        """Whether a tool rule with exactly this name decides for `tool` (not only a wildcard, or the default)."""
        return any(not rule.is_glob for rule in _deciding_rules(self.tools, tool))

    def _argument_and_rule_verdict(self, tool: str, args: dict[str, Any], source: str | None = None) -> Verdict:
        """The policy-wide deny_args first; then the tool rules that decide for `tool`, or the default."""
        clash = _case_clash(args)
        if clash is not None:
            return clash
        asks: list[Verdict] = []
        denied = _denied_argument(self.deny_args, args, "deny_args", asks)
        if denied is not None:
            return denied

        rules = _deciding_rules(self.tools, tool)
        for rule in self.tools:
            if rule.is_glob and rule.matches(tool) and not any(rule is chosen for chosen in rules):
                # An exact rule decides for this tool, but a wildcard's restrictions still hold, as its
                # labels and rate limit do: deny rules only ever add blocks.
                denied = _restrictions(rule, args, asks, source)
                if denied is not None:
                    return denied
        if not rules:
            reason = f"no rule for '{printable(tool, limit=80)}', default is {self.default}"
            return max([*asks, _rule_verdict(self.default, reason, RULE_DEFAULT)], key=_strictness)

        # Strictest wins, so a block holds whatever else matches and the order of
        # the rules in the file does not matter. max() returns the first of equals,
        # which keeps file order between verdicts that are equally strict, and puts
        # an "ask" of an argument rule (which says why) before a rule's own "ask".
        verdicts = [*asks, *(_apply_rule(rule, args, source) for rule in rules)]
        return max(verdicts, key=_strictness)

    def server_request_verdict(self, method: str) -> Verdict:
        """Decide whether the server may send the client a request or notification with this method.

        An exact method name beats a wildcard; among matching wildcards a
        block wins. With no matching rule the request is allowed, as it was
        before this section existed, and the verdict names no rule. A policy
        closes that with "*": "block".
        """
        return _method_verdict(self.server_requests, method, "server_requests")

    def mcp_prompt_verdict(self, name: str) -> Verdict:
        """Decide whether the user may run the MCP prompt with this name as a command (hook.mcp_prompts).

        Read like server_requests: an exact name beats a wildcard, among
        matching wildcards a block wins, and a name no entry matches is
        allowed with no rule named. The name is the command's name as Claude
        Code's UserPromptExpansion event gives it. A name that is not text is
        blocked as malformed.

        How Claude Code spells the name there is not confirmed (with a slash
        before it or not, as mcp__server__prompt or as server:prompt), so a
        name that no entry written out allows is also refused when a block
        entry matches another spelling of it (_prompt_name_key): without
        regard to case, to white space and slashes before it, to characters
        that draw nothing, and with server:prompt read as
        mcp__server__prompt. An allow never widens that way: it holds for
        the name as written, or a server named DOCS would borrow the allow
        of docs.
        """
        verdict = _method_verdict(self.hook.mcp_prompts, name, MCP_PROMPTS_SECTION)
        if verdict.action != "allow" or not isinstance(name, str):
            return verdict
        if any(not rule.is_glob and rule.name == name for rule in self.hook.mcp_prompts):
            return verdict  # allowed by its own name, written out
        key = _prompt_name_key(name)
        for rule in self.hook.mcp_prompts:
            if rule.action == "block" and _glob_matches(tuple(_prompt_name_key(rule.name).split("*")), key):
                return Verdict("block", f"{MCP_PROMPTS_SECTION} rule '{rule.name}' says block, and matches another "
                                        "spelling of the name", NOT_PERMITTED, f"{MCP_PROMPTS_SECTION}.{rule.name}")
        return verdict

    def server_request_action(self, method: str) -> str:
        """Return "allow" or "block" for a request the server sends to the client (see server_request_verdict)."""
        return self.server_request_verdict(method).action

    def client_request_verdict(self, method: str) -> Verdict:
        """Decide whether the client may send the server a request or notification with this method.

        The "client_requests" section, which mirrors "server_requests": an
        exact method name beats a wildcard, and among matching wildcards a
        block wins; the verdict's rule is "client_requests.<name as written>".
        A method no rule matches is allowed with rule None, which is also the
        answer for every method when the section is absent (the behaviour
        before 0.5). A method that is not text is blocked as malformed.

        The methods in POLICY_CHECKED_METHODS (tools/call, resources/read,
        resources/subscribe) are always allowed here: the "tools" rules decide
        them, call by call. For prompts/get see `checks_prompts`.

        The proxy answers a blocked request with a JSON-RPC error (the C44
        proposal suggests code -32601, "method not found") that names no rule.
        """
        if not isinstance(method, str):
            return Verdict("block", "the method name is not text", NOT_PERMITTED, RULE_MALFORMED)
        if method in POLICY_CHECKED_METHODS:
            return Verdict("allow", f"{method} is decided by the tools rules, not client_requests", PERMITTED)
        return _method_verdict(self.client_requests or (), method, "client_requests")

    def client_request_action(self, method: str) -> str:
        """Return "allow" or "block" for a request the client sends to the server (see client_request_verdict)."""
        return self.client_request_verdict(method).action

    @property
    def sets_injection_mark(self) -> bool:
        """Whether delivered content can give the session injection_mark: injection.mark_at or mark_media is set."""
        return self.mark_at is not None or self.mark_media

    @property
    def checks_prompts(self) -> bool:
        """Whether prompts/get must be checked like a tool call named "prompts/get".

        True when the policy opts in: it has a "client_requests" section (even
        an empty one), or a "tools" rule named exactly "prompts/get". A
        wildcard such as "*" does not opt in, so a policy written before 0.5
        keeps forwarding prompts/get as it did. Once opted in, prompts/get is
        judged like any call: deny_args, the secret guard, the tools rules
        (wildcards included), the default, rate limits and flows.

        The proxy checks it after client_request_verdict, as
        `firewall.check_call("prompts/get", {"name": <prompt name>, "arguments": <its arguments, or {}>})`,
        so a policy can allow prompts by name ({"arg": "name", "one_of": [...]})
        and deny values in any argument ("arg": "*").
        """
        return self.client_requests is not None or any(rule.name == PROMPTS_GET for rule in self.tools)

    def tool_level_action(self, tool: str) -> str:
        """The action for `tool` before any argument is looked at: "allow", "ask" or "block".

        The action of the rule with exactly this name; otherwise the strictest
        action among the wildcard rules that match; otherwise the default. For
        hiding tools that the policy blocks outright (hide_blocked_tools): a
        tool for which this is "block" can never be called, whatever its
        arguments. The reverse does not hold: deny rules, allow rules, flows,
        rate limits and the secret guard can still refuse a call to a tool for
        which this is "allow". A name that is not text gets "block".
        """
        if not isinstance(tool, str):
            return "block"
        rules = _deciding_rules(self.tools, tool)
        if not rules:
            return self.default
        return max((rule.action for rule in rules), key=lambda action: _STRICTNESS[action])

    def may_ask(self) -> bool:
        """True if some call can be sent to a person: the default or a rule says "ask", a deny_args entry
        has "action": "ask", a command section asks (ask_classes, or "unreadable": "ask" when it judges
        any class), or a flow rule asks. For the notes of `hook install` and `wrap`."""
        if self.default == "ask" or any(entry.action == "ask" for entry in self.deny_args):
            return True
        for rule in self.tools:
            if rule.action == "ask" or any(entry.action == "ask" for entry in rule.deny_args):
                return True
            section = rule.command
            if section is not None and (section.ask_classes or section.judges and section.unreadable == "ask"):
                return True
        return any(flow.action == "ask" for flow in self.flows)

    def tool_labels(self, tool: str) -> frozenset[str]:
        """The flow labels the policy gives `tool`: those of EVERY rule that matches it.

        Unlike actions, labels add up: an exact rule does not drop the labels of
        a wildcard that also matches, just as it does not lift a wildcard's
        rate limit. A label only ever adds a restriction, so an exception
        written for some other reason must not quietly remove one.
        """
        if not isinstance(tool, str):
            return frozenset()
        return frozenset(label for rule in self.tools if rule.labels and rule.matches(tool) for label in rule.labels)

    def command_labels(self, tool: str, args: Any) -> frozenset[str]:
        """The flow labels one call gets from the labels_by_class of the command sections that match `tool`.

        Like tool labels, they add up over every rule that matches. A command
        that cannot be read gets every label its sections could give.
        """
        if not isinstance(tool, str) or args is None:
            return frozenset()
        return frozenset(label for rule in self.tools
                         if rule.command is not None and rule.command.labels_by_class and rule.matches(tool)
                         for label in rule.command.labels(args))

    def schema_checks_for(self, tool: str) -> SchemaChecks:
        """The schema_checks that apply to `tool` (the proxy's checks against the server's schemas), every value set.

        For each setting: the exact rule of the tool, if it sets it; else the
        strictest of the wildcards that match and set it; else the top-level
        "schema_checks"; else SCHEMA_CHECK_DEFAULTS. So an exact rule can make
        an exception for one tool with a sloppy schema, as it can for an
        action, but only by naming the setting: since 0.56 an exact rule that
        says nothing of it no longer drops a wildcard's.
        """
        matching = [rule for rule in self.tools if rule.matches(tool)] if isinstance(tool, str) else []
        exact = [rule for rule in matching if not rule.is_glob]
        wildcards = [rule for rule in matching if rule.is_glob]
        settings: dict[str, str] = {}
        for key, choices in SCHEMA_CHECK_CHOICES.items():
            given = []
            for rules in (exact, wildcards):
                given = [getattr(rule.schema_checks, key) for rule in rules if rule.schema_checks is not None]
                given = [value for value in given if value is not None]
                if given:
                    break
            if given:
                settings[key] = max(given, key=choices.index)  # the choices are listed from loosest to strictest
            else:
                top = getattr(self.schema_checks, key)
                settings[key] = top if top is not None else SCHEMA_CHECK_DEFAULTS[key]
        return SchemaChecks(**settings)

    @property
    def uses_schema_checks(self) -> bool:
        """Whether any tool's calls or results are checked against the server's schemas (so the proxy keeps them)."""
        return self.schema_checks.enabled() or any(
            rule.schema_checks is not None and rule.schema_checks.enabled() for rule in self.tools)

    def flow_verdict(
        self, tool: str, marks: SessionMarks | Iterable[str], extra_labels: Iterable[str] = (),
        args: dict[str, Any] | None = None, provenance: Provenance | None = None,
    ) -> Verdict | None:
        """The verdict of the flow rules for a call of `tool` in a session with these marks, or None.

        A flow rule applies when the tool has the rule's `then` label (from the
        policy, or in `extra_labels`) and the session has every mark in its
        `after`, unless the rule has unless_args and the call's `args` meet
        them (read as allow_args are; with the rule's other_args). A rule with
        args_from_marked applies only when one of those arguments holds a value
        that content with one of its `after` marks held (`provenance`, see
        session.py), or that may have: when `provenance` is None (not known),
        when the session state cannot be trusted, or when a mark's provenance
        is unknown. Of the rules that apply, the strictest wins, and the first
        in the file among equals; its id is "flows[<index>]", or
        "flows[<index>].unless_args[<j>]" (or ".other_args") for the part of
        the exception the call did not meet, with that argument as
        matched_arg. Without `args`, no exception holds. None when no rule
        applies. The agent is told NOT_PERMITTED, as for any rule; the reason,
        for the audit log, says what was read and which tool delivered it.
        """
        if not self.flows or not isinstance(tool, str):
            return None
        if not isinstance(marks, SessionMarks):
            marks = SessionMarks.of(marks)
        labels = self.tool_labels(tool) | frozenset(extra_labels)
        chosen: tuple[int, FlowRule, Verdict | None, str] | None = None
        for index, flow in enumerate(self.flows):
            if flow.then in labels and marks.has_all(flow.after):
                unmet = _unmet_exception(index, flow, args)
                if flow.unless_args and unmet is None:
                    continue  # the call meets the exception: this flow does not apply
                why = _value_from_marked(flow, args, marks, provenance) if flow.args_from_marked else ""
                if why is None:
                    continue  # no argument it names holds a value from such content
                if chosen is None or _STRICTNESS[flow.action] > _STRICTNESS[chosen[1].action]:
                    chosen = (index, flow, unmet, why)
        if chosen is None:
            return None
        index, flow, unmet, why = chosen
        reason = _flow_reason(index, flow, tool, marks) + (f"; {why}" if why else "")
        if unmet is None:
            return Verdict(flow.action, reason, NOT_PERMITTED, f"flows[{index}]")
        reason += f"; the call does not meet the flow's exception ({unmet.reason})"
        return Verdict(flow.action, reason, NOT_PERMITTED, unmet.rule, unmet.matched_arg)

    def provenance_labels(self) -> frozenset[str]:
        """The marks whose content's values the session keeps: the `after` of every flow with args_from_marked."""
        return frozenset(label for flow in self.flows if flow.args_from_marked for label in flow.after)

    def server_marks(self, server: str | None) -> frozenset[str]:
        """The marks server_labels gives everything the server of this name delivers (proxy --name; None: no name)."""
        return frozenset(label for rule in self.server_labels if rule.matches(server) for label in rule.labels)

    def sampling_flow_verdict(self, marks: SessionMarks | Iterable[str]) -> Verdict | None:
        """The verdict on a sampling request (sampling/createMessage) in a session with these marks, or None.

        The answer to a sampling request is text the client's model writes
        from the conversation, sent to the server: data leaves as it would
        through a tool labelled "sink". So the first "block" flow whose
        "then" is "sink" and whose "after" marks the session holds refuses
        it, as it would refuse such a call. An "ask" flow does not apply:
        a sampling request is not a call anyone is asked about. Nor does one
        with args_from_marked: a sampling request has no arguments, so none
        holds a value that marked content held.
        """
        if not self.flows:
            return None
        if not isinstance(marks, SessionMarks):
            marks = SessionMarks.of(marks)
        for index, flow in enumerate(self.flows):
            if flow.args_from_marked:
                continue
            if flow.action == "block" and flow.then == SINK and marks.has_all(flow.after):
                reason = _flow_reason(index, flow, SAMPLING_CREATE, marks)
                return Verdict("block", f"{reason} (a sampling request is judged as a call to a sink)", NOT_PERMITTED,
                               f"flows[{index}]")
        return None

    def call_limits(self, tool: str) -> list[tuple[str, int]]:
        """Return the (bucket name, calls per minute) limits that apply to a call of `tool`.

        "*" is the limit for all tools together. "rule:<name>" is the limit of
        one rule. Every rule that matches counts, an exact name and wildcards
        alike: a limit on "delete_*" still covers a tool that also has a rule
        of its own, because a limit that an exception could lift would not be
        much of a limit. `limit_rule` turns a bucket name into a rule id.
        """
        limits: list[tuple[str, int]] = []
        if self.max_calls_per_minute is not None:
            limits.append(("*", self.max_calls_per_minute))
        if isinstance(tool, str):
            limits.extend(
                (f"rule:{rule.name}", rule.max_calls_per_minute)
                for rule in self.tools
                if rule.max_calls_per_minute is not None and rule.matches(tool)
            )
            if self.max_calls_per_minute_by_label:
                labels = self.tool_labels(tool)
                limits.extend((f"label:{label}", most) for label, most in self.max_calls_per_minute_by_label
                              if label in labels)
        return limits

    # ---- advice for the author ------------------------------------------------

    def warnings(self) -> list[str]:
        """Things that are valid but probably not what the author meant. Printed by `validate`."""
        found: list[str] = []
        if self.default == "allow":
            found.append('default is "allow", so every tool without a rule can be called; "block" is the safe default')
        found.extend(_empty_match_warnings("deny_args", self.deny_args, ()))
        for rule in self.tools:
            found.extend(_empty_match_warnings(f"tools.{rule.name}", rule.deny_args, rule.allow_args))
        found.extend(_overridden_glob_warnings(self.tools))
        found.extend(_shadowed_glob_warnings(self.tools))
        found.extend(_missing_root_warnings(self))
        found.extend(_shared_host_warnings(self))
        found.extend(_variable_root_warnings(self))
        found.extend(_flow_warnings(self))
        found.extend(_label_warnings(self))
        found.extend(_rule_of_two_warnings(self))
        found.extend(_injection_warnings(self))
        found.extend(_session_limit_warnings(self))
        found.extend(_client_request_warnings(self))
        found.extend(_source_warnings(self))
        found.extend(known_value_warnings(self))
        found.extend(_guard_off_warnings(self))
        found.extend(_method_name_warnings(self))
        found.extend(_tool_case_warnings(self))
        found.extend(_nested_arg_warnings(self))
        return found

    def describe_rule(self, rule_id: str) -> str | None:
        """What the rule with this id checks, for the operator; None if this policy has no such rule.

        For `explain` and similar tools that start from an audit record. Never
        show the result to the agent: it names patterns and rules. An audit log
        is a plain file anyone with access can edit, so a `rule` read from it
        may be anything: what is not text, or not an id this policy has, gives None.
        """
        if not isinstance(rule_id, str):
            return None
        fixed = {
            RULE_DEFAULT: f'the default: "{self.default}" for every tool without a rule',
            RULE_SECRETS: "the secret guard: the arguments hold what looks like a key or token (secrets.in_arguments)",
            RULE_INJECTION: f"the injection detector: a finding at or above '{self.block_severity}' "
                            "(injection.block_severity)",
            RULE_UNSCANNABLE: "content of a type that cannot be read is refused",
            RULE_MALFORMED: "a call or message whose shape cannot be checked is refused",
            RULE_QUARANTINE: "the tool was removed from the tool list (its description was flagged, it changed "
                             "after it was first seen, or its list could not be checked)",
            RULE_CALLER: "the program that uses the firewall blocked it (Firewall.block)",
            RULE_SESSION: "the session state (flow marks, session limits) could not be read or kept, so the call was "
                          "refused or the result withheld; the reason says why (a missing or damaged session file, a "
                          "state folder that cannot be written, or more values or counters than a session keeps)",
            RULE_STOP: "agent-sentinel was stopped (agent-sentinel stop): every call is refused until a person runs "
                       "agent-sentinel resume",
            RULE_REQUIRES: "a tool rule's requires: the call needs an earlier call of another tool that succeeded, "
                           "with the same values (tools.NAME.requires)",
            RULE_ANNOTATIONS: "annotations_action: no rule names the tool, and its MCP annotations do not say it only "
                              "reads (readOnlyHint true, destructiveHint not true), or say so and the setting still "
                              "asks",
            RULE_SESSION_LOCKED: "the session was locked after one of its calls was refused "
                                 "(limits.lock_session_after): its calls to a sink, or all of them, are refused until "
                                 "a person runs agent-sentinel resume --session ID",
            RULE_SECRETS_DECOY: "the call named a decoy file (secrets.decoy_paths): a file planted so that only an "
                                "agent looking for secrets finds it",
            RULE_HOOK_FAILED: "the Claude Code hook could not finish its checks (a policy that does not load, or "
                              "session state that cannot be used), so it refused",
            RULE_HOOK_CONFIG_CHANGES: f'hook.config_changes is "{self.hook.config_changes}": the Claude Code hook '
                                      "refuses a change to Claude Code's settings or skills made during a session",
            RULE_HOOK_POLICY_CHANGES: "the policy file changed during the Claude Code session, and the policy the "
                                      'session began with has hook.policy_changes "block": the hook refuses every '
                                      "event of that session until a new session starts or the old file is back",
            RULE_AUDIT: "the audit record could not be written, and --audit-required refuses what is not recorded",
            RULE_SCHEMA_ARGUMENTS: "the proxy's check of a call's arguments against the input schema the server "
                                   "declared for the tool (schema_checks.arguments, schema_checks.undeclared_args)",
            RULE_SCHEMA_RESULT: "the proxy's check of a result's structuredContent against the output schema the "
                                "server declared for the tool (schema_checks.results)",
            RULE_SCHEMA_REMOTE_REFS: "the tool's schema refers to something outside itself, such as a $ref to a "
                                     "web address, so the tool was quarantined (schema_checks.remote_refs)",
            RULE_INCLUDE_CONTEXT: "a sampling request that asks the client to include context (includeContext other "
                                  "than 'none') is refused by the proxy",
            RULE_UNDECLARED_CAPABILITY: "a sampling request from a server whose client did not declare the sampling "
                                        "capability is refused by the proxy",
        }
        if rule_id in fixed:
            return fixed[rule_id]
        secret_part = self._describe_secret_rule(rule_id)
        if secret_part is not None:
            return secret_part
        if rule_id == "limits.max_calls_per_minute" and self.max_calls_per_minute is not None:
            return f"at most {self.max_calls_per_minute} call(s) per minute for all tools together"
        if rule_id.startswith(LABEL_CALLS_LIMIT + "."):
            label = rule_id[len(LABEL_CALLS_LIMIT) + 1:]
            most = dict(self.max_calls_per_minute_by_label).get(label)
            if most is not None:
                return (f"at most {most} call(s) per minute for all the tools with the label "
                        f"'{printable(label, limit=60)}' together ({LABEL_CALLS_LIMIT})")
        if rule_id == OPAQUE_RESULT_BYTES_LIMIT:
            if self.max_opaque_result_bytes_per_session is None:
                return (f"{OPAQUE_RESULT_BYTES_LIMIT}: how much text that no check can read (long encoded runs) "
                        "the results of one run of the proxy may hold (not set)")
            return (f"at most {self.max_opaque_result_bytes_per_session} characters of text that no check can "
                    "read (long encoded runs) in the results of one run of the proxy; a result past that is "
                    f"withheld ({OPAQUE_RESULT_BYTES_LIMIT})")
        session_limit = self._describe_session_limit(rule_id)
        if session_limit is not None:
            return session_limit
        if rule_id == SAMPLING_TOKENS_LIMIT:
            if self.max_sampling_tokens is None:
                return "limits.max_sampling_tokens: how many tokens a server's sampling request may ask for (not set)"
            return (f"a server's sampling request may ask for at most {self.max_sampling_tokens} tokens "
                    "(limits.max_sampling_tokens)")
        if rule_id == SAMPLING_REQUESTS_LIMIT:
            if self.max_sampling_requests_per_session is None:
                return ("limits.max_sampling_requests_per_session: how many sampling requests a server may send "
                        "(not set)")
            return (f"at most {self.max_sampling_requests_per_session} sampling request(s) from each server in one "
                    "run of the proxy (limits.max_sampling_requests_per_session)")
        if rule_id == RESULT_BYTES_LIMIT:
            if self.max_result_bytes is None:
                return "limits.max_result_bytes: how large a result the model may be given at once (not set)"
            return (f"a result of a tool, a resource or a prompt larger than {self.max_result_bytes} bytes is "
                    "withheld (limits.max_result_bytes)")
        if rule_id == RESULT_SESSION_BYTES_LIMIT:
            if self.max_result_bytes_per_session is None:
                return ("limits.max_result_bytes_per_session: how many bytes of results the model may be given in "
                        "one run of the proxy (not set)")
            return (f"at most {self.max_result_bytes_per_session} bytes of results of tools, resources and prompts "
                    "in one run of the proxy; a result past that is withheld (limits.max_result_bytes_per_session)")
        if rule_id == RULE_CALL_TIMEOUT:
            if self.call_timeout_seconds is None:
                return "limits.call_timeout_seconds: a call the server does not answer in time is cancelled (not set)"
            return (f"a call the server does not answer within {self.call_timeout_seconds:g} seconds is answered "
                    "with an error and cancelled (limits.call_timeout_seconds)")
        indexed = re.fullmatch(rf"deny_args{_INDEX}", rule_id)
        if indexed:
            entry = _entry(self.deny_args, indexed.group(1))
            return None if entry is None else f"policy-wide deny rule, {entry.describe()}"
        indexed = re.fullmatch(rf"flows{_INDEX}(?:\.unless_args{_INDEX}|\.(other_args))?", rule_id)
        if indexed:
            return self._describe_flow_part(*indexed.groups())
        for section, requests, who in (
            ("server_requests", self.server_requests, "server"),
            ("client_requests", self.client_requests or (), "client"),
        ):
            if rule_id.startswith(section + "."):
                name = rule_id[len(section) + 1:]
                for request in requests:
                    if request.name == name:
                        return f"{who} request rule '{name}': {request.action}"
                return None
        if rule_id.startswith(MCP_PROMPTS_SECTION + "."):
            name = rule_id[len(MCP_PROMPTS_SECTION) + 1:]
            for entry in self.hook.mcp_prompts:
                if entry.name == name:
                    return (f"MCP prompt rule '{name}': {entry.action} (the Claude Code hook judges a prompt the user "
                            "runs as a command by its name; it never sees the prompt's text)")
            return None
        for rule in self.tools:
            found = _describe_tool_rule_part(rule, rule_id)
            if found is not None:
                return found
        return None

    def _describe_session_limit(self, rule_id: str) -> str | None:
        """describe_rule for the session limits in "limits" (those of a tool rule: _describe_tool_rule_part)."""
        if rule_id == SESSION_CALLS_LIMIT and self.max_calls_per_session is not None:
            return f"at most {self.max_calls_per_session} call(s) in one session for all tools together"
        if rule_id == SINK_BYTES_LIMIT and self.max_sink_bytes_per_session is not None:
            return (f"at most {self.max_sink_bytes_per_session} byte(s) of arguments (as JSON) sent to tools "
                    "labelled 'sink' in one session")
        if rule_id == IDENTICAL_CALLS_LIMIT and self.max_identical_calls is not None:
            return f"the same call (tool and arguments) at most {self.max_identical_calls} time(s) in one session"
        indexed = re.fullmatch(rf"limits\.max_distinct{_INDEX}", rule_id)
        if indexed:
            entry = _entry(self.max_distinct, indexed.group(1))
            return None if entry is None else f"session limit: {entry.describe()}, for all tools together"
        return None

    def _describe_flow_part(self, index: str, entry: str | None, other_args: str | None) -> str | None:
        """describe_rule for "flows[i]", "flows[i].unless_args[j]" and "flows[i].other_args"."""
        flow = _entry(self.flows, index)
        if flow is None:
            return None
        text = f"flow rule: {flow.describe()}"
        if entry is not None:
            exception = _entry(flow.unless_args, entry)
            if exception is None:
                return None
            return f"{text}; the call did not meet its exception unless_args[{entry}] ({exception.describe()})"
        if other_args is not None:
            if not flow.unless_args or flow.other_args != "block":
                return None
            named = ", ".join(quoted(allow.arg) for allow in flow.unless_args)
            return f"{text}; the call had an argument its unless_args do not name ({named})"
        return text

    def _describe_secret_rule(self, rule_id: str) -> str | None:
        """describe_rule for the parts of the secret guard. Never names a canary or a value."""
        if rule_id == RULE_SECRETS_IN_RESULTS:
            return f"the secret guard on tool results: {self.secrets_in_results} (secrets.in_results)"
        if rule_id == RULE_SECRETS_CANARIES and self.secrets_canaries:
            return f"one of the {len(self.secrets_canaries)} canary string(s) in secrets.canaries"
        if rule_id == RULE_SECRETS_PARTS:
            return ("the secret guard across calls: the session's calls carried most of a known value in parts "
                    f"({self.secrets_split_across_calls}, secrets.split_across_calls)")
        if rule_id == RULE_SECRETS_KNOWN_VALUES and self.secrets_known_values_from_env:
            names = ", ".join(self.secrets_known_values_from_env)
            return f"the value of one of these environment variables: {names} (secrets.known_values_from_env)"
        indexed = re.fullmatch(rf"secrets\.patterns{_INDEX}", rule_id)
        if indexed:
            pattern = _entry(self.secrets_patterns, indexed.group(1))
            return None if pattern is None else f"custom secret format {pattern.describe()}"
        return None


# ---- applying a rule ----------------------------------------------------------

def _method_verdict(rules: Sequence[_NamedRule], method: Any, section: str) -> Verdict:
    """The verdict of a server_requests or client_requests section for one method.

    An exact name beats a wildcard; among matching wildcards a block wins.
    No matching rule: allowed, and the verdict names no rule.
    """
    if not isinstance(method, str):
        return Verdict("block", "the method name is not text", NOT_PERMITTED, RULE_MALFORMED)
    matching = _deciding_rules(rules, method)
    for rule in matching:
        if rule.action == "block":
            return Verdict("block", f"{section} rule '{rule.name}' says block", NOT_PERMITTED, f"{section}.{rule.name}")
    if matching:
        name = matching[0].name
        return Verdict("allow", f"{section} rule '{name}' says allow", PERMITTED, f"{section}.{name}")
    return Verdict("allow", f"no {section} rule matches, so it is allowed", PERMITTED)


def _prompt_name_key(name: str) -> str:
    """A prompt's name, or the name of a hook.mcp_prompts entry, as block entries are compared: without the
    characters that draw nothing and in NFKC form (textutil.folded_text), without regard to case, without
    the white space and slashes before it and the white space after it, and with "server:prompt" written
    as "mcp__server__prompt". One pass over the text for each step."""
    key = _BEFORE_A_PROMPT_NAME.sub("", folded_text(name)).rstrip().casefold()
    server, colon, prompt = key.partition(":")
    if colon and not key.startswith(_MCP_NAME_START):
        key = f"{_MCP_NAME_START}{server}__{prompt}"
    return key


def _flow_reason(index: int, flow: FlowRule, tool: str, marks: SessionMarks) -> str:
    """The audit reason of a flow verdict: what the session read, where from, and what the tool is.

    Tool names in it are chosen by the agent or the server, so they are shortened and escaped.
    """
    if marks.everything:
        seen = f"the session state cannot be trusted ({marks.why}), so every mark counts as set"
    else:
        parts = []
        for label in flow.after:
            cause = marks.marks.get(label)
            source = f" from '{printable(cause.tool, limit=80)}'" if cause is not None and cause.tool else ""
            how = [f"server '{printable(cause.server, limit=64)}'"] if cause is not None and cause.server else []
            how += [printable(cause.channel, limit=100)] if cause is not None and cause.channel else []
            via = f" ({', '.join(how)})" if how else ""
            when = f" at {cause.time}" if cause is not None and cause.time else ""
            parts.append(f"'{label}' content{source}{via}{when}")
        seen = "the agent has read " + " and ".join(parts)
    outcome = "is refused" if flow.action == "block" else "needs approval"
    return (
        f"flow rule flows[{index}]: {seen}, and '{printable(tool, limit=80)}' is labelled "
        f"'{flow.then}', so the call {outcome}"
    )


def _value_from_marked(
    flow: FlowRule, args: dict[str, Any] | None, marks: SessionMarks, provenance: Provenance | None
) -> str | None:
    """Why a flow with args_from_marked applies to this call (for its audit reason; "" says nothing more), or
    None when it does not: no argument it names holds a value that content with one of its marks held.

    Fail closed: when the session state cannot be trusted, when nothing is
    known of where values came from (`provenance` None), when a mark's
    provenance is unknown, and for an argument too long to read, any value
    of an argument counts as from such content. A value none of whose words
    has the shape of an address (or holds an "@"), URL, host, account-like
    word or grouped number never does (session.argument_values). Argument
    names are matched exactly. With the flow's user_values, a value the user
    typed in the session's prompts (or its first prompt) does not count
    (session.Provenance.not_typed_by_the_user); a state that cannot be read
    exempts nothing. Only an argument written in ASCII is exempted so: values
    are compared folded, and folding makes a look-alike (the address the
    user typed with a Cyrillic "e", U+0435) the value the user typed.
    """
    if marks.everything:
        return ""  # the reason already says that the session state cannot be trusted
    for name in flow.args_from_marked:
        if not isinstance(args, dict) or name not in args:
            continue
        shown = quoted(name, limit=80)
        values = argument_values(args[name])
        if values is None:
            return f"its argument {shown} is too long to compare with what was read, so it counts as holding a " \
                   "value from it"
        if not values:
            continue
        if provenance is None:
            return f"where the values of what was read came from is not known, so its argument {shown} counts as " \
                   "holding one"
        if flow.user_values and _written_in_ascii(args[name]):
            values = provenance.not_typed_by_the_user(values, flow.user_values)
            if not values:
                continue  # every value in it is one the user typed (user_values)
        found = provenance.source(flow.after, values)
        if found is None:
            continue
        label, certain = found
        if certain:
            return f"its argument {shown} holds a value that '{label}' content held"
        return (f"the values of the '{label}' content were not all kept, so its argument {shown} counts as holding "
                "one of them")
    return None


def _written_in_ascii(value: Any) -> bool:
    """Whether an argument's value is written in ASCII only (as JSON), so that its folded values are as written."""
    try:
        return json.dumps(value, ensure_ascii=False).isascii()
    except (TypeError, ValueError, RecursionError):
        return False


def _strictness(verdict: Verdict) -> int:
    return _STRICTNESS[verdict.action]


def _apply_rule(rule: ToolRule, args: dict[str, Any], source: str | None = None) -> Verdict:
    """Check a call against one rule: its sources, deny_args and command section, its allow_args, its other_args,
    then its action."""
    where = f"tools.{rule.name}"
    asks: list[Verdict] = []
    denied = _restrictions(rule, args, asks, source)
    if denied is not None:
        return denied
    refused = _allow_list_failure(rule.allow_args, rule.other_args, args, where, "allow_args")
    if refused is not None:
        return refused
    action = _rule_verdict(rule.action, f"rule '{rule.name}' says {rule.action}", where)
    return max([*asks, action], key=_strictness)


def _allow_list_failure(
    entries: tuple[ArgRule, ...], other_args: str, args: dict[str, Any], where: str, list_name: str
) -> Verdict | None:
    """The block for the first entry of an allow list (allow_args, or a flow's unless_args) the call fails, or None.

    Each entry's argument must be given (unless it is optional) with a value
    the entry accepts; with other_args "block", every top-level argument must
    be named by an entry. A name that is an entry's name in another case
    ("Path" for "path") is never accepted, whatever other_args says: its id
    is that entry's. Ids: "<where>.<list_name>[<i>]" and "<where>.other_args".
    """
    allow_names = {allow.arg for allow in entries}
    if allow_names:
        # A server that reads names ignoring case (Go's encoding/json does) would take "Path" for "path":
        # a name that is an entry's name in another case is not accepted, even with other_args "allow".
        folded = {allow.arg.casefold(): index for index, allow in reversed(list(enumerate(entries)))}
        for name in args:
            if isinstance(name, str) and name not in allow_names and name.casefold() in folded:
                reason = f"argument '{printable(name, limit=60)}' is not accepted by the policy"
                return _argument_block(reason, f"{where}.{list_name}[{folded[name.casefold()]}]", _bounded_name(name))

    for index, allow in enumerate(entries):
        rule_id = f"{where}.{list_name}[{index}]"
        if allow.arg not in args:
            if allow.optional:
                continue
            return _argument_block(f"argument '{allow.arg}' is required by the policy but missing", rule_id, allow.arg)
        if not _is_allowed(allow, args[allow.arg]):
            return _argument_block(VALUE_NOT_PERMITTED.format(allow.arg), rule_id, allow.arg)

    if other_args == "block":
        # Top level only. An allowed argument cannot carry more arguments inside
        # it, because _is_allowed refuses objects.
        for name in args:
            if name not in allow_names:
                # The name is chosen by the agent: shorten and escape it before repeating it.
                reason = f"argument '{printable(name, limit=60)}' is not accepted by the policy"
                return _argument_block(reason, f"{where}.other_args", _bounded_name(name))
    return None


def _restrictions(
    rule: ToolRule, args: dict[str, Any], asks: list[Verdict], source: str | None = None
) -> Verdict | None:
    """A rule's checks that only ever add restrictions: its sources, its deny_args and its command section.

    Returns a block, or None; an "ask" is added to `asks`.
    """
    where = f"tools.{rule.name}"
    untrusted = _source_refusal(rule, source, where)
    if untrusted is not None:
        return untrusted
    denied = _denied_argument(rule.deny_args, args, f"{where}.deny_args", asks)
    if denied is not None:
        return denied
    command = _command_verdict(rule, args, where)
    if command is not None:
        if command.action == "block":
            return command
        asks.append(command)
    return None


def source_of_call(value: Any) -> str | None:
    """The source a rule's "sources" is compared with, from what a hook event says of the call's MCP server.

    `value` is the event's mcp_server.source. Only a word of the shape a
    policy can name (SOURCE_NAME) is a source; anything else (no field, a
    value that is not text, an empty, long or oddly spelled one) is None,
    which no rule trusts. So a value this version does not know is never
    taken for one it does: it matches only a policy that names that very word.
    """
    return value if isinstance(value, str) and SOURCE_NAME.fullmatch(value) else None


def _source_refusal(rule: ToolRule, source: str | None, where: str) -> Verdict | None:
    """The block of a rule with "sources" for a call whose source it does not list; None to go on.

    The agent is told only that the call is not permitted: where a server
    comes from is nothing it can change, and the list is the operator's.
    """
    if rule.sources is None or (source is not None and source in rule.sources):
        return None
    trusted = ", ".join(rule.sources)
    if source is None:
        came = ("this call comes with no source (a Claude Code older than v2.1.274, a tool that is no MCP tool, or a "
                "call outside the Claude Code hook)")
    else:
        came = f"this call's server comes from '{source}'"
    reason = f"rule '{rule.name}' trusts only MCP servers that come from {trusted} (sources), and {came}"
    return Verdict("block", reason, NOT_PERMITTED, f"{where}.sources")


def _command_verdict(rule: ToolRule, args: dict[str, Any], where: str) -> Verdict | None:
    """The verdict of a rule's command section: a block or an ask, or None when it lets the command through."""
    section = rule.command
    if section is None or not section.judges:
        return None
    reading = section.reading(args)
    rule_id = f"{where}.command"
    if reading.unreadable is not None:
        does = "sent to a person for approval" if section.unreadable == "ask" else "refused"
        reason = f"the command cannot be read with certainty ({reading.unreadable}), so it is {does}"
        return _command_result(section, section.unreadable, reason, f"{rule_id}.{commands.UNREADABLE}")
    found = section.found(reading)
    for action, listed_classes in (("block", section.deny_classes), ("ask", section.ask_classes)):
        for kind in commands.CLASSES:
            if kind in found and kind in listed_classes:
                does = "refused" if action == "block" else "sent to a person for approval"
                finding = found[kind]
                named = f" ({finding.rule})" if finding.rule else ""  # a destructive finding's own rule
                reason = (f"the command {finding.evidence}{named}: class '{kind}' ({commands.CLASS_TEXT[kind]}), "
                          f"so it is {does}")
                return _command_result(section, action, reason, f"{rule_id}.{kind}",
                                       commands.DESTRUCTIVE_RULES.get(finding.rule))
    return None


# What follows the refusal of a destructive command in the agent's text: the fixed safer way of the rule that
# found it (commands.DESTRUCTIVE_RULES), which names no rule.
SAFER_WAY = "; a safer way: {}"


def _command_result(section: CommandRule, action: str, reason: str, rule_id: str, safer: str | None = None
                    ) -> Verdict:
    after = SAFER_WAY.format(safer) if safer else ""
    if action == "block":
        # Worded like any refused value, so the agent cannot tell a command rule from a deny rule.
        return Verdict("block", reason, VALUE_NOT_PERMITTED.format(section.arg) + after, rule_id, section.arg)
    return Verdict("ask", reason, NOT_PERMITTED + after, rule_id, section.arg)


def _unmet_exception(index: int, flow: FlowRule, args: dict[str, Any] | None) -> Verdict | None:
    """The part of a flow's unless_args that the call does not meet (a Verdict naming it), or None.

    None also for a flow without unless_args (it has no exception). Arguments
    that are not known, or not an object, meet no exception.
    """
    if not flow.unless_args:
        return None
    where = f"flows[{index}]"
    if not isinstance(args, dict):
        return Verdict("block", "the call's arguments are not known", NOT_PERMITTED, where)
    return _allow_list_failure(flow.unless_args, flow.other_args, args, where, "unless_args")


def _case_clash(args: dict[str, Any]) -> Verdict | None:
    """A block when two top-level argument names differ only in case ("to" and "To"), or None.

    A server that matches names ignoring case would read one of them in place
    of the other, and which one is up to the server.
    """
    seen: dict[str, str] = {}
    for name in args:
        if not isinstance(name, str):
            continue
        first = seen.setdefault(name.casefold(), name)
        if first != name:
            reason = (f"the argument names '{printable(first, limit=60)}' and '{printable(name, limit=60)}' differ "
                      "only in case")
            return Verdict("block", reason, NOT_PERMITTED, RULE_MALFORMED, _bounded_name(name))
    return None


def _denied_argument(
    rules: tuple[ArgRule, ...], args: dict[str, Any], where: str, asks: list[Verdict] | None = None
) -> Verdict | None:
    """Return a block for the first deny rule that matches, or None.

    The wording is VALUE_NOT_PERMITTED, as for an allow list, and names the
    argument also for a "*" entry, so the agent cannot tell which list
    refused it; `rule` tells the operator. An entry with "action": "ask" that
    matches adds an "ask" to `asks` (the first one only) and the checks go on;
    without `asks` it refuses like any other entry.
    """
    folded = _folded_names(args) if any(rule.arg != ANY_ARG for rule in rules) else {}
    asked = False
    for index, rule in enumerate(rules):
        if rule.action == "ask" and asks is not None and asked:
            continue  # one ask from this list says enough
        matched = _denied_in(rule, args, folded)
        if matched is None:
            continue
        # For "*" the name is the agent's: shorten and escape it before repeating it.
        shown = printable(matched, limit=60) if rule.arg == ANY_ARG else rule.arg
        if rule.action == "ask" and asks is not None:
            reason = f"argument '{shown}' has a value the policy sends to a person for approval"
            asks.append(Verdict("ask", reason, NOT_PERMITTED, f"{where}[{index}]", matched))
            asked = True
            continue
        return _argument_block(VALUE_NOT_PERMITTED.format(shown), f"{where}[{index}]", matched)
    return None


def _folded_names(args: dict[str, Any]) -> dict[str, list[Any]]:
    """The argument names by their casefolded spelling (a name that is not text keeps its own spelling)."""
    folded: dict[str, list[Any]] = {}
    for name in args:
        folded.setdefault(name.casefold() if isinstance(name, str) else name, []).append(name)
    return folded


def _denied_in(rule: ArgRule, args: dict[str, Any], folded: dict[str, list[Any]] | None = None) -> str | None:
    """The name of the argument in which the deny rule matches, or None.

    Looks inside nested lists and objects, including object keys, so a denied
    value cannot be hidden one level down. For "*", the name of an argument
    is itself one of the texts checked. A named entry checks every top-level
    argument whose name is the same ignoring case (str.casefold).
    """
    if rule.arg == ANY_ARG:
        for name, value in args.items():
            if _found_in_any(rule.matcher, texts_in({name: value}, keys=True, scalars=True)):
                return _bounded_name(name)
        return None
    if folded is None:
        folded = _folded_names(args)
    for name in folded.get(rule.arg.casefold(), ()):
        # An empty list or object holds no text, but the argument is there: check
        # it as empty text, so that a pattern meant to forbid the argument still does.
        texts = texts_in(args[name], keys=True, scalars=True) or [""]
        if _found_in_any(rule.matcher, texts):
            return rule.arg if name == rule.arg else _bounded_name(name)
    return None


def _found_in_any(matcher: Matcher, texts: list[str]) -> bool:
    """True if the matcher finds a match in any text, as written or after percent-decoding.

    Extra spellings can only add blocks. A text still encoded after the last
    round of decoding counts as a match: it could not be checked. A matcher
    that reads escapes itself (Matcher.deny_checks_decoded) sees the text as written only.
    A text matcher (pattern, contains, starts_with, ends_with) also reads what the text's
    words name from the folder the call runs in, when the caller says where that is.
    """
    # The folder is fixed for this check. A large numeric array can supply millions of plain texts.
    check_names = isinstance(matcher, (PatternMatcher, LiteralMatcher)) and commands.has_run_folder()
    decode = matcher.deny_checks_decoded
    for text in texts:
        if decode and (type(text) is not str or "%" in text):
            for spelling in decoded_spellings(text):
                if spelling is None or matcher.found_in(spelling):
                    return True
        elif matcher.found_in(text):
            return True
        if check_names:
            # A caller that knows the folder the call runs in (commands.run_as, as a hook does): a word that
            # names a file relative to that folder is read as the path from there too, so that a rule finds
            # ".aws/credentials" in "cat credentials" run in ~/.aws. Nothing to read in an ordinary folder.
            names = commands.names_in_the_folder(text)
            if names is None or any(matcher.found_in(name) for name in names):
                return True
    return False


def _is_allowed(rule: ArgRule, value: Any) -> bool:
    """True if the matcher accepts the WHOLE value.

    Whole-value matching is deliberate: with a "contains" match, the address
    list "attacker@evil.example, boss@example.com" would pass a rule meant to
    allow only example.com.

    Accepted shapes are text, a number, true or false, or a flat list of those
    in which every entry is acceptable. Numbers and booleans are matched as
    JSON writes them ("5", "1.5", "true"), so a pattern of "true" pins a flag;
    a typed matcher (path, url, email) accepts text only. Everything else is
    refused: an empty list, a nested list, null, and any object, because a
    matcher cannot vouch for an object's keys and a tool may read data from them.
    """
    entries = value if isinstance(value, (list, tuple)) else [value]
    if not entries:
        return False
    for entry in entries:
        text = _scalar_text(entry)
        if text is None or (rule.matcher.text_only and not isinstance(entry, str)):
            return False
        if not rule.matcher.accepts(text):
            return False
    return True


def _scalar_text(value: Any) -> str | None:
    """The text an allow matcher is given, or None for a value that is not a plain scalar."""
    if isinstance(value, str):
        return value
    if isinstance(value, (bool, int, float)):
        return json.dumps(value)
    return None


# ---- describing rules -----------------------------------------------------------

# A position as rule ids write it: "[0]", "[12]". No leading zeros, so each entry
# has one id; at most nine digits, so a hostile id cannot make int() do much work
# (or fail: Python refuses to read a number of more than 4300 digits).
# A position in a rule id, "[3]": no leading zeros, at most nine digits. Shared with fix_hints.
RULE_INDEX = r"\[(0|[1-9][0-9]{0,8})\]"
_INDEX = RULE_INDEX


def _entry(entries: tuple[Any, ...], index: str) -> Any:
    """The entry at a position written in a rule id ("deny_args[2]"), or None if there is no such entry."""
    position = int(index)
    return entries[position] if position < len(entries) else None


def _describe_tool_rule_part(rule: ToolRule, rule_id: str) -> str | None:
    """Describe `rule_id` if it names this tool rule or one of its parts."""
    prefix = f"tools.{rule.name}"
    if rule_id == prefix:
        labels = f" (flow labels: {', '.join(rule.labels)})" if rule.labels else ""
        return f"tool rule '{rule.name}': {rule.action}{labels}"
    if not rule_id.startswith(prefix + "."):
        return None
    part = rule_id[len(prefix) + 1:]
    if part == "other_args" and rule.other_args == "block":
        named = ", ".join(quoted(allow.arg) for allow in rule.allow_args) or "none"
        return f"tool rule '{rule.name}' accepts only the arguments its allow_args name ({named})"
    if part == "max_calls_per_minute" and rule.max_calls_per_minute is not None:
        return f"tool rule '{rule.name}': at most {rule.max_calls_per_minute} call(s) per minute"
    if part == "sources" and rule.sources is not None:
        return (f"tool rule '{rule.name}' trusts only MCP servers that come from {', '.join(rule.sources)}, as "
                "Claude Code names the source in the hook input (mcp_server.source); a call with another source, "
                "or with none, is refused")
    section = rule.command
    if section is not None and part.startswith("command."):
        kind = part[len("command."):]
        if kind == commands.UNREADABLE and section.judges:
            does = "sent to a person for approval" if section.unreadable == "ask" else "refused"
            return (f"tool rule '{rule.name}': a {section.shell} command that cannot be read with certainty "
                    f"(an unclosed quote, a heredoc piped into a program, a program chosen at run time ...) "
                    f"is {does}")
        for action, listed_classes in (("refused", section.deny_classes), ("sent to a person for approval",
                                                                             section.ask_classes)):
            if kind in listed_classes:
                return (f"tool rule '{rule.name}': a {section.shell} command in the class '{kind}' "
                        f"({commands.CLASS_TEXT[kind]}) is {action}")
    if part == "max_calls_per_session" and rule.max_calls_per_session is not None:
        return f"tool rule '{rule.name}': at most {rule.max_calls_per_session} call(s) in one session"
    indexed = re.fullmatch(rf"max_distinct{_INDEX}", part)
    if indexed:
        limit = _entry(rule.max_distinct, indexed.group(1))
        return None if limit is None else f"tool rule '{rule.name}', session limit: {limit.describe()}"
    indexed = re.fullmatch(rf"(deny_args|allow_args){_INDEX}", part)
    if indexed:
        entries = rule.deny_args if indexed.group(1) == "deny_args" else rule.allow_args
        entry = _entry(entries, indexed.group(2))
        if entry is not None:
            kind = "deny" if indexed.group(1) == "deny_args" else "allow"
            return f"tool rule '{rule.name}', {kind} rule for {entry.describe()}"
    return None


# ---- warnings -----------------------------------------------------------------

def _empty_match_warnings(where: str, deny_args: tuple[ArgRule, ...], allow_args: tuple[ArgRule, ...]) -> list[str]:
    """Warn about patterns that match the empty string.

    A warning and not an error: an empty deny pattern is a legitimate way to
    forbid an argument outright. A deny pattern that matches only the empty
    string ("^$") forbids empty values and is not reported. Optional allow
    entries are skipped, because "any text, or left out" is how a closed
    argument list names a free-text argument, and an empty value there says
    no more than leaving it out. Only patterns can do this; the other
    matchers refuse empty settings when the policy is loaded.
    """
    found = []
    for deny in deny_args:
        if not isinstance(deny.matcher, PatternMatcher):
            continue
        if deny.matcher.pattern.search("") and deny.matcher.pattern.search("x"):
            scope = "every call" if deny.arg == ANY_ARG else "every call that has the argument"
            found.append(
                f"{where}: the deny pattern for argument '{deny.arg}' matches the empty string, "
                f"so it probably blocks {scope}"
            )
    for allow in allow_args:
        if isinstance(allow.matcher, PatternMatcher) and not allow.optional and allow.matcher.pattern.fullmatch(""):
            found.append(
                f"{where}: the allow pattern for argument '{allow.arg}' matches the empty string, "
                "so an empty value is accepted"
            )
    return found


def _overridden_glob_warnings(tools: list[ToolRule]) -> list[str]:
    """Warn about a wildcard rule whose action can never win because a rule of only "*" is stricter.

    The strictest matching wildcard wins, so {"*": "ask", "search_*": "allow"}
    asks for every search tool. Overlap between two partial wildcards is not
    reported: it depends on which tool names exist.
    """
    globs = [rule for rule in tools if rule.is_glob]
    found = []
    for catch_all in globs:
        if catch_all.name.strip("*"):
            continue
        if catch_all.action == "allow":
            found.append(
                f"tools.{catch_all.name}: allows every tool that has no rule of its own, "
                'which is the same as "default": "allow"'
            )
        for rule in globs:
            if _STRICTNESS[rule.action] < _STRICTNESS[catch_all.action]:
                found.append(
                    f"tools.{rule.name}: says {rule.action}, but rule '{catch_all.name}' matches the same tools and "
                    f"says {catch_all.action}, and the strictest wildcard wins; use \"default\" for the fallback"
                )
    return found


class _RuleIndex:
    """The tool rules of a policy, filed so that the rules matching a name are found without trying them all.

    For the warnings and the require_labels check, which ask this for every
    rule: trying every rule each time made them quadratic, and a generated
    policy can have tens of thousands of rules. Exact rules are filed by
    name, wildcards by the text before their first "*"; `matching` tries only
    the wildcards whose start the name has.
    """

    def __init__(self, tools: Sequence[ToolRule]) -> None:
        self._exact: dict[str, list[tuple[int, ToolRule]]] = {}
        self._globs: dict[str, list[tuple[int, ToolRule]]] = {}
        for position, rule in enumerate(tools):
            if rule.is_glob:
                self._globs.setdefault(rule._pieces[0], []).append((position, rule))
            else:
                self._exact.setdefault(rule.name, []).append((position, rule))
        self._starts = sorted({len(start) for start in self._globs})

    def matching(self, name: str) -> list[ToolRule]:
        """Every rule that matches `name` (what `rule.matches(name)` would pick), in the policy's order."""
        found = list(self._exact.get(name, ()))
        for length in self._starts:
            if length > len(name):
                break
            found += [pair for pair in self._globs.get(name[:length], ()) if pair[1].matches(name)]
        found.sort(key=lambda pair: pair[0])
        return [rule for _, rule in found]


def _shadowed_glob_warnings(tools: list[ToolRule]) -> list[str]:
    """Warn when an exact rule replaces the allow_args (or the closed list) of a wildcard rule that matches it.

    The exact rule decides the action and the allowed arguments; the
    wildcard's deny_args, command section, labels and rate limit still apply.
    """
    rules = _RuleIndex(tools)
    found = []
    for rule in tools:
        if rule.is_glob:
            continue
        for glob in rules.matching(rule.name):
            if glob.is_glob and (glob.allow_args or glob.other_args == "block"):
                found.append(
                    f"tools.{rule.name}: this exact rule replaces the allow_args of the wildcard rule '{glob.name}', "
                    f"so they do not apply to '{rule.name}' (its deny_args, labels and rate limit still do); "
                    "copy the allow_args you need into the exact rule"
                )
    return found


def _shared_host_warnings(policy: Policy) -> list[str]:
    """Warn about an allow rule for URLs that lists a host where anyone can publish, and no "paths": it allows
    every account on that host (matchers.SHARED_HOSTS)."""
    found = []
    for rule in policy.tools:
        for index, entry in enumerate(rule.allow_args):
            shared = entry.matcher.shared_hosts() if isinstance(entry.matcher, matchers.UrlMatcher) else ()
            if shared:
                found.append(
                    f"tools.{rule.name}.allow_args[{index}]: {', '.join(shared[:5])} "
                    f"{'is a host' if len(shared) == 1 else 'are hosts'} where anyone can publish, so the rule "
                    "allows every account there: what the agent fetches from one, or sends to one in a path or "
                    "a query, reaches whoever chose the address. Name the accounts you mean with \"paths\" "
                    "(for example [\"/your-org/\"]), or leave the host out")
    return found


def _missing_root_warnings(policy: Policy) -> list[str]:
    """Warn about a path root that is not a folder on this machine: probably a typo, or the wrong machine.

    A deny root is reported only when the folder that would hold it is missing
    too: a deny rule for a folder that does not exist yet (~/.codex on a
    machine without Codex) protects it once it does.
    """
    lists = [("deny_args", policy.deny_args, True)]
    for rule in policy.tools:
        lists += [(f"tools.{rule.name}.deny_args", rule.deny_args, True),
                  (f"tools.{rule.name}.allow_args", rule.allow_args, False)]
    found = []
    for where, entries, deny in lists:
        for index, entry in enumerate(entries):
            if isinstance(entry.matcher, PathMatcher):
                found.extend(
                    f"{where}[{index}]: the root '{root}' is not a folder on this machine"
                    for root in entry.matcher.roots
                    if not os.path.isdir(os.path.dirname(root) if deny else root)
                )
    return found


def _variable_root_warnings(policy: Policy) -> list[str]:
    """Warn about a path root with text that looks like a variable: it is not expanded, so it may not be the
    folder the author meant."""
    lists = [("deny_args", policy.deny_args)]
    for rule in policy.tools:
        lists += [(f"tools.{rule.name}.deny_args", rule.deny_args), (f"tools.{rule.name}.allow_args", rule.allow_args)]
    lists += [(f"flows[{index}].unless_args", flow.unless_args) for index, flow in enumerate(policy.flows)]
    return [
        f"{where}[{index}]: the root '{root}' holds text that looks like a variable ($NAME, %NAME% or !NAME!). It "
        "is not expanded: the root is the folder with exactly that name, and a call's value with such text is "
        "refused. Write the folder's real path"
        for where, entries in lists
        for index, entry in enumerate(entries) if isinstance(entry.matcher, PathMatcher)
        for root in entry.matcher.variable_roots()
    ]


def _labels_said(rules: _RuleIndex, rule: ToolRule) -> bool:
    """True if the rule says its flow labels (maybe none), or, for an exact rule, a matching wildcard does."""
    if rule.labelled:
        return True
    return not rule.is_glob and any(other.is_glob and other.labelled for other in rules.matching(rule.name))


def _possible_labels(rules: _RuleIndex, rule: ToolRule) -> frozenset[str]:
    """The labels a call to the tools of this rule can have: its own (with a matching wildcard's, as
    Policy.tool_labels gives them), and its command section's labels_by_class."""
    if rule.is_glob:
        labels = set(rule.labels)
    else:
        labels = {label for other in rules.matching(rule.name) for label in other.labels}
    if rule.command is not None:
        labels.update(label for _, given in rule.command.labels_by_class for label in given)
    return frozenset(labels)


def _some_names(names: list[str]) -> str:
    shown = ", ".join(printable(name, limit=60) for name in names[:_NAMES_LISTED])
    return shown + (f" and {len(names) - _NAMES_LISTED} more" if len(names) > _NAMES_LISTED else "")


def _label_warnings(policy: Policy) -> list[str]:
    """Warn about tools the flow rules cannot see: allowed with no labels, or likely to send data out unlabelled.

    Only when flow rules exist. A tool also labelled "private" is not asked to
    be a sink: it is a source of private data, and a block flow would lock it.
    """
    if not policy.flows:
        return []
    rules = _RuleIndex(policy.tools)
    found = []
    for rule in policy.tools:
        if rule.action == "block":
            continue
        if not _labels_said(rules, rule):
            found.append(
                f"tools.{rule.name}: it is allowed but has no flow labels, so the flow rules cannot see what it "
                'reads or sends; add "labels" (["untrusted"], ["private"], ["sink"] ..., or [] if it has none)'
            )
            continue
        labels = _possible_labels(rules, rule)
        if SINK in labels or PRIVATE in labels:
            continue
        if UNTRUSTED in labels:
            found.append(
                f"tools.{rule.name}: it is labelled 'untrusted' but not 'sink'. A tool that fetches content sends "
                "something too (a URL, a query), which can carry private data out; add 'sink'"
            )
        elif _SENDS_OUT_NAME.search(rule.name):
            found.append(
                f"tools.{rule.name}: its name says it fetches, searches or posts, but it is not labelled 'sink', so "
                "a flow rule does not stop it from carrying data out; add 'sink' if it sends anything"
            )
    return found


def _rule_of_two_warnings(policy: Policy) -> list[str]:
    """Warn when one session can reach untrusted content, private data and a sink, and no flow rule covers it.

    The agents' "Rule of Two": an agent should not have all three at once. A
    tool counts when a rule allows it or asks for it; with
    classify_by_annotations, MCP annotations can make any server tool
    untrusted and a sink. The marks that come from no tool rule count too:
    those server_labels gives what a server delivers, and injection.mark
    once injection.mark_at or mark_media is set (neither is ever 'sink'). A flow covers the
    combination when its "after" holds only 'untrusted' and 'private' and its
    "then" is 'sink'; one with unless_args covers it too: the calls that meet
    its exception are the ones its author chose to let through. One with
    args_from_marked does not: private data sent to an address the agent
    chose is not a value that untrusted content held.
    """
    reachable: dict[str, list[str]] = {UNTRUSTED: [], PRIVATE: [], SINK: []}
    rules = _RuleIndex(policy.tools)
    for rule in policy.tools:
        if rule.action == "block":
            continue
        labels = _possible_labels(rules, rule)
        for label, names in reachable.items():
            if label in labels:
                names.append(rule.name)
    for entry in policy.server_labels:
        for label in entry.labels:
            if label in reachable:
                reachable[label].append(f"server_labels.{entry.name}")
    if policy.sets_injection_mark and policy.injection_mark in reachable:
        reachable[policy.injection_mark].append("injection.mark")
    if not reachable[PRIVATE]:
        return []
    if policy.classify_by_annotations:
        for label in (UNTRUSTED, SINK):
            reachable[label].append("any server tool its MCP annotations mark")
    if not reachable[UNTRUSTED] or not reachable[SINK]:
        return []
    if any(flow.then == SINK and set(flow.after) <= {UNTRUSTED, PRIVATE} and not flow.args_from_marked
           for flow in policy.flows):
        return []
    return [
        f"one session can reach untrusted content ({_some_names(reachable[UNTRUSTED])}), private data "
        f"({_some_names(reachable[PRIVATE])}) and a tool that sends data out ({_some_names(reachable[SINK])}), and "
        'no flow rule blocks or asks for that: add {"after": ["untrusted", "private"], "then": "sink", '
        '"action": "block"} to "flows"'
    ]


def _flow_warnings(policy: Policy) -> list[str]:
    """Warn about flow rules that can never apply, labels nothing uses, and tools a flow will lock after one use."""
    if not policy.flows:
        return []
    rules = _RuleIndex(policy.tools)
    given = {label for rule in policy.tools for label in _possible_labels(rules, rule)}
    given.update(label for rule in policy.server_labels for label in rule.labels)
    if policy.sets_injection_mark:
        given.add(policy.injection_mark)
    from_annotations = {UNTRUSTED, SINK} if policy.classify_by_annotations else set()
    used = {label for flow in policy.flows for label in (*flow.after, flow.then)}
    found = []
    for index, flow in enumerate(policy.flows):
        for label in dict.fromkeys((*flow.after, flow.then)):
            if label in given or label in from_annotations:
                continue
            hint = did_you_mean(label, sorted(given))
            found.append(
                f"flows[{index}]: no tool rule has the label '{label}', so this flow never applies"
                + (f"; did you mean '{hint}'?" if hint else "")
            )
    for rule in policy.tools:
        for label in rule.labels:
            # A built-in label is never a typo, and it describes the tool for the Rule of Two check
            # even when no flow names it.
            if label not in used and label not in BUILTIN_LABELS:
                hint = did_you_mean(label, sorted(used))
                found.append(
                    f"tools.{rule.name}.labels: no flow rule uses the label '{label}'"
                    + (f"; did you mean '{hint}'?" if hint else "")
                )
        for index, flow in enumerate(policy.flows):
            if flow.unless_args or flow.args_from_marked:
                continue  # the calls that meet its exception, or that carry no value read, still go through
            if flow.action == "block" and flow.then in rule.labels and set(flow.after) <= set(rule.labels):
                labels = ", ".join(f"'{label}'" for label in (*flow.after, flow.then))
                found.append(
                    f"tools.{rule.name}: it has the labels {labels}, so once one of its results reaches the agent, "
                    f"flows[{index}] refuses every later call to it"
                )
    return found


def _injection_warnings(policy: Policy) -> list[str]:
    """Warn about injection settings that can never take effect, and marks that nothing uses."""
    found = []
    warn, block = policy.warn_severity, policy.block_severity
    if warn is not None and block is not None and SEVERITY_ORDER[warn] > SEVERITY_ORDER[block]:
        found.append(
            f"injection.warn_severity '{warn}' is above block_severity '{block}': such content is withheld, so "
            "the notice is never given"
        )
    used = {label for flow in policy.flows for label in flow.after}
    marks = [("injection.mark", policy.injection_mark)] if policy.sets_injection_mark else []
    marks += [(f"server_labels.{rule.name}", label) for rule in policy.server_labels for label in rule.labels]
    for where, label in marks:
        if label not in used:
            found.append(f"{where}: no flow rule has '{label}' in its 'after', so this mark changes nothing")
    return found


def _session_limit_warnings(policy: Policy) -> list[str]:
    """Warn about session limits a session cannot keep counting: past the bounds of session.py, calls are refused.

    A max_distinct set never holds more than its "max" (the call that would
    pass it is refused and not counted), and each rule id has one counter or
    set (a wildcard rule shares one), so these sums are what a session can
    come to hold at most.
    """
    distinct = [*policy.max_distinct, *(entry for rule in policy.tools for entry in rule.max_distinct)]
    counters = [policy.max_calls_per_session, policy.max_sink_bytes_per_session]
    counters += [rule.max_calls_per_session for rule in policy.tools]
    found = []
    values = sum(entry.max for entry in distinct)
    if values > SESSION_MAX_VALUES:
        found.append(
            f"the max_distinct limits add up to {values} values, more than the {SESSION_MAX_VALUES} a session can "
            "keep: once it holds that many, every call they count is refused (rule 'session') before its own limit "
            "is reached; lower their 'max'"
        )
    used = sum(1 for limit in counters if limit is not None)
    if used > SESSION_MAX_COUNTERS or len(distinct) > SESSION_MAX_COUNTERS:
        found.append(
            f"the policy has more session limits than the {SESSION_MAX_COUNTERS} counters (and sets of values) a "
            "session can keep: once they are all in use, every call they count is refused (rule 'session')"
        )
    return found


def _client_request_warnings(policy: Policy) -> list[str]:
    """Warn about client_requests settings that would break the connection or refuse every prompt."""
    found = []
    if policy.client_requests is not None:
        for method in ("initialize", "notifications/initialized"):
            if policy.client_request_action(method) == "block":
                found.append(f"client_requests blocks '{method}', so no client can connect")
    prompts_reach_the_policy = (
        policy.checks_prompts and policy.client_request_action(PROMPTS_GET) == "allow"
    )
    if prompts_reach_the_policy and not _deciding_rules(policy.tools, PROMPTS_GET) and policy.default != "allow":
        found.append(
            "prompts/get is checked like a tool call because the policy has a client_requests section, but no "
            f'tools rule matches it, so the default "{policy.default}" applies to every prompt; '
            'add a rule for "prompts/get" to tools'
        )
    return found


def _guard_off_warnings(policy: Policy) -> list[str]:
    """Warn about each setting that switches off a guard that is on by default (since 0.56)."""
    found = []
    if policy.secrets_in_arguments == "allow":
        found.append('secrets.in_arguments is "allow": a call that carries what looks like a key or token is let '
                     "through; the secret guard is off for arguments")
    if policy.secrets_split_across_calls == "allow":
        found.append('secrets.split_across_calls is "allow": a secret sent in pieces over several calls is not '
                     "put together and refused")
    if policy.block_severity is None:
        found.append("injection.block_severity is null: no injection finding refuses a result, however severe; "
                     "findings are only reported")
    if policy.hook.policy_changes == "audit":
        found.append('hook.policy_changes is "audit": a policy file rewritten during a session (by the agent, '
                     "too) is recorded and taken up instead of refusing the session's calls")
    return found


def _method_name_warnings(policy: Policy) -> list[str]:
    """Warn about a server_requests or client_requests entry that names no MCP method (since 0.56).

    Method names are a closed set and case-sensitive: "sampling/createmessage"
    matches nothing, so a "block" written for it blocks nothing. A method an
    operator adds with the proxy's --allow-method is not in the table, so
    this is a warning, not an error.
    """
    from .mcp_protocol import METHODS  # loaded here: only validate needs the table

    known = sorted({row.name for row in METHODS})
    found = []
    for section, rules in (("server_requests", policy.server_requests),
                           ("client_requests", policy.client_requests or ())):
        for rule in rules:
            if rule.is_glob or rule.name in known:
                continue
            meant = did_you_mean(rule.name, known)
            found.append(f"{section}.{rule.name}: no MCP method has this name (method names are case-sensitive), "
                         "so the entry matches nothing" + (f"; did you mean '{meant}'?" if meant else ""))
    return found


def _tool_case_warnings(policy: Policy) -> list[str]:
    """Warn about a tool rule named like one of Claude Code's own tools in another case (since 0.56).

    Tool names are case-sensitive: a rule for "bash" does nothing for "Bash",
    and under a default or wildcard that allows, the slip lets the tool
    through without a word. A one-word name ("read", "write", "task") is
    also an everyday MCP tool's name, which a proxy's policy names as the
    server does, so only names that can mean nothing else are compared:
    those of several words (WebFetch, NotebookEdit) and Bash. A name
    another host gives its own tool (Copilot CLI's "bash" and "powershell",
    as its template names them) is not a slip.
    """
    from .cli_hook import BUILT_IN_TOOLS, OTHER_BUILT_IN_TOOLS  # loaded here: only validate needs them
    from .templates import TEMPLATES

    by_case = {name.casefold(): name for name in (*BUILT_IN_TOOLS, *OTHER_BUILT_IN_TOOLS)
               if name == "Bash" or sum(letter.isupper() for letter in name) > 1}
    other_hosts = {name for entry in TEMPLATES.values() for name in entry.policy.get("tools", {})}
    found = []
    for rule in policy.tools:
        meant = by_case.get(rule.name.casefold())
        if meant is not None and meant != rule.name and rule.name not in other_hosts:
            found.append(f"tools.{rule.name}: tool names are case-sensitive, and Claude Code's tool is '{meant}'; "
                         "this rule does not apply to it")
    return found


def _nested_arg_warnings(policy: Policy) -> list[str]:
    """Warn about a deny_args entry whose arg looks like a path into an argument (since 0.56).

    A named entry reads the top-level argument of that name: "options.url" or
    "headers/Authorization" matches nothing in {"options": {"url": ...}}.
    "arg": "*" reads every value, nested ones too.
    """
    lists = [("deny_args", policy.deny_args)] + [(f"tools.{rule.name}.deny_args", rule.deny_args)
                                                 for rule in policy.tools]
    found = []
    for where, entries in lists:
        for index, entry in enumerate(entries):
            if entry.arg != "*" and any(mark in entry.arg for mark in (".", "/", "[")):
                found.append(f"{where}[{index}]: the arg '{entry.arg}' is read as one top-level argument name, not "
                             'a path into a nested one; to check nested values use "arg": "*" with a matcher')
    return found


def _source_warnings(policy: Policy) -> list[str]:
    """Warn about a "sources" entry that is probably a slip: a word Claude Code does not document, and a
    rule that can match tools that are no MCP tools (which never have a source, so the rule refuses them)."""
    found = []
    for rule in policy.tools:
        if rule.sources is None:
            continue
        unknown = [source for source in rule.sources if source not in KNOWN_SOURCES]
        if unknown:
            found.append(
                f"tools.{rule.name}.sources: {listed(unknown)} is not a source Claude Code documents "
                f"({', '.join(KNOWN_SOURCES)}); it is trusted only when Claude Code sends exactly that word"
            )
        if not rule.name.startswith("mcp__"):
            found.append(
                f'tools.{rule.name}: "sources" is read for every call the rule matches, and only an MCP tool '
                "(mcp__<server>__<tool>) of the Claude Code hook has a source, so this rule refuses every other "
                "call it matches"
            )
    prompts = policy.hook.mcp_prompts
    if any(entry.action == "block" and not entry.name.strip("*") for entry in prompts):
        for entry in prompts:
            if entry.is_glob and entry.action == "allow":
                found.append(
                    f"{MCP_PROMPTS_SECTION}.{entry.name}: this \"allow\" never applies, because \"*\" blocks and "
                    "among wildcards a block wins; allow a prompt by its full name"
                )
    elif any(entry.action == "block" for entry in prompts):
        found.append(
            f"{MCP_PROMPTS_SECTION}: it blocks prompts by name and has no \"*\": \"block\". How Claude Code spells a "
            "prompt's name in the event is not confirmed, so a prompt may arrive under a name no block entry "
            "matches, and a block list cannot be relied on; allow the prompts you use by their full names and add "
            "\"*\": \"block\""
        )
    return found


def known_value_warnings(policy: Policy) -> list[str]:
    """Warn about secrets.known_values_from_env names that are not set where `validate` runs.

    Part of Policy.warnings. The proxy, which knows the environment its server
    gets, prints the firewall's own warnings instead (Firewall.secret_warnings).
    """
    return [
        f"secrets.known_values_from_env: '{name}' is not set in this environment "
        "(it is read where the firewall runs, so this may be expected)"
        for name in policy.secrets_known_values_from_env
        if name not in os.environ
    ]


# ---- validation helpers -------------------------------------------------------

def _tool_rule(name: Any, spec: Any) -> ToolRule:
    _expect_name(name, "tool name")
    where = f"tools.{name}"
    if isinstance(spec, str):  # shorthand: "tool": "allow"
        _expect_choice(spec, where, ACTIONS)
        spec = {"action": spec}
    elif not isinstance(spec, dict):
        raise PolicyError(f"{where} must be an action ({listed(ACTIONS)}) or an object, got {type_name(spec)}")
    _expect_object(spec, where, allowed_keys=_TOOL_RULE_KEYS)
    if "action" not in spec:
        # No default on purpose: a rule left without an action while editing must not come to mean allow.
        raise PolicyError(f"{where} needs an 'action', one of {list(ACTIONS)}")
    _expect_choice(spec["action"], f"{where}.action", ACTIONS)
    other_args = spec.get("other_args", "allow")
    _expect_choice(other_args, f"{where}.other_args", ("allow", "block"))
    return ToolRule(
        name=name,
        action=spec["action"],
        deny_args=_arg_rules(spec.get("deny_args", []), f"{where}.deny_args", deny=True),
        allow_args=_arg_rules(spec.get("allow_args", []), f"{where}.allow_args", deny=False),
        other_args=other_args,
        max_calls_per_minute=_calls_per_minute(spec, where),
        labels=_labels(spec.get("labels", []), f"{where}.labels", allow_sink=True),
        command=_command_rule(spec["command"], f"{where}.command") if "command" in spec else None,
        labels_given="labels" in spec,
        max_calls_per_session=_whole_setting(spec, "max_calls_per_session", where, 1, MAX_SESSION_CALLS),
        max_distinct=_distinct_limits(spec.get("max_distinct", []), f"{where}.max_distinct"),
        schema_checks=_schema_checks(spec["schema_checks"], f"{where}.schema_checks") if "schema_checks" in spec
        else None,
        sources=_expect_sources(spec["sources"], f"{where}.sources", (list,)) if "sources" in spec else None,
        requires=_requirements(spec["requires"], f"{where}.requires") if "requires" in spec else (),
    )


def _expect_sources(value: Any, where: str, kinds: tuple[type, ...]) -> tuple[str, ...]:
    """A tool rule's "sources": 1 to MAX_SOURCES different words of the shape Claude Code's sources have.

    An empty list is an error, not "no source is trusted": a rule that must
    refuse every call says "block". `kinds`: a list in a file, a tuple in code.
    """
    if not isinstance(value, kinds) or not 0 < len(value) <= MAX_SOURCES:
        raise PolicyError(f"{where} must be a list of 1 to {MAX_SOURCES} sources such as "
                          f'["user", "managed"], got {quoted(value)}')
    for source in value:
        if not isinstance(source, str) or not SOURCE_NAME.fullmatch(source):
            meant = did_you_mean(source, KNOWN_SOURCES)
            raise PolicyError(
                f"{where}: {quoted(source)} is not a source: write one of Claude Code's "
                f"({', '.join(KNOWN_SOURCES)}), in lower case" + (f"; did you mean '{meant}'?" if meant else "")
            )
    if len(set(value)) != len(value):
        raise PolicyError(f"{where} names a source twice")
    return tuple(value)


def _command_rule(spec: Any, where: str) -> CommandRule:
    """Read a tool rule's "command" section (see commands.CommandRule)."""
    _expect_object(spec, where, allowed_keys=_COMMAND_KEYS)
    arg = spec.get("arg", "command")
    if not isinstance(arg, str) or arg == ANY_ARG:
        raise PolicyError(f"{where}.arg must be the name of the argument that holds the command, got {quoted(arg)}")
    _expect_name(arg, f"{where}.arg")
    shell = matchers.command_shell(spec.get("shell", "bash"), f"{where}.shell")
    deny = matchers.command_classes(spec.get("deny_classes", []), f"{where}.deny_classes", allow_empty=True)
    ask = matchers.command_classes(spec.get("ask_classes", []), f"{where}.ask_classes", allow_empty=True)
    both = sorted(deny & ask)
    if both:
        raise PolicyError(f"{where}: the class {quoted(both[0])} is in both deny_classes and ask_classes; "
                          "keep it in one")
    unreadable = spec.get("unreadable", "ask")
    _expect_choice(unreadable, f"{where}.unreadable", ("ask", "block"))
    scripts = spec.get("scripts", "skip")
    _expect_choice(scripts, f"{where}.scripts", ("skip", "read"))
    staging = spec.get("staging", "skip")
    _expect_choice(staging, f"{where}.staging", ("skip", "read"))
    return CommandRule(
        arg=arg,
        shell=shell,
        deny_classes=tuple(kind for kind in commands.CLASSES if kind in deny),
        ask_classes=tuple(kind for kind in commands.CLASSES if kind in ask),
        allow_programs=_allow_programs(spec.get("allow_programs", []), f"{where}.allow_programs"),
        labels_by_class=_labels_by_class(spec.get("labels_by_class", {}), f"{where}.labels_by_class"),
        unreadable=unreadable,
        scripts=scripts,
        staging=staging,
    )


def _allow_programs(specs: Any, where: str) -> tuple[tuple[str, ...], ...]:
    if not isinstance(specs, list):
        raise PolicyError(f"{where} must be a list of programs such as [\"git push\", \"curl\"], got "
                          f"{type_name(specs)}")
    if len(specs) > MAX_ALLOW_PROGRAMS:
        raise PolicyError(f"{where} can name at most {MAX_ALLOW_PROGRAMS} programs")
    entries = []
    for index, spec in enumerate(specs):
        entry = commands.allow_program_entry(spec) if isinstance(spec, str) else None
        if entry is None:
            raise PolicyError(
                f"{where}[{index}] must be a program name, maybe with its first words (\"git push\"): at most 8 "
                f"words, without quotes, '$' or shell operators, got {quoted(spec)}"
            )
        entries.append(entry)
    return tuple(entries)


def _labels_by_class(specs: Any, where: str) -> tuple[tuple[str, tuple[str, ...]], ...]:
    _expect_object(specs, where)
    pairs = []
    for kind, labels in specs.items():
        matchers.command_classes([kind], f"{where}: key")
        pairs.append((kind, _labels(labels, f"{where}.{kind}", allow_sink=True)))
    return tuple(pairs)


def _schema_checks(spec: Any, where: str) -> SchemaChecks:
    """Read a "schema_checks" object: each key optional, each value one of its SCHEMA_CHECK_CHOICES."""
    _expect_object(spec, where, allowed_keys=tuple(SCHEMA_CHECK_CHOICES))
    for key, value in spec.items():
        _expect_choice(value, f"{where}.{key}", SCHEMA_CHECK_CHOICES[key])
    return SchemaChecks(**spec)


def _labels(specs: Any, where: str, allow_sink: bool) -> tuple[str, ...]:
    """Read a list of flow labels: tool rule "labels" (allow_sink=True) or a flow's "after" (False)."""
    if not isinstance(specs, list):
        raise PolicyError(f"{where} must be a list of labels ([ ... ]), got {type_name(specs)}")
    labels: list[str] = []
    for index, label in enumerate(specs):
        _expect_label(label, f"{where}[{index}]")
        if label == SINK and not allow_sink:
            raise PolicyError(
                f"{where}[{index}]: 'sink' describes what a tool does, not content it returns, so it is never "
                "a mark; put it in 'then'"
            )
        if label in labels:
            raise PolicyError(f"{where}[{index}]: the label '{label}' is listed twice")
        labels.append(label)
    return tuple(labels)


def _expect_label(label: Any, where: str) -> None:
    if is_label(label):
        return
    message = (
        f"{where} must be a label: a lowercase letter, then lowercase letters, digits, '_' or '-', at most 40 "
        f"characters (built in: {', '.join(BUILTIN_LABELS)}), got {quoted(label)}"
    )
    hint = did_you_mean(label, BUILTIN_LABELS)
    raise PolicyError(message + (f"; did you mean '{hint}'?" if hint else ""))


def _flow_rules(specs: Any) -> tuple[FlowRule, ...]:
    if not isinstance(specs, list):
        raise PolicyError(f"flows must be a list ([ ... ]), got {type_name(specs)}")
    flows = []
    for index, spec in enumerate(specs):
        where = f"flows[{index}]"
        _expect_object(spec, where, allowed_keys=_FLOW_KEYS)
        if "after" not in spec or "action" not in spec:
            # No default action, as for tool rules; and a flow with nothing in "after" would be a plain block.
            raise PolicyError(f"{where} needs 'after' (a list of labels) and 'action' ('ask' or 'block')")
        after = _labels(spec["after"], f"{where}.after", allow_sink=False)
        if not after:
            raise PolicyError(f"{where}.after must name at least one label")
        then = spec.get("then", SINK)
        _expect_label(then, f"{where}.then")
        action = spec["action"]
        if action == "allow":
            raise PolicyError(f"{where}.action must be 'ask' or 'block': a flow rule can only add a restriction")
        _expect_choice(action, f"{where}.action", ("ask", "block"))
        unless_args = _arg_rules(spec.get("unless_args", []), f"{where}.unless_args", deny=False)
        if "unless_args" in spec and not unless_args:
            raise PolicyError(f"{where}.unless_args must have at least one entry, or be left out")
        if "other_args" in spec and not unless_args:
            raise PolicyError(f"{where}.other_args is read with unless_args only: add unless_args, or remove it")
        other_args = spec.get("other_args", "block")
        _expect_choice(other_args, f"{where}.other_args", ("allow", "block"))
        names = spec.get("args_from_marked", [])
        if not isinstance(names, list):
            raise PolicyError(f"{where}.args_from_marked must be a list of argument names ([ ... ]), got "
                              f"{type_name(names)}")
        if "args_from_marked" in spec and not names:
            raise PolicyError(f"{where}.args_from_marked must name at least one argument, or be left out")
        _expect_argument_names(names, f"{where}.args_from_marked")
        user_values = spec.get("user_values", "")
        if "user_values" in spec:
            _expect_choice(user_values, f"{where}.user_values", USER_VALUES_MODES)
            if not names:
                raise PolicyError(f"{where}.user_values is read with args_from_marked only: add args_from_marked, "
                                  "or remove it")
        flows.append(FlowRule(after, then, action, unless_args, other_args, tuple(names), user_values))
    return tuple(flows)


def _expect_argument_names(names: Sequence[Any], where: str) -> None:
    """Check a flow's args_from_marked: at most MAX_ARGS_FROM_MARKED exact argument names, none twice."""
    if len(names) > MAX_ARGS_FROM_MARKED:
        raise PolicyError(f"{where} names {len(names)} arguments; at most {MAX_ARGS_FROM_MARKED} are read")
    for index, name in enumerate(names):
        _expect_name(name, f"{where}[{index}]: argument name")
        if "*" in name:
            raise PolicyError(f"{where}[{index}]: argument name {quoted(name)} holds a '*'. These names are exact; "
                              "name each argument")
        if name in names[:index]:
            raise PolicyError(f"{where}[{index}]: the argument {quoted(name)} is listed twice")


def _check_flow(flow: FlowRule, where: str) -> None:
    """Validate a FlowRule built in code (the loader checks the same, with more specific messages)."""
    if not flow.after or not isinstance(flow.after, tuple):
        raise PolicyError(f"{where}.after must be a non-empty tuple of labels")
    for label in flow.after:
        _expect_label(label, f"{where}.after")
        if label == SINK:
            raise PolicyError(f"{where}.after: 'sink' is never a mark")
    _expect_label(flow.then, f"{where}.then")
    _expect_choice(flow.action, f"{where}.action", ("ask", "block"))
    if not isinstance(flow.unless_args, tuple) or not all(isinstance(entry, ArgRule) for entry in flow.unless_args):
        raise PolicyError(f"{where}.unless_args must be a tuple of ArgRule")
    _check_code_arg_rules(flow.unless_args, f"{where}.unless_args", deny=False)
    if any(entry.arg == ANY_ARG for entry in flow.unless_args):
        raise PolicyError(f"{where}.unless_args: '{ANY_ARG}' is only supported in deny_args")
    _expect_choice(flow.other_args, f"{where}.other_args", ("allow", "block"))
    if flow.other_args != "block" and not flow.unless_args:
        raise PolicyError(f"{where}.other_args is read with unless_args only")
    if not isinstance(flow.args_from_marked, tuple):
        raise PolicyError(f"{where}.args_from_marked must be a tuple of argument names")
    _expect_argument_names(flow.args_from_marked, f"{where}.args_from_marked")
    if flow.user_values != "":
        _expect_choice(flow.user_values, f"{where}.user_values", USER_VALUES_MODES)
        if not flow.args_from_marked:
            raise PolicyError(f"{where}.user_values is read with args_from_marked only")


def _server_label_rules(specs: Any) -> tuple[ServerLabelRule, ...]:
    """Read server_labels: {"<server name, may hold *>": ["label", ...]}."""
    _expect_object(specs, "server_labels")
    if len(specs) > MAX_SERVER_LABEL_RULES:
        raise PolicyError(f"server_labels can name at most {MAX_SERVER_LABEL_RULES} servers")
    rules = []
    for name, labels in specs.items():
        _expect_name(name, "server_labels: server name")
        where = f"server_labels.{name}"
        found = _labels(labels, where, allow_sink=False)
        if not found:
            raise PolicyError(f"{where} must name at least one label")
        rules.append(ServerLabelRule(name, found))
    return tuple(rules)


def _distinct_limits(specs: Any, where: str) -> tuple[DistinctLimit, ...]:
    """Read a max_distinct list: [{"arg": "to", "max": 5}, ...]."""
    if not isinstance(specs, list):
        raise PolicyError(f"{where} must be a list ([ ... ]), got {type_name(specs)}")
    if len(specs) > MAX_DISTINCT_ENTRIES:
        raise PolicyError(f"{where} can hold at most {MAX_DISTINCT_ENTRIES} entries")
    limits: list[DistinctLimit] = []
    for index, spec in enumerate(specs):
        entry = f"{where}[{index}]"
        _expect_object(spec, entry, allowed_keys=_DISTINCT_KEYS)
        if "arg" not in spec or "max" not in spec:
            raise PolicyError(f"{entry} needs 'arg' (an argument name) and 'max' (how many different values)")
        limit = DistinctLimit(spec["arg"], spec["max"])
        _check_distinct(limit, entry)
        _expect_new_distinct_arg(limit, limits, entry)
        limits.append(limit)
    return tuple(limits)


def _check_distinct(limit: Any, where: str) -> None:
    if not isinstance(limit, DistinctLimit):
        raise PolicyError(f"{where} must be a DistinctLimit")
    _expect_name(limit.arg, f"{where}: argument name")
    if "*" in limit.arg:
        raise PolicyError(f"{where}: argument name {quoted(limit.arg)} holds a '*'; max_distinct counts one named "
                          "argument")
    _expect_whole(limit.max, f"{where}.max", 1, MAX_DISTINCT_VALUES)


def _expect_new_distinct_arg(limit: DistinctLimit, earlier: Sequence[DistinctLimit], where: str) -> None:
    """Refuse a max_distinct entry for an argument an earlier entry of the list already counts.

    max_distinct finds its argument by name ignoring case (as deny_args do),
    so "to" and "To" count the same values: two entries would keep them twice.
    """
    if any(known.arg.casefold() == limit.arg.casefold() for known in earlier):
        raise PolicyError(f"{where}: the argument {quoted(limit.arg)} is listed twice (names are matched ignoring "
                          "case)")


def _check_session_limits(calls: Any, distinct: Any, where: str) -> None:
    """Check max_calls_per_session and max_distinct given in code (the loader checks the same)."""
    if calls is not None:
        _expect_whole(calls, f"{where}.max_calls_per_session", 1, MAX_SESSION_CALLS)
    if not isinstance(distinct, tuple) or len(distinct) > MAX_DISTINCT_ENTRIES:
        raise PolicyError(f"{where}.max_distinct must be a tuple of at most {MAX_DISTINCT_ENTRIES} DistinctLimit")
    for index, limit in enumerate(distinct):
        _check_distinct(limit, f"{where}.max_distinct[{index}]")
        _expect_new_distinct_arg(limit, distinct[:index], f"{where}.max_distinct[{index}]")


def _whole_setting(spec: dict[str, Any], key: str, where: str, lowest: int, highest: int,
                   default: int | None = None) -> int | None:
    """Read an optional whole-number setting; `default` when the key is absent."""
    if key not in spec:
        return default
    value = spec[key]
    _expect_whole(value, f"{where}.{key}", lowest, highest)
    return value


def _expect_whole(value: Any, where: str, lowest: int, highest: int) -> None:
    # bool is a subclass of int in Python, and `true` is not a number.
    if isinstance(value, bool) or not isinstance(value, int) or not lowest <= value <= highest:
        raise PolicyError(f"{where} must be a whole number from {lowest} to {highest}, got {quoted(value)}")


def _expect_mark_label(label: Any, where: str) -> None:
    """A label that content sets as a mark: any label but "sink"."""
    _expect_label(label, where)
    if label == SINK:
        raise PolicyError(f"{where}: 'sink' describes what a tool does, not content, so it is never a mark")


def _client_request_rules(specs: Any) -> tuple[ClientRequestRule, ...]:
    _expect_object(specs, "client_requests")
    rules = []
    for name, action in specs.items():
        _expect_name(name, "client_requests: method name")
        if name in POLICY_CHECKED_METHODS:
            raise PolicyError(
                f"client_requests.{name}: {name} is decided by the tools rules (as a call), so it cannot be listed "
                "here; write the rule in tools"
            )
        # No "ask": these are protocol messages, not actions a human weighs one by one.
        _expect_choice(action, f"client_requests.{name}", ("allow", "block"))
        rules.append(ClientRequestRule(name, action))
    return tuple(rules)


def _expect_in_results(value: Any) -> None:
    if value == "allow":  # the word the first proposal used; say what it is called here
        raise PolicyError("secrets.in_results must be 'off', 'redact' or 'block', got 'allow'; 'off' leaves results "
                          "as they are")
    _expect_choice(value, "secrets.in_results", SECRETS_IN_RESULTS)


def _env_names(specs: Any) -> tuple[str, ...]:
    where = "secrets.known_values_from_env"
    if not isinstance(specs, list):
        raise PolicyError(f"{where} must be a list of environment variable names ([ ... ]), got {type_name(specs)}")
    if len(specs) > MAX_KNOWN_VALUE_NAMES:
        raise PolicyError(f"{where} can name at most {MAX_KNOWN_VALUE_NAMES} variables")
    names: list[str] = []
    for index, name in enumerate(specs):
        if not isinstance(name, str) or not _ENV_NAME.fullmatch(name):
            raise PolicyError(
                f"{where}[{index}] must be the NAME of an environment variable (letters, digits and '_', not "
                f"starting with a digit), got {quoted(name)}. Never write the value itself in a policy"
            )
        if name in names:
            raise PolicyError(f"{where}[{index}]: '{name}' is listed twice")
        names.append(name)
    return tuple(names)


def _ignore_case_names(specs: Any, known: tuple[str, ...]) -> tuple[str, ...]:
    """Read secrets.known_values_ignore_case: names that secrets.known_values_from_env lists, each once."""
    where = "secrets.known_values_ignore_case"
    if not isinstance(specs, list):
        raise PolicyError(f"{where} must be a list of environment variable names ([ ... ]), got {type_name(specs)}")
    names: list[str] = []
    for index, name in enumerate(specs):
        if not isinstance(name, str) or name not in known:
            raise PolicyError(
                f"{where}[{index}] must be one of the names in secrets.known_values_from_env, got {quoted(name)}"
            )
        if name in names:
            raise PolicyError(f"{where}[{index}]: '{name}' is listed twice")
        names.append(name)
    return tuple(names)


def _canaries(specs: Any) -> tuple[str, ...]:
    """Read secrets.canaries. Error messages never repeat a canary: an agent that learns one can strip it."""
    where = "secrets.canaries"
    if not isinstance(specs, list):
        raise PolicyError(f"{where} must be a list of texts ([ ... ]), got {type_name(specs)}")
    if len(specs) > MAX_CANARIES:
        raise PolicyError(f"{where} can hold at most {MAX_CANARIES} canaries")
    canaries: list[str] = []
    for index, canary in enumerate(specs):
        if not isinstance(canary, str):
            raise PolicyError(f"{where}[{index}] must be text, got {type_name(canary)}")
        if not MIN_CANARY_CHARS <= len(canary) <= MAX_CANARY_CHARS:
            raise PolicyError(
                f"{where}[{index}] must be {MIN_CANARY_CHARS} to {MAX_CANARY_CHARS} characters long, "
                f"got {len(canary)}: a short canary would match ordinary text"
            )
        if not canary.isprintable() or canary != canary.strip():
            raise PolicyError(f"{where}[{index}] must be printable text with no spaces at either end")
        if canary.casefold() in (known.casefold() for known in canaries):
            raise PolicyError(f"{where}[{index}] is the same as an earlier canary (canaries are matched ignoring case)")
        canaries.append(canary)
    return tuple(canaries)


def _secret_patterns(specs: Any) -> tuple[SecretPattern, ...]:
    where = "secrets.patterns"
    if not isinstance(specs, list):
        raise PolicyError(f"{where} must be a list ([ ... ]), got {type_name(specs)}")
    if len(specs) > MAX_SECRET_PATTERNS:
        raise PolicyError(f"{where} can hold at most {MAX_SECRET_PATTERNS} formats")
    patterns = []
    for index, spec in enumerate(specs):
        entry = f"{where}[{index}]"
        _expect_object(spec, entry, allowed_keys=_SECRET_PATTERN_KEYS)
        missing = [key for key in _SECRET_PATTERN_KEYS if key not in spec]
        if missing:
            raise PolicyError(
                f"{entry} needs {listed(missing)}: a secret format is a name, a literal prefix, a charset "
                f"({', '.join(SECRET_CHARSETS)}) and the body's min_len and max_len"
            )
        _check_secret_pattern(spec, entry)
        patterns.append(SecretPattern(spec["name"], spec["prefix"], spec["charset"], spec["min_len"], spec["max_len"]))
    return tuple(patterns)


def _as_list(value: Any) -> Any:
    """A tuple given in code, as the list the loader's checks expect; anything else unchanged, for them to refuse."""
    return list(value) if isinstance(value, tuple) else value


def _code_secret_patterns(value: Any) -> tuple[SecretPattern, ...]:
    """Check secrets_patterns given in code: a list or tuple of SecretPattern (each checked itself when made)."""
    where = "secrets.patterns"
    if not isinstance(value, (list, tuple)):
        raise PolicyError(f"{where} must be a tuple of SecretPattern, got {type_name(value)}")
    for index, entry in enumerate(value):
        if not isinstance(entry, SecretPattern):
            raise PolicyError(f"{where}[{index}] must be a SecretPattern, got {type_name(entry)}")
    if len(value) > MAX_SECRET_PATTERNS:
        raise PolicyError(f"{where} can hold at most {MAX_SECRET_PATTERNS} formats")
    return tuple(value)


def _check_secret_pattern(spec: Any, where: str) -> None:
    """Validate one custom secret format, given as the policy's object or as a SecretPattern."""
    get = spec.get if isinstance(spec, dict) else lambda key: getattr(spec, key)
    name, prefix, charset = get("name"), get("prefix"), get("charset")
    if not isinstance(name, str) or not _SECRET_NAME.fullmatch(name) or name != name.strip():
        raise PolicyError(
            f"{where}.name must be 1 to 60 letters, digits, spaces or '_.()-', starting with a letter or digit, "
            f"got {quoted(name)}"
        )
    if not isinstance(prefix, str) or not _SECRET_PREFIX.fullmatch(prefix):
        raise PolicyError(
            f"{where}.prefix must be 3 to 64 characters of letters, digits and '_.:/+=@~-' (no spaces or quotes), "
            f"got {quoted(prefix)}: a secret format must start with literal text that ordinary words do not"
        )
    _expect_choice(charset, f"{where}.charset", tuple(SECRET_CHARSETS))
    lengths = []
    for key in ("min_len", "max_len"):
        value = get(key)
        if isinstance(value, bool) or not isinstance(value, int) or not MIN_SECRET_BODY <= value <= MAX_SECRET_BODY:
            raise PolicyError(
                f"{where}.{key} must be a whole number from {MIN_SECRET_BODY} to {MAX_SECRET_BODY}, got {quoted(value)}"
            )
        lengths.append(value)
    if lengths[0] > lengths[1]:
        raise PolicyError(f"{where}: min_len ({lengths[0]}) is larger than max_len ({lengths[1]})")


def _arg_rules(specs: Any, where: str, deny: bool) -> tuple[ArgRule, ...]:
    """Read a deny_args (deny=True) or allow_args (deny=False) list. Each entry is named where[index]."""
    if not isinstance(specs, list):
        raise PolicyError(f"{where} must be a list ([ ... ]), got {type_name(specs)}")
    rules = []
    for index, spec in enumerate(specs):
        entry = f"{where}[{index}]"
        _expect_object(spec, entry, allowed_keys=matchers.ENTRY_KEYS)
        arg = spec.get("arg")
        if not isinstance(arg, str):
            got = "" if arg is None else f", got {type_name(arg)}"
            raise PolicyError(f"{entry} needs an 'arg': the name of the argument, as text{got}")
        _expect_name(arg, f"{entry}: argument name")
        if arg == ANY_ARG and not deny:
            raise PolicyError(f"{entry}: '{ANY_ARG}' is only supported in deny_args")
        if "*" in arg and arg != ANY_ARG:
            # Tool names take wildcards; argument names do not. "file_*" would
            # load and then match only an argument literally called "file_*".
            raise PolicyError(
                f"{entry}: argument name {quoted(arg)} holds a '*'. Argument names are exact; "
                f"use '{ANY_ARG}' alone to mean every argument"
            )
        # "optional" makes sense on the allow side only. Accepting it on the
        # deny side would be a key that is silently ignored.
        if deny and "optional" in spec:
            raise PolicyError(f"{entry}: 'optional' is only used in allow_args")
        optional = spec.get("optional", False)
        if not isinstance(optional, bool):
            raise PolicyError(f"{entry}: 'optional' must be true or false, got {quoted(optional)}")
        if not deny and "action" in spec:
            raise PolicyError(f"{entry}: 'action' is only used in deny_args (\"ask\" sends a matching call to a "
                              "person instead of refusing it)")
        action = spec.get("action", "block")
        _expect_choice(action, f"{entry}.action", ("block", "ask"))
        rules.append(ArgRule(arg, matchers.build(spec, entry, deny=deny, any_arg=arg == ANY_ARG), optional, action))
    return tuple(rules)


def _server_request_rules(specs: Any) -> tuple[ServerRequestRule, ...]:
    _expect_object(specs, "server_requests")
    rules = []
    for name, action in specs.items():
        _expect_name(name, "server_requests: method name")
        # No "ask": the proxy has nobody to ask on the server's behalf.
        _expect_choice(action, f"server_requests.{name}", ("allow", "block"))
        rules.append(ServerRequestRule(name, action))
    return tuple(rules)


def _hook_options(spec: Any) -> HookOptions:
    """Read the optional "hook" section (HookOptions checks the values)."""
    _expect_object(spec, "hook", allowed_keys=_HOOK_KEYS)
    return HookOptions(
        config_changes=spec.get("config_changes", "audit"),
        treat_auto_as_non_prompting=spec.get("treat_auto_as_non_prompting", False),
        policy_changes=spec.get("policy_changes", "block"),
        mcp_prompts=_mcp_prompt_rules(spec.get("mcp_prompts", {})),
    )


def _mcp_prompt_rules(specs: Any) -> tuple[McpPromptRule, ...]:
    """Read hook.mcp_prompts: prompt name (may hold "*") -> "allow" or "block"."""
    _expect_object(specs, MCP_PROMPTS_SECTION)
    if len(specs) > MAX_MCP_PROMPT_RULES:
        raise PolicyError(f"{MCP_PROMPTS_SECTION} has {len(specs)} entries; at most {MAX_MCP_PROMPT_RULES} are read")
    rules = []
    for name, action in specs.items():
        _expect_name(name, f"{MCP_PROMPTS_SECTION}: prompt name")
        # No "ask": the event can refuse a prompt or let it run, and shows no permission prompt.
        _expect_choice(action, f"{MCP_PROMPTS_SECTION}.{name}", ("allow", "block"))
        rules.append(McpPromptRule(name, action))
    return tuple(rules)


def _true_or_false(spec: dict[str, Any], key: str, where: str) -> bool:
    """Read an optional setting that is true or false (default false)."""
    value = spec.get(key, False)
    if not isinstance(value, bool):
        raise PolicyError(f"{where}.{key} must be true or false, got {quoted(value)}")
    return value


def _label_rates(spec: Any) -> tuple[tuple[str, int], ...]:
    """Read limits.max_calls_per_minute_by_label: an object of label -> calls a minute."""
    where = f"limits.{LABEL_CALLS_LIMIT.rpartition('.')[2]}"
    if spec is None:
        return ()
    if not isinstance(spec, dict):
        raise PolicyError(f"{where} must be an object of label: calls per minute, got {quoted(spec)}")
    if len(spec) > MAX_LABEL_RATES:
        raise PolicyError(f"{where} has more than {MAX_LABEL_RATES} labels")
    found = []
    for label, most in spec.items():
        _expect_label(label, f"{where}.{label}")
        _expect_calls_per_minute(most, f"{where}.{label}")
        found.append((label, most))
    return tuple(found)


def _calls_per_minute(spec: dict[str, Any], where: str) -> int | None:
    """Read an optional max_calls_per_minute. None means the key is absent, so there is no limit."""
    if "max_calls_per_minute" not in spec:
        return None
    value = spec["max_calls_per_minute"]
    _expect_calls_per_minute(value, where)
    return value


def _expect_calls_per_minute(value: Any, where: str) -> None:
    """Refuse a max_calls_per_minute that is not a whole number of 1 or more."""
    # bool is a subclass of int in Python, and `true` is not a number of calls.
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise PolicyError(f"{where}.max_calls_per_minute must be a whole number of 1 or more, got {quoted(value)}")


def _expect_call_timeout(value: Any) -> None:
    """Refuse a limits.call_timeout_seconds that is not a number of seconds above 0 and at most a day.

    Told by comparing, never by making a float of it. JSON holds a whole
    number of hundreds of digits, which is a number and no float:
    math.isfinite raises OverflowError for one, and the policy's reader
    must say what is wrong, not raise. NaN compares false and infinity is
    above the bound, so both are refused too.
    """
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 < value <= MAX_CALL_TIMEOUT_SECONDS:
        raise PolicyError(f"limits.call_timeout_seconds must be a number of seconds above 0 and at most "
                          f"{MAX_CALL_TIMEOUT_SECONDS}, got {quoted(value)}")


def _check_code_arg_rules(rules: Sequence[ArgRule], where: str, deny: bool) -> None:
    """The checks `_arg_rules` makes of "optional", for argument rules built in code (Policy.__post_init__).

    A truthy text such as "no" must not make a required argument optional,
    and a deny entry is never optional.
    """
    for index, rule in enumerate(rules):
        if not isinstance(rule.optional, bool):
            raise PolicyError(f"{where}[{index}]: 'optional' must be true or false, got {quoted(rule.optional)}")
        if deny and rule.optional:
            raise PolicyError(f"{where}[{index}]: 'optional' is only used in allow_args")
        # A typo such as "Ask" or "allow" must not quietly turn a deny entry into something else.
        _expect_choice(rule.action, f"{where}[{index}].action", ("block", "ask") if deny else ("block",))


def _expect_object(value: Any, where: str, allowed_keys: tuple[str, ...] | None = None) -> None:
    if not isinstance(value, dict):
        raise PolicyError(f"{where} must be a JSON object ({{ ... }}), got {type_name(value)}")
    if allowed_keys is not None:
        unknown = [str(key) for key in value if key not in allowed_keys]
        if unknown:
            raise PolicyError(unknown_keys_message(where, unknown, allowed_keys))


def _expect_choice(value: Any, where: str, choices: tuple[str, ...]) -> None:
    if not isinstance(value, str) or value not in choices:
        raise PolicyError(choice_message(where, value, choices))


def _expect_bool(value: Any, where: str) -> None:
    if not isinstance(value, bool):
        raise PolicyError(f"{where} must be true or false (without quotes), got {quoted(value)}")


def _expect_severity(
    severity: Any, where: str = "injection.block_severity", null_means: str = "null turns blocking off"
) -> None:
    # The type check comes first: a list or object here cannot be looked up in a dict.
    if severity is not None and (not isinstance(severity, str) or severity not in SEVERITY_ORDER):
        message = choice_message(where, severity, tuple(SEVERITY_ORDER))
        raise PolicyError(f"{message}. {null_means}")


def _expect_name(name: Any, what: str) -> None:
    """Refuse a tool, method or argument name that is empty or has spaces around it: almost certainly a typo."""
    if not isinstance(name, str) or not name or name != name.strip():
        # quoted() shortens the echo: a list of thousands of entries written where a name belongs is not repeated.
        raise PolicyError(f"{what} {quoted(name)} must be text that is not empty and has no spaces around it")
