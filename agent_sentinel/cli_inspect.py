"""`agent-sentinel inspect [--policy POLICY] -- <server command>`: what a server offers, and what would reach the agent.

    agent-sentinel inspect -- npx -y @modelcontextprotocol/server-filesystem C:/work
    agent-sentinel inspect --policy policy.json -- python my_server.py
    agent-sentinel inspect --lock mcp-lock.json -- python my_server.py

Starts the server, runs the MCP handshake and tools/list through a real
proxy (server_probe.py), stops the server, and lists every tool: whether the
proxy would let it through, why not, what the server claims about it (its
MCP annotations, marked unverified), and with --policy how that policy
would treat a call to it. Nothing is called and nothing is written.

Before the server is started, its command gets doctor's launch checks
(cli_doctor.launch_lines): what they warn about is printed on stderr, and a
package that advisories.py lists as malware is not started at all.

--lock FILE holds the server to a reviewed lock (pins export; pins.py, "A
reviewed lock"): the prompts and resource templates are listed too, and
every tool, prompt, template and the instructions are compared with the
lock, as the proxy would pin them (server_probe.pinned_definition). An entry
whose definition differs, one the lock does not name and one the server no
longer offers are drift; a list that could not be read whole is said to be
unchecked. Drift of any kind exits 1. The lock is only read.

--format sarif writes one SARIF 2.1.0 log (sarif.py): a result for each tool
the proxy removed, for removed instructions, a refused or unreadable tool
list, entries that are no tools, a list cut short, and each launch warning
(SARIF_RULES), and with --lock each difference from the lock. A server is
not a file, so these results have no file, and GitHub's code scanning shows
only results that have one: the log is for other readers of SARIF. The
results about the lock are the exception: they name the lock file, so a
lock kept in the repository gets them shown.

Exit codes: 0 nothing was removed; 1 the proxy removed a tool, the server's
instructions or the whole list, or with --lock the server differs from the
lock; 2 the server could not be started or did not answer, its package is
known malware, or the lock cannot be read.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
from typing import Any

from . import server_probe, stderr_lines
from .cli_doctor import LAUNCH_RULES, Line, launch_lines
from .launch import without_address_credentials
from .cli_common import (
    EXIT_ERROR,
    EXIT_FAIL,
    EXIT_OK,
    CommandError,
    full_path,
    json_document,
    load_policy,
    shown_command,
    shown_path,
)
from .pins import DRIFT_CHANGED, DRIFT_MISSING, DRIFT_NEW, INSTRUCTIONS, KIND_WORDS, Drift, PinsFile, lock_drift
from .pins import read_pins_file
from .policy import Policy
from .server_probe import ListedTool, ProbeResult
from .session import labels_from_annotations
from .textutil import printable

HELP = "start an MCP server, list its tools, and show what the proxy (and a policy) would do with each"
DESCRIPTION = (
    "Start an MCP server, run the handshake and tools/list through the proxy, stop it, and list every tool: "
    "whether it would reach the agent, what the server claims about it, and with --policy how that policy "
    "treats a call to it. No tool is called and nothing is written."
)
EPILOG = """\
examples:
  agent-sentinel inspect -- npx -y @modelcontextprotocol/server-filesystem C:/work
  agent-sentinel inspect --policy policy.json -- python my_server.py
  agent-sentinel inspect --lock mcp-lock.json -- python my_server.py     drift from a reviewed lock exits 1

exit codes: 0 nothing removed, 1 the proxy removed something (or the server differs from --lock), 2 the server
could not be inspected
"""
USAGE = ("agent-sentinel inspect [--policy POLICY] [--lock LOCK] [--timeout SECONDS] [--format {text,json,sarif}] "
         "-- SERVER_COMMAND ...")
# The command line has a server command after "--" (see __main__.py).
TAKES_SERVER_COMMAND = True

UNVERIFIED = (
    "MCP annotations are the server's own claims: nothing checks them, and a server can call any tool read-only."
)


@dataclass
class PolicyView:
    """How a policy treats a call to one tool, before any argument is looked at."""

    action: str
    rules: list[str]  # the rule ids that decide: "tools.read_file", "tools.delete_*", or "default"
    hidden: bool  # hide_blocked_tools would keep it out of the agent's list
    argument_rules: bool  # a deciding rule also judges arguments
    labels: list[str] = field(default_factory=list)  # flow labels, when the policy has flow rules


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--policy", metavar="POLICY", help="also show how this policy treats a call to each tool")
    parser.add_argument("--timeout", type=timeout_seconds, default=server_probe.DEFAULT_TIMEOUT_SECONDS,
                        metavar="SECONDS",
                        help="give up if the server has not answered by then "
                             f"(default {server_probe.DEFAULT_TIMEOUT_SECONDS:g})")
    parser.add_argument("--format", choices=("text", "json", "sarif"), default="text",
                        help="output format (default text); sarif: a SARIF 2.1.0 log")
    parser.add_argument("--lock", metavar="LOCK",
                        help="compare every tool, prompt, template and the instructions with this reviewed lock "
                             "(pins export); a difference exits 1")


def timeout_seconds(text: str) -> float:
    """An argparse type: seconds, from 1 to 600."""
    try:
        value = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"must be a number of seconds, got {printable(text, limit=40)!r}") from None
    if not 1 <= value <= 600:
        raise argparse.ArgumentTypeError("must be from 1 to 600 seconds")
    return value


def run(args: argparse.Namespace) -> int:
    command = args.server_command
    if not command:
        raise CommandError(
            "give the MCP server command after '--', for example:\n"
            "  agent-sentinel inspect -- npx -y @modelcontextprotocol/server-filesystem /path/to/folder"
        )
    policy = None
    if args.policy is not None:
        args.policy = full_path(args.policy)
        policy = load_policy(args.policy)
        if policy is None:
            return EXIT_ERROR
    lock = None
    args.lock = full_path(args.lock) if getattr(args, "lock", None) is not None else None
    if args.lock is not None:
        try:  # before the server starts: a lock that cannot be read is never taken for an empty one
            lock = read_pins_file(args.lock)
        except FileNotFoundError:
            raise CommandError(f"there is no lock at {args.lock}") from None
        except (OSError, ValueError) as exc:
            raise CommandError(f"cannot use the lock: {printable(exc, limit=300)}") from None
    launch = launch_lines(command)
    malware = [line.text for line in launch if line.level == "fail"]
    if malware:
        raise CommandError(f"the server was not started: {malware[0]}")
    for line in launch:  # before the server starts, so that a person can still stop it
        stderr_lines.say(f"agent-sentinel: warning: {line.text}")
    result = server_probe.probe(command, policy, args.timeout, every_list=lock is not None)
    drift = held_to(lock, result) if lock is not None else None
    code = EXIT_FAIL if result.found_problems or (drift is not None and drift.found) else EXIT_OK
    if args.format == "json":
        data = as_json(result, policy)
        data["launch"] = [{"level": line.level, "text": line.text} for line in launch]
        if drift is not None:
            data["lock"] = lock_json(args.lock, drift)
        print(json_document(data))
    elif args.format == "sarif":
        from . import sarif  # here: only this output needs it

        findings = sarif_findings(result, launch)
        if drift is not None:
            findings += lock_findings(args.lock, drift, result)
        print(sarif.dumps(sarif.log("inspect", findings, sarif_rules(), exit_code=code)))
    else:
        print_result(result, policy, args.policy)
        if drift is not None:
            print_lock(args.lock, drift)
    return code


# ---- the reviewed lock (--lock) ----------------------------------------------------------------

@dataclass
class LockCheck:
    """How a server differs from a lock: the differences, and the lists that could not be read whole (and why)."""

    drift: list[Drift]
    unread: dict[str, str]
    compared: int  # the entries of the lock and the server that were compared, the instructions counted

    @property
    def found(self) -> bool:
        """Anything that inspect reports with exit code 1: a difference, or a list that could not be compared."""
        return bool(self.drift or self.unread)


def held_to(lock: PinsFile, result: ProbeResult) -> LockCheck:
    """Compare what the probe read (with every_list) with a lock (pins.lock_drift)."""
    drift = lock_drift(lock, result.definitions, result.raw_instructions, result.unread_lists)
    names = {(kind, name) for kind in result.definitions if kind not in result.unread_lists
             for name in [*result.definitions[kind], *lock.lists.get(kind, {})]}
    has_instructions = lock.instructions is not None or result.raw_instructions is not None
    return LockCheck(drift, dict(result.unread_lists), len(names) + int(has_instructions))


_DRIFT_WORDS = {
    DRIFT_CHANGED: "its definition differs from the lock",
    DRIFT_NEW: "the server offers it, and the lock does not name it",
    DRIFT_MISSING: "the lock names it, and the server no longer offers it",
}


# The rule id of each kind of difference from the lock (SARIF_RULES says what each means).
_DRIFT_RULES = {
    DRIFT_CHANGED: "inspect.lock-changed",
    DRIFT_NEW: "inspect.lock-new",
    DRIFT_MISSING: "inspect.lock-missing",
}


def _entry_words(item: Drift) -> str:
    if item.kind == INSTRUCTIONS:
        return "the server's instructions"
    return f"{KIND_WORDS[item.kind]} {printable(item.name or '?', limit=200)!r}"


def print_lock(path: str, check: LockCheck) -> None:
    print(f"\nLock {shown_path(path)}: {check.compared} entry(ies) compared; {len(check.drift)} differ.")
    for item in check.drift:
        print(f"  {item.change.upper():8} {_entry_words(item)}: {_DRIFT_WORDS[item.change]}")
    for kind, why in check.unread.items():
        print(f"  UNCHECKED the {KIND_WORDS[kind]} list: {printable(why, limit=300)}")
    if check.found:
        print("If the change is expected, review it, then write the lock again from a proxy's pins file (pins "
              "export) and have the change reviewed.")


def lock_json(path: str, check: LockCheck) -> dict[str, Any]:
    return {
        "file": printable(path, limit=500),
        "compared": check.compared,
        "drift": [{"kind": KIND_WORDS[item.kind], "name": printable(item.name, limit=256) if item.name else None,
                   "change": item.change} for item in check.drift],
        "unchecked": {KIND_WORDS[kind]: printable(why, limit=300) for kind, why in check.unread.items()},
    }


def lock_findings(path: str, check: LockCheck, result: ProbeResult) -> list[tuple[str, str, str, str, None]]:
    """The differences from the lock, for sarif.log: each names the lock file, so code scanning can show it."""
    server = shown_command([without_address_credentials(word) for word in result.command], limit=200)
    found = [(_DRIFT_RULES[item.change], "fail", f"{_entry_words(item)}: {_DRIFT_WORDS[item.change]}")
             for item in check.drift]
    found += [("inspect.lock-unchecked", "warn", f"the {KIND_WORDS[kind]} list was not compared with the lock: "
                                                 f"{printable(why, limit=300)}") for kind, why in check.unread.items()]
    return [(rule, level, f"{text} (server: {server})", path, None) for rule, level, text in found]


# ---- what a policy says about a tool ------------------------------------------------------

def policy_view(policy: Policy, tool: ListedTool) -> PolicyView:
    """How `policy` treats a call to `tool`: the same choice of rules as Policy.evaluate, without arguments."""
    action = policy.tool_level_action(tool.name)
    exact = [rule for rule in policy.tools if not rule.is_glob and rule.name == tool.name]
    deciding = exact or [rule for rule in policy.tools if rule.is_glob and rule.matches(tool.name)]
    rules = [f"tools.{rule.name}" for rule in deciding if rule.action == action] or ["default"]
    labels: set[str] = set()
    if policy.flows:
        labels |= policy.tool_labels(tool.name)
        if policy.classify_by_annotations:
            labels |= labels_from_annotations(tool.hints)
    return PolicyView(
        action=action,
        rules=rules,
        hidden=policy.hide_blocked_tools and action == "block",
        argument_rules=any(rule.deny_args or rule.allow_args or rule.other_args == "block" for rule in deciding),
        labels=sorted(labels),
    )


def _describe_view(view: PolicyView) -> str:
    parts = [f"{view.action:5}  {printable(', '.join(view.rules), limit=80)}"]
    if view.argument_rules and view.action != "block":
        parts.append("argument rules apply")
    if view.hidden:
        parts.append("hidden from the agent")
    if view.labels:
        parts.append(f"labels {', '.join(view.labels)}")
    return "; ".join(parts)


# ---- text output -----------------------------------------------------------------------------

def print_result(result: ProbeResult, policy: Policy | None, policy_path: str | None) -> None:
    server = printable(result.server_name or "(no name)", limit=80)
    if result.server_version:
        server += f" {printable(result.server_version, limit=40)}"
    print(f"Server: {server}, MCP {printable(result.protocol_version or '(no version)', limit=40)}")
    print(f"Started with: {shown_command([without_address_credentials(word) for word in result.command])}")
    print(f"Capabilities: {', '.join(printable(name, limit=40) for name in result.capabilities) or 'none'}")
    print(f"Instructions: {_instructions(result)}")
    if result.list_error:
        print(f"Tool list: {printable(result.list_error, limit=300)}")
    print(f"\n{_counts(result, policy)}.")
    if result.malformed_entries:
        print(f"{result.malformed_entries} entry(ies) of the list are not a tool with a usable name; "
              "the proxy drops them.")
    if result.truncated:
        print(f"Only the first {len(result.tools)} tool(s) were looked at "
              f"(at most {server_probe.MAX_PAGES} pages and {server_probe.MAX_TOOLS} tools).")
    _print_table(result.tools, policy)
    _print_footer(result, policy, policy_path)


def _counts(result: ProbeResult, policy: Policy | None) -> str:
    """"4 tool(s) listed; 1 removed by the proxy; 1 hidden by the policy; 2 would reach the agent"."""
    passed = [tool for tool in result.tools if tool.reaches_agent]
    hidden = [tool for tool in passed if policy is not None and policy_view(policy, tool).hidden]
    parts = [f"{len(result.tools)} tool(s) listed"]
    if len(passed) < len(result.tools):
        parts.append(f"{len(result.tools) - len(passed)} removed by the proxy")
    if hidden:
        parts.append(f"{len(hidden)} hidden by the policy (hide_blocked_tools)")
    parts.append(f"{len(passed) - len(hidden)} would reach the agent")
    return "; ".join(parts)


def _instructions(result: ProbeResult) -> str:
    if result.instructions == "none":
        return "none"
    if result.instructions == "kept":
        return "kept (they reach the model, often in its system prompt)"
    return f"REMOVED by the proxy: {printable(result.instructions_reason or 'flagged', limit=200)}"


def _print_table(tools: list[ListedTool], policy: Policy | None) -> None:
    if not tools:
        return
    width = min(32, max(len(printable(tool.name, limit=32)) for tool in tools))
    print(f"\n  {'TOOL':{width}}  {'POLICY' if policy is not None else 'PROXY'}")
    for tool in tools:
        name = printable(tool.name, limit=32)
        if not tool.reaches_agent:
            status = f"REMOVED: {printable(tool.removed_because or 'removed by the proxy', limit=200)}"
        elif policy is not None:
            status = _describe_view(policy_view(policy, tool))
        else:
            status = "reaches the agent"
        claim = f"  [server says: {tool.claim()}]" if tool.says() else ""
        print(f"  {name:{width}}  {status}{claim}")


def _print_footer(result: ProbeResult, policy: Policy | None, policy_path: str | None) -> None:
    notes = []
    if any(tool.says() for tool in result.tools):
        notes.append(UNVERIFIED)
    if policy is not None:
        asked = [tool for tool in result.tools if tool.reaches_agent and policy_view(policy, tool).action == "ask"]
        if asked:
            notes.append("'ask': the proxy refuses these calls unless it is started with an approver (--approve-with).")
        notes.append("Argument rules, flow rules, rate limits and the secret guard are applied to each call as it is "
                     "made: try one with agent-sentinel check.")
    # What the proxy said besides the removals the table already shows (already printable).
    messages = [line for line in result.proxy_messages if "from the tools list:" not in line]
    if messages:
        notes.append("The proxy reported:")
        notes.extend(f"  {line}" for line in messages[:20])
    command = shown_command([without_address_credentials(word) for word in result.command])
    if policy is None:
        notes.append(f"Draft a policy from this list: agent-sentinel init -- {command}")
        notes.append(f"See how a policy treats each tool: agent-sentinel inspect --policy POLICY -- {command}")
    else:
        notes.append(f"Try a call: agent-sentinel check {shown_path(policy_path or 'POLICY')} TOOL [name=value ...]")
    print()
    for note in notes:
        print(note)


# ---- JSON output -----------------------------------------------------------------------------

def as_json(result: ProbeResult, policy: Policy | None) -> dict[str, Any]:
    """The result as plain data. Every text from the server is made printable first."""
    tools = []
    for tool in result.tools:
        entry: dict[str, Any] = {
            "name": printable(tool.name, limit=256),
            "reaches_agent": tool.reaches_agent,
            "removed_because": printable(tool.removed_because, limit=300) if tool.removed_because else None,
            "server_says": dict(tool.hints),
        }
        if tool.doubted:  # since 0.69: a read-only claim the tool's name contradicts
            entry["name_says_it_changes"] = tool.doubted
        if policy is not None and tool.reaches_agent:
            view = policy_view(policy, tool)
            entry["policy"] = {
                "action": view.action, "rules": [printable(rule, limit=300) for rule in view.rules],
                "hidden": view.hidden, "argument_rules": view.argument_rules, "labels": view.labels,
            }
        tools.append(entry)
    return {
        "command": [printable(part, limit=300) for part in result.command],
        "server": {
            "name": printable(result.server_name, limit=200) if result.server_name is not None else None,
            "version": printable(result.server_version, limit=200) if result.server_version is not None else None,
        },
        "protocol_version": printable(result.protocol_version, limit=64) if result.protocol_version else None,
        "capabilities": [printable(name, limit=40) for name in result.capabilities],
        "instructions": result.instructions,
        "instructions_reason": printable(result.instructions_reason, limit=300) if result.instructions_reason else None,
        "tool_list_error": printable(result.list_error, limit=300) if result.list_error else None,
        "tools": tools,
        "malformed_entries": result.malformed_entries,
        "truncated": result.truncated,
        "server_says_is_unverified": True,
    }


# ---- SARIF output ----------------------------------------------------------------------------

# The rule id of each thing inspect reports as a finding, and what it means (with LAUNCH_RULES).
SARIF_RULES = {
    "inspect.tool-removed": "The proxy removes a tool from the server's list, so it would not reach the agent",
    "inspect.instructions-removed": "The proxy removes the server's instructions",
    "inspect.tool-list-refused": "The proxy refuses the server's whole tool list",
    "inspect.tool-list-error": "The server answered tools/list with an error",
    "inspect.malformed-entries": "Entries of the tool list are not a tool with a usable name; the proxy drops them",
    "inspect.list-truncated": "The tool list is longer than inspect looks at",
    "inspect.lock-changed": "A tool, prompt, template or the instructions differ from the reviewed lock (--lock)",
    "inspect.lock-new": "The server offers a tool, prompt or template that the reviewed lock (--lock) does not name",
    "inspect.lock-missing": "The reviewed lock (--lock) names a tool, prompt or template the server no longer offers",
    "inspect.lock-unchecked": "A list could not be read whole, so it was not compared with the reviewed lock (--lock)",
}
_SARIF_HELP = (
    "agent-sentinel inspect started the server and read its tool list through the proxy. This is what the proxy "
    "would keep from the agent, or could not read. Run the command yourself for the whole picture; with --policy "
    "it also shows how a policy treats each tool."
)


def sarif_rules() -> list[tuple[str, str, str]]:
    """Every rule a result of inspect can name: (id, one line, help)."""
    return [(rule, summary, _SARIF_HELP) for rule, summary in {**SARIF_RULES, **LAUNCH_RULES}.items()]


def sarif_findings(result: ProbeResult, launch: list[Line]) -> list[tuple[str, str, str, None, None]]:
    """What inspect found, as plain data for sarif.log: (rule, level, message, no file, no line).

    Every text from the server is made printable, as in the other outputs,
    and the command is shown with its secrets redacted.
    """
    found = [(line.rule, line.level, line.text) for line in launch if line.level in ("fail", "warn")]
    if result.list_refused_by_proxy:
        found.append(("inspect.tool-list-refused", "fail", printable(result.list_error or "refused", limit=300)))
    elif result.list_error:
        found.append(("inspect.tool-list-error", "warn", printable(result.list_error, limit=300)))
    if result.instructions == "removed":
        found.append(("inspect.instructions-removed", "fail", "the server's instructions are REMOVED by the proxy: "
                      + printable(result.instructions_reason or "flagged", limit=200)))
    for tool in result.removed:
        found.append(("inspect.tool-removed", "fail", f"the tool {printable(tool.name, limit=256)} is REMOVED by the "
                      f"proxy: {printable(tool.removed_because or 'removed by the proxy', limit=300)}"))
    if result.malformed_entries:
        found.append(("inspect.malformed-entries", "warn", f"{result.malformed_entries} entry(ies) of the list are "
                      "not a tool with a usable name; the proxy drops them"))
    if result.truncated:
        found.append(("inspect.list-truncated", "warn", f"only the first {len(result.tools)} tool(s) were looked at "
                      f"(at most {server_probe.MAX_PAGES} pages and {server_probe.MAX_TOOLS} tools)"))
    server = shown_command([without_address_credentials(word) for word in result.command], limit=200)
    return [(rule, level, f"{text} (server: {server})", None, None) for rule, level, text in found]
