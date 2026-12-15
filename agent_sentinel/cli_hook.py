"""`agent-sentinel hook`: enforce the policy inside Claude Code, and inside the other hosts, through their hooks.

    agent-sentinel hook claude-code --policy FILE [--audit FILE] [--state-dir DIR] [--no-log-args]
                                    [--only-network-output]
        What Claude Code runs. Reads one hook event as JSON on stdin and prints
        the answer (see claude_hooks.py). Exits 0, or 2 to block; never anything else.
        --only-network-output: the output of a Bash or PowerShell call is scanned
        only when the command reader classes its command network, or cannot read
        it; anything else is answered with nothing (the entry of --scan-network-output).

    agent-sentinel hook install claude-code --policy FILE [--settings FILE] [--audit FILE] [--state-dir DIR]
                                            [--scan-all-results | --scan-subagent-reports] [--scan-network-output]
                                            [--no-log-args] [--apply]
        Prints the hooks to add to a Claude Code settings file. With --settings,
        shows the change to that file; with --apply as well, makes it, after a
        backup (config_file.py: the rest of the file is kept byte for byte).
        The hooks: SessionStart, PreToolUse, PostToolUse and PostToolUseFailure
        (the tool calls), PreSkillShellCommand (a shell command that runs while
        a skill or a command loads), Elicitation and ElicitationResult (what an
        MCP server asks the user, and the answer), and ConfigChange (settings
        files and skills changed during a session). For a policy that has
        hook.mcp_prompts, UserPromptExpansion too (an MCP prompt the user runs).
        For a policy with a flow rule that has user_values, UserPromptSubmit too
        (the values of the user's prompts), in an entry without "onFailure":
        "block": it never blocks a prompt, and one it fails on exempts nothing.
        With --scan-network-output, PostToolUse and PostToolUseFailure get a
        second entry, for Bash|PowerShell, that runs the hook with
        --only-network-output: what a command that talks to another machine
        printed is scanned, and what a local command printed is not.

    agent-sentinel hook install claude-code --policy FILE --managed --out FILE [the options above but --settings
                                            and --apply]
        Writes the same hooks as a managed-settings file to --out FILE, a new
        file that is never one of the places Claude Code reads managed
        settings from (control_plane.managed_location): an administrator puts
        it there. It prints where that is on Windows, macOS and Linux, and
        why: only hooks in managed settings run before every mod and stay on
        under "disableAllHooks". The file holds "hooks" and nothing else.

Both also take the audit options of the proxy: --audit-key-file FILE (sign
every record), --audit-required (block a call whose record cannot be
written) and --audit-max-bytes BYTES (rotate the log); install writes them
into the hook entries.

The hooks run this Python with absolute paths for the policy, the audit log
and the state folder, in exec form (no shell), with "onFailure": "block" so
that a hook that cannot start, crashes or times out blocks the call. That
field needs Claude Code v2.1.295 or later; older versions let the call through.

The other hosts (hosts.py has the table: Codex CLI, GitHub Copilot, Cursor)
---------------------------------------------------------------------------

    agent-sentinel hook codex --policy FILE [the options of hook claude-code]
        What Codex runs. Reads one hook event as JSON on stdin and prints the
        answer in Codex's own form (codex_hooks.py).

    agent-sentinel hook copilot --event NAME --policy FILE [the options of hook claude-code]
        What GitHub Copilot runs (copilot_hooks.py). Copilot's input does not
        name its event, so the entry does: --event preToolUse.

    agent-sentinel hook install codex --policy FILE [--settings FILE] [--scan-all-results] [--apply]
    agent-sentinel hook install codex --policy FILE --managed --out FILE
        The same command with the host's name: --settings is then the host's
        own hooks file (Codex: hooks.json). What is written is the host's
        (codex_config.py).

    agent-sentinel hook install copilot --policy FILE [--settings FILE] [--apply]
    agent-sentinel hook install copilot --policy FILE --managed --out FILE
        For Copilot the file is one of agent-sentinel's own in the user's
        hooks folder (~/.copilot/hooks/agent-sentinel.json) unless --settings
        names another (copilot_config.py).

    agent-sentinel hook cursor --policy FILE [the options of hook claude-code]
    agent-sentinel hook install cursor --policy FILE [--settings FILE] [--apply]
    agent-sentinel hook install cursor --policy FILE --managed --out FILE
        EXPERIMENTAL, written from Cursor's documentation and not run against
        Cursor (cursor_hooks.py, cursor_config.py). The file is the user's
        ~/.cursor/hooks.json unless --settings names another, such as a
        project's .cursor/hooks.json.

    agent-sentinel hook uninstall HOST --settings FILE [--apply]
        Shows, and with --apply makes, the change that takes agent-sentinel's
        entries out of that file, after a backup. Every other entry stays.

A host's modules are loaded only for that host's calls: `hook claude-code`
loads none of them. The Antigravity CLI uses another format, and lets a call
through when a hook fails. Supporting it is later work.
"""

from __future__ import annotations

import argparse
import atexit
import contextlib
import io
import json
import os
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any, TextIO

from . import __version__, audit_chain, claude_hooks, home, shortened_options, stderr_lines
from .claude_hooks import HookAnswer, HookSettings
from .cli_common import EXIT_ERROR, EXIT_OK, INSTALL_COMMAND, CommandError, full_path, load_policy, shown_path
from .firewall import new_ref
from .leaks import redact_value
from .policy import Policy
from .templates import CLAUDE_CODE_TOOLS_WITHOUT_A_RULE
from .textutil import printable

# Claude Code starts `hook claude-code` anew for every event, so this module loads at its top only what
# answering an event needs. What only `hook install` uses (the client configurations, the settings file
# editor, the checks of this Python) is imported inside the functions that use it.
if TYPE_CHECKING:
    from .config_file import ConfigFile
    from .wrapping import PythonCheck

HELP = "enforce the policy inside Claude Code through its hooks (hook claude-code, hook install claude-code)"
DESCRIPTION = (
    "Enforce the policy inside Claude Code, through its hooks: tool calls and what they return, what MCP servers "
    "ask the user (elicitation), and changes to its settings. 'hook install claude-code' prints the settings to "
    "add (and with --settings FILE --apply, adds them); 'hook claude-code' is what Claude Code runs for each event. "
    "'hook install codex' and 'hook codex' do the same for OpenAI's Codex CLI, and 'hook install copilot' and 'hook "
    "copilot' for GitHub Copilot, and 'hook install cursor' and 'hook cursor' for Cursor (experimental), each in its "
    "own format; 'hook uninstall' takes agent-sentinel's entries out of a "
    "file again."
)
EPILOG = """\
examples:
  agent-sentinel hook install claude-code --policy C:/Users/me/.agent-sentinel/policy.json
      print the hooks to add
  agent-sentinel hook install claude-code --policy ~/.agent-sentinel/policy.json --settings ~/.claude/settings.json
      show the change to that settings file; add --apply to make it (after a backup)
  agent-sentinel hook install claude-code --policy ~/.agent-sentinel/policy.json --managed --out managed-settings.json
      write the hooks as a managed-settings file, and say where an administrator must put it
  agent-sentinel hook install codex --policy ~/.agent-sentinel/policy.json --settings ~/.codex/hooks.json
      show the change to Codex's hooks file; add --apply to make it, then approve the hooks in Codex with /hooks
  agent-sentinel hook uninstall codex --settings ~/.codex/hooks.json --apply
      take agent-sentinel's entries out of that file again (after a backup)
  agent-sentinel hook install copilot --policy ~/.agent-sentinel/policy.json
      show the change to agent-sentinel's own file in Copilot's hooks folder; add --apply to make it
  agent-sentinel hook install cursor --policy ~/.agent-sentinel/policy.json
      show the change to Cursor's hooks file (~/.cursor/hooks.json; experimental); add --apply to make it

The Antigravity CLI is not supported yet.
"""

# The hosts besides Claude Code that `hook NAME`, `hook install NAME` and `hook uninstall NAME` take. Each is a
# row of hosts.HOSTS with an adapter (a test holds the two together); the names are written here so that
# answering a Claude Code event does not load that table.
OTHER_HOSTS = ("codex", "copilot", "cursor", "gemini", "qwen")
# How long Claude Code waits for one hook run, in seconds. A timeout blocks the call ("onFailure": "block").
HOOK_TIMEOUT_SECONDS = 60
# How long the hook may take over one event before it refuses it, whatever the check is doing (Deadline). Below
# HOOK_TIMEOUT_SECONDS, with room for the refusal: a Claude Code older than v2.1.295 lets the call run when the
# hook times out. Each other host's adapter names its own (hosts.Adapter.deadline_seconds).
DEADLINE_SECONDS = 45.0
# Once the deadline has passed, the audit record of the refusal may take this long (another process may hold the
# log's lock), and at most a quarter of the deadline. The refusal then goes out without it, with a ref of its own.
DEADLINE_RECORD_SECONDS = 5.0
# The reason that record gives.
LATE_REASON = "the check did not finish in time"
# What the PostToolUse hooks scan by default: what comes from the web and from MCP servers, MCP resources
# included (see claude_hooks.RESULTS_MATCHER). The PreToolUse hook sets the flow marks of the other tools itself.
RESULTS_MATCHER = claude_hooks.RESULTS_MATCHER
# With --scan-subagent-reports: the default, and the tools that hand Claude a subagent's report.
SUBAGENT_RESULTS_MATCHER = "|".join((RESULTS_MATCHER, *claude_hooks.SUBAGENT_REPORT_TOOLS))
# With --scan-network-output: the shell tools, whose PostToolUse entry runs the hook with NETWORK_OUTPUT_ONLY.
NETWORK_OUTPUT_MATCHER = "|".join(claude_hooks.SKILL_COMMAND_TOOLS)
NETWORK_OUTPUT_ONLY = "--only-network-output"
# ConfigChange: every source Claude Code reports. Letters, "_" and "|" only, so an exact list, not a pattern.
CONFIG_MATCHER = "|".join(claude_hooks.CONFIG_SOURCES)
ALL = "*"
# Claude Code's own tools that the hook templates have a rule for. A policy written for MCP servers blocks
# them all when its default is "block", including the ones Claude uses to ask the user something or to
# leave plan mode, to read MCP resources, to look up a tool it has not loaded yet (ToolSearch), to run a
# skill, or to hand back a subagent's report in auto mode. `hook install` warns about those it blocks.
BUILT_IN_TOOLS = (
    "Read", "Glob", "Grep", "Edit", "Write", "NotebookEdit", "Bash", "WebFetch", "WebSearch", "Agent",
    "AskUserQuestion", "ExitPlanMode", "SubagentHandback", "ReadMcpResourceTool", "ListMcpResourcesTool", "Monitor",
    "MultiEdit", "PowerShell", "Task", "TodoWrite", "EnterPlanMode", "ToolSearch", "Skill", "TaskCreate",
    "TaskUpdate", "TaskList", "TaskGet", "TaskOutput", "TaskStop", "BashOutput", "KillShell",
)
# More of Claude Code's own tools, which the hook templates leave without a rule (so they are refused there):
# what they do depends on how they are used. `hook install` names the ones a policy has no rule for. The
# list is the templates' (templates.CLAUDE_CODE_TOOLS_WITHOUT_A_RULE), where a test holds it and the
# templates' rules to the table of the tools Claude Code documents.
OTHER_BUILT_IN_TOOLS = CLAUDE_CODE_TOOLS_WITHOUT_A_RULE


def add_arguments(parser: argparse.ArgumentParser) -> None:
    commands = parser.add_subparsers(dest="hook_command", required=True,
                                     metavar="{claude-code,codex,copilot,cursor,gemini,qwen,install,uninstall,selftest}")
    run_parser = commands.add_parser(
        "claude-code", help="answer one Claude Code hook event (what Claude Code runs; the event comes on stdin)",
        description="Answer one Claude Code hook event, read as JSON on stdin. Exits 0, or 2 to block.",
    )
    _add_claude_code_options(run_parser)
    for name in OTHER_HOSTS:
        _add_host_options(commands.add_parser(
            name, help="answer one hook event of this host, in its own form (what it runs; the event comes on stdin)",
            description="Answer one hook event of this host, read as JSON on stdin, in the host's own form.",
        ))
    install = commands.add_parser(
        "install", help="print the hooks to add for Claude Code, Codex, Copilot, Cursor, Gemini CLI or Qwen Code; with "
                        "--settings FILE "
                        "--apply, add them",
        description=(
            "Print the hooks that run agent-sentinel inside Claude Code, or inside Codex, GitHub Copilot, Cursor, "
            "Gemini CLI or Qwen Code. "
            "With --settings FILE, show the change to that file; with --apply too, make it, after a backup."
        ),
        epilog=EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    install.add_argument("client", choices=("claude-code", *OTHER_HOSTS),
                         help="the host: claude-code, codex, copilot, cursor, gemini or qwen")
    _add_paths(install)
    install.add_argument("--settings", metavar="FILE",
                         help="the file to change: a Claude Code settings file, e.g. ~/.claude/settings.json, or "
                              "for codex its hooks file, e.g. ~/.codex/hooks.json (without it, the hooks are only "
                              "printed); for copilot a hooks file, by default agent-sentinel's own in the user's "
                              "hooks folder (~/.copilot/hooks/agent-sentinel.json); for cursor a hooks.json, by "
                              "default ~/.cursor/hooks.json; for gemini a settings.json, by default "
                              "~/.gemini/settings.json; for qwen a settings.json, by default "
                              "~/.qwen/settings.json")
    results = install.add_mutually_exclusive_group()
    results.add_argument("--scan-all-results", action="store_true",
                         help="scan what every tool returns, not only WebFetch, WebSearch, MCP tools and MCP "
                              "resources")
    results.add_argument("--scan-subagent-reports", action="store_true",
                         help="also scan a subagent's report (Agent, SubagentHandback). A flagged report stops the "
                              "whole agent, so this is off by default. A background subagent's report comes "
                              "as a new turn, which no hook event carries, and is not scanned")
    install.add_argument("--scan-network-output", action="store_true",
                         help="claude-code: also scan what a Bash or PowerShell command printed, when the command "
                              "talks to another machine (the reader's class network) or cannot be read. A flagged "
                              "output stops the whole agent, so this is off by default")
    install.add_argument("--apply", action="store_true", help="write the change (after a backup); needs --settings")
    install.add_argument("--managed", action="store_true",
                         help="write the hooks as a managed-settings file to --out FILE, for an administrator to put "
                              "where Claude Code reads managed settings: only there do hooks run before every mod, "
                              "and no \"disableAllHooks\" switches them off")
    install.add_argument("--out", metavar="FILE",
                         help="with --managed: the new file to write (never a place Claude Code reads managed "
                              "settings from, and never over a file that exists)")
    uninstall = commands.add_parser(
        "uninstall", help="take agent-sentinel's hooks out of a host's file again; with --apply, write the change",
        description=(
            "Show the change that takes agent-sentinel's own hook entries out of a Claude Code settings file or a "
            "Codex, Copilot, Cursor, Gemini CLI or Qwen Code hooks file; with --apply, make it, after a backup. Every "
            "other entry "
            "stays as it "
            "is."
        ),
    )
    uninstall.add_argument("client", choices=("claude-code", *OTHER_HOSTS),
                           help="the host: claude-code, codex, copilot, cursor, gemini or qwen")
    uninstall.add_argument("--settings", metavar="FILE", required=True, help="the file to take the hooks out of")
    uninstall.add_argument("--apply", action="store_true", help="write the change (after a backup)")
    from . import cli_hook_selftest

    selftest = commands.add_parser(
        "selftest", help="run the installed Claude Code hook once with a sample event, and say how it answered",
        description=cli_hook_selftest.DESCRIPTION,
    )
    cli_hook_selftest.add_arguments(selftest)


def _add_paths(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--policy", required=True, metavar="FILE", help="the policy")
    parser.add_argument("--audit", metavar="FILE",
                        help="the audit log (hook claude-code: none if left out; install: audit.jsonl in the "
                             "agent-sentinel home folder)")
    parser.add_argument("--state-dir", metavar="DIR",
                        help="the folder for each session's flow marks, rate-limit counts, session limits, the end "
                             "of the last output (tail scan), the settings snapshot and the hash of the policy the "
                             "session began with (default: hook-state in the agent-sentinel home folder). Keep it "
                             "out of the agent's reach")
    parser.add_argument("--no-log-args", action="store_true", help="leave tool inputs out of the audit log")
    parser.add_argument("--monitor", action="store_true",
                        help="monitor mode: record in the audit log what the policy would block (\"would_block\"), "
                             "and block none of it; to try a policy out before it is enforced. Not protected")
    parser.add_argument("--audit-key-file", metavar="FILE",
                        help="sign every audit record (HMAC-SHA256) with the key in FILE; on POSIX the file must be "
                             "owner-only. Keep it where the agent's tools cannot read it")
    parser.add_argument("--audit-required", action="store_true",
                        help="block every call whose audit record cannot be written")
    parser.add_argument("--audit-max-bytes", type=_audit_max_bytes, metavar="BYTES",
                        help="past about this size, move the audit log to FILE.1 (then FILE.2, ...) and start it "
                             "again, its chain continuing; nothing is deleted "
                             f"({audit_chain.MIN_MAX_BYTES} to {audit_chain.MAX_MAX_BYTES})")


def _add_claude_code_options(parser: argparse.ArgumentParser) -> None:
    """The options of `hook claude-code`: the paths and audit options, and --only-network-output."""
    _add_paths(parser)
    parser.add_argument(NETWORK_OUTPUT_ONLY, action="store_true",
                        help="scan the output of a Bash or PowerShell call only when its command talks to another "
                             "machine (the reader's class network) or cannot be read (hook install "
                             "--scan-network-output writes it)")


def _add_host_options(parser: argparse.ArgumentParser) -> None:
    """The options of `hook <host>` for a host of OTHER_HOSTS: those of `hook claude-code`, and the event's name."""
    _add_paths(parser)
    parser.add_argument("--event", metavar="NAME",
                        help="the event this hook entry is written under, for a host whose input does not name it "
                             "(copilot: preToolUse, postToolUse, sessionStart); `hook install` writes it")


def _audit_max_bytes(text: str) -> int:
    try:
        return audit_chain.parse_max_bytes(text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from None


def run(args: argparse.Namespace) -> int:
    if args.hook_command == "claude-code":
        return run_claude_code(args)
    if args.hook_command in OTHER_HOSTS:
        return run_host(args, args.hook_command)
    if args.hook_command == "selftest":
        from . import cli_hook_selftest

        return cli_hook_selftest.run(args)
    if args.hook_command == "uninstall":
        if args.client == "claude-code":
            return uninstall_claude_code(args)
        return _installation(args.client).uninstall(args)
    if args.client != "claude-code":
        if args.scan_network_output:
            raise CommandError("--scan-network-output is for claude-code only")
        return _installation(args.client).install(args)
    return install_claude_code(args)


def _installation(name: str) -> Any:
    """A host's installation (hosts.Installation), its modules loaded now: only that host's commands need them."""
    from . import hosts

    return hosts.installation_of(hosts.host(name))


def event_parser() -> argparse.ArgumentParser:
    """The parser `hook claude-code` answers an event with, built without the other commands being loaded.

    It is built here, not by __main__._build_parser, so the options and the
    shortened options 0.5.0 took have to be registered here too: a hook entry
    written for 0.5.0 ("--au" for --audit) must keep working, and an argparse
    error for it would block every tool call of the session. The options are
    those of add_arguments, and a test compares the two parsers word for word.
    """
    parser = argparse.ArgumentParser(
        prog="agent-sentinel hook claude-code",
        description="Answer one Claude Code hook event, read as JSON on stdin. Exits 0, or 2 to block.",
    )
    _add_claude_code_options(parser)
    shortened_options.keep("hook claude-code", parser)
    return parser


def run_event(argv: list[str]) -> int:
    """`hook claude-code` with these words after it, without the other commands being loaded.

    __main__ comes here first for the command Claude Code runs for every
    event. The options are those of add_arguments; a word that is not one of
    them ends the process with exit code 2 (argparse), which blocks. So does
    an error argparse itself runs into: on Python 3.10 it fails over a
    stderr that cannot be written, and any exit code but 2 would let the
    call through.
    """
    try:
        args = event_parser().parse_args(argv)
    except Exception:
        return claude_hooks.EXIT_BLOCK
    return run_claude_code(args)


def run_host_event(name: str, argv: list[str]) -> int:
    """`hook <host>` with these words after it, for a host of OTHER_HOSTS, without the other commands being loaded.

    As run_event is for Claude Code. A command line that cannot be read ends
    with the host's blocking exit code and a line on stderr, which is the
    most a hook can say before it has read its event.
    """
    parser = argparse.ArgumentParser(prog=f"agent-sentinel hook {name}",
                                     description="Answer one hook event of this host, read as JSON on stdin.")
    _add_host_options(parser)
    try:
        args = parser.parse_args(argv)
    except BaseException:  # argparse leaves with SystemExit, after it wrote why to stderr
        stderr_lines.write(f"agent-sentinel: the command line of hook {name} could not be read, so the call was "
                           "not checked and was not made")
        return claude_hooks.EXIT_BLOCK
    return run_host(args, name)


def run_host(args: argparse.Namespace, name: str) -> int:
    """Answer one event of another host than Claude Code (hosts.py), as run_claude_code answers Claude Code's.

    Never raises. What is printed while the event is checked is held back;
    the answer is the line on stdout and the exit code, both the host's own
    (its adapter writes them). When nothing could be answered, the adapter's
    refusal for an event it knows nothing about is sent; when not even that
    can be written, the exit code is the one that blocks on the host.
    """
    from . import hosts

    stdout = sys.stdout
    held = io.StringIO()
    adapter = None
    deadline = None
    try:
        adapter = hosts.adapter_of(hosts.host(name))
        deadline = Deadline(lambda event: hosts.deadline_of(adapter, event and event["hook_event_name"]),
                            adapter.failed, adapter.exit_block)
        with contextlib.redirect_stdout(held), contextlib.redirect_stderr(held):
            answer, line = _host_answer(args, adapter, deadline)
    except BaseException:  # even Ctrl+C must not end with an exit code that lets the call through
        if adapter is None:
            stderr_lines.write("agent-sentinel: the hook could not start, so the call was not checked and was not made")
            return claude_hooks.EXIT_BLOCK
        answer = adapter.failed(None, new_ref())
        line = _line(answer)
    try:
        if deadline is not None:
            deadline.claim()
        _send(answer, line, held.getvalue(), stdout)
    except BaseException:  # the answer could not be written (a closed pipe): nothing was said, so block
        stderr_lines.write("agent-sentinel: the answer could not be written, so the call was not made")
        return adapter.exit_block
    return answer.exit_code


def _host_answer(args: argparse.Namespace, adapter: Any, deadline: Deadline) -> tuple[HookAnswer, str | None]:
    """The answer of a host's adapter to the event on stdin, and the line that goes to stdout for it."""
    from . import hosts

    settings, problem = _settings_or_problem(args)
    host_settings = hosts.settings_for(adapter.host, settings)
    # Before the event is read: a host that never closes stdin is refused at the deadline, and the ref of that
    # refusal must name a record too.
    deadline.record_with(lambda event, reason: hosts.log_failure(
        host_settings, event, reason if problem is None else f"{reason} ({problem})", hosts.RULE_HOOK_FAILED))
    data = sys.stdin.buffer.read(hosts.MAX_EVENT_BYTES + 1)
    if problem is not None:
        answer = adapter.failed(None, hosts.log_failure(host_settings, None, problem, hosts.RULE_HOOK_FAILED))
        return answer, _line(answer)
    answer = hosts.answer_event(adapter, data, settings, args.event, seen=deadline.seen)
    return answer, _line(answer)


# ---- hook claude-code ------------------------------------------------------------------------------

def run_claude_code(args: argparse.Namespace) -> int:
    """Answer one event. Never raises, and exits only with 0 or 2: any other code would let the call through.

    Everything printed while the event is checked is held back: on exit 2,
    Claude Code shows stderr to Claude, which must read only the answer's
    generic text. On exit 0 the held-back lines go to stderr, where Claude
    Code keeps them for the user's debugging and Claude never sees them.

    The answer is the line on stdout and the exit code. A stderr that is
    missing or cannot be written loses its lines and changes neither (_send).
    """
    stdout = sys.stdout
    held = io.StringIO()
    deadline = None
    try:
        deadline = Deadline(lambda event: DEADLINE_SECONDS, claude_hooks.late_answer, claude_hooks.EXIT_BLOCK)
        with contextlib.redirect_stdout(held), contextlib.redirect_stderr(held):
            answer, line = _answer(args, deadline)
    except BaseException:  # even Ctrl+C must not end with an exit code that lets the call through
        answer = claude_hooks.failed_answer(None, new_ref())
        line = _line(answer)
    try:
        if deadline is not None:
            deadline.claim()
        _send(answer, line, held.getvalue(), stdout)
    except BaseException:  # the answer could not be written (a closed pipe): nothing was said, so block
        return claude_hooks.EXIT_BLOCK
    return answer.exit_code


def _answer(args: argparse.Namespace, deadline: Deadline) -> tuple[HookAnswer, str | None]:
    """The answer to the event on stdin, and the line that goes to stdout for it (None: nothing)."""
    settings, problem = _settings_or_problem(args)
    # Before the event is read: a host that never closes stdin is refused at the deadline, and the ref of that
    # refusal must name a record too.
    deadline.record_with(lambda event, reason: claude_hooks.log_late(
        settings, event, reason if problem is None else f"{reason} ({problem})"))
    data = sys.stdin.buffer.read(claude_hooks.MAX_EVENT_BYTES + 1)
    if problem is not None:
        answer = claude_hooks.refusal_without_settings(data, settings.audit, problem)
        return answer, _line(answer)
    answer = claude_hooks.answer_event(data, settings, seen=deadline.seen)
    try:
        return answer, _line(answer)
    except (RecursionError, ValueError, TypeError) as exc:
        # A replaced output sits a few levels deeper in the answer than it did in the event: one nested as
        # deeply as the reader accepts may be more than the writer can write. The original cannot then be
        # replaced, so the event is refused like any other that could not be checked.
        answer = claude_hooks.refusal_without_settings(
            data, settings.audit, f"the answer could not be written: {type(exc).__name__}", settings)
        return answer, _line(answer)


# ---- the deadline ----------------------------------------------------------------------------------

class Deadline:
    """Refuse the event, whatever the check is doing, once checking it has taken too long. Started when made.

    A host waits a fixed time for its hook. Gemini CLI and GitHub Copilot let
    the call run when the hook runs past it; Claude Code, Codex and Cursor,
    as `hook install` writes their entries, block it, saying only that the
    hook failed. A large argument or result can take longer than that to
    check on a busy machine. So a daemon thread watches the clock: once
    `seconds_for(the event or None)` have passed since the Deadline was
    made, it writes the audit record of the refusal (LATE_REASON; at most
    DEADLINE_RECORD_SECONDS, see record_with), writes the host's refusal
    of the event (`refusal(the event's name or None, the record's ref)`) to
    stdout and its message to stderr, and ends the process with the
    refusal's exit code (os._exit), while the check goes on in the main
    thread. Whatever goes wrong on that way ends the process with
    `exit_block`.

    Exactly one answer is ever written: the check's answer is written only
    after claim(), and the watchdog's only after it has taken the same lock,
    and neither lets go of it. Whichever comes second writes nothing: a
    claim() that comes second waits for the watchdog to end the process, and
    a watchdog that comes second does nothing.

    The watchdog needs the interpreter's lock to run, and the check, which
    goes on, would give it a moment between two of its steps, each of which
    may hold the lock for a second over a long text (one regular-expression
    search). So the watchdog first stops the check (_stop_the_check); the
    step the check is in still ends first, and the refusal can come that
    much later. The deadlines leave room for it (SECURITY.md).
    """

    def __init__(self, seconds_for: Callable[[dict[str, Any] | None], float],
                 refusal: Callable[[str | None, str], HookAnswer], exit_block: int) -> None:
        self._seconds_for = seconds_for
        self._refusal = refusal
        self._exit_block = exit_block
        self._stdout, self._stderr = sys.stdout, sys.stderr  # the real ones: the check redirects both
        self._checking = threading.get_ident()  # the thread that runs the check
        self._started = time.monotonic()
        self._ends = self._started + seconds_for(None)
        self._event: dict[str, Any] | None = None
        self._record: Callable[[dict[str, Any] | None, str], str] | None = None
        self._answered = threading.Lock()  # taken by whoever writes the answer, and never given back
        self._changed = threading.Condition()
        self._claimed = False
        threading.Thread(target=self._watch, name="agent-sentinel deadline", daemon=True).start()

    def record_with(self, record: Callable[[dict[str, Any] | None, str], str]) -> None:
        """How to write the audit record of a refusal: (the event or None, the reason) -> its ref; never raises."""
        self._record = record

    def seen(self, event: dict[str, Any]) -> None:
        """The event has been read: its deadline may be another (hosts.Adapter.event_deadlines)."""
        with self._changed:
            self._event = event
            self._ends = self._started + self._seconds_for(event)
            self._changed.notify_all()

    def claim(self) -> None:
        """Take the right to write the check's answer. When the watchdog has it, wait for the process to end."""
        self._answered.acquire()
        with self._changed:
            self._claimed = True
            self._changed.notify_all()

    def _watch(self) -> None:
        with self._changed:
            while not self._claimed:
                left = self._ends - time.monotonic()
                if left <= 0:
                    break
                self._changed.wait(left)
            if self._claimed:
                return
        if self._answered.acquire(blocking=False):
            self._refuse()

    def _refuse(self) -> None:
        """Record the refusal, write it, and end the process. Never returns."""
        code = self._exit_block
        try:
            self._stop_the_check()
            event = self._event
            seconds = self._seconds_for(event)
            ref = self._recorded(event, f"{LATE_REASON}: it was still running after {seconds:g} seconds, so the "
                                        "event was refused")
            answer = self._refusal(event["hook_event_name"] if event is not None else None, ref)
            sys.stdout, sys.stderr = self._stdout, self._stderr  # the check's held-back output is not sent
            _send(answer, _line(answer), "", self._stdout)
            code = answer.exit_code
        except BaseException:  # nothing that goes wrong here may end in an exit code that lets the call run
            code = self._exit_block
        finally:
            os._exit(code)

    def _stop_the_check(self) -> None:
        """Make the check stop and wait, so that the watchdog has the interpreter to itself.

        The check runs in the main thread, which is interrupted as by Ctrl+C
        (_thread.interrupt_main): KeyboardInterrupt is raised there at its
        next step, and no handler of the check catches it. It then waits in
        claim() for good, or, should it reach the end of the program, in an
        exit handler (_wait_for_the_end) until the watchdog ends the process;
        no traceback is printed. When Python does not handle Ctrl+C (the hook
        was started with it ignored) the check goes on beside the watchdog,
        which is then slower.
        """
        sys.excepthook = _ignored
        sys.unraisablehook = _ignored
        atexit.register(_wait_for_the_end)
        if self._checking == threading.main_thread().ident:
            import _thread

            _thread.interrupt_main()

    def _recorded(self, event: dict[str, Any] | None, reason: str) -> str:
        """The ref of the refusal's audit record, written within its time; a ref of its own when it was not."""
        record = self._record
        if record is None:  # the hook's options were not read yet: there is no log to write to
            return new_ref()
        refs: list[str] = []
        writer = threading.Thread(target=lambda: refs.append(record(event, reason)), name="agent-sentinel record",
                                  daemon=True)
        writer.start()
        writer.join(min(DEADLINE_RECORD_SECONDS, self._seconds_for(event) / 4))
        return refs[0] if refs else new_ref()


def _ignored(*args: Any) -> None:
    """What happens to an exception nobody catches once the watchdog answers: nothing is printed."""


def _wait_for_the_end() -> None:
    """At the end of the program, once the watchdog answers: wait for it to end the process (it calls os._exit)."""
    threading.Event().wait()


def _line(answer: HookAnswer) -> str | None:
    """One line of ASCII JSON and nothing else: Claude Code reads stdout as the answer only then."""
    return None if answer.output is None else json.dumps(answer.output, ensure_ascii=True)


def _settings_or_problem(args: argparse.Namespace) -> tuple[HookSettings, str | None]:
    """The hook's settings, read before its event; or what is known of them, and why they could not be used.

    The second is for the audit record of the refusal alone: the audit log
    as named, and none of the options that sign or rotate it.
    """
    try:
        return _hook_settings(args), None
    except Exception as exc:  # e.g. the home folder for the default state folder cannot be worked out
        audit = Path(os.path.abspath(args.audit)) if args.audit else None
        unset = HookSettings(Path(os.path.abspath(args.policy)), audit, Path(os.getcwd()))
        return unset, f"the hook could not start: {exc}"


def _hook_settings(args: argparse.Namespace) -> HookSettings:
    if not args.audit and (args.audit_key_file or args.audit_required or args.audit_max_bytes is not None):
        raise ValueError("--audit-key-file, --audit-required and --audit-max-bytes need --audit FILE")
    state_dir = args.state_dir or str(home.hook_state_folder(home.home_folder()))
    return HookSettings(
        policy=Path(os.path.abspath(args.policy)),
        audit=Path(os.path.abspath(args.audit)) if args.audit else None,
        state_dir=Path(os.path.abspath(state_dir)),
        log_args=not args.no_log_args,
        audit_key_file=Path(full_path(args.audit_key_file)) if args.audit_key_file else None,
        audit_required=bool(args.audit_required),
        audit_max_bytes=args.audit_max_bytes,
        # Only `hook claude-code` has the option; the other hosts' commands share these settings.
        only_network_output=bool(getattr(args, "only_network_output", False)),
        monitor=bool(getattr(args, "monitor", False)),
    )


def _send(answer: HookAnswer, line: str | None, held: str, stdout: TextIO) -> None:
    """Write the answer's line to stdout, then the lines for stderr.

    An error from stdout goes to the caller, which blocks: the answer was
    not said. stderr gives none (stderr_lines.write; sys.stderr is the real
    one again by now): its lines are for a person to read, or say why an
    event that ends with exit code 2 was blocked, and the answer stands
    without them.
    """
    if line is not None:
        stdout.write(line + "\n")
        stdout.flush()
    text = answer.message if answer.exit_code != claude_hooks.EXIT_OK else held + answer.message
    for line in text.splitlines():
        if line.strip():
            stderr_lines.write(printable(line, limit=2000))


# ---- hook install claude-code ----------------------------------------------------------------------

def install_claude_code(args: argparse.Namespace) -> int:
    if args.apply and args.settings is None:
        raise CommandError("--apply needs --settings FILE: agent-sentinel changes only a settings file it is given")
    if args.scan_network_output and args.scan_all_results:
        raise CommandError("--scan-network-output and --scan-all-results do not go together: --scan-all-results "
                           "scans every output already")
    managed_file = _managed_target(args)  # refused, if it must be, before anything is read or written
    policy_path = full_path(args.policy)
    policy = load_policy(policy_path)
    if policy is None:
        return EXIT_ERROR
    folder = None if (args.audit and args.state_dir) else home.home_folder()
    audit = full_path(args.audit) if args.audit else str(home.audit_file(folder))
    state = full_path(args.state_dir) if args.state_dir else str(home.hook_state_folder(folder))
    for what, path in (("policy", policy_path), ("audit log", audit), ("state folder", state)):
        if "${" in path:
            raise CommandError(f"the {what} path {printable(path, limit=200)} contains '${{', which Claude Code would "
                               "read as a placeholder; use a folder without it")
    key_file = full_path(args.audit_key_file) if args.audit_key_file else None
    if key_file is not None:
        if "${" in key_file:
            raise CommandError(f"the audit key file path {printable(key_file, limit=200)} contains '${{', which Claude "
                               "Code would read as a placeholder; use a folder without it")
        try:
            audit_chain.read_key_file(key_file)  # the same checks the hook makes, so a bad key is found now
        except audit_chain.AuditKeyError as exc:
            raise CommandError(f"cannot use --audit-key-file {printable(key_file, limit=200)}: {exc}") from exc
    python = this_python()
    handler = hook_handler(os.path.abspath(sys.executable), python.isolated, policy_path, audit, state,
                           log_args=not args.no_log_args,
                           audit_options=audit_options(key_file, args.audit_required, args.audit_max_bytes,
                                                       monitor=args.monitor))
    hooks = hook_groups(handler, scan_all_results=args.scan_all_results,
                        scan_subagent_reports=args.scan_subagent_reports,
                        prompt_expansions=bool(policy.hook.mcp_prompts),
                        scan_network_output=args.scan_network_output,
                        prompt_values=any(flow.user_values for flow in policy.flows))
    _print_header(policy_path, policy, audit, state, args)
    if managed_file is not None:
        return _write_managed(managed_file, hooks, handler["command"], python)
    if args.settings is None:
        _print_snippet(hooks, policy_path)
        _warn_about_python(handler["command"], python)
        return EXIT_OK
    files = {"policy": policy_path, "audit log": audit, "state folder": state}
    if key_file is not None:
        files["audit key file"] = key_file
    return _change_settings(Path(full_path(args.settings)), handler, hooks, args, python, files, policy)


def this_python() -> PythonCheck:
    """Whether this Python can start agent-sentinel from another folder, and how (cli_wrap.this_python)."""
    from .cli_wrap import this_python as check

    return check()


def audit_options(key_file: str | None, required: bool, max_bytes: int | None, monitor: bool = False) -> list[str]:
    """The audit options of `hook claude-code`, and --monitor, as words for the hook entry (none when not used)."""
    words = ["--monitor"] if monitor else []
    words += ["--audit-key-file", key_file] if key_file else []
    if required:
        words.append("--audit-required")
    if max_bytes is not None:
        words += ["--audit-max-bytes", str(max_bytes)]
    return words


def hook_handler(python: str, isolated: bool, policy: str, audit: str, state: str, log_args: bool = True,
                 audit_options: list[str] | None = None) -> dict[str, Any]:
    """The hook entry that runs `agent-sentinel hook claude-code`: exec form, absolute paths, blocking on failure."""
    from .wrapping import ISOLATED_MODULE, PLAIN_MODULE

    words = [*(ISOLATED_MODULE if isolated else PLAIN_MODULE), "hook", "claude-code",
             "--policy", policy, "--audit", audit, "--state-dir", state]
    if not log_args:
        words.append("--no-log-args")
    words += audit_options or []
    return {"type": "command", "command": python, "args": words, "timeout": HOOK_TIMEOUT_SECONDS,
            "onFailure": "block"}


def hook_groups(handler: dict[str, Any], scan_all_results: bool = False, scan_subagent_reports: bool = False,
                prompt_expansions: bool = False, scan_network_output: bool = False,
                prompt_values: bool = False) -> dict[str, list[dict[str, Any]]]:
    """The "hooks" section with only agent-sentinel's entries: event -> matcher groups.

    The tool events, SessionStart, both elicitation events (every MCP server)
    and ConfigChange (every source Claude Code reports). The PostToolUse
    hooks run for RESULTS_MATCHER; for every tool with scan_all_results; and
    for subagent reports too with scan_subagent_reports.

    PreSkillShellCommand is always there, for both shells. Claude Code knows
    the event from v2.1.332 on; an older one ignores the entry and says so
    in a warning when it starts (and runs such commands unchecked, as it did
    without the entry), so nothing breaks, and a version that knows the
    event is never left without the check.

    prompt_expansions: UserPromptExpansion too, for every command. Only for a
    policy that judges MCP prompts (hook.mcp_prompts): the hooks reference
    names no version for the event, and an entry for an event a Claude Code
    does not know brings that warning for nothing.

    prompt_values: UserPromptSubmit too, for a policy with a flow rule that
    has user_values (claude_hooks._user_prompt_submit). Its entry is the
    handler without "onFailure": "block" (never_blocking): the hook only
    reads a prompt for the values it holds, and Claude Code would refuse the
    prompt itself when the hook failed or timed out.

    scan_network_output: PostToolUse and PostToolUseFailure get a second
    group, for the shell tools (NETWORK_OUTPUT_MATCHER), whose entry runs the
    hook with NETWORK_OUTPUT_ONLY: the output of a command the reader
    classes network (or cannot read) is scanned, the rest gets no answer.
    Nothing more with scan_all_results, which scans every output already.
    """
    if scan_all_results:
        results = ALL
    elif scan_subagent_reports:
        results = SUBAGENT_RESULTS_MATCHER
    else:
        results = RESULTS_MATCHER
    matchers = {
        claude_hooks.SESSION_START: ALL,
        claude_hooks.PRE_TOOL_USE: ALL,
        claude_hooks.POST_TOOL_USE: results,
        claude_hooks.POST_TOOL_USE_FAILURE: results,
        claude_hooks.ELICITATION: ALL,
        claude_hooks.ELICITATION_RESULT: ALL,
        claude_hooks.CONFIG_CHANGE: CONFIG_MATCHER,
        claude_hooks.PRE_SKILL_SHELL_COMMAND: claude_hooks.SKILL_COMMANDS_MATCHER,
    }
    if prompt_expansions:
        matchers[claude_hooks.USER_PROMPT_EXPANSION] = ALL
    groups = {event: [{"matcher": matcher, "hooks": [handler]}] for event, matcher in matchers.items()}
    if prompt_values:
        groups[claude_hooks.USER_PROMPT_SUBMIT] = [{"matcher": ALL, "hooks": [never_blocking(handler)]}]
    if scan_network_output and not scan_all_results:
        network = {**handler, "args": [*handler["args"], NETWORK_OUTPUT_ONLY]}
        for event in (claude_hooks.POST_TOOL_USE, claude_hooks.POST_TOOL_USE_FAILURE):
            groups[event].append({"matcher": NETWORK_OUTPUT_MATCHER, "hooks": [network]})
    return groups


def never_blocking(handler: dict[str, Any]) -> dict[str, Any]:
    """The hook entry for an event that must never be blocked (claude_hooks.NEVER_BLOCKING_EVENTS): `handler`
    without "onFailure", so that a hook that cannot start, crashes or times out lets the prompt go on."""
    return {key: value for key, value in handler.items() if key != "onFailure"}


def merged_hooks(existing: Any, ours: dict[str, list[dict[str, Any]]],
                 is_ours: Callable[[Any], bool] | None = None) -> dict[str, Any]:
    """A settings file's "hooks" with agent-sentinel's entries replaced by `ours`; every other hook kept as it is.

    is_ours: what tells agent-sentinel's entries in another host's file (hosts.Installation.is_ours);
    Claude Code's own (is_our_handler) without it.

    An entry is agent-sentinel's when it runs `agent_sentinel hook claude-code`
    (is_our_handler). So installing twice gives the same file, and installing
    with another policy replaces the old entries. They are taken out under
    every event, also one that `ours` does not have: which events are
    installed depends on the policy (UserPromptExpansion), and an entry left
    behind would go on running. An event with nothing else under it goes too.
    """
    is_ours = is_our_handler if is_ours is None else is_ours
    if existing is None:
        existing = {}
    if not isinstance(existing, dict):
        raise CommandError('"hooks" in the settings file is not an object ({ ... }); fix it by hand first')
    merged: dict[str, Any] = {}
    for event, groups in existing.items():
        if event in ours:
            if not isinstance(groups, list):
                raise CommandError(f'"hooks.{printable(event, limit=40)}" in the settings file is not a list; '
                                   "fix it by hand first")
            groups = [group for group in (_without_ours(group, is_ours) for group in groups) if group is not None]
        elif isinstance(groups, list):
            kept = [group for group in (_without_ours(group, is_ours) for group in groups) if group is not None]
            if groups and not kept:
                continue  # only agent-sentinel's entries were under this event
            groups = kept
        merged[event] = groups
    for event, groups in ours.items():
        merged[event] = [*merged.get(event, []), *groups]
    return merged


def _without_ours(group: Any, is_ours: Callable[[Any], bool]) -> Any:
    """A matcher group without agent-sentinel's handlers; None when nothing else was in it."""
    if not isinstance(group, dict) or not isinstance(group.get("hooks"), list):
        return group  # not a shape this command wrote: left for its owner
    kept = [handler for handler in group["hooks"] if not is_ours(handler)]
    if len(kept) == len(group["hooks"]):
        return group
    return {**group, "hooks": kept} if kept else None


def is_our_handler(handler: Any) -> bool:
    """Whether a hook entry runs `agent-sentinel hook claude-code` (as install writes it, or by hand).

    Only when its command STARTS agent-sentinel, in one of the shapes a wrapped proxy entry has
    (wrapping.command_start: the script, a Python with -m agent_sentinel, a package runner), and the words
    right after that are "hook claude-code". Every version of `hook install` wrote the second shape. An
    entry that merely holds the words (`echo agent-sentinel hook claude-code is installed`) is someone
    else's: installing again must leave it where it is, and doctor must not count it as a hook.
    """
    if not isinstance(handler, dict) or not isinstance(handler.get("command"), str):
        return False
    from .control_plane import MAX_HOOK_COMMAND_CHARS
    from .launch import shell_words
    from .wrapping import command_start

    args = handler.get("args")
    if isinstance(args, list):
        if not all(isinstance(word, str) for word in args):
            return False  # no command line Claude Code could start
        words = [handler["command"], *args]
    else:
        words = shell_words(handler["command"][:MAX_HOOK_COMMAND_CHARS])
    start = command_start(words)
    return start is not None and words[start:start + 2] == ["hook", "claude-code"]


def _print_header(policy_path: str, policy: Policy, audit: str, state: str, args: argparse.Namespace) -> None:
    from . import control_plane  # here, as below: control_plane is what doctor judges those versions by

    if args.scan_all_results:
        scanned = "every tool returns."
    else:
        extras = ["subagent reports"] if args.scan_subagent_reports else []
        if args.scan_network_output:
            extras.append("what a Bash or PowerShell command that talks to another machine prints")
        items = ["WebFetch, WebSearch, mcp__*, MCP resources", *extras]
        listed = ", ".join(items[:-1]) + " and " + items[-1] if extras else items[0]
        scanned = f"web and MCP tools return ({listed})."
    print("Claude Code hooks: agent-sentinel checks every tool call before it runs, and what " + scanned)
    print("                   It also checks what MCP servers ask the user (elicitation) and the answer, and "
          "records changes to Claude Code's settings during a session.")
    warnings = policy.warnings()
    note = f"; {len(warnings)} warning(s): agent-sentinel validate {shown_path(policy_path)}" if warnings else ""
    rules = f"default {policy.default}, {len(policy.tools)} tool rule(s){note}"
    print(f"Policy:        {shown_path(policy_path)} ({rules})")
    print("               In hook mode tools have Claude Code's names: Read, Bash, WebFetch, mcp__<server>__<tool>.")
    blocked = [tool for tool in BUILT_IN_TOOLS if policy.tool_level_action(tool) == "block"]
    if blocked:
        print(f"  Warning: the policy blocks Claude Code's own tools {', '.join(blocked)} (it has no rule that "
              'allows them). Add rules for the ones the agent should use, such as "Read": "allow" or "Bash": "ask".')
    others = [tool for tool in OTHER_BUILT_IN_TOOLS if policy.tool_level_action(tool) == "block"]
    if others:
        print(f"  Note: the policy also refuses {', '.join(others)}, tools of Claude Code that the hook templates "
              "leave without a rule. Add a rule for one the agent should use.")
    if policy.may_ask():
        auto = ("every 'ask' in auto mode (hook.treat_auto_as_non_prompting)" if policy.hook.treat_auto_as_non_prompting
                else "an 'ask' for SubagentHandback in auto mode, which runs without a prompt")
        print("               Its 'ask' rules show Claude Code's own permission prompt; in bypassPermissions mode "
              f"they are refused, and so is {auto}. The hook never sees the answer, so approval memory "
              "(approvals) does not apply.")
    if policy.warn_severity is not None:
        print(f"               Output with a finding at or above {policy.warn_severity} (injection.warn_severity) "
              "reaches Claude with a notice to treat it as data.")
    if policy.server_labels:
        print("  Note: the policy's server_labels apply in the proxy only; in hook mode give the labels to the "
              'mcp__<server>__* tool rules instead, such as "mcp__web__*": {"action": "allow", "labels": '
              '["untrusted"]}.')
    if policy.tool_level_action("Monitor") != "block":
        note = "  Note: the policy lets the agent use Monitor, whose streamed events no hook can scan."
        if not {"untrusted", "sink"} <= set(policy.tool_labels("Monitor")):
            note += ' Label it "untrusted" and "sink" for the flow rules, or block it.'
        print(note)
    # The two settings share one heading, and either may be the first line to carry it.
    heading = "Settings:      "
    if policy.hook.config_changes == "block":
        print(heading + "a change to Claude Code's settings or skills during a session is refused "
              "(hook.config_changes); the file stays changed, and the next session reads it.")
        heading = " " * len(heading)
    if policy.hook.policy_changes == "block":
        print(heading + "If the policy file changes during a session, that session's calls are refused until "
              "a new session starts (hook.policy_changes).")
    else:
        print(heading + "A change to the policy file during a session is only recorded, and applies at once "
              '(hook.policy_changes is "audit").')
    print(f"Audit log:     {shown_path(audit)}")
    print(f"Session state: {shown_path(state)} (flow marks, rate-limit counts, session limits, the end of the last "
          "output for the tail scan, the settings snapshot, and the hash of the policy each session began with; "
          "keep it out of the agent's reach)")
    since = control_plane.version_text
    print(f'Needs Claude Code v{since(control_plane.ON_FAILURE_SINCE)} or later: with "onFailure": "block", a hook '
          "that cannot start or times out blocks the call. Older versions let the call through.")
    for event, version in control_plane.EVENT_SINCE.items():
        print(f"{event} ({control_plane.EVENT_UNCHECKED[event]}) needs v{since(version)} or later: an older "
              "version runs those commands unchecked and warns at its start that it ignored the entry.")
    if policy.hook.mcp_prompts:
        print("UserPromptExpansion is installed because the policy has hook.mcp_prompts: an MCP prompt you run is "
              "refused or allowed by its name. Its text is not seen by the hook, so it is not scanned there.")
    if any(flow.user_values for flow in policy.flows):
        print("UserPromptSubmit is installed because a flow rule has user_values: the hook keeps keyed hashes of the "
              "addresses and other values in your prompts, never the text, and never blocks or changes a prompt.")
    if any(rule.sources is not None for rule in policy.tools):
        print(f'Rules with "sources" need v{since(control_plane.MCP_SERVER_SINCE)} or later, which says where an '
              "MCP server comes from; an older version says nothing, and those rules then refuse every call.")
    if not args.managed:
        print("In a user's or a project's settings file, \"disableAllHooks\" can switch the hooks off and a mod can "
              "decide a call before them. Only managed settings are safe from both: --managed --out FILE writes the "
              "hooks for an administrator to put there.")


def _print_snippet(hooks: dict[str, Any], policy_path: str) -> None:
    user = home.user_folder()
    user_settings = str(user / ".claude" / "settings.json") if user is not None else "~/.claude/settings.json"
    print('\nAdd this to one Claude Code settings file, merged with any "hooks" it already has:')
    for line in json.dumps({"hooks": hooks}, indent=2).splitlines():
        print(printable(line, limit=5000))
    print("\nWhich file:")
    print(f"  {shown_path(user_settings):40}  for you, in every project")
    print(f"  {'.claude/settings.json':40}  for one project, shared with everyone who works on it")
    print(f"  {'.claude/settings.local.json':40}  for one project, just you")
    print("Or let agent-sentinel merge it into one (it shows the change first; --apply writes it, after a backup):")
    print(f"  agent-sentinel hook install claude-code --policy {shown_path(policy_path)} "
          f"--settings {shown_path(user_settings)}")


def _change_settings(path: Path, handler: dict[str, Any], hooks: dict[str, list[dict[str, Any]]],
                     args: argparse.Namespace, python: PythonCheck, files: dict[str, str],
                     policy: Policy | None = None) -> int:
    """Show, and with --apply make, the change that puts `hooks` into the settings file at `path`.

    `hooks` are the entries install_claude_code built once (hook_groups): the
    ones it prints without --settings and writes with --managed.
    """
    import difflib

    from . import control_plane
    from .clients import is_app_state
    from .config_file import create_config, read_config, with_top_level_value, write_config

    if is_app_state(path):
        raise CommandError(f"{path} is Claude Code's own state file, which agent-sentinel never edits; hooks belong "
                           "in a settings file such as ~/.claude/settings.json")
    config: ConfigFile | None = None
    if path.exists() or path.is_symlink():
        config = read_config(path, for_writing=True)
        old = config.document.get("hooks")
    elif not path.parent.is_dir():
        raise CommandError(f"the folder {path.parent} does not exist; create it first, or give another --settings")
    else:
        old = None
    new = merged_hooks(old, hooks)
    print(f"\nSettings file: {shown_path(path)}" + ("" if config is not None else " (does not exist yet; it would be "
                                                                              "created)"))
    _warn_about_project(path, files)
    exposed = control_plane.writable_warning(policy, path, "this settings file") if policy is not None else None
    if exposed:
        print(f"Warning: {exposed}")
    if new == old:
        print("The hooks are already in it, exactly as shown. Nothing to change.")
        return EXIT_OK
    _warn_about_python(handler["command"], python)
    print('\nThe change (only "hooks" changes; the rest of the file is kept as it is):')
    shown_old = json.dumps(redact_value(old if old is not None else {}), indent=2, ensure_ascii=False)
    shown_new = json.dumps(redact_value(new), indent=2, ensure_ascii=False)
    for line in difflib.unified_diff(shown_old.splitlines(), shown_new.splitlines(), fromfile="hooks (now)",
                                     tofile="hooks (with agent-sentinel)", lineterm="", n=2):
        print(printable(line, limit=1000))
    if not args.apply:
        print("\nNothing was changed. To make this change, run the same command with --apply.")
        return EXIT_OK
    for folder in _make_folders(files["audit log"], files["state folder"]):
        print(f"Created the folder {shown_path(folder)}")
    if config is None:
        create_config(path, json.dumps({"hooks": new}, indent=2) + "\n")
        print(f"\nCreated {shown_path(path)}.")
    else:
        backup = write_config(config, with_top_level_value(config, "hooks", new))
        print(f"\nBackup of the original: {shown_path(backup)}")
        print(f"Wrote {shown_path(path)}.")
    print("Next: start a new Claude Code session (run /hooks in it to see the hooks), then try a call the policy "
          "blocks.")
    print("To undo: copy the backup back, or delete the entries that run 'agent_sentinel hook claude-code'.")
    return EXIT_OK


def uninstall_claude_code(args: argparse.Namespace) -> int:
    """`hook uninstall claude-code --settings FILE`: show, and with --apply make, the change that takes
    agent-sentinel's entries out of a Claude Code settings file. Every other hook, and the rest of the file, stays."""
    import difflib

    from .clients import is_app_state
    from .config_file import read_config, with_top_level_value, write_config

    path = Path(full_path(args.settings))
    if is_app_state(path):
        raise CommandError(f"{path} is Claude Code's own state file, which agent-sentinel never edits")
    config = read_config(path, for_writing=True)
    old = config.document.get("hooks")
    new = merged_hooks(old, {})
    print(f"Settings file: {shown_path(path)}")
    if old is None or new == old:
        print("agent-sentinel has no hook in it. Nothing to change.")
        return EXIT_OK
    print('\nThe change (only "hooks" changes; the rest of the file is kept as it is):')
    shown_old = json.dumps(redact_value(old), indent=2, ensure_ascii=False)
    shown_new = json.dumps(redact_value(new), indent=2, ensure_ascii=False)
    for line in difflib.unified_diff(shown_old.splitlines(), shown_new.splitlines(), fromfile="hooks (now)",
                                     tofile="hooks (without agent-sentinel)", lineterm="", n=2):
        print(printable(line, limit=1000))
    if not args.apply:
        print("\nNothing was changed. To make this change, run the same command with --apply.")
        return EXIT_OK
    backup = write_config(config, with_top_level_value(config, "hooks", new))
    print(f"\nBackup of the original: {shown_path(backup)}")
    print(f"Wrote {shown_path(path)}. agent-sentinel's hooks are out of it; a running Claude Code session keeps "
          "the hooks it started with.")
    return EXIT_OK


def _managed_target(args: argparse.Namespace) -> Path | None:
    """The file `--managed --out FILE` writes, or None without --managed. Raises CommandError.

    Never a place Claude Code reads managed settings from, on any system:
    those belong to an administrator, and a file there takes effect at once
    for every user of the machine. The path is judged by its text, and by
    where the system says it leads (a link, another spelling of the folder);
    nothing is created to find out.
    """
    if not args.managed:
        if args.out is not None:
            raise CommandError("--out is the file of --managed; without --managed the hooks are printed, or added "
                               "to --settings FILE")
        return None
    if not args.out:
        raise CommandError("--managed needs --out FILE: agent-sentinel writes the managed hooks to a file you name, "
                           "never to the place Claude Code reads managed settings from")
    if args.settings is not None:
        raise CommandError("--managed writes a new file (--out FILE); it takes neither --settings nor --apply")
    from . import control_plane

    path = full_path(args.out)
    if sys.platform == "win32" and (control_plane.is_device_path(path) or control_plane.is_device_path(args.out)):
        # \\server\share\..., \\?\C:\..., \\.\C:\..., \??\C:\...: another spelling of any folder, the managed
        # one included, that the text cannot be compared by; and looking where one leads would sign in to
        # that machine. As it was given too: making a full path of "\??\C:\..." hides the prefix.
        raise CommandError(f"--out {printable(path, limit=300)} is a network or device path, which can lead into the "
                           "folder Claude Code reads managed settings from; --managed writes only to a file on a "
                           "local drive")
    # The text first, as it was given and as a full path: a path that names such a folder, in any system's
    # spelling of it, is refused before the system is asked anything about it.
    folder = (control_plane.managed_location(args.out) or control_plane.managed_location(path)
              or control_plane.managed_location(_resolved(path)))
    if folder is not None:
        raise CommandError(f"--out {printable(path, limit=300)} is in {folder}, which is where Claude Code reads "
                           "managed settings from. agent-sentinel does not write there: give --out a file "
                           "elsewhere, and have an administrator put it in place")
    return Path(path)


def _resolved(path: str) -> str:
    """Where the system says a path leads, links followed; the path itself when that cannot be told."""
    try:
        return os.path.realpath(path)
    except (OSError, ValueError):
        return path


def _write_managed(path: Path, hooks: dict[str, Any], python_path: str, python: PythonCheck) -> int:
    """Write the hooks as a managed-settings file, and say where an administrator must put it and why."""
    from . import control_plane

    if not path.parent.is_dir():
        raise CommandError(f"the folder {path.parent} does not exist; create it first, or give another --out")
    text = json.dumps({"hooks": hooks}, indent=2) + "\n"
    try:
        with open(path, "x", encoding="utf-8", newline="\n") as handle:  # "x": never over a file that exists
            handle.write(text)
    except FileExistsError:
        raise CommandError(f"{path} already exists, and agent-sentinel does not overwrite a file; give another "
                           "--out, or move that file away first") from None
    except OSError as exc:
        raise CommandError(f"cannot write {path}: {exc.strerror or exc}") from exc
    folders = control_plane.MANAGED_FOLDERS
    name = control_plane.MANAGED_SETTINGS_FILE
    print(f"\nWrote {shown_path(path)}: the hooks in the form of Claude Code's managed settings. It does nothing "
          "where it is.")
    print(f"\nAn administrator must put it where Claude Code reads managed settings, as {name}:")
    print(f"  Windows  {folders['win32']}\\{name}")
    print(f"  macOS    {folders['darwin']}/{name}")
    print(f"  Linux    {folders['linux']}/{name}")
    print(f"If a {name} is already there, merge the \"hooks\" of this file into it by hand; do not replace it. The "
          "file must stay valid JSON (Claude Code refuses to start with a managed file that is not), and only an "
          "administrator should be able to change it or its folder.")
    print("\nWhy: Claude Code runs hooks from managed settings before every mod, a mod cannot approve a call they "
          "blocked, and \"disableAllHooks\" in a user's or a project's settings does not switch them off. Hooks in "
          "any other settings file have none of the three. A managed settings file also makes Claude Code load its "
          "built-in guard, with which a hook's block stands against a mod.")
    print("\nWhat it does not do:")
    print("  - It does not refuse a user's mods: that is \"allowManagedModsOnly\", which an administrator adds as "
          "Claude Code's documentation on mods describes. A mod's own calls pass no hook, managed or not.")
    print("  - Where device management sets Claude Code's policy (Windows: "
          f"HKLM\\{control_plane.MANAGED_REGISTRY_KEY}; macOS: managed preferences, "
          f"{control_plane.MANAGED_PREFERENCES_DOMAIN}; or settings its server manages), that comes before the "
          "file and Claude Code reads only the first it finds, so the hooks belong there.")
    print("  - Windows: C:\\ProgramData\\ClaudeCode is not read. WSL: Claude Code's documentation counts "
          f"{folders['linux']} as a place the user can write.")
    print("  - The hooks name this account's policy, audit log and state folder, and this Python. They stay where "
          "they are, and the policy must keep the agent's tools out of them (agent-sentinel doctor checks). "
          "Managed settings apply to every user of the machine: another user's Claude Code runs the same entries, "
          "and every call of theirs is refused unless their account can use those files.")
    installation = control_plane.installation_files(control_plane.running_installation())
    if any(control_plane.account_can_change(part) for part in installation):
        print("\nWarning: this account can change the installation the hooks run "
              f"({printable(python_path, limit=200)}), so an agent with a write tool could rewrite what the managed "
              "hooks start. Install agent-sentinel where this account cannot write (see \"A hardened install\" in "
              "the README), and write this file again with that Python.")
    _warn_about_python(python_path, python)
    print("\nNext: once the file is in place, take agent-sentinel's entries out of your own settings file (with "
          "both, each call may be checked twice), start a new Claude Code session, and run agent-sentinel doctor: "
          "it says whether the hooks are in managed settings.")
    return EXIT_OK


def _warn_about_project(settings: Path, files: dict[str, str]) -> None:
    """For a project's settings file (<project>/.claude/...): say so if the policy or the state is in that project."""
    if settings.parent.name.lower() != ".claude":
        return
    from .clients import inside_folder

    project = settings.parent.parent
    user = home.user_folder()
    if user is not None and inside_folder(project, user) and inside_folder(user, project):
        return  # ~/.claude/settings.json: the user's own settings, not a project's
    exposed = [what for what, path in files.items() if inside_folder(path, project)]
    if exposed:
        print(f"Warning: the {', the '.join(exposed)} would be inside the project folder, where the agent's own tools "
              "may be able to change them (and so switch the protection off). Keep them in the agent-sentinel home "
              "folder.")


def _make_folders(audit: str, state: str) -> list[Path]:
    """Create the audit log's folder and the state folder (owner-only) if they are missing; return those created."""
    created = []
    for folder in (Path(audit).parent, Path(state)):
        if not folder.is_dir():
            try:
                home.make_private_folder(folder)
            except OSError as exc:
                raise CommandError(f"cannot create the folder {folder}: {exc.strerror or exc}; nothing was changed"
                                   ) from exc
            created.append(folder)
    return created


def _warn_about_python(python: str, check: PythonCheck) -> None:
    """Say so if the hooks could not start agent-sentinel the safe way, or at all."""
    shown = printable(python, limit=200)
    if check.version is None:
        print(f"\nWarning: {shown} cannot import agent_sentinel when started from another folder, so the hooks would "
              'fail, and with "onFailure": "block" Claude Code would block every tool call. Install the package for '
              f"that Python first ({INSTALL_COMMAND}, run with that Python; see Install in the README).")
        return
    if not check.isolated:
        print(f"\nWarning: {shown} finds agent_sentinel only in your own site-packages (pip install --user), which "
              "Python's isolated mode (-I) leaves out. So the hooks start it without -I, and a folder named "
              "agent_sentinel in the project Claude Code works in would run instead. Install the package for all "
              "users or in a virtual environment, then install the hooks again.")
    if check.version != __version__:
        print(f"\nWarning: {shown} has agent-sentinel {printable(check.version, limit=20)} installed, not "
              f"{__version__} (this command); the hooks need {__version__}.")
